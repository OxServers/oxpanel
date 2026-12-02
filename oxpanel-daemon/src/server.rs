//! gRPC surface: maps `oxpanel.v1` messages onto the workflows and back.

use tonic::service::interceptor::InterceptedService;

mod apps;
mod db_browser;
mod essentials;
mod mail;
mod webtools;

/// Largest request the daemon will decode. Every message is a handful of
/// short strings; anything bigger is a mistake or an attack.
pub const MAX_REQUEST_BYTES: usize = 256 * 1024;
use tonic::{Request, Response, Status};
use tracing::{error, info, warn};

use std::sync::Arc;

use crate::auth::{PeerInfo, Scope, ScopePolicy};
use crate::auto_https;
use crate::backup::BackupService;
use crate::ctx::Ctx;
use crate::db::trash::Deleted;
use crate::db::DbService;
use crate::error::Error;
use crate::files::{FileService, JobRequest};
use crate::files_worker::{
    ArchiveFormat, Entry as FileEntry, Kind as FileKind, LinkState, ModeChange, Reply as FileReply,
};
use crate::host::{Drift, DriftKind, HostService};
use crate::lifecycle::LifecycleService;
use crate::records::{
    AppRuntime, BackupRecord, BackupState, CertSource, DatabaseRecord, DbEngine, DbTrashRecord,
    DbUserRecord, FileJobKind, FileJobRecord, JobKind, JobRecord, JobState, ObjectIssue,
    OnExisting, SftpKeyRecord, TenantRecord, TenantState, VHostRecord,
};
use crate::sftp::SftpService;
use crate::tenant::TenantService;
use crate::tls::{self, CertificateUpload, TlsService};
use crate::validate::Limits;
use crate::vhost::{AppRequest, LogKind, VHostRequest, VHostService};
use oxpanel_proto::v1 as pb;
use oxpanel_proto::v1::ox_panel_engine_server::{OxPanelEngine, OxPanelEngineServer};

/// The service implementation.
#[derive(Debug, Clone)]
pub struct Engine {
    tenants: TenantService,
    vhosts: VHostService,
    host: HostService,
    sftp: SftpService,
    databases: DbService,
    scopes: Arc<ScopePolicy>,
    tls: TlsService,
    backups: BackupService,
    lifecycle: LifecycleService,
    files: FileService,
    /// Largest upload, as `StartUpload` reports it.
    files_upload_max: u64,
    tasks: crate::task::TaskService,
    schedules: crate::backup_schedule::ScheduleService,
    ctx: Ctx,
    dns: crate::dns::DnsService,
    mail: crate::mail::MailService,
    web: crate::webtools::WebToolsService,
    apps: crate::apps::AppService,
}

/// Interceptor type used by [`Engine::into_service`].
pub type Interceptor = fn(Request<()>) -> Result<Request<()>, Status>;

impl Engine {
    pub fn new(ctx: Ctx) -> Self {
        Self {
            scopes: Arc::new(ScopePolicy::new(ctx.config.peer_scopes.clone())),
            tenants: TenantService::new(ctx.clone()),
            vhosts: VHostService::new(ctx.clone()),
            tls: TlsService::new(ctx.clone()),
            sftp: SftpService::new(ctx.clone()),
            databases: DbService::new(ctx.clone()),
            backups: BackupService::new(ctx.clone()),
            lifecycle: LifecycleService::new(ctx.clone(), BackupService::new(ctx.clone())),
            files: FileService::new(ctx.clone()),
            files_upload_max: ctx.config.files.upload_max_bytes,
            tasks: crate::task::TaskService::new(ctx.clone()),
            schedules: crate::backup_schedule::ScheduleService::new(
                ctx.clone(),
                BackupService::new(ctx.clone()),
            ),
            dns: crate::dns::DnsService::new(ctx.clone()),
            mail: crate::mail::MailService::new(ctx.clone()),
            web: crate::webtools::WebToolsService::new(ctx.clone()),
            apps: crate::apps::AppService::new(ctx.clone()),
            host: HostService::new(ctx.clone()),
            ctx,
        }
    }

    /// The certificate workflows, for the daemon's own renewal timer. Shares
    /// the "request in flight" bookkeeping with the RPCs.
    pub fn tls(&self) -> TlsService {
        self.tls.clone()
    }

    /// The backup service behind this engine (the daemon resumes jobs
    /// through it at start-up).
    pub fn backups(&self) -> &BackupService {
        &self.backups
    }

    /// The tenant deletions behind this engine (resumed at start-up).
    pub fn lifecycle(&self) -> &LifecycleService {
        &self.lifecycle
    }

    /// The file manager behind this engine (the daemon resumes its jobs and
    /// sweeps stale uploads through it).
    pub fn files(&self) -> &FileService {
        &self.files
    }

    /// The apps installer behind this engine (the daemon rolls back the
    /// jobs a restart interrupted through it).
    pub fn apps(&self) -> &crate::apps::AppService {
        &self.apps
    }

    /// The tonic service, wrapped so every request must carry a verified peer.
    pub fn into_service(self) -> InterceptedService<OxPanelEngineServer<Self>, Interceptor> {
        let inner = OxPanelEngineServer::new(self).max_decoding_message_size(MAX_REQUEST_BYTES);
        InterceptedService::new(inner, require_authenticated_peer)
    }
}

/// Fail closed: a request without kernel-verified peer credentials (i.e. one
/// that did not arrive through [`crate::auth::gate`]) is refused.
pub fn require_authenticated_peer(req: Request<()>) -> Result<Request<()>, Status> {
    if req.extensions().get::<PeerInfo>().is_some() {
        Ok(req)
    } else {
        Err(Status::permission_denied(
            "request did not arrive over an authenticated transport",
        ))
    }
}

impl Engine {
    /// Second gate, per RPC: the verified peer must hold `scope`. Returns the
    /// peer's description for the request log.
    fn authorise<T>(
        &self,
        req: &Request<T>,
        rpc: &'static str,
        scope: Scope,
    ) -> Result<String, Status> {
        let Some(peer) = req.extensions().get::<PeerInfo>() else {
            return Err(Status::permission_denied(
                "request did not arrive over an authenticated transport",
            ));
        };
        if !self.scopes.permits(peer, scope) {
            warn!(rpc, %peer, scope = scope.as_str(), "request refused: peer lacks scope");
            return Err(Status::permission_denied(format!(
                "this peer is not permitted to call {rpc} (scope '{}' required)",
                scope.as_str()
            )));
        }
        Ok(peer.to_string())
    }
}

fn host_certificate_to(s: &crate::host_certs::Status) -> pb::HostCertificate {
    use crate::host_certs::State;
    pb::HostCertificate {
        consumer: s.consumer.clone(),
        name: s.name.clone(),
        state: i32::from(match s.state {
            State::Issued => pb::HostCertificateState::Issued,
            State::Renewing => pb::HostCertificateState::Renewing,
            State::Pending => pb::HostCertificateState::Pending,
            State::Disabled => pb::HostCertificateState::Disabled,
            State::Invalid => pb::HostCertificateState::Invalid,
        }),
        issuer: s.issuer.clone(),
        not_after: s.not_after_unix.map(timestamp),
        reason: s.reason.clone(),
        next_attempt: s.next_attempt_unix.map(timestamp),
        certificate_path: s.certificate_path.clone(),
        key_path: s.key_path.clone(),
    }
}

fn timestamp(unix: u64) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: i64::try_from(unix).unwrap_or(i64::MAX),
        nanos: 0,
    }
}

/// Run `work` on its own task, so it completes even if the RPC that started
/// it is cancelled.
async fn detached<T: Send + 'static>(
    work: impl std::future::Future<Output = Result<T, Error>> + Send + 'static,
) -> Result<T, Error> {
    tokio::spawn(work)
        .await
        .map_err(|e| Error::Internal(format!("certificate task failed: {e}")))?
}

fn drift_to(d: &Drift) -> pb::Drift {
    let kind = match d.kind {
        DriftKind::TenantIncomplete => pb::DriftKind::TenantIncomplete,
        DriftKind::TenantAccountMissing => pb::DriftKind::TenantAccountMissing,
        DriftKind::TenantAccountMismatch => pb::DriftKind::TenantAccountMismatch,
        DriftKind::TenantHomeInvalid => pb::DriftKind::TenantHomeInvalid,
        DriftKind::TenantUnitDrift => pb::DriftKind::TenantUnitDrift,
        DriftKind::VHostTenantMissing => pb::DriftKind::VhostTenantMissing,
        DriftKind::VHostConfigDrift => pb::DriftKind::VhostConfigDrift,
        DriftKind::OrphanNginxConfig => pb::DriftKind::OrphanNginxConfig,
        DriftKind::OrphanSliceUnit => pb::DriftKind::OrphanSliceUnit,
        DriftKind::PhpPoolDrift => pb::DriftKind::PhpPoolDrift,
        DriftKind::OrphanPhpPool => pb::DriftKind::OrphanPhpPool,
        DriftKind::AppUnitDrift => pb::DriftKind::AppUnitDrift,
        DriftKind::OrphanAppUnit => pb::DriftKind::OrphanAppUnit,
        DriftKind::TlsCertificateDrift => pb::DriftKind::TlsCertificateDrift,
        DriftKind::OrphanTlsFile => pb::DriftKind::OrphanTlsFile,
        DriftKind::OrphanAutoHttpsState => pb::DriftKind::OrphanAutoHttpsState,
        DriftKind::SftpAccessDrift => pb::DriftKind::SftpAccessDrift,
        DriftKind::OrphanSftpAccess => pb::DriftKind::OrphanSftpAccess,
        DriftKind::SshdConfigDrift => pb::DriftKind::SshdConfigDrift,
        DriftKind::DiskQuotaDrift => pb::DriftKind::DiskQuotaDrift,
        DriftKind::DatabaseMissing => pb::DriftKind::DatabaseMissing,
        DriftKind::DatabaseUserMissing => pb::DriftKind::DatabaseUserMissing,
        DriftKind::DatabasePrivilegeDrift => pb::DriftKind::DatabasePrivilegeDrift,
        DriftKind::OrphanDatabaseObject => pb::DriftKind::OrphanDatabaseObject,
        DriftKind::BackupArchiveMissing => pb::DriftKind::BackupArchiveMissing,
        DriftKind::BackupArchiveModified => pb::DriftKind::BackupArchiveModified,
        DriftKind::OrphanBackupArchive => pb::DriftKind::OrphanBackupArchive,
        DriftKind::BackupIncomplete => pb::DriftKind::BackupIncomplete,
        DriftKind::DatabaseTrashDrift => pb::DriftKind::DatabaseTrashDrift,
        DriftKind::OrphanDatabaseTrash => pb::DriftKind::OrphanDatabaseTrash,
        DriftKind::TaskUnitDrift => pb::DriftKind::TaskUnitDrift,
        DriftKind::OrphanTaskUnit => pb::DriftKind::OrphanTaskUnit,
        DriftKind::OrphanBackupSchedule => pb::DriftKind::OrphanBackupSchedule,
        DriftKind::DnsZoneDrift => pb::DriftKind::DnsZoneDrift,
        DriftKind::OrphanDnsFile => pb::DriftKind::OrphanDnsFile,
        DriftKind::DnsServerDrift => pb::DriftKind::DnsServerDrift,
        DriftKind::DnsSecondaryDrift => pb::DriftKind::DnsSecondaryDrift,
        DriftKind::DnssecDrift => pb::DriftKind::DnssecDrift,
        DriftKind::MailConfigDrift => pb::DriftKind::MailConfigDrift,
        DriftKind::MailDomainDrift => pb::DriftKind::MailDomainDrift,
        DriftKind::OrphanMailFile => pb::DriftKind::OrphanMailFile,
        DriftKind::HostCertificateKeyExposed => pb::DriftKind::HostCertificateKeyExposed,
        DriftKind::OrphanHostCertificateFile => pb::DriftKind::OrphanHostCertificateFile,
        DriftKind::HostCertificateChallengeDrift => pb::DriftKind::HostCertificateChallengeDrift,
        DriftKind::WebAuthFileDrift => pb::DriftKind::WebAuthFileDrift,
        DriftKind::OrphanWebAuthFile => pb::DriftKind::OrphanWebAuthFile,
        DriftKind::ErrorPageMissing => pb::DriftKind::ErrorPageMissing,
        DriftKind::DbBrowserConfigDrift => pb::DriftKind::DbBrowserConfigDrift,
        DriftKind::DbBrowserSessionDrift => pb::DriftKind::DbBrowserSessionDrift,
        DriftKind::OrphanDbBrowserAccount => pb::DriftKind::OrphanDbBrowserAccount,
        DriftKind::AppInstallationDrift => pb::DriftKind::AppInstallationDrift,
        DriftKind::AppCacheDrift => pb::DriftKind::AppCacheDrift,
    };
    pb::Drift {
        kind: kind.into(),
        subject: d.subject.clone(),
        detail: d.detail.clone(),
    }
}

fn updated(rec: &TenantRecord, changed: bool) -> Response<pb::UpdateTenantResponse> {
    Response::new(pb::UpdateTenantResponse {
        tenant: Some(tenant_to(rec)),
        changed,
    })
}

/// Log and convert. Operator-relevant detail stays in the journal.
fn fail(rpc: &'static str, peer: &str, err: Error) -> Status {
    let status: Status = match &err {
        Error::InvalidInput { .. }
        | Error::TenantExists(_)
        | Error::SpecMismatch(_)
        | Error::TenantNotFound(_)
        | Error::VHostNotFound(_)
        | Error::NotManaged(_)
        | Error::TenantNotReady(_)
        | Error::TenantHasVHosts(_)
        | Error::VHostOwnedByOther { .. }
        | Error::UidExhausted { .. }
        | Error::PhpUnavailable
        | Error::RuntimeUnavailable(_)
        | Error::NoApp(_)
        | Error::RuntimeTooOld { .. }
        | Error::AppPolicyMissing
        | Error::CertificateInvalid(_)
        | Error::TlsUnavailable
        | Error::AcmeUnavailable(_)
        | Error::SftpUnavailable(_)
        | Error::SftpKeyNotFound { .. }
        | Error::TooManySftpKeys(_)
        | Error::DiskQuotaUnavailable(_)
        | Error::DbUnavailable(_)
        | Error::DbObjectNotFound { .. }
        | Error::DbNotManaged { .. }
        | Error::DbObjectUnusable { .. }
        | Error::DbLimitReached { .. }
        | Error::TenantHasDatabases(_)
        | Error::DbTrashFull { .. }
        | Error::TrashNotFound { .. }
        | Error::BackupNotFound { .. }
        | Error::BackupNotReady(_)
        | Error::JobNotFound(_)
        | Error::JobRunning { .. }
        | Error::TooManyJobs
        | Error::BackupNoSpace { .. }
        | Error::TenantHasBackups(_)
        | Error::FileRefused { .. }
        | Error::TenantSuspended(_)
        | Error::FileJobRunning { .. }
        | Error::App { .. }
        | Error::TooManyFileJobs
        | Error::UploadNotFound(_)
        | Error::TooManyUploads(_)
        | Error::TaskNotFound { .. }
        | Error::TaskLimitReached { .. }
        | Error::PhpNotEnabled(_)
        | Error::DnsUnavailable(_)
        | Error::DnsZoneNotFound(_)
        | Error::DnsRecordNotFound { .. }
        | Error::DnsConflict(_)
        | Error::DnsLimitReached(_)
        | Error::DnsZoneRejected(_)
        | Error::TenantHasDnsZones(_)
        | Error::TenantHasMailDomains(_)
        | Error::Mail { .. }
        | Error::DbBrowser { .. }
        | Error::NginxInvalid(_) => {
            warn!(rpc, peer, error = %err, "request refused");
            err.into()
        }
        _ => {
            error!(rpc, peer, error = %err, "request failed");
            err.into()
        }
    };
    status
}

fn limits_from(l: Option<pb::ResourceLimits>) -> Result<Limits, Error> {
    let l = l.unwrap_or_default();
    Ok(
        Limits::parse(l.memory_max_bytes, l.cpu_weight, l.io_weight, l.tasks_max)?
            .with_disk(l.disk_max_bytes, l.inodes_max)?
            .with_db_trash(l.db_trash_max_bytes),
    )
}

fn limits_to(l: &Limits) -> pb::ResourceLimits {
    pb::ResourceLimits {
        memory_max_bytes: l.memory_max_bytes.unwrap_or(0),
        cpu_weight: l.cpu_weight.unwrap_or(0),
        io_weight: l.io_weight.unwrap_or(0),
        tasks_max: l.tasks_max.unwrap_or(0),
        disk_max_bytes: l.disk_max_bytes.unwrap_or(0),
        inodes_max: l.inodes_max.unwrap_or(0),
        db_trash_max_bytes: l.db_trash_max_bytes.unwrap_or(0),
    }
}

fn sftp_key_to(k: &SftpKeyRecord) -> pb::SftpKey {
    pb::SftpKey {
        fingerprint: k.fingerprint.clone(),
        key_type: k.key_type.clone(),
        public_key: format!("{} {}", k.key_type, k.blob),
        label: k.label.clone(),
        added_at: Some(timestamp(k.added_at_unix)),
    }
}

fn tenant_to(rec: &TenantRecord) -> pb::Tenant {
    let state = match rec.state {
        TenantState::Provisioning => pb::TenantState::Provisioning,
        TenantState::Ready => pb::TenantState::Ready,
        TenantState::Deleting => pb::TenantState::Deleting,
    };
    pb::Tenant {
        username: rec.username.clone(),
        uid: rec.uid,
        gid: rec.gid,
        home: rec.home.to_string_lossy().into_owned(),
        limits: Some(limits_to(&rec.limits)),
        slice_unit: rec.slice_unit.clone(),
        created_at: Some(timestamp(rec.created_at_unix)),
        state: state.into(),
        owner: rec.owner.clone(),
        suspended: rec.suspended,
        sftp_key_count: u32::try_from(rec.sftp_keys.len()).unwrap_or(u32::MAX),
        sftp_password: rec.sftp_password,
        php_limits: (!rec.php_limits.is_empty())
            .then(|| essentials::php_limits_to(&rec.php_limits)),
        minute_tasks: rec.minute_tasks,
    }
}

fn vhost_to(rec: &VHostRecord) -> pb::VirtualHost {
    pb::VirtualHost {
        domain: rec.domain.clone(),
        tenant: rec.tenant.clone(),
        document_root: rec.document_root.clone(),
        aliases: rec.aliases.clone(),
        config_path: rec.config_path.to_string_lossy().into_owned(),
        php: rec.php,
        app: rec.app.as_ref().map(|a| pb::App {
            runtime: match a.runtime {
                AppRuntime::Node => pb::AppRuntime::Node,
                AppRuntime::Python => pb::AppRuntime::Python,
            }
            .into(),
            root: a.root.clone(),
            entry: a.entry.clone(),
        }),
        // Everything about the certificate except its private key.
        certificate: rec.tls.as_ref().map(|t| pb::Certificate {
            source: match t.source {
                CertSource::Uploaded => pb::CertificateSource::Uploaded,
                CertSource::Acme => pb::CertificateSource::Acme,
            }
            .into(),
            issuer: t.issuer.clone(),
            not_before: Some(timestamp(t.not_before_unix)),
            not_after: Some(timestamp(t.not_after_unix)),
            names: t.names.clone(),
            uncovered_names: tls::uncovered_names(rec),
            installed_at: Some(timestamp(t.installed_at_unix)),
        }),
        redirect_https: rec.redirect_https,
        hsts: rec.hsts,
        auto_https_opt_out: !rec.auto_https.is_on(),
        php_settings: essentials::php_settings_to(&rec.php_settings),
        // Needs the tenant's caps: filled in by Engine::vhosts_out.
        php_settings_effective: None,
        dns_opt_out: !rec.dns.is_on(),
        // Filled in where the zone store is at hand (see `with_dns_zone`).
        dns_zone: String::new(),
        redirect_count: webtools::count(rec.web.redirects.len()),
        error_page_count: webtools::count(rec.web.error_pages.len()),
        protected_folder_count: webtools::count(rec.web.folders.len()),
        ip_block_count: webtools::count(rec.web.ip_block.len()),
        wordpress_uploads_no_scripts: rec.web.wp_uploads_no_scripts,
        script_free_folder_count: webtools::count(rec.web.script_free.len()),
        blocked_path_count: webtools::count(rec.web.blocked.len()),
        app_folder_count: webtools::count(rec.web.app_folders.len()),
    }
}

fn auto_https_to(s: &auto_https::Status) -> pb::AutoHttpsStatus {
    pb::AutoHttpsStatus {
        domain: s.domain.clone(),
        state: match s.state {
            auto_https::State::Disabled => pb::AutoHttpsState::Disabled,
            auto_https::State::Pending => pb::AutoHttpsState::Pending,
            auto_https::State::Covered => pb::AutoHttpsState::Covered,
            auto_https::State::Partial => pb::AutoHttpsState::Partial,
            auto_https::State::Failed => pb::AutoHttpsState::Failed,
            auto_https::State::Uploaded => pb::AutoHttpsState::Uploaded,
            auto_https::State::Suspended => pb::AutoHttpsState::Suspended,
        }
        .into(),
        covered_names: s.covered.clone(),
        skipped: s
            .skipped
            .iter()
            .map(|k| pb::AutoHttpsSkippedName {
                name: k.name.clone(),
                reason: k.reason.clone(),
                next_attempt: Some(timestamp(k.next_attempt_unix)),
                failures: k.failures,
            })
            .collect(),
        last_attempt: s.last_attempt_unix.map(timestamp),
        next_attempt: s.next_attempt_unix.map(timestamp),
        last_error: s.last_error.clone().unwrap_or_default(),
        pending_names: s.pending.clone(),
    }
}

fn engine_to(engine: DbEngine) -> i32 {
    match engine {
        DbEngine::Mariadb => pb::DatabaseEngine::Mariadb.into(),
    }
}

/// `UNSPECIFIED` is the default engine, MariaDB.
fn engine_from(raw: i32) -> Result<DbEngine, Error> {
    match pb::DatabaseEngine::try_from(raw) {
        Ok(pb::DatabaseEngine::Unspecified | pb::DatabaseEngine::Mariadb) => Ok(DbEngine::Mariadb),
        Err(_) => Err(Error::invalid("engine", "unknown database engine")),
    }
}

fn database_to(rec: &DatabaseRecord, size_bytes: u64) -> pb::Database {
    pb::Database {
        name: rec.name.clone(),
        tenant: rec.tenant.clone(),
        size_bytes,
        created_at: Some(timestamp(rec.created_at_unix)),
        engine: engine_to(rec.engine),
    }
}

/// A database user as the API shows it: there is no secret to leave out,
/// because none is recorded.
fn db_user_to(rec: &DbUserRecord) -> pb::DatabaseUser {
    pb::DatabaseUser {
        name: rec.name.clone(),
        tenant: rec.tenant.clone(),
        databases: rec.grants.clone(),
        max_connections: rec.max_user_connections,
        created_at: Some(timestamp(rec.created_at_unix)),
        engine: engine_to(rec.engine),
    }
}

#[tonic::async_trait]
impl OxPanelEngine for Engine {
    async fn create_tenant(
        &self,
        req: Request<pb::CreateTenantRequest>,
    ) -> Result<Response<pb::CreateTenantResponse>, Status> {
        let peer = self.authorise(&req, "CreateTenant", Scope::Tenant)?;
        let r = req.into_inner();
        info!(rpc = "CreateTenant", peer, username = %r.username, "request");
        let limits = limits_from(r.limits).map_err(|e| fail("CreateTenant", &peer, e))?;
        let (rec, created) = self
            .tenants
            .create(&r.username, limits, &r.owner)
            .await
            .map_err(|e| fail("CreateTenant", &peer, e))?;
        Ok(Response::new(pb::CreateTenantResponse {
            tenant: Some(tenant_to(&rec)),
            created,
        }))
    }

    async fn get_tenant(
        &self,
        req: Request<pb::GetTenantRequest>,
    ) -> Result<Response<pb::Tenant>, Status> {
        let peer = self.authorise(&req, "GetTenant", Scope::Read)?;
        let r = req.into_inner();
        let rec = self
            .tenants
            .get(&r.username)
            .await
            .map_err(|e| fail("GetTenant", &peer, e))?;
        Ok(Response::new(tenant_to(&rec)))
    }

    async fn list_tenants(
        &self,
        req: Request<pb::ListTenantsRequest>,
    ) -> Result<Response<pb::ListTenantsResponse>, Status> {
        let peer = self.authorise(&req, "ListTenants", Scope::Read)?;
        let owner = req.into_inner().owner;
        let recs = self
            .tenants
            .list(Some(&owner))
            .await
            .map_err(|e| fail("ListTenants", &peer, e))?;
        Ok(Response::new(pb::ListTenantsResponse {
            tenants: recs.iter().map(tenant_to).collect(),
        }))
    }

    async fn delete_tenant(
        &self,
        req: Request<pb::DeleteTenantRequest>,
    ) -> Result<Response<pb::DeleteTenantResponse>, Status> {
        let peer = self.authorise(&req, "DeleteTenant", Scope::Delete)?;
        let r = req.into_inner();
        info!(rpc = "DeleteTenant", peer, username = %r.username, remove_home = r.remove_home, cascade = r.cascade, final_backup_days = r.final_backup_retain_days, "request");
        if r.cascade {
            let started = self
                .lifecycle
                .delete_cascade(&r.username, &r.confirm_username, r.final_backup_retain_days)
                .await
                .map_err(|e| fail("DeleteTenant", &peer, e))?;
            return Ok(Response::new(pb::DeleteTenantResponse {
                deleted: false,
                started: started.as_ref().is_some_and(|(_, s)| *s),
                job: started.map(|(job, _)| job_to(&job)),
            }));
        }
        if !r.confirm_username.is_empty() || r.final_backup_retain_days != 0 {
            return Err(fail(
                "DeleteTenant",
                &peer,
                Error::invalid(
                    "cascade",
                    "confirm_username and final_backup_retain_days only apply with cascade",
                ),
            ));
        }
        let deleted = self
            .tenants
            .delete(&r.username, r.remove_home)
            .await
            .map_err(|e| fail("DeleteTenant", &peer, e))?;
        Ok(Response::new(pb::DeleteTenantResponse {
            deleted,
            job: None,
            started: false,
        }))
    }

    async fn configure_virtual_host(
        &self,
        req: Request<pb::ConfigureVirtualHostRequest>,
    ) -> Result<Response<pb::ConfigureVirtualHostResponse>, Status> {
        let peer = self.authorise(&req, "ConfigureVirtualHost", Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = "ConfigureVirtualHost", peer, domain = %r.domain, tenant = %r.tenant, "request");
        let app = match r.app {
            None => None,
            Some(a) => Some(AppRequest {
                runtime: match pb::AppRuntime::try_from(a.runtime) {
                    Ok(pb::AppRuntime::Node) => AppRuntime::Node,
                    Ok(pb::AppRuntime::Python) => AppRuntime::Python,
                    _ => {
                        return Err(fail(
                            "ConfigureVirtualHost",
                            &peer,
                            Error::invalid("app.runtime", "must be NODE or PYTHON"),
                        ))
                    }
                },
                root: a.root,
                entry: a.entry,
            }),
        };
        let (rec, created) = self
            .vhosts
            .configure(VHostRequest {
                domain: r.domain,
                tenant: r.tenant,
                document_root: r.document_root,
                aliases: r.aliases,
                php: r.php,
                app,
                redirect_https: r.redirect_https,
                hsts: r.hsts,
                auto_https: crate::records::AutoHttpsChoice::from_opt_out(r.auto_https_opt_out),
                dns: crate::records::DnsChoice::from_opt_out(r.dns_opt_out),
            })
            .await
            .map_err(|e| fail("ConfigureVirtualHost", &peer, e))?;
        // New site or new names: Automatic HTTPS looks at it once Nginx serves it.
        if rec.auto_https.is_on() {
            self.tls.auto_https_soon(rec.domain.clone());
        }
        Ok(Response::new(pb::ConfigureVirtualHostResponse {
            vhost: self.vhosts_out(std::slice::from_ref(&rec)).pop(),
            created,
        }))
    }

    async fn remove_virtual_host(
        &self,
        req: Request<pb::RemoveVirtualHostRequest>,
    ) -> Result<Response<pb::RemoveVirtualHostResponse>, Status> {
        let peer = self.authorise(&req, "RemoveVirtualHost", Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = "RemoveVirtualHost", peer, domain = %r.domain, "request");
        let removed = self
            .vhosts
            .remove(&r.domain)
            .await
            .map_err(|e| fail("RemoveVirtualHost", &peer, e))?;
        Ok(Response::new(pb::RemoveVirtualHostResponse { removed }))
    }

    async fn list_virtual_hosts(
        &self,
        req: Request<pb::ListVirtualHostsRequest>,
    ) -> Result<Response<pb::ListVirtualHostsResponse>, Status> {
        let peer = self.authorise(&req, "ListVirtualHosts", Scope::Read)?;
        let r = req.into_inner();
        let recs = self
            .vhosts
            .list(Some(&r.tenant))
            .await
            .map_err(|e| fail("ListVirtualHosts", &peer, e))?;
        Ok(Response::new(pb::ListVirtualHostsResponse {
            vhosts: self.vhosts_out(&recs),
        }))
    }

    async fn restart_app(
        &self,
        req: Request<pb::RestartAppRequest>,
    ) -> Result<Response<pb::RestartAppResponse>, Status> {
        const RPC: &str = "RestartApp";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, "request");
        self.vhosts
            .restart_app(&r.domain)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::RestartAppResponse {}))
    }

    async fn install_app_dependencies(
        &self,
        req: Request<pb::InstallAppDependenciesRequest>,
    ) -> Result<Response<pb::InstallAppDependenciesResponse>, Status> {
        const RPC: &str = "InstallAppDependencies";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, "request");
        let (succeeded, output) = self
            .vhosts
            .install_app_dependencies(&r.domain)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::InstallAppDependenciesResponse {
            succeeded,
            output,
        }))
    }

    async fn read_virtual_host_log(
        &self,
        req: Request<pb::ReadVirtualHostLogRequest>,
    ) -> Result<Response<pb::ReadVirtualHostLogResponse>, Status> {
        const RPC: &str = "ReadVirtualHostLog";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let kind = match pb::LogKind::try_from(r.kind) {
            Ok(pb::LogKind::Error) => LogKind::Error,
            Ok(pb::LogKind::App) => LogKind::App,
            Ok(pb::LogKind::Access | pb::LogKind::Unspecified) => LogKind::Access,
            Err(_) => return Err(fail(RPC, &peer, Error::invalid("kind", "unknown log kind"))),
        };
        let (text, truncated) = self
            .vhosts
            .read_log(&r.domain, kind, u64::from(r.max_bytes))
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ReadVirtualHostLogResponse {
            text,
            truncated,
        }))
    }

    async fn update_tenant_limits(
        &self,
        req: Request<pb::UpdateTenantLimitsRequest>,
    ) -> Result<Response<pb::UpdateTenantResponse>, Status> {
        const RPC: &str = "UpdateTenantLimits";
        let peer = self.authorise(&req, RPC, Scope::Tenant)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, username = %r.username, "request");
        let limits = limits_from(r.limits).map_err(|e| fail(RPC, &peer, e))?;
        let (rec, changed) = self
            .tenants
            .update_limits(&r.username, limits)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(updated(&rec, changed))
    }

    async fn update_tenant_owner(
        &self,
        req: Request<pb::UpdateTenantOwnerRequest>,
    ) -> Result<Response<pb::UpdateTenantResponse>, Status> {
        const RPC: &str = "UpdateTenantOwner";
        let peer = self.authorise(&req, RPC, Scope::Tenant)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, username = %r.username, owner = %r.owner, "request");
        let (rec, changed) = self
            .tenants
            .update_owner(&r.username, &r.owner)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(updated(&rec, changed))
    }

    async fn suspend_tenant(
        &self,
        req: Request<pb::SuspendTenantRequest>,
    ) -> Result<Response<pb::UpdateTenantResponse>, Status> {
        const RPC: &str = "SuspendTenant";
        let peer = self.authorise(&req, RPC, Scope::Tenant)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, username = %r.username, "request");
        let (rec, changed) = self
            .tenants
            .set_suspended(&r.username, true)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(updated(&rec, changed))
    }

    async fn resume_tenant(
        &self,
        req: Request<pb::ResumeTenantRequest>,
    ) -> Result<Response<pb::UpdateTenantResponse>, Status> {
        const RPC: &str = "ResumeTenant";
        let peer = self.authorise(&req, RPC, Scope::Tenant)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, username = %r.username, "request");
        let (rec, changed) = self
            .tenants
            .set_suspended(&r.username, false)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        // Catch up on what was skipped while the tenant was suspended.
        if changed {
            if let Ok(sites) = self.vhosts.list(Some(&rec.username)).await {
                for v in sites {
                    self.tls.auto_https_soon(v.domain);
                }
            }
        }
        Ok(updated(&rec, changed))
    }

    async fn get_tenant_usage(
        &self,
        req: Request<pb::GetTenantUsageRequest>,
    ) -> Result<Response<pb::TenantUsage>, Status> {
        const RPC: &str = "GetTenantUsage";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let u = self
            .tenants
            .usage(&r.username)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::TenantUsage {
            username: r.username,
            memory_current_bytes: u.memory_current_bytes,
            cpu_usage_nsec: u.cpu_usage_nsec,
            tasks_current: u.tasks_current,
            disk_usage_bytes: u.disk_usage_bytes,
            measured_at: Some(timestamp(u.measured_at_unix)),
        }))
    }

    async fn get_host_info(
        &self,
        req: Request<pb::GetHostInfoRequest>,
    ) -> Result<Response<pb::HostInfo>, Status> {
        const RPC: &str = "GetHostInfo";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let i = self.host.info().await.map_err(|e| fail(RPC, &peer, e))?;
        let mut info = pb::HostInfo {
            daemon_version: env!("CARGO_PKG_VERSION").to_owned(),
            selinux_enabled: i.selinux,
            dry_run: i.dry_run,
            tenant_count: i.tenant_count,
            vhost_count: i.vhost_count,
            uid_min: i.uid_min,
            uid_max: i.uid_max,
            load_1m: i.stats.load.0,
            load_5m: i.stats.load.1,
            load_15m: i.stats.load.2,
            memory_total_bytes: i.stats.memory_total_bytes,
            memory_free_bytes: i.stats.memory_free_bytes,
            home_disk_total_bytes: i.stats.disk_total_bytes,
            home_disk_free_bytes: i.stats.disk_free_bytes,
            uptime_seconds: i.stats.uptime_secs,
            php_available: i.runtimes.php,
            node_available: i.runtimes.node,
            python_available: i.runtimes.python,
            node_version: i.node_version,
            tls_available: i.tls.available,
            acme_available: i.tls.acme,
            acme_directory_url: i.tls.acme_directory_url,
            auto_https_enabled: self.tls.auto_https_enabled(),
            sftp_available: i.facilities.sftp,
            disk_quota_available: i.facilities.disk_quota,
            disk_quota_detail: i.facilities.disk_quota_detail,
            sftp_passwords_allowed: i.facilities.sftp_passwords,
            database_engines: i
                .databases
                .into_iter()
                .map(|f| pb::DatabaseEngineInfo {
                    engine: engine_to(f.engine),
                    available: f.available,
                    version: f.version,
                    database_count: f.database_count,
                    database_user_count: f.user_count,
                })
                .collect(),
            backup_disk_total_bytes: i.backup_disk_total_bytes,
            backup_disk_free_bytes: i.backup_disk_free_bytes,
            backup_keep: i.backup_keep,
            database_trash_days: i.db_trash_days,
            dns: Some(self.dns_host_info(i.dns)),
            host_certificates: i
                .host_certificates
                .iter()
                .map(host_certificate_to)
                .collect(),
            public_ipv4: i.public_ipv4,
            public_ipv6: i.public_ipv6,
            login_banning: Some(pb::LoginBanning {
                active: i.login_banning.active,
                jails: i.login_banning.jails,
                detail: i.login_banning.detail,
            }),
            web_tool_limits: Some(webtools::limits()),
            db_browser: Some(db_browser::info_to(i.db_browser)),
            apps_available: i.apps_unavailable.is_none(),
            apps_detail: i
                .apps_unavailable
                .unwrap_or_else(|| "applications can be installed".to_owned()),
            ..pb::HostInfo::default()
        };
        self.essentials_info(&mut info, i.php_cli);
        Ok(Response::new(info))
    }

    async fn reconcile(
        &self,
        req: Request<pb::ReconcileRequest>,
    ) -> Result<Response<pb::ReconcileResponse>, Status> {
        const RPC: &str = "Reconcile";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let drifts = self
            .host
            .reconcile()
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        info!(rpc = RPC, peer, findings = drifts.len(), "reconciled");
        Ok(Response::new(pb::ReconcileResponse {
            drifts: drifts.iter().map(drift_to).collect(),
        }))
    }

    async fn install_certificate(
        &self,
        req: Request<pb::InstallCertificateRequest>,
    ) -> Result<Response<pb::InstallCertificateResponse>, Status> {
        const RPC: &str = "InstallCertificate";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        // Only the domain: the request carries a private key.
        info!(rpc = RPC, peer, domain = %r.domain, "request");
        let (rec, changed) = self
            .tls
            .install(CertificateUpload {
                domain: r.domain,
                chain_pem: r.certificate_chain_pem,
                key_pem: r.private_key_pem,
            })
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::InstallCertificateResponse {
            vhost: Some(vhost_to(&rec)),
            changed,
        }))
    }

    async fn remove_certificate(
        &self,
        req: Request<pb::RemoveCertificateRequest>,
    ) -> Result<Response<pb::RemoveCertificateResponse>, Status> {
        const RPC: &str = "RemoveCertificate";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, "request");
        let (rec, removed) = self
            .tls
            .remove(&r.domain)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::RemoveCertificateResponse {
            vhost: Some(vhost_to(&rec)),
            removed,
        }))
    }

    async fn request_certificate(
        &self,
        req: Request<pb::RequestCertificateRequest>,
    ) -> Result<Response<pb::RequestCertificateResponse>, Status> {
        const RPC: &str = "RequestCertificate";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, "request");
        // On its own task: a caller that gives up (deadline, disconnect) must
        // not cut the request off between issuing and installing.
        let tls = self.tls.clone();
        let outcome = detached(async move { tls.request(&r.domain).await })
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::RequestCertificateResponse {
            succeeded: outcome.succeeded,
            output: outcome.output,
            vhost: Some(vhost_to(&outcome.vhost)),
        }))
    }

    async fn renew_certificates(
        &self,
        req: Request<pb::RenewCertificatesRequest>,
    ) -> Result<Response<pb::RenewCertificatesResponse>, Status> {
        const RPC: &str = "RenewCertificates";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        info!(rpc = RPC, peer, "request");
        let tls = self.tls.clone();
        let renewals = detached(async move { tls.renew_due().await })
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::RenewCertificatesResponse {
            renewals: renewals
                .into_iter()
                .map(|r| pb::CertificateRenewal {
                    domain: r.domain,
                    succeeded: r.succeeded,
                    output: r.output,
                })
                .collect(),
        }))
    }

    async fn run_auto_https(
        &self,
        req: Request<pb::RunAutoHttpsRequest>,
    ) -> Result<Response<pb::RunAutoHttpsResponse>, Status> {
        const RPC: &str = "RunAutoHttps";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, "request");
        let tls = self.tls.clone();
        let everything = r.domain.is_empty();
        let sites = detached(async move { tls.auto_https_run(&r.domain).await })
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        if everything {
            // Host certificates too (the panel's own name, …), now, back-off
            // or not (the operator asked); their result is in
            // HostInfo.host_certificates.
            let ctx = self.tls.ctx.clone();
            detached(async move { crate::host_certs::sweep_now(&ctx).await })
                .await
                .map_err(|e| fail(RPC, &peer, e))?;
        }
        Ok(Response::new(pb::RunAutoHttpsResponse {
            sites: sites.iter().map(auto_https_to).collect(),
        }))
    }

    async fn get_auto_https_status(
        &self,
        req: Request<pb::GetAutoHttpsStatusRequest>,
    ) -> Result<Response<pb::GetAutoHttpsStatusResponse>, Status> {
        const RPC: &str = "GetAutoHttpsStatus";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let sites = self
            .tls
            .auto_https_status(&r.domain)
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::GetAutoHttpsStatusResponse {
            sites: sites.iter().map(auto_https_to).collect(),
        }))
    }

    async fn add_sftp_key(
        &self,
        req: Request<pb::AddSftpKeyRequest>,
    ) -> Result<Response<pb::AddSftpKeyResponse>, Status> {
        const RPC: &str = "AddSftpKey";
        // Customers manage their own SFTP access (owner decision): vhost scope.
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        // The key itself is public, but there is no reason to log it.
        info!(rpc = RPC, peer, username = %r.username, "request");
        let (_, key, changed) = self
            .sftp
            .add_key(&r.username, &r.public_key, &r.label)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::AddSftpKeyResponse {
            key: Some(sftp_key_to(&key)),
            changed,
        }))
    }

    async fn remove_sftp_key(
        &self,
        req: Request<pb::RemoveSftpKeyRequest>,
    ) -> Result<Response<pb::RemoveSftpKeyResponse>, Status> {
        const RPC: &str = "RemoveSftpKey";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, username = %r.username, fingerprint = %r.fingerprint, end_sessions = r.end_sessions, "request");
        let rec = self
            .sftp
            .remove_key(&r.username, &r.fingerprint, r.end_sessions)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::RemoveSftpKeyResponse {
            remaining: u32::try_from(rec.sftp_keys.len()).unwrap_or(u32::MAX),
        }))
    }

    async fn list_sftp_keys(
        &self,
        req: Request<pb::ListSftpKeysRequest>,
    ) -> Result<Response<pb::ListSftpKeysResponse>, Status> {
        const RPC: &str = "ListSftpKeys";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let keys = self
            .sftp
            .list_keys(&r.username)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListSftpKeysResponse {
            keys: keys.iter().map(sftp_key_to).collect(),
        }))
    }

    async fn set_sftp_password(
        &self,
        req: Request<pb::SetSftpPasswordRequest>,
    ) -> Result<Response<pb::SetSftpPasswordResponse>, Status> {
        const RPC: &str = "SetSftpPassword";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        // The password is never logged; only who asked for which tenant.
        info!(rpc = RPC, peer, username = %r.username, "request");
        let rec = self
            .sftp
            .set_password(&r.username, &r.password)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::SetSftpPasswordResponse {
            tenant: Some(tenant_to(&rec)),
        }))
    }

    async fn clear_sftp_password(
        &self,
        req: Request<pb::ClearSftpPasswordRequest>,
    ) -> Result<Response<pb::ClearSftpPasswordResponse>, Status> {
        const RPC: &str = "ClearSftpPassword";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, username = %r.username, end_sessions = r.end_sessions, "request");
        let (rec, cleared) = self
            .sftp
            .clear_password(&r.username, r.end_sessions)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ClearSftpPasswordResponse {
            cleared,
            tenant: Some(tenant_to(&rec)),
        }))
    }

    async fn create_database(
        &self,
        req: Request<pb::CreateDatabaseRequest>,
    ) -> Result<Response<pb::CreateDatabaseResponse>, Status> {
        const RPC: &str = "CreateDatabase";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, database = %r.name, "request");
        let (rec, created) = self
            .databases
            .create_database(
                &r.tenant,
                &r.name,
                engine_from(r.engine).map_err(|e| fail(RPC, &peer, e))?,
            )
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::CreateDatabaseResponse {
            database: Some(database_to(&rec, 0)),
            created,
        }))
    }

    async fn list_databases(
        &self,
        req: Request<pb::ListDatabasesRequest>,
    ) -> Result<Response<pb::ListDatabasesResponse>, Status> {
        const RPC: &str = "ListDatabases";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let recs = self
            .databases
            .list_databases(&r.tenant)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListDatabasesResponse {
            databases: recs
                .iter()
                .map(|(rec, size)| database_to(rec, *size))
                .collect(),
        }))
    }

    async fn delete_database(
        &self,
        req: Request<pb::DeleteDatabaseRequest>,
    ) -> Result<Response<pb::DeleteDatabaseResponse>, Status> {
        const RPC: &str = "DeleteDatabase";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, database = %r.name, "request");
        let outcome = self
            .databases
            .delete_database(&r.name)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(match outcome {
            Deleted::NotFound => pb::DeleteDatabaseResponse::default(),
            Deleted::Vanished => pb::DeleteDatabaseResponse {
                deleted: true,
                ..pb::DeleteDatabaseResponse::default()
            },
            Deleted::Trashed(t) => pb::DeleteDatabaseResponse {
                deleted: true,
                trash_id: t.id.clone(),
                purge_at: Some(timestamp(t.purge_at_unix)),
            },
        }))
    }

    async fn create_database_user(
        &self,
        req: Request<pb::CreateDatabaseUserRequest>,
    ) -> Result<Response<pb::CreateDatabaseUserResponse>, Status> {
        const RPC: &str = "CreateDatabaseUser";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, user = %r.name, "request");
        let (rec, created) = self
            .databases
            .create_user(
                &r.tenant,
                &r.name,
                &r.password,
                engine_from(r.engine).map_err(|e| fail(RPC, &peer, e))?,
            )
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::CreateDatabaseUserResponse {
            user: Some(db_user_to(&rec)),
            created,
        }))
    }

    async fn list_database_users(
        &self,
        req: Request<pb::ListDatabaseUsersRequest>,
    ) -> Result<Response<pb::ListDatabaseUsersResponse>, Status> {
        const RPC: &str = "ListDatabaseUsers";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let recs = self
            .databases
            .list_users(&r.tenant)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListDatabaseUsersResponse {
            users: recs.iter().map(db_user_to).collect(),
        }))
    }

    async fn set_database_user_password(
        &self,
        req: Request<pb::SetDatabaseUserPasswordRequest>,
    ) -> Result<Response<pb::SetDatabaseUserPasswordResponse>, Status> {
        const RPC: &str = "SetDatabaseUserPassword";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, user = %r.name, "request");
        self.databases
            .set_password(&r.name, &r.password)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::SetDatabaseUserPasswordResponse {}))
    }

    async fn delete_database_user(
        &self,
        req: Request<pb::DeleteDatabaseUserRequest>,
    ) -> Result<Response<pb::DeleteDatabaseUserResponse>, Status> {
        const RPC: &str = "DeleteDatabaseUser";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, user = %r.name, "request");
        let deleted = self
            .databases
            .delete_user(&r.name)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::DeleteDatabaseUserResponse { deleted }))
    }

    async fn grant_database_access(
        &self,
        req: Request<pb::GrantDatabaseAccessRequest>,
    ) -> Result<Response<pb::GrantDatabaseAccessResponse>, Status> {
        const RPC: &str = "GrantDatabaseAccess";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, user = %r.user, database = %r.database, "request");
        let (rec, changed) = self
            .databases
            .grant(&r.user, &r.database)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::GrantDatabaseAccessResponse {
            user: Some(db_user_to(&rec)),
            changed,
        }))
    }

    async fn revoke_database_access(
        &self,
        req: Request<pb::RevokeDatabaseAccessRequest>,
    ) -> Result<Response<pb::RevokeDatabaseAccessResponse>, Status> {
        const RPC: &str = "RevokeDatabaseAccess";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, user = %r.user, database = %r.database, "request");
        let (rec, changed) = self
            .databases
            .revoke(&r.user, &r.database)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::RevokeDatabaseAccessResponse {
            user: Some(db_user_to(&rec)),
            changed,
        }))
    }

    async fn create_backup(
        &self,
        req: Request<pb::CreateBackupRequest>,
    ) -> Result<Response<pb::StartJobResponse>, Status> {
        const RPC: &str = "CreateBackup";
        let peer = self.authorise(&req, RPC, Scope::Tenant)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, "request");
        let (job, started) = self
            .backups
            .create(&r.tenant, r.retain_months, r.retain_days)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::StartJobResponse {
            job: Some(job_to(&job)),
            started,
        }))
    }

    async fn list_backups(
        &self,
        req: Request<pb::ListBackupsRequest>,
    ) -> Result<Response<pb::ListBackupsResponse>, Status> {
        const RPC: &str = "ListBackups";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let recs = self
            .backups
            .list(&r.tenant)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListBackupsResponse {
            backups: recs.iter().map(backup_to).collect(),
        }))
    }

    async fn delete_backup(
        &self,
        req: Request<pb::DeleteBackupRequest>,
    ) -> Result<Response<pb::DeleteBackupResponse>, Status> {
        const RPC: &str = "DeleteBackup";
        let peer = self.authorise(&req, RPC, Scope::Delete)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, backup = %r.backup_id, "request");
        let deleted = if r.tenant_deleted {
            self.backups.delete_retained(&r.tenant, &r.backup_id).await
        } else {
            self.backups.delete(&r.tenant, &r.backup_id).await
        }
        .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::DeleteBackupResponse { deleted }))
    }

    async fn restore_backup(
        &self,
        req: Request<pb::RestoreBackupRequest>,
    ) -> Result<Response<pb::StartJobResponse>, Status> {
        const RPC: &str = "RestoreBackup";
        let peer = self.authorise(&req, RPC, Scope::Tenant)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, backup = %r.backup_id, on_existing = r.on_existing, "request");
        let mode = on_existing(r.on_existing).map_err(|e| fail(RPC, &peer, e))?;
        let (job, started) = self
            .backups
            .restore(&r.tenant, &r.backup_id, mode)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::StartJobResponse {
            job: Some(job_to(&job)),
            started,
        }))
    }

    async fn get_job(&self, req: Request<pb::GetJobRequest>) -> Result<Response<pb::Job>, Status> {
        const RPC: &str = "GetJob";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let job = self
            .backups
            .job(&r.job_id)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(job_to(&job)))
    }

    async fn retain_backup(
        &self,
        req: Request<pb::RetainBackupRequest>,
    ) -> Result<Response<pb::Backup>, Status> {
        const RPC: &str = "RetainBackup";
        let peer = self.authorise(&req, RPC, Scope::Tenant)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, backup = %r.backup_id, months = r.retain_months, "request");
        let rec = self
            .backups
            .retain(&r.tenant, &r.backup_id, r.retain_months, r.retain_days)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(backup_to(&rec)))
    }

    async fn list_retained_backups(
        &self,
        req: Request<pb::ListRetainedBackupsRequest>,
    ) -> Result<Response<pb::ListBackupsResponse>, Status> {
        const RPC: &str = "ListRetainedBackups";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let recs = self
            .backups
            .list_retained()
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListBackupsResponse {
            backups: recs.iter().map(backup_to).collect(),
        }))
    }

    async fn restore_retained_backup(
        &self,
        req: Request<pb::RestoreRetainedBackupRequest>,
    ) -> Result<Response<pb::StartJobResponse>, Status> {
        const RPC: &str = "RestoreRetainedBackup";
        // Data of one (deleted) account into another: the strongest scope.
        let peer = self.authorise(&req, RPC, Scope::Delete)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, backup = %r.backup_id, from = %r.source_tenant, to = %r.target_tenant, on_existing = r.on_existing, "request");
        let mode = on_existing(r.on_existing).map_err(|e| fail(RPC, &peer, e))?;
        let (job, started) = self
            .backups
            .restore_retained(&r.backup_id, &r.source_tenant, &r.target_tenant, mode)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::StartJobResponse {
            job: Some(job_to(&job)),
            started,
        }))
    }

    async fn list_database_trash(
        &self,
        req: Request<pb::ListDatabaseTrashRequest>,
    ) -> Result<Response<pb::ListDatabaseTrashResponse>, Status> {
        const RPC: &str = "ListDatabaseTrash";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let listing = self
            .databases
            .list_trash(&r.tenant)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListDatabaseTrashResponse {
            databases: listing.items.iter().map(trashed_to).collect(),
            total_bytes: listing.total_bytes,
            cap_bytes: listing.cap_bytes.unwrap_or(0),
        }))
    }

    async fn restore_database_trash(
        &self,
        req: Request<pb::RestoreDatabaseTrashRequest>,
    ) -> Result<Response<pb::RestoreDatabaseTrashResponse>, Status> {
        const RPC: &str = "RestoreDatabaseTrash";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, trash = %r.trash_id, new_name = %r.new_name, "request");
        let (rec, issues) = self
            .databases
            .restore_trash(&r.tenant, &r.trash_id, &r.new_name)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::RestoreDatabaseTrashResponse {
            database: Some(database_to(&rec, 0)),
            object_issues: issues.iter().map(issue_to).collect(),
        }))
    }

    async fn purge_database_trash(
        &self,
        req: Request<pb::PurgeDatabaseTrashRequest>,
    ) -> Result<Response<pb::PurgeDatabaseTrashResponse>, Status> {
        const RPC: &str = "PurgeDatabaseTrash";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, trash = %r.trash_id, "request");
        let purged = self
            .databases
            .purge_trash(&r.tenant, &r.trash_id)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::PurgeDatabaseTrashResponse { purged }))
    }

    async fn restore_backup_database(
        &self,
        req: Request<pb::RestoreBackupDatabaseRequest>,
    ) -> Result<Response<pb::StartJobResponse>, Status> {
        const RPC: &str = "RestoreBackupDatabase";
        let peer = self.authorise(&req, RPC, Scope::Tenant)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, backup = %r.backup_id, database = %r.database, new_name = %r.new_name, "request");
        let (job, started) = self
            .backups
            .restore_database(&r.tenant, &r.backup_id, &r.database, &r.new_name)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::StartJobResponse {
            job: Some(job_to(&job)),
            started,
        }))
    }

    async fn restore_retained_backup_database(
        &self,
        req: Request<pb::RestoreRetainedBackupDatabaseRequest>,
    ) -> Result<Response<pb::StartJobResponse>, Status> {
        const RPC: &str = "RestoreRetainedBackupDatabase";
        // Data of one (deleted) account into another: the strongest scope.
        let peer = self.authorise(&req, RPC, Scope::Delete)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, backup = %r.backup_id, from = %r.source_tenant, to = %r.target_tenant, database = %r.database, new_name = %r.new_name, "request");
        let (job, started) = self
            .backups
            .restore_retained_database(
                &r.backup_id,
                &r.source_tenant,
                &r.target_tenant,
                &r.database,
                &r.new_name,
            )
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::StartJobResponse {
            job: Some(job_to(&job)),
            started,
        }))
    }

    // --- File manager ---------------------------------------------------------
    // Listing needs `read`; content and every change need `vhost` (a file's
    // content holds secrets, e.g. a database password in wp-config.php, and a
    // read-only peer such as monitoring has no business reading them).

    async fn list_files(
        &self,
        req: Request<pb::ListFilesRequest>,
    ) -> Result<Response<pb::ListFilesResponse>, Status> {
        const RPC: &str = "ListFiles";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let (entries, total, truncated) = self
            .files
            .list(&r.tenant, &r.path, r.offset, r.limit)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListFilesResponse {
            entries: entries.iter().map(file_entry_to).collect(),
            total,
            truncated,
        }))
    }

    async fn stat_file(
        &self,
        req: Request<pb::StatFileRequest>,
    ) -> Result<Response<pb::FileEntry>, Status> {
        const RPC: &str = "StatFile";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let entry = self
            .files
            .stat(&r.tenant, &r.path)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(file_entry_to(&entry)))
    }

    async fn read_file(
        &self,
        req: Request<pb::ReadFileRequest>,
    ) -> Result<Response<pb::ReadFileResponse>, Status> {
        const RPC: &str = "ReadFile";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        let read = self
            .files
            .read(&r.tenant, &r.path, r.offset, r.length)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ReadFileResponse {
            modified: Some(precise_timestamp(read.modified_unix, read.modified_nanos)),
            data: read.data,
            size_bytes: read.size,
            eof: read.eof,
        }))
    }

    async fn write_file(
        &self,
        req: Request<pb::WriteFileRequest>,
    ) -> Result<Response<pb::FileEntry>, Status> {
        const RPC: &str = "WriteFile";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        // The path is logged, never the content.
        info!(rpc = RPC, peer, tenant = %r.tenant, path = %r.path.escape_debug(), bytes = r.data.len(), "request");
        let entry = self
            .files
            .write(&r.tenant, &r.path, &r.data, r.overwrite)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(file_entry_to(&entry)))
    }

    async fn start_upload(
        &self,
        req: Request<pb::StartUploadRequest>,
    ) -> Result<Response<pb::StartUploadResponse>, Status> {
        const RPC: &str = "StartUpload";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, path = %r.path.escape_debug(), "request");
        let rec = self
            .files
            .start_upload(&r.tenant, &r.path, r.overwrite)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::StartUploadResponse {
            upload_id: rec.id,
            max_chunk_bytes: u32::try_from(crate::files::WRITE_MAX).unwrap_or(u32::MAX),
            max_size_bytes: self.files_upload_max,
        }))
    }

    async fn upload_chunk(
        &self,
        req: Request<pb::UploadChunkRequest>,
    ) -> Result<Response<pb::UploadChunkResponse>, Status> {
        const RPC: &str = "UploadChunk";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        let received_bytes = self
            .files
            .upload_chunk(&r.tenant, &r.upload_id, r.offset, &r.data)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::UploadChunkResponse { received_bytes }))
    }

    async fn finish_upload(
        &self,
        req: Request<pb::FinishUploadRequest>,
    ) -> Result<Response<pb::FileEntry>, Status> {
        const RPC: &str = "FinishUpload";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, upload = %r.upload_id, bytes = r.size_bytes, "request");
        let entry = self
            .files
            .finish_upload(&r.tenant, &r.upload_id, r.size_bytes, &r.sha256)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(file_entry_to(&entry)))
    }

    async fn abort_upload(
        &self,
        req: Request<pb::AbortUploadRequest>,
    ) -> Result<Response<pb::AbortUploadResponse>, Status> {
        const RPC: &str = "AbortUpload";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        let aborted = self
            .files
            .abort_upload(&r.tenant, &r.upload_id)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::AbortUploadResponse { aborted }))
    }

    async fn make_directory(
        &self,
        req: Request<pb::MakeDirectoryRequest>,
    ) -> Result<Response<pb::FileEntry>, Status> {
        const RPC: &str = "MakeDirectory";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, path = %r.path.escape_debug(), "request");
        let entry = self
            .files
            .make_dir(&r.tenant, &r.path, r.parents)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(file_entry_to(&entry)))
    }

    async fn move_file(
        &self,
        req: Request<pb::MoveFileRequest>,
    ) -> Result<Response<pb::FileEntry>, Status> {
        const RPC: &str = "MoveFile";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, from = %r.from.escape_debug(), to = %r.to.escape_debug(), "request");
        let entry = self
            .files
            .rename(&r.tenant, &r.from, &r.to, r.overwrite)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(file_entry_to(&entry)))
    }

    async fn set_file_access(
        &self,
        req: Request<pb::SetFileAccessRequest>,
    ) -> Result<Response<pb::FileEntry>, Status> {
        const RPC: &str = "SetFileAccess";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, path = %r.path.escape_debug(), access = r.access, "request");
        let change = match pb::FileAccess::try_from(r.access) {
            Ok(pb::FileAccess::Private) => ModeChange::Private,
            Ok(pb::FileAccess::WebReadable) => ModeChange::WebReadable,
            Ok(pb::FileAccess::Mode) => ModeChange::Bits(r.mode),
            _ => {
                return Err(fail(
                    RPC,
                    &peer,
                    Error::invalid("access", "choose PRIVATE, WEB_READABLE or MODE"),
                ))
            }
        };
        let entry = self
            .files
            .chmod(&r.tenant, &r.path, change)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(file_entry_to(&entry)))
    }

    async fn search_files(
        &self,
        req: Request<pb::SearchFilesRequest>,
    ) -> Result<Response<pb::SearchFilesResponse>, Status> {
        const RPC: &str = "SearchFiles";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let (matches, scanned, truncated) = self
            .files
            .search(&r.tenant, &r.path, &r.name_contains, r.max_results)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::SearchFilesResponse {
            matches: matches.iter().map(file_entry_to).collect(),
            scanned,
            truncated,
        }))
    }

    async fn get_directory_size(
        &self,
        req: Request<pb::GetDirectorySizeRequest>,
    ) -> Result<Response<pb::DirectorySize>, Status> {
        const RPC: &str = "GetDirectorySize";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        match self
            .files
            .size(&r.tenant, &r.path)
            .await
            .map_err(|e| fail(RPC, &peer, e))?
        {
            FileReply::Size {
                allocated,
                apparent,
                files,
                directories,
                truncated,
            } => Ok(Response::new(pb::DirectorySize {
                allocated_bytes: allocated,
                apparent_bytes: apparent,
                files,
                directories,
                truncated,
            })),
            _ => Err(Status::internal(
                "internal error; see the oxpanel-daemon journal",
            )),
        }
    }

    async fn copy_files(
        &self,
        req: Request<pb::CopyFilesRequest>,
    ) -> Result<Response<pb::FileJob>, Status> {
        const RPC: &str = "CopyFiles";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, sources = r.sources.len(), destination = %r.destination.escape_debug(), "request");
        let job = JobRequest::copy(&r.sources, &r.destination, r.overwrite)
            .map_err(|e| fail(RPC, &peer, e))?;
        self.file_job(RPC, &peer, &r.tenant, job).await
    }

    async fn delete_files(
        &self,
        req: Request<pb::DeleteFilesRequest>,
    ) -> Result<Response<pb::FileJob>, Status> {
        const RPC: &str = "DeleteFiles";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, paths = r.paths.len(), "request");
        let job = JobRequest::delete(&r.paths).map_err(|e| fail(RPC, &peer, e))?;
        self.file_job(RPC, &peer, &r.tenant, job).await
    }

    async fn compress_files(
        &self,
        req: Request<pb::CompressFilesRequest>,
    ) -> Result<Response<pb::FileJob>, Status> {
        const RPC: &str = "CompressFiles";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, names = r.names.len(), archive = %r.archive.escape_debug(), "request");
        let format = match pb::ArchiveFormat::try_from(r.format) {
            Ok(pb::ArchiveFormat::Zip) => ArchiveFormat::Zip,
            Ok(pb::ArchiveFormat::TarGz) => ArchiveFormat::TarGz,
            _ => {
                return Err(fail(
                    RPC,
                    &peer,
                    Error::invalid("format", "choose ZIP or TAR_GZ"),
                ))
            }
        };
        let job = JobRequest::compress(&r.directory, &r.names, &r.archive, format, r.overwrite)
            .map_err(|e| fail(RPC, &peer, e))?;
        self.file_job(RPC, &peer, &r.tenant, job).await
    }

    async fn extract_archive(
        &self,
        req: Request<pb::ExtractArchiveRequest>,
    ) -> Result<Response<pb::FileJob>, Status> {
        const RPC: &str = "ExtractArchive";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, archive = %r.archive.escape_debug(), destination = %r.destination.escape_debug(), "request");
        let job = JobRequest::extract(&r.archive, &r.destination, r.overwrite)
            .map_err(|e| fail(RPC, &peer, e))?;
        self.file_job(RPC, &peer, &r.tenant, job).await
    }

    async fn get_file_job(
        &self,
        req: Request<pb::GetFileJobRequest>,
    ) -> Result<Response<pb::FileJob>, Status> {
        const RPC: &str = "GetFileJob";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let job = self
            .files
            .job(&r.tenant, &r.job_id)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(file_job_to(&job)))
    }

    async fn list_file_jobs(
        &self,
        req: Request<pb::ListFileJobsRequest>,
    ) -> Result<Response<pb::ListFileJobsResponse>, Status> {
        const RPC: &str = "ListFileJobs";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let jobs = self
            .files
            .jobs(&r.tenant)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListFileJobsResponse {
            jobs: jobs.iter().map(file_job_to).collect(),
        }))
    }

    // --- Scheduled tasks, PHP settings, scheduled backups (server/essentials.rs)

    async fn put_scheduled_task(
        &self,
        req: Request<pb::PutScheduledTaskRequest>,
    ) -> Result<Response<pb::PutScheduledTaskResponse>, Status> {
        self.put_scheduled_task_rpc(req).await
    }

    async fn delete_scheduled_task(
        &self,
        req: Request<pb::DeleteScheduledTaskRequest>,
    ) -> Result<Response<pb::DeleteScheduledTaskResponse>, Status> {
        self.delete_scheduled_task_rpc(req).await
    }

    async fn list_scheduled_tasks(
        &self,
        req: Request<pb::ListScheduledTasksRequest>,
    ) -> Result<Response<pb::ListScheduledTasksResponse>, Status> {
        self.list_scheduled_tasks_rpc(req).await
    }

    async fn run_scheduled_task(
        &self,
        req: Request<pb::RunScheduledTaskRequest>,
    ) -> Result<Response<pb::RunScheduledTaskResponse>, Status> {
        self.run_scheduled_task_rpc(req).await
    }

    async fn read_scheduled_task_log(
        &self,
        req: Request<pb::ReadScheduledTaskLogRequest>,
    ) -> Result<Response<pb::ReadScheduledTaskLogResponse>, Status> {
        self.read_scheduled_task_log_rpc(req).await
    }

    async fn set_php_settings(
        &self,
        req: Request<pb::SetPhpSettingsRequest>,
    ) -> Result<Response<pb::SetPhpSettingsResponse>, Status> {
        self.set_php_settings_rpc(req).await
    }

    async fn set_tenant_php_limits(
        &self,
        req: Request<pb::SetTenantPhpLimitsRequest>,
    ) -> Result<Response<pb::UpdateTenantResponse>, Status> {
        self.set_tenant_php_limits_rpc(req).await
    }

    async fn set_backup_schedule(
        &self,
        req: Request<pb::SetBackupScheduleRequest>,
    ) -> Result<Response<pb::BackupSchedule>, Status> {
        self.set_backup_schedule_rpc(req).await
    }

    async fn get_backup_schedule(
        &self,
        req: Request<pb::GetBackupScheduleRequest>,
    ) -> Result<Response<pb::BackupSchedule>, Status> {
        self.get_backup_schedule_rpc(req).await
    }

    // --- DNS hosting ----------------------------------------------------------

    async fn create_dns_zone(
        &self,
        req: Request<pb::CreateDnsZoneRequest>,
    ) -> Result<Response<pb::CreateDnsZoneResponse>, Status> {
        const RPC: &str = "CreateDnsZone";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, zone = %r.zone, "request");
        let (z, created) = self
            .dns
            .create_zone(&r.tenant, &r.zone)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::CreateDnsZoneResponse {
            zone: Some(dns_zone_to(&z)),
            created,
        }))
    }

    async fn list_dns_zones(
        &self,
        req: Request<pb::ListDnsZonesRequest>,
    ) -> Result<Response<pb::ListDnsZonesResponse>, Status> {
        const RPC: &str = "ListDnsZones";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let zones = self
            .dns
            .list_zones(&r.tenant)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListDnsZonesResponse {
            zones: zones.iter().map(dns_zone_to).collect(),
        }))
    }

    async fn get_dns_zone(
        &self,
        req: Request<pb::GetDnsZoneRequest>,
    ) -> Result<Response<pb::DnsZone>, Status> {
        const RPC: &str = "GetDnsZone";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let z = self
            .dns
            .get_zone(&r.tenant, &r.zone)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(dns_zone_to(&z)))
    }

    async fn delete_dns_zone(
        &self,
        req: Request<pb::DeleteDnsZoneRequest>,
    ) -> Result<Response<pb::DeleteDnsZoneResponse>, Status> {
        const RPC: &str = "DeleteDnsZone";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, zone = %r.zone, "request");
        let deleted = self
            .dns
            .delete_zone(&r.tenant, &r.zone)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::DeleteDnsZoneResponse { deleted }))
    }

    async fn add_dns_record(
        &self,
        req: Request<pb::AddDnsRecordRequest>,
    ) -> Result<Response<pb::DnsRecordResponse>, Status> {
        const RPC: &str = "AddDnsRecord";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, zone = %r.zone, "request");
        let raw = raw_rr(r.record).map_err(|e| fail(RPC, &peer, e))?;
        let (rec, changed, serial) = self
            .dns
            .add_record(&r.tenant, &r.zone, &raw)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::DnsRecordResponse {
            record: Some(dns_record_to(&rec)),
            changed,
            serial,
        }))
    }

    async fn update_dns_record(
        &self,
        req: Request<pb::UpdateDnsRecordRequest>,
    ) -> Result<Response<pb::DnsRecordResponse>, Status> {
        const RPC: &str = "UpdateDnsRecord";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, zone = %r.zone, id = r.id, "request");
        let raw = raw_rr(r.record).map_err(|e| fail(RPC, &peer, e))?;
        let (rec, changed, serial) = self
            .dns
            .update_record(&r.tenant, &r.zone, r.id, &raw)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::DnsRecordResponse {
            record: Some(dns_record_to(&rec)),
            changed,
            serial,
        }))
    }

    async fn remove_dns_record(
        &self,
        req: Request<pb::RemoveDnsRecordRequest>,
    ) -> Result<Response<pb::RemoveDnsRecordResponse>, Status> {
        const RPC: &str = "RemoveDnsRecord";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, zone = %r.zone, id = r.id, "request");
        let (removed, serial) = self
            .dns
            .remove_record(&r.tenant, &r.zone, r.id)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::RemoveDnsRecordResponse {
            removed,
            serial,
        }))
    }

    async fn reset_dns_zone(
        &self,
        req: Request<pb::ResetDnsZoneRequest>,
    ) -> Result<Response<pb::DnsZone>, Status> {
        const RPC: &str = "ResetDnsZone";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, zone = %r.zone, "request");
        let z = self
            .dns
            .reset_zone(&r.tenant, &r.zone)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(dns_zone_to(&z)))
    }

    async fn check_dns_zone(
        &self,
        req: Request<pb::CheckDnsZoneRequest>,
    ) -> Result<Response<pb::DnsZoneCheck>, Status> {
        const RPC: &str = "CheckDnsZone";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let c = self
            .dns
            .check_zone(&r.tenant, &r.zone)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(dns_check_to(c)))
    }

    async fn set_dnssec(
        &self,
        req: Request<pb::SetDnssecRequest>,
    ) -> Result<Response<pb::DnsZone>, Status> {
        const RPC: &str = "SetDnssec";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, zone = %r.zone, enabled = r.enabled, force = r.force, "request");
        let dns = self.dns.clone();
        let z =
            detached(async move { dns.set_dnssec(&r.tenant, &r.zone, r.enabled, r.force).await })
                .await
                .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(dns_zone_to(&z)))
    }

    // --- Email (server/mail.rs)

    async fn get_mail_host(
        &self,
        req: Request<pb::GetMailHostRequest>,
    ) -> Result<Response<pb::MailHost>, Status> {
        self.get_mail_host_rpc(req).await
    }

    async fn get_mail_queue(
        &self,
        req: Request<pb::GetMailQueueRequest>,
    ) -> Result<Response<pb::MailQueue>, Status> {
        self.get_mail_queue_rpc(req).await
    }

    async fn delete_queued_mail(
        &self,
        req: Request<pb::DeleteQueuedMailRequest>,
    ) -> Result<Response<pb::DeleteQueuedMailResponse>, Status> {
        self.delete_queued_mail_rpc(req).await
    }

    async fn flush_mail_queue(
        &self,
        req: Request<pb::FlushMailQueueRequest>,
    ) -> Result<Response<pb::FlushMailQueueResponse>, Status> {
        self.flush_mail_queue_rpc(req).await
    }

    async fn check_deliverability(
        &self,
        req: Request<pb::CheckDeliverabilityRequest>,
    ) -> Result<Response<pb::Deliverability>, Status> {
        self.check_deliverability_rpc(req).await
    }

    async fn set_mail_domain(
        &self,
        req: Request<pb::SetMailDomainRequest>,
    ) -> Result<Response<pb::SetMailDomainResponse>, Status> {
        self.set_mail_domain_rpc(req).await
    }

    async fn get_mail_domain(
        &self,
        req: Request<pb::GetMailDomainRequest>,
    ) -> Result<Response<pb::MailDomain>, Status> {
        self.get_mail_domain_rpc(req).await
    }

    async fn list_mail_domains(
        &self,
        req: Request<pb::ListMailDomainsRequest>,
    ) -> Result<Response<pb::ListMailDomainsResponse>, Status> {
        self.list_mail_domains_rpc(req).await
    }

    async fn rotate_dkim_key(
        &self,
        req: Request<pb::RotateDkimKeyRequest>,
    ) -> Result<Response<pb::MailDomain>, Status> {
        self.rotate_dkim_key_rpc(req).await
    }

    async fn put_mailbox(
        &self,
        req: Request<pb::PutMailboxRequest>,
    ) -> Result<Response<pb::PutMailboxResponse>, Status> {
        self.put_mailbox_rpc(req).await
    }

    async fn list_mailboxes(
        &self,
        req: Request<pb::ListMailboxesRequest>,
    ) -> Result<Response<pb::ListMailboxesResponse>, Status> {
        self.list_mailboxes_rpc(req).await
    }

    async fn delete_mailbox(
        &self,
        req: Request<pb::DeleteMailboxRequest>,
    ) -> Result<Response<pb::DeleteMailboxResponse>, Status> {
        self.delete_mailbox_rpc(req).await
    }

    async fn set_mailbox_password(
        &self,
        req: Request<pb::SetMailboxPasswordRequest>,
    ) -> Result<Response<pb::SetMailboxPasswordResponse>, Status> {
        self.set_mailbox_password_rpc(req).await
    }

    async fn put_forwarder(
        &self,
        req: Request<pb::PutForwarderRequest>,
    ) -> Result<Response<pb::PutForwarderResponse>, Status> {
        self.put_forwarder_rpc(req).await
    }

    async fn list_forwarders(
        &self,
        req: Request<pb::ListForwardersRequest>,
    ) -> Result<Response<pb::ListForwardersResponse>, Status> {
        self.list_forwarders_rpc(req).await
    }

    async fn delete_forwarder(
        &self,
        req: Request<pb::DeleteForwarderRequest>,
    ) -> Result<Response<pb::DeleteForwarderResponse>, Status> {
        self.delete_forwarder_rpc(req).await
    }

    async fn set_autoresponder(
        &self,
        req: Request<pb::SetAutoresponderRequest>,
    ) -> Result<Response<pb::Autoresponder>, Status> {
        self.set_autoresponder_rpc(req).await
    }

    async fn get_autoresponder(
        &self,
        req: Request<pb::GetAutoresponderRequest>,
    ) -> Result<Response<pb::Autoresponder>, Status> {
        self.get_autoresponder_rpc(req).await
    }

    async fn get_mail_limits(
        &self,
        req: Request<pb::GetMailLimitsRequest>,
    ) -> Result<Response<pb::MailLimits>, Status> {
        self.get_mail_limits_rpc(req).await
    }

    async fn set_mail_limits(
        &self,
        req: Request<pb::SetMailLimitsRequest>,
    ) -> Result<Response<pb::MailLimits>, Status> {
        self.set_mail_limits_rpc(req).await
    }

    async fn get_mail_usage(
        &self,
        req: Request<pb::GetMailUsageRequest>,
    ) -> Result<Response<pb::MailUsage>, Status> {
        self.get_mail_usage_rpc(req).await
    }

    async fn get_mail_defaults(
        &self,
        req: Request<pb::GetMailDefaultsRequest>,
    ) -> Result<Response<pb::MailDefaults>, Status> {
        self.get_mail_defaults_rpc(req).await
    }

    async fn set_mail_defaults(
        &self,
        req: Request<pb::SetMailDefaultsRequest>,
    ) -> Result<Response<pb::MailDefaults>, Status> {
        self.set_mail_defaults_rpc(req).await
    }

    async fn read_backup_member(
        &self,
        req: Request<pb::ReadBackupMemberRequest>,
    ) -> Result<Response<pb::ReadBackupMemberResponse>, Status> {
        const RPC: &str = "ReadBackupMember";
        // The account's data, like ReadFile.
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        if r.offset == 0 {
            // One line per download, not per chunk.
            info!(rpc = RPC, peer, tenant = %r.tenant, backup = %r.backup_id, member = %r.member.escape_debug(), "request");
        }
        let chunk = self
            .backups
            .read_member(&r.tenant, &r.backup_id, &r.member, r.offset, r.length)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ReadBackupMemberResponse {
            data: chunk.data,
            size_bytes: chunk.size,
            eof: chunk.eof,
        }))
    }

    // --- Tier 1: web tools (server/webtools.rs) -----------------------------

    async fn list_redirects(
        &self,
        req: Request<pb::ListRedirectsRequest>,
    ) -> Result<Response<pb::RedirectList>, Status> {
        self.list_redirects_rpc(req)
    }

    async fn set_redirects(
        &self,
        req: Request<pb::SetRedirectsRequest>,
    ) -> Result<Response<pb::RedirectList>, Status> {
        self.set_redirects_rpc(req).await
    }

    async fn get_error_pages(
        &self,
        req: Request<pb::GetErrorPagesRequest>,
    ) -> Result<Response<pb::ErrorPageList>, Status> {
        self.get_error_pages_rpc(req).await
    }

    async fn set_error_page(
        &self,
        req: Request<pb::SetErrorPageRequest>,
    ) -> Result<Response<pb::ErrorPageList>, Status> {
        self.set_error_page_rpc(req).await
    }

    async fn reset_error_page(
        &self,
        req: Request<pb::ResetErrorPageRequest>,
    ) -> Result<Response<pb::ErrorPageList>, Status> {
        self.reset_error_page_rpc(req).await
    }

    async fn list_protected_folders(
        &self,
        req: Request<pb::ListProtectedFoldersRequest>,
    ) -> Result<Response<pb::ProtectedFolderList>, Status> {
        self.list_protected_folders_rpc(req)
    }

    async fn put_protected_folder(
        &self,
        req: Request<pb::PutProtectedFolderRequest>,
    ) -> Result<Response<pb::ProtectedFolderList>, Status> {
        self.put_protected_folder_rpc(req).await
    }

    async fn remove_protected_folder(
        &self,
        req: Request<pb::RemoveProtectedFolderRequest>,
    ) -> Result<Response<pb::ProtectedFolderList>, Status> {
        self.remove_protected_folder_rpc(req).await
    }

    async fn put_protected_folder_user(
        &self,
        req: Request<pb::PutProtectedFolderUserRequest>,
    ) -> Result<Response<pb::ProtectedFolderList>, Status> {
        self.put_protected_folder_user_rpc(req).await
    }

    async fn remove_protected_folder_user(
        &self,
        req: Request<pb::RemoveProtectedFolderUserRequest>,
    ) -> Result<Response<pb::ProtectedFolderList>, Status> {
        self.remove_protected_folder_user_rpc(req).await
    }

    async fn get_ip_blocklist(
        &self,
        req: Request<pb::GetIpBlocklistRequest>,
    ) -> Result<Response<pb::IpBlocklist>, Status> {
        self.get_ip_blocklist_rpc(req)
    }

    async fn set_ip_blocklist(
        &self,
        req: Request<pb::SetIpBlocklistRequest>,
    ) -> Result<Response<pb::IpBlocklist>, Status> {
        self.set_ip_blocklist_rpc(req).await
    }

    // --- Tier 1: database browser (engine 0.4.0) ---
    async fn open_database_browser(
        &self,
        req: Request<pb::OpenDatabaseBrowserRequest>,
    ) -> Result<Response<pb::OpenDatabaseBrowserResponse>, Status> {
        self.open_database_browser_rpc(req).await
    }

    async fn list_database_browser_sessions(
        &self,
        req: Request<pb::ListDatabaseBrowserSessionsRequest>,
    ) -> Result<Response<pb::ListDatabaseBrowserSessionsResponse>, Status> {
        self.list_database_browser_sessions_rpc(req).await
    }

    async fn close_database_browser_sessions(
        &self,
        req: Request<pb::CloseDatabaseBrowserSessionsRequest>,
    ) -> Result<Response<pb::CloseDatabaseBrowserSessionsResponse>, Status> {
        self.close_database_browser_sessions_rpc(req).await
    }

    // --- Tier 1: one-click apps (engine 0.4.0) ---

    async fn list_app_catalog(
        &self,
        req: Request<pb::ListAppCatalogRequest>,
    ) -> Result<Response<pb::ListAppCatalogResponse>, Status> {
        self.list_app_catalog_rpc(req).await
    }

    async fn install_app(
        &self,
        req: Request<pb::InstallAppRequest>,
    ) -> Result<Response<pb::AppJob>, Status> {
        self.install_app_rpc(req).await
    }

    async fn get_app_job(
        &self,
        req: Request<pb::GetAppJobRequest>,
    ) -> Result<Response<pb::AppJob>, Status> {
        self.get_app_job_rpc(req).await
    }

    async fn list_app_jobs(
        &self,
        req: Request<pb::ListAppJobsRequest>,
    ) -> Result<Response<pb::ListAppJobsResponse>, Status> {
        self.list_app_jobs_rpc(req).await
    }

    async fn list_app_installations(
        &self,
        req: Request<pb::ListAppInstallationsRequest>,
    ) -> Result<Response<pb::ListAppInstallationsResponse>, Status> {
        self.list_app_installations_rpc(req).await
    }

    async fn remove_app_installation(
        &self,
        req: Request<pb::RemoveAppInstallationRequest>,
    ) -> Result<Response<pb::RemoveAppInstallationResponse>, Status> {
        self.remove_app_installation_rpc(req).await
    }

    async fn reset_app_admin_password(
        &self,
        req: Request<pb::ResetAppAdminPasswordRequest>,
    ) -> Result<Response<pb::ResetAppAdminPasswordResponse>, Status> {
        self.reset_app_admin_password_rpc(req).await
    }

    async fn set_app_auto_updates(
        &self,
        req: Request<pb::SetAppAutoUpdatesRequest>,
    ) -> Result<Response<pb::AppInstallation>, Status> {
        self.set_app_auto_updates_rpc(req).await
    }

    // --- Site fixes (engine 0.5.0) ---
    async fn get_script_free_folders(
        &self,
        req: Request<pb::GetScriptFreeFoldersRequest>,
    ) -> Result<Response<pb::ScriptFreeFolders>, Status> {
        self.get_script_free_folders_rpc(req)
    }

    async fn set_script_free_folders(
        &self,
        req: Request<pb::SetScriptFreeFoldersRequest>,
    ) -> Result<Response<pb::ScriptFreeFolders>, Status> {
        self.set_script_free_folders_rpc(req).await
    }

    async fn get_blocked_paths(
        &self,
        req: Request<pb::GetBlockedPathsRequest>,
    ) -> Result<Response<pb::BlockedPaths>, Status> {
        self.get_blocked_paths_rpc(req)
    }

    async fn set_blocked_paths(
        &self,
        req: Request<pb::SetBlockedPathsRequest>,
    ) -> Result<Response<pb::BlockedPaths>, Status> {
        self.set_blocked_paths_rpc(req).await
    }

    async fn get_app_folders(
        &self,
        req: Request<pb::GetAppFoldersRequest>,
    ) -> Result<Response<pb::AppFolders>, Status> {
        self.get_app_folders_rpc(req)
    }

    async fn set_app_folders(
        &self,
        req: Request<pb::SetAppFoldersRequest>,
    ) -> Result<Response<pb::AppFolders>, Status> {
        self.set_app_folders_rpc(req).await
    }

    // --- Scheduled tasks on the minute (engine 0.5.0) ---
    async fn set_tenant_task_limits(
        &self,
        req: Request<pb::SetTenantTaskLimitsRequest>,
    ) -> Result<Response<pb::UpdateTenantResponse>, Status> {
        self.set_tenant_task_limits_rpc(req).await
    }
}

fn trashed_to(t: &DbTrashRecord) -> pb::TrashedDatabase {
    pb::TrashedDatabase {
        id: t.id.clone(),
        name: t.name.clone(),
        tenant: t.tenant.clone(),
        engine: engine_to(t.engine),
        deleted_at: Some(timestamp(t.deleted_at_unix)),
        purge_at: Some(timestamp(t.purge_at_unix)),
        size_bytes: t.size_bytes,
        object_count: u32::try_from(t.objects.len()).unwrap_or(u32::MAX),
    }
}

fn issue_to(i: &ObjectIssue) -> pb::DatabaseObjectIssue {
    pb::DatabaseObjectIssue {
        kind: i.kind.as_str().to_owned(),
        name: i.name.clone(),
        reason: i.reason.clone(),
        definition: i.definition.clone(),
    }
}

// --- File manager ---------------------------------------------------------------

impl Engine {
    /// Start a file job and return it (finished if it took under two seconds).
    async fn file_job(
        &self,
        rpc: &'static str,
        peer: &str,
        tenant: &str,
        job: JobRequest,
    ) -> Result<Response<pb::FileJob>, Status> {
        let job = self
            .files
            .start_job(tenant, job)
            .await
            .map_err(|e| fail(rpc, peer, e))?;
        Ok(Response::new(file_job_to(&job)))
    }
}

fn precise_timestamp(unix: i64, nanos: u32) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: unix,
        nanos: i32::try_from(nanos).unwrap_or(0),
    }
}

fn file_type_to(kind: FileKind) -> pb::FileType {
    match kind {
        FileKind::File => pb::FileType::File,
        FileKind::Directory => pb::FileType::Directory,
        FileKind::Symlink => pb::FileType::Symlink,
        FileKind::Fifo => pb::FileType::Fifo,
        FileKind::Socket => pb::FileType::Socket,
        FileKind::CharDevice => pb::FileType::CharDevice,
        FileKind::BlockDevice => pb::FileType::BlockDevice,
    }
}

fn file_entry_to(e: &FileEntry) -> pb::FileEntry {
    let (target, state, target_type) = match &e.link {
        None => (
            String::new(),
            pb::SymlinkState::Unspecified,
            pb::FileType::Unspecified,
        ),
        Some(link) => {
            let (state, kind) = match link.state {
                LinkState::Inside(k) => (pb::SymlinkState::Inside, file_type_to(k)),
                LinkState::Outside => (pb::SymlinkState::Outside, pb::FileType::Unspecified),
                LinkState::Broken => (pb::SymlinkState::Broken, pb::FileType::Unspecified),
            };
            (link.target.clone(), state, kind)
        }
    };
    pb::FileEntry {
        name: e.name.clone(),
        name_utf8: e.name_utf8,
        path: e.path.clone().unwrap_or_default(),
        r#type: file_type_to(e.kind).into(),
        size_bytes: e.size,
        allocated_bytes: e.allocated,
        modified: Some(precise_timestamp(e.modified_unix, e.modified_nanos)),
        mode: e.mode,
        owned_by_tenant: e.owned,
        symlink_target: target,
        symlink_state: state.into(),
        symlink_target_type: target_type.into(),
    }
}

fn file_job_to(rec: &FileJobRecord) -> pb::FileJob {
    pb::FileJob {
        id: rec.id.clone(),
        tenant: rec.tenant.clone(),
        kind: match rec.kind {
            FileJobKind::Copy => pb::FileJobKind::Copy,
            FileJobKind::Delete => pb::FileJobKind::Delete,
            FileJobKind::Compress => pb::FileJobKind::Compress,
            FileJobKind::Extract => pb::FileJobKind::Extract,
        }
        .into(),
        state: match rec.state {
            JobState::Running => pb::JobState::Running,
            JobState::Succeeded => pb::JobState::Succeeded,
            JobState::Failed => pb::JobState::Failed,
        }
        .into(),
        request: rec.request.clone(),
        message: rec.message.clone(),
        output: rec.output.clone(),
        started_at: Some(timestamp(rec.started_at_unix)),
        finished_at: (rec.finished_at_unix != 0).then(|| timestamp(rec.finished_at_unix)),
        entries: rec.entries,
        bytes: rec.bytes,
        skipped: rec.skipped,
    }
}

// --- DNS hosting: conversions ---------------------------------------------------

impl Engine {
    /// The virtual host with the zone that holds its address records.
    fn dns_host_info(&self, f: crate::dns::DnsFacts) -> pb::DnsHostInfo {
        let c = self.dns.config();
        pb::DnsHostInfo {
            enabled: f.enabled,
            available: f.available,
            detail: f.detail,
            nameservers: c.nameservers.iter().map(ToString::to_string).collect(),
            soa_contact: c.soa_contact.clone(),
            ipv4: c.ipv4.map(|a| a.to_string()).unwrap_or_default(),
            ipv6: c.ipv6.map(|a| a.to_string()).unwrap_or_default(),
            secondaries: c.secondaries.iter().map(ToString::to_string).collect(),
            default_ttl: c.default_ttl,
            warnings: f.warnings,
            zone_count: f.zone_count,
            server_version: f.server_version,
            server_running: f.server_running,
        }
    }
}

fn rr_type_from(t: i32) -> Result<crate::dns::rr::RrType, Error> {
    use crate::dns::rr::RrType;
    Ok(match pb::DnsRecordType::try_from(t) {
        Ok(pb::DnsRecordType::A) => RrType::A,
        Ok(pb::DnsRecordType::Aaaa) => RrType::Aaaa,
        Ok(pb::DnsRecordType::Cname) => RrType::Cname,
        Ok(pb::DnsRecordType::Mx) => RrType::Mx,
        Ok(pb::DnsRecordType::Txt) => RrType::Txt,
        Ok(pb::DnsRecordType::Srv) => RrType::Srv,
        Ok(pb::DnsRecordType::Caa) => RrType::Caa,
        Ok(pb::DnsRecordType::Ns) => RrType::Ns,
        _ => {
            return Err(Error::invalid(
                "record.type",
                "must be A, AAAA, CNAME, MX, TXT, SRV, CAA or NS",
            ))
        }
    })
}

fn rr_type_to(t: crate::dns::rr::RrType) -> pb::DnsRecordType {
    use crate::dns::rr::RrType;
    match t {
        RrType::A => pb::DnsRecordType::A,
        RrType::Aaaa => pb::DnsRecordType::Aaaa,
        RrType::Cname => pb::DnsRecordType::Cname,
        RrType::Mx => pb::DnsRecordType::Mx,
        RrType::Txt => pb::DnsRecordType::Txt,
        RrType::Srv => pb::DnsRecordType::Srv,
        RrType::Caa => pb::DnsRecordType::Caa,
        RrType::Ns => pb::DnsRecordType::Ns,
    }
}

fn raw_rr(r: Option<pb::DnsRecord>) -> Result<crate::dns::rr::RawRr, Error> {
    let r = r.ok_or_else(|| Error::invalid("record", "a record is required"))?;
    Ok(crate::dns::rr::RawRr {
        name: r.name,
        rtype: Some(rr_type_from(r.r#type)?),
        ttl: r.ttl,
        value: r.value,
        priority: r.priority,
        weight: r.weight,
        port: r.port,
        caa_flags: r.caa_flags,
        caa_tag: r.caa_tag,
    })
}

fn dns_record_to(v: &crate::dns::RecordView) -> pb::DnsRecord {
    let raw = v.rr.to_raw();
    pb::DnsRecord {
        id: v.id,
        name: raw.name,
        r#type: raw
            .rtype
            .map_or(pb::DnsRecordType::Unspecified, rr_type_to)
            .into(),
        ttl: raw.ttl,
        value: raw.value,
        priority: raw.priority,
        weight: raw.weight,
        port: raw.port,
        caa_flags: raw.caa_flags,
        caa_tag: raw.caa_tag,
        protected: v.protected,
        origin: v.origin.clone(),
    }
}

fn dns_zone_to(z: &crate::dns::ZoneView) -> pb::DnsZone {
    use crate::dns::DnssecState;
    let mut records = Vec::new();
    if !z.records.is_empty() {
        records.push(pb::DnsRecord {
            name: "@".to_owned(),
            r#type: pb::DnsRecordType::Soa.into(),
            value: z.soa.clone(),
            protected: true,
            origin: "zone".to_owned(),
            ..pb::DnsRecord::default()
        });
    }
    records.extend(z.records.iter().map(dns_record_to));
    pb::DnsZone {
        zone: z.record.zone.clone(),
        tenant: z.record.tenant.clone(),
        automatic: z.record.automatic,
        serial: z.record.serial,
        created_at: Some(timestamp(z.record.created_at_unix)),
        records,
        dnssec: Some(pb::DnssecInfo {
            state: match z.dnssec.state {
                DnssecState::Off => pb::DnssecState::Off,
                DnssecState::Signing => pb::DnssecState::Signing,
                DnssecState::Signed => pb::DnssecState::Signed,
            }
            .into(),
            ds_records: z.dnssec.ds.clone(),
            dnskey_records: z.dnssec.dnskey.clone(),
            algorithm: crate::dns::dnssec::ALGORITHM_NAME.to_owned(),
            denial_of_existence: crate::dns::dnssec::DENIAL.to_owned(),
        }),
        sites: z.sites.clone(),
        record_count: u32::try_from(z.record.records.len()).unwrap_or(u32::MAX),
    }
}

fn dns_check_to(c: crate::dns::ZoneCheck) -> pb::DnsZoneCheck {
    use crate::dns::Delegation;
    pb::DnsZoneCheck {
        zone: c.zone,
        delegation: match c.delegation {
            Delegation::Delegated => pb::DelegationState::Delegated,
            Delegation::Partial => pb::DelegationState::Partial,
            Delegation::Elsewhere => pb::DelegationState::Elsewhere,
            Delegation::NotFound => pb::DelegationState::NotFound,
            Delegation::Unknown => pb::DelegationState::Unknown,
        }
        .into(),
        nameservers_seen: c.nameservers_seen,
        guidance: c.guidance,
        ds_at_parent: c.ds_at_parent,
        ds_matches: c.ds_matches,
        serials: c
            .serials
            .into_iter()
            .map(|s| pb::NameServerSerial {
                server: s.server,
                serial: s.serial,
                status: s.status,
            })
            .collect(),
        ds_checked: c.ds_checked,
    }
}

/// The caller's choice for existing files; there is no default.
fn on_existing(raw: i32) -> Result<OnExisting, Error> {
    match pb::OnExisting::try_from(raw) {
        Ok(pb::OnExisting::Overwrite) => Ok(OnExisting::Overwrite),
        Ok(pb::OnExisting::Keep) => Ok(OnExisting::Keep),
        _ => Err(Error::invalid(
            "on_existing",
            "choose ON_EXISTING_OVERWRITE or ON_EXISTING_KEEP",
        )),
    }
}

fn backup_to(rec: &BackupRecord) -> pb::Backup {
    pb::Backup {
        id: rec.id.clone(),
        tenant: rec.tenant.clone(),
        created_at: Some(timestamp(rec.created_at_unix)),
        state: match rec.state {
            BackupState::Creating => pb::BackupState::Creating,
            BackupState::Ready => pb::BackupState::Ready,
        }
        .into(),
        size_bytes: rec.size_bytes,
        members: rec
            .members
            .iter()
            .map(|m| pb::BackupMember {
                name: m.name.clone(),
                kind: m.kind.clone(),
                size_bytes: m.size_bytes,
                sha256: m.sha256.clone(),
            })
            .collect(),
        domains: rec.domains.clone(),
        retain_until: (rec.retain_until_unix != 0).then(|| timestamp(rec.retain_until_unix)),
        tenant_deleted: rec.tenant_deleted,
        exclude_rules: crate::backup::EXCLUDE_RULES
            .iter()
            .map(|r| (*r).to_owned())
            .collect(),
        excluded: rec.excluded.clone(),
        excluded_count: rec.excluded_count,
        databases: rec
            .databases
            .iter()
            .map(|d| pb::BackupDatabase {
                name: d.name.clone(),
                engine: engine_to(d.engine),
                size_bytes: d.size_bytes,
                dump_member: d.dump_member.clone(),
                objects_member: d.objects_member.clone(),
            })
            .collect(),
    }
}

fn job_to(rec: &JobRecord) -> pb::Job {
    pb::Job {
        id: rec.id.clone(),
        kind: match rec.kind {
            JobKind::Backup => pb::JobKind::Backup,
            JobKind::Restore => pb::JobKind::Restore,
            JobKind::RestoreDatabase => pb::JobKind::RestoreDatabase,
            JobKind::DeleteTenant => pb::JobKind::DeleteTenant,
        }
        .into(),
        tenant: rec.tenant.clone(),
        backup_id: rec.backup_id.clone(),
        state: match rec.state {
            JobState::Running => pb::JobState::Running,
            JobState::Succeeded => pb::JobState::Succeeded,
            JobState::Failed => pb::JobState::Failed,
        }
        .into(),
        message: rec.message.clone(),
        output: rec.output.clone(),
        started_at: Some(timestamp(rec.started_at_unix)),
        finished_at: (rec.finished_at_unix != 0).then(|| timestamp(rec.finished_at_unix)),
        on_existing: match rec.on_existing {
            None => pb::OnExisting::Unspecified,
            Some(OnExisting::Overwrite) => pb::OnExisting::Overwrite,
            Some(OnExisting::Keep) => pb::OnExisting::Keep,
        }
        .into(),
        restored_entries: rec.restored_entries,
        skipped_entries: rec.skipped_entries,
        sites: rec
            .sites
            .iter()
            .map(|s| pb::JobSiteResult {
                domain: s.domain.clone(),
                succeeded: s.succeeded,
                detail: s.detail.clone(),
            })
            .collect(),
        database: rec.database.clone(),
        new_name: rec.new_name.clone(),
        object_issues: rec.object_issues.iter().map(issue_to).collect(),
        phase: rec.phase.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every internal drift kind maps to the protobuf kind of the same name
    /// (a swapped arm would make panels act on the wrong finding).
    #[test]
    fn every_drift_kind_maps_to_the_protobuf_kind_of_the_same_name() {
        use crate::host::{Drift, DriftKind};
        for kind in [
            DriftKind::TenantIncomplete,
            DriftKind::TenantAccountMissing,
            DriftKind::TenantAccountMismatch,
            DriftKind::TenantHomeInvalid,
            DriftKind::TenantUnitDrift,
            DriftKind::VHostTenantMissing,
            DriftKind::VHostConfigDrift,
            DriftKind::OrphanNginxConfig,
            DriftKind::OrphanSliceUnit,
            DriftKind::PhpPoolDrift,
            DriftKind::OrphanPhpPool,
            DriftKind::AppUnitDrift,
            DriftKind::OrphanAppUnit,
            DriftKind::TlsCertificateDrift,
            DriftKind::OrphanTlsFile,
            DriftKind::OrphanAutoHttpsState,
            DriftKind::SftpAccessDrift,
            DriftKind::OrphanSftpAccess,
            DriftKind::SshdConfigDrift,
            DriftKind::DiskQuotaDrift,
            DriftKind::DatabaseMissing,
            DriftKind::DatabaseUserMissing,
            DriftKind::DatabasePrivilegeDrift,
            DriftKind::OrphanDatabaseObject,
            DriftKind::BackupArchiveMissing,
            DriftKind::BackupArchiveModified,
            DriftKind::OrphanBackupArchive,
            DriftKind::BackupIncomplete,
            DriftKind::DatabaseTrashDrift,
            DriftKind::OrphanDatabaseTrash,
        ] {
            let dbg = format!("{kind:?}");
            let mut snake = String::new();
            for (n, ch) in dbg.chars().enumerate() {
                if ch.is_ascii_uppercase() && n > 0 {
                    snake.push('_');
                }
                snake.push(ch.to_ascii_uppercase());
            }
            let wire = drift_to(&Drift {
                kind,
                subject: "x".into(),
                detail: "y".into(),
            });
            let name = pb::DriftKind::try_from(wire.kind).map(|k| k.as_str_name());
            // "VHost" is "VHOST" on the wire, not "V_HOST".
            let want = format!("DRIFT_KIND_{}", snake.replace("V_HOST", "VHOST"));
            assert_eq!(name.ok(), Some(want.as_str()), "{kind:?}");
        }
    }

    #[test]
    fn interceptor_fails_closed_without_peer_info() {
        let r = require_authenticated_peer(Request::new(()));
        assert!(matches!(r, Err(s) if s.code() == tonic::Code::PermissionDenied));
        let mut ok = Request::new(());
        ok.extensions_mut().insert(PeerInfo {
            uid: 1,
            gid: 1,
            pid: None,
        });
        assert!(require_authenticated_peer(ok).is_ok());
    }

    #[test]
    fn limits_round_trip() {
        let l = Limits {
            memory_max_bytes: Some(1 << 30),
            cpu_weight: Some(10),
            io_weight: None,
            tasks_max: Some(3),
            disk_max_bytes: Some(1 << 30),
            inodes_max: Some(10_000),
            db_trash_max_bytes: None,
        };
        let pbv = limits_to(&l);
        assert_eq!(pbv.disk_max_bytes, 1 << 30);
        assert_eq!(limits_from(Some(pbv)).ok(), Some(l));
        assert_eq!(limits_from(None).ok(), Some(Limits::default()));
        let too_small = pb::ResourceLimits {
            disk_max_bytes: 4096,
            ..pb::ResourceLimits::default()
        };
        assert!(matches!(
            limits_from(Some(too_small)),
            Err(Error::InvalidInput { .. })
        ));
    }
}
