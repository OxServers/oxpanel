//! One-click applications: installing WordPress (the catalogue's only entry
//! today) into a folder of an account's PHP site, listing installations,
//! resetting the administrator password, automatic updates, removal.
//!
//! See `docs/superpowers/specs/2026-11-29-tier1-apps-design.md`. In short:
//!
//! - the daemon validates, writes records and verifies; it never touches the
//!   network nor a file of an account;
//! - the download runs as the unprivileged `oxpanel-apps` account
//!   ([`fetch`]); what it delivers is untrusted and verified against the
//!   published SHA-1 into a root-owned cache;
//! - the release is placed, `wp-config.php` written and files removed by
//!   the worker **as the account** ([`worker`], [`units`]); the WordPress
//!   installer runs with php-cli as the account ([`scripts`]);
//! - an installation is a job ([`job`]) whose record says, before each side
//!   effect, what is about to be created, so a failure — or a restart, which
//!   rolls the job back — removes exactly that;
//! - the administrator password lives only in the daemon's memory until the
//!   first `GetAppJob` after success hands it out.

pub mod catalogue;
pub mod fetch;
pub mod fixture;
mod job;
pub mod scripts;
pub mod store;
pub mod units;
pub mod validate;
pub mod worker;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tracing::{info, warn};

use self::catalogue::App;
use self::store::{AppStore, InstallationRecord, InstallationState, JobRecord, JobState};
use self::validate::{
    AdminEmail, AdminUser, AppJobId, AppKey, InstallationId, Locale, SiteTitle, SubPath,
};
use crate::ctx::Ctx;
use crate::error::{AppCode, Error, Result};
use crate::files::FileService;
use crate::files_worker::{Fault, Kind};
use crate::host::{Drift, DriftKind};
use crate::records::{now_unix, DbState, TenantRecord, TenantState, VHostRecord, RECORD_VERSION};
use crate::system::bin;
use crate::validate::{Domain, FilePath, Username};

/// Kinds of root-only standard-input files a job's units get.
pub const SECRET_KINDS: [&str; 2] = ["request", "php"];
/// App jobs running on the host at once.
pub const MAX_RUNNING_JOBS: usize = 4;
/// How long `InstallApp` waits for its job before answering.
const JOB_WAIT: Duration = Duration::from_secs(2);
const JOB_WAIT_STEP: Duration = Duration::from_millis(150);
/// Folders looked at per site for WordPress the engine did not install.
const FOUND_PER_SITE: usize = 25;
/// Bytes of a version file read.
const VERSION_FILE_MAX: u32 = 64 * 1024;
const ADMIN_PASSWORD_LEN: usize = 24;
/// Prefix of the staging folder inside an installation's folder (a
/// dot-folder: Nginx never serves it, and a request's path can never name one).
pub const STAGING_PREFIX: &str = ".oxpanel-app-";

/// The download unit of `id`, without `.service`.
pub fn fetch_unit(id: &str) -> String {
    format!("oxpanel-apps-fetch-{id}")
}

/// Where the administrator password stands for a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordState {
    Pending,
    Included,
    AlreadyReturned,
    NotAvailable,
}

/// A job as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobView {
    pub job: JobRecord,
    /// Set exactly once.
    pub admin_password: Option<String>,
    pub password_state: PasswordState,
}

/// An installation as the API lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallationView {
    /// `None` for one found but not installed by the engine.
    pub record: Option<InstallationRecord>,
    pub tenant: String,
    pub app: String,
    pub domain: String,
    pub path: String,
    pub url: String,
    pub version: String,
}

/// The validated parts of an `InstallApp` request.
#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub tenant: Username,
    pub app: App,
    pub domain: Domain,
    pub path: SubPath,
    pub title: SiteTitle,
    pub admin_user: AdminUser,
    pub admin_email: AdminEmail,
    pub locale: Locale,
    pub auto_updates: bool,
}

impl InstallRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn parse(
        tenant: &str,
        app: &str,
        domain: &str,
        path: &str,
        title: &str,
        admin_user: &str,
        admin_email: &str,
        locale: &str,
        auto_updates: bool,
    ) -> Result<Self> {
        let key = AppKey::parse(app)?;
        let app = catalogue::find(key.as_str())
            .ok_or_else(|| Error::app(AppCode::AppNotFound, format!("no application '{key}'")))?;
        Ok(Self {
            tenant: Username::parse_field(tenant, "tenant")?,
            app,
            domain: Domain::parse(domain)?,
            path: SubPath::parse(path)?,
            title: SiteTitle::parse(title)?,
            admin_user: AdminUser::parse(admin_user)?,
            admin_email: AdminEmail::parse(admin_email)?,
            locale: Locale::parse(locale)?,
            auto_updates,
        })
    }
}

/// Secrets held for a moment in memory (never `Debug`-printed).
#[derive(Clone, Default)]
struct Passwords(Arc<Mutex<HashMap<String, String>>>);

impl std::fmt::Debug for Passwords {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passwords(<redacted>)")
    }
}

impl Passwords {
    fn put(&self, job: &str, pw: String) {
        if let Ok(mut m) = self.0.lock() {
            m.insert(job.to_owned(), pw);
        }
    }

    fn take(&self, job: &str) -> Option<String> {
        self.0.lock().ok().and_then(|mut m| m.remove(job))
    }

    fn give_back(&self, job: &str, pw: String) {
        self.put(job, pw);
    }
}

#[derive(Debug, Clone)]
pub struct AppService {
    ctx: Ctx,
    store: AppStore,
    files: FileService,
    passwords: Passwords,
    /// Pause between retries of a failed clean-up (tests shorten it).
    retry: Duration,
}

/// Milliseconds since the epoch, for identifiers.
fn millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

fn suspended(name: &str) -> Error {
    Error::app(
        AppCode::AccountSuspended,
        format!("the account '{name}' is suspended; its applications cannot be changed"),
    )
}

/// Why installing is not possible on this host, or `None`.
pub async fn unavailable_reason(ctx: &Ctx) -> Result<Option<String>> {
    let cfg = &ctx.config.apps;
    if !ctx.sys.is_installed(bin::PHP_CLI).await {
        return Ok(Some(
            "PHP's command-line interpreter is not installed (dnf install php-cli)".into(),
        ));
    }
    if !ctx.sys.is_installed(bin::PHP_FPM).await {
        return Ok(Some("PHP-FPM is not installed".into()));
    }
    if !ctx.sys.is_installed(bin::CURL).await {
        return Ok(Some("curl is not installed".into()));
    }
    if ctx.sys.user_by_name(&cfg.user).await?.is_none() {
        return Ok(Some(format!(
            "the account '{}' does not exist (the package creates it)",
            cfg.user
        )));
    }
    for dir in [cfg.download_dir(), cfg.verified_dir()] {
        if !std::fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Ok(Some(format!(
                "the directory {} is missing (the package creates it)",
                dir.display()
            )));
        }
    }
    let db = crate::db::facts(ctx).await?;
    if !db.iter().any(|f| f.available) {
        return Ok(Some("MariaDB is not available".into()));
    }
    Ok(None)
}

impl AppService {
    pub fn new(ctx: Ctx) -> Self {
        Self {
            store: AppStore::new(&ctx.config),
            files: FileService::new(ctx.clone()),
            ctx,
            passwords: Passwords::default(),
            retry: Duration::from_secs(10),
        }
    }

    #[must_use]
    pub fn with_retry_pause(mut self, pause: Duration) -> Self {
        self.retry = pause;
        self
    }

    pub fn store(&self) -> &AppStore {
        &self.store
    }

    /// The account, ready; for a change (`write`), not suspended or being deleted.
    fn tenant(&self, name: &Username, write: bool) -> Result<TenantRecord> {
        let rec = self
            .ctx
            .store
            .load_tenant(name)?
            .ok_or_else(|| Error::TenantNotFound(name.to_string()))?;
        if rec.state != TenantState::Ready {
            return Err(Error::TenantNotReady(name.to_string()));
        }
        if write && rec.suspended {
            return Err(suspended(name.as_str()));
        }
        if write {
            if let Some(job) = crate::lifecycle::running_deletion(&self.ctx, name)? {
                return Err(Error::JobRunning {
                    tenant: name.to_string(),
                    job: job.id,
                });
            }
        }
        Ok(rec)
    }

    /// The site, the account's, with PHP and no application.
    fn php_site(&self, tenant: &Username, domain: &Domain) -> Result<VHostRecord> {
        let v = self
            .ctx
            .store
            .load_vhost(domain)?
            .filter(|v| v.tenant == tenant.as_str())
            .ok_or_else(|| Error::VHostNotFound(domain.to_string()))?;
        if !v.php || v.app.is_some() {
            return Err(Error::app(
                AppCode::SiteNotPhp,
                format!("'{domain}' is not a PHP site (switch PHP on; application sites are not supported)"),
            ));
        }
        Ok(v)
    }

    // --- catalogue -------------------------------------------------------------

    pub async fn catalogue(&self) -> Result<(Vec<(App, String)>, Option<String>)> {
        let apps = catalogue::catalogue()
            .iter()
            .map(|a| {
                (
                    *a,
                    catalogue::source(&self.ctx.config.apps, a).archive_url(),
                )
            })
            .collect();
        Ok((apps, unavailable_reason(&self.ctx).await?))
    }

    // --- install ---------------------------------------------------------------

    /// Whether the folder can take an installation: `Ok(true)` when it must be
    /// created, `Ok(false)` when it exists empty. Asked as the account.
    async fn check_target(
        &self,
        tenant: &Username,
        dir: &FilePath,
        path: &SubPath,
    ) -> Result<bool> {
        let shown = if path.is_root() {
            "the document root"
        } else {
            path.as_str()
        };
        match self.files.stat(tenant.as_str(), dir.as_str()).await {
            Ok(e) if e.kind == Kind::Symlink => Err(Error::app(
                AppCode::TargetSymlink,
                format!("'{shown}' is a symbolic link"),
            )),
            Ok(e) if e.kind != Kind::Directory => Err(Error::app(
                AppCode::TargetNotDirectory,
                format!("'{shown}' is not a folder"),
            )),
            Ok(_) => {
                let (entries, _, _) = self.files.list(tenant.as_str(), dir.as_str(), 0, 1).await?;
                if entries.is_empty() {
                    Ok(false)
                } else {
                    Err(Error::app(
                        AppCode::TargetNotEmpty,
                        format!("'{shown}' is not empty; choose an empty or a new folder"),
                    ))
                }
            }
            Err(Error::FileRefused {
                fault: Fault::NotFound,
                ..
            }) => {
                match self
                    .files
                    .stat(tenant.as_str(), dir.parent().as_str())
                    .await
                {
                    Ok(p) if p.kind == Kind::Directory => Ok(true),
                    Ok(p) if p.kind == Kind::Symlink => Err(Error::app(
                        AppCode::TargetSymlink,
                        format!("the folder holding '{shown}' is a symbolic link"),
                    )),
                    _ => Err(Error::app(
                        AppCode::TargetMissing,
                        format!("the folder holding '{shown}' does not exist"),
                    )),
                }
            }
            Err(Error::FileRefused {
                fault: Fault::OutsideHome,
                ..
            }) => Err(Error::app(
                AppCode::TargetSymlink,
                format!("'{shown}' leads through a symbolic link"),
            )),
            Err(e) => Err(e),
        }
    }

    fn running_jobs(&self) -> Result<Vec<JobRecord>> {
        let mut jobs = self.store.list_jobs()?;
        jobs.retain(|j| matches!(j.state, JobState::Running | JobState::CleaningUp));
        Ok(jobs)
    }

    /// Databases and users the account can still have.
    fn check_db_room(&self, tenant: &Username) -> Result<()> {
        let cfg = &self.ctx.config;
        let dbs = self
            .ctx
            .store
            .list_databases()?
            .iter()
            .filter(|d| d.tenant == tenant.as_str())
            .count();
        let users = self
            .ctx
            .store
            .list_db_users()?
            .iter()
            .filter(|u| u.tenant == tenant.as_str())
            .count();
        if dbs as u64 >= u64::from(cfg.db_max_databases)
            || users as u64 >= u64::from(cfg.db_max_users)
        {
            return Err(Error::app(
                AppCode::DatabaseLimitReached,
                format!(
                    "the account has {dbs} of {} databases and {users} of {} database users",
                    cfg.db_max_databases, cfg.db_max_users
                ),
            ));
        }
        Ok(())
    }

    /// Start an installation; returns the job after waiting briefly for it.
    pub async fn install(&self, req: InstallRequest) -> Result<JobView> {
        if let Some(why) = unavailable_reason(&self.ctx).await? {
            return Err(Error::app(AppCode::Unavailable, why));
        }
        self.tenant(&req.tenant, true)?;
        let site = self.php_site(&req.tenant, &req.domain)?;
        // The site must be able to take the application's front controller
        // (finished at the end of the job): refused before anything exists.
        crate::webtools::folders::for_installed_app(&site.web, &req.path.url_path())?;
        let dir = req.path.under(&site.document_root)?;
        self.check_overlap(&req, &dir)?;
        let create_dir = self.check_target(&req.tenant, &dir, &req.path).await?;
        let id = {
            let _guard = self.ctx.lock.lock().await;
            // Again under the lock: nothing may have changed in between.
            let t = self.tenant(&req.tenant, true)?;
            self.php_site(&req.tenant, &req.domain)?;
            self.check_overlap(&req, &dir)?;
            let running = self.running_jobs()?;
            if let Some(j) = running.iter().find(|j| j.tenant == t.username) {
                return Err(Error::app(
                    AppCode::JobRunning,
                    format!("the account's app job {} is still running", j.id),
                ));
            }
            if running.len() >= MAX_RUNNING_JOBS {
                return Err(Error::app(
                    AppCode::TooManyJobs,
                    format!(
                        "{MAX_RUNNING_JOBS} app jobs are running on this host; try again shortly"
                    ),
                ));
            }
            let max = self.ctx.config.apps.max_per_tenant;
            let have = self.count_for(&t.username)?;
            if have >= max as usize {
                return Err(Error::app(
                    AppCode::InstallationLimitReached,
                    format!("the account has {have} of {max} installations"),
                ));
            }
            self.check_db_room(&req.tenant)?;
            self.create_records(&req, &site, &dir, create_dir)?
        };
        job::spawn(self.clone(), id.clone());
        let waited = tokio::time::Instant::now();
        while waited.elapsed() < JOB_WAIT {
            if self
                .store
                .load_job(&id)?
                .is_some_and(|j| matches!(j.state, JobState::Succeeded | JobState::Failed))
            {
                break;
            }
            tokio::time::sleep(JOB_WAIT_STEP).await;
        }
        self.view(&id, true)
    }

    fn count_for(&self, tenant: &str) -> Result<usize> {
        Ok(self
            .store
            .list_installations()?
            .iter()
            .filter(|i| i.tenant == tenant)
            .count())
    }

    /// No other installation of the account at, above or below the folder.
    fn check_overlap(&self, req: &InstallRequest, dir: &FilePath) -> Result<()> {
        for other in self.store.list_installations()? {
            if other.tenant != req.tenant.as_str() {
                continue;
            }
            let Ok(theirs) = FilePath::parse(&other.dir, "dir") else {
                continue;
            };
            if theirs.contains(dir) || dir.contains(&theirs) {
                return Err(Error::app(
                    AppCode::TargetInUse,
                    format!(
                        "the installation {} is in '{}' of {}",
                        other.id,
                        if other.path.is_empty() {
                            "/"
                        } else {
                            &other.path
                        },
                        other.domain
                    ),
                ));
            }
        }
        Ok(())
    }

    /// The job and installation records, before anything else happens. The
    /// caller holds the mutation lock.
    fn create_records(
        &self,
        req: &InstallRequest,
        site: &VHostRecord,
        dir: &FilePath,
        create_dir: bool,
    ) -> Result<AppJobId> {
        let mut ms = millis();
        let id = loop {
            let id = AppJobId::from_millis(ms);
            if self.store.load_job(&id)?.is_none() {
                break id;
            }
            ms += 1;
        };
        let inst = InstallationId::from_millis(ms);
        let scheme = if site.tls.is_some() { "https" } else { "http" };
        let url = format!("{scheme}://{}{}", req.domain, req.path.url_path());
        let now = now_unix();
        let rec = InstallationRecord {
            version: RECORD_VERSION,
            id: inst.to_string(),
            app: req.app.key.to_owned(),
            tenant: req.tenant.to_string(),
            domain: req.domain.to_string(),
            path: req.path.to_string(),
            dir: dir.as_str().to_owned(),
            state: InstallationState::Installing,
            created_dir: create_dir,
            database: String::new(),
            db_user: String::new(),
            admin_user: req.admin_user.as_str().to_owned(),
            admin_email: req.admin_email.as_str().to_owned(),
            site_title: req.title.as_str().to_owned(),
            locale: req.locale.as_str().to_owned(),
            url: url.clone(),
            app_version: String::new(),
            auto_updates: req.auto_updates,
            entries: Vec::new(),
            job: id.to_string(),
            created_at_unix: now,
        };
        let job = JobRecord {
            version: RECORD_VERSION,
            id: id.to_string(),
            tenant: req.tenant.to_string(),
            app: req.app.key.to_owned(),
            domain: req.domain.to_string(),
            path: req.path.to_string(),
            installation: inst.to_string(),
            state: JobState::Running,
            step: "download".to_owned(),
            percent: 0,
            code: String::new(),
            message: String::new(),
            admin_user: req.admin_user.as_str().to_owned(),
            url,
            app_version: String::new(),
            started_at_unix: now,
            finished_at_unix: 0,
            dir: dir.as_str().to_owned(),
            create_dir,
            files_touched: false,
            entries: Vec::new(),
            database: String::new(),
            db_user: String::new(),
            release_sha1: String::new(),
            stopped: String::new(),
            password_returned: false,
        };
        self.store.save_job(&job)?;
        self.store.save_installation(&rec)?;
        info!(job = %id, tenant = %req.tenant, app = req.app.key, domain = %req.domain, path = %req.path, "app installation started");
        Ok(id)
    }

    // --- jobs ------------------------------------------------------------------

    /// One job of the account (another account's is not found).
    pub fn job(&self, tenant: &str, id: &str) -> Result<JobView> {
        let name = Username::parse_field(tenant, "tenant")?;
        let id = AppJobId::parse(id)?;
        match self.store.load_job(&id)? {
            Some(j) if j.tenant == name.as_str() => self.view(&id, true),
            _ => Err(Error::app(AppCode::JobNotFound, format!("no app job {id}"))),
        }
    }

    /// The account's jobs, without any password.
    pub fn jobs(&self, tenant: &str) -> Result<Vec<JobView>> {
        let name = Username::parse_field(tenant, "tenant")?;
        let mut out = Vec::new();
        for j in self.store.list_jobs()? {
            if j.tenant == name.as_str() {
                out.push(self.view(&AppJobId::parse(&j.id)?, false)?);
            }
        }
        Ok(out)
    }

    /// The job; with `deliver`, the password once if it is waiting.
    fn view(&self, id: &AppJobId, deliver: bool) -> Result<JobView> {
        let mut job = self
            .store
            .load_job(id)?
            .ok_or_else(|| Error::app(AppCode::JobNotFound, format!("no app job {id}")))?;
        if job.state != JobState::Succeeded {
            return Ok(JobView {
                job,
                admin_password: None,
                password_state: PasswordState::Pending,
            });
        }
        if job.password_returned {
            return Ok(JobView {
                job,
                admin_password: None,
                password_state: PasswordState::AlreadyReturned,
            });
        }
        if !deliver {
            // Listed only: says it is still to be collected (or lost).
            let state = if self
                .passwords
                .0
                .lock()
                .is_ok_and(|m| m.contains_key(id.as_str()))
            {
                PasswordState::Pending
            } else {
                PasswordState::NotAvailable
            };
            return Ok(JobView {
                job,
                admin_password: None,
                password_state: state,
            });
        }
        let Some(pw) = self.passwords.take(id.as_str()) else {
            return Ok(JobView {
                job,
                admin_password: None,
                password_state: PasswordState::NotAvailable,
            });
        };
        job.password_returned = true;
        if let Err(e) = self.store.save_job(&job) {
            self.passwords.give_back(id.as_str(), pw);
            return Err(e);
        }
        info!(job = %id, tenant = %job.tenant, "administrator password handed out");
        Ok(JobView {
            job,
            admin_password: Some(pw),
            password_state: PasswordState::Included,
        })
    }

    /// At start-up: every job left running is rolled back (`interrupted`);
    /// secret files of jobs that are over are removed.
    pub async fn resume_all(&self) -> Result<usize> {
        self.store.init()?;
        let running = self.running_jobs()?;
        for j in &running {
            let id = AppJobId::parse(&j.id)?;
            warn!(job = %id, tenant = %j.tenant, step = %j.step, "app job was interrupted; rolling it back");
            job::spawn_rollback(
                self.clone(),
                id,
                "interrupted",
                "the engine restarted while the job ran; nothing of it was kept, try again",
            );
        }
        let live: Vec<String> = running.iter().map(|j| j.id.clone()).collect();
        for path in self.store.secret_files()? {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if !live.iter().any(|id| name.starts_with(&format!("{id}."))) {
                crate::fsutil::remove_if_exists(&path)?;
            }
        }
        Ok(running.len())
    }

    // --- installations ---------------------------------------------------------

    fn installation(&self, tenant: &Username, id: &str) -> Result<InstallationRecord> {
        let id = InstallationId::parse(id)?;
        self.store
            .load_installation(&id)?
            .filter(|i| i.tenant == tenant.as_str())
            .ok_or_else(|| {
                Error::app(
                    AppCode::InstallationNotFound,
                    format!("no installation {id}"),
                )
            })
    }

    fn ready(rec: &InstallationRecord) -> Result<()> {
        if rec.state != InstallationState::Ready {
            return Err(Error::app(
                AppCode::InstallationBusy,
                format!("the installation {} is being installed or removed", rec.id),
            ));
        }
        Ok(())
    }

    /// The version as the installation's files say now (as the account).
    async fn read_version(&self, tenant: &str, dir: &str, app: &App) -> String {
        let Ok(path) = FilePath::parse(dir, "dir").and_then(|d| {
            let mut p = d;
            for c in app.version_file.split('/') {
                p = p.join(c, "dir")?;
            }
            Ok(p)
        }) else {
            return String::new();
        };
        match self
            .files
            .read(tenant, path.as_str(), 0, VERSION_FILE_MAX)
            .await
        {
            Ok(r) => {
                catalogue::parse_wp_version(&String::from_utf8_lossy(&r.data)).unwrap_or_default()
            }
            Err(_) => String::new(),
        }
    }

    /// The account's installations ("N of M"), and with `include_found`
    /// WordPress folders the engine did not install.
    pub async fn list(
        &self,
        tenant: &str,
        include_found: bool,
    ) -> Result<(Vec<InstallationView>, u32, u32)> {
        let name = Username::parse_field(tenant, "tenant")?;
        let t = self.tenant(&name, false)?;
        let mut recs: Vec<InstallationRecord> = self
            .store
            .list_installations()?
            .into_iter()
            .filter(|i| i.tenant == t.username)
            .collect();
        recs.sort_by(|a, b| (&a.domain, &a.path).cmp(&(&b.domain, &b.path)));
        let count = u32::try_from(recs.len()).unwrap_or(u32::MAX);
        let mut out = Vec::new();
        for rec in &recs {
            let app = catalogue::find(&rec.app).unwrap_or(catalogue::WORDPRESS);
            let version = if rec.state == InstallationState::Ready {
                self.read_version(&t.username, &rec.dir, &app).await
            } else {
                String::new()
            };
            out.push(InstallationView {
                tenant: rec.tenant.clone(),
                app: rec.app.clone(),
                domain: rec.domain.clone(),
                path: rec.path.clone(),
                url: rec.url.clone(),
                version: if version.is_empty() {
                    rec.app_version.clone()
                } else {
                    version
                },
                record: Some(rec.clone()),
            });
        }
        if include_found {
            out.extend(self.found(&t, &recs).await?);
        }
        Ok((out, count, self.ctx.config.apps.max_per_tenant))
    }

    /// WordPress in the document roots of the account's PHP sites and their
    /// direct folders, not installed by the engine. Read only.
    async fn found(
        &self,
        t: &TenantRecord,
        recs: &[InstallationRecord],
    ) -> Result<Vec<InstallationView>> {
        let app = catalogue::WORDPRESS;
        let mut out = Vec::new();
        let mut seen: Vec<String> = Vec::new();
        for site in self.ctx.store.list_vhosts()? {
            if site.tenant != t.username || !site.php || seen.contains(&site.document_root) {
                continue;
            }
            seen.push(site.document_root.clone());
            let mut candidates = vec![(String::new(), site.document_root.clone())];
            if let Ok((entries, _, _)) = self
                .files
                .list(&t.username, &site.document_root, 0, 1000)
                .await
            {
                for e in entries
                    .iter()
                    .filter(|e| e.kind == Kind::Directory && !e.name.starts_with('.'))
                {
                    if candidates.len() > FOUND_PER_SITE {
                        break;
                    }
                    if SubPath::parse(&e.name).is_ok() {
                        candidates
                            .push((e.name.clone(), format!("{}/{}", site.document_root, e.name)));
                    }
                }
            }
            for (path, dir) in candidates {
                if recs.iter().any(|r| r.dir == dir) {
                    continue;
                }
                let version = self.read_version(&t.username, &dir, &app).await;
                if version.is_empty() {
                    continue;
                }
                let scheme = if site.tls.is_some() { "https" } else { "http" };
                out.push(InstallationView {
                    record: None,
                    tenant: t.username.clone(),
                    app: app.key.to_owned(),
                    domain: site.domain.clone(),
                    url: format!("{scheme}://{}/{path}", site.domain),
                    path,
                    version,
                });
            }
        }
        Ok(out)
    }

    /// Remove an installation the engine made: files as the account, the
    /// database into the trash, the user dropped, the record. Returns
    /// `(removed, trash id)`; `false` when there is no such installation.
    pub async fn remove(&self, tenant: &str, id: &str) -> Result<(bool, String)> {
        let name = Username::parse_field(tenant, "tenant")?;
        let iid = InstallationId::parse(id)?;
        let (t, mut rec) = {
            let _guard = self.ctx.lock.lock().await;
            let t = self.tenant(&name, true)?;
            let Some(rec) = self
                .store
                .load_installation(&iid)?
                .filter(|i| i.tenant == t.username)
            else {
                return Ok((false, String::new()));
            };
            if rec.state == InstallationState::Installing {
                return Err(Error::app(
                    AppCode::InstallationBusy,
                    format!("the installation {iid} is still being installed"),
                ));
            }
            (t, rec)
        };
        if rec.state != InstallationState::Removing {
            rec.state = InstallationState::Removing;
            self.store.save_installation(&rec)?;
        }
        info!(tenant = %t.username, installation = %iid, "removing app installation");
        let dir = FilePath::parse(&rec.dir, "dir")?;
        let staging = format!("{STAGING_PREFIX}{}", rec.job);
        job::clear_files(
            self,
            &t,
            iid.as_str(),
            &dir,
            Some(rec.entries.clone()),
            &staging,
            rec.created_dir,
        )
        .await?;
        let db = crate::db::DbService::new(self.ctx.clone());
        if !rec.db_user.is_empty() {
            db.delete_user(&rec.db_user).await?;
        }
        let mut trash = String::new();
        if !rec.database.is_empty() {
            if let crate::db::trash::Deleted::Trashed(t) = db.delete_database(&rec.database).await?
            {
                trash.clone_from(&t.id);
            }
        }
        self.store.delete_installation(&iid)?;
        info!(tenant = %t.username, installation = %iid, trash = %trash, "app installation removed");
        // Its folder's front controller goes too (best effort: the
        // installation is gone; a folder left over only sends requests below
        // it to a missing index.php).
        if let Ok(domain) = Domain::parse(&rec.domain) {
            let web = crate::webtools::WebToolsService::new(self.ctx.clone());
            let url_path = if rec.path.is_empty() {
                String::new()
            } else {
                format!("/{}", rec.path)
            };
            if let Err(e) = web.app_removed(&domain, &url_path).await {
                warn!(tenant = %t.username, installation = %iid, error = %e, "could not remove the application folder of a removed installation");
            }
        }
        Ok((true, trash))
    }

    /// A new administrator password, set as the account, returned once.
    pub async fn reset_password(&self, tenant: &str, id: &str) -> Result<(String, String)> {
        let name = Username::parse_field(tenant, "tenant")?;
        let t = self.tenant(&name, true)?;
        let rec = self.installation(&name, id)?;
        Self::ready(&rec)?;
        let pw = crate::mail::ops::random_alnum(ADMIN_PASSWORD_LEN)?;
        let dir = t.home.join(&rec.dir);
        let script = scripts::reset_script(&scripts::ResetParams {
            dir: crate::nginx::safe_path_str(&dir)?,
            user: &rec.admin_user,
            password: &pw,
        })?;
        let rid = format!("reset{}", millis());
        let input = self
            .store
            .secret_path(&AppJobId::from_millis(millis()), "php");
        let o = units::run(
            &self.ctx,
            &t,
            units::Program::Php,
            &rid,
            &input,
            script.as_bytes(),
        )
        .await?;
        if !o.ok {
            let code = if o.code == "admin_user_not_found" {
                AppCode::AdminUserNotFound
            } else if o.code == "target_symlink" {
                AppCode::TargetSymlink
            } else {
                AppCode::ScriptFailed
            };
            return Err(Error::app(
                code,
                if o.message.is_empty() {
                    "the reset failed".to_owned()
                } else {
                    o.message
                },
            ));
        }
        info!(tenant = %t.username, installation = %rec.id, "administrator password reset");
        Ok((rec.admin_user, pw))
    }

    /// Automatic updates on (the must-use plugin) or off (WordPress's default).
    pub async fn set_auto_updates(
        &self,
        tenant: &str,
        id: &str,
        on: bool,
    ) -> Result<InstallationView> {
        let name = Username::parse_field(tenant, "tenant")?;
        let t = self.tenant(&name, true)?;
        let mut rec = self.installation(&name, id)?;
        Self::ready(&rec)?;
        job::write_auto_updates(self, &t, &rec, on).await?;
        rec.auto_updates = on;
        self.store.save_installation(&rec)?;
        info!(tenant = %t.username, installation = %rec.id, on, "automatic updates changed");
        let app = catalogue::find(&rec.app).unwrap_or(catalogue::WORDPRESS);
        let version = self.read_version(&t.username, &rec.dir, &app).await;
        Ok(InstallationView {
            tenant: rec.tenant.clone(),
            app: rec.app.clone(),
            domain: rec.domain.clone(),
            path: rec.path.clone(),
            url: rec.url.clone(),
            version,
            record: Some(rec),
        })
    }
}

// --- lifecycle hooks (the caller holds the mutation lock) ------------------------

/// Suspension: the account's running job is stopped; its driver rolls it
/// back with `account_suspended`.
pub async fn stop_tenant_jobs(ctx: &Ctx, tenant: &TenantRecord) -> Result<()> {
    let store = AppStore::new(&ctx.config);
    for mut j in store.list_jobs()? {
        if j.tenant != tenant.username || j.state != JobState::Running {
            continue;
        }
        "account_suspended".clone_into(&mut j.stopped);
        store.save_job(&j)?;
        units::stop_all(ctx, &j.id).await;
        info!(job = %j.id, tenant = %tenant.username, "app job stopped: the account was suspended");
    }
    Ok(())
}

/// `DeleteTenant` and `RemoveVirtualHost` wait for a running app job.
pub fn refuse_while_running(ctx: &Ctx, tenant: &str, domain: Option<&str>) -> Result<()> {
    let store = AppStore::new(&ctx.config);
    for j in store.list_jobs()? {
        let running = matches!(j.state, JobState::Running | JobState::CleaningUp);
        if running && j.tenant == tenant && domain.is_none_or(|d| d == j.domain) {
            return Err(Error::app(
                AppCode::JobRunning,
                format!("the app job {} of '{tenant}' is still running", j.id),
            ));
        }
    }
    Ok(())
}

/// A site is removed: its installation records go (the files stay in the
/// home and the database stays the account's — both are customer data).
pub fn site_removed(ctx: &Ctx, domain: &Domain) -> Result<()> {
    let store = AppStore::new(&ctx.config);
    for i in store.list_installations()? {
        if i.domain == domain.as_str() {
            store.delete_installation(&InstallationId::parse(&i.id)?)?;
            info!(installation = %i.id, %domain, "app installation record removed with its site");
        }
    }
    Ok(())
}

/// The account is being deleted with everything it has: running jobs are
/// stopped (no rollback: everything goes) and every record is forgotten.
pub async fn forget_tenant(ctx: &Ctx, tenant: &Username) -> Result<()> {
    let store = AppStore::new(&ctx.config);
    for j in store.list_jobs()? {
        if j.tenant == tenant.as_str() {
            if matches!(j.state, JobState::Running | JobState::CleaningUp) {
                units::stop_all(ctx, &j.id).await;
            }
            store.delete_job(&AppJobId::parse(&j.id)?)?;
        }
    }
    for i in store.list_installations()? {
        if i.tenant == tenant.as_str() {
            store.delete_installation(&InstallationId::parse(&i.id)?)?;
        }
    }
    Ok(())
}

/// The account's installations, for the backup's `records.json`.
pub fn records_of(ctx: &Ctx, tenant: &str) -> Result<Vec<InstallationRecord>> {
    let mut v: Vec<InstallationRecord> = AppStore::new(&ctx.config)
        .list_installations()?
        .into_iter()
        .filter(|i| i.tenant == tenant)
        .collect();
    v.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(v)
}

// --- reconcile --------------------------------------------------------------------

/// Differences between the apps records and the host. Read-only. The
/// caller holds the mutation lock.
pub async fn drifts(ctx: &Ctx) -> Result<Vec<Drift>> {
    let store = AppStore::new(&ctx.config);
    let mut out = Vec::new();
    let jobs = store.list_jobs()?;
    let running = |id: &str| {
        jobs.iter()
            .any(|j| j.id == id && matches!(j.state, JobState::Running | JobState::CleaningUp))
    };
    let files = FileService::new(ctx.clone());
    for i in store.list_installations()? {
        let subject = format!("{} {} /{}", i.tenant, i.domain, i.path);
        let mut problems = Vec::new();
        if i.state != InstallationState::Ready && !running(&i.job) {
            problems.push(match i.state {
                InstallationState::Removing => {
                    "its removal was interrupted; repeat RemoveAppInstallation".to_owned()
                }
                _ => "its installation was interrupted".to_owned(),
            });
        }
        let site = Domain::parse(&i.domain)
            .ok()
            .and_then(|d| ctx.store.load_vhost(&d).ok().flatten());
        if site.is_none_or(|s| s.tenant != i.tenant) {
            problems.push("its site is gone".to_owned());
        }
        if i.state == InstallationState::Ready {
            if let Ok(name) = crate::validate::DbName::parse(&i.database, "database") {
                if !ctx
                    .store
                    .load_database(&name)?
                    .is_some_and(|d| d.state == DbState::Ready)
                {
                    problems.push(format!("its database {} is gone", i.database));
                }
            }
            if let Ok(name) = crate::validate::DbName::parse(&i.db_user, "database user") {
                if ctx.store.load_db_user(&name)?.is_none() {
                    problems.push(format!("its database user {} is gone", i.db_user));
                }
            }
            let probe = format!("{}/{}", i.dir, catalogue::WORDPRESS.version_file);
            if let Err(Error::FileRefused {
                fault: Fault::NotFound,
                ..
            }) = files.stat(&i.tenant, &probe).await
            {
                problems.push(format!(
                    "its folder no longer holds {}",
                    catalogue::WORDPRESS.version_file
                ));
            }
        }
        if !problems.is_empty() {
            out.push(Drift::new(
                DriftKind::AppInstallationDrift,
                subject,
                problems.join("; "),
            ));
        }
    }
    out.extend(cache_drifts(ctx, &store, &jobs).await?);
    Ok(out)
}

async fn cache_drifts(ctx: &Ctx, store: &AppStore, jobs: &[JobRecord]) -> Result<Vec<Drift>> {
    use std::os::unix::fs::MetadataExt as _;
    let cfg = &ctx.config.apps;
    let mut out = Vec::new();
    let mut push = |subject: String, detail: &str| {
        out.push(Drift::new(DriftKind::AppCacheDrift, subject, detail));
    };
    let Some(user) = ctx.sys.user_by_name(&cfg.user).await? else {
        return Ok(out);
    };
    // The daemon's own account: root in production.
    let root = nix::unistd::geteuid().as_raw();
    let expect = [
        (cfg.dir.clone(), root, 0o755),
        (cfg.download_dir(), user.uid, 0o700),
        (cfg.verified_dir(), root, 0o755),
    ];
    for (dir, uid, mode) in expect {
        match std::fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() && m.uid() == uid && m.mode() & 0o7777 == mode => {}
            Ok(_) => push(dir.display().to_string(), "wrong owner, mode or type"),
            Err(_) => {}
        }
    }
    let busy = jobs
        .iter()
        .any(|j| matches!(j.state, JobState::Running | JobState::CleaningUp));
    if let Ok(names) = crate::fsutil::list_entry_names(&cfg.verified_dir()) {
        for n in names {
            let p = cfg.verified_dir().join(&n);
            let ok = std::fs::symlink_metadata(&p)
                .is_ok_and(|m| m.is_file() && m.uid() == root && m.mode() & 0o022 == 0);
            if !(ok || n.starts_with('.') && busy) {
                push(p.display().to_string(), "not a root-owned verified release");
            }
        }
    }
    if !busy {
        if let Ok(names) = crate::fsutil::list_entry_names(&cfg.download_dir()) {
            for n in names {
                push(
                    cfg.download_dir().join(n).display().to_string(),
                    "a download left behind",
                );
            }
        }
        for p in store.secret_files()? {
            push(
                p.display().to_string(),
                "an installer input file left behind",
            );
        }
    }
    Ok(out)
}
