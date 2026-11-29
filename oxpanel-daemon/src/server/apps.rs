//! gRPC surface of the one-click apps (engine 0.4.0): wire ↔ domain
//! conversions and the bodies of the RPCs (the trait methods in
//! `server.rs` delegate here). Passwords are never logged.

use tonic::{Request, Response, Status};
use tracing::info;

use super::{detached, fail, timestamp, Engine};
use crate::apps::store::{InstallationState, JobState};
use crate::apps::{InstallRequest, InstallationView, JobView, PasswordState};
use crate::auth::Scope;
use oxpanel_proto::v1 as pb;

fn job_to(v: JobView) -> pb::AppJob {
    let j = v.job;
    let state = match j.state {
        JobState::Running | JobState::CleaningUp => pb::AppJobState::Running,
        JobState::Succeeded => pb::AppJobState::Succeeded,
        JobState::Failed => pb::AppJobState::Failed,
    };
    let password_state = match v.password_state {
        PasswordState::Pending => pb::AdminPasswordState::Pending,
        PasswordState::Included => pb::AdminPasswordState::Included,
        PasswordState::AlreadyReturned => pb::AdminPasswordState::AlreadyReturned,
        PasswordState::NotAvailable => pb::AdminPasswordState::NotAvailable,
    };
    let succeeded = j.state == JobState::Succeeded;
    let admin_url = format!("{}/wp-admin/", j.url.trim_end_matches('/'));
    pb::AppJob {
        id: j.id,
        tenant: j.tenant,
        app: j.app,
        domain: j.domain,
        path: j.path,
        state: state.into(),
        step: j.step,
        percent: j.percent,
        code: j.code,
        message: j.message,
        installation_id: if succeeded {
            j.installation
        } else {
            String::new()
        },
        admin_user: j.admin_user,
        admin_password: v.admin_password.unwrap_or_default(),
        admin_password_state: password_state.into(),
        url: j.url,
        admin_url,
        version: j.app_version,
        started_at: Some(timestamp(j.started_at_unix)),
        finished_at: (j.finished_at_unix > 0).then(|| timestamp(j.finished_at_unix)),
    }
}

fn installation_to(v: InstallationView) -> pb::AppInstallation {
    let mut out = pb::AppInstallation {
        tenant: v.tenant,
        app: v.app,
        domain: v.domain,
        path: v.path,
        url: v.url,
        version: v.version,
        state: pb::AppInstallationState::Found.into(),
        ..pb::AppInstallation::default()
    };
    if let Some(r) = v.record {
        out.id = r.id;
        out.database = r.database;
        out.database_user = r.db_user;
        out.admin_user = r.admin_user;
        out.auto_updates = r.auto_updates;
        out.managed = true;
        out.state = match r.state {
            InstallationState::Installing => pb::AppInstallationState::Installing,
            InstallationState::Ready => pb::AppInstallationState::Ready,
            InstallationState::Removing => pb::AppInstallationState::Removing,
        }
        .into();
        out.installed_at = Some(timestamp(r.created_at_unix));
        out.locale = r.locale;
    }
    out
}

impl Engine {
    pub(super) async fn list_app_catalog_rpc(
        &self,
        req: Request<pb::ListAppCatalogRequest>,
    ) -> Result<Response<pb::ListAppCatalogResponse>, Status> {
        const RPC: &str = "ListAppCatalog";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let (apps, unavailable) = self
            .apps
            .catalogue()
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListAppCatalogResponse {
            apps: apps
                .into_iter()
                .map(|(a, source)| pb::AppCatalogEntry {
                    app: a.key.to_owned(),
                    name: a.name.to_owned(),
                    description: a.description.to_owned(),
                    min_php: a.min_php.to_owned(),
                    needs_database: a.needs_database,
                    source,
                })
                .collect(),
            available: unavailable.is_none(),
            detail: unavailable.unwrap_or_else(|| "applications can be installed".to_owned()),
        }))
    }

    pub(super) async fn install_app_rpc(
        &self,
        req: Request<pb::InstallAppRequest>,
    ) -> Result<Response<pb::AppJob>, Status> {
        const RPC: &str = "InstallApp";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, app = %r.app, domain = %r.domain, path = %r.path, "request");
        let parsed = InstallRequest::parse(
            &r.tenant,
            &r.app,
            &r.domain,
            &r.path,
            &r.site_title,
            &r.admin_user,
            &r.admin_email,
            &r.locale,
            r.auto_updates,
        )
        .map_err(|e| fail(RPC, &peer, e))?;
        let apps = self.apps.clone();
        let view = detached(async move { apps.install(parsed).await })
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(job_to(view)))
    }

    pub(super) async fn get_app_job_rpc(
        &self,
        req: Request<pb::GetAppJobRequest>,
    ) -> Result<Response<pb::AppJob>, Status> {
        const RPC: &str = "GetAppJob";
        // `vhost`: the answer may carry the administrator password.
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        let view = self
            .apps
            .job(&r.tenant, &r.job_id)
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(job_to(view)))
    }

    pub(super) async fn list_app_jobs_rpc(
        &self,
        req: Request<pb::ListAppJobsRequest>,
    ) -> Result<Response<pb::ListAppJobsResponse>, Status> {
        const RPC: &str = "ListAppJobs";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let jobs = self.apps.jobs(&r.tenant).map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListAppJobsResponse {
            jobs: jobs.into_iter().map(job_to).collect(),
        }))
    }

    pub(super) async fn list_app_installations_rpc(
        &self,
        req: Request<pb::ListAppInstallationsRequest>,
    ) -> Result<Response<pb::ListAppInstallationsResponse>, Status> {
        const RPC: &str = "ListAppInstallations";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let (list, count, max) = self
            .apps
            .list(&r.tenant, r.include_found)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ListAppInstallationsResponse {
            installations: list.into_iter().map(installation_to).collect(),
            count,
            max,
        }))
    }

    pub(super) async fn remove_app_installation_rpc(
        &self,
        req: Request<pb::RemoveAppInstallationRequest>,
    ) -> Result<Response<pb::RemoveAppInstallationResponse>, Status> {
        const RPC: &str = "RemoveAppInstallation";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, installation = %r.installation_id, "request");
        let apps = self.apps.clone();
        let (removed, trash) =
            detached(async move { apps.remove(&r.tenant, &r.installation_id).await })
                .await
                .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::RemoveAppInstallationResponse {
            removed,
            database_trash_id: trash,
        }))
    }

    pub(super) async fn reset_app_admin_password_rpc(
        &self,
        req: Request<pb::ResetAppAdminPasswordRequest>,
    ) -> Result<Response<pb::ResetAppAdminPasswordResponse>, Status> {
        const RPC: &str = "ResetAppAdminPassword";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, installation = %r.installation_id, "request");
        let apps = self.apps.clone();
        let (user, password) =
            detached(async move { apps.reset_password(&r.tenant, &r.installation_id).await })
                .await
                .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::ResetAppAdminPasswordResponse {
            admin_user: user,
            admin_password: password,
        }))
    }

    pub(super) async fn set_app_auto_updates_rpc(
        &self,
        req: Request<pb::SetAppAutoUpdatesRequest>,
    ) -> Result<Response<pb::AppInstallation>, Status> {
        const RPC: &str = "SetAppAutoUpdates";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant, installation = %r.installation_id, enabled = r.enabled, "request");
        let apps = self.apps.clone();
        let view = detached(async move {
            apps.set_auto_updates(&r.tenant, &r.installation_id, r.enabled)
                .await
        })
        .await
        .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(installation_to(view)))
    }
}
