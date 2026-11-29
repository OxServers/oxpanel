//! `oxpanel-ctl apps …`: one-click applications (WordPress) in an
//! account's PHP sites.

use std::process::ExitCode;
use std::time::Duration;

use clap::{Subcommand, ValueEnum};
use tonic::transport::Channel;

use oxpanel_proto::v1 as pb;
use oxpanel_proto::v1::ox_panel_engine_client::OxPanelEngineClient;

use crate::emit;

#[derive(Subcommand, Debug)]
pub(crate) enum AppsCmd {
    /// The applications that can be installed, and whether this host can.
    Catalog,
    /// Install an application into a folder of a PHP site of the account
    /// (an empty folder, or a new one; "" = the document root). Waits for
    /// the job and prints the administrator password, which is shown once.
    Install {
        #[arg(long)]
        tenant: String,
        #[arg(long, default_value = "wordpress")]
        app: String,
        #[arg(long)]
        domain: String,
        /// Folder below the document root ("" = the document root itself).
        #[arg(long, default_value = "")]
        path: String,
        #[arg(long)]
        title: String,
        #[arg(long)]
        admin_user: String,
        #[arg(long)]
        admin_email: String,
        #[arg(long, default_value = "")]
        locale: String,
        /// Automatic updates of every release, plugin and theme.
        #[arg(long)]
        auto_updates: bool,
        /// Return at once with the job instead of waiting for it.
        #[arg(long)]
        no_wait: bool,
    },
    /// One job (the first call after success carries the password).
    Job {
        #[arg(long)]
        tenant: String,
        job_id: String,
    },
    /// The account's app jobs.
    Jobs {
        #[arg(long)]
        tenant: String,
    },
    /// The account's installations ("N of M").
    List {
        #[arg(long)]
        tenant: String,
        /// Also WordPress folders the engine did not install.
        #[arg(long)]
        found: bool,
    },
    /// Remove an installation: its files, its database into the trash.
    Remove {
        #[arg(long)]
        tenant: String,
        installation_id: String,
    },
    /// A new administrator password (shown once).
    ResetPassword {
        #[arg(long)]
        tenant: String,
        installation_id: String,
    },
    /// Automatic updates on or off.
    AutoUpdates {
        #[arg(long)]
        tenant: String,
        installation_id: String,
        state: OnOff,
    },
}

#[derive(ValueEnum, Debug, Clone, Copy)]
pub(crate) enum OnOff {
    On,
    Off,
}

fn state_name(s: i32) -> &'static str {
    match pb::AppJobState::try_from(s) {
        Ok(pb::AppJobState::Running) => "running",
        Ok(pb::AppJobState::Succeeded) => "succeeded",
        Ok(pb::AppJobState::Failed) => "failed",
        _ => "unknown",
    }
}

fn password_state(s: i32) -> &'static str {
    match pb::AdminPasswordState::try_from(s) {
        Ok(pb::AdminPasswordState::Pending) => "pending",
        Ok(pb::AdminPasswordState::Included) => "included",
        Ok(pb::AdminPasswordState::AlreadyReturned) => "already_returned",
        Ok(pb::AdminPasswordState::NotAvailable) => "not_available",
        _ => "unknown",
    }
}

fn print_job(j: &pb::AppJob) {
    emit(&format!(
        "job={} tenant={} app={} domain={} path=/{} state={} step={} percent={} code={}",
        j.id,
        j.tenant,
        j.app,
        j.domain,
        j.path,
        state_name(j.state),
        j.step,
        j.percent,
        if j.code.is_empty() { "-" } else { &j.code }
    ));
    if !j.message.is_empty() {
        emit(&format!("message={}", j.message));
    }
    if !j.installation_id.is_empty() {
        emit(&format!(
            "installation={} version={} url={} admin_url={} admin_user={}",
            j.installation_id, j.version, j.url, j.admin_url, j.admin_user
        ));
    }
    emit(&format!(
        "admin_password_state={}",
        password_state(j.admin_password_state)
    ));
    if !j.admin_password.is_empty() {
        emit(&format!("admin_password={}", j.admin_password));
    }
}

fn print_installation(i: &pb::AppInstallation) {
    let state = match pb::AppInstallationState::try_from(i.state) {
        Ok(pb::AppInstallationState::Installing) => "installing",
        Ok(pb::AppInstallationState::Ready) => "ready",
        Ok(pb::AppInstallationState::Removing) => "removing",
        Ok(pb::AppInstallationState::Found) => "found",
        _ => "unknown",
    };
    let dash = |s: &str| {
        if s.is_empty() {
            "-".to_owned()
        } else {
            s.to_owned()
        }
    };
    emit(&format!(
        "installation={} app={} domain={} path=/{} state={} managed={} version={} url={} database={} admin_user={} auto_updates={} locale={}",
        dash(&i.id),
        i.app,
        i.domain,
        i.path,
        state,
        i.managed,
        dash(&i.version),
        i.url,
        dash(&i.database),
        dash(&i.admin_user),
        i.auto_updates,
        dash(&i.locale)
    ));
}

pub(crate) async fn run_apps(
    c: &mut OxPanelEngineClient<Channel>,
    cmd: AppsCmd,
) -> Result<ExitCode, tonic::Status> {
    match cmd {
        AppsCmd::Catalog => {
            let r = c
                .list_app_catalog(pb::ListAppCatalogRequest {})
                .await?
                .into_inner();
            emit(&format!("available={} detail={}", r.available, r.detail));
            for a in &r.apps {
                emit(&format!(
                    "app={} name={} min_php={} needs_database={} source={}",
                    a.app, a.name, a.min_php, a.needs_database, a.source
                ));
            }
        }
        cmd @ AppsCmd::Install { .. } => return install(c, cmd).await,
        AppsCmd::Job { tenant, job_id } => {
            let j = c
                .get_app_job(pb::GetAppJobRequest { tenant, job_id })
                .await?
                .into_inner();
            print_job(&j);
        }
        AppsCmd::Jobs { tenant } => {
            let r = c
                .list_app_jobs(pb::ListAppJobsRequest { tenant })
                .await?
                .into_inner();
            for j in &r.jobs {
                print_job(j);
            }
        }
        AppsCmd::List { tenant, found } => {
            let r = c
                .list_app_installations(pb::ListAppInstallationsRequest {
                    tenant,
                    include_found: found,
                })
                .await?
                .into_inner();
            emit(&format!("installations={} max={}", r.count, r.max));
            for i in &r.installations {
                print_installation(i);
            }
        }
        AppsCmd::Remove {
            tenant,
            installation_id,
        } => {
            let r = c
                .remove_app_installation(pb::RemoveAppInstallationRequest {
                    tenant,
                    installation_id,
                })
                .await?
                .into_inner();
            emit(&format!(
                "removed={} database_trash_id={}",
                r.removed,
                if r.database_trash_id.is_empty() {
                    "-"
                } else {
                    &r.database_trash_id
                }
            ));
        }
        AppsCmd::ResetPassword {
            tenant,
            installation_id,
        } => {
            let r = c
                .reset_app_admin_password(pb::ResetAppAdminPasswordRequest {
                    tenant,
                    installation_id,
                })
                .await?
                .into_inner();
            emit(&format!("admin_user={}", r.admin_user));
            emit(&format!("admin_password={}", r.admin_password));
        }
        AppsCmd::AutoUpdates {
            tenant,
            installation_id,
            state,
        } => {
            let i = c
                .set_app_auto_updates(pb::SetAppAutoUpdatesRequest {
                    tenant,
                    installation_id,
                    enabled: matches!(state, OnOff::On),
                })
                .await?
                .into_inner();
            print_installation(&i);
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// `apps install`: start the job and (unless asked not to) wait for it.
async fn install(
    c: &mut OxPanelEngineClient<Channel>,
    cmd: AppsCmd,
) -> Result<ExitCode, tonic::Status> {
    let AppsCmd::Install {
        tenant,
        app,
        domain,
        path,
        title,
        admin_user,
        admin_email,
        locale,
        auto_updates,
        no_wait,
    } = cmd
    else {
        return Ok(ExitCode::SUCCESS);
    };
    let mut j = c
        .install_app(pb::InstallAppRequest {
            tenant: tenant.clone(),
            app,
            domain,
            path,
            site_title: title,
            admin_user,
            admin_email,
            locale,
            auto_updates,
        })
        .await?
        .into_inner();
    while !no_wait && j.state == i32::from(pb::AppJobState::Running) {
        tokio::time::sleep(Duration::from_millis(500)).await;
        j = c
            .get_app_job(pb::GetAppJobRequest {
                tenant: tenant.clone(),
                job_id: j.id.clone(),
            })
            .await?
            .into_inner();
    }
    print_job(&j);
    if j.state == i32::from(pb::AppJobState::Failed) {
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

/// The apps line of `host info`.
pub(crate) fn print_host_apps(i: &pb::HostInfo) {
    emit(&format!(
        "apps_available={} apps_detail={}",
        i.apps_available, i.apps_detail
    ));
}
