//! `oxpanel-ctl db-browser …`: the database browser (phpMyAdmin with single
//! sign-on) — its state, and an account's sessions.

use std::process::ExitCode;

use clap::Subcommand;
use tonic::transport::Channel;

use oxpanel_proto::v1 as pb;
use oxpanel_proto::v1::ox_panel_engine_client::OxPanelEngineClient;

use crate::emit;

#[derive(Subcommand, Debug)]
pub(crate) enum DbBrowserCmd {
    /// Whether the database browser is offered, under which name, and why not.
    Status,
    /// Open a session for an account: prints the sign-on URL and the token
    /// (shown once; POST it as the form field "token" within two minutes).
    Open {
        #[arg(long)]
        tenant: String,
    },
    /// The live sessions of an account (all accounts without --tenant).
    Sessions {
        #[arg(long, default_value = "")]
        tenant: String,
    },
    /// End an account's sessions (or one, with --session).
    Close {
        #[arg(long)]
        tenant: String,
        #[arg(long, default_value = "")]
        session: String,
    },
}

fn secs(t: Option<&prost_types::Timestamp>) -> i64 {
    t.map_or(0, |t| t.seconds)
}

fn print_session(s: &pb::DatabaseBrowserSession) {
    emit(&format!(
        "session={} tenant={} created={} claim_by={} expires={} claimed={} databases={}",
        s.id,
        s.tenant,
        secs(s.created_at.as_ref()),
        secs(s.claim_by.as_ref()),
        secs(s.expires_at.as_ref()),
        s.claimed,
        s.databases.join(",")
    ));
}

/// `host info` and `db-browser status`.
pub(crate) fn print_info(i: &pb::DatabaseBrowserInfo) {
    emit(&format!(
        "db_browser={} available={} host_name={} certificate_ready={} session_minutes={} max_sessions={} upload_max_mb={}",
        i.enabled,
        i.available,
        if i.host_name.is_empty() { "-" } else { &i.host_name },
        i.certificate_ready,
        i.session_minutes,
        i.max_sessions_per_account,
        i.upload_max_mb
    ));
    if !i.url.is_empty() {
        emit(&format!("db_browser_url={}", i.url));
    }
    if !i.reason.is_empty() {
        emit(&format!("db_browser_reason={}", i.reason));
    }
}

pub(crate) async fn run_db_browser(
    c: &mut OxPanelEngineClient<Channel>,
    cmd: DbBrowserCmd,
) -> Result<ExitCode, tonic::Status> {
    match cmd {
        DbBrowserCmd::Status => {
            let i = c
                .get_host_info(pb::GetHostInfoRequest {})
                .await?
                .into_inner();
            print_info(&i.db_browser.unwrap_or_default());
        }
        DbBrowserCmd::Open { tenant } => {
            let r = c
                .open_database_browser(pb::OpenDatabaseBrowserRequest { tenant })
                .await?
                .into_inner();
            emit(&format!("url={}", r.url));
            emit(&format!("token={}", r.token));
            emit(&format!(
                "sessions={} of {}",
                r.sessions_open, r.sessions_max
            ));
            if let Some(s) = &r.session {
                print_session(s);
            }
        }
        DbBrowserCmd::Sessions { tenant } => {
            let r = c
                .list_database_browser_sessions(pb::ListDatabaseBrowserSessionsRequest { tenant })
                .await?
                .into_inner();
            emit(&format!(
                "sessions={} max_per_account={} minutes={}",
                r.sessions.len(),
                r.sessions_max,
                r.session_minutes
            ));
            for s in &r.sessions {
                print_session(s);
            }
        }
        DbBrowserCmd::Close { tenant, session } => {
            let r = c
                .close_database_browser_sessions(pb::CloseDatabaseBrowserSessionsRequest {
                    tenant,
                    session_id: session,
                })
                .await?
                .into_inner();
            emit(&format!("closed={}", r.closed));
        }
    }
    Ok(ExitCode::SUCCESS)
}
