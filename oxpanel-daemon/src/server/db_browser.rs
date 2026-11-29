//! gRPC surface of the database browser: wire ↔ domain conversions and the
//! bodies of the RPCs (the trait methods in `server.rs` delegate here).
//! The token is never logged.

use tonic::{Request, Response, Status};
use tracing::info;

use super::{fail, timestamp, Engine};
use crate::auth::Scope;
use crate::db_browser::{DbBrowserService, Info, SessionView};
use oxpanel_proto::v1 as pb;

pub(super) fn info_to(i: Info) -> pb::DatabaseBrowserInfo {
    pb::DatabaseBrowserInfo {
        enabled: i.enabled,
        available: i.available,
        host_name: i.host_name,
        url: i.url,
        reason: i.reason,
        certificate_ready: i.certificate_ready,
        session_minutes: i.session_minutes,
        max_sessions_per_account: i.max_sessions,
        upload_max_mb: i.upload_mb,
    }
}

fn session_to(s: SessionView) -> pb::DatabaseBrowserSession {
    pb::DatabaseBrowserSession {
        id: s.id,
        tenant: s.tenant,
        created_at: Some(timestamp(s.created_at_unix)),
        claim_by: Some(timestamp(s.claim_by_unix)),
        expires_at: Some(timestamp(s.expires_at_unix)),
        claimed: s.claimed,
        databases: s.databases,
    }
}

impl Engine {
    fn db_browser(&self) -> DbBrowserService {
        DbBrowserService::new(self.ctx.clone())
    }

    pub(super) async fn open_database_browser_rpc(
        &self,
        req: Request<pb::OpenDatabaseBrowserRequest>,
    ) -> Result<Response<pb::OpenDatabaseBrowserResponse>, Status> {
        const RPC: &str = "OpenDatabaseBrowser";
        // The account's own data, like ReadFile.
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant.escape_debug(), "request");
        let o = self
            .db_browser()
            .open(&r.tenant, &peer)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::OpenDatabaseBrowserResponse {
            url: o.url,
            token: o.token,
            session: Some(session_to(o.session)),
            sessions_open: o.open,
            sessions_max: o.max,
        }))
    }

    pub(super) async fn list_database_browser_sessions_rpc(
        &self,
        req: Request<pb::ListDatabaseBrowserSessionsRequest>,
    ) -> Result<Response<pb::ListDatabaseBrowserSessionsResponse>, Status> {
        const RPC: &str = "ListDatabaseBrowserSessions";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let sessions = self
            .db_browser()
            .list(&r.tenant)
            .map_err(|e| fail(RPC, &peer, e))?;
        let cfg = &self.ctx.config.db_browser;
        Ok(Response::new(pb::ListDatabaseBrowserSessionsResponse {
            sessions: sessions.into_iter().map(session_to).collect(),
            sessions_max: cfg.max_sessions,
            session_minutes: cfg.session_minutes,
        }))
    }

    pub(super) async fn close_database_browser_sessions_rpc(
        &self,
        req: Request<pb::CloseDatabaseBrowserSessionsRequest>,
    ) -> Result<Response<pb::CloseDatabaseBrowserSessionsResponse>, Status> {
        const RPC: &str = "CloseDatabaseBrowserSessions";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, tenant = %r.tenant.escape_debug(), session = %r.session_id.escape_debug(), "request");
        let closed = self
            .db_browser()
            .close(&r.tenant, &r.session_id)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(pb::CloseDatabaseBrowserSessionsResponse {
            closed,
        }))
    }
}
