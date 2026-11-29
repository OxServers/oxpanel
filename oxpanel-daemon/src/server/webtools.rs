//! gRPC surface of the web tools (engine 0.4.0): redirects, custom error
//! pages, password-protected folders, IP blocker. Wire ↔ domain conversions
//! and the bodies of their RPCs (the trait methods in `server.rs` delegate
//! here). Passwords are never logged.

use tonic::{Request, Response, Status};
use tracing::info;

use super::{fail, Engine};
use crate::auth::Scope;
use crate::webtools::{
    self as wt, IpBlockEntry, PageState, ProtectedFolder, RawRule, RedirectKind, RedirectRule,
};
use oxpanel_proto::v1 as pb;

/// A list length on the wire (all are bounded far below `u32::MAX`).
pub(super) fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// The limits, for `HostInfo`.
pub(super) fn limits() -> pb::WebToolLimits {
    pb::WebToolLimits {
        max_redirects: count(wt::MAX_REDIRECTS),
        max_protected_folders: count(wt::MAX_FOLDERS),
        max_folder_users: count(wt::MAX_FOLDER_USERS),
        max_ip_block_entries: count(wt::MAX_IP_ENTRIES),
        max_error_page_bytes: count(wt::ERROR_PAGE_MAX_BYTES),
        error_page_codes: wt::ERROR_PAGE_CODES.iter().map(|c| u32::from(*c)).collect(),
    }
}

fn kind_from(k: i32) -> Option<RedirectKind> {
    match pb::RedirectKind::try_from(k) {
        Ok(pb::RedirectKind::Exact) => Some(RedirectKind::Exact),
        Ok(pb::RedirectKind::Prefix) => Some(RedirectKind::Prefix),
        Ok(pb::RedirectKind::Site) => Some(RedirectKind::Site),
        _ => None,
    }
}

fn rule_to(r: &RedirectRule) -> pb::RedirectRule {
    pb::RedirectRule {
        kind: match r.kind {
            RedirectKind::Exact => pb::RedirectKind::Exact,
            RedirectKind::Prefix => pb::RedirectKind::Prefix,
            RedirectKind::Site => pb::RedirectKind::Site,
        }
        .into(),
        source: r.source.clone(),
        target: r.target.clone(),
        status: u32::from(r.status),
        keep_path: r.keep_path,
        keep_query: r.keep_query,
        note: r.note.clone(),
    }
}

fn redirect_list(domain: String, rules: &[RedirectRule], changed: bool) -> pb::RedirectList {
    pb::RedirectList {
        domain,
        rules: rules.iter().map(rule_to).collect(),
        max_rules: count(wt::MAX_REDIRECTS),
        changed,
    }
}

fn page_list(domain: String, pages: &[PageState], changed: bool) -> pb::ErrorPageList {
    pb::ErrorPageList {
        domain,
        pages: pages
            .iter()
            .map(|p| pb::ErrorPage {
                code: u32::from(p.code),
                path: p.path.clone(),
                present: p.present,
                size_bytes: p.size,
            })
            .collect(),
        supported_codes: wt::ERROR_PAGE_CODES.iter().map(|c| u32::from(*c)).collect(),
        max_bytes: count(wt::ERROR_PAGE_MAX_BYTES),
        changed,
    }
}

/// Folders without the hashes (never returned).
fn folder_list(
    domain: String,
    folders: &[ProtectedFolder],
    changed: bool,
) -> pb::ProtectedFolderList {
    pb::ProtectedFolderList {
        domain,
        folders: folders
            .iter()
            .map(|f| pb::ProtectedFolder {
                path: f.path.clone(),
                realm: f.realm.clone(),
                enabled: f.enabled,
                users: f
                    .users
                    .iter()
                    .map(|u| pb::ProtectedFolderUser {
                        name: u.name.clone(),
                    })
                    .collect(),
            })
            .collect(),
        max_folders: count(wt::MAX_FOLDERS),
        max_users_per_folder: count(wt::MAX_FOLDER_USERS),
        changed,
    }
}

fn ip_list(domain: String, entries: &[IpBlockEntry], changed: bool) -> pb::IpBlocklist {
    pb::IpBlocklist {
        domain,
        entries: entries
            .iter()
            .map(|e| pb::IpBlockEntry {
                cidr: e.cidr.clone(),
                note: e.note.clone(),
            })
            .collect(),
        max_entries: count(wt::MAX_IP_ENTRIES),
        changed,
    }
}

impl Engine {
    pub(super) fn list_redirects_rpc(
        &self,
        req: Request<pb::ListRedirectsRequest>,
    ) -> Result<Response<pb::RedirectList>, Status> {
        const RPC: &str = "ListRedirects";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let rules = self
            .web
            .list_redirects(&r.domain)
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(redirect_list(r.domain, &rules, false)))
    }

    pub(super) async fn set_redirects_rpc(
        &self,
        req: Request<pb::SetRedirectsRequest>,
    ) -> Result<Response<pb::RedirectList>, Status> {
        const RPC: &str = "SetRedirects";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, rules = r.rules.len(), "request");
        let raw: Vec<RawRule> = r
            .rules
            .into_iter()
            .map(|x| RawRule {
                kind: kind_from(x.kind),
                source: x.source,
                target: x.target,
                status: x.status,
                keep_path: x.keep_path,
                keep_query: x.keep_query,
                note: x.note,
            })
            .collect();
        let (rules, changed) = self
            .web
            .set_redirects(&r.domain, &raw)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(redirect_list(r.domain, &rules, changed)))
    }

    pub(super) async fn get_error_pages_rpc(
        &self,
        req: Request<pb::GetErrorPagesRequest>,
    ) -> Result<Response<pb::ErrorPageList>, Status> {
        const RPC: &str = "GetErrorPages";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let pages = self
            .web
            .error_pages(&r.domain)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(page_list(r.domain, &pages, false)))
    }

    pub(super) async fn set_error_page_rpc(
        &self,
        req: Request<pb::SetErrorPageRequest>,
    ) -> Result<Response<pb::ErrorPageList>, Status> {
        const RPC: &str = "SetErrorPage";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, code = r.code, bytes = r.html.len(), "request");
        let (pages, changed) = self
            .web
            .set_error_page(&r.domain, r.code, &r.html)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(page_list(r.domain, &pages, changed)))
    }

    pub(super) async fn reset_error_page_rpc(
        &self,
        req: Request<pb::ResetErrorPageRequest>,
    ) -> Result<Response<pb::ErrorPageList>, Status> {
        const RPC: &str = "ResetErrorPage";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, code = r.code, "request");
        let (pages, changed) = self
            .web
            .reset_error_page(&r.domain, r.code)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(page_list(r.domain, &pages, changed)))
    }

    pub(super) fn list_protected_folders_rpc(
        &self,
        req: Request<pb::ListProtectedFoldersRequest>,
    ) -> Result<Response<pb::ProtectedFolderList>, Status> {
        const RPC: &str = "ListProtectedFolders";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let folders = self
            .web
            .folders(&r.domain)
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(folder_list(r.domain, &folders, false)))
    }

    pub(super) async fn put_protected_folder_rpc(
        &self,
        req: Request<pb::PutProtectedFolderRequest>,
    ) -> Result<Response<pb::ProtectedFolderList>, Status> {
        const RPC: &str = "PutProtectedFolder";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, path = %r.path.escape_debug(), disabled = r.disabled, "request");
        let (folders, changed) = self
            .web
            .put_folder(&r.domain, &r.path, &r.realm, r.disabled)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(folder_list(r.domain, &folders, changed)))
    }

    pub(super) async fn remove_protected_folder_rpc(
        &self,
        req: Request<pb::RemoveProtectedFolderRequest>,
    ) -> Result<Response<pb::ProtectedFolderList>, Status> {
        const RPC: &str = "RemoveProtectedFolder";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, path = %r.path.escape_debug(), "request");
        let (folders, changed) = self
            .web
            .remove_folder(&r.domain, &r.path)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(folder_list(r.domain, &folders, changed)))
    }

    pub(super) async fn put_protected_folder_user_rpc(
        &self,
        req: Request<pb::PutProtectedFolderUserRequest>,
    ) -> Result<Response<pb::ProtectedFolderList>, Status> {
        const RPC: &str = "PutProtectedFolderUser";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        // Never the password.
        info!(rpc = RPC, peer, domain = %r.domain, path = %r.path.escape_debug(), user = %r.user.escape_debug(), "request");
        let (folders, changed) = self
            .web
            .put_folder_user(&r.domain, &r.path, &r.user, &r.password)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(folder_list(r.domain, &folders, changed)))
    }

    pub(super) async fn remove_protected_folder_user_rpc(
        &self,
        req: Request<pb::RemoveProtectedFolderUserRequest>,
    ) -> Result<Response<pb::ProtectedFolderList>, Status> {
        const RPC: &str = "RemoveProtectedFolderUser";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, path = %r.path.escape_debug(), user = %r.user.escape_debug(), "request");
        let (folders, changed) = self
            .web
            .remove_folder_user(&r.domain, &r.path, &r.user)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(folder_list(r.domain, &folders, changed)))
    }

    pub(super) fn get_ip_blocklist_rpc(
        &self,
        req: Request<pb::GetIpBlocklistRequest>,
    ) -> Result<Response<pb::IpBlocklist>, Status> {
        const RPC: &str = "GetIpBlocklist";
        let peer = self.authorise(&req, RPC, Scope::Read)?;
        let r = req.into_inner();
        let entries = self
            .web
            .ip_blocklist(&r.domain)
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(ip_list(r.domain, &entries, false)))
    }

    pub(super) async fn set_ip_blocklist_rpc(
        &self,
        req: Request<pb::SetIpBlocklistRequest>,
    ) -> Result<Response<pb::IpBlocklist>, Status> {
        const RPC: &str = "SetIpBlocklist";
        let peer = self.authorise(&req, RPC, Scope::VHost)?;
        let r = req.into_inner();
        info!(rpc = RPC, peer, domain = %r.domain, entries = r.entries.len(), block_everyone = r.block_everyone, "request");
        let raw: Vec<(String, String)> = r.entries.into_iter().map(|e| (e.cidr, e.note)).collect();
        let (entries, changed) = self
            .web
            .set_ip_blocklist(&r.domain, &raw, r.block_everyone)
            .await
            .map_err(|e| fail(RPC, &peer, e))?;
        Ok(Response::new(ip_list(r.domain, &entries, changed)))
    }
}
