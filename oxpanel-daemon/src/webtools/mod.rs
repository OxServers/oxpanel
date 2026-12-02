//! Web tools of a site (engine 0.4.0): redirects, custom error pages,
//! password-protected folders and the IP blocker; engine 0.5.0 adds folders
//! where scripts never run, blocked paths and application folders
//! ([`folders`]).
//!
//! All four change the site's Nginx server block. Their state is one field of
//! the site's record ([`WebTools`] in `VHostRecord::web`), so everything that
//! renders a site from its record — configure, suspension, reconcile, start-up
//! convergence — carries them without further plumbing. What they render is
//! in [`render`]; the reasoning (Nginx's request phases, location precedence,
//! the hash) in `docs/superpowers/specs/2026-11-29-tier1-web-design.md`.
//!
//! Every change: validate, load the site and its account (ready, not
//! suspended), build the new record, write what it needs (password files,
//! an error page as the account), render the server block and activate it
//! (`nginx -t`, rolled back on refusal), remove what is no longer needed, and
//! only then save the record. A repeated request completes an interrupted
//! one; start-up convergence puts the password files back to the records.

pub mod auth;
pub mod error_pages;
pub mod folders;
pub mod render;
pub mod types;

#[cfg(test)]
mod tests;

use serde::{Deserialize, Serialize};
use tracing::info;

use crate::ctx::Ctx;
use crate::error::{Error, Result, WebCode};
use crate::nginx;
use crate::records::{TenantRecord, TenantState, VHostRecord};
use crate::validate::{Domain, Username};
use types::{parse_note, FolderUserName, IpNet, Realm, RedirectTarget, WebPassword, WebPath};

/// Per-site limits (constants; reported in `HostInfo` and in every list).
pub const MAX_REDIRECTS: usize = 100;
pub const MAX_FOLDERS: usize = 20;
pub const MAX_FOLDER_USERS: usize = 100;
pub const MAX_IP_ENTRIES: usize = 500;
pub const ERROR_PAGE_MAX_BYTES: usize = 64 * 1024;
/// The status codes a custom error page can be set for (see the design
/// record for why exactly these).
pub const ERROR_PAGE_CODES: [u16; 7] = [401, 403, 404, 500, 502, 503, 504];
/// bcrypt cost of folder passwords: Nginx verifies on every request that
/// carries credentials, synchronously in its worker (~12 ms at cost 8).
pub const BCRYPT_COST: u32 = 8;

// ---- Records ----------------------------------------------------------------------

/// The web tools of one site (a field of its record).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebTools {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<RedirectRule>,
    /// Codes with a custom page, ascending.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub error_pages: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub folders: Vec<ProtectedFolder>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_block: Vec<IpBlockEntry>,
    /// Engine 0.5.0: `*.php` below any `wp-content/uploads/` of the site is
    /// never run (on for sites created from 0.5.0 on).
    #[serde(default, skip_serializing_if = "is_false")]
    pub wp_uploads_no_scripts: bool,
    /// Engine 0.5.0: folders where `*.php` is never run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_free: Vec<folders::WebFolder>,
    /// Engine 0.5.0: folders and files nobody may fetch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<folders::BlockedPath>,
    /// Engine 0.5.0: folders with a front controller of their own
    /// (`<folder>/index.php`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_folders: Vec<folders::WebFolder>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
fn is_false(b: &bool) -> bool {
    !*b
}

impl WebTools {
    pub fn is_empty(&self) -> bool {
        self.redirects.is_empty()
            && self.error_pages.is_empty()
            && self.folders.is_empty()
            && self.ip_block.is_empty()
            && !self.wp_uploads_no_scripts
            && self.script_free.is_empty()
            && self.blocked.is_empty()
            && self.app_folders.is_empty()
    }

    /// What a site created from engine 0.5.0 on starts with: scripts never
    /// run in WordPress upload folders.
    pub fn new_site() -> Self {
        Self {
            wp_uploads_no_scripts: true,
            ..Self::default()
        }
    }

    /// The same, with the users' password hashes blanked (for backups).
    #[must_use]
    pub fn without_hashes(&self) -> Self {
        let mut out = self.clone();
        for f in &mut out.folders {
            for u in &mut f.users {
                u.hash.clear();
            }
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedirectKind {
    Exact,
    Prefix,
    Site,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedirectRule {
    pub kind: RedirectKind,
    /// Empty for [`RedirectKind::Site`].
    #[serde(default)]
    pub source: String,
    pub target: String,
    pub status: u16,
    #[serde(default)]
    pub keep_path: bool,
    #[serde(default)]
    pub keep_query: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedFolder {
    pub path: String,
    pub realm: String,
    pub enabled: bool,
    #[serde(default)]
    pub users: Vec<FolderUser>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderUser {
    pub name: String,
    /// `$2y$` bcrypt hash; blank in a backup's copy of the record.
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpBlockEntry {
    /// Canonical text ([`IpNet`]'s `Display`).
    pub cidr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// A redirect as requested on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawRule {
    /// `None`: unspecified (refused).
    pub kind: Option<RedirectKind>,
    pub source: String,
    pub target: String,
    pub status: u32,
    pub keep_path: bool,
    pub keep_query: bool,
    pub note: String,
}

/// A custom error page as `GetErrorPages` reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageState {
    pub code: u16,
    /// Relative to the account's home.
    pub path: String,
    pub present: bool,
    pub size: u64,
}

// ---- Validation of whole lists ----------------------------------------------------------

/// A validated redirect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub kind: RedirectKind,
    /// `None` for [`RedirectKind::Site`].
    pub source: Option<WebPath>,
    pub target: RedirectTarget,
    pub status: u16,
    pub keep_path: bool,
    pub keep_query: bool,
}

impl Rule {
    /// Parse a stored or requested rule (the shape only; list-level checks
    /// are in [`check_redirects`]).
    pub fn parse(r: &RedirectRule) -> Result<Self> {
        let target = RedirectTarget::parse_field(&r.target, "target")?;
        let status = match r.status {
            0 => 301,
            s @ (301 | 302 | 307 | 308) => s,
            _ => return Err(Error::invalid("status", "must be 301, 302, 307 or 308")),
        };
        let source = match r.kind {
            RedirectKind::Site => {
                if !r.source.is_empty() {
                    return Err(Error::invalid(
                        "source",
                        "a whole-site redirect has no source",
                    ));
                }
                None
            }
            RedirectKind::Exact => Some(WebPath::parse_usable(&r.source, "source")?),
            RedirectKind::Prefix => {
                let p = WebPath::parse_usable(&r.source, "source")?;
                if p.is_root() {
                    return Err(Error::invalid(
                        "source",
                        "a prefix redirect of '/' is a whole-site redirect (kind SITE)",
                    ));
                }
                Some(p.without_slash())
            }
        };
        if r.keep_path && r.kind == RedirectKind::Exact {
            return Err(Error::invalid(
                "keep_path",
                "only prefix and whole-site redirects have a rest of the path to keep",
            ));
        }
        if (r.keep_path || r.keep_query) && target.has_query() {
            return Err(Error::invalid(
                "target",
                "a target with a query string cannot keep the path or the query",
            ));
        }
        Ok(Self {
            kind: r.kind,
            source,
            target,
            status,
            keep_path: r.keep_path,
            keep_query: r.keep_query,
        })
    }

    /// Whether this rule answers a request for the (normalised) `path`.
    fn matches(&self, path: &str) -> bool {
        match (&self.kind, &self.source) {
            (RedirectKind::Site, _) => true,
            (RedirectKind::Exact, Some(s)) => path == s.as_str(),
            (RedirectKind::Prefix, Some(s)) => {
                path == s.as_str() || path.starts_with(&format!("{}/", s.as_str()))
            }
            _ => false,
        }
    }

    /// Where the rule sends a request for `path` on the same site, if it
    /// stays on the site (`names`): the normalised path.
    fn next_on_site(&self, path: &str, names: &[String]) -> Option<String> {
        let on_site = self
            .target
            .host()
            .is_none_or(|h| names.iter().any(|n| n == h));
        if !on_site {
            return None;
        }
        let mut next = self.target.path().to_owned();
        if self.keep_path {
            let rest = match &self.source {
                Some(s) => path.strip_prefix(s.as_str()).unwrap_or(""),
                None => path,
            };
            next = format!(
                "{}/{}",
                next.trim_end_matches('/'),
                rest.trim_start_matches('/')
            );
        }
        Some(types::normalise_path(&next))
    }
}

/// Every check that needs the whole list and the site: limits, duplicates,
/// exclusivity of a whole-site redirect, overlaps with protected folders,
/// loops, targets the engine serves for something else.
pub(crate) fn check_redirects(
    ctx: &Ctx,
    rules: &[Rule],
    site: &VHostRecord,
    folders: &[ProtectedFolder],
) -> Result<()> {
    if rules.len() > MAX_REDIRECTS {
        return Err(Error::web(
            WebCode::LimitReached,
            format!("at most {MAX_REDIRECTS} redirects per site"),
        ));
    }
    if rules.iter().any(|r| r.kind == RedirectKind::Site) && rules.len() > 1 {
        return Err(Error::web(
            WebCode::SiteRedirectExclusive,
            "a whole-site redirect must be the only redirect of the site",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for r in rules {
        if let Some(s) = &r.source {
            if !seen.insert(s.trimmed().to_owned()) {
                return Err(Error::web(
                    WebCode::RedirectDuplicateSource,
                    format!("'{}' is the source of more than one redirect", s.trimmed()),
                ));
            }
        }
    }
    let folder_paths = folders
        .iter()
        .map(|f| WebPath::parse_field(&f.path, "path"))
        .collect::<Result<Vec<_>>>()?;
    for r in rules {
        for f in &folder_paths {
            let overlap = match &r.source {
                None => true,
                Some(s) => f.is_root() || s.overlaps(f),
            };
            if overlap {
                let what = if r.kind == RedirectKind::Site {
                    WebCode::SiteRedirectExclusive
                } else {
                    WebCode::OverlapsProtectedFolder
                };
                return Err(Error::web(
                    what,
                    format!(
                        "the redirect from '{}' overlaps the protected folder '{f}': a redirect is answered before a password is asked",
                        r.source.as_ref().map_or("/", WebPath::as_str)
                    ),
                ));
            }
        }
    }
    let names: Vec<String> = site.all_names().map(str::to_owned).collect();
    check_loops(rules, &names)?;
    for r in rules {
        if let Some(host) = r.target.host() {
            check_target_host(ctx, host, &site.tenant)?;
        }
    }
    Ok(())
}

/// Follow every rule's own source through the site's rules; coming back to a
/// rule already visited is a loop.
fn check_loops(rules: &[Rule], names: &[String]) -> Result<()> {
    let pick = |path: &str| -> Option<usize> {
        // Nginx: exact first, then the longest prefix.
        let exact = rules.iter().position(|r| {
            r.kind == RedirectKind::Exact && r.source.as_ref().is_some_and(|s| s.as_str() == path)
        });
        exact.or_else(|| {
            rules
                .iter()
                .enumerate()
                .filter(|(_, r)| r.kind != RedirectKind::Exact && r.matches(path))
                .max_by_key(|(_, r)| r.source.as_ref().map_or(0, |s| s.as_str().len()))
                .map(|(i, _)| i)
        })
    };
    for (start, r) in rules.iter().enumerate() {
        let mut path = r.source.as_ref().map_or_else(
            || "/".to_owned(),
            |s| {
                format!(
                    "{}{}",
                    s.as_str(),
                    if r.kind == RedirectKind::Prefix {
                        "/x"
                    } else {
                        ""
                    }
                )
            },
        );
        let mut visited = vec![start];
        let mut current = start;
        for _ in 0..=rules.len() {
            let Some(rule) = rules.get(current) else {
                break;
            };
            let Some(next) = rule.next_on_site(&path, names) else {
                break;
            };
            let Some(hit) = pick(&next) else { break };
            if visited.contains(&hit) {
                return Err(Error::web(
                    WebCode::RedirectLoop,
                    format!(
                        "the redirect to '{}' leads back to a redirect of this site",
                        r.target.as_str()
                    ),
                ));
            }
            visited.push(hit);
            current = hit;
            path = next;
        }
    }
    Ok(())
}

/// A target host the engine serves for something else: the mail host name,
/// a host-certificate consumer's name (the panel, the database browser),
/// another account's webmail / autoconfiguration names.
fn check_target_host(ctx: &Ctx, host: &str, tenant: &str) -> Result<()> {
    let refuse = |why: String| Err(Error::web(WebCode::RedirectReservedTarget, why));
    let Ok(name) = Domain::parse(host) else {
        return Ok(()); // an IP literal
    };
    if let Ok(regs) = crate::host_certs::registrations(&ctx.config.host_certs) {
        for e in regs {
            if let crate::host_certs::Entry::Valid(r) = e {
                if r.name == name {
                    return refuse(format!(
                        "'{host}' is a name this host serves for {}",
                        r.consumer
                    ));
                }
            }
        }
    }
    // The mail host name and other accounts' webmail names are what
    // `check_site_name` refuses as a site name.
    match crate::mail::check_site_name(ctx, name.as_str(), tenant) {
        Ok(()) => Ok(()),
        Err(Error::InvalidInput { .. } | Error::VHostOwnedByOther { .. }) => {
            refuse(format!("'{host}' is a name this host serves for email"))
        }
        Err(e) => Err(e),
    }
}

/// Parse a requested folder path (not reserved).
fn folder_path(raw: &str) -> Result<WebPath> {
    Ok(WebPath::parse_usable(raw, "path")?.without_slash())
}

/// Validate a requested IP list.
pub(crate) fn parse_ip_list(
    raw: &[(String, String)],
    block_everyone: bool,
) -> Result<Vec<IpBlockEntry>> {
    if raw.len() > MAX_IP_ENTRIES {
        return Err(Error::web(
            WebCode::LimitReached,
            format!("at most {MAX_IP_ENTRIES} blocked addresses or networks per site"),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for (cidr, note) in raw {
        let net = IpNet::parse_field(cidr.trim(), "cidr")?;
        if net.is_everyone() && !block_everyone {
            return Err(Error::web(
                WebCode::BlockEveryoneUnconfirmed,
                format!("'{net}' blocks every visitor; confirm with block_everyone"),
            ));
        }
        if !seen.insert(net) {
            return Err(Error::web(
                WebCode::IpDuplicate,
                format!("'{net}' is in the list twice"),
            ));
        }
        out.push(IpBlockEntry {
            cidr: net.to_string(),
            note: parse_note(note, "note")?,
        });
    }
    Ok(out)
}

// ---- The service --------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct WebToolsService {
    ctx: Ctx,
}

impl WebToolsService {
    pub fn new(ctx: Ctx) -> Self {
        Self { ctx }
    }

    /// The site and its account. A change needs a ready account that is not
    /// suspended (`account_suspended`); a read only an existing site.
    fn load(&self, domain: &Domain, change: bool) -> Result<(TenantRecord, VHostRecord)> {
        let site = self
            .ctx
            .store
            .load_vhost(domain)?
            .ok_or_else(|| Error::VHostNotFound(domain.to_string()))?;
        let name = Username::parse_field(&site.tenant, "tenant")?;
        let tenant = self
            .ctx
            .store
            .load_tenant(&name)?
            .ok_or_else(|| Error::TenantNotFound(name.to_string()))?;
        if change {
            if tenant.state != TenantState::Ready {
                return Err(Error::TenantNotReady(name.to_string()));
            }
            if tenant.suspended {
                return Err(Error::web(
                    WebCode::AccountSuspended,
                    format!("the account of '{domain}' is suspended: its sites cannot be changed"),
                ));
            }
        }
        Ok((tenant, site))
    }

    /// Write what `after` needs, activate its server block, remove what it
    /// no longer needs, save it. Returns whether anything changed.
    async fn apply(
        &self,
        tenant: &TenantRecord,
        before: &VHostRecord,
        after: &VHostRecord,
    ) -> Result<bool> {
        let cfg = &self.ctx.config;
        // Every change, whichever tool: the locations must not shadow each other.
        folders::check_layout(&after.web)?;
        let auth_changed = auth::write_files(&self.ctx, after).await?;
        let block = crate::vhost::render_vhost(cfg, tenant, after)?;
        let conf_changed = match nginx::install_config(
            self.ctx.sys.as_ref(),
            &after.config_path,
            &block,
            cfg.command_timeout,
        )
        .await
        {
            Ok(c) => c,
            Err(e) => {
                // The old configuration is back in force: so are its files.
                auth::write_files(&self.ctx, before).await?;
                auth::prune(cfg, before)?;
                return Err(e);
            }
        };
        let pruned = auth::prune(cfg, after)?;
        let record_changed = after != before;
        if record_changed {
            self.ctx.store.save_vhost(after)?;
        }
        Ok(auth_changed || conf_changed || pruned || record_changed)
    }

    // --- redirects

    pub fn list_redirects(&self, domain: &str) -> Result<Vec<RedirectRule>> {
        let domain = Domain::parse(domain)?;
        Ok(self.load(&domain, false)?.1.web.redirects)
    }

    pub async fn set_redirects(
        &self,
        domain: &str,
        raw: &[RawRule],
    ) -> Result<(Vec<RedirectRule>, bool)> {
        let domain = Domain::parse(domain)?;
        if raw.len() > MAX_REDIRECTS {
            return Err(Error::web(
                WebCode::LimitReached,
                format!("at most {MAX_REDIRECTS} redirects per site"),
            ));
        }
        let mut stored = Vec::with_capacity(raw.len());
        let mut rules = Vec::with_capacity(raw.len());
        for r in raw {
            let kind = r
                .kind
                .ok_or_else(|| Error::invalid("kind", "must be EXACT, PREFIX or SITE"))?;
            let rec = RedirectRule {
                kind,
                source: r.source.clone(),
                target: r.target.clone(),
                status: u16::try_from(r.status).unwrap_or(u16::MAX),
                keep_path: r.keep_path,
                keep_query: r.keep_query,
                note: parse_note(&r.note, "note")?,
            };
            let rule = Rule::parse(&rec)?;
            stored.push(RedirectRule {
                source: rule
                    .source
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                target: rule.target.as_str().to_owned(),
                status: rule.status,
                ..rec
            });
            rules.push(rule);
        }
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        check_redirects(&self.ctx, &rules, &before, &before.web.folders)?;
        let mut after = before.clone();
        after.web.redirects = stored;
        let changed = self.apply(&tenant, &before, &after).await?;
        if changed {
            info!(%domain, tenant = %tenant.username, redirects = after.web.redirects.len(), "redirects changed");
        }
        Ok((after.web.redirects, changed))
    }

    // --- IP blocker

    pub fn ip_blocklist(&self, domain: &str) -> Result<Vec<IpBlockEntry>> {
        let domain = Domain::parse(domain)?;
        Ok(self.load(&domain, false)?.1.web.ip_block)
    }

    pub async fn set_ip_blocklist(
        &self,
        domain: &str,
        raw: &[(String, String)],
        block_everyone: bool,
    ) -> Result<(Vec<IpBlockEntry>, bool)> {
        let domain = Domain::parse(domain)?;
        let entries = parse_ip_list(raw, block_everyone)?;
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        let mut after = before.clone();
        after.web.ip_block = entries;
        let changed = self.apply(&tenant, &before, &after).await?;
        if changed {
            info!(%domain, tenant = %tenant.username, entries = after.web.ip_block.len(), "IP blocklist changed");
        }
        Ok((after.web.ip_block, changed))
    }

    // --- protected folders

    pub fn folders(&self, domain: &str) -> Result<Vec<ProtectedFolder>> {
        let domain = Domain::parse(domain)?;
        Ok(self.load(&domain, false)?.1.web.folders)
    }

    /// Create a folder (enabled unless `disabled`) or change its realm and
    /// switch; its users stay.
    pub async fn put_folder(
        &self,
        domain: &str,
        path: &str,
        realm: &str,
        disabled: bool,
    ) -> Result<(Vec<ProtectedFolder>, bool)> {
        let domain = Domain::parse(domain)?;
        let path = folder_path(path)?;
        let realm = Realm::parse_field(realm, "realm")?;
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        let mut after = before.clone();
        let folders = &mut after.web.folders;
        if let Some(f) = folders.iter_mut().find(|f| f.path == path.as_str()) {
            realm.as_str().clone_into(&mut f.realm);
            f.enabled = !disabled;
        } else {
            if folders.len() >= MAX_FOLDERS {
                return Err(Error::web(
                    WebCode::LimitReached,
                    format!("at most {MAX_FOLDERS} protected folders per site"),
                ));
            }
            folders.push(ProtectedFolder {
                path: path.to_string(),
                realm: realm.as_str().to_owned(),
                enabled: !disabled,
                users: Vec::new(),
            });
        }
        // Redirects stay as they are, so they must not overlap the new folder.
        let rules = before
            .web
            .redirects
            .iter()
            .map(Rule::parse)
            .collect::<Result<Vec<_>>>()?;
        check_redirects(&self.ctx, &rules, &before, &after.web.folders)?;
        self.finish_folders(&tenant, &before, after, &domain, "protected folder saved")
            .await
    }

    pub async fn remove_folder(
        &self,
        domain: &str,
        path: &str,
    ) -> Result<(Vec<ProtectedFolder>, bool)> {
        let domain = Domain::parse(domain)?;
        let path = WebPath::parse_field(path, "path")?.without_slash();
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        let mut after = before.clone();
        let n = after.web.folders.len();
        after.web.folders.retain(|f| f.path != path.as_str());
        if after.web.folders.len() == n {
            // Repeating a removal that completed is not an error.
            return Ok((after.web.folders, false));
        }
        self.finish_folders(&tenant, &before, after, &domain, "protected folder removed")
            .await
    }

    /// Add a user to a folder, or replace its password.
    pub async fn put_folder_user(
        &self,
        domain: &str,
        path: &str,
        user: &str,
        password: &str,
    ) -> Result<(Vec<ProtectedFolder>, bool)> {
        let domain = Domain::parse(domain)?;
        let path = WebPath::parse_field(path, "path")?.without_slash();
        let user = FolderUserName::parse_field(user, "user")?;
        let password = WebPassword::parse(password)?;
        // Hashed before the lock: bcrypt takes a while, nothing else waits.
        let hash =
            tokio::task::spawn_blocking(move || types::hash_password(&password, BCRYPT_COST))
                .await
                .map_err(|e| Error::Internal(format!("hash task: {e}")))??;
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        let mut after = before.clone();
        let folder = find_folder(&mut after, &path)?;
        if let Some(u) = folder.users.iter_mut().find(|u| u.name == user.as_str()) {
            u.hash = hash;
        } else {
            if folder.users.len() >= MAX_FOLDER_USERS {
                return Err(Error::web(
                    WebCode::LimitReached,
                    format!("at most {MAX_FOLDER_USERS} users per protected folder"),
                ));
            }
            folder.users.push(FolderUser {
                name: user.as_str().to_owned(),
                hash,
            });
        }
        self.finish_folders(
            &tenant,
            &before,
            after,
            &domain,
            "protected folder user saved",
        )
        .await
    }

    pub async fn remove_folder_user(
        &self,
        domain: &str,
        path: &str,
        user: &str,
    ) -> Result<(Vec<ProtectedFolder>, bool)> {
        let domain = Domain::parse(domain)?;
        let path = WebPath::parse_field(path, "path")?.without_slash();
        let user = FolderUserName::parse_field(user, "user")?;
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        let mut after = before.clone();
        let folder = find_folder(&mut after, &path)?;
        let n = folder.users.len();
        folder.users.retain(|u| u.name != user.as_str());
        if folder.users.len() == n {
            return Err(Error::web(
                WebCode::FolderUserNotFound,
                format!("'{path}' has no user '{}'", user.as_str()),
            ));
        }
        self.finish_folders(
            &tenant,
            &before,
            after,
            &domain,
            "protected folder user removed",
        )
        .await
    }

    async fn finish_folders(
        &self,
        tenant: &TenantRecord,
        before: &VHostRecord,
        after: VHostRecord,
        domain: &Domain,
        what: &'static str,
    ) -> Result<(Vec<ProtectedFolder>, bool)> {
        let changed = self.apply(tenant, before, &after).await?;
        if changed {
            // Never the password or its hash.
            info!(%domain, tenant = %tenant.username, "{what}");
        }
        Ok((after.web.folders, changed))
    }

    // --- error pages

    pub async fn error_pages(&self, domain: &str) -> Result<Vec<PageState>> {
        let domain = Domain::parse(domain)?;
        let (tenant, site) = self.load(&domain, false)?;
        error_pages::states(&self.ctx, &tenant, &domain, &site.web.error_pages).await
    }

    pub async fn set_error_page(
        &self,
        domain: &str,
        code: u32,
        html: &str,
    ) -> Result<(Vec<PageState>, bool)> {
        let domain = Domain::parse(domain)?;
        let code = error_pages::parse_code(code)?;
        if html.len() > ERROR_PAGE_MAX_BYTES {
            return Err(Error::web(
                WebCode::ErrorPageTooLarge,
                format!("an error page may be at most {ERROR_PAGE_MAX_BYTES} bytes"),
            ));
        }
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        let first = before.web.error_pages.is_empty();
        error_pages::write(&self.ctx, &tenant, &domain, code, html.as_bytes(), first).await?;
        let mut after = before.clone();
        if !after.web.error_pages.contains(&code) {
            after.web.error_pages.push(code);
            after.web.error_pages.sort_unstable();
        }
        // The file is rewritten each time, so this is always a change.
        self.apply(&tenant, &before, &after).await?;
        info!(%domain, tenant = %tenant.username, code, "custom error page set");
        let pages =
            error_pages::states(&self.ctx, &tenant, &domain, &after.web.error_pages).await?;
        Ok((pages, true))
    }

    pub async fn reset_error_page(
        &self,
        domain: &str,
        code: u32,
    ) -> Result<(Vec<PageState>, bool)> {
        let domain = Domain::parse(domain)?;
        let code = error_pages::parse_code(code)?;
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        let mut after = before.clone();
        after.web.error_pages.retain(|c| *c != code);
        let mut changed = self.apply(&tenant, &before, &after).await?;
        // The directive is gone: now the file.
        changed |= error_pages::remove_file(&self.ctx, &tenant, &domain, code).await?;
        if changed {
            info!(%domain, tenant = %tenant.username, code, "custom error page reset");
        }
        let pages =
            error_pages::states(&self.ctx, &tenant, &domain, &after.web.error_pages).await?;
        Ok((pages, changed))
    }
}

fn find_folder<'a>(rec: &'a mut VHostRecord, path: &WebPath) -> Result<&'a mut ProtectedFolder> {
    rec.web
        .folders
        .iter_mut()
        .find(|f| f.path == path.as_str())
        .ok_or_else(|| {
            Error::web(
                WebCode::FolderNotFound,
                format!("the site has no protected folder '{path}'"),
            )
        })
}

/// What a site removal leaves to the web tools, after its configuration is
/// gone: its password files, and its error pages in the account's home (as
/// the account) with their label rule.
pub(crate) async fn forget_site(
    ctx: &Ctx,
    site: &VHostRecord,
    tenant: Option<&TenantRecord>,
) -> Result<()> {
    let domain = Domain::parse(&site.domain)?;
    auth::remove_site(&ctx.config, &domain)?;
    if let Some(t) = tenant {
        error_pages::remove_site(ctx, t, &domain, !site.web.error_pages.is_empty()).await?;
    }
    Ok(())
}
