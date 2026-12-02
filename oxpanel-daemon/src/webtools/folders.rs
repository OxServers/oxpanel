//! Engine 0.5.0: three per-site lists that decide where a request goes,
//! for what `.htaccess` files did on the Apache servers sites move from.
//!
//! - **Script-free folders** (and the switch for WordPress upload folders):
//!   a request for `*.php` below them answers 403 and never reaches PHP-FPM.
//!   A file dropped into `wp-content/uploads` through a vulnerable plugin is
//!   the most common way into a WordPress site; here it cannot run.
//! - **Blocked paths**: folders and single files that answer 403 to
//!   everyone (`Deny from all` / `Require all denied`).
//! - **Application folders**: a PHP application in a folder of the site
//!   (WordPress in `/blog`) gets its own front controller, so a request below
//!   the folder that is not a file goes to `<folder>/index.php` and not to
//!   the site's own `index.php`.
//!
//! Every path is a [`WebPath`] (nothing in it is special to Nginx), parsed
//! again from the record before it is rendered ([`super::render`]). Because
//! Nginx picks one location per request, a path of one tool must never take
//! requests away from another: [`check_layout`] refuses every combination
//! where that would happen, for every change of any web tool. The reasoning
//! is in `docs/superpowers/specs/2026-12-02-site-fixes-design.md`.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use tracing::info;

use super::types::{parse_note, WebPath};
use super::{RedirectKind, WebTools};
use crate::error::{Error, Result, WebCode};
use crate::validate::Domain;

/// Per-site limits (reported in `HostInfo.web_tool_limits` and every list).
pub const MAX_SCRIPT_FREE: usize = 20;
pub const MAX_BLOCKED: usize = 100;
pub const MAX_APP_FOLDERS: usize = 20;

/// A folder of a site (script-free or application folder).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebFolder {
    /// Without a trailing slash; never `/`.
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockKind {
    /// The folder and everything below it.
    Folder,
    /// Exactly this path.
    File,
}

/// A path nobody may fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedPath {
    pub path: String,
    pub kind: BlockKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

/// A blocked path as requested on the wire.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawBlocked {
    /// `None`: unspecified (refused).
    pub kind: Option<BlockKind>,
    pub path: String,
    pub note: String,
}

/// A folder path: usable (not reserved), not `/`, without a trailing slash.
fn folder_path(raw: &str, field: &'static str) -> Result<WebPath> {
    let p = WebPath::parse_usable(raw, field)?;
    if p.is_root() {
        return Err(Error::invalid(
            field,
            "'/' is the whole site; name a folder below it",
        ));
    }
    Ok(p.without_slash())
}

fn limit(n: usize, max: usize, what: &str) -> Result<()> {
    if n > max {
        return Err(Error::web(
            WebCode::LimitReached,
            format!("at most {max} {what} per site"),
        ));
    }
    Ok(())
}

fn duplicate(seen: &mut BTreeSet<String>, path: &WebPath) -> Result<()> {
    if seen.insert(path.as_str().to_owned()) {
        Ok(())
    } else {
        Err(Error::web(
            WebCode::DuplicatePath,
            format!("'{path}' is in the list twice"),
        ))
    }
}

fn folders(raw: &[(String, String)], max: usize, what: &str) -> Result<Vec<WebFolder>> {
    limit(raw.len(), max, what)?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for (path, note) in raw {
        let p = folder_path(path.trim(), "path")?;
        duplicate(&mut seen, &p)?;
        out.push(WebFolder {
            path: p.to_string(),
            note: parse_note(note, "note")?,
        });
    }
    Ok(out)
}

/// Validate a requested list of script-free folders.
pub fn parse_script_free(raw: &[(String, String)]) -> Result<Vec<WebFolder>> {
    folders(raw, MAX_SCRIPT_FREE, "script-free folders")
}

/// Validate a requested list of application folders. A folder with a
/// segment starting with `.` is refused: Nginx never serves those, and
/// `/.well-known` has a location of its own that an application folder
/// below it would take requests away from.
pub fn parse_app_folders(raw: &[(String, String)]) -> Result<Vec<WebFolder>> {
    let out = folders(raw, MAX_APP_FOLDERS, "application folders")?;
    for f in &out {
        if f.path.split('/').any(|s| s.starts_with('.')) {
            return Err(Error::invalid(
                "path",
                format!(
                    "'{}': an application folder cannot be in a folder whose name starts with '.'",
                    f.path
                ),
            ));
        }
    }
    Ok(out)
}

/// Validate a requested list of blocked paths.
pub fn parse_blocked(raw: &[RawBlocked]) -> Result<Vec<BlockedPath>> {
    limit(raw.len(), MAX_BLOCKED, "blocked paths")?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for r in raw {
        let kind = r
            .kind
            .ok_or_else(|| Error::invalid("kind", "must be FOLDER or FILE"))?;
        let p = match kind {
            BlockKind::Folder => folder_path(r.path.trim(), "path")?,
            BlockKind::File => {
                let p = WebPath::parse_usable(r.path.trim(), "path")?;
                if p.is_root() || p.has_trailing_slash() {
                    return Err(Error::invalid(
                        "path",
                        "a file's path names the file (no trailing '/'); block a folder with kind FOLDER",
                    ));
                }
                p
            }
        };
        // A folder and a file of the same path would both be `location = <path>`.
        duplicate(&mut seen, &p)?;
        out.push(BlockedPath {
            path: p.to_string(),
            kind,
            note: parse_note(&r.note, "note")?,
        });
    }
    Ok(out)
}

/// The paths of a site's tools, parsed from its record.
struct Layout {
    /// Protected folders other than the whole site.
    protected: Vec<WebPath>,
    /// Redirect sources (exact ones as stored, with a trailing slash if any).
    redirects: Vec<(RedirectKind, WebPath)>,
    blocked: Vec<(BlockKind, WebPath)>,
    apps: Vec<WebPath>,
}

impl Layout {
    fn of(web: &WebTools) -> Result<Self> {
        let mut protected = Vec::new();
        for f in &web.folders {
            let p = WebPath::parse_field(&f.path, "path")?;
            if !p.is_root() {
                protected.push(p);
            }
        }
        let mut redirects = Vec::new();
        for r in &web.redirects {
            if r.kind != RedirectKind::Site {
                redirects.push((r.kind, WebPath::parse_field(&r.source, "source")?));
            }
        }
        let blocked = web
            .blocked
            .iter()
            .map(|b| Ok((b.kind, WebPath::parse_field(&b.path, "path")?)))
            .collect::<Result<Vec<_>>>()?;
        let apps = web
            .app_folders
            .iter()
            .map(|a| WebPath::parse_field(&a.path, "path"))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            protected,
            redirects,
            blocked,
            apps,
        })
    }
}

/// A site's tools with what an application installed at `url_path` (`""`:
/// the document root) needs: scripts off in WordPress upload folders and,
/// in a folder, its front controller. Refused when the folder cannot be an
/// application folder of the site ([`check_layout`], the limit), so the
/// installer can refuse before it creates anything.
pub(crate) fn for_installed_app(web: &WebTools, url_path: &str) -> Result<WebTools> {
    let mut out = web.clone();
    out.wp_uploads_no_scripts = true;
    if !url_path.is_empty() && url_path != "/" {
        let p = folder_path(url_path, "path")?;
        if !out.app_folders.iter().any(|f| f.path == p.as_str()) {
            if out.app_folders.len() >= MAX_APP_FOLDERS {
                return Err(Error::web(
                    WebCode::LimitReached,
                    format!("at most {MAX_APP_FOLDERS} application folders per site"),
                ));
            }
            out.app_folders.push(WebFolder {
                path: p.to_string(),
                note: String::new(),
            });
        }
    }
    check_layout(&out)?;
    Ok(out)
}

fn conflict(detail: String) -> Error {
    Error::web(WebCode::PathConflict, detail)
}

/// Refuse every layout where one tool's location would take requests away
/// from another's, or two would be the same Nginx location.
///
/// Nginx: an exact location (`=`) wins; otherwise the longest prefix, and
/// if that is a `^~` prefix (protected folders, prefix redirects, blocked
/// folders) no regular expression is looked at. An application folder is a
/// plain prefix: when it is the longest, the regular expressions (PHP) are
/// looked at and the shorter `^~` location above it is not used at all.
pub(crate) fn check_layout(web: &WebTools) -> Result<()> {
    let l = Layout::of(web)?;
    for (kind, b) in &l.blocked {
        if *kind == BlockKind::Folder {
            check_blocked_folder(&l, b)?;
        } else {
            for (rk, s) in &l.redirects {
                let same = match rk {
                    RedirectKind::Exact => s.as_str() == b.as_str(),
                    _ => s.trimmed() == b.as_str(),
                };
                if same {
                    return Err(conflict(format!(
                        "'{b}' is both a blocked file and the source of a redirect"
                    )));
                }
            }
        }
    }
    for a in &l.apps {
        for p in &l.protected {
            if a.is_within(p) && a.trimmed() != p.trimmed() {
                return Err(conflict(format!(
                    "the application folder '{a}' is inside the protected folder '{p}': protect the application folder itself or a folder inside it"
                )));
            }
        }
        for (rk, s) in &l.redirects {
            if *rk == RedirectKind::Prefix && a.is_within(s) {
                return Err(conflict(format!(
                    "the application folder '{a}' is at or below the redirect from '{s}'"
                )));
            }
        }
    }
    Ok(())
}

fn check_blocked_folder(l: &Layout, b: &WebPath) -> Result<()> {
    let inside = |p: &WebPath| p.without_slash().is_within(b);
    if let Some(p) = l.protected.iter().find(|p| inside(p)) {
        return Err(conflict(format!(
            "the protected folder '{p}' is at or below the blocked folder '{b}'"
        )));
    }
    if let Some((_, s)) = l.redirects.iter().find(|(_, s)| inside(s)) {
        return Err(conflict(format!(
            "the redirect from '{s}' is at or below the blocked folder '{b}'"
        )));
    }
    if let Some(a) = l.apps.iter().find(|a| inside(a)) {
        return Err(conflict(format!(
            "the application folder '{a}' is at or below the blocked folder '{b}'"
        )));
    }
    if let Some((_, o)) = l
        .blocked
        .iter()
        .find(|(_, o)| o.as_str() != b.as_str() && inside(o))
    {
        return Err(conflict(format!(
            "'{o}' is inside the blocked folder '{b}' already"
        )));
    }
    Ok(())
}

// ---- The service ----------------------------------------------------------------------

impl super::WebToolsService {
    /// The WordPress-uploads switch and the script-free folders.
    pub fn script_free(&self, domain: &str) -> Result<(bool, Vec<WebFolder>)> {
        let domain = Domain::parse(domain)?;
        let web = self.load(&domain, false)?.1.web;
        Ok((web.wp_uploads_no_scripts, web.script_free))
    }

    /// Replace both. Returns them as stored and whether anything changed.
    pub async fn set_script_free(
        &self,
        domain: &str,
        wp_uploads: bool,
        raw: &[(String, String)],
    ) -> Result<(bool, Vec<WebFolder>, bool)> {
        let domain = Domain::parse(domain)?;
        let list = parse_script_free(raw)?;
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        let mut after = before.clone();
        after.web.wp_uploads_no_scripts = wp_uploads;
        after.web.script_free = list;
        let changed = self.apply(&tenant, &before, &after).await?;
        if changed {
            info!(%domain, tenant = %tenant.username, wp_uploads, folders = after.web.script_free.len(), "script-free folders changed");
        }
        Ok((
            after.web.wp_uploads_no_scripts,
            after.web.script_free,
            changed,
        ))
    }

    pub fn blocked_paths(&self, domain: &str) -> Result<Vec<BlockedPath>> {
        let domain = Domain::parse(domain)?;
        Ok(self.load(&domain, false)?.1.web.blocked)
    }

    pub async fn set_blocked_paths(
        &self,
        domain: &str,
        raw: &[RawBlocked],
    ) -> Result<(Vec<BlockedPath>, bool)> {
        let domain = Domain::parse(domain)?;
        let list = parse_blocked(raw)?;
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        let mut after = before.clone();
        after.web.blocked = list;
        let changed = self.apply(&tenant, &before, &after).await?;
        if changed {
            info!(%domain, tenant = %tenant.username, entries = after.web.blocked.len(), "blocked paths changed");
        }
        Ok((after.web.blocked, changed))
    }

    pub fn app_folders(&self, domain: &str) -> Result<Vec<WebFolder>> {
        let domain = Domain::parse(domain)?;
        Ok(self.load(&domain, false)?.1.web.app_folders)
    }

    pub async fn set_app_folders(
        &self,
        domain: &str,
        raw: &[(String, String)],
    ) -> Result<(Vec<WebFolder>, bool)> {
        let domain = Domain::parse(domain)?;
        let list = parse_app_folders(raw)?;
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(&domain, true)?;
        let mut after = before.clone();
        after.web.app_folders = list;
        let changed = self.apply(&tenant, &before, &after).await?;
        if changed {
            info!(%domain, tenant = %tenant.username, folders = after.web.app_folders.len(), "application folders changed");
        }
        Ok((after.web.app_folders, changed))
    }

    /// What the one-click installer sets for an application it installed
    /// at `url_path` of the site (`""` for the document root): scripts never
    /// run in WordPress upload folders, and a folder installation gets its
    /// front controller. Returns whether anything changed.
    pub(crate) async fn app_installed(&self, domain: &Domain, url_path: &str) -> Result<bool> {
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = self.load(domain, true)?;
        let mut after = before.clone();
        after.web = for_installed_app(&before.web, url_path)?;
        let changed = self.apply(&tenant, &before, &after).await?;
        if changed {
            info!(%domain, tenant = %tenant.username, path = url_path, "site set up for an installed application");
        }
        Ok(changed)
    }

    /// An installation at `url_path` was removed: its application folder
    /// goes (the upload switch stays). A site that is gone is not an error.
    pub(crate) async fn app_removed(&self, domain: &Domain, url_path: &str) -> Result<bool> {
        if url_path.is_empty() {
            return Ok(false);
        }
        let p = folder_path(url_path, "path")?;
        let _guard = self.ctx.lock.lock().await;
        let (tenant, before) = match self.load(domain, true) {
            Ok(x) => x,
            Err(Error::VHostNotFound(_)) => return Ok(false),
            Err(e) => return Err(e),
        };
        let mut after = before.clone();
        after.web.app_folders.retain(|f| f.path != p.as_str());
        if after == before {
            return Ok(false);
        }
        self.apply(&tenant, &before, &after).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webtools::{ProtectedFolder, RedirectRule};

    fn web(f: impl FnOnce(&mut WebTools)) -> WebTools {
        let mut w = WebTools::default();
        f(&mut w);
        w
    }

    fn pairs(paths: &[&str]) -> Vec<(String, String)> {
        paths
            .iter()
            .map(|p| ((*p).to_owned(), String::new()))
            .collect()
    }

    fn code(r: Result<()>) -> &'static str {
        match r {
            Err(Error::Web { code, .. }) => code.as_str(),
            Err(_) => "other",
            Ok(()) => "ok",
        }
    }

    #[test]
    fn folder_lists_are_normalised_and_bounded() -> Result<()> {
        let f = parse_script_free(&pairs(&["/a/", " /b/c "]))?;
        assert_eq!(
            f.iter().map(|x| x.path.as_str()).collect::<Vec<_>>(),
            ["/a", "/b/c"]
        );
        for bad in [
            "/", "a", "/a/../b", "/a b", "/a;", "/$x", "/a{", "/a\"", "//a",
        ] {
            assert!(parse_script_free(&pairs(&[bad])).is_err(), "{bad}");
            assert!(parse_app_folders(&pairs(&[bad])).is_err(), "{bad}");
        }
        assert!(matches!(
            parse_script_free(&pairs(&["/a", "/a/"])),
            Err(Error::Web {
                code: WebCode::DuplicatePath,
                ..
            })
        ));
        assert!(matches!(
            parse_script_free(&pairs(&["/.well-known/acme-challenge/x"])),
            Err(Error::Web {
                code: WebCode::ReservedPath,
                ..
            })
        ));
        let many: Vec<String> = (0..=MAX_SCRIPT_FREE).map(|i| format!("/f{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(matches!(
            parse_script_free(&pairs(&many)),
            Err(Error::Web {
                code: WebCode::LimitReached,
                ..
            })
        ));
        // Application folders: no dot segment (/.well-known has its own location).
        assert!(parse_app_folders(&pairs(&["/.well-known/x"])).is_err());
        assert!(parse_app_folders(&pairs(&["/a/.b"])).is_err());
        assert!(parse_app_folders(&pairs(&["/blog", "/shop/v2"])).is_ok());
        assert!(parse_script_free(&pairs(&["/a/.b"])).is_ok());
        Ok(())
    }

    #[test]
    fn blocked_paths_name_a_folder_or_a_file() -> Result<()> {
        let raw = |kind, path: &str| RawBlocked {
            kind,
            path: path.into(),
            note: String::new(),
        };
        let b = parse_blocked(&[
            raw(Some(BlockKind::Folder), "/private/"),
            raw(Some(BlockKind::File), "/backup.sql"),
        ])?;
        assert_eq!(b.first().map(|x| x.path.as_str()), Some("/private"));
        assert_eq!(b.get(1).map(|x| x.path.as_str()), Some("/backup.sql"));
        assert!(parse_blocked(&[raw(None, "/x")]).is_err());
        assert!(parse_blocked(&[raw(Some(BlockKind::File), "/x/")]).is_err());
        assert!(parse_blocked(&[raw(Some(BlockKind::File), "/")]).is_err());
        assert!(parse_blocked(&[raw(Some(BlockKind::Folder), "/")]).is_err());
        assert!(parse_blocked(&[raw(Some(BlockKind::File), "/a;deny")]).is_err());
        // A folder and a file of the same path would be the same location.
        assert!(matches!(
            parse_blocked(&[
                raw(Some(BlockKind::Folder), "/x"),
                raw(Some(BlockKind::File), "/x")
            ]),
            Err(Error::Web {
                code: WebCode::DuplicatePath,
                ..
            })
        ));
        Ok(())
    }

    fn folder(path: &str) -> ProtectedFolder {
        ProtectedFolder {
            path: path.into(),
            realm: "R".into(),
            enabled: true,
            users: vec![],
        }
    }

    fn redirect(kind: RedirectKind, source: &str) -> RedirectRule {
        RedirectRule {
            kind,
            source: source.into(),
            target: "https://example.net/".into(),
            status: 301,
            keep_path: false,
            keep_query: false,
            note: String::new(),
        }
    }

    fn blocked(kind: BlockKind, path: &str) -> BlockedPath {
        BlockedPath {
            path: path.into(),
            kind,
            note: String::new(),
        }
    }

    fn app(path: &str) -> WebFolder {
        WebFolder {
            path: path.into(),
            note: String::new(),
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)] // a table of cases
    fn layouts_where_a_location_would_shadow_another_are_refused() {
        let cases: Vec<(&str, WebTools, &str)> = vec![
            (
                "protected folder below a blocked folder",
                web(|w| {
                    w.folders.push(folder("/private/a"));
                    w.blocked.push(blocked(BlockKind::Folder, "/private"));
                }),
                "path_conflict",
            ),
            (
                "protected folder equal to a blocked folder",
                web(|w| {
                    w.folders.push(folder("/private"));
                    w.blocked.push(blocked(BlockKind::Folder, "/private"));
                }),
                "path_conflict",
            ),
            (
                "blocked folder below a protected folder",
                web(|w| {
                    w.folders.push(folder("/admin"));
                    w.blocked.push(blocked(BlockKind::Folder, "/admin/logs"));
                }),
                "ok",
            ),
            (
                "redirect below a blocked folder",
                web(|w| {
                    w.redirects
                        .push(redirect(RedirectKind::Exact, "/private/x/"));
                    w.blocked.push(blocked(BlockKind::Folder, "/private"));
                }),
                "path_conflict",
            ),
            (
                "blocked file that is a redirect source",
                web(|w| {
                    w.redirects.push(redirect(RedirectKind::Prefix, "/old"));
                    w.blocked.push(blocked(BlockKind::File, "/old"));
                }),
                "path_conflict",
            ),
            (
                "blocked file next to an exact redirect with a slash",
                web(|w| {
                    w.redirects.push(redirect(RedirectKind::Exact, "/old/"));
                    w.blocked.push(blocked(BlockKind::File, "/old"));
                }),
                "ok",
            ),
            (
                "blocked file inside a blocked folder",
                web(|w| {
                    w.blocked.push(blocked(BlockKind::Folder, "/a"));
                    w.blocked.push(blocked(BlockKind::File, "/a/b.sql"));
                }),
                "path_conflict",
            ),
            (
                "application folder below a protected folder",
                web(|w| {
                    w.folders.push(folder("/members"));
                    w.app_folders.push(app("/members/blog"));
                }),
                "path_conflict",
            ),
            (
                "application folder that is protected",
                web(|w| {
                    w.folders.push(folder("/blog"));
                    w.app_folders.push(app("/blog"));
                }),
                "ok",
            ),
            (
                "protected folder inside an application folder",
                web(|w| {
                    w.folders.push(folder("/blog/wp-admin"));
                    w.app_folders.push(app("/blog"));
                }),
                "ok",
            ),
            (
                "the whole site protected",
                web(|w| {
                    w.folders.push(folder("/"));
                    w.app_folders.push(app("/blog"));
                }),
                "ok",
            ),
            (
                "application folder below a blocked folder",
                web(|w| {
                    w.blocked.push(blocked(BlockKind::Folder, "/x"));
                    w.app_folders.push(app("/x/app"));
                }),
                "path_conflict",
            ),
            (
                "application folder below a prefix redirect",
                web(|w| {
                    w.redirects.push(redirect(RedirectKind::Prefix, "/old"));
                    w.app_folders.push(app("/old/blog"));
                }),
                "path_conflict",
            ),
            (
                "prefix redirect inside an application folder",
                web(|w| {
                    w.redirects
                        .push(redirect(RedirectKind::Prefix, "/blog/old"));
                    w.app_folders.push(app("/blog"));
                }),
                "ok",
            ),
            (
                "blocked folder inside an application folder",
                web(|w| {
                    w.blocked
                        .push(blocked(BlockKind::Folder, "/blog/wp-content/backups"));
                    w.app_folders.push(app("/blog"));
                }),
                "ok",
            ),
            (
                "similar names are not inside each other",
                web(|w| {
                    w.blocked.push(blocked(BlockKind::Folder, "/priv"));
                    w.folders.push(folder("/private"));
                    w.app_folders.push(app("/privately"));
                }),
                "ok",
            ),
        ];
        for (what, w, expected) in cases {
            assert_eq!(code(check_layout(&w)), expected, "{what}");
        }
    }
}
