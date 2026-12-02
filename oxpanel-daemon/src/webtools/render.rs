//! What the web tools add to a site's server block. Every value is parsed
//! again from the record by an allow-list newtype ([`super::types`]) before
//! it is written here; paths go through [`crate::nginx::safe_path_str`].
//!
//! The pieces, in the order they appear in the site's file:
//!
//! - a `geo` block (http context, before the first `server`) and, at the top
//!   of every server block of the site, the IP guard: `set` + two `if`s that
//!   answer 403 in the server rewrite phase — before a location is chosen, so
//!   no location (redirects included) escapes it — except for the ACME path
//!   and the internal error-page location;
//! - at server level of the site's body: `auth_basic` when the whole site is
//!   protected, `error_page` lines and the internal error-page location;
//! - after the site's own locations: redirect locations and protected-folder
//!   locations (each carrying the site's handlers nested inside);
//! - engine 0.5.0: before the PHP location (and inside every protected
//!   folder, as part of the handlers), the script-free rules; after the
//!   protected folders, blocked paths and application folders.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::error::Result;
use crate::nginx::safe_path_str;
use crate::validate::Domain;

use super::folders::BlockKind;
use super::types::{IpNet, Realm, WebPath, ERROR_PAGES_PATH};
use super::{auth, error_pages, RedirectKind, Rule, WebTools};

/// A protected folder as rendered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Folder {
    pub path: WebPath,
    pub realm: Realm,
    pub auth_file: PathBuf,
}

/// The web tools of one site, parsed and ready to render.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteWeb {
    geo_var: String,
    nets: Vec<IpNet>,
    redirects: Vec<Rule>,
    error_pages: Vec<u16>,
    error_dir: PathBuf,
    site_auth: Option<Folder>,
    folders: Vec<Folder>,
    wp_uploads_no_scripts: bool,
    script_free: Vec<WebPath>,
    blocked: Vec<(BlockKind, WebPath)>,
    apps: Vec<WebPath>,
}

/// The site's own request handlers, to nest inside a protected folder.
#[derive(Debug, Clone, Copy)]
pub struct Handlers<'a> {
    /// The PHP location (or the one refusing `.php`), indented for server level.
    pub php: &'a str,
    /// The arguments of the site's `try_files`.
    pub tries: &'a str,
    /// The site runs PHP: application folders have a front controller.
    pub php_site: bool,
}

/// `16 hex of sha256(domain)`: Nginx variable names allow neither `.` nor
/// `-`, and a lossy mapping (`a-b.com` / `a.b.com`) would collide.
fn site_hash(domain: &Domain) -> String {
    let digest = Sha256::digest(domain.as_str().as_bytes());
    let mut s = String::with_capacity(16);
    for b in digest.iter().take(8) {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// `.` is the only character of a [`WebPath`] that is special in a regex.
fn regex_segment(seg: &str) -> String {
    seg.replace('.', "[.]")
}

fn indent(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 64);
    for line in text.split_inclusive('\n') {
        if line.trim().is_empty() {
            out.push_str(line);
        } else {
            out.push_str("    ");
            out.push_str(line);
        }
    }
    out
}

impl SiteWeb {
    /// `None` when the site uses none of the tools (its file is then exactly
    /// what it was before they existed).
    pub fn prepare(
        cfg: &Config,
        home: &Path,
        domain: &Domain,
        web: &WebTools,
    ) -> Result<Option<Self>> {
        if web.is_empty() {
            return Ok(None);
        }
        let nets = web
            .ip_block
            .iter()
            .map(|e| IpNet::parse_field(&e.cidr, "cidr"))
            .collect::<Result<Vec<_>>>()?;
        let redirects = web
            .redirects
            .iter()
            .map(Rule::parse)
            .collect::<Result<Vec<_>>>()?;
        let mut error_pages = Vec::new();
        for c in &web.error_pages {
            error_pages.push(error_pages::parse_code(u32::from(*c))?);
        }
        let mut site_auth = None;
        let mut folders = Vec::new();
        for f in web.folders.iter().filter(|f| f.enabled) {
            let path = WebPath::parse_field(&f.path, "path")?;
            let folder = Folder {
                auth_file: auth::file_path(cfg, domain, &path),
                realm: Realm::parse_field(&f.realm, "realm")?,
                path,
            };
            if folder.path.is_root() {
                site_auth = Some(folder);
            } else {
                folders.push(folder);
            }
        }
        let path = |p: &str| WebPath::parse_field(p, "path");
        Ok(Some(Self {
            geo_var: format!("oxpanel_ipb_{}", site_hash(domain)),
            nets,
            redirects,
            error_pages,
            error_dir: error_pages::dir(home, domain),
            site_auth,
            folders,
            wp_uploads_no_scripts: web.wp_uploads_no_scripts,
            script_free: web
                .script_free
                .iter()
                .map(|f| path(&f.path))
                .collect::<Result<_>>()?,
            blocked: web
                .blocked
                .iter()
                .map(|b| Ok((b.kind, path(&b.path)?)))
                .collect::<Result<_>>()?,
            apps: web
                .app_folders
                .iter()
                .map(|f| path(&f.path))
                .collect::<Result<_>>()?,
        }))
    }

    /// The `geo` block (http context), or nothing.
    pub fn geo_block(&self) -> String {
        if self.nets.is_empty() {
            return String::new();
        }
        let mut s = format!("geo ${} {{\n    default 0;\n", self.geo_var);
        for n in &self.nets {
            let _ = writeln!(s, "    {} 1;", n.cidr());
        }
        s.push_str("}\n\n");
        s
    }

    /// The IP guard at the top of a server block, or nothing.
    pub fn ip_guard(&self) -> String {
        if self.nets.is_empty() {
            return String::new();
        }
        format!(
            "    # Blocked addresses (server rewrite phase: before any location, so
    # none escapes it), except the ACME challenges and the site's error pages.
    set $oxpanel_block ${};
    if ($uri ~ \"^/[.](well-known/acme-challenge|oxpanel-error-pages)/\") {{
        set $oxpanel_block 0;
    }}
    if ($oxpanel_block) {{
        return 403;
    }}

",
            self.geo_var
        )
    }

    /// Inside the ACME location: the whole-site password does not apply.
    pub fn acme_extra(&self) -> &'static str {
        if self.site_auth.is_some() {
            "        auth_basic off;\n"
        } else {
            ""
        }
    }

    /// A whole-site redirect replaces the site's body.
    pub fn site_redirect(&self) -> Option<String> {
        self.redirects
            .iter()
            .find(|r| r.kind == RedirectKind::Site)
            .map(|r| {
                format!(
                    "
    # Whole-site redirect.
    location / {{
{}    }}
",
                    redirect_body(r, "        ")
                )
            })
    }

    /// Server-level lines of the site's body: the whole-site password,
    /// `error_page` and the internal error-page location.
    pub fn server_level(&self) -> Result<String> {
        let mut s = String::new();
        if let Some(f) = &self.site_auth {
            let _ = write!(
                s,
                "
    # The whole site is password-protected.
    auth_basic \"{}\";
    auth_basic_user_file {};
",
                f.realm.as_str(),
                safe_path_str(&f.auth_file)?
            );
        }
        if !self.error_pages.is_empty() {
            s.push_str("\n    # Custom error pages (the account's own files).\n");
            for c in &self.error_pages {
                let _ = writeln!(s, "    error_page {c} {ERROR_PAGES_PATH}/{c}.html;");
            }
            let _ = write!(
                s,
                "    location ^~ {ERROR_PAGES_PATH}/ {{
        internal;
        alias {}/;
        disable_symlinks on;
        auth_basic off;
    }}
",
                safe_path_str(&self.error_dir)?
            );
        }
        Ok(s)
    }

    /// The script-free rules: regular-expression locations that must come
    /// before the PHP location (the first matching expression wins), at
    /// server level and again inside every protected folder (whose `^~`
    /// prefix keeps the server-level expressions from being looked at).
    /// `return` acts in the rewrite phase, before any password is asked.
    pub fn script_rules(&self) -> String {
        let mut s = String::new();
        if self.wp_uploads_no_scripts {
            s.push_str(
                "
    # Scripts never run in WordPress upload folders (at the root or in a folder).
    location ~ /wp-content/uploads/.*[.]php$ {
        return 403;
    }
",
            );
        }
        for f in &self.script_free {
            let mut pattern = String::from("^");
            for seg in f.segments() {
                pattern.push('/');
                pattern.push_str(&regex_segment(seg));
            }
            let _ = write!(
                s,
                "
    # Scripts never run in {f}.
    location ~ {pattern}/.*[.]php$ {{
        return 403;
    }}
"
            );
        }
        s
    }

    /// The application folder a request for `path` falls in (the longest).
    fn app_of(&self, path: &WebPath) -> Option<&WebPath> {
        self.apps
            .iter()
            .filter(|a| path.is_within(a))
            .max_by_key(|a| a.as_str().len())
    }

    /// `try_files` arguments for requests at or below `path`.
    fn tries_for(&self, path: &WebPath, h: Handlers<'_>) -> String {
        match self.app_of(path) {
            Some(a) if h.php_site => format!("$uri $uri/ {}/index.php$is_args$args", a.trimmed()),
            _ => h.tries.to_owned(),
        }
    }

    /// Redirect, protected-folder, blocked-path and application-folder
    /// locations, after the site's own.
    pub fn locations(&self, h: Handlers<'_>) -> Result<String> {
        let mut s = String::new();
        for r in &self.redirects {
            s.push_str(&redirect_locations(r));
        }
        for f in &self.folders {
            let _ = write!(
                s,
                "
    # Password-protected folder.
    location ^~ {path}/ {{
        auth_basic \"{realm}\";
        auth_basic_user_file {file};

        location ~ /\\. {{
            deny all;
            return 404;
        }}
{php}
        try_files {tries};
    }}
",
                path = f.path.trimmed(),
                realm = f.realm.as_str(),
                file = safe_path_str(&f.auth_file)?,
                php = indent(h.php),
                tries = self.tries_for(&f.path, h),
            );
        }
        for (kind, b) in &self.blocked {
            match kind {
                BlockKind::Folder => {
                    let _ = write!(
                        s,
                        "
    # Blocked folder: nobody may fetch anything in it.
    location = {b} {{
        return 403;
    }}
    location ^~ {b}/ {{
        return 403;
    }}
"
                    );
                }
                BlockKind::File => {
                    let _ = write!(
                        s,
                        "
    # Blocked file.
    location = {b} {{
        return 403;
    }}
"
                    );
                }
            }
        }
        if h.php_site {
            for a in &self.apps {
                // A protected folder of the same path carries the front controller.
                if self.folders.iter().any(|f| f.path.trimmed() == a.trimmed()) {
                    continue;
                }
                // A plain prefix: the server's regular expressions (dot-files,
                // script-free rules, PHP) still apply below it.
                let _ = write!(
                    s,
                    "
    # Application folder: what is not a file goes to its own index.php.
    location {a}/ {{
        try_files $uri $uri/ {a}/index.php$is_args$args;
    }}
"
                );
            }
        }
        Ok(s)
    }
}

/// `return` lines of a redirect, each line starting with `pad`.
///
/// The rest of the path comes from the raw `$request_uri`, never from the
/// decoded `$uri`: `return` writes its argument into `Location` unescaped,
/// and a decoded `%0d%0a` would split the response.
fn redirect_body(r: &Rule, pad: &str) -> String {
    let target = r.target.rendered();
    let args = if r.keep_query { "$is_args$args" } else { "" };
    let status = r.status;
    let plain = format!("{pad}return {status} \"{target}{args}\";\n");
    if !r.keep_path || r.kind == RedirectKind::Exact {
        return plain;
    }
    let mut pattern = String::from("^/+");
    if let Some(src) = &r.source {
        for seg in src.segments() {
            pattern.push_str(&regex_segment(seg));
            pattern.push_str("/+");
        }
    }
    pattern.push_str("([^?]*)");
    let base = target.trim_end_matches('/');
    format!(
        "{pad}if ($request_uri ~ \"{pattern}\") {{
{pad}    return {status} \"{base}/$1{args}\";
{pad}}}
{plain}"
    )
}

/// The locations of one redirect (none for a whole-site redirect, which
/// replaces the body).
fn redirect_locations(r: &Rule) -> String {
    let Some(src) = &r.source else {
        return String::new();
    };
    match r.kind {
        RedirectKind::Site => String::new(),
        RedirectKind::Exact => format!(
            "
    location = {src} {{
{}    }}
",
            redirect_body(r, "        ")
        ),
        RedirectKind::Prefix => {
            let exact = Rule {
                kind: RedirectKind::Exact,
                keep_path: false,
                ..r.clone()
            };
            format!(
                "
    location = {p} {{
{}    }}
    location ^~ {p}/ {{
{}    }}
",
                redirect_body(&exact, "        "),
                redirect_body(r, "        "),
                p = src.trimmed()
            )
        }
    }
}
