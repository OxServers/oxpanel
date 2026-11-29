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
//!   locations (each carrying the site's handlers nested inside).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::error::Result;
use crate::nginx::safe_path_str;
use crate::validate::Domain;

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
}

/// The site's own request handlers, to nest inside a protected folder.
#[derive(Debug, Clone, Copy)]
pub struct Handlers<'a> {
    /// The PHP location (or the one refusing `.php`), indented for server level.
    pub php: &'a str,
    /// The arguments of the site's `try_files`.
    pub tries: &'a str,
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
        Ok(Some(Self {
            geo_var: format!("oxpanel_ipb_{}", site_hash(domain)),
            nets,
            redirects,
            error_pages,
            error_dir: error_pages::dir(home, domain),
            site_auth,
            folders,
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

    /// Redirect and protected-folder locations, after the site's own.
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
                tries = h.tries,
            );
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
