//! Allow-list newtypes of every field the apps RPCs take. Nothing a request
//! carries reaches a record, a file name, a unit or a script without
//! passing one of these.

use std::fmt;

use crate::error::{Error, Result};
use crate::validate::{Domain, FilePath};

/// Deepest folder below a document root an application may go into.
pub const SUBPATH_DEPTH_MAX: usize = 8;
/// Longest folder path below a document root.
pub const SUBPATH_MAX: usize = 255;
/// Longest component of that path.
pub const SUBPATH_NAME_MAX: usize = 64;
pub const TITLE_MAX: usize = 200;
pub const ADMIN_USER_MAX: usize = 60;
pub const EMAIL_MAX: usize = 254;
pub const LOCALE_MAX: usize = 16;
/// The locale used when a request names none (the one the release ships).
pub const DEFAULT_LOCALE: &str = "en_US";

/// A catalogue key: `[a-z0-9-]`, 1-32.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AppKey(String);

impl AppKey {
    pub fn parse(raw: &str) -> Result<Self> {
        let ok = (1..=32).contains(&raw.len())
            && raw
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !ok {
            return Err(Error::invalid(
                "app",
                "must be a catalogue key (a-z, 0-9, '-')",
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AppKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A folder below a site's document root, as `InstallApp` names it:
/// `/`-separated components of `[A-Za-z0-9._-]` that do not start with a
/// dot (so never `.`, `..`, a dot-file Nginx refuses to serve, or the
/// engine's own staging folder), at most [`SUBPATH_DEPTH_MAX`] deep and
/// [`SUBPATH_MAX`] bytes; `""` is the document root itself. No leading,
/// trailing or double slash.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SubPath(String);

impl SubPath {
    pub fn parse(raw: &str) -> Result<Self> {
        let field = "path";
        if raw.is_empty() {
            return Ok(Self(String::new()));
        }
        if raw.len() > SUBPATH_MAX {
            return Err(Error::invalid(
                field,
                format!("must be at most {SUBPATH_MAX} bytes"),
            ));
        }
        let mut depth = 0;
        for comp in raw.split('/') {
            depth += 1;
            let ok = !comp.is_empty()
                && comp.len() <= SUBPATH_NAME_MAX
                && !comp.starts_with('.')
                && comp
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
            if !ok {
                return Err(Error::invalid(
                    field,
                    format!("each folder name must be 1-{SUBPATH_NAME_MAX} characters of A-Z, a-z, 0-9, '.', '_', '-', not starting with '.' (no leading, trailing or double '/')"),
                ));
            }
        }
        if depth > SUBPATH_DEPTH_MAX {
            return Err(Error::invalid(
                field,
                format!("may be at most {SUBPATH_DEPTH_MAX} folders deep"),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The folder relative to the home, below `document_root`.
    pub fn under(&self, document_root: &str) -> Result<FilePath> {
        let root = FilePath::parse(document_root, "document_root")?;
        if self.is_root() {
            return Ok(root);
        }
        let mut out = root;
        for comp in self.0.split('/') {
            out = out.join(comp, "path")?;
        }
        Ok(out)
    }

    /// Whether `other` is this folder or below it (or the reverse).
    pub fn overlaps(&self, other: &Self) -> bool {
        let below = |a: &str, b: &str| a.is_empty() || a == b || b.starts_with(&format!("{a}/"));
        below(&self.0, &other.0) || below(&other.0, &self.0)
    }

    /// The URL path of the folder: `/` or `/blog`.
    pub fn url_path(&self) -> String {
        format!("/{}", self.0)
    }
}

impl fmt::Display for SubPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A site title: 1-200 characters, trimmed, no control or invisible
/// formatting characters. It only ever travels inside base64-encoded JSON
/// into the installer and is escaped by the application itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteTitle(String);

impl SiteTitle {
    pub fn parse(raw: &str) -> Result<Self> {
        let t = raw.trim();
        let n = t.chars().count();
        if n == 0 || n > TITLE_MAX {
            return Err(Error::invalid(
                "site_title",
                format!("must be 1-{TITLE_MAX} characters"),
            ));
        }
        if t.chars().any(|c| c.is_control() || is_formatting(c)) {
            return Err(Error::invalid(
                "site_title",
                "must not contain control or invisible formatting characters",
            ));
        }
        Ok(Self(t.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Bidirectional overrides and zero-width characters.
fn is_formatting(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// The administrator's login: `[A-Za-z0-9._-]`, 1-60.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminUser(String);

impl AdminUser {
    pub fn parse(raw: &str) -> Result<Self> {
        let ok = (1..=ADMIN_USER_MAX).contains(&raw.len())
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !ok {
            return Err(Error::invalid(
                "admin_user",
                format!("must be 1-{ADMIN_USER_MAX} characters of A-Z, a-z, 0-9, '.', '_', '-'"),
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The administrator's e-mail address: a local part of
/// `[A-Za-z0-9._%+-]` (1-64, not starting or ending with '.', no '..') and a
/// [`Domain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminEmail(String);

impl AdminEmail {
    pub fn parse(raw: &str) -> Result<Self> {
        let bad = || Error::invalid("admin_email", "must be an e-mail address (local@domain)");
        if raw.len() > EMAIL_MAX {
            return Err(bad());
        }
        let (local, host) = raw.rsplit_once('@').ok_or_else(bad)?;
        let local_ok = (1..=64).contains(&local.len())
            && !local.starts_with('.')
            && !local.ends_with('.')
            && !local.contains("..")
            && local.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
            });
        if !local_ok {
            return Err(bad());
        }
        Domain::parse_field(host, "admin_email").map_err(|_| bad())?;
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A locale: `ll`, `lll`, `ll_CC` or `ll_CC_variant` (`[a-z0-9]` variant),
/// at most 16; empty means [`DEFAULT_LOCALE`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locale(String);

impl Locale {
    pub fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() {
            return Ok(Self(DEFAULT_LOCALE.to_owned()));
        }
        let bad = || Error::invalid("locale", "must look like en_US, de_DE, pt_BR or fr");
        if raw.len() > LOCALE_MAX {
            return Err(bad());
        }
        let mut parts = raw.split('_');
        let lang = parts.next().unwrap_or_default();
        if !(2..=3).contains(&lang.len()) || !lang.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(bad());
        }
        if let Some(country) = parts.next() {
            if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err(bad());
            }
        }
        if let Some(variant) = parts.next() {
            if variant.is_empty()
                || !variant
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                return Err(bad());
            }
        }
        if parts.next().is_some() {
            return Err(bad());
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn parse_prefixed_id(raw: &str, prefix: &str, field: &'static str) -> Result<String> {
    let ok = raw.strip_prefix(prefix).is_some_and(|digits| {
        (10..=20).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
    });
    if !ok {
        return Err(Error::invalid(
            field,
            format!("must be '{prefix}' followed by 10-20 digits"),
        ));
    }
    Ok(raw.to_owned())
}

/// `inst` + digits: an installation. Becomes a file name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InstallationId(String);

impl InstallationId {
    pub const PREFIX: &'static str = "inst";

    pub fn parse(raw: &str) -> Result<Self> {
        parse_prefixed_id(raw, Self::PREFIX, "installation_id").map(Self)
    }

    pub fn from_millis(millis: u128) -> Self {
        Self(format!("{}{millis}", Self::PREFIX))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for InstallationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `ajob` + digits: an app job. Becomes a file and a unit name.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AppJobId(String);

impl AppJobId {
    pub const PREFIX: &'static str = "ajob";

    pub fn parse(raw: &str) -> Result<Self> {
        parse_prefixed_id(raw, Self::PREFIX, "job_id").map(Self)
    }

    pub fn from_millis(millis: u128) -> Self {
        Self(format!("{}{millis}", Self::PREFIX))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AppJobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A version string read back from an application's files (untrusted):
/// `[0-9A-Za-z.+-]`, 1-32; anything else is reported as unknown.
pub fn version_of(raw: &str) -> Option<String> {
    let ok = (1..=32).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'));
    ok.then(|| raw.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sub_paths() {
        for ok in ["", "blog", "a/b-c/d_e.f", "WordPress2"] {
            assert!(SubPath::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "/",
            "/blog",
            "blog/",
            "a//b",
            ".",
            "..",
            "a/../b",
            ".hidden",
            "a/.oxpanel-app-x",
            "a b",
            "a\\b",
            "a;b",
            "a$b",
            "ä",
            "a\nb",
            "1/2/3/4/5/6/7/8/9",
        ] {
            assert!(SubPath::parse(bad).is_err(), "{bad:?}");
        }
        let long = "a".repeat(SUBPATH_NAME_MAX + 1);
        assert!(SubPath::parse(&long).is_err());
    }

    #[test]
    fn sub_paths_resolve_below_the_document_root() -> Result<()> {
        assert_eq!(
            SubPath::parse("")?.under("public_html")?.as_str(),
            "public_html"
        );
        assert_eq!(
            SubPath::parse("blog/x")?.under("public_html")?.as_str(),
            "public_html/blog/x"
        );
        assert_eq!(SubPath::parse("blog")?.url_path(), "/blog");
        assert_eq!(SubPath::parse("")?.url_path(), "/");
        let (root, blog, blogs) = (
            SubPath::parse("")?,
            SubPath::parse("blog")?,
            SubPath::parse("blogs")?,
        );
        assert!(root.overlaps(&blog) && blog.overlaps(&root));
        assert!(!blog.overlaps(&blogs));
        assert!(SubPath::parse("blog/a")?.overlaps(&blog));
        Ok(())
    }

    #[test]
    fn the_other_fields() {
        assert!(SiteTitle::parse("My blog — ünïcode ok").is_ok());
        for bad in ["", "   ", "a\nb", "x\u{202E}y", &"t".repeat(TITLE_MAX + 1)] {
            assert!(SiteTitle::parse(bad).is_err(), "{bad:?}");
        }
        assert!(AdminUser::parse("site.admin_1-x").is_ok());
        for bad in ["", "a b", "a'b", "a\"b", "a@b", &"u".repeat(61)] {
            assert!(AdminUser::parse(bad).is_err(), "{bad:?}");
        }
        assert!(AdminEmail::parse("first.last+wp@example.org").is_ok());
        for bad in [
            "",
            "a",
            "@example.org",
            "a@",
            "a@b",
            "a b@example.org",
            "a'@example.org",
            ".a@example.org",
            "a..b@example.org",
            "a@EXAMPLE.org",
        ] {
            assert!(AdminEmail::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            Locale::parse("").map(|l| l.0).ok(),
            Some(DEFAULT_LOCALE.to_owned())
        );
        for ok in ["fr", "de_DE", "pt_BR", "de_DE_formal", "ast"] {
            assert!(Locale::parse(ok).is_ok(), "{ok}");
        }
        for bad in [
            "d",
            "DE",
            "de-DE",
            "de_de",
            "de_DE_",
            "de_DE_x_y",
            "../x",
            "de_DE'",
        ] {
            assert!(Locale::parse(bad).is_err(), "{bad:?}");
        }
        assert!(AppKey::parse("wordpress").is_ok());
        for bad in ["", "WordPress", "word press", "../x", &"a".repeat(33)] {
            assert!(AppKey::parse(bad).is_err(), "{bad:?}");
        }
        assert!(InstallationId::parse("inst1764000000000").is_ok());
        assert!(AppJobId::parse("ajob1764000000000").is_ok());
        for bad in [
            "inst",
            "inst123",
            "ajob1764000000000x",
            "j1764000000000",
            "inst/../1764000000",
        ] {
            assert!(InstallationId::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(version_of("6.8.1"), Some("6.8.1".to_owned()));
        assert_eq!(version_of("7.0-RC1"), Some("7.0-RC1".to_owned()));
        assert_eq!(version_of("6.8'; system('x"), None);
        assert_eq!(version_of(""), None);
    }
}
