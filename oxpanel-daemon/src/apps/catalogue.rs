//! The applications the engine can install, and where their releases come
//! from. The catalogue is code: an entry says what the engine must check and
//! do, and no request can add one or name a source.

use std::path::PathBuf;
use std::time::Duration;

use crate::error::{Error, Result};

/// Where a release comes from (operator configuration only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// `https://…`: fetched with `--proto =https`.
    Https(String),
    /// `file:///…`: a host without the Internet, or a test. Only a source
    /// configured this way ever enables `file` for the download tool.
    File(PathBuf),
}

impl Source {
    /// Parse an operator's `OXPANEL_APPS_*_SOURCE`.
    pub fn parse(key: &str, raw: &str) -> Result<Self> {
        let raw = raw.trim();
        let bad = |why: &str| Error::invalid("config", format!("{key} {why}"));
        let printable = |s: &str| {
            !s.is_empty()
                && s.len() <= 1024
                && s.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'/' | b'.' | b'_' | b'-' | b'~' | b':')
                })
        };
        if let Some(rest) = raw.strip_prefix("https://") {
            let host = rest.split('/').next().unwrap_or_default();
            if host.is_empty() || !printable(rest) || rest.contains("..") || !rest.contains('/') {
                return Err(bad(
                    "must be https://host/path with A-Z a-z 0-9 / . _ - ~ : only",
                ));
            }
            return Ok(Self::Https(raw.to_owned()));
        }
        if let Some(path) = raw.strip_prefix("file://") {
            if !path.starts_with('/')
                || !printable(path)
                || path.contains("..")
                || path.contains(':')
            {
                return Err(bad(
                    "must be file:///absolute/path with A-Z a-z 0-9 / . _ - ~ only",
                ));
            }
            return Ok(Self::File(PathBuf::from(path)));
        }
        Err(bad("must start with https:// or file:///"))
    }

    /// The release's URL.
    pub fn archive_url(&self) -> String {
        match self {
            Self::Https(u) => u.clone(),
            Self::File(p) => format!("file://{}", p.display()),
        }
    }

    /// The published SHA-1, next to the release.
    pub fn checksum_url(&self) -> String {
        format!("{}.sha1", self.archive_url())
    }

    /// curl's `--proto`.
    pub fn protocols(&self) -> &'static str {
        match self {
            Self::Https(_) => "=https",
            Self::File(_) => "=file",
        }
    }
}

/// The `OXPANEL_APPS_*` settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppsConfig {
    /// `OXPANEL_APPS_WORDPRESS_SOURCE`.
    pub wordpress_source: Source,
    /// Root of `download/` (the download account's) and `verified/`
    /// (root's). `OXPANEL_APPS_DIR`, created by the package.
    pub dir: PathBuf,
    /// The account downloads run as (`OXPANEL_APPS_USER`, created by the package).
    pub user: String,
    /// `OXPANEL_APPS_MAX_PER_ACCOUNT`: installations per account.
    pub max_per_tenant: u32,
    /// `OXPANEL_APPS_DOWNLOAD_MAX_BYTES`: largest release accepted.
    pub download_max_bytes: u64,
    /// `OXPANEL_APPS_DOWNLOAD_TIMEOUT_SECS`: one download.
    pub download_timeout: Duration,
    /// `OXPANEL_APPS_STEP_TIMEOUT_SECS`: unpacking, the installer, a removal.
    pub step_timeout: Duration,
}

pub const DEFAULT_WORDPRESS_SOURCE: &str = "https://wordpress.org/latest.tar.gz";

impl Default for AppsConfig {
    fn default() -> Self {
        Self {
            wordpress_source: Source::Https(DEFAULT_WORDPRESS_SOURCE.to_owned()),
            dir: PathBuf::from("/var/lib/oxpanel-apps"),
            user: "oxpanel-apps".to_owned(),
            max_per_tenant: 10,
            download_max_bytes: 200 << 20,
            download_timeout: Duration::from_secs(600),
            step_timeout: Duration::from_secs(1800),
        }
    }
}

impl AppsConfig {
    pub fn from_lookup(get: &impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut c = Self::default();
        if let Some(v) = get("OXPANEL_APPS_WORDPRESS_SOURCE") {
            c.wordpress_source = Source::parse("OXPANEL_APPS_WORDPRESS_SOURCE", &v)?;
        }
        if let Some(v) = get("OXPANEL_APPS_DIR") {
            let p = PathBuf::from(v.trim());
            if !p.is_absolute() || crate::nginx::safe_path_str(&p).is_err() {
                return Err(Error::invalid(
                    "config",
                    "OXPANEL_APPS_DIR must be a plain absolute path",
                ));
            }
            c.dir = p;
        }
        if let Some(v) = get("OXPANEL_APPS_USER") {
            let v = v.trim();
            let plain = (1..=32).contains(&v.len())
                && v.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                });
            if !plain || v == "root" {
                return Err(Error::invalid(
                    "config",
                    "OXPANEL_APPS_USER must be a plain, unprivileged account name",
                ));
            }
            v.clone_into(&mut c.user);
        }
        let bounded = |key: &str, min: u64, max: u64| -> Result<Option<u64>> {
            let Some(v) = get(key) else { return Ok(None) };
            let n: u64 = v
                .trim()
                .parse()
                .map_err(|_| Error::invalid("config", format!("{key} must be a number")))?;
            if !(min..=max).contains(&n) {
                return Err(Error::invalid(
                    "config",
                    format!("{key} must be {min}..={max}"),
                ));
            }
            Ok(Some(n))
        };
        if let Some(n) = bounded("OXPANEL_APPS_MAX_PER_ACCOUNT", 0, 1000)? {
            c.max_per_tenant = u32::try_from(n).unwrap_or(1000);
        }
        if let Some(n) = bounded("OXPANEL_APPS_DOWNLOAD_MAX_BYTES", 1 << 20, 4 << 30)? {
            c.download_max_bytes = n;
        }
        if let Some(n) = bounded("OXPANEL_APPS_DOWNLOAD_TIMEOUT_SECS", 10, 7200)? {
            c.download_timeout = Duration::from_secs(n);
        }
        if let Some(n) = bounded("OXPANEL_APPS_STEP_TIMEOUT_SECS", 60, 14_400)? {
            c.step_timeout = Duration::from_secs(n);
        }
        Ok(c)
    }

    pub fn download_dir(&self) -> PathBuf {
        self.dir.join("download")
    }

    pub fn verified_dir(&self) -> PathBuf {
        self.dir.join("verified")
    }
}

/// One application of the catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct App {
    pub key: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    /// Oldest PHP it runs on (checked by the installer, as the account).
    pub min_php: &'static str,
    pub needs_database: bool,
    /// The one folder the release must have at its top.
    pub top_folder: &'static str,
    /// Files that must be in it for the release to be accepted.
    pub required_files: &'static [&'static str],
    /// The file the version is read from.
    pub version_file: &'static str,
    /// Suffix of the database and database user names (`<account>_<suffix><n>`).
    pub db_suffix: &'static str,
}

pub const WORDPRESS: App = App {
    key: "wordpress",
    name: "WordPress",
    description: "Blog and website content management system",
    min_php: "7.4",
    needs_database: true,
    top_folder: "wordpress",
    required_files: &[
        "index.php",
        "wp-load.php",
        "wp-settings.php",
        "wp-includes/version.php",
        "wp-admin/includes/upgrade.php",
    ],
    version_file: "wp-includes/version.php",
    db_suffix: "wp",
};

/// Every application of the catalogue.
pub fn catalogue() -> &'static [App] {
    &[WORDPRESS]
}

/// The catalogue entry for `key`.
pub fn find(key: &str) -> Option<App> {
    catalogue().iter().copied().find(|a| a.key == key)
}

/// Where `app`'s releases come from on this host (one entry today; a
/// second application adds its own setting here).
pub fn source<'a>(cfg: &'a AppsConfig, _app: &App) -> &'a Source {
    &cfg.wordpress_source
}

/// `$wp_version = '6.8.1';` from `wp-includes/version.php` (untrusted text).
pub fn parse_wp_version(text: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let rest = line.trim().strip_prefix("$wp_version")?.trim_start();
        let rest = rest.strip_prefix('=')?.trim_start();
        let quote = rest.chars().next().filter(|c| *c == '\'' || *c == '"')?;
        let inner = rest.get(1..)?;
        let end = inner.find(quote)?;
        super::validate::version_of(inner.get(..end)?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sources() {
        let s = Source::parse("K", "https://wordpress.org/latest.tar.gz");
        assert_eq!(
            s.ok(),
            Some(Source::Https("https://wordpress.org/latest.tar.gz".into()))
        );
        let f = Source::parse("K", "file:///srv/fixtures/wp.tar.gz");
        assert_eq!(
            f.as_ref().ok(),
            Some(&Source::File("/srv/fixtures/wp.tar.gz".into()))
        );
        assert_eq!(
            f.as_ref().map(Source::checksum_url).ok(),
            Some("file:///srv/fixtures/wp.tar.gz.sha1".to_owned())
        );
        for bad in [
            "http://wordpress.org/latest.tar.gz",
            "ftp://x/y",
            "https://",
            "https://host",
            "https://host/a b",
            "https://host/a?x=1",
            "https://host/a\"b",
            "file://relative",
            "file:///a/../etc/shadow",
            "/srv/x.tar.gz",
            "gopher://x/y",
        ] {
            assert!(Source::parse("K", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn versions_are_read_strictly() {
        let text = "<?php\n/** x */\n$wp_version = '6.8.1';\n$wp_db_version = 58975;\n";
        assert_eq!(parse_wp_version(text), Some("6.8.1".to_owned()));
        assert_eq!(
            parse_wp_version("$wp_version=\"7.0-beta\";"),
            Some("7.0-beta".into())
        );
        assert_eq!(parse_wp_version("$wp_version = '1.0\\'; evil';"), None);
        assert_eq!(parse_wp_version("$wp_version = get();"), None);
        assert_eq!(parse_wp_version(""), None);
    }

    #[test]
    fn config_bounds() {
        let get = |k: &str| match k {
            "OXPANEL_APPS_MAX_PER_ACCOUNT" => Some("3".to_owned()),
            "OXPANEL_APPS_WORDPRESS_SOURCE" => Some("file:///srv/wp.tar.gz".to_owned()),
            _ => None,
        };
        let c = AppsConfig::from_lookup(&get);
        assert!(c.as_ref().is_ok_and(|c| c.max_per_tenant == 3));
        let bad = |k: &str| (k == "OXPANEL_APPS_USER").then(|| "root".to_owned());
        assert!(AppsConfig::from_lookup(&bad).is_err());
    }
}
