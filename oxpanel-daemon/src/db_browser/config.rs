//! Host-wide settings of the database browser (`OXPANEL_DB_BROWSER_*`).
//!
//! Off until the operator installs the component (`install.sh
//! --db-browser`), because it needs a fact only the operator knows: the
//! host name it is served as, which must resolve to this host for its
//! certificate.

use std::path::PathBuf;

use crate::error::{Error, Result};
use crate::validate::Domain;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbBrowserConfig {
    /// `OXPANEL_DB_BROWSER`: offer phpMyAdmin to the accounts.
    pub enabled: bool,
    /// `OXPANEL_DB_BROWSER_NAME`: the host name it is served as (its own
    /// origin, never a path of the panel's or a site's).
    pub name: Option<Domain>,
    /// `OXPANEL_DB_BROWSER_SESSION_MINUTES`: how long a session (and its
    /// temporary database account) lives.
    pub session_minutes: u32,
    /// `OXPANEL_DB_BROWSER_MAX_SESSIONS`: live sessions per account.
    pub max_sessions: u32,
    /// `OXPANEL_DB_BROWSER_UPLOAD_MB`: largest import (PHP and Nginx).
    pub upload_mb: u32,
    /// The engine's rendered files of the component: PHP-FPM configuration,
    /// the sign-on script.
    pub etc_dir: PathBuf,
    /// Tickets (root-written, claimed by the browser's account) and the
    /// browser's own PHP sessions and temporary files (`php/`).
    pub data_dir: PathBuf,
    /// The PHP-FPM socket directory (`RuntimeDirectory=` of the service).
    pub run_dir: PathBuf,
    /// The browser's Nginx server.
    pub nginx_file: PathBuf,
    /// The package's own location in the distribution's default server,
    /// neutralised while the component is on.
    pub package_nginx_file: PathBuf,
    /// phpMyAdmin's configuration file (its path is fixed by the package).
    pub pma_config: PathBuf,
    /// phpMyAdmin's files as packaged.
    pub pma_dir: PathBuf,
}

/// Sessions live this long unless configured.
pub const DEFAULT_SESSION_MINUTES: u32 = 30;
pub const MIN_SESSION_MINUTES: u32 = 5;
pub const MAX_SESSION_MINUTES: u32 = 240;
pub const DEFAULT_MAX_SESSIONS: u32 = 3;
pub const DEFAULT_UPLOAD_MB: u32 = 64;

impl Default for DbBrowserConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: None,
            session_minutes: DEFAULT_SESSION_MINUTES,
            max_sessions: DEFAULT_MAX_SESSIONS,
            upload_mb: DEFAULT_UPLOAD_MB,
            etc_dir: PathBuf::from("/etc/oxpanel-db-browser"),
            data_dir: PathBuf::from("/var/lib/oxpanel-db-browser"),
            run_dir: PathBuf::from("/run/oxpanel-db-browser"),
            nginx_file: PathBuf::from("/etc/nginx/conf.d/oxpanel-db-browser.conf"),
            package_nginx_file: PathBuf::from("/etc/nginx/default.d/phpMyAdmin.conf"),
            pma_config: PathBuf::from("/etc/phpMyAdmin/config.inc.php"),
            pma_dir: PathBuf::from("/usr/share/phpMyAdmin"),
        }
    }
}

fn bad(key: &str, why: impl std::fmt::Display) -> Error {
    Error::invalid("config", format!("{key}: {why}"))
}

fn parse_bool(key: &str, raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" | "" => Ok(false),
        _ => Err(bad(key, format!("'{raw}' is not a boolean"))),
    }
}

impl DbBrowserConfig {
    /// Read the `OXPANEL_DB_BROWSER_*` settings.
    pub fn from_lookup(get: &impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut c = Self::default();
        if let Some(v) = get("OXPANEL_DB_BROWSER") {
            c.enabled = parse_bool("OXPANEL_DB_BROWSER", &v)?;
        }
        if let Some(v) = get("OXPANEL_DB_BROWSER_NAME").filter(|v| !v.trim().is_empty()) {
            let v = v.trim().trim_end_matches('.').to_ascii_lowercase();
            c.name = Some(Domain::parse(&v).map_err(|_| {
                bad(
                    "OXPANEL_DB_BROWSER_NAME",
                    format!("'{v}' is not a host name"),
                )
            })?);
        }
        for (key, target, min, max) in [
            (
                "OXPANEL_DB_BROWSER_SESSION_MINUTES",
                &mut c.session_minutes,
                MIN_SESSION_MINUTES,
                MAX_SESSION_MINUTES,
            ),
            (
                "OXPANEL_DB_BROWSER_MAX_SESSIONS",
                &mut c.max_sessions,
                1,
                20,
            ),
            ("OXPANEL_DB_BROWSER_UPLOAD_MB", &mut c.upload_mb, 1, 1024),
        ] {
            if let Some(v) = get(key) {
                let n: u32 = v
                    .trim()
                    .parse()
                    .map_err(|_| bad(key, format!("'{v}' is not an unsigned integer")))?;
                if !(min..=max).contains(&n) {
                    return Err(bad(key, format!("must be {min}..={max}")));
                }
                *target = n;
            }
        }
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<()> {
        if self.enabled && self.name.is_none() {
            return Err(bad(
                "OXPANEL_DB_BROWSER_NAME",
                "the database browser needs the host name it is served as (e.g. db.example.net); it must resolve to this host",
            ));
        }
        Ok(())
    }

    /// Seconds a session lives.
    pub fn session_secs(&self) -> u64 {
        u64::from(self.session_minutes) * 60
    }

    /// `<data_dir>/tickets`
    pub fn tickets_dir(&self) -> PathBuf {
        self.data_dir.join("tickets")
    }

    /// `<data_dir>/php`: the service's own `StateDirectory=`.
    pub fn php_dir(&self) -> PathBuf {
        self.data_dir.join("php")
    }

    pub fn socket(&self) -> PathBuf {
        self.run_dir.join("php.sock")
    }

    pub fn fpm_conf_path(&self) -> PathBuf {
        self.etc_dir.join("php-fpm.conf")
    }

    pub fn signon_path(&self) -> PathBuf {
        self.etc_dir.join("signon.php")
    }

    /// phpMyAdmin is installed (its front page exists).
    pub fn package_installed(&self) -> bool {
        self.pma_dir.join("index.php").exists()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::collections::HashMap;

    fn from(pairs: &[(&str, &str)]) -> Result<DbBrowserConfig> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        DbBrowserConfig::from_lookup(&|k| m.get(k).cloned())
    }

    #[test]
    fn off_by_default_and_needs_a_name_when_on() {
        let c = from(&[]).unwrap();
        assert!(!c.enabled && c.name.is_none());
        assert_eq!(
            (c.session_minutes, c.max_sessions, c.upload_mb),
            (30, 3, 64)
        );
        assert!(from(&[("OXPANEL_DB_BROWSER", "true")]).is_err());
        let c = from(&[
            ("OXPANEL_DB_BROWSER", "yes"),
            ("OXPANEL_DB_BROWSER_NAME", "DB.Example.NET."),
            ("OXPANEL_DB_BROWSER_SESSION_MINUTES", "60"),
            ("OXPANEL_DB_BROWSER_MAX_SESSIONS", "5"),
            ("OXPANEL_DB_BROWSER_UPLOAD_MB", "256"),
        ])
        .unwrap();
        assert_eq!(c.name.unwrap().as_str(), "db.example.net");
        assert_eq!(
            (c.session_minutes, c.max_sessions, c.upload_mb),
            (60, 5, 256)
        );
        for (k, v) in [
            ("OXPANEL_DB_BROWSER", "maybe"),
            ("OXPANEL_DB_BROWSER_NAME", "not a name"),
            ("OXPANEL_DB_BROWSER_NAME", "db.example.net;"),
            ("OXPANEL_DB_BROWSER_SESSION_MINUTES", "4"),
            ("OXPANEL_DB_BROWSER_SESSION_MINUTES", "241"),
            ("OXPANEL_DB_BROWSER_MAX_SESSIONS", "0"),
            ("OXPANEL_DB_BROWSER_MAX_SESSIONS", "21"),
            ("OXPANEL_DB_BROWSER_UPLOAD_MB", "0"),
            ("OXPANEL_DB_BROWSER_UPLOAD_MB", "-1"),
        ] {
            assert!(from(&[(k, v)]).is_err(), "{k}={v}");
        }
    }
}
