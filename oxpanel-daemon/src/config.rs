//! Daemon configuration, read from `OXPANEL_*` environment variables.
//!
//! The systemd unit ships an `EnvironmentFile=/etc/oxpanel/daemon.env`; every
//! value has a production default so an empty file is a valid configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::auth::Scope;
use crate::error::{Error, Result};

/// Everything the daemon needs to know about its environment.
#[derive(Debug, Clone)]
pub struct Config {
    /// UNIX socket the gRPC server listens on.
    pub socket_path: PathBuf,
    /// Group that owns the socket (mode 0660). `None` = leave as created (0600, root only).
    pub socket_group: Option<String>,
    /// Peer UIDs allowed to call the API.
    pub allowed_uids: BTreeSet<u32>,
    /// Peer GIDs (effective or supplementary) allowed to call the API.
    /// The socket group is always included when set.
    pub allowed_gids: BTreeSet<u32>,
    /// Whether UID 0 may call the API regardless of the lists above.
    pub allow_root_peer: bool,
    /// Peers confined to a subset of the API: uid -> scopes. A uid that is
    /// not listed may call everything (see [`crate::auth::ScopePolicy`]).
    pub peer_scopes: BTreeMap<u32, BTreeSet<Scope>>,
    /// Inclusive UID range tenants are allocated from. A dedicated primary
    /// group with the same numeric id is created for each tenant.
    pub uid_min: u32,
    pub uid_max: u32,
    /// Parent directory of tenant homes.
    pub home_base: PathBuf,
    /// Daemon state: tenant and vhost records.
    pub state_dir: PathBuf,
    /// Directory holding one `<domain>.conf` per virtual host.
    pub nginx_conf_dir: PathBuf,
    /// File in `conf.d` that includes `nginx_conf_dir/*.conf`.
    pub nginx_include_file: PathBuf,
    /// Where tenant slice units and drop-ins are written.
    pub systemd_unit_dir: PathBuf,
    /// Per-virtual-host access and error logs.
    pub nginx_log_dir: PathBuf,
    /// One PHP-FPM pool configuration per tenant that uses PHP. World-readable
    /// (no secrets): each pool's master runs as its tenant and must read it.
    pub php_conf_dir: PathBuf,
    /// Account the web server workers run as; it is granted traverse/read
    /// access to document roots through POSIX ACLs.
    pub web_user: String,
    /// Group every tenant account is a member of. sshd confines its members
    /// to chrooted SFTP (see [`crate::sftp`]). Created by the package.
    pub tenant_group: String,
    /// The sshd configuration drop-in OxPanel owns.
    pub sshd_dropin_file: PathBuf,
    /// One authorized-keys file per tenant with SFTP access, outside the
    /// tenant's home so that the tenant cannot edit it.
    pub sftp_keys_dir: PathBuf,
    /// Group of the tenants that have an SFTP password; sshd offers password
    /// authentication to its members only. Created by the package.
    pub sftp_password_group: String,
    /// Whether tenants may be given SFTP passwords at all.
    pub sftp_passwords: SftpPasswords,
    /// Install a catch-all `default_server` that closes connections for
    /// unknown host names, so no tenant ever becomes the default site.
    pub nginx_default_server: bool,
    /// Upper bound for any single external command.
    pub command_timeout: Duration,
    /// Use the in-memory [`crate::system::FakeSystem`] instead of the real OS.
    /// For developing clients without root; never set in production.
    pub dry_run: bool,
    /// `tracing` filter directive, e.g. `info` or `oxpanel_daemon=debug`.
    pub log_filter: String,
    /// Certificates (`<domain>.crt`) and private keys (`<domain>.key`) of
    /// virtual hosts. Root-only.
    pub tls_dir: PathBuf,
    /// Working directories shared with the ACME client (see [`crate::acme`]).
    pub acme_dir: PathBuf,
    /// ACME directory certificates are requested from.
    pub acme_directory_url: String,
    /// PEM bundle the ACME client trusts instead of the system's, for a
    /// private or test certificate authority.
    pub acme_ca_file: Option<PathBuf>,
    /// Contact address registered with the ACME account.
    pub acme_email: Option<String>,
    /// ACME certificates are renewed once they expire within this time.
    pub acme_renew_before: Duration,
    /// Root-only file with the External Account Binding (`kid=`, `hmac_key=`)
    /// some certificate authorities require. Handed to the ACME client as a
    /// systemd credential, never as an argument.
    pub acme_eab_file: Option<PathBuf>,
    /// Automatic HTTPS: obtain certificates for sites without being asked.
    pub auto_https: crate::records::AutoHttpsChoice,
    /// UNIX socket of the local MariaDB server.
    pub mariadb_socket: PathBuf,
    /// Most databases one tenant may have.
    pub db_max_databases: u32,
    /// Most database users one tenant may have.
    pub db_max_users: u32,
    /// MariaDB `MAX_USER_CONNECTIONS` given to database users created from
    /// now on (1..=10000).
    pub db_max_user_connections: u32,
    /// Days a deleted database stays in the tenant's trash before it is
    /// purged (1..=366; the owner's decision is 30).
    pub db_trash_days: u32,
    /// Where backups are stored: `<backup_dir>/<tenant>/<backup id>/`. Root
    /// only; never inside a tenant home.
    pub backup_dir: PathBuf,
    /// Backups kept per tenant; older ones are removed when a new one completes.
    pub backup_keep: u32,
    /// Space that must stay free on the backup file system. A backup that
    /// could eat into it is refused, and no archive may grow into it.
    pub backup_min_free_bytes: u64,
    /// Upper bound for one backup or restore job.
    pub backup_timeout: Duration,
    /// The program a job's transient unit runs: this daemon, in worker mode.
    pub worker_exe: PathBuf,
    /// File manager bounds (`OXPANEL_FILES_*`), handed to its worker.
    pub files: crate::files_worker::Limits,
    /// Upper bound for one file-manager job (copy, delete, compress, extract).
    pub files_job_timeout: Duration,
    /// Scheduled tasks, PHP settings and scheduled backups (see [`Essentials`]).
    pub essentials: Essentials,
    /// DNS hosting (`OXPANEL_DNS_*`), see [`crate::dns::DnsConfig`].
    pub dns: crate::dns::DnsConfig,
    /// Email (`OXPANEL_MAIL_*`), see [`crate::mail::MailConfig`].
    pub mail: crate::mail::MailConfig,
    /// Host certificates (`OXPANEL_HOST_CERT_*`), see [`crate::host_certs`].
    pub host_certs: crate::host_certs::HostCertConfig,
    /// This host's public addresses as the operator gave them
    /// (`OXPANEL_PUBLIC_IPV4`/`_IPV6`); `None` falls back to DNS hosting's.
    pub public_ipv4: Option<std::net::Ipv4Addr>,
    pub public_ipv6: Option<std::net::Ipv6Addr>,
    /// fail2ban's jail directory, where install.sh writes OxPanel's jails.
    pub fail2ban_jail_dir: PathBuf,
    /// The database browser (`OXPANEL_DB_BROWSER_*`), see [`crate::db_browser`].
    pub db_browser: crate::db_browser::DbBrowserConfig,
    /// One-click apps (`OXPANEL_APPS_*`), see [`crate::apps`].
    pub apps: crate::apps::catalogue::AppsConfig,
}

/// Settings of scheduled tasks, per-site PHP settings and scheduled backups.
#[derive(Debug, Clone)]
pub struct Essentials {
    /// The time-zone database time zones are checked against.
    pub zoneinfo_dir: PathBuf,
    /// Most scheduled tasks one tenant may have (`OXPANEL_TASK_MAX_PER_TENANT`).
    pub task_max_per_tenant: u32,
    /// Shortest "every N minutes" interval (`OXPANEL_TASK_MIN_INTERVAL_MINUTES`).
    pub task_min_interval_minutes: u32,
    /// Longest time limit a task may be given (`OXPANEL_TASK_MAX_TIMEOUT_SECS`).
    pub task_max_timeout_secs: u32,
    /// Host maxima of PHP settings (`OXPANEL_PHP_MAX_*`).
    pub php_max: crate::php_settings::PhpLimits,
    /// Scheduled backups run at all (`OXPANEL_BACKUP_SCHEDULES`).
    pub backup_schedules: bool,
    /// What tenants without a choice of their own get
    /// (`OXPANEL_BACKUP_SCHEDULE_DEFAULT`).
    pub backup_schedule_default: crate::backup_schedule::Frequency,
    /// UTC hours (inclusive) the engine assigns backup times in
    /// (`OXPANEL_BACKUP_WINDOW`, e.g. `01-05`).
    pub backup_window: (u32, u32),
    /// How often the backup scheduler looks for due backups
    /// (`OXPANEL_BACKUP_SCHEDULE_CHECK_SECS`).
    pub backup_schedule_check: Duration,
}

impl Default for Essentials {
    fn default() -> Self {
        Self {
            zoneinfo_dir: PathBuf::from("/usr/share/zoneinfo"),
            task_max_per_tenant: 20,
            task_min_interval_minutes: 5,
            task_max_timeout_secs: 3600,
            php_max: crate::php_settings::PhpLimits::HOST_DEFAULT,
            backup_schedules: true,
            backup_schedule_default: crate::backup_schedule::Frequency::Off,
            backup_window: (1, 5),
            backup_schedule_check: Duration::from_secs(300),
        }
    }
}

impl Essentials {
    /// The `OXPANEL_TASK_*`, `OXPANEL_PHP_MAX_*` and backup-schedule settings.
    fn read_env(&mut self, get: &impl Fn(&str) -> Option<String>) -> Result<()> {
        let bounded = |key: &str, cur: &mut u32, min: u32, max: u32| -> Result<()> {
            if let Some(v) = get(key) {
                let n = parse_u32(key, &v)?;
                if !(min..=max).contains(&n) {
                    return Err(Error::invalid(
                        "config",
                        format!("{key} must be {min}..={max}"),
                    ));
                }
                *cur = n;
            }
            Ok(())
        };
        bounded(
            "OXPANEL_TASK_MAX_PER_TENANT",
            &mut self.task_max_per_tenant,
            0,
            1000,
        )?;
        bounded(
            "OXPANEL_TASK_MIN_INTERVAL_MINUTES",
            &mut self.task_min_interval_minutes,
            1,
            1440,
        )?;
        bounded(
            "OXPANEL_TASK_MAX_TIMEOUT_SECS",
            &mut self.task_max_timeout_secs,
            10,
            86_400,
        )?;
        let m = &mut self.php_max;
        bounded(
            "OXPANEL_PHP_MAX_MEMORY_MB",
            &mut m.memory_limit_mb,
            16,
            65_536,
        )?;
        bounded("OXPANEL_PHP_MAX_UPLOAD_MB", &mut m.upload_max_mb, 1, 65_536)?;
        bounded(
            "OXPANEL_PHP_MAX_EXECUTION_SECS",
            &mut m.max_execution_time_secs,
            1,
            86_400,
        )?;
        bounded(
            "OXPANEL_PHP_MAX_INPUT_TIME_SECS",
            &mut m.max_input_time_secs,
            1,
            86_400,
        )?;
        bounded(
            "OXPANEL_PHP_MAX_INPUT_VARS",
            &mut m.max_input_vars,
            100,
            1_000_000,
        )?;
        if let Some(v) = get("OXPANEL_BACKUP_SCHEDULES") {
            self.backup_schedules = parse_bool("OXPANEL_BACKUP_SCHEDULES", &v)?;
        }
        if let Some(v) = get("OXPANEL_BACKUP_SCHEDULE_DEFAULT") {
            self.backup_schedule_default = crate::backup_schedule::Frequency::parse(v.trim())
                .ok_or_else(|| {
                    Error::invalid(
                        "config",
                        "OXPANEL_BACKUP_SCHEDULE_DEFAULT must be off, daily or weekly",
                    )
                })?;
        }
        if let Some(v) = get("OXPANEL_BACKUP_WINDOW") {
            let bad = || {
                Error::invalid(
                    "config",
                    "OXPANEL_BACKUP_WINDOW must be two UTC hours FROM-TO (0-23, FROM <= TO), e.g. 01-05",
                )
            };
            let (from, to) = v.trim().split_once('-').ok_or_else(bad)?;
            let (from, to) = (
                from.parse::<u32>().map_err(|_| bad())?,
                to.parse::<u32>().map_err(|_| bad())?,
            );
            if from > to || to > 23 {
                return Err(bad());
            }
            self.backup_window = (from, to);
        }
        let mut secs = u32::try_from(self.backup_schedule_check.as_secs()).unwrap_or(300);
        bounded("OXPANEL_BACKUP_SCHEDULE_CHECK_SECS", &mut secs, 5, 3600)?;
        self.backup_schedule_check = Duration::from_secs(u64::from(secs));
        Ok(())
    }
}

/// Let's Encrypt's production directory.
pub const DEFAULT_ACME_DIRECTORY_URL: &str = "https://acme-v02.api.letsencrypt.org/directory";

impl Default for Config {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from("/run/oxpanel/oxpanel.sock"),
            socket_group: Some("oxpanel".to_owned()),
            allowed_uids: BTreeSet::new(),
            allowed_gids: BTreeSet::new(),
            allow_root_peer: true,
            peer_scopes: BTreeMap::new(),
            uid_min: 20_000,
            uid_max: 29_999,
            home_base: PathBuf::from("/home"),
            state_dir: PathBuf::from("/var/lib/oxpanel"),
            nginx_conf_dir: PathBuf::from("/etc/nginx/oxpanel.d"),
            nginx_include_file: PathBuf::from("/etc/nginx/conf.d/00-oxpanel.conf"),
            systemd_unit_dir: PathBuf::from("/etc/systemd/system"),
            nginx_log_dir: PathBuf::from("/var/log/nginx/oxpanel"),
            php_conf_dir: PathBuf::from("/etc/oxpanel-php"),
            web_user: "nginx".to_owned(),
            tenant_group: "oxpanel-tenants".to_owned(),
            sshd_dropin_file: PathBuf::from("/etc/ssh/sshd_config.d/60-oxpanel.conf"),
            sftp_keys_dir: PathBuf::from("/etc/oxpanel-sftp"),
            sftp_password_group: "oxpanel-sftp-password".to_owned(),
            sftp_passwords: SftpPasswords::Allowed,
            nginx_default_server: true,
            command_timeout: Duration::from_secs(60),
            dry_run: false,
            log_filter: "info".to_owned(),
            tls_dir: PathBuf::from("/etc/pki/oxpanel"),
            acme_dir: PathBuf::from("/var/lib/oxpanel-acme"),
            acme_directory_url: DEFAULT_ACME_DIRECTORY_URL.to_owned(),
            acme_ca_file: None,
            acme_email: None,
            acme_renew_before: Duration::from_secs(30 * 86_400),
            acme_eab_file: None,
            // A new site gets HTTPS by itself (the owner's intent).
            auto_https: crate::records::AutoHttpsChoice::On,
            mariadb_socket: PathBuf::from("/var/lib/mysql/mysql.sock"),
            db_max_databases: 20,
            db_max_users: 20,
            db_max_user_connections: 25,
            db_trash_days: 30,
            backup_dir: PathBuf::from("/var/lib/oxpanel-backups"),
            backup_keep: 7,
            backup_min_free_bytes: 1 << 30,
            backup_timeout: Duration::from_secs(6 * 3600),
            worker_exe: PathBuf::from("/usr/sbin/oxpanel-daemon"),
            files: crate::files_worker::Limits::default(),
            files_job_timeout: Duration::from_secs(2 * 3600),
            essentials: Essentials::default(),
            dns: crate::dns::DnsConfig::default(),
            mail: crate::mail::MailConfig::default(),
            host_certs: crate::host_certs::HostCertConfig::default(),
            public_ipv4: None,
            public_ipv6: None,
            fail2ban_jail_dir: PathBuf::from("/etc/fail2ban/jail.d"),
            db_browser: crate::db_browser::DbBrowserConfig::default(),
            apps: crate::apps::catalogue::AppsConfig::default(),
        }
    }
}

impl Config {
    /// Build a configuration from the process environment.
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Build a configuration from an arbitrary key lookup (testable).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let mut c = Self::default();
        let path = |k: &str, cur: &mut PathBuf| -> Result<()> {
            if let Some(v) = get(k) {
                let p = PathBuf::from(v.trim());
                if !p.is_absolute() {
                    return Err(Error::invalid(
                        "config",
                        format!("{k} must be an absolute path"),
                    ));
                }
                *cur = p;
            }
            Ok(())
        };
        path("OXPANEL_SOCKET_PATH", &mut c.socket_path)?;
        path("OXPANEL_HOME_BASE", &mut c.home_base)?;
        path("OXPANEL_STATE_DIR", &mut c.state_dir)?;
        path("OXPANEL_NGINX_CONF_DIR", &mut c.nginx_conf_dir)?;
        path("OXPANEL_NGINX_INCLUDE_FILE", &mut c.nginx_include_file)?;
        path("OXPANEL_SYSTEMD_UNIT_DIR", &mut c.systemd_unit_dir)?;
        path("OXPANEL_NGINX_LOG_DIR", &mut c.nginx_log_dir)?;
        path("OXPANEL_PHP_CONF_DIR", &mut c.php_conf_dir)?;
        path("OXPANEL_SSHD_DROPIN_FILE", &mut c.sshd_dropin_file)?;
        path("OXPANEL_SFTP_KEYS_DIR", &mut c.sftp_keys_dir)?;
        c.sftp_from_lookup(&get)?;
        path("OXPANEL_MARIADB_SOCKET", &mut c.mariadb_socket)?;

        if let Some(g) = get("OXPANEL_SOCKET_GROUP") {
            let g = g.trim();
            c.socket_group = if g.is_empty() {
                None
            } else {
                Some(g.to_owned())
            };
        }
        if let Some(v) = get("OXPANEL_ALLOWED_UIDS") {
            c.allowed_uids = parse_id_list("OXPANEL_ALLOWED_UIDS", &v)?;
        }
        if let Some(v) = get("OXPANEL_ALLOWED_GIDS") {
            c.allowed_gids = parse_id_list("OXPANEL_ALLOWED_GIDS", &v)?;
        }
        if let Some(v) = get("OXPANEL_ALLOW_ROOT_PEER") {
            c.allow_root_peer = parse_bool("OXPANEL_ALLOW_ROOT_PEER", &v)?;
        }
        if let Some(v) = get("OXPANEL_PEER_SCOPES") {
            c.peer_scopes = parse_peer_scopes(&v)?;
        }
        if let Some(v) = get("OXPANEL_UID_MIN") {
            c.uid_min = parse_u32("OXPANEL_UID_MIN", &v)?;
        }
        if let Some(v) = get("OXPANEL_UID_MAX") {
            c.uid_max = parse_u32("OXPANEL_UID_MAX", &v)?;
        }
        if let Some(v) = get("OXPANEL_WEB_USER") {
            let v = v.trim();
            if !is_plain_name(v) {
                return Err(Error::invalid(
                    "config",
                    "OXPANEL_WEB_USER must be a plain account name",
                ));
            }
            v.clone_into(&mut c.web_user);
        }
        if let Some(v) = get("OXPANEL_NGINX_DEFAULT_SERVER") {
            c.nginx_default_server = parse_bool("OXPANEL_NGINX_DEFAULT_SERVER", &v)?;
        }
        if let Some(v) = get("OXPANEL_COMMAND_TIMEOUT_SECS") {
            let secs = parse_u32("OXPANEL_COMMAND_TIMEOUT_SECS", &v)?;
            if secs == 0 {
                return Err(Error::invalid(
                    "config",
                    "OXPANEL_COMMAND_TIMEOUT_SECS must be > 0",
                ));
            }
            c.command_timeout = Duration::from_secs(u64::from(secs));
        }
        if let Some(v) = get("OXPANEL_DRY_RUN") {
            c.dry_run = parse_bool("OXPANEL_DRY_RUN", &v)?;
        }
        if let Some(v) = get("OXPANEL_LOG") {
            c.log_filter = v;
        }
        path("OXPANEL_TLS_DIR", &mut c.tls_dir)?;
        path("OXPANEL_ACME_DIR", &mut c.acme_dir)?;
        c.acme_from_lookup(&get)?;
        c.db_from_lookup(&get)?;
        path("OXPANEL_BACKUP_DIR", &mut c.backup_dir)?;
        c.backup_from_lookup(&get)?;
        c.files_from_lookup(&get)?;
        c.essentials.read_env(&get)?;
        c.dns = crate::dns::DnsConfig::from_lookup(&get)?;
        c.mail = crate::mail::MailConfig::from_lookup(&get)?;
        c.apps = crate::apps::catalogue::AppsConfig::from_lookup(&get)?;
        c.public_from_lookup(&get)?;
        c.db_browser = crate::db_browser::DbBrowserConfig::from_lookup(&get)?;
        c.validate()?;
        Ok(c)
    }

    /// The host-certificate and fail2ban paths, and
    /// `OXPANEL_PUBLIC_IPV4` / `OXPANEL_PUBLIC_IPV6`: an address of that
    /// family that can be reached from elsewhere (not unspecified, loopback,
    /// multicast or broadcast). Empty means not given.
    fn public_from_lookup(&mut self, get: &impl Fn(&str) -> Option<String>) -> Result<()> {
        for (key, cur) in [
            (
                "OXPANEL_HOST_CERT_REGISTRY_DIR",
                &mut self.host_certs.registry_dir,
            ),
            ("OXPANEL_HOST_CERT_DIR", &mut self.host_certs.cert_dir),
            (
                "OXPANEL_HOST_CERT_NGINX_FILE",
                &mut self.host_certs.nginx_file,
            ),
            ("OXPANEL_FAIL2BAN_JAIL_DIR", &mut self.fail2ban_jail_dir),
        ] {
            if let Some(v) = get(key) {
                let p = PathBuf::from(v.trim());
                if !p.is_absolute() {
                    return Err(Error::invalid(
                        "config",
                        format!("{key} must be an absolute path"),
                    ));
                }
                *cur = p;
            }
        }
        if let Some(v) = get("OXPANEL_PUBLIC_IPV4").filter(|v| !v.trim().is_empty()) {
            let a: std::net::Ipv4Addr = v.trim().parse().map_err(|_| {
                Error::invalid(
                    "config",
                    format!("OXPANEL_PUBLIC_IPV4: '{v}' is not an IPv4 address"),
                )
            })?;
            if a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast() {
                return Err(Error::invalid(
                    "config",
                    format!("OXPANEL_PUBLIC_IPV4: {a} cannot be this host's public address"),
                ));
            }
            self.public_ipv4 = Some(a);
        }
        if let Some(v) = get("OXPANEL_PUBLIC_IPV6").filter(|v| !v.trim().is_empty()) {
            let a: std::net::Ipv6Addr = v.trim().parse().map_err(|_| {
                Error::invalid(
                    "config",
                    format!("OXPANEL_PUBLIC_IPV6: '{v}' is not an IPv6 address"),
                )
            })?;
            if a.is_unspecified() || a.is_loopback() || a.is_multicast() {
                return Err(Error::invalid(
                    "config",
                    format!("OXPANEL_PUBLIC_IPV6: {a} cannot be this host's public address"),
                ));
            }
            self.public_ipv6 = Some(a);
        }
        Ok(())
    }

    /// The public addresses: the operator's, else DNS hosting's (as text,
    /// empty when unknown).
    pub fn public_addresses(&self) -> (String, String) {
        let v4 = self.public_ipv4.or(self.dns.ipv4);
        let v6 = self.public_ipv6.or(self.dns.ipv6);
        (
            v4.map(|a| a.to_string()).unwrap_or_default(),
            v6.map(|a| a.to_string()).unwrap_or_default(),
        )
    }

    /// The `OXPANEL_ACME_*` settings.
    fn acme_from_lookup(&mut self, get: &impl Fn(&str) -> Option<String>) -> Result<()> {
        if let Some(v) = get("OXPANEL_ACME_DIRECTORY_URL") {
            v.trim().clone_into(&mut self.acme_directory_url);
        }
        if let Some(v) = get("OXPANEL_ACME_CA_FILE") {
            let v = v.trim();
            self.acme_ca_file = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        if let Some(v) = get("OXPANEL_ACME_EMAIL") {
            let v = v.trim();
            self.acme_email = (!v.is_empty()).then(|| v.to_owned());
        }
        if let Some(v) = get("OXPANEL_ACME_EAB_FILE") {
            let v = v.trim();
            self.acme_eab_file = (!v.is_empty()).then(|| PathBuf::from(v));
        }
        if let Some(v) = get("OXPANEL_AUTO_HTTPS") {
            self.auto_https = crate::records::AutoHttpsChoice::from_opt_out(!parse_bool(
                "OXPANEL_AUTO_HTTPS",
                &v,
            )?);
        }
        if let Some(v) = get("OXPANEL_ACME_RENEW_DAYS") {
            let days = parse_u32("OXPANEL_ACME_RENEW_DAYS", &v)?;
            if !(1..=60).contains(&days) {
                return Err(Error::invalid(
                    "config",
                    "OXPANEL_ACME_RENEW_DAYS must be 1..=60",
                ));
            }
            self.acme_renew_before = Duration::from_secs(u64::from(days) * 86_400);
        }
        Ok(())
    }

    /// The ACME settings end up in the argument vector of the ACME client
    /// (through `systemd-run`, which expands `$` and `%`), so they get an
    /// allow-list too.
    fn validate_acme(&self) -> Result<()> {
        let url = &self.acme_directory_url;
        let rest = url.strip_prefix("https://").unwrap_or_default();
        if rest.is_empty()
            || url.len() > 255
            || !rest.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'~' | b':' | b'/')
            })
        {
            return Err(Error::invalid(
                "config",
                "OXPANEL_ACME_DIRECTORY_URL must be an https:// URL made of A-Z, a-z, 0-9 and . - _ ~ : /",
            ));
        }
        if let Some(p) = &self.acme_ca_file {
            check_path("OXPANEL_ACME_CA_FILE", p)?;
        }
        if let Some(p) = &self.acme_eab_file {
            check_path("OXPANEL_ACME_EAB_FILE", p)?;
        }
        if let Some(email) = &self.acme_email {
            let ok = email.len() <= 254
                && email.split_once('@').is_some_and(|(local, host)| {
                    !local.is_empty()
                        && local.bytes().all(|b| {
                            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
                        })
                        && crate::validate::Domain::parse(host).is_ok()
                });
            if !ok {
                return Err(Error::invalid(
                    "config",
                    "OXPANEL_ACME_EMAIL must be a plain address such as hostmaster@example.com",
                ));
            }
        }
        if self.tls_dir == self.acme_dir
            || self.tls_dir.starts_with(&self.acme_dir)
            || self.acme_dir.starts_with(&self.tls_dir)
        {
            return Err(Error::invalid(
                "config",
                "OXPANEL_TLS_DIR and OXPANEL_ACME_DIR must be separate directories",
            ));
        }
        Ok(())
    }

    /// Cross-field checks.
    pub fn validate(&self) -> Result<()> {
        for (key, p) in [
            ("OXPANEL_SOCKET_PATH", &self.socket_path),
            ("OXPANEL_HOME_BASE", &self.home_base),
            ("OXPANEL_STATE_DIR", &self.state_dir),
            ("OXPANEL_NGINX_CONF_DIR", &self.nginx_conf_dir),
            ("OXPANEL_NGINX_INCLUDE_FILE", &self.nginx_include_file),
            ("OXPANEL_SYSTEMD_UNIT_DIR", &self.systemd_unit_dir),
            ("OXPANEL_NGINX_LOG_DIR", &self.nginx_log_dir),
            ("OXPANEL_PHP_CONF_DIR", &self.php_conf_dir),
            ("OXPANEL_TLS_DIR", &self.tls_dir),
            ("OXPANEL_ACME_DIR", &self.acme_dir),
            ("OXPANEL_SSHD_DROPIN_FILE", &self.sshd_dropin_file),
            ("OXPANEL_SFTP_KEYS_DIR", &self.sftp_keys_dir),
            ("OXPANEL_MARIADB_SOCKET", &self.mariadb_socket),
            ("OXPANEL_BACKUP_DIR", &self.backup_dir),
            (
                "OXPANEL_HOST_CERT_REGISTRY_DIR",
                &self.host_certs.registry_dir,
            ),
            ("OXPANEL_HOST_CERT_DIR", &self.host_certs.cert_dir),
            ("OXPANEL_HOST_CERT_NGINX_FILE", &self.host_certs.nginx_file),
            ("OXPANEL_FAIL2BAN_JAIL_DIR", &self.fail2ban_jail_dir),
        ] {
            check_path(key, p)?;
        }
        self.validate_acme()?;
        self.validate_backup()?;
        if self.uid_min < 1000 {
            return Err(Error::invalid(
                "config",
                "OXPANEL_UID_MIN must be >= 1000 (system accounts are below)",
            ));
        }
        if self.uid_max < self.uid_min {
            return Err(Error::invalid(
                "config",
                "OXPANEL_UID_MAX must be >= OXPANEL_UID_MIN",
            ));
        }
        if self.uid_max == u32::MAX {
            return Err(Error::invalid(
                "config",
                "OXPANEL_UID_MAX must be < 4294967295",
            ));
        }
        if self.nginx_conf_dir
            == self
                .nginx_include_file
                .parent()
                .unwrap_or(&self.nginx_conf_dir)
        {
            return Err(Error::invalid(
                "config",
                "OXPANEL_NGINX_INCLUDE_FILE must not live inside OXPANEL_NGINX_CONF_DIR",
            ));
        }
        if !(1..=10_000).contains(&self.db_max_user_connections) {
            return Err(Error::invalid(
                "config",
                "OXPANEL_DB_MAX_USER_CONNECTIONS must be 1..=10000",
            ));
        }
        if !(1..=366).contains(&self.db_trash_days) {
            return Err(Error::invalid(
                "config",
                "OXPANEL_DB_TRASH_DAYS must be 1..=366",
            ));
        }
        Ok(())
    }

    /// `state_dir/db-trash`: one record per database in a tenant's trash.
    pub fn db_trash_dir(&self) -> PathBuf {
        self.state_dir.join("db-trash")
    }

    /// `state_dir/databases`.
    pub fn databases_dir(&self) -> PathBuf {
        self.state_dir.join("databases")
    }

    /// `state_dir/db-users`.
    pub fn db_users_dir(&self) -> PathBuf {
        self.state_dir.join("db-users")
    }

    /// `state_dir/tenants`.
    pub fn tenants_dir(&self) -> PathBuf {
        self.state_dir.join("tenants")
    }

    /// `state_dir/vhosts`.
    pub fn vhosts_dir(&self) -> PathBuf {
        self.state_dir.join("vhosts")
    }

    /// `state_dir/backups`: one record per backup.
    pub fn backup_records_dir(&self) -> PathBuf {
        self.state_dir.join("backups")
    }

    /// `state_dir/file-jobs`: one record (and one request) per file-manager job.
    pub fn file_jobs_dir(&self) -> PathBuf {
        self.state_dir.join("file-jobs")
    }

    /// `state_dir/uploads`: one record per upload in progress.
    pub fn uploads_dir(&self) -> PathBuf {
        self.state_dir.join("uploads")
    }

    /// `state_dir/jobs`: one record per backup or restore job.
    pub fn jobs_dir(&self) -> PathBuf {
        self.state_dir.join("jobs")
    }
    /// `state_dir/tasks`: one record per scheduled task.
    pub fn tasks_dir(&self) -> PathBuf {
        self.state_dir.join("tasks")
    }

    /// `state_dir/backup-schedules`: one record per tenant the backup
    /// scheduler knows.
    pub fn backup_schedules_dir(&self) -> PathBuf {
        self.state_dir.join("backup-schedules")
    }

    /// `state_dir/sftp`: one root-owned chroot directory per tenant with SFTP
    /// access; the tenant's home is bind-mounted inside it.
    pub fn sftp_chroot_dir(&self) -> PathBuf {
        self.state_dir.join("sftp")
    }

    /// Root-only directory next to the socket where commands that must run
    /// outside the daemon's sandbox leave their output (see [`crate::quota`]).
    pub fn scratch_dir(&self) -> PathBuf {
        self.socket_path
            .parent()
            .unwrap_or(&self.state_dir)
            .join("scratch")
    }
}

/// Host-wide policy on SFTP passwords (`OXPANEL_SFTP_PASSWORDS`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SftpPasswords {
    /// A tenant may be given one (opt-in, per tenant). The default.
    Allowed,
    /// Keys only: setting a password is refused and sshd offers no password
    /// authentication to any tenant.
    Forbidden,
}

impl Config {
    /// The backup part of [`Config::from_lookup`] (except the directory,
    /// which is read with the other paths).
    fn backup_from_lookup(&mut self, get: &impl Fn(&str) -> Option<String>) -> Result<()> {
        if let Some(v) = get("OXPANEL_BACKUP_KEEP") {
            self.backup_keep = parse_u32("OXPANEL_BACKUP_KEEP", &v)?;
        }
        if let Some(v) = get("OXPANEL_BACKUP_MIN_FREE_BYTES") {
            self.backup_min_free_bytes = v.trim().parse::<u64>().map_err(|_| {
                Error::invalid(
                    "config",
                    format!("OXPANEL_BACKUP_MIN_FREE_BYTES: '{v}' is not a number of bytes"),
                )
            })?;
        }
        if let Some(v) = get("OXPANEL_BACKUP_TIMEOUT_SECS") {
            self.backup_timeout =
                Duration::from_secs(u64::from(parse_u32("OXPANEL_BACKUP_TIMEOUT_SECS", &v)?));
        }
        Ok(())
    }

    /// The `OXPANEL_FILES_*` settings (file manager bounds). Each must be
    /// at least 1; zero would disable an operation in a confusing way.
    fn files_from_lookup(&mut self, get: &impl Fn(&str) -> Option<String>) -> Result<()> {
        let number = |key: &str, cur: &mut u64| -> Result<()> {
            if let Some(v) = get(key) {
                *cur = v
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        Error::invalid("config", format!("{key}: '{v}' must be a number above 0"))
                    })?;
            }
            Ok(())
        };
        let f = &mut self.files;
        number("OXPANEL_FILES_UPLOAD_MAX_BYTES", &mut f.upload_max_bytes)?;
        number("OXPANEL_FILES_JOB_MAX_BYTES", &mut f.job_max_bytes)?;
        number(
            "OXPANEL_FILES_EXTRACT_MAX_ENTRIES",
            &mut f.extract_max_entries,
        )?;
        number("OXPANEL_FILES_EXTRACT_MAX_RATIO", &mut f.extract_max_ratio)?;
        number("OXPANEL_FILES_LIST_MAX_ENTRIES", &mut f.list_max_entries)?;
        number("OXPANEL_FILES_WALK_MAX_ENTRIES", &mut f.walk_max_entries)?;
        let mut secs = self.files_job_timeout.as_secs();
        number("OXPANEL_FILES_JOB_TIMEOUT_SECS", &mut secs)?;
        self.files_job_timeout = Duration::from_secs(secs.max(60));
        Ok(())
    }

    /// Backup settings that cannot be checked one value at a time.
    fn validate_backup(&self) -> Result<()> {
        // A backup directory a tenant could reach would hand every archive
        // to that tenant, and let it plant files for the root-side worker.
        if self.backup_dir.starts_with(&self.home_base) {
            return Err(Error::invalid(
                "config",
                "OXPANEL_BACKUP_DIR must not be inside OXPANEL_HOME_BASE",
            ));
        }
        if !(1..=365).contains(&self.backup_keep) {
            return Err(Error::invalid(
                "config",
                "OXPANEL_BACKUP_KEEP must be between 1 and 365",
            ));
        }
        if self.backup_timeout < Duration::from_secs(60) {
            return Err(Error::invalid(
                "config",
                "OXPANEL_BACKUP_TIMEOUT_SECS must be at least 60",
            ));
        }
        Ok(())
    }

    /// The database part of [`Config::from_lookup`].
    fn db_from_lookup(&mut self, get: &impl Fn(&str) -> Option<String>) -> Result<()> {
        if let Some(v) = get("OXPANEL_DB_MAX_DATABASES") {
            self.db_max_databases = parse_u32("OXPANEL_DB_MAX_DATABASES", &v)?;
        }
        if let Some(v) = get("OXPANEL_DB_MAX_USERS") {
            self.db_max_users = parse_u32("OXPANEL_DB_MAX_USERS", &v)?;
        }
        if let Some(v) = get("OXPANEL_DB_MAX_USER_CONNECTIONS") {
            self.db_max_user_connections = parse_u32("OXPANEL_DB_MAX_USER_CONNECTIONS", &v)?;
        }
        if let Some(v) = get("OXPANEL_DB_TRASH_DAYS") {
            self.db_trash_days = parse_u32("OXPANEL_DB_TRASH_DAYS", &v)?;
        }
        Ok(())
    }

    /// The SFTP part of [`Config::from_lookup`].
    fn sftp_from_lookup(&mut self, get: &impl Fn(&str) -> Option<String>) -> Result<()> {
        for (key, target) in [
            ("OXPANEL_TENANT_GROUP", &mut self.tenant_group),
            ("OXPANEL_SFTP_PASSWORD_GROUP", &mut self.sftp_password_group),
        ] {
            if let Some(v) = get(key) {
                let v = v.trim();
                if !is_plain_name(v) {
                    return Err(Error::invalid(
                        "config",
                        format!("{key} must be a plain group name"),
                    ));
                }
                v.clone_into(target);
            }
        }
        if self.tenant_group == self.sftp_password_group {
            return Err(Error::invalid(
                "config",
                "OXPANEL_TENANT_GROUP and OXPANEL_SFTP_PASSWORD_GROUP must differ",
            ));
        }
        if let Some(v) = get("OXPANEL_SFTP_PASSWORDS") {
            self.sftp_passwords = if parse_bool("OXPANEL_SFTP_PASSWORDS", &v)? {
                SftpPasswords::Allowed
            } else {
                SftpPasswords::Forbidden
            };
        }
        Ok(())
    }
}

/// An account or group name that is safe in ACL specifications and in
/// configuration files: non-empty, `A-Z a-z 0-9 _ -` only.
fn is_plain_name(v: &str) -> bool {
    !v.is_empty()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Configured paths end up inside Nginx directives and `semanage` regular
/// expressions, so they get the same character allow-list as tenant input.
fn check_path(key: &str, p: &Path) -> Result<()> {
    let Some(s) = p.to_str() else {
        return Err(Error::invalid(
            "config",
            format!("{key} must be valid UTF-8"),
        ));
    };
    if !p.is_absolute() || s == "/" {
        return Err(Error::invalid(
            "config",
            format!("{key} must be an absolute path below /"),
        ));
    }
    if p.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return Err(Error::invalid(
            "config",
            format!("{key} must not contain '.' or '..' components"),
        ));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return Err(Error::invalid(
            "config",
            format!("{key} may only contain A-Z, a-z, 0-9, '/', '.', '_' and '-'"),
        ));
    }
    Ok(())
}

fn parse_id_list(key: &str, raw: &str) -> Result<BTreeSet<u32>> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<u32>()
                .map_err(|_| Error::invalid("config", format!("{key}: '{s}' is not a numeric id")))
        })
        .collect()
}

/// `uid:scope+scope,uid:scope` — e.g. `1001:read+vhost,1002:all`.
fn parse_peer_scopes(raw: &str) -> Result<BTreeMap<u32, BTreeSet<Scope>>> {
    const KEY: &str = "OXPANEL_PEER_SCOPES";
    let bad = |why: String| Error::invalid("config", format!("{KEY}: {why}"));
    let mut out = BTreeMap::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (uid, scopes) = entry
            .split_once(':')
            .ok_or_else(|| bad(format!("'{entry}' is not uid:scope+scope")))?;
        let uid = uid
            .trim()
            .parse::<u32>()
            .map_err(|_| bad(format!("'{uid}' is not a numeric uid")))?;
        let mut set = BTreeSet::new();
        for s in scopes.split('+').map(str::trim) {
            if s == "all" {
                set.extend(Scope::ALL);
            } else {
                set.insert(Scope::parse(s).ok_or_else(|| {
                    bad(format!(
                        "'{s}' is not a scope (read, vhost, tenant, delete, all)"
                    ))
                })?);
            }
        }
        if out.insert(uid, set).is_some() {
            return Err(bad(format!("uid {uid} is listed twice")));
        }
    }
    Ok(out)
}

fn parse_u32(key: &str, raw: &str) -> Result<u32> {
    raw.trim().parse::<u32>().map_err(|_| {
        Error::invalid(
            "config",
            format!("{key}: '{raw}' is not an unsigned integer"),
        )
    })
}

fn parse_bool(key: &str, raw: &str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(Error::invalid(
            "config",
            format!("{key}: '{raw}' is not a boolean"),
        )),
    }
}

/// For unit-test harnesses: move the locations the feature modules write to
/// (certificates, ACME, SFTP, the sshd drop-in, the scratch directory next
/// to the socket, backups) into `dir`, so no test touches the host's `/etc`, `/run`
/// or `/var/lib`.
#[cfg(test)]
pub(crate) fn sandbox_feature_paths(cfg: &mut Config, dir: &Path) {
    cfg.tls_dir = dir.join("pki");
    cfg.acme_dir = dir.join("acme");
    cfg.sftp_keys_dir = dir.join("sftp-keys");
    cfg.sshd_dropin_file = dir.join("sshd_config.d").join("60-oxpanel.conf");
    cfg.socket_path = dir.join("run").join("oxpanel.sock");
    cfg.backup_dir = dir.join("backups");
    cfg.dns.conf_dir = dir.join("named-oxpanel");
    cfg.dns.data_dir = dir.join("oxpanel-dns");
    cfg.dns.suffix_list = dir.join("public_suffix_list.dat");
    let mail = dir.join("mail");
    cfg.mail.postfix_dir = mail.join("postfix");
    cfg.mail.dovecot_dir = mail.join("dovecot");
    cfg.mail.rspamd_dir = mail.join("rspamd");
    cfg.mail.state_dir = mail.join("state");
    cfg.mail.webmail_dir = mail.join("webmail");
    cfg.mail.webmail_data_dir = mail.join("webmail-data");
    cfg.mail.nginx_file = mail.join("nginx-mail.conf");
    cfg.mail.run_dir = mail.join("run");
    cfg.mail.milter_dir = mail.join("milter");
    cfg.mail.selfsigned_dir = mail.join("pki");
    cfg.mail.roundcube_index = mail.join("roundcube").join("index.php");
    cfg.mail.resolver_dir = mail.join("resolver");
    cfg.mail.resolver_binary = mail.join("unbound");
    cfg.host_certs = crate::host_certs::HostCertConfig {
        registry_dir: dir.join("host-certificates.d"),
        cert_dir: dir.join("pki-host"),
        nginx_file: dir.join("nginx-host-certificates.conf"),
    };
    cfg.fail2ban_jail_dir = dir.join("fail2ban-jail.d");
    let dbb = dir.join("db-browser");
    cfg.db_browser.etc_dir = dbb.join("etc");
    cfg.db_browser.data_dir = dbb.join("data");
    cfg.db_browser.run_dir = dbb.join("run");
    cfg.db_browser.nginx_file = dbb.join("nginx-db-browser.conf");
    cfg.db_browser.package_nginx_file = dbb.join("nginx-default.d-phpMyAdmin.conf");
    cfg.db_browser.pma_config = dbb.join("phpMyAdmin").join("config.inc.php");
    cfg.db_browser.pma_dir = dbb.join("phpMyAdmin-files");
    cfg.apps.dir = dir.join("apps");
    for d in [dir.join("sshd_config.d"), dir.join("run")] {
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{}: {e}", d.display()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn from(pairs: &[(&str, &str)]) -> Result<Config> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Config::from_lookup(|k| m.get(k).cloned())
    }

    #[test]
    fn defaults_are_valid() {
        let c = from(&[]).ok();
        assert!(c.is_some());
    }

    #[test]
    fn parses_lists_and_flags() {
        let c = from(&[
            ("OXPANEL_ALLOWED_UIDS", "1001, 1002"),
            ("OXPANEL_ALLOWED_GIDS", "990"),
            ("OXPANEL_ALLOW_ROOT_PEER", "no"),
            ("OXPANEL_SOCKET_GROUP", ""),
            ("OXPANEL_DRY_RUN", "true"),
        ]);
        let c = match c {
            Ok(c) => c,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(c.allowed_uids, [1001, 1002].into_iter().collect());
        assert_eq!(c.allowed_gids, [990].into_iter().collect());
        assert!(!c.allow_root_peer);
        assert_eq!(c.socket_group, None);
        assert!(c.dry_run);
    }

    #[test]
    fn parses_peer_scopes() {
        let c = from(&[("OXPANEL_PEER_SCOPES", "1001:read+vhost, 1002:all,")])
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            c.peer_scopes.get(&1001),
            Some(&[Scope::Read, Scope::VHost].into_iter().collect())
        );
        assert_eq!(c.peer_scopes.get(&1002).map(BTreeSet::len), Some(4));
        assert!(from(&[]).is_ok_and(|c| c.peer_scopes.is_empty()));
        for bad in [
            "1001",
            "abc:read",
            "1001:admin",
            "1001:",
            "1001:read,1001:vhost",
        ] {
            assert!(from(&[("OXPANEL_PEER_SCOPES", bad)]).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_bad_values() {
        assert!(from(&[("OXPANEL_SOCKET_PATH", "relative/sock")]).is_err());
        assert!(from(&[("OXPANEL_ALLOWED_UIDS", "1001,abc")]).is_err());
        assert!(from(&[("OXPANEL_UID_MIN", "500")]).is_err());
        assert!(from(&[("OXPANEL_UID_MIN", "30000"), ("OXPANEL_UID_MAX", "20000")]).is_err());
        assert!(from(&[("OXPANEL_COMMAND_TIMEOUT_SECS", "0")]).is_err());
        assert!(from(&[("OXPANEL_HOME_BASE", "/srv/ho me")]).is_err());
        assert!(from(&[("OXPANEL_HOME_BASE", "/srv/../home")]).is_err());
        assert!(from(&[("OXPANEL_HOME_BASE", "/")]).is_err());
        assert!(from(&[("OXPANEL_NGINX_CONF_DIR", "/etc/nginx/ox;panel.d")]).is_err());
        assert!(from(&[("OXPANEL_HOME_BASE", "/srv/web-homes_v2")]).is_ok());
        assert!(from(&[("OXPANEL_WEB_USER", "nginx;rm")]).is_err());
        for bad in [
            "http://ca.example/directory",
            "https://",
            "https://ca.example/dir?x=$HOME",
            "https://ca.example/%n",
            "https://ca.example/a b",
        ] {
            assert!(
                from(&[("OXPANEL_ACME_DIRECTORY_URL", bad)]).is_err(),
                "{bad}"
            );
        }
        assert!(
            from(&[("OXPANEL_ACME_DIRECTORY_URL", "https://localhost:14000/dir")])
                .is_ok_and(|c| c.acme_directory_url == "https://localhost:14000/dir")
        );
        assert!(from(&[("OXPANEL_ACME_EMAIL", "ops+tls@example.com")]).is_ok());
        assert!(from(&[("OXPANEL_ACME_EMAIL", "ops@example.com --evil")]).is_err());
        assert!(from(&[("OXPANEL_ACME_CA_FILE", "/etc/pki/my ca.pem")]).is_err());
        assert!(from(&[("OXPANEL_ACME_RENEW_DAYS", "0")]).is_err());
        assert!(from(&[]).is_ok_and(|c| c.auto_https.is_on() && c.acme_eab_file.is_none()));
        assert!(from(&[("OXPANEL_AUTO_HTTPS", "false")]).is_ok_and(|c| !c.auto_https.is_on()));
        assert!(from(&[("OXPANEL_AUTO_HTTPS", "sometimes")]).is_err());
        assert!(from(&[("OXPANEL_ACME_EAB_FILE", "/etc/oxpanel/acme-eab")])
            .is_ok_and(|c| c.acme_eab_file.as_deref() == Some(Path::new("/etc/oxpanel/acme-eab"))));
        assert!(from(&[("OXPANEL_ACME_EAB_FILE", "/etc/oxpanel/acme eab")]).is_err());
        assert!(from(&[("OXPANEL_TLS_DIR", "/var/lib/oxpanel-acme/keys")]).is_err());
        assert!(from(&[("OXPANEL_TENANT_GROUP", "hosting users")]).is_err());
        assert!(from(&[("OXPANEL_TENANT_GROUP", "")]).is_err());
        assert!(from(&[("OXPANEL_SFTP_PASSWORD_GROUP", "oxpanel-tenants")]).is_err());
        assert!(from(&[("OXPANEL_SFTP_PASSWORDS", "maybe")]).is_err());
        assert_eq!(
            from(&[("OXPANEL_SFTP_PASSWORDS", "false")])
                .map(|c| c.sftp_passwords)
                .ok(),
            Some(SftpPasswords::Forbidden)
        );
        assert_eq!(
            from(&[]).map(|c| c.sftp_passwords).ok(),
            Some(SftpPasswords::Allowed)
        );
        assert!(from(&[("OXPANEL_SSHD_DROPIN_FILE", "sshd.conf")]).is_err());
        assert!(from(&[("OXPANEL_SFTP_KEYS_DIR", "/etc/ox panel")]).is_err());
        let c = from(&[
            ("OXPANEL_TENANT_GROUP", "hosting"),
            ("OXPANEL_STATE_DIR", "/srv/state"),
            ("OXPANEL_SOCKET_PATH", "/run/ox/api.sock"),
        ])
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.tenant_group, "hosting");
        assert_eq!(c.sftp_chroot_dir(), PathBuf::from("/srv/state/sftp"));
        assert_eq!(c.scratch_dir(), PathBuf::from("/run/ox/scratch"));
        assert!(from(&[("OXPANEL_MARIADB_SOCKET", "mysql.sock")]).is_err());
        assert!(from(&[("OXPANEL_MARIADB_SOCKET", "/run/my sql.sock")]).is_err());
        assert!(from(&[("OXPANEL_DB_MAX_USER_CONNECTIONS", "0")]).is_err());
        assert!(from(&[("OXPANEL_DB_MAX_DATABASES", "many")]).is_err());
        assert!(from(&[
            ("OXPANEL_MARIADB_SOCKET", "/run/mysqld/mysqld.sock"),
            ("OXPANEL_DB_MAX_DATABASES", "0"),
            ("OXPANEL_DB_MAX_USERS", "3"),
            ("OXPANEL_DB_MAX_USER_CONNECTIONS", "10"),
        ])
        .is_ok_and(|c| (
            c.db_max_databases,
            c.db_max_users,
            c.db_max_user_connections
        ) == (0, 3, 10)));
        assert!(from(&[("OXPANEL_BACKUP_DIR", "/home/backups")]).is_err());
        assert!(from(&[("OXPANEL_BACKUP_DIR", "backups")]).is_err());
        assert!(from(&[("OXPANEL_BACKUP_KEEP", "0")]).is_err());
        assert!(from(&[("OXPANEL_BACKUP_TIMEOUT_SECS", "5")]).is_err());
        assert!(from(&[("OXPANEL_BACKUP_MIN_FREE_BYTES", "1G")]).is_err());
        let c = from(&[
            ("OXPANEL_BACKUP_DIR", "/srv/backups"),
            ("OXPANEL_BACKUP_KEEP", "3"),
            ("OXPANEL_BACKUP_MIN_FREE_BYTES", "0"),
            ("OXPANEL_BACKUP_TIMEOUT_SECS", "600"),
        ])
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.backup_dir, PathBuf::from("/srv/backups"));
        assert_eq!((c.backup_keep, c.backup_min_free_bytes), (3, 0));
        assert_eq!(c.backup_timeout, Duration::from_secs(600));
        assert!(from(&[
            ("OXPANEL_NGINX_CONF_DIR", "/etc/nginx/conf.d"),
            ("OXPANEL_NGINX_INCLUDE_FILE", "/etc/nginx/conf.d/x.conf")
        ])
        .is_err());
    }

    #[test]
    fn parses_essentials_settings() {
        let c = from(&[]).unwrap_or_else(|e| panic!("{e}"));
        let e = &c.essentials;
        assert_eq!(
            (
                e.task_max_per_tenant,
                e.task_min_interval_minutes,
                e.task_max_timeout_secs
            ),
            (20, 5, 3600)
        );
        assert_eq!(e.php_max, crate::php_settings::PhpLimits::HOST_DEFAULT);
        assert!(e.backup_schedules);
        assert_eq!(
            e.backup_schedule_default,
            crate::backup_schedule::Frequency::Off
        );
        assert_eq!(e.backup_window, (1, 5));
        assert_eq!(e.backup_schedule_check, Duration::from_secs(300));
        let c = from(&[
            ("OXPANEL_TASK_MAX_PER_TENANT", "3"),
            ("OXPANEL_TASK_MIN_INTERVAL_MINUTES", "1"),
            ("OXPANEL_TASK_MAX_TIMEOUT_SECS", "60"),
            ("OXPANEL_PHP_MAX_MEMORY_MB", "512"),
            ("OXPANEL_PHP_MAX_UPLOAD_MB", "64"),
            ("OXPANEL_BACKUP_SCHEDULES", "false"),
            ("OXPANEL_BACKUP_SCHEDULE_DEFAULT", "weekly"),
            ("OXPANEL_BACKUP_WINDOW", "22-23"),
            ("OXPANEL_BACKUP_SCHEDULE_CHECK_SECS", "5"),
        ])
        .unwrap_or_else(|e| panic!("{e}"));
        let e = &c.essentials;
        assert_eq!(
            (
                e.task_max_per_tenant,
                e.task_min_interval_minutes,
                e.task_max_timeout_secs
            ),
            (3, 1, 60)
        );
        assert_eq!(
            (e.php_max.memory_limit_mb, e.php_max.upload_max_mb),
            (512, 64)
        );
        assert!(!e.backup_schedules);
        assert_eq!(
            e.backup_schedule_default,
            crate::backup_schedule::Frequency::Weekly
        );
        assert_eq!(e.backup_window, (22, 23));
        assert_eq!(e.backup_schedule_check, Duration::from_secs(5));
        for (k, v) in [
            ("OXPANEL_TASK_MIN_INTERVAL_MINUTES", "0"),
            ("OXPANEL_TASK_MAX_TIMEOUT_SECS", "5"),
            ("OXPANEL_PHP_MAX_MEMORY_MB", "8"),
            ("OXPANEL_PHP_MAX_INPUT_VARS", "10"),
            ("OXPANEL_BACKUP_SCHEDULE_DEFAULT", "hourly"),
            ("OXPANEL_BACKUP_WINDOW", "5-1"),
            ("OXPANEL_BACKUP_WINDOW", "1-24"),
            ("OXPANEL_BACKUP_WINDOW", "3"),
            ("OXPANEL_BACKUP_SCHEDULE_CHECK_SECS", "1"),
        ] {
            assert!(from(&[(k, v)]).is_err(), "{k}={v}");
        }
    }

    #[test]
    fn public_addresses_are_the_operators_else_dns_hostings() {
        let c = from(&[("OXPANEL_DNS_IPV4", "192.0.2.10")]).unwrap();
        assert_eq!(c.public_addresses(), ("192.0.2.10".into(), String::new()));
        let c = from(&[
            ("OXPANEL_DNS_IPV4", "192.0.2.10"),
            ("OXPANEL_PUBLIC_IPV4", " 198.51.100.7 "),
            ("OXPANEL_PUBLIC_IPV6", "2001:db8::7"),
        ])
        .unwrap();
        assert_eq!(
            c.public_addresses(),
            ("198.51.100.7".into(), "2001:db8::7".into())
        );
        assert_eq!(
            from(&[("OXPANEL_PUBLIC_IPV4", "")])
                .unwrap()
                .public_addresses()
                .0,
            ""
        );
        for (k, v) in [
            ("OXPANEL_PUBLIC_IPV4", "2001:db8::7"),
            ("OXPANEL_PUBLIC_IPV4", "127.0.0.1"),
            ("OXPANEL_PUBLIC_IPV4", "0.0.0.0"),
            ("OXPANEL_PUBLIC_IPV4", "224.0.0.1"),
            ("OXPANEL_PUBLIC_IPV4", "host.example"),
            ("OXPANEL_PUBLIC_IPV6", "::1"),
            ("OXPANEL_PUBLIC_IPV6", "::"),
            ("OXPANEL_PUBLIC_IPV6", "192.0.2.1"),
            ("OXPANEL_HOST_CERT_DIR", "relative"),
        ] {
            assert!(from(&[(k, v)]).is_err(), "{k}={v}");
        }
    }
}
