//! The files of the database browser, rendered from its configuration
//! only (host name, paths, numbers — all validated). Nothing an account
//! chose ever reaches them.

use std::path::Path;

use super::config::DbBrowserConfig;
use crate::error::Result;
use crate::nginx::{safe_path_str, TLS_SETTINGS};
use crate::validate::Domain;

/// First line of every file the engine renders for the component.
pub const HEADER: &str =
    "# Managed by oxpanel-daemon (the database browser). Manual edits will be overwritten.";
/// The same for PHP files.
pub const PHP_HEADER: &str =
    "<?php\n// Managed by oxpanel-daemon (the database browser). Manual edits will be overwritten.";
/// Where the panel POSTs the token (an exact Nginx location).
pub const SIGNON_PATH: &str = "/oxpanel-signon.php";
/// phpMyAdmin's signon session (cookie) name.
pub const SIGNON_SESSION: &str = "OxDbBrowserSignon";
/// What the package's location in the default server is replaced by.
pub const PACKAGE_NOTE: &str = "# OxPanel: phpMyAdmin is served by OxPanel's database browser under its own host name (its own PHP-FPM), never in the default server.\n";
/// The schemas no account sees in the browser.
pub const HIDDEN_SCHEMAS: &str = "^(information_schema|performance_schema|mysql|sys)$";
/// The only scripts of phpMyAdmin Nginx hands to PHP: its pages
/// (`index.php`), its redirector for outside links (`url.php`) and the texts
/// of its JavaScript (`js/messages.php`, loaded by every page before any of
/// its scripts; no session, no database connection, the same for anyone).
const SCRIPTS: &str = "index|url|js/messages";
/// Directories of the package that are never served.
const DENIED_DIRS: &str =
    "setup|libraries|templates|vendor|sql|locale|doc|examples|po|scripts|bin|src|test|tmp|cache|config";
/// Longest a request may run (PHP and phpMyAdmin), seconds.
pub const EXEC_SECS: u32 = 300;

/// The sign-on URL of a host name.
pub fn url(name: &Domain) -> String {
    format!("https://{name}{SIGNON_PATH}")
}

/// The host-certificate registration (`challenges=engine`: the browser's
/// own port-80 server answers the challenges).
pub fn registration(name: &Domain) -> String {
    format!("{HEADER}\nname={name}\nchallenges=engine\n")
}

fn acme_location(challenges: &Path) -> Result<String> {
    Ok(format!(
        "    location ^~ /.well-known/acme-challenge/ {{
        alias {}/;
        default_type text/plain;
        disable_symlinks on;
    }}
",
        safe_path_str(challenges)?
    ))
}

/// The Nginx file: port 80 (challenges; a redirect once the certificate
/// exists, 503 before), and port 443 with the certificate `tls`.
pub fn nginx_conf(
    cfg: &DbBrowserConfig,
    name: &Domain,
    tls: Option<(&Path, &Path)>,
    challenges: &Path,
) -> Result<String> {
    let acme = acme_location(challenges)?;
    let Some((crt, key)) = tls else {
        return Ok(format!(
            "{HEADER}
# The database browser ({name}): waiting for its certificate (never over plain HTTP).
server {{
    listen 80;
    listen [::]:80;
    server_name {name};
    server_tokens off;
{acme}    location / {{
        add_header Retry-After 600 always;
        return 503;
    }}
}}
"
        ));
    };
    let (crt, key) = (safe_path_str(crt)?, safe_path_str(key)?);
    let sock_path = cfg.socket();
    let sock = safe_path_str(&sock_path)?;
    let root = safe_path_str(&cfg.pma_dir)?;
    let signon_path = cfg.signon_path();
    let signon = safe_path_str(&signon_path)?;
    let body = cfg.upload_mb + 1;
    Ok(format!(
        "{HEADER}
# The database browser ({name}): phpMyAdmin, signed in only through the engine.
server {{
    listen 80;
    listen [::]:80;
    server_name {name};
    server_tokens off;
{acme}    location / {{
        return 301 https://$host$request_uri;
    }}
}}
server {{
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name {name};
    server_tokens off;
    ssl_certificate {crt};
    ssl_certificate_key {key};
{TLS_SETTINGS}    add_header Strict-Transport-Security \"max-age=31536000\" always;
    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy no-referrer always;
    root {root};
    index index.php;
    client_max_body_size {body}m;
{acme}    location = {SIGNON_PATH} {{
        limit_except GET POST {{
            deny all;
        }}
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME {signon};
        fastcgi_param DOCUMENT_ROOT {root};
        fastcgi_hide_header X-Powered-By;
        fastcgi_pass unix:{sock};
    }}
    location ~ /\\. {{
        deny all;
    }}
    location ~ ^/({DENIED_DIRS})(/|$) {{
        deny all;
    }}
    location ~ ^/({SCRIPTS})\\.php$ {{
        try_files $uri =404;
        include fastcgi_params;
        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
        fastcgi_param DOCUMENT_ROOT $realpath_root;
        fastcgi_hide_header X-Powered-By;
        fastcgi_read_timeout {EXEC_SECS}s;
        fastcgi_pass unix:{sock};
    }}
    location ~ \\.php$ {{
        return 404;
    }}
    location / {{
        try_files $uri $uri/ =404;
    }}
}}
"
    ))
}

/// The PHP-FPM master of the browser (`oxpanel-db-browser.service`).
pub fn fpm_conf(cfg: &DbBrowserConfig, web_user: &str) -> Result<String> {
    let sock_path = cfg.socket();
    let sock = safe_path_str(&sock_path)?;
    let pma = safe_path_str(&cfg.pma_dir)?;
    let etc = safe_path_str(&cfg.etc_dir)?;
    let php_path = cfg.php_dir();
    let php = safe_path_str(&php_path)?;
    let tickets_path = cfg.tickets_dir();
    let tickets = safe_path_str(&tickets_path)?;
    let pma_conf_dir = cfg
        .pma_config
        .parent()
        .map(safe_path_str)
        .transpose()?
        .unwrap_or_default();
    let lifetime = cfg.session_secs();
    let upload = cfg.upload_mb;
    let post = cfg.upload_mb + 1;
    Ok(format!(
        "{}
[global]
daemonize = no
error_log = syslog
syslog.ident = oxpanel-db-browser
log_level = notice

[db-browser]
listen = {sock}
; Only the web server may connect.
listen.acl_users = {web_user}
pm = ondemand
pm.max_children = 8
pm.process_idle_timeout = 60s
pm.max_requests = 500
request_terminate_timeout = {term}s
clear_env = yes
security.limit_extensions = .php
php_admin_value[open_basedir] = {pma}/:{pma_conf_dir}/:/var/lib/phpMyAdmin/:{etc}/:{php}/:{tickets}/:/usr/share/php/:/usr/share/pear/:/usr/share/doc/phpMyAdmin/:/usr/share/licenses/phpMyAdmin/
php_admin_value[upload_tmp_dir] = {php}/temp
php_admin_value[sys_temp_dir] = {php}/temp
php_admin_value[session.save_path] = {php}/sessions
php_admin_value[session.gc_maxlifetime] = {lifetime}
php_admin_value[session.gc_probability] = 1
php_admin_value[session.gc_divisor] = 20
php_admin_flag[session.use_strict_mode] = on
php_admin_flag[session.cookie_secure] = on
php_admin_flag[session.cookie_httponly] = on
php_admin_value[upload_max_filesize] = {upload}M
php_admin_value[post_max_size] = {post}M
php_admin_value[memory_limit] = 256M
php_admin_value[max_execution_time] = {EXEC_SECS}
php_admin_value[date.timezone] = UTC
php_admin_flag[log_errors] = on
php_admin_flag[display_errors] = off
php_admin_flag[allow_url_include] = off
php_admin_flag[allow_url_fopen] = off
php_admin_flag[expose_php] = off
php_admin_flag[mysqli.allow_local_infile] = off
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl
",
        HEADER.replace('#', ";"),
        term = EXEC_SECS + 30,
    ))
}

/// phpMyAdmin's configuration: one server (MariaDB on its socket), signon
/// only. `secret` is phpMyAdmin's cookie-encryption key (32 letters and
/// digits).
pub fn pma_config(cfg: &DbBrowserConfig, mariadb_socket: &Path, secret: &str) -> Result<String> {
    let socket = safe_path_str(mariadb_socket)?;
    let php_path = cfg.php_dir();
    let php = safe_path_str(&php_path)?;
    let validity = cfg.session_secs();
    Ok(format!(
        "{PHP_HEADER}
// phpMyAdmin signs in only through the engine's sign-on: a temporary
// database account per session (OpenDatabaseBrowser). See docs/HANDBOOK.md.
declare(strict_types=1);

$cfg['blowfish_secret'] = '{secret}';
$i = 1;
$cfg['Servers'][$i]['verbose'] = 'Databases';
$cfg['Servers'][$i]['host'] = 'localhost';
$cfg['Servers'][$i]['socket'] = '{socket}';
$cfg['Servers'][$i]['compress'] = false;
$cfg['Servers'][$i]['auth_type'] = 'signon';
$cfg['Servers'][$i]['SignonSession'] = '{SIGNON_SESSION}';
$cfg['Servers'][$i]['SignonURL'] = '{SIGNON_PATH}';
$cfg['Servers'][$i]['LogoutURL'] = '{SIGNON_PATH}?signed-out';
$cfg['Servers'][$i]['SignonCookieParams'] = ['lifetime' => 0, 'path' => '/', 'domain' => '', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax'];
$cfg['Servers'][$i]['AllowRoot'] = false;
$cfg['Servers'][$i]['AllowNoPassword'] = false;
$cfg['Servers'][$i]['hide_db'] = '{HIDDEN_SCHEMAS}';
$cfg['Servers'][$i]['controluser'] = '';
$cfg['Servers'][$i]['controlpass'] = '';
$cfg['Servers'][$i]['pmadb'] = '';
$cfg['AllowArbitraryServer'] = false;
$cfg['ArbitraryServerRegexp'] = '';
$cfg['UploadDir'] = '';
$cfg['SaveDir'] = '';
$cfg['TempDir'] = '{php}/temp';
$cfg['VersionCheck'] = false;
$cfg['SendErrorReports'] = 'never';
$cfg['ShowPhpInfo'] = false;
$cfg['ShowServerInfo'] = false;
$cfg['ShowGitRevision'] = false;
$cfg['ZeroConf'] = false;
$cfg['ShowCreateDb'] = false;
$cfg['ShowChgPassword'] = false;
$cfg['AllowUserDropDatabase'] = false;
$cfg['PmaNoRelation_DisableWarning'] = true;
$cfg['LoginCookieValidity'] = {validity};
$cfg['LoginCookieStore'] = 0;
$cfg['LoginCookieDeleteAll'] = true;
$cfg['CookieSameSite'] = 'Strict';
$cfg['ExecTimeLimit'] = {EXEC_SECS};
$cfg['MysqlSslWarningSafeHosts'] = ['127.0.0.1', 'localhost'];
"
    ))
}

/// The sign-on script. A token arrives in a POST; the ticket named by its
/// SHA-256 is read and removed, and only the request whose removal
/// succeeded signs in (a token works once). A GET (phpMyAdmin sends people
/// here when their session ended, and after "log out") ends the signon
/// session.
pub fn signon_php(cfg: &DbBrowserConfig) -> Result<String> {
    let tickets_path = cfg.tickets_dir();
    let tickets = safe_path_str(&tickets_path)?;
    let prefix = super::store::ACCOUNT_PREFIX;
    Ok(format!(
        r#"{PHP_HEADER}
// The one way into phpMyAdmin: a token the engine issued (OpenDatabaseBrowser).
declare(strict_types=1);

const OXPANEL_TICKETS = '{tickets}';
const OXPANEL_SESSION = '{SIGNON_SESSION}';
const OXPANEL_REFUSED = 'This sign-on link was already used or has expired. Open the database browser again from the control panel.';

header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
header('Referrer-Policy: no-referrer');

function oxpanel_page(int $status, string $text): void
{{
    http_response_code($status);
    header('Content-Type: text/plain; charset=utf-8');
    echo $text, "\n";
    exit;
}}

function oxpanel_start_session(): void
{{
    session_set_cookie_params(['lifetime' => 0, 'path' => '/', 'domain' => '', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
    session_name(OXPANEL_SESSION);
    session_start();
}}

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {{
    if (isset($_COOKIE[OXPANEL_SESSION])) {{
        oxpanel_start_session();
        $_SESSION = [];
        session_destroy();
        setcookie(OXPANEL_SESSION, '', ['expires' => 1, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
    }}
    oxpanel_page(200, 'This database session has ended. Open the database browser again from the control panel.');
}}

$token = $_POST['token'] ?? null;
if (!is_string($token) || preg_match('/\A[A-Za-z0-9_-]{{43}}\z/', $token) !== 1) {{
    oxpanel_page(403, OXPANEL_REFUSED);
}}
$path = OXPANEL_TICKETS . '/' . hash('sha256', $token);
$raw = @file_get_contents($path, false, null, 0, 4096);
// Claim the ticket: only the request that removes it goes on.
if (!is_string($raw) || !@unlink($path)) {{
    oxpanel_page(403, OXPANEL_REFUSED);
}}
$t = json_decode($raw, true);
if (!is_array($t) || !is_string($t['user'] ?? null) || !is_string($t['password'] ?? null)
    || !is_int($t['claim_by'] ?? null) || !is_int($t['expires_at'] ?? null)
    || preg_match('/\A{prefix}[0-9a-f]{{24}}\z/', $t['user']) !== 1) {{
    oxpanel_page(403, OXPANEL_REFUSED);
}}
$now = time();
if ($now > $t['claim_by'] || $now >= $t['expires_at']) {{
    oxpanel_page(403, OXPANEL_REFUSED);
}}
oxpanel_start_session();
session_regenerate_id(true);
$_SESSION = [
    'PMA_single_signon_user' => $t['user'],
    'PMA_single_signon_password' => $t['password'],
    'oxpanel_expires_at' => $t['expires_at'],
];
session_write_close();
header('Location: /index.php', true, 303);
exit;
"#
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::path::PathBuf;

    fn cfg() -> DbBrowserConfig {
        DbBrowserConfig::default()
    }

    fn name() -> Domain {
        Domain::parse("db.example.net").unwrap()
    }

    #[test]
    fn port_80_answers_503_until_the_certificate_exists() {
        let ch = PathBuf::from("/var/lib/oxpanel-acme/challenges");
        let text = nginx_conf(&cfg(), &name(), None, &ch).unwrap();
        assert!(text.starts_with(HEADER));
        assert!(text.contains("server_name db.example.net;"));
        assert!(text.contains("return 503;"));
        assert!(text.contains("alias /var/lib/oxpanel-acme/challenges/;"));
        assert!(!text.contains("443"), "{text}");
        assert!(!text.contains("fastcgi_pass"), "{text}");
    }

    #[test]
    fn the_https_server_hands_only_four_scripts_to_php() {
        let ch = PathBuf::from("/var/lib/oxpanel-acme/challenges");
        let (crt, key) = (
            PathBuf::from("/etc/pki/oxpanel-host/db-browser.crt"),
            PathBuf::from("/etc/pki/oxpanel-host/db-browser.key"),
        );
        let text = nginx_conf(&cfg(), &name(), Some((&crt, &key)), &ch).unwrap();
        assert!(text.contains("return 301 https://$host$request_uri;"));
        assert!(text.contains("listen 443 ssl http2;"));
        assert!(text.contains("ssl_certificate /etc/pki/oxpanel-host/db-browser.crt;"));
        assert!(text.contains("add_header X-Frame-Options DENY always;"));
        assert!(text.contains("Strict-Transport-Security"));
        assert!(text.contains("root /usr/share/phpMyAdmin;"));
        assert!(text.contains("client_max_body_size 65m;"));
        assert!(text.contains(
            "location = /oxpanel-signon.php {\n        limit_except GET POST {\n            deny all;\n        }"
        ));
        assert!(text.contains("fastcgi_param SCRIPT_FILENAME /etc/oxpanel-db-browser/signon.php;"));
        assert!(text.contains("location ~ ^/(index|url|js/messages)\\.php$ {"));
        assert!(text.contains("location ~ \\.php$ {\n        return 404;"));
        assert!(text.contains("location ~ ^/(setup|libraries|"));
        assert_eq!(
            text.matches("fastcgi_pass unix:/run/oxpanel-db-browser/php.sock;")
                .count(),
            2
        );
        // The deny rules come before the scripts: regex locations match in order.
        let deny = text.find("location ~ ^/(setup").unwrap();
        let scripts = text.find("location ~ ^/(index|url|js/messages)").unwrap();
        let rest = text.find("location ~ \\.php$").unwrap();
        assert!(deny < scripts && scripts < rest);
    }

    #[test]
    fn exactly_the_needed_scripts_match_the_php_location() {
        // The regex of the location, as Nginx applies it to the path.
        let admitted = |path: &str| {
            path.strip_prefix('/')
                .and_then(|p| p.strip_suffix(".php"))
                .is_some_and(|name| SCRIPTS.split('|').any(|s| s == name))
        };
        for ok in ["/index.php", "/url.php", "/js/messages.php"] {
            assert!(admitted(ok), "{ok}");
        }
        for refused in [
            "/show_config_errors.php",
            "/setup/index.php",
            "/libraries/constants.php",
            "/vendor/autoload.php",
            "/js/index.php",
            "/js/messages.php/x.php",
            "/messages.php",
            "/x.php",
        ] {
            assert!(!admitted(refused), "{refused}");
        }
        // Only letters, digits and `/` in the alternatives: nothing a regex
        // would read as a pattern.
        assert!(SCRIPTS
            .split('|')
            .all(|s| s.chars().all(|c| c.is_ascii_alphanumeric() || c == '/')));
    }

    #[test]
    fn php_is_confined_to_the_browsers_files() {
        let text = fpm_conf(&cfg(), "nginx").unwrap();
        assert!(text.starts_with("; Managed by oxpanel-daemon"));
        assert!(text.contains("listen = /run/oxpanel-db-browser/php.sock\n"));
        assert!(text.contains("listen.acl_users = nginx\n"));
        assert!(text.contains("php_admin_value[open_basedir] = /usr/share/phpMyAdmin/:/etc/phpMyAdmin/:/var/lib/phpMyAdmin/:/etc/oxpanel-db-browser/:/var/lib/oxpanel-db-browser/php/:/var/lib/oxpanel-db-browser/tickets/:"));
        assert!(!text.contains("/home"), "{text}");
        for line in [
            "php_admin_flag[mysqli.allow_local_infile] = off",
            "php_admin_flag[allow_url_fopen] = off",
            "php_admin_flag[allow_url_include] = off",
            "php_admin_flag[expose_php] = off",
            "php_admin_flag[session.use_strict_mode] = on",
            "php_admin_value[session.save_path] = /var/lib/oxpanel-db-browser/php/sessions",
            "php_admin_value[session.gc_maxlifetime] = 1800",
            "php_admin_value[upload_max_filesize] = 64M",
            "php_admin_value[post_max_size] = 65M",
            "php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,pcntl_exec,dl",
        ] {
            assert!(text.contains(line), "{line}");
        }
    }

    #[test]
    fn phpmyadmin_signs_in_only_through_the_engine() {
        let secret = "A".repeat(32);
        let text = pma_config(&cfg(), Path::new("/var/lib/mysql/mysql.sock"), &secret).unwrap();
        assert!(text.starts_with(PHP_HEADER));
        for line in [
            "$cfg['Servers'][$i]['auth_type'] = 'signon';",
            "$cfg['Servers'][$i]['socket'] = '/var/lib/mysql/mysql.sock';",
            "$cfg['Servers'][$i]['SignonURL'] = '/oxpanel-signon.php';",
            "$cfg['Servers'][$i]['AllowRoot'] = false;",
            "$cfg['Servers'][$i]['AllowNoPassword'] = false;",
            "$cfg['AllowArbitraryServer'] = false;",
            "$cfg['UploadDir'] = '';",
            "$cfg['SaveDir'] = '';",
            "$cfg['VersionCheck'] = false;",
            "$cfg['SendErrorReports'] = 'never';",
            "$cfg['ShowPhpInfo'] = false;",
            "$cfg['ZeroConf'] = false;",
            "$cfg['LoginCookieValidity'] = 1800;",
            "$cfg['Servers'][$i]['hide_db'] = '^(information_schema|performance_schema|mysql|sys)$';",
            "$cfg['Servers'][$i]['controluser'] = '';",
        ] {
            assert!(text.contains(line), "{line}");
        }
        assert!(text.contains(&format!("$cfg['blowfish_secret'] = '{secret}';")));
        assert!(!text.contains("'cookie'"));
    }

    #[test]
    fn the_signon_script_claims_a_ticket_once() {
        let text = signon_php(&cfg()).unwrap();
        assert!(text.starts_with(PHP_HEADER));
        assert!(text.contains("const OXPANEL_TICKETS = '/var/lib/oxpanel-db-browser/tickets';"));
        assert!(text.contains("preg_match('/\\A[A-Za-z0-9_-]{43}\\z/', $token)"));
        assert!(text.contains("hash('sha256', $token)"));
        assert!(text.contains("!@unlink($path)"));
        assert!(text.contains("preg_match('/\\Aoxpanel_dbb_[0-9a-f]{24}\\z/', $t['user'])"));
        assert!(text.contains("session_regenerate_id(true);"));
        assert!(text.contains("header('Location: /index.php', true, 303);"));
        // The token is read from the POST body only, never from the URL.
        assert!(!text.contains("$_GET") && !text.contains("$_REQUEST"));
    }

    #[test]
    fn the_registration_and_the_url() {
        assert_eq!(
            registration(&name()),
            format!("{HEADER}\nname=db.example.net\nchallenges=engine\n")
        );
        assert_eq!(url(&name()), "https://db.example.net/oxpanel-signon.php");
    }
}
