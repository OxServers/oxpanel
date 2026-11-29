//! What the engine writes for WordPress: `wp-config.php`, the installer and
//! password-reset scripts php-cli runs as the account, and the
//! automatic-updates must-use plugin.
//!
//! Every value that comes from a request or a record travels inside one
//! base64-encoded JSON document decoded by the script (`json_decode(
//! base64_decode('…'))`): the base64 alphabet cannot leave a single-quoted
//! PHP string, so no value can become code. `wp-config.php` holds only
//! values the engine generated or validated to plain characters (database
//! names, alphanumeric passwords and keys, the socket path).

use std::fmt::Write as _;

use base64::Engine as _;
use serde::Serialize;

use crate::error::{Error, Result};

/// Name of the configuration file in the installation's folder.
pub const CONFIG_NAME: &str = "wp-config.php";
/// The must-use plugin that switches on automatic updates.
pub const AUTO_UPDATES_DIR: &str = "wp-content/mu-plugins";
pub const AUTO_UPDATES_FILE: &str = "oxpanel-auto-updates.php";
/// Keys and salts of `wp-config.php`.
const KEYS: [&str; 8] = [
    "AUTH_KEY",
    "SECURE_AUTH_KEY",
    "LOGGED_IN_KEY",
    "NONCE_KEY",
    "AUTH_SALT",
    "SECURE_AUTH_SALT",
    "LOGGED_IN_SALT",
    "NONCE_SALT",
];
const KEY_LEN: usize = 64;

/// A value written between single quotes in PHP: only characters that need
/// no escaping there.
fn plain(value: &str) -> Result<&str> {
    if value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':'))
    {
        Ok(value)
    } else {
        Err(Error::Internal("a configuration value is not plain".into()))
    }
}

/// `wp-config.php` for a database on the local MariaDB socket, with fresh
/// keys and salts from the OS random generator.
pub fn wp_config(database: &str, user: &str, password: &str, socket: &str) -> Result<String> {
    let mut keys = String::new();
    for key in KEYS {
        let value = crate::mail::ops::random_alnum(KEY_LEN)?;
        let _ = writeln!(keys, "define( '{key}', '{value}' );");
    }
    Ok(format!(
        "<?php
/**
 * Written by OxPanel when it installed WordPress here. The database
 * password and the keys below are this installation's own; this file is
 * readable by the account only.
 */
define( 'DB_NAME', '{}' );
define( 'DB_USER', '{}' );
define( 'DB_PASSWORD', '{}' );
define( 'DB_HOST', 'localhost:{}' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );

{keys}
$table_prefix = 'wp_';

define( 'WP_DEBUG', false );

if ( ! defined( 'ABSPATH' ) ) {{
\tdefine( 'ABSPATH', __DIR__ . '/' );
}}

require_once ABSPATH . 'wp-settings.php';
",
        plain(database)?,
        plain(user)?,
        plain(password)?,
        plain(socket)?,
    ))
}

/// What the installer is told (everything a request decided).
#[derive(Serialize)]
pub struct InstallParams<'a> {
    /// Absolute folder of the installation.
    pub dir: &'a str,
    pub min_php: &'a str,
    pub host: &'a str,
    pub https: bool,
    /// URL path of the folder ("/" or "/blog").
    pub path: &'a str,
    pub url: &'a str,
    pub title: &'a str,
    pub user: &'a str,
    pub email: &'a str,
    pub password: &'a str,
    pub locale: &'a str,
}

impl std::fmt::Debug for InstallParams<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstallParams")
            .field("dir", &self.dir)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// The password reset.
#[derive(Serialize)]
pub struct ResetParams<'a> {
    pub dir: &'a str,
    pub user: &'a str,
    pub password: &'a str,
}

impl std::fmt::Debug for ResetParams<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResetParams")
            .field("dir", &self.dir)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

fn encoded(params: &impl Serialize) -> Result<String> {
    let json = serde_json::to_vec(params)
        .map_err(|e| Error::Internal(format!("serialise installer parameters: {e}")))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(json))
}

/// Shared head of both scripts: the parameters, the result line, and the
/// refusal of a folder that is (now) a symlink or not where it was.
const PRELUDE: &str = r#"<?php
error_reporting( E_ALL & ~E_DEPRECATED & ~E_NOTICE & ~E_WARNING );
ini_set( 'display_errors', 'stderr' );
$oxp = json_decode( base64_decode( 'PARAMS' ), true );
function oxpanel_result( $ok, $code, $message = '', $version = '' ) {
	echo "\noxpanel-app-result " . json_encode( array( 'ok' => $ok, 'code' => $code, 'message' => $message, 'version' => $version ) ) . "\n";
	exit( $ok ? 0 : 1 );
}
if ( ! is_array( $oxp ) ) {
	oxpanel_result( false, 'failed', 'parameters unreadable' );
}
$oxp_dir = $oxp['dir'];
if ( is_link( $oxp_dir ) || ! is_dir( $oxp_dir ) || realpath( $oxp_dir ) !== $oxp_dir ) {
	oxpanel_result( false, 'target_symlink', 'the folder changed while the job ran' );
}
chdir( $oxp_dir );
"#;

/// The installer: WordPress's own `wp_install()`, as wp-cli runs it.
pub fn install_script(p: &InstallParams<'_>) -> Result<String> {
    let body = r"if ( version_compare( PHP_VERSION, $oxp['min_php'], '<' ) ) {
	oxpanel_result( false, 'php_too_old', 'PHP ' . PHP_VERSION . ' is older than ' . $oxp['min_php'] );
}
define( 'WP_INSTALLING', true );
$_SERVER['HTTP_HOST'] = $oxp['host'];
$_SERVER['SERVER_NAME'] = $oxp['host'];
$_SERVER['SERVER_PORT'] = $oxp['https'] ? '443' : '80';
$_SERVER['REQUEST_URI'] = rtrim( $oxp['path'], '/' ) . '/wp-admin/install.php';
$_SERVER['PHP_SELF'] = $_SERVER['REQUEST_URI'];
if ( $oxp['https'] ) {
	$_SERVER['HTTPS'] = 'on';
}
// The panel shows the password; no e-mail with it is sent from here.
function wp_new_blog_notification( $blog_title, $blog_url, $user_id, $password ) {}
require $oxp_dir . '/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
if ( is_blog_installed() ) {
	oxpanel_result( false, 'already_installed', 'the database already holds an installation' );
}
$oxp_r = wp_install( $oxp['title'], $oxp['user'], $oxp['email'], true, '', wp_slash( $oxp['password'] ), $oxp['locale'] );
if ( ! is_array( $oxp_r ) || empty( $oxp_r['user_id'] ) ) {
	oxpanel_result( false, 'install_failed', 'the installer did not create the administrator' );
}
update_option( 'siteurl', $oxp['url'] );
update_option( 'home', $oxp['url'] );
global $wp_version;
oxpanel_result( true, '', '', (string) $wp_version );
";
    Ok(format!("{}{body}", PRELUDE.replace("PARAMS", &encoded(p)?)))
}

/// A new password for the administrator, with WordPress's own function.
pub fn reset_script(p: &ResetParams<'_>) -> Result<String> {
    let body = r"require $oxp_dir . '/wp-load.php';
$oxp_u = get_user_by( 'login', $oxp['user'] );
if ( ! $oxp_u ) {
	oxpanel_result( false, 'admin_user_not_found', 'the administrator no longer exists' );
}
wp_set_password( $oxp['password'], $oxp_u->ID );
global $wp_version;
oxpanel_result( true, '', '', (string) $wp_version );
";
    Ok(format!("{}{body}", PRELUDE.replace("PARAMS", &encoded(p)?)))
}

/// The must-use plugin written while automatic updates are on.
pub const AUTO_UPDATES_PLUGIN: &str = "<?php
/**
 * Plugin Name: OxPanel automatic updates
 * Description: Written by OxPanel because automatic updates are switched on
 * for this installation in the panel: every WordPress release, plugin and
 * theme updates itself. Switch it off in the panel (which removes this file).
 */
add_filter( 'allow_major_auto_core_updates', '__return_true' );
add_filter( 'allow_minor_auto_core_updates', '__return_true' );
add_filter( 'auto_update_plugin', '__return_true' );
add_filter( 'auto_update_theme', '__return_true' );
";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_never_leave_the_encoded_parameters() -> Result<()> {
        let evil = "x'); system('id'); //";
        let script = install_script(&InstallParams {
            dir: "/home/alice/public_html/blog",
            min_php: "7.4",
            host: "example.test",
            https: false,
            path: "/blog",
            url: "http://example.test/blog",
            title: evil,
            user: "admin",
            email: "a@example.test",
            password: "Secret123",
            locale: "en_US",
        })?;
        assert!(!script.contains("system('id')"));
        assert!(!script.contains("Secret123"));
        assert!(!script.contains("example.test/blog"));
        assert!(script.starts_with("<?php\n"));
        assert!(script.contains("wp_install("));
        let reset = reset_script(&ResetParams {
            dir: "/home/alice/public_html",
            user: "admin",
            password: "N3w",
        })?;
        assert!(reset.contains("wp_set_password("));
        assert!(!reset.contains("N3w"));
        Ok(())
    }

    #[test]
    fn the_configuration_holds_plain_values_only() -> Result<()> {
        let c = wp_config(
            "alice_wp1",
            "alice_wp1",
            "Pw0rd",
            "/var/lib/mysql/mysql.sock",
        )?;
        assert!(c.contains("define( 'DB_HOST', 'localhost:/var/lib/mysql/mysql.sock' );"));
        assert!(c.contains("define( 'DB_PASSWORD', 'Pw0rd' );"));
        assert_eq!(c.matches("define( 'NONCE_SALT', '").count(), 1);
        assert!(wp_config("a'b", "u", "p", "/s").is_err());
        assert!(wp_config("a", "u", "p\\", "/s").is_err());
        Ok(())
    }
}
