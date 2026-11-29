<?php
/**
 * Fixture: the few WordPress functions the engine's scripts call, on the
 * installation's own database (prepared statements only).
 */
require ABSPATH . 'wp-includes/version.php';

function oxfx_db() {
	static $db = null;
	if ( null === $db ) {
		$host   = DB_HOST;
		$socket = null;
		if ( false !== strpos( $host, ':/' ) ) {
			list( $host, $socket ) = explode( ':', $host, 2 );
		}
		mysqli_report( MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT );
		$db = new mysqli( $host, DB_USER, DB_PASSWORD, DB_NAME, 0, $socket );
		$db->set_charset( 'utf8mb4' );
	}
	return $db;
}

function wp_slash( $value ) {
	return addslashes( $value );
}

function wp_unslash( $value ) {
	return stripslashes( $value );
}

function is_wp_error( $thing ) {
	return false;
}

function is_blog_installed() {
	$r = oxfx_db()->query( "SHOW TABLES LIKE 'wp_options'" );
	if ( 0 === $r->num_rows ) {
		return false;
	}
	return null !== get_option( 'siteurl' );
}

function get_option( $name ) {
	$st = oxfx_db()->prepare( 'SELECT option_value FROM wp_options WHERE option_name = ?' );
	$st->bind_param( 's', $name );
	$st->execute();
	$row = $st->get_result()->fetch_row();
	return $row ? $row[0] : null;
}

function update_option( $name, $value ) {
	$st = oxfx_db()->prepare( 'REPLACE INTO wp_options (option_name, option_value) VALUES (?, ?)' );
	$st->bind_param( 'ss', $name, $value );
	return $st->execute();
}

function get_user_by( $field, $value ) {
	if ( 'login' !== $field ) {
		return false;
	}
	$st = oxfx_db()->prepare( 'SELECT ID, user_login, user_pass FROM wp_users WHERE user_login = ?' );
	$st->bind_param( 's', $value );
	$st->execute();
	$row = $st->get_result()->fetch_object();
	return $row ? $row : false;
}

function wp_set_password( $password, $user_id ) {
	$hash = password_hash( $password, PASSWORD_DEFAULT );
	$st   = oxfx_db()->prepare( 'UPDATE wp_users SET user_pass = ? WHERE ID = ?' );
	$st->bind_param( 'si', $hash, $user_id );
	$st->execute();
}
