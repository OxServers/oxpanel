<?php
/** Fixture: wp_install() as WordPress's upgrade.php defines it (pluggable notification). */
if ( ! function_exists( 'wp_new_blog_notification' ) ) {
	function wp_new_blog_notification( $blog_title, $blog_url, $user_id, $password ) {
		// The real one sends an e-mail; the engine replaces it by a no-op.
		file_put_contents( ABSPATH . 'wp-content/notification-was-sent', 'yes' );
	}
}

function wp_install( $blog_title, $user_name, $user_email, $is_public, $deprecated = '', $user_password = '', $language = '' ) {
	$db = oxfx_db();
	$db->query( 'CREATE TABLE IF NOT EXISTS wp_options (option_name VARCHAR(191) PRIMARY KEY, option_value LONGTEXT NOT NULL)' );
	$db->query( 'CREATE TABLE IF NOT EXISTS wp_users (ID INT AUTO_INCREMENT PRIMARY KEY, user_login VARCHAR(60) NOT NULL UNIQUE, user_pass VARCHAR(255) NOT NULL, user_email VARCHAR(100) NOT NULL)' );
	update_option( 'blogname', $blog_title );
	update_option( 'admin_email', $user_email );
	update_option( 'WPLANG', $language );
	update_option( 'siteurl', 'http://' . $_SERVER['HTTP_HOST'] );
	$hash = password_hash( wp_unslash( $user_password ), PASSWORD_DEFAULT );
	$st   = $db->prepare( 'INSERT INTO wp_users (user_login, user_pass, user_email) VALUES (?, ?, ?)' );
	$st->bind_param( 'sss', $user_name, $hash, $user_email );
	$st->execute();
	$user_id = $db->insert_id;
	wp_new_blog_notification( $blog_title, get_option( 'siteurl' ), $user_id, $user_password );
	return array(
		'url'              => get_option( 'siteurl' ),
		'user_id'          => $user_id,
		'password'         => $user_password,
		'password_message' => '',
	);
}
