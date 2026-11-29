<?php
/** Fixture login: checks a password against the stored hash. */
require __DIR__ . '/wp-load.php';
header( 'Content-Type: text/plain; charset=utf-8' );
if ( 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
	echo "LOGIN FORM\n";
	return;
}
$user = get_user_by( 'login', isset( $_POST['log'] ) ? (string) $_POST['log'] : '' );
if ( $user && password_verify( isset( $_POST['pwd'] ) ? (string) $_POST['pwd'] : '', $user->user_pass ) ) {
	echo "LOGIN OK\n";
} else {
	http_response_code( 403 );
	echo "LOGIN FAILED\n";
}
