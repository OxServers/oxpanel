<?php
/** Fixture: what WordPress's wp-load.php does, minus everything else. */
if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', __DIR__ . '/' );
}
require_once ABSPATH . 'wp-config.php';
