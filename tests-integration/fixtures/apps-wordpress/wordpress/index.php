<?php
/** Fixture front page: the site title, from the installation's database. */
require __DIR__ . '/wp-load.php';
header( 'Content-Type: text/plain; charset=utf-8' );
echo 'FIXTURE-WP ', get_option( 'blogname' ), ' ', get_option( 'home' ), "\n";
