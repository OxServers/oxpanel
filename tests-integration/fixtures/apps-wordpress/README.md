# A "WordPress-like" release for offline tests

Not WordPress: a few PHP files that implement exactly the functions the
engine's installer and password-reset scripts call (`wp_install`,
`is_blog_installed`, `update_option`, `get_user_by`, `wp_set_password`, …)
against the installation's own MariaDB database, so the real installer path —
download from a `file://` source, SHA-1 check, unpacking as the account,
database and user, `wp-config.php`, php-cli as the account — runs for real
without the Internet. The front page prints the site title from the
database; `wp-login.php` checks a password against the stored
`password_hash()`.

`build.sh OUTDIR` writes `OUTDIR/wordpress-fixture.tar.gz` and its `.sha1`
(like wordpress.org's `latest.tar.gz` and `latest.tar.gz.sha1`). Used by
`tests-integration/run-inside.sh` (section "one-click apps") and acceptance
phases 24 and 80.
