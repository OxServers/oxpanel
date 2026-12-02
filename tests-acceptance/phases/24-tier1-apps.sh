#!/usr/bin/env bash
# Phase 24 — one-click apps (engine 0.4.0, tier 1, stream A), for real on the
# VM with SELinux enforcing: the fixture "WordPress" release
# (tests-integration/fixtures/apps-wordpress) from a file:// source goes the
# whole way — SHA-1 check, unpacking as the account, database and user,
# wp-config.php, php-cli as the account — and is then served by Nginx and the
# account's PHP-FPM, its login checking the generated password. Then the
# list, the password reset, automatic updates, the refusals, removal into the
# database trash, quota exhaustion (the kernel's, during the unpacking), and
# one optional real download from wordpress.org that is SKIPPED visibly when
# the VM cannot reach it. No AVC denial may appear.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 24: one-click apps (WordPress)"
FIX=/root/acc/fixtures/apps-wordpress
SRC=/srv/oxpanel-apps-fixture
AVC0=$(avc_count)
ENV_BAK=/root/acc/apps-daemon.env.bak

cleanup() {
  for t in wpacc wpaccb wpq; do
    oxpanel-ctl tenant delete "$t" --cascade --confirm "$t" --wait >/dev/null 2>&1 || true
  done
  [ -f "$ENV_BAK" ] && cp -p "$ENV_BAK" /etc/oxpanel/daemon.env && systemctl restart oxpanel-daemon
  rm -rf "$SRC"
}
trap cleanup EXIT

if ! [ -x "$FIX/build.sh" ]; then fail "the fixture release is missing ($FIX)"; phase_end; fi
for p in /usr/bin/php /usr/sbin/php-fpm /usr/bin/mariadb; do
  check "$p is installed" test -x "$p"
done
check "MariaDB is running" systemctl -q is-active mariadb
rm -rf "$SRC"; bash "$FIX/build.sh" "$SRC"
cp -p /etc/oxpanel/daemon.env "$ENV_BAK"
use_source() {
  sed -i '/^OXPANEL_APPS_WORDPRESS_SOURCE=/d' /etc/oxpanel/daemon.env
  [ -n "$1" ] && echo "OXPANEL_APPS_WORDPRESS_SOURCE=$1" >> /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
}
use_source "file://$SRC/wordpress-fixture.tar.gz"
app_install() { # tenant domain path title  → the ctl output
  oxpanel-ctl apps install --tenant "$1" --domain "$2" --path "$3" --title "$4" \
    --admin-user siteadmin --admin-email "owner@$2" 2>&1 || true
}
field() { sed -n "s/^$1=\([^ ]*\).*/\1/p" <<<"$2" | head -1; }
login() { # host path user password → body
  curl -s -H "Host: $1" --data-urlencode "log=$3" --data-urlencode "pwd=$4" "http://127.0.0.1$2/wp-login.php"
}

check "the package made the download account and the cache" bash -c 'id oxpanel-apps && test "$(stat -c "%U %a" /var/lib/oxpanel-apps/download)" = "oxpanel-apps 700" && test "$(stat -c "%U %a" /var/lib/oxpanel-apps/verified)" = "root 755"'
check "host info: applications can be installed" ctl_ok '^apps_available=true ' oxpanel-ctl host info
check "the download account has no login and no home of its own" bash -c 'test "$(getent passwd oxpanel-apps | cut -d: -f7)" = /sbin/nologin'

oxpanel-ctl tenant create wpacc >/dev/null
oxpanel-ctl tenant create wpaccb >/dev/null
oxpanel-ctl vhost set wpacc.test --tenant wpacc --php >/dev/null
oxpanel-ctl vhost set wpaccb.test --tenant wpaccb --php >/dev/null
oxpanel-ctl vhost set wpacc-static.test --tenant wpacc --root static >/dev/null
as_user wpacc mkdir -p /home/wpacc/public_html/blog

# --- install into an existing empty folder ----------------------------------
out="$(app_install wpacc wpacc.test blog "Acceptance blog")"
echo "$out" | sed 's/^admin_password=.*/admin_password=<hidden>/'
PW="$(field admin_password "$out")"; JOB="$(field job "$out")"; INST="$(field installation "$out")"
check "the installation succeeded" grep -q ' state=succeeded step=done percent=100 code=-' <<<"$out"
check "the administrator password came once (24 characters)" test "${#PW}" = 24
check "and is not shown again" ctl_ok '^admin_password_state=already_returned$' oxpanel-ctl apps job --tenant wpacc "$JOB"
B=/home/wpacc/public_html/blog
check "the release's files belong to the account" test "$(stat -c '%U:%G' $B/index.php $B/wp-load.php $B/wp-includes/version.php | sort -u)" = "wpacc:wpacc"
check "wp-config.php is the account's, mode 0600" test "$(stat -c '%U %a' $B/wp-config.php)" = "wpacc 600"
check "files carry the label of the account's own files" bash -c 'test "$(stat -c %C "$1/index.php" | cut -d: -f3)" = "$(matchpathcon -n "$1/index.php" | cut -d: -f3)"' _ "$B"
check_not "the web server cannot read wp-config.php" setpriv --reuid=nginx --regid=nginx --clear-groups -- cat $B/wp-config.php
check_not "another account cannot read wp-config.php" as_user wpaccb cat $B/wp-config.php
eventually "the front page is served through Nginx and PHP-FPM, from the database" 30 0.5 http_body_is wpacc.test /blog/ "FIXTURE-WP Acceptance blog http://wpacc.test/blog"
check "/wp-login.php answers 200" test "$(http_code wpacc.test /blog/wp-login.php)" = 200
check "the generated password logs in" test "$(login wpacc.test /blog siteadmin "$PW")" = "LOGIN OK"
check "a wrong one does not" test "$(login wpacc.test /blog siteadmin wrong)" = "LOGIN FAILED"
check "no mail was sent by the installer" test ! -e $B/wp-content/notification-was-sent
check_not "the password never reached the journal" bash -c 'journalctl -b --no-pager | grep -qF -- "$1"' _ "$PW"
check "no installer input is left on disk" test -z "$(ls -A /var/lib/oxpanel/apps/jobs | grep -v '\.json$' || true)"
check "listed with its version" ctl_ok "^installation=$INST app=wordpress domain=wpacc.test path=/blog state=ready managed=true version=6.9-fixture" oxpanel-ctl apps list --tenant wpacc
# Engine 0.5.0: the folder installation got its own front controller.
check "the installer gave /blog its own front controller" ctl_ok '^app-folder /blog$' oxpanel-ctl web app-folders wpacc.test
check "a pretty link below /blog is answered by /blog/index.php" http_body_is wpacc.test /blog/2026/12/a-post/ "FIXTURE-WP Acceptance blog http://wpacc.test/blog"
check "and scripts are off in its upload folders" ctl_ok '^wordpress_uploads=no-scripts$' oxpanel-ctl web no-scripts wpacc.test

# --- reset, automatic updates ---------------------------------------------
NEW="$(oxpanel-ctl apps reset-password --tenant wpacc "$INST" | sed -n 's/^admin_password=//p')"
check "the reset password logs in" test "$(login wpacc.test /blog siteadmin "$NEW")" = "LOGIN OK"
check "the old one no longer does" test "$(login wpacc.test /blog siteadmin "$PW")" = "LOGIN FAILED"
check "automatic updates on: the must-use plugin, written as the account" bash -c 'oxpanel-ctl apps auto-updates --tenant wpacc "$1" on >/dev/null && test "$(stat -c %U /home/wpacc/public_html/blog/wp-content/mu-plugins/oxpanel-auto-updates.php)" = wpacc' _ "$INST"
check "automatic updates off: removed" bash -c 'oxpanel-ctl apps auto-updates --tenant wpacc "$1" off | grep -q auto_updates=false && test ! -e /home/wpacc/public_html/blog/wp-content/mu-plugins/oxpanel-auto-updates.php' _ "$INST"

# --- refusals ---------------------------------------------------------------
as_user wpacc sh -c 'mkdir -p /home/wpacc/public_html/full && echo x > /home/wpacc/public_html/full/x.html && ln -s /home/wpacc/public_html/full /home/wpacc/public_html/link'
check "a folder that is not empty is refused (target_not_empty)" grep -q target_not_empty <<<"$(app_install wpacc wpacc.test full t)"
check "a symlinked folder is refused (target_symlink)" grep -q target_symlink <<<"$(app_install wpacc wpacc.test link t)"
check "a folder below a symlink is refused (target_symlink)" grep -q target_symlink <<<"$(app_install wpacc wpacc.test link/sub t)"
check "a site without PHP is refused (site_not_php)" grep -q site_not_php <<<"$(app_install wpacc wpacc-static.test x t)"
check "the refusals left nothing" bash -c '! oxpanel-ctl db list --tenant wpacc | grep -q wpacc_wp2 && test "$(oxpanel-ctl apps list --tenant wpacc | head -1)" = "installations=1 max=10" && test ! -e /home/wpacc/public_html/link/wp-config.php'

# --- removal ------------------------------------------------------------------
check "removal" ctl_ok '^removed=true database_trash_id=[0-9a-z]' oxpanel-ctl apps remove --tenant wpacc "$INST"
check "the files went (the folder existed before: it stays, empty)" bash -c 'test -d /home/wpacc/public_html/blog && test -z "$(ls -A /home/wpacc/public_html/blog)"'
check "the database is in the trash, the user dropped" bash -c 'oxpanel-ctl db trash-list wpacc | grep -q " wpacc_wp1 " && ! oxpanel-ctl db user-list --tenant wpacc | grep -q wpacc_wp1'
check "the site answers 404 there now" test "$(http_code wpacc.test /blog/wp-login.php)" = 404

# --- the document root of another account, in a suspended state -------------
out="$(app_install wpaccb wpaccb.test "" "Root site")"
check "an installation into the document root itself" grep -q ' state=succeeded ' <<<"$out"
eventually "served at the root" 30 0.5 http_body_is wpaccb.test / "FIXTURE-WP Root site http://wpaccb.test"
oxpanel-ctl tenant suspend wpaccb >/dev/null
check "while suspended the site answers 503" test "$(http_code wpaccb.test /)" = 503
check "and its installations cannot be changed" grep -q account_suspended <<<"$(oxpanel-ctl apps reset-password --tenant wpaccb "$(field installation "$out")" 2>&1 || true)"
oxpanel-ctl tenant resume wpaccb >/dev/null

# --- quota exhaustion during the unpacking (the kernel's, not the estimate) ---
if grep -q ' disk_quota=true ' <(oxpanel-ctl host info); then
  oxpanel-ctl tenant create wpq --disk 64M --inodes 100 >/dev/null
  oxpanel-ctl vhost set wpq.test --tenant wpq --php >/dev/null
  # Fill the inode quota, then free five: too few for the release.
  as_user wpq sh -c 'mkdir -p /home/wpq/fill; i=0; while touch /home/wpq/fill/f$i 2>/dev/null; do i=$((i+1)); [ $i -gt 300 ] && break; done; for j in 0 1 2 3 4; do rm -f /home/wpq/fill/f$j; done'
  out="$(app_install wpq wpq.test blog t)"
  check "the job fails on the account's quota (quota_insufficient)" grep -q 'state=failed .*code=quota_insufficient' <<<"$out"
  check "and leaves nothing: no folder, database, user or record" bash -c 'test ! -e /home/wpq/public_html/blog && ! oxpanel-ctl db list --tenant wpq | grep -q wpq_wp && ! oxpanel-ctl db user-list --tenant wpq | grep -q wpq_wp && test "$(oxpanel-ctl apps list --tenant wpq | head -1)" = "installations=0 max=10"'
  as_user wpq rm -rf /home/wpq/fill
  out="$(app_install wpq wpq.test blog t)"
  check "with room again it installs" grep -q ' state=succeeded ' <<<"$out"
else
  info "SKIP quota exhaustion: the home file system has no user quotas here (run phase 15)"
fi

check "no apps drift" bash -c '! oxpanel-ctl host reconcile | grep -q APP_'

# --- one real download from wordpress.org (optional) --------------------------
REAL=skip
if curl -sSf -o /dev/null --max-time 20 https://wordpress.org/latest.tar.gz.sha1; then
  use_source ""
  check "the source is wordpress.org again" ctl_ok 'source=https://wordpress.org/latest.tar.gz$' oxpanel-ctl apps catalog
  out="$(app_install wpacc wpacc.test real "Real WordPress")"
  echo "$out" | sed 's/^admin_password=.*/admin_password=<hidden>/'
  REAL=run
  # The checksum file answered but the release itself did not come through
  # (a transfer that broke off): the internet, not the engine. The job rolled
  # itself back; the fixture covered the installer path.
  if grep -q 'code=download_failed' <<<"$out"; then REAL=broken; fi
fi
if [ "$REAL" = broken ]; then
  info "SKIP real WordPress: its download broke off ($(sed -n 's/^message=//p' <<<"$out"))"
  check "the broken download left nothing" bash -c 'test ! -e /home/wpacc/public_html/real/wp-config.php'
elif [ "$REAL" = run ]; then
  check "real WordPress downloaded, verified and installed" grep -q ' state=succeeded ' <<<"$out"
  check "its version is read from its files" grep -qE '^installation=[^ ]+ version=[0-9]+\.[0-9]' <<<"$out"
  eventually "its front page answers 200" 30 1 bash -c 'test "$(curl -s -o /dev/null -w "%{http_code}" -H "Host: wpacc.test" http://127.0.0.1/real/)" = 200'
  check "its login page is WordPress's" bash -c 'curl -s -H "Host: wpacc.test" http://127.0.0.1/real/wp-login.php | grep -q "wp-submit"'
  check "its tables exist in its own database" bash -c 'mariadb --no-defaults -uroot -N -e "SHOW TABLES FROM wpacc_wp2" | grep -q wp_options'
  # Engine 0.5.0: pretty links of a WordPress in a folder (its own front controller).
  check "the installer gave its folder a front controller" ctl_ok '^app-folder /real$' oxpanel-ctl web app-folders wpacc.test
  check "and switched scripts off in its upload folders" ctl_ok '^wordpress_uploads=no-scripts$' oxpanel-ctl web no-scripts wpacc.test
  check "permalinks set to the post name (options table)" mariadb --no-defaults -uroot wpacc_wp2 -e "UPDATE wp_options SET option_value='/%postname%/' WHERE option_name='permalink_structure'; DELETE FROM wp_options WHERE option_name='rewrite_rules'"
  eventually "the first post answers 200 at its pretty link" 30 1 bash -c 'test "$(curl -s -o /root/acc/hello.html -w "%{http_code}" -H "Host: wpacc.test" http://127.0.0.1/real/hello-world/)" = 200'
  check "and it is the post" grep -q 'Hello world!' /root/acc/hello.html
  check "a page that does not exist is WordPress's 404, not the site's" bash -c 'test "$(curl -s -o /dev/null -w "%{http_code}" -H "Host: wpacc.test" http://127.0.0.1/real/no-such-post-xyz/)" = 404'
  as_user wpacc sh -c 'mkdir -p /home/wpacc/public_html/real/wp-content/uploads && echo "<?php echo 1;" > /home/wpacc/public_html/real/wp-content/uploads/x.php'
  check "a script dropped into its uploads is refused" bash -c 'test "$(curl -s -o /dev/null -w "%{http_code}" -H "Host: wpacc.test" http://127.0.0.1/real/wp-content/uploads/x.php)" = 403'
  check "removal" ctl_ok '^removed=true' oxpanel-ctl apps remove --tenant wpacc "$(field installation "$out")"
else
  info "SKIP real download: wordpress.org is not reachable from this VM (the fixture covered the installer path)"
fi

AVC1=$(avc_count)
if [ "$AVC1" -gt "$AVC0" ]; then avc_dump; fail "AVC denials during phase 24 ($AVC0 -> $AVC1)"; else ok "no AVC denials ($AVC1)"; fi
phase_end
