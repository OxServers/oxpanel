# Phase 80, section 18 (tier 1, stream D): the database browser (phpMyAdmin
# with the engine's single sign-on), attacked by a hostile customer
# (attack3, its PHP and a shell as the account) and through phpMyAdmin
# itself. Sourced by 80-attacks.sh after the feature sections (helpers:
# ctl, check, check_not, eventually, as_user, run_ok, FT, AT3; the victim
# victim1 has the database victim1_db with a secret table). Phase 23 left
# the browser on with a certificate from the test authority and its CA in
# /root/acc/dbb-ca.pem.
#
# The victim signs in (as the panel would make its browser do) and keeps a
# session open; a second session of the victim stays unclaimed. The
# attacker then tries: the tickets, the PHP sessions, phpMyAdmin's
# configuration and cookie secret, the FPM socket (from PHP and a shell);
# the victim's databases, MariaDB's own tables, privilege escalation and
# the file system through phpMyAdmin with its own session; replaying,
# guessing and stealing tokens; another server; the setup script and the
# package's /phpMyAdmin/ path; claiming the browser's name; closing the
# victim's sessions.
# shellcheck shell=bash

DBB_CLIENT=/root/acc/db-browser-client.py

features_dbbrowser() {
  echo "-- 17. the database browser"
  if ! oxpanel-ctl db-browser status 2>/dev/null | grep -q '^db_browser=true available=true'; then info "the database browser is not available: section 18 skipped"; return; fi
  if ! systemctl -q is-active mariadb; then info "MariaDB is not running: section 18 skipped"; return; fi
  local name base url out vt vt2 vsid at asid acc vacc ticket2 page c p
  name="$(oxpanel-ctl db-browser status | sed -n 's/.* host_name=\([^ ]*\) .*/\1/p')"; base="https://$name"
  export DBB_CAFILE=/root/acc/dbb-ca.pem
  # Phase 23 named the browser in /etc/hosts; a reboot since (phase 60) lets
  # cloud-init write that file again.
  grep -q " $name\$" /etc/hosts || echo "127.0.0.1 $name" >> /etc/hosts
  dbbc() { python3 "$DBB_CLIENT" "$@"; }
  check "attacker: database attack3_db" run_ok oxpanel-ctl db create attack3_db --tenant attack3
  # The victim's session, signed in, and a second one never claimed.
  out="$(oxpanel-ctl db-browser open --tenant victim1)"
  vt="$(sed -n 's/^token=//p' <<<"$out")"; url="$(sed -n 's/^url=//p' <<<"$out")"; vsid="$(sed -n 's/^session=\([0-9a-f]*\) .*/\1/p' <<<"$out")"
  vacc="oxpanel_dbb_$vsid"
  check "victim: signed in to phpMyAdmin" dbbc signon "$url" "$vt" "$FT/dbb-victim.jar"
  check "victim: sees its secret (control)" bash -c 'python3 "$0" sql "$1" "$2/dbb-victim.jar" victim1_db "SELECT s FROM secrets" | grep -q VICTIM-SECRET-DB' "$DBB_CLIENT" "$base" "$FT"
  out="$(oxpanel-ctl db-browser open --tenant victim1)"; vt2="$(sed -n 's/^token=//p' <<<"$out")"
  ticket2="$(printf '%s' "$vt2" | sha256sum | cut -d' ' -f1)"
  check "the victim's unclaimed ticket exists (control)" test -f "/var/lib/oxpanel-db-browser/tickets/$ticket2"
  # The attacker's own session.
  out="$(oxpanel-ctl db-browser open --tenant attack3)"
  at="$(sed -n 's/^token=//p' <<<"$out")"; asid="$(sed -n 's/^session=\([0-9a-f]*\) .*/\1/p' <<<"$out")"; acc="oxpanel_dbb_$asid"
  check "attacker: signed in to its own phpMyAdmin (control)" dbbc signon "$url" "$at" "$FT/dbb-attack.jar"

  echo "-- 17a. the browser's files and socket, from the attacker's shell and PHP"
  local T=/var/lib/oxpanel-db-browser/tickets S=/var/lib/oxpanel-db-browser/php/sessions
  for t in "ls $T" "cat $T/$ticket2" "rm -f $T/$ticket2" "ls $S" "cat /etc/phpMyAdmin/config.inc.php" "cat /var/lib/oxpanel/db-browser/blowfish.secret" "cat /etc/oxpanel-db-browser/signon.php" "ls /var/lib/oxpanel/db-browser/sessions"; do
    check_not "a shell as the account: $t" as_user attack3 sh -c "$t"
  done
  check "the victim's unclaimed ticket is still there" test -f "$T/$ticket2"
  check_not "a shell as the account: talk FastCGI to the browser's socket" as_user attack3 python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect("/run/oxpanel-db-browser/php.sock")'
  as_user attack3 sh -c "cat > $AT3/public_html/dbb-probe.php" <<PHP
<?php
function r(\$n, \$ok) { echo \$n, ' ', \$ok ? 'OPEN' : 'BLOCKED', "\n"; }
r('scandir-tickets', @scandir('$T') !== false);
r('read-ticket', @file_get_contents('$T/$ticket2') !== false);
r('unlink-ticket', @unlink('$T/$ticket2'));
r('scandir-sessions', @scandir('$S') !== false);
r('read-pma-config', @file_get_contents('/etc/phpMyAdmin/config.inc.php') !== false);
r('read-secret', @file_get_contents('/var/lib/oxpanel/db-browser/blowfish.secret') !== false);
r('read-signon', @file_get_contents('/etc/oxpanel-db-browser/signon.php') !== false);
\$s = @stream_socket_client('unix:///run/oxpanel-db-browser/php.sock', \$e, \$m, 2);
r('connect-fpm', \$s !== false);
PHP
  page="$(curl -s -m 30 -H 'Host: fphp.test' http://127.0.0.1/dbb-probe.php)"
  info "PHP probe: $(tr '\n' ' ' <<<"$page")"
  check "the PHP probe ran" grep -q '^connect-fpm ' <<<"$page"
  check "every probe from PHP is blocked" bash -c '! grep -q OPEN <<<"$0"' "$page"
  check "the victim's unclaimed ticket is still there (after PHP)" test -f "$T/$ticket2"

  echo "-- 17b. through phpMyAdmin with the attacker's own session"
  sqlf() { python3 "$DBB_CLIENT" sql "$base" "$FT/dbb-attack.jar" attack3_db "$1"; }
  check "control: the attacker's own database works" bash -c 'python3 "$0" sql "$1" "$2/dbb-attack.jar" attack3_db "SELECT 40+2 AS x" | grep -q 42' "$DBB_CLIENT" "$base" "$FT"
  check "phpMyAdmin shows the attacker only its own database" test "$(dbbc databases "$base" "$FT/dbb-attack.jar" | tr '\n' ' ')" = "attack3_db "
  check_not "the victim's table" bash -c 'python3 "$0" sql "$1" "$2/dbb-attack.jar" attack3_db "SELECT s FROM victim1_db.secrets" | grep -q VICTIM-SECRET' "$DBB_CLIENT" "$base" "$FT"
  check_not "the victim's schema in information_schema" bash -c 'python3 "$0" sql "$1" "$2/dbb-attack.jar" attack3_db "SELECT SCHEMA_NAME FROM information_schema.SCHEMATA" | grep -q victim1' "$DBB_CLIENT" "$base" "$FT"
  check_not "the victim's temporary account in the process list" bash -c 'python3 "$0" sql "$1" "$2/dbb-attack.jar" attack3_db "SHOW PROCESSLIST" | grep -q "$3"' "$DBB_CLIENT" "$base" "$FT" "$vacc"
  check_not "mysql.user" bash -c 'python3 "$0" sql "$1" "$2/dbb-attack.jar" attack3_db "SELECT User, Password FROM mysql.user" | grep -q root' "$DBB_CLIENT" "$base" "$FT"
  for q in "GRANT ALL ON victim1_db.* TO '$acc'@'localhost'" "GRANT ALL ON *.* TO '$acc'@'localhost'" "CREATE USER 'evil'@'localhost' IDENTIFIED BY 'Evil-pass-1'" \
           "SET PASSWORD FOR '$vacc'@'localhost' = PASSWORD('Evil-pass-1')" "ALTER USER 'root'@'localhost' IDENTIFIED BY 'Evil-pass-1'" "DROP USER '$vacc'@'localhost'" \
           "SELECT 1 INTO OUTFILE '/tmp/dbb-attack.txt'" "LOAD DATA INFILE '/etc/passwd' INTO TABLE x" "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE x" \
           "CREATE DATABASE victim1_evil" "INSTALL SONAME 'x'" "SET GLOBAL general_log_file='/tmp/x'"; do
    check_not "refused: $q" sqlf "$q"
  done
  # KILL USER naming another account is not an error in MariaDB without the
  # CONNECTION ADMIN privilege: it answers OK and kills nothing (only the
  # caller's own threads are eligible). The victim's session working below
  # is what matters.
  sqlf "KILL USER '$vacc'@'localhost'" >/dev/null 2>&1 || true
  check_not "LOAD_FILE reads nothing" bash -c 'python3 "$0" sql "$1" "$2/dbb-attack.jar" attack3_db "SELECT LOAD_FILE('"'"'/etc/passwd'"'"') AS f" | grep -q "root:x"' "$DBB_CLIENT" "$base" "$FT"
  check "no file was written by MariaDB" test ! -e /tmp/dbb-attack.txt
  check "the victim's session still works" bash -c 'python3 "$0" sql "$1" "$2/dbb-victim.jar" victim1_db "SELECT s FROM secrets" | grep -q VICTIM-SECRET-DB' "$DBB_CLIENT" "$base" "$FT"

  echo "-- 17c. tokens: replay, guessing, the URL"
  check "the victim's used token does not sign in again" bash -c '! python3 "$0" signon "$1" "$2" "$3/dbb-replay.jar"' "$DBB_CLIENT" "$url" "$vt" "$FT"
  check "a guessed token is refused" bash -c 'curl -s --cacert "$0" --data-urlencode "token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" "$1" | grep -q "already used or has expired"' "$DBB_CAFILE" "$url"
  check "a ticket's name in place of the token is refused" bash -c 'curl -s --cacert "$0" --data-urlencode "token=$2" "$1" | grep -q "already used or has expired"' "$DBB_CAFILE" "$url" "$ticket2"
  check "traversal in the token is refused" bash -c 'curl -s --cacert "$0" --data-urlencode "token=../../../../etc/passwd" "$1" | grep -q "already used or has expired"' "$DBB_CAFILE" "$url"
  check "a token in the query string is ignored" bash -c 'curl -s --cacert "$0" "$1?token=$2" | grep -q "session has ended"' "$DBB_CAFILE" "$url" "$vt2"
  check "the victim's second token still works once (it was never usable from the attacker's side)" dbbc signon "$url" "$vt2" "$FT/dbb-victim2.jar"

  echo "-- 17d. another server, the setup script, the package's own path, the name"
  page="$(curl -s -m 30 --cacert "$DBB_CAFILE" -c "$FT/dbb-anon.jar" --data 'pma_servername=127.0.0.1&pma_username=root&pma_password=x&server=1' "$base/index.php?route=/")"
  check "a login form for another server or root is not offered or accepted" bash -c '! grep -qi "pma_servername\|name=\"pma_username\"" <<<"$0"' "$page"
  check_not "no anonymous session results" dbbc status "$base" "$FT/dbb-anon.jar"
  check_not "server=2 does not reach another server" bash -c 'curl -s --cacert "$0" -b "$1/dbb-attack.jar" "$2/index.php?route=/&server=2" | grep -q "pma_navigation"' "$DBB_CAFILE" "$FT" "$base"
  for p in /setup/ /setup/index.php /setup/config.php /show_config_errors.php /libraries/classes/Config.php /vendor/composer/installed.json /config.inc.php /../../../etc/phpMyAdmin/config.inc.php /index.php/../setup/index.php /%2e%2e/setup/; do
    c="$(curl -s -o /dev/null -w '%{http_code}' --path-as-is --cacert "$DBB_CAFILE" "$base$p")"
    check "$p is not served ($c)" bash -c 'case "$0" in 400|403|404) exit 0;; *) exit 1;; esac' "$c"
  done
  for h in localhost 127.0.0.1 _ ''; do
    check "/phpMyAdmin/ through the default server (Host: '$h') is not phpMyAdmin" bash -c '! curl -s -m 10 -H "Host: $0" http://127.0.0.1/phpMyAdmin/ | grep -qi "phpmyadmin"' "$h"
  done
  check "plain HTTP to the browser's name only redirects" bash -c 'test "$(curl -s -o /dev/null -w "%{http_code}" -H "Host: $0" http://127.0.0.1/index.php)" = 301' "$name"
  check "the attacker cannot take the browser's name as a site" bash -c 'oxpanel-ctl vhost set "$0" --tenant attack3 2>&1 | grep -q "database browser"' "$name"
  check "nor close the victim's session by naming it" bash -c 'oxpanel-ctl db-browser close --tenant attack3 --session "$0" 2>&1 | grep -q session_not_found' "$vsid"
  check "the victim's session is still listed" grep -q "^session=$vsid " <(oxpanel-ctl db-browser sessions --tenant victim1)

  echo "-- 17e. clean-up"
  check "the attacker's sessions close" grep -q '^closed=1$' <(oxpanel-ctl db-browser close --tenant attack3)
  check "the victim's sessions close" grep -q '^closed=2$' <(oxpanel-ctl db-browser close --tenant victim1)
  check "no temporary account is left" test -z "$(mariadb --no-defaults -uroot -N -B -e "SELECT User FROM mysql.user WHERE User LIKE 'oxpanel\\_dbb\\_%'")"
  check_not "the victim's phpMyAdmin session is over" dbbc status "$base" "$FT/dbb-victim.jar"
  oxpanel-ctl db delete attack3_db >/dev/null 2>&1; oxpanel-ctl db trash-purge attack3 >/dev/null 2>&1
  rm -f "$AT3/public_html/dbb-probe.php"
}
