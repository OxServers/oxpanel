#!/usr/bin/env bash
# Phase 23 — the database browser (tier 1, stream D) on the real host: the
# component is installed with install.sh --only db-browser (from the release
# bundle, or the repository's install.sh for INSTALL=rpm), gets its
# certificate from a local test authority (Pebble) through the engine's
# host-certificate machinery, and is used as a customer would: sign-on with
# a single-use token, phpMyAdmin showing only the account's databases, a
# query on its own table; then what must fail through phpMyAdmin's SQL page;
# the session ending on close, suspension and expiry; SELinux domains and
# labels with zero AVC denials. The browser stays on for the later phases
# (reboot, attacks: phase 80 section 17).
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 23: the database browser (phpMyAdmin with single sign-on)"
AVC0=$(avc_count)
INST=/root/acc/release/install.sh; [ -f "$INST" ] || INST=/root/acc/install.sh
DBC=/root/acc/db-browser-client.py
DBN=db.oxacc.test; BASE="https://$DBN"; W=/root/acc/dbb; rm -rf "$W"; mkdir -p "$W"
rootsql() { mariadb --no-defaults --user=root --batch --raw --skip-column-names -e "$1"; }
dbc() { python3 "$DBC" "$@"; }
temp_accounts() { rootsql "SELECT User FROM mysql.user WHERE User LIKE 'oxpanel\\_dbb\\_%'"; }
export -f rootsql temp_accounts
oxpanel-ctl() { ctl_settled "$@"; }
export -f oxpanel-ctl ctl_settled nginx_reloads nginx_workers

grep -q " $DBN\$" /etc/hosts || echo "127.0.0.1 $DBN" >> /etc/hosts
check "the engine asks no real certificate authority (test host)" acme_offline
eventually "the engine is running again" 30 1 bash -c 'systemctl -q is-active oxpanel-daemon && oxpanel-ctl host info >/dev/null'
check "the browser is off before it is asked for" bash -c 'oxpanel-ctl db-browser status | grep -q "^db_browser=false " && ! rpm -q phpMyAdmin >/dev/null'
if ! systemctl -q is-active mariadb; then
  check "MariaDB with the installer (--only mariadb)" bash -c "bash $INST --only mariadb --yes > $W/install-mariadb.log 2>&1"
fi
start=$(date +%s)
if bash "$INST" --only db-browser --db-browser --db-browser-hostname "$DBN" --enable-epel --yes > "$W/install.log" 2>&1; then
  ok "install.sh --only db-browser --db-browser succeeded ($(( $(date +%s) - start ))s)"
else
  tail -40 "$W/install.log"; fail "install.sh --only db-browser failed"
fi
check "the run installed phpMyAdmin from EPEL" bash -c "rpm -q phpMyAdmin && grep -q 'installed phpMyAdmin' $W/install.log"
info "$(rpm -q phpMyAdmin) from $(dnf -q repoquery --installed --qf '%{from_repo}' phpMyAdmin 2>/dev/null || echo '?')"
check "httpd was not pulled in (Nginx is the web server)" bash -c '! rpm -q httpd >/dev/null'
check "the installer's block names it" bash -c "grep -qx OXPANEL_DB_BROWSER=true /etc/oxpanel/daemon.env && grep -qx OXPANEL_DB_BROWSER_NAME=$DBN /etc/oxpanel/daemon.env"
check "a second run changes nothing" bash -c "bash $INST --only db-browser --yes > $W/install-2.log 2>&1 && grep -q 'ok (nothing to change)' $W/install-2.log"

echo "-- the deployed component"
eventually "oxpanel-db-browser is active" 60 0.5 systemctl -q is-active oxpanel-db-browser
PID="$(systemctl show -p MainPID --value oxpanel-db-browser)"
check "it runs as oxpanel-dbbrowser" test "$(ps -o user= -p "$PID")" = oxpanel-dbbrowser
check "in SELinux domain oxpanel_app_t" bash -c "ps -o label= -p $PID | grep -q ':oxpanel_app_t:'"
check "with no capabilities and NoNewPrivs" bash -c "test \"\$(grep -E '^Cap(Eff|Prm|Bnd):' /proc/$PID/status | awk '{print \$2}' | sort -u)\" = 0000000000000000 && grep -q '^NoNewPrivs:[[:space:]]*1' /proc/$PID/status"
check "no network: its own network namespace" bash -c "test \"\$(readlink /proc/$PID/ns/net)\" != \"\$(readlink /proc/1/ns/net)\""
check "it sees no home" bash -c "nsenter -t $PID -m ls /home 2>/dev/null | grep -c . | grep -qx 0"
check "its socket directory is labelled for the web server" bash -c 'ls -dZ /run/oxpanel-db-browser | grep -q ":httpd_var_run_t:"'
check "tickets: root:oxpanel-dbbrowser 0730; sessions: the browser's own, 0700" bash -c 'test "$(stat -c "%U:%G %a" /var/lib/oxpanel-db-browser/tickets)" = "root:oxpanel-dbbrowser 730" && test "$(stat -c "%U %a" /var/lib/oxpanel-db-browser/php/sessions)" = "oxpanel-dbbrowser 700"'
check "phpMyAdmin's configuration: the engine's, signon only, root:oxpanel-dbbrowser 0640" bash -c 'test "$(stat -c "%U:%G %a" /etc/phpMyAdmin/config.inc.php)" = "root:oxpanel-dbbrowser 640" && grep -q "signon" /etc/phpMyAdmin/config.inc.php && test -f /etc/phpMyAdmin/config.inc.php.oxpanel-orig'
check "the package's default-server location is emptied" bash -c '! grep -q location /etc/nginx/default.d/phpMyAdmin.conf'
check "port 80 answers 503 until the certificate exists" test "$(http_code "$DBN" /)" = 503
check "status says why" grep -q '^db_browser_reason=waiting for its certificate' <(oxpanel-ctl db-browser status)

echo "-- its certificate from a local test authority"
check "a local authority for the engine (Pebble)" pebble_up 90
check "the engine asks for it now" bash -c 'timeout 300 oxpanel-ctl cert auto run >/dev/null 2>&1 || true; true'
eventually "the browser has its certificate and is available" 90 2 bash -c 'oxpanel-ctl db-browser status | grep -q "^db_browser=true available=true host_name=db.oxacc.test certificate_ready=true "'
curl -sk https://localhost:15000/roots/0 > /root/acc/dbb-ca.pem
export DBB_CAFILE=/root/acc/dbb-ca.pem
eventually "HTTPS answers with a certificate of the authority, for the name" 40 0.5 bash -c "curl -s -o /dev/null --cacert $DBB_CAFILE $BASE/oxpanel-signon.php"
eventually "HTTP redirects to HTTPS" 40 0.5 bash -c "curl -s -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Host: $DBN' http://127.0.0.1/x | grep -qx '301 https://$DBN/x'"
check "TLS 1.1 is refused" bash -c "! echo | openssl s_client -connect 127.0.0.1:443 -servername $DBN -tls1_1 >/dev/null 2>&1"

echo "-- two accounts, each with a database"
for t in dba dbb; do oxpanel-ctl tenant delete "$t" --cascade --confirm "$t" --wait >/dev/null 2>&1 || true; done
check "accounts dba and dbb" bash -c 'oxpanel-ctl tenant create dba >/dev/null && oxpanel-ctl tenant create dbb >/dev/null'
check "databases dba_shop, dba_blog, dbb_shop" bash -c 'oxpanel-ctl db create dba_shop --tenant dba >/dev/null && oxpanel-ctl db create dba_blog --tenant dba >/dev/null && oxpanel-ctl db create dbb_shop --tenant dbb >/dev/null'
rootsql "CREATE TABLE dba_shop.orders (id INT PRIMARY KEY, item VARCHAR(40)); INSERT INTO dba_shop.orders VALUES (1, 'alpha-order'); CREATE TABLE dbb_shop.cards (n VARCHAR(40)); INSERT INTO dbb_shop.cards VALUES ('bravo-card');"

echo "-- sign-on"
out="$(oxpanel-ctl db-browser open --tenant dba)"; echo "$out" | grep -v '^token='
TOKEN="$(sed -n 's/^token=//p' <<<"$out")"; URL="$(sed -n 's/^url=//p' <<<"$out")"; SID="$(sed -n 's/^session=\([0-9a-f]*\) .*/\1/p' <<<"$out")"
check "a session for dba: its two databases, a 43-character token" bash -c 'test ${#0} = 43 && grep -q "databases=dba_blog,dba_shop$" <<<"$1"' "$TOKEN" "$out"
check "its temporary account holds exactly dba's databases" bash -c 'g="$(rootsql "SHOW GRANTS FOR '"'"'oxpanel_dbb_$0'"'"'@'"'"'localhost'"'"'")"; grep -qF "dba\\_shop" <<<"$g" && grep -qF "dba\\_blog" <<<"$g" && ! grep -q "ON \`dbb" <<<"$g" && ! grep -qE "GRANT OPTION|FILE|SUPER|ALL PRIVILEGES" <<<"$g"' "$SID"
check "the token never reaches a log" bash -c '! journalctl -b --no-pager | grep -qF "$0" && ! grep -rqF "$0" /var/log/nginx' "$TOKEN"
check "signing on opens phpMyAdmin (the token in a POST)" dbc signon "$URL" "$TOKEN" "$W/a.jar"
check "phpMyAdmin shows only dba's databases" test "$(dbc databases "$BASE" "$W/a.jar" | tr '\n' ' ')" = "dba_blog dba_shop "
# As a browser loads the page: phpMyAdmin is unusable without its JavaScript,
# and all of it needs js/messages.php (engine 0.4.0 to 0.5.1 refused that one).
dbc assets "$BASE" "$W/a.jar" > "$W/assets.txt" 2>&1; info "assets: $(tail -1 "$W/assets.txt")"
check "every script and stylesheet of the signed-in page loads with its type" bash -c 'grep -q "^files=[1-9][0-9]* failed=0$" "$0" || { cat "$0"; exit 1; }' "$W/assets.txt"
check "js/messages.php answers 200, JavaScript, defining Messages" grep -q '^ok 200 text/javascript.* /js/messages.php$' "$W/assets.txt"
check "the navigation tree (as phpMyAdmin's JavaScript asks for it) lists only dba's databases" test "$(dbc navigation "$BASE" "$W/a.jar" | tr '\n' ' ')" = "dba_blog dba_shop "
check "the access log shows js/messages.php served (200)" bash -c 'grep -h "GET /js/messages.php" /var/log/nginx/*access*log 2>/dev/null | grep -q "\" 200 "'
# Without a session it gives only phpMyAdmin's fixed texts: no account, no cookie.
curl -s -D "$W/msg-anon.hdr" -o "$W/msg-anon.js" --cacert "$DBB_CAFILE" "$BASE/js/messages.php?l=en"
check "js/messages.php without a session: the fixed texts only, no cookie, no database name" bash -c 'grep -q "^var Messages = {" "$0" && ! grep -qi "^set-cookie" "$1" && ! grep -q "dba_\|dbb_\|oxpanel_dbb" "$0"' "$W/msg-anon.js" "$W/msg-anon.hdr"
# The other PHP files of the package stay refused.
for p in /setup/index.php /libraries/classes/Config.php /libraries/constants.php /vendor/autoload.php /show_config_errors.php /x.php /js/x.php /js/messages.php/x.php /themes/x.php /templates/x.php /js/../setup/index.php; do
  c="$(curl -s -o /dev/null -w '%{http_code}' --path-as-is --cacert "$DBB_CAFILE" -b "$W/a.jar" "$BASE$p")"
  check "$p is refused, even signed in ($c)" bash -c 'case "$0" in 400|403|404) exit 0;; *) exit 1;; esac' "$c"
done
check "dba runs a query on its own table" bash -c 'python3 "$0" sql "$1" "$2/a.jar" dba_shop "SELECT item FROM orders" | grep -q alpha-order' "$DBC" "$BASE" "$W"
check "and changes its own data" bash -c 'python3 "$0" sql "$1" "$2/a.jar" dba_shop "INSERT INTO orders VALUES (2, '"'"'beta-order'"'"')" && test "$(rootsql "SELECT item FROM dba_shop.orders WHERE id=2")" = beta-order' "$DBC" "$BASE" "$W"
check "the token cannot be replayed" bash -c '! python3 "$0" signon "$1" "$2" "$3/replay.jar"' "$DBC" "$URL" "$TOKEN" "$W"
check "the token never reached the access log either" bash -c '! grep -rqF "$0" /var/log/nginx' "$TOKEN"

echo "-- what must fail, through phpMyAdmin's SQL page"
sqlf() { python3 "$DBC" sql "$BASE" "$W/a.jar" dba_shop "$1"; }
check_not "LOAD DATA LOCAL INFILE" sqlf "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE orders"
check_not "SELECT … INTO OUTFILE" sqlf "SELECT item FROM orders INTO OUTFILE '/tmp/dbb-outfile.txt'"
check "no file written" test ! -e /tmp/dbb-outfile.txt
check_not "LOAD_FILE('/etc/passwd') returns nothing" bash -c 'python3 "$0" sql "$1" "$2/a.jar" dba_shop "SELECT LOAD_FILE('"'"'/etc/passwd'"'"') AS f" | grep -q "root:x"' "$DBC" "$BASE" "$W"
check_not "mysql.user" bash -c 'python3 "$0" sql "$1" "$2/a.jar" dba_shop "SELECT User FROM mysql.user" | grep -q root' "$DBC" "$BASE" "$W"
check_not "dbb's database" bash -c 'python3 "$0" sql "$1" "$2/a.jar" dba_shop "SELECT n FROM dbb_shop.cards" | grep -q bravo-card' "$DBC" "$BASE" "$W"
check_not "GRANT on dbb's database" sqlf "GRANT SELECT ON dbb_shop.* TO 'oxpanel_dbb_$SID'@'localhost'"
check_not "CREATE USER" sqlf "CREATE USER 'x1'@'localhost' IDENTIFIED BY 'Xx-123456'"
check "no drift with a session open" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

echo "-- the session ends: close, suspension, expiry"
check "close" grep -q '^closed=1$' <(oxpanel-ctl db-browser close --tenant dba)
check "its account is gone" test -z "$(temp_accounts)"
check_not "phpMyAdmin no longer signs it in" dbc status "$BASE" "$W/a.jar"
out="$(oxpanel-ctl db-browser open --tenant dba)"; T2="$(sed -n 's/^token=//p' <<<"$out")"
check "a new session signs on" dbc signon "$URL" "$T2" "$W/b.jar"
check "suspend dba" bash -c 'oxpanel-ctl tenant suspend dba | grep -q suspended=true'
check "suspension ended the session and dropped its account" bash -c 'test -z "$(temp_accounts)" && ! oxpanel-ctl db-browser sessions --tenant dba | grep -q ^session='
check_not "phpMyAdmin no longer signs it in" dbc status "$BASE" "$W/b.jar"
check "a suspended account cannot open one" bash -c 'oxpanel-ctl db-browser open --tenant dba 2>&1 | grep -q "account_suspended"'
check "resume dba" bash -c 'oxpanel-ctl tenant resume dba | grep -q suspended=false'
out="$(oxpanel-ctl db-browser open --tenant dba)"; T3="$(sed -n 's/^token=//p' <<<"$out")"; S3="$(sed -n 's/^session=\([0-9a-f]*\) .*/\1/p' <<<"$out")"
dbc signon "$URL" "$T3" "$W/c.jar" >/dev/null
python3 -c 'import json,sys; p=sys.argv[1]; r=json.load(open(p)); r["expires_at_unix"]=1; json.dump(r, open(p,"w"))' "/var/lib/oxpanel/db-browser/sessions/$S3.json"
eventually "an expired session is ended by the minute sweep" 90 1 bash -c 'test -z "$(temp_accounts)"'
check_not "phpMyAdmin no longer signs it in" dbc status "$BASE" "$W/c.jar"
out="$(oxpanel-ctl db-browser open --tenant dbb)"
python3 -c 'import json,sys; p=sys.argv[1]; r=json.load(open(p)); r["claim_by_unix"]=1; json.dump(r, open(p,"w"))' "/var/lib/oxpanel/db-browser/sessions/$(sed -n 's/^session=\([0-9a-f]*\) .*/\1/p' <<<"$out").json"
eventually "a session never claimed is ended by the minute sweep" 90 1 bash -c 'test -z "$(temp_accounts)"'

echo "-- wrap up"
for t in dba dbb; do timeout 300 oxpanel-ctl tenant delete "$t" --cascade --confirm "$t" --wait >/dev/null 2>&1 || true; done
check "the test accounts are gone" bash -c '! id dba 2>/dev/null && ! id dbb 2>/dev/null'
pebble_down >/dev/null 2>&1
check "the authority is gone; the certificate stays" test -f /etc/pki/oxpanel-host/db-browser.crt
eventually "the browser is still available after the restart" 30 1 bash -c 'oxpanel-ctl db-browser status | grep -q "available=true"'
check "no drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "nginx -t passes" nginx -t
n=$(( $(avc_count) - AVC0 )); if [ "$n" = 0 ]; then ok "zero AVC denials during this phase"; else avc_dump; fail "$n AVC denial(s) during this phase"; fi
phase_end
