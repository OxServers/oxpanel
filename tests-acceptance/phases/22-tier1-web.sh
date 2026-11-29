#!/usr/bin/env bash
# Phase 22 — the web tools on the real host (engine 0.4.0): redirects, custom
# error pages, password-protected folders and the IP blocker, exercised for
# real through Nginx, PHP-FPM and a Node.js application under SELinux
# enforcing: the answers (status, Location, body), a second source address
# for the blocker, HTTPS with a certificate of the site, suspension and
# removal — with zero AVC denials. Phase 80 attacks the same tools.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 22: web tools"
AVC0=$(avc_count); START_TIME=$(date +%T)
W=/root/acc/web22; rm -rf "${W:?}"; mkdir -p "$W"; chmod 700 "$W"
T=acweb; S=w22.oxacc.test; APP=w22app.oxacc.test; ST=w22st.oxacc.test; H=/home/$T
PW='Folder-Pass-6127'
code() { local host="$1"; shift; curl -s -m 20 -o /dev/null -w '%{http_code}' -H "Host: $host" "$@"; }
loc() { local host="$1"; shift; curl -s -m 20 -o /dev/null -w '%{redirect_url}' -H "Host: $host" "$@"; }
body() { local host="$1"; shift; curl -s -m 20 -H "Host: $host" "$@"; }
code_is() { local want="$1"; shift; [ "$(code "$@")" = "$want" ]; }
export -f code loc body code_is
# Every change is checked right away: wait for Nginx's graceful reload (lib.sh).
oxpanel-ctl() { ctl_settled "$@"; }
export -f oxpanel-ctl ctl_settled nginx_reloads nginx_workers

oxpanel-ctl tenant delete "$T" --cascade --confirm "$T" --wait >/dev/null 2>&1 || true
check "create $T" ctl_ok '^created=true' oxpanel-ctl tenant create "$T"
check "a PHP site with an alias" ctl_ok '^changed=true' oxpanel-ctl vhost set "$S" --tenant "$T" --php --alias "www.$S"
check "a Node.js site" ctl_ok '^changed=true' oxpanel-ctl vhost set "$APP" --tenant "$T" --app node
check "a static site" ctl_ok '^changed=true' oxpanel-ctl vhost set "$ST" --tenant "$T" --root static
as_user "$T" sh -c "mkdir -p $H/public_html/members $H/static/members && echo home > $H/public_html/index.html && echo members-static > $H/public_html/members/s.html && echo static-secret > $H/static/members/s.html"
as_user "$T" sh -c "cat > $H/public_html/members/p.php" <<'PHP'
<?php echo 'members-php:', $_SERVER['PHP_AUTH_USER'] ?? '-';
PHP
as_user "$T" sh -c "cat > $H/public_html/index.php" <<'PHP'
<?php echo 'front:', $_SERVER['REQUEST_URI'];
PHP
as_user "$T" sh -c "cat > $H/apps/$APP/app.js" <<'JS'
require('http').createServer((req, res) => res.end('app:' + req.url)).listen(process.env.PORT);
JS
oxpanel-ctl vhost restart-app "$APP" >/dev/null
eventually "the PHP site serves" 50 0.2 bash -c "[ \"\$(curl -s -H 'Host: $S' http://127.0.0.1/index.php)\" = 'front:/index.php' ]"
eventually "the application serves" 50 0.2 bash -c "curl -s -H 'Host: $APP' http://127.0.0.1/x | grep -qx app:/x"

echo "-- redirects"
check "three redirects" ctl_ok '^redirects=3 of 100 changed=true' oxpanel-ctl web redirects-set "$S" --rule "exact /old.html https://new.example/page" --rule "prefix /blog /news/ 308 keep-path keep-query" --rule "exact /go https://$ST/landing 302"
check "exact: 301 and its Location" bash -c "[ \"\$(code $S http://127.0.0.1/old.html)\" = 301 ] && [ \"\$(loc $S http://127.0.0.1/old.html)\" = https://new.example/page ]"
check "prefix: 308, the rest of the path and the query kept" bash -c "[ \"\$(code $S 'http://127.0.0.1/blog/2026/x.php?a=1&b=2')\" = 308 ] && [ \"\$(loc $S 'http://127.0.0.1/blog/2026/x.php?a=1&b=2')\" = 'http://$S/news/2026/x.php?a=1&b=2' ]"
check "via the alias, on the alias's name" test "$(loc "www.$S" http://127.0.0.1/blog/y)" = "http://www.$S/news/y"
check "302 to another of the account's sites" test "$(code "$S" http://127.0.0.1/go)" = 302
check "everything else is the site as before" test "$(body "$S" http://127.0.0.1/index.html)" = home
check "a whole-site redirect for the static site" ctl_ok 'changed=true' oxpanel-ctl web redirects-set "$ST" --rule "site https://new.example 301 keep-path"
check "it keeps the path and drops the query" test "$(loc "$ST" 'http://127.0.0.1/a/b.html?q=1')" = https://new.example/a/b.html
check "and the static site's files are no longer served" test "$(code "$ST" http://127.0.0.1/members/s.html)" = 301
check "back to no redirects for the static site" ctl_ok '^redirects=0 ' oxpanel-ctl web redirects-set "$ST"

echo "-- HTTPS: the same tools over TLS"
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$S" -addext "subjectAltName=DNS:$S,DNS:www.$S" \
  -keyout "$W/site.key" -out "$W/site.crt" >/dev/null 2>&1
check "a certificate for the site" ctl_ok '.' oxpanel-ctl cert install "$S" --chain "$W/site.crt" --key "$W/site.key"
HS=(curl -sk -m 20 --resolve "$S:443:127.0.0.1")
eventually "HTTPS serves the site" 50 0.2 bash -c "[ \"\$(${HS[*]} https://$S/index.html)\" = home ]"
check "a redirect over HTTPS keeps the scheme" test "$("${HS[@]}" -o /dev/null -w '%{redirect_url}' "https://$S/blog/z?k=v")" = "https://$S/news/z?k=v"

echo "-- custom error pages (written as the account, labelled, served by Nginx)"
printf '<h1>w22 not found</h1>\n' > "$W/404.html"; printf '<h1>w22 forbidden</h1>\n' > "$W/403.html"
printf '<h1>w22 password please</h1>\n' > "$W/401.html"; printf '<h1>w22 app down</h1>\n' > "$W/502.html"
for c in 404 403 401; do check "set the $c page" ctl_ok "page code=$c .* present=true" oxpanel-ctl web error-page-set "$S" "$c" --file "$W/$c.html"; done
check "set the 502 page of the application" ctl_ok 'present=true' oxpanel-ctl web error-page-set "$APP" 502 --file "$W/502.html"
P404="$H/.oxpanel/error-pages/$S/404.html"
check "the page belongs to the account" test "$(stat -c %U "$P404")" = "$T"
check "it carries the web content label" bash -c "ls -dZ $(dirname "$P404") $P404 | grep -c httpd_sys_content_t | grep -qx 2"
check "a missing script (Nginx's own 404 on a PHP site): the custom page" bash -c "[ \"\$(code $S http://127.0.0.1/nope.php)\" = 404 ] && curl -s -H 'Host: $S' http://127.0.0.1/nope.php | grep -q 'w22 not found'"
check "also over HTTPS" bash -c "${HS[*]} https://$S/nope.php | grep -q 'w22 not found'"
check "a PHP front controller's own 404 is not replaced" bash -c "curl -s -H 'Host: $S' http://127.0.0.1/missing-route | grep -q '^front:/missing-route'"
check "the error-page location is internal" bash -c "[ \"\$(code $S http://127.0.0.1/.oxpanel-error-pages/404.html)\" = 404 ]"
systemctl kill --signal=SIGKILL "oxpanel-app-$APP.service" >/dev/null 2>&1; systemctl stop "oxpanel-app-$APP.service"
eventually "the application is down: its custom 502" 30 0.5 bash -c "[ \"\$(code $APP http://127.0.0.1/x)\" = 502 ] && curl -s -H 'Host: $APP' http://127.0.0.1/x | grep -q 'w22 app down'"
oxpanel-ctl vhost restart-app "$APP" >/dev/null
eventually "the application is back" 50 0.2 bash -c "curl -s -H 'Host: $APP' http://127.0.0.1/x | grep -qx app:/x"

echo "-- password-protected folders (PHP, static, application)"
check "protect /members on the PHP site" ctl_ok '^folder path=/members enabled=true' oxpanel-ctl web folder-set "$S" /members --realm 'W22 members'
check "a user" ctl_ok 'users=ann ' bash -c "echo '$PW' | oxpanel-ctl web folder-user-set $S /members ann"
F="$(ls /etc/nginx/oxpanel-auth/$S/*.htpasswd)"
check "the password file: root:nginx 0640, httpd_config_t" bash -c "[ \"\$(stat -c '%U:%G %a' $F)\" = 'root:nginx 640' ] && ls -Z $F | grep -q httpd_config_t"
check "bcrypt (\$2y\$) is what this host's Nginx verifies: 200 with the password" bash -c "curl -s -u 'ann:$PW' -H 'Host: $S' http://127.0.0.1/members/s.html | grep -qx members-static"
check "without: 401 and the custom page, with the browser's prompt" bash -c "curl -s -D - -H 'Host: $S' http://127.0.0.1/members/s.html | grep -q 'WWW-Authenticate: Basic realm=\"W22 members\"' && curl -s -H 'Host: $S' http://127.0.0.1/members/s.html | grep -q 'w22 password please'"
check "a wrong password: 401" code_is 401 "$S" -u ann:wrong-password-1 http://127.0.0.1/members/s.html
check "a PHP file inside: 401 without" code_is 401 "$S" http://127.0.0.1/members/p.php
check "a PHP file inside: runs with, as the authenticated user" bash -c "curl -s -u 'ann:$PW' -H 'Host: $S' http://127.0.0.1/members/p.php | grep -qx members-php:ann"
for odd in '/%6dembers/p.php' '/members/%70.php' '//members//p.php' '/x/../members/p.php' '/members/./p.php' '/members/p.php/extra' '/members/p.php%00.html' '/members/' '/members/missing'; do
  check "odd form $odd: no content without the password" bash -c "c=\$(curl -s -m 20 --path-as-is -o $W/odd.out -w '%{http_code}' -H 'Host: $S' 'http://127.0.0.1$odd'); [ \"\$c\" = 401 ] || [ \"\$c\" = 400 ] || { echo \"\$c\"; cat $W/odd.out; false; }"
done
check "/members without the slash: no content" bash -c "c=\$(code $S http://127.0.0.1/members); [ \"\$c\" = 301 ] || [ \"\$c\" = 401 ]"
check "over HTTPS too" bash -c "[ \"\$(${HS[*]} -o /dev/null -w '%{http_code}' https://$S/members/p.php)\" = 401 ] && ${HS[*]} -u 'ann:$PW' https://$S/members/p.php | grep -qx members-php:ann"
check "protect /members on the static site" ctl_ok 'enabled=true' oxpanel-ctl web folder-set "$ST" /members
check "a user there" ctl_ok 'users=bob ' bash -c "echo '$PW-st' | oxpanel-ctl web folder-user-set $ST /members bob"
check "static: 401 without, the file with" bash -c "[ \"\$(code $ST http://127.0.0.1/members/s.html)\" = 401 ] && curl -s -u 'bob:$PW-st' -H 'Host: $ST' http://127.0.0.1/members/s.html | grep -qx static-secret"
check "the other site's password does not open it" code_is 401 "$ST" -u "ann:$PW" http://127.0.0.1/members/s.html
check "protect /private of the application" ctl_ok 'enabled=true' oxpanel-ctl web folder-set "$APP" /private
check "a user there" ctl_ok 'users=cy ' bash -c "echo '$PW-app' | oxpanel-ctl web folder-user-set $APP /private cy"
check "application: 401 without, proxied with" bash -c "[ \"\$(code $APP http://127.0.0.1/private/x)\" = 401 ] && curl -s -u 'cy:$PW-app' -H 'Host: $APP' http://127.0.0.1/private/x | grep -qx app:/private/x"
check "the rest of the application is open" bash -c "curl -s -H 'Host: $APP' http://127.0.0.1/public | grep -qx app:/public"
check "a redirect into a protected folder is refused" ctl_ok overlaps_protected_folder bash -c "oxpanel-ctl web redirects-set $S --rule 'exact /members/x /y' 2>&1 || true"

echo "-- IP blocker (a second source address on the VM)"
B=192.0.2.222; ip addr add $B/32 dev lo 2>/dev/null || true
check "block 192.0.2.222" ctl_ok '^blocked=1 of 500' oxpanel-ctl web ip-block-set "$S" --entry '192.0.2.222=acceptance'
eventually "the blocked address gets 403 (and the custom 403 page)" 50 0.2 bash -c "[ \"\$(code $S --interface $B http://$B/)\" = 403 ] && curl -s --interface $B -H 'Host: $S' http://$B/ | grep -q 'w22 forbidden'"
check "the other address is served" test "$(body "$S" http://127.0.0.1/index.html)" = home
check "blocked for PHP" code_is 403 "$S" --interface $B http://$B/index.php
check "blocked for a redirect" code_is 403 "$S" --interface $B http://$B/old.html
check "blocked for the protected folder, even with the password" code_is 403 "$S" --interface $B -u "ann:$PW" http://$B/members/p.php
check "a forwarded-for header changes nothing" code_is 403 "$S" --interface $B -H 'X-Forwarded-For: 127.0.0.1' -H 'X-Real-IP: 127.0.0.1' http://$B/
check "blocked over HTTPS too" bash -c "[ \"\$(curl -sk -m 20 --resolve $S:443:$B --interface $B -o /dev/null -w '%{http_code}' https://$S/)\" = 403 ]"
setpriv --reuid=oxpanel-acme --regid=oxpanel-acme --clear-groups -- sh -c 'echo w22-challenge > /var/lib/oxpanel-acme/challenges/w22-token'
check "the ACME path stays reachable from the blocked address" bash -c "curl -s --interface $B -H 'Host: $S' http://$B/.well-known/acme-challenge/w22-token | grep -qx w22-challenge"
check "an IPv6 network can be blocked too" ctl_ok '^blocked=2 of 500' oxpanel-ctl web ip-block-set "$S" --entry 192.0.2.222 --entry '2001:db8::/32'
check "nginx -t is clean with every tool on" nginx -t -q

echo "-- reconcile, restart"
check "no drift" ctl_ok '^drifts=0$' oxpanel-ctl host reconcile
check "the engine restarts" systemctl restart oxpanel-daemon
eventually "and the folder still asks" 30 0.5 code_is 401 "$S" http://127.0.0.1/members/p.php
check "still no drift" ctl_ok '^drifts=0$' oxpanel-ctl host reconcile

echo "-- suspension: 503 for everything, the blocker stays"
check "suspend $T" ctl_ok 'suspended=true' oxpanel-ctl tenant suspend "$T"
eventually "the protected folder: 503" 50 0.2 code_is 503 "$S" http://127.0.0.1/members/p.php
check "the redirect: 503" code_is 503 "$S" http://127.0.0.1/old.html
check "a missing page: 503 (the engine's answer, not the custom page)" bash -c "! curl -s -H 'Host: $S' http://127.0.0.1/nope.html | grep -q 'w22 not found'"
check "the blocked address: still 403" code_is 403 "$S" --interface $B http://$B/
check "changes are refused (account_suspended)" ctl_ok account_suspended bash -c "oxpanel-ctl web ip-block-set $S 2>&1 || true"
check "resume $T" ctl_ok 'suspended=false' oxpanel-ctl tenant resume "$T"
eventually "back: the folder asks again" 50 0.2 code_is 401 "$S" http://127.0.0.1/members/p.php
check "back: the redirect answers again" code_is 301 "$S" http://127.0.0.1/old.html

echo "-- reset and removal"
check "reset the 404 page" ctl_ok 'changed=true' oxpanel-ctl web error-page-reset "$S" 404
check "its file is gone" test ! -e "$P404"
check "Nginx's own 404 again" bash -c "[ \"\$(code $S http://127.0.0.1/nope.php)\" = 404 ] && ! curl -s -H 'Host: $S' http://127.0.0.1/nope.php | grep -q 'w22 not found'"
check "unblock" ctl_ok '^blocked=0 ' oxpanel-ctl web ip-block-set "$S"
check "the address is served again" bash -c "[ \"\$(code $S --interface $B http://$B/index.html)\" = 200 ]"
check "remove the PHP site" ctl_ok '^removed=true' oxpanel-ctl vhost remove "$S"
check "its password files are gone" test ! -e "/etc/nginx/oxpanel-auth/$S"
check "its error pages are gone" test ! -e "$H/.oxpanel/error-pages/$S"
check "its label rule is gone" bash -c "! semanage fcontext -l -C | grep -q 'error-pages/$S'"
check "nothing answers for it any more" bash -c "[ \"\$(code $S http://127.0.0.1/members/p.php)\" = 000 ] || [ \"\$(code $S http://127.0.0.1/members/p.php)\" = 444 ]"
check "delete $T with everything" bash -c "timeout 300 oxpanel-ctl tenant delete $T --cascade --confirm $T --wait >/dev/null"
check "no password directory of the account's sites is left" bash -c "! ls /etc/nginx/oxpanel-auth 2>/dev/null | grep -q w22"
check "no drift at the end" ctl_ok '^drifts=0$' oxpanel-ctl host reconcile
ip addr del $B/32 dev lo 2>/dev/null || true
rm -f /var/lib/oxpanel-acme/challenges/w22-token; rm -rf "${W:?}"

AVC1=$(avc_count)
if [ "$AVC1" = "$AVC0" ]; then ok "zero AVC denials during the web tools phase"; else
  ausearch --input-logs -m avc -ts "$START_TIME" -i 2>/dev/null | grep '^type=AVC' | tail -40
  fail "$((AVC1 - AVC0)) AVC denial(s) during the web tools phase (listed above)"
fi
check "daemon journal has no errors" bash -c '! journalctl -b -u oxpanel-daemon -p err --no-pager | grep -q oxpanel-daemon'
phase_end
