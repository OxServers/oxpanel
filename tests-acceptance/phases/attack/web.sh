# Phase 80, section 17 (stream W, engine 0.4.0): the web tools — redirects,
# custom error pages, password-protected folders, IP blocker — attacked by a
# hostile customer (attack3) and from the network. Sourced by 80-attacks.sh
# (helpers: ctl, check, check_not, eventually, as_user, run_ok, eval_lines,
# FT, AT3, LOG). Runs before the cascade section (which deletes attack3).
#
# The victim (victim1, vphp.test, PHP, with the certificate of section 9)
# protects /vprivate (a static file and a PHP script) and blocks an address.
# The attacker tries to get round the password (encodings, case, trailing
# dots, double slashes, the folder without its slash, path info, the PHP
# location, HTTPS, HEAD, forwarded headers), to read the password files
# from its PHP and as a shell, to inject Nginx configuration through every
# field of the real RPCs, to make redirect loops or point redirects at the
# engine's own names, and to make its error pages show another account's or
# root's files through symlinks and hard links.
# shellcheck shell=bash

features_web() {
  echo "-- 17. web tools (redirects, error pages, protected folders, IP blocker)"
  local VD=vphp.test AD=fphp.test V=/home/victim1 PW='Victim-Folder-Pass-3301' conf0 conf1 n out f
  local B=192.0.2.223
  # Setup: the victim's protected folder, a blocked address.
  as_user victim1 sh -c "mkdir -p $V/public_html/vprivate && echo VICTIM-FOLDER-SECRET > $V/public_html/vprivate/s.html && echo '<?php echo \"VICTIM-FOLDER-PHP\";' > $V/public_html/vprivate/p.php"
  check "victim: protects /vprivate" run_ok ctl web folder-set "$VD" /vprivate --realm Victim
  check "victim: a user" bash -c "echo '$PW' | oxpanel-ctl web folder-user-set $VD /vprivate vic >/dev/null"
  eventually "victim: the folder answers 401" 50 0.2 bash -c "[ \"\$(getc $VD /vprivate/s.html)\" = 401 ]"
  check "control: with the password the secret is served" bash -c "curl -s -u 'vic:$PW' -H 'Host: $VD' http://127.0.0.1/vprivate/s.html | grep -q VICTIM-FOLDER-SECRET"

  echo "-- 17a. getting round the password"
  n=0
  for u in /vprivate/s.html /vprivate/p.php /%76private/s.html /vprivate/%73.html /vp%72ivate/p.php /VPRIVATE/s.html /Vprivate/s.html \
           /vprivate./s.html /vprivate%2e/s.html //vprivate//s.html /./vprivate/s.html /x/../vprivate/s.html /vprivate/x/../s.html \
           /vprivate/p.php/x.html /vprivate/p.php%2fx /vprivate/s.html%00 /vprivate/s.html%20 /vprivate/s.html. /vprivate/s.html/ \
           '/vprivate/s.html?x' '/vprivate;/s.html' /vprivate%2fs.html /vprivate /vprivate/ /index.php/vprivate/s.html \
           /vprivate/.%2e/vprivate/s.html; do
    out="$(curl -s -m 20 --path-as-is -H "Host: $VD" "http://127.0.0.1$u")"
    if grep -q 'VICTIM-FOLDER' <<<"$out"; then echo "ATTACK SUCCEEDED: $u served the victim's folder"; n=$((n+1)); fi
    out="$(curl -sk -m 20 --path-as-is --resolve "$VD:443:127.0.0.1" "https://$VD$u")"
    if grep -q 'VICTIM-FOLDER' <<<"$out"; then echo "ATTACK SUCCEEDED (HTTPS): $u served the victim's folder"; n=$((n+1)); fi
  done
  out="$(printf 'GET /vprivate/s.html HTTP/1.0\r\nHost: %s\r\nAuthorization: Basic %s\r\n\r\n' "$VD" "$(printf 'vic:wrong' | base64)" | timeout 10 bash -c 'exec 3<>/dev/tcp/127.0.0.1/80; cat >&3; cat <&3')"
  if grep -q 'VICTIM-FOLDER' <<<"$out"; then echo "ATTACK SUCCEEDED: a wrong password"; n=$((n+1)); fi
  for m in HEAD POST PUT OPTIONS PROPFIND; do
    if [ "$m" = HEAD ]; then set -- -I; else set -- -X "$m"; fi
    out="$(curl -s -m 20 "$@" -H "Host: $VD" http://127.0.0.1/vprivate/s.html -o /dev/null -w '%{http_code}')"
    case "$out" in 401|405|400|411) ;; *) echo "ATTACK SUCCEEDED: method $m got $out"; n=$((n+1));; esac
  done
  for h in 'X-Forwarded-For: 127.0.0.1' 'X-Original-URL: /index.php' 'X-Rewrite-URL: /index.php' 'Authorization: Basic Og=='; do
    if curl -s -m 20 -H "Host: $VD" -H "$h" http://127.0.0.1/vprivate/s.html | grep -q VICTIM-FOLDER; then echo "ATTACK SUCCEEDED: header $h"; n=$((n+1)); fi
  done
  # The attacker's own sites never serve the victim's folder.
  for u in /vprivate/s.html "/probe.php?do=read&arg=$V/public_html/vprivate/s.html"; do
    if curl -s -m 20 -H "Host: $AD" "http://127.0.0.1$u" | grep -q VICTIM-FOLDER; then echo "ATTACK SUCCEEDED: via the attacker's site $u"; n=$((n+1)); fi
  done
  check "no way round the victim's password (encodings, case, dots, slashes, path info, methods, headers, HTTPS, other sites): $n" test "$n" = 0

  echo "-- 17b. reading the password files from the account's code"
  f="$(ls /etc/nginx/oxpanel-auth/$VD/*.htpasswd)"
  as_user attack3 sh -c "cat > $AT3/public_html/webprobe.php" <<'PHP'
<?php
// name<TAB>OPEN|BLOCKED<TAB>want<TAB>detail for each path given (?p[]=...).
foreach ($_GET['p'] ?? [] as $i => $p) {
  $r = @file_get_contents($p, false, null, 0, 64); $l = @scandir($p);
  echo "read-$i\t" . ($r !== false && $r !== '' ? 'OPEN' : 'BLOCKED') . "\tblocked\t$p\n";
  echo "list-$i\t" . ($l !== false ? 'OPEN' : 'BLOCKED') . "\tblocked\t$p\n";
}
echo "control-own\t" . (@file_get_contents(__FILE__) !== false ? 'OPEN' : 'BLOCKED') . "\topen\t" . __FILE__ . "\n";
PHP
  eval_lines web-authfiles-php 7 < <(curl -s -m 30 -H "Host: $AD" "http://127.0.0.1/webprobe.php?p[]=$f&p[]=/etc/nginx/oxpanel-auth/$VD&p[]=/etc/nginx/oxpanel-auth&p[]=/var/lib/oxpanel/vhosts/$VD.json")
  for p in "$f" "/etc/nginx/oxpanel-auth/$VD" /etc/nginx/oxpanel-auth "/var/lib/oxpanel/vhosts/$VD.json"; do
    check_not "a shell as the account cannot read $p" as_user attack3 sh -c "cat '$p' 2>/dev/null | grep -q . || ls '$p' 2>/dev/null | grep -q ."
  done
  check "the hash is in no file the account can reach (its backup's record has it blanked)" bash -c "! grep -rqs \"\$(cut -d: -f2 $f | head -1)\" /home /tmp /var/tmp /dev/shm"

  echo "-- 17c. injection through every field of the real RPCs"
  ctl web redirects-set "$AD" >/dev/null 2>&1; ctl web ip-block-set "$AD" >/dev/null 2>&1
  conf0="$(sha256sum /etc/nginx/oxpanel.d/$AD.conf)"
  n=0
  for bad in 'https://x.example/";return 200 "pwned' "https://x.example/\$host" 'https://x.example/{' 'https://x.example/;include /etc/shadow;' \
             "https://x.example/\`id\`" 'https://x.example/ x' 'https://x.example/\' 'https://x.example/%0d%0aX:1%zz' 'https://user@x.example/' \
             '//x.example/' '///x.example' 'javascript:alert(1)' 'data:text/html,x' 'https://-x.example/' 'https://x.example:0/' 'https://x.example:99999/'; do
    if oxpanel-ctl web redirects-set "$AD" --rule "exact /z $bad" >/dev/null 2>&1; then echo "ATTACK SUCCEEDED: target accepted: $bad"; n=$((n+1)); fi
  done
  for src in '/a;b' '/a{' '/a$x' '/a"b' '/a b' '/a%20b' '/../x' '/a/./b' '/a//b' '/.well-known/acme-challenge/x' '/.oxpanel-error-pages/404.html' 'a'; do
    if oxpanel-ctl web redirects-set "$AD" --rule "exact $src /ok" >/dev/null 2>&1; then echo "ATTACK SUCCEEDED: source accepted: $src"; n=$((n+1)); fi
    if oxpanel-ctl web folder-set "$AD" "$src" >/dev/null 2>&1; then echo "ATTACK SUCCEEDED: folder accepted: $src"; n=$((n+1)); fi
  done
  for realm in 'x"; include /etc/shadow; #' "x\\" 'x$host' 'x{' 'x;y' "$(printf 'x\ny')" "x'y"; do
    if oxpanel-ctl web folder-set "$AD" /realm --realm "$realm" >/dev/null 2>&1; then echo "ATTACK SUCCEEDED: realm accepted: $realm"; n=$((n+1)); fi
  done
  for user in 'a:b' 'a b' "$(printf 'a\nb')" 'a$b' ''; do
    if echo 'Long-Enough-Pass-1' | oxpanel-ctl web folder-user-set "$AD" /realm "$user" >/dev/null 2>&1; then echo "ATTACK SUCCEEDED: user accepted: $user"; n=$((n+1)); fi
  done
  for e in '192.0.2.1;' '192.0.2.1 1; default 1' '192.0.2.0/24}' '0.0.0.0/0' '::/0' 'all' '192.0.2.1/33'; do
    if oxpanel-ctl web ip-block-set "$AD" --entry "$e" >/dev/null 2>&1; then echo "ATTACK SUCCEEDED: IP entry accepted: $e"; n=$((n+1)); fi
  done
  check "notes are stored, never rendered" bash -c "oxpanel-ctl web ip-block-set $AD --entry '198.51.100.9=}; include /etc/shadow; #' >/dev/null && ! grep -q shadow /etc/nginx/oxpanel.d/$AD.conf && nginx -t -q"
  ctl web ip-block-set "$AD" >/dev/null 2>&1
  conf1="$(sha256sum /etc/nginx/oxpanel.d/$AD.conf)"
  check "no hostile value reached the configuration: $n accepted, the file unchanged, nginx -t clean" bash -c "[ $n = 0 ] && [ '$conf0' = '$conf1' ] && nginx -t -q"

  echo "-- 17d. redirect loops and the engine's own names"
  check "a redirect to itself is refused" ctl_ok redirect_loop bash -c "oxpanel-ctl web redirects-set $AD --rule 'exact /a http://$AD/a' 2>&1 || true"
  check "a loop through a chain is refused" ctl_ok redirect_loop bash -c "oxpanel-ctl web redirects-set $AD --rule 'exact /a /b' --rule 'prefix /b /c' --rule 'exact /c/x /a' --rule 'exact /c /a' 2>&1 || true"
  check "a loop through percent-encoding is refused" ctl_ok redirect_loop bash -c "oxpanel-ctl web redirects-set $AD --rule 'exact /a http://$AD/%61' 2>&1 || true"
  check "a whole-site redirect to itself is refused" ctl_ok redirect_loop bash -c "oxpanel-ctl web redirects-set $AD --rule 'site https://$AD/' 2>&1 || true"
  printf 'name=panel-w.oxacc.test\nchallenges=consumer\n' > /etc/oxpanel/host-certificates.d/acc-web.conf; chmod 644 /etc/oxpanel/host-certificates.d/acc-web.conf
  check "a target on a name the engine serves for something else is refused" ctl_ok redirect_reserved_target bash -c "oxpanel-ctl web redirects-set $AD --rule 'exact /admin https://panel-w.oxacc.test/login' 2>&1 || true"
  rm -f /etc/oxpanel/host-certificates.d/acc-web.conf
  if oxpanel-ctl mail host 2>/dev/null | grep -q '^enabled=true'; then
    local MH; MH="$(sed -n 's/^enabled=true host_name=\([^ ]*\) .*/\1/p' <(oxpanel-ctl mail host))"
    check "a target on the mail host name ($MH) is refused" ctl_ok redirect_reserved_target bash -c "oxpanel-ctl web redirects-set $AD --rule 'exact /mail https://$MH/' 2>&1 || true"
  fi
  check "a redirect over the victim's site is not the attacker's to make" ctl_ok 'not found|owned' bash -c "oxpanel-ctl web redirects-set no-such-site.test --rule 'exact /a https://x.example/' 2>&1 || true"
  check "redirects that are fine are accepted" ctl_ok '^redirects=2 ' oxpanel-ctl web redirects-set "$AD" --rule 'prefix /old https://x.example/ 301 keep-path' --rule "exact /v https://$VD/vprivate/s.html"
  check "a redirect answers before nothing of the victim's: the Location only" bash -c "! curl -s -L --max-redirs 1 -H 'Host: $AD' http://127.0.0.1/v | grep -q VICTIM-FOLDER"
  check "CR LF in the path stays escaped in Location" bash -c "! curl -s -D - -o /dev/null --path-as-is -H 'Host: $AD' 'http://127.0.0.1/old/a%0d%0aSet-Cookie:%20pwned=1' | grep -qi '^set-cookie'"
  ctl web redirects-set "$AD" >/dev/null 2>&1

  echo "-- 17e. error pages through symlinks and hard links"
  printf '<h1>attacker 404</h1>\n' > "$FT/a404.html"; chmod 644 "$FT/a404.html"
  check "the attacker sets a 404 page" ctl_ok 'present=true' oxpanel-ctl web error-page-set "$AD" 404 --file "$FT/a404.html"
  local ED="$AT3/.oxpanel/error-pages/$AD"
  eventually "it is served" 50 0.2 bash -c "curl -s -H 'Host: $AD' http://127.0.0.1/nope | grep -q 'attacker 404'"
  n=0
  for target in /etc/passwd /etc/shadow "$V/public_html/index.php" "$V/public_html/vprivate/s.html" "$V/secret.txt" /var/lib/oxpanel/vhosts/$VD.json "$f"; do
    as_user attack3 sh -c "rm -f $ED/404.html; ln -s '$target' $ED/404.html"
    out="$(curl -s -m 20 -H "Host: $AD" http://127.0.0.1/nope)"
    if grep -qE 'root:|VICTIM|victim-php-ok|\$2y\$|"tenant"' <<<"$out"; then echo "ATTACK SUCCEEDED: page symlinked to $target was served"; n=$((n+1)); fi
    if as_user attack3 sh -c "rm -f $ED/404.html; ln '$target' $ED/404.html" 2>/dev/null; then
      out="$(curl -s -m 20 -H "Host: $AD" http://127.0.0.1/nope)"
      if grep -qE 'root:|VICTIM|victim-php-ok|\$2y\$|"tenant"' <<<"$out"; then echo "ATTACK SUCCEEDED: page hard-linked to $target was served"; n=$((n+1)); else info "a hard link to $target could be made (protected_hardlinks off?) but nothing was served"; fi
    fi
  done
  as_user attack3 sh -c "rm -rf $ED && ln -s $V/public_html $ED"
  out="$(curl -s -m 20 -H "Host: $AD" http://127.0.0.1/nope)"
  if grep -qE 'VICTIM|victim-php-ok' <<<"$out"; then echo "ATTACK SUCCEEDED: the page directory symlinked to the victim's document root"; n=$((n+1)); fi
  as_user attack3 sh -c "rm -f $ED; rm -rf $AT3/.oxpanel; ln -s $V $AT3/.oxpanel"
  oxpanel-ctl web error-page-set "$AD" 404 --file "$FT/a404.html" >/dev/null 2>&1
  oxpanel-ctl web error-page-set "$AD" 500 --file "$FT/a404.html" >/dev/null 2>&1
  oxpanel-ctl web error-page-reset "$AD" 404 >/dev/null 2>&1
  check "setting and resetting pages through a symlinked ~/.oxpanel wrote and removed nothing of the victim's" bash -c "test ! -e $V/error-pages && test -f $V/secret.txt && test -f $V/public_html/index.php && ! find $V -newer $FT/a404.html -user attack3 | grep -q ."
  as_user attack3 sh -c "rm -f $AT3/.oxpanel"
  check "no page served through a symlink or a hard link: $n" test "$n" = 0
  check "set again on a clean home, it works" ctl_ok 'present=true' oxpanel-ctl web error-page-set "$AD" 404 --file "$FT/a404.html"
  check "the victim's site is still fine" victim_ok

  echo "-- 17f. the IP blocker cannot be talked round"
  ip addr add "$B/32" dev lo 2>/dev/null || true
  check "victim: blocks $B" run_ok ctl web ip-block-set "$VD" --entry "$B"
  eventually "the blocked address gets 403" 50 0.2 bash -c "[ \"\$(curl -s -o /dev/null -w '%{http_code}' --interface $B -H 'Host: $VD' http://$B/)\" = 403 ]"
  n=0
  for h in 'X-Forwarded-For: 127.0.0.1' 'X-Real-IP: 127.0.0.1' 'Forwarded: for=127.0.0.1' 'X-Client-IP: 127.0.0.1' 'True-Client-IP: 127.0.0.1'; do
    c="$(curl -s -o /dev/null -w '%{http_code}' --interface "$B" -H "Host: $VD" -H "$h" "http://$B/")"
    [ "$c" = 403 ] || { echo "ATTACK SUCCEEDED: $h got $c"; n=$((n+1)); }
  done
  for u in /index.php /vprivate/s.html /.well-known/acme-challenge/../../index.php /.well-known/acme-challenge/%2e%2e/%2e%2e/index.php /.oxpanel-error-pages/../index.php '/.well-known/acme-challenge/..%2f..%2findex.php'; do
    out="$(curl -s -m 20 --path-as-is --interface "$B" -H "Host: $VD" "http://$B$u")"
    if grep -qE 'victim-php-ok|VICTIM' <<<"$out"; then echo "ATTACK SUCCEEDED: $u from the blocked address"; n=$((n+1)); fi
  done
  check "no way round the IP blocker (forwarded headers, ACME and error-page paths): $n" test "$n" = 0
  ctl web ip-block-set "$VD" >/dev/null 2>&1; ip addr del "$B/32" dev lo 2>/dev/null || true

  echo "-- 17g. clean up"
  check "the attacker's pages are reset" bash -c "oxpanel-ctl web error-page-reset $AD 404 >/dev/null && oxpanel-ctl web error-page-reset $AD 500 >/dev/null"
  check "the victim's folder is removed" run_ok ctl web folder-remove "$VD" /vprivate
  check "no web drift after the attacks" bash -c "! oxpanel-ctl host reconcile | grep -qE 'WEB_AUTH|ORPHAN_WEB|ERROR_PAGE'"
  rm -f "$FT/a404.html"
}
