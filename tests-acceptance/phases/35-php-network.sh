#!/usr/bin/env bash
# Phase 35 — customers' PHP connecting out, under SELinux enforcing. A
# customer's PHP-FPM runs in the web server's domain (httpd_t); whether it may
# open TCP connections out is the boolean httpd_can_network_connect, which
# the installer (and the package) switch on unless the operator chose
# --no-php-network. From a customer's PHP page, to listeners on this VM's own
# address (nothing leaves the VM): (a) HTTPS on 443 (Nginx: a TLS handshake
# for the site's own name, then a request)
# and plain TCP on a non-standard port (8765), (b) an SMTP server (Postfix on
# 25, its greeting read), (c) a database port on another address (3306, a
# listener standing in for a remote MariaDB), (d) PHP's mail() through
# OxPanel's sendmail. The matrix is printed for each state of the boolean.
# Then: --no-php-network leaves it off (the connections out are denied, and
# only those denials appear), a later run remembers that, --php-network
# switches it on, and install.sh --check reports it. Runs after phase 30
# (which counts every AVC denial since boot): the denials provoked here are
# expected ones, and phase 60's reboot starts a new count. Needs email on
# (phase 18); makes its own customer acnet with a PHP site and a mailbox.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 35: customers' PHP connecting out"
INST=/root/acc/release/install.sh; [ -f "$INST" ] || INST=/root/acc/install.sh
AVC0=$(avc_count); START_TIME=$(date +%T)
IP="$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)"
D=net.oxacc.test; P='Quiet-Harbor-4418'
oxpanel-ctl tenant delete acnet --cascade --confirm acnet --wait >/dev/null 2>&1 || true
check "a customer acnet" oxpanel-ctl tenant create acnet
check "its PHP site $D" ctl_settled vhost set $D --tenant acnet --php
W=/root/acc/phpnet; mkdir -p $W
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$D" -addext "subjectAltName=DNS:$D" -keyout $W/site.key -out $W/site.crt >/dev/null 2>&1
check "a certificate for it (HTTPS on 443 answers for its name)" ctl_ok '.' ctl_settled cert install $D --chain $W/site.crt --key $W/site.key
check "its mail domain and a mailbox" bash -c "oxpanel-ctl mail domain-set $D --tenant acnet >/dev/null && echo '$P' | oxpanel-ctl mail mailbox-set info@$D --tenant acnet --password >/dev/null"
check "a listener on $IP:8765 (a non-standard port)" bash -c "systemctl stop oxacc-l8765 2>/dev/null; systemd-run --unit=oxacc-l8765 --collect python3 -m http.server 8765 --bind $IP >/dev/null"
check "a listener on $IP:3306 (stands in for a database server elsewhere)" bash -c "systemctl stop oxacc-l3306 2>/dev/null; systemd-run --unit=oxacc-l3306 --collect python3 -m http.server 3306 --bind $IP >/dev/null"
eventually "both listen" 40 0.25 bash -c "ss -Hltn 'sport = :8765' | grep -q . && ss -Hltn 'sport = :3306' | grep -q ."
as_user acnet sh -c "cat > /home/acnet/public_html/net.php" <<PHP
<?php
\$ip = '$IP';
\$t = ['https_443' => "tls://\$ip:443", 'tcp_8765' => "tcp://\$ip:8765", 'smtp_25' => "tcp://\$ip:25", 'db_3306' => "tcp://\$ip:3306"];
foreach (\$t as \$k => \$u) {
  \$ctx = stream_context_create(['ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'peer_name' => '$D', 'SNI_enabled' => true]]);
  \$s = @stream_socket_client(\$u, \$errno, \$errstr, 5, STREAM_CLIENT_CONNECT, \$ctx);
  if (!\$s) { echo "\$k=denied(\$errno \$errstr)\n"; continue; }
  if (\$k === 'https_443') { fwrite(\$s, "GET / HTTP/1.0\r\nHost: $D\r\n\r\n"); \$g = fgets(\$s, 200); echo "\$k=" . (strncmp((string)\$g, 'HTTP/', 5) === 0 ? 'ok' : 'no-answer') . "\n"; }
  elseif (\$k === 'smtp_25') { \$g = fgets(\$s, 200); echo "\$k=" . (strncmp((string)\$g, '220', 3) === 0 ? 'ok' : 'no-greeting') . "\n"; fwrite(\$s, "QUIT\r\n"); }
  else { echo "\$k=ok\n"; }
  fclose(\$s);
}
echo 'mail=' . (mail('info@$D', 'acc-net-' . (\$_GET['n'] ?? '0'), 'from a PHP site', 'From: wordpress@$D') ? 'ok' : 'refused') . "\n";
PHP
matrix() { curl -sk -m 60 --resolve "$D:443:127.0.0.1" "https://$D/net.php?n=$1"; }
boolean() { getsebool httpd_can_network_connect | awk '{print $3}'; }
eventually "the PHP page answers" 50 0.2 bash -c "curl -sk -m 60 --resolve '$D:443:127.0.0.1' 'https://$D/net.php?n=0' | grep -q '^mail='"
denials_since() { ausearch --input-logs -m avc -ts "$1" -i 2>/dev/null | grep '^type=AVC' || true; }

echo "-- as installed: httpd_can_network_connect=$(boolean) (httpd_can_sendmail=$(getsebool httpd_can_sendmail | awk '{print $3}'), httpd_can_network_connect_db=$(getsebool httpd_can_network_connect_db | awk '{print $3}'), httpd_graceful_shutdown=$(getsebool httpd_graceful_shutdown | awk '{print $3}'))"
T1=$(date +%T); m="$(matrix 1)"; echo "$m" | sed 's/^/    /'
info "matrix as installed (boolean $(boolean)): $(echo "$m" | tr '\n' ' ')"
info "AVC denials of it: $(denials_since "$T1" | sed 's/^/ /' | tr '\n' ' ')"
check "the install switched customers' PHP onto the network (httpd_can_network_connect on, persistent)" bash -c 'test "$(getsebool httpd_can_network_connect | awk "{print \$3}")" = on && semanage boolean -l -C 2>/dev/null | grep -q "^httpd_can_network_connect "'
for k in https_443 tcp_8765 smtp_25 db_3306 mail; do check "as installed: $k works" grep -qx "$k=ok" <<<"$m"; done
check "PHP's mail() needs no httpd_can_sendmail (OxPanel's sendmail, a socket)" bash -c 'test "$(getsebool httpd_can_sendmail | awk "{print \$3}")" = off'

echo "-- --no-php-network: left as it is (here: off)"
check "switch it off by hand first" setsebool -P httpd_can_network_connect off
bash "$INST" --yes --only selinux --no-php-network > pn-1.log 2>&1; rc=$?
grep -E 'httpd_can_network_connect|^RESULT|php_network' pn-1.log | sed 's/^/    /'
check "the run says it left it (exit $rc)" bash -c "test $rc = 0 && grep -q 'httpd_can_network_connect left as it is (off; --no-php-network' pn-1.log"
check "it is still off" test "$(boolean)" = off
check "the choice is remembered" grep -qx 'php_network=no' /var/lib/oxpanel-installer/choices
T2=$(date +%T); m="$(matrix 2)"; echo "$m" | sed 's/^/    /'
d="$(denials_since "$T2")"
info "matrix with --no-php-network (boolean off): $(echo "$m" | tr '\n' ' ')"
info "AVC denials of it: $(echo "$d" | tr '\n' ' ')"
check "off: HTTPS out on 443 is denied" grep -q '^https_443=denied' <<<"$m"
check "off: a non-standard port is denied" grep -q '^tcp_8765=denied' <<<"$m"
check "off: PHP's mail() still works (it does not connect out)" grep -qx 'mail=ok' <<<"$m"
check "the denials are SELinux's: php-fpm, name_connect, httpd_t" bash -c 'test -n "$1" && ! grep -v "comm=php-fpm.*name_connect\|name_connect.*comm=php-fpm" <<<"$1" | grep -q . && grep -q "scontext=system_u:system_r:httpd_t" <<<"$1"' _ "$d"
bash "$INST" --yes --only selinux > pn-2.log 2>&1; rc=$?
check "a later run without the option keeps it off (exit $rc)" bash -c "test $rc = 0 && test \"\$(getsebool httpd_can_network_connect | awk '{print \$3}')\" = off && grep -q 'left as it is (off; --no-php-network, remembered' pn-2.log"
LC_ALL=C.UTF-8 bash "$INST" --check > pn-check-off.log 2>&1
check "--check reports it, as the operator's choice" grep -qF "[✓] customers' PHP may not connect out (httpd_can_network_connect off; --no-php-network, left as it is)" pn-check-off.log

echo "-- --php-network: on again"
bash "$INST" --yes --only selinux --php-network > pn-3.log 2>&1; rc=$?
check "--php-network switches it on (exit $rc)" bash -c "test $rc = 0 && test \"\$(getsebool httpd_can_network_connect | awk '{print \$3}')\" = on && grep -q 'httpd_can_network_connect set on' pn-3.log"
check "and the choice is remembered" grep -qx 'php_network=yes' /var/lib/oxpanel-installer/choices
T3=$(date +%T); m="$(matrix 3)"; echo "$m" | sed 's/^/    /'
info "matrix with the boolean on: $(echo "$m" | tr '\n' ' ')"
for k in https_443 tcp_8765 smtp_25 db_3306 mail; do check "on: $k works" grep -qx "$k=ok" <<<"$m"; done
check "on: no AVC denial" test -z "$(denials_since "$T3")"
LC_ALL=C.UTF-8 bash "$INST" --check > pn-check-on.log 2>&1
check "--check: [✓] customers' PHP may connect out" grep -qF "[✓] customers' PHP may connect out (SELinux boolean httpd_can_network_connect on)" pn-check-on.log
setsebool httpd_can_network_connect off
LC_ALL=C.UTF-8 bash "$INST" --check > pn-check-bad.log 2>&1
setsebool httpd_can_network_connect on
check "--check: [!] when it is off without the operator's choice, with the fix" bash -c "grep -qF \"[!] customers' PHP cannot connect out (SELinux boolean httpd_can_network_connect off)\" pn-check-bad.log && grep -q 'setsebool -P httpd_can_network_connect on' pn-check-bad.log"
check "it is on, persistently" bash -c 'test "$(getsebool httpd_can_network_connect | awk "{print \$3}")" = on && semanage boolean -l -C 2>/dev/null | grep -q "^httpd_can_network_connect .*(on *, *on)"'

echo "-- clean up"
systemctl stop oxacc-l8765 oxacc-l3306 2>/dev/null || true
check "the customer acnet goes" oxpanel-ctl tenant delete acnet --cascade --confirm acnet --wait
AVC1=$(avc_count)
other="$(ausearch --input-logs -m avc -ts "$START_TIME" -i 2>/dev/null | grep '^type=AVC' | grep -v 'comm=php-fpm' || true)"
info "$((AVC1 - AVC0)) AVC denial(s) during this phase, all expected ones from --no-php-network unless listed: ${other:-none}"
check "no other AVC denial during this phase" test -z "$other"
phase_end
