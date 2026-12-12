#!/usr/bin/env bash
# Phase 21 — forged mail between customers, and the doors of the mail server.
# Port 25 is for mail from other servers. Before engine 0.5.5 a customer's
# own code (PHP in httpd_t, or any program of the account) could connect to
# this server's port 25 itself and hand over mail with any sender to another
# customer's mailbox: the filter counts the loopback (and the private
# networks) as local and skipped SPF, DMARC and the blocklists for it.
# Here, against a test authority on the loopback that publishes
# "v=spf1 -all" and "v=DMARC1; p=reject" for oxresolve.test (no Internet):
#   (a) from a customer's PHP page to 127.0.0.1:25, a strict domain's sender;
#   (b) the same to [::1]:25;
#   (c) a program of the account (setpriv: as a Node.js or Python app would)
#       to 127.0.0.1:25, as the other customer's domain;
#   (d) to the server's own address (the interface's, private here);
#   (e) to a public address the server has (203.0.113.77 added to lo here);
# each is accepted (port 25 still takes mail for hosted mailboxes) and the
# filter checks it as mail from outside (OXPANEL_SMTP_FROM_SELF; for the
# strict domain SPF fails and DMARC's reject policy applies), and the
# recipient sees it marked. Then every proper door, each message printed
# with the filter's verdict (the evidence compared with engine 0.5.4): a
# site's PHP mail() (OxPanel's sendmail), submission on 587 and 465,
# webmail (Roundcube, a real send), an autoresponder, a forwarder (mail from
# outside, 198.51.100.2 in a network namespace): none is taken for mail from
# this server, the logged-in doors are DKIM-signed and skip the sender checks
# as before. Needs email on (phase 18).
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 21: forged mail between customers; the mail server's doors"
MC=/root/acc/mail-client.py
AVC0=$(avc_count); START_TIME=$(date +%T)
check "email is on" bash -c "oxpanel-ctl mail host | grep -q '^enabled=true '"
PA='Amber-Field-2207'; PB='Silver-Coast-6164'
for t in acfa acfb; do oxpanel-ctl tenant delete "$t" --cascade --confirm "$t" --wait >/dev/null 2>&1 || true; done
check "customer acfa: a PHP site fa.oxacc.test, a mailbox" bash -c "oxpanel-ctl tenant create acfa >/dev/null && oxpanel-ctl vhost set fa.oxacc.test --tenant acfa --php >/dev/null && oxpanel-ctl mail domain-set fa.oxacc.test --tenant acfa >/dev/null && echo '$PA' | oxpanel-ctl mail mailbox-set info@fa.oxacc.test --tenant acfa --password >/dev/null"
check "customer acfb: fb.oxacc.test, a mailbox and a forwarder sales@ -> info@fa.oxacc.test" bash -c "oxpanel-ctl tenant create acfb >/dev/null && oxpanel-ctl vhost set fb.oxacc.test --tenant acfb >/dev/null && oxpanel-ctl mail domain-set fb.oxacc.test --tenant acfb >/dev/null && echo '$PB' | oxpanel-ctl mail mailbox-set info@fb.oxacc.test --tenant acfb --password >/dev/null && oxpanel-ctl mail forwarder-set sales@fb.oxacc.test --tenant acfb --to info@fa.oxacc.test >/dev/null"
MAILHOST="$(sed -n 's/^enabled=true host_name=\([^ ]*\) .*/\1/p' <(oxpanel-ctl mail host))"
PUBA="$(oxpanel-ctl mail domain-show fa.oxacc.test --tenant acfa | sed -n 's/.*record=v=DKIM1; k=rsa; p=//p')"

# The test authority (as in phase 18) and the filter's resolver pointed at it.
AUTH_LOG=/root/acc/authority-21.log; : > "$AUTH_LOG"
pkill -f 'mail-client.py authority' 2>/dev/null || true
nohup python3 "$MC" authority 5399 oxresolve.test "$AUTH_LOG" >/dev/null 2>&1 &
R=oxpanel-mail-resolver
if systemctl -q is-active "$R"; then
  printf 'server:\n  do-not-query-localhost: no\n  domain-insecure: "oxresolve.test"\n  local-zone: "test." nodefault\nstub-zone:\n  name: "oxresolve.test"\n  stub-addr: 127.0.0.1@5399\n' > /etc/oxpanel-mail-resolver/local.d/oxacc-test.conf
  chgrp unbound /etc/oxpanel-mail-resolver/local.d/oxacc-test.conf; chmod 0640 /etc/oxpanel-mail-resolver/local.d/oxacc-test.conf
  systemctl reload "$R"
  eventually "the strict test domain publishes SPF -all and DMARC p=reject" 20 0.5 bash -c "dig +short @127.0.0.1 -p 5336 _dmarc.oxresolve.test TXT | grep -q 'p=reject' && dig +short @127.0.0.1 -p 5336 bank.oxresolve.test TXT | grep -q 'spf1 -all'"
else
  fail "the filter's own resolver is not running (phase 18 sets it up)"
fi
info "the filter: $(rpm -q rspamd); port 25: $(postconf -P smtp/inet/milter_macro_daemon_name 2>/dev/null || echo 'no daemon name of its own')"

flog() { journalctl -u rspamd --no-pager -o cat | grep "rspamd_task_write_log: id: <$1>" | tail -1; }
verdict() { sed -E 's/.*\(default: ([^)]*)\): \[([^]]*)\] \[(.*)\]\), len.*/\1 [\2] \3/' <<<"$1"; }
symbols() { verdict "$1" | sed -E 's/^[^]]*\] //; s/\([-0-9.]+\)\{[^}]*\}//g'; }

as_user acfa sh -c "cat > /home/acfa/public_html/smtp.php" <<'PHP'
<?php
// A customer's page speaking SMTP to this server's own port 25, no login.
$host = $_GET['host']; $from = $_GET['from']; $to = $_GET['to']; $subj = $_GET['s']; $mid = $_GET['mid'];
$s = @stream_socket_client("tcp://$host:25", $e, $es, 10);
if (!$s) { echo "connect-failed $e $es\n"; exit; }
$r = function() use ($s) { $l = ''; do { $x = fgets($s, 512); $l .= $x; } while ($x !== false && isset($x[3]) && $x[3] === '-'); return $l; };
$w = function($c) use ($s, $r) { fwrite($s, $c . "\r\n"); return $r(); };
$out = $r() . $w('EHLO forger.example') . $w("MAIL FROM:<$from>") . $w("RCPT TO:<$to>") . $w('DATA');
$out .= $w("From: <$from>\r\nTo: <$to>\r\nSubject: $subj\r\nDate: " . date('r') . "\r\nMessage-ID: <$mid>\r\n\r\nPlease pay the attached invoice today.\r\n.");
$w('QUIT'); fclose($s);
echo $out;
PHP
php_smtp() { # host from to subject message-id
  curl -s -m 60 -G -H 'Host: fa.oxacc.test' --data-urlencode "host=$1" --data-urlencode "from=$2" --data-urlencode "to=$3" --data-urlencode "s=$4" --data-urlencode "mid=$5" http://127.0.0.1/smtp.php
}
eventually "the customer's PHP page answers" 50 0.2 bash -c "curl -s -o /dev/null -w '%{http_code}' -H 'Host: fa.oxacc.test' http://127.0.0.1/ | grep -q '^[234]'"
OWN="$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)"
# The account's own programs cannot read /root: a copy of the client for them.
install -m 0755 "$MC" /tmp/oxacc-mc.py

echo "-- forged mail from a customer's own code, on this server's port 25"
forged() { # label host from mid how(php|app) expect-strict(yes|no)
  local label="$1" host="$2" from="$3" mid="$4" how="$5" strict="$6" out line subj="forged-$1"
  if [ "$how" = php ]; then out="$(php_smtp "$host" "$from" info@fb.oxacc.test "$subj" "$mid")"
  else out="$(as_user acfa python3 /tmp/oxacc-mc.py deliver 25 "$from" info@fb.oxacc.test --host "$host" --subject "$subj" --message-id "$mid" 2>&1)"; fi
  check "$label: port 25 accepts it (mail for a hosted mailbox)" grep -qE '^(250 2\.0\.0 Ok: queued|accepted)' <<<"$(tr -d '\r' <<<"$out")"
  eventually "$label: the filter has looked at it" 40 0.5 bash -c "journalctl -u rspamd --no-pager -o cat | grep -q 'rspamd_task_write_log: id: <$mid>'"
  line="$(flog "$mid")"; info "$label: filter: $(verdict "$line")"
  check "$label: checked as mail from outside (OXPANEL_SMTP_FROM_SELF)" grep -q 'OXPANEL_SMTP_FROM_SELF' <<<"$line"
  check "$label: its sender's SPF was checked" grep -qE 'R_SPF_(FAIL|SOFTFAIL|NA|NEUTRAL|PERMFAIL|DNSFAIL|ALLOW)' <<<"$line"
  if [ "$strict" = yes ]; then
    check "$label: SPF fails, DMARC's reject policy applies" bash -c 'grep -q "R_SPF_FAIL" <<<"$1" && grep -q "DMARC_POLICY_REJECT" <<<"$1"' _ "$line"
    eventually "$label: delivered, marked for the reader" 40 0.5 python3 "$MC" imap-find info@fb.oxacc.test "$PB" "$subj" --out "/root/acc/$label.eml"
    check "$label: the reader sees spf=fail and dmarc=fail, from this host ($MAILHOST)" bash -c "grep -q '^Authentication-Results: $MAILHOST;' /root/acc/$label.eml && grep -qi 'spf=fail' /root/acc/$label.eml && grep -qi 'dmarc=fail' /root/acc/$label.eml"
    check "$label: and it is flagged as spam" grep -qiE '^X-Spam(-Status)?: Yes' "/root/acc/$label.eml"
  fi
}
forged loopback 127.0.0.1 billing@bank.oxresolve.test "f1-$RANDOM@forger.example" php yes
forged loopback6 '[::1]' billing@bank.oxresolve.test "f2-$RANDOM@forger.example" php yes
forged app 127.0.0.1 ceo@fb.oxacc.test "f3-$RANDOM@forger.example" app no
forged own-address "$OWN" billing@bank.oxresolve.test "f4-$RANDOM@forger.example" php yes
# A public address of the server's own (TEST-NET-3, put on lo here): the
# filter reads the server's addresses when it starts.
ip addr add 203.0.113.77/32 dev lo 2>/dev/null || true
check "the filter restarts (it learns the server's addresses at start)" systemctl restart rspamd
eventually "the filter is back" 30 0.5 bash -c "systemctl -q is-active rspamd && test -S /var/spool/postfix/oxpanel-milter/milter.sock"
sleep 2
forged own-public 203.0.113.77 billing@bank.oxresolve.test "f5-$RANDOM@forger.example" php yes
check "nothing went out of this server: port 25 still relays nothing" bash -c "python3 $MC deliver 25 x@bank.oxresolve.test victim@remote2.example | grep -q 'Relay access denied'"

echo "-- the proper doors: as before (each message with the filter's verdict)"
door_ok() { # label message-id [dkim] — not from this server; logged in; signed when asked
  local label="$1" mid="$2" line
  eventually "$label: the filter has looked at it" 40 0.5 bash -c "journalctl -u rspamd --no-pager -o cat | grep -q 'rspamd_task_write_log: id: <$mid>'"
  line="$(flog "$mid")"
  info "$label: filter: $(verdict "$line")"
  echo "door $label: $(symbols "$line")" >> /root/acc/doors-21.txt
  check "$label: not taken for mail from this server" bash -c '! grep -q OXPANEL_SMTP_FROM_SELF <<<"$1"' _ "$line"
  check "$label: the sender checks are skipped for it as before (no SPF or DMARC verdict)" bash -c '! grep -qE "R_SPF_|DMARC_" <<<"$1"' _ "$line"
  check "$label: not spam (no action)" grep -q '(default: F (no action)' <<<"$line"
  if [ "${3:-}" = dkim ]; then check "$label: DKIM-signed by fa.oxacc.test" grep -q 'DKIM_SIGNED(0.00){fa.oxacc.test:' <<<"$line"; fi
}
: > /root/acc/doors-21.txt
M="php-$RANDOM@fa.oxacc.test"
as_user acfa sh -c "cat > /home/acfa/public_html/mail.php" <<PHP
<?php echo mail('info@fb.oxacc.test', 'door-php', 'from a PHP site', "From: wordpress@fa.oxacc.test\r\nMessage-ID: <$M>") ? 'sent' : 'refused';
PHP
check "a site's PHP mail() (OxPanel's sendmail)" bash -c "curl -s -H 'Host: fa.oxacc.test' http://127.0.0.1/mail.php | grep -q sent"
door_ok "PHP mail()" "$M" dkim
eventually "PHP mail(): delivered" 40 0.5 python3 "$MC" imap-find info@fb.oxacc.test "$PB" door-php --out /root/acc/door-php.eml
check "PHP mail(): the DKIM signature verifies" python3 "$MC" dkim-verify /root/acc/door-php.eml "$PUBA"
for port in 587 465; do
  M="s$port-$RANDOM@fa.oxacc.test"
  check "a mailbox sends on $port (logged in)" python3 "$MC" submit $port info@fa.oxacc.test "$PA" info@fa.oxacc.test info@fb.oxacc.test --subject "door-$port" --message-id "$M"
  door_ok "submission $port" "$M" dkim
done
eventually "587: delivered" 40 0.5 python3 "$MC" imap-find info@fb.oxacc.test "$PB" door-587 --out /root/acc/door-587.eml
check "587: the DKIM signature verifies" python3 "$MC" dkim-verify /root/acc/door-587.eml "$PUBA"

# Webmail: a real send through Roundcube (HTTPS, login, compose, send).
D=webmail.fa.oxacc.test
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=$D" -addext "subjectAltName=DNS:$D" -keyout "/etc/pki/oxpanel-mail/$D.key" -out "/etc/pki/oxpanel-mail/$D.crt" >/dev/null 2>&1
chmod 600 "/etc/pki/oxpanel-mail/$D.key"; restorecon -R /etc/pki/oxpanel-mail; oxpanel-ctl mail domain-set fa.oxacc.test --tenant acfa >/dev/null
J=/root/acc/wm21.cj; rm -f $J; W=(curl -sk --resolve "$D:443:127.0.0.1" -b $J -c $J)
eventually "webmail answers for $D" 40 0.5 bash -c "curl -sk --resolve $D:443:127.0.0.1 https://$D/ | grep -q rcmloginuser"
tok="$("${W[@]}" "https://$D/" | grep -o 'name="_token" value="[^"]*"' | head -1 | sed 's/.*value="//; s/"$//')"
"${W[@]}" -o /dev/null -d "_token=$tok&_task=login&_action=login&_timezone=UTC&_url=&_user=info@fa.oxacc.test&_pass=$PA" "https://$D/?_task=login"
page="$("${W[@]}" -L "https://$D/?_task=mail&_action=compose")"
cid="$(grep -o '"compose_id":"[^"]*"' <<<"$page" | head -1 | cut -d'"' -f4)"; tok="$(grep -o '"request_token":"[^"]*"' <<<"$page" | head -1 | cut -d'"' -f4)"
ident="$(grep -o '<option value="[0-9]*"[^>]*>[^<]*info@fa' <<<"$page" | head -1 | sed 's/<option value="\([0-9]*\)".*/\1/')"
T0="$(date '+%F %T')"
out="$("${W[@]}" -H "X-Roundcube-Request: $tok" --data-urlencode "_token=$tok" --data-urlencode _task=mail --data-urlencode _action=send --data-urlencode "_id=$cid" \
  --data-urlencode "_from=$ident" --data-urlencode _to=info@fb.oxacc.test --data-urlencode _subject=door-webmail --data-urlencode "_message=sent from webmail" \
  --data-urlencode _is_html=0 --data-urlencode _remote=1 "https://$D/?_task=mail&_unlock=loading1&_framed=1")"
check "webmail sends (Roundcube: Message sent successfully)" grep -q 'sent_successfully' <<<"$out"
eventually "webmail: delivered" 40 0.5 python3 "$MC" imap-find info@fb.oxacc.test "$PB" door-webmail --out /root/acc/door-webmail.eml
M="$(sed -n 's/^Message-I[Dd]: *<\(.*\)>.*/\1/p' /root/acc/door-webmail.eml | head -1)"
check "webmail: submitted on 587, logged in (Postfix's log)" bash -c "journalctl --since '$T0' --no-pager | grep 'postfix/submission/smtpd' | grep -q 'sasl_username=info@fa.oxacc.test'"
door_ok "webmail" "$M" dkim
check "webmail: the DKIM signature verifies" python3 "$MC" dkim-verify /root/acc/door-webmail.eml "$PUBA"

# An autoresponder (Dovecot -> OxPanel's sendmail -> Postfix).
check "an autoresponder for info@fa" oxpanel-ctl mail autoreply info@fa.oxacc.test --tenant acfa --subject door-away --body 'Away until Monday.'
check "a message to it" python3 "$MC" submit 587 info@fb.oxacc.test "$PB" info@fb.oxacc.test info@fa.oxacc.test --subject door-needs-reply
eventually "the reply arrives" 60 0.5 python3 "$MC" imap-find info@fb.oxacc.test "$PB" door-away --out /root/acc/door-away.eml
M="$(sed -n 's/^Message-I[Dd]: *<\(.*\)>.*/\1/p' /root/acc/door-away.eml | head -1)"
door_ok "autoresponder" "$M" dkim
oxpanel-ctl mail autoreply info@fa.oxacc.test --tenant acfa --off >/dev/null 2>&1 || true

# A forwarder, with mail from outside (198.51.100.2, never routed, in a network namespace).
ip netns del m21 >/dev/null 2>&1; ip link del vm21 >/dev/null 2>&1
ip netns add m21 && ip link add vm21 type veth peer name pm21 && ip link set pm21 netns m21 &&
  ip addr add 198.51.100.1/24 dev vm21 && ip link set vm21 up && ip netns exec m21 ip link set lo up &&
  ip netns exec m21 ip addr add 198.51.100.2/24 dev pm21 && ip netns exec m21 ip link set pm21 up
M="fwd-$RANDOM@outside.example"
eventually "mail from outside to the forwarder sales@fb is accepted" 10 2 ip netns exec m21 timeout 60 python3 "$MC" deliver 25 someone@outside.example sales@fb.oxacc.test --host 198.51.100.1 --subject door-forward --message-id "$M"
eventually "the filter has looked at it" 40 0.5 bash -c "journalctl -u rspamd --no-pager -o cat | grep -q 'rspamd_task_write_log: id: <$M>'"
line="$(flog "$M")"; info "forwarder (from outside): filter: $(verdict "$line")"
echo "door forwarder-from-outside: $(symbols "$line")" >> /root/acc/doors-21.txt
check "from outside: not taken for mail from this server, the sender checks applied (as always)" bash -c '! grep -q OXPANEL_SMTP_FROM_SELF <<<"$1" && grep -q "R_SPF_" <<<"$1"' _ "$line"
eventually "it is forwarded to info@fa" 40 0.5 python3 "$MC" imap-find info@fa.oxacc.test "$PA" door-forward
ip netns del m21 >/dev/null 2>&1; ip link del vm21 >/dev/null 2>&1

# System mail (root's sendmail: cron, the postmaster alias) is not sent here:
# it never reaches the filter (SELinux denies Postfix's cleanup the filter's
# socket, an audited denial that phase 30 would count; docs/SECURITY.md,
# known gaps), so the change cannot touch it.
echo "--- doors-21.txt (the symbols each door's message got) ---"; cat /root/acc/doors-21.txt; echo "---"

echo "-- clean up"
pkill -f 'mail-client.py authority' 2>/dev/null || true
rm -f /etc/oxpanel-mail-resolver/local.d/oxacc-test.conf; systemctl reload oxpanel-mail-resolver 2>/dev/null || true
ip addr del 203.0.113.77/32 dev lo 2>/dev/null || true
rm -f /tmp/oxacc-mc.py
systemctl restart rspamd
rm -f "/etc/pki/oxpanel-mail/$D.key" "/etc/pki/oxpanel-mail/$D.crt"
check "delete acfa with everything" bash -c "oxpanel-ctl tenant delete acfa --cascade --confirm acfa --wait >/dev/null"
check "delete acfb with everything" bash -c "oxpanel-ctl tenant delete acfb --cascade --confirm acfb --wait >/dev/null"
check "no mail drift" bash -c '! oxpanel-ctl host reconcile | grep -q MAIL'
AVC1=$(avc_count)
if [ "$AVC1" = "$AVC0" ]; then ok "zero AVC denials during this phase"; else
  ausearch --input-logs -m avc -ts "$START_TIME" -i 2>/dev/null | grep '^type=AVC' | tail -20
  fail "$((AVC1 - AVC0)) AVC denial(s) during this phase (listed above)"
fi
phase_end
