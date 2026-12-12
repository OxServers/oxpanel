#!/usr/bin/env bash
# Phase 19 — the server's resolvers. A provider's image left a dead first
# nameserver in a static /etc/resolv.conf; the C library falls through to the
# next one, but engines before 0.5.4 asked only the first, so their mail and
# certificate checks said the names did not resolve. Here, on the loopback
# only (nothing leaves the VM): a black hole on 127.0.0.70 that never answers,
# a test resolver on 127.0.0.71 that answers the rig's names (the mail host
# name and its reverse, a site's name), then the VM's own resolver for the
# rest. Proves: install.sh --check names the dead one ([!]) and a list where
# none answers ([✗]); a real installer run warns and goes on; the engine's
# mail deliverability check, its mail host check and an Automatic HTTPS name
# check (the authority itself switched off) work with the dead one first;
# when none answers, the checks say that instead of blaming the names; the
# host is restored. Needs email on (phase 18); makes its own customer.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 19: the server's resolvers"
MC=/root/acc/mail-client.py
INST=/root/acc/release/install.sh; [ -f "$INST" ] || INST=/root/acc/install.sh
AVC0=$(avc_count)
DEAD=127.0.0.70 TESTR=127.0.0.71 REFUSING=127.0.0.72 SITE=ah.oxacc.test
HOST="$(sed -n 's/^enabled=true host_name=\([^ ]*\) .*/\1/p' <(oxpanel-ctl mail host))"
check "email is on (phase 18): host name $HOST" test -n "$HOST"
IP="$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1)"
info "what this AlmaLinux 9 has to ask DNS with: $(rpm -q python3); dig: $(command -v dig || echo none) ($(rpm -q bind-utils 2>&1 | head -1)); dnf runs with $(head -1 /usr/bin/dnf | cut -c3-) ($(rpm -qf "$(head -1 /usr/bin/dnf | cut -c3-)" 2>&1))"
check "python3 is there, as dnf itself needs it (install.sh --check asks with it)" bash -c 'command -v python3 && rpm -q --requires dnf | grep -q python3'

# ACME accounts at the start: the one the client makes for the offline
# directory below goes at the end (phase 20 expects only its own).
ls /var/lib/oxpanel-acme/account/ 2>/dev/null | sort > /root/acc/acme-accounts.19
cp -p /etc/resolv.conf /root/acc/resolv.conf.before
ORIG="$(awk '$1 == "nameserver" {print $2; exit}' /etc/resolv.conf)"
info "/etc/resolv.conf before: $(grep -v '^#' /etc/resolv.conf | tr '\n' ' ')"
check "the VM has a working resolver of its own ($ORIG)" test -n "$ORIG"
# No real certificate authority, ever: the site below resolves to this VM.
DROPIN=/etc/systemd/system/oxpanel-daemon.service.d/49-acceptance-acme-offline.conf
had_dropin=0; [ -e "$DROPIN" ] && had_dropin=1
grep -q '^OXPANEL_ACME_DIRECTORY_URL=' /etc/oxpanel/daemon.env && info "a test authority is configured: $(grep '^OXPANEL_ACME_DIRECTORY_URL=' /etc/oxpanel/daemon.env)"
check "the engine's ACME client points at nothing (no real authority)" acme_offline
oxpanel-ctl tenant delete acres --cascade --confirm acres --wait >/dev/null 2>&1 || true
check "a customer acres" oxpanel-ctl tenant create acres
check "its site res.oxacc.test" ctl_settled vhost set res.oxacc.test --tenant acres
check "its mail domain res.oxacc.test" oxpanel-ctl mail domain-set res.oxacc.test --tenant acres
pkill -f 'mail-client.py (resolver|blackhole)' 2>/dev/null || true
: > /root/acc/dead.log; : > /root/acc/testr.log
nohup python3 "$MC" blackhole "$DEAD" /root/acc/dead.log >/dev/null 2>&1 &
nohup python3 "$MC" resolver "$TESTR" oxacc.test /root/acc/testr.log "$HOST=$IP" "$SITE=$IP" >/dev/null 2>&1 &
eventually "the test resolver answers $HOST" 40 0.25 bash -c "dig +short +tries=1 +time=1 @$TESTR $HOST A | grep -qx $IP"
check_not "the black hole never answers" bash -c "dig +tries=1 +time=1 @$DEAD $HOST A | grep -q 'status:'"
resolv() { { echo "# phase 19 (static)"; for a in "$@"; do echo "nameserver $a"; done; } > /etc/resolv.conf; }
mail_check() { oxpanel-ctl mail check res.oxacc.test 2>&1; }

echo "-- every resolver answers"
resolv "$TESTR" "$ORIG"
LC_ALL=C.UTF-8 bash "$INST" --check > rs-ok.log 2>&1
grep -A1 'resolvers in /etc/resolv.conf' rs-ok.log | sed 's/^/    /'
check "--check: [✓] both answer" grep -qF "[✓] resolvers in /etc/resolv.conf: $TESTR $ORIG answer" rs-ok.log
out="$(mail_check)"; info "mail check: $(echo "$out" | tr '\n' '|')"
check "the mail check sees the reverse name ($HOST)" bash -c 'grep -q "^reverse_dns=ok $1 has the reverse name $2" <<<"$3"' _ "$IP" "$HOST" "$out"

echo "-- a dead resolver first (the provider's leftover)"
resolv "$DEAD" "$TESTR" "$ORIG"
cp /etc/resolv.conf rs-dead.conf
LC_ALL=C.UTF-8 bash "$INST" --check > rs-dead.log 2>&1; rc=$?
echo "--- the Network lines of rs-dead.log ---"; sed -n '/^Network$/,/^Names/p' rs-dead.log; echo "---"
check "--check: [!] names the dead one and the ones that answer" grep -qF "[!] a resolver in /etc/resolv.conf does not answer: $DEAD (answering: $TESTR $ORIG)" rs-dead.log
check "--check: says what happened, the consequence and the fix (a plain file here: the line to remove)" bash -c "grep -qF 'not answering: $DEAD (no answer within 2 s)' rs-dead.log && grep -q 'engines before 0.5.4 asked only the first resolver' rs-dead.log && grep -qF \"sed -i '/^nameserver[[:space:]]\\+127\\.0\\.0\\.70[[:space:]]*\\\$/d' /etc/resolv.conf\" rs-dead.log"
check "--check: a warning, not a problem (exit $rc)" bash -c "test $rc = 0 && tail -1 rs-dead.log | grep -Eq '^CHECK: ready, [0-9]+ warnings?\$'"
check "--check changed nothing (resolv.conf as it was)" cmp /etc/resolv.conf rs-dead.conf
: > /root/acc/dead.log
start=$(date +%s%N)
out="$(mail_check)"; took=$(( ($(date +%s%N) - start) / 1000000 ))
info "mail check with the dead resolver first (${took} ms): $(echo "$out" | tr '\n' '|')"
check "the mail check still sees the reverse name ($HOST → $IP → $HOST)" bash -c 'grep -q "^reverse_dns=ok $1 has the reverse name $2" <<<"$3"' _ "$IP" "$HOST" "$out"
check "no check says it could not look something up" bash -c '! grep -q "could not be looked up\|does not resolve" <<<"$1"' _ "$out"
check "the dead resolver was asked, once per probe run (not once per question)" bash -c "n=\$(wc -l < /root/acc/dead.log); echo \"asked \$n times\"; test \"\$n\" -ge 1 && test \"\$n\" -le 4"
check "the mail check stayed quick (${took} ms: one wait of 2 s per probe run)" test "$took" -lt 15000
rm -f /var/lib/oxpanel-mail/host-checks.json
oxpanel-ctl mail host >/dev/null
eventually "the mail host checks (GetMailHost) run again" 120 1 test -s /var/lib/oxpanel-mail/host-checks.json
info "host checks: $(tr -d '\n' < /var/lib/oxpanel-mail/host-checks.json)"
check "no reverse-DNS warning: the host name resolves and its address has it as reverse name" bash -c "python3 -c 'import json,sys; sys.exit(0 if json.load(open(\"/var/lib/oxpanel-mail/host-checks.json\"))[\"reverse_dns\"] is None else 1)' && ! oxpanel-ctl mail host | grep -q '^warning: \[reverse_dns\]'"

echo "-- an Automatic HTTPS name check with the dead resolver first"
check "a site $SITE (known only to the test resolver, pointing at this VM)" ctl_settled vhost set "$SITE" --tenant acres
T0="$(date '+%F %T')"
out="$(oxpanel-ctl cert auto run "$SITE" 2>&1)"; info "cert auto run: $(echo "$out" | tr '\n' '|')"
eventually "the ACME client's pre-check found $SITE reachable (resolved past the dead resolver)" 30 1 bash -c "journalctl --since '$T0' --no-pager -o cat | grep -q '^$SITE: reachable'"
check "the name was not skipped for not resolving" bash -c "! oxpanel-ctl cert auto status $SITE | grep -q 'reason=.*resolve'"
check "the test resolver was asked for it" grep -q "^$SITE 1\$" /root/acc/testr.log

echo "-- the real installer run warns and goes on"
bash "$INST" --yes --only verify > rs-install.log 2>&1; rc=$?
grep -E 'WARNING|resolvers|^RESULT' rs-install.log | sed 's/^/    /'
check "it warns about the dead resolver, naming it" grep -qF "WARNING: a resolver in /etc/resolv.conf does not answer: $DEAD (no answer within 2 s)" rs-install.log
check "and does not stop for it (exit $rc, RESULT ok)" bash -c "test $rc = 0 && grep -q '^RESULT: ok' rs-install.log"

echo "-- no resolver answers"
resolv "$DEAD" "$REFUSING"
cp /etc/resolv.conf rs-none.conf
LC_ALL=C.UTF-8 bash "$INST" --check > rs-none.log 2>&1; rc=$?
sed -n '/^Network$/,/^Names/p' rs-none.log | head -6 | sed 's/^/    /'
check "--check: [✗] no resolver answers, each named with what happened (exit $rc)" bash -c "test $rc = 1 && grep -qF '[✗] no resolver in /etc/resolv.conf answers' rs-none.log && grep -qF 'not answering: $DEAD (no answer within 2 s); not answering: $REFUSING (Connection refused)' rs-none.log"
check "--check changed nothing" cmp /etc/resolv.conf rs-none.conf
start=$(date +%s%N)
out="$(mail_check)"; took=$(( ($(date +%s%N) - start) / 1000000 ))
info "mail check with no resolver answering (${took} ms): $(echo "$out" | tr '\n' '|')"
check "the reverse-DNS check says the server's resolvers do not answer, naming them" bash -c 'grep -q "^reverse_dns=warn the address of $1 could not be looked up: the server.s resolvers do not answer (2 tried, the nameserver lines of /etc/resolv.conf): no answer from 127.0.0.70:53 within 2000 ms; no answer from 127.0.0.72:53: Connection refused" <<<"$2"' _ "$HOST" "$out"
check "nothing says the name does not resolve to an address" bash -c '! grep -q "does not resolve to an address" <<<"$1"' _ "$out"
check "bounded: the first question waited, the others did not (${took} ms)" test "$took" -lt 15000

echo "-- restore"
check "the customer acres goes, with its sites" oxpanel-ctl tenant delete acres --cascade --confirm acres --wait
pkill -f 'mail-client.py (resolver|blackhole)' 2>/dev/null || true
cp -p /root/acc/resolv.conf.before /etc/resolv.conf
if [ "$had_dropin" = 0 ]; then rm -f "$DROPIN"; systemctl daemon-reload; systemctl restart oxpanel-daemon; fi
comm -13 /root/acc/acme-accounts.19 <(ls /var/lib/oxpanel-acme/account/ 2>/dev/null | sort) | while read -r f; do rm -f "/var/lib/oxpanel-acme/account/$f"; done
check "no ACME account of this phase is left" bash -c 'diff /root/acc/acme-accounts.19 <(ls /var/lib/oxpanel-acme/account/ 2>/dev/null | sort)'
check "/etc/resolv.conf is as it was" cmp /etc/resolv.conf /root/acc/resolv.conf.before
check "the ACME setting is as it was" bash -c "test $had_dropin = 1 || test ! -e $DROPIN"
eventually "the engine is back" 60 0.5 bash -c 'oxpanel-ctl mail host >/dev/null'
check "the site is gone" test ! -e /etc/nginx/oxpanel.d/$SITE.conf
rm -f /var/lib/oxpanel-mail/host-checks.json

AVC1=$(avc_count)
if [ "$AVC1" = "$AVC0" ]; then ok "zero AVC denials during the resolvers phase"; else
  avc_dump; fail "$((AVC1 - AVC0)) AVC denial(s) during the resolvers phase (listed above)"
fi
phase_end
