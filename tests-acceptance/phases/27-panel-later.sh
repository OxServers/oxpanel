#!/usr/bin/env bash
# Phase 27 — the panel added later (INSTALL=repo-panel-later). Phase 10 left an
# engine-only server installed from the signed repository, with email, login
# banning and (added later) the database browser. Here the panel comes from a
# file, the way an administrator adds it afterwards:
#   A  oxpanel-update --panel-rpm FILE                        (handbook §12.1)
#   B  bash /usr/share/oxpanel/install.sh --yes --panel-rpm FILE
#   C  curl -fsSL <repo>/install.sh | bash -s -- --update --panel-rpm FILE
# PANEL_LATER_ROUTE names the route that installs the panel; the other two
# then run on the finished server and must change nothing. Before that, an
# unsigned panel and one signed by another key are refused by route A and
# change nothing. The first administrator signs in over HTTPS and the panel
# sees the features installed before it (phases/product/panel_later.py).
cd "$(dirname "$0")/.."; source phases/lib.sh; source phases/repo-lib.sh
ROUTE="${PANEL_LATER_ROUTE:-A}"
echo "== phase 27: the panel added later to an engine-only server (route $ROUTE first)"
T=plater
AVC0=$(avc_count)
check "the test repository is served" repo_up
repo_serve v2

# The panel file where an administrator puts it (the owner's: /root).
SIGNED="$(ls "$PWD"/repo/panels/new/oxpanel-panel-*.rpm 2>/dev/null | head -1)"
UNSIGNED="$(ls "$PWD"/repo/panels/unsigned/oxpanel-panel-*.rpm 2>/dev/null | head -1)"
OTHERKEY="$(ls "$PWD"/repo/panels/otherkey/oxpanel-panel-*.rpm 2>/dev/null | head -1)"
{ [ -n "$SIGNED" ] && [ -n "$UNSIGNED" ] && [ -n "$OTHERKEY" ]; } || { fail "no panel packages in repo/panels (PANEL_RPM)"; phase_end; }
PFILE="/root/$(basename "$SIGNED")"; cp "$SIGNED" "$PFILE"
PV="$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "$PFILE")"
info "panel file: $PFILE ($PV); engine: $(engine_v)"

route() { # <A|B|C>: add (or re-add) the panel by that route
  case "$1" in
    A) oxpanel-update --panel-rpm "$PFILE";;
    B) bash /usr/share/oxpanel/install.sh --yes --panel-rpm "$PFILE";;
    C) one_liner --update --panel-rpm "$PFILE";;
  esac
}
route_cmd() {
  case "$1" in
    A) echo "oxpanel-update --panel-rpm $PFILE";;
    B) echo "bash /usr/share/oxpanel/install.sh --yes --panel-rpm $PFILE";;
    C) echo "curl -fsSL $REPO_URL/install.sh | bash -s -- --update --panel-rpm $PFILE";;
  esac
}
masked() { sed 's/\(one-time password: *\).*/\1<masked>/' "$1"; }

echo "-- the engine-only server"
check "no panel yet: no package, no panelapi, no server block, port 8443 closed and unused" bash -c '! rpm -q oxpanel-panel >/dev/null 2>&1 && ! getent passwd panelapi >/dev/null && test ! -e /etc/nginx/conf.d/00-oxpanel-panel.conf && ! firewall-cmd -q --query-port=8443/tcp && ! ss -H -ltn | grep -q ":8443 "'
check "email and the database browser are on (installed before the panel)" bash -c 'oxpanel-ctl mail host | grep -q "^enabled=true host_name=mail.oxacc.test " && oxpanel-ctl db-browser status | grep -q "^db_browser=true .*host_name=db.oxacc.test"'
make_sites $T
check "reconcile is clean before" reconcile_clean
oxpanel-update --check > pl-check0.log 2>&1; rc=$?
check "oxpanel-update --check: the engine is up to date (exit $rc)" bash -c "test $rc = 0 && grep -q 'the engine is up to date' pl-check0.log && grep -q '^RESULT: preflight ok' pl-check0.log"
host_state > pl-state.before
oxpanel-update --check --panel-rpm "$PFILE" > pl-check1.log 2>&1; rc=$?
sed 's/^/    /' pl-check1.log | grep -E 'signature ok|requirement|RESULT' || true
check "--check with the panel file: its signature and engine requirement checked, nothing changed (exit $rc)" bash -c "test $rc = 0 && grep -q 'signature ok: $(basename "$PFILE")' pl-check1.log && grep -q 'panel requirement met: oxpanel-daemon' pl-check1.log && grep -q '^RESULT: preflight ok' pl-check1.log"

echo "-- refused panels change nothing"
oxpanel-update --panel-rpm "$UNSIGNED" > pl-unsigned.log 2>&1; rc=$?
sed 's/^/    /' pl-unsigned.log | grep ERROR || true
check "an unsigned panel is refused, saying so (exit $rc)" bash -c "test $rc != 0 && grep -q 'is not signed' pl-unsigned.log && grep -q 'Nothing was installed' pl-unsigned.log"
oxpanel-update --panel-rpm "$OTHERKEY" > pl-otherkey.log 2>&1; rc=$?
sed 's/^/    /' pl-otherkey.log | grep ERROR || true
check "a panel signed by another key is refused, saying so (exit $rc)" bash -c "test $rc != 0 && grep -q 'FAILED the signature check' pl-otherkey.log && grep -q 'Nothing was installed' pl-otherkey.log"
oxpanel-update --allow-unsigned --panel-rpm "$OTHERKEY" > pl-otherkey2.log 2>&1; rc=$?
check "and still refused with --allow-unsigned (exit $rc)" bash -c "test $rc != 0 && grep -q 'FAILED the signature check' pl-otherkey2.log"
host_state > pl-state.after
check "nothing changed: packages, keys, repository files, units, firewall, dnf history" diff pl-state.before pl-state.after
check "no panel, no panelapi account after the refusals" bash -c '! rpm -q oxpanel-panel >/dev/null 2>&1 && ! getent passwd panelapi >/dev/null'

echo "-- route $ROUTE adds the panel: $(route_cmd "$ROUTE")"
PID0="$(daemon_pid)"
start=$(date +%s)
route "$ROUTE" > pl-add.log 2>&1; rc=$?
echo "--- pl-add.log (password masked) ---"; masked pl-add.log; echo "------------------------------------"
check "route $ROUTE ran clean (exit $rc, $(( $(date +%s) - start ))s), no warning" bash -c "test $rc = 0 && grep -q '^RESULT: ok changes=[1-9][0-9]* warnings=0 ' pl-add.log"
check "the panel's signature and its engine requirement were checked first" bash -c "grep -q 'signature ok: $(basename "$PFILE")' pl-add.log && grep -q 'panel requirement met: oxpanel-daemon' pl-add.log"
check "the engine was left as it was (0.5.5-1, the repository's newest)" bash -c "test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon)\" = 0.5.5-1.el9 && grep -q 'the engine is up to date (0.5.5-1.el9)' pl-add.log"
if [ "$ROUTE" = C ]; then
  check "C: read from a pipe, the rest done by the package's installer" bash -c "grep -q 'read from a pipe: unattended' pl-add.log && grep -q 'continuing with the installer of the new package' pl-add.log"
fi
check "every stage ran" bash -c 'for s in preflight nodejs engine selinux nginx mariadb php panel daemon dns mail db-browser panelweb firewall fail2ban quota verify; do grep -q "^\[$s\]" pl-add.log || { echo "stage $s missing"; exit 1; }; done'
check "the panel package is installed ($PV)" bash -c "grep -q 'changed: installed oxpanel-panel $PV' pl-add.log && test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-panel)\" = '$PV' && rpm -V oxpanel-panel"
check "the panelapi account exists, in group oxpanel, without a login shell" bash -c 'id -nG panelapi | tr " " "\n" | grep -qx oxpanel && getent passwd panelapi | grep -Eq ":/(usr/)?sbin/nologin$"'
check "oxpanel-panel-setup enable ran: port mode on 8443, named after the mail host" bash -c 'grep -q "changed: panel served by Nginx at https://" pl-add.log && grep -qx MODE=port /etc/oxpanel-panel/setup.conf && grep -qx PORT=8443 /etc/oxpanel-panel/setup.conf && grep -qx NAME=mail.oxacc.test /etc/oxpanel-panel/setup.conf && test -f /etc/nginx/conf.d/00-oxpanel-panel.conf'
check "the panel service is enabled and running" bash -c 'grep -q "changed: oxpanel-panel enabled and started" pl-add.log && systemctl -q is-enabled oxpanel-panel && systemctl -q is-active oxpanel-panel'
check "firewalld opened 8443/tcp (permanent and now)" bash -c 'grep -q "changed: firewalld: panel port 8443/tcp opened" pl-add.log && firewall-cmd -q --query-port=8443/tcp && firewall-cmd -q --permanent --query-port=8443/tcp'
sed -n 's/^  administrator: *//p' pl-add.log > panel-admin.once
sed -n 's/^  one-time password: *//p' pl-add.log >> panel-admin.once
chmod 600 panel-admin.once
check "it printed the first administrator and a one-time password" bash -c 'test "$(wc -l < panel-admin.once)" = 2 && test "$(sed -n 1p panel-admin.once)" = admin && test "$(sed -n 2p panel-admin.once | wc -c)" -gt 12 && grep -q "changed: panel administrator .admin. created" pl-add.log'
check "the one-time password is not in the installer's log file" bash -c '! grep -qF -- "$(sed -n 2p panel-admin.once)" /var/log/oxpanel-install.log'
check "the installer checked the panel over HTTPS" grep -q 'panel answers over HTTPS' pl-add.log
info "the last lines it printed:"; masked pl-add.log | tail -9 | sed 's/^/    /'
check "the panel answers over HTTPS on 8443" test "$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/api/v1/health)" = 200
check "the panel's certificate: self-signed meanwhile; the automatic one pending (the name does not resolve here)" bash -c 'oxpanel-ctl cert host panel | grep -qx state=pending && grep -q "^The panel.s certificate: self-signed (automatic certificate: pending" pl-add.log'
info "the engine's process: $([ "$(daemon_pid)" = "$PID0" ] && echo "the same as before (not restarted)" || echo "restarted during the run")"
check "login banning set up at install is reported as running, not as missing" bash -c "grep -q 'set up earlier and left as it is: fail2ban is running' pl-add.log && ! grep -q 'limited only by sshd.s own penalties' pl-add.log"
check "email and the database browser are still on" bash -c 'oxpanel-ctl mail host | grep -q "^enabled=true host_name=mail.oxacc.test " && oxpanel-ctl db-browser status | grep -q "^db_browser=true .*host_name=db.oxacc.test" && fail2ban-client status sshd >/dev/null'
sites_answer $T
check "reconcile is clean with the panel" reconcile_clean

echo "-- the first administrator signs in; what the panel sees of the server"
python3 phases/product/panel_later.py first "https://127.0.0.1:8443" "$(sed -n 1p panel-admin.once)" "$(sed -n 2p panel-admin.once)" pl-admin.json; rc=$?
[ "$rc" = 0 ] || fail "signing in to the panel added later failed (see above)"

echo "-- every route again: nothing changes"
for r in A B C; do
  route "$r" > "pl-again-$r.log" 2>&1; rc=$?
  tail -4 "pl-again-$r.log" | sed 's/^/    /'
  check "route $r on the finished server changes nothing (exit $rc): $(route_cmd "$r")" bash -c "test $rc = 0 && grep -q '^RESULT: ok changes=0 warnings=0 ' pl-again-$r.log"
  check "route $r creates no second administrator and prints no password" bash -c "! grep -q 'one-time password' pl-again-$r.log && grep -q 'the panel already has an administrator' pl-again-$r.log"
done
python3 phases/product/panel_later.py again "https://127.0.0.1:8443" "$(sed -n 1p panel-admin.once)" pl-admin.json; rc=$?
[ "$rc" = 0 ] || fail "signing in again after the repeat runs failed (see above)"
sites_answer $T
check "reconcile is clean at the end" reconcile_clean
check "the panel logged no errors" bash -c '! journalctl -b -u oxpanel-panel -p err --no-pager | grep -q panel-api'
check "the engine's journal has no errors" bash -c '! journalctl -b -u oxpanel-daemon -p err --no-pager | grep -q oxpanel-daemon'

echo "-- no certificate authority was asked, nothing went out"
check "the engine's ACME client points at nothing (the test host's drop-in, not overridden in daemon.env)" bash -c "systemctl show -p Environment oxpanel-daemon | grep -q 'OXPANEL_ACME_DIRECTORY_URL=https://127.0.0.1:9/directory' && ! grep -q '^OXPANEL_ACME_DIRECTORY_URL=' /etc/oxpanel/daemon.env"
check "nothing in this boot's journal names the real authority (acme-v02.api.letsencrypt.org)" bash -c '! journalctl -b --no-pager | grep -q "acme-v02.api.letsencrypt.org"'
info "ACME client runs this boot: $(journalctl -b --no-pager -u oxpanel-daemon | grep -c 'ACME client finished' || true)"
n=$(avc_count); if [ "$n" = "$AVC0" ]; then ok "no new AVC denial"; else avc_dump; fail "$((n - AVC0)) new AVC denial(s)"; fi
phase_end
