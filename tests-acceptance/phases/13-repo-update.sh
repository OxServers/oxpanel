#!/usr/bin/env bash
# Phase 13 — updates from the signed repository (INSTALL=repo, repo-upgrade).
#   repo-upgrade: the old (OLD_REF, default 0.5.0) server of phase 10 (from its bundle, or from a
#     repository by its own installer) is switched to the repository by the
#     hosted installer (--update) and so updated to 0.5.3-1;
#   both: a plain dnf upgrade leaves OxPanel alone; a refused update changes
#     nothing; oxpanel-update brings 0.5.3-2 (repo: and the panel from a newer
#     file, after the engine; a panel needing a newer engine is refused);
#     sites keep answering and reconcile is clean throughout;
#   repo: rollback to 0.5.3-1 and to the old release, back again with the hosted
#     installer, then --uninstall removes the repository file and key.
# Repository states (scripts/test-sign-repo.sh): v2 = stable old + 0.5.3-1
# (testing 0.5.3-2), v3 = stable with 0.5.3-2 too.
cd "$(dirname "$0")/.."; source phases/lib.sh; source phases/repo-lib.sh
echo "== phase 13: updates from the repository ($INSTALL)"
T=rupd
AVC0=$(avc_count)
check "the test repository is served" repo_up
PANEL_NEW="$(ls "$PWD"/repo/panels/new/oxpanel-panel-*.rpm 2>/dev/null | head -1)"
PANEL_TOO_NEW="$(ls "$PWD"/repo/panels/too-new/oxpanel-panel-*.rpm 2>/dev/null | head -1)"
info "engine before: $(engine_v)"
make_sites $T
check "reconcile is clean before" reconcile_clean

if [ "$INSTALL" = repo-upgrade ]; then
  echo "-- switch the $OLD_VR server to the repository (or update it there): the hosted installer with --update"
  repo_serve v2
  one_liner --update > switch.log 2>&1; rc=$?
  sed 's/^/    /' switch.log | tail -30
  check "the switch ran clean (exit $rc)" bash -c "test $rc = 0 && grep -q '^RESULT: ok changes=[1-9]' switch.log"
  check "it kept what the server has, adding nothing" grep -q 'update: keeping what this server has (mariadb=yes php=yes nodejs=yes)' switch.log
  check "the engine went from $OLD_VR to 0.5.3-1 (the newest stable), checked first" bash -c "test -n '$OLD_VR' && grep -qF 'oxpanel-daemon $OLD_VR -> 0.5.3-1.el9' switch.log && grep -q 'signature ok: oxpanel-daemon-0.5.3-1.*from the repository' switch.log && test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon)\" = 0.5.3-1.el9"
  check "the rest was done by the new package's installer" grep -q '^OxPanel installer 0.5.3 .*from oxpanel-daemon-0.5.3-1.el9' switch.log
  check "the repository file is the new one (enabled=0, the repository's root recorded)" bash -c "grep -qx enabled=0 /etc/yum.repos.d/oxpanel.repo && grep -qx '# oxpanel-root=$REPO_URL' /etc/yum.repos.d/oxpanel.repo"
  sites_answer $T
  check "reconcile is clean after the switch" reconcile_clean
fi

echo "-- nothing newer yet"
oxpanel-update --check > upd-check0.log 2>&1; rc=$?
check "oxpanel-update --check: up to date (exit $rc)" bash -c "test $rc = 0 && grep -q 'the engine is up to date' upd-check0.log && grep -q '^RESULT: preflight ok' upd-check0.log"
oxpanel-update > upd0.log 2>&1; rc=$?
check "oxpanel-update with nothing new changes nothing" bash -c "test $rc = 0 && grep -q '^RESULT: ok changes=0 ' upd0.log"

echo "-- a new version in the repository (0.5.3-2 in stable)"
repo_serve v3
V0="$(engine_v)"; PID0="$(daemon_pid)"
check "a plain 'dnf upgrade oxpanel-daemon' does not touch OxPanel (the repository is not enabled for dnf)" bash -c "dnf -y -q upgrade oxpanel-daemon >/dev/null 2>&1; test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon)\" = '$V0'"
check "and dnf check-update does not offer it" bash -c 'dnf -q check-update oxpanel-daemon >/dev/null 2>&1'

echo "-- refused updates change nothing"
rm -rf "$STATES/tampered3"; cp -a "$STATES/v3" "$STATES/tampered3"
printf '<!-- changed -->\n' >> "$STATES/tampered3/stable/el9/x86_64/repodata/repomd.xml"
repo_serve tampered3
oxpanel-update > upd-tampered.log 2>&1; rc=$?
check "changed metadata: oxpanel-update refused (exit $rc), saying why" bash -c "test $rc != 0 && grep -q 'not signed by the OxPanel release key' upd-tampered.log && grep -q 'Nothing was installed or changed' upd-tampered.log"
check "the engine and its process are unchanged" bash -c "test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon)\" = '$V0' && test \"\$(systemctl show -p MainPID --value oxpanel-daemon)\" = '$PID0'"
repo_serve v3
if [ -n "$PANEL_TOO_NEW" ]; then
  PV0="$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-panel 2>/dev/null || echo none)"
  oxpanel-update --panel-rpm "$PANEL_TOO_NEW" > upd-toonew.log 2>&1; rc=$?
  sed 's/^/    /' upd-toonew.log | grep -E 'ERROR' | head -2
  check "a panel that needs a newer engine than the repository offers is refused before anything changes (exit $rc)" bash -c "test $rc != 0 && grep -q 'needs oxpanel-daemon >= 99, but this run would leave the engine at 0.5.3-2.el9' upd-toonew.log && grep -q 'Update the engine first' upd-toonew.log"
  check "neither the engine nor the panel changed" bash -c "test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon)\" = '$V0' && test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-panel 2>/dev/null || echo none)\" = '$PV0'"
fi

echo "-- oxpanel-update"
oxpanel-update --check > upd-check1.log 2>&1; rc=$?
check "--check names the new version and changes nothing" bash -c "test $rc = 0 && grep -q 'would install: oxpanel-daemon-0.5.3-2.el9' upd-check1.log && test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon)\" = '$V0'"
UPF=(); if [ -n "$PANEL_NEW" ] && rpm -q oxpanel-panel >/dev/null 2>&1; then UPF=(--panel-rpm "$PANEL_NEW"); fi
info "oxpanel-update ${UPF[*]}"
oxpanel-update "${UPF[@]}" > upd1.log 2>&1; rc=$?
echo "--- upd1.log ---"; sed 's/\(one-time password: *\).*/\1<masked>/' upd1.log; echo "----------------"
check "oxpanel-update ran clean (exit $rc)" bash -c "test $rc = 0 && grep -q '^RESULT: ok changes=[1-9][0-9]* warnings=0 ' upd1.log"
check "the engine is 0.5.3-2, checked against the key first" bash -c "test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon)\" = 0.5.3-2.el9 && grep -q 'signature ok: oxpanel-daemon-0.5.3-2.*from the repository' upd1.log && grep -q 'oxpanel-daemon $V0 -> 0.5.3-2.el9' upd1.log"
check "the installer steps were run by the new package's installer" bash -c "grep -q 'continuing with the installer of the new package' upd1.log && grep -q '^OxPanel installer 0.5.3 .*from oxpanel-daemon-0.5.3-2.el9' upd1.log && grep -q '^\[verify\]' upd1.log"
if [ "${#UPF[@]}" -gt 0 ]; then
  NEWPV="$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "$PANEL_NEW")"
  check "the panel was updated from the file to $NEWPV" test "$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-panel)" = "$NEWPV"
  check "in the right order: the engine first, then the panel" bash -c "e=\$(grep -n 'oxpanel-daemon .* -> 0.5.3-2' upd1.log | head -1 | cut -d: -f1); p=\$(grep -n 'changed: oxpanel-panel .* -> $NEWPV' upd1.log | head -1 | cut -d: -f1); test -n \"\$e\" && test -n \"\$p\" && test \"\$e\" -lt \"\$p\""
  check "the panel's engine requirement was checked first" grep -q 'panel requirement met' upd1.log
  check "the panel answers over HTTPS" grep -q 'panel answers over HTTPS' upd1.log
fi
eventually "the daemon is active" 30 1 daemon_active
sites_answer $T
check "reconcile is clean after the update" reconcile_clean
check "the daemon's journal has no errors since the update" bash -c '! journalctl -u oxpanel-daemon --since "-5min" -p err --no-pager | grep -q oxpanel-daemon'
oxpanel-update > upd2.log 2>&1; rc=$?
check "a second oxpanel-update changes nothing" bash -c "test $rc = 0 && grep -q '^RESULT: ok changes=0 ' upd2.log"

if [ "$INSTALL" = repo ]; then
  echo "-- rollback"
  oxpanel-update --to 0.5.3-1 > rb1.log 2>&1; rc=$?
  tail -4 rb1.log | sed 's/^/    /'
  check "oxpanel-update --to 0.5.3-1 goes back (exit $rc)" bash -c "test $rc = 0 && grep -q 'ROLLBACK: 0.5.3-2.el9 -> 0.5.3-1.el9' rb1.log && test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon)\" = 0.5.3-1.el9"
  sites_answer $T
  check "reconcile is clean after the rollback" reconcile_clean
  oxpanel-update --to "$OLD_V" > rb2.log 2>&1; rc=$?
  tail -4 rb2.log | sed 's/^/    /'
  check "oxpanel-update --to $OLD_V goes back to the previous release (same minor version; exit $rc)" bash -c "test -n '$OLD_V' && test $rc = 0 && test \"\$(rpm -q --qf '%{VERSION}' oxpanel-daemon)\" = '$OLD_V'"
  if [ "$OLD_V" = 0.5.0 ]; then
    check "0.5.0 has no oxpanel-update (it came with 0.5.1)" test ! -e /usr/sbin/oxpanel-update
  fi
  sites_answer $T
  check "reconcile is clean on $OLD_V" reconcile_clean
  one_liner --update > back.log 2>&1; rc=$?
  check "the hosted installer with --update brings the newest back (exit $rc)" bash -c "test $rc = 0 && test \"\$(rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon)\" = 0.5.3-2.el9 && test -x /usr/sbin/oxpanel-update"
  sites_answer $T
  check "reconcile is clean again" reconcile_clean
fi

n=$(avc_count); if [ "$n" = "$AVC0" ]; then ok "no new AVC denial"; else avc_dump; fail "$((n - AVC0)) new AVC denial(s)"; fi

if [ "$INSTALL" = repo ]; then
  echo "-- uninstall removes the repository file and the key"
  check "the account goes first" bash -c "oxpanel-ctl tenant delete $T --cascade --confirm $T --wait >/dev/null"
  bash /usr/share/oxpanel/install.sh --uninstall --yes > uninstall.log 2>&1; rc=$?
  check "install.sh --uninstall ran (exit $rc)" bash -c "test $rc = 0 && grep -q '^RESULT: uninstalled' uninstall.log"
  check "the repository file and the key are gone" bash -c 'test ! -e /etc/yum.repos.d/oxpanel.repo && test ! -e /etc/pki/rpm-gpg/RPM-GPG-KEY-oxpanel && ! rpm -q oxpanel-daemon'
fi
rm -rf "$STATES/tampered3"
phase_end
