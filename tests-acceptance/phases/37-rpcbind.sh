#!/usr/bin/env bash
# Phase 37 — rpcbind switched off by the installer: stopped, disabled and
# masked (nothing on port 111) unless the server uses NFS (an NFS line in
# /etc/fstab here) or --keep-rpcbind (remembered; brings it back when an
# earlier run switched it off); a second run changes nothing; install.sh
# --check reports each state; phase 60 proves it stays off across a reboot.
# In INSTALL=installer the install itself switched it off (checked first); in
# INSTALL=rpm it still runs as the AlmaLinux image has it. Left off.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 37: rpcbind off"
INST=/root/acc/release/install.sh; [ -f "$INST" ] || INST=/root/acc/install.sh
AVC0=$(avc_count)
CH=/var/lib/oxpanel-installer/choices
only() { bash "$INST" --yes --only "$@"; }
check_out() { LC_ALL=C.UTF-8 bash "$INST" --check "$@" 2>&1; }

ports111() { ss -Hlntu 'sport = :111' | wc -l; }
masked() { test "$(systemctl is-enabled rpcbind.service 2>/dev/null)" = masked && test "$(systemctl is-enabled rpcbind.socket 2>/dev/null)" = masked; }
check "rpcbind is installed here (the AlmaLinux image has it)" test -e /usr/lib/systemd/system/rpcbind.service
info "rpcbind before: service=$(systemctl is-active rpcbind.service)/$(systemctl is-enabled rpcbind.service 2>&1) socket=$(systemctl is-active rpcbind.socket)/$(systemctl is-enabled rpcbind.socket 2>&1); port 111 listeners: $(ports111)"
if [ -e /var/lib/oxpanel-installer/rpcbind-masked-by-installer ]; then
  check "the install switched it off: masked, nothing on port 111" bash -c "$(declare -f masked ports111); masked && test \$(ports111) = 0"
else
  check "it runs before the installer's step (port 111 listens)" bash -c "$(declare -f ports111); test \$(ports111) -gt 0"
  out="$(check_out)"
  check "--check: [!] rpcbind runs; the installer switches it off" grep -qE "\[!\] rpcbind runs and listens on port 111" <<<"$out"
  only rpcbind > rb-1.log 2>&1; rc=$?; grep -E 'rpcbind|RESULT' rb-1.log | sed 's/^/    /'
  check "the rpcbind stage stops, disables and masks it (exit $rc)" bash -c "test $rc = 0 && grep -q 'changed: rpcbind stopped, disabled and masked' rb-1.log"
  check "masked, not running, nothing on port 111" bash -c "$(declare -f masked ports111); masked && ! systemctl -q is-active rpcbind.service && ! systemctl -q is-active rpcbind.socket && test \$(ports111) = 0"
fi
only rpcbind > rb-2.log 2>&1; rc=$?
check "a second run changes nothing" bash -c "test $rc = 0 && grep -q 'rpcbind is off (masked)' rb-2.log && grep -q '^RESULT: ok changes=0 ' rb-2.log"
out="$(check_out)"
check "--check: [✓] rpcbind is off (masked)" grep -qF "[✓] rpcbind is off (masked): nothing listens on port 111" <<<"$out"

only rpcbind --keep-rpcbind > rb-3.log 2>&1; rc=$?
check "--keep-rpcbind after it was switched off: back on (exit $rc)" bash -c "test $rc = 0 && grep -q 'changed: rpcbind unmasked, enabled and started again (--keep-rpcbind)' rb-3.log"
eventually "port 111 listens again" 20 0.5 bash -c "$(declare -f ports111); test \$(ports111) -gt 0"
check "the choice is remembered" grep -qx 'keep_rpcbind=yes' "$CH"
only rpcbind > rb-4.log 2>&1; rc=$?
check "a later run keeps it" bash -c "test $rc = 0 && grep -q 'rpcbind left as it is (--keep-rpcbind, remembered; running)' rb-4.log && systemctl -q is-active rpcbind.socket"
out="$(check_out)"
check "--check: [✓] rpcbind runs (--keep-rpcbind)" grep -qF "[✓] rpcbind runs (port 111): --keep-rpcbind, the installer leaves it" <<<"$out"

cp -p /etc/fstab fstab.before-nfs
echo '192.0.2.10:/export /mnt/oxacc-nfs nfs noauto,_netdev 0 0' >> /etc/fstab
only rpcbind --no-keep-rpcbind > rb-5.log 2>&1; rc=$?
check "a server with NFS in /etc/fstab keeps rpcbind, and the run says why (exit $rc)" bash -c "test $rc = 0 && grep -q 'rpcbind left on: this server uses NFS (/etc/fstab mounts NFS on /mnt/oxacc-nfs)' rb-5.log && systemctl -q is-active rpcbind.socket"
out="$(check_out)"
check "--check: [✓] rpcbind runs: this server uses NFS" grep -qF "[✓] rpcbind runs (port 111): this server uses NFS (/etc/fstab mounts NFS on /mnt/oxacc-nfs), so the installer leaves it" <<<"$out"
cp -p fstab.before-nfs /etc/fstab
only rpcbind > rb-6.log 2>&1; rc=$?
check "without NFS (and keep_rpcbind=no remembered): switched off again (exit $rc)" bash -c "$(declare -f masked ports111); test $rc = 0 && grep -q 'changed: rpcbind stopped, disabled and masked' rb-6.log && grep -qx keep_rpcbind=no $CH && masked && test \$(ports111) = 0"

AVC1=$(avc_count)
if [ "$AVC1" = "$AVC0" ]; then ok "zero AVC denials during this phase"; else avc_dump; fail "$((AVC1 - AVC0)) AVC denial(s) during this phase"; fi
phase_end
