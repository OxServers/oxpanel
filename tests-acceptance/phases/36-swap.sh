#!/usr/bin/env bash
# Phase 36 — the swap file the installer makes. A server with no swap gets
# /swapfile (2 GB up to 2 GB of memory, as much as the memory up to 4 GB,
# 4 GB above; never when that would leave less than 10 GB free), mode 0600
# root, labelled swapfile_t, in /etc/fstab (phase 60 proves it comes back
# after a reboot); existing swap is never touched; a second run changes
# nothing; --swap-size; --no-swap (remembered) and --swap; a /swapfile that
# OxPanel did not make is left alone; where swap files cannot work (a
# container) the run says so; install.sh --check reports each case. Works on
# any install mode: in INSTALL=installer the install itself made the swap
# file (checked first); in INSTALL=rpm nothing of it ran yet. The swap file
# is left on, as the installer leaves it.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 36: the swap file"
INST=/root/acc/release/install.sh; [ -f "$INST" ] || INST=/root/acc/install.sh
AVC0=$(avc_count)
CH=/var/lib/oxpanel-installer/choices
MEM=$(awk '/^MemTotal:/{print int($2/1024)}' /proc/meminfo)
if [ "$MEM" -le 2048 ]; then WANT=2048; elif [ "$MEM" -le 4096 ]; then WANT=$(( (MEM + 255) / 256 * 256 )); else WANT=4096; fi
info "memory $MEM MB: the swap file should be $WANT MB; free on /: $(df -Pm / | awk 'NR==2{print $4}') MB; swap now: $(swapon --show --noheadings | tr '\n' ' ')"
only() { bash "$INST" --yes --only "$@"; }
# The size of /swapfile when it is in use (swapon counts one page less: the header).
swap_mb() { if swapon --show=NAME --noheadings | grep -qx /swapfile; then echo $(( $(stat -c %s /swapfile) / 1048576 )); fi; }
fstab_lines() { grep -c '^/swapfile ' /etc/fstab || true; }
swap_reset() { swapoff /swapfile 2>/dev/null; sed -i '\|^/swapfile |d' /etc/fstab; rm -f /swapfile /var/lib/oxpanel-installer/swapfile-by-installer; }
swap_ok() { # <size MB>: on, the right size, private, labelled, in fstab once
  test "$(swap_mb)" = "$1" && test "$(stat -c '%U:%G %a' /swapfile)" = "root:root 600" &&
    ls -Z /swapfile | grep -q ':swapfile_t:' && matchpathcon -n /swapfile | grep -q ':swapfile_t:' && test "$(fstab_lines)" = 1 &&
    grep -qx '/swapfile none swap defaults 0 0' /etc/fstab
}
check_out() { LC_ALL=C.UTF-8 bash "$INST" --check "$@" 2>&1; }

echo "-- swap"
if [ -e /var/lib/oxpanel-installer/swapfile-by-installer ]; then
  # INSTALL=installer (and the repository modes): the install made it.
  check "the install created the swap file: $WANT MB, root 0600, swapfile_t, in /etc/fstab" swap_ok "$WANT"
  swap_reset
fi
check "no swap now (the cloud image has none)" test -z "$(swapon --show --noheadings)"
out="$(check_out)"
check "--check: [!] no swap, and the installer creates $WANT MB" grep -qF "[!] swap: none; the installer creates a swap file of $WANT MB (/swapfile)" <<<"$out"
only swap > sw-1.log 2>&1; rc=$?; grep -E 'swap|RESULT' sw-1.log | sed 's/^/    /'
check "the swap stage creates it (exit $rc)" bash -c "test $rc = 0 && grep -q 'changed: swap file /swapfile created ($WANT MB, mode 0600, label swapfile_t), switched on and added to /etc/fstab' sw-1.log"
check "it is on: $WANT MB, root 0600, swapfile_t, one line in /etc/fstab" swap_ok "$WANT"
check "the label is the policy's (a relabel would not change it)" test -z "$(restorecon -n -v /swapfile)"
only swap --swap-size 1G > sw-2.log 2>&1; rc=$?
check "a second run (even with --swap-size) changes nothing: existing swap is left" bash -c "$(declare -f swap_mb); test $rc = 0 && grep -q 'swap already on ($WANT MB in total): left as it is' sw-2.log && grep -q '^RESULT: ok changes=0 ' sw-2.log && test \"\$(swap_mb)\" = $WANT"
out="$(check_out)"
check "--check: [✓] swap: $WANT MB" grep -qF "[✓] swap: $WANT MB (left as it is)" <<<"$out"

swap_reset
only swap --swap-size 1G > sw-3.log 2>&1; rc=$?
check "--swap-size 1G: a 1024 MB swap file (exit $rc)" bash -c "test $rc = 0 && grep -q 'swap file /swapfile created (1024 MB' sw-3.log"
check "it is on: 1024 MB, root 0600, swapfile_t" swap_ok 1024
swap_reset
check "--swap-size refuses a size it cannot read" bash -c "! bash $INST --yes --only swap --swap-size 2 > sw-bad.log 2>&1 && grep -q \"is not a size from 256M to 64G\" sw-bad.log"

only swap --swap-size 64G > sw-4.log 2>&1; rc=$?
check "a size that would leave less than 10 GB free: a warning, no file (exit $rc)" bash -c "test $rc = 0 && grep -q 'WARNING: no swap file created: a 65536 MB swap file would leave only' sw-4.log && test ! -e /swapfile && test -z \"\$(swapon --show --noheadings)\""
out="$(check_out --swap-size 64G)"
check "--check --swap-size 64G: [!] not enough room" grep -qF "[!] swap: none, and not enough room for a swap file" <<<"$out"

truncate -s 64M /swapfile; chmod 600 /swapfile
only swap > sw-5.log 2>&1; rc=$?
check "a /swapfile OxPanel did not make is left alone, with a warning (exit $rc)" bash -c "test $rc = 0 && grep -q 'WARNING: no swap file created: /swapfile exists, is not in use and was not made by OxPanel' sw-5.log && test \"\$(stat -c %s /swapfile)\" = 67108864"
out="$(check_out)"
check "--check says so" grep -qF "[!] swap: none; /swapfile exists but is not in use (not made by OxPanel)" <<<"$out"
rm -f /swapfile

mkdir -p fakebin; printf '#!/bin/sh\n[ "$1" = -c ] && { echo lxc; exit 0; }\nexec /usr/bin/systemd-detect-virt "$@"\n' > fakebin/systemd-detect-virt; chmod 755 fakebin/systemd-detect-virt
PATH="$PWD/fakebin:$PATH" bash "$INST" --yes --only swap > sw-6.log 2>&1; rc=$?
check "in a container: no swap file, and the run says why (exit $rc)" bash -c "test $rc = 0 && grep -q 'no swap file: this server is a container (lxc)' sw-6.log && test ! -e /swapfile"
out="$(PATH="$PWD/fakebin:$PATH" check_out)"
check "--check in a container: [!] the installer cannot create one here" grep -qF "[!] swap: none, and the installer cannot create a swap file here" <<<"$out"

only swap --no-swap > sw-7.log 2>&1; rc=$?
check "--no-swap: no swap file (exit $rc)" bash -c "test $rc = 0 && grep -q 'no swap file (--no-swap, remembered' sw-7.log && test ! -e /swapfile"
check "the choice is remembered" grep -qx 'swap=no' "$CH"
only swap > sw-8.log 2>&1; rc=$?
check "a later run (as an update would) keeps to it" bash -c "test $rc = 0 && grep -q 'no swap file (--no-swap, remembered' sw-8.log && test ! -e /swapfile"
out="$(check_out)"
check "--check: [!] no swap (--no-swap)" grep -qF "[!] swap: none (--no-swap: the installer creates no swap file)" <<<"$out"
only swap --swap > sw-9.log 2>&1; rc=$?
check "--swap: created again and remembered (exit $rc)" bash -c "test $rc = 0 && grep -q 'changed: swap file /swapfile created ($WANT MB' sw-9.log && grep -qx 'swap=yes' $CH"
check "on: $WANT MB, root 0600, swapfile_t, in /etc/fstab (phase 60: after a reboot too)" swap_ok "$WANT"

AVC1=$(avc_count)
if [ "$AVC1" = "$AVC0" ]; then ok "zero AVC denials during this phase"; else avc_dump; fail "$((AVC1 - AVC0)) AVC denial(s) during this phase"; fi
phase_end
