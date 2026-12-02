#!/usr/bin/env bash
# Phase 05 (ROOTFS=ext4, after reboot) — the VM runs from the ext4 root.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 05: the root file system is ext4"
check "a real reboot happened" test "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat ext4root-boot_id.pre)"
info "after: $(findmnt -no SOURCE,FSTYPE,OPTIONS /)"
check "/ is ext4, the new file system" bash -c "[ \"\$(findmnt -no FSTYPE /)\" = ext4 ] && [ \"\$(findmnt -no UUID /)\" = \"$(cat ext4root.uuid)\" ]"
check "/home is on it (no file system of its own)" bash -c '[ "$(findmnt -no TARGET -T /home)" = / ]'
check "it is mounted read-write" bash -c 'findmnt -no OPTIONS / | tr , "\n" | grep -qx rw'
check "SELinux is enforcing" bash -c '[ "$(getenforce)" = Enforcing ]'
check "every unit started" bash -c '[ "$(systemctl is-system-running --wait)" = running ] || { systemctl --failed --no-pager; exit 1; }'
check "labels came along (/etc/shadow is shadow_t)" bash -c 'ls -Z /etc/shadow | grep -q shadow_t'
check "the old XFS root is not mounted" bash -c '! findmnt -no FSTYPE / | grep -qx xfs'
n=$(avc_count); if [ "$n" = 0 ]; then ok "zero AVC denials on this boot"; else avc_dump; fail "$n AVC denial(s) on this boot"; fi
phase_end
