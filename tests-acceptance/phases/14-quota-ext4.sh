#!/usr/bin/env bash
# Phase 14 (ROOTFS=ext4) — disk limits on the ext4 ROOT file system that holds
# /home and is in use: the single-disk VPS. Phase 05 made the root ext4.
# If quotas are not on yet (INSTALL=upgrade from an engine without ext4 quotas,
# or INSTALL=rpm), install.sh --quota switches them on here, live, while a
# process keeps writing in /home; with INSTALL=installer phase 10 already did
# (install.sh --yes --quota) and this phase checks the result. Then: limits
# through the engine for files written as the account by SFTP, PHP and the
# file manager; the inode limit; usage; raising, lowering and removing a
# limit; deletion; a limit on an account the old engine created (upgrade);
# reconcile clean; the installer idempotent; zero AVC denials. Phase 60 then
# reboots and checks the limits come back by themselves.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 14: disk limits on the ext4 root (in use, no reboot)"
INST="bash release/install.sh --yes"; [ -f release/install.sh ] || INST="bash install.sh --yes"
T=q4a; D=q4.test
QFS=/; DEV="$(findmnt -no SOURCE /)"
qreport() { xfs_quota -f -x -c "report -u -n -N -b -i -L $1 -U $1" "$QFS"; }
as_t() { setpriv --reuid=$T --regid=$T --clear-groups -- "$@"; }
avc_kernel() { journalctl -b -k --no-pager 2>/dev/null | grep -c 'avc:  denied' || true; }

check "/ is ext4 and holds /home" bash -c '[ "$(findmnt -no FSTYPE /)" = ext4 ] && [ "$(findmnt -no TARGET -T /home)" = / ]'
info "root: $(findmnt -no SOURCE,FSTYPE,OPTIONS /)"
BOOT="$(cat /proc/sys/kernel/random/boot_id)"

if ! oxpanel-ctl host info | grep -q ' disk_quota=true '; then
  info "$(oxpanel-ctl host info | grep '^disk_quota_detail=')"
  out="$(oxpanel-ctl tenant create q4early --disk 20M 2>&1 || true)"
  check "before: a disk limit is refused, and the message says what to run" bash -c 'grep -q FailedPrecondition <<<"$1" && grep -q "install.sh --quota" <<<"$1" && grep -q "(ext4)" <<<"$1"' _ "$out"
  check_not "and nothing was created" id q4early
  # Why the installer does not use the ext4 quota feature: it needs an unmounted file system.
  out="$(tune2fs -O quota "$DEV" 2>&1)"; rc=$?; info "tune2fs -O quota $DEV: $(tail -1 <<<"$out") (exit $rc)"
  check "tune2fs refuses the quota feature on the mounted root" bash -c '[ "$1" != 0 ] && grep -q "only be changed when the filesystem is unmounted" <<<"$2"' _ "$rc" "$out"
  # The root in use: a process keeps a file open in /home and appends to it throughout.
  mkdir -p /home/q4busy
  ( exec 3>>/home/q4busy/log; while :; do date +%s.%N >&3; sleep 0.05; done ) &
  BUSY=$!
  sleep 1
  start=$(date +%s)
  $INST --quota --only quota > q-ext4-1.log 2>&1; rc=$?
  cat q-ext4-1.log
  check "install.sh --quota on the in-use ext4 root finished ($(( $(date +%s) - start ))s)" test "$rc" = 0
  check "it needed no reboot" bash -c 'grep -q "^RESULT: ok changes=[1-9][0-9]* .*reboot_required=no" q-ext4-1.log && grep -qx reboot_required=no /var/lib/oxpanel-installer/status'
  check "it says what it did: remounted live, quota file, switched on" bash -c 'grep -q "remounted with user quotas (live" q-ext4-1.log && grep -q "created /aquota.user" q-ext4-1.log && grep -q "user quotas switched on for / (ext4)" q-ext4-1.log'
  check "the writer in /home never stopped (nothing was unmounted)" kill -0 "$BUSY"
  kill "$BUSY"; wait "$BUSY" 2>/dev/null
  check "and its file shows no gap longer than 2 s" bash -c 'awk "NR>1 && \$1-p>2 {bad=1} {p=\$1} END {exit bad}" /home/q4busy/log'
  rm -rf /home/q4busy
  check "no reboot happened" test "$(cat /proc/sys/kernel/random/boot_id)" = "$BOOT"
fi

# What the installer left, whichever run did it.
check "the engine reports disk quotas enforced on ext4" bash -c 'oxpanel-ctl host info | grep -q " disk_quota=true " && oxpanel-ctl host info | grep -q "^disk_quota_detail=.*(ext4) with user quotas enforced"'
check "/etc/fstab: the root line has the journalled quota options" bash -c 'awk '"'"'$1!~/^#/ && $2=="/" {print $4}'"'"' /etc/fstab | grep -q "usrjquota=aquota.user,jqfmt=vfsv1"'
check "the root is mounted with them" bash -c 'findmnt -no OPTIONS / | tr , "\n" | grep -qx usrjquota=aquota.user'
check "the kernel has user quotas on" bash -c 'quotaon -p -u / | grep -q " is on$"'
check "the quota file is quota_db_t (else the boot's quotaon is denied)" bash -c 'stat -c %C /aquota.user | grep -q ":quota_db_t:"'
check "no boot-time quotacheck unless forced (drop-in)" bash -c 'systemctl show -p ConditionKernelCommandLine --value systemd-quotacheck.service 2>/dev/null | grep -q quotacheck.mode=force || grep -q "^ConditionKernelCommandLine=quotacheck.mode=force" /etc/systemd/system/systemd-quotacheck.service.d/50-oxpanel-quota.conf'
check "quotaon.service is part of the boot" bash -c 'systemctl list-dependencies --all local-fs.target | grep -q quotaon.service'
$INST --quota --only quota > q-ext4-2.log 2>&1; rc=$?; tail -4 q-ext4-2.log
check "a second installer run changes nothing" bash -c '[ "$1" = 0 ] && grep -q "^RESULT: ok changes=0 " q-ext4-2.log && grep -q "user quotas are active on / (ext4)" q-ext4-2.log' _ "$rc"
check "fstab has the option exactly once" bash -c '[ "$(grep -o usrjquota= /etc/fstab | wc -l)" = 1 ]'

echo "-- limits through the engine"
check "a tenant with 20 MiB / 300 files" ctl_ok '^created=true' oxpanel-ctl tenant create $T --disk 20M --inodes 300
U="$(id -u $T)"
check "the kernel holds the limit" bash -c 'xfs_quota -f -x -c "report -u -n -N -b -i -L $1 -U $1" / | grep -qE "^#$1 +[0-9]+ +20480 +20480 .* 300 +300 "' _ "$U"
check "writing 25 MiB as the account fails with EDQUOT" bash -c 'out="$(setpriv --reuid=$1 --regid=$1 --clear-groups -- dd if=/dev/zero of=/home/$1/big bs=1M count=25 2>&1)"; rc=$?; test $rc -ne 0 && grep -q "Disk quota exceeded" <<<"$out"' _ $T
check "usage from the quota system: at the limit" bash -c 'u="$(oxpanel-ctl tenant usage $1 | sed -n "s/.* disk_usage=\([0-9]*\).*/\1/p")"; test "$u" -ge $((19 << 20)) && test "$u" -le $((20 << 20))' _ $T
# (within 128 KiB: du also counts what root owns in the home, the quota only the account's)
check "it equals what du counts in the home" bash -c 'u="$(oxpanel-ctl tenant usage $1 | sed -n "s/.* disk_usage=\([0-9]*\).*/\1/p")"; d=$(( $(du -sk /home/$1 | cut -f1) * 1024 )); echo "usage=$u du=$d"; x=$(( u > d ? u - d : d - u )); test "$x" -le $((128 << 10))' _ $T
rm -f /home/$T/big

# The file manager (the engine's worker, as the account).
head -c $((25 << 20)) /dev/zero > /root/acc/q4-25m.bin
check "a file-manager upload beyond the limit fails (RESOURCE_EXHAUSTED) and leaves nothing" bash -c 'oxpanel-ctl files put $1 /root/acc/q4-25m.bin up.bin 2>&1 | grep -q ResourceExhausted && ! ls -A /home/$1 | grep -q "up.bin"' _ $T

# SFTP.
rm -f q4key q4key.pub; ssh-keygen -q -t ed25519 -N '' -f q4key
check "an SFTP key for the account" ctl_ok '^changed=true' oxpanel-ctl sftp add-key $T --key-file q4key.pub
Q4SFTP="sftp -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o LogLevel=ERROR -i q4key -b - $T@127.0.0.1"
eventually "the account logs in over SFTP" 40 1 bash -c "echo pwd | $Q4SFTP"
check "an SFTP upload beyond the limit fails with a quota error" bash -c 'out="$(echo "put /root/acc/q4-25m.bin sftp.bin" | $1 2>&1)"; rc=$?; echo "$out" | tail -2; test $rc -ne 0 && grep -qiE "quota|failure" <<<"$out"' _ "$Q4SFTP"
check "the kernel counted the partial upload against the account" bash -c 'xfs_quota -f -x -c "report -u -n -N -b -L $1 -U $1" / | awk -v u="#$1" "\$1==u {exit !(\$2 > 1024)}"' _ "$U"
rm -f /home/$T/sftp.bin

# PHP, in the account's pool.
check "a PHP site" ctl_ok '^changed=true' oxpanel-ctl vhost set $D --tenant $T --root phpsite --php
as_t sh -c "mkdir -p /home/$T/phpsite/data && cat > /home/$T/phpsite/index.php" <<'PHP'
<?php
$f = __DIR__ . '/data/fill.bin'; $chunk = str_repeat('x', 1 << 20); $n = 0;
$h = fopen($f, 'w');
for ($i = 0; $i < 40; $i++) { $w = @fwrite($h, $chunk); if ($w !== strlen($chunk)) break; $n += $w; }
$ok = @fflush($h) && @fclose($h);
echo "php written=" . ($n >> 20) . " complete=" . ($n === 40 << 20 ? 1 : 0);
PHP
eventually "the PHP site answers" 30 1 bash -c "curl -s -H 'Host: $D' http://127.0.0.1/ | grep -q '^php written='"
out="$(curl -s -H "Host: $D" http://127.0.0.1/)"; info "PHP: $out"
check "PHP cannot write past the limit" bash -c 'grep -q "complete=0" <<<"$1" && [ "$(sed -n "s/.*written=\([0-9]*\).*/\1/p" <<<"$1")" -le 20 ]' _ "$out"
check "PHP wrote as the account (the file is the account's, so its quota counts it)" bash -c 'test "$(stat -c %U /home/$1/phpsite/data/fill.bin)" = "$1"' _ $T
rm -f /home/$T/phpsite/data/fill.bin

echo "-- the inode limit"
check "only the inode limit: 150 files" ctl_ok '^changed=true' oxpanel-ctl tenant set-limits $T --inodes 150
check "the 150th file or so is refused" bash -c 'setpriv --reuid=$1 --regid=$1 --clear-groups -- sh -c "mkdir -p /home/$1/many; i=0; while [ \$i -lt 300 ]; do i=\$((i+1)); touch /home/$1/many/f\$i 2>/dev/null || { echo refused at \$i; [ \$i -gt 50 ] && [ \$i -le 150 ]; exit; }; done; exit 1"' _ $T
check "the kernel counts the account's files" bash -c 'xfs_quota -f -x -c "report -u -n -N -i -L $1 -U $1" / | grep -qE "^#$1 +150 +150 +150 "' _ "$U"
rm -rf /home/$T/many

echo "-- raising, lowering, removing"
check "raise to 64 MiB" ctl_ok '^changed=true' oxpanel-ctl tenant set-limits $T --disk 64M
check "now 40 MiB can be written" as_t dd if=/dev/zero of=/home/$T/forty bs=1M count=40 status=none
check "lower to 8 MiB while 40 MiB are used" ctl_ok '^changed=true' oxpanel-ctl tenant set-limits $T --disk 8M
check "the kernel holds 8 MiB" bash -c 'xfs_quota -f -x -c "report -u -n -N -b -L $1 -U $1" / | grep -qE "^#$1 +[0-9]+ +8192 +8192 "' _ "$U"
check_not "nothing more can be written over the lowered limit" as_t dd if=/dev/zero of=/home/$T/more bs=1M count=1 status=none
check "reconcile is clean with the limits set" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "remove the limit" ctl_ok '^changed=true' oxpanel-ctl tenant set-limits $T
check "the kernel holds no limit for the uid" bash -c '! xfs_quota -f -x -c "report -u -n -N -b -i -L $1 -U $1" / | grep -qE "^#$1 +[0-9]+ +[1-9]"' _ "$U"
check "and the write succeeds" as_t dd if=/dev/zero of=/home/$T/more bs=1M count=4 status=none
check "a limit changed behind the engine's back is drift" bash -c 'setquota -u $1 1024 1024 0 0 / && oxpanel-ctl host reconcile | grep -q "DISK_QUOTA_DRIFT.*q4a"' _ "$U"
check "repeating set-limits repairs it" bash -c 'oxpanel-ctl tenant set-limits q4a --disk 30M >/dev/null && oxpanel-ctl host reconcile | grep -q "^drifts=0$"'

echo "-- deletion"
check "remove the site" ctl_ok '^removed=true' oxpanel-ctl vhost remove $D
check "delete the account" ctl_ok '^deleted=true' oxpanel-ctl tenant delete $T --remove-home
check "its uid has no limit left in the kernel" bash -c '! xfs_quota -f -x -c "report -u -n -N -b -i -L $1 -U $1" / | grep -qE "^#$1 +[0-9]+ +[1-9]"' _ "$U"
rm -f /root/acc/q4-25m.bin q4key q4key.pub

if id upgq >/dev/null 2>&1; then
  echo "-- an account the old engine created (INSTALL=upgrade)"
  check "upgq (made by the old engine, where limits were unavailable) gets a limit" ctl_ok '^changed=true' oxpanel-ctl tenant set-limits upgq --memory 256M --disk 16M --inodes 1000
  check "the kernel holds it" bash -c 'xfs_quota -f -x -c "report -u -n -N -b -i -L $1 -U $1" / | grep -qE "^#$1 +[0-9]+ +16384 +16384 .* 1000 +1000 "' _ "$(id -u upgq)"
  check "and enforces it" bash -c 'out="$(setpriv --reuid=upgq --regid=upgq --clear-groups -- dd if=/dev/zero of=/home/upgq/big bs=1M count=20 2>&1)"; test $? -ne 0 && grep -q "Disk quota exceeded" <<<"$out"'
  rm -f /home/upgq/big
  check "its other limits are as they were" bash -c 'oxpanel-ctl tenant get upgq | grep -q "memory_max=268435456"'
  # Gone again before phase 20, whose suite counts the host's tenants.
  UQ="$(id -u upgq)"
  check "delete upgq" ctl_ok '^deleted=true' oxpanel-ctl tenant delete upgq --remove-home
  check "its uid has no limit left in the kernel" bash -c '! xfs_quota -f -x -c "report -u -n -N -b -i -L $1 -U $1" / | grep -qE "^#$1 +[0-9]+ +[1-9]"' _ "$UQ"
fi

check "reconcile is clean" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
n=$(avc_count); if [ "$n" = 0 ]; then ok "zero AVC denials (audit log)"; else avc_dump; fail "$n AVC denial(s)"; fi
n=$(avc_kernel); if [ "$n" = 0 ]; then ok "zero AVC denials (kernel log, before auditd too)"; else journalctl -b -k --no-pager | grep 'avc:  denied' | tail; fail "$n AVC denial(s) in the kernel log"; fi
phase_end
