#!/usr/bin/env bash
# Phase 05 (ROOTFS=ext4, before reboot) — turn the VM into the commonest VPS
# layout: ONE ext4 file system mounted as /, holding /home, in use. The cloud
# image's root is XFS, so its contents are copied (labels and all) to an ext4
# file system on the empty disk the driver attached (no partitions, no file
# system: not the boot disk, not the cloud-init seed), which
# becomes the root at the next boot. /boot stays where it is. Nothing of
# OxPanel is installed yet; phase 05-post checks the result.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 05: the root file system becomes ext4"
DISK=""
for d in /dev/vd?; do
  [ -z "$(lsblk -no FSTYPE "$d" | tr -d '[:space:]')" ] && [ "$(lsblk -no NAME "$d" | wc -l)" = 1 ] && { DISK="$d"; break; }
done
info "before: $(findmnt -no SOURCE,FSTYPE,OPTIONS /)"
check "the empty second disk is there ($DISK)" test -b "$DISK"
check "rsync for the copy" dnf -y -q install rsync
check "an ext4 file system on it" mkfs.ext4 -q -F -L acc-ext4root "$DISK"
UUID="$(blkid -s UUID -o value "$DISK")"
check "it has a UUID" test -n "$UUID"
# Everything the new root must carry happens BEFORE the copy: grubby also
# edits /etc/default/grub and /etc/kernel/cmdline (what later kernels boot
# with), and this phase's notes for 05-post live under /root.
# The initramfs must be able to mount ext4 (a host-only image has only XFS).
check "an initramfs with the ext4 driver" dracut -f --add-drivers ext4 --kver "$(uname -r)"
check "boot entries point at the new root" grubby --update-kernel=ALL --args="root=UUID=$UUID"
check "the default entry has it" bash -c "grubby --info=DEFAULT | grep -qx 'root=\"UUID=$UUID\"'"
check "later kernels get it too" grep -q "root=UUID=$UUID" /etc/kernel/cmdline
echo "$UUID" > ext4root.uuid; cp -p /etc/fstab fstab.xfs-root
cat /proc/sys/kernel/random/boot_id > ext4root-boot_id.pre
mkdir -p /mnt/newroot
check "mount it" mount "$DISK" /mnt/newroot
# -x: only the root file system (no /boot, /proc, /run …: their mount points
# are created empty); -A -X: ACLs and extended attributes, SELinux labels among them.
check "copy the root file system onto it (labels kept)" rsync -aHAXx --numeric-ids / /mnt/newroot/
check "lost+found labelled" restorecon /mnt/newroot/lost+found
awk -v u="$UUID" '$1!~/^#/ && $2=="/" { $1="UUID="u; $3="ext4"; $4="defaults" } {print}' /etc/fstab > /mnt/newroot/etc/fstab
info "new fstab: $(grep -E '[[:space:]]/[[:space:]]' /mnt/newroot/etc/fstab)"
check "the new fstab mounts / from the ext4 file system" bash -c "grep -Eq '^UUID=$UUID / ext4 defaults ' /mnt/newroot/etc/fstab"
check "umount it" umount /mnt/newroot
phase_end
