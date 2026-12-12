#!/usr/bin/env bash
# Phase 60 (after reboot) — everything came back.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 60: reboot — verifying"
check "boot id changed (a real reboot happened)" test "$(cat /proc/sys/kernel/random/boot_id)" != "$(cat boot_id.pre)"
eventually "oxpanel-daemon active after boot" 60 1 daemon_active
eventually "nginx active after boot" 60 1 systemctl -q is-active nginx
if grep -q '^/swapfile none swap ' /etc/fstab; then
  eventually "the installer's swap file is on again after boot (/etc/fstab)" 30 1 bash -c "swapon --show=NAME --noheadings | grep -qx /swapfile"
fi
if [ -e /var/lib/oxpanel-installer/rpcbind-masked-by-installer ]; then
  check "rpcbind stayed off across the reboot (nothing on port 111)" bash -c "! systemctl -q is-active rpcbind.service && ! systemctl -q is-active rpcbind.socket && test -z \"\$(ss -Hlntu 'sport = :111')\""
fi
check "socket back with correct perms" test "$(stat -c '%U:%G %a' /run/oxpanel/oxpanel.sock)" = "root:oxpanel 660"
check "tenant list identical" bash -c "diff <(oxpanel-ctl tenant list) tenants.pre"
check "vhost list identical" bash -c "diff <(oxpanel-ctl vhost list) vhosts.pre"
eventually "boota.test serves after reboot" 60 0.5 http_body_is boota.test / boota
eventually "www.boota.test alias serves" 20 0.5 http_body_is www.boota.test / boota
eventually "bootb.test serves after reboot" 20 0.5 http_body_is bootb.test / bootb
eventually "PHP pool came back by itself after reboot" 60 0.5 systemctl -q is-active oxpanel-php-bootb.service
eventually "bootphp.test serves PHP after reboot" 60 0.5 http_body_is bootphp.test / php-42
eventually "Node app came back by itself after reboot" 60 0.5 systemctl -q is-active oxpanel-app-bootnode.test.service
eventually "bootnode.test serves after reboot" 60 0.5 http_body_is bootnode.test / node-42
check "PHP pool is in the tenant slice after reboot" bash -c "systemctl show -p ControlGroup --value oxpanel-php-bootb.service | grep -q oxpanel-tenant-bootb.slice"
eventually "SFTP chroot mount came back by itself" 60 0.5 findmnt -n /var/lib/oxpanel/sftp/boota/home/boota
check "SFTP login works after reboot" bash -c 'echo "get public_html/index.html boota.sftp" | sftp -q -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o LogLevel=ERROR -i boot_sftp_key -b - boota@127.0.0.1 && test "$(cat boota.sftp)" = boota'
printf '#!/bin/sh\ncat /root/acc/boot_sftp_pw\n' > boot_askpass; chmod 700 boot_askpass
check "SFTP password login works after reboot" bash -c 'for i in $(seq 1 30); do echo pwd | SSH_ASKPASS=/root/acc/boot_askpass SSH_ASKPASS_REQUIRE=force setsid -w sftp -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o PubkeyAuthentication=no -o PreferredAuthentications=password -o BatchMode=no -b - bootb@127.0.0.1 2>/dev/null | grep -q "/home/bootb" && exit 0; sleep 1; done; exit 1'
if grep -q ' disk_max=67108864 ' tenants.pre; then
  # ext4: xfs_quota -f, and the quotas must have been switched on again by the boot itself.
  check "bootb's disk limit is enforced after reboot" bash -c 'u=$(id -u bootb); f=""; [ "$(findmnt -no FSTYPE -T /home)" = ext4 ] && f=-f; xfs_quota $f -x -c "report -u -n -N -b -L $u -U $u" "$(findmnt -no TARGET -T /home)" | grep -qE "^#$u +[0-9]+ +65536 +65536 "'
  check "the engine reports disk quotas enforced after reboot" bash -c 'oxpanel-ctl host info | grep -q " disk_quota=true "'
  if [ "$(findmnt -no FSTYPE -T /home)" = ext4 ]; then
    check "ext4: quotaon.service switched them on at boot" systemctl -q is-active quotaon.service
    check "ext4: the boot did not run quotacheck (journalled quotas)" bash -c '! systemctl -q is-failed systemd-quotacheck.service'
    check "ext4: a write as bootb beyond 64 MiB fails after reboot" bash -c 'out="$(setpriv --reuid=bootb --regid=bootb --clear-groups -- dd if=/dev/zero of=/home/bootb/over bs=1M count=80 2>&1)"; rc=$?; rm -f /home/bootb/over; test $rc -ne 0 && grep -q "Disk quota exceeded" <<<"$out"'
    check "ext4: no AVC denial before auditd started either (kernel log)" bash -c '! journalctl -b -k --no-pager | grep -q "avc:  denied"'
  fi
fi
eventually "the scheduled task's timer came back by itself after reboot" 60 0.5 systemctl -q is-active oxpanel-task-boota-nightly.timer
check "the task runs after reboot, as the tenant" bash -c 'oxpanel-ctl task run boota nightly | grep -q "^started=true" && for i in $(seq 1 100); do oxpanel-ctl task log boota nightly | grep -q "task-42 $(id -u boota)" && exit 0; sleep 0.2; done; exit 1'
eventually "a site's PHP settings apply after reboot" 60 0.5 http_body_is bootphp.test /mem.php 200M
check "the backup schedule survived the reboot" ctl_ok 'frequency=daily host_default=false at=[0-9]{2}:[0-9]{2}UTC ' oxpanel-ctl backup-schedule show bootb
if [ -s dns_serial.pre ]; then
  eventually "OxPanel's DNS server is back after the reboot" 60 1 systemctl -q is-active oxpanel-dns
  eventually "the signed zone answers after reboot" 60 1 bash -c "dig +dnssec +norec @127.0.0.1 boota.test MX | grep -q 'RRSIG.*MX 13 '"
  check "its serial did not go back" test "$(dig +short +norec @127.0.0.1 boota.test SOA | awk '{print $3}')" -ge "$(cat dns_serial.pre)"
  check "the same signing key (same DS) after reboot" test "$(oxpanel-ctl dns zone-show boota.test --tenant boota | sed -n 's/^ds=//p')" = "$(cat dns_ds.pre)"
  check "the site's address record after reboot" test "$(dig +short +norec @127.0.0.1 boota.test A)" = 192.0.2.60
fi
if rpm -q oxpanel-panel >/dev/null 2>&1; then
  eventually "the panel is active after boot" 60 1 systemctl -q is-active oxpanel-panel
  check "the panel's socket came back (panelapi:nginx 0660)" test "$(stat -c '%U:%G %a' /run/oxpanel-panel/panel.sock)" = "panelapi:nginx 660"
  check "the panel runs in its own domain after boot" bash -c "ps -o label= -p \$(systemctl show -p MainPID --value oxpanel-panel) | grep -q ':oxpanel_panel_t:'"
  eventually "the panel answers over HTTPS after boot" 30 1 oxpanel-panel-setup status
  if [ -s panel-admin.json ]; then
    check "the administrator signs in after boot (password + TOTP) and the panel reaches the engine" python3 - <<'EOF'
import json, sys, time
sys.path.insert(0, "phases/product")
import drive
cred = json.load(open("panel-admin.json"))
port = open("/etc/oxpanel-panel/setup.conf").read().split("PORT=")[1].split()[0]
b = drive.Browser(f"https://127.0.0.1:{port}", "after-boot")
# A code is accepted once: wait for a fresh 30-second step.
time.sleep(31 - time.time() % 30)
r = b.post("/api/v1/auth/login", {"username": cred["user"], "password": cred["password"], "totp_code": drive.totp(cred["totp_secret"])}, csrf=False)
assert r.status == 200 and not r.body.get("restriction"), r
r = b.get("/api/v1/host")
assert r.status == 200 and r.body.get("engine_version"), r
if (r.body.get("mail") or {}).get("enabled"):
    # Email through the panel after the reboot: every mail service is back.
    for _ in range(60):
        m = b.get("/api/v1/host/mail")
        kinds = [w.get("kind") if isinstance(w, dict) else w for w in (m.body or {}).get("warnings", [])]
        if m.status == 200 and m.body.get("available") is True and "service_not_running" not in kinds:
            break
        time.sleep(1)
    assert m.status == 200 and m.body.get("available") is True and "service_not_running" not in kinds, m
EOF
  fi
fi
# Tier 1 (engine 0.4.0): the database browser (phase 23 left it on).
if grep -q '^OXPANEL_DB_BROWSER=true' /etc/oxpanel/daemon.env; then
  eventually "the database browser's PHP-FPM is back after the reboot" 60 1 systemctl -q is-active oxpanel-db-browser
  # Available again when it had its certificate before; otherwise (a run that
  # never gave it one, e.g. INSTALL=product with an older panel) still waiting.
  if [ -s /etc/pki/oxpanel-host/db-browser.crt ]; then
    check "and it is available (its certificate and server came back)" bash -c 'oxpanel-ctl db-browser status | grep -q "^db_browser=true available=true "'
  else
    check "and it still waits for its certificate (it never had one)" bash -c 'oxpanel-ctl db-browser status | grep -q "^db_browser_reason=waiting for its certificate"'
  fi
fi
check "no drift after reboot" bash -c "oxpanel-ctl host reconcile | grep -q '^drifts=0$'"
check "boota slice loaded with its MemoryMax" test "$(systemctl show -p MemoryMax --value oxpanel-tenant-boota.slice)" = 268435456
check "boota slice CPUWeight" test "$(systemctl show -p CPUWeight --value oxpanel-tenant-boota.slice)" = 40
check "bootb slice loaded" test "$(systemctl show -p MemoryMax --value oxpanel-tenant-bootb.slice)" = 134217728
check "ACLs intact" bash -c "diff <(getfacl -p /home/boota /home/boota/public_html 2>/dev/null) acl.pre"
check "records intact" test -f /var/lib/oxpanel/tenants/boota.json -a -f /var/lib/oxpanel/vhosts/bootb.test.json
check "no sandbox directive ignored on this boot" bash -c "! journalctl -b -u oxpanel-daemon --no-pager | grep -qi ignoring"
check "no daemon errors on this boot" bash -c '! journalctl -b -u oxpanel-daemon -p err --no-pager | grep -q oxpanel-daemon'
n=$(avc_count); if [ "$n" = 0 ]; then ok "zero AVC denials on this boot"; else avc_dump; fail "$n AVC denial(s) on this boot"; fi
if [ -s mail.pre ]; then
  for u in postfix dovecot rspamd oxpanel-mail-policy oxpanel-webmail; do eventually "$u is active after the reboot" 60 1 systemctl -q is-active "$u"; done
  eventually "the message is still in the mailbox" 60 1 python3 /root/acc/mail-client.py imap-find info@boota.test Reboot-Mail-Pass-31 before-reboot
  check "delivery works after the reboot" python3 /root/acc/mail-client.py deliver 25 a@remote.example info@boota.test --subject after-reboot
  eventually "and the new message arrives" 40 0.5 python3 /root/acc/mail-client.py imap-find info@boota.test Reboot-Mail-Pass-31 after-reboot
  check "submission works after the reboot" python3 /root/acc/mail-client.py submit 587 info@boota.test Reboot-Mail-Pass-31 info@boota.test info@boota.test --subject sent-after-reboot
  check "the policy service counted it" bash -c "oxpanel-ctl mail usage boota | grep -qv 'sent_this_hour=0'"
  check "the mailbox goes" ctl_ok '^deleted=true' oxpanel-ctl mail mailbox-delete info@boota.test --tenant boota
fi
check "unknown host still closed" test "$(curl -s -H 'Host: nobody.test' http://127.0.0.1/; echo "rc=$?")" = "rc=52"
for d in boota.test bootb.test bootphp.test bootnode.test; do check "remove $d" bash -c "oxpanel-ctl vhost remove $d | grep -q '^removed=true'"; done
if [ -s dns_serial.pre ]; then
  check "delete the signed zone (it holds the tenant's MX)" ctl_ok '^deleted=true' oxpanel-ctl dns zone-delete boota.test --tenant boota
  check "no zone left" test -z "$(oxpanel-ctl dns zone-list)"
  cp -p dns-daemon.env.bak /etc/oxpanel/daemon.env
  systemctl disable --now oxpanel-dns >/dev/null 2>&1
  systemctl restart oxpanel-daemon
  eventually "daemon back with DNS hosting off" 60 0.5 bash -c "oxpanel-ctl host info | grep -q '^dns=false '"
fi
for t in boota bootb; do check "delete $t" bash -c "oxpanel-ctl tenant delete $t --remove-home | grep -q '^deleted=true'"; done
phase_end
