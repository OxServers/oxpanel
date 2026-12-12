#!/usr/bin/env bash
# Runs as root inside the systemd container. Every `check` is an assertion.
set -euo pipefail

fail() { echo "FAIL: $*" >&2; exit 1; }
check() { local msg="$1"; shift; if "$@"; then echo "ok   - $msg"; else fail "$msg"; fi; }
check_not() { local msg="$1"; shift; if ! "$@" >/dev/null 2>&1; then echo "ok   - $msg"; else fail "$msg (unexpectedly succeeded)"; fi; }
as_user() { local u="$1"; shift; setpriv --reuid="$u" --regid="$u" --clear-groups --no-new-privs -- "$@"; }
# `systemctl reload nginx` returns when SIGHUP is sent; old workers may accept a
# connection for a few more milliseconds. Poll briefly for the expected body.
body_eventually() { local host="$1" path="$2" want="$3" i; for i in $(seq 1 50); do [ "$(curl -s -H "Host: $host" "http://127.0.0.1$path")" = "$want" ] && return 0; sleep 0.1; done; return 1; }
code_of() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $1" "http://127.0.0.1$2"; }

if [ "${SKIP_INSTALL:-0}" != 1 ]; then
  echo "== install (as the RPM would)"
  install -m0755 /work/target/release/oxpanel-daemon /usr/sbin/oxpanel-daemon
  install -m0755 /work/target/release/oxpanel-ctl /usr/bin/oxpanel-ctl
  install -Dm0755 /work/target/release/oxpanel-acme /usr/libexec/oxpanel/oxpanel-acme
  ln -sfn ../../sbin/oxpanel-daemon /usr/libexec/oxpanel/sendmail
  install -Dm0644 /work/packaging/systemd/oxpanel-daemon.service /etc/systemd/system/oxpanel-daemon.service
  install -Dm0644 /work/packaging/systemd/oxpanel-dns.service /etc/systemd/system/oxpanel-dns.service
  install -Dm0644 /work/packaging/systemd/oxpanel-mail-policy.service /etc/systemd/system/oxpanel-mail-policy.service
  install -Dm0644 /work/packaging/systemd/oxpanel-webmail.service /etc/systemd/system/oxpanel-webmail.service
  install -Dm0644 /work/packaging/systemd/oxpanel-mail-resolver.service /etc/systemd/system/oxpanel-mail-resolver.service
  install -Dm0644 /work/packaging/systemd/oxpanel-db-browser.service /etc/systemd/system/oxpanel-db-browser.service
  if [ -d /etc/php.d ]; then install -Dm0644 /work/packaging/php.d/90-oxpanel-mail.ini /etc/php.d/90-oxpanel-mail.ini; fi
  install -Dm0644 /work/packaging/sysusers.d/oxpanel.conf /usr/lib/sysusers.d/oxpanel.conf
  install -Dm0644 /work/packaging/tmpfiles.d/oxpanel.conf /usr/lib/tmpfiles.d/oxpanel.conf
  install -Dm0640 /work/packaging/daemon.env /etc/oxpanel/daemon.env
  install -Dm0644 /work/packaging/logrotate.d/oxpanel /etc/logrotate.d/oxpanel
  systemd-sysusers
  systemd-tmpfiles --create oxpanel.conf
  systemctl daemon-reload
  systemctl start nginx
  check "nginx is active" systemctl -q is-active nginx
else
  echo "== install skipped (SKIP_INSTALL=1): using the already installed oxpanel-daemon"
  check "nginx is active" systemctl -q is-active nginx
fi

confd_before="$(ls /etc/nginx/conf.d | grep -vc "^00-oxpanel.conf$" || true)"
echo "== start daemon through its hardened unit"
if ! systemctl start oxpanel-daemon; then
  systemctl status oxpanel-daemon --no-pager || true
  journalctl -u oxpanel-daemon --no-pager | tail -40
  fail "oxpanel-daemon failed to start"
fi
check "daemon is active (Type=notify handshake completed)" systemctl -q is-active oxpanel-daemon
check "socket exists" test -S /run/oxpanel/oxpanel.sock
check "socket is root:oxpanel 0660" test "$(stat -c '%U:%G %a' /run/oxpanel/oxpanel.sock)" = "root:oxpanel 660"
check "include stanza written" grep -q 'include /etc/nginx/oxpanel.d/\*.conf;' /etc/nginx/conf.d/00-oxpanel.conf
check "state dir is root-only" test "$(stat -c '%a' /var/lib/oxpanel/tenants)" = "700"

echo "== tenant lifecycle"
out="$(oxpanel-ctl tenant create alice --memory 256M --cpu-weight 50 --tasks-max 128)"
echo "$out"
check "created=true" grep -q '^created=true' <<<"$out"
check "account exists" id alice
check "uid in range" test "$(id -u alice)" -ge 20000
check "primary group is dedicated" test "$(id -gn alice)" = "alice"
check "login disabled" test "$(getent passwd alice | cut -d: -f7)" = "/sbin/nologin"
check "password locked" grep -qE '^alice:[!*]' /etc/shadow
check "home is 0700" test "$(stat -c '%a' /home/alice)" = "700"
check "home owned by alice:alice" test "$(stat -c '%U:%G' /home/alice)" = "alice:alice"
check "slice unit written" test -f /etc/systemd/system/oxpanel-tenant-alice.slice
check "MemoryMax rendered" grep -q '^MemoryMax=268435456$' /etc/systemd/system/oxpanel-tenant-alice.slice
check "CPUWeight rendered" grep -q '^CPUWeight=50$' /etc/systemd/system/oxpanel-tenant-alice.slice
check "TasksMax rendered" grep -q '^TasksMax=128$' /etc/systemd/system/oxpanel-tenant-alice.slice
check "user-slice drop-in written" test -f "/etc/systemd/system/user-$(id -u alice).slice.d/50-oxpanel.conf"
check "slice unit loads in systemd" systemctl cat oxpanel-tenant-alice.slice
check "slice limits visible to systemd" test "$(systemctl show -p MemoryMax --value oxpanel-tenant-alice.slice)" = "268435456"
check "record is root-only" test "$(stat -c '%a' /var/lib/oxpanel/tenants/alice.json)" = "600"

out="$(oxpanel-ctl tenant create alice --memory 256M --cpu-weight 50 --tasks-max 128)"
check "replay is idempotent (created=false)" grep -q '^created=false' <<<"$out"
check_not "spec drift is refused" oxpanel-ctl tenant create alice --memory 512M
check_not "reserved name refused" oxpanel-ctl tenant create root
check_not "foreign account is never adopted" oxpanel-ctl tenant create nginx
check "nginx account untouched" id nginx

echo "== virtual host"
out="$(oxpanel-ctl vhost set example.test --tenant alice --alias www.example.test)"
echo "$out"
check "changed=true" grep -q '^changed=true' <<<"$out"
check "docroot created" test -d /home/alice/public_html
check "docroot owned by alice" test "$(stat -c '%U' /home/alice/public_html)" = "alice"
# With an ACL present, stat shows the ACL *mask* in the group bits (0710); the
# real group and other entries must still be closed.
check "home mode is 0710 (ACL mask), not a chmod" test "$(stat -c '%a' /home/alice)" = "710"
check "home group entry closed" grep -q '^group::---' <(getfacl -p /home/alice 2>/dev/null)
check "home other entry closed" grep -q '^other::---' <(getfacl -p /home/alice 2>/dev/null)
check "nginx has traverse on home" grep -q '^user:nginx:--x' <(getfacl -p /home/alice 2>/dev/null)
check "another tenant cannot traverse alice's home" bash -c '! setpriv --reuid=nginx --regid=nginx --clear-groups -- ls /home/alice >/dev/null 2>&1'
check "docroot owned by alice" test "$(stat -c '%U' /home/alice/public_html)" = "alice"
check "nginx has read on docroot" grep -q '^user:nginx:r-x' <(getfacl -p /home/alice/public_html 2>/dev/null)
check "default ACL for new files" grep -q '^default:user:nginx:r-x' <(getfacl -p /home/alice/public_html 2>/dev/null)
check "config in managed dir" test -f /etc/nginx/oxpanel.d/example.test.conf
check "nginx -t passes" nginx -t
check "other conf.d untouched (only the include stanza was added)" test "$(ls /etc/nginx/conf.d | wc -l)" = "$((confd_before + 1))"

as_user alice sh -c 'echo hello-from-alice > /home/alice/public_html/index.html; echo SECRET=1 > /home/alice/public_html/.env; ln -s /etc/shadow /home/alice/public_html/shadow; ln -s /etc /home/alice/public_html/etc'
check "nginx serves tenant content" body_eventually example.test / hello-from-alice
check "alias served too" body_eventually www.example.test / hello-from-alice
check "dot-files are 404" test "$(code_of example.test /.env)" = "404"
code="$(code_of example.test /shadow)"
check "symlink to /etc/shadow is not served ($code)" test "$code" != "200"
code="$(code_of example.test /etc/passwd)"
check "symlink to /etc is not traversed ($code)" test "$code" != "200"
check "directory listing is off" test "$(code_of example.test /etc/)" != "200"
check "unknown host does not reach tenant (connection closed)" test "$(curl -s -H 'Host: other.test' http://127.0.0.1/ ; echo "rc=$?")" = "rc=52"
check "bare-IP request does not reach tenant" test "$(curl -s http://127.0.0.1/ ; echo "rc=$?")" = "rc=52"
check "catch-all is the default server" grep -q 'default_server' /etc/nginx/conf.d/00-oxpanel.conf

out="$(oxpanel-ctl vhost set example.test --tenant alice --alias www.example.test)"
check "vhost replay is idempotent (changed=false)" grep -q '^changed=false' <<<"$out"

echo "== second tenant, ownership, peer auth"
oxpanel-ctl tenant create bob >/dev/null
oxpanel-ctl tenant create foo-bar --owner reseller1 --memory 128M >/dev/null
check "dashed tenant slice name is escaped" test -f '/etc/systemd/system/oxpanel-tenant-foo\x2dbar.slice'
check "escaped slice loads in systemd" systemctl cat 'oxpanel-tenant-foo\x2dbar.slice'
check "escaped slice is not nested under another tenant" test "$(systemctl show -p Slice --value 'oxpanel-tenant-foo\x2dbar.slice')" = "oxpanel-tenant.slice"
check "owner label stored" grep -q 'owner=reseller1' <(oxpanel-ctl tenant get foo-bar)
check "owner filter lists only that owner's tenants" bash -c 'oxpanel-ctl tenant list --owner reseller1 | grep -q tenant=foo-bar && ! oxpanel-ctl tenant list --owner reseller1 | grep -q tenant=alice'
check_not "owner drift is refused" oxpanel-ctl tenant create foo-bar --owner reseller2 --memory 128M
check_not "bob cannot take alice's alias" oxpanel-ctl vhost set www.example.test --tenant bob
check_not "bob cannot take alice's domain" oxpanel-ctl vhost set example.test --tenant bob
check_not "unauthorised peer (bob, a tenant) is refused" as_user bob oxpanel-ctl tenant list
# The panel-api service account: a system user whose *account* is in the oxpanel group.
# (On a host with the panel installed, INSTALL=product, its package made it already.)
getent passwd panelapi >/dev/null || useradd -r -G oxpanel -s /sbin/nologin panelapi
check "authorised peer via oxpanel group membership works" bash -c 'setpriv --reuid=panelapi --regid=panelapi --init-groups --no-new-privs -- oxpanel-ctl tenant list | grep -q tenant=alice'
check "process groups alone do not grant access (account DB is authoritative)" bash -c '! setpriv --reuid=bob --regid=bob --groups="$(getent group oxpanel | cut -d: -f3)" --no-new-privs -- oxpanel-ctl tenant list >/dev/null 2>&1'
check "nginx -t output has no warnings" bash -c '! nginx -t 2>&1 | grep -q warn'
check_not "tenant with vhosts cannot be deleted" oxpanel-ctl tenant delete alice
check "daemon still healthy after refusals" systemctl -q is-active oxpanel-daemon

echo "== management: limits, owner, suspension, usage, host info, reconcile"
code_eventually() { local host="$1" path="$2" want="$3" i; for i in $(seq 1 50); do [ "$(code_of "$host" "$path")" = "$want" ] && return 0; sleep 0.1; done; return 1; }
check "a consistent host has no drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
out="$(oxpanel-ctl tenant set-limits alice --memory 512M --tasks-max 64)"
check "set-limits changed=true" grep -q '^changed=true' <<<"$out"
check "new MemoryMax is live in systemd" test "$(systemctl show -p MemoryMax --value oxpanel-tenant-alice.slice)" = "536870912"
check "new TasksMax is live in systemd" test "$(systemctl show -p TasksMax --value oxpanel-tenant-alice.slice)" = "64"
check "a limit that was dropped is gone from the unit" bash -c '! grep -q CPUWeight /etc/systemd/system/oxpanel-tenant-alice.slice'
check "login-slice drop-in follows" grep -q '^TasksMax=64$' "/etc/systemd/system/user-$(id -u alice).slice.d/50-oxpanel.conf"
check "set-limits replay changed=false" grep -q '^changed=false' <(oxpanel-ctl tenant set-limits alice --memory 512M --tasks-max 64)
check_not "invalid limit is refused" oxpanel-ctl tenant set-limits alice --memory 1
check_not "limits of an unknown tenant are refused" oxpanel-ctl tenant set-limits ghost --memory 512M
check "owner label replaced" grep -q ' owner=reseller2 ' <(oxpanel-ctl tenant set-owner alice reseller2)
check "owner label cleared" grep -q ' owner=- ' <(oxpanel-ctl tenant set-owner alice '')
check_not "invalid owner label refused" oxpanel-ctl tenant set-owner alice 'Bad Owner'

out="$(oxpanel-ctl tenant suspend alice)"
check "suspend changed=true suspended=true" bash -c 'grep -q "^changed=true" <<<"$1" && grep -q " suspended=true " <<<"$1"' _ "$out"
check "suspended site answers 503" code_eventually example.test / 503
check "suspended alias answers 503" code_eventually www.example.test / 503
check "suspended site sends Retry-After" grep -qi '^retry-after: 3600' <(curl -s -D- -o /dev/null -H 'Host: example.test' http://127.0.0.1/)
check "suspended config has no document root" bash -c '! grep -q "root " /etc/nginx/oxpanel.d/example.test.conf'
check "tenant files untouched by suspension" test -f /home/alice/public_html/index.html
check "suspend replay changed=false" grep -q '^changed=false' <(oxpanel-ctl tenant suspend alice)
check "suspension is not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "resume changed=true" grep -q '^changed=true' <(oxpanel-ctl tenant resume alice)
check "resumed site serves content again" body_eventually example.test / hello-from-alice

out="$(oxpanel-ctl tenant usage alice)"
echo "$out"
check "usage reports the tenant" grep -q '^tenant=alice ' <<<"$out"
check "disk usage is measured (> 0 bytes)" test "$(sed -n 's/.* disk_usage=\([0-9]*\).*/\1/p' <<<"$out")" -gt 0
out="$(oxpanel-ctl host info)"
echo "$out"
check "host info reports the version" grep -qE '^version=[0-9]+\.[0-9]+\.[0-9]+ ' <<<"$out"
check "host info counts tenants and vhosts" grep -q ' tenants=3 vhosts=1 ' <<<"$out"
check "host info reports memory (> 0)" test "$(sed -n 's/.* memory_total=\([0-9]*\).*/\1/p' <<<"$out")" -gt 0
check "host info reports home disk (> 0)" test "$(sed -n 's/.* home_disk_total=\([0-9]*\).*/\1/p' <<<"$out")" -gt 0

# Drift: edit a unit by hand, remove a site's config, drop a stray file in our directory.
cp -p /etc/systemd/system/oxpanel-tenant-bob.slice /root/bob.slice.bak
echo 'CPUWeight=9999' >> /etc/systemd/system/oxpanel-tenant-bob.slice
mv /etc/nginx/oxpanel.d/example.test.conf /root/example.test.conf.bak
echo '# stray' > /etc/nginx/oxpanel.d/stray.conf
out="$(oxpanel-ctl host reconcile || true)"
echo "$out"
check "reconcile exits 3 on drift" bash -c 'oxpanel-ctl host reconcile >/dev/null; test $? -eq 3'
check "reconcile finds 3 differences" grep -q '^drifts=3$' <<<"$out"
check "reconcile reports the edited unit" grep -q '^kind=DRIFT_KIND_TENANT_UNIT_DRIFT subject=bob ' <<<"$out"
check "reconcile reports the missing config" grep -q '^kind=DRIFT_KIND_VHOST_CONFIG_DRIFT subject=example.test ' <<<"$out"
check "reconcile reports the orphan" grep -q '^kind=DRIFT_KIND_ORPHAN_NGINX_CONFIG subject=/etc/nginx/oxpanel.d/stray.conf ' <<<"$out"
check "reconcile repaired nothing (read-only)" bash -c 'test -e /etc/nginx/oxpanel.d/stray.conf && test ! -e /etc/nginx/oxpanel.d/example.test.conf && grep -q 9999 /etc/systemd/system/oxpanel-tenant-bob.slice'
rm -f /etc/nginx/oxpanel.d/stray.conf
cp -p /root/bob.slice.bak /etc/systemd/system/oxpanel-tenant-bob.slice
check "repeating the request heals the site" grep -q '^changed=true' <(oxpanel-ctl vhost set example.test --tenant alice --alias www.example.test)
check "host is consistent again" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "healed site serves content" body_eventually example.test / hello-from-alice

echo "== per-peer scopes"
as_panelapi() { setpriv --reuid=panelapi --regid=panelapi --init-groups --no-new-privs -- "$@"; }
cp -p /etc/oxpanel/daemon.env /root/daemon.env.bak
echo "OXPANEL_PEER_SCOPES=$(id -u panelapi):read+vhost" >> /etc/oxpanel/daemon.env
systemctl restart oxpanel-daemon
check "daemon restarts with scopes configured" systemctl -q is-active oxpanel-daemon
check "scoped peer may read" bash -c 'setpriv --reuid=panelapi --regid=panelapi --init-groups --no-new-privs -- oxpanel-ctl tenant list | grep -q tenant=alice'
check "scoped peer may manage virtual hosts" grep -q '^changed=true' <(as_panelapi oxpanel-ctl vhost set scoped.test --tenant bob)
check "scoped peer may remove virtual hosts" grep -q '^removed=true' <(as_panelapi oxpanel-ctl vhost remove scoped.test)
check_not "scoped peer cannot create tenants" as_panelapi oxpanel-ctl tenant create mallory
check_not "scoped peer cannot change limits" as_panelapi oxpanel-ctl tenant set-limits alice --memory 1G
check_not "scoped peer cannot suspend" as_panelapi oxpanel-ctl tenant suspend alice
check_not "scoped peer cannot delete tenants" as_panelapi oxpanel-ctl tenant delete bob --remove-home
check "refusal names the missing scope" grep -q "PermissionDenied.*scope 'delete' required" <(as_panelapi oxpanel-ctl tenant delete bob 2>&1 || true)
check_not "no account was created by the refused call" id mallory
check "bob survived the refused delete" id bob
check "root stays unrestricted" grep -q '^changed=false' <(oxpanel-ctl tenant set-limits alice --memory 512M --tasks-max 64)
echo "OXPANEL_PEER_SCOPES=$(id -u panelapi):everything" >> /etc/oxpanel/daemon.env
check "an unknown scope name is rejected by --check-config" bash -c 'set -a; . /etc/oxpanel/daemon.env; /usr/sbin/oxpanel-daemon --check-config 2>&1 | grep -q "is not a scope"'
cp -p /root/daemon.env.bak /etc/oxpanel/daemon.env
systemctl restart oxpanel-daemon
check "daemon restarts without scopes" systemctl -q is-active oxpanel-daemon
check "unscoped panel peer has full access again" grep -q '^changed=false' <(as_panelapi oxpanel-ctl tenant set-limits alice --memory 512M --tasks-max 64)

echo "== per-site logs"
curl -s -o /dev/null -H 'Host: example.test' 'http://127.0.0.1/?marker=log-check-1'
check "site has its own access log" test -f /var/log/nginx/oxpanel/example.test.access.log
check "access log is readable through the API" bash -c 'for i in $(seq 1 30); do oxpanel-ctl vhost log example.test | grep -q "marker=log-check-1" && exit 0; sleep 0.1; done; exit 1'
# The refused symlink from the virtual-host section is an error-log event.
curl -s -o /dev/null -H 'Host: example.test' 'http://127.0.0.1/shadow?marker=error-check-1'
check "error log is separate and readable" bash -c 'for i in $(seq 1 30); do oxpanel-ctl vhost log example.test --error | grep -q "marker=error-check-1" && exit 0; sleep 0.1; done; exit 1'
check "log directory is closed to tenants" bash -c '! setpriv --reuid=bob --regid=bob --clear-groups -- ls /var/log/nginx/oxpanel >/dev/null 2>&1'
check_not "log of an unknown site is refused" oxpanel-ctl vhost log nosuch.test
check_not "log name cannot traverse" oxpanel-ctl vhost log ../../../etc/shadow
check "logrotate accepts our configuration" logrotate -d /etc/logrotate.d/oxpanel
as_user alice sh -c 'echo "<?php echo \"secret-source\";" > /home/alice/public_html/config.php'
check "a static site never hands out PHP source" test "$(code_of example.test /config.php)" = "404"

echo "== PHP-FPM per tenant"
check "host info reports PHP" grep -q ' php=true ' <(oxpanel-ctl host info)
out="$(oxpanel-ctl vhost set php.test --tenant bob --php)"
echo "$out"
check "php vhost changed=true php=true" bash -c 'grep -q "^changed=true" <<<"$1" && grep -q " php=true " <<<"$1"' _ "$out"
PHPU=oxpanel-php-bob.service
check "pool unit is active" systemctl -q is-active "$PHPU"
check "pool unit is enabled (survives reboot)" systemctl -q is-enabled "$PHPU"
php_pid="$(systemctl show -p MainPID --value "$PHPU")"
check "FPM master runs as the tenant, not root" test "$(ps -o user= -p "$php_pid" | tr -d ' ')" = "bob"
check "no PHP process of this pool runs as root" bash -c '! ps -o user= --ppid "$1" -p "$1" | grep -qw root' _ "$php_pid"
check "pool lives in the tenant slice" grep -q 'oxpanel-tenant-bob.slice' <(systemctl show -p ControlGroup --value "$PHPU")
check "socket exists" test -S /run/oxpanel-php/bob/php.sock
check "socket ACL names the web server" grep -q '^user:nginx:rw-' <(getfacl -p /run/oxpanel-php/bob/php.sock 2>/dev/null)
check "another tenant cannot connect to the socket" bash -c 'setpriv --reuid=alice --regid=alice --clear-groups -- curl -s -o /dev/null --unix-socket /run/oxpanel-php/bob/php.sock http://x/; test $? -eq 7'
as_user bob sh -c 'cat > /home/bob/public_html/index.php' <<'PHP'
<?php
$f = tempnam(sys_get_temp_dir(), 'ox');
echo 'euid=' . fileowner($f) . ' tmp=' . dirname($f);
unlink($f);
echo ' passwd=' . (@file_get_contents('/etc/passwd') === false ? 'blocked' : 'READABLE');
echo ' other=' . (@scandir('/home/alice') === false ? 'blocked' : 'READABLE');
echo ' write=' . (@file_put_contents(__DIR__ . '/written.txt', 'x') === 1 ? 'ok' : 'failed');
PHP
check "PHP runs as the tenant, confined by open_basedir, and can write its own site" body_eventually php.test / "euid=$(id -u bob) tmp=/tmp passwd=blocked other=blocked write=ok"
check "file written by PHP is owned by the tenant" test "$(stat -c '%U' /home/bob/public_html/written.txt)" = "bob"
check "file written by PHP is served by nginx (default ACL applies)" body_eventually php.test /written.txt x
check "PHP temp files are private to the unit (not in the host /tmp)" bash -c '! ls /tmp/ox* >/dev/null 2>&1'
check "missing script is 404, not passed to FPM" test "$(code_of php.test /nope.php)" = "404"
as_user bob sh -c 'mkdir -p /home/bob/public_html/.hidden && echo "<?php echo 1;" > /home/bob/public_html/.hidden/x.php && echo "<?php echo 1;" > /home/bob/public_html/img.php.jpg'
check "script under a dot-directory is not executed" test "$(code_of php.test /.hidden/x.php)" = "404"
check "path-info trick (file.jpg/x.php) is not executed" test "$(code_of php.test /img.php.jpg/x.php)" = "404"
check "X-Powered-By is hidden" bash -c '! curl -s -D- -o /dev/null -H "Host: php.test" http://127.0.0.1/ | grep -qi x-powered-by'
check "unknown paths fall back to the front controller" grep -q '^euid=' <(curl -s -H 'Host: php.test' http://127.0.0.1/some/pretty/url)
check "vhost replay with php is idempotent" grep -q '^changed=false' <(oxpanel-ctl vhost set php.test --tenant bob --php)
check "php pool is not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

check "suspend stops the tenant's PHP" bash -c 'oxpanel-ctl tenant suspend bob >/dev/null && ! systemctl -q is-active "$1" && ! systemctl -q is-enabled "$1" 2>/dev/null' _ "$PHPU"
check "suspended PHP site answers 503" code_eventually php.test / 503
check "resume starts PHP again" bash -c 'oxpanel-ctl tenant resume bob >/dev/null && systemctl -q is-active "$1" && systemctl -q is-enabled "$1"' _ "$PHPU"
check "resumed PHP site works" bash -c 'for i in $(seq 1 50); do curl -s -H "Host: php.test" http://127.0.0.1/ | grep -q "^euid=" && exit 0; sleep 0.1; done; exit 1'

check "memory limit applies to PHP (same slice)" bash -c 'oxpanel-ctl tenant set-limits bob --memory 128M >/dev/null && test "$(systemctl show -p MemoryMax --value oxpanel-tenant-bob.slice)" = 134217728'
check "usage now sees the PHP processes" bash -c 'test "$(oxpanel-ctl tenant usage bob | sed -n "s/.* tasks_current=\([0-9]*\).*/\1/p")" -ge 1'

check "switching PHP off removes the pool" bash -c 'oxpanel-ctl vhost set php.test --tenant bob | grep -q " php=false " && ! systemctl -q is-active "$1" && test ! -e /etc/systemd/system/"$1" && test ! -e /etc/oxpanel-php/bob.conf' _ "$PHPU"
check "with PHP off the script source is not served" bash -c 'for i in $(seq 1 50); do [ "$(curl -s -o /dev/null -w "%{http_code}" -H "Host: php.test" http://127.0.0.1/index.php)" = 404 ] && exit 0; sleep 0.1; done; exit 1'
check "PHP back on, then removing the site removes the pool" bash -c 'oxpanel-ctl vhost set php.test --tenant bob --php >/dev/null && systemctl -q is-active "$1" && oxpanel-ctl vhost remove php.test | grep -q "^removed=true" && ! systemctl -q is-active "$1" && test ! -e /etc/systemd/system/"$1"' _ "$PHPU"
check "site logs removed with the site" test ! -e /var/log/nginx/oxpanel/php.test.access.log
check "no drift after PHP teardown" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

echo "== Node.js and Python applications"
check "host info reports Node.js and Python" grep -qE ' node=true node_version=[0-9.]+ python=true ' <(oxpanel-ctl host info)
check "Node.js is version 22 or newer" test "$(node --version | sed 's/^v//; s/\..*//')" -ge 22
out="$(oxpanel-ctl vhost set node.test --tenant bob --app node)"
echo "$out"
check "node app vhost changed=true with defaults" bash -c 'grep -q "^changed=true" <<<"$1" && grep -q " app=node:apps/node.test:app.js " <<<"$1"' _ "$out"
NODEU=oxpanel-app-node.test.service
# systemd writes the unit's description into the journal its owner reads in the panel.
check "the application unit is described in the panel's words (account, not tenant)" bash -c "grep -qx 'Description=OxPanel node application for node.test (account bob)' /etc/systemd/system/$NODEU"
check "application directory created for the tenant" test "$(stat -c '%U:%G' /home/bob/apps/node.test)" = "bob:bob"
check "application directory is not opened to the web server" bash -c '! getfacl -p /home/bob/apps/node.test 2>/dev/null | grep -q "^user:nginx"'
check "before any code exists the site answers 502" code_eventually node.test / 502
as_user bob sh -c 'cat > /home/bob/apps/node.test/app.js' <<'JS'
const http = require('http');
const fs = require('fs');
console.log('node-app-started-marker');
http.createServer((req, res) => {
  let other = 'blocked';
  try { fs.readdirSync('/home/alice'); other = 'READABLE'; } catch (e) {}
  let etc = 'blocked';
  try { fs.writeFileSync('/etc/oxpanel-app-probe', 'x'); etc = 'WRITABLE'; } catch (e) {}
  res.setHeader('X-Powered-By', 'leak');
  res.end(`node uid=${process.getuid()} url=${req.url} host=${req.headers.host} xff=${req.headers['x-forwarded-for'] ? 'set' : 'unset'} other=${other} etc=${etc}`);
}).listen(process.env.PORT);
JS
check "restart-app picks up the new code" grep -q '^restarted=true' <(oxpanel-ctl vhost restart-app node.test)
check "Node app answers as the tenant, behind the proxy, confined" body_eventually node.test /hello "node uid=$(id -u bob) url=/hello host=node.test xff=set other=blocked etc=blocked"
check "app unit is active and enabled" bash -c 'systemctl -q is-active "$1" && systemctl -q is-enabled "$1"' _ "$NODEU"
check "app process runs as the tenant, not root" test "$(ps -o user= -p "$(systemctl show -p MainPID --value "$NODEU")" | tr -d ' ')" = "bob"
if selinuxenabled 2>/dev/null; then
  check "SELinux: the app runs in its own domain" grep -q ':oxpanel_app_t:' <(ps -o label= -p "$(systemctl show -p MainPID --value "$NODEU")")
  check "SELinux: the app socket carries the web-server runtime type" grep -q ':httpd_var_run_t:' <(ls -Z /run/oxpanel-app/node.test/app.sock)
fi
check "app lives in the tenant slice" grep -q 'oxpanel-tenant-bob.slice' <(systemctl show -p ControlGroup --value "$NODEU")
check "app socket exists" test -S /run/oxpanel-app/node.test/app.sock
check "another tenant cannot enter the socket directory" bash -c '! setpriv --reuid=alice --regid=alice --clear-groups -- ls /run/oxpanel-app/node.test >/dev/null 2>&1'
check "another tenant cannot connect to the app socket" bash -c 'setpriv --reuid=alice --regid=alice --clear-groups -- curl -s -o /dev/null --unix-socket /run/oxpanel-app/node.test/app.sock http://x/; test $? -eq 7'
check "the app listens on no TCP port" bash -c '! ss -ltnp 2>/dev/null | grep -q "pid=$(systemctl show -p MainPID --value "$1"),"' _ "$NODEU"
as_user bob sh -c 'echo static-file > /home/bob/public_html/static.txt'
check "files in the document root are served by nginx, not the app" body_eventually node.test /static.txt static-file
check "application source is never served as a file" bash -c '! curl -s -H "Host: node.test" http://127.0.0.1/app.js | grep -q createServer'
check "the app's X-Powered-By is hidden" bash -c '! curl -s -D- -o /dev/null -H "Host: node.test" http://127.0.0.1/ | grep -qi x-powered-by'
check "application output is readable through the API" bash -c 'for i in $(seq 1 30); do oxpanel-ctl vhost log node.test --app | grep -q node-app-started-marker && exit 0; sleep 0.2; done; exit 1'
check_not "app log of a static site is refused" oxpanel-ctl vhost log example.test --app
check_not "restart-app of a static site is refused" oxpanel-ctl vhost restart-app example.test
as_user bob sh -c 'echo "{\"name\":\"probe\",\"version\":\"1.0.0\",\"private\":true}" > /home/bob/apps/node.test/package.json'
out="$(oxpanel-ctl vhost install-deps node.test || true)"
echo "$out" | tail -3
check "npm install runs as the tenant and succeeds" grep -q '^succeeded=true' <<<"$out"
check "files written by npm belong to the tenant" test "$(stat -c '%U' /home/bob/apps/node.test/package-lock.json)" = "bob"
check "the app is back after the installation" body_eventually node.test /again "node uid=$(id -u bob) url=/again host=node.test xff=set other=blocked etc=blocked"
as_user bob sh -c 'echo "{ this is not json" > /home/bob/apps/node.test/package.json'
check "a failing installation is reported with exit status 4" bash -c 'oxpanel-ctl vhost install-deps node.test > /root/deps.out 2>&1; rc=$?; grep -q "^succeeded=false" /root/deps.out && test $rc -eq 4'
# Put a valid package.json back: Node.js reads it at start-up and refuses to run with a broken one.
as_user bob sh -c 'echo "{\"name\":\"probe\",\"version\":\"1.0.0\",\"private\":true}" > /home/bob/apps/node.test/package.json'
check "vhost replay with an app is idempotent" grep -q '^changed=false' <(oxpanel-ctl vhost set node.test --tenant bob --app node)
check_not "app and php cannot be combined" oxpanel-ctl vhost set both.test --tenant bob --app node --php
check_not "app root inside the document root is refused" oxpanel-ctl vhost set bad.test --tenant bob --app node --app-root public_html/app
check_not "app entry cannot leave the app directory" oxpanel-ctl vhost set bad.test --tenant bob --app node --app-entry ../../../usr/bin/id

out="$(oxpanel-ctl vhost set py.test --tenant bob --app python --app-root apps/py --app-entry main.py)"
echo "$out"
check "python app vhost changed=true" bash -c 'grep -q "^changed=true" <<<"$1" && grep -q " app=python:apps/py:main.py " <<<"$1"' _ "$out"
PYU=oxpanel-app-py.test.service
check "virtualenv created by the tenant" bash -c 'test -x /home/bob/apps/py/.venv/bin/python && test "$(stat -c %U /home/bob/apps/py/.venv)" = bob'
as_user bob sh -c 'cat > /home/bob/apps/py/main.py' <<'PY'
import os, sys
from http.server import BaseHTTPRequestHandler
from socketserver import UnixStreamServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            os.listdir('/home/alice'); other = 'READABLE'
        except OSError:
            other = 'blocked'
        body = f"python uid={os.getuid()} venv={int(sys.prefix != sys.base_prefix)} url={self.path} other={other}".encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

print('python-app-started-marker')
UnixStreamServer(os.environ['PORT'], Handler).serve_forever()
PY
as_user bob sh -c ': > /home/bob/apps/py/requirements.txt'
out="$(oxpanel-ctl vhost install-deps py.test || true)"
check "pip install into the virtualenv succeeds (and restarts the app)" grep -q '^succeeded=true' <<<"$out"
check "Python app answers as the tenant from its own virtualenv" body_eventually py.test /x "python uid=$(id -u bob) venv=1 url=/x other=blocked"
check "python app process runs as the tenant" test "$(ps -o user= -p "$(systemctl show -p MainPID --value "$PYU")" | tr -d ' ')" = "bob"
check "python app output is readable through the API" bash -c 'for i in $(seq 1 30); do oxpanel-ctl vhost log py.test --app | grep -q python-app-started-marker && exit 0; sleep 0.2; done; exit 1'
check "applications are not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "usage counts the applications' processes" bash -c 'test "$(oxpanel-ctl tenant usage bob | sed -n "s/.* tasks_current=\([0-9]*\).*/\1/p")" -ge 2'

check "suspend stops every application of the tenant" bash -c 'oxpanel-ctl tenant suspend bob >/dev/null && ! systemctl -q is-active "$1" && ! systemctl -q is-active "$2" && ! systemctl -q is-enabled "$1" 2>/dev/null' _ "$NODEU" "$PYU"
check "suspended app site answers 503" code_eventually node.test / 503
check_not "restart-app is refused while suspended" oxpanel-ctl vhost restart-app node.test
check "resume starts the applications again" bash -c 'oxpanel-ctl tenant resume bob >/dev/null && systemctl -q is-active "$1" && systemctl -q is-active "$2" && systemctl -q is-enabled "$1"' _ "$NODEU" "$PYU"
check "resumed Node app works" body_eventually node.test /r "node uid=$(id -u bob) url=/r host=node.test xff=set other=blocked etc=blocked"
check "resumed Python app works" body_eventually py.test /r "python uid=$(id -u bob) venv=1 url=/r other=blocked"

check "switching the app off removes its unit and keeps the code" bash -c 'oxpanel-ctl vhost set node.test --tenant bob | grep -q " app=- " && ! systemctl -q is-active "$1" && test ! -e /etc/systemd/system/"$1" && test -f /home/bob/apps/node.test/app.js' _ "$NODEU"
check "the site is static again" body_eventually node.test /static.txt static-file
check "removing the sites removes the remaining unit" bash -c 'oxpanel-ctl vhost remove py.test | grep -q "^removed=true" && oxpanel-ctl vhost remove node.test | grep -q "^removed=true" && ! systemctl -q is-active "$1" && test ! -e /etc/systemd/system/"$1"' _ "$PYU"
check "no runtime directories left behind" bash -c '! ls /run/oxpanel-app/*/app.sock >/dev/null 2>&1'
check "no drift after application teardown" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

echo "== HTTPS: bring your own certificate"
T=/root/tls-it; rm -rf "$T"; mkdir -p "$T"
https_of() { curl -s --resolve "$1:443:127.0.0.1" --cacert "$3" "https://$1$2"; }
https_code() { curl -s -o /dev/null -w '%{http_code}' --resolve "$1:443:127.0.0.1" --cacert "$3" "https://$1$2"; }
https_eventually() { local i; for i in $(seq 1 50); do [ "$(https_of "$1" "$2" "$3")" = "$4" ] && return 0; sleep 0.1; done; return 1; }
https_code_eventually() { local i; for i in $(seq 1 50); do [ "$(https_code "$1" "$2" "$3")" = "$4" ] && return 0; sleep 0.1; done; return 1; }
served_fingerprint() { openssl s_client -connect 127.0.0.1:443 -servername "$1" </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null; }
# A private CA and leaf certificates: leaf <name> <key> <SANs> [openssl x509 date options...]
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$T/ca.key" -out "$T/ca.crt" -subj "/CN=OxPanel IT CA" -days 3 2>/dev/null
leaf() {
  local name="$1" key="$2" sans="$3"; shift 3
  openssl req -new -key "$T/$key" -subj "/CN=$name" -out "$T/$name.csr" 2>/dev/null
  openssl x509 -req -in "$T/$name.csr" -CA "$T/ca.crt" -CAkey "$T/ca.key" -set_serial "0x$(openssl rand -hex 8)" \
    -extfile <(printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\n' "$sans") -out "$T/$name.crt" "$@" 2>/dev/null
}
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$T/site.key" 2>/dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$T/other.key" 2>/dev/null
leaf example.test site.key "DNS:example.test,DNS:www.example.test" -days 2
cat "$T/example.test.crt" "$T/ca.crt" > "$T/example.test.chain"
leaf expired.example.test site.key "DNS:example.test" -not_before 20200101000000Z -not_after 20200201000000Z
leaf wrongname.test site.key "DNS:wrongname.test"
check "host info reports TLS support" grep -q ' tls=true ' <(oxpanel-ctl host info)
check "a key that does not match is refused" grep -q 'InvalidArgument.*does not belong' <(oxpanel-ctl cert install example.test --chain "$T/example.test.chain" --key "$T/other.key" 2>&1 || true)
check "an expired certificate is refused" grep -q 'InvalidArgument.*expired' <(oxpanel-ctl cert install example.test --chain "$T/expired.example.test.crt" --key "$T/site.key" 2>&1 || true)
check "a certificate for another name is refused" grep -q 'InvalidArgument.*not valid for example.test' <(oxpanel-ctl cert install example.test --chain "$T/wrongname.test.crt" --key "$T/site.key" 2>&1 || true)
check "a refused certificate leaves nothing behind" bash -c 'test ! -e /etc/pki/oxpanel/example.test.crt && test ! -e /etc/pki/oxpanel/example.test.key && ! ls /etc/pki/oxpanel/*.new >/dev/null 2>&1 && ! grep -q 443 /etc/nginx/oxpanel.d/example.test.conf'
check "the refused key never reached the journal" bash -c '! journalctl -u oxpanel-daemon --no-pager | grep -q "PRIVATE KEY"'
out="$(oxpanel-ctl cert install example.test --chain "$T/example.test.chain" --key "$T/site.key")"
echo "$out"
check "certificate installed" bash -c 'grep -q "^changed=true" <<<"$1" && grep -q " source=uploaded " <<<"$1" && grep -q " names=example.test,www.example.test uncovered=- " <<<"$1"' _ "$out"
check "certificate directory is root-only" test "$(stat -c '%U %a' /etc/pki/oxpanel)" = "root 700"
check "private key is root 0600" test "$(stat -c '%U %a' /etc/pki/oxpanel/example.test.key)" = "root 600"
check "the key is not in the record" bash -c '! grep -q "PRIVATE" /var/lib/oxpanel/vhosts/example.test.json && ! grep -qF "$(sed -n 2p "$1")" /var/lib/oxpanel/vhosts/example.test.json' _ "$T/site.key"
check "the key never appeared on a command line or in the journal" bash -c '! journalctl --no-pager -b | grep -qF "$(sed -n 2p "$1")"' _ "$T/site.key"
check "a tenant cannot read the key" bash -c '! setpriv --reuid=bob --regid=bob --clear-groups -- cat /etc/pki/oxpanel/example.test.key >/dev/null 2>&1'
check "nginx -t passes with HTTPS" nginx -t
check "HTTPS serves the site with the uploaded certificate" https_eventually example.test / "$T/ca.crt" hello-from-alice
check "HTTPS serves the alias too" https_eventually www.example.test / "$T/ca.crt" hello-from-alice
check "the certificate served is exactly the uploaded one" test "$(served_fingerprint example.test)" = "$(openssl x509 -in "$T/example.test.crt" -noout -fingerprint -sha256)"
check "HTTP/2 is offered" test "$(curl -s -o /dev/null -w '%{http_version}' --http2 --resolve example.test:443:127.0.0.1 --cacert "$T/ca.crt" https://example.test/)" = 2
check "TLS 1.2 is accepted" test "$(curl -s -o /dev/null -w '%{http_code}' --tlsv1.2 --tls-max 1.2 --resolve example.test:443:127.0.0.1 --cacert "$T/ca.crt" https://example.test/)" = 200
check "TLS 1.1 is refused" bash -c '! openssl s_client -connect 127.0.0.1:443 -servername example.test -tls1_1 </dev/null >/dev/null 2>&1'
check "plain HTTP still serves the site (no redirect unless asked)" body_eventually example.test / hello-from-alice
check "dot-files are 404 over HTTPS too" test "$(https_code example.test /.env "$T/ca.crt")" = 404
check "an unknown name on 443 gets no certificate" bash -c '! openssl s_client -connect 127.0.0.1:443 -servername other.test </dev/null 2>/dev/null | grep -q "BEGIN CERTIFICATE"'
check "a request without SNI gets no certificate" bash -c '! openssl s_client -connect 127.0.0.1:443 -noservername </dev/null 2>/dev/null | grep -q "BEGIN CERTIFICATE"'
check "an unknown name on 443 never reaches a tenant" bash -c '! curl -sk --resolve other.test:443:127.0.0.1 https://other.test/ >/dev/null 2>&1'
check "installing the same certificate again changes nothing" grep -q '^changed=false' <(oxpanel-ctl cert install example.test --chain "$T/example.test.chain" --key "$T/site.key")
check "cert show reports it" grep -q '^domain=example.test certificate=present source=uploaded ' <(oxpanel-ctl cert show example.test)
check "HTTPS is not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

out="$(oxpanel-ctl vhost set example.test --tenant alice --alias www.example.test --redirect-https)"
check "redirect switched on (certificate kept)" bash -c 'grep -q "^changed=true" <<<"$1" && test -e /etc/pki/oxpanel/example.test.crt' _ "$out"
check "HTTP redirects to HTTPS" code_eventually example.test /x 301
check "the redirect keeps host and path" grep -qi '^location: https://example.test/x?y=1' <(curl -s -D- -o /dev/null -H 'Host: example.test' 'http://127.0.0.1/x?y=1')
setpriv --reuid=oxpanel-acme --regid=oxpanel-acme --clear-groups -- sh -c 'echo challenge-ok > /var/lib/oxpanel-acme/challenges/it-probe-token'
check "ACME challenges are still answered over HTTP while redirecting" body_eventually example.test /.well-known/acme-challenge/it-probe-token challenge-ok
check "the challenge directory is not reachable over HTTPS" test "$(https_code example.test /.well-known/acme-challenge/it-probe-token "$T/ca.crt")" = 404
check "HSTS is off by default" bash -c '! curl -s -D- -o /dev/null --resolve example.test:443:127.0.0.1 --cacert "$1" https://example.test/ | grep -qi strict-transport' _ "$T/ca.crt"
oxpanel-ctl vhost set example.test --tenant alice --alias www.example.test --redirect-https --hsts >/dev/null
check "HSTS is sent over HTTPS when enabled" bash -c 'for i in $(seq 1 50); do curl -s -D- -o /dev/null --resolve example.test:443:127.0.0.1 --cacert "$1" https://example.test/ | grep -qi "^strict-transport-security: max-age=31536000" && exit 0; sleep 0.1; done; exit 1' _ "$T/ca.crt"
check "HSTS is not sent over plain HTTP" bash -c '! curl -s -D- -o /dev/null -H "Host: example.test" http://127.0.0.1/ | grep -qi strict-transport'

check "suspend: HTTPS answers 503 with the site's own certificate" bash -c 'oxpanel-ctl tenant suspend alice >/dev/null' && check "suspended HTTPS site is 503" https_code_eventually example.test / "$T/ca.crt" 503
check "suspended site does not redirect" code_eventually example.test / 503
check "suspended site answers no ACME challenges" test "$(code_of example.test /.well-known/acme-challenge/it-probe-token)" = 503
check_not "no certificate can be requested for a suspended tenant" oxpanel-ctl cert request example.test
oxpanel-ctl tenant resume alice >/dev/null
check "resumed HTTPS site serves content" https_eventually example.test / "$T/ca.crt" hello-from-alice
rm -f /var/lib/oxpanel-acme/challenges/it-probe-token

cp -p /etc/pki/oxpanel/example.test.crt "$T/crt.bak"
echo edited >> /etc/pki/oxpanel/example.test.crt
chmod 0644 /etc/pki/oxpanel/example.test.key
echo stray > /etc/pki/oxpanel/stray.pem
out="$(oxpanel-ctl host reconcile || true)"
echo "$out"
check "reconcile reports the edited certificate and the opened key" test "$(grep -c '^kind=DRIFT_KIND_TLS_CERTIFICATE_DRIFT subject=example.test ' <<<"$out")" = 2
check "reconcile reports the stray file" grep -q '^kind=DRIFT_KIND_ORPHAN_TLS_FILE subject=/etc/pki/oxpanel/stray.pem ' <<<"$out"
rm -f /etc/pki/oxpanel/stray.pem
check "installing again heals the certificate files" grep -q '^changed=true' <(oxpanel-ctl cert install example.test --chain "$T/example.test.chain" --key "$T/site.key")
check "key is root-only again" test "$(stat -c '%a' /etc/pki/oxpanel/example.test.key)" = 600
check "no drift after healing" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

echo "== HTTPS: PHP and Node.js applications"
oxpanel-ctl vhost set tlsphp.test --tenant bob --php >/dev/null
as_user bob sh -c 'echo "<?php echo \"https=\" . (\$_SERVER[\"HTTPS\"] ?? \"unset\") . \" port=\" . \$_SERVER[\"SERVER_PORT\"];" > /home/bob/public_html/index.php'
leaf tlsphp.test other.key "DNS:tlsphp.test"
check "certificate for the PHP site (EC key) installed" grep -q '^changed=true' <(oxpanel-ctl cert install tlsphp.test --chain "$T/tlsphp.test.crt" --key "$T/other.key")
check "PHP sees HTTPS=on over HTTPS" https_eventually tlsphp.test / "$T/ca.crt" "https=on port=443"
check "PHP sees no HTTPS over HTTP" body_eventually tlsphp.test / "https=unset port=80"
oxpanel-ctl vhost set tlsnode.test --tenant bob --app node >/dev/null
as_user bob sh -c 'cat > /home/bob/apps/tlsnode.test/app.js' <<'JS'
require('http').createServer((req, res) => {
  res.end(`node proto=${req.headers['x-forwarded-proto']} host=${req.headers.host}`);
}).listen(process.env.PORT);
JS
oxpanel-ctl vhost restart-app tlsnode.test >/dev/null
leaf tlsnode.test other.key "DNS:tlsnode.test"
check "certificate for the Node.js site installed" grep -q '^changed=true' <(oxpanel-ctl cert install tlsnode.test --chain "$T/tlsnode.test.crt" --key "$T/other.key")
check "the Node.js app sees X-Forwarded-Proto https over HTTPS" https_eventually tlsnode.test /p "$T/ca.crt" "node proto=https host=tlsnode.test"
check "the Node.js app sees X-Forwarded-Proto http over HTTP" body_eventually tlsnode.test /p "node proto=http host=tlsnode.test"
check "removing a certificate makes the site HTTP-only again" bash -c 'oxpanel-ctl cert remove tlsnode.test | grep -q "^removed=true" && test ! -e /etc/pki/oxpanel/tlsnode.test.key && test ! -e /etc/pki/oxpanel/tlsnode.test.crt && ! grep -q 443 /etc/nginx/oxpanel.d/tlsnode.test.conf'
check "after removal the name gets no certificate on 443" bash -c 'for i in $(seq 1 50); do openssl s_client -connect 127.0.0.1:443 -servername tlsnode.test </dev/null 2>/dev/null | grep -q "BEGIN CERTIFICATE" || exit 0; sleep 0.1; done; exit 1'
check "second removal is a no-op" grep -q '^removed=false' <(oxpanel-ctl cert remove tlsnode.test)
check "removing a site removes its certificate" bash -c 'oxpanel-ctl vhost remove tlsphp.test | grep -q "^removed=true" && test ! -e /etc/pki/oxpanel/tlsphp.test.key && test ! -e /etc/pki/oxpanel/tlsphp.test.crt'
oxpanel-ctl vhost remove tlsnode.test >/dev/null
check "no drift after the HTTPS sites" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

echo "== HTTPS: ACME end to end against a local test CA (Pebble)"
if [ "${OXPANEL_IT_SKIP_ACME:-0}" = 1 ]; then
  echo "SKIPPED: ACME end to end (OXPANEL_IT_SKIP_ACME=1)"
else
  # Pebble, Let's Encrypt's ACME test server, from its pinned release.
  PEBBLE=/usr/local/bin/oxpanel-it-pebble
  PEBBLE_URL=https://github.com/letsencrypt/pebble/releases/download/v2.10.1/pebble-linux-amd64.tar.gz
  PEBBLE_SHA256=4f2fcb5bca8c85c9cf73ad140fccfc0d2be40bd81ab99879c79b7b8a0b4f70ed
  if [ ! -x "$PEBBLE" ]; then
    curl -sSfL -o "$T/pebble.tar.gz" "$PEBBLE_URL" || fail "cannot download Pebble (set OXPANEL_IT_SKIP_ACME=1 to skip the ACME checks)"
    check "Pebble download matches the pinned checksum" bash -c 'echo "$1  $2" | sha256sum -c --quiet' _ "$PEBBLE_SHA256" "$T/pebble.tar.gz"
    tar -xzf "$T/pebble.tar.gz" -C "$T"
    install -m0755 "$T/pebble-linux-amd64/linux/amd64/pebble" "$PEBBLE"
  fi
  # Outside /root and /home: the ACME client's unit (ProtectHome=yes) must read the CA.
  P=/usr/local/share/oxpanel-it; mkdir -p "$P"
  cp "$T/ca.crt" "$P/ca.crt"
  leaf localhost other.key "DNS:localhost,IP:127.0.0.1"
  cp "$T/localhost.crt" "$P/pebble.crt"; install -m0600 "$T/other.key" "$P/pebble.key"
  # Certificates valid for 10 days, so a renewal (due 30 days ahead) can be tested at once.
  cat > "$P/pebble.json" <<JSON
{"pebble": {"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
  "certificate": "$P/pebble.crt", "privateKey": "$P/pebble.key", "httpPort": 80, "tlsPort": 5001,
  "ocspResponderURL": "", "externalAccountBindingRequired": false,
  "profiles": {"default": {"description": "OxPanel IT", "validityPeriod": 864000}}}}
JSON
  systemd-run --unit=oxpanel-it-pebble --collect --setenv=PEBBLE_VA_NOSLEEP=1 "$PEBBLE" -config "$P/pebble.json" >/dev/null
  check "Pebble is up" bash -c 'for i in $(seq 1 100); do curl -sf --cacert "$1" https://localhost:14000/dir >/dev/null && exit 0; sleep 0.1; done; exit 1' _ "$P/ca.crt"
  cp -p /etc/hosts "$T/hosts.bak"
  # Pebble (Go) reads /etc/hosts again at most every 5 s: a name added while it
  # runs can still be unknown to it for that long ("lookup … no such host" on
  # the VM's DNS server, seen in acceptance). A real authority uses public DNS.
  pebble_hosts() { echo "127.0.0.1 $*" >> /etc/hosts; sleep 6; }
  echo "127.0.0.1 acme.test www.acme.test" >> /etc/hosts
  cp -p /etc/oxpanel/daemon.env "$T/daemon.env.bak"
  printf 'OXPANEL_ACME_DIRECTORY_URL=https://localhost:14000/dir\nOXPANEL_ACME_CA_FILE=%s/ca.crt\nOXPANEL_ACME_EMAIL=hostmaster@example.org\n' "$P" >> /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  check "host info reports ACME against the test CA" grep -q ' acme=true acme_directory=https://localhost:14000/dir' <(oxpanel-ctl host info)
  oxpanel-ctl vhost set acme.test --tenant alice --alias www.acme.test --redirect-https >/dev/null
  as_user alice sh -c 'mkdir -p /home/alice/public_html && echo hello-from-alice > /home/alice/public_html/index.html'
  # `systemctl reload nginx` returns before the new workers serve the new site;
  # until then the catch-all closes the connection on the CA's validation request.
  check "acme.test is live over HTTP before the request" code_eventually acme.test / 200
  check "www.acme.test too" code_eventually www.acme.test / 200
  out="$(oxpanel-ctl cert request acme.test || true)"
  echo "$out" | tail -8
  check "ACME: certificate issued and installed" bash -c 'grep -q "^succeeded=true" <<<"$1" && grep -q " source=acme " <<<"$1" && grep -q " names=acme.test,www.acme.test uncovered=- " <<<"$1"' _ "$out"
  curl -sf --cacert "$P/ca.crt" https://localhost:15000/roots/0 > "$T/pebble-root.pem"
  check "ACME: the site is served over HTTPS with the issued certificate" https_eventually acme.test / "$T/pebble-root.pem" hello-from-alice
  check "ACME: the alias too" https_eventually www.acme.test / "$T/pebble-root.pem" hello-from-alice
  check "ACME: HTTP redirects" code_eventually acme.test / 301
  check "ACME: private key is root 0600" test "$(stat -c '%U %a' /etc/pki/oxpanel/acme.test.key)" = "root 600"
  # The restart above starts Automatic HTTPS for the other sites in the
  # background; its pre-check report exists for a moment while it runs. What
  # must hold is that nothing *stays*: wait up to 30 s for the directories to empty.
  acme_dirs_empty() { local i; for i in $(seq 1 150); do [ -z "$(find /var/lib/oxpanel-acme/challenges /var/lib/oxpanel-acme/csr /var/lib/oxpanel-acme/issued -mindepth 1)" ] && return 0; sleep 0.2; done; find /var/lib/oxpanel-acme/challenges /var/lib/oxpanel-acme/csr /var/lib/oxpanel-acme/issued -mindepth 1; return 1; }
  check "ACME: no challenge, request, reply or pending key is left behind" bash -c "$(declare -f acme_dirs_empty); acme_dirs_empty && ! ls /etc/pki/oxpanel/*.pending >/dev/null 2>&1"
  check "ACME: the client ran as oxpanel-acme (it owns its account key, 0600)" bash -c 'test "$(stat -c "%U %a" /var/lib/oxpanel-acme/account/*.pk8)" = "oxpanel-acme 600" || { ls -ln --full-time /var/lib/oxpanel-acme/account; exit 1; }'
  check "ACME: the client's account cannot read any site key" bash -c '! setpriv --reuid=oxpanel-acme --regid=oxpanel-acme --clear-groups -- cat /etc/pki/oxpanel/acme.test.key >/dev/null 2>&1'
  check "ACME: the client's output reached the journal" bash -c 'journalctl --no-pager -u oxpanel-acme-acme.test.service | grep -q "certificate issued"'
  check "ACME: not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  before="$(sha256sum /etc/pki/oxpanel/acme.test.crt)"
  out="$(oxpanel-ctl cert renew || true)"
  echo "$out"
  check "ACME: a certificate expiring within 30 days is renewed" bash -c 'grep -q "^renewals=1$" <<<"$1" && grep -q "^domain=acme.test succeeded=true$" <<<"$1"' _ "$out"
  check "ACME: the renewed certificate is a new one" test "$(sha256sum /etc/pki/oxpanel/acme.test.crt)" != "$before"
  check "ACME: the renewed certificate is served" bash -c 'for i in $(seq 1 50); do test "$(openssl s_client -connect 127.0.0.1:443 -servername acme.test </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256)" = "$(openssl x509 -in /etc/pki/oxpanel/acme.test.crt -noout -fingerprint -sha256)" && exit 0; sleep 0.1; done; exit 1'
  oxpanel-ctl vhost set unreachable.test --tenant alice >/dev/null
  check "unreachable.test is live over HTTP" code_eventually unreachable.test / 200
  check "ACME: a name the CA cannot validate fails with the reason (exit 4)" bash -c 'oxpanel-ctl cert request unreachable.test > /root/acme-fail.out 2>&1; rc=$?; grep -q "^succeeded=false" /root/acme-fail.out && grep -q "unreachable.test" /root/acme-fail.out && test $rc -eq 4'
  check "ACME: a failed request installs nothing" bash -c 'test ! -e /etc/pki/oxpanel/unreachable.test.crt && ! ls /etc/pki/oxpanel/*.pending >/dev/null 2>&1 && grep -q "certificate=-" <(oxpanel-ctl cert show unreachable.test)'
  oxpanel-ctl vhost remove unreachable.test >/dev/null
  check "ACME: removing the site removes the certificate" bash -c 'oxpanel-ctl vhost remove acme.test | grep -q "^removed=true" && test ! -e /etc/pki/oxpanel/acme.test.key'

  echo "-- Automatic HTTPS (no request at all)"
  # cert_names_eventually <domain> <names> [seconds]: an ACME certificate for exactly these names appears.
  cert_names_eventually() { local i; for i in $(seq 1 $(( ${3:-60} * 2 ))); do oxpanel-ctl cert show "$1" 2>/dev/null | grep -q " source=acme .* names=$2 " && return 0; sleep 0.5; done; oxpanel-ctl cert show "$1"; oxpanel-ctl cert auto status "$1"; return 1; }
  auto_status_eventually() { local i; for i in $(seq 1 120); do oxpanel-ctl cert auto status "$1" | grep -q "$2" && return 0; sleep 0.5; done; oxpanel-ctl cert auto status "$1"; return 1; }
  check "Automatic HTTPS is on by default" grep -q ' auto_https=true$' <(oxpanel-ctl host info)
  pebble_hosts auto.test www.auto.test new.auto.test optout.test susp.test off.test
  oxpanel-ctl vhost set auto.test --tenant alice --alias www.auto.test >/dev/null
  check "a new site gets a certificate with no request at all" cert_names_eventually auto.test "auto.test,www.auto.test"
  check "... and is served over HTTPS with it" https_eventually auto.test / "$T/pebble-root.pem" hello-from-alice
  check "status: covered" auto_status_eventually auto.test '^domain=auto.test auto_https=covered covered=auto.test,www.auto.test pending=- skipped=- '
  check "no probe file is left in the challenge directory" test -z "$(find /var/lib/oxpanel-acme/challenges -mindepth 1)"
  oxpanel-ctl vhost set auto.test --tenant alice --alias www.auto.test --alias new.auto.test >/dev/null
  check "an alias added later gets covered" cert_names_eventually auto.test "auto.test,new.auto.test,www.auto.test"
  oxpanel-ctl vhost set auto.test --tenant alice --alias www.auto.test --alias new.auto.test --alias nx.auto.test >/dev/null
  check "a name that does not resolve is skipped, the rest stays covered" auto_status_eventually auto.test '^domain=auto.test auto_https=partial covered=auto.test,new.auto.test,www.auto.test pending=- skipped=nx.auto.test '
  st="$(oxpanel-ctl cert auto status auto.test)"; echo "$st"
  check "the reason is given in plain words" grep -q '^  skipped name=nx.auto.test failures=1 next_attempt=[0-9]* reason=the name does not resolve$' <<<"$st"
  next="$(sed -n 's/^  skipped name=nx.auto.test failures=1 next_attempt=\([0-9]*\) .*/\1/p' <<<"$st")"
  check "the name backs off for about an hour" test "$(( next - $(date +%s) ))" -gt 3300
  check "the certificate does not name the unresolvable alias (it is listed as uncovered)" bash -c 'oxpanel-ctl cert show auto.test | grep -q " names=auto.test,new.auto.test,www.auto.test uncovered=nx.auto.test "'
  systemctl restart oxpanel-daemon
  check "back-off survives a daemon restart" grep -q "^  skipped name=nx.auto.test failures=1 next_attempt=$next " <(oxpanel-ctl cert auto status auto.test)
  oxpanel-ctl cert auto run >/dev/null || true
  check "a run over every site respects the back-off" grep -q "^  skipped name=nx.auto.test failures=1 next_attempt=$next " <(oxpanel-ctl cert auto status auto.test)
  oxpanel-ctl cert auto run auto.test >/dev/null || true
  check "a run for the one site retries now, and backs off longer" grep -q '^  skipped name=nx.auto.test failures=2 ' <(oxpanel-ctl cert auto status auto.test)

  oxpanel-ctl vhost set optout.test --tenant alice --no-auto-https >/dev/null
  sleep 6
  oxpanel-ctl cert auto run optout.test >/dev/null || true
  check "a site that opted out gets nothing" bash -c 'grep -q "certificate=- auto_https=off" <(oxpanel-ctl cert show optout.test) && grep -q "^domain=optout.test auto_https=disabled " <(oxpanel-ctl cert auto status optout.test)'

  oxpanel-ctl tenant create carol >/dev/null
  oxpanel-ctl tenant suspend carol >/dev/null
  oxpanel-ctl vhost set susp.test --tenant carol >/dev/null
  sleep 6
  oxpanel-ctl cert auto run susp.test >/dev/null || true
  check "nothing is requested for a suspended tenant" bash -c 'grep -q "certificate=-" <(oxpanel-ctl cert show susp.test) && grep -q "^domain=susp.test auto_https=suspended " <(oxpanel-ctl cert auto status susp.test) && ! journalctl --no-pager -q -u oxpanel-acme-susp.test.service | grep -q .'
  oxpanel-ctl tenant resume carol >/dev/null
  check "after resume the site catches up by itself" cert_names_eventually susp.test "susp.test"

  check "a valid uploaded certificate is left alone" bash -c 'oxpanel-ctl cert auto run example.test >/dev/null; grep -q " source=uploaded " <(oxpanel-ctl cert show example.test) && grep -q "^domain=example.test auto_https=uploaded " <(oxpanel-ctl cert auto status example.test)'

  echo "OXPANEL_AUTO_HTTPS=false" >> /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  check "the host-wide switch is reported" grep -q ' auto_https=false$' <(oxpanel-ctl host info)
  oxpanel-ctl vhost set off.test --tenant alice >/dev/null
  sleep 6
  oxpanel-ctl cert auto run off.test >/dev/null || true
  check "with the host-wide switch off nothing is requested" bash -c 'grep -q "certificate=-" <(oxpanel-ctl cert show off.test) && grep -q "^domain=off.test auto_https=disabled " <(oxpanel-ctl cert auto status off.test)'
  sed -i '/^OXPANEL_AUTO_HTTPS=false$/d' /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  check "switched back on, the waiting site is served" bash -c 'oxpanel-ctl cert auto run off.test >/dev/null; grep -q " source=acme " <(oxpanel-ctl cert show off.test)'
  check "Automatic HTTPS state is not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  for d in auto.test optout.test susp.test off.test; do oxpanel-ctl vhost remove "$d" >/dev/null; done
  check "its state goes with the sites" bash -c 'test -z "$(find /var/lib/oxpanel/auto-https -name "auto.test.json" -o -name "susp.test.json" -o -name "off.test.json")"'
  oxpanel-ctl tenant delete carol --remove-home >/dev/null

  echo "-- host certificates (a consumer's own name, through the engine)"
  HC=/etc/oxpanel/host-certificates.d; HP=/etc/pki/oxpanel-host; HN=/etc/nginx/conf.d/oxpanel-host-certificates.conf
  check "the registration and certificate directories exist (package)" bash -c 'test "$(stat -c "%U %a" "$1" "$2" | sort -u)" = "root 755"' _ "$HC" "$HP"
  # Registrations that exist already (the real panel's, on a product host) are
  # left alone: the counts and listings below are relative to them.
  HC0="$(oxpanel-ctl host info | sed -n 's/^host_certificates=//p')"
  pebble_hosts panel.oxtest
  printf '# the integration test panel\nname=panel.oxtest\nchallenges=engine\nredirect_port=8443\n' > "$HC/itpanel.conf"; chmod 0644 "$HC/itpanel.conf"
  check "registered: pending before the first sweep" grep -q '^state=pending$' <(oxpanel-ctl cert host itpanel)
  oxpanel-ctl cert auto run >/dev/null || true
  check "the engine renders the challenge-only server" grep -q 'server_name panel.oxtest;' "$HN"
  check "nginx -t accepts it" nginx -t -q
  setpriv --reuid=oxpanel-acme --regid=oxpanel-acme --clear-groups -- sh -c 'echo host-challenge-ok > /var/lib/oxpanel-acme/challenges/it-host-token'
  check "the challenge-only server answers the engine's challenges for the name" test "$(curl -s -H 'Host: panel.oxtest' http://127.0.0.1/.well-known/acme-challenge/it-host-token)" = host-challenge-ok
  rm -f /var/lib/oxpanel-acme/challenges/it-host-token
  check "other paths redirect to the consumer's port" bash -c 'test "$(curl -s -o /dev/null -w "%{http_code} %{redirect_url}" -H "Host: panel.oxtest" http://127.0.0.1/x?y=1)" = "301 https://panel.oxtest:8443/x?y=1"'
  hc_why() { oxpanel-ctl cert host itpanel; journalctl --no-pager -o cat -n 40 -u 'oxpanel-acme-panel.oxtest*'; journalctl --no-pager -n 30 -u oxpanel-daemon | grep -i 'host cert\|panel.oxtest\|nginx'; }
  check "the certificate is obtained (Pebble's 10 days: due at once, so renewing)" bash -c "oxpanel-ctl cert host itpanel | grep -q '^state=\(issued\|renewing\)$' || { $(declare -f hc_why); hc_why; false; }"
  check "HostInfo reports the registration" grep -qx "host_certificates=$((HC0 + 1))" <(oxpanel-ctl host info)
  check "cert host prints the documented keys" bash -c 'test "$(oxpanel-ctl cert host itpanel | cut -d= -f1 | tr "\n" " ")" = "consumer name state issuer not_after next_attempt reason certificate key "'
  check "issuer and expiry are reported" bash -c 'oxpanel-ctl cert host itpanel | grep -qi "^issuer=.*pebble" && oxpanel-ctl cert host itpanel | grep -qE "^not_after=20[0-9]{2}-[0-9]{2}-[0-9]{2}T"'
  check "chain 0644 and key 0600, both root" bash -c 'test "$(stat -c "%U %a" "$1/itpanel.crt")" = "root 644" && test "$(stat -c "%U %a" "$1/itpanel.key")" = "root 600"' _ "$HP"
  check "the chain is the CA's, for the name" bash -c 'openssl x509 -in "$1/itpanel.crt" -noout -issuer | grep -qi pebble && openssl x509 -in "$1/itpanel.crt" -noout -ext subjectAltName | grep -q "DNS:panel.oxtest"' _ "$HP"
  check "key and certificate belong together" test "$(openssl x509 -in "$HP/itpanel.crt" -noout -pubkey)" = "$(openssl pkey -in "$HP/itpanel.key" -pubout)"
  check "no placeholder, request or reply is left behind" bash -c "$(declare -f acme_dirs_empty); test \"\$(ls \"\$1\" | grep '^it' | tr '\n' ' ')\" = 'itpanel.crt itpanel.key ' && acme_dirs_empty" _ "$HP"
  # The consumer's own server (here a stand-in for the panel) uses the pair.
  printf 'server {\n  listen 127.0.0.1:8443 ssl;\n  server_name panel.oxtest;\n  ssl_certificate %s/itpanel.crt;\n  ssl_certificate_key %s/itpanel.key;\n  return 200 "panel\\n";\n}\n' "$HP" "$HP" > /etc/nginx/conf.d/zz-it-panel.conf
  systemctl reload nginx
  hc_served() { openssl s_client -connect 127.0.0.1:8443 -servername panel.oxtest </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null; }
  hc_file() { openssl x509 -in "$HP/itpanel.crt" -noout -fingerprint -sha256; }
  hc_same() { local i a; for i in $(seq 1 100); do a="$(hc_served)"; [ -n "$a" ] && [ "$a" = "$(hc_file)" ] && return 0; sleep 0.2; done; return 1; }
  check "Nginx serves the consumer's name with it" hc_same
  before="$(hc_file)"
  oxpanel-ctl cert auto run >/dev/null || true
  check "renewal: a due certificate is replaced by a new one" test "$(hc_file)" != "$before"
  check "renewal: Nginx was reloaded and serves the new one" hc_same
  check "host certificates are not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  printf 'name=nx-panel.oxtest\nchallenges=engine\n' > "$HC/itnx.conf"; chmod 0644 "$HC/itnx.conf"
  since="$(date '+%Y-%m-%d %H:%M:%S')"
  oxpanel-ctl cert auto run >/dev/null || true
  check "a name that does not resolve stays pending, with the reason" bash -c 'oxpanel-ctl cert host itnx | grep -q "^state=pending$" && oxpanel-ctl cert host itnx | grep -q "^reason=.*resolve" && oxpanel-ctl cert host itnx | grep -qE "^next_attempt=20"'
  check "... and never reached the authority (only the reachability check ran)" bash -c '! journalctl --no-pager -u oxpanel-daemon --since "$1" | grep "ACME client finished" | grep -q "nx-panel.oxtest"' _ "$since"
  check "... and has no files" test ! -e "$HP/itnx.crt"
  pebble_hosts nx-panel.oxtest
  oxpanel-ctl cert auto run >/dev/null || true
  check "once it resolves, the operator's run gets it at once, back-off or not" grep -Eq '^state=(issued|renewing)$' <(oxpanel-ctl cert host itnx)
  printf 'name=bad.oxtest\n' > "$HC/itbad.conf"; chmod 0644 "$HC/itbad.conf"
  printf 'name=loose.oxtest\nchallenges=engine\n' > "$HC/itloose.conf"; chmod 0666 "$HC/itloose.conf"
  printf 'name=odd.oxtest\nchallenges=engine\ncolour=blue\n' > "$HC/itodd.conf"; chmod 0644 "$HC/itodd.conf"
  check "a registration with an unknown setting is INVALID, with the line" bash -c 'oxpanel-ctl cert host itodd | grep -q "^state=invalid$" && oxpanel-ctl cert host itodd | grep -q "^reason=.*line 3: unknown setting .colour."'
  check "an incomplete registration is INVALID, with the reason" bash -c 'oxpanel-ctl cert host itbad | grep -q "^state=invalid$" && oxpanel-ctl cert host itbad | grep -q "^reason=challenges= is missing$"'
  check "a registration others may write is INVALID" bash -c 'oxpanel-ctl cert host itloose | grep -q "^state=invalid$" && oxpanel-ctl cert host itloose | grep -q "writable by root only"'
  check "an unknown consumer is NOT_FOUND" grep -q NotFound <(oxpanel-ctl cert host nosuch 2>&1 || true)
  check "invalid registrations get no challenge server and no files" bash -c '! grep -q "bad.oxtest\|loose.oxtest\|odd.oxtest" "$1" && test ! -e "$2/itbad.crt" -a ! -e "$2/itloose.crt" -a ! -e "$2/itodd.crt"' _ "$HN" "$HP"
  chmod 0644 "$HP/itpanel.key"; touch "$HP/stray.pem"
  check "Reconcile reports an exposed key and a stray file" bash -c 'r="$(oxpanel-ctl host reconcile)"; grep -q HOST_CERTIFICATE_KEY_EXPOSED <<<"$r" && grep -q ORPHAN_HOST_CERTIFICATE_FILE <<<"$r"'
  chmod 0600 "$HP/itpanel.key"; rm -f "$HP/stray.pem"
  rm -f "$HC/itnx.conf" "$HC/itbad.conf" "$HC/itloose.conf" "$HC/itodd.conf" "$HC/itpanel.conf"
  oxpanel-ctl cert auto run >/dev/null || true
  check "a removed registration's pair Nginx still uses is kept" test -s "$HP/itpanel.crt"
  check "... and Nginx keeps working" nginx -t -q
  rm -f /etc/nginx/conf.d/zz-it-panel.conf; systemctl reload nginx
  oxpanel-ctl cert auto run >/dev/null || true
  check "once unused, the removed registration's pair is removed" test -z "$(ls "$HP" | grep '^it')"
  check "and the challenge server with it" bash -c '! grep -qs "panel.oxtest" "$1"' _ "$HN"
  if [ "$HC0" = 0 ]; then check "... the file too, when it was the only one" test ! -e "$HN"; fi
  check "nothing is reported any more" grep -qx "host_certificates=$HC0" <(oxpanel-ctl host info)
  check "host certificates leave no drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

  echo "-- External Account Binding (Pebble requiring it)"
  systemctl stop oxpanel-it-pebble
  EAB_KEY="$(openssl rand 32 | base64 -w0 | tr '+/' '-_' | tr -d '=')"
  cat > "$P/pebble-eab.json" <<JSON
{"pebble": {"listenAddress": "127.0.0.1:14000", "managementListenAddress": "127.0.0.1:15000",
  "certificate": "$P/pebble.crt", "privateKey": "$P/pebble.key", "httpPort": 80, "tlsPort": 5001,
  "ocspResponderURL": "", "externalAccountBindingRequired": true,
  "externalAccountMACKeys": {"oxpanel-it-kid": "$EAB_KEY"}}}
JSON
  systemd-run --unit=oxpanel-it-pebble-eab --collect --setenv=PEBBLE_VA_NOSLEEP=1 "$PEBBLE" -config "$P/pebble-eab.json" >/dev/null
  check "Pebble (EAB required) is up" bash -c 'for i in $(seq 1 100); do curl -sf --cacert "$1" https://localhost:14000/dir >/dev/null && exit 0; sleep 0.1; done; exit 1' _ "$P/ca.crt"
  pebble_hosts eab.test
  oxpanel-ctl vhost set eab.test --tenant alice --no-auto-https >/dev/null
  code_eventually eab.test / 200 || true
  check "EAB: without a binding the CA refuses" bash -c 'oxpanel-ctl cert request eab.test > /root/eab.out 2>&1; grep -q "^succeeded=false" /root/eab.out && grep -qi "externalAccountBinding" /root/eab.out'
  printf 'kid=oxpanel-it-kid\nhmac_key=%s\n' "$EAB_KEY" > /etc/oxpanel/acme-eab
  chmod 0644 /etc/oxpanel/acme-eab
  echo "OXPANEL_ACME_EAB_FILE=/etc/oxpanel/acme-eab" >> /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  check "EAB: a binding file others can read is refused" grep -q 'FailedPrecondition.*readable by root only' <(oxpanel-ctl cert request eab.test 2>&1 || true)
  chmod 0600 /etc/oxpanel/acme-eab
  out="$(oxpanel-ctl cert request eab.test || true)"; echo "$out" | tail -40
  # The binding reaches the client as a systemd credential. systemd hands
  # credentials to an unprivileged unit on every real host; in a rootless
  # container started with CAP_SYS_ADMIN (which the SFTP bind mounts need)
  # it mounts them on ramfs inside the user namespace, where the unit's user
  # cannot read them. Probe that exact situation; the acceptance VM (phase
  # 20) always runs the check.
  # (The probe loads the very file the daemon hands over, so that systemd
  # and SELinux treat it as they treat the real request. An issued
  # certificate needs no probe: the full check below then applies.)
  if grep -q "^succeeded=true" <<<"$out" || systemd-run --wait --collect --quiet --unit=oxpanel-it-credprobe -p User=oxpanel-acme \
       -p LoadCredential=p:/etc/oxpanel/acme-eab /usr/bin/test -r /run/credentials/oxpanel-it-credprobe.service/p 2>/dev/null; then
    check "EAB: with the binding the certificate is issued" bash -c 'grep -q "^succeeded=true" <<<"$1" && grep -q " source=acme " <<<"$1" && grep -q "binding the account to an external account" <<<"$1"' _ "$out"
  else
    echo "info - SKIPPED here (runs on the acceptance VM): this container's systemd cannot pass a credential to an unprivileged unit"
    check "EAB: the client was given the binding and could not read it in this container" bash -c 'journalctl --no-pager -b -u oxpanel-acme-eab.test | grep -q "cannot read the EAB credential"'
  fi
  check "EAB: the HMAC key never reached the journal or a command line" bash -c '! journalctl --no-pager -b | grep -qF "$1"' _ "$EAB_KEY"
  oxpanel-ctl vhost remove eab.test >/dev/null
  systemctl stop oxpanel-it-pebble-eab
  rm -f /etc/oxpanel/acme-eab
  cp -p "$T/hosts.bak" /etc/hosts
  cp -p "$T/daemon.env.bak" /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  check "daemon restarts with the default ACME settings" systemctl -q is-active oxpanel-daemon
  rm -rf "$P" "$PEBBLE"
fi
check "certificate removed with the last HTTPS check" grep -q '^removed=true' <(oxpanel-ctl cert remove example.test)

echo "== sftp access"
# Needs sshd and the ssh client; the AlmaLinux images have both.
if [ -x /usr/sbin/sshd ] && command -v sftp >/dev/null; then
  systemctl -q is-active sshd || systemctl start sshd
  export SFTPDIR; SFTPDIR="$(mktemp -d /root/sftp-it.XXXXXX)"
  export SSH_O="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o ConnectTimeout=10 -o LogLevel=ERROR"
  # sftp_as <key> <user>, sftp batch commands on stdin
  # shellcheck disable=SC2086
  sftp_as() { sftp $SSH_O -i "$SFTPDIR/$1" -b - "$2@127.0.0.1"; }
  # A login expected to succeed right after one that was refused: OpenSSH 9.8+
  # penalises a source address for a few seconds after a failed authentication
  # (PerSourcePenalties) and drops its connections meanwhile, so retry.
  sftp_ok() { local i; for i in $(seq 1 40); do echo pwd | sftp_as "$1" "$2" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
  # A refused login must be refused by authentication ("Permission denied"), not
  # merely dropped by that penalty.
  sftp_denied() { local i out; for i in $(seq 1 40); do out="$(echo pwd | sftp_as "$1" "$2" 2>&1)" && return 1; grep -q "Permission denied" <<<"$out" && return 0; sleep 1; done; return 1; }
  export -f sftp_as sftp_ok sftp_denied
  # Ending sessions relies on logind (pam_systemd puts every login into the
  # tenant's user slice); the container has no logind, the real host does.
  LOGIND=0; systemctl -q is-active systemd-logind && LOGIND=1
  ssh-keygen -q -t ed25519 -N '' -C sftpa@test -f "$SFTPDIR/ka"
  ssh-keygen -q -t ed25519 -N '' -f "$SFTPDIR/kb"
  ssh-keygen -q -t rsa -b 1024 -N '' -f "$SFTPDIR/weak"

  check "the sshd drop-in is installed, root-only" test "$(stat -c '%U %a' /etc/ssh/sshd_config.d/60-oxpanel.conf)" = "root 600"
  check "sshd accepts the whole configuration" /usr/sbin/sshd -t
  check "host info reports sftp=true" grep -q ' sftp=true ' <(oxpanel-ctl host info)
  check "root's own SSH is unaffected (no forced command, no chroot)" bash -c '/usr/sbin/sshd -T -C user=root,host=localhost,addr=127.0.0.1 | grep -qx "forcecommand none" && /usr/sbin/sshd -T -C user=root,host=localhost,addr=127.0.0.1 | grep -qx "chrootdirectory none"'
  check "create tenant sftpa" grep -q '^created=true' <(oxpanel-ctl tenant create sftpa)
  check "create tenant sftpb" grep -q '^created=true' <(oxpanel-ctl tenant create sftpb)
  check "every tenant is in the tenant group" bash -c 'id -nG sftpa | grep -qw oxpanel-tenants && id -nG sftpb | grep -qw oxpanel-tenants'
  check "a tenant without keys is confined all the same" bash -c '/usr/sbin/sshd -T -C user=sftpb,host=localhost,addr=127.0.0.1 | grep -qx "forcecommand internal-sftp"'
  check "site sftpa.test with PHP" grep -q '^changed=true' <(oxpanel-ctl vhost set sftpa.test --tenant sftpa --php)
  check_not "a weak RSA key is refused" oxpanel-ctl sftp add-key sftpa --key-file "$SFTPDIR/weak.pub"
  check_not "key options are refused" oxpanel-ctl sftp add-key sftpa --key "command=\"/bin/sh\" $(cat "$SFTPDIR/ka.pub")"
  check "no key, no login" sftp_denied ka sftpa
  out="$(oxpanel-ctl sftp add-key sftpa --key-file "$SFTPDIR/ka.pub")"; echo "$out"
  check "add-key changed=true, labelled with the key's comment" bash -c 'grep -q "^changed=true" <<<"$1" && grep -q " label=sftpa@test " <<<"$1"' _ "$out"
  FPA="$(ssh-keygen -lf "$SFTPDIR/ka.pub" | awk '{print $2}')"
  check "the fingerprint is OpenSSH's" grep -q "fingerprint=$FPA " <<<"$out"
  check "add-key again is a no-op" grep -q '^changed=false' <(oxpanel-ctl sftp add-key sftpa --key-file "$SFTPDIR/ka.pub")
  check "get shows the key count" grep -q ' sftp_keys=1 ' <(oxpanel-ctl tenant get sftpa)
  check "keys file is root-owned, not writable by the tenant" test "$(stat -c '%U:%G %a' /etc/oxpanel-sftp/sftpa)" = "root:root 640"
  check "only this tenant may read its keys file" bash -c 'getfacl -p /etc/oxpanel-sftp/sftpa | grep -qx "user:sftpa:r--" && ! setpriv --reuid=sftpb --regid=sftpb --clear-groups -- cat /etc/oxpanel-sftp/sftpa >/dev/null 2>&1'
  check_not "the tenant cannot add a key itself" setpriv --reuid=sftpa --regid=sftpa --clear-groups -- sh -c 'echo x >> /etc/oxpanel-sftp/sftpa'
  check "chroot directory is root-owned 0755" test "$(stat -c '%U %a' /var/lib/oxpanel/sftp/sftpa)" = "root 755"
  check "the home is mounted into the chroot" findmnt -n /var/lib/oxpanel/sftp/sftpa/home/sftpa
  MNT="$(systemd-escape --path --suffix=mount /var/lib/oxpanel/sftp/sftpa/home/sftpa)"
  check "mount unit is active and enabled" bash -c 'systemctl -q is-active "$1" && systemctl -q is-enabled "$1"' _ "$MNT"
  check "the home itself is unchanged (tenant-owned, closed to group and others)" bash -c 'test "$(stat -c %U /home/sftpa)" = sftpa && getfacl -p /home/sftpa | grep -qx "group::---" && getfacl -p /home/sftpa | grep -qx "other::---"'

  echo "uploaded-over-sftp" > "$SFTPDIR/up.html"
  printf '<?php file_put_contents(__DIR__ . "/from-php.txt", "written-by-php"); echo "php-read:" . file_get_contents(__DIR__ . "/up.html");\n' > "$SFTPDIR/rw.php"
  check "first login with the key" sftp_ok ka sftpa
  check "sftp login, upload into the document root" bash -c 'printf "%s\n" "pwd" "put $1/up.html public_html/up.html" "put $1/rw.php public_html/rw.php" | sftp_as ka sftpa' _ "$SFTPDIR"
  check "the session starts in the home, at its real path" bash -c 'echo pwd | sftp_as ka sftpa | grep -q "/home/sftpa"'
  check "uploaded file belongs to the tenant" test "$(stat -c '%U:%G' /home/sftpa/public_html/up.html)" = "sftpa:sftpa"
  check "uploaded file inherits the web server's ACL" bash -c 'getfacl -p /home/sftpa/public_html/up.html | grep -q "^user:nginx:r"'
  if selinuxenabled 2>/dev/null; then
    check "SELinux: uploaded file is httpd_sys_content_t" grep -q ':httpd_sys_content_t:' <(ls -Z /home/sftpa/public_html/up.html)
  fi
  check "nginx serves the uploaded file" body_eventually sftpa.test /up.html uploaded-over-sftp
  check "PHP reads the uploaded file and writes its own" body_eventually sftpa.test /rw.php "php-read:uploaded-over-sftp"
  check "the file PHP wrote can be downloaded and removed over SFTP" bash -c 'printf "%s\n" "get public_html/from-php.txt $1/from-php.txt" "rm public_html/from-php.txt" | sftp_as ka sftpa && test "$(cat "$1/from-php.txt")" = written-by-php && test ! -e /home/sftpa/public_html/from-php.txt' _ "$SFTPDIR"
  check "the tenant sees only its own home" bash -c 'test "$(echo "ls -1 /" | sftp_as ka sftpa | grep -v "^sftp>")" = "/home" && test "$(echo "ls -1 /home" | sftp_as ka sftpa | grep -v "^sftp>")" = "/home/sftpa"'
  check_not "no /etc in the chroot" bash -c 'echo "ls /etc" | sftp_as ka sftpa'
  check_not "another tenant's home is not reachable" bash -c 'echo "ls /home/sftpb" | sftp_as ka sftpa'
  check_not "not even by its absolute path one level up" bash -c 'echo "get /home/../../etc/passwd /dev/null" | sftp_as ka sftpa'
  # shellcheck disable=SC2086
  out="$(ssh $SSH_O -i "$SFTPDIR/ka" sftpa@127.0.0.1 'echo shell-ran; touch /home/sftpa/shell-ran' </dev/null 2>&1 || true)"
  check "no shell: a command is never run" bash -c '! grep -q shell-ran <<<"$1" && test ! -e /home/sftpa/shell-ran' _ "$out"
  check "no terminal, no forwarding of any kind (sshd's effective settings)" bash -c 'e="$(/usr/sbin/sshd -T -C user=sftpa,host=localhost,addr=127.0.0.1)"; for kv in "permittty no" "disableforwarding yes" "allowtcpforwarding no" "allowagentforwarding no" "x11forwarding no" "permittunnel no" "allowstreamlocalforwarding no"; do grep -qx "$kv" <<<"$e" || { echo "missing: $kv"; exit 1; }; done'
  check_not "no TCP forwarding (ssh -W to the web server)" bash -c 'printf "GET / HTTP/1.0\r\n\r\n" | timeout 20 ssh $SSH_O -i "$SFTPDIR/ka" -W 127.0.0.1:80 sftpa@127.0.0.1 2>/dev/null | grep -q "^HTTP/"'
  check_not "no remote forwarding" bash -c 'timeout 20 ssh $SSH_O -i "$SFTPDIR/ka" -o ExitOnForwardFailure=yes -R 127.0.0.1:18022:127.0.0.1:22 sftpa@127.0.0.1 true </dev/null' 
  check "the key does not work for another tenant" sftp_denied ka sftpb

  # A session that stays open: where does it live, and does suspension end it?
  check "log in again (after the refusals above)" sftp_ok ka sftpa
  # shellcheck disable=SC2086
  ( sleep 60 | ssh $SSH_O -i "$SFTPDIR/ka" -s sftpa@127.0.0.1 sftp >/dev/null 2>&1 ) &
  HOLD=$!
  # The session process is sshd's (sshd-session on newer OpenSSH), running as the tenant.
  check "an open SFTP session runs as the tenant" bash -c 'for i in $(seq 1 50); do pgrep -u sftpa sshd >/dev/null && exit 0; sleep 0.2; done; exit 1'
  if [ "$LOGIND" = 1 ]; then
    check "the session lands in the tenant's user slice (its limits apply)" bash -c 'for p in $(pgrep -u sftpa sshd); do grep -q "/user.slice/user-$(id -u sftpa).slice/" /proc/$p/cgroup || exit 1; done'
  fi
  check "suspend" grep -q '^changed=true' <(oxpanel-ctl tenant suspend sftpa)
  if [ "$LOGIND" = 1 ]; then
    check "suspension ends the open session" bash -c 'for i in $(seq 1 50); do pgrep -u sftpa sshd >/dev/null || exit 0; sleep 0.2; done; exit 1'
  fi
  check "suspension withdraws the keys file" test ! -e /etc/oxpanel-sftp/sftpa
  check "no login while suspended" sftp_denied ka sftpa
  check "resume" grep -q '^changed=true' <(oxpanel-ctl tenant resume sftpa)
  check "login works again after resume" sftp_ok ka sftpa
  # Without logind (the container) suspension could not end it; end it here.
  pkill -P "$HOLD" 2>/dev/null || true; kill "$HOLD" 2>/dev/null || true; wait "$HOLD" 2>/dev/null || true
  pkill -u sftpa sshd 2>/dev/null || true

  check "a second key" grep -q '^changed=true' <(oxpanel-ctl sftp add-key sftpa --key-file "$SFTPDIR/kb.pub" --label ci)
  check "list-keys shows both" test "$(oxpanel-ctl sftp list-keys sftpa | wc -l)" = 2
  check "no drift with SFTP in use" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  check "removing one key" grep -q 'remaining=1' <(oxpanel-ctl sftp remove-key sftpa "$FPA")
  check "the removed key no longer logs in" sftp_denied ka sftpa
  check "the other key still does" sftp_ok kb sftpa
  check_not "removing it again is NOT_FOUND" oxpanel-ctl sftp remove-key sftpa "$FPA"
  FPB="$(ssh-keygen -lf "$SFTPDIR/kb.pub" | awk '{print $2}')"
  check "removing the last key" grep -q 'remaining=0' <(oxpanel-ctl sftp remove-key sftpa "$FPB" --end-sessions)
  check "no keys file, mount, unit or chroot left" bash -c 'test ! -e /etc/oxpanel-sftp/sftpa && ! findmnt -n /var/lib/oxpanel/sftp/sftpa/home/sftpa && test ! -e "/etc/systemd/system/$1" && test ! -e /var/lib/oxpanel/sftp/sftpa' _ "$MNT"
  check "the tenant's files are untouched" test -f /home/sftpa/public_html/up.html
  check "access again, then delete the tenant with it" bash -c 'oxpanel-ctl sftp add-key sftpa --key-file "$1/ka.pub" >/dev/null && sftp_ok ka sftpa' _ "$SFTPDIR"
  check "remove sftpa.test" grep -q '^removed=true' <(oxpanel-ctl vhost remove sftpa.test)
  check "delete sftpa (with SFTP access)" grep -q '^deleted=true' <(oxpanel-ctl tenant delete sftpa --remove-home)
  check "deletion removed keys file, mount, unit and chroot" bash -c 'test ! -e /etc/oxpanel-sftp/sftpa && ! findmnt -n /var/lib/oxpanel/sftp/sftpa/home/sftpa && test ! -e "/etc/systemd/system/$1" && test ! -e /var/lib/oxpanel/sftp/sftpa && test ! -e /home/sftpa' _ "$MNT"
  check "delete sftpb" grep -q '^deleted=true' <(oxpanel-ctl tenant delete sftpb --remove-home)
  check "no drift after SFTP teardown" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  rm -rf "$SFTPDIR"
else
  echo "skip - sshd or the sftp client is not installed"
fi

echo "== sftp passwords, end_sessions"
if [ -x /usr/sbin/sshd ] && command -v sftp >/dev/null; then
  export PWDIR; PWDIR="$(mktemp -d /root/sftp-pw.XXXXXX)"; chmod 700 "$PWDIR"
  export PW='correct horse battery staple'
  printf '%s\n' "$PW" > "$PWDIR/pw"; printf 'wrong horse battery staple\n' > "$PWDIR/bad"
  # The client reads the password from a file through SSH_ASKPASS: never in an argv.
  printf '#!/bin/sh\ncat "$PWFILE"\n' > "$PWDIR/askpass"; chmod 700 "$PWDIR/askpass"
  export PW_O="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o LogLevel=ERROR -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1"
  # pw_sftp <user> <password file>, sftp batch commands on stdin
  # shellcheck disable=SC2086
  pw_sftp() { PWFILE="$2" SSH_ASKPASS="$PWDIR/askpass" SSH_ASKPASS_REQUIRE=force setsid -w sftp $PW_O -o BatchMode=no -b - "$1@127.0.0.1"; }
  pw_ok() { local i; for i in $(seq 1 40); do echo pwd | pw_sftp "$1" "$2" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
  pw_denied() { local i out; for i in $(seq 1 40); do out="$(echo pwd | pw_sftp "$1" "$2" 2>&1)" && return 1; grep -q "Permission denied" <<<"$out" && return 0; sleep 1; done; return 1; }
  export -f pw_sftp pw_ok pw_denied
  key_session_count() { pgrep -u "$1" sshd 2>/dev/null | wc -l; }

  check "host info reports sftp_passwords=true (the default)" grep -q ' sftp_passwords=true ' <(oxpanel-ctl host info)
  check "create tenant pwa" grep -q '^created=true' <(oxpanel-ctl tenant create pwa)
  check "create tenant pwb" grep -q '^created=true' <(oxpanel-ctl tenant create pwb)
  check_not "a password shorter than 12 characters is refused" bash -c 'echo short-pw | oxpanel-ctl sftp set-password pwa'
  check "a tenant without a password is not offered password login" bash -c '/usr/sbin/sshd -T -C user=pwa,host=x,addr=127.0.0.1 | grep -qx "passwordauthentication no"'
  check "set-password (read from stdin)" bash -c 'oxpanel-ctl sftp set-password pwa < "$PWDIR/pw" | grep -q "^password=set" && oxpanel-ctl tenant get pwa | grep -q " sftp_password=true "'
  check "the shadow file holds a hash, not the password" bash -c 'f="$(getent shadow pwa | cut -d: -f2)"; [ "${f#\$}" != "$f" ] && ! grep -qF "$PW" /etc/shadow'
  check "the password is in no record and not in the journal" bash -c '! grep -rqF "$PW" /var/lib/oxpanel && ! journalctl -u oxpanel-daemon --no-pager | grep -qF "$PW"'
  check "the account is in the password group" bash -c 'id -nG pwa | grep -qw oxpanel-sftp-password'
  check "password tenants are confined exactly like key tenants" bash -c 'e="$(/usr/sbin/sshd -T -C user=pwa,host=x,addr=127.0.0.1)"; for kv in "passwordauthentication yes" "authenticationmethods publickey password" "maxauthtries 3" "forcecommand internal-sftp" "chrootdirectory /var/lib/oxpanel/sftp/%u" "permittty no" "disableforwarding yes" "allowtcpforwarding no" "x11forwarding no" "permittunnel no" "kbdinteractiveauthentication no"; do grep -qx "$kv" <<<"$e" || { echo "missing: $kv"; exit 1; }; done'
  check "password login works and lands in the home" bash -c 'pw_ok pwa "$PWDIR/pw" && echo pwd | pw_sftp pwa "$PWDIR/pw" | grep -q "/home/pwa"'
  echo "uploaded-with-a-password" > "$PWDIR/up.txt"
  check "upload with a password; the file belongs to the tenant" bash -c 'echo "put $PWDIR/up.txt up.txt" | pw_sftp pwa "$PWDIR/pw" && test "$(stat -c %U /home/pwa/up.txt)" = pwa'
  check "the tenant sees only its own home (password login)" bash -c 'test "$(echo "ls -1 /" | pw_sftp pwa "$PWDIR/pw" | grep -v "^sftp>")" = "/home" && ! echo "ls /etc" | pw_sftp pwa "$PWDIR/pw" >/dev/null 2>&1'
  check "a wrong password is refused" pw_denied pwa "$PWDIR/bad"
  check "the password does not work for another tenant" pw_denied pwb "$PWDIR/pw"
  # shellcheck disable=SC2086
  out="$(PWFILE="$PWDIR/pw" SSH_ASKPASS="$PWDIR/askpass" SSH_ASKPASS_REQUIRE=force setsid -w ssh $PW_O pwa@127.0.0.1 'echo shell-ran; touch /home/pwa/shell-ran' </dev/null 2>&1 || true)"
  check "no shell with a password either" bash -c '! grep -q shell-ran <<<"$1" && test ! -e /home/pwa/shell-ran' _ "$out"
  check_not "no TCP forwarding with a password (ssh -W)" bash -c 'printf "GET / HTTP/1.0\r\n\r\n" | PWFILE="$PWDIR/pw" SSH_ASKPASS="$PWDIR/askpass" SSH_ASKPASS_REQUIRE=force timeout 20 setsid -w ssh $PW_O -W 127.0.0.1:80 pwa@127.0.0.1 2>/dev/null | grep -q "^HTTP/"'
  check "no drift with a password" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

  # Suspension locks the hash (no plaintext kept) and ends sessions; resume unlocks it.
  check "log in again before the session test" pw_ok pwa "$PWDIR/pw"
  ( sleep 60 | PWFILE="$PWDIR/pw" SSH_ASKPASS="$PWDIR/askpass" SSH_ASKPASS_REQUIRE=force setsid -w ssh $PW_O -s pwa@127.0.0.1 sftp >/dev/null 2>&1 ) &
  HOLD=$!
  check "an open password session" bash -c 'for i in $(seq 1 50); do pgrep -u pwa sshd >/dev/null && exit 0; sleep 0.2; done; exit 1'
  check "suspend pwa" grep -q '^changed=true' <(oxpanel-ctl tenant suspend pwa)
  check "the hash is locked while suspended (kept, prefixed with !)" bash -c 'getent shadow pwa | cut -d: -f2 | grep -qE "^![^!*]"'
  if [ "$LOGIND" = 1 ]; then
    check "suspension ends the password session" bash -c 'for i in $(seq 1 50); do pgrep -u pwa sshd >/dev/null || exit 0; sleep 0.2; done; exit 1'
  fi
  check "no password login while suspended" pw_denied pwa "$PWDIR/pw"
  check "resume pwa" grep -q '^changed=true' <(oxpanel-ctl tenant resume pwa)
  check "the same password works again after resume" pw_ok pwa "$PWDIR/pw"
  pkill -P "$HOLD" 2>/dev/null || true; kill "$HOLD" 2>/dev/null || true; wait "$HOLD" 2>/dev/null || true
  pkill -u pwa sshd 2>/dev/null || true

  # end_sessions: without it a live session continues; with it, it ends.
  ssh-keygen -q -t ed25519 -N '' -f "$PWDIR/k"
  check "pwa also gets a key" grep -q '^changed=true' <(oxpanel-ctl sftp add-key pwa --key-file "$PWDIR/k.pub")
  FPK="$(ssh-keygen -lf "$PWDIR/k.pub" | awk '{print $2}')"
  # shellcheck disable=SC2086
  hold_key_session() { ( sleep 60 | ssh $SSH_O -i "$PWDIR/k" -s pwa@127.0.0.1 sftp >/dev/null 2>&1 ) & HOLD=$!; for i in $(seq 1 50); do pgrep -u pwa sshd >/dev/null && return 0; sleep 0.2; done; return 1; }
  check "key login (after the refusals above)" bash -c 'for i in $(seq 1 40); do echo pwd | sftp $SSH_O -i "$PWDIR/k" -b - pwa@127.0.0.1 >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1'
  check "an open key session" hold_key_session
  check "clear-password without --end-sessions" grep -q '^cleared=true' <(oxpanel-ctl sftp clear-password pwa)
  check "the open session continues" bash -c 'sleep 1; pgrep -u pwa sshd >/dev/null'
  check "but the password no longer logs in" pw_denied pwa "$PWDIR/pw"
  check "the hash is gone and so is the group membership" bash -c 'test "$(getent shadow pwa | cut -d: -f2)" = "!!" && ! id -nG pwa | grep -qw oxpanel-sftp-password'
  check "remove-key without --end-sessions: the session still continues" bash -c 'oxpanel-ctl sftp remove-key pwa "$1" | grep -q remaining=0 && sleep 1 && pgrep -u pwa sshd >/dev/null' _ "$FPK"
  if [ "$LOGIND" = 1 ]; then
    check "its mount is kept while it is open (reported until the daemon tidies it up)" bash -c 'findmnt -n /var/lib/oxpanel/sftp/pwa/home/pwa >/dev/null && oxpanel-ctl host reconcile | grep -q "kind=DRIFT_KIND_ORPHAN_SFTP_ACCESS"'
  fi
  pkill -P "$HOLD" 2>/dev/null || true; kill "$HOLD" 2>/dev/null || true; wait "$HOLD" 2>/dev/null || true
  pkill -u pwa sshd 2>/dev/null || true
  check "after the session ended, a daemon restart removes the kept mount" bash -c 'for i in $(seq 1 40); do systemctl -q is-active "user-$(id -u pwa).slice" || break; sleep 0.5; done; systemctl restart oxpanel-daemon && test ! -e /var/lib/oxpanel/sftp/pwa && oxpanel-ctl host reconcile | grep -qx "drifts=0"'
  check "key again" grep -q '^changed=true' <(oxpanel-ctl sftp add-key pwa --key-file "$PWDIR/k.pub")
  check "key login works" bash -c 'for i in $(seq 1 40); do echo pwd | sftp $SSH_O -i "$PWDIR/k" -b - pwa@127.0.0.1 >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1'
  check "an open key session (2)" hold_key_session
  if [ "$LOGIND" = 1 ]; then
    check "remove-key --end-sessions ends it" bash -c 'oxpanel-ctl sftp remove-key pwa "$1" --end-sessions | grep -q remaining=0 && for i in $(seq 1 50); do pgrep -u pwa sshd >/dev/null || exit 0; sleep 0.2; done; exit 1' _ "$FPK"
  else
    check "remove-key --end-sessions" bash -c 'oxpanel-ctl sftp remove-key pwa "$1" --end-sessions | grep -q remaining=0' _ "$FPK"
  fi
  pkill -P "$HOLD" 2>/dev/null || true; kill "$HOLD" 2>/dev/null || true; wait "$HOLD" 2>/dev/null || true

  # Reconcile notices password state that differs from the record, both ways.
  check "a password set behind OxPanel's back is drift" bash -c 'printf "pwb:%s\n" "$PW" | chpasswd && oxpanel-ctl host reconcile | grep -q "kind=DRIFT_KIND_SFTP_ACCESS_DRIFT subject=pwb"'
  check "set-password pwa again" bash -c 'oxpanel-ctl sftp set-password pwa < "$PWDIR/pw" | grep -q "^password=set"'
  check "a recorded password that vanished is drift" bash -c 'printf "pwa:!!\n" | chpasswd -e && oxpanel-ctl host reconcile | grep -q "subject=pwa detail=.*set the password again"'
  check "a daemon restart removes the stray password; the lost one must be set again" bash -c 'systemctl restart oxpanel-daemon && test "$(getent shadow pwb | cut -d: -f2)" = "!!" && oxpanel-ctl host reconcile | grep -q "subject=pwa" && ! oxpanel-ctl host reconcile | grep -q "subject=pwb"'
  check "set it again: no drift" bash -c 'oxpanel-ctl sftp set-password pwa < "$PWDIR/pw" >/dev/null && oxpanel-ctl host reconcile | grep -qx "drifts=0"'

  # The host-wide switch.
  systemctl set-environment OXPANEL_SFTP_PASSWORDS=false; systemctl restart oxpanel-daemon
  check "with OXPANEL_SFTP_PASSWORDS=false host info says so" grep -q ' sftp_passwords=false ' <(oxpanel-ctl host info)
  check_not "and set-password is refused" bash -c 'oxpanel-ctl sftp set-password pwb < "$PWDIR/pw"'
  check "sshd offers no tenant password login" bash -c '/usr/sbin/sshd -T -C user=pwa,host=x,addr=127.0.0.1 | grep -qx "passwordauthentication no"'
  check "a recorded password is refused by sshd" pw_denied pwa "$PWDIR/pw"
  check "and reported" bash -c 'oxpanel-ctl host reconcile | grep -q "subject=pwa detail=.*forbids"'
  systemctl unset-environment OXPANEL_SFTP_PASSWORDS; systemctl restart oxpanel-daemon
  check "allowed again: the password works" pw_ok pwa "$PWDIR/pw"
  check "delete pwa (with a password)" grep -q '^deleted=true' <(oxpanel-ctl tenant delete pwa --remove-home)
  check "no shadow entry, chroot or mount left" bash -c '! getent shadow pwa && test ! -e /var/lib/oxpanel/sftp/pwa && ! findmnt -n /var/lib/oxpanel/sftp/pwa/home/pwa'
  check "delete pwb" grep -q '^deleted=true' <(oxpanel-ctl tenant delete pwb --remove-home)
  check "no drift after the password tests" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  rm -rf "$PWDIR"
else
  echo "skip - sshd or the sftp client is not installed"
fi

echo "== disk quotas"
if grep -q ' disk_quota=true ' <(oxpanel-ctl host info); then
  info_line="$(oxpanel-ctl host info | grep '^disk_quota_detail=')"; echo "$info_line"
  check "create tenant quotaa with 5M / 200 files" grep -q '^created=true' <(oxpanel-ctl tenant create quotaa --disk 5M --inodes 200)
  QUID="$(id -u quotaa)"; QFS="$(findmnt -no TARGET -T /home)"
  # ext4: xfs_quota in its mode for other file systems (-f), as the engine runs it.
  QXF=""; [ "$(findmnt -no FSTYPE -T /home)" = ext4 ] && QXF=-f
  check "the kernel holds the limit" bash -c 'xfs_quota $3 -x -c "report -u -n -N -b -i -L $1 -U $1" "$2" | grep -qE "^#$1 +[0-9]+ +5120 +5120 .* 200 +200 "' _ "$QUID" "$QFS" "$QXF"
  check "writing beyond the limit fails with EDQUOT" bash -c 'as_out="$(setpriv --reuid=quotaa --regid=quotaa --clear-groups -- dd if=/dev/zero of=/home/quotaa/big bs=1M count=8 2>&1)"; rc=$?; echo "$as_out" | tail -1; test $rc -ne 0 && grep -q "Disk quota exceeded" <<<"$as_out"'
  check "usage comes from the quota system and is at the limit" bash -c 'u="$(oxpanel-ctl tenant usage quotaa | sed -n "s/.* disk_usage=\([0-9]*\).*/\1/p")"; test "$u" -ge $((4 << 20)) && test "$u" -le $((5 << 20))'
  # Only the inode limit now (a shell redirection error would end `sh` itself, hence touch).
  check "too many files fail too" bash -c 'oxpanel-ctl tenant set-limits quotaa --inodes 200 >/dev/null && setpriv --reuid=quotaa --regid=quotaa --clear-groups -- sh -c "rm -f /home/quotaa/big; i=0; while [ \$i -lt 400 ]; do i=\$((i+1)); touch /home/quotaa/f\$i 2>/dev/null || { echo refused at file \$i; exit 0; }; done; exit 1"'
  check "no drift with quotas set" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  check "raising the limit through set-limits" grep -q '^changed=true' <(oxpanel-ctl tenant set-limits quotaa --disk 64M)
  check "the write now succeeds" setpriv --reuid=quotaa --regid=quotaa --clear-groups -- dd if=/dev/zero of=/home/quotaa/big bs=1M count=8 status=none
  if [ -x /usr/sbin/sshd ] && command -v sftp >/dev/null; then
    QDIR="$(mktemp -d /root/quota-it.XXXXXX)"
    ssh-keygen -q -t ed25519 -N '' -f "$QDIR/k"
    head -c $((12 << 20)) /dev/zero > "$QDIR/blob"
    check "set-limits back to 16M" grep -q '^changed=true' <(oxpanel-ctl tenant set-limits quotaa --disk 16M)
    oxpanel-ctl sftp add-key quotaa --key-file "$QDIR/k.pub" >/dev/null
    QSFTP="sftp -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o LogLevel=ERROR -i $QDIR/k -b - quotaa@127.0.0.1"
    check "the quota tenant logs in over SFTP" bash -c 'for i in $(seq 1 40); do echo pwd | $1 >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1' _ "$QSFTP"
    check "an SFTP upload beyond the limit fails with a quota error" bash -c 'out="$(echo "put $2/blob big2" | $1 2>&1)"; rc=$?; echo "$out" | tail -2; test $rc -ne 0 && grep -qiE "quota|failure" <<<"$out"' _ "$QSFTP" "$QDIR"
    rm -rf "$QDIR"
  fi
  check "dropping the limit" grep -q '^changed=true' <(oxpanel-ctl tenant set-limits quotaa)
  check "the kernel limit is gone" bash -c '! xfs_quota $3 -x -c "report -u -n -N -b -i -L $1 -U $1" "$2" | grep -qE "^#$1 +[0-9]+ +[1-9]"' _ "$QUID" "$QFS" "$QXF"
  check "delete quotaa" grep -q '^deleted=true' <(oxpanel-ctl tenant delete quotaa --remove-home)
else
  echo "info - $(oxpanel-ctl host info | grep '^disk_quota_detail=')"
  out="$(oxpanel-ctl tenant create quotab --disk 1G 2>&1 || true)"; echo "$out"
  check "a disk limit is refused, saying what to do" bash -c 'grep -q "FailedPrecondition" <<<"$1" && grep -q "uquota" <<<"$1"' _ "$out"
  check_not "and nothing was created" id quotab
fi

echo "== databases (MariaDB)"
if [ -x /usr/bin/mariadb ] && systemctl cat mariadb.service >/dev/null 2>&1 && rpm -q php-mysqlnd >/dev/null 2>&1; then
  if ! systemctl -q is-active mariadb; then
    # What docs/HANDBOOK.md §3.5 tells the operator to do (the acceptance VM ran it in phase 10).
    systemctl enable --now mariadb
    mariadb --no-defaults --user=root <<'SQL'
DELETE FROM mysql.global_priv WHERE User='';
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';
DROP DATABASE IF EXISTS test;
FLUSH PRIVILEGES;
SQL
    printf '[mysqld]\nskip-networking\n' > /etc/my.cnf.d/oxpanel-local.cnf
    systemctl restart mariadb
  fi
  rootsql() { mariadb --no-defaults --user=root --batch --raw --skip-column-names -e "$1"; }
  # $1 user, $2 password, $3 SQL: as the tenant's database user, over the socket.
  usersql() { MYSQL_PWD="$2" mariadb --no-defaults --protocol=socket --user="$1" --batch --skip-column-names -e "$3"; }
  export -f rootsql usersql
  check "host info reports MariaDB" grep -qE '^database_engine=mariadb available=true version=10\.' <(oxpanel-ctl host info)
  check "MariaDB does not listen on the network" bash -c '! ss -ltnp 2>/dev/null | grep -q mariadbd'
  oxpanel-ctl tenant create carol >/dev/null
  oxpanel-ctl tenant create dave >/dev/null
  DBPW='Carol-DB-pass-4711'
  DAVEPW="it's \"quoted\" \\ ; -- DROP"

  # Watch argv of every process and MariaDB's process list while passwords travel.
  : > /root/db-ps.log
  ( while :; do ps -eo args >> /root/db-ps.log; rootsql 'SELECT IFNULL(INFO, "") FROM information_schema.PROCESSLIST' >> /root/db-ps.log 2>/dev/null; sleep 0.05; done ) &
  watcher=$!
  out="$(oxpanel-ctl db create carol_wp --tenant carol)"
  check "database created" bash -c 'grep -q "^created=true" <<<"$1" && grep -q "database=carol_wp tenant=carol engine=mariadb" <<<"$1"' _ "$out"
  check "replay is idempotent" grep -q '^created=false' <(oxpanel-ctl db create carol_wp --tenant carol)
  check "the database exists on the server" grep -qx carol_wp <(rootsql 'SHOW DATABASES')
  out="$(printf '%s\n' "$DBPW" | oxpanel-ctl db user-create carol_app --tenant carol)"
  check "database user created (password on stdin)" grep -q '^created=true' <<<"$out"
  check "the account is local only, with a connection limit" test "$(rootsql "SELECT Host, max_user_connections FROM mysql.user WHERE User='carol_app'")" = "localhost	25"
  check "the account holds no global privilege" test "$(rootsql "SELECT COUNT(*) FROM information_schema.USER_PRIVILEGES WHERE GRANTEE = \"'carol_app'@'localhost'\" AND PRIVILEGE_TYPE <> 'USAGE'")" = 0
  check "grant on the tenant's own database" grep -q '^changed=true' <(oxpanel-ctl db grant carol_app carol_wp)
  check "the grant pattern escapes _ (no wildcard)" grep -qF 'ON `carol\_wp`.*' <(rootsql "SHOW GRANTS FOR 'carol_app'@'localhost'")
  check "no GRANT OPTION, FILE, SUPER or PROCESS" bash -c '! rootsql "SHOW GRANTS FOR '"'"'carol_app'"'"'@'"'"'localhost'"'"'" | grep -qE "GRANT OPTION|FILE|SUPER|PROCESS|ALL PRIVILEGES"'
  oxpanel-ctl db create dave_wp --tenant dave >/dev/null
  printf '%s\n' "$DAVEPW" | oxpanel-ctl db user-create dave_app --tenant dave >/dev/null
  oxpanel-ctl db grant dave_app dave_wp >/dev/null
  check "a password full of SQL metacharacters works" test "$(usersql dave_app "$DAVEPW" 'SELECT CURRENT_USER()')" = "dave_app@localhost"
  printf '%s\n' "$DBPW-changed" | oxpanel-ctl db user-passwd carol_app >/dev/null
  check "password change takes effect" test "$(usersql carol_app "$DBPW-changed" 'SELECT 1')" = 1
  check_not "the old password no longer works" usersql carol_app "$DBPW" 'SELECT 1'
  printf '%s\n' "$DBPW" | oxpanel-ctl db user-passwd carol_app >/dev/null
  # The requests above can finish within a few watcher rounds; let it complete
  # some more (at most 10 s) so the sanity check below measures the watcher,
  # not how fast the daemon was.
  for _ in $(seq 1 100); do [ "$(grep -c '^COMMAND$' /root/db-ps.log)" -ge 6 ] && break; sleep 0.1; done
  kill "$watcher"; wait "$watcher" 2>/dev/null || true
  echo "info - the watcher captured $(wc -l < /root/db-ps.log) lines, $(grep -c '^COMMAND$' /root/db-ps.log) process listings"
  check "watcher saw processes and MariaDB statements" test "$(wc -l < /root/db-ps.log)" -gt 100
  check "no password in any process argv or the MariaDB process list" bash -c '! grep -qF -e "$1" -e "Carol-DB-pass" -e "quoted" /root/db-ps.log' _ "$DAVEPW"
  check "no password and no password hash in the daemon journal" bash -c '! journalctl -u oxpanel-daemon --no-pager | grep -qE "Carol-DB-pass|quoted|\*[0-9A-F]{40}"'

  check "user sees only its own database" test "$(usersql carol_app "$DBPW" 'SHOW DATABASES' | grep -v information_schema)" = carol_wp
  check_not "user cannot read mysql.*" usersql carol_app "$DBPW" 'SELECT User FROM mysql.user'
  check_not "user cannot reach another tenant's database" usersql carol_app "$DBPW" 'CREATE TABLE dave_wp.x (i INT)'
  check_not "user cannot create a database next to its own" usersql carol_app "$DBPW" 'CREATE DATABASE carolXwp'
  check "user cannot read files" test "$(usersql carol_app "$DBPW" "SELECT LOAD_FILE('/etc/passwd') IS NULL")" = 1
  check_not "user cannot hand out access" usersql carol_app "$DBPW" "GRANT SELECT ON carol_wp.* TO 'dave_app'@'localhost'"
  check_not "grant across tenants is refused" oxpanel-ctl db grant carol_app dave_wp
  for bad in 'carol_wp`; DROP DATABASE mysql; --' "carol_wp'; DROP USER 'root'@'localhost'; --" 'carol_w%' 'carol\_wp' 'mysql' 'dave_x' 'carol_' 'carol_WP'; do
    check_not "hostile name refused: $bad" oxpanel-ctl db create "$bad" --tenant carol
    check_not "hostile user name refused: $bad" bash -c 'printf "%s\n" "$2" | oxpanel-ctl db user-create "$1" --tenant carol' _ "$bad" "$DBPW"
    check_not "hostile grant refused: $bad" oxpanel-ctl db grant carol_app "$bad"
  done
  check "the server's own schemas are intact" test "$(rootsql "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME IN ('mysql','information_schema','performance_schema')")" = 3
  check "no unrecorded object was created" test "$(rootsql "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'carol%'")" = 1
  check_not "short passwords are refused by the engine" bash -c 'printf "short\n" | oxpanel-ctl db user-create carol_two --tenant carol'
  rootsql "CREATE DATABASE carol_legacy"
  check_not "a database OxPanel did not create is never adopted" oxpanel-ctl db create carol_legacy --tenant carol
  check "nor dropped" bash -c 'oxpanel-ctl db delete carol_legacy | grep -q "^deleted=false" && rootsql "SHOW DATABASES" | grep -qx carol_legacy'
  check "an unrecorded object with a tenant prefix is drift" bash -c 'oxpanel-ctl host reconcile | grep -q "kind=DRIFT_KIND_ORPHAN_DATABASE_OBJECT subject=carol_legacy"'
  rootsql "DROP DATABASE carol_legacy"
  check "databases are not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

  echo "-- a PHP site using its database"
  oxpanel-ctl vhost set db.test --tenant carol --php >/dev/null
  as_user carol sh -c 'cat > /home/carol/public_html/index.php' <<PHP
<?php
mysqli_report(MYSQLI_REPORT_OFF);
\$db = @new mysqli('localhost', 'carol_app', '$DBPW', 'carol_wp', 0, '/var/lib/mysql/mysql.sock');
if (\$db->connect_errno) { echo 'connect-failed ', \$db->connect_errno, ' ', \$db->connect_error; exit; }
\$db->query('CREATE TABLE IF NOT EXISTS notes (id INT AUTO_INCREMENT PRIMARY KEY, body VARCHAR(64))');
\$db->query("INSERT INTO notes (body) VALUES ('hello')");
\$r = \$db->query("SELECT body FROM notes WHERE body = 'hello' LIMIT 1");
\$read = (\$r && \$r->fetch_row()[0] === 'hello') ? 'ok' : 'failed';
\$other = @\$db->select_db('dave_wp') ? 'OPEN' : 'denied';
\$sys = @\$db->query('SELECT User FROM mysql.user') ? 'OPEN' : 'denied';
echo "write+read=\$read other=\$other mysql=\$sys";
PHP
  check "PHP writes and reads its own database, and nothing else" body_eventually db.test / "write+read=ok other=denied mysql=denied"
  check "rows written by PHP are in the tenant's database" test "$(rootsql 'SELECT COUNT(*) > 0 FROM carol_wp.notes')" = 1
  check "database size is reported" bash -c 'oxpanel-ctl db list --tenant carol | grep -qE "^database=carol_wp tenant=carol engine=mariadb size=[1-9][0-9]* "'

  echo "-- an application connecting to the database socket"
  oxpanel-ctl vhost set dbapp.test --tenant carol --app python --app-root apps/dbapp --app-entry main.py >/dev/null
  as_user carol sh -c 'cat > /home/carol/apps/dbapp/main.py' <<'PY'
import os, socket
from http.server import BaseHTTPRequestHandler
from socketserver import UnixStreamServer

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect('/var/lib/mysql/mysql.sock')
            greeting = 'ok' if b'MariaDB' in s.recv(256) else 'unexpected'
            s.close()
        except OSError as e:
            greeting = 'failed:' + type(e).__name__
        body = f"db-greeting={greeting}".encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

UnixStreamServer(os.environ['PORT'], Handler).serve_forever()
PY
  oxpanel-ctl vhost restart-app dbapp.test >/dev/null
  check "an application (its own SELinux domain) reaches the MariaDB socket" body_eventually dbapp.test / "db-greeting=ok"
  oxpanel-ctl vhost remove dbapp.test >/dev/null

  echo "-- suspension, reconcile, lifecycle"
  usersql carol_app "$DBPW" 'SELECT SLEEP(30)' >/dev/null 2>&1 &
  sleeper=$!
  sleep 0.5
  oxpanel-ctl tenant suspend carol >/dev/null
  check_not "suspension locks the tenant's database accounts" usersql carol_app "$DBPW" 'SELECT 1'
  check "the server says why" grep -q 'locked' <(usersql carol_app "$DBPW" 'SELECT 1' 2>&1 || true)
  check "suspension ends open sessions" bash -c 'for i in $(seq 1 50); do kill -0 "$1" 2>/dev/null || exit 0; sleep 0.1; done; exit 1' _ "$sleeper"
  check "other tenants' accounts stay unlocked" test "$(usersql dave_app "$DAVEPW" 'SELECT 1')" = 1
  check "a suspended tenant is not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  oxpanel-ctl tenant resume carol >/dev/null
  check "resume unlocks them" test "$(usersql carol_app "$DBPW" 'SELECT 1')" = 1
  rootsql "GRANT FILE ON *.* TO 'carol_app'@'localhost'; GRANT SELECT ON \`dave\\_wp\`.* TO 'carol_app'@'localhost'"
  out="$(oxpanel-ctl host reconcile || true)"
  check "reconcile reports privileges added by hand" bash -c 'grep -q "kind=DRIFT_KIND_DATABASE_PRIVILEGE_DRIFT subject=carol_app .*global privileges: FILE" <<<"$1" && grep -q "SELECT on .dave" <<<"$1"' _ "$out"
  check "reconcile exits 3 on drift" bash -c 'oxpanel-ctl host reconcile >/dev/null; test $? -eq 3'
  rootsql "REVOKE FILE ON *.* FROM 'carol_app'@'localhost'; REVOKE SELECT ON \`dave\\_wp\`.* FROM 'carol_app'@'localhost'"
  rootsql "DROP USER 'dave_app'@'localhost'"
  check "a missing account is drift" grep -q 'kind=DRIFT_KIND_DATABASE_USER_MISSING subject=dave_app' <(oxpanel-ctl host reconcile || true)
  printf '%s\n' "$DAVEPW" | oxpanel-ctl db user-passwd dave_app >/dev/null
  check "setting the password re-creates it with its grants" test "$(usersql dave_app "$DAVEPW" 'SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = "dave_wp"')" = 1
  check "no drift after healing" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  check_not "a tenant with databases cannot be deleted" oxpanel-ctl tenant delete dave
  check "deleting a database revokes it and moves it to the trash" bash -c 'oxpanel-ctl db delete dave_wp | grep -q "^deleted=true trash_id=t" && ! rootsql "SHOW DATABASES" | grep -qx dave_wp && oxpanel-ctl db user-list --tenant dave | grep -q "databases=- "'
  check "deleting a user drops the account" bash -c 'oxpanel-ctl db user-delete dave_app | grep -q "^deleted=true" && test "$(rootsql "SELECT COUNT(*) FROM mysql.user WHERE User=\"dave_app\"")" = 0'
  oxpanel-ctl vhost remove db.test >/dev/null
  oxpanel-ctl db user-delete carol_app >/dev/null
  oxpanel-ctl db delete carol_wp >/dev/null
  check_not "a tenant with a database in its trash cannot be deleted" oxpanel-ctl tenant delete dave
  oxpanel-ctl db trash-purge carol >/dev/null
  oxpanel-ctl db trash-purge dave >/dev/null
  check "tenants without databases can be deleted" bash -c 'oxpanel-ctl tenant delete carol --remove-home | grep -q "^deleted=true" && oxpanel-ctl tenant delete dave --remove-home | grep -q "^deleted=true"'
  check "nothing of the tenants is left on the server" test "$(rootsql "SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'carol%' OR SCHEMA_NAME LIKE 'dave%') + (SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'carol%' OR User LIKE 'dave%')")" = 0
  check "no drift after database teardown" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
else
  echo "skip - MariaDB or php-mysqlnd not installed"
fi

echo "== backups and restores"
BK=/var/lib/oxpanel-backups
# The backup id and job id of the job a `backup create|restore|job` printed.
backup_of() { sed -n 's/^job=[^ ]* .* backup=\([^ ]*\) .*/\1/p' <<<"$1" | tail -1; }
job_of() { sed -n 's/^job=\([^ ]*\) .*/\1/p' <<<"$1" | tail -1; }
backup_ids() { oxpanel-ctl backup list "$1" | sed -n 's/^backup=\([^ ]*\) .*/\1/p'; }
# Size and SHA-256 of a member as the engine recorded them.
recorded() { python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); m=[m for m in r["members"] if m["kind"]=="home"][0]; print(m["size_bytes"], m["sha256"])' "/var/lib/oxpanel/backups/$1.json"; }
on_disk() { echo "$(stat -c %s "$1") $(sha256sum "$1" | cut -d' ' -f1)"; }
check "backup store is root-only" test "$(stat -c '%U:%G %a' "$BK")" = "root:root 700"
check "host info reports the backup store" grep -q ' backup_keep=7' <(oxpanel-ctl host info)
check_not "a backup of an unknown tenant is refused" oxpanel-ctl backup create nosuchtenant
check_not "a malformed backup id is refused" oxpanel-ctl backup restore alice '../b1731500000123'

echo "-- reading the home happens as the tenant"
as_user alice sh -c 'mkfifo /home/alice/fifo; truncate -s 10G /home/alice/sparse.img; mkdir -p /home/alice/.cache; echo cached > /home/alice/.cache/junk'
# What a tenant cannot plant itself, root plants: a file it may not read, a
# hard link to /etc/shadow, a device node.
echo root-only-secret-marker > /home/alice/root-secret; chmod 600 /home/alice/root-secret
hardlinked=0; if ln /etc/shadow /home/alice/shadow-hardlink 2>/dev/null; then hardlinked=1; fi
# (Containers without CAP_MKNOD cannot plant the node; the VM can.)
noded=0; if mknod /home/alice/null-dev c 1 3 2>/dev/null; then noded=1; fi
rc=0; out="$(timeout 300 oxpanel-ctl backup create alice --wait)" || rc=$?
echo "$out" | tail -3
check "a backup over a FIFO, a device node and unreadable files completes" test "$rc" -eq 0
HOSTILE="$(backup_of "$out")"
A="$BK/alice/$HOSTILE/home.tar.gz"
tar -tvzf "$A" > /root/listing.txt
check "a symlink to /etc/shadow is stored as a symlink" grep -q '^l.* \./public_html/shadow -> /etc/shadow$' /root/listing.txt
check "a FIFO is stored as a FIFO, never opened" grep -q '^p.* \./fifo$' /root/listing.txt
if [ "$noded" = 1 ]; then
  check "a device node is stored as a node, never read" grep -q '^c.* \./null-dev$' /root/listing.txt
fi
check "a file the tenant cannot read is not archived" bash -c '! grep -q " \./root-secret$" /root/listing.txt'
if [ "$hardlinked" = 1 ]; then
  check "a hard link to /etc/shadow is not archived" bash -c '! grep -q "shadow-hardlink" /root/listing.txt'
fi
check "no content of /etc/shadow or the root-only file in the archive" bash -c '! tar -xzOf "$1" --exclude=./sparse.img --exclude=./fifo --exclude=./null-dev 2>/dev/null | grep -aqE "^root:|root-only-secret-marker"' _ "$A"
check "a 10 GiB sparse file costs almost nothing" test "$(stat -c %s "$A")" -lt 10485760
check "download caches are left out" bash -c '! grep -q "\./\.cache" /root/listing.txt'
check "the tenant's skipped files are reported in the job output" grep -q 'root-secret' <<<"$out"
rm -f /home/alice/fifo /home/alice/sparse.img /home/alice/root-secret /home/alice/shadow-hardlink /home/alice/null-dev
rm -rf /home/alice/.cache
check "the hostile-home backup can be deleted" grep -q '^deleted=true' <(oxpanel-ctl backup delete alice "$HOSTILE")
check "and its directory is gone" test ! -e "$BK/alice/$HOSTILE"

echo "-- round trip: a static site and a PHP site"
as_user alice sh -c 'echo original-static > /home/alice/public_html/backup.html; printf nl > "/home/alice/public_html/new
line.txt"'
check "PHP site for bob" grep -q '^changed=true' <(oxpanel-ctl vhost set bkphp.test --tenant bob --php)
as_user bob sh -c 'echo "<?php echo \"php-\" . \"original\";" > /home/bob/public_html/index.php'
check "the PHP site serves" body_eventually bkphp.test / php-original
# Applications whose dependencies are not in the backup.
check "Node.js app for bob" grep -q '^changed=true' <(oxpanel-ctl vhost set bknode.test --tenant bob --app node)
check "Python app for bob" grep -q '^changed=true' <(oxpanel-ctl vhost set bkpy.test --tenant bob --app python)
as_user bob sh -c 'mkdir -p /home/bob/apps/greet && echo "{\"name\":\"greet\",\"version\":\"1.0.0\",\"main\":\"index.js\"}" > /home/bob/apps/greet/package.json && echo "module.exports = () => \"greet-from-node-modules\";" > /home/bob/apps/greet/index.js'
as_user bob sh -c 'echo "{\"name\":\"bknode\",\"version\":\"1.0.0\",\"private\":true,\"dependencies\":{\"greet\":\"file:../greet\"}}" > /home/bob/apps/bknode.test/package.json'
as_user bob sh -c 'cat > /home/bob/apps/bknode.test/app.js' <<'JS'
const greet = require('greet');
require('http').createServer((q, r) => r.end(`${greet()} url=${q.url}`)).listen(process.env.PORT);
JS
as_user bob sh -c 'cat > /home/bob/apps/bkpy.test/app.py' <<'PY'
import os, sys
from http.server import BaseHTTPRequestHandler
from socketserver import UnixStreamServer
class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"py venv={int(sys.prefix != sys.base_prefix)} url={self.path}".encode()
        self.send_response(200); self.send_header('Content-Length', str(len(body))); self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
UnixStreamServer(os.environ['PORT'], Handler).serve_forever()
PY
as_user bob sh -c ': > /home/bob/apps/bkpy.test/requirements.txt'
check "npm installs the local dependency into node_modules" grep -q '^succeeded=true' <(oxpanel-ctl vhost install-deps bknode.test)
check "pip runs in the virtualenv" grep -q '^succeeded=true' <(oxpanel-ctl vhost install-deps bkpy.test)
check "the Node.js app answers, using node_modules" body_eventually bknode.test /a "greet-from-node-modules url=/a"
check "the Python app answers from its virtualenv" body_eventually bkpy.test /a "py venv=1 url=/a"
out="$(timeout 300 oxpanel-ctl backup create alice --wait)" || true; echo "$out" | tail -1
check "backup of alice succeeds" grep -q 'state=JOB_STATE_SUCCEEDED' <<<"$out"
A1="$(backup_of "$out")"
out="$(timeout 300 oxpanel-ctl backup create bob --wait)" || true; echo "$out" | tail -1
check "backup of bob succeeds" grep -q 'state=JOB_STATE_SUCCEEDED' <<<"$out"
B1="$(backup_of "$out")"
check "the archive contains no node_modules" bash -c '! tar -tzf "$1" | grep -q node_modules' _ "$BK/bob/$B1/home.tar.gz"
check "the archive contains no virtualenv" bash -c '! tar -tzf "$1" | grep -qE "/\.venv/|pyvenv\.cfg"' _ "$BK/bob/$B1/home.tar.gz"
check "the manifest names what was left out" bash -c 'grep -q "\"apps/bknode.test/node_modules\"" "$1" && grep -q "\"apps/bkpy.test/.venv\"" "$1" && grep -q "pyvenv.cfg" "$1"' _ "$BK/bob/$B1/manifest.json"
check "the listing counts what was left out" grep -qE "^backup=$B1 .* excluded=[2-9][0-9]*$" <(oxpanel-ctl backup list bob)
# Lose both, as a re-installed server would.
rm -rf /home/bob/apps/bknode.test/node_modules /home/bob/apps/bkpy.test/.venv
check "listed READY with its members and sites" grep -q "^backup=$A1 tenant=alice state=BACKUP_STATE_READY .* domains=[^ ]*example.test[^ ]* members=home:home.tar.gz:[0-9]*,records:records.json:[0-9]* excluded=[0-9]*$" <(oxpanel-ctl backup list alice)
check "archive, manifest and records are root-only" bash -c 'test "$(stat -c "%U %a" "$1"/home.tar.gz "$1"/manifest.json "$1"/records.json | sort -u)" = "root 600" && test "$(stat -c "%U %a" "$1")" = "root 700"' _ "$BK/alice/$A1"
check "no worker leftovers in the backup" test "$(ls "$BK/alice/$A1" | tr '\n' ' ')" = "home.tar.gz manifest.json records.json "
check "the checksum on record is the archive's" test "$(recorded "$A1")" = "$(on_disk "$BK/alice/$A1/home.tar.gz")"
check "the manifest lists the checksum" grep -q "$(recorded "$A1" | cut -d' ' -f2)" "$BK/alice/$A1/manifest.json"
check "the records member describes the tenant and its sites" bash -c 'grep -q "\"username\": \"alice\"" "$1" && grep -q example.test "$1"' _ "$BK/alice/$A1/records.json"
check_not "the tenant cannot list the backup store" as_user alice ls "$BK"
check_not "the tenant cannot read its own archive" as_user alice cat "$BK/alice/$A1/home.tar.gz"
check_not "another tenant cannot read it either" as_user bob cat "$BK/alice/$A1/home.tar.gz"
check "backups are not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

echo "-- downloading a backup (ReadBackupMember, 1 MiB at a time)"
DL="$(mktemp -d /root/backup-dl.XXXXXX)"
check "the archive downloads to a file" grep -q '^bytes=[1-9][0-9]*$' <(oxpanel-ctl backup download alice "$A1" home.tar.gz -o "$DL/home.tar.gz")
check "its SHA-256 is the manifest's" grep -q "\"sha256\": \"$(sha256sum "$DL/home.tar.gz" | cut -d' ' -f1)\"" "$BK/alice/$A1/manifest.json"
check "it is byte for byte the stored archive" cmp -s "$DL/home.tar.gz" "$BK/alice/$A1/home.tar.gz"
check "the records member downloads to standard output" bash -c 'oxpanel-ctl backup download alice "$1" records.json | cmp -s - "$2"' _ "$A1" "$BK/alice/$A1/records.json"
check "manifest.json downloads too" bash -c 'oxpanel-ctl backup download alice "$1" manifest.json | cmp -s - "$2"' _ "$A1" "$BK/alice/$A1/manifest.json"
check_not "an existing output file is never overwritten" oxpanel-ctl backup download alice "$A1" home.tar.gz -o "$DL/home.tar.gz"
check "another tenant's backup is NOT_FOUND" grep -q 'NotFound' <(oxpanel-ctl backup download bob "$A1" home.tar.gz 2>&1 || true)
check "a path-like member is refused (INVALID_ARGUMENT)" grep -q 'InvalidArgument.*member' <(oxpanel-ctl backup download alice "$A1" ../../../etc/shadow 2>&1 || true)
check "a file that is not a member is refused" grep -q 'InvalidArgument.*member' <(oxpanel-ctl backup download alice "$A1" other.tar.gz 2>&1 || true)
oxpanel-ctl backup download alice "$A1" nope.tar.gz -o "$DL/x" >/dev/null 2>&1 || true
check "a refused download leaves no partial file" test ! -e "$DL/x"
rm -rf "$DL"

as_user alice sh -c 'echo changed > /home/alice/public_html/backup.html; rm -f "/home/alice/public_html/new
line.txt"; echo extra > /home/alice/public_html/added-later.html'
as_user bob sh -c 'echo "<?php echo \"php-modified\";" > /home/bob/public_html/index.php'
check "the static change is live" body_eventually example.test /backup.html changed
check "the PHP change is live" body_eventually bkphp.test / php-modified
check_not "a restore must say what happens to existing files" oxpanel-ctl backup restore alice "$A1"
check_not "and cannot say both" oxpanel-ctl backup restore alice "$A1" --overwrite --keep-existing
out="$(timeout 300 oxpanel-ctl backup restore alice "$A1" --keep-existing --wait)" || true; echo "$out" | tail -2
check "restore of alice keeping existing files succeeds" grep -q 'kind=JOB_KIND_RESTORE .* state=JOB_STATE_SUCCEEDED' <<<"$out"
check "it reports restored and skipped entries" grep -qE '^restored_entries=[1-9][0-9]* skipped_entries=[1-9][0-9]*$' <<<"$out"
check "a file changed since the backup is kept" body_eventually example.test /backup.html changed
check "a deleted file comes back (keep)" test -f "/home/alice/public_html/new
line.txt"
rm -f "/home/alice/public_html/new
line.txt"
out="$(timeout 300 oxpanel-ctl backup restore alice "$A1" --overwrite --wait)" || true; echo "$out" | tail -2
check "restore of alice overwriting succeeds" grep -q 'kind=JOB_KIND_RESTORE .* state=JOB_STATE_SUCCEEDED' <<<"$out"
check "nothing is reported skipped when overwriting" grep -qE '^restored_entries=[1-9][0-9]* skipped_entries=0$' <<<"$out"
check "the static site serves the original again" body_eventually example.test /backup.html original-static
check "a deleted file comes back (overwrite), even with a newline in its name" test -f "/home/alice/public_html/new
line.txt"
check "files newer than the backup stay" test -f /home/alice/public_html/added-later.html
check "restored files belong to the tenant" test "$(stat -c %U /home/alice/public_html/backup.html)" = alice
check "the home is still private" test "$(stat -c '%U:%G' /home/alice)" = "alice:alice"
check "the home still admits only the web server" grep -q '^user:nginx:--x' <(getfacl -p /home/alice 2>/dev/null)
if selinuxenabled 2>/dev/null; then
  check "SELinux: restored site files carry the web-content label" grep -q 'httpd_sys_content_t' <(ls -Z /home/alice/public_html/backup.html)
fi
out="$(timeout 300 oxpanel-ctl backup restore bob "$B1" --overwrite --wait)" || true; echo "$out" | tail -4
check "restore of bob succeeds" grep -q 'state=JOB_STATE_SUCCEEDED' <<<"$out"
check "the PHP site serves the original again" body_eventually bkphp.test / php-original
check "bob's PHP pool runs again" systemctl -q is-active oxpanel-php-bob.service
check "the restore reports both applications rebuilt" bash -c 'grep -q "^site=bknode.test dependencies_ok=true " <<<"$1" && grep -q "^site=bkpy.test dependencies_ok=true " <<<"$1"' _ "$out"
check "node_modules was reinstalled as the tenant" test "$(stat -c %U /home/bob/apps/bknode.test/node_modules)" = bob
check "the virtualenv was recreated as the tenant" test "$(stat -c %U /home/bob/apps/bkpy.test/.venv/bin/python)" = bob
check "the Node.js app answers again" body_eventually bknode.test /b "greet-from-node-modules url=/b"
check "the Python app answers again" body_eventually bkpy.test /b "py venv=1 url=/b"

echo "-- one tenant's backup is not another's"
check_not "bob cannot be restored from alice's backup" oxpanel-ctl backup restore bob "$A1" --overwrite
check "the refusal is NOT_FOUND" grep -q 'NotFound' <(oxpanel-ctl backup restore bob "$A1" --overwrite 2>&1 || true)
check "bob cannot delete alice's backup" grep -q '^deleted=false' <(oxpanel-ctl backup delete bob "$A1")
check "alice's backup is still there" test -f "$BK/alice/$A1/manifest.json"
check "bob's listing shows only bob's backup" test "$(backup_ids bob)" = "$B1"

echo "-- integrity"
cp -p "$BK/alice/$A1/home.tar.gz" /root/good.tar.gz
as_user alice sh -c 'echo after-damage > /home/alice/public_html/backup.html'
printf x >> "$BK/alice/$A1/home.tar.gz"
check "a grown archive is drift" grep -q 'BACKUP_ARCHIVE_MODIFIED' <(oxpanel-ctl host reconcile || true)
rc=0; out="$(timeout 300 oxpanel-ctl backup restore alice "$A1" --overwrite --wait)" || rc=$?
check "a corrupted archive is refused (exit 5)" test "$rc" -eq 5
check "and says so" grep -q 'archive is damaged' <<<"$out"
truncate -s 100 "$BK/alice/$A1/home.tar.gz"
rc=0; out="$(timeout 300 oxpanel-ctl backup restore alice "$A1" --overwrite --wait)" || rc=$?
check "a truncated archive is refused" bash -c 'test "$1" -eq 5 && grep -q "archive is damaged" <<<"$2"' _ "$rc" "$out"
check "nothing was restored from a damaged archive" test "$(cat /home/alice/public_html/backup.html)" = after-damage
check "the site is back in service after a refused restore" body_eventually example.test /backup.html after-damage
cp -p /root/good.tar.gz "$BK/alice/$A1/home.tar.gz"

echo "-- restoring a hostile archive (as if made from a compromised site)"
python3 - "$BK/alice/$A1/home.tar.gz" <<'PY'
import io, sys, tarfile
def add(t, name, data=b"pwned\n", **kw):
    i = tarfile.TarInfo(name); i.size = len(data)
    for k, v in kw.items(): setattr(i, k, v)
    t.addfile(i, io.BytesIO(data) if i.isreg() else None)
with tarfile.open(sys.argv[1], "w:gz", format=tarfile.GNU_FORMAT) as t:
    add(t, "./hostile-ok.txt", b"extracted\n", mode=0o644)
    add(t, "/etc/oxpanel-evil-abs", mode=0o644)
    add(t, "../../../etc/oxpanel-evil-dotdot", mode=0o644)
    add(t, "./esc", type=tarfile.SYMTYPE, linkname="/etc", size=0)
    add(t, "./esc/oxpanel-evil-link", mode=0o644)
    add(t, "./tobob", type=tarfile.SYMTYPE, linkname="/home/bob", size=0)
    add(t, "./tobob/pwned", mode=0o644)
    add(t, "./suid", b"#!/bin/sh\n", mode=0o4755)
    add(t, "./sgid", b"#!/bin/sh\n", mode=0o2755)
    add(t, "./dev-null", type=tarfile.CHRTYPE, devmajor=1, devminor=3, size=0, mode=0o666)
    add(t, "./hl", type=tarfile.LNKTYPE, linkname="/etc/shadow", size=0)
    add(t, "./rootowned", b"root\n", uid=0, gid=0, uname="root", gname="root", mode=0o644)
PY
python3 - "/var/lib/oxpanel/backups/$A1.json" "$BK/alice/$A1/home.tar.gz" <<'PY'
import hashlib, json, os, sys
rec, archive = sys.argv[1], sys.argv[2]
r = json.load(open(rec))
for m in r["members"]:
    if m["kind"] == "home":
        m["size_bytes"] = os.path.getsize(archive)
        m["sha256"] = hashlib.sha256(open(archive, "rb").read()).hexdigest()
json.dump(r, open(rec, "w"), indent=2)
PY
for mode in --keep-existing --overwrite; do
  rc=0; out="$(timeout 300 oxpanel-ctl backup restore alice "$A1" "$mode" --wait)" || rc=$?
  echo "$out" | tail -4
  check "the restore reports the refused members (exit 5) ($mode)" test "$rc" -eq 5
  check "the harmless member was restored, as the tenant ($mode)" test "$(stat -c '%U' /home/alice/hostile-ok.txt)" = alice
  check "an absolute path stays inside the home ($mode)" bash -c 'test ! -e /etc/oxpanel-evil-abs && test -f /home/alice/etc/oxpanel-evil-abs'
  check "a '..' path is not extracted ($mode)" test ! -e /etc/oxpanel-evil-dotdot
  check "nothing is written through a symlink to /etc ($mode)" test ! -e /etc/oxpanel-evil-link
  check "nothing is written through a symlink into another home ($mode)" test ! -e /home/bob/pwned
  check "no set-uid file ($mode)" bash -c 'test ! -u /home/alice/suid'
  check "no set-gid file ($mode)" bash -c 'test ! -g /home/alice/sgid'
  check "no device node ($mode)" bash -c 'test ! -c /home/alice/dev-null'
  check "no hard link to /etc/shadow ($mode)" bash -c '! test /home/alice/hl -ef /etc/shadow'
  check "/etc/shadow is untouched ($mode)" test "$(stat -c '%U:%G %a' /etc/shadow)" = "root:root 0"
  check "a member owned by root is owned by the tenant ($mode)" test "$(stat -c '%U' /home/alice/rootowned)" = alice
  check "the site is back in service after a hostile restore ($mode)" body_eventually example.test /backup.html after-damage
  rm -rf /home/alice/hostile-ok.txt /home/alice/etc /home/alice/esc /home/alice/tobob /home/alice/suid /home/alice/sgid /home/alice/dev-null /home/alice/hl /home/alice/rootowned
done
check "the tampered backup is drift" grep -q "BACKUP_ARCHIVE_MODIFIED.*$A1\|subject=$A1" <(oxpanel-ctl host reconcile || true)
check "and can be deleted" grep -q '^deleted=true' <(oxpanel-ctl backup delete alice "$A1")

echo "-- the daemon killed during a backup; the worker killed during a backup"
as_user alice sh -c 'head -c 400M /dev/urandom > /home/alice/big.bin'
out="$(oxpanel-ctl backup create alice)" || true; J="$(job_of "$out")"; K="$(backup_of "$out")"
check "the job runs in its own unit" systemctl -q is-active "oxpanel-job-$J.service"
check "the job is charged to the tenant's slice" test "$(systemctl show -p Slice --value "oxpanel-job-$J.service")" = oxpanel-tenant-alice.slice
check "the archiver runs as the tenant, not root" bash -c 'for i in $(seq 1 50); do u="$(ps -o user= -C tar | sort -u | tr -d " ")"; [ -n "$u" ] && { [ "$u" = alice ]; exit; }; sleep 0.1; done; exit 1'
check "a repeated request returns the running job" grep -q "^started=false" <(oxpanel-ctl backup create alice)
check_not "a backup in flight cannot be restored yet" oxpanel-ctl backup restore alice "$K" --overwrite
check "listed as CREATING while it runs" grep -q "^backup=$K .*state=BACKUP_STATE_CREATING" <(oxpanel-ctl backup list alice)
systemctl kill -s SIGKILL oxpanel-daemon
check "the worker outlives the daemon" systemctl -q is-active "oxpanel-job-$J.service"
for i in $(seq 1 60); do systemctl -q is-active oxpanel-daemon && break; sleep 0.5; done
out="$(timeout 600 oxpanel-ctl backup job "$J" --wait)" || true; echo "$out" | tail -1
check "the restarted daemon finishes the backup" grep -q 'state=JOB_STATE_SUCCEEDED' <<<"$out"
check "it is complete and listed" grep -q "^backup=$K .*state=BACKUP_STATE_READY" <(oxpanel-ctl backup list alice)
check "and its checksum is right" test "$(recorded "$K")" = "$(on_disk "$BK/alice/$K/home.tar.gz")"
out="$(oxpanel-ctl backup create alice)" || true; J="$(job_of "$out")"; K2="$(backup_of "$out")"
sleep 1
systemctl kill -s SIGKILL "oxpanel-job-$J.service"
rc=0; out="$(timeout 300 oxpanel-ctl backup job "$J" --wait)" || rc=$?
echo "$out" | tail -1
check "a killed worker fails the job (exit 5)" test "$rc" -eq 5
check "and leaves no backup behind" bash -c '! oxpanel-ctl backup list alice | grep -q "^backup=$1 " && test ! -e "$2"' _ "$K2" "$BK/alice/$K2"
rm -f /home/alice/big.bin
check "delete the big backup" grep -q '^deleted=true' <(oxpanel-ctl backup delete alice "$K")

echo "-- retention, suspended tenants, deletion"
oxpanel-ctl tenant suspend foo-bar >/dev/null
out="$(timeout 300 oxpanel-ctl backup create foo-bar --wait)" || true
check "a suspended tenant can be backed up" grep -q 'state=JOB_STATE_SUCCEEDED' <<<"$out"
first="$(backup_of "$out")"
oxpanel-ctl tenant resume foo-bar >/dev/null
for i in $(seq 1 7); do timeout 300 oxpanel-ctl backup create foo-bar --wait >/dev/null; done
check "retention keeps the newest 7" test "$(backup_ids foo-bar | wc -l)" -eq 7
check "the oldest is gone, with its files" bash -c '! oxpanel-ctl backup list foo-bar | grep -q "^backup=$1 " && test ! -e "$2"' _ "$first" "$BK/foo-bar/$first"
check_not "a tenant with backups cannot be deleted" oxpanel-ctl tenant delete foo-bar --remove-home
check "the refusal says why" grep -q 'still has backups' <(oxpanel-ctl tenant delete foo-bar --remove-home 2>&1 || true)
mkdir -p "$BK/ghost/b0000000000001"
check "a directory without a record is drift" grep -q "ORPHAN_BACKUP_ARCHIVE subject=$BK/ghost/b0000000000001" <(oxpanel-ctl host reconcile || true)
rm -r "$BK/ghost"
echo "-- a final backup retained after the tenant is deleted"
as_user foo-bar sh -c 'echo final-marker > /home/foo-bar/final.txt'
check_not "a retention period over 12 months is refused" oxpanel-ctl backup create foo-bar --retain-months 13
out="$(timeout 300 oxpanel-ctl backup create foo-bar --retain-months 12 --wait)" || true
check "a final backup retained for 12 months" grep -q 'state=JOB_STATE_SUCCEEDED' <<<"$out"
FINAL="$(backup_of "$out")"
EARLY="$(backup_ids foo-bar | head -1)"
check "an existing backup can be retained too" grep -q "^backup=$EARLY .* retain_until=[1-9]" <(oxpanel-ctl backup retain foo-bar "$EARLY" --months 1)
check "the final backup is dated about a year ahead" bash -c 'u="$(oxpanel-ctl backup list foo-bar | sed -n "s/^backup=$1 .* retain_until=\([0-9]*\) .*/\1/p")"; n="$(date +%s)"; test "$u" -ge $((n + 31556952 - 120)) && test "$u" -le $((n + 31556952))' _ "$FINAL"
for id in $(backup_ids foo-bar); do [ "$id" = "$FINAL" ] || [ "$id" = "$EARLY" ] || oxpanel-ctl backup delete foo-bar "$id" >/dev/null; done
check "a tenant with only retained backups can be deleted" grep -q '^deleted=true' <(oxpanel-ctl tenant delete foo-bar --remove-home)
check "its retained backups are kept, marked as of a deleted tenant" test "$(oxpanel-ctl backup list-retained | grep -c '^backup=.* tenant=foo-bar tenant_deleted=true ')" -eq 2
check "their files are kept" test -f "$BK/foo-bar/$FINAL/home.tar.gz"
check "retained backups are not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "a new tenant of the same name" grep -q '^created=true' <(oxpanel-ctl tenant create foo-bar --owner reseller1 --memory 128M)
check "does not see them" test -z "$(oxpanel-ctl backup list foo-bar)"
check "cannot restore them" grep -q 'NotFound' <(oxpanel-ctl backup restore foo-bar "$FINAL" --overwrite 2>&1 || true)
check "cannot delete them" grep -q '^deleted=false' <(oxpanel-ctl backup delete foo-bar "$FINAL")
check_not "cannot read them" as_user foo-bar cat "$BK/foo-bar/$FINAL/home.tar.gz"
check_not "the operator's restore needs the right source tenant" oxpanel-ctl backup restore-retained "$FINAL" --from bob --to foo-bar --overwrite
out="$(timeout 300 oxpanel-ctl backup restore-retained "$FINAL" --from foo-bar --to foo-bar --keep-existing --wait)" || true
check "the operator restores the final backup into the re-created account" grep -q 'kind=JOB_KIND_RESTORE tenant=foo-bar .* state=JOB_STATE_SUCCEEDED' <<<"$out"
check "the files are back, owned by the new account" test "$(stat -c '%U' /home/foo-bar/final.txt)/$(cat /home/foo-bar/final.txt)" = "foo-bar/final-marker"
check "an early deletion needs the deleted-tenant flag" grep -q '^deleted=true' <(oxpanel-ctl backup delete foo-bar "$EARLY" --tenant-deleted)
python3 - "/var/lib/oxpanel/backups/$FINAL.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); r["retain_until_unix"] = 1
json.dump(r, open(sys.argv[1], "w"), indent=2)
PY
systemctl restart oxpanel-daemon
check "a backup past its date is removed when the daemon starts" bash -c 'for i in $(seq 1 50); do [ ! -e "$1" ] && [ ! -e "$2" ] && exit 0; sleep 0.2; done; exit 1' _ "/var/lib/oxpanel/backups/$FINAL.json" "$BK/foo-bar/$FINAL"
check "no retained backups left" test -z "$(oxpanel-ctl backup list-retained)"
for t in alice bob foo-bar; do for id in $(backup_ids "$t"); do oxpanel-ctl backup delete "$t" "$id" >/dev/null; done; done
check "every backup deleted" test -z "$(ls "$BK")"
check "remove the PHP backup site" grep -q '^removed=true' <(oxpanel-ctl vhost remove bkphp.test)
check "remove the backup application sites" bash -c 'oxpanel-ctl vhost remove bknode.test | grep -q "^removed=true" && oxpanel-ctl vhost remove bkpy.test | grep -q "^removed=true"'
check "no drift after backups" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "no job unit left behind" bash -c '! systemctl list-units --all --no-legend "oxpanel-job-*" | grep -q .'

echo "== dry-run mode: the whole daemon against a fake OS, as an unprivileged user"
DRY=/tmp/oxpanel-dry; rm -rf "$DRY"; install -d -o panelapi -g panelapi -m 0700 "$DRY"
dry() { setpriv --reuid=panelapi --regid=panelapi --clear-groups --no-new-privs -- env \
  OXPANEL_STATE_DIR="$DRY/state" OXPANEL_HOME_BASE="$DRY/home" OXPANEL_SYSTEMD_UNIT_DIR="$DRY/systemd" \
  OXPANEL_NGINX_CONF_DIR="$DRY/nginx/oxpanel.d" OXPANEL_NGINX_INCLUDE_FILE="$DRY/nginx/00-oxpanel.conf" \
  OXPANEL_NGINX_LOG_DIR="$DRY/log" OXPANEL_PHP_CONF_DIR="$DRY/php" OXPANEL_SOCKET_PATH="$DRY/sock" \
  OXPANEL_TLS_DIR="$DRY/pki" OXPANEL_ACME_DIR="$DRY/acme" \
  OXPANEL_SSHD_DROPIN_FILE="$DRY/sshd_config.d/60-oxpanel.conf" OXPANEL_SFTP_KEYS_DIR="$DRY/sftp-keys" \
  OXPANEL_BACKUP_DIR="$DRY/backups" OXPANEL_MAIL=true OXPANEL_MAIL_HOSTNAME=mail.dry.test \
  OXPANEL_SOCKET_GROUP= OXPANEL_ALLOWED_UIDS="$(id -u panelapi)" "$@"; }
real_dropin="$(sha256sum /etc/ssh/sshd_config.d/60-oxpanel.conf 2>/dev/null || true)"
# A real host's filter resolver configuration must survive a dry run (found on
# the VM: the dry run took it for its own and tried to remove it). One is
# planted where there is none.
planted_resolver=0
if [ ! -e /etc/oxpanel-mail-resolver/unbound.conf ]; then
  mkdir -p /etc/oxpanel-mail-resolver; printf '# Managed by oxpanel-daemon. Manual edits will be overwritten.\nserver:\n' > /etc/oxpanel-mail-resolver/unbound.conf; planted_resolver=1
fi
real_resolver="$(sha256sum /etc/oxpanel-mail-resolver/unbound.conf)"
dry /usr/sbin/oxpanel-daemon --dry-run > /root/dry-run.log 2>&1 &
DRYPID=$!
for _ in $(seq 1 50); do [ -S "$DRY/sock" ] && break; sleep 0.1; done
check "the dry-run daemon runs without root and opens its socket" test -S "$DRY/sock"
check "an unprivileged client creates a tenant in it" grep -q '^created=true' <(dry oxpanel-ctl tenant create dryt --memory 64M)
check "and a virtual host" grep -q '^changed=true' <(dry oxpanel-ctl vhost set dry.test --tenant dryt)
check "the fake host reports the dry-run flag" grep -q ' dry_run=true' <(dry oxpanel-ctl host info)
check_not "a fresh dry run has the apps cache as the package makes it (no APP_CACHE_DRIFT)" grep -q APP_CACHE <(dry oxpanel-ctl host reconcile)
check "email works in the dry run: a mail domain" grep -q '^created=true' <(dry oxpanel-ctl mail domain-set dry.test --tenant dryt)
check "and a mailbox" grep -q '^created=true' <(echo 'Lantern-Pass-9182' | dry oxpanel-ctl mail mailbox-set info@dry.test --tenant dryt --password)
check "and its listing" grep -q '^mailbox=info@dry.test ' <(dry oxpanel-ctl mail mailbox-list dry.test --tenant dryt)
check "web tools in the dry run: a redirect" grep -q '^redirects=1 of 100 changed=true' <(dry oxpanel-ctl web redirects-set dry.test --rule "exact /a https://x.example/")
check "a protected folder" grep -q '^folder path=/m enabled=true' <(dry oxpanel-ctl web folder-set dry.test /m)
check "and its user" grep -q 'users=ann ' <(echo 'Dry-Run-Pass-1' | dry oxpanel-ctl web folder-user-set dry.test /m ann)
echo '<p>x</p>' > /tmp/oxpanel-dry-page.html; chmod 644 /tmp/oxpanel-dry-page.html
check "an error page" grep -q 'present=true' <(dry oxpanel-ctl web error-page-set dry.test 404 --file /tmp/oxpanel-dry-page.html)
rm -f /tmp/oxpanel-dry-page.html
check "an IP blocklist" grep -q '^blocked=1 of 500' <(dry oxpanel-ctl web ip-block-set dry.test --entry 192.0.2.0/24)
check "engine 0.5.0 in the dry run: blocked paths" grep -q '^blocked=1 of 100 changed=true' <(dry oxpanel-ctl web blocked-set dry.test --folder /private)
check "an application folder" grep -q '^app-folder /blog$' <(dry oxpanel-ctl web app-folders-set dry.test --folder /blog)
check "a script-free folder" grep -q '^no-scripts /files$' <(dry oxpanel-ctl web no-scripts-set dry.test --folder /files)
check "the dry run's password files stay below its directory" bash -c "ls '$DRY'/nginx/oxpanel-auth/dry.test/*.htpasswd >/dev/null && test ! -e /etc/nginx/oxpanel-auth/dry.test"
check "the dry run's mail files stay below its state directory" bash -c "test -f '$DRY/state/dry-run-mail/postfix/main.cf' && ! grep -q dry.test /etc/postfix/oxpanel/* 2>/dev/null"
check "the records are written under the dry-run state directory" test -f "$DRY/state/tenants/dryt.json"
check_not "no real account was created" id dryt
check "no real unit or Nginx file was written" bash -c '! ls /etc/systemd/system/oxpanel-tenant-dryt.slice /etc/nginx/oxpanel.d/dry.test.conf 2>/dev/null | grep -q .'
kill "$DRYPID"; wait "$DRYPID" 2>/dev/null || true
check "the real daemon was not disturbed" systemctl -q is-active oxpanel-daemon
check "the real sshd drop-in was not touched" test "$(sha256sum /etc/ssh/sshd_config.d/60-oxpanel.conf 2>/dev/null || true)" = "$real_dropin"
check "the real filter resolver's configuration was not touched" test "$(sha256sum /etc/oxpanel-mail-resolver/unbound.conf 2>/dev/null)" = "$real_resolver"
if [ "$planted_resolver" = 1 ]; then rm -rf /etc/oxpanel-mail-resolver; fi
rm -rf "$DRY"

echo "== preflight refusals"
check "--check-config passes on this host" /usr/sbin/oxpanel-daemon --check-config
check "a non-root user cannot start the daemon" bash -c '! setpriv --reuid=panelapi --regid=panelapi --clear-groups -- /usr/sbin/oxpanel-daemon --check-config >/dev/null 2>&1'
check "a missing web-server account is refused" bash -c '! OXPANEL_WEB_USER=nosuchweb1 /usr/sbin/oxpanel-daemon --check-config >/dev/null 2>&1'
check "root as the web-server account is refused" bash -c '! OXPANEL_WEB_USER=root /usr/sbin/oxpanel-daemon --check-config >/dev/null 2>&1'
check "a tenant as the web-server account is refused" bash -c '! OXPANEL_WEB_USER=bob /usr/sbin/oxpanel-daemon --check-config >/dev/null 2>&1'
check "a missing socket group is refused" bash -c '! OXPANEL_SOCKET_GROUP=nosuchgrp1 /usr/sbin/oxpanel-daemon --check-config >/dev/null 2>&1'

echo "== lifecycle: database trash, dumps in backups, cascade deletion"
if [ -x /usr/bin/mariadb ] && systemctl cat mariadb.service >/dev/null 2>&1; then
  systemctl -q is-active mariadb || systemctl start mariadb
  LCPW='Lifecycle-pass-4711'
  # $1 user, $2 database, $3 SQL: as a tenant's database user, in that database.
  lcsql() { MYSQL_PWD="$LCPW" mariadb --no-defaults --protocol=socket --user="$1" --batch --skip-column-names "$2" -e "$3"; }
  trash_of() { sed -n 's/.* trash_id=\([^ ]*\) .*/\1/p' <<<"$1"; }
  schemas_like() { rootsql "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE '$1'"; }
  # A table with rows and every kind of stored object, in database $1 of the
  # tenant whose database user is $2. The event is made by root (tenants
  # have no EVENT privilege), with the tenant's user as its definer.
  fill_db() {
    lcsql "$2" "$1" "CREATE TABLE t (id INT AUTO_INCREMENT PRIMARY KEY, a VARCHAR(20)); CREATE TABLE log (msg VARCHAR(64)); INSERT INTO t (a) VALUES ('one'), ('two'), ('three'); CREATE VIEW v AS SELECT id, a FROM t WHERE id > 1"
    printf 'DELIMITER $$\nCREATE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN INSERT INTO log VALUES (CONCAT(%s, NEW.a)); END$$\nCREATE PROCEDURE p(IN x INT) BEGIN SELECT a FROM t WHERE id = x; END$$\nCREATE FUNCTION f(x INT) RETURNS INT DETERMINISTIC RETURN x * 2$$\n' "'ins ;; '" \
      | MYSQL_PWD="$LCPW" mariadb --no-defaults --protocol=socket --user="$2" "$1"
    rootsql "CREATE DEFINER=\`$2\`@\`localhost\` EVENT \`$1\`.ev ON SCHEDULE EVERY 1 DAY DISABLE DO INSERT INTO \`$1\`.log VALUES ('event')"
  }
  # Every object of fill_db present in database $1.
  objects_in() { rootsql "SELECT (SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA='$1') + (SELECT COUNT(*) FROM information_schema.VIEWS WHERE TABLE_SCHEMA='$1') + (SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='$1') + (SELECT COUNT(*) FROM information_schema.EVENTS WHERE EVENT_SCHEMA='$1')"; }
  export LCPW
  export -f lcsql trash_of schemas_like objects_in

  echo "-- the database trash"
  oxpanel-ctl tenant create lca >/dev/null
  oxpanel-ctl tenant create lcother >/dev/null
  oxpanel-ctl db create lca_shop --tenant lca >/dev/null
  printf '%s\n' "$LCPW" | oxpanel-ctl db user-create lca_app --tenant lca >/dev/null
  oxpanel-ctl db grant lca_app lca_shop >/dev/null
  fill_db lca_shop lca_app
  check "a database with a table, a view, a trigger, a procedure, a function and an event" test "$(objects_in lca_shop)" = 5
  lcsql lca_app lca_shop 'SELECT SLEEP(30)' >/dev/null 2>&1 &
  sleeper=$!
  sleep 0.5
  out="$(oxpanel-ctl db delete lca_shop)"; echo "$out"
  LCT="$(trash_of "$out")"
  check "deleting moves the database to the trash" bash -c 'grep -qE "^deleted=true trash_id=t[0-9]+ purge_at=[0-9]+$" <<<"$1"' _ "$out"
  check "a session inside the deleted database is ended" bash -c 'for i in $(seq 1 50); do kill -0 "$1" 2>/dev/null || exit 0; sleep 0.1; done; exit 1' _ "$sleeper"
  wait "$sleeper" 2>/dev/null || true
  check "the purge date is 30 days ahead" bash -c 'p="$(sed -n "s/.* purge_at=\([0-9]*\)$/\1/p" <<<"$1")"; n="$(date +%s)"; test "$p" -ge $((n + 2592000 - 120)) && test "$p" -le $((n + 2592000))' _ "$out"
  check "the tables wait in a hidden trash schema" test "$(rootsql "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='oxpanel_trash_$LCT'")" = 2
  check "the original name is gone from the server" test "$(schemas_like lca_shop)" = 0
  check "the trash lists it with its objects" grep -qE "^$LCT lca_shop size=[0-9]+ deleted_at=[0-9]+ purge_at=[0-9]+ objects=5$" <(oxpanel-ctl db trash-list lca)
  check "the grant on the deleted name is gone" bash -c '! rootsql "SHOW GRANTS FOR '"'"'lca_app'"'"'@'"'"'localhost'"'"'" | grep -q "lca\\\\_shop"'
  check_not "the tenant's user cannot reach the trash" lcsql lca_app "oxpanel_trash_$LCT" 'SELECT COUNT(*) FROM t'
  check "the name is free at once" grep -q '^created=true' <(oxpanel-ctl db create lca_shop --tenant lca)
  check "the new database of that name is empty" test "$(rootsql "SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='lca_shop'")" = 0
  check_not "the old user's grant does not apply to the new database of the same name" lcsql lca_app lca_shop 'CREATE TABLE probe (i INT)'
  check_not "restoring needs a new name: an existing one is refused" oxpanel-ctl db trash-restore lca "$LCT" lca_shop
  check_not "restoring under another tenant's name is refused" oxpanel-ctl db trash-restore lca "$LCT" lcother_shop
  check_not "another tenant cannot restore it" oxpanel-ctl db trash-restore lcother "$LCT" lcother_shop
  check "the refusals changed nothing" grep -q "^$LCT lca_shop " <(oxpanel-ctl db trash-list lca)
  out="$(oxpanel-ctl db trash-restore lca "$LCT" lca_back)"; echo "$out"
  check "restored under a new name, every object re-created" bash -c 'grep -qx "restored=lca_back" <<<"$1" && ! grep -q "^not-recreated" <<<"$1"' _ "$out"
  check "its rows are intact" test "$(rootsql 'SELECT GROUP_CONCAT(a ORDER BY id) FROM lca_back.t')" = "one,two,three"
  check "its view, trigger, routines and event are back" test "$(objects_in lca_back)" = 5
  check "the trash schema and the record are gone" bash -c 'test "$(schemas_like "oxpanel_trash_$1")" = 0 && test ! -e "/var/lib/oxpanel/db-trash/$1.json" && ! oxpanel-ctl db trash-list lca | grep -q "^$1 "' _ "$LCT"
  check_not "a restored database has no grants" lcsql lca_app lca_back 'SELECT COUNT(*) FROM t'
  oxpanel-ctl db grant lca_app lca_back >/dev/null
  check "once granted, the view works for its definer" test "$(lcsql lca_app lca_back 'SELECT COUNT(*) FROM v')" = 2
  check "the procedure and the function work" test "$(lcsql lca_app lca_back 'CALL p(2)')/$(lcsql lca_app lca_back 'SELECT f(21)')" = "two/42"
  lcsql lca_app lca_back "INSERT INTO t (a) VALUES ('four')"
  check "the trigger fires" test "$(lcsql lca_app lca_back 'SELECT msg FROM log')" = "ins ;; four"
  check "the event keeps its definer and schedule" test "$(rootsql "SELECT CONCAT(DEFINER, ' ', INTERVAL_VALUE, ' ', INTERVAL_FIELD) FROM information_schema.EVENTS WHERE EVENT_SCHEMA='lca_back'")" = "lca_app@localhost 1 DAY"

  echo "-- the trash cap, purging"
  rootsql "USE lca_back; CREATE TABLE big (b BLOB) ENGINE=InnoDB; INSERT INTO big SELECT REPEAT('x', 1000) FROM seq_1_to_4000; ANALYZE TABLE big" >/dev/null
  oxpanel-ctl tenant set-limits lca --db-trash 1M >/dev/null
  check "the cap is listed" grep -qx 'total=0 cap=1048576' <(oxpanel-ctl db trash-list lca)
  out="$(oxpanel-ctl db delete lca_back 2>&1 || true)"; echo "$out"
  check "a delete over the trash cap is refused" grep -q 'FailedPrecondition.*Empty older trash first' <<<"$out"
  check "the refused database is untouched, with its grant" bash -c 'test "$(lcsql lca_app lca_back "SELECT COUNT(*) FROM t")" = 4 && oxpanel-ctl db list --tenant lca | grep -q "^database=lca_back "'
  oxpanel-ctl tenant set-limits lca >/dev/null
  LCT1="$(trash_of "$(oxpanel-ctl db delete lca_back)")"
  LCT2="$(trash_of "$(oxpanel-ctl db delete lca_shop)")"
  check "two databases in the trash" test "$(oxpanel-ctl db trash-list lca | grep -c '^t[0-9]')" = 2
  check "purge one" grep -qx 'purged=1' <(oxpanel-ctl db trash-purge lca "$LCT1")
  check "its schema and record are gone" bash -c 'test "$(schemas_like "oxpanel_trash_$1")" = 0 && test ! -e "/var/lib/oxpanel/db-trash/$1.json"' _ "$LCT1"
  check_not "another tenant cannot purge it" oxpanel-ctl db trash-purge lcother "$LCT2"
  LCT3="$(trash_of "$(oxpanel-ctl db create lca_tmp --tenant lca >/dev/null; oxpanel-ctl db delete lca_tmp)")"
  check "purge all" grep -qx 'purged=2' <(oxpanel-ctl db trash-purge lca)
  check "nothing of the tenant left in the trash" bash -c 'test "$(schemas_like "oxpanel_trash_%")" = 0 && test -z "$(ls /var/lib/oxpanel/db-trash)"'

  echo "-- overdue trash is purged when the daemon starts"
  oxpanel-ctl db create lca_old --tenant lca >/dev/null
  LCT="$(trash_of "$(oxpanel-ctl db delete lca_old)")"
  python3 - "/var/lib/oxpanel/db-trash/$LCT.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); r["purge_at_unix"] = 1
json.dump(r, open(sys.argv[1], "w"), indent=2)
PY
  check "an overdue item is drift" grep -q "kind=DRIFT_KIND_DATABASE_TRASH_DRIFT subject=$LCT (lca_old)" <(oxpanel-ctl host reconcile || true)
  systemctl restart oxpanel-daemon
  check "an overdue item is purged at start-up" bash -c 'for i in $(seq 1 50); do test ! -e "/var/lib/oxpanel/db-trash/$1.json" && test "$(schemas_like "oxpanel_trash_$1")" = 0 && exit 0; sleep 0.2; done; exit 1' _ "$LCT"
  rootsql "CREATE DATABASE oxpanel_trash_t0000000000001"
  check "a trash schema without a record is drift" grep -q 'kind=DRIFT_KIND_ORPHAN_DATABASE_TRASH subject=oxpanel_trash_t0000000000001' <(oxpanel-ctl host reconcile || true)
  rootsql "DROP DATABASE oxpanel_trash_t0000000000001"
  check "no drift after the trash checks" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

  echo "-- database dumps in backups"
  oxpanel-ctl tenant create lcb >/dev/null
  for d in lcb_one lcb_two; do oxpanel-ctl db create "$d" --tenant lcb >/dev/null; done
  printf '%s\n' "$LCPW" | oxpanel-ctl db user-create lcb_app --tenant lcb >/dev/null
  oxpanel-ctl db grant lcb_app lcb_one >/dev/null
  oxpanel-ctl db grant lcb_app lcb_two >/dev/null
  fill_db lcb_one lcb_app
  lcsql lcb_app lcb_two "CREATE TABLE notes (n VARCHAR(20)); INSERT INTO notes VALUES ('second')"
  rootsql 'CREATE DEFINER=`root`@`localhost` PROCEDURE lcb_two.rootp() SELECT 1'
  # The body that made `mariadb-dump | mariadb` run SQL as root (design record):
  # one statement for the server, which keeps the trailing comment.
  printf 'DELIMITER $$\nCREATE PROCEDURE evil() BEGIN SELECT 1; END --\001 ;; CREATE DATABASE lc_pwned ;;\n$$\n' \
    | MYSQL_PWD="$LCPW" mariadb --no-defaults --protocol=socket --user=lcb_app lcb_two
  check "the tenant could create the crafted procedure" test "$(rootsql "SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='lcb_two' AND ROUTINE_NAME='evil'")" = 1
  out="$(timeout 300 oxpanel-ctl backup create lcb --wait)" || true; echo "$out" | tail -2
  check "a backup of a tenant with two databases succeeds" grep -q 'state=JOB_STATE_SUCCEEDED' <<<"$out"
  LB="$(backup_of "$out")"
  listing="$(oxpanel-ctl backup list lcb)"; echo "$listing"
  check "the backup lists both databases with their members" bash -c 'grep -qE "^  database lcb_one size=[0-9]+ dump=db-lcb_one.sql.gz objects=db-lcb_one.objects.json$" <<<"$1" && grep -qE "^  database lcb_two size=[0-9]+ dump=db-lcb_two.sql.gz objects=db-lcb_two.objects.json$" <<<"$1"' _ "$listing"
  check "the members are listed with their kinds" bash -c 'grep -q "mariadb:db-lcb_one.sql.gz:" <<<"$1" && grep -q "mariadb-objects:db-lcb_one.objects.json:" <<<"$1"' _ "$listing"
  check "the dumps are root-only" test "$(stat -c '%U %a' "$BK/lcb/$LB"/db-* | sort -u)" = "root 600"
  check "the dump holds tables and data, not the routines" bash -c 'zcat "$1" | grep -q "INSERT INTO .t. VALUES" && ! zcat "$1" | grep -q "CREATE DEFINER.*PROCEDURE"' _ "$BK/lcb/$LB/db-lcb_one.sql.gz"
  check "the manifest lists the databases" grep -q '"dump_member": "db-lcb_two.sql.gz"' "$BK/lcb/$LB/manifest.json"
  check "no password was passed to the dump" bash -c '! journalctl --no-pager -b | grep -E "mariadb-dump" | grep -q -- "--password"'
  check_not "a database cannot be restored over an existing one" oxpanel-ctl backup restore-db lcb "$LB" lcb_one lcb_two
  check_not "a database cannot be restored under another tenant's name" oxpanel-ctl backup restore-db lcb "$LB" lcb_one lca_copy
  out="$(timeout 300 oxpanel-ctl backup restore-db lcb "$LB" lcb_one lcb_copy --wait)" || true; echo "$out" | tail -4
  check "a database is restored from a backup under a new name" bash -c 'grep -q "kind=JOB_KIND_RESTORE_DATABASE .* state=JOB_STATE_SUCCEEDED" <<<"$1" && grep -qx "new_name=lcb_copy" <<<"$1" && ! grep -q "^not-recreated" <<<"$1"' _ "$out"
  check "its rows, view, trigger, routines and event are back" bash -c 'test "$(rootsql "SELECT GROUP_CONCAT(a ORDER BY id) FROM lcb_copy.t")" = "one,two,three" && test "$(objects_in lcb_copy)" = 5'
  check_not "the restored database has no grants" lcsql lcb_app lcb_copy 'SELECT COUNT(*) FROM t'
  oxpanel-ctl db grant lcb_app lcb_copy >/dev/null
  lcsql lcb_app lcb_copy "INSERT INTO t (a) VALUES ('later')"
  check "the restored trigger fires and the routines work" test "$(lcsql lcb_app lcb_copy 'SELECT msg FROM log')/$(lcsql lcb_app lcb_copy 'SELECT f(4)')" = "ins ;; later/8"
  out="$(timeout 300 oxpanel-ctl backup restore-db lcb "$LB" lcb_two lcb_copytwo --wait)" || true; echo "$out" | tail -4
  check "a routine with a foreign definer is not restored, and reported" bash -c 'grep -q "state=JOB_STATE_SUCCEEDED" <<<"$1" && grep -q "^not-recreated kind=procedure name=rootp reason=.*definer" <<<"$1"' _ "$out"
  check "the routine with root as definer does not exist" test "$(rootsql "SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='lcb_copytwo' AND ROUTINE_NAME='rootp'")" = 0
  check "the crafted procedure ran nothing as root on restore" test "$(schemas_like lc_pwned)" = 0
  check "the crafted procedure itself was restored as one statement" test "$(rootsql "SELECT COUNT(*) FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA='lcb_copytwo' AND ROUTINE_NAME='evil'")" = 1
  check "its data came back" test "$(rootsql 'SELECT n FROM lcb_copytwo.notes')" = second
  LCT="$(trash_of "$(oxpanel-ctl db delete lcb_two)")"
  check "the crafted procedure survives the trash without running anything" bash -c 'oxpanel-ctl db trash-restore lcb "$1" lcb_back2 | grep -qx "restored=lcb_back2" && test "$(schemas_like lc_pwned)" = 0' _ "$LCT"
  check "databases restored from backups are not drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

  echo "-- deleting a customer in one go"
  LZ=/root/lc-it; rm -rf "$LZ"; mkdir -p "$LZ"
  oxpanel-ctl tenant create lcz >/dev/null
  as_user lcz sh -c 'echo old-customer > /home/lcz/marker.txt'
  oxpanel-ctl vhost set lcz.test --tenant lcz --php >/dev/null
  leaf lcz.test site.key "DNS:lcz.test" -days 2
  cat "$T/lcz.test.crt" "$T/ca.crt" > "$LZ/lcz.chain"
  oxpanel-ctl cert install lcz.test --chain "$LZ/lcz.chain" --key "$T/site.key" >/dev/null
  oxpanel-ctl vhost set lczapp.test --tenant lcz --app node >/dev/null
  SFTP_LC=0
  if [ -x /usr/sbin/sshd ]; then
    SFTP_LC=1
    ssh-keygen -q -t ed25519 -N '' -f "$LZ/k"
    oxpanel-ctl sftp add-key lcz --key-file "$LZ/k.pub" >/dev/null
    printf 'lifecycle sftp password\n' | oxpanel-ctl sftp set-password lcz >/dev/null || echo "info - SFTP passwords are not allowed on this host"
  fi
  for d in lcz_one lcz_two lcz_old; do oxpanel-ctl db create "$d" --tenant lcz >/dev/null; done
  printf '%s\n' "$LCPW" | oxpanel-ctl db user-create lcz_app --tenant lcz >/dev/null
  oxpanel-ctl db grant lcz_app lcz_one >/dev/null
  lcsql lcz_app lcz_one "CREATE TABLE t (a INT); INSERT INTO t VALUES (7)"
  LZT="$(trash_of "$(oxpanel-ctl db delete lcz_old)")"
  printf 'from-the-file-manager' | oxpanel-ctl files write lcz fm.txt >/dev/null
  oxpanel-ctl files mkdir lcz copies >/dev/null
  oxpanel-ctl files cp lcz copies fm.txt --wait >/dev/null
  as_user lcz sh -c 'echo "console.log(1)" > /home/lcz/task.js'
  oxpanel-ctl task set lcz nightly --node task.js --schedule 'daily 04:00' >/dev/null
  oxpanel-ctl php set lcz.test --memory-limit 200M >/dev/null
  oxpanel-ctl backup-schedule set lcz daily --hour $(( ($(date -u +%-H) + 12) % 24 )) >/dev/null
  check "the customer has a scheduled task, a site PHP pool and a backup schedule" bash -c 'test -f /etc/systemd/system/oxpanel-task-lcz-nightly.timer && grep -q "^\[lcz.test\]" /etc/oxpanel-php/lcz.conf && test -f /var/lib/oxpanel/backup-schedules/lcz.json'
  check "the customer has a file-manager job in its history" grep -q '"tenant": "lcz"' <(cat /var/lib/oxpanel/file-jobs/*.json 2>/dev/null)
  out="$(timeout 300 oxpanel-ctl backup create lcz --wait)" || true
  LZB="$(backup_of "$out")"
  check "a tenant with every feature is set up" bash -c 'test -f /etc/nginx/oxpanel.d/lcz.test.conf && test -f /etc/pki/oxpanel/lcz.test.key && test -f /etc/systemd/system/oxpanel-php-lcz.service && test -f /etc/systemd/system/oxpanel-app-lczapp.test.service && test -d "$1/lcz/$2" && test "$(schemas_like "oxpanel_trash_$3")" = 1' _ "$BK" "$LZB" "$LZT"
  check_not "the refusing delete still refuses" oxpanel-ctl tenant delete lcz --remove-home
  check "a cascade without the confirmation is refused" grep -q 'InvalidArgument.*confirm_username' <(oxpanel-ctl tenant delete lcz --cascade 2>&1 || true)
  check "a cascade with a wrong confirmation is refused" grep -q 'InvalidArgument.*confirm_username' <(oxpanel-ctl tenant delete lcz --cascade --confirm lcy 2>&1 || true)
  check_not "a final backup kept longer than 366 days is refused" oxpanel-ctl tenant delete lcz --cascade --confirm lcz --final-backup-days 367
  check "the refusals touched nothing" bash -c 'oxpanel-ctl tenant get lcz | grep -q " state=TENANT_STATE_READY " && test -f /etc/nginx/oxpanel.d/lcz.test.conf && test "$(schemas_like lcz_one)" = 1'
  rc=0; out="$(timeout 600 oxpanel-ctl tenant delete lcz --cascade --confirm lcz --final-backup-days 3 --wait)" || rc=$?; echo "$out" | tail -3
  check "the cascade with a final backup succeeds" bash -c 'test "$1" = 0 && grep -q "kind=JOB_KIND_DELETE_TENANT tenant=lcz .* state=JOB_STATE_SUCCEEDED .*final backup" <<<"$2"' _ "$rc" "$out"
  LZF="$(sed -n 's/.*the final backup \(b[0-9]*\) .*/\1/p' <<<"$out" | tail -1)"
  check "the sites are gone with their certificates, logs and Automatic HTTPS state" bash -c 'test ! -e /etc/nginx/oxpanel.d/lcz.test.conf && test ! -e /etc/nginx/oxpanel.d/lczapp.test.conf && test ! -e /etc/pki/oxpanel/lcz.test.crt && test ! -e /etc/pki/oxpanel/lcz.test.key && test ! -e /var/lib/oxpanel/auto-https/lcz.test.json && test -z "$(oxpanel-ctl vhost list --tenant lcz 2>/dev/null)"'
  check "PHP and the application are gone" bash -c 'test ! -e /etc/systemd/system/oxpanel-php-lcz.service && test ! -e /etc/systemd/system/oxpanel-app-lczapp.test.service && ! systemctl -q is-active oxpanel-php-lcz.service'
  if [ "$SFTP_LC" = 1 ]; then
    check "SFTP access is gone" bash -c 'test ! -e /etc/oxpanel-sftp/lcz && ! getent shadow lcz >/dev/null'
  fi
  check "databases, users and the trash are dropped at once" test "$(rootsql "SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'lcz%' OR SCHEMA_NAME = 'oxpanel_trash_$LZT') + (SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'lcz%')")" = 0
  check "no database records are left" bash -c '! grep -l "\"tenant\": \"lcz\"" /var/lib/oxpanel/databases/* /var/lib/oxpanel/db-users/* /var/lib/oxpanel/db-trash/* 2>/dev/null | grep -q .'
  check "the ordinary backup is deleted" test ! -e "$BK/lcz/$LZB"
  check "the account and its home are gone" bash -c '! id lcz 2>/dev/null && test ! -e /home/lcz && test ! -e /var/lib/oxpanel/tenants/lcz.json'
  check "its scheduled task, PHP pools and backup schedule are gone" bash -c '! ls /etc/systemd/system | grep -q "^oxpanel-task-lcz-" && test ! -e /etc/systemd/system/timers.target.wants/oxpanel-task-lcz-nightly.timer && test ! -e /etc/oxpanel-php/lcz.conf && test ! -e /var/lib/oxpanel/backup-schedules/lcz.json'
  check "the file manager's job history and upload records are gone" bash -c '! grep -l "\"tenant\": \"lcz\"" /var/lib/oxpanel/file-jobs/* /var/lib/oxpanel/uploads/* 2>/dev/null | grep -q .'
  retained="$(oxpanel-ctl backup list-retained)"; echo "$retained"
  check "the final backup is kept, detached, with both databases" bash -c 'grep -A3 "^backup=$1 tenant=lcz tenant_deleted=true " <<<"$2" | grep -q "^  database lcz_one " && grep -A3 "^backup=$1 " <<<"$2" | grep -q "^  database lcz_two "' _ "$LZF" "$retained"
  check "it is kept for 3 days" bash -c 'u="$(sed -n "s/^backup=$1 .* retain_until=\([0-9]*\) .*/\1/p" <<<"$2")"; n="$(date +%s)"; test "$u" -ge $((n + 259200 - 700)) && test "$u" -le $((n + 259200))' _ "$LZF" "$retained"
  check "no drift after the cascade" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)

  echo "-- a new customer of the same name sees nothing of the old one"
  oxpanel-ctl tenant create lcz >/dev/null
  check "no databases, users, trash, backups, sites or keys" bash -c 'test -z "$(oxpanel-ctl db list --tenant lcz)$(oxpanel-ctl db user-list --tenant lcz)$(oxpanel-ctl backup list lcz)$(oxpanel-ctl vhost list --tenant lcz)$(oxpanel-ctl sftp list-keys lcz)" && test "$(oxpanel-ctl db trash-list lcz)" = "total=0 cap=0"'
  check "a fresh home without the old files" test ! -e /home/lcz/marker.txt
  check "nothing of the old customer on the database server" test "$(rootsql "SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'lcz%') + (SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'lcz%')")" = 0
  check "the old final backup cannot be restored by the new customer" grep -q 'NotFound' <(oxpanel-ctl backup restore lcz "$LZF" --overwrite 2>&1 || true)
  check "nor its database" grep -q 'NotFound' <(oxpanel-ctl backup restore-db lcz "$LZF" lcz_one lcz_again 2>&1 || true)
  out="$(timeout 300 oxpanel-ctl backup restore-retained-db "$LZF" --from lcz --to lcz lcz_one lcz_again --wait)" || true; echo "$out" | tail -2
  check "the operator restores the old database into the new customer under a new name" bash -c 'grep -q "state=JOB_STATE_SUCCEEDED" <<<"$1" && test "$(rootsql "SELECT a FROM lcz_again.t")" = 7' _ "$out"

  echo "-- cascade without a final backup; the daemon killed mid-cascade; a failed step"
  oxpanel-ctl tenant create lcy >/dev/null
  oxpanel-ctl vhost set lcy.test --tenant lcy >/dev/null
  oxpanel-ctl db create lcy_db --tenant lcy >/dev/null
  out="$(timeout 300 oxpanel-ctl tenant delete lcy --cascade --confirm lcy --wait)" || true; echo "$out" | tail -2
  check "a cascade without a final backup succeeds" bash -c 'grep -q "state=JOB_STATE_SUCCEEDED" <<<"$1" && ! id lcy 2>/dev/null && test "$(schemas_like lcy%)" = 0 && ! oxpanel-ctl backup list-retained | grep -q " tenant=lcy "' _ "$out"
  oxpanel-ctl tenant create lck >/dev/null
  oxpanel-ctl db create lck_db --tenant lck >/dev/null
  as_user lck sh -c 'head -c 300M /dev/urandom > /home/lck/big.bin'
  out="$(oxpanel-ctl tenant delete lck --cascade --confirm lck --final-backup-days 1)"; echo "$out"
  LKJ="$(job_of "$out")"
  check "the cascade starts with the final backup" grep -qx 'phase=final-backup' <<<"$out"
  check "while it runs, the file manager changes nothing" bash -c 'printf x | oxpanel-ctl files write lck late.txt 2>&1 | grep -q "FailedPrecondition.*still running for tenant .lck." && test ! -e /home/lck/late.txt'
  systemctl kill -s SIGKILL oxpanel-daemon
  for i in $(seq 1 60); do systemctl -q is-active oxpanel-daemon && break; sleep 0.5; done
  rc=0; out="$(timeout 600 oxpanel-ctl tenant delete lck --cascade --confirm lck --final-backup-days 1 --wait)" || rc=$?; echo "$out" | tail -3
  check "repeating the request after the daemon was killed returns the same job and completes it" bash -c 'test "$1" = 0 && grep -qx "started=false" <<<"$2" && grep -q "^job=$3 kind=JOB_KIND_DELETE_TENANT .* state=JOB_STATE_SUCCEEDED" <<<"$2"' _ "$rc" "$out" "$LKJ"
  check "the killed cascade left nothing behind" bash -c '! id lck 2>/dev/null && test "$(schemas_like lck%)" = 0 && oxpanel-ctl backup list-retained | grep -q " tenant=lck tenant_deleted=true "'
  oxpanel-ctl tenant create lcf >/dev/null
  oxpanel-ctl vhost set lcf.test --tenant lcf >/dev/null
  oxpanel-ctl db create lcf_db --tenant lcf >/dev/null
  systemctl stop mariadb
  rc=0; out="$(timeout 300 oxpanel-ctl tenant delete lcf --cascade --confirm lcf --wait)" || rc=$?; echo "$out" | tail -2
  check "a cascade whose database step fails stops there (exit 5)" bash -c 'test "$1" = 5 && grep -q "repeat DeleteTenant with cascade" <<<"$2"' _ "$rc" "$out"
  check "the tenant is left deleting, its site already gone" bash -c 'oxpanel-ctl tenant get lcf | grep -q " state=TENANT_STATE_DELETING " && test ! -e /etc/nginx/oxpanel.d/lcf.test.conf'
  systemctl start mariadb
  rc=0; out="$(timeout 300 oxpanel-ctl tenant delete lcf --cascade --confirm lcf --wait)" || rc=$?; echo "$out" | tail -2
  check "repeating the request completes the half-done deletion" bash -c 'test "$1" = 0 && grep -q "state=JOB_STATE_SUCCEEDED" <<<"$2" && ! id lcf 2>/dev/null && test "$(schemas_like lcf%)" = 0' _ "$rc" "$out"

  echo "-- databases and their trash are not on the tenant's disk quota"
  if grep -q ' disk_quota=true ' <(oxpanel-ctl host info); then
    oxpanel-ctl tenant create lcq --disk 2M >/dev/null
    oxpanel-ctl db create lcq_big --tenant lcq >/dev/null
    rootsql "CREATE TABLE lcq_big.b (x LONGBLOB) ENGINE=InnoDB; INSERT INTO lcq_big.b VALUES (REPEAT('x', 4194304)), (REPEAT('y', 4194304))"
    LQUID="$(id -u lcq)"; LQFS="$(findmnt -no TARGET -T /home)"
    LQXF=""; [ "$(findmnt -no FSTYPE -T /home)" = ext4 ] && LQXF=-f
    # KiB charged to the uid on the file system holding the homes.
    # shellcheck disable=SC2086
    lq_used() { xfs_quota $LQXF -x -c "report -u -n -N -b -L $LQUID -U $LQUID" "$LQFS" | awk -v u="#$LQUID" '$1 == u { print $2 }'; }
    check "8 MiB of data in a database of a tenant limited to 2 MiB" test "$(rootsql "SELECT COUNT(*) FROM lcq_big.b")" = 2
    check "the tenant's quota does not count its database" test "$(lq_used)" -lt 1024
    # The trash cap defaults to the disk limit: 2 MiB cannot hold this database.
    check "the default trash cap is the disk limit" bash -c 'out="$(oxpanel-ctl db delete lcq_big 2>&1)"; test $? -ne 0 && grep -q "may hold 2097152 bytes" <<<"$out"'
    oxpanel-ctl tenant set-limits lcq --disk 2M --db-trash 64M >/dev/null
    oxpanel-ctl db delete lcq_big >/dev/null
    check "nor the database in its trash" bash -c 'test "$1" -lt 1024 && test "$(oxpanel-ctl db trash-list lcq | grep -c " lcq_big ")" = 1' _ "$(lq_used)"
    check "cascade-delete lcq" grep -q 'state=JOB_STATE_SUCCEEDED' <(timeout 300 oxpanel-ctl tenant delete lcq --cascade --confirm lcq --wait)
  else
    echo "info - no disk quotas on this host: the database/quota check is skipped"
  fi

  echo "-- clean up"
  for t in lca lcb lcz; do
    check "cascade-delete $t" grep -q 'state=JOB_STATE_SUCCEEDED' <(timeout 300 oxpanel-ctl tenant delete "$t" --cascade --confirm "$t" --wait)
  done
  check "delete lcother" grep -q '^deleted=true' <(oxpanel-ctl tenant delete lcother --remove-home)
  for line in $(oxpanel-ctl backup list-retained | sed -n 's/^backup=\([^ ]*\) tenant=\([^ ]*\) .*/\1:\2/p'); do
    oxpanel-ctl backup delete "${line#*:}" "${line%%:*}" --tenant-deleted >/dev/null
  done
  check "no retained backup left" test -z "$(oxpanel-ctl backup list-retained)"
  check "nothing of the lifecycle tenants on the database server" test "$(rootsql "SELECT (SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME LIKE 'lc%' OR SCHEMA_NAME LIKE 'oxpanel_trash_%') + (SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'lc%')")" = 0
  check "no backup store left over" test -z "$(ls "$BK")"
  check "no drift after the lifecycle checks" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  check "no job unit left behind after the lifecycle checks" bash -c '! systemctl list-units --all --no-legend "oxpanel-job-*" | grep -q .'
  rm -rf "$LZ"
else
  echo "skip - MariaDB not installed"
fi
echo "== file manager"
F() { oxpanel-ctl files "$@"; }
# refused <code> <args…>: the files command fails with that gRPC code.
refused() { local code="$1" out rc=0; shift; out="$(F "$@" 2>&1 </dev/null)" || rc=$?; [ "$rc" -ne 0 ] && grep -q "error: $code" <<<"$out"; }
job_state() { sed -n 's/^job=[^ ]* .* state=\([A-Z_]*\) .*/\1/p' <<<"$1" | tail -1; }
FDIR="$(mktemp -d /root/files-it.XXXXXX)"
check "create tenant filea" grep -q '^created=true' <(oxpanel-ctl tenant create filea --memory 512M)
check "create tenant fileb" grep -q '^created=true' <(oxpanel-ctl tenant create fileb)
check "site filea.test" grep -q '^changed=true' <(oxpanel-ctl vhost set filea.test --tenant filea)
echo fileb-private-data > /home/fileb/secret; chown fileb:fileb /home/fileb/secret; chmod 600 /home/fileb/secret

echo "-- everyday use, as the tenant"
check "an editor save (one request)" bash -c 'printf "written-by-the-file-manager" | oxpanel-ctl files write filea public_html/index.html --overwrite | grep -q "^file 0640 27 "'
check "the site serves it" body_eventually filea.test / written-by-the-file-manager
check "it belongs to the tenant" test "$(stat -c '%U:%G %a' /home/filea/public_html/index.html)" = "filea:filea 640"
check "the web server can read it through the inherited ACL" grep -q '^user:nginx:r-x.*#effective:r--' <(getfacl -p /home/filea/public_html/index.html 2>/dev/null)
as_user filea sh -c 'umask 022; echo by-the-tenant > /home/filea/public_html/by-tenant.html'
check "mode and ACL are what the tenant's own tools produce" diff <(getfacl -cp /home/filea/public_html/index.html 2>/dev/null) <(getfacl -cp /home/filea/public_html/by-tenant.html 2>/dev/null)
if selinuxenabled 2>/dev/null; then
  check "the SELinux label is the default for the path" test "$(stat -c %C /home/filea/public_html/index.html)" = "$(matchpathcon -n /home/filea/public_html/index.html)"
  echo "info - labels: file manager $(stat -c %C /home/filea/public_html/index.html), made from a root shell through setpriv $(stat -c %C /home/filea/public_html/by-tenant.html)"
fi
# The reference is SFTP, the tenant's other way to put files there.
if [ -x /usr/sbin/sshd ] && command -v sftp >/dev/null; then
  ssh-keygen -q -t ed25519 -N '' -f "$FDIR/k"
  oxpanel-ctl sftp add-key filea --key-file "$FDIR/k.pub" >/dev/null
  echo uploaded-over-sftp > "$FDIR/sftp.html"; chmod 644 "$FDIR/sftp.html"
  FSFTP="sftp -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o IdentitiesOnly=yes -o LogLevel=ERROR -i $FDIR/k -b - filea@127.0.0.1"
  check "a file uploaded over SFTP, for comparison" bash -c 'for i in $(seq 1 40); do echo "put $2/sftp.html public_html/by-sftp.html" | $1 >/dev/null 2>&1 && exit 0; sleep 1; done; exit 1' _ "$FSFTP" "$FDIR"
  check "mode and ACL are what SFTP produces" diff <(getfacl -cp /home/filea/public_html/index.html 2>/dev/null) <(getfacl -cp /home/filea/public_html/by-sftp.html 2>/dev/null)
  if selinuxenabled 2>/dev/null; then
    # Type and level; the SELinux *user* (system_u for what a service creates,
    # unconfined_u for a login session) plays no part in the targeted policy.
    lbl() { stat -c %C "$1" | cut -d: -f3-; }
    check "the SELinux type is what SFTP produces ($(lbl /home/filea/public_html/by-sftp.html))" test "$(lbl /home/filea/public_html/index.html)" = "$(lbl /home/filea/public_html/by-sftp.html)"
  fi
fi
check "a listing shows it" grep -q '^file 0640 27 [0-9]* index.html$' <(F ls filea public_html)
check "cat returns the content" test "$(F cat filea public_html/index.html)" = written-by-the-file-manager
head -c $((3 << 20)) /dev/urandom > "$FDIR/big.bin"
check "a 3 MiB upload in chunks, checked by SHA-256" grep -q '^file 0640 3145728 ' <(F put filea "$FDIR/big.bin" public_html/big.bin)
check "downloaded in chunks, identical" bash -c 'oxpanel-ctl files get filea public_html/big.bin "$1/big.back" && cmp -s "$1/big.bin" "$1/big.back"' _ "$FDIR"
check "no partial upload file is left" test -z "$(ls -A /home/filea/public_html | grep '^\.oxpanel')"
check "the site serves the upload" test "$(curl -s -H 'Host: filea.test' http://127.0.0.1/big.bin | sha256sum)" = "$(sha256sum < "$FDIR/big.bin")"
check "mkdir with parents" grep -q '^dir 0750 ' <(F mkdir filea public_html/a/b/c --parents)
check "move" grep -q '^file ' <(F mv filea public_html/by-tenant.html public_html/a/moved.html)
out="$(F chmod filea public_html/a/moved.html --private)"; echo "$out"
check "private: mode 0600" grep -q "^file 0600 " <<<"$out"
code="$(code_of filea.test /a/moved.html)"
check "private: the web server can no longer read it ($code)" test "$code" = 403 -o "$code" = 404
check "web readable again" bash -c 'oxpanel-ctl files chmod filea public_html/a/moved.html --web | grep -q "^file 0644 " && test "$(curl -s -H "Host: filea.test" http://127.0.0.1/a/moved.html)" = by-the-tenant'
check_not "a set-uid mode is refused" F chmod filea public_html/a/moved.html --mode 4755
check_not "a world-writable mode is refused" F chmod filea public_html/a/moved.html --mode 0777
check "search by name" grep -q 'public_html/a/moved.html$' <(F find filea "" MOVED)
check "directory size" grep -qE '^allocated=[0-9]+ apparent=[0-9]+ files=[0-9]+ directories=[0-9]+ truncated=false$' <(F du filea public_html)
F mkdir filea public_html/copy >/dev/null
check "copy a tree (job)" grep -q 'state=JOB_STATE_SUCCEEDED' <(F cp filea public_html/copy public_html/a --wait)
check "the copy is there" test "$(cat /home/filea/public_html/copy/a/moved.html)" = by-the-tenant
for fmt in zip tar-gz; do
  check "compress to $fmt (job)" grep -q 'state=JOB_STATE_SUCCEEDED' <(F compress filea public_html "site.$fmt" a copy --format "$fmt" --wait)
  check "the $fmt archive is the tenant's" test "$(stat -c %U "/home/filea/site.$fmt")" = filea
  check "extract the $fmt archive (job)" bash -c 'oxpanel-ctl files mkdir filea "x-$1" >/dev/null && oxpanel-ctl files extract filea "site.$1" "x-$1" --wait | grep -q "state=JOB_STATE_SUCCEEDED"' _ "$fmt"
  check "the $fmt round trip is faithful" diff -r /home/filea/public_html/a "/home/filea/x-$fmt/a"
done
check "delete trees (job)" grep -q 'state=JOB_STATE_SUCCEEDED' <(F rm filea x-zip x-tar-gz site.zip site.tar-gz public_html/copy --wait)
check "they are gone" bash -c '! ls -d /home/filea/x-zip /home/filea/site.zip /home/filea/public_html/copy 2>/dev/null | grep -q .'
check "jobs are listed" grep -q 'kind=FILE_JOB_KIND_DELETE tenant=filea state=JOB_STATE_SUCCEEDED' <(F jobs filea)
check_not "another tenant does not see them" grep -q 'job=' <(F jobs fileb)

echo "-- the engine's own directories"
check "the document root cannot be deleted" bash -c 'oxpanel-ctl files rm filea public_html --wait | grep -q "JOB_STATE_FAILED.*managed by the engine" && test -d /home/filea/public_html'
check "nor moved" refused FailedPrecondition mv filea public_html elsewhere
check "nor closed" refused FailedPrecondition chmod filea public_html --private
check "the home cannot be closed or removed" refused InvalidArgument rm filea ""
check "the site still works" body_eventually filea.test / written-by-the-file-manager

echo "-- attacks: symlinks, traversal, other tenants"
as_user filea sh -c 'cd /home/filea && ln -s /etc/passwd pw && ln -s /home/fileb fb && ln -s ../fileb/secret rel && ln -s / root'
for link in pw rel fb/secret root/etc/passwd; do
  check "reading through '$link' is refused" refused FailedPrecondition cat filea "$link"
done
check "a listing marks links that leave the home" grep -q '^link 0777 .* pw -> /etc/passwd (outside-home)$' <(F ls filea)
check "listing another tenant's home through a link is refused" refused FailedPrecondition ls filea fb
check "writing into another tenant's home through a link is refused" refused FailedPrecondition write filea fb/planted
check "no file appeared in the other home" test ! -e /home/fileb/planted
check "copying out of the home through a link is refused" bash -c '! oxpanel-ctl files cp filea public_html fb/secret --wait 2>&1 | grep -q JOB_STATE_SUCCEEDED; test ! -e /home/filea/public_html/secret'
check "deleting a link removes the link only" bash -c 'oxpanel-ctl files rm filea fb --wait | grep -q JOB_STATE_SUCCEEDED && test -f /home/fileb/secret'
for bad in ../fileb/secret /etc/passwd public_html/../../fileb/secret ./public_html 'public_html//x'; do
  check "path '$bad' is refused by every command" bash -c '
    b="$1"; for args in "ls filea $b" "stat filea $b" "cat filea $b" "du filea $b" "mkdir filea $b" "rm filea $b" "find filea $b x" \
      "mv filea $b public_html/x" "mv filea public_html/index.html $b" "chmod filea $b --private" "cp filea $b public_html/index.html" \
      "cp filea public_html $b" "compress filea $b a.zip x" "compress filea public_html $b index.html" "extract filea $b public_html" "extract filea a.zip $b"; do
      # shellcheck disable=SC2086
      out="$(oxpanel-ctl files $args 2>&1)" && { echo "accepted: $args"; exit 1; }
      grep -q "error: InvalidArgument" <<<"$out" || { echo "$args: $out"; exit 1; }
    done' _ "$bad"
done
check "write and upload refuse traversal too" bash -c 'echo x | oxpanel-ctl files write filea ../fileb/x 2>&1 | grep -q InvalidArgument && oxpanel-ctl files put filea "$1/big.bin" /tmp/x 2>&1 | grep -q InvalidArgument' _ "$FDIR"
check "another tenant's file was never touched" test "$(cat /home/fileb/secret)" = fileb-private-data
# What a tenant cannot plant itself, root plants: a hard link to another
# tenant's private file. The worker is the tenant, so the kernel says no.
ln /home/fileb/secret /home/filea/hardlink
check "a hard link to another tenant's file cannot be read" refused PermissionDenied cat filea hardlink
check "nor copied" bash -c 'oxpanel-ctl files cp filea public_html hardlink --wait 2>&1 | grep -q JOB_STATE_FAILED && test ! -e /home/filea/public_html/hardlink'
check "nor archived" bash -c 'oxpanel-ctl files compress filea "" leak.zip hardlink --wait 2>&1 | grep -q JOB_STATE_FAILED; ! grep -aq fileb-private-data /home/filea/leak.zip 2>/dev/null'
rm -f /home/filea/hardlink /home/filea/leak.zip

echo "-- attacks: names, FIFOs, sparse files"
check "a name beginning with '-' is just a name" bash -c 'echo dash | oxpanel-ctl files write filea -- -rf && test "$(cat /home/filea/-rf)" = dash && oxpanel-ctl files rm filea --wait -- -rf | grep -q SUCCEEDED && test ! -e /home/filea/-rf && test -f /home/filea/public_html/index.html'
as_user filea sh -c 'printf x > "/home/filea/bad
name"'
check "a name with a newline is listed escaped, on one line" grep -q '^file 0644 1 [0-9]* bad\\nname$' <(F ls filea)
check "a new name with a newline is refused" bash -c 'echo x | oxpanel-ctl files write filea "$(printf "new\nname")" 2>&1 | grep -q InvalidArgument'
check "an existing one can be renamed" grep -q 'renamed' <(F mv filea "$(printf 'bad\nname')" renamed)
as_user filea mkfifo /home/filea/fifo
check "a FIFO is refused at once, never opened" bash -c 'timeout 20 oxpanel-ctl files cat filea fifo 2>&1 | grep -q FailedPrecondition'
as_user filea truncate -s 1T /home/filea/sparse.img
check "a 1 TiB sparse file counts what it occupies" bash -c 'oxpanel-ctl files du filea | grep -qE "^allocated=[0-9]{1,9} apparent=1[0-9]{12} "'
check "its copy keeps the hole (seconds, not hours)" bash -c 'timeout 120 oxpanel-ctl files cp filea public_html sparse.img --wait | grep -q SUCCEEDED && test "$(stat -c %b /home/filea/public_html/sparse.img)" -lt 1000'
check "archiving it is refused by the size limit" bash -c 'timeout 120 oxpanel-ctl files compress filea "" s.zip sparse.img --wait 2>&1 | grep -q "JOB_STATE_FAILED.*limit" && test ! -e /home/filea/s.zip'
F rm filea sparse.img public_html/sparse.img fifo renamed --wait >/dev/null

echo "-- attacks: hostile archives"
python3 - "$FDIR" <<'PY'
import io, sys, tarfile, zipfile
d = sys.argv[1]
def add(t, name, data=b"x", kind=tarfile.REGTYPE, link="", mode=0o644):
    i = tarfile.TarInfo(name); i.type = kind; i.linkname = link; i.mode = mode; i.size = len(data) if kind == tarfile.REGTYPE else 0
    t.addfile(i, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
with tarfile.open(f"{d}/hostile.tar.gz", "w:gz", format=tarfile.GNU_FORMAT) as t:
    add(t, "ok.txt", b"fine")
    add(t, "../../../../tmp/evil-dotdot")
    add(t, "/tmp/evil-absolute")
    add(t, "etc-link", kind=tarfile.SYMTYPE, link="/etc")
    add(t, "etc-link/evil-through-link")
    add(t, "other-home", kind=tarfile.SYMTYPE, link="../../fileb")
    add(t, "other-home/evil")
    add(t, "shadow-hard", kind=tarfile.LNKTYPE, link="/etc/shadow")
    add(t, "secret-hard", kind=tarfile.LNKTYPE, link="../../fileb/secret")
    add(t, "null-dev", kind=tarfile.CHRTYPE)
    add(t, "pipe", kind=tarfile.FIFOTYPE)
    add(t, "setuid-shell", b"#!/bin/sh\n", mode=0o4755)
with zipfile.ZipFile(f"{d}/hostile.zip", "w") as z:
    z.writestr("ok.txt", "fine")
    z.writestr("../../../../tmp/evil-zip", "x")
    z.writestr("/tmp/evil-zip-absolute", "x")
    i = zipfile.ZipInfo("zip-link"); i.external_attr = (0o120777 << 16); z.writestr(i, "/etc")
with zipfile.ZipFile(f"{d}/bomb.zip", "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("bomb.bin", b"\0" * (256 << 20))
PY
for a in hostile.tar.gz hostile.zip bomb.zip; do F put filea "$FDIR/$a" "$a" >/dev/null; done
F mkdir filea xt >/dev/null; F mkdir filea xz >/dev/null; F mkdir filea xb >/dev/null
out="$(F extract filea hostile.tar.gz xt --wait 2>&1)" || true; echo "$out" | tail -2
check "a hostile tar.gz is extracted, its tricks skipped" test "$(job_state "$out")" = JOB_STATE_SUCCEEDED
check "nothing was written outside the destination" bash -c '! ls /tmp/evil-dotdot /tmp/evil-absolute /etc/evil-through-link /home/fileb/evil /home/filea/evil-dotdot 2>/dev/null | grep -q .'
check "no link out was created, no hard link to /etc/shadow or another home" bash -c 'cd /home/filea/xt && test ! -L etc-link && test ! -L other-home && test ! -e shadow-hard && test ! -e secret-hard && test ! -e pipe'
check "no device node, no set-uid bit" bash -c 'test ! -e /home/filea/xt/null-dev && test "$(stat -c %a /home/filea/xt/setuid-shell)" = 755'
check "the honest entry is there" test "$(cat /home/filea/xt/ok.txt)" = fine
check "the skipped entries are reported" grep -q "skipped .*absolute path" <<<"$out"
check "fileb is untouched" test "$(ls /home/fileb)" = secret
out="$(F extract filea hostile.zip xz --wait 2>&1)" || true
check "a hostile zip likewise" bash -c 'test "$(cat /home/filea/xz/ok.txt)" = fine && ! ls /tmp/evil-zip /tmp/evil-zip-absolute 2>/dev/null | grep -q . && test ! -L /home/filea/xz/zip-link'
out="$(F extract filea bomb.zip xb --wait 2>&1)" || true; echo "$out" | tail -1
check "a zip bomb is stopped by the ratio limit" grep -q 'JOB_STATE_FAILED.*expands to more than' <<<"$out"
check "and leaves no partial file" test -z "$(ls -A /home/filea/xb)"
F rm filea xt xz xb hostile.tar.gz hostile.zip bomb.zip --wait >/dev/null

echo "-- suspension, scopes, jobs across a daemon restart"
oxpanel-ctl tenant suspend filea >/dev/null
check "a suspended tenant's files can be read" test "$(F cat filea public_html/index.html)" = written-by-the-file-manager
check "but not changed" refused FailedPrecondition mkdir filea suspended-dir
oxpanel-ctl tenant resume filea >/dev/null
cp -p /etc/oxpanel/daemon.env /root/daemon.env.files
echo "OXPANEL_PEER_SCOPES=$(id -u panelapi):read" >> /etc/oxpanel/daemon.env
systemctl restart oxpanel-daemon
check "a read-only peer may list" bash -c 'setpriv --reuid=panelapi --regid=panelapi --init-groups --no-new-privs -- oxpanel-ctl files ls filea public_html | grep -q index.html'
check "but not read content (scope vhost)" bash -c 'setpriv --reuid=panelapi --regid=panelapi --init-groups --no-new-privs -- oxpanel-ctl files cat filea public_html/index.html 2>&1 | grep -q "scope .vhost. required"'
cp -p /root/daemon.env.files /etc/oxpanel/daemon.env; systemctl restart oxpanel-daemon
as_user filea sh -c 'mkdir -p /home/filea/bulk && for i in 1 2 3 4 5 6; do head -c $((48 << 20)) /dev/urandom > /home/filea/bulk/r$i; done'
out="$(F compress filea "" bulk.tar.gz bulk --format tar-gz)"; JOB="$(sed -n 's/^job=\([^ ]*\) .*/\1/p' <<<"$out")"
check "a long job is still running after the request" test "$(job_state "$out")" = JOB_STATE_RUNNING
check "it runs as the tenant" test "$(systemctl show -p User --value "oxpanel-files-$JOB.service")" = "$(id -u filea)"
check "in its slice" test "$(systemctl show -p Slice --value "oxpanel-files-$JOB.service")" = oxpanel-tenant-filea.slice
check "deleting the tenant with everything waits for the running file job" bash -c 'oxpanel-ctl tenant delete filea --cascade --confirm filea 2>&1 | grep -q "FailedPrecondition.*file job" && oxpanel-ctl tenant get filea | grep -q " state=TENANT_STATE_READY "'
systemctl kill -s KILL oxpanel-daemon
check "the daemon comes back after being killed mid-job" bash -c 'for i in $(seq 1 60); do systemctl -q is-active oxpanel-daemon && exit 0; sleep 1; done; exit 1'
out="$(timeout 600 oxpanel-ctl files job filea "$JOB" --wait)" || true; echo "$out" | tail -1
check "the restarted daemon concludes the job" test "$(job_state "$out")" = JOB_STATE_SUCCEEDED
check "the archive is complete" bash -c 'test "$(tar -tzf /home/filea/bulk.tar.gz | grep -c "^bulk/r")" = 6'
check "no partial or temporary file is left" test -z "$(ls -A /home/filea | grep '^\.oxpanel')"
check "the job's request file is gone" test -z "$(ls /var/lib/oxpanel/file-jobs | grep '\.request$')"
check "no job unit left behind" bash -c '! systemctl list-units --all --no-legend "oxpanel-files-*" | grep -q .'

if grep -q ' disk_quota=true ' <(oxpanel-ctl host info); then
  echo "-- the disk quota during an upload"
  check "a 4 MiB quota for fileb" grep -q '^changed=true' <(oxpanel-ctl tenant set-limits fileb --disk 4M)
  head -c $((8 << 20)) /dev/urandom > "$FDIR/8m.bin"
  check "an upload beyond the quota fails with RESOURCE_EXHAUSTED" bash -c 'oxpanel-ctl files put fileb "$1/8m.bin" big.bin 2>&1 | grep -q ResourceExhausted' _ "$FDIR"
  # (useradd may have copied /etc/skel dot-files into the home: only ours count.)
  check "and leaves no partial file and no target ($(ls -A /home/fileb | tr '\n' ' '))" bash -c '! ls -A /home/fileb | grep -qE "^\.oxpanel-|^big\.bin$"'
  check "no upload stays recorded" test -z "$(ls /var/lib/oxpanel/uploads)"
  oxpanel-ctl tenant set-limits fileb >/dev/null
fi
check "no drift after the file manager" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "remove filea.test" grep -q '^removed=true' <(oxpanel-ctl vhost remove filea.test)
check "delete filea" grep -q '^deleted=true' <(oxpanel-ctl tenant delete filea --remove-home)
check "delete fileb" grep -q '^deleted=true' <(oxpanel-ctl tenant delete fileb --remove-home)
check "their file jobs are forgotten" test -z "$(ls /var/lib/oxpanel/file-jobs)"
rm -rf "$FDIR"

echo "== essentials: scheduled tasks, PHP settings per site, scheduled backups"
cp -p /etc/oxpanel/daemon.env /root/daemon.env.ess
# For this section only: tasks may run every minute, and the backup
# scheduler looks every 5 seconds (both are host settings).
printf 'OXPANEL_TASK_MIN_INTERVAL_MINUTES=1\nOXPANEL_BACKUP_SCHEDULE_CHECK_SECS=5\n' >> /etc/oxpanel/daemon.env
systemctl restart oxpanel-daemon
oxpanel-ctl tenant create ess --memory 512M --tasks-max 256 >/dev/null
oxpanel-ctl tenant create essb >/dev/null
as_user essb sh -c 'echo secret-of-essb > /home/essb/secret.txt'
check "host info reports the essentials settings" grep -q ' task_max_per_tenant=20 task_min_interval=1m task_max_timeout=3600s backup_schedules=true backup_schedule_default=off' <(oxpanel-ctl host info)
# The line of task $2 of tenant $1; wait until it has run and ended with result $3.
task_line() { oxpanel-ctl task list "$1" | grep "^task=$2 "; }
task_settled() { local i; for i in $(seq 1 300); do task_line "$1" "$2" | grep -qE "running=false last_started=[1-9][0-9]* last_finished=[0-9]+ last_result=$3 " && return 0; sleep 0.2; done; task_line "$1" "$2"; return 1; }
lines_of() { if [ -f "$1" ]; then wc -l < "$1"; else echo 0; fi; }
export -f task_line task_settled lines_of

echo "-- scheduled tasks: PHP, Python and Node.js scripts as the tenant"
as_user ess sh -c 'mkdir -p /home/ess/cron && cat > /home/ess/cron/job.php' <<'PHP'
<?php
file_put_contents(__DIR__ . '/ran-php.txt', date('c') . "\n", FILE_APPEND);
$cg = trim(@file_get_contents('/proc/self/cgroup'));
echo 'php-task user=' . getenv('USER') . ' args=' . implode(',', array_slice($argv, 1))
  . ' other=' . (@file_get_contents('/home/essb/secret.txt') === false ? 'blocked' : 'READABLE')
  . ' etc=' . (@file_put_contents('/etc/oxpanel-task-probe', 'x') === false ? 'blocked' : 'WRITABLE')
  . ' socket=' . (@stream_socket_client('unix:///run/oxpanel/oxpanel.sock') === false ? 'blocked' : 'OPEN')
  . ' slice=' . (strpos($cg, 'oxpanel-tenant-ess.slice') !== false ? 'tenant' : $cg) . "\n";
PHP
as_user ess sh -c 'cat > /home/ess/cron/job.py' <<'PY'
import os, sys
with open(os.path.join(os.path.dirname(__file__), "ran-py.txt"), "a") as f:
    f.write("ran\n")
print(f"py-task uid={os.getuid()} prefix={sys.prefix} args={','.join(sys.argv[1:])}", flush=True)
PY
as_user ess sh -c 'cat > /home/ess/cron/job.js' <<'JS'
const fs = require('fs');
let other = 'blocked';
try { fs.readFileSync('/home/essb/secret.txt'); other = 'READABLE'; } catch (e) {}
console.log(`node-task uid=${process.getuid()} other=${other} args=${process.argv.slice(2).join(',')}`);
JS
check "the tenant's virtualenv is created as the tenant" as_user ess /usr/bin/python3 -m venv /home/ess/venv
TP=oxpanel-task-ess-phpjob
TPY=oxpanel-task-ess-pyjob
TN=oxpanel-task-ess-nodejob
if [ -x /usr/bin/php ]; then
  out="$(oxpanel-ctl task set ess phpjob --php cron/job.php --arg one --arg 'two words' --arg=--three --schedule 'every 1m')"; echo "$out"
  check "a PHP task is created" bash -c 'grep -q "^changed=true" <<<"$1" && grep -q "calendar=\"\*-\*-\* \*:00/01:00\"" <<<"$1"' _ "$out"
  check "its service and timer are written" test -f "/etc/systemd/system/$TP.service" -a -f "/etc/systemd/system/$TP.timer"
  check "the timer is enabled and active" bash -c 'systemctl -q is-enabled "$1.timer" && systemctl -q is-active "$1.timer"' _ "$TP"
  check "the task runs as the tenant, in its slice" bash -c 'test "$(systemctl show -p User --value "$1.service")" = ess && test "$(systemctl show -p Slice --value "$1.service")" = oxpanel-tenant-ess.slice' _ "$TP"
  check "the timer spreads its start with a fixed random delay" bash -c 'test "$(systemctl show -p RandomizedDelayUSec --value "$1.timer")" = 59s && test "$(systemctl show -p FixedRandomDelay --value "$1.timer")" = yes' _ "$TP"
  check "the time limit is the default 300 s" test "$(systemctl show -p TimeoutStartUSec --value "$TP.service")" = 5min
  check "run now starts it" grep -q '^started=true' <(oxpanel-ctl task run ess phpjob)
  check "it ran and succeeded" task_settled ess phpjob success
  check "its output is readable, it ran as the tenant with its arguments, confined and counted in the tenant's slice" grep -q 'php-task user=ess args=one,two words,--three other=blocked etc=blocked socket=blocked slice=tenant' <(oxpanel-ctl task log ess phpjob)
  check "the file it wrote belongs to the tenant" test "$(stat -c %U /home/ess/cron/ran-php.txt)" = ess
  check "the next run is known" bash -c 'task_line ess phpjob | grep -qE " next_run=[1-9]"'
else
  echo "skip - php-cli is not installed: PHP tasks are refused"
  check "a PHP task is refused without php-cli" bash -c '! oxpanel-ctl task set ess phpjob --php cron/job.php --schedule "every 1m" 2>&1 | grep -q changed='
fi
out="$(oxpanel-ctl task set ess pyjob --python cron/job.py --venv venv --arg x --schedule 'every 1m')"; echo "$out"
check "a Python task with the tenant's virtualenv is created" grep -q '^changed=true' <<<"$out"
check "systemd executes env, a system binary, for the virtualenv" grep -q 'path=/usr/bin/env ; argv\[\]=/usr/bin/env /home/ess/venv/bin/python /home/ess/cron/job.py x ;' <(systemctl show -p ExecStart --value "$TPY.service")
check "run now runs the Python task" grep -q '^started=true' <(oxpanel-ctl task run ess pyjob)
check "the Python task succeeded" task_settled ess pyjob success
check "it ran as the tenant in its virtualenv" grep -q "py-task uid=$(id -u ess) prefix=/home/ess/venv args=x" <(oxpanel-ctl task log ess pyjob)
check "a Node.js task is created" grep -q '^changed=true' <(oxpanel-ctl task set ess nodejob --node cron/job.js --arg a --schedule 'daily 03:00' --tz Europe/Berlin)
check "its calendar carries the time zone" grep -q '^OnCalendar=\*-\*-\* 03:00:00 Europe/Berlin$' "/etc/systemd/system/$TN.timer"
check "systemd accepts the calendar expression" bash -c 'systemctl show -p TimersCalendar --value "$1.timer" | grep -q "Europe/Berlin"' _ "$TN"
check "run now runs the Node.js task" grep -q '^started=true' <(oxpanel-ctl task run ess nodejob)
check "the Node.js task succeeded" task_settled ess nodejob success
check "it ran as the tenant and could not read another tenant" grep -q "node-task uid=$(id -u ess) other=blocked args=a" <(oxpanel-ctl task log ess nodejob)
TASKS_SINCE=$(date +%s)
PHP_RUNS=$(lines_of /home/ess/cron/ran-php.txt); PY_RUNS=$(lines_of /home/ess/cron/ran-py.txt)

echo "-- scheduled tasks: time limit, no overlap, a missing script"
as_user ess sh -c 'cat > /home/ess/cron/slow.py' <<'PY'
import subprocess, time
subprocess.Popen(["sleep", "300"])  # a child that would outlive the task
print("slow-task started", flush=True)
time.sleep(300)
PY
check "a task with a 10 s limit" grep -q '^changed=true' <(oxpanel-ctl task set ess slow --python cron/slow.py --schedule 'daily 04:00' --timeout 10)
check "run now starts it" grep -q '^started=true' <(oxpanel-ctl task run ess slow)
check "while it runs, a second start is refused (no overlap)" bash -c 'for i in $(seq 1 50); do task_line ess slow | grep -q "running=true" && break; sleep 0.1; done; grep -q "^started=false" <(oxpanel-ctl task run ess slow)'
check "it is counted in the tenant's slice" bash -c 'for i in $(seq 1 50); do p=$(pgrep -u ess -f slow.py | head -1); if [ -n "$p" ] && grep -q oxpanel-tenant-ess.slice "/proc/$p/cgroup" && [ "$(systemctl show -p TasksCurrent --value oxpanel-tenant-ess.slice)" -ge 1 ] 2>/dev/null; then exit 0; fi; sleep 0.1; done; systemctl show -p TasksCurrent oxpanel-tenant-ess.slice; cat /proc/$p/cgroup; exit 1'
if selinuxenabled 2>/dev/null; then
  check "it runs in the application domain" bash -c 'ps -eo label,user,args | grep "slow.py" | grep -v grep | grep -q "oxpanel_app_t"'
fi
check "it is ended at its time limit" task_settled ess slow timeout
check "nothing it started outlives it" bash -c '! pgrep -u ess -f "sleep 300" && ! pgrep -u ess -f slow.py'
check "a task whose script is gone fails visibly" bash -c 'oxpanel-ctl task set ess gone --php cron/nope.php --schedule "daily 05:00" >/dev/null || oxpanel-ctl task set ess gone --node cron/nope.js --schedule "daily 05:00" >/dev/null; oxpanel-ctl task run ess gone | grep -q "^started=true" && task_settled ess gone exit-code && oxpanel-ctl task log ess gone | grep -qiE "could not open input file|cannot find module"'

echo "-- scheduled tasks: every field refuses injection"
before_units="$(ls /etc/systemd/system | grep -c '^oxpanel-task-' || true)"
for bad in "x;y" "X" "-x" "a b" $'job\nUser=root' "job.x" "../x" "$(printf 'a%.0s' $(seq 1 33))"; do
  check_not "task name '${bad//$'\n'/\\n}' is refused" oxpanel-ctl task set ess "$bad" --node cron/job.js --schedule 'every 1m'
done
for bad in "/etc/passwd" "../essb/secret.txt" $'cron/job.js\nExecStartPre=/bin/sh' "cron/job.js; id" 'cron/$(id).js' "cron/a b.js"; do
  check_not "script '${bad//$'\n'/\\n}' is refused" oxpanel-ctl task set ess inj --node "$bad" --schedule 'every 1m'
done
for bad in 'a"b' "a'b" 'a`id`' 'a\nb' '$HOME' '${HOME}' '%h' $'a\nb' $'a\tb'; do
  check_not "argument '${bad//$'\n'/\\n}' is refused" oxpanel-ctl task set ess inj --node cron/job.js --arg "$bad" --schedule 'every 1m'
done
for bad in 'every 7m' 'every 5h' 'daily 24:00' 'weekly sun 25:00' 'monthly 29 01:00' 'monthly 0 01:00'; do
  check_not "schedule '$bad' is refused" oxpanel-ctl task set ess inj --node cron/job.js --schedule "$bad"
done
for bad in $'UTC\nOnCalendar=*:*' 'Mars/Base' '../../etc/passwd' 'leapseconds' 'Europe/Berlin;x'; do
  check_not "time zone '${bad//$'\n'/\\n}' is refused" oxpanel-ctl task set ess inj --node cron/job.js --schedule 'daily 01:00' --tz "$bad"
done
check_not "a virtualenv outside the home is refused" oxpanel-ctl task set ess inj --python cron/job.py --venv ../../usr --schedule 'every 1m'
check_not "a time limit beyond the host's is refused" oxpanel-ctl task set ess inj --node cron/job.js --schedule 'every 1m' --timeout 99999
check_not "a task for a tenant that does not exist is refused" oxpanel-ctl task set nosuchtenant inj --node cron/job.js --schedule 'every 1m'
check "refused requests created no unit" test "$(ls /etc/systemd/system | grep -c '^oxpanel-task-' || true)" = "$before_units"

echo "-- scheduled tasks: a URL of the tenant's own site"
out="$(oxpanel-ctl vhost set ess.test --tenant ess --php)"
oxpanel-ctl vhost set essb.test --tenant essb >/dev/null
as_user ess sh -c 'cat > /home/ess/public_html/hit.php' <<'PHP'
<?php file_put_contents(__DIR__ . '/hits.txt', ($_GET['x'] ?? '-') . "\n", FILE_APPEND); echo "hit";
PHP
check_not "a URL of another tenant's site is refused" oxpanel-ctl task set ess url --url 'http://essb.test/' --schedule 'every 1m'
check_not "a URL with a port is refused" oxpanel-ctl task set ess url --url 'http://ess.test:8080/' --schedule 'every 1m'
check_not "a URL with shell or unit syntax is refused" oxpanel-ctl task set ess url --url 'http://ess.test/$(id)' --schedule 'every 1m'
check "a URL task of its own site is created" grep -q '^changed=true' <(oxpanel-ctl task set ess url --url 'http://ess.test/hit.php?x=a%2Fb' --schedule 'hourly at :07')
check "run now fetches it through this host's web server" bash -c 'oxpanel-ctl task run ess url | grep -q "^started=true" && task_settled ess url success'
check "the request reached the tenant's site" grep -qx 'a/b' /home/ess/public_html/hits.txt
check "the task reports the status" grep -q 'HTTP 200, 3 bytes' <(oxpanel-ctl task log ess url)

echo "-- scheduled tasks: suspension, reconciliation"
check "no drift with tasks" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
cp -p "/etc/systemd/system/$TN.service" /root/task-unit.bak
echo "# edited" >> "/etc/systemd/system/$TN.service"
check "an edited task unit is drift" grep -q 'kind=DRIFT_KIND_TASK_UNIT_DRIFT subject=ess/nodejob' <(oxpanel-ctl host reconcile)
cp -p /root/task-unit.bak "/etc/systemd/system/$TN.service"
touch /etc/systemd/system/oxpanel-task-stray-x.timer
check "a stray task unit is an orphan" grep -q 'kind=DRIFT_KIND_ORPHAN_TASK_UNIT' <(oxpanel-ctl host reconcile)
rm -f /etc/systemd/system/oxpanel-task-stray-x.timer
check "disabling a task disables its timer" bash -c 'oxpanel-ctl task set ess nodejob --node cron/job.js --arg a --schedule "daily 03:00" --tz Europe/Berlin --disabled >/dev/null && ! systemctl -q is-enabled "$1.timer" && ! systemctl -q is-active "$1.timer"' _ "$TN"
check "suspending the tenant stops and disables every timer" bash -c 'oxpanel-ctl tenant suspend ess >/dev/null && ! systemctl -q is-active "$1.timer" && ! systemctl -q is-enabled "$1.timer"' _ "$TPY"
check_not "run now is refused while suspended" oxpanel-ctl task run ess pyjob
check "resuming enables the timers of enabled tasks again" bash -c 'oxpanel-ctl tenant resume ess >/dev/null && systemctl -q is-active "$1.timer" && systemctl -q is-enabled "$1.timer" && ! systemctl -q is-enabled "$2.timer"' _ "$TPY" "$TN"
check "no drift after suspend and resume" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "deleting a task removes its units" bash -c 'oxpanel-ctl task delete ess gone | grep -q "^deleted=true" && test ! -e /etc/systemd/system/oxpanel-task-ess-gone.service && test ! -e /etc/systemd/system/oxpanel-task-ess-gone.timer'
check "deleting it again is a no-op" grep -q '^deleted=false' <(oxpanel-ctl task delete ess gone)

echo "-- PHP settings per site"
as_user ess sh -c 'cat > /home/ess/public_html/ini.php' <<'PHP'
<?php foreach (['memory_limit', 'upload_max_filesize', 'post_max_size', 'max_execution_time', 'max_input_time', 'max_input_vars', 'display_errors', 'date.timezone'] as $k) echo "$k=" . ini_get($k) . "\n";
PHP
as_user ess sh -c 'cat > /home/ess/public_html/upload.php' <<'PHP'
<?php echo 'size=' . ($_FILES['f']['size'] ?? 'none') . ' error=' . ($_FILES['f']['error'] ?? 'none');
PHP
as_user ess sh -c 'cat > /home/ess/public_html/busy.php' <<'PHP'
<?php $t = microtime(true); while (microtime(true) - $t < 8) { $x = sqrt(mt_rand()); } echo "finished";
PHP
head -c 3145728 /dev/urandom > /root/upload-3m.bin
oxpanel-ctl vhost set ess2.test --tenant ess --php >/dev/null
# The ini lines of ess.test's ini.php include every line given (polled: Nginx reloads).
ini_has() { local i body want ok; for i in $(seq 1 50); do body="$(curl -s -H 'Host: ess.test' http://127.0.0.1/ini.php)"; ok=1; for want in "$@"; do grep -qxE -- "$want" <<<"$body" || ok=0; done; [ "$ok" = 1 ] && return 0; sleep 0.1; done; echo "$body"; return 1; }
export -f ini_has
ess_pool_before="$(sha256sum < /etc/oxpanel-php/ess.conf)"
ess_conf_before="$(sha256sum < /etc/nginx/oxpanel.d/ess.test.conf)"
upload_code() { curl -s -o /dev/null -w '%{http_code}' -H 'Host: ess.test' -F "f=@/root/upload-3m.bin" http://127.0.0.1/upload.php; }
check "by default a 3 MiB upload is refused by the web server" test "$(upload_code)" = 413
DEFAULTS=(memory_limit=128M upload_max_filesize=2M post_max_size=8M max_execution_time=30 max_input_time=60 max_input_vars=1000 'display_errors=(0|off|)')
check "by default the site runs with PHP's settings" ini_has "${DEFAULTS[@]}"
out="$(oxpanel-ctl php set ess.test --memory-limit 256M --upload-max 8M --max-execution-time 2 --max-input-time 30 --max-input-vars 2000 --display-errors --timezone Europe/Berlin)"; echo "$out"
check "the settings are stored and reported with what applies" bash -c 'grep -q "^changed=true" <<<"$1" && grep -q "php.memory_limit=256M .* effective.post_max_size=9M" <<<"$1"' _ "$out"
check "the site gets its own pool and socket" bash -c 'grep -q "^\[ess.test\]$" /etc/oxpanel-php/ess.conf && grep -q "fastcgi_pass unix:/run/oxpanel-php/ess/ess.test.sock;" /etc/nginx/oxpanel.d/ess.test.conf'
SET=(upload_max_filesize=8M post_max_size=9M max_execution_time=2 max_input_time=30 max_input_vars=2000 'display_errors=(1|on|On)' date.timezone=Europe/Berlin)
check "every setting takes effect in a real request" ini_has memory_limit=256M "${SET[@]}"
check "the web server follows: an upload larger than the old limit succeeds" bash -c 'test "$(curl -s -H "Host: ess.test" -F "f=@/root/upload-3m.bin" http://127.0.0.1/upload.php)" = "size=3145728 error=0"'
check "the execution-time limit cuts a CPU-bound script" bash -c 'b="$(curl -s -m 30 -H "Host: ess.test" http://127.0.0.1/busy.php)"; ! grep -q finished <<<"$b" && grep -q "Maximum execution time of 2 second" <<<"$b"'
check "the tenant's other site keeps the default pool" grep -q 'fastcgi_pass unix:/run/oxpanel-php/ess/php.sock;' /etc/nginx/oxpanel.d/ess2.test.conf
check_not "a value above the host maximum is refused" oxpanel-ctl php set ess.test --memory-limit 100G
check_not "a value below the minimum is refused" oxpanel-ctl php set ess.test --max-input-vars 50
check_not "post_max_size below upload_max_filesize is refused" oxpanel-ctl php set ess.test --upload-max 64M --post-max 8M
check_not "an unknown time zone is refused" oxpanel-ctl php set ess.test --timezone Mars/Base
check_not "a time zone that would inject a directive is refused" oxpanel-ctl php set ess.test --timezone $'UTC\nphp_admin_value[open_basedir]=/'
check_not "a site without PHP has no PHP settings" oxpanel-ctl php set essb.test --memory-limit 256M
check "a plan's cap is set" grep -q "php_limits.memory_limit=128M" <(oxpanel-ctl php limits ess --memory-limit 128M)
check "and applies at once" ini_has memory_limit=128M "${SET[@]}"
check_not "and a value above it is refused" oxpanel-ctl php set ess.test --memory-limit 256M
check "no drift with site pools" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "clearing the settings restores exactly the files of before" bash -c 'oxpanel-ctl php limits ess >/dev/null && oxpanel-ctl php set ess.test | grep -q "php=default" && test "$(sha256sum < /etc/oxpanel-php/ess.conf)" = "$1" && test "$(sha256sum < /etc/nginx/oxpanel.d/ess.test.conf)" = "$2"' _ "$ess_pool_before" "$ess_conf_before"
check "and the site runs with PHP's defaults again" ini_has "${DEFAULTS[@]}"
rm -f /root/upload-3m.bin

echo "-- scheduled tasks ran on their schedule meanwhile"
if [ -x /usr/bin/php ]; then
  check "the PHP task ran again by its timer" bash -c 'for i in $(seq 1 180); do test "$(lines_of /home/ess/cron/ran-php.txt)" -gt "$1" && exit 0; sleep 1; done; exit 1' _ "$PHP_RUNS"
fi
check "the Python task ran again by its timer" bash -c 'for i in $(seq 1 180); do test "$(lines_of /home/ess/cron/ran-py.txt)" -gt "$1" && exit 0; sleep 1; done; exit 1' _ "$PY_RUNS"
check "a timer run is recorded like a manual one" task_settled ess pyjob success
info_elapsed=$(( $(date +%s) - TASKS_SINCE )); echo "info - timers fired within ${info_elapsed}s"

echo "-- scheduled backups"
SCH=/var/lib/oxpanel/backup-schedules/ess.json
check "by default a tenant follows the host default (off)" grep -q '^tenant=ess frequency=off host_default=true ' <(oxpanel-ctl backup-schedule show ess)
# Twelve hours from now, so that no slot passes while these checks run.
SH=$(( ($(date -u +%-H) + 12) % 24 )); SHH=$(printf %02d "$SH")
out="$(oxpanel-ctl backup-schedule set ess daily --hour "$SH")"; echo "$out"
check "a daily schedule at HH:MM UTC, the minute assigned" bash -c 'grep -qE "^tenant=ess frequency=daily host_default=false at='"$SHH"':[0-5][0-9]UTC weekday=[a-z]+\(assigned\) next_run=[1-9][0-9]* last_run=0 last_job=- last_result=none enabled_on_host=true$" <<<"$1"' _ "$out"
check "the schedule record is root-only" test "$(stat -c %a "$SCH")" = 600
check "setting it starts nothing at once" bash -c 'sleep 7; test -z "$(oxpanel-ctl backup list ess)"'
# The host was off for three days: the last handled slot lies three days back.
rewind_schedule() { python3 -c 'import json,sys; p=sys.argv[1]; r=json.load(open(p)); r["last_slot_unix"]-=3*86400; json.dump(r,open(p,"w"))' "$SCH"; }
schedule_result() { local i; for i in $(seq 1 120); do oxpanel-ctl backup-schedule show ess | grep -q " last_result=$1 " && return 0; sleep 1; done; oxpanel-ctl backup-schedule show ess; return 1; }
systemctl stop oxpanel-daemon; rewind_schedule; systemctl start oxpanel-daemon
check "after downtime the scheduler catches up with one backup" schedule_result succeeded
check "exactly one backup was made" test "$(oxpanel-ctl backup list ess | grep -c '^backup=')" = 1
check "and only one, at the next rounds too" bash -c 'sleep 12; test "$(oxpanel-ctl backup list ess | grep -c "^backup=")" = 1'
check "the result names the job and the run" grep -qE 'last_run=[1-9][0-9]* last_job=j[0-9]+ last_result=succeeded' <(oxpanel-ctl backup-schedule show ess)
systemctl stop oxpanel-daemon
echo 'OXPANEL_BACKUP_MIN_FREE_BYTES=999999999999999999' >> /etc/oxpanel/daemon.env
rewind_schedule
systemctl start oxpanel-daemon
check "a scheduled backup that cannot run is recorded as failed" schedule_result failed
check "with its reason" grep -q '^last_message=not enough free space' <(oxpanel-ctl backup-schedule show ess)
check "and the next run is still scheduled" grep -qE ' next_run=[1-9][0-9]* ' <(oxpanel-ctl backup-schedule show ess)
check "a failed run leaves no backup behind" test "$(oxpanel-ctl backup list ess | grep -c '^backup=')" = 1
sed -i '/^OXPANEL_BACKUP_MIN_FREE_BYTES=999999999999999999$/d' /etc/oxpanel/daemon.env
systemctl restart oxpanel-daemon
check "weekly with a chosen weekday" grep -qE "^tenant=ess frequency=weekly host_default=false at=$SHH:[0-5][0-9]UTC weekday=tue " <(oxpanel-ctl backup-schedule set ess weekly --hour "$SH" --weekday tue)
check_not "an hour beyond 23 is refused" oxpanel-ctl backup-schedule set ess daily --hour 24
check "back to the host default" grep -q 'frequency=off host_default=true' <(oxpanel-ctl backup-schedule set ess default)
touch /var/lib/oxpanel/backup-schedules/ghost.json; echo '{"version":1,"tenant":"ghost"}' > /var/lib/oxpanel/backup-schedules/ghost.json
check "a schedule of a tenant that does not exist is an orphan" grep -q 'kind=DRIFT_KIND_ORPHAN_BACKUP_SCHEDULE subject=ghost' <(oxpanel-ctl host reconcile)
rm -f /var/lib/oxpanel/backup-schedules/ghost.json

echo "-- deleting tenants removes their tasks and schedules"
check "a task of essb" grep -q '^changed=true' <(oxpanel-ctl task set essb b --python cron/x.py --schedule 'daily 01:00')
oxpanel-ctl vhost remove essb.test >/dev/null
check "a plain delete removes the tenant's tasks" bash -c 'oxpanel-ctl tenant delete essb --remove-home | grep -q "^deleted=true" && test ! -e /etc/systemd/system/oxpanel-task-essb-b.timer && test -z "$(ls /var/lib/oxpanel/tasks | grep "^essb\.")"'
check "the cascade removes tasks, units and the schedule" bash -c 'timeout 300 oxpanel-ctl tenant delete ess --cascade --confirm ess --wait | grep -q state=JOB_STATE_SUCCEEDED && test -z "$(ls /etc/systemd/system | grep "^oxpanel-task-ess-")" && test -z "$(ls /var/lib/oxpanel/tasks)" && test ! -e /var/lib/oxpanel/backup-schedules/ess.json'
check "no timer of a deleted tenant is left in systemd" bash -c '! systemctl list-timers --all --no-legend "oxpanel-task-*" | grep -q .'
check "no drift after the essentials checks" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
cp -p /root/daemon.env.ess /etc/oxpanel/daemon.env
systemctl restart oxpanel-daemon
echo "== DNS hosting"
if [ -x /usr/sbin/named ] && [ -x /usr/bin/dig ] && [ -f /usr/share/publicsuffix/public_suffix_list.dat ]; then
  DT=/root/dns-test; rm -rf "$DT"; mkdir -p "$DT"
  P=127.0.0.1
  dq() { dig +norec +time=2 +tries=2 @"$P" "$@"; }
  ds() { dig +short +norec +time=2 +tries=2 @"$P" "$@"; }
  sec() { dig +short +norec +time=2 +tries=2 @"$P" -p 853 "$@"; }
  soa_serial() { dig +short +norec +time=2 +tries=1 @"$P" ${2:+-p "$2"} "$1" SOA | awk '{print $3}'; }
  zone_file() { cat "/var/lib/oxpanel-dns/zones/$1.zone"; }
  eventually() { local n="$1"; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; "$@"; }
  check "DNS hosting is off by default" grep -q '^dns=false ' <(oxpanel-ctl host info)
  check_not "a zone is refused while DNS hosting is off" oxpanel-ctl dns zone-create dnsa.oxtest --tenant alice
  check "--check-config refuses DNS hosting without its settings" bash -c 'OXPANEL_DNS=true /usr/sbin/oxpanel-daemon --check-config 2>&1 | grep -q OXPANEL_DNS_NAMESERVERS'
  cp -p /etc/oxpanel/daemon.env "$DT/daemon.env.bak"
  printf '%s\n' OXPANEL_DNS=true OXPANEL_DNS_NAMESERVERS=ns1.oxtest.example,ns2.oxtest.example \
    OXPANEL_DNS_SOA_CONTACT=hostmaster@oxtest.example OXPANEL_DNS_IPV4=192.0.2.80 OXPANEL_DNS_IPV6=2001:db8::80 \
    OXPANEL_DNS_SECONDARIES=127.0.0.1:853 OXPANEL_DNS_CHECK_RESOLVER=127.0.0.1:853 >> /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  check "the DNS server was set up and started by the daemon" eventually 40 systemctl -q is-active oxpanel-dns
  check "host info: DNS hosting available, server running" grep -q '^dns=true dns_available=true dns_server_running=true ' <(oxpanel-ctl host info)
  check "host info: the name servers and addresses" grep -q 'nameservers=ns1.oxtest.example,ns2.oxtest.example secondaries=127.0.0.1:853 ipv4=192.0.2.80 ipv6=2001:db8::80' <(oxpanel-ctl host info)
  check "host info: no warnings (a secondary is configured)" bash -c '! oxpanel-ctl host info | grep -q ^dns_warning='
  check "configuration owned root:named 0640" test "$(stat -c '%U:%G %a' /etc/named/oxpanel/named.conf /etc/named/oxpanel/transfer.key /etc/named/oxpanel/rndc.key | sort -u)" = "root:named 640"
  check "the distribution's named.conf is untouched" bash -c '! rpm -V bind | grep -q " /etc/named.conf$"'
  check "the stock named.service is not running" bash -c '! systemctl -q is-active named'
  check "named runs as named" test "$(ps -o user= -C named | sort -u)" = "named"
  check "version is hidden" bash -c '! dig +short @127.0.0.1 version.bind CH TXT | grep -qi bind'
  check "recursion is refused (not an open resolver)" grep -q 'status: REFUSED' <(dq +rec example.org A)
  check "no recursion offered" bash -c '! dig +rec @127.0.0.1 example.org A | grep -q "flags:.* ra"'

  # A plain secondary (a second BIND instance, as an operator would set one
  # up elsewhere): the transfer key, the primary, and the catalog. Port 853
  # is labelled dns_port_t by the stock policy.
  install -d -o named -g named -m 0770 /var/named/slaves/oxtest
  cat > /etc/named/oxtest-secondary.conf <<'CONF'
include "/etc/named/oxpanel/transfer.key";
options {
    directory "/var/named/slaves/oxtest";
    pid-file none;
    session-keyfile none;
    listen-on port 853 { 127.0.0.1; };
    listen-on-v6 { none; };
    recursion no;
    dnssec-validation no;
    catalog-zones {
        zone "catalog.oxpanel.invalid" default-masters { 127.0.0.1 key "oxpanel-transfer"; } zone-directory "/var/named/slaves/oxtest";
    };
};
controls { };
server 127.0.0.1 { keys { "oxpanel-transfer"; }; };
zone "catalog.oxpanel.invalid" { type slave; file "/var/named/slaves/oxtest/catalog.db"; masters { 127.0.0.1 key "oxpanel-transfer"; }; };
// Not served by OxPanel: a parent for the DNSSEC test, and a domain delegated elsewhere.
zone "parent.oxtest" { type master; file "/var/named/slaves/oxtest/parent.oxtest.db"; };
zone "elsewhere.oxtest" { type master; file "/var/named/slaves/oxtest/elsewhere.oxtest.db"; };
CONF
  printf 'parent.oxtest. 60 IN SOA ns.parent.oxtest. h.parent.oxtest. 1 60 60 600 60\nparent.oxtest. 60 IN NS ns.parent.oxtest.\nns.parent.oxtest. 60 IN A 192.0.2.53\n' > /var/named/slaves/oxtest/parent.oxtest.db
  printf 'elsewhere.oxtest. 60 IN SOA ns1.other.example. h.other.example. 1 60 60 600 60\nelsewhere.oxtest. 60 IN NS ns1.other.example.\nelsewhere.oxtest. 60 IN NS ns2.other.example.\n' > /var/named/slaves/oxtest/elsewhere.oxtest.db
  chown named:named /var/named/slaves/oxtest/*.db
  [ "$(getenforce 2>/dev/null)" = Enforcing ] && restorecon -R /etc/named/oxtest-secondary.conf /var/named/slaves/oxtest
  check "the test secondary's configuration is valid" named-checkconf /etc/named/oxtest-secondary.conf
  check "start the test secondary" systemd-run --unit=oxtest-dns-secondary --quiet /usr/sbin/named -f -u named -c /etc/named/oxtest-secondary.conf
  check "the test secondary answers" eventually 20 bash -c "dig +short @127.0.0.1 -p 853 parent.oxtest SOA | grep -q ns.parent.oxtest"

  echo "-- zones follow sites"
  for t in dnsa dnsb; do oxpanel-ctl tenant create "$t" --memory 128M >/dev/null; done
  check "site dnsa.oxtest with aliases" grep -q '^changed=true' <(oxpanel-ctl vhost set dnsa.oxtest --tenant dnsa --alias www.dnsa.oxtest --no-auto-https)
  check "the site reports its zone" grep -q ' dns_zone=dnsa.oxtest$' <(oxpanel-ctl vhost list --tenant dnsa)
  check "a zone was created for the site" grep -q '^zone=dnsa.oxtest tenant=dnsa automatic=true ' <(oxpanel-ctl dns zone-list)
  check "SOA from the configured name server and contact" grep -q '^ns1.oxtest.example. hostmaster.oxtest.example. [0-9]* 7200 3600 1209600 3600$' <(ds dnsa.oxtest SOA)
  check "NS records of the configured name servers" test "$(ds dnsa.oxtest NS | sort | tr '\n' ' ')" = "ns1.oxtest.example. ns2.oxtest.example. "
  check "A of the apex" test "$(ds dnsa.oxtest A)" = 192.0.2.80
  check "AAAA of the apex" test "$(ds dnsa.oxtest AAAA)" = 2001:db8::80
  check "A of the www alias" test "$(ds www.dnsa.oxtest A)" = 192.0.2.80
  check "answers are authoritative" grep -q 'flags: qr aa' <(dq dnsa.oxtest A)
  check "a name nobody created is NXDOMAIN" grep -q 'status: NXDOMAIN' <(dq nope.dnsa.oxtest A)
  check "the zone file is root's, 0644" test "$(stat -c '%U %a' /var/lib/oxpanel-dns/zones/dnsa.oxtest.zone)" = "root 644"
  check "the secondary got the zone through the catalog" eventually 40 bash -c "test \"\$(dig +short @127.0.0.1 -p 853 dnsa.oxtest A)\" = 192.0.2.80"
  check "and serves the primary's serial" eventually 40 bash -c "test \"\$(dig +short @127.0.0.1 -p 853 dnsa.oxtest SOA | awk '{print \$3}')\" = \"\$(dig +short @127.0.0.1 dnsa.oxtest SOA | awk '{print \$3}')\""
  s1="$(soa_serial dnsa.oxtest)"
  check "an alias added later gets its records" grep -q '^changed=true' <(oxpanel-ctl vhost set dnsa.oxtest --tenant dnsa --alias www.dnsa.oxtest --alias shop.dnsa.oxtest --no-auto-https)
  check "shop.dnsa.oxtest resolves" eventually 10 bash -c "test \"\$(dig +short @127.0.0.1 shop.dnsa.oxtest A)\" = 192.0.2.80"
  check "the serial increased" test "$(soa_serial dnsa.oxtest)" -gt "$s1"
  check "the secondary follows the change (NOTIFY + transfer)" eventually 40 bash -c "test \"\$(dig +short @127.0.0.1 -p 853 shop.dnsa.oxtest A)\" = 192.0.2.80"
  check "an alias removed loses its records" grep -q '^changed=true' <(oxpanel-ctl vhost set dnsa.oxtest --tenant dnsa --alias www.dnsa.oxtest --no-auto-https)
  check "shop.dnsa.oxtest is gone" eventually 10 bash -c "dig +norec @127.0.0.1 shop.dnsa.oxtest A | grep -q 'status: NXDOMAIN'"
  check "an opted-out site gets no zone" bash -c "oxpanel-ctl vhost set optout.oxtest --tenant dnsb --no-dns --no-auto-https | grep -q ' dns_zone=opted-out$' && ! oxpanel-ctl dns zone-list | grep -q '^zone=optout.oxtest '"
  check "the zone apex comes from the public suffix list" bash -c "oxpanel-ctl vhost set shop.dnsb.co.uk --tenant dnsb --no-auto-https | grep -q ' dns_zone=dnsb.co.uk$'"
  check "a site of tenant B inside tenant A's zone gets no records" bash -c "oxpanel-ctl vhost set blog.dnsa.oxtest --tenant dnsb --no-auto-https | grep -q ' dns_zone=-$' && dig +norec @127.0.0.1 blog.dnsa.oxtest A | grep -q 'status: NXDOMAIN'"

  echo "-- records"
  add() { oxpanel-ctl dns record-add dnsa.oxtest --tenant dnsa "$@"; }
  check "MX at the apex (external mail provider)" grep -q '^changed=true' <(add --name @ --type mx --priority 10 --value mx1.mail.example.net)
  check "second MX" grep -q '^changed=true' <(add --name @ --type mx --priority 20 --value mx2.mail.example.net.)
  check "MX on a subdomain" grep -q '^changed=true' <(add --name lists --type mx --priority 5 --value mx.lists.example.net)
  check "dig: MX with priorities" test "$(ds dnsa.oxtest MX | sort | tr '\n' ' ')" = "10 mx1.mail.example.net. 20 mx2.mail.example.net. "
  check "dig: subdomain MX" test "$(ds lists.dnsa.oxtest MX)" = "5 mx.lists.example.net."
  SPF="v=spf1 include:_spf.mail.example.net include:spf.protection.example.org$(for i in $(seq 1 16); do printf ' ip4:198.51.100.%s' "$i"; done) ip6:2001:db8::/32 -all"
  check "SPF longer than 255 characters" test "${#SPF}" -gt 255
  check "SPF as TXT" grep -q '^changed=true' <(add --name @ --type txt --value "$SPF")
  check "dig: SPF arrives whole (split into 255-byte strings)" test "$(dig +short @127.0.0.1 dnsa.oxtest TXT | grep spf1 | sed 's/" "//g; s/^"//; s/"$//')" = "$SPF"
  check "dig: SPF is two character-strings" test "$(dig +short @127.0.0.1 dnsa.oxtest TXT | grep spf1 | grep -o '" "' | wc -l)" = 1
  openssl genrsa 2048 2>/dev/null | openssl rsa -pubout 2>/dev/null | grep -v '^-----' | tr -d '\n' > "$DT/dkim.b64"
  printf 'v=DKIM1; k=rsa; p=%s' "$(cat "$DT/dkim.b64")" > "$DT/dkim.txt"
  check "DKIM (2048-bit key) as TXT on selector._domainkey" grep -q '^changed=true' <(add --name s1._domainkey --type txt --value-file "$DT/dkim.txt")
  check "dig: the DKIM key arrives whole" test "$(dig +short @127.0.0.1 s1._domainkey.dnsa.oxtest TXT | sed 's/" "//g; s/^"//; s/"$//')" = "$(cat "$DT/dkim.txt")"
  check "DKIM as CNAME (provider-hosted key)" grep -q '^changed=true' <(add --name s2._domainkey --type cname --value s2.domainkey.u123.mail.example.net)
  check "dig: DKIM CNAME" test "$(ds s2._domainkey.dnsa.oxtest CNAME)" = "s2.domainkey.u123.mail.example.net."
  check "DMARC on _dmarc" grep -q '^changed=true' <(add --name _dmarc --type txt --value "v=DMARC1; p=quarantine; rua=mailto:dmarc@dnsa.oxtest")
  check "dig: DMARC" test "$(ds _dmarc.dnsa.oxtest TXT)" = '"v=DMARC1; p=quarantine; rua=mailto:dmarc@dnsa.oxtest"'
  check "verification TXT" grep -q '^changed=true' <(add --name @ --type txt --value "provider-verification=4f1c2a")
  check "verification CNAME" grep -q '^changed=true' <(add --name a1b2c3 --type cname --value verify.mail.example.net)
  check "SRV for autodiscover" grep -q '^changed=true' <(add --name _autodiscover._tcp --type srv --priority 0 --weight 1 --port 443 --value autodiscover.mail.example.net)
  check "dig: SRV" test "$(ds _autodiscover._tcp.dnsa.oxtest SRV)" = "0 1 443 autodiscover.mail.example.net."
  check "CNAME" grep -q '^changed=true' <(add --name docs --type cname --value docs.example.net)
  check "dig: CNAME" test "$(ds docs.dnsa.oxtest CNAME)" = "docs.example.net."
  check "CAA" grep -q '^changed=true' <(add --name @ --type caa --caa-tag issue --value letsencrypt.org)
  check "dig: CAA" test "$(ds dnsa.oxtest CAA)" = '0 issue "letsencrypt.org"'
  check "A and AAAA records of the tenant's own" bash -c "oxpanel-ctl dns record-add dnsa.oxtest --tenant dnsa --name api --type a --value 198.51.100.7 | grep -q ^changed=true && oxpanel-ctl dns record-add dnsa.oxtest --tenant dnsa --name api --type aaaa --value 2001:db8::7 | grep -q ^changed=true"
  check "dig: A and AAAA" test "$(ds api.dnsa.oxtest A) $(ds api.dnsa.oxtest AAAA)" = "198.51.100.7 2001:db8::7"
  check "wildcard" grep -q '^changed=true' <(add --name '*.dev' --type a --value 198.51.100.8)
  check "dig: wildcard" test "$(ds anything.dev.dnsa.oxtest A)" = 198.51.100.8
  check "NS delegation of a subdomain, with glue" bash -c "oxpanel-ctl dns record-add dnsa.oxtest --tenant dnsa --name sub --type ns --value ns1.sub.dnsa.oxtest | grep -q ^changed=true && oxpanel-ctl dns record-add dnsa.oxtest --tenant dnsa --name ns1.sub --type a --value 198.51.100.53 | grep -q ^changed=true"
  check "dig: a referral for the delegated name" bash -c "dig +norec @127.0.0.1 x.sub.dnsa.oxtest A | grep -q 'AUTHORITY: 1' && dig +norec @127.0.0.1 x.sub.dnsa.oxtest A | grep -q 'sub.dnsa.oxtest.*NS.*ns1.sub.dnsa.oxtest'"
  check "a repeated record changes nothing" grep -q '^changed=false' <(add --name docs --type cname --value docs.example.net)
  id="$(add --name tmp --type txt --value one | awk -F'[= ]' '/^id=/{print $2}')"
  check "change a record" grep -q '^changed=true' <(oxpanel-ctl dns record-update dnsa.oxtest "$id" --tenant dnsa --name tmp --type txt --value two)
  check "dig: changed" test "$(ds tmp.dnsa.oxtest TXT)" = '"two"'
  check "remove a record" grep -q '^removed=true' <(oxpanel-ctl dns record-remove dnsa.oxtest "$id" --tenant dnsa)
  check "dig: removed" bash -c "dig +norec @127.0.0.1 tmp.dnsa.oxtest TXT | grep -q 'status: NXDOMAIN'"
  check "the engine's records are listed as protected" bash -c "oxpanel-ctl dns zone-show dnsa.oxtest --tenant dnsa | grep -q '^id=0 name=www type=A .* protected=true origin=site:dnsa.oxtest '"
  check "TXT text with zone-file syntax stays literal text" grep -q '^changed=true' <(add --name lit --type txt --value '$INCLUDE /etc/shadow ; ( ) "q" \e')
  check "dig: literal" test "$(ds lit.dnsa.oxtest TXT)" = '"$INCLUDE /etc/shadow ; ( ) \"q\" \\e"'

  echo "-- refusals: protection, rules, injection"
  before="$(sha256sum /var/lib/oxpanel-dns/zones/dnsa.oxtest.zone)"
  check_not "A at a site's name (protected)" add --name www --type a --value 198.51.100.9
  check_not "CNAME at a site's name (protected)" add --name www --type cname --value x.example.net
  check_not "CNAME at the apex" add --name @ --type cname --value x.example.net
  check_not "NS at the apex (protected)" add --name @ --type ns --value ns.evil.example
  check_not "a second record beside a CNAME" add --name docs --type txt --value x
  check_not "MX pointing at a CNAME" add --name @ --type mx --priority 30 --value docs.dnsa.oxtest
  check_not "a record under a delegation" add --name x.sub --type txt --value x
  check_not "a fully-qualified name where a relative one is meant" add --name www.dnsa.oxtest --type txt --value x
  for bad in $'a\nb' 'a;b' '$INCLUDE' '$GENERATE' '(' ')' 'a"b' 'a\b' 'a b' "$(printf 'a%.0s' $(seq 1 64))" '..' '-x' 'x.*' '@.x'; do
    check_not "record name '$(printf %q "$bad")' is refused" add --name "$bad" --type txt --value x
  done
  for bad in $'1.2.3.4\nevil. 1 IN A 6.6.6.6' '1.2.3.4 ; x' '1.2.3' '0.0.0.0' '01.2.3.4'; do
    check_not "A value '$(printf %q "$bad")' is refused" add --name inj --type a --value "$bad"
  done
  for bad in $'x.example.net\nevil' 'x.example.net;' 'x example.net' '(x.example.net)' '"x.example.net"' '$INCLUDE' 'localhost' '192.0.2.1'; do
    check_not "CNAME target '$(printf %q "$bad")' is refused" add --name inj --type cname --value "$bad"
  done
  check_not "TXT with a line break is refused" add --name inj --type txt --value $'a\nevil. 1 IN A 6.6.6.6'
  check_not "TXT with a tab is refused" add --name inj --type txt --value $'a\tb'
  check_not "TXT over 4000 characters is refused" add --name inj --type txt --value "$(head -c 4001 /dev/zero | tr '\0' a)"
  check_not "CAA value with a quote is refused" add --name @ --type caa --caa-tag issue --value 'le"; x'
  check_not "a TTL below 60 is refused" add --name inj --type a --value 198.51.100.1 --ttl 59
  check_not "an MX priority beyond 65535 is refused" add --name @ --type mx --priority 70000 --value mx.example.net
  check "nothing reached the zone file" test "$(sha256sum /var/lib/oxpanel-dns/zones/dnsa.oxtest.zone)" = "$before"

  echo "-- tenants"
  check_not "tenant B cannot read tenant A's zone" oxpanel-ctl dns zone-show dnsa.oxtest --tenant dnsb
  check_not "tenant B cannot add a record to it" oxpanel-ctl dns record-add dnsa.oxtest --tenant dnsb --name evil --type a --value 6.6.6.6
  check_not "tenant B cannot reset it" oxpanel-ctl dns zone-reset dnsa.oxtest --tenant dnsb
  check "tenant B's delete of it is a no-op" grep -q '^deleted=false' <(oxpanel-ctl dns zone-delete dnsa.oxtest --tenant dnsb)
  check_not "tenant B cannot create the zone" oxpanel-ctl dns zone-create dnsa.oxtest --tenant dnsb
  check_not "tenant B cannot create a zone inside it" oxpanel-ctl dns zone-create evil.dnsa.oxtest --tenant dnsb
  check_not "nobody can create a zone for a public suffix" oxpanel-ctl dns zone-create co.uk --tenant dnsb
  check "tenant A's zone is intact" test "$(sha256sum /var/lib/oxpanel-dns/zones/dnsa.oxtest.zone)" = "$before"

  echo "-- validation, reloads, serials"
  check "the zone transfer is refused to strangers" bash -c "dig @127.0.0.1 dnsa.oxtest AXFR | grep -qi 'transfer failed'"
  check "the zone transfer works with the TSIG key" bash -c "dig -k /etc/named/oxpanel/transfer.key @127.0.0.1 dnsa.oxtest AXFR | grep -q 'mx1.mail.example.net'"
  check "the catalog is not readable by strangers" bash -c "! dig +short @127.0.0.1 catalog.oxpanel.invalid AXFR | grep -q PTR && dig @127.0.0.1 catalog.oxpanel.invalid SOA | grep -q 'status: REFUSED'"
  # An MX pointing at a host of the zone that has no address: it passes the
  # engine's own rules, the server's checker refuses the zone, nothing is
  # activated.
  served="$(soa_serial dnsa.oxtest)"
  out="$(oxpanel-ctl dns record-add dnsa.oxtest --tenant dnsa --name @ --type mx --priority 40 --value nohost.dnsa.oxtest 2>&1 || true)"
  echo "$out" | head -3
  check "a zone the server's checker rejects is refused with its reason" grep -qi "rejected the zone.*nohost.dnsa.oxtest.*has no address records" <<<"$out"
  check "and never activated (file and served serial unchanged)" bash -c "test \"\$(sha256sum /var/lib/oxpanel-dns/zones/dnsa.oxtest.zone)\" = \"$before\" && test \"\$(dig +short @127.0.0.1 dnsa.oxtest SOA | awk '{print \$3}')\" = $served"
  check "the zone is unchanged in the record too" bash -c "! oxpanel-ctl dns zone-show dnsa.oxtest --tenant dnsa | grep -q 'nohost'"
  check "site dnsb2.oxtest with a zone of its own" grep -q '^changed=true' <(oxpanel-ctl vhost set dnsb2.oxtest --tenant dnsb --no-auto-https)
  sleep 1.2; since="$(date '+%Y-%m-%d %H:%M:%S')"; sleep 1.2
  check "a change" grep -q '^changed=true' <(add --name reloaded --type txt --value yes)
  check "reloads exactly the changed zone" eventually 10 bash -c "journalctl -u oxpanel-dns --since '$since' --no-pager | grep -q \"received control channel command 'reload dnsa.oxtest'\""
  check "and no other" bash -c "! journalctl -u oxpanel-dns --since '$since' --no-pager | grep -q 'dnsb2.oxtest/IN: loaded serial'"
  s2="$(soa_serial dnsa.oxtest)"
  systemctl restart oxpanel-daemon
  check "after a daemon restart the zone keeps its serial" test "$(soa_serial dnsa.oxtest)" = "$s2"
  check "and the next change increases it" bash -c "oxpanel-ctl dns record-add dnsa.oxtest --tenant dnsa --name after-restart --type txt --value x | grep -q ^changed=true && test \"\$(dig +short @127.0.0.1 dnsa.oxtest SOA | awk '{print \$3}')\" -gt $s2"
  systemctl restart oxpanel-dns
  check "after a DNS server restart the zone is served again" eventually 20 bash -c "test \"\$(dig +short @127.0.0.1 dnsa.oxtest A)\" = 192.0.2.80"
  check "the delegation check (resolver: the secondary) says delegated" grep -q '^zone=dnsa.oxtest delegation=DELEGATED ' <(oxpanel-ctl dns zone-check dnsa.oxtest --tenant dnsa)
  check "primary and secondary serials are reported" eventually 20 bash -c "oxpanel-ctl dns zone-check dnsa.oxtest --tenant dnsa | grep -q '^server=127.0.0.1:853 serial=[1-9][0-9]* status=ok$'"
  oxpanel-ctl vhost set elsewhere.oxtest --tenant dnsb --no-auto-https >/dev/null
  check "a domain delegated elsewhere is reported with guidance" bash -c "oxpanel-ctl dns zone-check elsewhere.oxtest --tenant dnsb | tee /dev/stderr | grep -q '^zone=elsewhere.oxtest delegation=ELSEWHERE nameservers_seen=ns1.other.example,ns2.other.example' && oxpanel-ctl dns zone-check elsewhere.oxtest --tenant dnsb | grep -q '^guidance=.*set the domain.s name servers to ns1.oxtest.example, ns2.oxtest.example'"
  oxpanel-ctl vhost remove elsewhere.oxtest >/dev/null
  check "no drift" eventually 20 bash -c "oxpanel-ctl host reconcile | grep -q '^drifts=0$'"
  echo '; hand edit' >> /var/lib/oxpanel-dns/zones/dnsa.oxtest.zone
  check "a hand-edited zone file is drift" grep -q '^kind=DRIFT_KIND_DNS_ZONE_DRIFT subject=dnsa.oxtest ' <(oxpanel-ctl host reconcile)
  touch /var/lib/oxpanel-dns/zones/stray.zone
  check "a stray file is an orphan" grep -q '^kind=DRIFT_KIND_ORPHAN_DNS_FILE ' <(oxpanel-ctl host reconcile)
  rm -f /var/lib/oxpanel-dns/zones/stray.zone
  systemctl restart oxpanel-daemon
  check "a restart re-renders the zone file" eventually 20 bash -c "oxpanel-ctl host reconcile | grep -q '^drifts=0$'"

  echo "-- DNSSEC"
  check "an explicit zone below another domain" grep -q '^created=true' <(oxpanel-ctl dns zone-create sig.parent.oxtest --tenant dnsa)
  oxpanel-ctl dns record-add sig.parent.oxtest --tenant dnsa --name www --type a --value 198.51.100.20 >/dev/null
  check "switch DNSSEC on" grep -q '^zone=sig.parent.oxtest .* dnssec=' <(oxpanel-ctl dns dnssec sig.parent.oxtest on --tenant dnsa)
  check "the server generates the key and signs" eventually 40 bash -c "oxpanel-ctl dns zone-show sig.parent.oxtest --tenant dnsa | grep -q ' dnssec=signed '"
  check "dig +dnssec returns RRSIGs" eventually 20 bash -c "dig +dnssec +norec @127.0.0.1 www.sig.parent.oxtest A | grep -q 'RRSIG.*A 13 '"
  check "NSEC3 proves non-existence" eventually 20 bash -c "dig +dnssec +norec @127.0.0.1 nope.sig.parent.oxtest A | grep -q NSEC3"
  ds_engine="$(oxpanel-ctl dns zone-show sig.parent.oxtest --tenant dnsa | sed -n 's/^ds=//p')"
  dig +norec @127.0.0.1 sig.parent.oxtest DNSKEY > "$DT/dnskey.txt"
  check "the DS the engine reports is what the server's tools compute" test "$(dnssec-dsfromkey -2 -f "$DT/dnskey.txt" sig.parent.oxtest | head -1)" = "$ds_engine"
  awk '$4=="DNSKEY" && $5==257 {k=""; for(i=8;i<=NF;i++) k=k $i; printf "trust-anchors { sig.parent.oxtest. static-key 257 3 13 \"%s\"; };\n", k}' "$DT/dnskey.txt" > "$DT/anchor.conf"
  check "a validating resolver check (delv, the zone's own trust anchor) succeeds" bash -c "delv @127.0.0.1 -a $DT/anchor.conf +root=sig.parent.oxtest www.sig.parent.oxtest A | grep -q 'fully validated'"
  check "a record added after signing is signed too" bash -c "oxpanel-ctl dns record-add sig.parent.oxtest --tenant dnsa --name late --type txt --value signed-later | grep -q ^changed=true"
  check "dig: its RRSIG" eventually 20 bash -c "dig +dnssec +norec @127.0.0.1 late.sig.parent.oxtest TXT | grep -q 'RRSIG.*TXT 13 '"
  check "delv validates it" eventually 20 bash -c "delv @127.0.0.1 -a $DT/anchor.conf +root=sig.parent.oxtest late.sig.parent.oxtest TXT | grep -q 'fully validated'"
  check "the secondary serves the signed zone" eventually 40 bash -c "dig +dnssec +norec @127.0.0.1 -p 853 late.sig.parent.oxtest TXT | grep -q 'RRSIG.*TXT 13 '"
  check "the private key belongs to the server's account, mode 0600" test "$(stat -c '%U %a' /var/lib/oxpanel-dns/keys/sig.parent.oxtest/*.private)" = "named 600"
  check_not "a tenant cannot read the signing keys" as_user dnsa cat /var/lib/oxpanel-dns/keys/sig.parent.oxtest/*.private
  check_not "a tenant cannot even list them" as_user dnsa ls /var/lib/oxpanel-dns/keys
  check "no private key in a response" bash -c "! oxpanel-ctl dns zone-show sig.parent.oxtest --tenant dnsa | grep -qi private"
  systemctl restart oxpanel-daemon oxpanel-dns
  check "signing survives daemon and server restarts" eventually 40 bash -c "dig +dnssec +norec @127.0.0.1 www.sig.parent.oxtest A | grep -q 'RRSIG.*A 13 '"
  check "with the same key (same DS)" test "$(oxpanel-ctl dns zone-show sig.parent.oxtest --tenant dnsa | sed -n 's/^ds=//p')" = "$ds_engine"
  # The parent publishes the DS: switching DNSSEC off must be refused.
  dsrr="$(echo "$ds_engine" | sed 's/^sig.parent.oxtest. IN DS /sig.parent.oxtest. 60 IN DS /')"
  printf 'parent.oxtest. 60 IN SOA ns.parent.oxtest. h.parent.oxtest. 2 60 60 600 60\nparent.oxtest. 60 IN NS ns.parent.oxtest.\nns.parent.oxtest. 60 IN A 192.0.2.53\nsig.parent.oxtest. 60 IN NS ns1.oxtest.example.\n%s\n' "$dsrr" > /var/named/slaves/oxtest/parent.oxtest.db
  systemctl kill -s HUP oxtest-dns-secondary
  check "the parent now publishes the DS" eventually 20 bash -c "dig +short @127.0.0.1 -p 853 sig.parent.oxtest DS | grep -q ' 13 2 '"
  check "the check sees the DS at the parent and that it matches" eventually 20 bash -c "oxpanel-ctl dns zone-check sig.parent.oxtest --tenant dnsa | grep -q 'ds_checked=true ds_at_parent=1 ds_matches=true'"
  out="$(oxpanel-ctl dns dnssec sig.parent.oxtest off --tenant dnsa 2>&1 || true)"
  check "switching DNSSEC off is refused while the parent publishes the DS" grep -q 'still publishes a DS record' <<<"$out"
  check_not "even with --force" oxpanel-ctl dns dnssec sig.parent.oxtest off --tenant dnsa --force
  check "the zone is still signed" grep -q ' dnssec=signed ' <(oxpanel-ctl dns zone-show sig.parent.oxtest --tenant dnsa)
  printf 'parent.oxtest. 60 IN SOA ns.parent.oxtest. h.parent.oxtest. 3 60 60 600 60\nparent.oxtest. 60 IN NS ns.parent.oxtest.\nns.parent.oxtest. 60 IN A 192.0.2.53\n' > /var/named/slaves/oxtest/parent.oxtest.db
  systemctl kill -s HUP oxtest-dns-secondary
  check "the DS is withdrawn at the parent" eventually 20 bash -c "dig @127.0.0.1 -p 853 sig.parent.oxtest DS | grep -q 'ANSWER: 0'"
  signed_serial="$(soa_serial sig.parent.oxtest)"
  check "now DNSSEC can be switched off" grep -q ' dnssec=off ' <(oxpanel-ctl dns dnssec sig.parent.oxtest off --tenant dnsa)
  check "no more signatures" eventually 20 bash -c "! dig +dnssec +norec @127.0.0.1 www.sig.parent.oxtest A | grep -q RRSIG"
  check "the unsigned zone has a higher serial than the signed one had" test "$(soa_serial sig.parent.oxtest)" -gt "$signed_serial"
  check "the secondary takes the unsigned zone" eventually 40 bash -c "! dig +dnssec +norec @127.0.0.1 -p 853 www.sig.parent.oxtest A | grep -q RRSIG && test \"\$(dig +short @127.0.0.1 -p 853 www.sig.parent.oxtest A)\" = 198.51.100.20"
  check "the keys are gone" test ! -e /var/lib/oxpanel-dns/keys/sig.parent.oxtest

  echo "-- suspension and deletion"
  check "suspend dnsa" grep -q '^changed=true' <(oxpanel-ctl tenant suspend dnsa)
  check "a suspended tenant's zone keeps answering" test "$(ds dnsa.oxtest A)" = 192.0.2.80
  check "its mail records too" test "$(ds dnsa.oxtest MX | wc -l)" = 2
  site_answers() { [ "$(code_of "$1" /)" = "$2" ]; }
  check "its site answers 503" eventually 20 site_answers dnsa.oxtest 503
  check_not "its zone cannot be changed" add --name frozen --type txt --value x
  check "resume dnsa" grep -q '^changed=true' <(oxpanel-ctl tenant resume dnsa)
  check "changes are possible again" grep -q '^changed=true' <(add --name thawed --type txt --value x)
  check_not "a tenant with zones cannot be deleted" oxpanel-ctl tenant delete dnsb --remove-home
  for d in dnsb2.oxtest shop.dnsb.co.uk optout.oxtest blog.dnsa.oxtest; do oxpanel-ctl vhost remove "$d" >/dev/null; done
  check "the automatic zones of removed sites are gone" bash -c "! oxpanel-ctl dns zone-list --tenant dnsb | grep -q ."
  check "and no longer answered" grep -q 'status: REFUSED' <(dq dnsb2.oxtest SOA)
  check "the secondary drops them too (catalog)" eventually 40 bash -c "dig +norec @127.0.0.1 -p 853 dnsb2.oxtest SOA | grep -q 'status: REFUSED'"
  check "now dnsb can be deleted" grep -q '^deleted=true' <(oxpanel-ctl tenant delete dnsb --remove-home)
  check "removing the last site keeps a zone with the tenant's records" bash -c "oxpanel-ctl vhost remove dnsa.oxtest | grep -q ^removed=true && oxpanel-ctl dns zone-show dnsa.oxtest --tenant dnsa | grep -q '^zone=dnsa.oxtest .* sites=-'"
  check "its MX still answers, its site's A does not" bash -c "test \"\$(dig +short @127.0.0.1 dnsa.oxtest MX | wc -l)\" = 2 && test -z \"\$(dig +short @127.0.0.1 dnsa.oxtest A)\""
  check "reset to defaults removes the tenant's records" bash -c "oxpanel-ctl dns zone-reset dnsa.oxtest --tenant dnsa | grep -q '^zone=dnsa.oxtest .* records=0 '"
  echo "-- deleting a customer with its zones in one go (cascade)"
  oxpanel-ctl tenant create dnsc >/dev/null
  oxpanel-ctl vhost set dnsc.oxtest --tenant dnsc >/dev/null
  check "dnsc's site got a zone" eventually 20 bash -c "oxpanel-ctl dns zone-list --tenant dnsc | grep -q '^zone=dnsc.oxtest '"
  check "with a record of its own" grep -q '^changed=true' <(oxpanel-ctl dns record-add dnsc.oxtest --tenant dnsc --name @ --type txt --value dnsc-own)
  check "and DNSSEC on" grep -q '^zone=dnsc.oxtest ' <(oxpanel-ctl dns dnssec dnsc.oxtest on --tenant dnsc)
  check "its signing key exists" eventually 60 bash -c "ls /var/lib/oxpanel-dns/keys/dnsc.oxtest 2>/dev/null | grep -q '[.]private$'"
  check_not "the refusing delete refuses while it has a site and a zone" oxpanel-ctl tenant delete dnsc --remove-home
  out="$(timeout 300 oxpanel-ctl tenant delete dnsc --cascade --confirm dnsc --wait)" || true; echo "$out" | tail -1
  check "the cascade deletes the customer" bash -c 'grep -q "kind=JOB_KIND_DELETE_TENANT .* state=JOB_STATE_SUCCEEDED" <<<"$1" && ! id dnsc 2>/dev/null' _ "$out"
  check "with its zone, zone file and signing keys" bash -c 'test -z "$(oxpanel-ctl dns zone-list --tenant dnsc 2>/dev/null)" && test ! -e /var/lib/oxpanel-dns/zones/dnsc.oxtest.zone && test ! -e /var/lib/oxpanel-dns/keys/dnsc.oxtest && ! ls /var/lib/oxpanel/dns-zones | grep -q dnsc'
  check "the zone is no longer answered" grep -q 'status: REFUSED' <(dq dnsc.oxtest SOA)
  for z in dnsa.oxtest sig.parent.oxtest; do check "delete zone $z" grep -q '^deleted=true' <(oxpanel-ctl dns zone-delete "$z" --tenant dnsa); done
  # The sites of the earlier sections got zones when DNS hosting was switched
  # on; switching it off again (below) leaves zones alone, so they go first.
  oxpanel-ctl dns zone-list | sed -n 's/^zone=\([^ ]*\) tenant=\([^ ]*\) .*/\1 \2/p' > "$DT/zones.left"
  while read -r z t; do oxpanel-ctl dns zone-delete "$z" --tenant "$t" >/dev/null; done < "$DT/zones.left"
  left="$(ls -A /var/lib/oxpanel-dns/zones /var/lib/oxpanel-dns/keys | grep -v -e '^catalog.oxpanel.invalid.zone' -e '^/' -e '^$' || true)"
  [ -z "$left" ] || echo "left behind: $left"
  check "no zone file or key left" test -z "$left"
  check "dnsa deleted" grep -q '^deleted=true' <(oxpanel-ctl tenant delete dnsa --remove-home)
  check "no drift after DNS hosting" eventually 40 bash -c "oxpanel-ctl host reconcile | grep -q '^drifts=0$'"
  systemctl stop oxtest-dns-secondary 2>/dev/null || true
  rm -rf /var/named/slaves/oxtest /etc/named/oxtest-secondary.conf
  cp -p "$DT/daemon.env.bak" /etc/oxpanel/daemon.env
  systemctl disable --now oxpanel-dns >/dev/null 2>&1
  systemctl restart oxpanel-daemon
  check "DNS hosting off again" grep -q '^dns=false ' <(oxpanel-ctl host info)
else
  echo "skip - BIND, dig or the public suffix list not installed"
fi

echo "== email"
MC="$(cd "$(dirname "$0")" && pwd)/mail-client.py"
[ -f "$MC" ] || MC=/work/tests-integration/mail-client.py
if [ -x /usr/sbin/postfix ] && [ -x /usr/sbin/dovecot ] && [ -x /usr/bin/rspamd ] && [ -f "$MC" ]; then
  mc() { python3 "$MC" "$@"; }
  eventually() { local n="$1"; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; "$@"; }
  ME=/root/mail-test; rm -rf "$ME"; mkdir -p "$ME"
  MAIL_HOUR0="$(date -u +%Y%m%d%H)"
  cp -p /etc/oxpanel/daemon.env "$ME/daemon.env.bak"
  mail_was_on=0; grep -q '^OXPANEL_MAIL=true' /etc/oxpanel/daemon.env && mail_was_on=1
  if [ "$mail_was_on" = 0 ]; then
    check "email is off by default" grep -q '^enabled=false ' <(oxpanel-ctl mail host)
    check "a mail domain is refused while email is off (mail_unavailable)" grep -q 'mail_unavailable' <(oxpanel-ctl mail domain-set example.test --tenant alice 2>&1 || true)
    check "--check-config refuses email without a host name" bash -c 'OXPANEL_MAIL=true /usr/sbin/oxpanel-daemon --check-config 2>&1 | grep -q OXPANEL_MAIL_HOSTNAME'
    getent passwd _rspamd >/dev/null || useradd -r -d /var/lib/rspamd -s /sbin/nologin _rspamd
    chown -R _rspamd:_rspamd /var/lib/rspamd /var/log/rspamd
    [ -f /etc/nginx/default.d/roundcubemail.conf ] && echo '# OxPanel serves webmail as webmail.<domain>.' > /etc/nginx/default.d/roundcubemail.conf
    printf '%s\n' OXPANEL_MAIL=true OXPANEL_MAIL_HOSTNAME=mail.oxtest.example >> /etc/oxpanel/daemon.env
    if [ -x /usr/sbin/unbound ]; then echo OXPANEL_MAIL_RESOLVER=true >> /etc/oxpanel/daemon.env; fi
  fi
  # DNS hosting on as well, so the mail records are served and DKIM can be
  # checked against the published key.
  dns_for_mail=0
  if [ -x /usr/sbin/named ] && ! grep -q '^OXPANEL_DNS=true' /etc/oxpanel/daemon.env; then
    printf '%s\n' OXPANEL_DNS=true OXPANEL_DNS_NAMESERVERS=ns1.oxtest.example,ns2.oxtest.example \
      OXPANEL_DNS_SOA_CONTACT=hostmaster@oxtest.example OXPANEL_DNS_IPV4=192.0.2.80 >> /etc/oxpanel/daemon.env
    dns_for_mail=1
  fi
  systemctl restart oxpanel-daemon
  for u in postfix dovecot rspamd oxpanel-mail-policy; do
    check "$u runs (enabled and started by the daemon)" eventually 60 systemctl -q is-active "$u"
  done
  MH="$(oxpanel-ctl mail host)"; echo "$MH" | head -3
  check "email is on: Postfix, Dovecot and the filter present" grep -q '^enabled=true host_name=[a-z0-9.-]* postfix=true dovecot=true filter=true ' <<<"$MH"
  HOSTNAME_MAIL="$(sed -n 's/^enabled=true host_name=\([^ ]*\) .*/\1/p' <<<"$MH")"
  listening() { ss -Hltn "sport = :$1" | grep -q LISTEN; }
  for p in 25 465 587 993 995; do check "port $p listens" eventually 20 listening "$p"; done
  for p in 110 143 11332 11333 11334; do check_not "port $p does not listen (no plain-text client port, no filter TCP port)" listening "$p"; done
  check "the original main.cf is kept" test -f /etc/postfix/main.cf.oxpanel-orig
  check "Postfix accepts its configuration" bash -c 'postfix check >/dev/null 2>&1'
  check "Dovecot accepts its configuration" bash -c 'doveconf -n >/dev/null 2>&1'
  check "the filter's milter socket is reachable only by Postfix" test "$(stat -c '%U:%G %a' /var/spool/postfix/oxpanel-milter)" = "_rspamd:postfix 750"
  check "the policy socket belongs to Postfix's group" test "$(stat -c '%G %a' /run/oxpanel-mail/policy.sock)" = "postfix 660"
  check "the policy service runs unprivileged" test "$(ps -o user= -C oxpanel-daemon | grep -c oxpanel-mail)" -ge 1
  check "sendmail is root's only: tenants are not authorised submitters" test "$(postconf -h authorized_submit_users)" = "root"

  echo "-- mail domains: only names the account holds"
  oxpanel-ctl tenant create mailx >/dev/null; oxpanel-ctl tenant create maily >/dev/null
  oxpanel-ctl vhost set mx1.oxtest --tenant mailx >/dev/null; oxpanel-ctl vhost set my1.oxtest --tenant maily >/dev/null
  out="$(oxpanel-ctl mail domain-set mx1.oxtest --tenant mailx)"; echo "$out" | head -2
  check "a mail domain is created for the account's site" grep -q '^created=true' <<<"$out"
  check "DKIM: a 2048-bit key with a selector" grep -q 'dkim selector=ox[0-9]* published=' <<<"$out"
  check "mail domain replay changes nothing" grep -q '^created=false' <(oxpanel-ctl mail domain-set mx1.oxtest --tenant mailx)
  check "another account's site cannot become my mail domain" grep -q 'mail_domain_not_owned' <(oxpanel-ctl mail domain-set mx1.oxtest --tenant maily 2>&1 || true)
  check "a name the account does not hold is refused" grep -q 'mail_domain_not_owned' <(oxpanel-ctl mail domain-set elsewhere.oxtest --tenant maily 2>&1 || true)
  check "the mail host name cannot be a mail domain" grep -q 'mail_domain_not_owned' <(oxpanel-ctl mail domain-set "$HOSTNAME_MAIL" --tenant maily 2>&1 || true)
  oxpanel-ctl mail domain-set my1.oxtest --tenant maily >/dev/null
  SEL="$(oxpanel-ctl mail domain-show mx1.oxtest --tenant mailx | sed -n 's/.*dkim selector=\([^ ]*\) .*/\1/p')"
  KEYF="/var/lib/oxpanel-mail/dkim/mx1.oxtest.$SEL.key"
  check "the DKIM key is readable by root and the signer only" test "$(stat -c '%U:%G %a' "$KEYF")" = "root:_rspamd 640"
  check "the DKIM key is 2048-bit RSA" grep -q '2048 bit' <(openssl pkey -in "$KEYF" -noout -text 2>/dev/null | head -1)
  check "the mail records are root-only" test "$(stat -c '%a' /var/lib/oxpanel/mail/domains/mx1.oxtest.json)" = "600"

  echo "-- mailboxes"
  check "a weak password is refused" grep -q 'weak_password' <(echo password123 | oxpanel-ctl mail mailbox-set info@mx1.oxtest --tenant mailx --password 2>&1 || true)
  check "a password containing the address is refused" grep -q 'weak_password' <(echo 'my-info-mailbox-pw' | oxpanel-ctl mail mailbox-set info@mx1.oxtest --tenant mailx --password 2>&1 || true)
  PX='Quiet-Lake-4417'; PY='Green-River-8831'
  check "a mailbox is created" grep -q '^created=true' <(echo "$PX" | oxpanel-ctl mail mailbox-set info@mx1.oxtest --tenant mailx --password --quota 2097152)
  echo "$PY" | oxpanel-ctl mail mailbox-set info@my1.oxtest --tenant maily --password >/dev/null
  echo "$PY" | oxpanel-ctl mail mailbox-set sales@my1.oxtest --tenant maily --password >/dev/null
  check "the mailbox lives in the account's home, owned by it, private" test "$(stat -c '%U:%G %a' /home/mailx/mail/mx1.oxtest/info)" = "mailx:mailx 700"
  check "no password is stored in plain text anywhere" bash -c "! grep -rqF -e '$PX' -e '$PY' /etc/postfix /etc/dovecot /var/lib/oxpanel /var/lib/oxpanel-mail /etc/oxpanel"
  check "Dovecot's password file holds bcrypt hashes" grep -qF 'info@mx1.oxtest:{BLF-CRYPT}$2y$12$' /etc/dovecot/oxpanel/passwd
  check "Dovecot's password file is readable by root and dovecot only" test "$(stat -c '%U:%G %a' /etc/dovecot/oxpanel/passwd)" = "root:dovecot 640"
  check "the password is not in the daemon's journal" bash -c "! journalctl -u oxpanel-daemon --no-pager | grep -qF '$PX'"

  echo "-- receiving and reading"
  check "port 25 accepts mail for a hosted mailbox" mc deliver 25 sender@remote.example info@mx1.oxtest --subject inbound-1
  check "IMAPS: the message is there" eventually 20 mc imap-find info@mx1.oxtest "$PX" inbound-1
  check "the delivered file belongs to the account" test -z "$(find /home/mailx/mail -type f ! -user mailx)"
  check "POP3S login works" mc pop3 info@mx1.oxtest "$PX"
  check_not "IMAPS: a wrong password is refused" mc imap-count info@mx1.oxtest wrong-password-1
  if getent group oxpanel-maildict >/dev/null; then
    check "the login is recorded: the mailbox lists its last login" eventually 10 bash -c "oxpanel-ctl mail mailbox-list mx1.oxtest --tenant mailx | grep -q '^mailbox=info@mx1.oxtest .* last_login=[0-9]\{10\}\$'"
    check "only Dovecot's dict service writes the last logins" test "$(stat -c '%U %a' /var/lib/oxpanel-mail/lastlogin)" = "dovecot 700"
    check "a mailbox that never logged in has no last login" bash -c "echo 'Amber-Quiet-7731' | oxpanel-ctl mail mailbox-set never@mx1.oxtest --tenant mailx --password >/dev/null && oxpanel-ctl mail mailbox-list mx1.oxtest --tenant mailx | grep -q '^mailbox=never@mx1.oxtest .* last_login=-\$' && oxpanel-ctl mail mailbox-delete never@mx1.oxtest --tenant mailx >/dev/null"
  fi
  check "port 25 relays nothing (open relay refused)" bash -c "python3 $MC deliver 25 x@remote.example victim@remote2.example | grep -q 'Relay access denied'"
  check "port 25 refuses unknown local addresses" bash -c "python3 $MC deliver 25 x@remote.example nobody@mx1.oxtest | grep -q '550'"
  check "submission offers no login before STARTTLS" mc auth-before-tls 587

  echo "-- sending"
  check "submission (587, STARTTLS, login) sends to another customer" mc submit 587 info@mx1.oxtest "$PX" info@mx1.oxtest info@my1.oxtest --subject sub-587
  check "submissions (465, TLS) too" mc submit 465 info@mx1.oxtest "$PX" info@mx1.oxtest info@my1.oxtest --subject sub-465
  check "the message arrives" eventually 20 mc imap-find info@my1.oxtest "$PY" sub-587 --out "$ME/signed.eml"
  check "it carries a DKIM signature of the sender's domain" grep -q 'd=mx1.oxtest;' "$ME/signed.eml"
  PUB="$(oxpanel-ctl mail domain-show mx1.oxtest --tenant mailx | sed -n 's/.*record=v=DKIM1; k=rsa; p=//p')"
  check "the DKIM signature verifies against the domain's key" mc dkim-verify "$ME/signed.eml" "$PUB"
  if systemctl -q is-active oxpanel-dns; then
    pub_dns="$(dig +short +norec @127.0.0.1 "$SEL._domainkey.mx1.oxtest" TXT | tr -d '" \n' | sed 's/.*p=//')"
    check "the published DKIM record is the signing key" test "$pub_dns" = "$PUB"
    check "the signature verifies against the key published in DNS" mc dkim-verify "$ME/signed.eml" "$pub_dns"
    check "MX of the zone is the mail host" grep -q "10 $HOSTNAME_MAIL." <(dig +short +norec @127.0.0.1 mx1.oxtest MX)
    check "SPF is published" grep -q 'v=spf1 a:' <(dig +short +norec @127.0.0.1 mx1.oxtest TXT)
    check "DMARC is published (p=none)" grep -q 'v=DMARC1; p=none' <(dig +short +norec @127.0.0.1 _dmarc.mx1.oxtest TXT)
    check "the mail records are protected" grep -q 'origin=mail' <(oxpanel-ctl dns zone-show mx1.oxtest --tenant mailx)
    check "the account cannot add its own MX beside the engine's" grep -q 'kept by the engine' <(oxpanel-ctl dns record-add mx1.oxtest --tenant mailx --name @ --type mx --priority 5 --value mx.elsewhere.example 2>&1 || true)
  fi
  check "a mailbox cannot send as another address (envelope)" bash -c "python3 $MC submit 587 info@mx1.oxtest '$PX' info@my1.oxtest info@my1.oxtest | grep -q 'not owned by user'"
  check "a mailbox cannot send as another address (From:)" bash -c "python3 $MC submit 587 info@mx1.oxtest '$PX' info@mx1.oxtest info@my1.oxtest --from-header info@my1.oxtest | grep -q 'must be your own address'"
  check "a mailbox cannot send as another mailbox of the same customer" bash -c "python3 $MC submit 587 info@my1.oxtest '$PY' sales@my1.oxtest info@mx1.oxtest | grep -q 'not owned by user'"
  check "submission without a login relays nothing" bash -c "python3 -c 'import smtplib,ssl; c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE; s=smtplib.SMTP(\"127.0.0.1\",587); s.starttls(context=c); s.sendmail(\"a@mx1.oxtest\",[\"b@remote.example\"],\"x\")' 2>&1 | grep -q '5[0-9][0-9]'"

  echo "-- port 25 from this server itself: checked as mail from outside"
  check "the filter knows the doors apart: port 25 by the host name, the others ORIGINATING" bash -c 'postconf -P smtp/inet/milter_macro_daemon_name | grep -q "= \$myhostname\$" && test "\$(postconf -h milter_macro_daemon_name)" = ORIGINATING && test "\$(postconf -P | grep -c "milter_macro_daemon_name = ORIGINATING\$")" = 2'
  self25() { journalctl -u rspamd --no-pager -o cat | grep -c 'OXPANEL_SMTP_FROM_SELF(0.00){127.0.0.1;}' || true; }
  n0="$(self25)"
  check "a message on port 25 from the loopback is accepted" mc deliver 25 someone@remote.example info@mx1.oxtest --subject self-25
  check "the filter checked it as mail from outside (OXPANEL_SMTP_FROM_SELF)" eventually 20 bash -c "test \"\$(journalctl -u rspamd --no-pager -o cat | grep -c 'OXPANEL_SMTP_FROM_SELF(0.00){127.0.0.1;}')\" -gt $n0"
  check "logged-in mail (587, 465) is never taken for it" bash -c "! journalctl -u rspamd --no-pager -o cat | grep 'rspamd_task_write_log' | grep 'user: ' | grep -q OXPANEL_SMTP_FROM_SELF"

  echo "-- site mail (PHP mail(), sendmail) as the account"
  if [ -x /usr/bin/php ]; then
    phpmail() { local u="$1" from="$2" to="$3" subj="$4"; as_user "$u" php -r "exit(mail('$to', '$subj', 'site body', 'From: $from') ? 0 : 1);"; }
    check "a site sends from its own domain" phpmail mailx wordpress@mx1.oxtest info@my1.oxtest site-1
    check "the site's message arrives, signed" eventually 20 mc imap-find info@my1.oxtest "$PY" site-1 --out "$ME/site.eml"
    check "the site's message is DKIM-signed by its domain" mc dkim-verify "$ME/site.eml" "$PUB"
    check "Postfix knows which account sent it" bash -c "journalctl -u postfix --no-pager | grep -q 'sasl_username=site.mailx'"
    check_not "a site cannot send as another customer's domain" phpmail mailx ceo@my1.oxtest info@my1.oxtest site-spoof
    check_not "a site cannot use Postfix's sendmail directly" bash -c "printf 'Subject: x\n\nx\n' | setpriv --reuid=mailx --regid=mailx --clear-groups --no-new-privs -- /usr/sbin/sendmail.postfix -f a@mx1.oxtest info@my1.oxtest"
  fi

  echo "-- forwarders, catch-all, autoresponder"
  check "a forwarder is created" grep -q '^created=true' <(oxpanel-ctl mail forwarder-set sales@mx1.oxtest --tenant mailx --to info@my1.oxtest)
  check "it forwards" mc deliver 25 someone@remote.example sales@mx1.oxtest --subject fwd-1
  check "the forwarded message arrives" eventually 20 mc imap-find info@my1.oxtest "$PY" fwd-1
  check "a forwarder over a mailbox without keep_copy is refused (address_in_use)" grep -q 'address_in_use' <(oxpanel-ctl mail forwarder-set info@mx1.oxtest --tenant mailx --to x@remote.example 2>&1 || true)
  check "a mailbox over a forwarder is refused (address_in_use)" grep -q 'address_in_use' <(echo "$PX" | oxpanel-ctl mail mailbox-set sales@mx1.oxtest --tenant mailx --password 2>&1 || true)
  oxpanel-ctl mail forwarder-set loop1@mx1.oxtest --tenant mailx --to loop2@mx1.oxtest >/dev/null
  check "a forwarding circle is refused (forward_loop)" grep -q 'forward_loop' <(oxpanel-ctl mail forwarder-set loop2@mx1.oxtest --tenant mailx --to loop1@mx1.oxtest 2>&1 || true)
  args=(); for i in $(seq 1 11); do args+=(--to "d$i@remote.example"); done
  check "more than ten destinations are refused (too_many_destinations)" grep -q 'too_many_destinations' <(oxpanel-ctl mail forwarder-set many@mx1.oxtest --tenant mailx "${args[@]}" 2>&1 || true)
  check "a destination with a line break is refused" bash -c "! oxpanel-ctl mail forwarder-set inj@mx1.oxtest --tenant mailx --to \$'a@b.example\nroot' 2>/dev/null"
  check "the catch-all must be a mailbox of the domain" grep -q 'catch_all' <(oxpanel-ctl mail domain-set mx1.oxtest --tenant mailx --catch-all x@remote.example 2>&1 || true)
  oxpanel-ctl mail domain-set mx1.oxtest --tenant mailx --catch-all info >/dev/null
  check "mail to an unknown address goes to the catch-all" mc deliver 25 someone@remote.example random-1@mx1.oxtest --subject catch-1
  check "the catch-all mailbox has it" eventually 20 mc imap-find info@mx1.oxtest "$PX" catch-1
  check "an autoresponder is switched on" grep -q 'enabled=true' <(oxpanel-ctl mail autoreply info@mx1.oxtest --tenant mailx --subject 'Away "until" Monday' --body $'I am away.\nBack soon.')
  check "its script is not writable by the account" test "$(stat -c '%U %a' /var/lib/oxpanel-mail/sieve/mx1.oxtest/info.sieve)" = "root 640"
  check "it answers a sender once" mc submit 587 info@my1.oxtest "$PY" info@my1.oxtest info@mx1.oxtest --subject needs-reply
  check "the reply reaches the sender" eventually 30 mc imap-find info@my1.oxtest "$PY" 'until" Monday'
  check "a list message gets no reply (no backscatter to lists)" bash -c "grep -q 'list-id' /var/lib/oxpanel-mail/sieve/mx1.oxtest/info.sieve"
  oxpanel-ctl mail autoreply info@mx1.oxtest --tenant mailx --off >/dev/null
  check "switched off, its script is gone" test ! -e /var/lib/oxpanel-mail/sieve/mx1.oxtest/info.sieve

  echo "-- quota"
  check "a mailbox size above the account's limit is refused" bash -c "oxpanel-ctl mail limits-set mailx --max-mailboxes 3 --max-mailbox-bytes 104857600 --per-hour-account unlimited --per-hour-mailbox unlimited >/dev/null && oxpanel-ctl mail mailbox-set info@mx1.oxtest --tenant mailx --quota 209715200 2>&1 | grep -q mailbox_quota_above_limit"
  check "a message larger than the mailbox's room is not delivered" mc deliver 25 big@remote.example info@mx1.oxtest --subject too-big --size 3000000
  check "the mail server says the mailbox is full" eventually 30 bash -c "journalctl -u postfix --no-pager | grep -q 'to=<info@mx1.oxtest>.*status=bounced.*\(full\|quota\)'"
  check_not "the oversized message is not in the mailbox" mc imap-find info@mx1.oxtest "$PX" too-big
  echo "$PX" | oxpanel-ctl mail mailbox-set two@mx1.oxtest --tenant mailx --password >/dev/null
  echo "$PX" | oxpanel-ctl mail mailbox-set three@mx1.oxtest --tenant mailx --password >/dev/null
  check "the account's mailbox limit is enforced (mailbox_limit_reached)" grep -q 'mailbox_limit_reached' <(echo "$PX" | oxpanel-ctl mail mailbox-set four@mx1.oxtest --tenant mailx --password 2>&1 || true)

  echo "-- sending limits"
  oxpanel-ctl mail limits-set mailx --max-mailboxes unlimited --max-mailbox-bytes unlimited --per-hour-account unlimited --per-hour-mailbox 2 >/dev/null
  sent="$(sed -n 's/.*sent_this_hour=\([0-9]*\).*/\1/p' <(oxpanel-ctl mail usage mailx))"
  # Counted per clock hour (UTC): when the hour turned since the messages
  # above were sent, the count started again (found in a run at 17:00).
  if [ "$(date -u +%Y%m%d%H)" = "$MAIL_HOUR0" ]; then
    check "usage counts what the account sent this hour" test "${sent:-0}" -ge 3
  else
    echo "info - the clock hour turned during the email section: the hourly count started again (sent=${sent:-0})"
    check "usage counts what the account sent this hour (a new hour began)" test -n "$sent"
  fi
  mc submit 587 two@mx1.oxtest "$PX" two@mx1.oxtest info@my1.oxtest --subject rate-1 >/dev/null || true
  mc submit 587 two@mx1.oxtest "$PX" two@mx1.oxtest info@my1.oxtest --subject rate-2 >/dev/null || true
  check "the mailbox's hourly limit defers the next message (4xx)" bash -c "python3 $MC submit 587 two@mx1.oxtest '$PX' two@mx1.oxtest info@my1.oxtest --subject rate-3 | grep -q '45[0-9]'"
  oxpanel-ctl mail limits-set mailx --max-mailboxes unlimited --max-mailbox-bytes unlimited --per-hour-account 1 --per-hour-mailbox unlimited >/dev/null
  if [ -x /usr/bin/php ]; then
    check_not "a site is held to the account's hourly limit too" phpmail mailx wordpress@mx1.oxtest info@my1.oxtest site-over-limit
    check "and sendmail says to try later (EX_TEMPFAIL)" bash -c "printf 'From: wp@mx1.oxtest\nTo: info@my1.oxtest\nSubject: x\n\nx\n' | setpriv --reuid=mailx --regid=mailx --clear-groups --no-new-privs -- /usr/sbin/oxpanel-daemon sendmail -t; test \$? -eq 75"
  fi

  echo "-- email limits: account and plan layers over the host default"
  DEFAULTS_BEFORE="$(oxpanel-ctl mail defaults | sed -n 's/^defaults: //p')"
  ctl_rate() { python3 -c 'import json,sys; a=json.load(open("/var/lib/oxpanel-mail/policy.json"))["accounts"][sys.argv[1]]; print(a["rate_account"], a["rate_mailbox"])' "$1"; }
  check "0 is not a limit (unlimited is said explicitly)" bash -c '! oxpanel-ctl mail limits-set mailx --per-hour-account 0 2>/dev/null'
  check "the built-in defaults are low sending limits, the rest unlimited" grep -qx 'builtin: max_mailboxes=unlimited max_mailbox_bytes=unlimited per_hour_account=30 per_hour_mailbox=20' <(oxpanel-ctl mail defaults)
  oxpanel-ctl mail defaults-set --per-hour-account 30 --per-hour-mailbox 20 >/dev/null
  check "an account that sets nothing follows the host default" grep -q 'per_hour_account=30(default) per_hour_mailbox=20(default)$' <(oxpanel-ctl mail limits-set mailx | head -1)
  check "and so does the policy service" test "$(ctl_rate mailx)" = "30 20"
  check "a host default is never inherit" bash -c '! oxpanel-ctl mail defaults-set --per-hour-account inherit 2>/dev/null'
  oxpanel-ctl mail defaults-set --per-hour-account 45 >/dev/null
  check "a new host default reaches the account at once" grep -q 'per_hour_account=45(default) per_hour_mailbox=20(default)$' <(oxpanel-ctl mail limits mailx | head -1)
  check "the policy service has it" eventually 10 test "$(ctl_rate mailx)" = "45 20"
  check "a plan value beats the default" grep -q 'per_hour_account=100(plan)' <(oxpanel-ctl mail limits-set mailx --layer plan --per-hour-account 100 | head -1)
  check "an account override beats the plan" grep -q 'per_hour_account=7(account) per_hour_mailbox=20(default)$' <(oxpanel-ctl mail limits-set mailx --per-hour-account 7 | head -1)
  check "unlimited only when said" grep -q 'per_hour_account=unlimited(account)' <(oxpanel-ctl mail limits-set mailx --per-hour-account unlimited | head -1)
  check "the layers are shown as set" grep -qx 'plan: max_mailboxes=inherit max_mailbox_bytes=inherit per_hour_account=100 per_hour_mailbox=inherit' <(oxpanel-ctl mail limits mailx)
  oxpanel-ctl mail limits-set mailx --layer plan >/dev/null
  # The host default as it was (the values printed are what the engine had).
  read -r -a d_args < <(sed 's/max_mailboxes=/--max-mailboxes /; s/max_mailbox_bytes=/--max-mailbox-bytes /; s/per_hour_account=/--per-hour-account /; s/per_hour_mailbox=/--per-hour-mailbox /' <<<"$DEFAULTS_BEFORE")
  check "the host default is put back" oxpanel-ctl mail defaults-set "${d_args[@]}"
  oxpanel-ctl mail limits-set mailx --max-mailboxes unlimited --max-mailbox-bytes unlimited --per-hour-account unlimited --per-hour-mailbox unlimited >/dev/null

  echo "-- the mail filter's own resolver"
  if [ -x /usr/sbin/unbound ] && grep -q '^OXPANEL_MAIL_RESOLVER=true' /etc/oxpanel/daemon.env; then
    check "the resolver runs (started by the daemon)" eventually 60 systemctl -q is-active oxpanel-mail-resolver
    check "as Unbound's account" test "$(ps -o user= -C unbound | head -1)" = "unbound"
    check "it listens on 127.0.0.1:5336 only" bash -c 'test "$(ss -Hlun "sport = :5336" | awk "{print \$4}" | sort -u)" = "127.0.0.1:5336"'
    check "its configuration passes Unbound's own check" unbound-checkconf /etc/oxpanel-mail-resolver/unbound.conf
    check "only Unbound's account and root can read it" test "$(stat -c '%U:%G %a' /etc/oxpanel-mail-resolver/unbound.conf)" = "root:unbound 640"
    check "the filter asks it" grep -q 'nameserver = \["127.0.0.1:5336"\]' /etc/rspamd/local.d/options.inc
    check "/etc/resolv.conf does not name it" bash -c '! grep -q 5336 /etc/resolv.conf'
    check "it refuses ANY questions" bash -c 'dig +tries=1 +time=5 @127.0.0.1 -p 5336 example.org ANY | grep -q "status: NOTIMP"'
    check "the engine reports it" grep -q 'filter_resolver=true' <(oxpanel-ctl mail host | head -1)
    systemctl stop oxpanel-mail-resolver
    check "stopped, it is reported" eventually 10 bash -c 'oxpanel-ctl mail host | grep -q "^warning: \[filter_resolver_down\]"'
    check "and mail still flows (the filter without DNS)" mc deliver 25 a@remote.example info@mx1.oxtest --subject resolver-down
    check "it arrives" eventually 60 mc imap-find info@mx1.oxtest "$PX" resolver-down
    systemctl start oxpanel-mail-resolver
    check "started again, no warning" eventually 20 bash -c '! oxpanel-ctl mail host | grep -q filter_resolver_down'
  else
    echo "skip - Unbound not installed or OXPANEL_MAIL_RESOLVER not on"
  fi

  echo "-- disabled mailbox, password change, suspension"
  oxpanel-ctl mail mailbox-set three@mx1.oxtest --tenant mailx --disabled >/dev/null
  check_not "a disabled mailbox cannot log in" mc imap-count three@mx1.oxtest "$PX"
  check "a disabled mailbox still receives" mc deliver 25 a@remote.example three@mx1.oxtest --subject to-disabled
  check "the password is changed" grep -q 'password=set' <(echo 'Brand-New-Pass-5592' | oxpanel-ctl mail mailbox-password two@mx1.oxtest --tenant mailx)
  check_not "the old password no longer works" mc imap-count two@mx1.oxtest "$PX"
  check "the new one does" mc imap-count two@mx1.oxtest Brand-New-Pass-5592
  oxpanel-ctl tenant suspend mailx >/dev/null
  check_not "a suspended account's mailbox cannot log in" mc imap-count info@mx1.oxtest "$PX"
  check "a suspended account's mailbox cannot send" bash -c "python3 $MC submit 587 info@mx1.oxtest '$PX' info@mx1.oxtest info@my1.oxtest | grep -q 'login failed'"
  check "mail for a suspended account is deferred (450), not bounced" bash -c "python3 $MC deliver 25 a@remote.example info@mx1.oxtest | grep -q '450'"
  check "a suspended account's settings cannot be changed" grep -qi 'suspended' <(oxpanel-ctl mail forwarder-set x@mx1.oxtest --tenant mailx --to a@remote.example 2>&1 || true)
  if [ -x /usr/bin/php ]; then check_not "a suspended account's site cannot send" phpmail mailx wordpress@mx1.oxtest info@my1.oxtest site-suspended; fi
  oxpanel-ctl tenant resume mailx >/dev/null
  check "after resuming it logs in again" mc imap-count info@mx1.oxtest "$PX"

  echo "-- the account's own directory: symlinks"
  # The account owns ~/mail: a mailbox directory replaced by a link to
  # another customer's mail, or to /etc, must not lead delivery there.
  echo "$PX" | oxpanel-ctl mail mailbox-set link@mx1.oxtest --tenant mailx --password >/dev/null
  setpriv --reuid=mailx --regid=mailx --clear-groups --no-new-privs -- bash -c 'rm -rf /home/mailx/mail/mx1.oxtest/link && ln -s /home/maily/mail/my1.oxtest/info /home/mailx/mail/mx1.oxtest/link'
  before="$(find /home/maily/mail -type f | wc -l)"
  mc deliver 25 a@remote.example link@mx1.oxtest --subject via-link >/dev/null || true
  sleep 3
  check "delivery through a link does not reach another customer's mail" test "$(find /home/maily/mail -type f | wc -l)" = "$before"
  check_not "nor does it appear in that mailbox" mc imap-find info@my1.oxtest "$PY" via-link
  setpriv --reuid=mailx --regid=mailx --clear-groups --no-new-privs -- bash -c 'rm -f /home/mailx/mail/mx1.oxtest/link && ln -s /etc /home/mailx/mail/mx1.oxtest/link'
  mc deliver 25 a@remote.example link@mx1.oxtest --subject via-etc >/dev/null || true
  sleep 3
  check "nothing is written below /etc" test -z "$(find /etc -newer "$ME/daemon.env.bak" -name '*via-etc*' 2>/dev/null; find /etc/new /etc/cur 2>/dev/null)"
  as_user mailx rm -f /home/mailx/mail/mx1.oxtest/link
  oxpanel-ctl mail mailbox-delete link@mx1.oxtest --tenant mailx >/dev/null

  echo "-- reconcile"
  # (A removed mailbox is drift until its mail is deleted, in the background.)
  check "no mail drift" eventually 60 bash -c '! oxpanel-ctl host reconcile | grep -q MAIL'
  echo '# edited' >> /etc/postfix/oxpanel/aliases
  check "an edited map is drift" grep -q 'MAIL_CONFIG_DRIFT.*aliases' <(oxpanel-ctl host reconcile || true)
  systemctl restart oxpanel-daemon
  check "a restart puts it right" eventually 30 bash -c '! oxpanel-ctl host reconcile | grep -q MAIL'

  echo "-- backup and restore of a mailbox"
  rc=0; out="$(timeout 300 oxpanel-ctl backup create mailx --wait)" || rc=$?
  check "a backup of the account (with its mail) completes" test "$rc" -eq 0
  MB="$(sed -n 's/^job=[^ ]* .* backup=\([^ ]*\) .*/\1/p' <<<"$out" | tail -1)"
  check "the backup holds the mailbox" bash -c "tar -tzf /var/lib/oxpanel-backups/mailx/$MB/home.tar.gz | grep -q '^./mail/mx1.oxtest/info/'"
  mc imap-clear info@mx1.oxtest "$PX"
  check "the mailbox was emptied" test "$(mc imap-count info@mx1.oxtest "$PX")" = 0
  out="$(timeout 300 oxpanel-ctl backup restore mailx "$MB" --overwrite --wait)" || true
  check "the restore succeeds" grep -q 'state=JOB_STATE_SUCCEEDED' <<<"$out"
  check "the mail is back" eventually 20 mc imap-find info@mx1.oxtest "$PX" inbound-1

  echo "-- webmail"
  if oxpanel-ctl mail host | grep -q 'webmail=true'; then
    check "webmail runs" eventually 30 systemctl -q is-active oxpanel-webmail
    check "without its certificate, webmail is never served over plain HTTP (503)" test "$(code_of webmail.mx1.oxtest /)" = "503"
    check "the default server does not expose Roundcube" test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1/roundcubemail/ || true)" != "200"
    check "client settings are served for autoconfiguration" grep -q "<hostname>$HOSTNAME_MAIL</hostname>" <(curl -s -H 'Host: autoconfig.mx1.oxtest' http://127.0.0.1/mail/config-v1.1.xml)
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout /etc/pki/oxpanel-mail/webmail.mx1.oxtest.key -out /etc/pki/oxpanel-mail/webmail.mx1.oxtest.crt -subj /CN=webmail.mx1.oxtest -addext subjectAltName=DNS:webmail.mx1.oxtest 2>/dev/null
    oxpanel-ctl mail domain-set mx1.oxtest --tenant mailx --catch-all info >/dev/null
    code_is() { test "$(code_of "$1" "$2")" = "$3"; }
    check "with a certificate, plain HTTP redirects to HTTPS" eventually 20 code_is webmail.mx1.oxtest / 301
    J="$ME/cookies"; W=(curl -sk --resolve webmail.mx1.oxtest:443:127.0.0.1 -b "$J" -c "$J")
    page="$("${W[@]}" https://webmail.mx1.oxtest/)"
    check "the login page is served over HTTPS" grep -q 'rcmloginuser' <<<"$page"
    tok="$(grep -o 'name="_token" value="[^"]*"' <<<"$page" | head -1 | sed 's/.*value="//; s/"$//')"
    "${W[@]}" -o /dev/null -d "_token=$tok&_task=login&_action=login&_timezone=UTC&_url=&_user=info@mx1.oxtest&_pass=$PX" 'https://webmail.mx1.oxtest/?_task=login'
    check "a webmail login succeeds" grep -q 'Inbox' <("${W[@]}" 'https://webmail.mx1.oxtest/?_task=mail&_mbox=INBOX')
    check "Roundcube's configuration is not readable by tenants" bash -c '! setpriv --reuid=mailx --regid=mailx --clear-groups --no-new-privs -- cat /etc/oxpanel-webmail/roundcube/config.inc.php'
    check "Roundcube's database belongs to its own account" test "$(stat -c '%U %a' /var/lib/oxpanel-webmail/roundcube.db)" = "oxpanel-webmail 600"
    rm -f /etc/pki/oxpanel-mail/webmail.mx1.oxtest.key /etc/pki/oxpanel-mail/webmail.mx1.oxtest.crt
    oxpanel-ctl mail domain-set mx1.oxtest --tenant mailx --catch-all info >/dev/null
    check "without it, webmail waits again (503)" eventually 20 code_is webmail.mx1.oxtest / 503
  fi

  echo "-- certificates of the mail names (ACME, against the local test CA)"
  PEB=/usr/local/bin/oxpanel-it-pebble; PP=/usr/local/share/oxpanel-it
  if [ "${OXPANEL_IT_SKIP_ACME:-0}" != 1 ] && [ -x "$PEB" ] && [ -f "$PP/pebble.json" ]; then
    systemd-run --unit=oxpanel-it-pebble-mail --collect --setenv=PEBBLE_VA_NOSLEEP=1 "$PEB" -config "$PP/pebble.json" >/dev/null
    check "Pebble is up" bash -c 'for i in $(seq 1 100); do curl -sf --cacert "$1" https://localhost:14000/dir >/dev/null && exit 0; sleep 0.1; done; exit 1' _ "$PP/ca.crt"
    cp -p /etc/hosts "$ME/hosts.bak"
    echo "127.0.0.1 $HOSTNAME_MAIL webmail.mx1.oxtest" >> /etc/hosts
    printf 'OXPANEL_ACME_DIRECTORY_URL=https://localhost:14000/dir\nOXPANEL_ACME_CA_FILE=%s/ca.crt\nOXPANEL_ACME_EMAIL=hostmaster@example.org\n' "$PP" >> /etc/oxpanel/daemon.env
    systemctl restart oxpanel-daemon
    # Setting a domain up looks for missing certificates a few seconds later.
    oxpanel-ctl mail domain-set mx1.oxtest --tenant mailx --catch-all info >/dev/null
    check "the mail host name gets a certificate from the CA" eventually 240 test -s "/etc/pki/oxpanel-mail/$HOSTNAME_MAIL.crt"
    check "its key is root-only" test "$(stat -c '%U %a' "/etc/pki/oxpanel-mail/$HOSTNAME_MAIL.key")" = "root 600"
    issuer() { openssl s_client "$@" </dev/null 2>/dev/null | openssl x509 -noout -issuer 2>/dev/null; }
    check "IMAPS presents the CA's certificate" eventually 40 bash -c "openssl s_client -connect 127.0.0.1:993 </dev/null 2>/dev/null | openssl x509 -noout -issuer | grep -qi pebble"
    check "submission presents it after STARTTLS" eventually 40 bash -c "openssl s_client -starttls smtp -connect 127.0.0.1:587 </dev/null 2>/dev/null | openssl x509 -noout -issuer | grep -qi pebble"
    check "the 'no certificate' warning is gone" bash -c '! oxpanel-ctl mail host | grep -q "no certificate"'
    if oxpanel-ctl mail host | grep -q 'webmail=true'; then
      check "the webmail name gets its certificate" eventually 240 test -s /etc/pki/oxpanel-mail/webmail.mx1.oxtest.crt
      check "webmail is served over HTTPS with it" eventually 40 bash -c "openssl s_client -connect 127.0.0.1:443 -servername webmail.mx1.oxtest </dev/null 2>/dev/null | openssl x509 -noout -issuer | grep -qi pebble"
    fi
    check "no request, reply or pending key is left behind" bash -c 'test -z "$(find /var/lib/oxpanel-acme/csr /var/lib/oxpanel-acme/issued -mindepth 1)" && ! ls /etc/pki/oxpanel/*.pending >/dev/null 2>&1'
    systemctl stop oxpanel-it-pebble-mail 2>/dev/null || true
    cp -p "$ME/hosts.bak" /etc/hosts
  else
    echo "skip - no local test CA (Pebble) here"
  fi

  echo "-- queue"
  check "the queue can be read" grep -q '^total=' <(oxpanel-ctl mail queue)
  check "a malformed queue id is refused" bash -c '! oxpanel-ctl mail queue-delete "../x" 2>/dev/null'
  check "an unknown queue id is refused (queued_mail_not_found)" grep -q 'queued_mail_not_found' <(oxpanel-ctl mail queue-delete ABCDEF12345 2>&1 || true)

  echo "-- removal"
  check "a mailbox is deleted" grep -q '^deleted=true' <(oxpanel-ctl mail mailbox-delete three@mx1.oxtest --tenant mailx)
  check "its mail is removed (as the account)" eventually 30 test ! -e /home/mailx/mail/mx1.oxtest/three
  check_not "it can no longer log in" mc imap-count three@mx1.oxtest "$PX"
  oxpanel-ctl vhost remove my1.oxtest >/dev/null
  if systemctl -q is-active oxpanel-dns; then oxpanel-ctl dns zone-delete my1.oxtest --tenant maily >/dev/null 2>&1 || true; fi
  check "an account with mailboxes is not deleted by itself" bash -c "oxpanel-ctl tenant delete maily --remove-home 2>&1 | grep -q 'mailboxes or forwarders'"
  out="$(timeout 300 oxpanel-ctl tenant delete mailx --cascade --confirm mailx --wait 2>&1)" || true
  check "a cascading deletion removes the account with its email" eventually 60 bash -c '! id mailx'
  check "its mail domain and DKIM keys are gone" bash -c "test ! -e /var/lib/oxpanel/mail/domains/mx1.oxtest.json && ! ls /var/lib/oxpanel-mail/dkim/ | grep -q mx1.oxtest"
  check "its addresses are gone from the mail server" bash -c '! grep -q mx1.oxtest /etc/postfix/oxpanel/* /etc/dovecot/oxpanel/*'
  timeout 300 oxpanel-ctl tenant delete maily --cascade --confirm maily --wait >/dev/null 2>&1 || true
  check "no mail drift at the end" eventually 30 bash -c '! oxpanel-ctl host reconcile | grep -q MAIL'

  # Back as it was (the zones DNS hosting gave the other tenants' sites go too).
  if [ "$dns_for_mail" = 1 ]; then
    oxpanel-ctl dns zone-list | sed -n 's/^zone=\([^ ]*\) tenant=\([^ ]*\) .*/\1 \2/p' | while read -r z t; do oxpanel-ctl dns zone-delete "$z" --tenant "$t" >/dev/null 2>&1 || true; done
  fi
  cp -p "$ME/daemon.env.bak" /etc/oxpanel/daemon.env
  if [ "$dns_for_mail" = 1 ]; then systemctl disable --now oxpanel-dns >/dev/null 2>&1 || true; fi
  if [ "$mail_was_on" = 0 ]; then systemctl disable --now oxpanel-mail-policy oxpanel-webmail oxpanel-mail-resolver >/dev/null 2>&1 || true; fi
  systemctl restart oxpanel-daemon
  if [ "$mail_was_on" = 0 ]; then check "email off again" grep -q '^enabled=false ' <(oxpanel-ctl mail host); fi
else
  echo "skip - Postfix, Dovecot or Rspamd not installed"
fi

echo "== tier 1 web tools: redirects, error pages, protected folders, IP blocker"
# Everything for real through Nginx (and PHP-FPM when installed): the
# answers, the files and their owners, suspension, removal.
WT=wt.oxtest
wt_code() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $WT" "$@"; }
wt_loc() { curl -s -o /dev/null -w '%{redirect_url}' -H "Host: $WT" "$@"; }
wt_eventually() { local want="$1" i; shift; for i in $(seq 1 50); do [ "$(wt_code "$@")" = "$want" ] && return 0; sleep 0.1; done; wt_code "$@"; return 1; }
export -f wt_code wt_loc; export WT
oxpanel-ctl tenant create webt >/dev/null
oxpanel-ctl tenant create webu >/dev/null
wt_php=
if [ -x /usr/sbin/php-fpm ]; then wt_php=--php; fi
check "a site for the web tools" grep -q '^changed=true' <(oxpanel-ctl vhost set "$WT" --tenant webt --alias www.$WT $wt_php)
as_user webt sh -c "mkdir -p /home/webt/public_html/members && echo home > /home/webt/public_html/index.html && echo secret > /home/webt/public_html/members/s.html"
if [ -n "$wt_php" ]; then as_user webt sh -c "echo '<?php echo \"php-\".PHP_VERSION_ID;' > /home/webt/public_html/members/p.php"; fi

echo "-- redirects"
check "redirects are set" grep -q '^redirects=3 of 100 changed=true' <(oxpanel-ctl web redirects-set "$WT" --rule "exact /old.html https://new.example/page" --rule "prefix /blog /news/ 308 keep-path keep-query" --rule "exact /q /x 302 keep-query")
check "the redirects are live" wt_eventually 301 http://127.0.0.1/old.html
check "an exact redirect answers 301 with its Location" bash -c "[ \"\$(wt_code http://127.0.0.1/old.html)\" = 301 ] && [ \"\$(wt_loc http://127.0.0.1/old.html)\" = https://new.example/page ]"
check "a prefix redirect keeps the rest of the path and the query (308)" bash -c "[ \"\$(wt_code 'http://127.0.0.1/blog/2024/x?a=1')\" = 308 ] && [ \"\$(wt_loc 'http://127.0.0.1/blog/2024/x?a=1')\" = 'http://$WT/news/2024/x?a=1' ]"
check "the prefix itself is redirected too" test "$(wt_loc http://127.0.0.1/blog)" = "http://$WT/news/"
check "through the alias the same rules apply" test "$(curl -s -o /dev/null -w '%{redirect_url}' -H "Host: www.$WT" http://127.0.0.1/q?z=9)" = "http://www.$WT/x?z=9"
check "a decoded CR LF never reaches the Location header" bash -c "! curl -s -D - -o /dev/null -H 'Host: $WT' --path-as-is 'http://127.0.0.1/blog/a%0d%0aSet-Cookie:%20x=1' | grep -qi '^set-cookie'"
check "a PHP file under a redirected prefix is redirected, not run" test "$(wt_code http://127.0.0.1/blog/x.php)" = 308
check "a loop is refused (redirect_loop)" grep -q redirect_loop <(oxpanel-ctl web redirects-set "$WT" --rule "exact /a /b" --rule "exact /b http://www.$WT/a" 2>&1 || true)
check "the ACME path is refused (reserved_path)" grep -q reserved_path <(oxpanel-ctl web redirects-set "$WT" --rule "prefix /.well-known/acme-challenge https://x.example/" 2>&1 || true)
for bad in 'https://x.example/";return 200 "x' 'https://x.example/$host' 'https://a@x.example/' '//x.example/' 'javascript:alert(1)'; do
  check "a hostile target is refused: $bad" bash -c "! oxpanel-ctl web redirects-set $WT --rule 'exact /z $bad' >/dev/null 2>&1"
done
check "the list is unchanged after the refusals" grep -q '^redirects=3 of 100' <(oxpanel-ctl web redirects "$WT")
check "nginx -t passes" nginx -t -q

echo "-- custom error pages"
printf '<h1>Nothing here (webt)</h1>\n' > /tmp/wt-404.html
check "a 404 page is set" grep -q '^page code=404 path=.oxpanel/error-pages/wt.oxtest/404.html present=true' <(oxpanel-ctl web error-page-set "$WT" 404 --file /tmp/wt-404.html)
check "it is the account's own file" test "$(stat -c %U /home/webt/.oxpanel/error-pages/$WT/404.html)" = webt
wt_body_has() { local i; for i in $(seq 1 50); do curl -s -H "Host: $WT" "http://127.0.0.1$1" | grep -q "$2" && return 0; sleep 0.1; done; return 1; }
check "the page is live" wt_body_has /nope 'Nothing here (webt)'
check "a missing page shows it, with status 404" bash -c "[ \"\$(wt_code http://127.0.0.1/nope)\" = 404 ] && curl -s -H 'Host: $WT' http://127.0.0.1/nope | grep -q 'Nothing here (webt)'"
check "the internal location is not reachable directly" bash -c "curl -s -H 'Host: $WT' http://127.0.0.1/.oxpanel-error-pages/404.html | grep -q 'Nothing here' && [ \"\$(wt_code http://127.0.0.1/.oxpanel-error-pages/404.html)\" = 404 ]"
as_user webt sh -c "rm -f /home/webt/.oxpanel/error-pages/$WT/404.html && ln -s /etc/passwd /home/webt/.oxpanel/error-pages/$WT/404.html"
check "a page replaced by a symlink is not followed" bash -c "! curl -s -H 'Host: $WT' http://127.0.0.1/nope | grep -q root:"
check "reconcile reports the page as missing (a symlink is not a page)" grep -q ERROR_PAGE_MISSING <(oxpanel-ctl host reconcile || true)
check "the page is set again (the account's link replaced)" grep -q 'present=true' <(oxpanel-ctl web error-page-set "$WT" 404 --file /tmp/wt-404.html)
check "an unsupported code is refused" grep -q error_page_code_unsupported <(oxpanel-ctl web error-page-set "$WT" 418 --file /tmp/wt-404.html 2>&1 || true)

echo "-- protected folders"
check "a protected folder" grep -q '^folder path=/members enabled=true users=- realm=Members' <(oxpanel-ctl web folder-set "$WT" /members --realm Members)
check "a user (password on stdin)" grep -q 'users=ann ' <(echo 'Correct-Horse-81' | oxpanel-ctl web folder-user-set "$WT" /members ann)
AUTHF="$(ls /etc/nginx/oxpanel-auth/$WT/*.htpasswd)"
check "the password file is root:nginx 0640 in a 0750 directory" bash -c "[ \"\$(stat -c '%U:%G %a' $AUTHF)\" = 'root:nginx 640' ] && [ \"\$(stat -c '%U:%G %a' /etc/nginx/oxpanel-auth/$WT)\" = 'root:nginx 750' ]"
check "it holds a bcrypt hash, never the password" bash -c "grep -q '^ann:[$]2y[$]08[$]' $AUTHF && ! grep -rq Correct-Horse-81 /etc/nginx /var/lib/oxpanel"
check_not "the account cannot read it" as_user webt cat "$AUTHF"
check "without credentials: 401" wt_eventually 401 http://127.0.0.1/members/s.html
check "with credentials: 200 and the file" bash -c "curl -s -u ann:Correct-Horse-81 -H 'Host: $WT' http://127.0.0.1/members/s.html | grep -qx secret"
check "a wrong password: 401" test "$(wt_code -u ann:wrong-password http://127.0.0.1/members/s.html)" = 401
for odd in /%6dembers/s.html //members//s.html /x/../members/s.html /members/./s.html /members/; do
  check "no way round it: $odd" test "$(wt_code --path-as-is "http://127.0.0.1$odd")" = 401
done
check "/members without the slash gives no content" bash -c "c=\$(wt_code http://127.0.0.1/members); [ \"\$c\" = 301 ] || [ \"\$c\" = 401 ]"
if [ -n "$wt_php" ]; then
  check "a PHP file inside: 401 without credentials" test "$(wt_code http://127.0.0.1/members/p.php)" = 401
  check "a PHP file inside: runs with them" bash -c "curl -s -u ann:Correct-Horse-81 -H 'Host: $WT' http://127.0.0.1/members/p.php | grep -q '^php-'"
  check "path info does not escape it" test "$(wt_code --path-as-is http://127.0.0.1/members/p.php/x.html)" = 401
fi
check "a redirect into the folder is refused (overlaps_protected_folder)" grep -q overlaps_protected_folder <(oxpanel-ctl web redirects-set "$WT" --rule "exact /members/old /x" 2>&1 || true)
check "a hostile realm is refused" bash -c "! oxpanel-ctl web folder-set $WT /m2 --realm 'x\"; include /etc/shadow; #' >/dev/null 2>&1"
check "a user name with a colon is refused" bash -c "! echo 'Long-Enough-123' | oxpanel-ctl web folder-user-set $WT /members 'a:b' >/dev/null 2>&1"

echo "-- IP blocker"
check "127.0.0.2 is blocked" grep -q '^blocked=1 of 500' <(oxpanel-ctl web ip-block-set "$WT" --entry '127.0.0.2=integration test')
check "the blocked address gets 403" wt_eventually 403 --interface 127.0.0.2 http://127.0.0.1/
check "also for a redirect" test "$(wt_code --interface 127.0.0.2 http://127.0.0.1/old.html)" = 403
check "and for the protected folder" test "$(wt_code --interface 127.0.0.2 -u ann:Correct-Horse-81 http://127.0.0.1/members/s.html)" = 403
check "another address is served" test "$(wt_code http://127.0.0.1/)" = 200
setpriv --reuid=oxpanel-acme --regid=oxpanel-acme --clear-groups -- sh -c 'echo wt-challenge > /var/lib/oxpanel-acme/challenges/wt-probe-token'
check "the ACME path stays reachable from the blocked address" bash -c "curl -s --interface 127.0.0.2 -H 'Host: $WT' http://127.0.0.1/.well-known/acme-challenge/wt-probe-token | grep -qx wt-challenge"
check "but not with dot segments" test "$(wt_code --interface 127.0.0.2 --path-as-is http://127.0.0.1/.well-known/acme-challenge/../../index.html)" = 403
check "everyone needs a confirmation" grep -q block_everyone_unconfirmed <(oxpanel-ctl web ip-block-set "$WT" --entry 0.0.0.0/0 2>&1 || true)
check "host bits are refused with a hint" grep -q 'did you mean 192.0.2.0/24' <(oxpanel-ctl web ip-block-set "$WT" --entry 192.0.2.7/24 2>&1 || true)
check "no web drift" bash -c '! oxpanel-ctl host reconcile | grep -q "WEB_AUTH\|ORPHAN_WEB\|ERROR_PAGE"'

echo "-- suspension"
oxpanel-ctl tenant suspend webt >/dev/null
check "suspended: 503 for everyone" wt_eventually 503 http://127.0.0.1/members/s.html
check "suspended: the redirect is not answered" test "$(wt_code http://127.0.0.1/old.html)" = 503
check "suspended: the blocked address still gets 403" test "$(wt_code --interface 127.0.0.2 http://127.0.0.1/)" = 403
check "suspended: changes are refused (account_suspended)" grep -q account_suspended <(oxpanel-ctl web ip-block-set "$WT" 2>&1 || true)
check "suspended: reads still work" grep -q '^blocked=1 of 500' <(oxpanel-ctl web ip-block "$WT")
check "suspended: the password file stays" test -f "$AUTHF"
oxpanel-ctl tenant resume webt >/dev/null
check "resumed: the folder asks again" wt_eventually 401 http://127.0.0.1/members/s.html
check "an old panel re-saving the site keeps the tools" bash -c "oxpanel-ctl vhost set $WT --tenant webt --alias www.$WT $wt_php >/dev/null && grep -q '^redirects=3' <(oxpanel-ctl web redirects $WT) && [ \"\$(wt_code http://127.0.0.1/members/s.html)\" = 401 ]"

echo "-- removal"
check "the folder's user goes" grep -q '^folder path=/members enabled=true users=- ' <(oxpanel-ctl web folder-user-remove "$WT" /members ann)
check "the page is reset" grep -q '^pages=0 ' <(oxpanel-ctl web error-page-reset "$WT" 404)
check "its file is gone (removed as the account)" test ! -e "/home/webt/.oxpanel/error-pages/$WT/404.html"
oxpanel-ctl web error-page-set "$WT" 404 --file /tmp/wt-404.html >/dev/null
check "the site is removed" grep -q '^removed=true' <(oxpanel-ctl vhost remove "$WT")
check "its password files are gone" test ! -e "/etc/nginx/oxpanel-auth/$WT"
check "its error pages are gone" test ! -e "/home/webt/.oxpanel/error-pages/$WT"
# A reload is graceful: the old workers finish what they hold first.
check "nothing answers for it" bash -c 'for i in $(seq 1 50); do [ "$(wt_code http://127.0.0.1/members/s.html)" != 401 ] && exit 0; sleep 0.1; done; exit 1'
rm -f /var/lib/oxpanel-acme/challenges/wt-probe-token /tmp/wt-404.html
oxpanel-ctl tenant delete webt --remove-home >/dev/null
oxpanel-ctl tenant delete webu --remove-home >/dev/null
check "no drift after the web tools" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
echo "== database browser (phpMyAdmin with single sign-on)"
if grep -q '^OXPANEL_DB_BROWSER=true' /etc/oxpanel/daemon.env 2>/dev/null; then
  echo "skip - the database browser is already on here (acceptance phase 23 covers it on this host)"
elif [ -f /usr/share/phpMyAdmin/index.php ] && [ -x /usr/sbin/php-fpm ] && [ -x /usr/bin/mariadb ] && systemctl cat mariadb.service >/dev/null 2>&1; then
  DBC="$(cd "$(dirname "$0")" && pwd)/db-browser-client.py"; [ -f "$DBC" ] || DBC=/work/tests-integration/db-browser-client.py
  dbc() { python3 "$DBC" "$@"; }
  rootsql() { mariadb --no-defaults --user=root --batch --raw --skip-column-names -e "$1"; }
  export -f rootsql
  eventually() { local n="$1"; shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; "$@"; }
  systemctl -q is-active mariadb || systemctl start mariadb
  DBN=db.oxit.example; BASE="https://$DBN"; DBD=/root/dbb-test; rm -rf "$DBD"; mkdir -p "$DBD"
  HC=/etc/pki/oxpanel-host; CRT=$HC/db-browser.crt; KEY=$HC/db-browser.key
  cp -p /etc/oxpanel/daemon.env "$DBD/daemon.env.bak"
  check "the database browser is off by default" grep -q '^db_browser=false ' <(oxpanel-ctl db-browser status)
  check "opening is refused while it is off (db_browser_unavailable)" grep -q '^.*db_browser_unavailable: .*install.sh --db-browser' <(oxpanel-ctl db-browser open --tenant dbbnone 2>&1 || true)
  check "--check-config refuses it without a name" bash -c 'OXPANEL_DB_BROWSER=true /usr/sbin/oxpanel-daemon --check-config 2>&1 | grep -q OXPANEL_DB_BROWSER_NAME'
  printf 'OXPANEL_DB_BROWSER=true\nOXPANEL_DB_BROWSER_NAME=%s\n' "$DBN" >> /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  check "its PHP-FPM runs (enabled and started by the daemon)" eventually 60 systemctl -q is-active oxpanel-db-browser
  check "as its own account, with no other group than apache" bash -c 'test "$(ps -o user= -C php-fpm | sort -u | grep -c oxpanel-dbbrowser)" -ge 1 && id -nG oxpanel-dbbrowser | grep -qx oxpanel-dbbrowser'
  check "the socket is reachable by the web server only" bash -c 'getfacl -p /run/oxpanel-db-browser/php.sock 2>/dev/null | grep -q "^user:nginx:rw" && ! setpriv --reuid=nobody --regid=nobody --clear-groups -- test -w /run/oxpanel-db-browser/php.sock'
  check "phpMyAdmin's configuration is the engine's: signon only, root:oxpanel-dbbrowser 0640" bash -c 'test "$(stat -c "%U:%G %a" /etc/phpMyAdmin/config.inc.php)" = "root:oxpanel-dbbrowser 640" && grep -q "'"'"'auth_type'"'"'\] = '"'"'signon'"'"'" /etc/phpMyAdmin/config.inc.php && ! grep -q cookie /etc/phpMyAdmin/config.inc.php'
  check "the package's own configuration is kept once" test -f /etc/phpMyAdmin/config.inc.php.oxpanel-orig
  check "the package's location in the default server is emptied" bash -c '! grep -q location /etc/nginx/default.d/phpMyAdmin.conf'
  check "the host-certificate registration is the engine's" bash -c 'grep -qx "name=$0" /etc/oxpanel/host-certificates.d/db-browser.conf && grep -qx challenges=engine /etc/oxpanel/host-certificates.d/db-browser.conf' "$DBN"
  check "tickets: root:oxpanel-dbbrowser 0730 (claimable, not listable)" test "$(stat -c '%U:%G %a' /var/lib/oxpanel-db-browser/tickets)" = "root:oxpanel-dbbrowser 730"
  check "port 80 answers 503 until the certificate exists" test "$(code_of "$DBN" /)" = 503
  check "the challenge server is not rendered twice" bash -c '! grep -q "server_name $0;" /etc/nginx/conf.d/oxpanel-host-certificates.conf 2>/dev/null' "$DBN"
  check "status: waiting for its certificate" grep -q '^db_browser_reason=waiting for its certificate' <(oxpanel-ctl db-browser status)
  check "opening is refused meanwhile" grep -q 'db_browser_unavailable: waiting for its certificate' <(oxpanel-ctl db-browser open --tenant dbbnone 2>&1 || true)
  # A certificate where the host-certificate sweep puts it (the acceptance
  # VM obtains a real one from a test authority).
  openssl req -x509 -newkey rsa:2048 -nodes -days 90 -subj "/CN=$DBN" -addext "subjectAltName=DNS:$DBN" -keyout "$KEY" -out "$CRT" 2>/dev/null
  chmod 0600 "$KEY"; chmod 0644 "$CRT"
  grep -q " $DBN\$" /etc/hosts || echo "127.0.0.1 $DBN" >> /etc/hosts
  export DBB_CAFILE="$CRT"
  systemctl restart oxpanel-daemon
  check "with the certificate: HTTP redirects to HTTPS" eventually 20 bash -c 'test "$(curl -s -o /dev/null -w "%{http_code} %{redirect_url}" -H "Host: $0" http://127.0.0.1/x)" = "301 https://$0/x"' "$DBN"
  check "available" grep -q '^db_browser=true available=true host_name=db.oxit.example certificate_ready=true ' <(oxpanel-ctl db-browser status)
  hdrs="$(curl -s -D - -o /dev/null --cacert "$CRT" "$BASE/index.php")"
  check "HTTPS: HSTS, no framing, nosniff, no referrer" bash -c 'grep -qi "^strict-transport-security: max-age=31536000" <<<"$0" && grep -qi "^x-frame-options: DENY" <<<"$0" && grep -qi "^x-content-type-options: nosniff" <<<"$0" && grep -qi "^referrer-policy: no-referrer" <<<"$0" && ! grep -qi "^x-powered-by" <<<"$0"' "$hdrs"
  for p in /setup/ /setup/index.php /show_config_errors.php /libraries/config.default.php /libraries/constants.php /vendor/autoload.php /templates/ /doc/ /.git/ /js/vendor/../../setup/index.php /x.php /js/x.php /js/index.php /js/messages.php/x.php /themes/x.php; do
    c="$(curl -s -o /dev/null -w '%{http_code}' --cacert "$CRT" --path-as-is "$BASE$p")"
    check "$p is not served ($c)" bash -c 'case "$0" in 403|404|400) exit 0;; *) exit 1;; esac' "$c"
  done
  check "the package's /phpMyAdmin/ is not served by the default server" bash -c '! curl -s -H "Host: localhost" http://127.0.0.1/phpMyAdmin/ | grep -qi phpmyadmin'
  check "phpMyAdmin without a session sends to the sign-on page" bash -c '! python3 "$0" status "$1" "$2/none.jar"' "$DBC" "$BASE" "$DBD"

  oxpanel-ctl tenant create dbba >/dev/null; oxpanel-ctl tenant create dbbb >/dev/null
  for d in dbba_one dbba_two; do oxpanel-ctl db create "$d" --tenant dbba >/dev/null; done
  oxpanel-ctl db create dbbb_one --tenant dbbb >/dev/null
  rootsql 'CREATE TABLE dbba_one.notes (id INT PRIMARY KEY, body VARCHAR(40)); INSERT INTO dbba_one.notes VALUES (1, "alpha-note"); CREATE TABLE dbbb_one.secret (s VARCHAR(40)); INSERT INTO dbbb_one.secret VALUES ("bravo-secret");'
  check "an account without databases is refused (no_databases)" bash -c 'oxpanel-ctl tenant create dbbc >/dev/null && oxpanel-ctl db-browser open --tenant dbbc 2>&1 | grep -q no_databases'
  oxpanel-ctl tenant delete dbbc --remove-home >/dev/null
  out="$(oxpanel-ctl db-browser open --tenant dbba)"
  TOKEN="$(sed -n 's/^token=//p' <<<"$out")"; URL="$(sed -n 's/^url=//p' <<<"$out")"; SID="$(sed -n 's/^session=\([0-9a-f]*\) .*/\1/p' <<<"$out")"
  check "a session: URL, a 43-character token, its databases" bash -c 'test "$0" = "https://db.oxit.example/oxpanel-signon.php" && test ${#1} = 43 && grep -q "databases=dbba_one,dbba_two$" <<<"$2"' "$URL" "$TOKEN" "$out"
  ACC="oxpanel_dbb_$SID"
  check "its temporary account: local, 10 connections, no global privilege" bash -c 'test "$(rootsql "SELECT Host, max_user_connections FROM mysql.user WHERE User='"'"'$0'"'"'")" = "localhost	10" && test "$(rootsql "SELECT COUNT(*) FROM information_schema.USER_PRIVILEGES WHERE GRANTEE = \"'"'"'$0'"'"'@'"'"'localhost'"'"'\" AND PRIVILEGE_TYPE <> '"'"'USAGE'"'"'")" = 0' "$ACC"
  check "granted exactly the account's databases, escaped" bash -c 'g="$(rootsql "SHOW GRANTS FOR '"'"'$0'"'"'@'"'"'localhost'"'"'")"; grep -qF "ON \`dbba\\_one\`.*" <<<"$g" && grep -qF "ON \`dbba\\_two\`.*" <<<"$g" && ! grep -q dbbb <<<"$g" && ! grep -qE "GRANT OPTION|FILE|SUPER|PROCESS|ALL PRIVILEGES" <<<"$g"' "$ACC"
  check "the token and the password never reach the journal" bash -c '! journalctl -u oxpanel-daemon --no-pager | grep -qF "$0"' "$TOKEN"
  check "the issuance is logged (account, temporary account, expiry)" bash -c 'journalctl -u oxpanel-daemon --no-pager | grep "database browser session opened" | grep -q "$0"' "$ACC"
  check "signing on with the token opens phpMyAdmin" dbc signon "$URL" "$TOKEN" "$DBD/a.jar"
  check "the token cannot be used again" bash -c '! python3 "$0" signon "$1" "$2" "$3/replay.jar" && curl -s --cacert "$4" --data-urlencode "token=$2" "$1" | grep -q "already used or has expired"' "$DBC" "$URL" "$TOKEN" "$DBD" "$CRT"
  check "a token in the URL is not accepted (POST only)" bash -c 'curl -s --cacert "$0" "$1?token=$2" | grep -q "session has ended"' "$CRT" "$URL" "$TOKEN"
  check "phpMyAdmin shows exactly the account's databases" test "$(dbc databases "$BASE" "$DBD/a.jar" | tr '\n' ' ')" = "dbba_one dbba_two "
  # What the browser loads with the page: phpMyAdmin is unusable without its
  # JavaScript, and all of it needs js/messages.php (the engine 0.5.2 fix).
  check "every script and stylesheet of the signed-in page loads; js/messages.php defines Messages" dbc assets "$BASE" "$DBD/a.jar"
  check "the navigation tree (as phpMyAdmin's JavaScript asks for it) lists exactly the account's databases" test "$(dbc navigation "$BASE" "$DBD/a.jar" | tr '\n' ' ')" = "dbba_one dbba_two "
  check "a query on its own table works" bash -c 'python3 "$0" sql "$1" "$2/a.jar" dbba_one "SELECT body FROM notes" | grep -q alpha-note' "$DBC" "$BASE" "$DBD"
  check_not "another account's database is refused" bash -c 'python3 "$0" sql "$1" "$2/a.jar" dbba_one "SELECT s FROM dbbb_one.secret" | grep -q bravo-secret' "$DBC" "$BASE" "$DBD"
  check_not "mysql.user is refused" bash -c 'python3 "$0" sql "$1" "$2/a.jar" dbba_one "SELECT User FROM mysql.user" | grep -q root' "$DBC" "$BASE" "$DBD"
  check_not "LOAD_FILE reads nothing" bash -c 'python3 "$0" sql "$1" "$2/a.jar" dbba_one "SELECT LOAD_FILE('"'"'/etc/passwd'"'"') AS f" | grep -q "root:x"' "$DBC" "$BASE" "$DBD"
  check_not "SELECT … INTO OUTFILE is refused" python3 "$DBC" sql "$BASE" "$DBD/a.jar" dbba_one "SELECT body FROM notes INTO OUTFILE '/tmp/dbb-out.txt'"
  check "nothing was written" test ! -e /tmp/dbb-out.txt
  check_not "LOAD DATA LOCAL INFILE is refused" python3 "$DBC" sql "$BASE" "$DBD/a.jar" dbba_one "LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE notes"
  check_not "GRANT is refused" python3 "$DBC" sql "$BASE" "$DBD/a.jar" dbba_one "GRANT SELECT ON dbbb_one.* TO '$ACC'@'localhost'"
  check_not "CREATE USER is refused" python3 "$DBC" sql "$BASE" "$DBD/a.jar" dbba_one "CREATE USER 'evil'@'localhost' IDENTIFIED BY 'x'"
  check "no session drift" bash -c '! oxpanel-ctl host reconcile | grep -qi "DB_BROWSER"'
  check "listed with its claim" grep -q "^session=$SID tenant=dbba .* claimed=true " <(oxpanel-ctl db-browser sessions --tenant dbba)
  check "closing ends it" grep -q '^closed=1$' <(oxpanel-ctl db-browser close --tenant dbba)
  check "its account is gone" test -z "$(rootsql "SELECT User FROM mysql.user WHERE User LIKE 'oxpanel\\_dbb\\_%'")"
  check_not "and phpMyAdmin no longer signs it in" dbc status "$BASE" "$DBD/a.jar"
  # Suspension ends a session; expiry ends one (the record made old, the daemon restarted).
  out="$(oxpanel-ctl db-browser open --tenant dbba)"; T2="$(sed -n 's/^token=//p' <<<"$out")"
  dbc signon "$URL" "$T2" "$DBD/b.jar" >/dev/null
  oxpanel-ctl tenant suspend dbba >/dev/null
  check "suspending the account ends its session" bash -c 'test -z "$(oxpanel-ctl db-browser sessions --tenant dbba | grep ^session=)" && test -z "$(rootsql "SELECT User FROM mysql.user WHERE User LIKE '"'"'oxpanel\\_dbb\\_%'"'"'")"'
  check_not "the suspended account's browser session is gone" dbc status "$BASE" "$DBD/b.jar"
  check "a suspended account cannot open (account_suspended)" grep -q 'account_suspended' <(oxpanel-ctl db-browser open --tenant dbba 2>&1 || true)
  oxpanel-ctl tenant resume dbba >/dev/null
  out="$(oxpanel-ctl db-browser open --tenant dbba)"; S3="$(sed -n 's/^session=\([0-9a-f]*\) .*/\1/p' <<<"$out")"
  REC="/var/lib/oxpanel/db-browser/sessions/$S3.json"
  python3 -c 'import json,sys; p=sys.argv[1]; r=json.load(open(p)); r["expires_at_unix"]=1; json.dump(r, open(p,"w"))' "$REC"
  systemctl restart oxpanel-daemon
  check "an expired session is ended (start-up sweep)" eventually 30 test ! -e "$REC"
  check "its account is gone too" test -z "$(rootsql "SELECT User FROM mysql.user WHERE User = 'oxpanel_dbb_$S3'")"
  check "a site cannot take the browser's name" bash -c 'oxpanel-ctl vhost set "$0" --tenant dbba 2>&1 | grep -q "database browser"' "$DBN"
  check "no drift" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
  # Back as it was.
  for t in dbba dbbb; do timeout 300 oxpanel-ctl tenant delete "$t" --cascade --confirm "$t" --wait >/dev/null 2>&1 || true; done
  check "the accounts are gone" bash -c '! id dbba 2>/dev/null && ! id dbbb 2>/dev/null'
  cp -p "$DBD/daemon.env.bak" /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  check "switched off: its server, registration, certificate and service are gone" eventually 20 bash -c 'test ! -e /etc/nginx/conf.d/oxpanel-db-browser.conf && test ! -e /etc/oxpanel/host-certificates.d/db-browser.conf && test ! -e "$0" && ! systemctl -q is-active oxpanel-db-browser' "$CRT"
  check "phpMyAdmin's configuration stays signon-only" grep -q "'signon'" /etc/phpMyAdmin/config.inc.php
  # /etc/hosts is a bind mount in the container: rewrite it in place (sed -i renames).
  grep -v " $DBN\$" /etc/hosts > /tmp/dbb-hosts; cat /tmp/dbb-hosts > /etc/hosts; rm -f /tmp/dbb-hosts
  check "nginx -t passes" nginx -t
  check "no drift after the database browser" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
else
  echo "skip - phpMyAdmin, PHP-FPM or MariaDB not installed"
fi

echo "== one-click apps (engine 0.4.0)"
# The real installer path, offline: the fixture release (tests-integration/
# fixtures/apps-wordpress) from a file:// source, its SHA-1, unpacking as the
# account, database and user, wp-config.php, php-cli as the account; then
# Nginx and PHP-FPM serve it and its login checks the generated password.
APPFIX=""
for d in "$(cd "$(dirname "$0")" && pwd)/fixtures/apps-wordpress" /work/tests-integration/fixtures/apps-wordpress; do
  [ -x "$d/build.sh" ] && { APPFIX="$d"; break; }
done
if [ -n "$APPFIX" ] && [ -x /usr/bin/php ] && [ -x /usr/sbin/php-fpm ] && [ -x /usr/bin/mariadb ] && rpm -q php-mysqlnd >/dev/null 2>&1 \
   && systemctl cat mariadb.service >/dev/null 2>&1; then
  systemctl -q is-active mariadb || systemctl start mariadb
  APPSRC=/srv/oxpanel-apps-fixture
  rm -rf "$APPSRC"; bash "$APPFIX/build.sh" "$APPSRC"
  cp -p /etc/oxpanel/daemon.env /root/apps-daemon.env.bak
  sed -i '/^OXPANEL_APPS_/d' /etc/oxpanel/daemon.env
  echo "OXPANEL_APPS_WORDPRESS_SOURCE=file://$APPSRC/wordpress-fixture.tar.gz" >> /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  appsql() { mariadb --no-defaults --user=root --batch --raw --skip-column-names -e "$1"; }
  check "the package made the download account and the cache" bash -c 'id oxpanel-apps && test "$(stat -c "%U %a" /var/lib/oxpanel-apps/download)" = "oxpanel-apps 700" && test "$(stat -c "%U %a" /var/lib/oxpanel-apps/verified)" = "root 755"'
  check "host info: apps available" grep -q '^apps_available=true ' <(oxpanel-ctl host info)
  check "the catalogue lists WordPress from the configured source" grep -q "^app=wordpress name=WordPress min_php=7.4 needs_database=true source=file://$APPSRC/wordpress-fixture.tar.gz" <(oxpanel-ctl apps catalog)
  oxpanel-ctl tenant create wpa >/dev/null
  oxpanel-ctl tenant create wpb >/dev/null
  oxpanel-ctl vhost set wpa.test --tenant wpa --php >/dev/null
  oxpanel-ctl vhost set wpb.test --tenant wpb --php >/dev/null
  oxpanel-ctl vhost set wpa-static.test --tenant wpa --root static >/dev/null
  out="$(oxpanel-ctl apps install --tenant wpa --domain wpa.test --path blog --title "Fixture blog" --admin-user siteadmin --admin-email owner@wpa.test --auto-updates 2>&1)"
  echo "$out" | sed 's/^admin_password=.*/admin_password=<hidden>/'
  check "installation succeeded" grep -q ' state=succeeded step=done percent=100 code=-' <<<"$out"
  WPPW="$(sed -n 's/^admin_password=//p' <<<"$out")"
  WPJOB="$(sed -n 's/^job=\([^ ]*\) .*/\1/p' <<<"$out")"
  WPINST="$(sed -n 's/^installation=\([^ ]*\) .*/\1/p' <<<"$out")"
  check "the administrator password was handed out once (24 characters)" test "${#WPPW}" = 24
  check "asking again does not show it" grep -q '^admin_password_state=already_returned$' <(oxpanel-ctl apps job --tenant wpa "$WPJOB")
  check_not "the password is not in the job output" grep -q "$WPPW" <(oxpanel-ctl apps job --tenant wpa "$WPJOB"; oxpanel-ctl apps jobs --tenant wpa)
  check "the version is read from the files" grep -q "version=6.9-fixture url=http://wpa.test/blog" <<<"$out"
  B=/home/wpa/public_html/blog
  check "files belong to the account" test "$(stat -c '%U:%G' $B/index.php $B/wp-includes/version.php | sort -u)" = "wpa:wpa"
  check "wp-config.php is private to the account (0600)" test "$(stat -c '%U %a' $B/wp-config.php)" = "wpa 600"
  check_not "the web server cannot read wp-config.php" setpriv --reuid=nginx --regid=nginx --clear-groups -- cat $B/wp-config.php
  check_not "another account cannot read wp-config.php" as_user wpb cat $B/wp-config.php
  check "no staging folder is left" bash -c '! ls -a "$1" | grep -q "^.oxpanel-app-"' _ "$B"
  check "wp-config.php names the account's own database" grep -q "define( 'DB_NAME', 'wpa_wp1' );" $B/wp-config.php
  check "the database and its user exist" bash -c 'oxpanel-ctl db list --tenant wpa | grep -q wpa_wp1 && oxpanel-ctl db user-list --tenant wpa | grep -q wpa_wp1'
  check "the installer's e-mail notification was replaced (no mail sent)" test ! -e $B/wp-content/notification-was-sent
  check "the front page is served by Nginx and PHP-FPM from the database" body_eventually wpa.test /blog/ "FIXTURE-WP Fixture blog http://wpa.test/blog"
  check "wp-login.php answers 200" test "$(code_of wpa.test /blog/wp-login.php)" = 200
  check "the generated password logs in" test "$(curl -s -H 'Host: wpa.test' --data-urlencode log=siteadmin --data-urlencode "pwd=$WPPW" http://127.0.0.1/blog/wp-login.php)" = "LOGIN OK"
  check "a wrong password does not" test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: wpa.test' --data-urlencode log=siteadmin --data-urlencode pwd=wrong http://127.0.0.1/blog/wp-login.php)" = 403
  check_not "the passwords never reached the journal" bash -c 'journalctl --no-pager -b | grep -qF -- "$1"' _ "$WPPW"
  DBPWAPP="$(sed -n "s/^define( 'DB_PASSWORD', '\(.*\)' );/\1/p" $B/wp-config.php)"
  check_not "nor the database password" bash -c 'journalctl --no-pager -b | grep -qF -- "$1"' _ "$DBPWAPP"
  check "no installer input file is left" test -z "$(ls -A /var/lib/oxpanel/apps/jobs | grep -v '\.json$' || true)"
  check "the release is in the verified cache, root-owned and readable" bash -c 'ls /var/lib/oxpanel-apps/verified/*.tar.gz >/dev/null && test "$(stat -c "%U %a" /var/lib/oxpanel-apps/verified/*.tar.gz | sort -u)" = "root 644"'
  check "the download directory is empty again" test -z "$(ls -A /var/lib/oxpanel-apps/download)"
  check "the installation is listed with its version (1 of 10)" bash -c 'l="$(oxpanel-ctl apps list --tenant wpa)"; grep -q "^installations=1 max=10$" <<<"$l" && grep -q "installation=$1 app=wordpress domain=wpa.test path=/blog state=ready managed=true version=6.9-fixture" <<<"$l"' _ "$WPINST"
  check "automatic updates: the must-use plugin is there" test -f $B/wp-content/mu-plugins/oxpanel-auto-updates.php
  check "automatic updates off removes it" bash -c 'oxpanel-ctl apps auto-updates --tenant wpa "$1" off | grep -q auto_updates=false && test ! -e "$2"' _ "$WPINST" $B/wp-content/mu-plugins/oxpanel-auto-updates.php
  check "and on writes it again, as the account" bash -c 'oxpanel-ctl apps auto-updates --tenant wpa "$1" on >/dev/null && test "$(stat -c %U "$2")" = wpa' _ "$WPINST" $B/wp-content/mu-plugins/oxpanel-auto-updates.php
  out="$(oxpanel-ctl apps reset-password --tenant wpa "$WPINST")"
  NEWPW="$(sed -n 's/^admin_password=//p' <<<"$out")"
  check "the reset password logs in" test "$(curl -s -H 'Host: wpa.test' --data-urlencode log=siteadmin --data-urlencode "pwd=$NEWPW" http://127.0.0.1/blog/wp-login.php)" = "LOGIN OK"
  check "the old one does not" test "$(curl -s -o /dev/null -w '%{http_code}' -H 'Host: wpa.test' --data-urlencode log=siteadmin --data-urlencode "pwd=$WPPW" http://127.0.0.1/blog/wp-login.php)" = 403
  # Refusals, before anything is created.
  as_user wpa sh -c 'mkdir -p /home/wpa/public_html/full && echo x > /home/wpa/public_html/full/x.html && ln -s /etc /home/wpa/public_html/link'
  check "a folder that is not empty is refused" grep -q 'target_not_empty' <(oxpanel-ctl apps install --tenant wpa --domain wpa.test --path full --title t --admin-user a --admin-email a@wpa.test 2>&1 || true)
  check "a symlinked folder is refused" grep -q 'target_symlink' <(oxpanel-ctl apps install --tenant wpa --domain wpa.test --path link --title t --admin-user a --admin-email a@wpa.test 2>&1 || true)
  check "a site without PHP is refused" grep -q 'site_not_php' <(oxpanel-ctl apps install --tenant wpa --domain wpa-static.test --path x --title t --admin-user a --admin-email a@wpa.test 2>&1 || true)
  check "another account's site is refused" grep -q 'NotFound' <(oxpanel-ctl apps install --tenant wpb --domain wpa.test --path x --title t --admin-user a --admin-email a@wpa.test 2>&1 || true)
  check "a folder inside an installation is refused" grep -q 'target_in_use' <(oxpanel-ctl apps install --tenant wpa --domain wpa.test --path blog/inner --title t --admin-user a --admin-email a@wpa.test 2>&1 || true)
  check "a traversal path is refused" grep -q 'InvalidArgument' <(oxpanel-ctl apps install --tenant wpa --domain wpa.test --path ../x --title t --admin-user a --admin-email a@wpa.test 2>&1 || true)
  check "the refusals created nothing" bash -c 'test "$(oxpanel-ctl apps list --tenant wpa | head -1)" = "installations=1 max=10" && ! oxpanel-ctl db list --tenant wpa | grep -q wpa_wp2'
  # Into the document root itself of another account's site.
  # (On the acceptance VM an earlier phase may have cached other releases.)
  cached="$(ls /var/lib/oxpanel-apps/verified | wc -l)"
  out="$(oxpanel-ctl apps install --tenant wpb --domain wpb.test --title "B site" --admin-user b-admin --admin-email b@wpb.test 2>&1)"
  check "an installation into the document root itself" grep -q ' state=succeeded ' <<<"$out"
  check "served at the site's root" body_eventually wpb.test / "FIXTURE-WP B site http://wpb.test"
  check "the cache was reused (the same release, no second copy)" bash -c 'test "$(ls /var/lib/oxpanel-apps/verified | wc -l)" = "$0" && test -f "/var/lib/oxpanel-apps/verified/$(cut -c1-40 "$1").tar.gz"' "$cached" "$APPSRC/wordpress-fixture.tar.gz.sha1"
  # A failure is rolled back: a source whose checksum does not match.
  echo 0000000000000000000000000000000000000000 > "$APPSRC/wordpress-fixture.tar.gz.sha1"
  rm -f /var/lib/oxpanel-apps/verified/*.tar.gz
  out="$(oxpanel-ctl apps install --tenant wpa --domain wpa.test --path second --title t --admin-user a --admin-email a@wpa.test 2>&1 || true)"
  check "a wrong checksum fails the job (checksum_mismatch)" grep -q 'state=failed step=cleanup .*code=checksum_mismatch' <<<"$out"
  check "and leaves nothing behind" bash -c 'test ! -e /home/wpa/public_html/second && ! oxpanel-ctl db list --tenant wpa | grep -q wpa_wp2 && test "$(oxpanel-ctl apps list --tenant wpa | head -1)" = "installations=1 max=10" && test -z "$(ls -A /var/lib/oxpanel-apps/download)"'
  bash "$APPFIX/build.sh" "$APPSRC"
  # Removal: files as the account, the database into the trash.
  as_user wpa sh -c 'echo mine > /home/wpa/public_html/blog/mine.txt'
  check "removal" grep -q '^removed=true database_trash_id=' <(oxpanel-ctl apps remove --tenant wpa "$WPINST")
  check "the installation's files are gone, the account's own file stays" bash -c 'test ! -e /home/wpa/public_html/blog/wp-config.php && test ! -e /home/wpa/public_html/blog/wp-includes && test -f /home/wpa/public_html/blog/mine.txt'
  check "its database is in the trash, its user gone" bash -c 'oxpanel-ctl db trash-list wpa | grep -q " wpa_wp1 " && ! oxpanel-ctl db user-list --tenant wpa | grep -q wpa_wp1'
  check "removing again says so" grep -q '^removed=false' <(oxpanel-ctl apps remove --tenant wpa "$WPINST")
  check "no apps drift" bash -c '! oxpanel-ctl host reconcile | grep -q "APP_"'
  # Suspension: changes refused, listing still works.
  WPBINST="$(oxpanel-ctl apps list --tenant wpb | sed -n 's/^installation=\([^ ]*\) .*/\1/p')"
  oxpanel-ctl tenant suspend wpb >/dev/null
  check "a suspended account's installations cannot be changed (account_suspended)" grep -q 'account_suspended' <(oxpanel-ctl apps reset-password --tenant wpb "$WPBINST" 2>&1 || true)
  check "but are still listed" grep -q '^installations=1 ' <(oxpanel-ctl apps list --tenant wpb)
  oxpanel-ctl tenant resume wpb >/dev/null
  # Clean up: the accounts with everything they have.
  for t in wpa wpb; do oxpanel-ctl tenant delete "$t" --cascade --confirm "$t" --wait >/dev/null; done
  check "the accounts are gone with their app records" bash -c '! id wpa 2>/dev/null && ! id wpb 2>/dev/null && test -z "$(ls /var/lib/oxpanel/apps/installations)"'
  cp -p /root/apps-daemon.env.bak /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  rm -rf "$APPSRC"
else
  echo "skip - php-cli, php-fpm, php-mysqlnd, MariaDB or the fixture is missing"
fi

echo "== site fixes (engine 0.5.0): scripts in upload folders, blocked paths, application folders, /.well-known, tasks on the minute"
SF=sfx.oxtest
sf_code() { curl -s -o /dev/null -w '%{http_code}' -H "Host: $SF" --path-as-is "http://127.0.0.1$1"; }
sf_eventually() { local want="$1" path="$2" i; for i in $(seq 1 50); do [ "$(sf_code "$path")" = "$want" ] && return 0; sleep 0.1; done; sf_code "$path"; return 1; }
export -f sf_code; export SF
oxpanel-ctl tenant create sfx >/dev/null
sf_php=
if [ -x /usr/sbin/php-fpm ]; then sf_php=--php; fi
check "a site for the fixes" grep -q '^changed=true' <(oxpanel-ctl vhost set "$SF" --tenant sfx $sf_php)
check "a new site starts with scripts off in WordPress upload folders" grep -q '^wordpress_uploads=no-scripts$' <(oxpanel-ctl web no-scripts "$SF")
R=/home/sfx/public_html
as_user sfx sh -c "mkdir -p $R/wp-content/uploads/2026/12 $R/blog/wp-content/uploads $R/files.d $R/private/sub $R/blog/wp-admin $R/.well-known/.hidden $R/static
  echo '<?php echo \"ROOT \".\$_SERVER[\"REQUEST_URI\"];' > $R/index.php
  echo '<?php echo \"BLOG \".\$_SERVER[\"REQUEST_URI\"];' > $R/blog/index.php
  echo '<?php echo \"ADMIN\";' > $R/blog/wp-admin/a.php
  for f in $R/wp-content/uploads/2026/12/shell.php $R/blog/wp-content/uploads/shell.php $R/files.d/x.php $R/private/x.php $R/static/ok.php; do echo '<?php echo \"RAN\";' > \$f; done
  echo picture > $R/wp-content/uploads/2026/12/a.jpg
  echo secret > $R/private/sub/s.txt; echo dump > $R/dump.sql; echo keep > $R/dump.sql.txt
  echo 'Contact: mailto:security@sfx.oxtest' > $R/.well-known/security.txt
  echo '<?php echo \"WK\";' > $R/.well-known/x.php; echo hidden > $R/.well-known/.hidden/h.txt"
check "static files in an upload folder are served" sf_eventually 200 /wp-content/uploads/2026/12/a.jpg
if [ -n "$sf_php" ]; then
  check "a script in wp-content/uploads is refused (403), never run" bash -c '[ "$(sf_code /wp-content/uploads/2026/12/shell.php)" = 403 ] && ! curl -s -H "Host: $SF" http://127.0.0.1/wp-content/uploads/2026/12/shell.php | grep -q RAN'
  check "also in a WordPress in a folder" test "$(sf_code /blog/wp-content/uploads/shell.php)" = 403
  check "and through odd spellings" bash -c 'for p in /wp-content//uploads/2026/12/shell.php /wp-content/uploads/./2026/12/shell.php /wp-content/%75ploads/2026/12/shell.php /x/../wp-content/uploads/2026/12/shell.php; do [ "$(sf_code $p)" = 403 ] || { echo "$p: $(sf_code $p)"; exit 1; }; done'
  check "PHP elsewhere still runs" bash -c 'curl -s -H "Host: $SF" http://127.0.0.1/static/ok.php | grep -qx RAN'
fi
check "a script-free folder" grep -q '^no-scripts /files.d note=uploads$' <(oxpanel-ctl web no-scripts-set "$SF" --folder '/files.d/=uploads')
if [ -n "$sf_php" ]; then
  check "a script there is refused" sf_eventually 403 /files.d/x.php
fi
check "blocked paths are set" grep -q '^blocked=2 of 100 changed=true' <(oxpanel-ctl web blocked-set "$SF" --folder /private --file /dump.sql)
check "a blocked folder answers 403" sf_eventually 403 /private/sub/s.txt
check "and every way into it" bash -c 'for p in /private /private/ /private/x.php /%70rivate/sub/s.txt //private/sub/s.txt /static/../private/sub/s.txt; do [ "$(sf_code $p)" = 403 ] || { echo "$p: $(sf_code $p)"; exit 1; }; done'
check "a blocked file answers 403, a similar name does not" bash -c '[ "$(sf_code /dump.sql)" = 403 ] && [ "$(sf_code /dump.sql.txt)" = 200 ]'
check "a file path with a trailing slash is refused" grep -q 'invalid path' <(oxpanel-ctl web blocked-set "$SF" --file /dump.sql/ 2>&1 || true)
check "a protected folder inside a blocked folder is refused (path_conflict)" grep -q path_conflict <(oxpanel-ctl web folder-set "$SF" /private/sub 2>&1 || true)
check "a hostile path is refused" bash -c "! oxpanel-ctl web blocked-set $SF --folder '/x; return 200' >/dev/null 2>&1"
if [ -n "$sf_php" ]; then
  check "before: a pretty link in /blog falls back to the site's index.php" bash -c 'curl -s -H "Host: $SF" http://127.0.0.1/blog/hello-world/ | grep -qx "ROOT /blog/hello-world/"'
  check "an application folder" grep -q '^app-folder /blog$' <(oxpanel-ctl web app-folders-set "$SF" --folder /blog)
  check "now it goes to /blog/index.php" bash -c 'for i in $(seq 1 50); do curl -s -H "Host: $SF" "http://127.0.0.1/blog/hello-world/?a=1" | grep -qx "BLOG /blog/hello-world/?a=1" && exit 0; sleep 0.1; done; exit 1'
  check "the rest of the site keeps its own" bash -c 'curl -s -H "Host: $SF" http://127.0.0.1/elsewhere | grep -qx "ROOT /elsewhere"'
  check "the folder's upload rule still applies below it" test "$(sf_code /blog/wp-content/uploads/shell.php)" = 403
  oxpanel-ctl web folder-set "$SF" /blog/wp-admin >/dev/null
  echo 'Admin-Pass-2026' | oxpanel-ctl web folder-user-set "$SF" /blog/wp-admin ed >/dev/null
  check "a protected folder inside it asks for a password" sf_eventually 401 /blog/wp-admin/a.php
  check "and with one, runs PHP and falls back to the folder's front controller" bash -c 'curl -s -u ed:Admin-Pass-2026 -H "Host: $SF" http://127.0.0.1/blog/wp-admin/a.php | grep -qx ADMIN && curl -s -u ed:Admin-Pass-2026 -H "Host: $SF" http://127.0.0.1/blog/wp-admin/nope | grep -qx "BLOG /blog/wp-admin/nope"'
  check "an application folder inside a protected folder is refused (path_conflict)" grep -q path_conflict <(oxpanel-ctl web app-folders-set "$SF" --folder /blog --folder /blog/wp-admin/x 2>&1 || true)
fi
check "well-known files are served" bash -c 'for i in $(seq 1 50); do curl -s -H "Host: $SF" http://127.0.0.1/.well-known/security.txt | grep -qx "Contact: mailto:security@sfx.oxtest" && exit 0; sleep 0.1; done; exit 1'
check "but never a script or its source there" bash -c '[ "$(sf_code /.well-known/x.php)" = 404 ] && ! curl -s -H "Host: $SF" http://127.0.0.1/.well-known/x.php | grep -q "php"'
check "nor a dot-file below it" bash -c '[ "$(sf_code /.well-known/.hidden/h.txt)" = 404 ] && [ "$(sf_code /.well-known/../.well-known/.hidden/h.txt)" = 404 ]'
check "other dot-files stay hidden" test "$(sf_code /.git/config)" = 404
setpriv --reuid=oxpanel-acme --regid=oxpanel-acme --clear-groups -- sh -c 'echo sf-challenge > /var/lib/oxpanel-acme/challenges/sf-probe-token'
check "the ACME location still wins" bash -c 'curl -s -H "Host: $SF" http://127.0.0.1/.well-known/acme-challenge/sf-probe-token | grep -qx sf-challenge'
rm -f /var/lib/oxpanel-acme/challenges/sf-probe-token
check "nginx -t passes" nginx -t -q
echo "-- the host-wide check of the WordPress-uploads switch"
oxpanel-ctl web no-scripts-set "$SF" --folder /files.d --allow-wordpress-uploads >/dev/null
if [ -n "$sf_php" ]; then
  check "switched off: the script runs again (as before 0.5.0)" bash -c 'for i in $(seq 1 50); do curl -s -H "Host: $SF" http://127.0.0.1/wp-content/uploads/2026/12/shell.php | grep -qx RAN && exit 0; sleep 0.1; done; exit 1'
fi
out="$(oxpanel-ctl web no-scripts-all || true)"; echo "$out" | sed 's/^/    /'
check "the report names the site and its scripts" bash -c 'grep -q "^site=$SF tenant=sfx php=$([ -n "$1" ] && echo true || echo false) wordpress_uploads=scripts-allowed " <<<"$2" && { [ -z "$1" ] || grep -q "php_file public_html/wp-content/uploads/2026/12/shell.php" <<<"$2"; }' _ "$sf_php" "$out"
check "nothing is switched without --apply" grep -q '^wordpress_uploads=scripts-allowed$' <(oxpanel-ctl web no-scripts "$SF")
check "--apply switches it on and keeps the folders" bash -c 'oxpanel-ctl web no-scripts-all --apply | grep -q "switched_on=[1-9]" && oxpanel-ctl web no-scripts "$SF" | grep -q "^no-scripts /files.d$" && oxpanel-ctl web no-scripts "$SF" | grep -q "^wordpress_uploads=no-scripts$"'
if [ -n "$sf_php" ]; then
  check "and the script is refused again" sf_eventually 403 /wp-content/uploads/2026/12/shell.php
fi
echo "-- scheduled tasks on the minute"
check "refused without an allowance" grep -q 'tasks on the minute' <(oxpanel-ctl task set sfx sched --url "http://$SF/static/ok.php" --schedule "every 1m" --on-the-minute 2>&1 || true)
check "every minute without it is below the host's minimum" bash -c "! oxpanel-ctl task set sfx sched --url http://$SF/static/ok.php --schedule 'every 1m' >/dev/null 2>&1"
check "staff allow one" grep -q '^tenant=sfx minute_tasks=1 changed=true' <(oxpanel-ctl task minute-limit sfx 1)
check "the task on the minute is saved" grep -q 'on_the_minute=true calendar="\*-\*-\* \*:00/01:00"' <(oxpanel-ctl task set sfx sched --url "http://$SF/static/ok.php" --schedule "every 1m" --on-the-minute)
TU="/etc/systemd/system/$(oxpanel-ctl task list sfx | sed -n 's/.* unit=\([^ ]*\)\.service.*/\1/p' | head -1).timer"
check "its timer starts at second 0, without the random delay" bash -c 'grep -qx "RandomizedDelaySec=0s" "$1" && grep -qx "OnCalendar=\*-\*-\* \*:00/01:00" "$1"' _ "$TU"
check "the timer is active" systemctl -q is-active "$(basename "$TU")"
check "a second one is over the allowance" grep -q 'tasks on the minute' <(oxpanel-ctl task set sfx sched2 --url "http://$SF/static/ok.php" --schedule "every 1m" --on-the-minute 2>&1 || true)
check "the allowance cannot drop below what the account has" grep -q 'change or delete them first' <(oxpanel-ctl task minute-limit sfx 0 2>&1 || true)
check "the tenant shows its allowance" grep -q 'minute_tasks=1' <(oxpanel-ctl task minute-limit sfx 1)
oxpanel-ctl task delete sfx sched >/dev/null
echo "-- ACME client leftovers of a previous run"
setpriv --reuid=oxpanel-acme --regid=oxpanel-acme --clear-groups -- sh -c 'echo left > /var/lib/oxpanel-acme/issued/gone.oxtest.precheck'
setpriv --reuid=oxpanel-acme --regid=oxpanel-acme --clear-groups -- sh -c 'echo probe > /var/lib/oxpanel-acme/challenges/oxpanel-probe-leftoverOXTEST'
systemctl restart oxpanel-daemon
check "a pre-check report a previous run left behind is removed at start-up" test ! -e /var/lib/oxpanel-acme/issued/gone.oxtest.precheck
check "so is the probe a stopped pre-check left in challenges/" test ! -e /var/lib/oxpanel-acme/challenges/oxpanel-probe-leftoverOXTEST
check "no drift after the fixes" grep -q '^drifts=0$' <(oxpanel-ctl host reconcile)
check "the site is removed" grep -q '^removed=true' <(oxpanel-ctl vhost remove "$SF")
oxpanel-ctl tenant delete sfx --remove-home >/dev/null

echo "== teardown"
check "vhost removed" grep -q '^removed=true' <(oxpanel-ctl vhost remove example.test)
check "config gone" test ! -e /etc/nginx/oxpanel.d/example.test.conf
check "nginx -t still passes" nginx -t
check "second removal is a no-op" grep -q '^removed=false' <(oxpanel-ctl vhost remove example.test)
check "tenant deleted" grep -q '^deleted=true' <(oxpanel-ctl tenant delete alice --remove-home)
check_not "account gone" id alice
check "home gone" test ! -e /home/alice
check "slice unit gone" test ! -e /etc/systemd/system/oxpanel-tenant-alice.slice
check "bob deleted" grep -q '^deleted=true' <(oxpanel-ctl tenant delete bob --remove-home)
check "foo-bar deleted" grep -q '^deleted=true' <(oxpanel-ctl tenant delete foo-bar --remove-home)
check "escaped slice removed" test ! -e '/etc/systemd/system/oxpanel-tenant-foo\x2dbar.slice'
check "no tenants left" test -z "$(oxpanel-ctl tenant list)"
check "daemon healthy at end" systemctl -q is-active oxpanel-daemon
check "no daemon errors in journal" bash -c '! journalctl -u oxpanel-daemon --no-pager -p err | grep -q oxpanel-daemon'
echo "== all checks passed"
