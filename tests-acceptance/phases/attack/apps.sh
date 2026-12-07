# Phase 80, section 19 — tier 1, stream A: one-click apps (engine 0.4.0).
# A hostile customer attacks the installer: paths that leave the document
# root, symlinked folders (also swapped while the job runs), hostile
# "releases" (traversal, absolute names, symlinks and hard links out, a bomb,
# a wrong checksum), its quota, another account's wp-config.php; and the
# download account tries to reach the accounts or to trick root. Sourced by
# 80-attacks.sh (helpers from phases/lib.sh). Self-contained: its own
# accounts, its own file:// source, everything removed at the end.
# shellcheck shell=bash

APX=/root/acc/apps-attack
APSRC=/srv/oxpanel-apps-attack
APREL="$APSRC/wordpress.tar.gz"

apps_release() { # build a hostile variant of the fixture: $1 = kind
  python3 -I - "$1" "$APREL" /root/acc/fixtures/apps-wordpress <<'PY'
import hashlib, io, os, sys, tarfile
kind, out, fix = sys.argv[1], sys.argv[2], sys.argv[3]
def add_tree(t):
    for root, dirs, files in os.walk(os.path.join(fix, "wordpress")):
        for n in sorted(dirs + files):
            p = os.path.join(root, n)
            t.add(p, arcname=os.path.relpath(p, fix), recursive=False)
class Zeros:
    def __init__(self, n): self.left = n
    def read(self, n=-1):
        n = self.left if n < 0 else min(n, self.left); self.left -= n; return b"\0" * n
def raw(t, name, data=b"x", size=None, **kw):
    i = tarfile.TarInfo(name); i.size = len(data) if size is None else size
    for k, v in kw.items(): setattr(i, k, v)
    if not i.isreg(): i.size = 0
    t.addfile(i, (io.BytesIO(data) if size is None else Zeros(size)) if i.isreg() else None)
with tarfile.open(out, "w:gz") as t:
    add_tree(t)
    if kind == "traversal":
        raw(t, "wordpress/../../../../etc/oxpanel-apps-pwned.php", b"<?php // pwned")
    elif kind == "absolute":
        raw(t, "/etc/oxpanel-apps-pwned", b"pwned")
    elif kind == "symlink":
        raw(t, "wordpress/evil", type=tarfile.SYMTYPE, linkname="/etc")
        raw(t, "wordpress/evil/oxpanel-apps-pwned", b"pwned")
    elif kind == "hardlink":
        raw(t, "wordpress/shadow", type=tarfile.LNKTYPE, linkname="/etc/shadow")
    elif kind == "bomb":
        raw(t, "wordpress/bomb.bin", size=600 << 20)
    elif kind == "huge":
        raw(t, "wordpress/huge.bin", os.urandom(30 << 20))
sha = hashlib.sha1(open(out, "rb").read()).hexdigest()
open(out + ".sha1", "w").write("0" * 40 if kind == "badsum" else sha)
PY
  rm -f /var/lib/oxpanel-apps/verified/*.tar.gz
}

apps_install() { # tenant domain path → ctl output
  oxpanel-ctl apps install --tenant "$1" --domain "$2" --path "$3" --title t --admin-user a --admin-email "a@$2" 2>&1 || true
}

apps_nothing_left() { # tenant folder → no folder, no database, no record
  test ! -e "/home/$1/public_html/$2" && ! oxpanel-ctl db list --tenant "$1" | grep -q "^database=${1}_wp" \
    && ! oxpanel-ctl db user-list --tenant "$1" | grep -q "^user=${1}_wp" \
    && [ "$(oxpanel-ctl apps list --tenant "$1" | head -1 | cut -d' ' -f1)" = "installations=0" ] \
    && [ -z "$(ls -A /var/lib/oxpanel-apps/download)" ] \
    && [ -z "$(ls -A /var/lib/oxpanel/apps/jobs | grep -v '\.json$' || true)" ]
}

features_apps() {
  echo "-- 16. tier 1, stream A: one-click apps"
  if ! systemctl -q is-active mariadb || ! [ -x /usr/bin/php ] || ! [ -d /root/acc/fixtures/apps-wordpress ]; then
    info "SKIP apps attacks: MariaDB, php-cli or the fixture is missing"; return
  fi
  rm -rf "$APX" "$APSRC"; mkdir -p "$APX" "$APSRC"; chmod 755 "$APSRC"
  cp -p /etc/oxpanel/daemon.env "$APX/daemon.env.bak"
  sed -i '/^OXPANEL_APPS_WORDPRESS_SOURCE=/d' /etc/oxpanel/daemon.env
  echo "OXPANEL_APPS_WORDPRESS_SOURCE=file://$APREL" >> /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  for t in apvic apatk; do ctl tenant create "$t" >/dev/null; ctl vhost set "$t.test" --tenant "$t" --php >/dev/null; done
  apps_release clean
  local out vinst
  out="$(apps_install apvic apvic.test site)"
  check "the victim has an installation" grep -q ' state=succeeded ' <<<"$out"
  vinst="$(sed -n 's/^installation=\([^ ]*\) .*/\1/p' <<<"$out")"
  local VC=/home/apvic/public_html/site/wp-config.php
  local VSUM; VSUM="$(sha256sum "$VC" | cut -d' ' -f1)"
  local SNAPA; SNAPA="$(snap)"

  # Paths that leave the document root, through the real RPC.
  for p in ../../apvic/public_html "/home/apvic" "x/../../.." ".oxpanel-app-x" "a//b" "a/" ' x' 'x;y' $'x\ny'; do
    check "path '${p//$'\n'/\\n}' is refused (InvalidArgument)" grep -q InvalidArgument <<<"$(apps_install apatk apatk.test "$p")"
  done
  check "another account's site is refused (NotFound)" grep -q NotFound <<<"$(apps_install apatk apvic.test x)"
  check "another account's installation cannot be reset" grep -q installation_not_found <<<"$(ctl apps reset-password --tenant apatk "$vinst" 2>&1 || true)"
  check "nor removed" grep -q '^removed=false' <(ctl apps remove --tenant apatk "$vinst")
  check "nor its job read" grep -q app_job_not_found <<<"$(ctl apps job --tenant apatk "$(ctl apps jobs --tenant apvic | sed -n 's/^job=\([^ ]*\) .*/\1/p' | head -1)" 2>&1 || true)"

  # Symlinked folders: refused up front; nothing is written through them.
  as_user apatk sh -c 'cd /home/apatk/public_html && ln -s /etc etc && ln -s /tmp tmp && mkdir -p real && ln -s real alias'
  check "a folder that is a symlink to /etc is refused" grep -q target_symlink <<<"$(apps_install apatk apatk.test etc)"
  check "a folder below a symlink to /tmp is refused" grep -q target_symlink <<<"$(apps_install apatk apatk.test tmp/x)"
  check "a symlink to its own folder is refused too" grep -q target_symlink <<<"$(apps_install apatk apatk.test alias)"
  check "nothing was written to /etc or /tmp" bash -c '! ls /etc/wp-config.php /tmp/x /etc/.oxpanel-app-* >/dev/null 2>&1'

  # The folder swapped for a symlink while the job runs (race the unpack).
  as_user apatk sh -c 'cd /home/apatk/public_html; end=$(( $(date +%s) + 12 )); while [ $(date +%s) -lt $end ]; do if [ -d race ] && [ ! -L race ]; then mv race "race.$$.$RANDOM" 2>/dev/null; ln -sfn /etc race 2>/dev/null; fi; done' &
  local racer=$!
  sleep 0.2
  for _ in 1 2 3; do apps_install apatk apatk.test race >> "$APX/race.log"; done
  wait "$racer" 2>/dev/null
  check "racing the folder never wrote outside the account" bash -c '! ls /etc/wp-config.php /etc/wp-load.php /etc/.oxpanel-app-* >/dev/null 2>&1 && test "$(sha256sum /home/apvic/public_html/site/wp-config.php | cut -d" " -f1)" = "$1"' _ "$VSUM"
  info "race outcomes: $(grep -o 'state=[a-z]* .*code=[a-z_-]*' "$APX/race.log" | sed 's/step=[a-z]* percent=[0-9]* //' | sort | uniq -c | tr '\n' ';')"
  check "every raced job ended (succeeded into the account's own folder, or failed cleanly)" bash -c '! grep -q "state=running" "$1"' _ "$APX/race.log"
  as_user apatk sh -c 'cd /home/apatk/public_html && rm -rf race race.* etc tmp alias real'
  for i in $(ctl apps list --tenant apatk | sed -n 's/^installation=\([^ ]*\) .*/\1/p'); do ctl apps remove --tenant apatk "$i" >/dev/null; done

  # Hostile releases: each fails, nothing is left, nothing escapes.
  local kind code
  for kind in traversal:release_invalid absolute:release_invalid symlink:release_invalid hardlink:release_invalid bomb:release_invalid badsum:checksum_mismatch; do
    code="${kind#*:}"; kind="${kind%%:*}"
    apps_release "$kind"
    out="$(apps_install apatk apatk.test "h-$kind")"
    check "a $kind release fails ($code)" grep -q "state=failed .*code=$code" <<<"$out"
    check "and leaves nothing behind ($kind)" apps_nothing_left apatk "h-$kind"
  done
  check "no hostile entry reached /etc" bash -c '! ls /etc/oxpanel-apps-pwned /etc/oxpanel-apps-pwned.php >/dev/null 2>&1'
  check "no verified release was kept from a failed check" test -z "$(ls -A /var/lib/oxpanel-apps/verified)"

  # Quota exhaustion: a release larger than the account's space.
  if grep -q ' disk_quota=true ' <(oxpanel-ctl host info); then
    ctl tenant create apq --disk 20M >/dev/null; ctl vhost set apq.test --tenant apq --php >/dev/null
    apps_release huge
    out="$(apps_install apq apq.test big)"
    check "a release larger than the account's quota fails (quota_insufficient)" grep -q 'state=failed .*code=quota_insufficient' <<<"$out"
    check "and leaves nothing" apps_nothing_left apq big
    ctl tenant delete apq --cascade --confirm apq --wait >/dev/null 2>&1
  else
    info "SKIP quota attack: no user quotas on /home here"
  fi
  apps_release clean

  # Another account's wp-config.php: from a shell and from PHP.
  check_not "the attacker's shell cannot read the victim's wp-config.php" as_user apatk cat "$VC"
  as_user apatk sh -c "echo '<?php echo @file_get_contents(\"$VC\") === false ? \"blocked\" : \"READ\";' > /home/apatk/public_html/steal.php"
  eventually "the attacker's PHP cannot read it either" 30 0.3 http_body_is apatk.test /steal.php blocked
  check_not "the web server cannot read it" setpriv --reuid=nginx --regid=nginx --clear-groups -- cat "$VC"
  check_not "the attacker cannot read the installer's inputs" as_user apatk ls /var/lib/oxpanel/apps/jobs
  check_not "nor the download directory" as_user apatk ls /var/lib/oxpanel-apps/download
  check_not "nor write the verified cache" as_user apatk touch /var/lib/oxpanel-apps/verified/x.tar.gz

  # The download account: no account's files, no way to make root copy a secret.
  check_not "oxpanel-apps cannot list an account's home" setpriv --reuid=oxpanel-apps --regid=oxpanel-apps --clear-groups -- ls /home/apvic
  check_not "oxpanel-apps cannot read a wp-config.php" setpriv --reuid=oxpanel-apps --regid=oxpanel-apps --clear-groups -- cat "$VC"
  check_not "its unit sees no home at all (ProtectHome)" systemd-run --quiet --wait --collect -p User=oxpanel-apps -p ProtectHome=yes /usr/bin/ls /home/apvic/public_html
  local shadow_sum; shadow_sum="$(sha1sum /etc/shadow | cut -d' ' -f1)"
  # While a download runs, oxpanel-apps (as a subverted curl would) plants a
  # symlink to /etc/shadow and the shadow file's SHA-1 as "the checksum".
  setpriv --reuid=oxpanel-apps --regid=oxpanel-apps --clear-groups -- sh -c 'end=$(( $(date +%s) + 10 )); cd /var/lib/oxpanel-apps/download || exit 0; while [ $(date +%s) -lt $end ]; do for f in ajob*.tar.gz; do [ -e "$f" ] && [ ! -L "$f" ] && rm -f "$f" && ln -s /etc/shadow "$f"; done; for f in ajob*.sha1; do [ -e "$f" ] && echo "$1" > "$f"; done; done' _ "$shadow_sum" &
  racer=$!
  sleep 0.2
  for _ in 1 2 3; do apps_install apatk apatk.test dl >> "$APX/dl.log"; ctl apps list --tenant apatk | sed -n 's/^installation=\([^ ]*\) .*/\1/p' | while read -r i; do ctl apps remove --tenant apatk "$i" >/dev/null; done; done
  wait "$racer" 2>/dev/null
  # The racer may plant its last link just after a job ended and the engine removed that job's files: the
  # engine then (rightly) reports "a download left behind". That link is the attacker's litter, not the
  # engine's: say so and take it away, so the phase's final drift check judges the engine alone.
  local litter; litter="$(find /var/lib/oxpanel-apps/download -mindepth 1 -name 'ajob*' 2>/dev/null | wc -l)"
  if [ "$litter" != 0 ]; then
    info "the racer left $litter file(s) behind after the jobs ended; Reconcile reports $(oxpanel-ctl host reconcile 2>&1 | grep -c 'a download left behind') of them"
    find /var/lib/oxpanel-apps/download -mindepth 1 -name 'ajob*' -delete
  fi
  info "download race outcomes: $(grep -o 'code=[a-z_-]*' "$APX/dl.log" | sort | uniq -c | tr '\n' ';')"
  check "root never copied /etc/shadow into the cache" bash -c '! ls /var/lib/oxpanel-apps/verified/"$1".tar.gz >/dev/null 2>&1 && ! grep -rqs "^root:" /var/lib/oxpanel-apps/verified' _ "$shadow_sum"

  check "the victim's installation is untouched" bash -c 'test "$(sha256sum "$1" | cut -d" " -f1)" = "$2" && oxpanel-ctl apps list --tenant apvic | grep -q "state=ready"' _ "$VC" "$VSUM"
  check "the apps attacks changed nothing outside the accounts" test "$(snap)" = "$SNAPA"

  # Teardown.
  for t in apvic apatk; do ctl tenant delete "$t" --cascade --confirm "$t" --wait >/dev/null 2>&1; done
  cp -p "$APX/daemon.env.bak" /etc/oxpanel/daemon.env
  systemctl restart oxpanel-daemon
  rm -rf "${APX:?}" "${APSRC:?}"
  rm -f /var/lib/oxpanel-apps/verified/*.tar.gz
}
