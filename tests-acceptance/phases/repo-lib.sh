# Helpers of the repository phases (08, 10 and 13 with INSTALL=repo or
# repo-upgrade). Sourced after phases/lib.sh, on the VM, as root.
#
# The rig copied dist/acceptance-repo/ to /root/acc/repo/ (scripts/test-sign-repo.sh):
# states/<name>/ are whole repository trees signed with a throwaway test key;
# /root/acc/repo/served points at the one being served. They are served from
# this VM over HTTPS by phases/repo-serve.py (static files, no directory
# listings, like GitHub Pages) as https://repo.oxacc.test:9443, with a
# certificate from a local authority this host trusts. Nothing leaves the VM.
REPO_HOST=repo.oxacc.test
REPO_URL="https://$REPO_HOST:9443"
REPO_DIR=/root/acc/repo
STATES=$REPO_DIR/states
# The installer trusts the test key only with these (and says so on every run).
export OXPANEL_TEST_RELEASE_KEY_FILE=$REPO_DIR/test-key.asc
TEST_KEYID="$(printf '%s' "${OXPANEL_TEST_RELEASE_KEY_FPR:-}" | tail -c 16 | tr '[:upper:]' '[:lower:]')"
# The previous release in the test repository (OLD_REF, default v0.5.0):
# OLD_VR its version-release (0.5.0-1.el9), OLD_V its version (0.5.0).
OLD_VR="$(f=$(ls $REPO_DIR/old-release/oxpanel-daemon-[0-9]*.rpm 2>/dev/null | head -1); [ -n "$f" ] && rpm -qp --qf '%{VERSION}-%{RELEASE}' "$f" 2>/dev/null)"
OLD_V="${OLD_VR%%-*}"

repo_up() {
  local d=$REPO_DIR/tls
  if [ ! -s "$d/ca.crt" ]; then
    mkdir -p "$d"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 -subj "/CN=OxPanel acceptance repository CA" \
      -keyout "$d/ca.key" -out "$d/ca.crt" 2>/dev/null || return 1
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$REPO_HOST" -keyout "$d/srv.key" -out "$d/srv.csr" 2>/dev/null || return 1
    printf 'subjectAltName=DNS:%s\n' "$REPO_HOST" >"$d/san.ext"
    openssl x509 -req -in "$d/srv.csr" -CA "$d/ca.crt" -CAkey "$d/ca.key" -CAcreateserial -days 30 -extfile "$d/san.ext" -out "$d/srv.crt" 2>/dev/null || return 1
    cp "$d/ca.crt" /etc/pki/ca-trust/source/anchors/oxpanel-acceptance-repo-ca.crt && update-ca-trust || return 1
  fi
  grep -q " $REPO_HOST\$" /etc/hosts || echo "127.0.0.1 $REPO_HOST" >>/etc/hosts
  [ -e $REPO_DIR/served ] || ln -sfn "$STATES/v2" $REPO_DIR/served
  if ! systemctl -q is-active oxacc-repo; then
    systemd-run --unit=oxacc-repo --collect python3 /root/acc/phases/repo-serve.py --dir $REPO_DIR/served --port 9443 \
      --cert "$d/srv.crt" --key "$d/srv.key" >/dev/null || return 1
  fi
  local i; for i in $(seq 1 50); do curl -fsS -o /dev/null "$REPO_URL/RPM-GPG-KEY-oxpanel" 2>/dev/null && return 0; sleep 0.2; done
  return 1
}
# repo_serve <state>: serve that repository state from now on.
repo_serve() { [ -d "$STATES/$1" ] || { echo "no state $1"; return 1; }; ln -sfn "$STATES/$1" $REPO_DIR/served; }

# What the refusals must leave as it was: packages, rpm keys, repository
# files and keys, OxPanel's configuration, units, firewall, dnf's history.
host_state() {
  rpm -qa | sort; echo "-- keys"; rpm -q gpg-pubkey 2>/dev/null | sort
  echo "-- repos"; ls -la /etc/yum.repos.d /etc/pki/rpm-gpg | awk '{print $1, $5, $NF}'
  find /etc/yum.repos.d /etc/pki/rpm-gpg -type f -exec sha256sum {} + | sort -k2
  echo "-- oxpanel"; ls -la /etc/oxpanel /var/lib/oxpanel 2>&1 | awk '{print $1, $NF}'
  echo "-- units"; systemctl list-unit-files --no-legend 'oxpanel*' 'nginx*' 'mariadb*' 'php-fpm*' 2>&1
  echo "-- active"; systemctl is-active oxpanel-daemon nginx 2>&1
  echo "-- firewall"; firewall-cmd --list-all 2>/dev/null || true
  echo "-- dnf history"; dnf history list 2>/dev/null | sed -n '3p'
}
# The one-line install as an administrator types it, with the test
# repository's address (OXPANEL_REPO_URL) instead of https://repo.oxpanel.io.
one_liner() { curl -fsSL "$REPO_URL/install.sh" | OXPANEL_REPO_URL="$REPO_URL" bash -s -- "$@"; }

# Sites on the server before an update (as phase 12 makes them).
make_sites() { # <tenant>
  local t="$1"
  check "an account" oxpanel-ctl tenant create "$t" --memory 512M --tasks-max 200
  check "a static site" oxpanel-ctl vhost set "static.$t.test" --tenant "$t"
  check "its page" as_user "$t" sh -c "echo static-$t > /home/$t/public_html/index.html"
  check "a PHP site" oxpanel-ctl vhost set "php.$t.test" --tenant "$t" --root phpsite --php
  check "its page (PHP)" as_user "$t" sh -c "mkdir -p /home/$t/phpsite && echo '<?php echo \"php-$t\";' > /home/$t/phpsite/index.php"
  check "a Node.js site" oxpanel-ctl vhost set "app.$t.test" --tenant "$t" --app node
  check "its application" as_user "$t" sh -c "mkdir -p /home/$t/apps/app.$t.test && echo 'require(\"http\").createServer((q,r)=>r.end(\"node-$t\")).listen(process.env.PORT)' > /home/$t/apps/app.$t.test/app.js"
  check "start the application" oxpanel-ctl vhost restart-app "app.$t.test"
  sites_answer "$t"
}
sites_answer() { # <tenant>
  local t="$1"
  eventually "the static site answers" 30 1 http_body_is "static.$t.test" / "static-$t"
  eventually "the PHP site answers" 30 1 http_body_is "php.$t.test" / "php-$t"
  eventually "the Node.js site answers" 30 1 http_body_is "app.$t.test" / "node-$t"
}
reconcile_clean() { local out; out="$(oxpanel-ctl host reconcile 2>&1)" || { echo "$out" | head -20; return 1; }; }
engine_v() { rpm -q --qf '%{VERSION}-%{RELEASE}' oxpanel-daemon; }
