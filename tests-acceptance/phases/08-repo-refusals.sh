#!/usr/bin/env bash
# Phase 08 — the signed repository refuses what it must (INSTALL=repo), on the
# fresh host before phase 10 installs anything. Each attempt is the one-line
# install against a repository state that a broken or hostile mirror could
# serve; each must stop before the first change, with a clear message, and
# leave packages, rpm keys, repository files, units and dnf's history exactly
# as they were. The careful install (download, verify the signature, run) is
# checked here too.
cd "$(dirname "$0")/.."; source phases/lib.sh; source phases/repo-lib.sh
echo "== phase 08: the repository's refusals"
[ -n "${OXPANEL_TEST_RELEASE_KEY_FPR:-}" ] || fail "OXPANEL_TEST_RELEASE_KEY_FPR is not set (the rig signs the repository with a test key)"
check "the test repository is served over HTTPS (a local authority this host trusts)" repo_up
repo_serve v2
check "it serves files only: install.sh, the signed metadata" bash -c "curl -fsS -o /dev/null $REPO_URL/install.sh && curl -fsS -o /dev/null $REPO_URL/stable/el9/x86_64/repodata/repomd.xml.asc"
check "and no directory listing (like GitHub Pages)" bash -c "test \"\$(curl -s -o /dev/null -w '%{http_code}' $REPO_URL/stable/el9/x86_64/)\" = 404"
check "nothing of OxPanel is installed yet" bash -c '! rpm -q oxpanel-daemon'

echo "-- the careful install: download, check the signature, then run"
rm -rf careful; mkdir careful
check "download install.sh, its signature and the key" bash -c "cd careful && curl -fsSLO $REPO_URL/install.sh && curl -fsSLO $REPO_URL/install.sh.asc && curl -fsSLO $REPO_URL/RPM-GPG-KEY-oxpanel"
check "the key's fingerprint is the one published (here: the test key's)" bash -c "gpg --show-keys --with-colons careful/RPM-GPG-KEY-oxpanel | awk -F: '\$1==\"fpr\"{print \$10; exit}' | grep -qx '$OXPANEL_TEST_RELEASE_KEY_FPR'"
check "gpgv: a good signature of install.sh" bash -c "cd careful && gpg --dearmor < RPM-GPG-KEY-oxpanel > oxpanel.gpg && gpgv --keyring ./oxpanel.gpg install.sh.asc install.sh 2>&1 | grep -q 'Good signature'"
printf '\n# changed\n' >> careful/install.sh
check_not "gpgv refuses a changed install.sh" bash -c "cd careful && gpgv --keyring ./oxpanel.gpg install.sh.asc install.sh"
check "the same signature is published for every channel's install.sh and latest.json" bash -c "for f in stable/install.sh stable/latest.json testing/install.sh testing/latest.json; do curl -fsS -o careful/x $REPO_URL/\$f && curl -fsS -o careful/x.asc $REPO_URL/\$f.asc && gpgv --keyring ./careful/oxpanel.gpg careful/x.asc careful/x 2>/dev/null || exit 1; done"

host_state > state.before; export -f host_state
# refused <label> <expected message> [install.sh options]: the one-liner against
# the state being served must stop, say why, and change nothing.
refused() {
  local label="$1" msg="$2" rc; shift 2
  one_liner --yes "$@" > "refuse-$label.log" 2>&1; rc=$?
  sed 's/^/    /' "refuse-$label.log" | grep -E 'ERROR|RESULT|signature|repository' | tail -4
  check "$label: refused (exit $rc)" test "$rc" != 0
  check "$label: it says why" grep -q -- "$msg" "refuse-$label.log"
  check "$label: it says nothing was installed or changed" grep -q 'Nothing was installed or changed' "refuse-$label.log"
  check "$label: nothing ran past the preflight" bash -c "! grep -q '^\[nodejs\]' refuse-$label.log"
  check "$label: packages, keys, repository files, units, firewall, dnf history unchanged" bash -c 'diff state.before <(host_state)'
}

echo "-- repomd.xml changed after it was signed"
rm -rf "$STATES/tampered"; cp -a "$STATES/v2" "$STATES/tampered"
printf '<!-- changed -->\n' >> "$STATES/tampered/stable/el9/x86_64/repodata/repomd.xml"
repo_serve tampered; refused tampered-metadata "not signed by the OxPanel release key"

echo "-- metadata signed by another key"
repo_serve bad-meta-otherkey; refused metadata-other-key "not signed by the OxPanel release key"

echo "-- a package changed after it was signed (the metadata left as it was)"
rm -rf "$STATES/changed-rpm"; cp -a "$STATES/v2" "$STATES/changed-rpm"
f="$(ls "$STATES"/changed-rpm/stable/el9/x86_64/oxpanel-daemon-0.5.3-1*.rpm)"; sz=$(stat -c %s "$f")
printf 'X' | dd of="$f" bs=1 seek=$((sz - 4096)) conv=notrunc 2>/dev/null
repo_serve changed-rpm; refused changed-package "FAILED the signature check"

echo "-- an unsigned package in the repository (metadata signed): refused, even with --allow-unsigned"
repo_serve bad-unsigned; refused unsigned-package "never installed unsigned" --allow-unsigned

echo "-- a package signed by another key (metadata signed)"
repo_serve bad-otherkey-rpm; refused other-key-package "FAILED the signature check"

echo "-- the repository cannot be reached"
repo_serve v2
curl -fsSL "$REPO_URL/install.sh" | OXPANEL_REPO_URL="https://$REPO_HOST:9444" bash -s -- --yes > refuse-unreachable.log 2>&1; rc=$?
check "unreachable: refused (exit $rc)" test "$rc" != 0
check "unreachable: it says it cannot be reached and that nothing changed" bash -c "grep -q 'cannot be reached' refuse-unreachable.log && grep -q 'Nothing was installed or changed' refuse-unreachable.log"
check "unreachable: nothing changed" bash -c 'diff state.before <(host_state)'

echo "-- --check against the good repository: it fetches and checks, and changes nothing"
one_liner --check > check.log 2>&1; rc=$?
tail -6 check.log | sed 's/^/    /'
check "--check passes (exit $rc)" bash -c "test $rc = 0 && grep -q '^RESULT: preflight ok' check.log"
check "it checked the newest stable package's signature" grep -q 'signature ok: oxpanel-daemon-0.5.3-1.* from the repository' check.log
check "the test key is announced" grep -q 'TEST MODE' check.log
check "--check changed nothing" bash -c 'diff state.before <(host_state)'
rm -rf "$STATES/tampered" "$STATES/changed-rpm"
phase_end
