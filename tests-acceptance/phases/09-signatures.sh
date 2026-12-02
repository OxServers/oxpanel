#!/usr/bin/env bash
# Phase 09 — package signatures (installer mode), on the fresh host before
# phase 10 installs anything. The release in release/ was signed by the rig
# with a throwaway test key (scripts/test-sign-dist.sh), which install.sh trusts
# only because OXPANEL_TEST_RELEASE_KEY_FPR is set; signing-cases/ holds the
# unsigned engine RPM, a copy signed by another key, and that key.
# Every refusal must happen before anything is installed: after each one the
# host has no oxpanel-daemon, and its rpm database has no new key.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 09: package signatures"
[ -n "${OXPANEL_TEST_RELEASE_KEY_FPR:-}" ] || fail "OXPANEL_TEST_RELEASE_KEY_FPR is not set (the rig signs the release with a test key)"
[ -d signing-cases ] || fail "no signing-cases/ (scripts/test-sign-dist.sh)"
ENG="$(cd release && ls oxpanel-daemon-[0-9]*.rpm | head -1)"
[ -n "$ENG" ] || fail "no engine RPM in release/"
KEYS_BEFORE="$(rpm -q gpg-pubkey 2>/dev/null | sort)"
nothing_installed() { ! rpm -q oxpanel-daemon >/dev/null 2>&1 && [ "$(rpm -q gpg-pubkey 2>/dev/null | sort)" = "$KEYS_BEFORE" ]; }
# A copy of the release with a change made to it, as someone with write access
# to a download location (or a mirror) could make: b/<name>/.
bundle() { rm -rf "b/$1"; mkdir -p b; cp -a release "b/$1"; }
resum() { (cd "b/$1" && rm -f SHA256SUMS.asc SHA256SUMS && sha256sum -- * > ../sums.tmp && mv ../sums.tmp SHA256SUMS); }
run() { # <bundle> <args...>: install.sh --yes from that copy; output in b/<bundle>.log
  local b="$1"; shift
  bash "b/$b/install.sh" --yes "$@" > "b/$b.log" 2>&1
}
said() { grep -qF -- "$2" "b/$1.log" || { echo "--- b/$1.log"; tail -15 "b/$1.log"; return 1; }; }

check "the release carries SHA256SUMS.asc and the key file" test -s release/SHA256SUMS.asc -a -s release/RPM-GPG-KEY-oxpanel
check "the engine RPM is signed (rpm sees a header signature)" bash -c "rpm -qp --nosignature --qf '%{RSAHEADER:pgpsig}' release/$ENG | grep -q 'Key ID'"
check "nothing is installed yet" nothing_installed

echo "-- signed by the trusted (test) key: accepted, no warning"
bundle good
run good --check; rc=$?
check "install.sh --check accepts the signed release" bash -c "test $rc = 0 && grep -q '^RESULT: preflight ok' b/good.log"
check "it says the package's signature is good" said good "signature ok: $ENG"
check "and that SHA256SUMS.asc is a good signature" said good "SHA256SUMS.asc: good signature by"
check "it warns about nothing" bash -c '! grep -q "^WARNING" b/good.log'
check "the test key is announced loudly" grep -q 'TEST MODE: OXPANEL_TEST_RELEASE_KEY_FPR is set' b/good.log
check "--check changed nothing" nothing_installed

echo "-- the release key is pinned: without the test override the same bundle is refused"
bundle pinned
env -u OXPANEL_TEST_RELEASE_KEY_FPR bash b/pinned/install.sh --yes > b/pinned.log 2>&1; rc=$?
check "refused (exit $rc)" test "$rc" != 0
check "because the key file beside it is not the release key" said pinned "is not the OxPanel release key"
check "nothing was installed" nothing_installed
rm b/pinned/RPM-GPG-KEY-oxpanel
env -u OXPANEL_TEST_RELEASE_KEY_FPR bash b/pinned/install.sh --yes > b/pinned.log 2>&1; rc=$?
check "without the key file, refused too (the built-in key did not sign SHA256SUMS.asc)" bash -c "test $rc != 0 && grep -q 'SHA256SUMS.asc in .* is not a good signature' b/pinned.log"
rm b/pinned/SHA256SUMS.asc
env -u OXPANEL_TEST_RELEASE_KEY_FPR bash b/pinned/install.sh --yes --allow-unsigned > b/pinned.log 2>&1; rc=$?
check "without SHA256SUMS.asc either, the package itself is refused, even with --allow-unsigned" bash -c "test $rc != 0 && grep -q 'FAILED the signature check' b/pinned.log"
check "nothing was installed" nothing_installed

echo "-- unsigned engine package"
bundle unsigned; rm -f "b/unsigned/$ENG"; cp signing-cases/unsigned/*.rpm b/unsigned/; resum unsigned
run unsigned; rc=$?
check "refused without --allow-unsigned (exit $rc)" test "$rc" != 0
check "it says the package is not signed and names --allow-unsigned" bash -c "grep -q 'is not signed' b/unsigned.log && grep -q 'run again with --allow-unsigned' b/unsigned.log"
check "nothing was installed" nothing_installed
run unsigned --check; rc=$?
check "--check refuses it too" test "$rc" != 0
run unsigned --check --allow-unsigned; rc=$?
check "--check --allow-unsigned accepts it with a warning" bash -c "test $rc = 0 && grep -q '^RESULT: preflight ok' b/unsigned.log && grep -q '^WARNING: .* is NOT signed; it is installed anyway because of --allow-unsigned' b/unsigned.log"
printf 'allow_unsigned=yes\n' > b/allow.answers
run unsigned --check --answers "$PWD/b/allow.answers"; rc=$?
check "the answers file key allow_unsigned=yes does the same" bash -c "test $rc = 0 && grep -q 'is NOT signed' b/unsigned.log"
check "nothing was installed" nothing_installed

echo "-- signed by another key: always refused"
bundle other; rm -f "b/other/$ENG"; cp signing-cases/other/*.rpm b/other/; resum other
run other --allow-unsigned; rc=$?
check "refused even with --allow-unsigned (exit $rc)" test "$rc" != 0
check "it says the signature check failed" said other "FAILED the signature check"
rpm --import signing-cases/other-key.asc
run other --allow-unsigned; rc=$?
check "refused even when the host's own rpm database trusts that key (the check uses its own)" bash -c "test $rc != 0 && rpm -K b/other/oxpanel-daemon-*.rpm | grep -q 'digests signatures OK'"
for k in $(rpm -q gpg-pubkey 2>/dev/null); do grep -qx "$k" <<<"$KEYS_BEFORE" || rpm -e "$k"; done
check "nothing was installed" nothing_installed

echo "-- a signed package changed afterwards"
bundle tampered; f="b/tampered/$ENG"; sz=$(stat -c %s "$f")
printf 'X' | dd of="$f" bs=1 seek=$((sz - 4096)) conv=notrunc 2>/dev/null; resum tampered
run tampered --allow-unsigned; rc=$?
check "refused even with --allow-unsigned (exit $rc)" test "$rc" != 0
check "it says the signature check failed" said tampered "FAILED the signature check"
check "nothing was installed" nothing_installed

echo "-- the key file beside install.sh replaced"
bundle swapped; cp signing-cases/other-key.asc b/swapped/RPM-GPG-KEY-oxpanel
run swapped; rc=$?
check "refused (exit $rc)" test "$rc" != 0
check "it names the key file as not the release key" said swapped "RPM-GPG-KEY-oxpanel is not the OxPanel release key"
bundle swapped2; cp signing-cases/other-key.asc b/swapped2/RPM-GPG-KEY-oxpanel; rm -f "b/swapped2/$ENG"; cp signing-cases/other/*.rpm b/swapped2/; resum swapped2
run swapped2 --allow-unsigned; rc=$?
check "the key file and the package both replaced (by another key's): refused" bash -c "test $rc != 0 && grep -q 'is not the OxPanel release key' b/swapped2.log"
check "nothing was installed" nothing_installed

echo "-- SHA256SUMS changed, SHA256SUMS.asc left as it was"
bundle sums; echo "changed" >> b/sums/README.txt
(cd b/sums && { grep -v ' README.txt$' SHA256SUMS; sha256sum README.txt; } | sort -k2 > SHA256SUMS.new && mv SHA256SUMS.new SHA256SUMS)
check "the changed list itself is consistent" bash -c 'cd b/sums && sha256sum -c --quiet SHA256SUMS'
run sums; rc=$?
check "refused (exit $rc)" test "$rc" != 0
check "it says SHA256SUMS.asc does not match" said sums "is not a good signature of SHA256SUMS"
check "nothing was installed" nothing_installed

echo "-- the panel package is checked too, before the engine is installed"
bundle panel
run panel --panel-rpm "$PWD/signing-cases/unsigned/$(ls signing-cases/unsigned | head -1)"; rc=$?
check "an unsigned --panel-rpm is refused (exit $rc)" bash -c "test $rc != 0 && grep -q 'is not signed' b/panel.log"
check "and the (signed) engine was not installed first" nothing_installed
run panel --check --allow-unsigned --panel-rpm "$PWD/signing-cases/unsigned/$(ls signing-cases/unsigned | head -1)"; rc=$?
check "with --allow-unsigned the decision is per package: the engine's signature is still checked, only the unsigned one is let through with a warning" \
  bash -c "test $rc = 0 && grep -q 'signature ok: $ENG' b/panel.log && grep -q '^WARNING: .* is NOT signed; it is installed anyway because of --allow-unsigned' b/panel.log && test \$(grep -c 'is NOT signed' b/panel.log) -ge 1"
check "nothing was installed" nothing_installed

rm -rf b
phase_end
