#!/usr/bin/env bash
# TEST ONLY (make test-repo-tools). Exercises the release and repository tools
# with throwaway keys and tiny test packages: make sign (sign-dist.sh), make repo
# (make-repo.sh, in podman), make sign-repo (sign-repo.sh) and dnf reading the
# result, including every refusal. Runs on the host (gnupg2, rpm-sign, podman);
# the user's keyring and ~/.rpmmacros are never read (temporary HOME and
# GNUPGHOME). Works in dist/test-repo-tools/ and deletes it at the end.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
W=dist/test-repo-tools
# podman keeps the real HOME (its image store lives there); only gpg and
# rpmsign get the temporary one below.
REAL_HOME="$HOME"
DEV() { env -u GNUPGHOME HOME="$REAL_HOME" ./scripts/dev.sh "$@"; }
unshare_rm() { env -u GNUPGHOME HOME="$REAL_HOME" podman unshare rm -rf "$ROOT/$W" 2>/dev/null || true; }
PASS=0
ok() { PASS=$((PASS + 1)); printf 'ok   - %s\n' "$*"; }
bad() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
expect_fail() { # <what> <pattern> <command...>
  local what="$1" pat="$2" out; shift 2
  if out="$("$@" 2>&1)"; then printf '%s\n' "$out" | tail -5 >&2; bad "$what (unexpectedly succeeded)"; fi
  grep -q -- "$pat" <<<"$out" || { printf '%s\n' "$out" | tail -5 >&2; bad "$what (refused, but not with: $pat)"; }
  ok "$what"
}
for c in gpg rpmsign podman; do command -v "$c" >/dev/null || bad "$c is missing on this machine"; done

T="$(mktemp -d)"
export HOME="$T/home" GNUPGHOME="$T/home/gnupg"
mkdir -m 0700 "$HOME" "$GNUPGHOME"
cleanup() { gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$T"; unshare_rm; }
trap cleanup EXIT
newkey() {
  printf '%%no-protection\nKey-Type: RSA\nKey-Length: 3072\nKey-Usage: sign\nName-Real: %s\nName-Email: tools-test@invalid.example\nExpire-Date: 1d\n%%commit\n' "$1" >"$T/params"
  gpg --batch --quiet --gen-key "$T/params" 2>/dev/null
  gpg --batch --with-colons --list-secret-keys -- "$1" | awk -F: '$1=="fpr"{print $10; exit}'
}
A="$(newkey 'OxPanel tools test key A (throwaway)')"; gpg --batch --armor --export "$A" >"$T/A.asc"
B="$(newkey 'OxPanel tools test key B (throwaway)')"; gpg --batch --armor --export "$B" >"$T/B.asc"
asA() { OXPANEL_SIGN_KEY="$A" OXPANEL_TEST_RELEASE_KEY_FPR="$A" OXPANEL_TEST_RELEASE_KEY="$T/A.asc" "$@"; }
asB() { OXPANEL_SIGN_KEY="$B" OXPANEL_TEST_RELEASE_KEY_FPR="$B" OXPANEL_TEST_RELEASE_KEY="$T/B.asc" "$@"; }
repo() { # <release dir> [VAR=value...]: make repo in podman, key A accepted
  local rel="$1"; shift
  DEV env OXPANEL_RELEASE_DIR="$rel" OXPANEL_REPO_DIR="${TREE:-$W/tree}" OXPANEL_TEST_RELEASE_KEY_FPR="$A" "$@" ./scripts/make-repo.sh
}

unshare_rm
mkdir -p "$W/rpms"
for v in 0.0.1 0.0.2 0.0.3 0.0.4; do DEV ./scripts/build-fake-rpm.sh oxpanel-daemon "$v" 1 "$W/rpms" >/dev/null; done
DEV ./scripts/build-fake-rpm.sh oxpanel-panel 0.0.1 1 "$W/rpms" "oxpanel-daemon >= 0.0.1" >/dev/null
ok "test packages built"
release() { # <dir> <rpm...>: an unsigned release folder, as make dist leaves it
  local d="$W/$1"; shift; rm -rf "$d"; mkdir -p "$d"
  cp "$@" "$d/"; install -m 0755 install.sh "$d/install.sh"; cp packaging/RPM-GPG-KEY-oxpanel "$d/"
  (cd "$d" && sha256sum -- * | sort -k2 >SHA256SUMS)
}

echo "-- make sign"
release r1 "$W"/rpms/oxpanel-daemon-0.0.1-*.rpm
asA env OXPANEL_RELEASE_DIR="$W/r1" ./scripts/sign-dist.sh >/dev/null
ok "a release is signed with key A"
expect_fail "signing it again with another key is refused (no mixing)" "already signed by another key" asB env OXPANEL_RELEASE_DIR="$W/r1" ./scripts/sign-dist.sh
asA env OXPANEL_RELEASE_DIR="$W/r1" ./scripts/sign-dist.sh >/dev/null
ok "signing it again with the same key is harmless"
release r1b "$W"/rpms/oxpanel-daemon-0.0.1-*.rpm
cp "$W/r1/SHA256SUMS.asc" "$W/r1b/"
expect_fail "a folder with a SHA256SUMS.asc by another key is refused too" "is a signature by another key" asB env OXPANEL_RELEASE_DIR="$W/r1b" ./scripts/sign-dist.sh

echo "-- make repo"
release unsigned "$W"/rpms/oxpanel-daemon-0.0.1-*.rpm
expect_fail "an unsigned release is refused" "is not signed (no SHA256SUMS.asc)" repo "$W/unsigned"
release withpanel "$W"/rpms/oxpanel-daemon-0.0.1-*.rpm "$W"/rpms/oxpanel-panel-*.rpm
asA env OXPANEL_RELEASE_DIR="$W/withpanel" ./scripts/sign-dist.sh >/dev/null
expect_fail "a release holding the panel package is refused" "holds the panel package" repo "$W/withpanel"
# (A tree of its own: this copy of 0.0.1 was signed at another second than r1's.)
TREE="$W/tree-panel" repo "$W/withpanel" REPO_PANEL=skip >/dev/null
if [ -z "$(find "$W/tree-panel" -name 'oxpanel-daemon*')" ] || [ -n "$(find "$W/tree-panel" -name 'oxpanel-panel*')" ]; then bad "the panel package went into the tree"; fi
ok "with REPO_PANEL=skip the panel is left out"
repo "$W/r1" >/dev/null
for f in install.sh RPM-GPG-KEY-oxpanel .nojekyll CNAME stable/install.sh stable/latest.json stable/el9/noarch/repodata/repomd.xml; do
  [ -e "$W/tree/$f" ] || bad "make repo did not write $f"
done
ok "make repo wrote the tree (metadata, install.sh, key, latest.json, .nojekyll, CNAME)"
grep -q '"engine": "0.0.1-1' "$W/tree/stable/latest.json" || bad "latest.json: $(cat "$W/tree/stable/latest.json")"
ok "latest.json names the newest version"
release r2 "$W"/rpms/oxpanel-daemon-0.0.2-*.rpm; asA env OXPANEL_RELEASE_DIR="$W/r2" ./scripts/sign-dist.sh >/dev/null
repo "$W/r2" >/dev/null
[ "$(find "$W/tree/stable" -name 'oxpanel-daemon-*.rpm' | wc -l)" = 2 ] || bad "the earlier version is not kept"
ok "a new release is added next to the earlier one"
repo "$W/r2" CHANNEL=testing >/dev/null
if [ ! -e "$W/tree/testing/el9/noarch/repodata/repomd.xml" ] || ! grep -q '"channel": "testing"' "$W/tree/testing/latest.json"; then bad "no testing channel"; fi
ok "CHANNEL=testing fills a channel of its own"
sleep 1; release r2y "$W"/rpms/oxpanel-daemon-0.0.2-*.rpm; asA env OXPANEL_RELEASE_DIR="$W/r2y" ./scripts/sign-dist.sh >/dev/null
expect_fail "a different package under a name already published is refused" "A published package never changes" repo "$W/r2y"
for v in 0.0.3 0.0.4; do release "r$v" "$W"/rpms/oxpanel-daemon-$v-*.rpm; asA env OXPANEL_RELEASE_DIR="$W/r$v" ./scripts/sign-dist.sh >/dev/null; done
repo "$W/r0.0.3" >/dev/null
repo "$W/r0.0.4" REPO_KEEP=3 >/dev/null
[ "$(find "$W/tree/stable" -name 'oxpanel-daemon-*.rpm' -printf '%f\n' | sort | tr '\n' ' ')" = "oxpanel-daemon-0.0.2-1.el9.noarch.rpm oxpanel-daemon-0.0.3-1.el9.noarch.rpm oxpanel-daemon-0.0.4-1.el9.noarch.rpm " ] \
  || bad "pruning: $(find "$W/tree/stable" -name '*.rpm' -printf '%f ')"
ok "REPO_KEEP=3 keeps the newest three versions and deletes the oldest"

echo "-- make sign-repo"
asA env OXPANEL_REPO_DIR="$W/tree" ./scripts/sign-repo.sh >/dev/null
for f in install.sh stable/install.sh stable/latest.json stable/el9/noarch/repodata/repomd.xml testing/el9/noarch/repodata/repomd.xml; do
  gpg --batch --dearmor <"$T/A.asc" >"$T/A.gpg"
  gpgv --keyring "$T/A.gpg" "$W/tree/$f.asc" "$W/tree/$f" >/dev/null 2>&1 || bad "$f.asc does not verify with gpgv"
done
ok "make sign-repo signed repomd.xml of each channel, install.sh and latest.json (gpgv checks them)"
expect_fail "signing the tree again with another key is refused (no mixing)" "by another key" asB env OXPANEL_REPO_DIR="$W/tree" ./scripts/sign-repo.sh
cp "$W/rpms/oxpanel-daemon-0.0.1-1.el9.noarch.rpm" "$W/tree/testing/el9/noarch/"
expect_fail "an unsigned package dropped into the tree is refused" "is not signed by" asA env OXPANEL_REPO_DIR="$W/tree" ./scripts/sign-repo.sh
rm -f "$W/tree/testing/el9/noarch/oxpanel-daemon-0.0.1-1.el9.noarch.rpm"

echo "-- dnf against the signed tree (in the dev image)"
dnfq() { # <tree path under /work> : dnf repoquery with repo_gpgcheck against key A
  DEV sh -c "mkdir -p /tmp/r && printf '[t]\nname=t\nbaseurl=file:///work/%s\ngpgcheck=1\nrepo_gpgcheck=1\ngpgkey=file:///work/%s\n' '$1' '$W/keyA.asc' >/tmp/r/t.repo && dnf -q -y --setopt=reposdir=/tmp/r --setopt=cachedir=/tmp/c --repo t repoquery --qf '%{name}-%{version}' oxpanel-daemon 2>&1"
}
cp "$T/A.asc" "$W/keyA.asc"
out="$(dnfq "$W/tree/stable/el9/noarch")" || bad "dnf could not read the signed tree: $out"
grep -q 'oxpanel-daemon-0.0.4' <<<"$out" || bad "dnf does not see 0.0.4: $out"
ok "dnf reads the signed tree with repo_gpgcheck=1 and sees the packages"
cp -a "$W/tree/stable" "$W/tampered"; printf '<!-- x -->\n' >>"$W/tampered/el9/noarch/repodata/repomd.xml"
if out="$(dnfq "$W/tampered/el9/noarch")" && grep -q oxpanel-daemon-0.0.4 <<<"$out"; then bad "dnf accepted a changed repomd.xml"; fi
ok "dnf refuses a changed repomd.xml ($(grep -m1 -io 'signature[^.]*' <<<"$out" || echo refused))"
cp "$T/B.asc" "$W/keyA.asc"
if out="$(dnfq "$W/tree/stable/el9/noarch")" && grep -q oxpanel-daemon-0.0.4 <<<"$out"; then bad "dnf accepted metadata signed by a key it does not trust"; fi
ok "dnf refuses metadata signed by a key other than the trusted one"

echo "$PASS checks passed"
