#!/usr/bin/env bash
# TEST ONLY. Prepares everything the repository gates of the acceptance rig
# (INSTALL=repo, repo-upgrade, repo-panel-later) serve to the VM, signed with throwaway
# keys exactly as a real release is signed with the release key: make sign
# (sign-dist.sh), make repo (make-repo.sh, in podman), make sign-repo
# (sign-repo.sh), each with the test override. Never used for a real release.
#
# Runs on the host (gnupg2, rpm-sign, podman). Everything happens in a
# temporary HOME and GNUPGHOME for gpg and rpmsign; the user's own keyring and
# ~/.rpmmacros are never read. The two keys (no passphrase, valid one day) are
# deleted at the end:
#   the test key   signs the releases and the good repository states; the VM
#                  trusts it through OXPANEL_TEST_RELEASE_KEY_FPR;
#   another key    signs what must be refused.
#
# Input (made by scripts/acceptance.sh):
#   dist/acceptance-release/       the release under test (0.5.4-1), unsigned
#   dist/acceptance-next/*.rpm     the same version as release 2 (0.5.4-2): "a new version arrives"
#   dist/old-rpms/                 the previous release's RPM and install.sh (OLD_REF, default v0.5.0)
#   dist/acceptance-panels/        optional: old.rpm and/or new.rpm, panel packages (copied, then signed here)
# Output: dist/acceptance-repo/
#   states/v1        stable: the old release only (its own install.sh)
#   states/v2        stable: old + 0.5.4-1; testing: 0.5.4-2
#   states/v3        v2 with 0.5.4-2 added to stable too
#   states/bad-meta-otherkey   v2, its repomd.xml signed by the other key
#   states/bad-unsigned        v2 with 0.5.4-1 replaced by its unsigned build, re-indexed, metadata signed by the test key
#   states/bad-otherkey-rpm    v2 with 0.5.4-1 signed by the other key instead, re-indexed, metadata signed by the test key
#   old-release/     the old release as a signed bundle (INSTALL=repo-upgrade installs it first)
#   panels/          the panel packages signed (old/, new/), the new one unsigned
#                    (unsigned/) and signed by the other key (otherkey/), and a test
#                    "panel" 99.0.0 that needs oxpanel-daemon >= 99 (must be refused)
#   test-key.asc     the test key's public half; the last line on stdout is its fingerprint
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
OUT=dist/acceptance-repo
REL=dist/acceptance-release
NEXT=dist/acceptance-next
OLD=dist/old-rpms
PANELS=dist/acceptance-panels
REAL_HOME="$HOME"
DEV() { env -u GNUPGHOME HOME="$REAL_HOME" ./scripts/dev.sh "$@"; }
die() { echo "test-sign-repo: $*" >&2; exit 1; }
for c in gpg rpmsign podman; do command -v "$c" >/dev/null || die "$c is missing on this machine (sudo dnf install gnupg2 rpm-sign)"; done
ls "$REL"/oxpanel-daemon-[0-9]*.rpm >/dev/null 2>&1 || die "no engine RPM in $REL"
ls "$NEXT"/oxpanel-daemon-[0-9]*.rpm >/dev/null 2>&1 || die "no engine RPM in $NEXT"
first() { find "$1" -maxdepth 1 -name "$2" ! -name '*debug*' | sort -V | tail -1; }
if [ -z "$(first "$OLD" 'oxpanel-daemon-[0-9]*.rpm')" ] || [ ! -f "$OLD/install.sh" ]; then die "no old RPM and install.sh in $OLD"; fi

T="$(mktemp -d)"
export HOME="$T/home" GNUPGHOME="$T/home/gnupg"
mkdir -m 0700 "$HOME" "$GNUPGHOME"
cleanup() { gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$T"; }
trap cleanup EXIT
newkey() {
  printf '%%no-protection\nKey-Type: RSA\nKey-Length: 4096\nKey-Usage: sign\nName-Real: %s\nName-Email: acceptance@invalid.example\nExpire-Date: 1d\n%%commit\n' "$1" >"$T/params"
  gpg --batch --quiet --gen-key "$T/params" 2>/dev/null
  gpg --batch --with-colons --list-secret-keys -- "$1" | awk -F: '$1=="fpr"{print $10; exit}'
}
FPR="$(newkey 'OxPanel acceptance test key (throwaway)')"
OTHER="$(newkey 'OxPanel acceptance OTHER key (throwaway)')"
gpg --batch --armor --export "$FPR" >"$T/test-key.asc"
test_sign() { OXPANEL_SIGN_KEY="$FPR" OXPANEL_TEST_RELEASE_KEY_FPR="$FPR" OXPANEL_TEST_RELEASE_KEY="$T/test-key.asc" "$@"; }
gpg_sign() { # <key> <file>: a detached signature, directly (for the refusal states)
  gpg --batch --yes --local-user "$1!" --armor --detach-sign --output "$2.asc" "$2"
}
make_repo() { # <release dir> <tree> [VAR=value...]
  local rel="$1" tree="$2"; shift 2
  DEV env OXPANEL_RELEASE_DIR="$rel" OXPANEL_REPO_DIR="$tree" OXPANEL_TEST_RELEASE_KEY_FPR="$FPR" OXPANEL_REPO_DOMAIN=none "$@" ./scripts/make-repo.sh >&2
}
bundle() { # <dir> <rpm> <install.sh>: a release folder as make dist leaves it
  rm -rf "$1"; mkdir -p "$1"
  cp "$2" "$1/"; install -m 0755 "$3" "$1/install.sh"; cp packaging/RPM-GPG-KEY-oxpanel "$1/"
  (cd "$1" && sha256sum -- * | sort -k2 >SHA256SUMS)
}

env -u GNUPGHOME HOME="$REAL_HOME" podman unshare rm -rf "$ROOT/$OUT" 2>/dev/null || rm -rf "${ROOT:?}/$OUT"
mkdir -p "$OUT/states" "$OUT/panels"
cp "$T/test-key.asc" "$OUT/test-key.asc"

# The three releases, signed as make sign signs them.
ENGINE="$(first "$REL" 'oxpanel-daemon-[0-9]*.rpm')"
cp "$ENGINE" "$T/engine-unsigned.rpm"
test_sign env OXPANEL_RELEASE_DIR="$REL" ./scripts/sign-dist.sh >&2
bundle "$OUT/next-release" "$(first "$NEXT" 'oxpanel-daemon-[0-9]*.rpm')" install.sh
test_sign env OXPANEL_RELEASE_DIR="$OUT/next-release" ./scripts/sign-dist.sh >&2
bundle "$OUT/old-release" "$(first "$OLD" 'oxpanel-daemon-[0-9]*.rpm')" "$OLD/install.sh"
test_sign env OXPANEL_RELEASE_DIR="$OUT/old-release" ./scripts/sign-dist.sh >&2

# The repository as it grows, release by release (make repo, then make sign-repo).
make_repo "$OUT/old-release" "$OUT/states/v1"
test_sign env OXPANEL_REPO_DIR="$OUT/states/v1" ./scripts/sign-repo.sh >&2
cp -a "$OUT/states/v1" "$OUT/states/v2"
make_repo "$REL" "$OUT/states/v2"
make_repo "$OUT/next-release" "$OUT/states/v2" CHANNEL=testing
test_sign env OXPANEL_REPO_DIR="$OUT/states/v2" ./scripts/sign-repo.sh >&2
cp -a "$OUT/states/v2" "$OUT/states/v3"
make_repo "$OUT/next-release" "$OUT/states/v3"
test_sign env OXPANEL_REPO_DIR="$OUT/states/v3" ./scripts/sign-repo.sh >&2

# What must be refused.
cp -a "$OUT/states/v2" "$OUT/states/bad-meta-otherkey"
for f in "$OUT"/states/bad-meta-otherkey/*/el9/*/repodata/repomd.xml; do gpg_sign "$OTHER" "$f"; done
add_and_index() { # <tree> <rpm> <name>: put a package into stable under that name (replacing one) and index it, without make repo's checks
  cp "$2" "$1/stable/el9/x86_64/$3"
  DEV createrepo_c --quiet --update "$1/stable/el9/x86_64" >&2
  gpg_sign "$FPR" "$1/stable/el9/x86_64/repodata/repomd.xml"
}
cp -a "$OUT/states/v2" "$OUT/states/bad-unsigned"
add_and_index "$OUT/states/bad-unsigned" "$T/engine-unsigned.rpm" "$(basename "$ENGINE")"
cp "$T/engine-unsigned.rpm" "$T/engine-other.rpm"
rpmsign --define "_gpg_name $OTHER" --define "_gpg_path $GNUPGHOME" --addsign "$T/engine-other.rpm" >/dev/null
cp -a "$OUT/states/v2" "$OUT/states/bad-otherkey-rpm"
add_and_index "$OUT/states/bad-otherkey-rpm" "$T/engine-other.rpm" "$(basename "$ENGINE")"

# Panels, from files: signed like a bundle's panel (make sign signs every oxpanel-*.rpm).
# Each of old.rpm and new.rpm that is there (INSTALL=repo-panel-later: new.rpm only).
pname() { rpm -qp --qf '%{NAME}-%{VERSION}-%{RELEASE}.%{ARCH}.rpm' "$1"; }
for k in old new; do
  [ -f "$PANELS/$k.rpm" ] || continue
  mkdir -p "$T/p-$k"
  cp "$PANELS/$k.rpm" "$T/p-$k/$(pname "$PANELS/$k.rpm")"
  (cd "$T/p-$k" && sha256sum -- * >SHA256SUMS); test_sign env OXPANEL_RELEASE_DIR="$T/p-$k" ./scripts/sign-dist.sh >&2
  mkdir -p "$OUT/panels/$k"; cp "$T/p-$k"/oxpanel-panel-*.rpm "$OUT/panels/$k/"
done
# The new panel as it must be refused: unsigned (the build as it came), and
# signed by the other key.
if [ -f "$PANELS/new.rpm" ]; then
  mkdir -p "$OUT/panels/unsigned" "$OUT/panels/otherkey"
  cp "$PANELS/new.rpm" "$OUT/panels/unsigned/$(pname "$PANELS/new.rpm")"
  cp "$PANELS/new.rpm" "$OUT/panels/otherkey/$(pname "$PANELS/new.rpm")"
  rpmsign --define "_gpg_name $OTHER" --define "_gpg_path $GNUPGHOME" --addsign "$OUT"/panels/otherkey/*.rpm >/dev/null
fi
DEV ./scripts/build-fake-rpm.sh oxpanel-panel 99.0.0 1 "$OUT/panels/too-new" "oxpanel-daemon >= 99" >&2
rpmsign --define "_gpg_name $FPR" --define "_gpg_path $GNUPGHOME" --addsign "$OUT"/panels/too-new/*.rpm >/dev/null
echo "test-sign-repo: states in $OUT/states: $(find "$OUT/states" -mindepth 1 -maxdepth 1 -printf '%f ')" >&2
printf '%s\n' "$FPR"
