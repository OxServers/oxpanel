#!/usr/bin/env bash
# TEST ONLY. Sign the rig's release folder (dist/acceptance-release/, never
# dist/release/) with a throwaway key, for the acceptance rig
# (INSTALL=installer|upgrade|product), and prepare the packages phase 09 uses to
# prove the installer's refusals. Never used for a real release: that is
# `make sign` with the release key (docs/SIGNING.md).
#
# Runs on the host, like scripts/sign-dist.sh, which it calls (needs gnupg2 and
# rpm-sign). Everything happens in a temporary HOME and GNUPGHOME: the user's
# own keyring and ~/.rpmmacros are never read or changed. Two keys are made
# (no passphrase, valid one day) and deleted with the directory at the end:
#   the test key   signs the bundle; its public half replaces RPM-GPG-KEY-oxpanel
#                  in the bundle, and install.sh accepts it only with
#                  OXPANEL_TEST_RELEASE_KEY_FPR set to its fingerprint;
#   another key    signs a copy of the engine RPM (a package install.sh must refuse).
#
# OXPANEL_RELEASE_DIR names the folder (default dist/acceptance-release).
#
# Output: dist/signing-cases/{unsigned,other}/oxpanel-daemon-*.rpm,
# dist/signing-cases/unsigned-release/ (the bundle before signing),
# dist/signing-cases/other-key.asc, dist/signing-cases/test-key.fpr; the last
# line on stdout is the test key's fingerprint.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REL="${OXPANEL_RELEASE_DIR:-$ROOT/dist/acceptance-release}"
CASES="$ROOT/dist/signing-cases"
for c in gpg rpmsign; do
  command -v "$c" >/dev/null || { echo "test-sign-dist: $c is missing on this machine (sudo dnf install gnupg2 rpm-sign); the acceptance rig signs its release with a throwaway key" >&2; exit 1; }
done
ENGINE="$(find "$REL" -maxdepth 1 -name 'oxpanel-daemon-[0-9]*.rpm' | head -1)"
[ -n "$ENGINE" ] || { echo "test-sign-dist: no engine RPM in $REL (make dist first)" >&2; exit 1; }

T="$(mktemp -d)"
export HOME="$T/home" GNUPGHOME="$T/home/gnupg"
mkdir -m 0700 "$HOME" "$GNUPGHOME"
cleanup() { gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$T"; }
trap cleanup EXIT

newkey() { # <name> -> fingerprint
  printf '%%no-protection\nKey-Type: RSA\nKey-Length: 4096\nKey-Usage: sign\nName-Real: %s\nName-Email: acceptance@invalid.example\nExpire-Date: 1d\n%%commit\n' "$1" >"$T/params"
  gpg --batch --quiet --gen-key "$T/params" 2>/dev/null
  gpg --batch --with-colons --list-secret-keys -- "$1" | awk -F: '$1=="fpr"{print $10; exit}'
}
FPR="$(newkey 'OxPanel acceptance test key (throwaway)')"
OTHER="$(newkey 'OxPanel acceptance OTHER key (throwaway)')"
if [ "${#FPR}" -ne 40 ] || [ "${#OTHER}" -ne 40 ]; then echo "test-sign-dist: could not make the throwaway keys" >&2; exit 1; fi
gpg --batch --armor --export "$FPR" >"$T/test-key.asc"

# Packages for the refusal tests, from the unsigned engine RPM.
rm -rf "$CASES"; mkdir -p "$CASES/unsigned" "$CASES/other"
# The bundle exactly as `make dist` left it, before signing: what a server gets
# when `make sign` was forgotten (phase 12 shows it is refused on an upgrade).
cp -a "$REL" "$CASES/unsigned-release"
cp "$ENGINE" "$CASES/unsigned/"
cp "$ENGINE" "$CASES/other/"
rpmsign --define "_gpg_name $OTHER" --define "_gpg_path $GNUPGHOME" --addsign "$CASES"/other/*.rpm >/dev/null
gpg --batch --armor --export "$OTHER" >"$CASES/other-key.asc"

OXPANEL_RELEASE_DIR="$REL" OXPANEL_SIGN_KEY="$FPR" OXPANEL_TEST_RELEASE_KEY_FPR="$FPR" OXPANEL_TEST_RELEASE_KEY="$T/test-key.asc" \
  "$ROOT/scripts/sign-dist.sh" >&2
printf '%s\n' "$FPR" >"$CASES/test-key.fpr"
printf '%s\n' "$FPR"
