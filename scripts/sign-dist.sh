#!/usr/bin/env bash
# Sign the release bundle (dist/release/, made by `make dist`) with the OxPanel
# release key. Run by `make sign`, by the person who holds the key, on their own
# machine. It is the one release step that runs on the host and not in podman:
# the private key never goes into a container, an image or a build volume.
#
# Needs gnupg2 and rpm-sign (sudo dnf install gnupg2 rpm-sign). It:
#   1. finds the signing key: OXPANEL_SIGN_KEY (a name, address or fingerprint),
#      else %_gpg_name from ~/.rpmmacros; keyring: GNUPGHOME, else ~/.gnupg;
#   2. refuses unless that key's fingerprint is the one pinned in install.sh
#      (RELEASE_KEY_FPR) and packaging/RPM-GPG-KEY-oxpanel is its public half;
#   3. signs every oxpanel-*.rpm in the bundle (engine, and the panel if present);
#   4. checks each signature against a clean rpm database that holds only the
#      public key shipped in the bundle;
#   5. writes SHA256SUMS again (signing changes the packages) and signs it:
#      SHA256SUMS.asc, checked the same way;
#   6. prints the fingerprint it signed with.
# A bundle that already carries a signature by another key is refused (no
# mixing of keys in one release). The key checks are in scripts/sign-lib.sh.
# The passphrase is asked for by gpg-agent (pinentry); it is never an argument.
#
# Test only (the acceptance rig signs its bundles with a throwaway key):
#   OXPANEL_TEST_RELEASE_KEY_FPR=<fingerprint> OXPANEL_TEST_RELEASE_KEY=<public key file>
# replace the pinned fingerprint and the shipped public key; the run says so loudly.
# install.sh accepts such a bundle only with the same OXPANEL_TEST_RELEASE_KEY_FPR.
#
# Other settings: OXPANEL_RELEASE_DIR (default dist/release).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REL="${OXPANEL_RELEASE_DIR:-$ROOT/dist/release}"
SIGN_TAG=sign
# shellcheck source=scripts/sign-lib.sh
. "$ROOT/scripts/sign-lib.sh"

[ -d "$REL" ] || die "no release bundle in $REL (run make dist first)"
shopt -s nullglob
RPMS=("$REL"/oxpanel-*.rpm)
shopt -u nullglob
[ "${#RPMS[@]}" -gt 0 ] || die "no oxpanel-*.rpm in $REL (run make dist first)"

sign_setup
# A bundle that already carries signatures by another key (a test-signed one,
# or one signed with an old key) is refused rather than signed a second time.
refuse_foreign "${RPMS[@]}" "$REL/SHA256SUMS.asc"
install -m 0644 "$PUB" "$REL/RPM-GPG-KEY-oxpanel"

say "signing ${#RPMS[@]} package(s) with $(fmt_fpr "$FPR") ($KEY)"
for f in "${RPMS[@]}"; do say "  $(basename "$f")"; done
# The macros name the key by fingerprint and the keyring explicitly, so that
# rpmsign uses the same key as the checks above whatever ~/.rpmmacros says.
rpmsign --define "_gpg_name $FPR" --define "_gpg_path $GPGHOME" --addsign "${RPMS[@]}" >"$TMP/rpmsign.log" 2>&1 \
  || { cat "$TMP/rpmsign.log" >&2; die "rpmsign failed"; }

# Each signature, checked against a database that holds the bundle's key only.
mkdir -p "$TMP/rpmdb"
rpm --dbpath "$TMP/rpmdb" --import "$REL/RPM-GPG-KEY-oxpanel"
for f in "${RPMS[@]}"; do
  out="$(LC_ALL=C rpm --dbpath "$TMP/rpmdb" -K "$f" 2>&1)" || die "signature check failed: $out"
  case "$out" in *": digests signatures OK") say "  checked: $out";; *) die "signature check failed: $out";; esac
done

# Checksums over the signed packages, and their signature.
rm -f "$REL/SHA256SUMS" "$REL/SHA256SUMS.asc"
(cd "$REL" && sha256sum -- * | sort -k2 >"$TMP/SHA256SUMS")
mv "$TMP/SHA256SUMS" "$REL/SHA256SUMS"
(cd "$REL" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS does not check"
sign_detached "$REL/SHA256SUMS"
say "  checked: SHA256SUMS.asc, good signature"

say "release in $REL signed with:"
say "  $(fmt_fpr "$FPR")"
say "Compare it with the fingerprint published in README.md and at https://oxservers.com/keys/."
ls -l "$REL"
