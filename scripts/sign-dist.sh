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
say() { printf '[sign] %s\n' "$*"; }
die() { printf '[sign] ERROR: %s\n' "$*" >&2; exit 1; }
fmt_fpr() { printf '%s' "$1" | sed -E 's/(.{4})/\1 /g; s/ $//; s/^(.{24}) /\1  /'; }
norm_fpr() { printf '%s' "$1" | tr -d ' ' | tr '[:lower:]' '[:upper:]'; }

for c in gpg rpm rpmsign sha256sum; do
  command -v "$c" >/dev/null || die "$c is missing: sudo dnf install gnupg2 rpm-sign"
done
[ -d "$REL" ] || die "no release bundle in $REL (run make dist first)"
shopt -s nullglob
RPMS=("$REL"/oxpanel-*.rpm)
shopt -u nullglob
[ "${#RPMS[@]}" -gt 0 ] || die "no oxpanel-*.rpm in $REL (run make dist first)"

PINNED="$(sed -n 's/^RELEASE_KEY_FPR="\([0-9A-F]\{40\}\)"$/\1/p' "$ROOT/install.sh")"
[ "${#PINNED}" -eq 40 ] || die "install.sh has no RELEASE_KEY_FPR=\"<40 hex digits>\" line"
EXPECT="$PINNED"
PUB="$ROOT/packaging/RPM-GPG-KEY-oxpanel"
if [ -n "${OXPANEL_TEST_RELEASE_KEY_FPR:-}${OXPANEL_TEST_RELEASE_KEY:-}" ]; then
  if [ -z "${OXPANEL_TEST_RELEASE_KEY_FPR:-}" ] || [ -z "${OXPANEL_TEST_RELEASE_KEY:-}" ]; then
    die "OXPANEL_TEST_RELEASE_KEY_FPR and OXPANEL_TEST_RELEASE_KEY go together"
  fi
  EXPECT="$(norm_fpr "$OXPANEL_TEST_RELEASE_KEY_FPR")"
  PUB="$OXPANEL_TEST_RELEASE_KEY"
  say "**************************************************************************"
  say "TEST SIGNING: the key pinned in install.sh is replaced by $(fmt_fpr "$EXPECT")."
  say "This bundle is NOT signed by the OxPanel release key. Never publish it."
  say "**************************************************************************"
fi
[ -r "$PUB" ] || die "cannot read the public key $PUB"

KEY="${OXPANEL_SIGN_KEY:-}"
if [ -z "$KEY" ]; then KEY="$(rpm --eval '%{?_gpg_name}')"; fi
[ -n "$KEY" ] || die "no signing key named: put '%_gpg_name OxServers Packages' in ~/.rpmmacros, or set OXPANEL_SIGN_KEY"
GPGHOME="${GNUPGHOME:-$HOME/.gnupg}"

TMP="$(mktemp -d)"
cleanup() {
  GNUPGHOME="$TMP/check" gpgconf --kill all >/dev/null 2>&1 || true
  rm -rf "$TMP"
}
trap cleanup EXIT

# The secret key the name selects: exactly one, with the expected fingerprint.
mapfile -t FPRS < <(gpg --batch --with-colons --list-secret-keys -- "$KEY" 2>/dev/null \
  | awk -F: '$1=="sec"{s=1;next} s&&$1=="fpr"{print $10; s=0}')
[ "${#FPRS[@]}" -gt 0 ] || die "no secret key '$KEY' in $GPGHOME"
[ "${#FPRS[@]}" -eq 1 ] || die "'$KEY' names ${#FPRS[@]} secret keys in $GPGHOME; name it by its fingerprint (OXPANEL_SIGN_KEY)"
FPR="${FPRS[0]}"
[ "$FPR" = "$EXPECT" ] || die "the key '$KEY' has the fingerprint $(fmt_fpr "$FPR"), not $(fmt_fpr "$EXPECT") pinned in install.sh. Refusing to sign with it."

# The public key that goes into the bundle: one key, the same fingerprint.
mkdir -m 0700 "$TMP/check"
PUBFPRS="$(GNUPGHOME="$TMP/check" gpg --batch --with-colons --import-options show-only --import "$PUB" 2>/dev/null \
  | awk -F: '$1=="pub"{s=1;n++;next} s&&$1=="fpr"{print $10; s=0} END{if(n!=1)print "COUNT"n}')"
[ "$PUBFPRS" = "$EXPECT" ] || die "$PUB is not exactly the public key $(fmt_fpr "$EXPECT") (found: $(printf '%s' "$PUBFPRS" | tr '\n' ' '))"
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
gpg --local-user "$FPR!" --armor --detach-sign --output "$REL/SHA256SUMS.asc" "$REL/SHA256SUMS" \
  || die "gpg could not sign SHA256SUMS"
GNUPGHOME="$TMP/check" gpg --batch --quiet --import "$REL/RPM-GPG-KEY-oxpanel" 2>/dev/null
SIGNER="$(GNUPGHOME="$TMP/check" gpg --batch --status-fd 1 --verify "$REL/SHA256SUMS.asc" "$REL/SHA256SUMS" 2>/dev/null \
  | awk '$2=="VALIDSIG"{print $NF}')" || true
[ "$SIGNER" = "$EXPECT" ] || die "SHA256SUMS.asc does not verify against $REL/RPM-GPG-KEY-oxpanel"
say "  checked: SHA256SUMS.asc, good signature"

say "release in $REL signed with:"
say "  $(fmt_fpr "$FPR")"
say "Compare it with the fingerprint published in README.md and at https://oxservers.com/keys/."
ls -l "$REL"
