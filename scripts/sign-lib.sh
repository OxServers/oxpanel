# shellcheck shell=bash
# Shared by scripts/sign-dist.sh (make sign) and scripts/sign-repo.sh
# (make sign-repo); sourced, never run. Host side only: the private key never
# enters a container. The caller sets SIGN_TAG (the prefix of its messages) and
# ROOT (the repository's top folder) before sourcing.
#
# sign_setup decides the key and checks it:
#   OXPANEL_SIGN_KEY (a name, address or fingerprint), else %_gpg_name from
#   ~/.rpmmacros; keyring: GNUPGHOME, else ~/.gnupg. The key must have the
#   fingerprint pinned in install.sh (RELEASE_KEY_FPR) and
#   packaging/RPM-GPG-KEY-oxpanel must be exactly its public half.
# Test only: OXPANEL_TEST_RELEASE_KEY_FPR=<fingerprint> with
#   OXPANEL_TEST_RELEASE_KEY=<public key file> replace the pin and the public
#   key (the acceptance rig signs with a throwaway key); announced loudly.
#
# After sign_setup: FPR (the signing key's fingerprint), EXPECT (= FPR), PUB
# (the public key file), KEY (how the key was named), GPGHOME, TMP (a private
# temporary folder, removed at exit; $TMP/check is a keyring holding only PUB)
# and KEYIDS (the 16-digit key ids of the key and its subkeys, lower case).

say() { printf '[%s] %s\n' "$SIGN_TAG" "$*"; }
die() { printf '[%s] ERROR: %s\n' "$SIGN_TAG" "$*" >&2; exit 1; }
fmt_fpr() { printf '%s' "$1" | sed -E 's/(.{4})/\1 /g; s/ $//; s/^(.{24}) /\1  /'; }
norm_fpr() { printf '%s' "$1" | tr -d ' ' | tr '[:lower:]' '[:upper:]'; }

sign_setup() {
  local c pinned pubfprs
  for c in gpg rpm rpmsign sha256sum; do
    command -v "$c" >/dev/null || die "$c is missing: sudo dnf install gnupg2 rpm-sign"
  done
  pinned="$(sed -n 's/^RELEASE_KEY_FPR="\([0-9A-F]\{40\}\)"$/\1/p' "$ROOT/install.sh")"
  [ "${#pinned}" -eq 40 ] || die "install.sh has no RELEASE_KEY_FPR=\"<40 hex digits>\" line"
  EXPECT="$pinned"
  PUB="$ROOT/packaging/RPM-GPG-KEY-oxpanel"
  if [ -n "${OXPANEL_TEST_RELEASE_KEY_FPR:-}${OXPANEL_TEST_RELEASE_KEY:-}" ]; then
    if [ -z "${OXPANEL_TEST_RELEASE_KEY_FPR:-}" ] || [ -z "${OXPANEL_TEST_RELEASE_KEY:-}" ]; then
      die "OXPANEL_TEST_RELEASE_KEY_FPR and OXPANEL_TEST_RELEASE_KEY go together"
    fi
    EXPECT="$(norm_fpr "$OXPANEL_TEST_RELEASE_KEY_FPR")"
    PUB="$OXPANEL_TEST_RELEASE_KEY"
    say "**************************************************************************"
    say "TEST SIGNING: the key pinned in install.sh is replaced by $(fmt_fpr "$EXPECT")."
    say "This is NOT signed by the OxPanel release key. Never publish it."
    say "**************************************************************************"
  fi
  [ -r "$PUB" ] || die "cannot read the public key $PUB"

  KEY="${OXPANEL_SIGN_KEY:-}"
  if [ -z "$KEY" ]; then KEY="$(rpm --eval '%{?_gpg_name}')"; fi
  [ -n "$KEY" ] || die "no signing key named: put '%_gpg_name OxServers Packages' in ~/.rpmmacros, or set OXPANEL_SIGN_KEY"
  GPGHOME="${GNUPGHOME:-$HOME/.gnupg}"

  TMP="$(mktemp -d)"
  trap 'GNUPGHOME="$TMP/check" gpgconf --kill all >/dev/null 2>&1 || true; rm -rf "$TMP"' EXIT

  # The secret key the name selects: exactly one, with the expected fingerprint.
  local fprs
  mapfile -t fprs < <(gpg --batch --with-colons --list-secret-keys -- "$KEY" 2>/dev/null \
    | awk -F: '$1=="sec"{s=1;next} s&&$1=="fpr"{print $10; s=0}')
  [ "${#fprs[@]}" -gt 0 ] || die "no secret key '$KEY' in $GPGHOME"
  [ "${#fprs[@]}" -eq 1 ] || die "'$KEY' names ${#fprs[@]} secret keys in $GPGHOME; name it by its fingerprint (OXPANEL_SIGN_KEY)"
  FPR="${fprs[0]}"
  [ "$FPR" = "$EXPECT" ] || die "the key '$KEY' has the fingerprint $(fmt_fpr "$FPR"), not $(fmt_fpr "$EXPECT") pinned in install.sh. Refusing to sign with it."

  # The public key that is published: one key, the same fingerprint.
  mkdir -m 0700 "$TMP/check"
  pubfprs="$(GNUPGHOME="$TMP/check" gpg --batch --with-colons --import-options show-only --import "$PUB" 2>/dev/null \
    | awk -F: '$1=="pub"{s=1;n++;next} s&&$1=="fpr"{print $10; s=0} END{if(n!=1)print "COUNT"n}')"
  [ "$pubfprs" = "$EXPECT" ] || die "$PUB is not exactly the public key $(fmt_fpr "$EXPECT") (found: $(printf '%s' "$pubfprs" | tr '\n' ' '))"
  KEYIDS="$(GNUPGHOME="$TMP/check" gpg --batch --with-colons --import-options show-only --import "$PUB" 2>/dev/null \
    | awk -F: '$1=="pub"||$1=="sub"{print tolower($5)}' | tr '\n' ' ')"
  GNUPGHOME="$TMP/check" gpg --batch --quiet --import "$PUB" 2>/dev/null
}

# The key ids of the signatures an rpm carries (lower case, one per line;
# nothing for an unsigned package).
rpm_sig_keyids() {
  LC_ALL=C rpm -qp --nosignature --qf '%{RSAHEADER:pgpsig}\n%{SIGPGP:pgpsig}\n%{DSAHEADER:pgpsig}\n%{SIGGPG:pgpsig}\n' "$1" 2>/dev/null \
    | sed -n 's/.*Key ID \([0-9a-fA-F]\{8,16\}\).*/\1/p' | tr '[:upper:]' '[:lower:]' | sort -u
}
# The issuer key ids of a detached signature file.
asc_sig_keyids() {
  GNUPGHOME="$TMP/check" gpg --batch --list-packets "$1" 2>/dev/null \
    | sed -n 's/.*keyid \([0-9A-Fa-f]\{16\}\).*/\1/p' | tr '[:upper:]' '[:lower:]' | sort -u
}
ours() { case " $KEYIDS " in *" $1 "*) return 0;; esac; return 1; }

# Refuse files that already carry a signature by another key: re-signing them
# would mix two keys in one release (for example a test-signed bundle signed
# again with the release key, or the other way round). Unsigned files and
# files signed by this key are fine.
refuse_foreign() { # <file>...
  local f id
  for f in "$@"; do
    case "$f" in
      *.rpm) for id in $(rpm_sig_keyids "$f"); do
               ours "$id" || die "$f is already signed by another key (key id $id), not $(fmt_fpr "$EXPECT"). Refusing to mix keys: start again from an unsigned build (make dist), or sign with the key that signed it."
             done;;
      *.asc) [ -e "$f" ] || continue
             for id in $(asc_sig_keyids "$f"); do
               ours "$id" || die "$f is a signature by another key (key id $id), not $(fmt_fpr "$EXPECT"). Refusing to mix keys: remove what that key signed, or sign with it."
             done;;
    esac
  done
}

# A detached, armoured signature of <file> as <file>.asc, checked afterwards
# against the published public key alone.
sign_detached() { # <file>
  local f="$1" signer
  # No --batch: gpg-agent asks for the passphrase (pinentry), as for rpmsign.
  gpg --yes --local-user "$FPR!" --armor --detach-sign --output "$f.asc" "$f" \
    || die "gpg could not sign $f"
  signer="$(GNUPGHOME="$TMP/check" gpg --batch --status-fd 1 --verify "$f.asc" "$f" 2>/dev/null \
    | awk '$2=="VALIDSIG"{print $NF}')" || true
  [ "$signer" = "$EXPECT" ] || die "$f.asc does not verify against $PUB"
}
