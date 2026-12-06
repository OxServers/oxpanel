#!/usr/bin/env bash
# Sign the OxPanel dnf repository tree (dist/repo/, made by `make repo`) with
# the OxPanel release key. Run by `make sign-repo`, by the person who holds the
# key, on their own machine, after `make repo`: like `make sign`, it runs on the
# host and never in podman, and it is never run by CI or any automation.
#
# Needs gnupg2 and rpm-sign. It:
#   1. finds and checks the signing key exactly as make sign does
#      (scripts/sign-lib.sh: the fingerprint pinned in install.sh);
#   2. refuses when any package in the tree is not signed by that key, or when
#      a signature file in the tree was made by another key (no mixing);
#   3. signs, as detached armoured signatures (<file>.asc):
#        every <channel>/el9/<arch>/repodata/repomd.xml (dnf checks it:
#        repo_gpgcheck=1), every install.sh and every latest.json;
#   4. checks each signature against the public key alone and prints the
#      fingerprint it signed with.
# The passphrase is asked for by gpg-agent (pinentry); it is never an argument.
#
# Settings: OXPANEL_REPO_DIR (default dist/repo). Test only: the same
# OXPANEL_TEST_RELEASE_KEY_FPR / OXPANEL_TEST_RELEASE_KEY override as make sign.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPO="${OXPANEL_REPO_DIR:-$ROOT/dist/repo}"
SIGN_TAG=sign-repo
# shellcheck source=scripts/sign-lib.sh
. "$ROOT/scripts/sign-lib.sh"

[ -d "$REPO" ] || die "no repository tree in $REPO (run make repo first)"
mapfile -t MDS < <(find "$REPO" -path '*/repodata/repomd.xml' -type f | sort)
[ "${#MDS[@]}" -gt 0 ] || die "no repodata/repomd.xml under $REPO (run make repo first)"
mapfile -t RPMS < <(find "$REPO" -name '*.rpm' -type f | sort)
mapfile -t ASCS < <(find "$REPO" -name '*.asc' -type f | sort)
mapfile -t OTHERS < <(find "$REPO" \( -name install.sh -o -name latest.json \) -type f | sort)

sign_setup
refuse_foreign "${RPMS[@]}" "${ASCS[@]}"

# Every package must carry this key's signature: the metadata signature vouches
# for the whole tree.
mkdir -p "$TMP/rpmdb"
rpm --dbpath "$TMP/rpmdb" --import "$PUB"
for f in "${RPMS[@]}"; do
  out="$(LC_ALL=C rpm --dbpath "$TMP/rpmdb" -K "$f" 2>&1)" || die "$f is not signed by $(fmt_fpr "$EXPECT"): $out"
  case "$out" in *": digests signatures OK") ;; *) die "$f is not signed by $(fmt_fpr "$EXPECT"): $out";; esac
done
say "${#RPMS[@]} package(s) in the tree, all signed by $(fmt_fpr "$EXPECT")"

install -m 0644 "$PUB" "$REPO/RPM-GPG-KEY-oxpanel"
say "signing with $(fmt_fpr "$FPR") ($KEY):"
for f in "${MDS[@]}" "${OTHERS[@]}"; do
  sign_detached "$f"
  say "  ${f#"$REPO"/}.asc"
done
say "repository in $REPO signed with:"
say "  $(fmt_fpr "$FPR")"
say "Compare it with the fingerprint published in README.md. Then publish the folder as it is (docs/RELEASING.md)."
