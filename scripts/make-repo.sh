#!/usr/bin/env bash
# Add a signed release to the OxPanel dnf repository tree (dist/repo/), ready
# to be published as static files (GitHub Pages: the folder is committed as it
# is). Runs inside the dev container (createrepo_c), started by `make repo`.
# Nothing is signed, pushed or uploaded here: `make sign-repo` signs the
# metadata afterwards on the key holder's machine.
#
#   make repo                         add dist/release (signed by make sign) to the stable channel
#   make repo CHANNEL=testing         ... to the testing channel instead
#
# What it does:
#   1. checks the release folder: SHA256SUMS matches, SHA256SUMS.asc is a good
#      signature by the release key (the fingerprint pinned in install.sh), and
#      every package is signed by that key (an rpm database holding only it);
#   2. refuses when the folder holds the (proprietary) panel package, unless
#      REPO_PANEL=skip says to leave it out: the public repository carries the
#      engine only;
#   3. copies the engine package into <channel>/el9/<arch>/ next to the earlier
#      ones (a package already there under the same name must be identical: a
#      published package never changes), keeps the newest REPO_KEEP versions
#      of the channel (default 5) and deletes older ones;
#   4. writes the metadata (createrepo_c) and removes the metadata signature,
#      which no longer matches (make sign-repo writes it again);
#   5. puts the release's install.sh in <channel>/ (for stable also at the
#      top), the public key at the top, <channel>/latest.json (the newest
#      version, for programs), .nojekyll and CNAME (GitHub Pages).
#
# Settings (paths relative to the repository's top folder):
#   OXPANEL_RELEASE_DIR  default dist/release
#   OXPANEL_REPO_DIR     default dist/repo (keep it: it is the master copy of
#                        the published tree, or fetch the published one first)
#   CHANNEL              stable (default) or testing
#   REPO_KEEP            versions kept per channel (default 5)
#   REPO_PANEL           skip: leave an oxpanel-panel package in the release out
#   OXPANEL_REPO_DOMAIN  the CNAME for GitHub Pages (default repo.oxpanel.io;
#                        "none": no CNAME file)
# Test only: OXPANEL_TEST_RELEASE_KEY_FPR=<fingerprint> accepts a release
# signed with that (throwaway) key instead of the pinned one.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
REL="${OXPANEL_RELEASE_DIR:-dist/release}"
REPO="${OXPANEL_REPO_DIR:-dist/repo}"
CHANNEL="${CHANNEL:-stable}"
KEEP="${REPO_KEEP:-5}"
DOMAIN="${OXPANEL_REPO_DOMAIN:-repo.oxpanel.io}"
say() { printf '[repo] %s\n' "$*"; }
die() { printf '[repo] ERROR: %s\n' "$*" >&2; exit 1; }
fmt_fpr() { printf '%s' "$1" | sed -E 's/(.{4})/\1 /g; s/ $//; s/^(.{24}) /\1  /'; }

for c in createrepo_c rpm gpg sha256sum; do command -v "$c" >/dev/null || die "$c is missing (run inside the dev image: make repo)"; done
case "$CHANNEL" in stable|testing) ;; *) die "CHANNEL must be stable or testing, not '$CHANNEL'";; esac
case "$KEEP" in ''|*[!0-9]*|0) die "REPO_KEEP must be a number of versions, 1 or more";; esac
[ -d "$REL" ] || die "no release in $REL (make dist, then make sign)"

# ---- 1. the release is signed by the release key
PINNED="$(sed -n 's/^RELEASE_KEY_FPR="\([0-9A-F]\{40\}\)"$/\1/p' install.sh)"
EXPECT="$PINNED"
if [ -n "${OXPANEL_TEST_RELEASE_KEY_FPR:-}" ]; then
  EXPECT="$(printf '%s' "$OXPANEL_TEST_RELEASE_KEY_FPR" | tr -d ' ' | tr '[:lower:]' '[:upper:]')"
  say "TEST MODE: accepting packages signed by $(fmt_fpr "$EXPECT"), NOT the release key. Never publish this tree."
fi
[ "${#EXPECT}" -eq 40 ] || die "install.sh has no RELEASE_KEY_FPR line"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
mkdir -m 0700 "$TMP/gpg"
[ -s "$REL/SHA256SUMS.asc" ] || die "$REL is not signed (no SHA256SUMS.asc): run make sign first"
[ -s "$REL/RPM-GPG-KEY-oxpanel" ] || die "$REL has no RPM-GPG-KEY-oxpanel (make dist)"
got="$(GNUPGHOME="$TMP/gpg" gpg --batch --with-colons --import-options show-only --import "$REL/RPM-GPG-KEY-oxpanel" 2>/dev/null \
  | awk -F: '$1=="pub"{s=1;n++;next} s&&$1=="fpr"{print $10; s=0} END{if(n!=1)print "COUNT"n}')"
[ "$got" = "$EXPECT" ] || die "$REL/RPM-GPG-KEY-oxpanel is not the release key $(fmt_fpr "$EXPECT")"
(cd "$REL" && sha256sum -c --quiet SHA256SUMS) || die "$REL does not match its SHA256SUMS"
GNUPGHOME="$TMP/gpg" gpg --batch --quiet --import "$REL/RPM-GPG-KEY-oxpanel" 2>/dev/null
signer="$(GNUPGHOME="$TMP/gpg" gpg --batch --status-fd 1 --verify "$REL/SHA256SUMS.asc" "$REL/SHA256SUMS" 2>/dev/null | awk '$2=="VALIDSIG"{print $NF}')" || true
[ "$signer" = "$EXPECT" ] || die "$REL/SHA256SUMS.asc is not a good signature by $(fmt_fpr "$EXPECT")"
mkdir -p "$TMP/rpmdb"; rpm --dbpath "$TMP/rpmdb" --import "$REL/RPM-GPG-KEY-oxpanel"
signed() { local out; out="$(LC_ALL=C rpm --dbpath "$TMP/rpmdb" -K "$1" 2>&1)" && case "$out" in *": digests signatures OK") return 0;; esac; echo "$out" >&2; return 1; }

# ---- 2. engine packages only
shopt -s nullglob
ENGINE=("$REL"/oxpanel-daemon-[0-9]*.rpm)
PANEL=("$REL"/oxpanel-panel-*.rpm)
shopt -u nullglob
if [ "${#PANEL[@]}" -gt 0 ]; then
  [ "${REPO_PANEL:-}" = skip ] || die "$REL holds the panel package ($(basename "${PANEL[0]}")). The public repository carries the engine only: the panel is proprietary and is installed from a file (install.sh --panel-rpm). Run again with REPO_PANEL=skip to leave it out, or use a release made without PANEL_RPM."
  say "leaving out $(basename "${PANEL[0]}") (REPO_PANEL=skip): the panel is not published"
fi
[ "${#ENGINE[@]}" -gt 0 ] || die "no oxpanel-daemon package in $REL"
for f in "${ENGINE[@]}"; do signed "$f" || die "$(basename "$f") is not signed by $(fmt_fpr "$EXPECT"): run make sign first"; done

# ---- 3. into the channel, next to the earlier versions
for f in "${ENGINE[@]}"; do
  arch="$(rpm -qp --qf '%{ARCH}' "$f" 2>/dev/null)"
  dir="$REPO/$CHANNEL/el9/$arch"; mkdir -p "$dir"
  dest="$dir/$(basename "$f")"
  if [ -e "$dest" ]; then
    cmp -s "$f" "$dest" || die "$dest exists and differs from $f. A published package never changes: build a new release (a new version or release number) instead."
    say "already in $CHANNEL: $(basename "$f")"
  else
    cp "$f" "$dest"; say "added to $CHANNEL: $(basename "$f")"
  fi
done

for dir in "$REPO/$CHANNEL"/el9/*/; do
  dir="${dir%/}"
  # Every package in the tree must carry the same key's signature.
  for f in "$dir"/*.rpm; do signed "$f" || die "$f is not signed by $(fmt_fpr "$EXPECT"); refusing to publish a tree that mixes keys"; done
  # Keep the newest REPO_KEEP versions.
  mapfile -t all < <(for f in "$dir"/oxpanel-daemon-*.rpm; do printf '%s %s\n' "$(rpm -qp --qf '%{VERSION}-%{RELEASE}' "$f" 2>/dev/null)" "$f"; done | sort -V -k1,1 | awk '{print $2}')
  n="${#all[@]}"
  if [ "$n" -gt "$KEEP" ]; then
    for f in "${all[@]:0:$((n - KEEP))}"; do rm -f "$f"; say "pruned (more than $KEEP versions in $CHANNEL): $(basename "$f")"; done
  fi
  # ---- 4. metadata; its signature is stale now
  createrepo_c --quiet --update --checksum sha256 "$dir" || die "createrepo_c failed in $dir"
  rm -f "$dir/repodata/repomd.xml.asc"
  [ -s "$dir/repodata/repomd.xml" ] || die "createrepo_c wrote no repomd.xml in $dir"
done

# ---- 5. the installer, the key, the version file, GitHub Pages
install -m 0644 "$REL/install.sh" "$REPO/$CHANNEL/install.sh"; rm -f "$REPO/$CHANNEL/install.sh.asc"
if [ "$CHANNEL" = stable ]; then install -m 0644 "$REL/install.sh" "$REPO/install.sh"; rm -f "$REPO/install.sh.asc"; fi
install -m 0644 "$REL/RPM-GPG-KEY-oxpanel" "$REPO/RPM-GPG-KEY-oxpanel"
: >"$REPO/.nojekyll"
if [ "$DOMAIN" = none ]; then rm -f "$REPO/CNAME"; else printf '%s\n' "$DOMAIN" >"$REPO/CNAME"; fi
versions="$(for f in "$REPO/$CHANNEL"/el9/*/oxpanel-daemon-*.rpm; do rpm -qp --qf '%{VERSION}-%{RELEASE}\n' "$f" 2>/dev/null; done | sort -uV)"
newest="$(printf '%s\n' "$versions" | tail -1)"
inst="$(sed -n 's/^INSTALLER_VERSION="\(.*\)"/\1/p' "$REL/install.sh")"
{
  printf '{\n  "channel": "%s",\n  "engine": "%s",\n  "versions": [%s],\n  "installer": "%s",\n  "updated": "%s"\n}\n' \
    "$CHANNEL" "$newest" "$(printf '%s\n' "$versions" | sed 's/.*/"&"/' | paste -sd, - | sed 's/,/, /g')" "$inst" "$(date -u +%FT%TZ)"
} >"$REPO/$CHANNEL/latest.json"
rm -f "$REPO/$CHANNEL/latest.json.asc"

big="$(find "$REPO" -type f -size +95M | head -1)"
[ -z "$big" ] || die "$big is larger than GitHub Pages allows for one file (100 MB)"
total="$(du -sm "$REPO" | cut -f1)"
[ "$total" -lt 900 ] || say "WARNING: the tree is ${total} MB; GitHub Pages publishes at most about 1 GB (lower REPO_KEEP)"
say "$CHANNEL now offers: $(printf '%s\n' "$versions" | paste -sd' ' -) (newest $newest); tree ${total} MB in $REPO"
say "next: make sign-repo (on the key holder's machine), then publish $REPO as it is (docs/RELEASING.md)"
