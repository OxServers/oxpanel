#!/usr/bin/env bash
# Collect a release into dist/release/: the engine RPM, install.sh, the handbook,
# the release key's public half and a SHA256SUMS file over all of them. Nothing
# is tagged, signed or uploaded: `make sign` (scripts/sign-dist.sh) signs the
# bundle afterwards, on the key holder's machine. Run by `make dist` after
# `make rpm` (host side; needs only coreutils).
#
# OXPANEL_RELEASE_DIR: another folder than dist/release (the acceptance rig
# builds its own in dist/acceptance-release, so a test run never replaces a
# release that was signed with the real key).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
VER="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
SPEC_VER="$(sed -n 's/^Version:[[:space:]]*//p' packaging/oxpanel-daemon.spec)"
INST_VER="$(sed -n 's/^INSTALLER_VERSION="\(.*\)"/\1/p' install.sh)"
[ "$VER" = "$SPEC_VER" ] || { echo "version mismatch: Cargo.toml=$VER spec=$SPEC_VER" >&2; exit 1; }
[ "$VER" = "$INST_VER" ] || { echo "version mismatch: Cargo.toml=$VER install.sh=$INST_VER" >&2; exit 1; }

# The release key built into install.sh must be the one shipped beside it.
KEYFILE=packaging/RPM-GPG-KEY-oxpanel
[ -r "$KEYFILE" ] || { echo "$KEYFILE is missing" >&2; exit 1; }
diff -q <(sed -n '/^-----BEGIN PGP PUBLIC KEY BLOCK-----$/,/^-----END PGP PUBLIC KEY BLOCK-----$/p' install.sh) "$KEYFILE" >/dev/null \
  || { echo "the release key built into install.sh (release_key_embedded) differs from $KEYFILE" >&2; exit 1; }

RPM="$(find dist/rpms -maxdepth 1 -name "oxpanel-daemon-$VER-*.rpm" ! -name '*debuginfo*' ! -name '*debugsource*' ! -name '*.src.rpm' | sort -V | tail -1)"
[ -n "$RPM" ] || { echo "no oxpanel-daemon-$VER RPM in dist/rpms (run make rpm)" >&2; exit 1; }

REL="${OXPANEL_RELEASE_DIR:-dist/release}"
case "$REL" in ""|/|.|..) echo "OXPANEL_RELEASE_DIR=$REL is not a release folder" >&2; exit 1;; esac
rm -rf "$REL"; mkdir -p "$REL"
cp "$RPM" "$REL/"
# The panel is a separate, proprietary product: it is never built from or kept
# in this repository. A bundle that includes it is assembled by naming its RPM
# (built in the panel's own repository): make dist PANEL_RPM=/path/oxpanel-panel-X.rpm
# install.sh then installs it by itself (--no-panel: not).
PANEL_NOTE=""
if [ -n "${PANEL_RPM:-}" ]; then
  [ -f "$PANEL_RPM" ] || { echo "PANEL_RPM=$PANEL_RPM: no such file" >&2; exit 1; }
  case "$(basename "$PANEL_RPM")" in oxpanel-panel-[0-9]*.rpm) ;; *) echo "PANEL_RPM must be an oxpanel-panel-<version>.rpm" >&2; exit 1;; esac
  cp "$PANEL_RPM" "$REL/"
  PANEL_NOTE="
This bundle includes the OxPanel panel ($(basename "$PANEL_RPM"), proprietary,
not covered by LICENSE): install.sh installs it, serves it over HTTPS on port
8443 and prints its first administrator's one-time password. --no-panel skips it."
fi
install -m 0755 install.sh "$REL/install.sh"
cp docs/HANDBOOK.md "$REL/HANDBOOK.md"
cp LICENSE "$REL/LICENSE"
cp "$KEYFILE" "$REL/RPM-GPG-KEY-oxpanel"
cat >"$REL/README.txt" <<EOF
OxPanel engine $VER

  sudo ./install.sh            interactive installer for a fresh AlmaLinux 9 host
  sudo ./install.sh --help     every option (unattended use, fail2ban, disk quotas, ...)

install.sh installs the RPM beside it and performs the host steps of
HANDBOOK.md section 3. Before it installs anything it checks that every
OxPanel package is signed by the OxPanel release key, fingerprint

  6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E

(also published at https://oxservers.com/keys/RPM-GPG-KEY-oxpanel), and that
SHA256SUMS.asc is a good signature of SHA256SUMS. To check by hand first:

  sha256sum -c SHA256SUMS
  gpg --import RPM-GPG-KEY-oxpanel && gpg --verify SHA256SUMS.asc SHA256SUMS
$PANEL_NOTE
EOF
(cd "$REL" && sha256sum -- * | grep -v ' SHA256SUMS$' | sort -k2 >SHA256SUMS && sha256sum -c --quiet SHA256SUMS)
echo "release $VER collected in $REL:"
ls -l "$REL"
