#!/usr/bin/env bash
# TEST ONLY. Build a tiny package with a given name, version and requirement,
# for the repository tool tests (scripts/test-repo-tools.sh) and the acceptance
# rig (a "panel" whose engine requirement cannot be met). It installs one text
# file and nothing else; it is never part of a release. Runs inside the dev
# container (rpmbuild):
#
#   scripts/build-fake-rpm.sh <name> <version> <release> <out dir> [<Requires>]
set -euo pipefail
NAME="$1" VER="$2" REL="$3" OUT="$4" REQ="${5:-}"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
mkdir -p "$T"/{SPECS,BUILD,RPMS,SRPMS,SOURCES,BUILDROOT} "$OUT"
{
  printf 'Name: %s\nVersion: %s\nRelease: %s%%{?dist}\nSummary: test package (not a real %s)\nLicense: Apache-2.0\nBuildArch: noarch\n' "$NAME" "$VER" "$REL" "$NAME"
  if [ -n "$REQ" ]; then printf 'Requires: %s\n' "$REQ"; fi
  printf '%%description\nA test package made by scripts/build-fake-rpm.sh. Never published.\n'
  printf '%%install\nmkdir -p %%{buildroot}/usr/share/oxpanel-test\necho %s-%s > %%{buildroot}/usr/share/oxpanel-test/%s\n' "$NAME" "$VER" "$NAME"
  printf '%%files\n/usr/share/oxpanel-test/%s\n' "$NAME"
} >"$T/SPECS/fake.spec"
rpmbuild --quiet --define "_topdir $T" -bb "$T/SPECS/fake.spec" >/dev/null 2>&1 || rpmbuild --define "_topdir $T" -bb "$T/SPECS/fake.spec"
cp "$T"/RPMS/noarch/*.rpm "$OUT/"
ls "$OUT"/"$NAME"-"$VER"-*.rpm
