#!/usr/bin/env bash
# Build the oxpanel-daemon RPM from the current working tree (uncommitted changes
# included). Runs inside the AlmaLinux 9 dev container; invoked by `make rpm`.
# Test builds (the acceptance rig): OXPANEL_RPM_RELEASE=2 builds release 2 of
# the same version, OXPANEL_RPM_OUT=dist/<folder> puts it elsewhere.
set -euo pipefail
WORK=/work
VER="$(sed -n 's/^version = "\(.*\)"/\1/p' "$WORK/Cargo.toml" | head -1)"
SPEC_VER="$(sed -n 's/^Version:\s*//p' "$WORK/packaging/oxpanel-daemon.spec")"
[ "$VER" = "$SPEC_VER" ] || { echo "version mismatch: Cargo.toml=$VER spec=$SPEC_VER" >&2; exit 1; }

TOP=/work/target/rpmbuild
rm -rf "$TOP"; mkdir -p "$TOP"/{SOURCES,SPECS,BUILD,BUILDROOT,RPMS,SRPMS}
tar -C "$WORK" --exclude=./target --exclude=./.git --exclude=./dist \
    --transform "s,^\./,oxpanel-$VER/," -czf "$TOP/SOURCES/oxpanel-daemon-$VER.tar.gz" .
# A test build with another release number carries an installer that differs
# by one comment line, so that an update to it hands over to "the new
# package's installer" as a real new version would.
if [ -n "${OXPANEL_RPM_RELEASE:-}" ]; then
  X="$(mktemp -d)"; tar -C "$X" -xzf "$TOP/SOURCES/oxpanel-daemon-$VER.tar.gz"
  printf '\n# test build: release %s (scripts/build-rpm.sh OXPANEL_RPM_RELEASE)\n' "$OXPANEL_RPM_RELEASE" >>"$X/oxpanel-$VER/install.sh"
  tar -C "$X" -czf "$TOP/SOURCES/oxpanel-daemon-$VER.tar.gz" "oxpanel-$VER"; rm -rf "$X"
fi
cp "$WORK/packaging/oxpanel-daemon.spec" "$TOP/SPECS/"
RELDEF=()
if [ -n "${OXPANEL_RPM_RELEASE:-}" ]; then RELDEF=(--define "oxpanel_release $OXPANEL_RPM_RELEASE"); fi
rpmbuild --define "_topdir $TOP" "${RELDEF[@]}" -bb "$TOP/SPECS/oxpanel-daemon.spec" > "$TOP/rpmbuild.log" 2>&1 \
    || { tail -40 "$TOP/rpmbuild.log" >&2; exit 1; }
OUT="$WORK/${OXPANEL_RPM_OUT:-dist/rpms}"
mkdir -p "$OUT"
rm -f "$OUT"/oxpanel-daemon-*.rpm
cp "$TOP"/RPMS/x86_64/oxpanel-daemon-*.rpm "$OUT/"
ls -1 "$OUT/"
