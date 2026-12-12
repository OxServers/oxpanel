#!/usr/bin/env bash
# Host side of `make acceptance`: checks KVM, builds images, builds the RPM when
# needed, and runs the acceptance driver inside the rig container.
#
#   make acceptance                      install from git (handbook §3.2) at the current branch
#   INSTALL=rpm make acceptance          build + install the RPM from the working tree
#   INSTALL=installer make acceptance    build the release (make dist) and run its install.sh unattended
#   INSTALL=product PANEL_RPM=… make acceptance   engine release + panel (phase 25 drives it)
#   INSTALL=upgrade OLD_REF=v0.3.1 PANEL_RPM=… OLD_PANEL_RPM=… make acceptance   also old panel -> new panel
#   INSTALL=upgrade make acceptance      hand-install the 0.2.0 RPM (OLD_REF, default v0.2.0), create
#                                        tenants and sites, then upgrade with the release's install.sh
#   ROOTFS=ext4 INSTALL=installer make acceptance   the VM's root (holding /home) becomes ext4 first
#                                        (phase 05), the commonest VPS layout; phase 14 proves disk limits there
#   INSTALL=repo PANEL_RPM=… OLD_PANEL_RPM=… make acceptance   the signed repository (served over HTTPS in
#                                        the VM): refusals, the one-line install with a panel from a file,
#                                        oxpanel-update (engine, then a newer panel file), rollback
#   INSTALL=repo-upgrade OLD_REF=v0.5.0 [OLD_FROM=bundle|repo] make acceptance   the old release from its
#                                        bundle (or, OLD_FROM=repo, by its own install.sh --repo-url), then
#                                        switched to the repository and updated with oxpanel-update
#   INSTALL=repo-panel-later PANEL_RPM=… [PANEL_LATER_ROUTE=A|B|C] make acceptance   an engine-only server
#                                        from the repository (email, fail2ban; the database browser added
#                                        later), then the panel added later: A oxpanel-update --panel-rpm,
#                                        B the package's install.sh --panel-rpm, C the hosted installer
#                                        --update --panel-rpm (the route named first, the others repeat it)
#   KEEP=1 make acceptance               leave the VM running afterwards
#   PHASES="30 60" SOAK_N=50 GIT_REF=<branch|sha> TARGET=user@host I_UNDERSTAND=1 …
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RIG="${OXPANEL_RIG_IMAGE:-localhost/oxpanel-rig:alma9}"
DEV="${OXPANEL_DEV_IMAGE:-localhost/oxpanel-dev:alma9}"
export ROOTFS="${ROOTFS:-xfs}" INSTALL="${INSTALL:-git}" KEEP="${KEEP:-0}" ACCEL="${ACCEL:-kvm}" TARGET="${TARGET:-}" CONTINUE="${CONTINUE:-0}"
case "${ROOTFS:-xfs}:${INSTALL:-git}" in
  # The ext4 root (phase 05 makes it, phase 14 proves disk limits on it, phase 60 across a reboot).
  ext4:installer) DEFAULT_PHASES="05 10 14 20 30 60 95";;
  ext4:upgrade) DEFAULT_PHASES="05 10 12 14 20 30 60";;
  ext4:*) DEFAULT_PHASES="05 10 14 20 30 60";;
esac
case "${ROOTFS:-xfs}:${INSTALL:-git}" in
  ext4:*) ;;
  *:installer) DEFAULT_PHASES="09 10 15 16 17 18 19 21 20 22 23 24 26 30 35 36 37 40 50 60 70 80 90 95";;
  *:upgrade) DEFAULT_PHASES="10 12 18 21 20 30";;
  *:product) DEFAULT_PHASES="10 25 20 30 60 95";;
  *:repo) DEFAULT_PHASES="08 10 13";;   # 13 ends with --uninstall
  *:repo-upgrade) DEFAULT_PHASES="10 13 30";;
  *:repo-panel-later) DEFAULT_PHASES="10 27 30";;
  *) DEFAULT_PHASES="10 15 18 19 21 20 22 23 24 26 30 35 36 37 40 50 60 70 80 90";;
esac
export PHASES="${PHASES:-$DEFAULT_PHASES}" SOAK_N="${SOAK_N:-20}" I_UNDERSTAND="${I_UNDERSTAND:-0}" REFRESH_IMAGE="${REFRESH_IMAGE:-0}"
export GIT_URL="${GIT_URL:-}" GIT_REF="${GIT_REF:-}" VM_CPUS="${VM_CPUS:-}" VM_MEM="${VM_MEM:-}" OLD_FROM="${OLD_FROM:-bundle}"
export PANEL_LATER_ROUTE="${PANEL_LATER_ROUTE:-A}"
export PHASE_TIMEOUT="${PHASE_TIMEOUT:-900}" INSTALL_TIMEOUT="${INSTALL_TIMEOUT:-2400}" PRODUCT_TIMEOUT="${PRODUCT_TIMEOUT:-1800}" TARGET_PORT="${TARGET_PORT:-22}"
say() { echo "[acceptance] $*" >&2; }
# The rig builds and test-signs its release in a folder of its own: dist/release
# may hold a release signed with the real key, which a test run must not touch.
REL="$ROOT/dist/acceptance-release"; export OXPANEL_RELEASE_DIR="$REL"
die() { say "ERROR: $*"; exit 2; }

if [ -z "$TARGET" ] && [ "$ACCEL" = kvm ]; then
  [ -e /dev/kvm ] || die "/dev/kvm not found: enable virtualisation in the BIOS/hypervisor, or run with ACCEL=tcg (slow) or TARGET=user@host"
  { [ -r /dev/kvm ] && [ -w /dev/kvm ]; } || die "/dev/kvm is not readable/writable by $(id -un): add yourself to the kvm group or chmod 666 /dev/kvm"
fi
command -v podman >/dev/null || die "podman is required"
podman image exists "$RIG" || { say "building rig image $RIG"; podman build -t "$RIG" -f "$ROOT/tests-acceptance/Containerfile" "$ROOT/tests-acceptance" >/dev/null; }

case "$INSTALL" in
  rpm)
    if [ -n "${RPM:-}" ]; then mkdir -p "$ROOT/dist/rpms"; cp -f "$RPM" "$ROOT/dist/rpms/"; else
      podman image exists "$DEV" || { say "building dev image $DEV"; podman build -t "$DEV" -f "$ROOT/tests-integration/Containerfile" "$ROOT/tests-integration" >/dev/null; }
      say "building RPM from the working tree"; (cd "$ROOT" && ./scripts/dev.sh ./scripts/build-rpm.sh >/dev/null)
    fi
    say "RPM: $(ls "$ROOT"/dist/rpms/oxpanel-daemon-[0-9]*.rpm | grep -vE 'debuginfo|debugsource' | xargs -n1 basename)";;
  installer|upgrade)
    podman image exists "$DEV" || { say "building dev image $DEV"; podman build -t "$DEV" -f "$ROOT/tests-integration/Containerfile" "$ROOT/tests-integration" >/dev/null; }
    say "building the release (make dist) from the working tree"
    # INSTALL=upgrade with PANEL_RPM=… and OLD_PANEL_RPM=… (and OLD_REF=v0.3.1):
    # the old engine gets the old panel, the release bundles the new one, and
    # phase 12 upgrades both as the operator would (the owner's host: a
    # certificate copied onto the panel by hand, a cron job repeating it).
    rm -rf "$ROOT/dist/old-panel"
    if [ "$INSTALL" = upgrade ] && [ -n "${OLD_PANEL_RPM:-}" ]; then
      [ -f "$OLD_PANEL_RPM" ] && [ -f "${PANEL_RPM:-}" ] || die "OLD_PANEL_RPM needs PANEL_RPM too, both existing files"
      mkdir -p "$ROOT/dist/old-panel"; cp -f "$OLD_PANEL_RPM" "$ROOT/dist/old-panel/"
      say "old panel: $(basename "$OLD_PANEL_RPM"); new panel in the release: $(basename "$PANEL_RPM")"
    fi
    (cd "$ROOT" && ./scripts/dev.sh ./scripts/build-rpm.sh >/dev/null && PANEL_RPM="${PANEL_RPM:-}" OXPANEL_RELEASE_DIR="$REL" ./scripts/make-dist.sh >/dev/null)
    if [ "$INSTALL" = upgrade ]; then say "building the old RPM (${OLD_REF:-v0.2.0})"; (cd "$ROOT" && ./scripts/build-old-rpm.sh "${OLD_REF:-v0.2.0}" >/dev/null); fi
    say "release: $(cd "$REL" && ls | tr '\n' ' ')";;
  product)
    # The whole product: the engine release plus the (proprietary) panel RPM,
    # built in the panel's own repository and named here; nothing of it is kept
    # in this repository.
    [ -n "${PANEL_RPM:-}" ] && [ -f "$PANEL_RPM" ] || die "INSTALL=product needs PANEL_RPM=/path/to/oxpanel-panel-<version>.rpm (make rpm in the panel's repository)"
    podman image exists "$DEV" || { say "building dev image $DEV"; podman build -t "$DEV" -f "$ROOT/tests-integration/Containerfile" "$ROOT/tests-integration" >/dev/null; }
    say "building the release with the panel (make dist PANEL_RPM=...) from the working tree"
    (cd "$ROOT" && ./scripts/dev.sh ./scripts/build-rpm.sh >/dev/null && PANEL_RPM="$PANEL_RPM" OXPANEL_RELEASE_DIR="$REL" ./scripts/make-dist.sh >/dev/null)
    say "release: $(cd "$REL" && ls | tr '\n' ' ')";;
  repo|repo-upgrade|repo-panel-later)
    # The repository: the release under test (0.5.5-1), the same version as
    # release 2 (what an update brings), the previous release (OLD_REF), signed
    # and arranged into repository states by scripts/test-sign-repo.sh.
    podman image exists "$DEV" || { say "building dev image $DEV"; podman build -t "$DEV" -f "$ROOT/tests-integration/Containerfile" "$ROOT/tests-integration" >/dev/null; }
    "$ROOT/scripts/dev.sh" sh -c 'command -v createrepo_c' >/dev/null || die "the dev image $DEV has no createrepo_c: make image (OXPANEL_DEV_IMAGE=$DEV)"
    say "building the release (make dist) and release 2 of the same version from the working tree"
    # Engine only: the panel never goes into the repository (it comes from a file).
    (cd "$ROOT" && ./scripts/dev.sh ./scripts/build-rpm.sh >/dev/null && PANEL_RPM= ./scripts/make-dist.sh >/dev/null)
    (cd "$ROOT" && ./scripts/dev.sh env OXPANEL_RPM_RELEASE=2 OXPANEL_RPM_OUT=dist/acceptance-next ./scripts/build-rpm.sh >/dev/null)
    say "building the old RPM (${OLD_REF:-v0.5.0})"; (cd "$ROOT" && ./scripts/build-old-rpm.sh "${OLD_REF:-v0.5.0}" >/dev/null)
    rm -rf "$ROOT/dist/acceptance-panels"
    if [ "$INSTALL" = repo-panel-later ]; then
      # One panel, added later to the engine-only server (phase 27); signed here,
      # and also kept unsigned and signed by another key (both must be refused).
      [ -n "${PANEL_RPM:-}" ] && [ -f "$PANEL_RPM" ] || die "INSTALL=repo-panel-later needs PANEL_RPM=/path/to/oxpanel-panel-<version>.rpm"
      case "$PANEL_LATER_ROUTE" in A|B|C) ;; *) die "PANEL_LATER_ROUTE must be A (oxpanel-update), B (the package's install.sh) or C (the hosted installer)";; esac
      mkdir -p "$ROOT/dist/acceptance-panels"; cp -f "$PANEL_RPM" "$ROOT/dist/acceptance-panels/new.rpm"
      say "panel added later (route $PANEL_LATER_ROUTE first): $(basename "$PANEL_RPM")"
    elif [ -n "${PANEL_RPM:-}" ]; then
      [ -f "$PANEL_RPM" ] && [ -f "${OLD_PANEL_RPM:-}" ] || die "INSTALL=$INSTALL with a panel needs PANEL_RPM and OLD_PANEL_RPM (the panel is updated from one file to the other)"
      mkdir -p "$ROOT/dist/acceptance-panels"; cp -f "$OLD_PANEL_RPM" "$ROOT/dist/acceptance-panels/old.rpm"; cp -f "$PANEL_RPM" "$ROOT/dist/acceptance-panels/new.rpm"
      say "panels (local files, never in the repository): $(basename "$OLD_PANEL_RPM") -> $(basename "$PANEL_RPM")"
    fi;;
  git)
    if [ -z "$GIT_REF" ]; then
      branch="$(git -C "$ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null || echo main)"
      [ "$branch" = HEAD ] && branch="$(git -C "$ROOT" rev-parse HEAD)"
      [ "$branch" = main ] || GIT_REF="$branch"   # main = the handbook's own clone line, unmodified
      export GIT_REF
    fi
    if [ -n "$(git -C "$ROOT" status --porcelain 2>/dev/null)" ]; then say "WARNING: the working tree has uncommitted changes; a git install tests what is on the remote, not this tree (use INSTALL=rpm for local changes)"; fi
    ref="${GIT_REF:-main}"; git -C "$ROOT" fetch -q origin 2>/dev/null || true
    if git -C "$ROOT" rev-parse -q --verify "origin/$ref" >/dev/null 2>&1 && ! git -C "$ROOT" merge-base --is-ancestor HEAD "origin/$ref" 2>/dev/null; then
      say "WARNING: local HEAD is not pushed to origin/$ref; the VM will test $(git -C "$ROOT" rev-parse --short "origin/$ref")"
    fi
    say "git install: ${GIT_URL:-https://github.com/OxServers/oxpanel.git} @ ${GIT_REF:-main}";;
  *) die "INSTALL must be git, rpm, installer, upgrade, product, repo, repo-upgrade or repo-panel-later";;
esac

# A release bundle is signed as a real one is, by scripts/sign-dist.sh, but with
# a throwaway key made for this run (scripts/test-sign-dist.sh, on this host:
# gnupg2 and rpm-sign). install.sh trusts that key only because the phases set
# OXPANEL_TEST_RELEASE_KEY_FPR, which it announces on every run.
export OXPANEL_TEST_RELEASE_KEY_FPR=""
case "$INSTALL" in
  installer|upgrade|product)
    say "signing the release with a throwaway test key (scripts/test-sign-dist.sh)"
    OXPANEL_TEST_RELEASE_KEY_FPR="$("$ROOT/scripts/test-sign-dist.sh" 2>"$ROOT/dist/test-sign.log" | tail -1)" \
      || { tail -20 "$ROOT/dist/test-sign.log" >&2; die "could not sign the release with a test key (see dist/test-sign.log)"; }
    say "release signed with test key $OXPANEL_TEST_RELEASE_KEY_FPR";;
  repo|repo-upgrade|repo-panel-later)
    say "signing the releases and the repository states with a throwaway test key (scripts/test-sign-repo.sh)"
    OXPANEL_TEST_RELEASE_KEY_FPR="$("$ROOT/scripts/test-sign-repo.sh" 2>"$ROOT/dist/test-sign.log" | tail -1)" \
      || { tail -20 "$ROOT/dist/test-sign.log" >&2; die "could not prepare the repository with a test key (see dist/test-sign.log)"; }
    say "repository signed with test key $OXPANEL_TEST_RELEASE_KEY_FPR";;
esac

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"; OUT="$ROOT/dist/acceptance/$STAMP"; mkdir -p "$OUT"; ln -sfn "$STAMP" "$ROOT/dist/acceptance/latest"
ARGS=(--security-opt label=disable -v "$ROOT:/work:ro" -v oxpanel-images:/cache -v "$OUT:/out"
      -e ROOTFS -e INSTALL -e KEEP -e ACCEL -e TARGET -e CONTINUE -e PHASES -e SOAK_N -e I_UNDERSTAND -e REFRESH_IMAGE
      -e GIT_URL -e GIT_REF -e VM_CPUS -e VM_MEM -e PHASE_TIMEOUT -e INSTALL_TIMEOUT -e PRODUCT_TIMEOUT -e TARGET_PORT
      -e OXPANEL_TEST_RELEASE_KEY_FPR -e OLD_FROM -e PANEL_LATER_ROUTE)
[ -z "$TARGET" ] && [ "$ACCEL" = kvm ] && ARGS+=(--device /dev/kvm)
if [ -n "${TARGET_KEY:-}" ]; then ARGS+=(-v "$TARGET_KEY:/target-key:ro" -e TARGET_KEY=/target-key); fi
say "run directory: dist/acceptance/$STAMP"
if [ "$KEEP" = 1 ] && [ -z "$TARGET" ]; then
  podman rm -f oxpanel-acceptance-vm >/dev/null 2>&1 || true
  # 8443: the panel's HTTPS port (INSTALL=product), for a browser on this machine;
  # 8444: the VM's port 443 (customers' sites and webmail over HTTPS).
  cid="$(podman run -d --name oxpanel-acceptance-vm -p 127.0.0.1:2222:2222 -p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443 -p 127.0.0.1:8444:8444 "${ARGS[@]}" "$RIG" /work/tests-acceptance/acceptance.sh)"
  podman logs -f "$cid" 2>&1 | sed '/^ACCEPTANCE_DONE/q'
  rc="$(cat "$OUT/exit-code" 2>/dev/null || echo 2)"
else
  set +e; podman run --rm --name "oxpanel-acceptance-$STAMP" "${ARGS[@]}" "$RIG" /work/tests-acceptance/acceptance.sh; rc=$?; set -e
fi
say "report: dist/acceptance/$STAMP/report.md (exit $rc)"
exit "$rc"
