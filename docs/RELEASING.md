# Releasing OxPanel

How a release is made: the engine (this repository, Apache-2.0) and the panel
(the console repository, proprietary) are released together, as one bundle.
Nothing here pushes, tags or uploads by itself; every step is run by hand.

## 1. Gates

Run every gate on the exact commits that will be tagged, and keep the results.
A gate that cannot be made green is a reason not to release, never a reason to
weaken a check.

Engine (this repository):

| Gate | Command | What it proves |
|---|---|---|
| Static and unit | `make check` | fmt, clippy pedantic `-D warnings`, tests, cargo-deny, traceability, shellcheck of `install.sh` |
| Integration | `make integration` | the RPM's files in a systemd container: every RPC end to end, Nginx, PHP, apps, ACME against a local Pebble |
| Real host | `INSTALL=rpm make acceptance` | an AlmaLinux 9 VM with SELinux enforcing: install, quotas, mail, integration on the host, SELinux (zero AVC denials), sandbox, resume, reboot, soak, attacks, performance |
| Installer | `INSTALL=installer VM_MEM=4096 make acceptance` | `install.sh` from the release bundle, all options (phase 17), uninstall |
| Upgrade | `INSTALL=upgrade OLD_REF=<previous tag> make acceptance` | the previous release installed by hand, then upgraded by `install.sh`; tenants, sites, mail and limits survive |
| Upgrade with the panel | `INSTALL=upgrade OLD_REF=<previous tag> PANEL_RPM=<new panel RPM> OLD_PANEL_RPM=<previous panel RPM> make acceptance` | the same, with the panel upgraded by the bundle (and a panel certificate installed by hand before) |
| Product | `INSTALL=product VM_MEM=4096 PANEL_RPM=<panel RPM> make acceptance` | engine and panel installed by `install.sh`, the product driven through the panel's HTTPS API (phase 25) |
| Repository tools | `make test-repo-tools` | `make sign`, `make repo`, `make sign-repo` with throwaway keys: refusals, channels, pruning, dnf reading the result |
| Repository | `INSTALL=repo VM_MEM=4096 PANEL_RPM=<new panel> OLD_PANEL_RPM=<previous panel> make acceptance` | refusals of a bad repository, the one-line install with a panel from a file, `oxpanel-update` (engine, then panel), rollback |
| The panel added later | `INSTALL=repo-panel-later VM_MEM=4096 PANEL_RPM=<panel RPM> make acceptance` (and `PANEL_LATER_ROUTE=B`, `C`) | an engine-only server from the repository (email, fail2ban, the database browser added later with `/usr/share/oxpanel/install.sh --only db-browser`), then the panel added by `oxpanel-update --panel-rpm` (B: the package's `install.sh`, C: the hosted installer with `--update`); unsigned and other-key panels refused; the administrator signs in; repeats change nothing |
| Switch to the repository | `INSTALL=repo-upgrade OLD_REF=<previous tag> make acceptance` (and `OLD_FROM=repo`) | a server of the previous release moved to the repository and updated |

Each acceptance run writes `dist/acceptance/<UTC time>/report.md` (phases,
counts, AVC denials) with the logs beside it; `dist/acceptance/latest` points at
the newest. Only one acceptance VM can exist at a time.

Panel (console repository): its `make check`, `make e2e`, `make ui-check`,
`make ui-e2e`, `make setup-test`, `make shellcheck`, `make rpm`, `make rpmlint`
and the UI bundle budgets.

## 2. Verify before tagging

- The versions agree: `Cargo.toml` (`workspace.package.version`),
  `packaging/oxpanel-daemon.spec`, `INSTALLER_VERSION` in `install.sh`, the
  version in `docs/FEATURES.md` and `docs/HANDBOOK.md`; the panel's spec
  requires the engine version it was tested with (`Requires: oxpanel-daemon >= …`).
- `docs/HANDBOOK.md` has the upgrade notes for this version (section 12).
- The working trees are clean and the gate reports name these commits.

## 3. Tag both repositories

Fast-forward each repository's `main` to the tested commit (no merge commit,
so the tag is on exactly what was tested), then tag it:

```sh
git checkout main && git merge --ff-only <tested branch>
git tag -a vX.Y.Z -m "OxPanel engine X.Y.Z"
```

The panel gets its own tag (its own version) in the console repository.

## 4. The bundle

```sh
make dist PANEL_RPM=/path/to/oxpanel-panel-<version>.el9.x86_64.rpm
make sign                    # on the key holder's machine (docs/SIGNING.md)
cd dist/release && sha256sum -c SHA256SUMS && gpg --verify SHA256SUMS.asc SHA256SUMS
```

`make dist` collects in `dist/release/` the engine RPM, the panel RPM,
`install.sh`, the handbook, the licence, `README.txt`, the release key's public
half (`RPM-GPG-KEY-oxpanel`) and `SHA256SUMS` over all of them. `make sign`
signs both packages (every `oxpanel-*.rpm` in the bundle) with the release key,
writes `SHA256SUMS` again and signs it (`SHA256SUMS.asc`). From engine 0.5.0 on,
`install.sh` refuses an unsigned package unless it is run with
`--allow-unsigned`, so a bundle is signed before it leaves the build machine.
`make sign` refuses a folder whose packages or `SHA256SUMS.asc` were already
signed by another key (for example a test key): start again from `make dist`.

The panel RPM is **not published** while the console is private: the bundle with
the panel goes only to hosts the operator installs. A public engine release is
the bundle without `PANEL_RPM` (or the engine RPM with `install.sh`).

## 5. The repository (what servers install and update from)

The repository is a folder of static files, `dist/repo/`, published as it is
at `https://repo.oxpanel.io/` (GitHub Pages: a git repository whose content is
the site). It carries **the engine only**: the panel is proprietary and is
never put in it (`make repo` refuses a release folder that holds
`oxpanel-panel-*.rpm`, unless `REPO_PANEL=skip` says to leave it out).

`dist/repo/` is the master copy: keep it between releases. If it is not on this
machine (a new machine, after `make clean`), take it back from the published
site first: clone the Pages repository and copy its content to `dist/repo/`.

The exact steps for a release, after the gates (§1) and the tag (§3):

```sh
# 1. Build and sign the release folder.
make dist                                   # (made with PANEL_RPM=… for your own servers? then add
make sign                                   #  REPO_PANEL=skip to every make repo below)

# 2. Add it to the testing channel, sign the repository, publish, try it.
make repo CHANNEL=testing                   # podman; adds the engine to dist/repo/testing/el9/x86_64/
make sign-repo                              # key holder's machine; signs repomd.xml, install.sh, latest.json
#    publish (step 4), then on a test server:
#    curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- --channel testing
#    or, on a test server already installed:  sudo oxpanel-update --channel testing

# 3. When it is good: the same signed release into stable.
make repo                                   # CHANNEL=stable is the default
make sign-repo

# 4. Publish: copy the folder into the Pages repository and push it.
rsync -a --delete --exclude .git dist/repo/ ~/oxpanel-repo-site/
cd ~/oxpanel-repo-site && git add -A && git commit -m "OxPanel engine X.Y.Z" && git push
```

What `make repo` does (`scripts/make-repo.sh`): checks that the release folder is
signed by the release key (its `SHA256SUMS.asc`, and every package in an rpm
database that holds only that key), copies the engine package into
`<channel>/el9/x86_64/` next to the earlier ones (a package already published
under the same name must be identical), keeps the newest five versions of the
channel (`REPO_KEEP=5`; older ones are deleted, and it says which), rebuilds the
metadata (`createrepo_c`), puts the release's `install.sh` in the channel (and,
for stable, at the top), the public key at the top, a `latest.json`
(`{"channel", "engine", "versions", "installer", "updated"}`, for programs),
`.nojekyll` and `CNAME` (`repo.oxpanel.io`; `OXPANEL_REPO_DOMAIN` changes it).
The old metadata signatures are removed: they no longer match.

What `make sign-repo` does (`scripts/sign-repo.sh`, on the key holder's machine,
never in podman, never in CI): the same key checks as `make sign`; it refuses
when a package in the tree is not signed by the release key or a signature file
in the tree was made by another key; then signs every `repodata/repomd.xml`,
every `install.sh` and every `latest.json` (`.asc` beside each) and checks each
signature against the public key alone. Its last lines print the fingerprint it
signed with: compare it with the one in `docs/SIGNING.md`.

**What the published folder looks like** (about 7 MB per engine version; with
five versions in each of two channels about 70 MB, far below Pages' 1 GB; no
file is near Pages' 100 MB limit, and `make repo` refuses one that is):

```
CNAME  .nojekyll  RPM-GPG-KEY-oxpanel  install.sh  install.sh.asc
stable/   install.sh(.asc)  latest.json(.asc)  el9/x86_64/*.rpm  el9/x86_64/repodata/  (repomd.xml.asc inside)
testing/  the same
```

Notes on GitHub Pages:

- It serves files only: dnf needs nothing else (no directory listings).
- It cannot redirect, so `https://oxpanel.io/install.sh` cannot point at the
  repository's copy. The documented address is
  `https://repo.oxpanel.io/install.sh`; if the landing page should offer
  `https://oxpanel.io/install.sh` too, copy `dist/repo/install.sh` and
  `dist/repo/install.sh.asc` there at every release.
- Its cache keeps files up to about ten minutes: right after a push a server may
  see the new `repomd.xml` with the old signature and refuse it ("not signed by
  the OxPanel release key"). Wait ten minutes before announcing a release.
- Every push keeps the old packages in the git history. When the Pages
  repository grows large (GitHub recommends under 1 GB), publish from a fresh
  history (`git checkout --orphan new && git add -A && git commit && git push -f`).
- Pages cannot ask for a login, so a repository for the panel that needs one
  (`--panel-repo-url` with credentials, a later option) would need another host.

## 6. Upgrading a server

From the repository (0.5.1 and later): `sudo oxpanel-update` on the server
(`docs/HANDBOOK.md` §12.1); with a new panel file:
`sudo oxpanel-update --panel-rpm /path/oxpanel-panel-<version>.rpm`.

From a folder: copy the new bundle to the server and run its `install.sh`
**with the same options the server was installed with** (an answers file keeps
them):

```sh
sudo ./install.sh --yes <the same options as before>
```

The installer upgrades the engine and, when the bundle has a newer one, the
panel, keeps every record and setting, and says what it changed
(`RESULT: ok changes=N`). Read the version's upgrade notes in
`docs/HANDBOOK.md` section 12 first.

## 7. Build environment

The host needs no toolchain: everything builds in podman containers.

| Variable | Meaning |
|---|---|
| `OXPANEL_DEV_IMAGE` | the build/test image (`tests-integration/Containerfile`) |
| `OXPANEL_TARGET_VOLUME` | the cargo target volume of this tree |
| `OXPANEL_OLD_TARGET_VOLUME` | the target volume `make rpm-old` uses for the previous release |
| `OXPANEL_RIG_IMAGE` | the acceptance rig image (`tests-acceptance/Containerfile`) |

The acceptance rig also reads `INSTALL`, `PHASES`, `KEEP`, `CONTINUE`,
`ROOTFS`, `VM_MEM`, `VM_CPUS`, `OLD_REF`, `OLD_FROM`, `PANEL_RPM` and
`OLD_PANEL_RPM` (see `scripts/acceptance.sh`). It builds and test-signs in
folders of its own (`dist/acceptance-*`), never in `dist/release` or
`dist/repo`.
