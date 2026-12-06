# Install and update from a download server — design record (engine 0.5.1)

## Goal

Today a release is a folder (`make dist`, signed by `make sign`) copied to a
server by hand. This adds the standard route: a signed dnf repository served as
plain static files, a one-line install, and one update command. Hosting is the
owner's job; this repository produces the folder to publish and proves it on a
VM against a locally served copy.

Owner decisions this design follows (2026-12-06):

- The repository (and the landing page) are served by **GitHub Pages**: static
  files only, custom domain, HTTPS, no server-side logic, no logins, no
  redirects or headers we control, about 1 GB published at most, single files
  under 100 MB, publishing = pushing a folder to a git repository.
- The **panel stays off the public repository** for now: it is copied to the
  owner's servers by hand and installed with `install.sh --panel-rpm`. An
  engine from the repository plus a panel from a file is a supported, tested
  combination, updates included.

## Layout

`make repo` writes `dist/repo/`, which is published as it is (it is the
GitHub Pages site of `https://repo.oxpanel.io/`):

```
dist/repo/
  CNAME                      repo.oxpanel.io (GitHub Pages' custom domain)
  .nojekyll                  publish every file as it is (no Jekyll)
  RPM-GPG-KEY-oxpanel        the release key's public half (convenience: trust comes from the pin)
  install.sh  install.sh.asc the installer of the newest stable release, signed
  stable/
    install.sh  install.sh.asc
    latest.json latest.json.asc   {"channel","engine","versions","installer","updated"}
    el9/x86_64/
      oxpanel-daemon-0.5.1-1.el9.x86_64.rpm   (the newest REPO_KEEP versions)
      repodata/repomd.xml  repodata/repomd.xml.asc  repodata/<hash>-primary.xml.gz ...
  testing/
    (the same)
```

- **Channels.** `stable` is what servers use; `testing` exists so that a
  release can be installed on a test server (`install.sh --channel testing`)
  before it is added to `stable`. Promoting is adding the same signed release
  with `CHANNEL=stable`. Two fixed names; no other channel.
- **dnf base URL**: `<root>/<channel>/el9/$basearch/`. dnf reads
  `repodata/repomd.xml` and the files it names, so plain static hosting works:
  no directory listings, no rewrites, no headers.
- **Pruning.** Each channel keeps the newest `REPO_KEEP` versions (default 5);
  `make repo` deletes older packages and says which. An engine package is
  about 7 MB, so 5 versions × 2 channels is about 70 MB, far below Pages'
  1 GB, and every kept version stays available for a rollback. A file over
  95 MB is refused; a tree over 900 MB is warned about.
- **A published package never changes.** `make repo` refuses a package whose
  name is already in the tree with different content.
- **latest.json** is for programs (the panel may show "an update is
  available" later); it is signed, but dnf's metadata stays the authority.

## Tooling

| Step | Where | What |
|---|---|---|
| `make dist` | podman + host | unchanged: the release folder `dist/release/` |
| `make sign` | host, key holder | unchanged, plus: refuses a folder that already carries signatures by another key |
| `make repo` | podman (`createrepo_c`, now in the dev image) | checks the release is signed by the pinned key (SHA256SUMS.asc and every package, in an rpm database holding only that key), refuses a panel package unless `REPO_PANEL=skip`, adds the engine package to the channel, prunes, runs `createrepo_c --update`, removes the now stale `repomd.xml.asc`, copies `install.sh`, the key, `latest.json`, `.nojekyll`, `CNAME` |
| `make sign-repo` | host, key holder | the same key checks as `make sign` (shared in `scripts/sign-lib.sh`); refuses when any package in the tree is not signed by the key or a signature file was made by another key; signs every `repomd.xml`, `install.sh` and `latest.json` (detached, armoured `.asc`) and checks each |
| publish | owner | copy `dist/repo/` into the Pages repository and push (`docs/RELEASING.md`) |

`dist/repo/` is the master copy; the owner keeps it between releases (or
fetches the published tree first). Never automated, never in CI, the private
key never in podman: the same model as `make sign`. Tests use throwaway keys
only (`OXPANEL_TEST_RELEASE_KEY_FPR`), never the release key.

**Mixing keys is refused** by both `make sign` and `make sign-repo`: a package
or signature file signed by a key other than the one in use stops the run. The
acceptance rig builds and test-signs in `dist/acceptance-release/` (no longer
`dist/release/`), so a test run cannot replace a really signed release, and if
someone runs the release tools over a test-signed folder they stop.

## The one-line install

```
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash -s -- --mail --enable-epel ...
```

What it does: bash runs the hosted `install.sh`; with no package beside it
(piped, it looks nowhere), it installs from the repository:

1. Preflight, before any change: a private dnf configuration in the run's
   temporary folder (`reposdir`, `cachedir`, `logdir`, `persistdir` all there)
   with `repo_gpgcheck=1` against the **key built into install.sh** finds the
   newest (or `--to`) `oxpanel-daemon`, curl downloads it, its name and
   version must be what the metadata said, and it is checked like a bundle's
   package: `rpm -K` in an rpm database holding only the pinned key. An
   unsigned package from a repository is always refused (`--allow-unsigned`
   applies to local files only). Unreachable repository, metadata not signed
   by the key, changed metadata, a changed or unsigned package: the run stops
   here, nothing on the host changed.
2. The engine stage writes `/etc/pki/rpm-gpg/RPM-GPG-KEY-oxpanel` (from the
   script, never downloaded) and `/etc/yum.repos.d/oxpanel.repo`
   (`gpgcheck=1`, `repo_gpgcheck=1`, `gpgkey=file://...`, **`enabled=0`**, see
   updates) and installs **the very file it verified** with `dnf install`.
3. Every other stage as before.

The piped form is always unattended (no terminal on stdin), like `--yes`, and
the script is all functions with `main` called on its last line, so a
download cut short runs nothing. It closes its stdin before work starts, so no
command can swallow the rest of the script.

The careful form, documented in the handbook: download `install.sh`,
`install.sh.asc` and the key, compare the key's fingerprint with the one
published in README.md, `gpgv` the signature, then run the file (interactive).

The base URL: `--repo-url ROOT` (a mirror, a test server), else the
environment `OXPANEL_REPO_URL`, else what `/etc/yum.repos.d/oxpanel.repo`
recorded (so a mirror or the testing channel is kept by later updates), else
`https://repo.oxpanel.io`. `--channel stable|testing` likewise. `http://` is
accepted with a warning (signatures still protect the packages; HTTPS also
keeps a man in the middle from serving old, validly signed metadata).

GitHub Pages cannot redirect, so `https://oxpanel.io/install.sh` is only
possible as a copy of the same two files; the documented address is
`https://repo.oxpanel.io/install.sh`, the one place `make repo` writes.

## Updates

**What a plain `dnf upgrade oxpanel-daemon` would do.** The RPM's scriptlets
reload the SELinux module, relabel, run tmpfiles and restart the daemon, which
re-renders its configuration at start-up: the engine runs. What it does not do
is the installer's stages, and some releases need them (0.3.1's mail resolver
came from `install.sh --mail`; any future host-level change will too). So a
package-only upgrade can leave a host whose engine is new but whose host steps
are the old version's.

**Decision: one update command, and the repository is not enabled for dnf.**

- `oxpanel-update` (in the engine package, `/usr/sbin/oxpanel-update`) runs
  `/usr/share/oxpanel/install.sh --update --yes` (the installer is now in the
  package too). `--update`: requires an installed engine; uses the recorded
  repository; verifies the newest version as above (with the key pinned in
  the installer that is *already on the server*); installs it; then, if the
  package brought a different installer, **re-runs itself with the new
  installer**, which runs every stage. Package and host steps change together,
  every time.
- `oxpanel.repo` is written with `enabled=0`: `dnf upgrade`, `dnf-automatic`
  and any other unattended system update never touch OxPanel; the operating
  system keeps updating as usual. Nothing updates OxPanel by itself (no
  timer, no automatic updates); an administrator who wants that schedules
  `oxpanel-update` themselves.
- If someone upgrades by hand (`dnf --enablerepo=oxpanel upgrade`),
  `oxpanel-update` afterwards finishes the host steps; `oxpanel-update --check`
  says so (the installer's status file records the version it last finished).
- In update mode the installer **only maintains** what the host has: MariaDB,
  PHP and Node.js are taken from what the last run recorded
  (`/var/lib/oxpanel-installer/choices`), or, for hosts from 0.5.0 and older,
  from what is installed; an update never adds a component nobody asked for.
- `oxpanel-update --check` shows the installed and the newest versions and
  changes nothing. `oxpanel-update --to VERSION` installs a given version.

**Switching an existing server to the repository** (installed from a folder,
any version): run the hosted installer once with `--update`
(`curl ... | sudo bash -s -- --update`). Engine 0.5.0 has no `oxpanel-update`;
from 0.5.1 on, `oxpanel-update` is the command.

**Rollback** (`oxpanel-update --to 0.5.1-1`) works within one minor version
(0.5.x): records do not change format within it. Going back to an older minor
version is refused unless `--force`: a newer engine may have converted records
(as 0.3.1 converted 0.3.0's) that an older one misreads; restore a backup
instead. Below 0.5.1 the package has no `oxpanel-update`; to come back, the
hosted installer with `--update`.

## The panel

The public repository carries the engine only. `make repo` refuses a release
folder that holds `oxpanel-panel-*.rpm` unless `REPO_PANEL=skip` (leave it out).

Engine from the repository, panel from a file:

- install: `install.sh --panel-rpm /root/oxpanel-panel-0.6.0-1.el9.x86_64.rpm`
  (one-liner: `... | sudo bash -s -- --panel-rpm /path`), engine from the
  repository, the panel package checked against the pinned key as before;
- update: `oxpanel-update --panel-rpm /path/new-panel.rpm`: the engine first
  (from the repository), then the panel from the file, in one run;
- version requirements are checked in the preflight, before anything changes:
  the panel package's `Requires: oxpanel-daemon ...` against the engine version
  this run will leave (installed, or the target), and the installed panel's
  requirement against a new engine version. A mismatch stops the run with a
  message naming both versions and the order to follow.

**Later option, not built:** `--panel-repo-url` with credentials for a
repository that needs a login (dnf `username=`/`password=` in a root-only repo
file, credentials read from a root-only file, never the command line). GitHub
Pages cannot ask for a login, so that repository would need another host.

## Tests

- `make test-repo-tools` (host + podman, throwaway keys, tiny test packages):
  `make sign` mixing refusals, `make repo` refusals (unsigned release, panel
  package, changed published package), channels, pruning, `make sign-repo`
  (signatures checked with `gpgv`), its refusals (another key, unsigned
  package in the tree), dnf reading the signed tree and refusing changed or
  wrongly signed metadata.
- Acceptance `INSTALL=repo` (a fresh VM): the rig serves repository states
  over HTTPS from inside the VM (a local CA, a static file server without
  directory listings, like Pages): refusals first (changed `repomd.xml`,
  metadata signed by another key, a package changed after signing, an
  unsigned package, unreachable; each leaves packages, keys, repository files
  and units as they were), then the one-line install with a panel from a file,
  update by `oxpanel-update` (engine, then the panel from a newer file), a
  panel that needs a newer engine refused, rollback, uninstall.
- Acceptance `INSTALL=repo-upgrade OLD_REF=v0.5.0`: a 0.5.0 server installed
  from its bundle is switched to the repository by the hosted installer, then
  updated with `oxpanel-update`.

## Rejected

- Letting dnf update OxPanel with the system (`enabled=1`): an unattended
  `dnf upgrade` would change OxPanel without its host steps, and would be an
  automatic update nobody asked for.
- Running the installer from an RPM scriptlet: dnf holds its lock during
  scriptlets, and an installer run hidden inside a package transaction is hard
  to see and to recover from.
- Installing from the repository by package name (`dnf install oxpanel-daemon`)
  after checking a download: the file dnf fetches is not the file that was
  checked. The verified file is installed instead.
- `https://oxpanel.io/install.sh` as a redirect: GitHub Pages cannot redirect.
- The panel in the public repository: the owner's decision, for now.
