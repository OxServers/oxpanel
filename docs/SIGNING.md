# Signing OxPanel packages

Every OxPanel release is signed with the OxPanel release key, and `install.sh`
installs only packages that this key signed.

| | |
|---|---|
| Key | `OxServers Packages <oxpackages@oxservers.com>`, RSA 4096, created 2026-12-02, expires 2029-12-01 |
| Fingerprint | `6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E` |
| rpm name once imported | `gpg-pubkey-ce547c3e-6b106f5e` |
| Public key | `packaging/RPM-GPG-KEY-oxpanel` in this repository, `RPM-GPG-KEY-oxpanel` in every release bundle, and `https://oxservers.com/keys/RPM-GPG-KEY-oxpanel` |

The fingerprint is also pinned in `install.sh` (`RELEASE_KEY_FPR`), which carries
a copy of the public key. A key that arrives in the same download as the packages
proves nothing on its own; the fingerprint has to come from a second place (this
file, the repository's README, or the company's web site).

Signing proves who built a package. The `SHA256SUMS` file only detects a damaged
download: anyone who can replace a package can replace that file too. That is why
`SHA256SUMS` is signed as well (`SHA256SUMS.asc`).

Signing is done by the person who holds the release key, on their own machine.
The private key never goes into a repository, a container image or a build
volume. `make sign` is the one release step that runs on the host and not in
podman, for that reason.

## What you need

- `gnupg2` and `rpm-sign` on the machine that signs:

  ```bash
  sudo dnf install gnupg2 rpm-sign
  ```

- The release key in your GnuPG keyring (`~/.gnupg`, or the directory in
  `GNUPGHOME`).
- The release bundle produced by `make dist` (`dist/release/`).

## One-time setup

### 1. Create the release key

This was done on 2026-12-02 (the key above). For a new key:

```bash
gpg --full-generate-key
```

Answer the questions as follows:

| Question | Answer |
|---|---|
| Kind of key | `RSA (sign only)` |
| Key size | `4096` |
| Expiry | `3y` (renew before it expires; see "Renewing the key") |
| Real name | `OxServers Packages` |
| Email | `oxpackages@oxservers.com` |
| Passphrase | a long one, stored in a password manager |

RSA 4096 is used because every rpm version on AlmaLinux 9 verifies it.

Note the key's fingerprint; you will publish it:

```bash
gpg --fingerprint "OxServers Packages"
```

### 2. Tell rpm which key to use

Put this line in `~/.rpmmacros` (the name must match the key exactly):

```
%_gpg_name OxServers Packages
```

`make sign` reads it from there. `OXPANEL_SIGN_KEY=<name or fingerprint>` on the
command line takes its place.

### 3. Export the public key and pin it

```bash
gpg --export --armor "OxServers Packages" > packaging/RPM-GPG-KEY-oxpanel
```

This file is public. For a new key, the fingerprint must also change in
`install.sh` (`RELEASE_KEY_FPR`), the copy of the key in `install.sh`
(`release_key_embedded`, the same text as the file), `README.md` and this file.
`make dist` refuses to build a bundle when the copy in `install.sh` differs from
`packaging/RPM-GPG-KEY-oxpanel`, and `make sign` refuses when the key you sign
with does not have the fingerprint pinned in `install.sh`.

### 4. Back up the private key

```bash
gpg --export-secret-keys --armor "OxServers Packages" > oxpanel-release-key.private.asc
gpg --gen-revoke "OxServers Packages" > oxpanel-release-key.revoke.asc
```

Store both files offline (for example on an encrypted USB drive kept away from
the signing machine), then delete them from the disk. Without the private key
you cannot sign an update that existing servers will accept. The revocation
certificate is what you publish if the key is ever stolen.

## Every release

```bash
make dist                    # or: make dist PANEL_RPM=/path/oxpanel-panel-X.rpm
make sign
```

`make dist` builds the engine RPM in podman and collects the bundle in
`dist/release/`: the RPM (and the panel RPM when given), `install.sh`,
`HANDBOOK.md`, `LICENSE`, `README.txt`, `RPM-GPG-KEY-oxpanel` and `SHA256SUMS`.

`make sign` (`scripts/sign-dist.sh`) then, on your machine:

1. finds the key (`%_gpg_name`, or `OXPANEL_SIGN_KEY`) and stops unless its
   fingerprint is the one pinned in `install.sh` and
   `packaging/RPM-GPG-KEY-oxpanel` is its public half;
2. signs every `oxpanel-*.rpm` in the bundle with `rpmsign --addsign`. gpg-agent
   asks for the passphrase (once, while the agent remembers it); the passphrase
   is never put on a command line;
3. checks each package against a clean rpm database that holds only the bundle's
   `RPM-GPG-KEY-oxpanel`, so the result does not depend on keys installed on your
   machine;
4. writes `SHA256SUMS` again (signing changes the package files) and signs it
   into `SHA256SUMS.asc`, then checks that signature the same way;
5. prints the fingerprint it signed with.

What you see at the end:

```
[sign] signing 2 package(s) with 6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E (OxServers Packages)
[sign]   oxpanel-daemon-0.5.0-1.el9.x86_64.rpm
[sign]   oxpanel-panel-0.5.0-1.el9.x86_64.rpm
[sign]   checked: dist/release/oxpanel-daemon-0.5.0-1.el9.x86_64.rpm: digests signatures OK
[sign]   checked: dist/release/oxpanel-panel-0.5.0-1.el9.x86_64.rpm: digests signatures OK
[sign]   checked: SHA256SUMS.asc, good signature
[sign] release in dist/release signed with:
[sign]   6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E
```

Compare the last line with the fingerprint at the top of this file. Any other
outcome is an error that says what is wrong, and nothing should be published.
Running `make sign` twice is harmless (an identical signature is not added twice).

To check a bundle by hand, for example after copying it somewhere:

```bash
cd dist/release
tmp=$(mktemp -d)
rpm --dbpath "$tmp" --import RPM-GPG-KEY-oxpanel
rpm --dbpath "$tmp" -K oxpanel-*.rpm        # each line: digests signatures OK
rm -rf "$tmp"
gpg --import RPM-GPG-KEY-oxpanel
gpg --verify SHA256SUMS.asc SHA256SUMS      # Good signature, the fingerprint above
sha256sum -c SHA256SUMS
```

### Publish

A bundle: copy the whole directory to the servers. The repository: `make repo`,
`make sign-repo` and the publishing steps in `docs/RELEASING.md` §5. The panel
package is proprietary: it must not be uploaded to the public engine repository
or to any public release page (`make repo` refuses it).

## What the person installing sees

`install.sh` checks every OxPanel package before it installs anything: the
engine RPM (given on the command line, or beside the script) and the panel RPM
(beside the script, or `--panel-rpm`). `--check` does the same checks and
changes nothing.

- The trusted key is the copy built into `install.sh`, with the pinned
  fingerprint. A `RPM-GPG-KEY-oxpanel` beside the script must be the same key
  (checked by fingerprint with gpg, or byte for byte without gpg); a replaced
  key file stops the run.
- Each package is checked with `rpm -K` against an rpm database of the
  installer's own that holds only that key. Keys the host already trusts do not
  count, and the host's rpm database is not changed.
- `SHA256SUMS.asc`, when present, must be a good signature of `SHA256SUMS` by
  the same key (checked with gpg in a keyring of its own). Then the package's
  line in `SHA256SUMS` is checked. Without gpg (it comes with dnf on AlmaLinux 9,
  so this is unusual) `SHA256SUMS.asc` is skipped with a warning; the packages'
  own signatures are still checked, by rpm.

A signed release:

```
[preflight] checking the host
      ...
      SHA256SUMS.asc: good signature by 6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E
      checksum ok: oxpanel-daemon-0.5.0-1.el9.x86_64.rpm
      signature ok: oxpanel-daemon-0.5.0-1.el9.x86_64.rpm (key 6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E)
```

An unsigned package (a development build) is refused, and nothing is installed:

```
ERROR: oxpanel-daemon-0.5.0-1.el9.x86_64.rpm is not signed. Released OxPanel packages are signed by the
release key (6966 D27B ...); this one may be a development build or may have been altered. Nothing was
installed. To install an unsigned build you trust, run again with --allow-unsigned.
```

With `--allow-unsigned` (or `allow_unsigned=yes` in the answers file) it is
installed, with a warning that counts in the last line
(`RESULT: ok changes=… warnings=1 …`).

A package signed by another key, or changed after it was signed, is always
refused; `--allow-unsigned` does not change that:

```
ERROR: oxpanel-daemon-0.5.0-1.el9.x86_64.rpm FAILED the signature check: it was not signed by the OxPanel
release key, or it was changed after signing (rpm: ...: digests SIGNATURES NOT OK). Nothing was installed.
```

A replaced key file, or a `SHA256SUMS` that no longer matches `SHA256SUMS.asc`,
stops the run the same way.

**Why unsigned packages are refused by default but can be allowed.** An
unsigned package is what every development build is (`make rpm`, `make dist`
without `make sign`), and what a 0.4.0 or older release was. Refusing it by
default means a server never runs a package of unknown origin by accident; the
explicit option keeps development and test hosts workable and leaves a warning
in the record of the run. A wrong or broken signature is different: it is
positive evidence that the package is not what it claims, and there is no good
reason to install it, so there is no option for it.

**Upgrading a server installed from unsigned packages** (0.4.0 and older) needs
nothing extra: only the new packages are checked, against the key built into the
new `install.sh`.

### The repository

The OxPanel repository (`https://repo.oxpanel.io/`, built by `make repo`, see
`docs/RELEASING.md` §5) is signed in two layers:

- every package in it is a package signed by `make sign`;
- its metadata is signed by `make sign-repo`: each channel's
  `repodata/repomd.xml` gets a detached signature `repomd.xml.asc` (it names
  the checksums of every other metadata file, which name the checksums of the
  packages), and so do the hosted `install.sh` and `latest.json`.

```bash
make repo          # podman: the packages and metadata, in dist/repo/
make sign-repo     # this machine: repomd.xml.asc, install.sh.asc, latest.json.asc
```

`make sign-repo` (`scripts/sign-repo.sh`) uses the same key checks as
`make sign` (both in `scripts/sign-lib.sh`), refuses a tree with a package not
signed by the key or a signature file made by another key, and checks each new
signature against the public key alone. Like `make sign` it runs only on the
key holder's machine, never in podman and never in CI.

What a server does with it: `install.sh` (and `oxpanel-update`, which runs the
installer that came with the engine package) reads the repository with a dnf
configuration of its own whose only trusted key is the one built into the
script (`repo_gpgcheck=1`), downloads the package it chose, checks that it is
the package the metadata names, and checks its signature in an rpm database
that holds only that key, before anything on the host changes. It then
installs that very file. It also writes `/etc/pki/rpm-gpg/RPM-GPG-KEY-oxpanel`
(from the script, never downloaded) and `/etc/yum.repos.d/oxpanel.repo` with
`gpgcheck=1`, `repo_gpgcheck=1`, `gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-oxpanel`
and `enabled=0` (dnf uses it only when asked: `dnf --enablerepo=oxpanel …`).

To check the hosted installer by hand before running it:

```bash
curl -fsSLO https://repo.oxpanel.io/install.sh
curl -fsSLO https://repo.oxpanel.io/install.sh.asc
curl -fsSLO https://repo.oxpanel.io/RPM-GPG-KEY-oxpanel
gpg --show-keys RPM-GPG-KEY-oxpanel                      # the fingerprint at the top of this file
gpg --dearmor < RPM-GPG-KEY-oxpanel > oxpanel.gpg
gpgv --keyring ./oxpanel.gpg install.sh.asc install.sh   # Good signature
```

**No mixing of keys.** `make sign` refuses a release folder whose packages or
`SHA256SUMS.asc` already carry a signature by another key, and `make sign-repo`
a repository tree that holds one: a test-signed folder can never be signed again
with the release key and published by mistake (and the other way round). The
acceptance rig builds and test-signs in `dist/acceptance-*` folders, never in
`dist/release` or `dist/repo`.

## Testing with a throwaway key

The acceptance rig signs its release bundles the same way, with
`scripts/test-sign-dist.sh`: it makes a throwaway key (no passphrase, valid one
day) in a temporary `HOME` and `GNUPGHOME`, so the real keyring and
`~/.rpmmacros` are never read, runs `scripts/sign-dist.sh` with the test
override, and deletes the key afterwards. The override is two environment
variables, for tests only:

- `OXPANEL_TEST_RELEASE_KEY_FPR=<fingerprint>` and `OXPANEL_TEST_RELEASE_KEY=<public key file>`
  make `sign-dist.sh` accept that key instead of the pinned one and ship its
  public half in the bundle. It prints `TEST SIGNING ... Never publish it.`
- `OXPANEL_TEST_RELEASE_KEY_FPR=<fingerprint>` makes `install.sh` trust the
  `RPM-GPG-KEY-oxpanel` beside it when it has that fingerprint. Every run prints
  a `TEST MODE` banner. Never set it on a real server.

Phase 09 of `INSTALL=installer make acceptance` proves the refusals on a real
AlmaLinux 9 host before anything is installed, and phases 10, 12 and 17 that a
signed release installs and upgrades without a warning. For the repository,
`scripts/test-sign-repo.sh` signs releases and repository states the same way
(and makes the states that must be refused, with a second throwaway key);
`install.sh` then also reads the test key from `OXPANEL_TEST_RELEASE_KEY_FILE`
(a script read from a pipe has nothing beside it). Phases 08, 10 and 13 of
`INSTALL=repo` prove the repository's refusals, the one-line install and
`oxpanel-update`. `make test-repo-tools` proves the release and repository
tools themselves, with throwaway keys.

## Renewing the key

Before the key expires (2029-12-01), extend it and publish the public key again:

```bash
gpg --edit-key "OxServers Packages"    # then: expire, <new period>, save
gpg --export --armor "OxServers Packages" > packaging/RPM-GPG-KEY-oxpanel
```

The key keeps its fingerprint, but the copy built into `install.sh`
(`release_key_embedded`) must be replaced by the new file's text (`make dist`
checks this), and the file at `https://oxservers.com/keys/RPM-GPG-KEY-oxpanel`
replaced. Newer rpm versions refuse signatures made after a key expired, so
the installer of a release made after the old expiry date must carry the
renewed key; servers that
use the repository get the refreshed key with the next `oxpanel-update` (the
installer that comes with the new package writes it to
`/etc/pki/rpm-gpg/RPM-GPG-KEY-oxpanel`; the update itself is checked with the
key already on the server, which must still be valid then); for dnf's own use
(`dnf --enablerepo=oxpanel`), `rpm -e gpg-pubkey-ce547c3e-6b106f5e` makes it
import the renewed key again.

## If the key is lost or stolen

- Lost: create a new key, then change the fingerprint and key everywhere listed
  in "Export the public key and pin it", and publish the new public key and
  fingerprint. Servers accept packages signed with the new key once they run the
  new `install.sh`; tell administrators, and give them the new fingerprint
  through a second channel.
- Stolen: publish the revocation certificate, then do the same as for a lost
  key. Treat every package signed after the theft as untrusted.

## Not automated

- Publishing (pushing `dist/repo/` to the GitHub Pages repository, uploading a
  bundle, the public key) is by hand.
- Signing is by hand, on the key holder's machine, on purpose.
