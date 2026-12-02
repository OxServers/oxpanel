# Package signatures — design record (engine 0.5.0)

## What

- `packaging/RPM-GPG-KEY-oxpanel`: the public half of the OxPanel release key
  (fingerprint `6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E`), shipped in
  every bundle by `make dist`.
- `make sign` (`scripts/sign-dist.sh`): signs the bundle's RPMs and
  `SHA256SUMS`, on the key holder's machine.
- `install.sh`: checks every OxPanel package before installing anything.
- The acceptance rig signs its bundles with a throwaway key
  (`scripts/test-sign-dist.sh`) and phase 09 proves the refusals.

The operator's procedure and what an administrator sees are in
`docs/SIGNING.md`; this file records the decisions.

## Decisions

**The trusted key is built into `install.sh`, with its fingerprint pinned.**
`install.sh` is the one file an administrator reads and runs; it must be able to
check a package given on the command line without anything else. The key file
beside it is checked against the pin (by fingerprint with gpg, byte for byte
without) so that a replaced file is reported, but it is never the key used: a
file with the right fingerprint could still carry extra subkeys or user ids, and
the embedded copy cannot. `make dist` refuses a bundle when the embedded copy
and `packaging/RPM-GPG-KEY-oxpanel` differ.

**An rpm database of the installer's own.** `rpm --dbpath <temp> --import` of
the trusted key, then `rpm --dbpath <temp> -K`. The host's database may already
trust other keys (EPEL, a vendor, an attacker's left by an earlier compromise);
none of them may make an OxPanel package acceptable. Nothing is imported into
the host's database for a local install: dnf does not check local files, so it
is not needed, and an installer that adds trust it does not need is harder to
reason about. The repository path is the exception: dnf needs the key there, and
imports it itself from the `gpgkey=file://` the installer writes.

**Unsigned is a policy decision; wrong is not.** An unsigned package is refused
by default, with a message naming `--allow-unsigned`; with the option (or
`allow_unsigned=yes`) it is installed and counted as a warning in `RESULT`.
Development builds and every release up to 0.4.0 are unsigned, and test hosts
need a way to install them, but a production server must never do it by
accident. A package signed by another key, or whose digests or signature do not
verify, is positive evidence of substitution or damage: there is no option to
install it. An unsigned package is recognised by having none of rpm's signature
tags (`RSAHEADER`, `SIGPGP`, `DSAHEADER`, `SIGGPG`) and good digests, so
stripping the signature from a signed package only turns it into the refused
default case.

**Everything is checked before the first stage.** The engine and the panel
package are verified in the preflight, so a bad panel package never leaves a
newly installed engine behind. `--check` runs the same checks (in temporary
directories) and changes nothing.

**`SHA256SUMS.asc` needs gpg; the packages do not.** rpm verifies package
signatures by itself. gpg comes with dnf on AlmaLinux 9 (gpgme), so its absence
is unusual: then `SHA256SUMS.asc` is skipped with a warning, and the key file
beside the script is compared byte for byte with the embedded key. The test
override requires gpg.

**Test override by environment, announced.** `OXPANEL_TEST_RELEASE_KEY_FPR`
makes `install.sh` trust the key file beside it when it has that fingerprint;
every run prints a banner. Anyone who can set root's environment already owns
the host, so the variable adds no attack surface; it lets the rig exercise the
real verification path (signed bundles, refusals) instead of `--allow-unsigned`
everywhere. It is not a warning in `RESULT`, so the rig can also assert that a
correctly signed run has none.

**`make sign` refuses any key but the pinned one** and names the key to rpmsign
and gpg by fingerprint, with `_gpg_path` set to the same keyring, whatever
`~/.rpmmacros` says. The passphrase is left to gpg-agent's pinentry.

**Repository: `gpgcheck=1` and `repo_gpgcheck=1` against a local key file.**
`OXPANEL_REPO_GPGKEY` (a URL) is gone: a key fetched from the same place as the
packages proves nothing. The installer writes its trusted key to
`/etc/pki/rpm-gpg/RPM-GPG-KEY-oxpanel`; `--uninstall` removes it with the
repository file.

## Rejected

- Importing the key into the host's rpm database and relying on dnf
  (`localpkg_gpgcheck=1`): trusts every key the host has.
- Verifying with gpg only (`gpg --verify` of `SHA256SUMS.asc`): leaves a package
  given on the command line, or a bundle without `.asc`, unchecked.
- Pinning only the short key id (`ce547c3e`) that rpm shows: 32 bits can be
  forged.
- Signing inside podman: the private key would enter a container.

## Not included

- A hosted repository, and so a real run of the `--repo-url` path.
- Checking the panel's own updates made outside `install.sh`.
- Signing with the real key in any test: only throwaway keys are used.
