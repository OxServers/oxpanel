# OxPanel

An open-core web-hosting control panel for enterprise Linux, built in Rust.

| Component | Directory | Status |
|---|---|---|
| **oxpanel-daemon** — the open-source system engine (root daemon, gRPC over UNIX socket) | [`oxpanel-daemon/`](oxpanel-daemon/) | tenants, Nginx virtual hosts, PHP, Node.js/Python apps, HTTPS (ACME, Automatic HTTPS), SFTP, disk quotas, MariaDB databases, backups; see [FEATURES](docs/FEATURES.md) |
| **oxpanel-proto** — the API contract (`oxpanel.v1`) shared with every client | [`proto/`](proto/), [`oxpanel-proto/`](oxpanel-proto/) | v1 |
| **oxpanel-ctl** — admin CLI for the engine | [`oxpanel-ctl/`](oxpanel-ctl/) | working |
| **oxpanel-acme** — the engine's own ACME client, run unprivileged outside the daemon | [`oxpanel-acme/`](oxpanel-acme/) | working |
| panel-api / UI — proprietary layer (React + Go) | separate repository | — |

Target platform: **AlmaLinux 9** (RHEL 9 family), SELinux enforcing, systemd, Nginx.

Install on a fresh server, and update later (from engine 0.5.1; the packages
and the repository's index are signed by the key below, and checked before
anything changes; [handbook §3.0](docs/HANDBOOK.md#30-the-installer-recommended)
shows how to check the script first):

```sh
curl -fsSL https://repo.oxpanel.io/install.sh | sudo bash
sudo oxpanel-update
```

```sh
make image        # one-time: AlmaLinux 9 build/test image (podman)
make check        # fmt + clippy (pedantic, -D warnings) + tests + cargo-deny
make integration  # root integration test in a systemd container on the real OS
make acceptance   # real AlmaLinux 9 VM (KVM, SELinux enforcing): install like a user from git, all phases
```

Documentation: [feature list](docs/FEATURES.md) · [handbook — installation, configuration, operations](docs/HANDBOOK.md) · [engine README](oxpanel-daemon/README.md).

No host Rust toolchain is required — everything runs inside the target-OS container.

**Release signing key.** Released packages are signed by `OxServers Packages
<oxpackages@oxservers.com>` (RSA 4096, expires 2029-12-01), fingerprint

    6966 D27B 6422 45A7 A363  A88F 8CE1 4D07 CE54 7C3E

The public key is [`packaging/RPM-GPG-KEY-oxpanel`](packaging/RPM-GPG-KEY-oxpanel), ships in
every release bundle, and is published at `https://oxservers.com/keys/RPM-GPG-KEY-oxpanel`.
`install.sh` refuses packages this key did not sign; see [docs/SIGNING.md](docs/SIGNING.md).

License: Apache-2.0 (see [LICENSE](LICENSE)).
