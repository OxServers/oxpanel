# One-click app installer (engine 0.4.0, tier 1, stream A) — design

Date: 2026-11-29. Status: implemented on branch `m8-tier1-apps`.

## Goal

A customer installs WordPress into one of its PHP sites from the panel in one
step: the engine fetches the release, checks it, unpacks it into the site,
creates the database and its user, writes `wp-config.php`, runs the
WordPress installer and hands the panel the administrator's password once.
Afterwards the customer sees its installations with their versions, can
reset the administrator password, switch automatic updates on or off and
remove an installation. The catalogue is built to take more applications
later; WordPress is the only entry today.

This is the engine's first feature that brings **code from the Internet**
into a customer's site and **runs it**. Everything below is about who may
touch what, at which moment.

## Trust boundaries — who runs what

| Work | Runs as | Where | Can reach |
|---|---|---|---|
| Validation, records, quota and limit checks, database and user creation (SQL over the socket), SHA-1 verification, the verified cache | root, the daemon (no network: `PrivateNetwork=yes`) | daemon unit | its records, `/var/lib/oxpanel-apps`, MariaDB's socket |
| Download of the release and of its published checksum | `oxpanel-apps` (new sysusers account, no shell, no home of its own) | transient unit `oxpanel-apps-fetch-<job>` (`systemd-run --wait`), `ProtectHome=yes`, `ProtectSystem=strict`, writable only `/var/lib/oxpanel-apps/download`, no capabilities | the network (https only; `file` only for a `file://` source the operator configured), its download directory |
| Unpacking the release into the site, writing `wp-config.php`, removing files (rollback, removal) | **the account** (`User=`/`Group=` the tenant, its slice, no capabilities) | transient unit `oxpanel-apps-files-<job>` running `oxpanel-daemon app-worker` | the account's home (read-write, through `openat2(RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS)` from the home), the verified archive (read-only, world-readable public software) |
| The WordPress installer, the password reset | **the account** | transient unit `oxpanel-apps-php-<job>` running `/usr/bin/php` (php-cli) with the script on standard input, `PrivateNetwork=yes`, `ProtectSystem=strict`, writable only the home | the account's files, its own database over the MariaDB socket |

Root never opens, writes or deletes a file in an account's home for this
feature; the download account never sees a home (`ProtectHome=yes`); the
account never sees the download account's directory (0700) and only reads
verified archives.

### What crosses each boundary

- **daemon → download unit**: the URLs (from the operator's configuration,
  never from an RPC), the destination file names (derived from the job id).
  Nothing secret.
- **download unit → daemon**: two files in a directory the download account
  owns. They are untrusted: the daemon opens them with `O_NOFOLLOW`, checks
  they are regular files owned by `oxpanel-apps` with one link and within the
  size limit (a symlink or hard link to `/etc/shadow` with a matching
  "checksum" would otherwise be copied by root into a world-readable cache),
  parses the checksum as exactly 40 hexadecimal characters, and copies the
  archive into a root-owned temporary file **while hashing the bytes it
  writes**; only if the SHA-1 of those bytes equals the published one is it
  renamed to `verified/<sha1>.tar.gz` (root 0644). The download is then
  deleted. A verified archive found in the cache is hashed again before use.
- **daemon → account units**: the request (and the PHP script) on standard
  input through `StandardInput=file:<root 0600 file>`, opened by systemd
  before it drops to the account. Secrets (database password, keys and
  salts, the administrator password) are therefore never in an argv, an
  environment, `systemctl show`, a log line or a file the account or anyone
  else can read; the file is removed as soon as the unit ends (and at
  start-up, for any left by a crash).
- **account units → daemon**: one result line (`oxpanel-app-result {json}`)
  read back from the journal; it carries codes, counts and the version
  string, never a secret, and is parsed as untrusted input (bounded,
  allow-listed version string).

### Hostile release

A release is hostile input even after the checksum matched (the checksum
proves it is what the origin published, not that the origin is honest). It is
extracted by the file manager's extractor (`files_archive`, pure Rust) as the
account, so the kernel enforces the account's identity and quota. Traversal
entries, absolute names, symlinks leading out, hard links to outside files,
devices are refused as for any archive; **for an application release any
refused entry fails the installation** (the file manager would extract the
rest and report). Bombs are bounded by the file manager's ratio, size and
entry limits. The release must contain exactly the expected top folder
(`wordpress/`) with `wp-load.php` and `wp-includes/version.php`; anything else
fails as `release_invalid`.

## How an installation runs

`InstallApp` validates everything a request carries (allow-list newtypes in
`apps/validate.rs`) and refuses, **before anything is created**:

- the account is not ready, or is suspended (`account_suspended`), or is
  being deleted;
- the component is unavailable (`app_unavailable`: php-cli, curl, the
  `oxpanel-apps` account, the cache directories or MariaDB missing);
- the site is not the account's, has PHP off or runs an application
  (`site_not_php`);
- the target: a folder below the site's document root (`""` = the root
  itself), components `[A-Za-z0-9._-]`, no leading dot, at most 8 deep; it
  must be an **existing empty directory** or **not exist yet** (its parent
  must exist), reached without any symlink on the way
  (`target_not_empty`, `target_symlink`, `target_not_directory`); no other
  installation of the account may be at, above or below it (`target_in_use`);
- the account has `OXPANEL_APPS_MAX_PER_ACCOUNT` installations (default 10;
  `installation_limit_reached`), or no free database and database user under
  `OXPANEL_DB_MAX_DATABASES`/`_USERS` (`database_limit_reached`);
- another app job of the account is running (`app_job_running`) or 4 are
  running on the host (`too_many_app_jobs`).

Then, under the mutation lock, the job record and the installation record
(state `installing`) are written and a driver task runs these steps. **Before
each side effect the job record says what is about to be created**:

1. `download` (5–35 %): reuse `verified/<sha1>.tar.gz` if the published
   checksum names one; otherwise fetch and verify as above
   (`download_failed`, `checksum_mismatch`). The daemon then compares the
   account's free quota with the archive's unpacked size (gzip trailer) plus
   a margin (`quota_insufficient`).
2. `database` (35–45 %): names `<account>_wp<n>` for both the database and
   its user, the smallest free `n`; the job records the name, then
   `CreateDatabase`/`CreateDatabaseUser`/grant run through the existing
   database service (so every database rule — never adopt, namespaced names,
   fixed privilege list — applies). The password is 32 random alphanumerics
   from the OS RNG, kept in memory only until `wp-config.php` is written.
3. `unpack` (45–75 %): the account's worker opens the target (creating it if
   the job said so), creates `.oxpanel-app-<job>` inside it (a dot-folder:
   Nginx never serves dot-files), extracts the release there, moves every
   entry of `wordpress/` into the target with `renameat2(RENAME_NOREPLACE)`
   relative to directory descriptors (a target swapped for a symlink after it
   was opened cannot redirect anything), writes `wp-config.php` (0600:
   PHP-FPM runs as the account; the web server's ACL entry is masked) and
   removes the staging folder.
4. `install` (75–95 %): php-cli as the account runs the engine's installer
   script (on standard input): it refuses a PHP older than the catalogue's
   minimum (`php_too_old`; root never runs PHP to find out), a target that changed into a
   symlink, loads WordPress with `WP_INSTALLING`, replaces the e-mail
   notification by a no-op, refuses an already installed blog, calls
   `wp_install()` with the title, administrator name, e-mail, locale and the
   generated password, and sets `siteurl`/`home` to the installation's URL
   (`https://` when the site has a certificate at that moment, else `http://`).
5. `finish` (95–100 %): the auto-update must-use plugin (if asked), the
   installation record `ready` with the version read back from
   `wp-includes/version.php`.

**Failure cleans up exactly what the job created**, then the job is `FAILED`
with a code: the files (the staging folder; the target folder if the job
created it, otherwise the target's content — the target was empty when the
job started and belongs to the job until it ends), the database user and the
database (**dropped, not trashed**: they never held customer data — a database
is dropped only if its record was created after the job started under the
name the job recorded), the secret files and the installation record. The job
record stays (50 per account) so the panel can show why.

**Interrupted jobs are rolled back, not resumed.** A daemon restart while a
job runs finds it at start-up, stops its units, rolls back as above and
records `interrupted`; the panel offers to try again. Rejected: resuming
mid-install — every step would need to be idempotent against a half-written
WordPress (a half-run `wp_install()` cannot be repeated), for an operation the
customer can simply repeat. Records are still written before every side
effect, so the rollback is exact.

### The administrator password, once

The password is generated by the daemon (24 random alphanumerics), placed only
in the installer's root-only standard-input file and in the daemon's memory.
The first `GetAppJob` (or the `InstallApp` response, if the job finished
within its 2-second wait) after the job `SUCCEEDED` returns it with
`admin_password_state = INCLUDED`; it is then forgotten, and later calls say
`ALREADY_RETURNED`. If the daemon restarted between the end of the job and
that call, the state is `NOT_AVAILABLE` and the panel offers
`ResetAppAdminPassword`, which generates a new password, sets it with php-cli
as the account and returns it in its response (never stored). Rejected:
keeping it in a root-only file until collected — a password at rest on the
host for an unbounded time, for no gain.

## Catalogue and sources

`apps::catalogue()` is code, not configuration: one entry, `wordpress`
(name, description, minimum PHP 7.4, needs a database, top folder
`wordpress/`, version file `wp-includes/version.php`). Its source is
`https://wordpress.org/latest.tar.gz` with the checksum at the same URL plus
`.sha1`; the operator may replace it with `OXPANEL_APPS_WORDPRESS_SOURCE`
(an `https://` URL, or a `file:///…` path for hosts without the Internet and
for tests — `file` is only ever enabled for curl when the configured source
is one). No RPC can name a source.

**Checksum.** WordPress publishes MD5 and SHA-1 next to each archive; SHA-1
over HTTPS from the same origin protects against a corrupted transfer and a
tampered mirror or cache, **not against a compromise of wordpress.org itself**
(residual risk, see SECURITY.md). Rejected: the per-file MD5s of
`api.wordpress.org/core/checksums/1.0/` — the same origin again, so no
stronger guarantee, at the price of a second protocol. Rejected: signature
verification — WordPress core releases are not signed in a form the engine
could check offline.

**Locale.** Only `en_US` ships in the archive. The requested locale (allow-
listed, e.g. `de_DE`) is stored as the site's language; WordPress downloads
the language pack itself (`Dashboard → Updates`) — the engine does not fetch
it.

**Automatic updates.** `auto_updates = true` writes the must-use plugin
`wp-content/mu-plugins/oxpanel-auto-updates.php` (as the account) enabling
automatic updates of all core releases, plugins and themes;
`false` removes it, leaving WordPress's own default (minor and security core
releases update themselves). The engine never switches the updater off.

## The other operations

- **List** (`ListAppInstallations`, `read`): the account's recorded
  installations with the version read (as the account) from
  `wp-includes/version.php` (`$wp_version = '…';`, allow-listed), "N of M".
  With `include_found`, WordPress folders the engine did not install (the
  document roots of the account's PHP sites and their direct subfolders, at
  most 25 looked at per site) are listed as `managed = false`: they can be
  seen, **not removed, reset or changed** (own it or leave it).
- **Remove** (`RemoveAppInstallation`, `vhost`): only recorded and `ready`
  ones; the record is marked `removing` first, the files are deleted as the
  account (the target folder if the installation created it, its content
  otherwise), the database goes to the **database trash** (it holds the
  customer's content: restorable for `OXPANEL_DB_TRASH_DAYS`), its user is
  dropped, the record goes. Repeating it completes an interrupted removal.
- **Reset administrator password** (`ResetAppAdminPassword`, `vhost`).
- **Automatic updates** (`SetAppAutoUpdates`, `vhost`).

## Lifecycle

- **Suspension**: every change is refused (`account_suspended`); a running
  install job is stopped and rolled back (`account_suspended`); the sites
  already answer 503. Listing works.
- **Site removal**: refused while an app job runs for the site; the site's
  installation records go with it — the files stay in the home and the
  database stays a database of the account (both are customer data; the
  existing rules for document roots and databases apply).
- **Account deletion**: refused while an app job runs; the cascade stops the
  job (no rollback: everything goes) and forgets the records; databases go
  with the cascade's own database step.
- **Backups**: `records.json` of a backup lists the account's installations
  (informational, like the site records); the files and databases are in the
  backup already. A restore leaves the records as they are.
- **Reconcile**: `APP_INSTALLATION_DRIFT` (an installation whose record is
  interrupted, whose site, database, database user or folder is gone) and
  `APP_CACHE_DRIFT` (the cache directories with a wrong owner or mode, a
  verified archive that is not a root-owned regular file, a stale download or
  secret file). Report only.
- **Dry run**: the steps run against the fake OS; the download produces a
  built-in fixture release; the installer is emulated.

## What is not included

Other applications (the catalogue takes them), staging/cloning, updating
WordPress through the engine (WordPress updates itself; the toggle decides
how far), plugin or theme management, importing found installations into the
engine's management, multisite, language-pack downloads, installing into a
folder that is not empty, managing installations on application sites,
choosing the table prefix, mail from `wp_install()` (suppressed: the panel
shows the password).
