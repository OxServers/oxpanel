# Panel contract — one-click apps (engine 0.4.0, tier 1, stream A)

Part of the engine 0.4.0 panel contract (the integrator merges it into
`2026-11-29-tier1-panel-contract.md`). Design record:
`2026-11-29-tier1-apps-design.md`. Proto: `proto/oxpanel/v1/panel.proto`,
section "Tier 1: one-click apps (engine 0.4.0)". Nothing existing changed:
engine 0.4.0 answers panel 0.2.2 exactly as 0.3.2 did.

Additions to existing messages: `HostInfo.apps_available = 53`,
`HostInfo.apps_detail = 54`; `DriftKind.DRIFT_KIND_APP_INSTALLATION_DRIFT = 56`,
`DRIFT_KIND_APP_CACHE_DRIFT = 57`. (`HostInfo` 55, `DriftKind` 58–59 and
`JobKind` 5–6 stay unused: app jobs have their own messages, because `Job` has
no field for progress or a one-time password and no reserved numbers.)

## RPCs

| RPC | Scope | Request → response | Notes |
|---|---|---|---|
| `ListAppCatalog` | `read` | `{}` → `{apps[], available, detail}` | `apps[]`: `app` (key, e.g. `wordpress`), `name`, `description`, `min_php` (`7.4`), `needs_database` (true), `source` (the operator's URL, e.g. `https://wordpress.org/latest.tar.gz` or `file:///…`). `available=false` → `detail` says what is missing (php-cli, PHP-FPM, curl, MariaDB, the `oxpanel-apps` account or its directories). |
| `InstallApp` | `vhost` | `{tenant, app, domain, path, site_title, admin_user, admin_email, locale, auto_updates}` → `AppJob` | Validates and refuses **before anything is created** (codes below). Then starts a job and waits up to 2 s for it; the answer is usually `RUNNING`. If it already `SUCCEEDED`, this answer carries the password (`INCLUDED`). |
| `GetAppJob` | `vhost` | `{tenant, job_id}` → `AppJob` | The first call after `SUCCEEDED` carries `admin_password` (state `INCLUDED`); every later one `ALREADY_RETURNED`. Another account's job → `app_job_not_found`. `vhost` because of the password. |
| `ListAppJobs` | `read` | `{tenant}` → `{jobs[]}` | Oldest first, the 50 most recent finished ones per account plus the running one. Never a password (state `PENDING` = still to be collected with `GetAppJob`, or `NOT_AVAILABLE`). |
| `ListAppInstallations` | `read` | `{tenant, include_found}` → `{installations[], count, max}` | `count` of `max` = managed installations of `OXPANEL_APPS_MAX_PER_ACCOUNT` (default 10). With `include_found`, WordPress folders the engine did not install (the document root of each PHP site of the account and its direct sub-folders, ≤ 25 per site) are added with `managed=false`, `state=FOUND`, no `id`. Works while suspended. |
| `RemoveAppInstallation` | `vhost` | `{tenant, installation_id}` → `{removed, database_trash_id}` | Only managed, not `INSTALLING`. Deletes the files the installation placed (as the account; its folder too when the job created it and nothing else is in it), moves the database into the database trash (`database_trash_id`, restorable with `RestoreDatabaseFromTrash` for the trash period), drops the database user, removes the record. `removed=false`: no such installation (repeat after success, or another account's). Repeat to complete an interrupted removal (state `REMOVING`). |
| `ResetAppAdminPassword` | `vhost` | `{tenant, installation_id}` → `{admin_user, admin_password}` | New 24-character password set with WordPress's `wp_set_password()` as the account; returned only here. |
| `SetAppAutoUpdates` | `vhost` | `{tenant, installation_id, enabled}` → `AppInstallation` | `true`: must-use plugin `wp-content/mu-plugins/oxpanel-auto-updates.php` (all releases, plugins, themes update themselves). `false`: removed; WordPress's own default (minor/security core releases) remains. |

## Fields and limits

| Field | Rule |
|---|---|
| `tenant` | the account name (as everywhere) |
| `app` | catalogue key `[a-z0-9-]{1,32}`; today only `wordpress` |
| `domain` | a site of the account with PHP on and no application (`site_not_php` otherwise; another account's site → `NOT_FOUND`) |
| `path` | folder below the document root: `/`-separated components of `[A-Za-z0-9._-]`, 1–64 each, not starting with `.`, ≤ 8 deep, ≤ 255 bytes, no leading/trailing/double `/`; `""` = the document root. Must exist and be empty, or not exist (its parent must). |
| `site_title` | 1–200 characters after trimming, no control or invisible formatting characters |
| `admin_user` | `[A-Za-z0-9._-]{1,60}` |
| `admin_email` | `local@domain`, local `[A-Za-z0-9._%+-]` 1–64 (no leading/trailing/double dot), domain lower-case FQDN, ≤ 254 |
| `locale` | `ll`, `lll`, `ll_CC`, `ll_CC_variant` (≤ 16); empty = `en_US`. Only `en_US` ships; others are stored and WordPress downloads the language pack itself. |
| `job_id` | `ajob` + 10–20 digits |
| `installation_id` | `inst` + 10–20 digits |

Limits: installations per account `OXPANEL_APPS_MAX_PER_ACCOUNT` (default 10,
0–1000); one app job per account at a time; 4 app jobs on the host; each
installation needs one database and one database user under
`OXPANEL_DB_MAX_DATABASES` / `OXPANEL_DB_MAX_USERS`; release ≤
`OXPANEL_APPS_DOWNLOAD_MAX_BYTES` (200 MiB); download ≤ 600 s; each other step ≤
`OXPANEL_APPS_STEP_TIMEOUT_SECS` (1800 s); the account's disk quota must leave
the release's unpacked size + 10 % + 8 MiB.

## `AppJob`

`id`, `tenant`, `app`, `domain`, `path`, `state` (`RUNNING` — includes the
clean-up after a failure, `step=cleanup` —, `SUCCEEDED`, `FAILED`), `step`
(`download` 5 %, `database` 35 %, `unpack` 45 %, `install` 75 %, `finish` 95 %,
`done` 100 %, `cleanup`), `percent`, `code` (FAILED only), `message` (one line),
`installation_id` (SUCCEEDED only), `admin_user`, `admin_password` (once),
`admin_password_state` (`PENDING` until SUCCEEDED / `INCLUDED` / `ALREADY_RETURNED` /
`NOT_AVAILABLE`: the engine restarted before it was collected → offer
`ResetAppAdminPassword`), `url` (`https://` if the site had a certificate when
the job started, else `http://`), `admin_url` (`<url>/wp-admin/`), `version`,
`started_at`, `finished_at` (unset while RUNNING).

Job failure codes (`AppJob.code`, not gRPC statuses): `download_failed`,
`checksum_mismatch`, `quota_insufficient`, `release_invalid` (an entry the
extractor refused, a missing required file, a second top folder),
`target_not_empty`, `target_symlink`, `target_not_directory`, `target_missing`
(the folder changed while the job ran), `database_failed`, `php_too_old`,
`already_installed`, `install_failed`, `account_suspended` (suspension stopped
it), `interrupted` (the engine restarted), `failed` (anything else; see the
engine's journal). Whatever the code, nothing the job created is left.

## `AppInstallation`

`id`, `tenant`, `app`, `domain`, `path`, `url`, `version` (read from the files;
may change when WordPress updates itself), `database`, `database_user`,
`admin_user`, `auto_updates`, `managed`, `state` (`INSTALLING`, `READY`,
`REMOVING`, `FOUND`), `installed_at`, `locale`.

## Refusal codes (`code: detail` message prefix)

| Code | gRPC status | When |
|---|---|---|
| `app_unavailable` | FAILED_PRECONDITION | a component is missing (see `ListAppCatalog.detail`) |
| `app_not_found` | NOT_FOUND | unknown catalogue key |
| `installation_not_found` | NOT_FOUND | no such installation of this account |
| `app_job_not_found` | NOT_FOUND | no such job of this account |
| `site_not_php` | FAILED_PRECONDITION | PHP off, or an application site |
| `target_not_empty` | FAILED_PRECONDITION | the folder has something in it |
| `target_symlink` | FAILED_PRECONDITION | the folder or one on the way is a symbolic link |
| `target_not_directory` | FAILED_PRECONDITION | the path is a file |
| `target_missing` | FAILED_PRECONDITION | its parent folder does not exist |
| `target_in_use` | ALREADY_EXISTS | another installation of the account is at, above or below it |
| `installation_limit_reached` | RESOURCE_EXHAUSTED | `count == max` |
| `database_limit_reached` | RESOURCE_EXHAUSTED | no database or database user can be added |
| `app_job_running` | FAILED_PRECONDITION | the account's other app job runs; also `RemoveVirtualHost` of its site and `DeleteTenant` while one runs |
| `too_many_app_jobs` | RESOURCE_EXHAUSTED | 4 app jobs on the host |
| `account_suspended` | FAILED_PRECONDITION | the account is suspended (same string as email's) |
| `installation_busy` | FAILED_PRECONDITION | being installed or removed |
| `admin_user_not_found` | FAILED_PRECONDITION | the recorded administrator no longer exists in WordPress (reset) |
| `app_script_failed` | FAILED_PRECONDITION | WordPress's own code failed during a reset (detail says how) |

Plus the usual: `INVALID_ARGUMENT` (`invalid <field>: …`) for any field outside
its allow-list, `NOT_FOUND` for an unknown account or a site that is not the
account's, `FAILED_PRECONDITION` for an account that is not ready or is being
deleted, `PERMISSION_DENIED` without the scope.

## Lifecycle the panel sees

- Suspension: changes refused (`account_suspended`); a running job ends
  `FAILED/account_suspended` with nothing left. Listing still works.
- `RemoveVirtualHost`: refused (`app_job_running`) while a job runs for the
  site; afterwards the site's installations disappear from the list — their
  files stay in the home, their database stays in the account's database list.
- `DeleteTenant`: refused while an app job runs; the cascade stops it.
- Backups contain the files and databases as always; `records.json` lists the
  installations. A restore leaves the installation records as they are.
- `Reconcile`: `APP_INSTALLATION_DRIFT` (interrupted installation or removal;
  its site, folder, database or user gone), `APP_CACHE_DRIFT` (cache owner/mode,
  leftovers).

## Dry-run engine

`oxpanel-daemon --dry-run` answers every RPC above. Installing runs the real
job against the fake OS: the "download" delivers a built-in fixture release
(version `6.9-fixture`, valid SHA-1), the database and user are created in the
emulated MariaDB, the release is placed by the real worker into the dry run's
home directory, the installer is emulated (succeeds), and the password is
handed out once as on a real host. `ListAppCatalog` reports `available=true`.

## Suggested panel behaviour

- Install form: application (from the catalogue; hide it when
  `available=false` and show `detail` to staff only), site (PHP sites of the
  account), folder (suggest `blog`; offer "the site's root" only when the list
  says nothing is there), title, administrator name (suggest not `admin`), the
  customer's e-mail, language, "keep everything updated automatically"
  (suggest on). Show "N of M installations".
- After submitting, poll `GetAppJob` every 1–2 s, showing `step`/`percent`.
  On `SUCCEEDED` show the administrator name, the password **once** with a
  copy button and the warning that it will not be shown again, and links to
  `url` and `admin_url`. Do not call `GetAppJob` from two places at once: only
  one gets the password. On `NOT_AVAILABLE` offer "Set a new password".
- On `FAILED` show `message`; for `quota_insufficient` link to the account's
  disk usage; for `download_failed`/`checksum_mismatch` suggest trying later.
- Removal: ask for confirmation naming the folder and saying that the files go
  and the database goes into the database trash (restorable for N days).
- Reset password: confirm ("the old password stops working"), then show the
  new one once.
- Found installations: show them as "not installed by the panel — manage
  them in WordPress", without actions.
