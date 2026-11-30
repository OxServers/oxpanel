# Engine 0.4.0 panel contract — tier 1 tools

Date: 2026-11-30. Engine 0.4.0 (branch `m8-tier1`). This is the single
contract the panel is built from for the six tier 1 tools: redirects, custom
error pages, password-protected folders and the IP blocker (part A), the
database browser (part B) and one-click apps, WordPress first (part C). The
reasoning behind each lives in the design records
`2026-11-29-tier1-web-design.md`, `2026-11-29-tier1-dbbrowser-design.md` and
`2026-11-29-tier1-apps-design.md`; the wire definitions are in
`proto/oxpanel/v1/panel.proto` (sections headed "Tier 1").

## Rules common to all six tools

- **Compatibility.** Every addition is new RPCs and messages at the end of the
  service and the file, and new fields only at the end of existing messages
  (`VirtualHost` 16–19; `HostInfo` 48, 50, 53, 54; `DriftKind` 46–48, 52–54,
  56–57; `JobKind` unchanged — the apps have their own job RPCs). Nothing was renumbered
  and no existing RPC changed behaviour: a panel 0.2.2 keeps working against
  engine 0.4.0 and simply does not show the new tools. In particular
  `ConfigureVirtualHost` keeps a site's web tools as they are.
- **Detecting the tools.** An engine has all six tools exactly when
  `HostInfo.web_tool_limits` is present: engine 0.4.0 and every later engine
  always set it (together with `db_browser`, and a non-empty `apps_detail`),
  an older engine never does — a sound and stable test, so no separate
  capability field is added.
- **Scopes.** No new scope. Looking needs `read`; a customer's change to its
  own site or account (including opening the database browser and installing
  an application, which reach the account's own data) needs `vhost`.
- **Refusals** a panel must tell apart carry a stable code as the first word
  of the gRPC message, `code: detail`, as the email RPCs do. Every code of
  every tool is listed in its part below with its gRPC status. The panel
  should switch on the code, never on the detail text (the detail is for
  humans and may change). `account_suspended` (FAILED_PRECONDITION) is the
  same string for every tool and for email; `weak_password` is the same as
  email's.
- **Suspended accounts.** Every change is refused with `account_suspended`;
  reads keep working. Protections stay in force: a suspended site answers 503
  to everything, a blocked address still gets 403, protected folders and
  password files stay, open database-browser sessions are ended, a running
  application installation is stopped and rolled back.
- **Limits** are reported so the panel can show "3 of 10": the web tools in
  `HostInfo.web_tool_limits` and per site in `VirtualHost` counts, the
  database browser's session limit in `HostInfo.db_browser`, the apps in their
  list responses. Show the limit, and expect `…limit_reached` refusals anyway
  (another client may have used the last slot).
- **When a change is in force.** An RPC that changes a site's Nginx
  configuration returns once the configuration passed `nginx -t` and Nginx
  was told to reload. Nginx's reload is graceful: its old workers may answer
  for a moment longer (well under a second on a normal host). A panel that
  shows "protected" or "blocked" right away is correct; one that tests the
  answer itself should allow for that moment.
- **Dry run.** The engine's `--dry-run` mode (in-memory fake operating system)
  answers every RPC of this contract; what it emulates is listed per part.
  The console's end-to-end tests run against it.
- **Secrets shown once.** The database browser's sign-on token and the
  application administrator's password are returned exactly once and never
  again by any RPC; protected-folder passwords and error-page HTML of other
  accounts are never returned. Never log them in the panel either.


## Part A — Web tools: redirects, custom error pages, password-protected folders, IP blocker

The part of the contract for redirects, custom error pages,
password-protected folders and the IP blocker. Design and reasoning:
`2026-11-29-tier1-web-design.md`. Proto: `proto/oxpanel/v1/panel.proto`,
section "Tier 1: web tools".

### 1. General rules

- Everything is **per site** (`domain` = the site's primary domain, as in
  `ConfigureVirtualHost`). Aliases share their site's tools.
- **Scopes**: reads (`ListRedirects`, `GetErrorPages`, `ListProtectedFolders`,
  `GetIpBlocklist`) need `read`; every change needs `vhost`. No new scope.
- **Suspended account**: every change is refused with
  `account_suspended: …` (FAILED_PRECONDITION); reads work. While suspended
  the site answers 503 for everything (no redirect, no folder, no custom page
  is served), except that a blocked address keeps getting 403.
- **Idempotent**: every change may be repeated; the response's `changed`
  says whether anything was different. Each change rewrites the site's
  Nginx file, runs `nginx -t` and reloads; if Nginx refuses, the old file and
  the old password files are put back and the RPC fails with
  FAILED_PRECONDITION (the `nginx -t` output in the message) — with validated
  input this means the host's own Nginx configuration is broken.
- **Old panels**: `ConfigureVirtualHost` keeps the tools as they are (a panel
  that does not know them cannot wipe them by saving a site).
- **Not found**: an unknown site is NOT_FOUND `virtual host '<d>' not found`;
  a malformed field is INVALID_ARGUMENT `invalid <field>: <reason>` (field
  names below).
- `VirtualHost` (in `ListVirtualHosts` etc.) carries counts for list views:
  `redirect_count` (16), `error_page_count` (17), `protected_folder_count`
  (18), `ip_block_count` (19).
- `HostInfo.web_tool_limits` (48): `max_redirects` 100,
  `max_protected_folders` 20, `max_folder_users` 100, `max_ip_block_entries`
  500, `max_error_page_bytes` 65536, `error_page_codes` [401, 403, 404, 500,
  502, 503, 504]. Constants of the engine; show them as "N of M".

### 2. Error codes (message prefix `code: detail`)

| Code | gRPC status | When |
|---|---|---|
| `account_suspended` | FAILED_PRECONDITION | any change while the site's account is suspended (same string as email's) |
| `web_limit_reached` | RESOURCE_EXHAUSTED | more than 100 redirects, 20 folders, 100 users in a folder, 500 IP entries |
| `reserved_path` | INVALID_ARGUMENT | a redirect source or folder at or below `/.well-known/acme-challenge` or `/.oxpanel-error-pages` |
| `redirect_duplicate_source` | INVALID_ARGUMENT | two redirects with the same source (a trailing slash does not make them different) |
| `redirect_loop` | INVALID_ARGUMENT | a redirect (or a chain of the site's redirects) sends a request back to a redirect already followed — also through the site's aliases, percent-encoded or dotted forms; a whole-site redirect to the site itself |
| `redirect_reserved_target` | INVALID_ARGUMENT | the target's host is a name the engine serves for something else: the mail host name, a host-certificate name (the panel's own, the database browser's), another account's `webmail.`/`autoconfig.`/`autodiscover.` name |
| `site_redirect_exclusive` | FAILED_PRECONDITION | a whole-site redirect together with other redirects, or with any protected folder |
| `overlaps_protected_folder` | FAILED_PRECONDITION | a redirect source equal to, below or above a protected folder (enabled or not), or any redirect while `/` is protected; also returned by `PutProtectedFolder` when the new folder would overlap an existing redirect |
| `folder_not_found` | NOT_FOUND | `PutProtectedFolderUser`/`RemoveProtectedFolderUser` on a path that is not a protected folder |
| `folder_user_not_found` | NOT_FOUND | `RemoveProtectedFolderUser` for a user the folder does not have |
| `ip_duplicate` | INVALID_ARGUMENT | the same address/network twice in the list (after normalisation: `192.0.2.7` = `192.0.2.7/32`) |
| `block_everyone_unconfirmed` | INVALID_ARGUMENT | `0.0.0.0/0` or `::/0` without `block_everyone = true` |
| `error_page_code_unsupported` | INVALID_ARGUMENT | a code outside the seven |
| `error_page_too_large` | INVALID_ARGUMENT | HTML over 64 KiB |
| `weak_password` | INVALID_ARGUMENT | a folder password shorter than 8 or longer than 72 bytes (same string as email's) |

Plain validation failures (`invalid source: …`, `invalid target: …`,
`invalid status: …`, `invalid kind: …`, `invalid keep_path: …`,
`invalid path: …`, `invalid realm: …`, `invalid user: …`,
`invalid password: must not contain control characters`, `invalid cidr: …`,
`invalid note: …`) are INVALID_ARGUMENT; show the message next to the field.

### 3. Redirects

`ListRedirects{domain}` → `RedirectList`; `SetRedirects{domain, rules[]}` →
`RedirectList` (the stored list). `SetRedirects` replaces the **whole** list
atomically (send the full list; an empty list removes all).

`RedirectList`: `domain`, `rules[]`, `max_rules` (100), `changed`.

`RedirectRule`:

| Field | Rules |
|---|---|
| `kind` | `EXACT` (exactly the source path), `PREFIX` (the source and everything below it), `SITE` (the whole site; no source). UNSPECIFIED is refused. |
| `source` | starts with `/`; segments of `A-Z a-z 0-9 . _ ~ -`; no `//`, no `.`/`..` segment; ≤ 512 bytes, ≤ 32 segments. EXACT keeps a trailing `/` (`/a/` ≠ `/a`); PREFIX drops it and may not be `/` (use SITE). Empty for SITE. Stored normalised. |
| `target` | an `http://` or `https://` URL — host a domain name, an IPv4 address or `[IPv6]`, optional port, no user information (`a@b` refused), path and query of letters, digits and `- . _ ~ / ? : @ ! & ( ) * + , = %` (`%` only as `%XX`), no `#` — or a path on the same site starting with `/` (never `//`). ≤ 2048 bytes. Scheme and host are stored lower-case. |
| `status` | 301, 302, 307 or 308; 0 means 301 (stored as 301). |
| `keep_path` | PREFIX and SITE only (refused for EXACT): `/blog/2024/x` with source `/blog` and target `https://n.example/news` goes to `https://n.example/news/2024/x`. |
| `keep_query` | the request's query string is appended. A target that has a query of its own cannot keep the path or the query (refused). |
| `note` | ≤ 200 characters, no control characters; stored and returned, never used. |

Behaviour the panel should explain:

- Precedence is Nginx's: an EXACT rule wins over a PREFIX on the same path,
  the longest PREFIX wins; the list order is for display only.
- A same-site target (`/new`) answers with the name the visitor used
  (`http://www.example.com/new` when the request came on the alias).
- With a certificate and "redirect to HTTPS" on, plain HTTP first goes to
  HTTPS and the rule answers there.
- A request whose raw form does not start with the source (`/bl%6fg/x`) is
  still redirected, but without the rest of the path.
- Not possible: regex rules, rules with conditions (host, cookie, …),
  counters.

### 4. Custom error pages

`GetErrorPages{domain}` → `ErrorPageList`; `SetErrorPage{domain, code,
html}` → `ErrorPageList`; `ResetErrorPage{domain, code}` → `ErrorPageList`.

`ErrorPageList`: `domain`, `pages[]` (the codes that have a page,
ascending), `supported_codes` (the seven), `max_bytes` (65536), `changed`.
`ErrorPage`: `code`, `path` (relative to the account's home:
`.oxpanel/error-pages/<domain>/<code>.html`), `present` (the file is there
and a regular file), `size_bytes`.

- The HTML is not returned by these RPCs. To show or edit the current page,
  read `path` with `ReadFile` (tenant = the site's account; `vhost` scope).
- `SetErrorPage` writes the file **as the account** (it counts against the
  account's disk quota; a full quota fails with the file manager's error)
  and adds the `error_page` directive; `changed` is always true. A refusal
  of the file manager (the account replaced `~/.oxpanel` by a link, for
  example) comes back as the file manager's refusal (its status and
  message, as for `WriteFile`), and nothing is changed.
- `ResetErrorPage` removes the directive, then the file. Resetting a code
  that has no page is not an error (`changed=false`).
- `present=false` means the account deleted or replaced the file; Nginx then
  shows its own page. Offer "set again".
- Pages produced by PHP or the application itself (a CMS's 404) are not
  replaced. 502/504 appear when PHP-FPM or the application is down or slow;
  401 when a visitor fails a protected folder's password; 403 for a blocked
  address.
- Removing the site removes its pages.

### 5. Password-protected folders

`ListProtectedFolders{domain}` → `ProtectedFolderList`;
`PutProtectedFolder{domain, path, realm, disabled}`,
`RemoveProtectedFolder{domain, path}`,
`PutProtectedFolderUser{domain, path, user, password}`,
`RemoveProtectedFolderUser{domain, path, user}` → `ProtectedFolderList`
(the site's folders after the change).

`ProtectedFolderList`: `domain`, `folders[]`, `max_folders` (20),
`max_users_per_folder` (100), `changed`. `ProtectedFolder`: `path` (stored
without a trailing slash; `/` = the whole site), `realm`, `enabled`,
`users[]` (`name` only — **hashes and passwords are never returned**).

| Field | Rules |
|---|---|
| `path` | like a redirect source (a trailing `/` is dropped); `/` protects the whole site; not under the ACME or error-page paths. |
| `realm` | 1–64 printable ASCII characters without `" ' \ $ ; { }` and the backtick; empty = `Restricted`. Browsers show it in the prompt. |
| `disabled` | `PutProtectedFolder` creates a folder enabled unless `disabled`; on an existing folder it sets realm and switch, users stay. |
| `user` | `A-Z a-z 0-9 . _ -`, 1–64. |
| `password` | 8–72 bytes, no control characters (`weak_password` otherwise). Sent once; the engine keeps only a bcrypt hash. |

- `PutProtectedFolderUser` adds the user or replaces its password (takes
  effect at once). `RemoveProtectedFolder` is not an error for a folder that
  does not exist (`changed=false`); its users go with it.
- A folder with no users is enabled but lets nobody in.
- Nested folders: the innermost asks (users of `/a` do not open `/a/b`).
- A folder may not overlap a redirect (`overlaps_protected_folder`), and no
  folder may exist with a whole-site redirect (`site_redirect_exclusive`).
- The ACME path is never protected (certificates keep renewing).

### 6. IP blocker

`GetIpBlocklist{domain}` → `IpBlocklist`; `SetIpBlocklist{domain,
entries[], block_everyone}` → `IpBlocklist`. Replaces the whole list.

`IpBlocklist`: `domain`, `entries[]` (as stored), `max_entries` (500),
`changed`. `IpBlockEntry`: `cidr`, `note` (≤ 200 characters, never used).

- `cidr`: an IPv4 or IPv6 address, or a network in CIDR form. Host bits must
  be zero (`192.0.2.7/24` → `invalid cidr: '192.0.2.7/24' has host bits set;
  did you mean 192.0.2.0/24?`). IPv4-mapped IPv6 (`::ffff:1.2.3.4`) is
  refused (give the IPv4 address). Stored canonically: a single host without
  its prefix (`192.0.2.7`, `2001:db8::1`), networks as `addr/prefix`, IPv6
  compressed and lower-case.
- `0.0.0.0/0` / `::/0` need `block_everyone = true`; ask the customer to
  confirm ("nobody using IPv4 will be able to open this site").
- A blocked address gets 403 (the site's custom 403 page if it has one) for
  everything of the site, on HTTP and HTTPS, except the ACME challenge path.
- The address is the TCP peer. Behind a CDN or proxy in front of the host,
  blocking the visitor's address has no effect.

### 7. What the dry-run engine emulates

Everything: the records, the rendered server block (under the dry-run
state directory), the password files (under `<dry-run nginx dir>/oxpanel-auth`),
the error pages (written by the file manager's worker into the fake home),
every validation and error code. `nginx -t` always passes; `present` reflects
the fake home.

### 8. Suggested panel behaviour

- **Show once / never**: folder passwords are entered, never shown (there is
  nothing to show). Offer "set a new password" per user.
- **Ask for confirmation**: `block_everyone`; a whole-site redirect ("the
  site's own pages will no longer be served"); removing a protected folder
  ("its N users are removed"); disabling a folder.
- **Warn**: a protected folder on a site without HTTPS or without "redirect
  to HTTPS" (passwords travel readable); an IP entry that contains the
  address the customer is browsing from; keep-path on a target with a path
  that already ends in a file name.
- **Display**: redirects grouped by kind with Nginx's precedence explained
  in one line; for error pages a code list with "custom"/"default" and
  `present=false` as "the file was deleted"; "N of M" for every list.
- **Edits**: redirect and IP lists are replaced as a whole — read, change,
  send; send the list the customer sees, not a merge.


## Part B — Database browser (phpMyAdmin with single sign-on)

The panel's side of the database browser: phpMyAdmin with single sign-on.
Design: `2026-11-29-tier1-dbbrowser-design.md`. Proto: the section
`// --- Tier 1: database browser (engine 0.4.0) ---` of
`proto/oxpanel/v1/panel.proto` (service block and end of file).

### Host facts: `HostInfo.db_browser = 50` (`DatabaseBrowserInfo`)

`HostInfo` fields 51–52 are reserved for this stream and unused.

| Field | Meaning |
|---|---|
| `enabled = 1` (bool) | `OXPANEL_DB_BROWSER` is on (`install.sh --db-browser`). |
| `available = 2` (bool) | `OpenDatabaseBrowser` can be called now: on, phpMyAdmin installed, the name free, the certificate in place. |
| `host_name = 3` | The name it is served as (its own origin), e.g. `db.example.net`. Empty when not configured. |
| `url = 4` | Where the token is POSTed: `https://<host_name>/oxpanel-signon.php`. |
| `reason = 5` | Why it is not available (empty when it is), in plain words, e.g. `the database browser is off on this host (install.sh --db-browser)`, `phpMyAdmin is not installed (…)`, `db.x is a name of the site … of account '…'`, `waiting for its certificate (the name does not resolve; oxpanel-ctl cert host db-browser)`. |
| `certificate_ready = 6` (bool) | Its host certificate (`db-browser`) is in place. |
| `session_minutes = 7` | Lifetime of a session (5..=240, default 30). |
| `max_sessions_per_account = 8` | Live sessions per account (1..=20, default 3). |
| `upload_max_mb = 9` | Largest import (default 64). |

Suggested panel behaviour: show the "Open database browser" action only when
`available`; when `enabled && !available`, show `reason` to staff (not to
customers: "temporarily unavailable").

### RPCs

#### `OpenDatabaseBrowser(OpenDatabaseBrowserRequest) → OpenDatabaseBrowserResponse` — scope `vhost`

Request: `tenant = 1` (account name).

Response:

| Field | Meaning |
|---|---|
| `url = 1` | The sign-on URL. |
| `token = 2` | 43 characters (base64url, 256 random bits). **Returned only here, once.** Never log it, never put it in a URL, never store it. |
| `session = 3` | `DatabaseBrowserSession` (below), `claimed = false`. |
| `sessions_open = 4` | Live sessions of the account including this one. |
| `sessions_max = 5` | The limit. |

Effect: a temporary MariaDB account with exactly the account's databases that
exist (the account users' privileges; nothing global); a single-use ticket.

**How the panel uses it.** Make the *customer's browser* POST the token as
the form field `token` to `url`, within 120 s (`session.claim_by`), e.g. an
auto-submitting form in a new tab:

```html
<form method="post" action="{url}" target="_blank" rel="noopener">
  <input type="hidden" name="token" value="{token}">
</form>
```

Never a link or a redirect with the token in the query string (the sign-on
page ignores `GET` parameters and answers "session has ended"). The token
works once; a second POST answers 403 "already used or has expired". Call
`OpenDatabaseBrowser` per click; do not cache tokens.

Errors (message `code: detail`):

| Code | gRPC status | When |
|---|---|---|
| `db_browser_unavailable` | FAILED_PRECONDITION | off, not installed, its name taken, or waiting for its certificate |
| `database_server_unavailable` | FAILED_PRECONDITION | MariaDB not installed / not running / root not admitted |
| `no_databases` | FAILED_PRECONDITION | the account has no (ready) database |
| `account_suspended` | FAILED_PRECONDITION | the account is suspended (same string as email's) |
| `session_limit_reached` | RESOURCE_EXHAUSTED | `sessions_max` live sessions already ("N of M" in the detail) |
| (no code) `tenant '<x>' not found` | NOT_FOUND | unknown account |
| (no code) `tenant '<x>' is not ready` | FAILED_PRECONDITION | account being created/deleted |
| (no code) `invalid tenant: …` | INVALID_ARGUMENT | malformed name |

#### `ListDatabaseBrowserSessions(ListDatabaseBrowserSessionsRequest) → ListDatabaseBrowserSessionsResponse` — scope `read`

Request: `tenant = 1` (empty: every account's — staff view).
Response: `sessions = 1` (repeated `DatabaseBrowserSession`, live ones only),
`sessions_max = 2`, `session_minutes = 3`. Errors: `invalid tenant`.

`DatabaseBrowserSession`: `id = 1` (24 hex digits), `tenant = 2`,
`created_at = 3`, `claim_by = 4`, `expires_at = 5` (Timestamps), `claimed = 6`
(the token was used), `databases = 7` (the account's databases it reaches).

#### `CloseDatabaseBrowserSessions(CloseDatabaseBrowserSessionsRequest) → CloseDatabaseBrowserSessionsResponse` — scope `vhost`

Request: `tenant = 1`, `session_id = 2` (empty: all of the account's).
Response: `closed = 1` (how many ended). The temporary accounts are dropped
and their connections ended at once; phpMyAdmin then sends the customer to
"session ended".

| Code | gRPC status | When |
|---|---|---|
| `session_not_found` | NOT_FOUND | `session_id` is not a live session of this account (also another account's id) |
| `database_server_unavailable` | FAILED_PRECONDITION | MariaDB down (sessions stay; retried by the engine every minute) |
| (no code) `invalid session_id: …` / `invalid tenant: …` | INVALID_ARGUMENT | malformed |

Closing an account with no session returns `closed = 0`.

### Drift kinds (Reconcile)

`DRIFT_KIND_DB_BROWSER_CONFIG_DRIFT = 52`, `DRIFT_KIND_DB_BROWSER_SESSION_DRIFT = 53`,
`DRIFT_KIND_ORPHAN_DB_BROWSER_ACCOUNT = 54` (55 reserved, unused). Staff-only;
the fix is "restart the daemon".

### States of a session

`creating` (record written, account being made; never returned to a caller,
rolled back after a crash) → `ready` (returned; `claimed` once the token was
used) → `closing` → gone. Ends at `expires_at`, when unclaimed after
`claim_by`, on Close, on suspension, on deletion of the account, at start-up
if interrupted. Resuming an account gives nothing back.

### What the dry-run engine emulates

`--dry-run`: the browser is on with the name `db.dry-run.example`, phpMyAdmin
and the certificate treated as present; `OpenDatabaseBrowser` creates the
temporary account in the emulated MariaDB (the account needs a database:
`CreateDatabase` first) and returns a real-looking URL and token (nothing
answers at that URL). List and Close work; suspension and deletion end
sessions. `HostInfo.db_browser` reports `available = true`.

### Suggested panel behaviour

- Customers: one "Open phpMyAdmin" button per account (or on the databases
  page) when `available`; no confirmation needed (it opens a new tab). Show
  `no_databases` as "create a database first"; `session_limit_reached` as "close
  an open database session" with a list (`ListDatabaseBrowserSessions`) and a
  close button per session (`CloseDatabaseBrowserSessions` with `session_id`).
- Staff: "End all database sessions" per account (no confirmation needed; it
  only logs people out of phpMyAdmin), and the host status (`reason`).
- The token is shown to nobody and stored nowhere; it exists only in the
  response and the auto-submitted form.
- Suspension and deletion need no extra call: the engine ends sessions itself.


## Part C — One-click apps (WordPress first)

Design record:
`2026-11-29-tier1-apps-design.md`. Proto: `proto/oxpanel/v1/panel.proto`,
section "Tier 1: one-click apps (engine 0.4.0)". Nothing existing changed:
engine 0.4.0 answers panel 0.2.2 exactly as 0.3.2 did.

Additions to existing messages: `HostInfo.apps_available = 53`,
`HostInfo.apps_detail = 54`; `DriftKind.DRIFT_KIND_APP_INSTALLATION_DRIFT = 56`,
`DRIFT_KIND_APP_CACHE_DRIFT = 57`. (`HostInfo` 55, `DriftKind` 58–59 and
`JobKind` 5–6 stay unused: app jobs have their own messages, because `Job` has
no field for progress or a one-time password and no reserved numbers.)

### RPCs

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

### Fields and limits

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

### `AppJob`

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

### `AppInstallation`

`id`, `tenant`, `app`, `domain`, `path`, `url`, `version` (read from the files;
may change when WordPress updates itself), `database`, `database_user`,
`admin_user`, `auto_updates`, `managed`, `state` (`INSTALLING`, `READY`,
`REMOVING`, `FOUND`), `installed_at`, `locale`.

### Refusal codes (`code: detail` message prefix)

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

### Lifecycle the panel sees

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

### Dry-run engine

`oxpanel-daemon --dry-run` answers every RPC above. Installing runs the real
job against the fake OS: the "download" delivers a built-in fixture release
(version `6.9-fixture`, valid SHA-1), the database and user are created in the
emulated MariaDB, the release is placed by the real worker into the dry run's
home directory, the installer is emulated (succeeds), and the password is
handed out once as on a real host. `ListAppCatalog` reports `available=true`.

### Suggested panel behaviour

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
