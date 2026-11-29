# Tier 1 panel contract — database browser (stream D, engine 0.4.0)

The panel's side of the database browser: phpMyAdmin with single sign-on.
Design: `2026-11-29-tier1-dbbrowser-design.md`. Proto: the section
`// --- Tier 1: database browser (engine 0.4.0) ---` of
`proto/oxpanel/v1/panel.proto` (service block and end of file).

## Host facts: `HostInfo.db_browser = 50` (`DatabaseBrowserInfo`)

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

## RPCs

### `OpenDatabaseBrowser(OpenDatabaseBrowserRequest) → OpenDatabaseBrowserResponse` — scope `vhost`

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

### `ListDatabaseBrowserSessions(ListDatabaseBrowserSessionsRequest) → ListDatabaseBrowserSessionsResponse` — scope `read`

Request: `tenant = 1` (empty: every account's — staff view).
Response: `sessions = 1` (repeated `DatabaseBrowserSession`, live ones only),
`sessions_max = 2`, `session_minutes = 3`. Errors: `invalid tenant`.

`DatabaseBrowserSession`: `id = 1` (24 hex digits), `tenant = 2`,
`created_at = 3`, `claim_by = 4`, `expires_at = 5` (Timestamps), `claimed = 6`
(the token was used), `databases = 7` (the account's databases it reaches).

### `CloseDatabaseBrowserSessions(CloseDatabaseBrowserSessionsRequest) → CloseDatabaseBrowserSessionsResponse` — scope `vhost`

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

## Drift kinds (Reconcile)

`DRIFT_KIND_DB_BROWSER_CONFIG_DRIFT = 52`, `DRIFT_KIND_DB_BROWSER_SESSION_DRIFT = 53`,
`DRIFT_KIND_ORPHAN_DB_BROWSER_ACCOUNT = 54` (55 reserved, unused). Staff-only;
the fix is "restart the daemon".

## States of a session

`creating` (record written, account being made; never returned to a caller,
rolled back after a crash) → `ready` (returned; `claimed` once the token was
used) → `closing` → gone. Ends at `expires_at`, when unclaimed after
`claim_by`, on Close, on suspension, on deletion of the account, at start-up
if interrupted. Resuming an account gives nothing back.

## What the dry-run engine emulates

`--dry-run`: the browser is on with the name `db.dry-run.example`, phpMyAdmin
and the certificate treated as present; `OpenDatabaseBrowser` creates the
temporary account in the emulated MariaDB (the account needs a database:
`CreateDatabase` first) and returns a real-looking URL and token (nothing
answers at that URL). List and Close work; suspension and deletion end
sessions. `HostInfo.db_browser` reports `available = true`.

## Suggested panel behaviour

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
