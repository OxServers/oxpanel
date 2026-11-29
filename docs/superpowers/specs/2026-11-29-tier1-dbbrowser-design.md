# Database browser (phpMyAdmin) with single sign-on — design

Date: 2026-11-29. Engine 0.4.0, stream D of "tier 1" (branch
`m8-tier1-dbb`, from `main` 6d3a841 = v0.3.2). Written before the code;
the section "As built" at the end records what changed on the way.

## Goal

A customer opens phpMyAdmin from the panel with one click, sees exactly
the databases of its own account and nothing else, and never types or
learns a database password. The operator switches the component on with
`install.sh --db-browser`; it is off by default (also with `--yes`), and an
upgrade never installs it.

It follows the engine's rules: a request that cannot succeed is refused
before anything is created; a record is written before every side effect
and drives recovery; every file is rendered from records and checked by
`Reconcile`; secrets never reach argv, logs, records or read RPCs; a
suspended account gets nothing; nothing runs with another account's
identity.

## The pieces

| Part | From | Notes |
|---|---|---|
| phpMyAdmin 5.2.3 | EPEL 9 (`phpMyAdmin`, noarch) | requires `php-fpm`, `php-mysqli`, … and *a* `webserver`: Nginx provides it, so `httpd` is **not** pulled in (checked in the dev image and on the VM) |
| PHP-FPM master `oxpanel-db-browser.service` | shipped by the engine RPM | own account `oxpanel-dbbrowser`, socket only Nginx may use |
| Nginx server for the browser's host name | rendered by the engine | `/etc/nginx/conf.d/oxpanel-db-browser.conf` |
| phpMyAdmin's configuration | rendered by the engine | `/etc/phpMyAdmin/config.inc.php` (taken over, see below) |
| The sign-on script | rendered by the engine | `/etc/oxpanel-db-browser/signon.php` |
| HTTPS | the host-certificate machinery (0.3.2) | consumer `db-browser`, registered by the engine |

### Host name

`OXPANEL_DB_BROWSER_NAME`, required when `OXPANEL_DB_BROWSER=true`.
`install.sh` uses `--db-browser-hostname`, else `db.<this host's FQDN>`
(never invented without a dot); it must resolve to the host for its
certificate, which the summary says.

**Why a name of its own** rather than a path below the panel's or a site's
name: a browser isolates origins. phpMyAdmin runs a lot of JavaScript over
data the customer (or an attacker who got data into a customer's database)
controls; on its own origin, a cross-site-scripting flaw in it cannot read
the panel's cookies or call the panel's API, and the panel's own
Content-Security-Policy need not make room for it. A path on a site would
also put it on a customer's origin.

The name must be distinct from every other name the engine serves: a site
or alias of any account (refused when a site is configured, and the
browser reports itself unavailable if a site already holds it), the mail
host name and the webmail/autoconfiguration names, and any other
host-certificate registration (the panel's). On a conflict the browser is
*unavailable* with the reason, nothing is rendered for it.

### HTTPS

The engine writes the registration `/etc/oxpanel/host-certificates.d/db-browser.conf`
(`name=<name>`, `challenges=engine`) itself whenever the component is on,
and removes it when it is off — it is the consumer, and a registration that
follows the configuration cannot go stale after a rename. (The brief had
install.sh write it; the engine doing it also covers hand-edited
configuration and `--only` runs.) Because the browser's own Nginx server
answers port 80 for the name (with the challenge location), the
host-certificate challenge file does not render a second server for it
(`host_certs::served_names` includes it).

Until the certificate exists, port 80 answers the challenge and `503` for
everything else (no password, no token ever crosses plain HTTP), there is
no port-443 server for the name, and `OpenDatabaseBrowser` is refused
(`db_browser_unavailable: waiting for its certificate`). When the
host-certificate sweep installs it, the browser's server is re-rendered at
once (a hook in `host_certs::install`) and at the latest by the browser's
own minute sweep: port 80 then redirects to HTTPS; 443 serves with HSTS,
`X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`.

### The package's own entry points (neutralised)

- **`/etc/nginx/default.d/phpMyAdmin.conf`** would publish phpMyAdmin at
  `/phpMyAdmin/` in the distribution's default server, through the stock
  `php-fpm` pool (as `apache`, cookie login). The engine's catch-all
  usually hides that server, but not when `OXPANEL_NGINX_DEFAULT_SERVER=false`.
  While the component is on, the engine owns this one file: it holds a
  comment and no location; `Reconcile` reports any other content
  (`DB_BROWSER_CONFIG_DRIFT`) and convergence rewrites it. It is
  `%config(noreplace)`, so package updates leave it so. `install.sh` writes
  the same content right after installing the package, before Nginx is
  reloaded. (Roundcube's equivalent file is handled the same way by the
  mail stage.)
- **`/etc/httpd/conf.d/phpMyAdmin.conf`** is inert: httpd is not installed
  (and `install.sh` refuses to run beside an enabled httpd).
- **`/etc/phpMyAdmin/config.inc.php`**: its path is fixed in the package's
  `libraries/vendor_config.php` (as are `tempDir` and `cacheDir` under
  `/var/lib/phpMyAdmin`, apache-owned). The package's file configures
  *cookie* login for any MariaDB account on the server — a password-guessing
  surface for every account on the host. So the engine takes the file over
  (the original is kept once as `config.inc.php.oxpanel-orig`) and renders
  a signon-only configuration; it is `root:oxpanel-dbbrowser 0640` because
  it carries the cookie-encryption secret. `rpm -V phpMyAdmin` reports the
  changed file (it is `%config`); that is expected and documented.
- **`/usr/share/phpMyAdmin/setup/`** and everything but the three
  top-level scripts (`index.php`, `url.php`; `show_config_errors.php` is
  refused too) are denied by the Nginx server; the sign-on script has an
  exact location of its own.

### The PHP-FPM master

`oxpanel-db-browser.service` (shipped, `ConditionPathExists=` its rendered
configuration, enabled and started by the engine): `User=oxpanel-dbbrowser`
(sysusers), `SupplementaryGroups=apache` only to traverse
`/etc/phpMyAdmin` (root:apache 0750) and read the shipped routes cache in
`/var/lib/phpMyAdmin/cache` — nothing else on an OxPanel host runs as
apache (the shared pool is masked, httpd absent; Roundcube's master holds
the same group for the same reason). Socket `/run/oxpanel-db-browser/php.sock`
with `listen.acl_users = nginx`; directory labelled `httpd_var_run_t`.
`PrivateNetwork=yes` (phpMyAdmin reaches MariaDB on its UNIX socket, which
works across network namespaces), `RestrictAddressFamilies=AF_UNIX`,
`ProtectSystem=strict`, `ProtectHome=yes` (no account's home is even
visible), `PrivateTmp`, no capabilities, `NoNewPrivileges`, SELinux domain
`oxpanel_app_t`. PHP: `open_basedir` = phpMyAdmin's files, its
configuration, the browser's own data directory; `allow_url_fopen` and
`allow_url_include` off; `mysqli.allow_local_infile` off; `expose_php`
off; process-spawning functions disabled; sessions and temporary files in
`/var/lib/oxpanel-db-browser/php` (0700, the service's own
`StateDirectory`); `session.use_strict_mode`; uploads and POST bounded by
`OXPANEL_DB_BROWSER_UPLOAD_MB` (default 64, also Nginx's
`client_max_body_size`); `ExecTimeLimit`/`max_execution_time` 300 s.

### phpMyAdmin's configuration (rendered)

One server: `localhost` through the MariaDB socket; `auth_type = signon`
(session `OxDbBrowserSignon`, `SignonURL` the sign-on script, `LogoutURL`
the same with `?signed-out`, signon cookie `Secure; HttpOnly; SameSite=Lax`
— Lax because the first request arrives as a cross-site POST from the
panel and the redirect after it must carry the cookie);
`AllowArbitraryServer = false`, `AllowRoot = false`,
`AllowNoPassword = false`; `UploadDir = SaveDir = ''`; no configuration
storage (`controluser`, `pmadb` empty, the warning about it off);
`VersionCheck = false`, `SendErrorReports = 'never'`,
`ShowPhpInfo = false`, `ShowServerInfo = false`, `ZeroConf = false`,
`ShowCreateDb = false`, `ShowChgPassword = false`,
`AllowUserDropDatabase = false`; `hide_db` for `information_schema`,
`performance_schema`, `mysql`, `sys`; `LoginCookieValidity` = the session
lifetime; `TempDir` in the browser's data directory;
`CookieSameSite = 'Strict'` for phpMyAdmin's own cookies; a random
32-character `blowfish_secret` generated once and kept root-only in the
engine's state (`/var/lib/oxpanel/db-browser/blowfish.secret`, 0600).

## Single sign-on

### Chosen: a temporary MariaDB account per session

`OpenDatabaseBrowser(tenant)` (`vhost` scope — it opens the account's own
data, like `ReadFile`):

1. **Refusals first**, before anything is created: the component off, not
   installed, its name in conflict or without its certificate
   (`db_browser_unavailable`); the account unknown or not ready; suspended
   (`account_suspended`); MariaDB not usable (`database_server_unavailable`);
   no ready database of the account on the server (`no_databases`); the
   account already at its number of live sessions (`session_limit_reached`,
   `OXPANEL_DB_BROWSER_MAX_SESSIONS`, default 3).
2. **Record** `/var/lib/oxpanel/db-browser/sessions/<id>.json` (root 0600)
   in state `creating`: id (96 random bits, 24 hex), account, the
   databases, the SHA-256 of the token, creation time, claim deadline
   (+120 s), expiry (+`OXPANEL_DB_BROWSER_SESSION_MINUTES`, default 30,
   5..=240).
3. **Account** `'oxpanel_dbb_<id>'@'localhost'` created with the hash of a
   random 32-character password (`mysql_native_password`, the hash only on
   the client's standard input, as for account users),
   `MAX_USER_CONNECTIONS 10`, and on each of the account's databases
   exactly the engine's account-user privilege list (`DB_PRIVILEGES`:
   never `GRANT OPTION`, never a global privilege — no `FILE`, `SUPER`,
   `PROCESS`, `CREATE USER`, `SHOW DATABASES`), database names escaped as
   grant patterns. The prefix `oxpanel_` is reserved for account names, so
   no account's object can ever carry it.
4. **Ticket** `/var/lib/oxpanel-db-browser/tickets/<sha256(token) hex>`,
   `root:oxpanel-dbbrowser 0640`, JSON with the user, the password, the
   claim deadline and the expiry. The directory is `root:oxpanel-dbbrowser
   0730`: the browser's account can open a file whose name it knows and
   remove it, but cannot list the directory.
5. **Ready**; an info line in the journal: account, peer, temporary
   account, expiry — never the token or the password.
6. Returned: the sign-on `url` (`https://<name>/oxpanel-signon.php`), the
   `token` (256 random bits, base64url) **once**, `claim_by`, `expires_at`,
   the session.

The panel makes the customer's browser **POST** the token to the URL (a
form, never a link: a token in a URL would land in access logs, history
and `Referer`). The sign-on script accepts only a well-formed token, reads
the ticket named by its hash and then `unlink()`s it: only the request
whose unlink succeeds proceeds, so a token works once. It checks the claim
deadline, starts a fresh session (strict mode, a new id), puts the user and
password into phpMyAdmin's signon session and redirects (303) to
phpMyAdmin. Every failure is the same terse "already used or expired"
page (no oracle). A `GET` (phpMyAdmin sends people there when their
session ended, and after "log out", which also destroys the signon
session) says the session ended.

**Ending a session** = lock the account, `KILL USER` (open connections end
now), `DROP USER` (its grants go with it), remove the ticket, remove the
record. It happens:

- at expiry, and for a session never claimed within 120 s (the ticket is
  still there), by the browser's sweep (every minute, and at start-up);
- on `CloseDatabaseBrowserSessions(tenant[, session_id])` (`vhost`);
- when the account is suspended (before its own database accounts are
  locked), and when it is deleted (plain and cascading deletion);
- at start-up for every record left `creating` or `closing` by a crash
  (a session whose token was never returned is rolled back, never
  completed), every `oxpanel_dbb_*` account on the server without a live
  record (`Reconcile`: `ORPHAN_DB_BROWSER_ACCOUNT`), and every ticket
  without a record.

A database deleted while a session lives: MariaDB keeps the grant row of a
dropped database, so the temporary account keeps a (useless) grant on the
name until the session ends. Database names are namespaced by account, so
such a row can only ever cover a database of the *same* account; the
engine's database checks (`claimable`, `Reconcile`'s foreign-reach check)
therefore leave the temporary accounts to the browser's own checks, which
report a temporary account holding anything but grants on its account's
databases (`DB_BROWSER_SESSION_DRIFT`).

### Rejected: a token validated by the engine over a local socket

phpMyAdmin's `signon` could instead be fed by a script that hands the
token to the engine over a socket and receives credentials back. Either
the engine would then return *some* database credentials — the customer's
own users' passwords are only stored as hashes, so it would still have to
create an account, i.e. the chosen design plus a socket — or phpMyAdmin
would log in with one long-lived privileged account and filter what it
shows, making phpMyAdmin's own code the only barrier between accounts
(`only_db` is a display filter, not a privilege). A socket also means a
new listener in the root daemon (or a new helper) reachable from the
browser's PHP, i.e. a new attack surface whose peer is the least trusted
code on the host. The ticket files need nothing new: root writes a file,
the browser's account reads and removes it, and MariaDB's own privilege
system is what separates accounts, as for every account user.

What the chosen design accepts: the temporary password sits in the
browser's PHP session file (0700 directory of its own account) for the
session's life; anyone who can run code as `oxpanel-dbbrowser` can use the
sessions that are live at that moment (that is phpMyAdmin itself, i.e. the
same as compromising phpMyAdmin). After expiry the password opens nothing.

## Suspension, deletion, backups

- Suspending: sessions end (above); opening is refused
  (`account_suspended`). Resuming gives nothing back (open again).
- Deleting: sessions end; nothing is left (no data belongs to a session).
- Backups and restores: sessions are not backed up (they are minutes
  long and their accounts do not survive the backup's own lifetime); a
  restore never recreates one. Nothing per account is configured.
- Sites: a site cannot take the browser's name (`invalid domain`).

## Reconcile and convergence

- `DB_BROWSER_CONFIG_DRIFT` (52): a rendered file missing or different
  (Nginx server, PHP-FPM configuration, phpMyAdmin's configuration, the
  sign-on script, the package's `default.d` file, the registration), the
  service not running while on, the component's files or sessions present
  while off, or the browser unavailable while configured (with the reason).
- `DB_BROWSER_SESSION_DRIFT` (53): a session record interrupted, expired
  but still present, of an account that no longer exists or is suspended,
  its temporary account missing, or holding more than its account's
  databases.
- `ORPHAN_DB_BROWSER_ACCOUNT` (54): an `oxpanel_dbb_*` account on the
  server, or a ticket file, that no record accounts for.

Start-up convergence (and `Reconcile`'s advice, "restart the daemon")
repairs: files rendered, service enabled and started (or, when off,
stopped and the Nginx server and registration removed — phpMyAdmin's
configuration stays the engine's signon-only one: the package's would be
the less safe file), sessions swept, orphans dropped.

## Dry run

`--dry-run` switches the component on (unless configured off) with the
name `db.dry-run.example`, all paths below the state directory, phpMyAdmin
and the certificate treated as present: `OpenDatabaseBrowser` creates the
temporary account in the fake MariaDB and returns a real token and URL
(that opens nothing). `HostInfo.db_browser` reports it.

## Not included

Access to another account's databases or to server administration; the
customer's own database users (the browser never uses or reveals them);
phpMyAdmin's configuration storage (bookmarks, relations, history —
it would need a control user and a database of its own);
`UploadDir`/`SaveDir` (server-side files); two-factor in phpMyAdmin (the
panel's sign-in is the authentication); choosing another server; per-IP
binding of the session (customers move between networks); a CSRF-proof
binding of the sign-on POST to the panel's browser session (a "login CSRF"
would sign the victim into the *attacker's* databases; documented
residual risk); themes or plugins beyond the package's.

## As built

As designed, with these details settled on the way:

- **Package facts verified** in the dev image and on the VM: EPEL 9
  `phpMyAdmin-5.2.3-1.el9` (noarch); `vendor_config.php` fixes
  `configFile=/etc/phpMyAdmin/config.inc.php`, `tempDir` and `cacheDir` under
  `/var/lib/phpMyAdmin` (apache 0750; the shipped `routes.cache.php` is
  read through the group `apache`); `/etc/phpMyAdmin` is `root:apache 0750`;
  it ships `/etc/nginx/default.d/phpMyAdmin.conf` and
  `/etc/httpd/conf.d/phpMyAdmin.conf`; it requires `webserver`, which Nginx
  provides (httpd is not installed — checked in phase 23).
- **Ending a session** is `DROP USER IF EXISTS` *then* `KILL USER` in one
  script: once dropped nobody can connect, so no connection can slip in
  between (`KILL USER` of an account without connections, or without an
  account, succeeds on MariaDB 10.5 — checked).
- **The engine writes the host-certificate registration** (and removes it,
  with the certificate pair, when switched off), rather than `install.sh`.
- **The database module's foreign-reach checks** (`claimable` when a
  database is created, `Reconcile`'s check of accounts reaching managed
  databases) skip the browser's temporary accounts, which the browser's own
  drift check covers; otherwise a database dropped and created again under
  the same name during a session would have been refused as "reachable by an
  account OxPanel does not manage" (test
  `a_dropped_database_does_not_block_its_recreation`).
- **Sign-out**: phpMyAdmin's "log out" goes to the sign-on page (`GET`), which
  destroys the signon session; the temporary account stays until expiry or
  Close (nobody holds its password any more).
- **Dry run** switches the browser on always (with `db.dry-run.example`
  unless a name is configured).
- `HostInfo` uses one message field (50); 51–52 and drift kind 55 stay
  reserved and unused.
