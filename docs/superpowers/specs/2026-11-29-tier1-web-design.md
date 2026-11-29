# Tier 1 web tools: redirects, custom error pages, password-protected folders, IP blocker — design

Date: 2026-11-29. Status: implemented on branch `m8-tier1-web` (from `main`
6d3a841, v0.3.2), for engine 0.4.0. Written before the code; the sections
marked *(found while building)* were added afterwards.

Four customer tools that each change a site's Nginx server block. They are
one stream because they interact through Nginx's location precedence and its
request phases, and getting that interaction wrong is exactly how a protected
folder is bypassed or a blocked address still gets an answer. The decisions
the owner is most likely to want to change are listed at the end.

## 0. Two facts about Nginx that shape everything

Measured on AlmaLinux 9's Nginx 1.20.1 in the dev image before writing any
code (the same config also runs in the integration container and on the
acceptance VM):

1. **`return` runs in the rewrite phase, before the access phase.** `allow`/
   `deny` and `auth_basic` are access-phase checks, so a `location` that
   answers with `return 301 …` is answered *before* either is consulted. A
   redirect rendered the obvious way would bypass both an IP block made of
   `deny` lines and a protected folder's password.
2. **Access rules are inherited only by locations without rules of their
   own**, so a `deny` list at server level silently stops applying in any
   location that says `allow` or `deny` itself (the dot-file rule does).

Consequences, each explained below: the IP blocker is enforced in the
*server rewrite phase* (before any location is chosen, so no location —
redirects included — can escape it); redirect sources may not overlap a
protected folder (so `return` never stands in for a password check).

## 1. State: fields of the site's record

All four tools are per site. Their state is one new field of `VHostRecord`,
`web: WebTools` (`#[serde(default, skip_serializing_if = "is_empty")]`):

```
WebTools { redirects: [RedirectRule], error_pages: [u16],
           folders: [ProtectedFolder], ip_block: [IpBlockEntry] }
```

Why the site record and not a record of its own: `render_vhost` (the single
definition of "what the site's file should contain") is called from
configure, suspension/resumption, reconcile, start-up convergence, PHP
settings and certificates; it takes the site record. A field there is picked
up by all of them with no new plumbing, exactly as `php_settings` is. A
separate record would have to be loaded inside a function that today does no
I/O, or every caller changed. `ConfigureVirtualHost` keeps the field as it is
(the request has no such fields — the old panel 0.2.2 keeps working and
cannot wipe them by re-saving a site).

The record is root-only (0600, `/var/lib/oxpanel/vhosts`). It holds the
bcrypt hashes of protected-folder users; see §4 for why that is acceptable
and how backups treat it.

## 2. Allow-listed values (nothing customer-supplied reaches Nginx otherwise)

Newtypes in `webtools/types.rs`, property-tested in `tests/tier1_properties.rs`:

| Value | Rule |
|---|---|
| `WebPath` (redirect source, folder) | starts with `/`; `/`-separated segments of `[A-Za-z0-9._~-]`; no empty segment (`//`), no `.`/`..` segment; ≤ 512 bytes, ≤ 32 segments; one trailing `/` accepted (kept for exact redirect sources, dropped for prefixes and folders). Never equal to or below `/.well-known/acme-challenge` or `/.oxpanel-error-pages` (`reserved_path`). |
| `RedirectTarget` | either an absolute `http`/`https` URL — scheme case-folded, host a valid `Domain` (lower-cased) or an IPv4 literal or a bracketed IPv6 literal, optional port 1–65535, no user info (`@` in the authority is refused: `https://good@evil`), path and query of RFC 3986 unreserved characters, `/ ? : @ ! & ( ) * + , = ~ % -`; `%` only as `%XX` — or a path on the same site starting with `/` (never `//`). No whitespace, control characters, `" ' \ $ ; { } ` < > ^ | #`, no fragment; ≤ 2048 bytes. Rendered inside double quotes; with `$` excluded no variable can be expanded. |
| realm | 1–64 printable ASCII characters except `" ' \ $ ; { }` and the backtick; default `Restricted`. |
| user name | `[A-Za-z0-9._-]{1,64}` (no `:`: it is the field separator of the password file). |
| password | 8–72 bytes (bcrypt reads 72), no control characters. Never logged, never returned, never in argv. |
| IP entry | `std::net::IpAddr` + prefix length (`/32`, `/128` implied); host bits must be zero (`192.0.2.7/24` is refused with "did you mean 192.0.2.0/24" — silently widening or narrowing what a customer typed is worse than asking); IPv4-mapped IPv6 (`::ffff:a.b.c.d`) refused (an IPv4 client arrives as IPv4 here, the entry would never match); `0.0.0.0/0` and `::/0` refused unless `block_everyone` is set; duplicates refused. |
| note (IP entries, redirects) | ≤ 200 characters, no control characters. Stored and returned, **never rendered** into any file. |
| error page | code in the supported set; HTML ≤ 64 KiB, valid UTF-8. The content is the customer's own web content (it is served only on the customer's own site), so it is not filtered. |

## 3. IP blocker

Per site, at most **500** entries (constant `MAX_IP_ENTRIES`), set as a
whole list (`SetIpBlocklist` replaces it atomically; the order is kept for
display).

Rendered as a `geo` block in the site's file (http context) and three lines
at the top of each server block of the site (both ports):

```
geo $oxpanel_ipb_<16 hex of sha256(domain)> {
    default 0;
    192.0.2.0/24 1;
    2001:db8::/32 1;
}
server {
    ...
    set $oxpanel_block $oxpanel_ipb_<h>;
    if ($uri ~ "^/[.](well-known/acme-challenge|oxpanel-error-pages)/") { set $oxpanel_block 0; }
    if ($oxpanel_block) { return 403; }
```

- **Server rewrite phase**: these run before a location is chosen, so they
  apply to every location — static files, PHP, the application, redirects,
  protected folders — and no location can opt out by carrying its own access
  rules (fact 2). The brief's `deny` lines were rejected for that reason and
  fact 1 (a `deny` does not stop a redirect).
- `$uri` is Nginx's normalised path (percent-decoded, `.`/`..` resolved,
  slashes merged), so `/.well-known/acme-challenge/../x` is `/x` and blocked.
  The ACME path stays reachable (a blocked address may be the CA's validation
  server — a certificate must not stop renewing because a customer blocked a
  range); the internal error-page location is exempt so a blocked visitor
  gets the site's own 403 page if it has one. Measured: with a `map` instead
  of `set`/`if` the value is cached across the internal redirect to the error
  page and the custom page is never shown; `set` is re-evaluated.
- `$remote_addr` is the TCP peer: there is no `real_ip`/`X-Forwarded-For`
  handling anywhere in the engine's configuration, so a client cannot claim
  another address. Behind a proxy or CDN the blocker sees the proxy (stated
  in the handbook).
- Stays in force **while the account is suspended** (a blocked address gets
  403, everyone else 503): a suspension is not a reason to let a blocked
  attacker probe the site. The variable name is derived from the domain by a
  hash because domains contain `.` and `-` (not allowed in variable names) and
  a lossy mapping (`a-b.com` / `a.b.com`) would collide.
- Not included: blocking by country, rate limiting, host-wide (firewall)
  blocks — the firewall and fail2ban are the host's tools.

## 4. Password-protected folders

Per site at most **20** folders, **100** users per folder.

**Hash.** bcrypt `$2y$`, cost **8**, computed in the daemon (the `bcrypt`
crate the mailbox passwords already use). Proven: AlmaLinux 9's libxcrypt
4.4.18 (what Nginx's `auth_basic_user_file` calls through `crypt(3)`)
verifies `$2y$` (dev image, integration container, and for real through
Nginx on the acceptance VM). yescrypt (`$y$`) is also verified by libxcrypt
but has no audited Rust implementation in our dependency set; bcrypt is
equivalent in strength for this use and already vetted. **Cost 8, not the
mailboxes' 12**: Nginx runs `crypt()` synchronously in its worker on *every*
request that carries credentials (no cache), so the cost is paid per image
and stylesheet of a protected page. Measured in the dev image: cost 7 ≈ 6 ms,
8 ≈ 12 ms, 10 ≈ 47 ms, 12 ≈ 190 ms per request. Cost 8 keeps a page with 15
protected assets around 0.2 s of CPU while still costing an offline attacker
2^8 rounds per guess; Nginx only runs `crypt()` for a user name that exists
in the file, so an unauthenticated stranger cannot make it burn CPU. The
password file is unreadable for every account (below), so offline cracking
needs root or the web server's own account first.

**Files.** `/etc/nginx/oxpanel-auth/<domain>/<16 hex of sha256(path)>.htpasswd`,
mode 0640, group `nginx`; the directories `root:nginx 0750`. A file is
written to a temporary file that gets its mode and group *before* the rename,
so there is never a moment where the file exists but Nginx cannot read it.
*(Found while building: the first version used set-gid directories; the
daemon's unit has `RestrictSUIDSGID=yes`, which refuses that `chmod` —
the integration container caught it.)* Not in `oxpanel.d` (that directory is
included as `*.conf`). Accounts' code (PHP-FPM, applications, SFTP, scheduled
tasks run as the account) is not in group `nginx` and cannot read them; on
SELinux hosts the files are `httpd_config_t`, which the account domains
cannot read either. Rendered from the record (`user:hash` lines); a folder
without users gets an empty file (nobody gets in).

**Rendering.** Per enabled folder, a prefix location that carries the site's
own handlers nested inside it, so nothing under the folder — static, PHP,
application — is served without the check:

```
location ^~ /members/ {
    auth_basic "Members";
    auth_basic_user_file /etc/nginx/oxpanel-auth/example.com/1f…e2.htpasswd;

    location ~ /\. { deny all; return 404; }
    location ~ \.php$ { …the site's PHP block, or return 404… }
    try_files $uri $uri/ /index.php$is_args$args;   # the site's own try_files
}
```

`^~` stops the server-level regex locations (PHP, dot files) from taking
`/members/x.php`; the nested regex locations are consulted instead. Nested
locations inherit `auth_basic`. Named locations cannot be nested, so an
application site's folder ends in `try_files $uri @app` — the check has run in
the folder's location before `try_files` hands over. The front controller
fallback (`/index.php`) is outside the folder; the credentials were already
checked when the request entered the folder.

- The folder `/` protects the **whole site**: `auth_basic` at server level
  (inherited by every location) and `auth_basic off` in the ACME and the
  internal error-page locations.
- **Nested folders: innermost wins** (Nginx's longest prefix). `/a/b/` asks
  for `/a/b/`'s users only. Documented; the panel should say so.
- Disabled folders keep their users and are not rendered.
- `/members` without the slash is answered by Nginx with a redirect to
  `/members/` (no content); `/%6dembers/`, `//members//`, `/x/../members/`
  are normalised before the location is chosen (all measured, and attacked
  in phase 80).
- The ACME location is longer than any folder below `/.well-known/` and
  exempt from the whole-site check: certificates keep renewing.
- **Not protected**: content an application serves under *another* URL
  (a front controller routing `/index.php/members/x`, a case-insensitive
  router answering `/Members/`). The folder protects the URL path Nginx
  serves; an application's own routes need the application's own login.
  Basic authentication over plain HTTP sends the password readable on the
  wire — the panel should warn when the site has no certificate.

**Backups.** `records.json` in a backup carries the site records; the hashes
are blanked there (a backup member can be downloaded by the panel —
`ReadBackupMember` — and there is no reason for hashes to leave the host).
Restores do not re-apply records (they never have — files and databases
only), so nothing is lost by that.

## 5. Redirects

Per site at most **100** rules, set as an ordered list (`SetRedirects`
replaces it atomically; the order is kept for display; Nginx decides
precedence, see below).

A rule: `kind` (EXACT, PREFIX, SITE), `source` (`WebPath`; empty for SITE),
`target`, `status` (301, 302, 307, 308 — all four: 307/308 keep the method
and body, which matters for forms and APIs; Nginx's `return` supports them
directly), `keep_path` (PREFIX/SITE: append the rest of the path after the
source), `keep_query` (append the query string), `note`.

Rendering (always `return` inside double quotes):

- EXACT `/old` → `location = /old { return 301 "<target>[$is_args$args]"; }`
- PREFIX `/old` → `location = /old { … }` and `location ^~ /old/ { … }`
  (`^~` so `/old/x.php` is not taken by the PHP regex location). With
  `keep_path`: `if ($request_uri ~ "^/+old/+([^?]*)") { return 301 "<target>/$1…"; }`
  then a plain `return` without the rest. **`$request_uri`, not `$uri`**:
  `$uri` is percent-*decoded*, and `return` writes its argument into the
  `Location` header unescaped — `/old/%0d%0aSet-Cookie:…` through `$uri`
  would split the response. The raw request URI keeps the escapes (measured:
  `Location: …/new/a%0d%0aSet-Cookie:%20x=1`). A request whose raw form does
  not start with the source (`/ol%64/x`) is redirected to the target without
  the rest.
- SITE → the site's body is only `location / { return … }` (with the ACME
  location; IP block applies). Exclusive: no other redirects, no protected
  folders (refused: `site_redirect_exclusive`).
- A same-site target (`/new`) is rendered `"$scheme://$host/new"`: absolute,
  so `/` + a rest of `//evil.example` can never become a protocol-relative
  `//evil.example` (`$host` is one of the site's names: Nginx chose this
  server by it).

Precedence is Nginx's: exact match first, then the longest prefix; the list
order does not matter and is kept only for display. Refused:

- `reserved_path`: a source under the ACME path or `/.oxpanel-error-pages`.
- `redirect_duplicate_source`: two rules with the same source (ignoring a
  trailing slash) — EXACT and PREFIX on one path would render two `= /p`
  locations, which Nginx rejects.
- `redirect_loop`: a target on one of the site's own names (or a same-site
  path) that the rule itself, or a chain of the site's rules, sends back to a
  rule already visited (followed up to the number of rules + 1, on
  normalised paths: percent-escapes decoded, dot segments resolved, slashes
  merged; scheme ignored — `http→https` on the same path loops on the HTTPS
  side). SITE to the site itself is always a loop.
- `redirect_reserved_target`: a target host the engine serves for something
  else — the mail host name, any host-certificate registration (the panel's
  name, the database browser's), and `webmail.`/`autoconfig.`/
  `autodiscover.` names of *another* account's mail domains. The account's
  own webmail name is allowed (`/mail` → `https://webmail.example.com/` is a
  normal wish).
- `overlaps_protected_folder`: a source equal to, below or above a protected
  folder (enabled or disabled — enabling later must not open a bypass), and
  any redirect at all while the whole site is protected. Fact 1: a `return`
  in the folder would answer before the password is asked. Rejected
  alternative: make redirects run after the access phase (`try_files` into a
  named location that returns) — it works, but needs a probe file that must
  never exist, and it is the kind of trick a later edit breaks silently.
  Refusing the overlap is explainable to a customer and provable.

## 6. Custom error pages

Codes **401, 403, 404, 500, 502, 503, 504**: the answers a visitor of a
customer's site can actually get from Nginx for it (401 from a protected
folder, 403 from the IP blocker or a directory without index, 404, 500,
502/504 when PHP-FPM or the application is down or slow, 503 when the
application refuses). Not 400/408/413/414/431 (malformed requests: Nginx's
own short answer is right, and a custom page there can be abused as an
amplifier), not 410 (Nginx never produces it by itself).

- **Stored in the account's home**, `~/.oxpanel/error-pages/<domain>/<code>.html`,
  written **as the account** through the file manager's worker (`openat2`
  with `RESOLVE_BENEATH`, no symlink followed, charged to the account's disk
  quota). The directory is created as the account; the web server gets
  `--x` on `~/.oxpanel` and `~/.oxpanel/error-pages` and `r-x` (+ default
  ACL) on the site's directory, set with `setfacl --physical` (a planted
  symlink is skipped). On SELinux hosts the site's directory is made
  label-equivalent to `/usr/share/nginx/html`, exactly like document roots
  (`semanage fcontext -a -e`, `restorecon -RF`); the rule goes with the site.
- Served by `error_page <code> /.oxpanel-error-pages/<code>.html;` and
  `location ^~ /.oxpanel-error-pages/ { internal; alias <dir>/; disable_symlinks on; auth_basic off; }`:
  `internal` (a direct request is a 404), `disable_symlinks on` (a symlink
  anywhere on the path — the account replacing the directory or a page with
  a link to another account's or root's file — is refused by Nginx).
  Hard links to files the account does not own are refused by the kernel
  (`fs.protected_hardlinks=1`, AlmaLinux's default); the phase-80 attack
  proves both.
- `error_page` is at server level, so it applies to the locations of the
  site; a protected folder's 401 keeps its `WWW-Authenticate` header
  (measured), so browsers still ask for the password.
- **Pages produced by PHP or the application are passed through unchanged**
  (no `fastcgi_intercept_errors`/`proxy_intercept_errors`): a WordPress 404
  is WordPress's page. The custom 502/504 appear when the backend is down or
  slow — that is when they are useful.
- **Reset** removes the directive and then the file (as the account). A site
  removed: its directory goes (as the account) and its label rule.
- A suspended site and the engine's catch-all keep the engine's answers.
- The account may edit or delete the file itself (it is its file); a missing
  page makes Nginx fall back to its own page. `GetErrorPages` says whether
  each file is there.

## 7. Workflows, crash safety, suspension, deletion

Every change follows `set_php_settings`: validate everything (before the
lock where possible), load site and account (ready; **not suspended**:
`account_suspended`, FAILED_PRECONDITION), build the new record in memory,
then:

1. write what the new record needs and nobody uses yet (a new password file;
   an error page file),
2. render the site's file and `install_config` (`nginx -t`, reload; rolled
   back on refusal — then the password files are rewritten from the *old*
   record),
3. remove what the new record no longer needs (password files of removed
   folders, a reset page's file),
4. save the record.

A crash anywhere leaves the old record as the truth. A repeated request
completes the change. At start-up `converge_all` → `sync_tenant_configs`
re-renders the files *and* the password files from the records (a password
file written for a change whose record was never saved is put back); orphans
are reported by `Reconcile` and removed by the next change of that site. A
password change is live as soon as step 1 rewrites the file — earlier than
the record by design (the file is read by Nginx per request); a crash before
step 4 is undone at start-up and the request reports failure.

Reads (`List…`/`Get…`) work while suspended. **Suspended**: the server
block answers 503 for everything (no redirects, no folders, no pages served);
the IP blocker stays. The records and password files stay, so resuming gives
the site back exactly.

**Site removal** (`remove_locked`, also the account's cascading deletion):
after the site's file is gone, the site's password directory is removed, its
error-page directory is removed as the account (`rm -rf` as the account: it
can only remove its own files), and its label rule deleted.

## 8. Reconcile (drift kinds 46–48)

- `WEB_AUTH_FILE_DRIFT` (46): a folder's password file missing, different
  from the record, or with the wrong mode/group.
- `ORPHAN_WEB_AUTH_FILE` (47): a password file or directory under
  `/etc/nginx/oxpanel-auth` without a site/folder record.
- `ERROR_PAGE_MISSING` (48): a recorded error page whose file is not in the
  account's home (informational: the account may have deleted it).

The rendered server block itself is already covered by `VHOST_CONFIG_DRIFT`
(it compares the file with `render_vhost`).

## 9. API

`ListRedirects`/`SetRedirects`, `GetErrorPages`/`SetErrorPage`/
`ResetErrorPage`, `ListProtectedFolders`/`PutProtectedFolder`/
`RemoveProtectedFolder`/`PutProtectedFolderUser`/`RemoveProtectedFolderUser`,
`GetIpBlocklist`/`SetIpBlocklist`. Reads need `read`, changes `vhost`. List
responses report "N of M" limits. `VirtualHost` 16–19 carries per-site
counts (redirects, error pages, protected folders, blocked entries) for list
views; `HostInfo` 48 the limits. Error codes and every field are in
`2026-11-29-tier1-panel-contract.md` (part A). The error-page HTML is not returned by an
RPC: `GetErrorPages` gives the file's path in the home, which the panel reads
with `ReadFile` (the file manager's content RPC, `vhost` scope) — no second
way of reading the account's files.

## 10. What is not included

Regex redirects (a customer regex is an Nginx regex — a ReDoS and an
injection surface); redirect hit counters; per-user expiry or groups for
protected folders; a host-wide IP blocklist; country blocking; custom pages
for the engine's catch-all or for suspended sites; `.htaccess` import.

## 11. Decisions the owner may want to reverse

- bcrypt cost 8 for folder passwords (per-request cost, §4).
- Redirects may not overlap protected folders, and no redirects while the
  whole site is protected (§5).
- The IP blocker stays in force while suspended; the ACME path is never
  blocked (§3).
- Host bits in an IP entry are refused, not normalised (§2).
- Limits are constants: 100 redirects, 20 folders × 100 users, 500 IP
  entries, 64 KiB per error page.
- Hashes are blanked in backups' `records.json` (§4).
- A redirect target on another account's webmail name or an engine host name
  is refused; the account's own webmail name is allowed (§5).
