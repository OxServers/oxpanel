# Engine 0.4.0 panel contract — web tools (stream W)

The part of the tier 1 panel contract for redirects, custom error pages,
password-protected folders and the IP blocker. The integrator merges it into
`2026-11-29-tier1-panel-contract.md`. Design and reasoning:
`2026-11-29-tier1-web-design.md`. Proto: `proto/oxpanel/v1/panel.proto`,
section "Tier 1: web tools".

## 1. General rules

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

## 2. Error codes (message prefix `code: detail`)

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

## 3. Redirects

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

## 4. Custom error pages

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

## 5. Password-protected folders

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

## 6. IP blocker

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

## 7. What the dry-run engine emulates

Everything: the records, the rendered server block (under the dry-run
state directory), the password files (under `<dry-run nginx dir>/oxpanel-auth`),
the error pages (written by the file manager's worker into the fake home),
every validation and error code. `nginx -t` always passes; `present` reflects
the fake home.

## 8. Suggested panel behaviour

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
