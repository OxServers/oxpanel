# Site fixes for sites moved from Apache (engine 0.5.0)

Date: 2026-12-02. Branch `m9-site-fixes`. Source: the gap list of the
HestiaCP move (`hestia-move-gaps.md`, gaps 1, 2, 3, 5a, 13, 17). The panel's
part is in `2026-12-02-site-fixes-panel-contract.md`.

Sites that move from an Apache server bring `.htaccess` files Nginx never
reads, PHP applications in folders, `/.well-known/` files and Laravel
applications whose scheduler expects cron every minute. Each item below says
what was built, why this way, the alternatives rejected and what is not
included.

## How a request finds its location (the rule everything below follows)

Nginx picks exactly one location per request: an exact location (`=`)
wins; otherwise the longest matching prefix; if that prefix is `^~`, no
regular expression is looked at; otherwise the regular expressions are
tried in the order they appear in the file and the first match wins; if
none matches, the longest prefix is used. The engine's site file has, in
this order: the dot-file expression, `location /`, the PHP expression, then
the web tools' locations (redirects and protected folders are `^~`
prefixes, exact redirects `=`). Nested locations inside a `^~` location are
looked at instead of the server's expressions, which is why a protected
folder carries the site's PHP handling nested inside it.

Every path is a `WebPath` (segments of `A-Z a-z 0-9 . _ ~ -`, nothing Nginx
treats specially), validated on the way in and parsed again from the record
before rendering; in a regular expression `.` is written `[.]`. A property
test (`tests/tier1_properties.rs`) renders hostile text in every new field
and checks the block keeps the engine's structure.

## 1. Scripts never run in upload folders (gap 1, security)

**Built.** Per site, a switch "scripts never run in WordPress upload
folders" and a list of up to 20 script-free folders. Rendered as regular
expressions placed **before** the PHP location, at server level and again
inside every protected folder (as part of the nested handlers):

```nginx
location ~ /wp-content/uploads/.*[.]php$ { return 403; }   # anywhere in the site
location ~ ^/files/.*[.]php$ { return 403; }                # a script-free folder
```

Nothing below those folders ever reaches PHP-FPM; other files there (images)
are served as before. Only on PHP sites: without PHP every `*.php` already
answers 404.

**403, not 404.** It is the answer Apache gave (Hestia's template and the
usual WordPress hardening use `deny`), so a moved site behaves the same; the
file's existence tells an attacker nothing (whoever dropped it knows); a
customer or developer who sees 403 knows a rule stops the request instead of
hunting for a missing file; a custom 403 page applies. `return` acts in the
rewrite phase, before a protected folder's password is asked.

**The WordPress rule matches anywhere** (`/wp-content/uploads/` at any
depth), so WordPress in a folder, a moved site whose installation the engine
does not know, and a second installation are all covered without
configuration. A non-WordPress site loses nothing: no application runs PHP
from a path containing `wp-content/uploads/`.

**Defaults and upgrade.**
- New sites (created from 0.5.0 on, any kind) start with the switch on.
- The one-click WordPress installer switches it on for the site it installs
  into.
- **Existing sites are not changed by the upgrade.** Their records have no
  such field, which reads as off, and the engine renders exactly what it
  rendered before for them (apart from `/.well-known/`, item 4). A script a
  site runs from its upload folder today (rare, but some old plugins did)
  keeps running until the administrator decides. Rejected: switching every
  site on at the first start — predictable for nobody, and contrary to what
  0.4.0 promised ("every site keeps exactly the Nginx file it had until a
  customer sets one of the web tools").
- The host-wide step is one command: `oxpanel-ctl web no-scripts-all`
  reports, for every site, whether the switch is on and which `*.php` files
  lie in WordPress upload folders or script-free folders already (searched
  as the account, through the file manager's bounded search; `+` marks a
  truncated search); `oxpanel-ctl web no-scripts-all --apply` switches it on
  for every site that has it off and keeps their folders. The handbook tells
  the administrator to run the report, look at the files it lists (most are
  web shells), then `--apply`.

**Interactions.** Protected folders: the rules are nested inside them.
Redirects and blocked paths: their `^~`/`=` locations never run PHP anyway.
IP blocker: in force before everything. Error pages: a custom 403 page is
shown. Application folders: plain prefixes, so the server's expressions
(these rules included) still apply below them. Suspension: the whole site
answers 503.

Rejected: a regular expression list from customers (regex injection, and
nobody can review them); denying every non-whitelisted extension (breaks
applications).

## 2. Blocked paths (gap 3)

**Built.** A new tool, not a mode of protected folders: up to 100 entries
per site, each a FOLDER (the folder and everything below it) or a FILE
(exactly that path), with a note. Rendered after the protected folders:

```nginx
location = /private { return 403; }  location ^~ /private/ { return 403; }   # FOLDER
location = /backup.sql { return 403; }                                       # FILE
```

**Why a new tool.** A protected folder without users does block, but it
answers 401 with a password prompt (a browser asks for a password that does
not exist), cannot name a single file, and mixes two ideas in one list the
panel shows as "password protection". `Deny from all` is 403 on Apache; this
is the same answer. The API stays small: one list, Get and Set (the whole
list), like the IP blocker.

**Validation.** `/` is refused (suspend the site or protect it instead);
paths under the ACME challenge or the error-page path are `reserved_path`;
a FILE has no trailing slash; the same path twice (also a folder and a file
of the same path, which would be the same `=` location) is `duplicate_path`.
Not included: name or extension patterns (`<FilesMatch "\.(sql|log)$">`):
they need regular expressions in front of the PHP location and inside every
protected folder; deferred until a moved site needs it — a folder or file
covers the usual cases (backup folders, `debug.log`, `wflogs`).

## 3. Application folders: a front controller per folder (gap 2)

**Built.** Per PHP site, up to 20 folders, each rendered as a **plain**
prefix:

```nginx
location /blog/ { try_files $uri $uri/ /blog/index.php$is_args$args; }
```

A request below `/blog/` that is no file goes to `/blog/index.php` (with its
query), which the PHP location then runs. Plain, not `^~`, on purpose: the
server's expressions (dot-files, script-free rules, PHP) still apply below
it, so nothing has to be nested and nothing is bypassed. A protected folder
at or inside an application folder gets the same fallback in its nested
`try_files`; a protected folder of exactly the same path carries the front
controller itself (two locations of the same prefix would be a duplicate).

The one-click installer adds the folder of a folder installation at the end
of a successful job (and refuses the installation before anything is
created when the site cannot take the folder: a blocked folder above it, a
protected folder above it, the limit); removing the installation removes
the folder again (best effort, logged). For moved sites the administrator or
panel sets it (`oxpanel-ctl web app-folders-set <domain> --folder /blog`).
Ignored on a site without PHP. No folder segment may start with `.`.

Proven: phase 24 installs the real WordPress (the rig's existing optional
download) into `/real`, sets the permalink structure to `/%postname%/` in
the options table, and fetches `/real/hello-world/` (200, the post).

Not included: WordPress multisite with sub-directories beyond what one
front controller per folder gives (it works when the network is installed in
the folder that is an application folder; rewriting `wp-admin` of sub-sites
is WordPress's own job in `index.php`).

## 4. `/.well-known/` as static files (gap 13)

**Built.** Every site (not suspended, without a whole-site redirect) gets

```nginx
location ^~ /.well-known/ {
    location ~ "^/[.]well-known/(.*/)?[.]" { return 404; }   # no dot-file below it
    location ~ [.]php$ { return 404; }                        # never a script, nor its source
    try_files $uri =404;
}
```

`security.txt`, `apple-app-site-association`, `assetlinks.json` and the
like work again. The ACME location (port 80) is longer and wins; web tools'
locations below `/.well-known/` are longer and win. **This changes every
site's file once**, at the first start of the 0.5.0 engine (start-up
convergence re-renders from the records); `Reconcile` is clean after it.

## 5. Laravel above the document root (gap 17) — checked on the VM

**Question.** Only the document root gets the `httpd_sys_content_t`
equivalence; a Laravel application keeps `storage/` and `bootstrap/cache/`
one level up, in `~/web/<domain>/`, which the policy's home-directory rules
label as user web content. Can PHP-FPM write there under SELinux enforcing,
read the application above the document root, and can `php artisan` run as
the account from a scheduled task?

**Found** (acceptance phase 26, AlmaLinux 9.8, enforcing, a hand-written
application with Laravel's layout, no download): yes, with **zero AVC
denials**, and nothing was changed in the engine for it.

- Labels as the policy sets them: the application folder
  `httpd_user_content_t`, `public/` `httpd_sys_content_t` (the engine's
  equivalence), `storage/logs` and the files in it `httpd_user_ra_content_t`
  (the policy's own rule for `…/web/…/logs`), `bootstrap/cache/*.php`
  `httpd_user_content_t`.
- PHP-FPM runs in `httpd_t`; with `httpd_unified` (set by the RPM and the
  installer) it creates, appends to, renames, truncates and deletes files of
  both types: logs (also a "daily" log's rotation), sessions in
  `storage/framework/sessions`, compiled files in `bootstrap/cache` that it
  then includes.
- `open_basedir` is the whole home, so `require __DIR__.'/../bootstrap/app.php'`
  and `.env` above `public/` are readable by PHP; Nginx serves only
  `public/` (`/../.env` and `%2e%2e` give nothing).
- `php artisan …` as a PHP task runs as the account (in `oxpanel_app_t`);
  the files it creates inherit the folder's label, and PHP-FPM appends to
  them afterwards (and the reverse).

So no "application folder label equivalence" is needed. Caveat, stated in
the handbook: this holds while `httpd_unified` is on (the engine's install
sets it; an administrator who switches it off breaks writes to every
account's web content, not only Laravel's).

## 6. Scheduled tasks on the minute (gap 5a)

**Problem.** Laravel's `schedule:run` runs what is due in the minute it
starts in. The host minimum (5 minutes by default) and the fixed random
start delay per task (up to the period) make it miss most jobs.

**Built.** A task may be *on the minute* (`on_the_minute`): only with the
form "every 1 minute"; its timer has `RandomizedDelaySec=0s`, so it starts
at second 0 of every minute. It is accepted whatever the host minimum, up to
the account's allowance `minute_tasks` (0 by default, at most 10), which
staff set with `SetTenantTaskLimits` (scope `tenant`, like the PHP caps). A
second task beyond the allowance is `RESOURCE_EXHAUSTED`; lowering the
allowance below what the account has is `FAILED_PRECONDITION` (change or
delete those tasks first). Everything else about tasks is unchanged: they
are structured (interpreter, script, arguments — never a command line), run
as the account in its slice and sandbox, never overlap themselves, end at
their time limit. Records and timers of existing tasks are untouched (the
field is absent).

**Why per account.** Lowering the host minimum (the runbook's workaround)
lets every account run every minute; a per-plan value would need plans in
the engine (they live in the panel). An allowance per account is what a
plan maps to, is small, and keeps the host's protection for everyone else.
Without the random delay a thousand such tasks would start in the same
second; the allowance keeps the number small and visible.

Rejected: an allowance field in `UpdateTenantLimits` (an older panel that
sends the whole limits message would reset it to 0); a separate "Laravel"
task kind (the scheduler is a PHP script with an argument, which tasks
already are).

Not included: queue workers (`queue:work`, Horizon) as supervised
processes; running `artisan`/`composer` interactively for a customer.
