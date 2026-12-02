# Engine 0.5.0 panel contract — site fixes (addendum)

Date: 2026-12-02. Addendum to `2026-11-29-tier1-panel-contract.md` (whose
common rules apply unchanged: scopes, `code: detail` refusals,
`account_suspended`, idempotent changes with `changed`, "in force once
`nginx -t` passed and Nginx was told to reload", the dry run answers every
RPC). Design and reasoning: `2026-12-02-site-fixes-design.md`. Proto:
`proto/oxpanel/v1/panel.proto`, section "Site fixes (engine 0.5.0)" and the
fields listed below.

## Compatibility and detection

Only additions: seven RPCs at the end of the service, new messages at the
end of the file, new fields at the end of existing messages (`VirtualHost`
20–23, `WebToolLimits` 7–9, `Tenant` 14, `ScheduledTaskSpec` 10). No
existing RPC changed its answer except where stated (§5: every site gains a
static `/.well-known/` location; new sites start with the WordPress-uploads
switch on). Panel 0.5.0 keeps working against engine 0.5.0 and does not show
the new tools; `ConfigureVirtualHost` keeps them as they are; a panel that
saves `ScheduledTaskSpec` without field 10 asks for a task that is not on
the minute: re-saving a task on the minute from an old panel is refused
(INVALID_ARGUMENT, "this host runs tasks at most every N minutes") unless the
host minimum is 1, in which case it becomes a normal task with a random
offset. A new panel sends the field back as it read it.

**Detecting:** the engine has these tools exactly when
`HostInfo.web_tool_limits.max_app_folders` is non-zero (always 20 from
0.5.0 on; 0 — the field absent — before).

## 1. Scripts never run in upload folders

`GetScriptFreeFolders{domain}` (`read`) → `ScriptFreeFolders`;
`SetScriptFreeFolders{domain, wordpress_uploads, folders[]}` (`vhost`) →
`ScriptFreeFolders`. Set replaces both (send what Get returned, changed).

`ScriptFreeFolders`: `domain`, `wordpress_uploads`, `folders[]`
(`WebFolder{path, note}`), `max_folders` (20), `changed`.

- `wordpress_uploads`: a request for `*.php` below any `wp-content/uploads/`
  of the site answers **403** and is never run. On for sites created from
  engine 0.5.0 on; set by `InstallApp`; **off for sites that existed before
  the upgrade** until someone switches it on. Show it as a security switch
  ("Scripts in WordPress upload folders: blocked / allowed"), recommended on.
- `folders`: `*.php` below each answers 403. Path rules: `WebFolder` below.
- Only PHP sites are affected; on a site without PHP every `.php` is 404
  anyway (the values are kept).
- `VirtualHost.wordpress_uploads_no_scripts` (20) and
  `script_free_folder_count` (21) for list views; a panel can list sites
  that still allow scripts in upload folders.

## 2. Blocked paths

`GetBlockedPaths{domain}` (`read`) → `BlockedPaths`;
`SetBlockedPaths{domain, entries[]}` (`vhost`) → `BlockedPaths` (the whole
list; empty removes all).

`BlockedPath`: `path`, `kind` (`BLOCKED_PATH_KIND_FOLDER`: the folder and
everything below it; `BLOCKED_PATH_KIND_FILE`: exactly this path, no
trailing slash; UNSPECIFIED is refused `invalid kind`), `note` (≤ 200
characters, never rendered). `BlockedPaths`: `domain`, `entries[]`,
`max_entries` (100), `changed`. Everyone gets **403** (no password, no
exception but the ACME path and error pages, which are reserved anyway);
static files, PHP and applications alike. Count: `VirtualHost.blocked_path_count` (22).

## 3. Application folders

`GetAppFolders{domain}` (`read`) → `AppFolders`;
`SetAppFolders{domain, folders[]}` (`vhost`) → `AppFolders` (the whole list).

`AppFolders`: `domain`, `folders[]` (`WebFolder`), `max_folders` (20),
`changed`. A request below a folder that is not a file goes to
`<folder>/index.php` (WordPress in `/blog` with pretty links). PHP sites
only (kept, ignored while PHP is off). No segment may start with `.`
(`invalid path`). `InstallApp` adds the folder of an installation in a
folder at the end of the job and `RemoveAppInstallation` removes it; show
them, let the customer add folders for applications they uploaded
themselves. Count: `VirtualHost.app_folder_count` (23).

`InstallApp` may now also refuse, before anything is created, with
`path_conflict` (FAILED_PRECONDITION: the folder is inside a blocked or
protected folder, or below a prefix redirect) or `web_limit_reached`
(RESOURCE_EXHAUSTED: the site has 20 application folders).

## `WebFolder` and the new codes

`WebFolder.path`: `/` followed by segments of `A-Z a-z 0-9 . _ ~ -`, no
`//`, no `.`/`..` segment, ≤ 512 bytes, ≤ 32 segments; never `/`; a trailing
slash is dropped (stored without). At or below `/.well-known/acme-challenge`
or `/.oxpanel-error-pages`: `reserved_path`.

| Code | gRPC status | When |
|---|---|---|
| `duplicate_path` | INVALID_ARGUMENT | the same path twice in one list (after dropping a trailing slash); for blocked paths also a folder and a file of the same path |
| `path_conflict` | FAILED_PRECONDITION | one tool's path would take requests away from another's: a protected folder, redirect source, application folder or other blocked path at or below a blocked folder; a blocked file that is a redirect's source; an application folder strictly inside a protected folder (protect the application folder itself, or a folder inside it) or at or below a prefix redirect. Returned by whichever change creates the conflict (`SetRedirects`, `PutProtectedFolder`, `SetBlockedPaths`, `SetAppFolders`, `InstallApp`) |
| `web_limit_reached` | RESOURCE_EXHAUSTED | more than 20 script-free folders, 100 blocked paths, 20 application folders |

Plus the existing `account_suspended`, `reserved_path`, `invalid path: …`,
`invalid kind: …`, `invalid note: …`, NOT_FOUND for an unknown site.

`HostInfo.web_tool_limits`: `max_script_free_folders` (7) = 20,
`max_blocked_paths` (8) = 100, `max_app_folders` (9) = 20.

## 4. Scheduled tasks on the minute

- `ScheduledTaskSpec.on_the_minute` (10): every minute at second 0, without
  the random start delay — for a framework's scheduler (Laravel:
  PHP task, script `<app>/artisan`, argument `schedule:run`). Only with
  `TASK_SCHEDULE_FORM_EVERY_MINUTES` and `interval` 1 (otherwise
  INVALID_ARGUMENT `invalid spec.on_the_minute: …`). Accepted whatever
  `HostInfo.task_min_interval_minutes` says, up to the account's allowance;
  beyond it RESOURCE_EXHAUSTED `tenant '<t>' may have <n> tasks on the
  minute (SetTenantTaskLimits)`. Returned in `ListScheduledTasks`.
- `Tenant.minute_tasks` (14): the allowance (0 = none).
- `SetTenantTaskLimits{username, minute_tasks}` (`tenant` scope: staff, a
  plan's value) → `UpdateTenantResponse`. 0–10 (INVALID_ARGUMENT above).
  Lowering it below the number of the account's tasks on the minute is
  FAILED_PRECONDITION `tenant '<t>' has <n> tasks on the minute; change or
  delete them first`. Map it to a plan field ("scheduler tasks every
  minute: 0/1"); offer the checkbox "on the minute (Laravel scheduler)" in
  the task form only when the account's allowance has room.

## 5. Behaviour changes a panel may notice

- Every site's Nginx file gains a static `/.well-known/` location at the
  first start of 0.5.0: files the customer puts in
  `<document root>/.well-known/` are served (never a script, never a
  dot-file below it). A file manager can say so.
- New sites start with `wordpress_uploads = true`.

## What the panel needs (summary)

1. A "Security" or "Folders" page per site with three sections: the
   WordPress-uploads switch and script-free folders (Get/SetScriptFreeFolders),
   blocked folders and files (Get/SetBlockedPaths), application folders
   (Get/SetAppFolders); limits from `HostInfo.web_tool_limits` 7–9; counts
   in the site list from `VirtualHost` 20–23; codes `duplicate_path`,
   `path_conflict`, `web_limit_reached`, `reserved_path`.
2. An administrator view of sites with `wordpress_uploads_no_scripts=false`
   (the upgrade leaves old sites so) with a "switch on" action.
3. Tasks: the "on the minute" checkbox (field 10, sent back as read) and the
   plan's allowance (`SetTenantTaskLimits`, shown from `Tenant.minute_tasks`).
4. `InstallApp`: show `path_conflict` and `web_limit_reached`.
