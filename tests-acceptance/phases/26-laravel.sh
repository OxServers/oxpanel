#!/usr/bin/env bash
# Phase 26 — a Laravel-shaped site (engine 0.5.0, site fixes), for real on the
# VM with SELinux enforcing. No download: a tiny hand-written PHP application
# with Laravel's layout — the document root is `public/`, the application one
# level up (`.env`, `bootstrap/`, `storage/`, `artisan`). Checked:
# - PHP-FPM reads the application above the document root (open_basedir) and
#   writes `storage/` and `bootstrap/cache/` (logs, sessions, compiled files);
# - every request goes through `public/index.php` (the front controller);
# - `php artisan` runs as the account from a scheduled task, on the minute
#   (second 0, the account's allowance), and what it writes is appended to by
#   PHP-FPM afterwards (and the reverse) — the labels of files created by
#   either side suit the other;
# - zero AVC denials.
cd "$(dirname "$0")/.."; source phases/lib.sh
echo "== phase 26: a Laravel-shaped site (SELinux enforcing)"
AVC0=$(avc_count)
T=lara; D=lara.test
A=/home/$T/web/$D
cleanup() { oxpanel-ctl tenant delete $T --cascade --confirm $T --wait >/dev/null 2>&1 || true; }
trap cleanup EXIT

if ! [ -x /usr/sbin/php-fpm ] || ! [ -x /usr/bin/php ]; then fail "php-fpm and php-cli are needed"; phase_end; fi
check "SELinux is enforcing" bash -c 'test "$(getenforce)" = Enforcing'
check "an account" oxpanel-ctl tenant create $T
check "a PHP site whose document root is the application's public/" ctl_ok '^changed=true' oxpanel-ctl vhost set $D --tenant $T --root web/$D/public --php

# The application, written as the account (as an SFTP upload would be).
as_user $T mkdir -p $A/bootstrap/cache $A/storage/logs $A/storage/framework/sessions $A/storage/framework/cache $A/routes
as_user $T tee $A/.env >/dev/null <<'EOF'
APP_NAME=LaraShape
APP_KEY=base64:not-a-real-key
EOF
as_user $T tee $A/bootstrap/app.php >/dev/null <<'EOF'
<?php
// What Laravel's bootstrap does that matters here: read .env above the
// document root, write a compiled file into bootstrap/cache and include it,
// log into storage/logs, keep a session file in storage/framework/sessions.
$base = dirname(__DIR__);
$env = parse_ini_file($base . '/.env');
$compiled = $base . '/bootstrap/cache/config.php';
if (!is_file($compiled)) {
    file_put_contents($compiled, '<?php return ' . var_export(['name' => $env['APP_NAME']], true) . ';', LOCK_EX);
}
$config = require $compiled;
function lara_log(string $base, string $line): void {
    file_put_contents($base . '/storage/logs/laravel.log', date('c') . ' ' . $line . "\n", FILE_APPEND | LOCK_EX);
}
return ['base' => $base, 'config' => $config];
EOF
as_user $T tee $A/public/index.php >/dev/null <<'EOF'
<?php
$app = require __DIR__ . '/../bootstrap/app.php';
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$logs = $app['base'] . '/storage/logs';
if ($path === '/rotate') {
    // What Laravel's "daily" log channel and log viewers do: a dated file,
    // renamed, truncated, deleted.
    file_put_contents("$logs/laravel-2026-01-01.log", "old\n");
    rename("$logs/laravel-2026-01-01.log", "$logs/laravel-2026-01-02.log");
    file_put_contents("$logs/laravel-2026-01-02.log", '');
    unlink("$logs/laravel-2026-01-02.log");
    echo is_file("$logs/laravel-2026-01-02.log") ? "ROTATE FAILED\n" : "ROTATED\n";
    exit;
}
lara_log($app['base'], 'web ' . $path);
file_put_contents($app['base'] . '/storage/framework/sessions/s1', serialize(['path' => $path]));
header('Content-Type: text/plain');
echo 'LARAVEL ', $app['config']['name'], ' ', $path, "\n";
EOF
as_user $T tee $A/artisan >/dev/null <<'EOF'
#!/usr/bin/env php
<?php
$app = require __DIR__ . '/bootstrap/app.php';
$cmd = $argv[1] ?? 'list';
lara_log($app['base'], 'artisan ' . $cmd);
if ($cmd === 'schedule:run') {
    // When it started, to the second: the scheduler needs to run inside the minute.
    file_put_contents($app['base'] . '/storage/logs/schedule.log', date('H:i:s') . "\n", FILE_APPEND | LOCK_EX);
}
if ($cmd === 'cache:clear') {
    @unlink($app['base'] . '/bootstrap/cache/config.php');
}
echo "artisan $cmd done\n";
EOF
as_user $T chmod 0755 $A/artisan
as_user $T sh -c "echo static-asset > $A/public/robots.txt"

echo "-- the web side: PHP-FPM reads above the document root and writes storage/"
eventually "the front page runs through public/index.php" 30 0.5 http_body_is $D / "LARAVEL LaraShape /"
check "a route that is no file goes to the front controller" http_body_is $D /users/42 "LARAVEL LaraShape /users/42"
check "a file in public/ is served as it is" http_body_is $D /robots.txt static-asset
check "nothing above public/ is reachable" bash -c '! curl -s --path-as-is -H "Host: '"$D"'" "http://127.0.0.1/../.env" | grep -q APP_KEY && ! curl -s -H "Host: '"$D"'" "http://127.0.0.1/%2e%2e/.env" | grep -q APP_KEY'
check "PHP-FPM wrote the log in storage/logs, as the account" bash -c 'grep -q "web /users/42" '"$A"'/storage/logs/laravel.log && test "$(stat -c %U '"$A"'/storage/logs/laravel.log)" = '"$T"
check "and the compiled file in bootstrap/cache" test -f $A/bootstrap/cache/config.php
check "and a session file" test -f $A/storage/framework/sessions/s1
check "PHP-FPM creates, renames, truncates and deletes log files in storage/logs" http_body_is $D /rotate ROTATED
info "labels: app $(stat -c %C $A | cut -d: -f3), public $(stat -c %C $A/public | cut -d: -f3), storage/logs $(stat -c %C $A/storage/logs | cut -d: -f3), laravel.log $(stat -c %C $A/storage/logs/laravel.log | cut -d: -f3), bootstrap/cache/config.php $(stat -c %C $A/bootstrap/cache/config.php | cut -d: -f3)"
check "no AVC denial so far" test "$(avc_count)" = "$AVC0"

echo "-- artisan as the account, from a scheduled task"
check "a task runs 'php artisan cache:clear' (run now)" ctl_ok '^changed=true' oxpanel-ctl task set $T clear --php web/$D/artisan --arg cache:clear --schedule "daily 03:00"
oxpanel-ctl task run $T clear >/dev/null
eventually "it ran and removed the compiled file" 30 1 bash -c 'grep -q "artisan cache:clear" '"$A"'/storage/logs/laravel.log && test ! -e '"$A"'/bootstrap/cache/config.php'
check "its output is in the task log" ctl_ok 'artisan cache:clear done' oxpanel-ctl task log $T clear
check "the web side writes the compiled file again and appends to the log the task wrote to" bash -c 'test "$(curl -s -H "Host: '"$D"'" http://127.0.0.1/again)" = "LARAVEL LaraShape /again" && test -f '"$A"'/bootstrap/cache/config.php && tail -1 '"$A"'/storage/logs/laravel.log | grep -q "web /again"'

echo "-- the scheduler on the minute"
check "every minute is below this host's minimum without the allowance" bash -c "! oxpanel-ctl task set $T scheduler --php web/$D/artisan --arg schedule:run --schedule 'every 1m' >/dev/null 2>&1"
check "staff allow one task on the minute" ctl_ok "^tenant=$T minute_tasks=1 " oxpanel-ctl task minute-limit $T 1
check "the scheduler task" ctl_ok 'on_the_minute=true' oxpanel-ctl task set $T scheduler --php web/$D/artisan --arg schedule:run --schedule "every 1m" --on-the-minute
rm -f $A/storage/logs/schedule.log
# Two runs, so a run started by the timer (not by the save) is seen.
eventually "the timer ran it twice" 150 1 bash -c 'test "$(wc -l < '"$A"'/storage/logs/schedule.log 2>/dev/null || echo 0)" -ge 2'
info "schedule:run started at: $(tr '\n' ' ' < $A/storage/logs/schedule.log)"
check "each run started in the first seconds of its minute" bash -c 'while read -r t; do s=${t##*:}; [ "${s#0}" -le 5 ] || { echo "started at $t"; exit 1; }; done < '"$A"'/storage/logs/schedule.log'
check "the file the scheduler created belongs to the account" test "$(stat -c %U $A/storage/logs/schedule.log)" = $T
check "the web side still appends to the log" bash -c 'curl -s -H "Host: '"$D"'" http://127.0.0.1/after-cron >/dev/null; tail -3 '"$A"'/storage/logs/laravel.log | grep -q "web /after-cron"'
oxpanel-ctl task delete $T scheduler >/dev/null
oxpanel-ctl task delete $T clear >/dev/null
check "no drift" ctl_ok '^drifts=0$' oxpanel-ctl host reconcile

AVC1=$(avc_count)
if [ "$AVC1" -gt "$AVC0" ]; then avc_dump; fail "AVC denials during phase 26 ($AVC0 -> $AVC1)"; else ok "no AVC denials ($AVC1)"; fi
phase_end
