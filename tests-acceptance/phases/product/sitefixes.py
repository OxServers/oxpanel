"""The site fixes and tasks on the minute (engine 0.5.0, panel 0.6.0) driven
through the panel's HTTPS API on the real host, each answer checked against
the real Nginx and systemd: folders where scripts never run (one of the
site's own and the WordPress-uploads switch), blocked folders and files and
the path conflict they make, an application folder taking pretty links, and
a task on the minute that really starts at second 0 within the account's
allowance.

Imported by drive.py (`bind` gives it drive.py's helpers). A panel that does
not offer the site fixes (panel 0.5.0 against engine 0.5.0) skips this part
and says so.
"""
import datetime
import glob
import json
import time

import tier1 as T1

D = None
SITE = "fixes.alice.test"
ROOT = "/home/alice/fixes_html"
MINUTE_LOG = "/home/alice/minute-ran.txt"


def bind(module):
    global D
    D = module


def http(path):
    """One request to the site on port 80; returns (status, headers+body text)."""
    args = ["curl", "-s", "--max-time", "20", "-D", "-", "-H", f"Host: {SITE}"]
    p = D.sh(*args, f"http://127.0.0.1{path}")
    status = ""
    for line in p.stdout.splitlines():
        if line.startswith("HTTP/"):
            status = line.split()[1]
    return status, p.stdout


def answers(path, status, text=None):
    """Poll until `path` answers `status` (and carries `text`): a reload is graceful."""
    return T1.until(lambda: (lambda s, t: (s == status and (text is None or text in t), s, t[-300:]))(*http(path)))


def offered(admin):
    r = admin.get("/api/v1/host/capabilities")
    caps = r.body if r.status == 200 and isinstance(r.body, dict) else {}
    return "site_fixes" in caps, caps


def drive_site_fixes(admin, cust):
    have, caps = offered(admin)
    if not have:
        D.info("this panel offers no site fixes (an older panel against engine 0.5.0): section skipped")
        D.check(True, "an older panel works against engine 0.5.0 without the site fixes")
        return
    D.info("capabilities: " + json.dumps({"site_fixes": caps.get("site_fixes"), "tasks": caps.get("tasks")}, sort_keys=True))
    D.check((caps.get("site_fixes") or {}).get("available") is True,
            "capabilities: site_fixes.available", repr(caps.get("site_fixes")), fatal=True)
    limits = (caps.get("site_fixes") or {}).get("limits") or {}
    D.check(limits.get("max_script_free_folders") == 20 and limits.get("max_blocked_paths") == 100
            and limits.get("max_app_folders") == 20, "capabilities: the site fixes' limits (20, 100, 20)", repr(limits))
    D.check((caps.get("tasks") or {}).get("on_the_minute") is True,
            "capabilities: tasks.on_the_minute", repr(caps.get("tasks")))

    r = cust.put(f"/api/v1/sites/{SITE}", {"document_root": "fixes_html", "php": True})
    D.check(r.status == 201, f"customer creates a PHP site for the site fixes ({SITE})", repr(r), fatal=True)
    T1.as_alice(
        f"mkdir -p {ROOT}/uploads/deep {ROOT}/wp-content/uploads/2026/12 {ROOT}/private/members {ROOT}/blog"
        f" && printf '<?php echo \"root-front \" . $_SERVER[\"REQUEST_URI\"];' > {ROOT}/index.php"
        f" && printf '<?php echo \"upload-ran\";' > {ROOT}/uploads/x.php"
        f" && printf '<?php echo \"upload-ran\";' > {ROOT}/uploads/deep/y.php"
        f" && echo upload-static > {ROOT}/uploads/notes.txt"
        f" && printf '<?php echo \"wp-upload-ran\";' > {ROOT}/wp-content/uploads/2026/12/x.php"
        f" && printf 'GIF89a\\001\\000\\001\\000\\000\\000\\000;' > {ROOT}/wp-content/uploads/2026/12/pic.gif"
        f" && echo private-static > {ROOT}/private/a.html"
        f" && printf '<?php echo \"private-ran\";' > {ROOT}/private/p.php"
        f" && echo members-static > {ROOT}/private/members/m.html"
        f" && echo secret-static > {ROOT}/secret.txt"
        f" && echo sibling-static > {ROOT}/secret.txt2"
        f" && printf '<?php echo \"blog-front \" . $_SERVER[\"REQUEST_URI\"];' > {ROOT}/blog/index.php"
        f" && echo blog-style > {ROOT}/blog/style.css")
    try:
        script_free(cust)
        blocked(cust)
        app_folders(cust)
        site_counts(cust)
    finally:
        r = cust.delete(f"/api/v1/sites/{SITE}")
        D.check(r.status in (200, 204), "the site fixes' site is removed again", repr(r))
    minute_tasks(admin, cust)


# ------------------------------------------------------------------ scripts never run here
def script_free(cust):
    base = f"/api/v1/sites/{SITE}/script-free-folders"
    r = cust.get(base)
    D.check(r.status == 200 and r.body.get("wordpress_uploads") is True and r.body.get("folders") == []
            and r.body.get("max_folders") == 20,
            "panel: a site made on engine 0.5.0 has the WordPress-uploads switch on and no folders (of 20)", repr(r))
    # Off first: the scripts run, so the 403s below are the switch's and the folder's doing.
    r = cust.put(base, {"wordpress_uploads": False, "folders": []})
    D.check(r.status == 200 and r.body.get("wordpress_uploads") is False, "panel: the WordPress-uploads switch off", repr(r))
    for path, text in (("/uploads/x.php", "upload-ran"), ("/wp-content/uploads/2026/12/x.php", "wp-upload-ran")):
        res = answers(path, "200", text)
        D.check(res[0], f"without the fixes {path} runs (200)", repr(res))

    r = cust.put(base, {"wordpress_uploads": False, "folders": [{"path": "/uploads", "note": "acceptance"}]})
    D.check(r.status == 200 and [f.get("path") for f in r.body.get("folders", [])] == ["/uploads"]
            and r.body.get("changed") is True, "panel: /uploads is a folder where scripts never run", repr(r))
    for path in ("/uploads/x.php", "/uploads/deep/y.php"):
        res = answers(path, "403")
        D.check(res[0] and "upload-ran" not in res[2], f"{path} answers 403 from Nginx and never runs", repr(res))
    s, t = http("/uploads/notes.txt")
    D.check(s == "200" and "upload-static" in t, "a plain file in /uploads is still served", f"{s} {t[-200:]}")
    s, t = http("/wp-content/uploads/2026/12/x.php")
    D.check(s == "200" and "wp-upload-ran" in t, "with the switch off a script in wp-content/uploads still runs",
            f"{s} {t[-200:]}")

    r = cust.put(base, {"wordpress_uploads": True, "folders": r.body.get("folders", [])})
    D.check(r.status == 200 and r.body.get("wordpress_uploads") is True and len(r.body.get("folders", [])) == 1,
            "panel: the WordPress-uploads switch on (the folder kept)", repr(r))
    res = answers("/wp-content/uploads/2026/12/x.php", "403")
    D.check(res[0] and "wp-upload-ran" not in res[2], "wp-content/uploads/…/x.php answers 403 and never runs", repr(res))
    p = D.sh("curl", "-s", "--max-time", "20", "-o", "/dev/null", "-w", "%{http_code} %{content_type} %{size_download}",
             "-H", f"Host: {SITE}", "http://127.0.0.1/wp-content/uploads/2026/12/pic.gif")
    D.check(p.stdout.startswith("200 image/gif"), "an image in wp-content/uploads answers 200", p.stdout)
    s, _ = http("/uploads/x.php")
    D.check(s == "403", "and /uploads/x.php is still 403", s)


# ------------------------------------------------------------------ blocked folders and files
def blocked(cust):
    base = f"/api/v1/sites/{SITE}/blocked-paths"
    for path, text in (("/private/a.html", "private-static"), ("/private/p.php", "private-ran"),
                       ("/secret.txt", "secret-static")):
        s, t = http(path)
        D.check(s == "200" and text in t, f"before blocking, {path} answers 200", f"{s} {t[-200:]}")
    r = cust.put(base, {"entries": [{"path": "/private", "kind": "folder", "note": "acceptance"},
                                    {"path": "/secret.txt", "kind": "file"}]})
    D.check(r.status == 200 and r.body.get("max_entries") == 100
            and sorted((e.get("path"), e.get("kind")) for e in r.body.get("entries", []))
            == [("/private", "folder"), ("/secret.txt", "file")],
            "panel: a folder (/private) and a file (/secret.txt) are blocked (of 100)", repr(r))
    for path in ("/private", "/private/", "/private/a.html", "/private/p.php", "/private/members/m.html", "/secret.txt"):
        res = answers(path, "403")
        D.check(res[0] and "-static" not in res[2] and "private-ran" not in res[2],
                f"{path} answers 403 from Nginx", repr(res))
    s, t = http("/secret.txt2")
    D.check(s == "200" and "sibling-static" in t, "a blocked file blocks exactly that path (/secret.txt2 is served)",
            f"{s} {t[-200:]}")
    r = cust.put(f"/api/v1/sites/{SITE}/protected-folders", {"path": "/private/members", "realm": "Members", "enabled": True})
    D.check(r.status == 409 and r.code == "path_conflict",
            "panel: protecting /private/members under the blocked /private is 409 path_conflict", repr(r))
    r = cust.get(f"/api/v1/sites/{SITE}/protected-folders")
    D.check(r.status == 200 and r.body.get("folders") == [], "and nothing was protected", repr(r))


# ------------------------------------------------------------------ application folders
def app_folders(cust):
    base = f"/api/v1/sites/{SITE}/app-folders"
    res = answers("/blog/some-pretty-link", "200", "root-front /blog/some-pretty-link")
    D.check(res[0], "before, /blog/some-pretty-link reaches the site's own index.php", repr(res))
    r = cust.put(base, {"folders": [{"path": "/blog", "note": "acceptance"}]})
    D.check(r.status == 200 and [f.get("path") for f in r.body.get("folders", [])] == ["/blog"]
            and r.body.get("max_folders") == 20, "panel: /blog is an application folder (of 20)", repr(r))
    res = answers("/blog/some-pretty-link", "200", "blog-front /blog/some-pretty-link")
    D.check(res[0], "/blog/some-pretty-link reaches /blog/index.php", repr(res))
    s, t = http("/blog/style.css")
    D.check(s == "200" and "blog-style" in t, "a real file in /blog is still served as it is", f"{s} {t[-200:]}")
    s, t = http("/other-pretty-link")
    D.check(s == "200" and "root-front /other-pretty-link" in t, "outside /blog the site's own index.php answers",
            f"{s} {t[-200:]}")


def site_counts(cust):
    r = cust.get("/api/v1/sites?account=alice")
    items = (r.body or {}).get("items", []) if r.status == 200 else []
    site = next((s for s in items if s.get("domain") == SITE), {})
    tools = site.get("tools") or {}
    D.check(tools.get("wordpress_uploads_no_scripts") is True and tools.get("script_free_folders") == 1
            and tools.get("blocked_paths") == 2 and tools.get("app_folders") == 1,
            "GET /sites shows the switch and the counts (1 folder, 2 blocked paths, 1 application folder)",
            json.dumps(tools))


# ------------------------------------------------------------------ tasks on the minute
def task_body(on_the_minute=True):
    return {"kind": "node", "script": "minute.js", "args": [],
            "schedule": {"form": "every_minutes", "interval": 1, "on_the_minute": on_the_minute},
            "timeout_seconds": 30}


def minute_tasks(admin, cust):
    acc = "/api/v1/accounts/alice"
    script = ("const fs = require('fs'), path = require('path');\n"
              "fs.appendFileSync(path.join(__dirname, 'minute-ran.txt'), new Date().toISOString() + '\\n');\n")
    r = cust.put(f"{acc}/files/content", {"path": "minute.js", "content": script, "overwrite": True})
    D.check(r.status in (200, 201), "the task's script is written with the editor", repr(r))
    T1.as_alice(f"rm -f {MINUTE_LOG}")

    r = cust.put(f"{acc}/tasks/minute", task_body())
    D.check(r.status == 409 and r.code == "minute_task_limit",
            "without an allowance a task on the minute is 409 minute_task_limit", repr(r))
    r = cust.put(f"{acc}/task-limits", {"minute_tasks": 1})
    D.check(r.status == 403, "a customer cannot set its own allowance", repr(r))
    r = admin.put(f"{acc}/task-limits", {"minute_tasks": 1})
    D.check(r.status == 200 and r.body.get("minute_tasks") == 1,
            "administrator: PUT /accounts/alice/task-limits gives one task on the minute", repr(r))
    r = cust.get(acc)
    D.check(r.status == 200 and r.body.get("minute_tasks") == 1, "the account shows minute_tasks 1", repr(r)[:300])

    created = time.time()
    r = cust.put(f"{acc}/tasks/minute", task_body())
    D.check(r.status == 201 and (r.body.get("schedule") or {}).get("on_the_minute") is True,
            "customer creates a task every minute, on the minute", repr(r)[:400])
    try:
        timers = [f for f in glob.glob("/etc/systemd/system/oxpanel-task-alice-*.timer")
                  if "task minute of account alice" in open(f).read()]
        text = open(timers[0]).read() if len(timers) == 1 else ""
        D.check("RandomizedDelaySec=0s" in text and "AccuracySec=1s" in text,
                "its timer has no random delay", text[-500:] or repr(timers))
        r = cust.get(f"{acc}/tasks")
        t = next((x for x in (r.body or {}).get("items", []) if x.get("name") == "minute"), {})
        D.check(t.get("next_run") and t["next_run"] % 60 == 0, "its next run is at second 0", json.dumps(t)[:400])

        # Two runs by the timer alone, at the next two full minutes: at most
        # ~120 s, bounded at 150 s.
        def ran():
            try:
                return (len(open(MINUTE_LOG).read().split()) >= 2, None)
            except OSError as e:
                return (False, repr(e))
        res = D.eventually(ran, 150, 1)
        D.info(f"waited {time.time() - created:.0f}s for two runs")
        lines = open(MINUTE_LOG).read().split()[:2] if res[0] is True else []
        D.check(len(lines) == 2, "the task on the minute ran by itself twice within 150 s", repr(res))
        if lines:
            ats = [datetime.datetime.fromisoformat(x.replace("Z", "+00:00")) for x in lines]
            into = [a.second + a.microsecond / 1e6 for a in ats]
            D.info(f"the script started {into[0]:.3f}s and {into[1]:.3f}s into its minutes ({' '.join(lines)})")
            D.check(max(into) < 2.0, "it really started at second 0 (its script ran within 2 s of the minute, both times)",
                    " ".join(lines))
            gap = (ats[1].replace(second=0, microsecond=0) - ats[0].replace(second=0, microsecond=0)).total_seconds()
            D.check(gap == 60, "in consecutive minutes", " ".join(lines))

        def finished():
            r2 = cust.get(f"{acc}/tasks")
            x = next((y for y in (r2.body or {}).get("items", []) if y.get("name") == "minute"), {})
            return (x.get("running") is False and x.get("last_started") is not None, x)
        res = D.eventually(finished, 30, 1)
        st = (res[1] or {}).get("last_started") or 0
        D.check(res[0] is True and st % 60 <= 1 and res[1].get("last_result") == "success",
                "panel: last_started is at second 0 of its minute, and the run succeeded", json.dumps(res[1])[:400])

        r = cust.put(f"{acc}/tasks/minute-two", task_body())
        D.check(r.status == 409 and r.code == "minute_task_limit",
                "a second task on the minute is 409 minute_task_limit", repr(r))
        r = cust.get(f"{acc}/tasks")
        D.check(r.status == 200 and not any(x.get("name") == "minute-two" for x in r.body.get("items", [])),
                "and was not created", repr(r)[:300])
        r = admin.put(f"{acc}/task-limits", {"minute_tasks": 0})
        D.check(r.status == 409 and r.code == "minute_tasks_in_use",
                "the allowance cannot go below the tasks on the minute in use (409 minute_tasks_in_use)", repr(r))
    finally:
        r = cust.delete(f"{acc}/tasks/minute")
        D.check(r.status in (200, 204), "the task on the minute is removed", repr(r))
        r = admin.put(f"{acc}/task-limits", {"minute_tasks": 0})
        D.check(r.status == 200 and r.body.get("minute_tasks") == 0, "and the allowance goes back to 0", repr(r))
        T1.as_alice(f"rm -f {MINUTE_LOG} /home/alice/minute.js")
