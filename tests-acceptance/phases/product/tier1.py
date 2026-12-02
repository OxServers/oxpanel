"""The six tier 1 tools (engine 0.4.0, panel 0.4.0) driven through the panel's
HTTPS API on the real host, as a customer's browser does: a redirect, a custom
404, a password-protected folder, a blocked address, the database browser
(sign-on through the panel, the token POSTed to the real phpMyAdmin name over
HTTPS) and WordPress (installed, its one-time password, removed into the
database trash).

Imported by drive.py (`bind` gives it drive.py's helpers). A panel that does
not offer the tools (panel 0.2.2 against engine 0.4.0, the compatibility run)
skips this part and says so.
"""
import json
import os
import shutil
import subprocess
import time

import usability as U

D = None
SITE = "tools.alice.test"
DBB = "db.oxacc.test"
HOSTS_MARK = "# oxpanel-acceptance-tier1"
DBB_CLIENT = "/root/acc/db-browser-client.py"
FIXTURE_BUILD = "/root/acc/fixtures/apps-wordpress/build.sh"
FIXTURE_DIR = "/srv/oxpanel-apps-fixture"
DAEMON_ENV = "/etc/oxpanel/daemon.env"


def bind(module):
    global D
    D = module


def as_alice(script):
    return D.sh("setpriv", "--reuid=alice", "--regid=alice", "--clear-groups", "--no-new-privs", "--",
                "sh", "-c", script)


def http(path, extra=(), method_data=None):
    """One request to the tools site on port 80; returns (status, headers+body text)."""
    args = ["curl", "-s", "--max-time", "20", "-D", "-", "-H", f"Host: {SITE}", *extra]
    if method_data is not None:
        args += method_data
    p = D.sh(*args, f"http://127.0.0.1{path}")
    status = ""
    for line in p.stdout.splitlines():
        if line.startswith("HTTP/"):
            status = line.split()[1]
    return status, p.stdout


def until(fn, tries=50, delay=0.2):
    """Nginx's reload is graceful: a change is in force a moment after the call."""
    last = None
    for _ in range(tries):
        last = fn()
        if last[0]:
            return last
        time.sleep(delay)
    return last


def offered(admin):
    r = admin.get("/api/v1/host/capabilities")
    caps = r.body if r.status == 200 and isinstance(r.body, dict) else {}
    return "web_tools" in caps and "db_browser" in caps and "apps" in caps, caps


def drive_tier1(url, admin, cust):
    have, caps = offered(admin)
    if not have:
        D.info("this panel offers no tier 1 tools (an older panel against engine 0.4.0): section skipped")
        D.check(True, "an older panel works against engine 0.4.0 without the tier 1 tools")
        return
    D.info("capabilities: " + json.dumps({k: caps.get(k) for k in ("web_tools", "db_browser", "apps")}, sort_keys=True))
    r = cust.put(f"/api/v1/sites/{SITE}", {"document_root": "tools_html", "php": True})
    D.check(r.status == 201, f"customer creates a PHP site for the tools ({SITE})", repr(r), fatal=True)
    as_alice("mkdir -p /home/alice/tools_html/members && echo tools-home > /home/alice/tools_html/index.html"
             " && echo members-static > /home/alice/tools_html/members/s.html"
             " && printf '<?php echo \"members-php\";' > /home/alice/tools_html/members/p.php")
    try:
        web_tools(cust)
        database_browser(admin, cust)
        wordpress(admin, cust)
    finally:
        r = cust.delete(f"/api/v1/sites/{SITE}")
        D.check(r.status in (200, 204), "the tools site is removed again", repr(r))


# ------------------------------------------------------------------ 1-4. the web tools
def web_tools(cust):
    base = f"/api/v1/sites/{SITE}"
    r = cust.put(f"{base}/redirects", {"rules": [
        {"kind": "exact", "source": "/old", "target": "https://example.org/new", "status": 301}]})
    D.check(r.status == 200 and len(r.body.get("rules", [])) == 1 and r.body.get("max_rules") == 100,
            "panel: a redirect is set (1 of 100)", repr(r))
    res = until(lambda: (lambda s, t: (s == "301" and "location: https://example.org/new" in t.lower(), s, t))(*http("/old")))
    D.check(res[0], "the redirect really redirects (301 and its Location)", repr(res)[:400])

    r = cust.put(f"{base}/error-pages/404", {"html": "<h1>tools not found</h1>\n"})
    D.check(r.status == 200 and any(p.get("code") == 404 and p.get("present") for p in r.body.get("pages", [])),
            "panel: a custom 404 page is set", repr(r))
    # A missing script: Nginx's own 404 (a PHP site's front page answers the rest).
    res = until(lambda: (lambda s, t: (s == "404" and "tools not found" in t, s, t))(*http("/nope.php")))
    D.check(res[0], "the custom 404 page is really served", repr(res)[:400])

    r = cust.put(f"{base}/protected-folders", {"path": "/members", "realm": "Members only", "enabled": True})
    D.check(r.status == 200, "panel: /members is protected", repr(r))
    pw = "Folder-acceptance-9"
    r = cust.put(f"{base}/protected-folders/users", {"path": "/members", "user": "ann", "password": pw})
    D.check(r.status == 200 and pw not in r.raw, "panel: a person for the folder (the password is not echoed)", repr(r)[:300])
    for path, body in (("/members/s.html", "members-static"), ("/members/p.php", "members-php")):
        res = until(lambda path=path: (lambda s, t: (s == "401", s, t))(*http(path)))
        D.check(res[0], f"{path} answers 401 without the password", repr(res)[:300])
        s, t = http(path, ("-u", f"ann:{pw}"))
        D.check(s == "200" and body in t, f"{path} answers 200 with it", f"{s} {t[-300:]}")
        s, _ = http(path, ("-u", "ann:wrong-password"))
        D.check(s == "401", f"{path}: a wrong password is 401", s)

    r = cust.put(f"{base}/blocked-addresses", {"entries": [{"address": "127.0.0.2", "note": "acceptance"}]})
    D.check(r.status == 200 and r.body.get("max_entries") == 500 and "your_address" in r.body,
            "panel: 127.0.0.2 is blocked (of 500)", repr(r))
    res = until(lambda: (lambda s, t: (s == "403", s, t))(*http("/", ("--interface", "127.0.0.2"))))
    D.check(res[0], "the blocked address really gets 403", repr(res)[:300])
    s, t = http("/")
    D.check(s == "200" and "tools-home" in t, "another address is still served", f"{s} {t[-200:]}")

    # Back to nothing (the site is removed at the end anyway).
    for what, r in (("redirects", cust.put(f"{base}/redirects", {"rules": []})),
                    ("the 404 page", cust.delete(f"{base}/error-pages/404")),
                    ("the folder", cust.delete(f"{base}/protected-folders", {"path": "/members"})),
                    ("the blocklist", cust.put(f"{base}/blocked-addresses", {"entries": []}))):
        D.check(r.status == 200, f"panel: {what} cleared", repr(r))
    r = cust.delete(f"{base}/error-pages/404")
    D.check(r.status == 200 and r.body.get("changed") is False,
            "resetting a code without a page again: changed=false", repr(r))
    res = until(lambda: (lambda s, t: (s == "200", s, t))(*http("/", ("--interface", "127.0.0.2"))))
    D.check(res[0], "unblocked: the address is served again", repr(res)[:300])


# ------------------------------------------------------------------ 5. the database browser
def database_browser(admin, cust):
    peb = U.Pebble()
    hosts_added = False
    try:
        peb.start()
        if D.sh("getent", "hosts", DBB).returncode != 0:
            with open("/etc/hosts", "a") as f:
                f.write(f"127.0.0.1 {DBB} {HOSTS_MARK}\n")
            hosts_added = True
        D.sh("oxpanel-ctl", "cert", "auto", "run", timeout=300)
        res = D.eventually(lambda: (lambda b: ((b.get("db_browser") or {}).get("available") is True, b.get("db_browser")))(
            admin.get("/api/v1/host").body or {}), 90, 2)
        D.check(res[0] is True, f"the database browser ({DBB}) has its certificate and is available (GET /host)",
                repr(res), fatal=True)
        ca = os.path.join(D.WORK, "dbb-roots.pem")
        D.sh("sh", "-c", f"curl -sk https://localhost:15000/roots/0 > {ca}")
        r = admin.get("/")
        csp = r.headers.get("content-security-policy", "")
        D.check(f"form-action 'self' https://{DBB}" in csp,
                "the console's CSP lets a form go to the database browser's origin (and only there)", csp)
        r = cust.post("/api/v1/accounts/alice/database-browser")
        D.check(r.status in (200, 201) and r.body.get("token") and r.body.get("url", "").startswith(f"https://{DBB}/"),
                "panel: the customer opens the database browser (a URL and a one-time token)",
                repr({k: v for k, v in (r.body or {}).items() if k != "token"}), fatal=True)
        url, token, sess = r.body["url"], r.body["token"], r.body.get("session") or {}
        D.check(set(sess.get("databases") or []) == {"alice_shop"}, "the session covers exactly alice's databases", repr(sess))
        jar = os.path.join(D.WORK, "dbb.jar")
        env = dict(os.environ, DBB_CAFILE=ca)
        run = lambda *a: subprocess.run(["python3", DBB_CLIENT, *a], capture_output=True, text=True, timeout=120, env=env)
        p = run("signon", url, token, jar)
        D.check(p.returncode == 0, "the token POSTed to the real phpMyAdmin over HTTPS signs the browser in",
                (p.stdout + p.stderr)[-600:])
        p = run("databases", f"https://{DBB}", jar)
        D.check(p.returncode == 0 and p.stdout.split() == ["alice_shop"],
                "phpMyAdmin shows only the account's databases", (p.stdout + p.stderr)[-400:])
        p = run("signon", url, token, os.path.join(D.WORK, "dbb-replay.jar"))
        D.check(p.returncode != 0, "the token does not work a second time", (p.stdout + p.stderr)[-300:])
        r = cust.get("/api/v1/accounts/alice/database-browser/sessions")
        D.check(r.status == 200 and len(r.body.get("sessions", [])) == 1, "panel: one open session listed", repr(r))
        r = cust.delete("/api/v1/accounts/alice/database-browser/sessions")
        D.check(r.status == 200 and r.body.get("closed") == 1, "panel: Close ends it", repr(r))
        p = run("status", f"https://{DBB}", jar)
        D.check(p.returncode != 0, "phpMyAdmin no longer signs the session in", (p.stdout + p.stderr)[-300:])
        p = D.sh("mariadb", "--no-defaults", "-uroot", "-N", "-e",
                 "SELECT COUNT(*) FROM mysql.user WHERE User LIKE 'oxpanel\\_dbb\\_%'")
        D.check(p.stdout.strip() == "0", "its temporary database account is gone", p.stdout + p.stderr)
    finally:
        if hosts_added:
            lines = [ln for ln in open("/etc/hosts").read().splitlines(True) if HOSTS_MARK not in ln]
            with open("/etc/hosts", "w") as f:
                f.writelines(lines)
        peb.stop()


# ------------------------------------------------------------------ 6. WordPress
def use_fixture():
    """The offline release (tests-integration/fixtures/apps-wordpress) as the
    engine's source; returns daemon.env as it was."""
    shutil.rmtree(FIXTURE_DIR, ignore_errors=True)
    D.sh("bash", FIXTURE_BUILD, FIXTURE_DIR, check_rc=True)
    backup = open(DAEMON_ENV).read()
    with open(DAEMON_ENV, "a") as f:
        f.write(f"OXPANEL_APPS_WORDPRESS_SOURCE=file://{FIXTURE_DIR}/wordpress-fixture.tar.gz\n")
    D.sh("systemctl", "restart", "oxpanel-daemon", check_rc=True)
    return backup


def install_once(cust):
    """Start an installation through the panel and poll its job to the end."""
    r = cust.post("/api/v1/accounts/alice/apps", {
        "app": "wordpress", "site": SITE, "path": "blog", "site_title": "Tools blog",
        "admin_user": "siteadmin", "admin_email": "owner@alice.test", "locale": "", "auto_updates": True})
    D.check(r.status == 202 and r.body.get("id"), "panel: WordPress installation started (202 + job)", repr(r), fatal=True)
    job_id = r.body["id"]
    # InstallApp waits up to 2 s for its job: a fast one (the offline
    # fixture) has already succeeded, and that answer is the first after
    # success, the one that carries the password.
    if r.body.get("state") in ("succeeded", "failed"):
        return job_id, r.body
    # The engine gives a download at most 10 minutes; poll a little longer.
    for _ in range(400):
        r = cust.get(f"/api/v1/accounts/alice/app-jobs/{job_id}")
        if r.status == 200 and r.body.get("state") in ("succeeded", "failed"):
            return job_id, r.body
        time.sleep(2)
    return job_id, {"state": "running", "detail": repr(r)[:300]}


def wordpress(admin, cust):
    real = D.sh("curl", "-sSf", "-o", "/dev/null", "--max-time", "20",
                "https://wordpress.org/latest.tar.gz.sha1").returncode == 0
    env_backup = None
    if not real:
        D.info("WordPress source: wordpress.org is not reachable from this VM; the offline fixture release instead")
        env_backup = use_fixture()
    try:
        r = cust.get("/api/v1/apps")
        D.check(r.status == 200 and r.body.get("available") is True
                and any(a.get("app") == "wordpress" for a in r.body.get("apps", [])),
                "panel: the catalogue offers WordPress", repr(r))
        job_id, job = install_once(cust)
        if real and job.get("state") == "failed" and job.get("code") == "download_failed":
            D.info("WordPress source: the download from wordpress.org failed on this VM's network "
                   f"({job.get('code')}); the engine cleaned up; the offline fixture release instead")
            D.check(cust.get("/api/v1/accounts/alice/apps").body.get("count") == 0,
                    "the failed job left no installation behind")
            real = False
            env_backup = use_fixture()
            job_id, job = install_once(cust)
        elif real:
            D.info("WordPress source: the real wordpress.org release, downloaded on this VM")
        D.check(job.get("state") == "succeeded", "the job reaches success",
                json.dumps({k: v for k, v in job.items() if k != "admin_password"})[:600], fatal=True)
        password = job.get("admin_password")
        D.check(job.get("admin_password_state") == "included" and password,
                "the administrator's password comes with the first answer after success", job.get("admin_password_state"))
        r = cust.get(f"/api/v1/accounts/alice/app-jobs/{job_id}")
        D.check(r.status == 200 and r.body.get("admin_password_state") == "already_returned"
                and "admin_password" not in r.body, "and never again",
                repr({k: v for k, v in (r.body or {}).items() if k != "admin_password"})[:300])
        D.info(f"installed: version {job.get('version')} at {job.get('url')}")
        s, t = http("/blog/")
        D.check(s == "200", "the site answers with the installation's front page", f"{s} {t[-300:]}")
        if real:
            s, t = http("/blog/wp-login.php")
            D.check(s == "200" and "wp-submit" in t, "its sign-in page is WordPress's", f"{s} {t[-300:]}")
            s, t = http("/blog/wp-login.php", ("--cookie", "wordpress_test_cookie=WP%20Cookie%20check"),
                        ["--data-urlencode", "log=siteadmin", "--data-urlencode", f"pwd={password}",
                         "--data-urlencode", "wp-submit=Log In", "--data-urlencode", "testcookie=1"])
            D.check(s == "302" and "wordpress_logged_in" in t, "the one-time password signs in to WordPress", s)
        else:
            s, t = http("/blog/wp-login.php", (), ["--data-urlencode", "log=siteadmin", "--data-urlencode", f"pwd={password}"])
            D.check("LOGIN OK" in t, "the one-time password signs in (fixture)", f"{s} {t[-200:]}")
        r = cust.get("/api/v1/accounts/alice/apps")
        inst = [i for i in r.body.get("installations", []) if i.get("managed") and i.get("site") == SITE] if r.status == 200 else []
        D.check(len(inst) == 1 and inst[0].get("state") == "ready",
                "panel: the installation is listed, ready, with its version", repr(r)[:400])
        if not inst:
            return
        db = inst[0].get("database")
        r = cust.delete(f"/api/v1/accounts/alice/apps/{inst[0]['id']}")
        D.check(r.status == 200 and r.body.get("database_trash_id"), "panel: the installation is removed", repr(r))
        p = D.sh("oxpanel-ctl", "db", "trash-list", "alice")
        D.check(f" {db} " in f" {p.stdout} ", f"its database {db} is in the account's database trash", p.stdout[-400:])
        s, _ = http("/blog/wp-login.php")
        D.check(s == "404", "its files are gone", s)
    finally:
        if env_backup is not None:
            with open(DAEMON_ENV, "w") as f:
                f.write(env_backup)
            D.sh("systemctl", "restart", "oxpanel-daemon")
            shutil.rmtree(FIXTURE_DIR, ignore_errors=True)
