#!/usr/bin/env python3
"""The panel added later (phase 27): the first administrator signs in over
HTTPS as a browser does (drive.py's Browser: cookie, CSRF, the forced password
change and two-factor enrolment), and the panel's view of the server is
compared with what was installed before it: email, the database browser,
login banning, the panel's own host certificate.

Usage: panel_later.py first URL ADMIN_USER ONE_TIME_PASSWORD STATE_FILE
       panel_later.py again URL ADMIN_USER STATE_FILE      (signs in with the second factor)
"""
import json
import os
import sys
import time

import drive as D

NEW_PASSWORD = "Admin-panel-later-passphrase-1"
MAIL = "mail.oxacc.test"
DBB = "db.oxacc.test"


def features(admin):
    r = admin.get("/api/v1/host")
    h = r.body or {}
    D.check(r.status == 200 and h.get("dry_run") is False, "the panel talks to the real engine", repr(r)[:300], fatal=True)
    D.info("host: " + json.dumps({k: h.get(k) for k in ("engine_version", "mail", "db_browser", "login_banning",
                                                       "host_certificates")}, sort_keys=True)[:1500])
    caps = admin.get("/api/v1/host/capabilities").body or {}
    D.info("capabilities: " + json.dumps(caps, sort_keys=True)[:1500])
    m = caps.get("mail") or {}
    D.check(m.get("available") is True and (m.get("client") or {}).get("host") == MAIL and m.get("webmail") is True,
            f"email, installed before the panel: available to the panel, {MAIL}, webmail", json.dumps(m)[:400])
    hm = h.get("mail") or {}
    D.check(hm.get("enabled") is True and hm.get("available") is True and hm.get("host_name") == MAIL,
            "the host overview carries the mail server", json.dumps(hm)[:300])
    dbb = h.get("db_browser") or {}
    D.check("db_browser" in caps and isinstance(dbb, dict) and DBB in json.dumps(dbb)
            and dbb.get("enabled", True) is not False,
            f"the database browser, added before the panel: the panel knows it and its name ({DBB})",
            json.dumps({"host": dbb, "capabilities": caps.get("db_browser")})[:400])
    lb = h.get("login_banning") or {}
    D.check(lb.get("active") is True and "sshd" in (lb.get("jails") or []) and "dovecot" in (lb.get("jails") or []),
            "login banning: active, the sshd and mail jails", json.dumps(lb)[:300])
    pc = [c for c in (h.get("host_certificates") or []) if c.get("consumer") == "panel"]
    D.check(len(pc) == 1 and pc[0].get("name") == MAIL and pc[0].get("state") == "pending",
            f"the panel registered its own name ({MAIL}) for a host certificate: pending (it does not resolve here)",
            json.dumps(h.get("host_certificates"))[:400])
    r = admin.get("/api/v1/auth/session")
    D.check(r.status == 200 and (r.body or {}).get("panel_address") == f"https://{MAIL}:8443/",
            "the session carries the panel's address (https://<mail host name>:8443/)", repr(r)[:300])
    r = admin.get("/api/v1/accounts")
    D.info(f"accounts the panel lists (the account made with oxpanel-ctl before the panel is not one of the panel's): {r.raw[:300]}")


def main():
    mode = sys.argv[1]
    try:
        if mode == "first":
            url, user, temp, state = sys.argv[2:6]
            admin = D.Browser(url, "admin")
            r = admin.get("/api/v1/health")
            D.check(r.status == 200, "health over HTTPS through Nginx", repr(r), fatal=True)
            r = admin.get("/")
            D.check(r.status == 200 and "<html" in r.raw.lower(), "the web interface is served at /", repr(r)[:300])
            r = admin.first_login(user, temp, NEW_PASSWORD)
            D.check((r.body or {}).get("restriction") == "two_factor_enrolment_required",
                    "the administrator signed in with the printed one-time password, changed it, and must enrol a second factor",
                    repr(r), fatal=True)
            r = admin.post("/api/v1/auth/2fa/setup", {"password": NEW_PASSWORD})
            D.check(r.status == 200 and r.body.get("secret"), "two-factor setup returns a secret", repr(r), fatal=True)
            secret = r.body["secret"]
            step = int(time.time() // 30)
            r = admin.post("/api/v1/auth/2fa/enable", {"code": D.totp(secret)})
            D.check(r.status == 200 and len(r.body.get("recovery_codes", [])) == 10,
                    "two-factor enabled with a TOTP code", repr(r), fatal=True)
            fd = os.open(state, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump({"secret": secret, "step": step}, f)
            r = admin.refresh()
            D.check(r.status == 200 and not r.body.get("restriction"), "the administrator's session is unrestricted",
                    repr(r), fatal=True)
            features(admin)
        elif mode == "again":
            url, user, state = sys.argv[2:5]
            with open(state) as f:
                st = json.load(f)
            while int(time.time() // 30) <= st["step"]:  # a code is accepted once
                time.sleep(1)
            admin = D.Browser(url, "admin-again")
            r = admin.post("/api/v1/auth/login", {"username": user, "password": NEW_PASSWORD,
                                                  "totp_code": D.totp(st["secret"])}, csrf=False)
            D.check(r.status == 200 and not (r.body or {}).get("restriction"),
                    "the administrator signs in again (password and second factor) after the repeat runs", repr(r),
                    fatal=True)
            admin.refresh()
            features(admin)
        else:
            raise SystemExit(f"unknown mode {mode}")
    except D.Abort:
        pass
    sys.exit(1 if D.FAILED else 0)


if __name__ == "__main__":
    main()
