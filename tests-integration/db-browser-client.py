#!/usr/bin/env python3
"""A browser for OxPanel's database browser (phpMyAdmin behind the engine's
sign-on), for the integration and acceptance suites. Standard library only.

  signon   URL TOKEN JAR      POST the token as the panel makes a browser do;
                              exit 0 when phpMyAdmin answers signed in
  status   BASE JAR           exit 0 while the session is signed in
  databases BASE JAR          print the databases phpMyAdmin shows, one a line
  sql      BASE JAR DB QUERY  run a query on the SQL page; exit 0 on success,
                              print phpMyAdmin's answer (text only)
  logout   BASE JAR           sign out as the button does

BASE is https://<name>; JAR a cookie file kept between calls. The test CA
(or the self-signed certificate) is given by DBB_CAFILE.
"""
import html
import http.cookiejar
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request


def opener(jar_path):
    jar = http.cookiejar.MozillaCookieJar(jar_path)
    if os.path.exists(jar_path):
        jar.load(ignore_discard=True, ignore_expires=True)
    ctx = ssl.create_default_context(cafile=os.environ.get("DBB_CAFILE") or None)
    o = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar),
        urllib.request.HTTPSHandler(context=ctx),
    )
    return o, jar


def fetch(o, url, data=None):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    try:
        with o.open(urllib.request.Request(url, data=body), timeout=30) as r:
            return r.status, r.geturl(), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, url, e.read().decode("utf-8", "replace")


def signed_in(page):
    return "pma_navigation" in page or 'id="pma_navigation"' in page


def text(s):
    s = re.sub(r"<[^>]+>", " ", s)
    return re.sub(r"\s+", " ", html.unescape(s)).strip()


def token_of(o, base):
    _, _, page = fetch(o, base + "/index.php?route=/")
    m = re.search(r'name="token" value="([^"]+)"', page) or re.search(r'"token":"([^"]+)"', page)
    if not m:
        sys.exit("no phpMyAdmin token on the page (not signed in?)")
    return m.group(1)


def main(argv):
    cmd = argv[1]
    if cmd == "signon":
        url, token, jar_path = argv[2:5]
        o, jar = opener(jar_path)
        status, final, page = fetch(o, url, {"token": token})
        jar.save(ignore_discard=True, ignore_expires=True)
        print(f"status={status} url={final}")
        if not signed_in(page):
            print(text(page)[:300])
            return 1
        return 0
    base, jar_path = argv[2:4]
    o, jar = opener(jar_path)
    try:
        if cmd == "status":
            status, final, page = fetch(o, base + "/index.php?route=/")
            print(f"status={status} url={final}")
            return 0 if signed_in(page) else 1
        if cmd == "databases":
            _, _, page = fetch(o, base + "/index.php?route=/server/databases")
            names = sorted(set(re.findall(r"route=/database/structure&(?:amp;)?db=([A-Za-z0-9_\-]+)", page)))
            for n in names:
                print(n)
            return 0 if signed_in(page) else 1
        if cmd == "sql":
            db, query = argv[4], argv[5]
            tok = token_of(o, base)
            status, _, page = fetch(o, base + "/index.php?route=/import", {
                "ajax_request": "true", "server": "1", "db": db, "token": tok,
                "sql_query": query, "is_js_confirmed": "1", "pos": "0",
            })
            try:
                r = json.loads(page)
            except ValueError:
                print(f"status={status} not-json: {text(page)[:300]}")
                return 2
            ok = bool(r.get("success"))
            msg = r.get("message") or r.get("error") or ""
            print(("ok: " if ok else "error: ") + text(str(msg))[:4000])
            return 0 if ok and "#" not in text(str(r.get("error") or "")) else 1
        if cmd == "logout":
            tok = token_of(o, base)
            status, final, page = fetch(o, base + "/index.php?route=/logout", {"token": tok})
            print(f"status={status} url={final} {text(page)[:120]}")
            return 0
        sys.exit(f"unknown command {cmd}")
    finally:
        jar.save(ignore_discard=True, ignore_expires=True)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
