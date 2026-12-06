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
  assets   BASE JAR           load what a signed-in page needs, as a browser
                              does: every script and stylesheet it names (same
                              host) must answer 200 with a script or stylesheet
                              type, and js/messages.php must define Messages
                              (all of phpMyAdmin's JavaScript needs it); prints
                              one line per file, exit 0 when all load
  navigation BASE JAR         reload the navigation tree as phpMyAdmin's own
                              JavaScript does (POST route=/navigation with the
                              session's token); print the databases it lists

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


def fetch(o, url, data=None, headers=None):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    try:
        with o.open(urllib.request.Request(url, data=body, headers=headers or {}), timeout=30) as r:
            return r.status, r.geturl(), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, url, e.read().decode("utf-8", "replace")


def fetch_typed(o, url):
    """GET url; (status, content type, body)."""
    try:
        with o.open(urllib.request.Request(url), timeout=30) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read().decode("utf-8", "replace")


def attr(tag, name):
    m = re.search(r'\b' + name + r'\s*=\s*"([^"]*)"', tag) or re.search(r"\b" + name + r"\s*=\s*'([^']*)'", tag)
    return html.unescape(m.group(1)) if m else None


def assets_of(page, page_url):
    """The scripts and stylesheets a page names: [(kind, absolute URL)]."""
    found = []
    for tag in re.findall(r"<script\b[^>]*>", page, re.I):
        src = attr(tag, "src")
        if src:
            found.append(("script", urllib.parse.urljoin(page_url, src.strip())))
    for tag in re.findall(r"<link\b[^>]*>", page, re.I):
        if "stylesheet" in (attr(tag, "rel") or "").lower() and attr(tag, "href"):
            found.append(("style", urllib.parse.urljoin(page_url, attr(tag, "href").strip())))
    return found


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
        if cmd == "assets":
            page_url = base + "/index.php?route=/"
            status, _, page = fetch(o, page_url)
            if not signed_in(page):
                print(f"status={status} not signed in")
                return 1
            host = urllib.parse.urlsplit(base).netloc
            found = [(k, u) for k, u in assets_of(page, page_url) if urllib.parse.urlsplit(u).netloc == host]
            messages = [u for k, u in found if k == "script" and urllib.parse.urlsplit(u).path == "/js/messages.php"]
            bad = 0
            if not messages:
                print("missing: the page names no /js/messages.php")
                bad += 1
            for kind, u in found:
                code, ctype, body = fetch_typed(o, u)
                want = "javascript" if kind == "script" else "text/css"
                fine = code == 200 and want in ctype.lower()
                path = urllib.parse.urlsplit(u).path
                if fine and path == "/js/messages.php" and not re.search(r"\bvar Messages = \{", body):
                    fine = False
                    ctype += " (no 'var Messages = {')"
                print(f"{'ok' if fine else 'FAILED'} {code} {ctype or '-'} {path}")
                bad += 0 if fine else 1
            print(f"files={len(found)} failed={bad}")
            return 0 if found and bad == 0 else 1
        if cmd == "navigation":
            tok = token_of(o, base)
            status, _, page = fetch(
                o, base + "/index.php?route=/navigation&ajax_request=1",
                {"reload": "true", "no_debug": "true", "server": "1", "token": tok},
                {"X-Requested-With": "XMLHttpRequest"},
            )
            try:
                r = json.loads(page)
            except ValueError:
                print(f"status={status} not-json: {text(page)[:300]}")
                return 2
            if not r.get("success"):
                print(f"status={status} error: {text(str(r.get('error') or r.get('message') or ''))[:300]}")
                return 1
            names = sorted(set(re.findall(r"(?:\?|&|&amp;)db=([A-Za-z0-9_\-]+)", str(r.get("message") or ""))))
            for n in names:
                print(n)
            return 0 if names else 1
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
