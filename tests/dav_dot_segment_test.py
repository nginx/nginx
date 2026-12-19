#!/usr/bin/env python3
"""Regression test for the DAV COPY/MOVE /. bypass fix.

What it checks, against a running nginx with a DAV location on /dav/:
  - direct self-copy / self-move are still blocked (403)
  - COPY/MOVE with a /. segment in Destination are now blocked too (403)
  - COPY/MOVE with a query string that fakes a trailing slash
    ("/dav/./a/b?marker=/") are rejected as a collection mismatch (409)
  - a normal COPY to a sibling collection still works (201) and the
    source collection is left intact

Run it with nginx already running, e.g.:
  POC_ROOT=/tmp/nginx-test/root POC_BASE=http://127.0.0.1:18080 python3 tests/dav_dot_segment_test.py

POC_ROOT is the directory that contains the DAV root (it must contain
dav/ after reset, which this script recreates). POC_BASE defaults to
http://127.0.0.1:18080.
"""
import os
import subprocess
import sys
import urllib.request
import urllib.error

BASE = os.environ.get("POC_BASE", "http://127.0.0.1:18080")
ROOT = os.environ.get("POC_ROOT", "")
FAILURES = []


def req(method, path, dest=None):
    r = urllib.request.Request(BASE + path, method=method)
    if dest is not None:
        r.add_header("Destination", dest)
    try:
        with urllib.request.urlopen(r, timeout=30) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, str(e).encode()


def check(name, got, want):
    ok = got == want
    print(f"{'PASS' if ok else 'FAIL'}: {name}: got {got}, want {want}")
    if not ok:
        FAILURES.append(name)
    return ok


def reset():
    dav = os.path.join(ROOT, "dav")
    subprocess.run(["rm", "-rf", dav], check=False)
    os.makedirs(os.path.join(dav, "a", "sub"), exist_ok=True)
    open(os.path.join(dav, "a", "f.txt"), "w").write("hello\n")
    open(os.path.join(dav, "a", "sub", "g.txt"), "w").write("hello-sub\n")
    open(os.path.join(ROOT, "outside.txt"), "w").write("outside\n")


def main():
    if not ROOT:
        print("POC_ROOT not set")
        return 1

    reset()
    code, _ = req("GET", "/dav/a/f.txt")
    check("setup GET /dav/a/f.txt", code, 200)

    # Controls: direct self-copy / self-move must stay blocked.
    code, _ = req("COPY", "/dav/a/", BASE + "/dav/a/b/")
    check("control COPY /dav/a/ -> /dav/a/b/", code, 403)
    code, _ = req("MOVE", "/dav/a/", BASE + "/dav/a/b/")
    check("control MOVE /dav/a/ -> /dav/a/b/", code, 403)

    # The fix: /. bypass must now be blocked too.
    code, _ = req("COPY", "/dav/a/", BASE + "/dav/./a/b/")
    check("bypass COPY /dav/a/ -> /dav/./a/b/ blocked", code, 403)
    code, _ = req("MOVE", "/dav/a/", BASE + "/dav/./a/b/")
    check("bypass MOVE /dav/a/ -> /dav/./a/b/ blocked", code, 403)

    # A query string must not fake a trailing slash: "/dav/./a/b?marker=/"
    # has no trailing slash once the query is stripped, so the
    # collection-consistency check must reject it (409).
    code, _ = req("COPY", "/dav/a/", BASE + "/dav/./a/b?marker=/")
    check("bypass COPY /dav/a/ -> /dav/./a/b?marker=/ blocked", code, 409)
    code, _ = req("MOVE", "/dav/a/", BASE + "/dav/./a/b?marker=/")
    check("bypass MOVE /dav/a/ -> /dav/./a/b?marker=/ blocked", code, 409)

    # Source must survive the blocked bypasses.
    code, _ = req("GET", "/dav/a/f.txt")
    check("source /dav/a/f.txt still exists after bypass attempts", code, 200)
    gone = os.path.exists(os.path.join(ROOT, "dav", "a", "b"))
    print(f"nested dav/a/b created by bypass: {gone}")
    check("no nested dav/a/b created by bypass", 1 if not gone else 0, 1)

    # Normal use must still work: COPY to a sibling collection.
    code, _ = req("COPY", "/dav/a/", BASE + "/dav/c/")
    check("normal COPY /dav/a/ -> /dav/c/", code, 201)
    code, _ = req("GET", "/dav/c/f.txt")
    check("GET /dav/c/f.txt after normal COPY", code, 200)
    code, _ = req("GET", "/dav/a/f.txt")
    check("source /dav/a/f.txt still exists after normal COPY", code, 200)

    if FAILURES:
        print(f"RESULT: FAIL ({len(FAILURES)} checks failed: {', '.join(FAILURES)})")
        return 1
    print("RESULT: FIXED - DAV /. bypass blocked, normal COPY still works")
    return 0


if __name__ == "__main__":
    sys.exit(main())

# Expected output (fixed build):
# PASS: setup GET /dav/a/f.txt: got 200, want 200
# PASS: control COPY /dav/a/ -> /dav/a/b/: got 403, want 403
# PASS: control MOVE /dav/a/ -> /dav/a/b/: got 403, want 403
# PASS: bypass COPY /dav/a/ -> /dav/./a/b/ blocked: got 403, want 403
# PASS: bypass MOVE /dav/a/ -> /dav/./a/b/ blocked: got 403, want 403
# PASS: bypass COPY /dav/a/ -> /dav/./a/b?marker=/ blocked: got 409, want 409
# PASS: bypass MOVE /dav/a/ -> /dav/./a/b?marker=/ blocked: got 409, want 409
# PASS: source /dav/a/f.txt still exists after bypass attempts: got 200, want 200
# nested dav/a/b created by bypass: False
# PASS: no nested dav/a/b created by bypass: got 1, want 1
# PASS: normal COPY /dav/a/ -> /dav/c/: got 201, want 201
# PASS: GET /dav/c/f.txt after normal COPY: got 200, want 200
# PASS: source /dav/a/f.txt still exists after normal COPY: got 200, want 200
# RESULT: FIXED - DAV /. bypass blocked, normal COPY still works
#
# Expected output (unpatched build): the two bypass checks FAIL with
# got 201, want 403, and the run ends with RESULT: FAIL.
