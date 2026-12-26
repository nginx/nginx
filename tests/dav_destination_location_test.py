#!/usr/bin/env python3
"""Regression test for DAV COPY/MOVE Destination location confinement.

Run it with nginx already running, e.g.:
  POC_ROOT=/tmp/nginx-test/root POC_BASE=http://127.0.0.1:18080 python3 tests/dav_destination_location_test.py

The main server is expected to share one root between a DAV location
and sibling locations, for example:

    root /tmp/nginx-test/root;

    location /dav/ {
        dav_methods PUT DELETE MKCOL COPY MOVE;
        create_full_put_path on;
    }

    location /protected/ {
        auth_basic "restricted";
        auth_basic_user_file /path/to/htpasswd;
    }

    location /authreq/ {
        auth_request /authcheck;
    }

    location /private/ { }
    location /public/ { }

POC_ROOT is that shared root; this script recreates dav/, protected/,
authreq/, private/ and public/ under it. POC_BASE defaults to
http://127.0.0.1:18080.

Optional servers, checked only when their base URL is set:
  POC_ROOT_BASE  server with dav_methods in location /
  POC_ALIAS_BASE server with dav_methods in an alias location
                 /dav-alias/ pointing at POC_ALIAS_ROOT
"""
import os
import shutil
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("POC_BASE", "http://127.0.0.1:18080")
ROOT = os.environ.get("POC_ROOT", "")
ROOT_BASE = os.environ.get("POC_ROOT_BASE", "")
ALIAS_BASE = os.environ.get("POC_ALIAS_BASE", "")
ALIAS_ROOT = os.environ.get("POC_ALIAS_ROOT", "")
FAILURES = []


def req(base, method, path, dest=None):
    r = urllib.request.Request(base + path, method=method)
    if dest is not None:
        r.add_header("Destination", dest)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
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


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(data)


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def reset():
    for name in ("dav", "protected", "authreq", "private", "public",
                 "dav2"):
        shutil.rmtree(os.path.join(ROOT, name), ignore_errors=True)
        os.makedirs(os.path.join(ROOT, name), exist_ok=True)
    write(os.path.join(ROOT, "dav", "payload.txt"), "payload\n")
    write(os.path.join(ROOT, "dav", "move-me.txt"), "move-me\n")
    write(os.path.join(ROOT, "protected", "victim.txt"), "victim\n")


def main():
    if not ROOT:
        print("POC_ROOT not set")
        return 1

    reset()

    code, _ = req(BASE, "PUT", "/protected/planted.txt")
    check("control PUT /protected/planted.txt without credentials",
          code, 401)

    for target in ("/protected/planted.txt", "/authreq/planted.txt",
                   "/private/planted.txt", "/public/planted.txt",
                   "/dav2/planted.txt"):
        code, _ = req(BASE, "COPY", "/dav/payload.txt", BASE + target)
        check(f"COPY /dav/payload.txt -> {target} rejected", code, 400)
        check(f"{target} not created",
              read(os.path.join(ROOT, target.lstrip("/"))), None)

    code, _ = req(BASE, "COPY", "/dav/payload.txt",
                  BASE + "/protected/victim.txt")
    check("COPY onto /protected/victim.txt rejected", code, 400)
    check("victim.txt intact",
          read(os.path.join(ROOT, "protected", "victim.txt")), "victim\n")

    code, _ = req(BASE, "MOVE", "/dav/move-me.txt",
                  BASE + "/private/moved-out.txt")
    check("MOVE /dav/move-me.txt -> /private/ rejected", code, 400)
    check("move-me.txt still in /dav/",
          read(os.path.join(ROOT, "dav", "move-me.txt")), "move-me\n")

    code, _ = req(BASE, "COPY", "/dav/payload.txt",
                  BASE + "/dav/copy.txt")
    check("COPY within /dav/", code, 204)
    check("copy.txt content",
          read(os.path.join(ROOT, "dav", "copy.txt")), "payload\n")

    code, _ = req(BASE, "COPY", "/dav/payload.txt",
                  BASE + "/dav/./dot-copy.txt")
    check("COPY to /dav/./dot-copy.txt within prefix", code, 204)

    code, _ = req(BASE, "MOVE", "/dav/move-me.txt",
                  BASE + "/dav/moved.txt")
    check("MOVE within /dav/", code, 204)
    check("moved.txt content",
          read(os.path.join(ROOT, "dav", "moved.txt")), "move-me\n")

    code, _ = req(BASE, "COPY", "/dav/payload.txt", BASE + "/dav")
    print(f"INFO: COPY to bare /dav: got {code}")

    if ROOT_BASE:
        code, _ = req(ROOT_BASE, "COPY", "/dav/payload.txt",
                      ROOT_BASE + "/protected/root-copy.txt")
        check("root-location DAV COPY outside /dav/ still works",
              code, 204)
    else:
        print("SKIP: POC_ROOT_BASE not set")

    if ALIAS_BASE and ALIAS_ROOT:
        write(os.path.join(ALIAS_ROOT, "payload.txt"), "alias-payload\n")
        code, _ = req(ALIAS_BASE, "COPY", "/dav-alias/payload.txt",
                      ALIAS_BASE + "/dav-alias/copy.txt")
        check("alias DAV COPY within alias", code, 204)
        code, _ = req(ALIAS_BASE, "COPY", "/dav-alias/payload.txt",
                      ALIAS_BASE + "/protected/planted.txt")
        check("alias DAV COPY outside alias rejected", code, 400)
    else:
        print("SKIP: POC_ALIAS_BASE/POC_ALIAS_ROOT not set")

    if FAILURES:
        print(f"{len(FAILURES)} check(s) failed")
        return 1

    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
