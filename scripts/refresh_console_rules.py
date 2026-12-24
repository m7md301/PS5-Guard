#!/usr/bin/env python3
"""Refresh PS5 Guard's known-good list on the console.

Steps:
  1. Run scripts/fetch_trust_hashes.py (GitHub official releases + mirror +
     homebrew catalog + Guard releases) unless --skip-fetch.
  2. Upload rules/known_good.txt to /data/ps5guard/rules via PS5 Web File
     Manager (WFM, port 8888) and verify the remote SHA-256.
  3. Read the Guard API key from /data/ps5guard/guard.ini (via WFM) and POST
     /api/rules/reload, then print the new counts.

Usage:
    GITHUB_TOKEN=$(gh auth token) python3 scripts/refresh_console_rules.py
    python3 scripts/refresh_console_rules.py --skip-fetch --wfm http://PS5:8888

Exit codes: 0 ok, 1 failure. No third-party modules.
"""

import argparse
import hashlib
import http.client
import json
import os
import posixpath
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "rules" / "known_good.txt"
REMOTE_DIR = "/data/ps5guard/rules"
REMOTE_NAME = "known_good.txt"
REMOTE_PATH = posixpath.join(REMOTE_DIR, REMOTE_NAME)
GUARD_INI = "/data/ps5guard/guard.ini"


def log(msg):
    print("[refresh] " + str(msg), flush=True)


class RefreshError(Exception):
    pass


def http_json(method, url, fields=None, headers=None, timeout=30):
    h = dict(headers or {})
    body = None
    if fields is not None:
        body = urllib.parse.urlencode(fields).encode("utf-8")
        h.setdefault("Content-Type", "application/x-www-form-urlencoded")
    req = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        raise RefreshError("HTTP %s %s: %s" % (exc.code, url, raw[:300])) from None
    except (urllib.error.URLError, socket.timeout, OSError) as exc:
        raise RefreshError("cannot reach %s: %s" % (url, getattr(exc, "reason", exc))) from None
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        raise RefreshError("%s %s: not JSON (%r)" % (method, url, raw[:160])) from None


class Wfm:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.parsed = urllib.parse.urlparse(self.base)
        self.host = self.parsed.hostname
        self.port = self.parsed.port or (443 if self.parsed.scheme == "https" else 80)

    def _check(self, data):
        if isinstance(data, dict) and data.get("ok") is False:
            raise RefreshError(data.get("error") or data.get("error_code") or "WFM error")
        return data

    def post(self, path, params=None):
        url = self.base + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        return self._check(http_json("POST", url))

    def form(self, path, fields):
        return self._check(http_json("POST", self.base + path, fields=fields))

    def text(self, path):
        url = self.base + "/api/text?" + urllib.parse.urlencode({"path": path})
        try:
            with urllib.request.urlopen(url, timeout=20) as resp:
                return resp.read().decode("utf-8", "replace")
        except (urllib.error.URLError, OSError) as exc:
            raise RefreshError("WFM text %s: %s" % (path, exc)) from None

    def tasks(self):
        return self.post("/api/tasks").get("tasks", [])

    def wait_task(self, task_id, timeout, label):
        start = time.time()
        while True:
            task = next((t for t in self.tasks() if t.get("id") == task_id), None)
            if task is None:
                raise RefreshError("%s: task %s disappeared" % (label, task_id))
            state = task.get("state")
            if state == "done":
                return task
            if state in ("failed", "canceled"):
                raise RefreshError("%s %s: %s" % (label, state, task.get("error")))
            if time.time() - start > timeout:
                raise RefreshError("%s: task %s timed out" % (label, task_id))
            time.sleep(0.5)

    def upload(self, local, dest_dir, name, timeout=600):
        size = os.path.getsize(local)
        info = self.form("/api/upload/prepare", {
            "path": dest_dir, "src": name, "total": str(size), "count": "1",
            "rels": name, "sizes": str(size), "overwrite": "1",
        })
        if info.get("resume_pending"):
            info = self.form("/api/upload/prepare", {
                "path": dest_dir, "src": name, "total": str(size), "count": "1",
                "rels": name, "sizes": str(size), "overwrite": "1", "resume": "1",
            })
        task_id = info.get("task_id")
        if not task_id:
            raise RefreshError("upload/prepare returned no task_id: %r" % (info,))
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        try:
            conn.putrequest("POST", "/api/upload-file")
            headers = {
                "Content-Type": "application/octet-stream",
                "X-WFM-Task-ID": str(task_id),
                "X-WFM-Index": "1",
                "X-WFM-Path": urllib.parse.quote(dest_dir, safe=""),
                "X-WFM-Rel": urllib.parse.quote(name, safe=""),
                "X-WFM-Size": str(size),
                "X-WFM-Overwrite": "1",
                "Content-Length": str(size),
            }
            for k, v in headers.items():
                conn.putheader(k, v)
            conn.endheaders()
            with open(local, "rb") as fh:
                while True:
                    chunk = fh.read(256 * 1024)
                    if not chunk:
                        break
                    conn.send(chunk)
            resp = conn.getresponse()
            body = resp.read()
            if not 200 <= resp.status < 300:
                raise RefreshError("upload-file HTTP %s: %s" % (resp.status, body[:200]))
        finally:
            conn.close()
        try:
            self.form("/api/upload/finish", {"task_id": str(task_id)})
        except RefreshError:
            pass
        self.wait_task(task_id, timeout, "upload")


def validate_rules(path):
    text = path.read_text(encoding="utf-8")
    if len(text.encode("utf-8")) > 1024 * 1024:
        raise RefreshError("known_good.txt is larger than 1 MiB; refusing")
    good = 0
    for line in text.splitlines():
        tok = line.strip().split()
        if len(tok) >= 2 and re.fullmatch(r"[0-9a-f]{64}", tok[0]):
            good += 1
    if good < 100:
        raise RefreshError("only %d hashes in %s; refusing to upload a short list" % (good, path))
    return good


def find_guard(wfm, guard_hint, key):
    host = wfm.host
    ports = []
    for base in (guard_hint,):
        if base:
            ports.append(base.rstrip("/"))
    for p in (5920, 8081, 8080, 8082, 8083, 8084, 8085):
        ports.append("http://%s:%d" % (host, p))
    seen = set()
    for base in ports:
        if base in seen:
            continue
        seen.add(base)
        try:
            auth = http_json("GET", base + "/api/auth", timeout=4)
        except RefreshError:
            continue
        if isinstance(auth, dict) and "version" in auth and "auth_required" in auth:
            if key and auth.get("authenticated") is not True:
                # Try a status read with the key: wrong Guard instances give 401.
                try:
                    st = http_json("GET", base + "/api/status", headers={"X-API-Key": key}, timeout=5)
                except RefreshError:
                    continue
                if not st.get("ok"):
                    continue
            return base, auth.get("version", "?")
    raise RefreshError("no PS5 Guard API found on %s" % host)


def main():
    ap = argparse.ArgumentParser(description="Refresh PS5 Guard known-good rules on the console")
    ap.add_argument("--wfm", default=os.environ.get("GUARD_WFM", "http://100.67.205.82:8888"))
    ap.add_argument("--guard", default=os.environ.get("GUARD_API", ""), help="Guard base URL (auto-detected if omitted)")
    ap.add_argument("--skip-fetch", action="store_true", help="use the current rules/known_good.txt")
    ap.add_argument("--no-upload", action="store_true", help="only fetch + validate locally")
    args = ap.parse_args()

    if not args.skip_fetch:
        env = dict(os.environ)
        if not env.get("GITHUB_TOKEN"):
            try:
                env["GITHUB_TOKEN"] = subprocess.check_output(["gh", "auth", "token"], text=True).strip()
            except Exception:
                pass
        log("fetching official hashes (this takes a few minutes)...")
        rc = subprocess.call([sys.executable, str(ROOT / "scripts" / "fetch_trust_hashes.py")], env=env)
        if rc != 0:
            raise RefreshError("fetch_trust_hashes.py failed with %d" % rc)

    good = validate_rules(RULES)
    local_sha = hashlib.sha256(RULES.read_bytes()).hexdigest()
    log("local rules valid: %d hashes, sha256 %s" % (good, local_sha))
    if args.no_upload:
        return 0

    wfm = Wfm(args.wfm)
    ini = wfm.text(GUARD_INI)
    m = re.search(r"^api_key=([0-9a-fA-F]{16,})\s*$", ini, re.M)
    if not m:
        raise RefreshError("api_key not found in %s" % GUARD_INI)
    key = m.group(1).strip()
    base, ver = find_guard(wfm, args.guard, key)
    log("Guard v%s at %s" % (ver, base))

    log("uploading %s -> %s" % (REMOTE_NAME, REMOTE_DIR))
    wfm.upload(RULES, REMOTE_DIR, REMOTE_NAME)
    remote = wfm.text(REMOTE_PATH)
    remote_sha = hashlib.sha256(remote.encode("utf-8")).hexdigest()
    if remote_sha != local_sha:
        raise RefreshError("remote sha256 mismatch (%s != %s)" % (remote_sha, local_sha))
    log("upload verified (sha256 %s)" % remote_sha)

    res = http_json("POST", base + "/api/rules/reload", headers={"X-API-Key": key}, timeout=30)
    if not res.get("ok"):
        raise RefreshError("/api/rules/reload failed: %r" % (res,))
    log("reloaded: known_good=%s known_bad=%s known_bad_names=%s local_good=%s local_bad=%s"
        % (res.get("known_good"), res.get("known_bad"), res.get("known_bad_names"),
           res.get("local_good"), res.get("local_bad")))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except RefreshError as exc:
        print("[refresh] ERROR: %s" % exc, file=sys.stderr)
        sys.exit(1)
