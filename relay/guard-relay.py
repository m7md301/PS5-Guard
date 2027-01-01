#!/usr/bin/env python3
"""PS5 Guard external relay (pull, read-only).

Runs on a second host (e.g. the OpenClaw VPS) and polls the guard over the
tailnet with the API key. It never sends state to the guard and never writes
anything on the console.

What it alerts on (printed as `ALERT: ...` lines, one event per run):
  - guard unreachable for `down_after` consecutive runs, and once on recovery;
  - new or changed high/critical findings signature (and once when cleared);
  - baseline fingerprint change (or a missing baseline that existed before);
  - scan state = error (once per occurrence).

The first successful run only records state (no alert storm).

Config (JSON, chmod 0600), default ~/.openclaw/guard-relay.json:
  {
    "url": "http://<console-ip>:8081",
    "api_key": "<guard api_key from /data/ps5guard/guard.ini>",
    "state": "<home>/.openclaw/guard-relay-state.json",   (optional)
    "down_after": 3,                                          (optional)
    "severities": ["critical", "high"]                        (optional)
    "triage": {"enabled": true, "model": "deepseek-v4.1-flash"}   (optional AI triage)
  }

Usage:
  python3 relay/guard-relay.py [--config PATH]

Exit status: 0 on a completed check (alerts or not), 2 on a config error.
No third-party modules.
"""

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_CONFIG = str(Path.home() / ".openclaw" / "guard-relay.json")
TIMEOUT = 12


def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    if not cfg.get("url") or not cfg.get("api_key"):
        raise ValueError("config needs url and api_key")
    cfg.setdefault("state", str(Path(path).with_name("guard-relay-state.json")))
    cfg["down_after"] = max(1, int(cfg.get("down_after", 3)))
    sev = cfg.get("severities") or ["critical", "high"]
    cfg["severities"] = [str(s) for s in sev]
    return cfg


def load_state(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, ensure_ascii=False, indent=1)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def get_json(cfg, path):
    url = cfg["url"].rstrip("/") + path
    req = urllib.request.Request(url, headers={
        "X-API-Key": cfg["api_key"],
        "Accept": "application/json",
    })
    with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
        raw = resp.read()
    return json.loads(raw.decode("utf-8", "replace"))


def err_text(exc):
    if isinstance(exc, urllib.error.HTTPError):
        return "HTTP %s" % exc.code
    if isinstance(exc, urllib.error.URLError):
        return "unreachable: %s" % (exc.reason,)
    return "%s" % (exc,)


def finding_sig(findings, severities):
    out = []
    for f in findings or []:
        if str(f.get("severity", "")) not in severities:
            continue
        out.append("%s:%s:%s" % (f.get("id", "?"), f.get("severity", "?"),
                                 int(f.get("count", 0))))
    return sorted(out)


def describe_finding(f, want_ar=True):
    title = f.get("title") or {}
    name = title.get("ar") if want_ar else title.get("en")
    if not name:
        name = title.get("en") or title.get("ar") or ""
    return "%s (%s) — %s ×%s" % (f.get("id", "?"), f.get("severity", "?"),
                                 name, f.get("count", 0))


EMBER_DEFAULTS = {
    "enabled": False,
    "python": str(Path.home() / ".cache" / "ps5-guard-ai" / "venv" / "bin" / "python"),
    "script": str(Path.home() / ".openclaw" / "workspace" / "projects" / "ps5-guard" / "ai" / "ember_classify.py"),
    "wfm": "http://<console-ip>:8888",
    "max_files": 4,
    "max_bytes": 48 * 1024 * 1024,
    "timeout": 120,
}


def _ember_cfg(cfg):
    e = cfg.get("ember")
    if not e:
        return None
    out = dict(EMBER_DEFAULTS)
    if isinstance(e, dict):
        out.update(e)
    if not out.get("enabled"):
        return None
    return out


def _wfm_download(wfm, path, timeout=60):
    import urllib.parse
    body = urllib.parse.urlencode({"paths": path}).encode()
    req = urllib.request.Request(wfm.rstrip("/") + "/api/download/prepare", data=body,
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    prep = json.loads(urllib.request.urlopen(req, timeout=timeout).read())
    tid = prep.get("task_id")
    if not tid:
        return None
    return urllib.request.urlopen(wfm.rstrip("/") + "/api/download?id=" + str(tid), timeout=timeout).read()


def benign_by_ember(finding):
    """True when every evidence item of a finding carries a Brother Eye score
    under 0.30 (the model's benign line). Such a finding stays in the report
    and the dashboard, but does not raise an alert."""
    items = finding.get("items") or []
    if not items:
        return False
    for it in items:
        e = it.get("ember")
        if e is None:
            return False
        try:
            if float(e) >= 0.30:
                return False
        except (TypeError, ValueError):
            return False
    return True


def ember_labels(cfg, selected):
    """Classify the ELF items of new findings with the EMBER2024 ELF model.

    Runs only when new high findings appear; the model is loaded in a short-lived
    subprocess and the image never leaves this host. Returns alert lines."""
    import hashlib
    import subprocess
    import tempfile
    e = _ember_cfg(cfg)
    if not e or not selected:
        return []
    want = []
    for f in selected[:6]:
        for it in (f.get("items") or [])[:4]:
            p = it.get("path") or ""
            if p.lower().endswith((".elf", ".bin")) and p not in [x[0] for x in want]:
                want.append((p, it.get("sha256") or ""))
                if len(want) >= int(e.get("max_files", 4)):
                    break
        if len(want) >= int(e.get("max_files", 4)):
            break
    if not want:
        return []
    files = []
    tmpdir = tempfile.mkdtemp(prefix="ember-")
    try:
        for p, sha in want:
            try:
                data = _wfm_download(e["wfm"], p, timeout=60)
            except Exception:  # noqa: BLE001
                continue
            if not data or len(data) > int(e.get("max_bytes", 48 * 1024 * 1024)):
                continue
            if sha and hashlib.sha256(data).hexdigest() != sha:
                continue
            local = os.path.join(tmpdir, "f%d.elf" % len(files))
            with open(local, "wb") as fh:
                fh.write(data)
            files.append((local, p))
        if not files:
            return []
        proc = subprocess.run(
            [e["python"], e["script"]] + [x[0] for x in files],
            capture_output=True, text=True, timeout=int(e.get("timeout", 120)))
        out = []
        probs = {}
        for ln in (proc.stdout or "").splitlines():
            try:
                d = json.loads(ln)
                probs[d["file"]] = float(d["p"])
            except (ValueError, KeyError):
                continue
        for local, p in files:
            pr = probs.get(os.path.basename(local))
            if pr is None:
                continue
            label = "طبيعي" if pr < 0.30 else ("مشبوه" if pr < 0.90 else "خبيث")
            out.append("👁️ Brother Eye: %s → %.4f (%s)" % (p, pr, label))
        return out
    finally:
        for local, _ in files:
            try:
                os.remove(local)
            except OSError:
                pass
        try:
            os.rmdir(tmpdir)
        except OSError:
            pass


def run(cfg, state):
    alerts = []
    now = int(time.time())
    down_after = cfg["down_after"]

    try:
        st = get_json(cfg, "/api/status")
    except Exception as exc:  # noqa: BLE001 - every failure means "no answer"
        state["fail_count"] = int(state.get("fail_count", 0)) + 1
        state["last_fail_epoch"] = now
        state["last_error"] = err_text(exc)
        if state["fail_count"] >= down_after and not state.get("down_alerted"):
            alerts.append("ALERT: 🚨 PS5 Guard ما يرد — %d محاولات فاشلة متتالية "
                          "(آخر خطأ: %s)." % (state["fail_count"], state["last_error"]))
            state["down_alerted"] = True
        state["checked_epoch"] = now
        return alerts, state

    if state.get("down_alerted"):
        alerts.append("ALERT: ✅ PS5 Guard رجع يرد (الإصدار %s)." %
                      st.get("version", "?"))
    state["fail_count"] = 0
    state["down_alerted"] = False
    state["version"] = st.get("version", "")
    state["checked_epoch"] = now

    # --- status-based checks ----------------------------------------------
    lst = st.get("last_scan") or {}
    scan_err = lst.get("state") == "error"
    if scan_err and not state.get("scan_error_alerted"):
        alerts.append("ALERT: ⚠️ PS5 Guard: آخر فحص فشل — %s" %
                      (lst.get("error") or "unknown error"))
        state["scan_error_alerted"] = True
    elif not scan_err:
        state["scan_error_alerted"] = False

    # --- report-based checks ----------------------------------------------
    report = None
    try:
        report = get_json(cfg, "/api/report")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:      # 404 = no report yet; other errors are odd
            state["report_error"] = err_text(exc)
    except Exception as exc:     # noqa: BLE001
        state["report_error"] = err_text(exc)

    if isinstance(report, dict):
        findings = report.get("findings")
        if findings is not None:
            sig = finding_sig(findings, set(cfg["severities"]))
            prev = state.get("sig")
            if prev is None:
                state["sig"] = sig       # first run: record only
            elif sig != prev:
                if sig:
                    lines = []
                    by_id = {("%s:%s:%s" % (f.get("id"), f.get("severity"),
                                            int(f.get("count", 0)))): f
                             for f in findings or []}
                    selected = []
                    quiet = 0
                    for key in sig[:6]:
                        if key in by_id:
                            f = by_id[key]
                            if benign_by_ember(f):
                                quiet += 1
                                continue
                            selected.append(f)
                            lines.append("• " + describe_finding(f))
                            for it in (f.get("items") or [])[:3]:
                                p = it.get("path") or it.get("name")
                                if p:
                                    lines.append("   ↳ " + p)
                    extra = len(sig) - 6
                    if extra > 0:
                        lines.append("• … و%d نتيجة أخرى" % extra)
                    lines.extend(ember_labels(cfg, selected))
                    if quiet:
                        state["benign_suppressed"] = int(state.get("benign_suppressed", 0)) + quiet
                    if lines:
                        body = "\n".join(x for x in lines if x)
                        alerts.append("ALERT: 🔔 PS5 Guard: نتائج عالية/حرجة جديدة:\n" + body)
                else:
                    alerts.append("ALERT: ✅ PS5 Guard: ما عادت فيه نتائج عالية/حرجة.")
                state["sig"] = sig

        # status is live; the report may predate the last baseline/scan.
        has_base = bool(st.get("has_baseline", report.get("has_baseline")))
        sha = st.get("baseline_sha256") or report.get("baseline_sha256") or ""
        prev_sha = state.get("baseline_sha")
        if prev_sha is None:
            state["baseline_sha"] = sha
            state["has_baseline"] = has_base
        elif has_base != bool(state.get("has_baseline")):
            state["baseline_sha"] = sha
            state["has_baseline"] = has_base
            if has_base and sha:
                alerts.append("ALERT: ℹ️ PS5 Guard: خط الأساس أُعيد الآن (%s…)." %
                              sha[:8])
            elif not has_base:
                alerts.append("ALERT: ⚠️ PS5 Guard: خط الأساس اختفى.")
        elif sha and prev_sha and sha != prev_sha:
            alerts.append("ALERT: ℹ️ PS5 Guard: بصمة خط الأساس تغيّرت (%s… → %s…)." %
                          (prev_sha[:8], sha[:8]))
            state["baseline_sha"] = sha
        elif sha and not prev_sha:
            state["baseline_sha"] = sha

    return alerts, state


def main():
    ap = argparse.ArgumentParser(description="PS5 Guard pull relay")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    args = ap.parse_args()
    try:
        cfg = load_config(args.config)
    except (OSError, ValueError) as exc:
        print("ALERT: ⚠️ إعداد relay غير صالح: %s" % exc)
        return 2

    state = load_state(cfg["state"])
    alerts, state = run(cfg, state)
    try:
        save_state(cfg["state"], state)
    except OSError as exc:
        print("ALERT: ⚠️ تعذّر حفظ حالة relay: %s" % exc)
    for a in alerts:
        print(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
