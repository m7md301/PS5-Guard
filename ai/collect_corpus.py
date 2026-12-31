#!/usr/bin/env python3
"""Collect the PS5 homebrew ELF corpus referenced by known_good.txt.

Downloads release assets only when their GitHub digest (or downloaded SHA-256)
matches a known-good hash. Saves files under ps5_elfs/ and a manifest.
"""
import json, os, re, sys, time, hashlib, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KG = ROOT / "rules" / "known_good.txt"
CACHE = Path("/home/admin/.cache/ps5-guard-ai")
OUT = CACHE / "ps5_elfs"
OUT.mkdir(parents=True, exist_ok=True)
MANIFEST = OUT / "manifest.jsonl"
TOKEN = os.environ.get("GITHUB_TOKEN") or os.popen("gh auth token 2>/dev/null").read().strip()
HEADERS = {"Accept": "application/vnd.github+json", "User-Agent": "ps5-guard-corpus"}
if TOKEN:
    HEADERS["Authorization"] = "Bearer " + TOKEN

lines = KG.read_text().splitlines()
section = None
entries = {}  # sha -> dict
repos = set()
cur_meta = None
for ln in lines:
    if ln.startswith("# ==="):
        section = ln
        continue
    if ln.startswith("#"):
        txt = ln[1:].strip()
        m = re.match(r"([\w.-]+/[\w.-]+)\s+(.+)", txt)
        if m:
            cur_meta = {"repo": m.group(1), "release": m.group(2)}
            if "Official project releases" in (section or ""):
                repos.add(m.group(1))
        elif "ps5-payloads-mirror" in txt:
            cur_meta = {"repo": "itsPLK/ps5-payloads-mirror", "release": "payloads-mirror"}
            repos.add("itsPLK/ps5-payloads-mirror")
        elif "PS5 Guard release" in txt:
            cur_meta = {"repo": "m7md301/PS5-Guard", "release": txt}
            repos.add("m7md301/PS5-Guard")
        elif "approved.json" in txt:
            cur_meta = None
        continue
    if ln.strip() and re.match(r"^[0-9a-f]{64}\s", ln):
        h, name = ln.split(None, 1)
        entries[h] = {"sha256": h, "asset": name.strip(), "meta": dict(cur_meta or {})}

# approved helper sources
try:
    req = urllib.request.Request("https://raw.githubusercontent.com/BlackBearRevived/ps5-homebrew-catalog/main/helpers/approved.json", headers={"User-Agent": "ps5-guard-corpus"})
    aj = json.load(urllib.request.urlopen(req, timeout=30))
    for h in aj.get("helpers", []):
        src = h.get("source", "")
        m = re.search(r"github\.com/([\w.-]+/[\w.-]+)", src)
        if m and h.get("sha256") in entries:
            repos.add(m.group(1))
            entries[h["sha256"]]["helper_repo"] = m.group(1)
except Exception as e:
    print("helpers fetch failed:", e)

print("known hashes:", len(entries), "repos:", len(repos))

def api(url):
    for attempt in range(4):
        try:
            req = urllib.request.Request(url, headers=HEADERS)
            with urllib.request.urlopen(req, timeout=45) as r:
                return json.load(r)
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return []
            if e.code in (403, 429):
                time.sleep(5 * (attempt + 1)); continue
            print("API error", e.code, url); time.sleep(2)
        except Exception as e:
            time.sleep(2)
    return []

tasks = []
for repo in sorted(repos):
    rels = api(f"https://api.github.com/repos/{repo}/releases?per_page=100")
    for rel in rels:
        for a in rel.get("assets") or []:
            name = a.get("name", "")
            low = name.lower()
            if not (low.endswith(".elf") or ".elf." in low or low.endswith(".bin") or low.endswith(".bin.")):
                # helper elfs sometimes have no ext; keep small ones without zip/pkg
                if low.endswith((".zip", ".pkg", ".fpkg", ".ffpkg", ".json", ".txt", ".md")):
                    continue
            dig = (a.get("digest") or "").replace("sha256:", "")
            if dig and dig not in entries:
                continue
            tasks.append((repo, rel.get("tag_name"), a, dig))

print("candidate assets:", len(tasks))

def dl(t):
    repo, tag, a, dig = t
    sha = dig or None
    url = a.get("browser_download_url")
    name = a.get("name")
    dest = OUT / (sha[:16] + "__" + re.sub(r"[^\w.+-]", "_", name) if sha else "")
    # if digest missing, download to temp then check hash
    try:
        if sha and dest.exists() and dest.stat().st_size == a.get("size"):
            return {"sha256": sha, "path": str(dest), "repo": repo, "tag": tag, "asset": name, "reused": True}
        req = urllib.request.Request(url, headers={"User-Agent": "ps5-guard-corpus", **({"Authorization": HEADERS["Authorization"]} if TOKEN else {})})
        data = urllib.request.urlopen(req, timeout=120).read()
        h = hashlib.sha256(data).hexdigest()
        if h not in entries:
            return None
        dest = OUT / (h[:16] + "__" + re.sub(r"[^\w.+-]", "_", name))
        dest.write_bytes(data)
        return {"sha256": h, "path": str(dest), "repo": repo, "tag": tag, "asset": name, "size": len(data)}
    except Exception as e:
        return {"error": str(e)[:120], "repo": repo, "asset": name}

results = []
with ThreadPoolExecutor(max_workers=6) as ex:
    futs = [ex.submit(dl, t) for t in tasks]
    for i, f in enumerate(as_completed(futs), 1):
        r = f.result()
        if r: results.append(r)
        if i % 25 == 0:
            print("done", i, "/", len(tasks), flush=True)

ok = [r for r in results if "sha256" in r]
err = [r for r in results if "error" in r]
print("downloaded/verified:", len(ok), "unique:", len({r['sha256'] for r in ok}), "errors:", len(err), "of candidates", len(tasks))
# manifest dedupe by sha
by = {}
for r in ok:
    by[r["sha256"]] = r
with MANIFEST.open("w") as fh:
    for r in by.values():
        fh.write(json.dumps(r, ensure_ascii=False) + "\n")
missing = set(entries) - set(by)
print("known-good hashes without file:", len(missing))
# missing breakdown by asset extension
from collections import Counter
print(Counter(entries[h]["asset"].split(".")[-1].lower() for h in missing).most_common(8))
print("manifest:", MANIFEST)
