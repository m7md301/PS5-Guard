#!/usr/bin/env python3
"""Fetch official PS5 homebrew releases and seed rules/known_good.txt.

Sources (all public, checked when the file is generated):

  1. Official GitHub releases of tracked PS5 payload / homebrew projects
     (up to MAX_RELEASES_PER_REPO releases per project, first matching asset
     of each release, SHA-256 verified against the GitHub API digest when the
     API publishes one).
  2. Mirror release assets (itsPLK/ps5-payloads-mirror, every *.elf / *.bin).
  3. PS5 Guard's own published release ELFs.
  4. The community ps5-homebrew-catalog (homebrew.page): every listed app's
     release artifact SHA-256 plus the catalog's approved helper payloads.

The output file is:

    rules/known_good.txt

with one line per asset:

    <sha256>  <asset name>

Comments (lines starting with '#') record the section and the source.
Usage:
    GITHUB_TOKEN=$(gh auth token) python3 scripts/fetch_trust_hashes.py [--dry-run]
    python3 scripts/fetch_trust_hashes.py --skip-catalog

Without GITHUB_TOKEN the GitHub API allows ~60 requests/hour (about 20-25
projects); set the token for a full refresh.
"""

import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "rules" / "known_good.txt"
API = "https://api.github.com"

# Known-good hashes of our own published releases (ELF, SHA-256).
# A release cannot include its own hash (the embedded seed changes the ELF),
# so each release's hash is added by the next release.
OWN_RELEASES = [
    ("a26d4af281f8fa2ac6be96692ea75005817b9b68552c0c80c0ae4605bc7bcd7a",
     "ps5-guard-0.1.0.elf"),
    ("ef600ac6d3874b9574fc2bf50dafa9db2c0d8ce6eb7d30b0d6805424db0d6a13",
     "ps5-guard-0.2.0.elf"),
    ("9432f05174649f50d0ed3df90246a8f382ab5f580433126a9bd69e67f23c08a7",
     "ps5-guard-0.3.0.elf"),
    ("8dcbf1768faa6f93895abbba7bb4ecbade5f0470bdbb3739368a9a14785df639",
     "ps5-guard-0.3.1.elf"),
]
MAX_RELEASES_PER_REPO = 8

# Curated list of official PS5 homebrew projects. `match` patterns are checked
# against the lower-cased asset name; the first matching asset per release wins.
# `alt_repos` are tried only when the primary repo yields no releases/assets
# (renames and mirrors).
CANDIDATES = [
    {"repo": "drakmor/ShadowMountPlus", "match": ["shadowmountplus.elf"]},
    {"repo": "drakmor/nanoDNS", "match": ["nanodns.elf"]},
    {
        # LightningMods/etaHEN redirects to etaHEN/etaHEN; current releases
        # ship etaHEN-<ver>.bin instead of etaHEN.elf.
        "repo": "etaHEN/etaHEN", "alt_repos": ["LightningMods/etaHEN"],
        "match": ["etahen.elf", "etahen*.elf", "etahen*.bin"],
    },
    {"repo": "aydencharles/onionHEN", "match": ["onionhen.elf"]},
    {
        # kstuff-ng (eidobox/kstuff is gone; EchoStretch/kstuff-ng is the
        # maintained repo the pldmgr autoload entries point at).
        "repo": "EchoStretch/kstuff-ng",
        "alt_repos": ["eidobox/kstuff", "eidobox/kstuff-ng"],
        "match": ["kstuff.elf"],
    },
    {"repo": "EchoStretch/kstuff-lite", "match": ["kstuff-lite*.elf", "kstuff*.elf"]},
    {"repo": "manuumv/adblock-ps5", "match": ["ps5-adblock.elf"]},
    {"repo": "ps5-payload-dev/elfldr", "match": ["elfldr.elf", "elfldr-ps5.elf"]},
    {"repo": "ps5-payload-dev/ftpsrv", "match": ["ftpsrv-ps5.elf", "ftpsrv*.elf"]},
    {"repo": "ps5-payload-dev/websrv", "match": ["websrv*.elf"]},
    {"repo": "ps5-payload-dev/shsrv", "match": ["shsrv*.elf"]},
    {"repo": "ps5-payload-dev/klogsrv", "match": ["klogsrv*.elf"]},
    {"repo": "drakmor/ftpsrv", "match": ["ftpsrv*.elf"]},
    {"repo": "phantomptr/ps5upload", "match": ["ps5upload*.elf"]},
    {"repo": "owendswang/ps5-web-file-manager",
     "match": ["ps5-web-file-manager*.elf"]},
    {"repo": "owendswang/ps5-web-browser-fullscreen",
     "match": ["*browser*fullscreen*.elf"]},
    {"repo": "earthonion/garlic-savemgr", "match": ["garlic-savemgr*.elf"]},
    {"repo": "itsPLK/pldmgr", "match": ["pldmgr*.elf"]},
    {"repo": "itsPLK/ps5-pkg-manager", "match": ["*pkg*manager*.elf"]},
    {"repo": "itsPLK/ps5-webkit-autoloader", "match": ["*autoloader*.elf"]},
    {"repo": "itsPLK/PS5-Lapy-JB-Daemon", "match": ["lapy-jb-daemon*.elf", "lapy*.elf"]},
    {"repo": "Marice/ps5-exporter", "match": ["ps5-exporter*.elf"]},
    {"repo": "Marice/ps5-smbd", "match": ["ps5-smbd*.elf"]},
    {"repo": "Marice/ps5-homeassistant", "match": ["ps5-homeassistant*.elf"]},
    {"repo": "illusionyy/ps-patch-system",
     "match": ["ps-patch-system*.elf", "ps-patch-system*.bin"]},
    {"repo": "notmaj0r/CheatRunner", "match": ["cheatrunner*.elf"]},
    {"repo": "EchoStretch/ps5-app-dumper", "match": ["*app-dumper*.elf"]},
    {"repo": "seregonwar/zftpd", "match": ["zftpd*.elf"]},
    {"repo": "Pharaoh2k/ps5debug-NG", "match": ["ps5debug*.elf"]},
    {"repo": "ps5-linux/ps5-linux-loader", "match": ["*linux-loader*.elf"]},
    {"repo": "kerrdec97/ps5-date-time-sync", "match": ["*date*time*.elf"]},
    {"repo": "ItsBlurf/BFpilot", "match": ["bfpilot*.elf"]},
    {"repo": "BestPig/BackPork", "match": ["backpork*.elf"]},
    {"repo": "mr-Native/PSWloader", "match": ["pswloader*.elf"]},
    {"repo": "quer3q/ps5-dump-forge", "match": ["ps5-dump-forge*.elf"]},
    {"repo": "ghost1372/WelcomeHubActivator", "match": ["welcomehubactivator*.elf"]},
    {"repo": "X1NONs/PrefBar", "match": ["prefbar*.elf"]},
    {"repo": "gasb07/NeoEnabler", "match": ["neoenabler*.elf"]},
    {"repo": "gasb07/ps4mount", "match": ["ps4mount*.elf"]},
    {"repo": "igorwojda/ps5-disk-space-analyzer", "match": ["*disk*space*.elf"]},
    {"repo": "heni0xyz/PS5Save", "match": ["ps5save*.elf"]},
    {"repo": "saawant12/orbit-play-ps5", "match": ["orbit-play*.elf"]},
    {"repo": "ZiZc3/LiveShell", "match": ["liveshell*.elf"]},
]

# Curated mirror release: every matching asset in the release is hashed.
MIRROR_REPOS = [
    {"repo": "itsPLK/ps5-payloads-mirror", "match": ["*.elf", "*.bin"]},
]

# Community homebrew catalog (homebrew.page). Cloned shallowly with git; its
# apps/*.json carry the SHA-256 GitHub records for each app release artifact,
# and helpers/approved.json carries the catalog's approved helper payloads.
CATALOG_REPO = "BlackBearRevived/ps5-homebrew-catalog"
CATALOG_URL = f"https://github.com/{CATALOG_REPO}.git"
HEX64 = re.compile(r"[0-9a-f]{64}\Z")

TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
UA = "ps5-guard-trust-hashes/0.3"


def log(msg):
    print(msg, flush=True)


def api_get(url, timeout=30):
    """GET a GitHub API URL and parse JSON."""
    headers = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
    if TOKEN:
        headers["Authorization"] = "Bearer " + TOKEN
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def latest_releases(repo):
    """Newest release first, then the release list; deduplicated by tag/name.

    GitHub's list order is by creation date and can put a just-published
    release below older ones, so `releases/latest` is consulted first too.
    """
    out = []
    seen = set()

    def add(rel):
        if not isinstance(rel, dict) or rel.get("draft"):
            return
        key = rel.get("tag_name") or rel.get("name") or rel.get("id")
        if key in seen:
            return
        seen.add(key)
        out.append(rel)

    for url in (f"{API}/repos/{repo}/releases/latest",
                f"{API}/repos/{repo}/releases?per_page=30"):
        try:
            data = api_get(url)
        except urllib.error.HTTPError as e:
            if e.code != 404:
                log(f"  ! {repo}: HTTP {e.code} {e.reason}")
            continue
        except Exception as e:
            log(f"  ! {repo}: {e}")
            continue
        if isinstance(data, list):
            for rel in data:
                add(rel)
        elif isinstance(data, dict):
            add(data)
    return out


def pick_assets(assets, patterns):
    """First asset matching each pattern (a pattern yields at most one)."""
    picked = []
    names = set()
    for pat in patterns:
        low = pat.lower()
        for a in assets:
            name = (a.get("name") or "").lower()
            if fnmatch.fnmatchcase(name, low) and name not in names:
                names.add(name)
                picked.append(a)
                break
    return picked


def download(url, timeout=180):
    headers = {"User-Agent": UA}
    if TOKEN and "api.github.com" in url:
        headers["Authorization"] = "Bearer " + TOKEN
    req = urllib.request.Request(url, headers=headers)
    h = hashlib.sha256()
    size = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        while True:
            chunk = resp.read(64 * 1024)
            if not chunk:
                break
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def hash_asset(asset, repo, tag):
    """Download one release asset, verify digest, return (sha, name, repo, tag)."""
    url = asset.get("browser_download_url") or asset.get("url")
    if not url:
        return None
    name = asset.get("name") or "asset"
    try:
        sha, size = download(url)
    except Exception as e:
        log(f"  ! {repo} {tag}: download {name} failed: {e}")
        return None
    digest = (asset.get("digest") or "").strip().lower()
    if digest.startswith("sha256:") and digest[7:] != sha:
        log(f"  ! {repo} {tag}: digest mismatch for {name} "
            f"(api {digest[7:19]}… vs downloaded {sha[:12]}…)")
        return None
    if size == 0:
        log(f"  ! {repo} {tag}: {name} is empty, skipped")
        return None
    log(f"OK   {repo} {tag}: {name}  sha256 {sha[:16]}…")
    return sha, name, repo, tag


def try_repo(cand):
    """Collect up to MAX_RELEASES_PER_REPO matching assets for one candidate."""
    repos = [cand["repo"]] + list(cand.get("alt_repos", []))
    for repo in repos:
        releases = latest_releases(repo)
        if not releases:
            continue
        out = []
        for rel in releases:
            if len(out) >= MAX_RELEASES_PER_REPO:
                break
            tag = rel.get("tag_name") or "?"
            for asset in pick_assets(rel.get("assets") or [], cand["match"]):
                item = hash_asset(asset, repo, tag)
                if item and item[0] not in {x[0] for x in out}:
                    out.append(item)
        if out:
            return out
        log(f"  - {repo}: releases found but no asset matched {cand['match']}")
    return []


def try_mirror(spec):
    """Collect every matching asset of each release of a mirror repository."""
    repo = spec["repo"]
    out = []
    for rel in latest_releases(repo):
        tag = rel.get("tag_name") or "?"
        for asset in rel.get("assets") or []:
            name = (asset.get("name") or "").lower()
            if not any(fnmatch.fnmatchcase(name, p.lower()) for p in spec["match"]):
                continue
            item = hash_asset(asset, repo, tag)
            if item and item[0] not in {x[0] for x in out}:
                out.append(item)
    return out


def fetch_catalog():
    """Clone the community catalog and collect artifact/helper SHA-256 values.

    Returns (apps, helpers) where each is a list of (sha, name, note).
    """
    apps = []
    helpers = []
    if shutil.which("git") is None:
        log("  ! git is not installed; skipping the homebrew catalog")
        return apps, helpers
    tmp = tempfile.mkdtemp(prefix="ps5-homebrew-catalog-")
    try:
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
        subprocess.run(
            ["git", "clone", "--depth", "1", "--quiet", CATALOG_URL,
             os.path.join(tmp, "catalog")],
            check=True, timeout=120, env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        root = Path(tmp) / "catalog"
        for path in sorted((root / "apps").glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except Exception as e:
                log(f"  ! catalog {path.name}: {e}")
                continue
            sha = str(data.get("sha256") or "").lower()
            if not HEX64.match(sha):
                continue
            label = "{} {} [{}]".format(
                data.get("name") or path.stem,
                data.get("version") or "",
                data.get("titleid") or path.stem,
            ).strip()
            apps.append((sha, label, f"{CATALOG_REPO} apps/{path.stem}.json"))
        helpers_path = root / "helpers" / "approved.json"
        if helpers_path.exists():
            try:
                data = json.loads(helpers_path.read_text(encoding="utf-8"))
                for h in data.get("helpers") or []:
                    sha = str(h.get("sha256") or "").lower()
                    if not HEX64.match(sha):
                        continue
                    label = h.get("name") or "approved-helper.elf"
                    title = h.get("titleid") or ""
                    helpers.append((sha, f"{label} [{title}]".strip(),
                                    f"{CATALOG_REPO} helpers/approved.json"))
            except Exception as e:
                log(f"  ! catalog helpers: {e}")
    except Exception as e:
        log(f"  ! catalog clone failed: {e}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return apps, helpers


def main():
    args = sys.argv[1:]
    dry = "--dry-run" in args
    skip_catalog = "--skip-catalog" in args

    found = []
    seen = set()

    def take(item, section):
        sha, name = item[0], item[1]
        if sha in seen:
            return False
        seen.add(sha)
        found.append({"sha": sha, "name": name, "section": section,
                      "rest": item[2:]})
        return True

    log("Fetching official PS5 homebrew release hashes via GitHub API "
        f"(last {MAX_RELEASES_PER_REPO} releases per project)…")
    for cand in CANDIDATES:
        results = try_repo(cand)
        if not results:
            log(f"SKIP {cand['repo']} (nothing usable)")
            continue
        for sha, name, repo, tag in results:
            take((sha, name, repo, tag), "releases")

    log("Fetching mirror release assets…")
    for spec in MIRROR_REPOS:
        results = try_mirror(spec)
        if not results:
            log(f"SKIP mirror {spec['repo']} (nothing usable)")
        for sha, name, repo, tag in results:
            take((sha, name, repo, tag), "mirror")

    catalog_apps, catalog_helpers = [], []
    if not skip_catalog:
        log("Fetching the community homebrew catalog (homebrew.page)…")
        catalog_apps, catalog_helpers = fetch_catalog()
        log(f"  catalog: {len(catalog_apps)} app artifacts, "
            f"{len(catalog_helpers)} approved helpers")
        for sha, name, source in catalog_apps:
            take((sha, name, source), "catalog_apps")
        for sha, name, source in catalog_helpers:
            take((sha, name, source), "catalog_helpers")

    lines = [
        "# PS5 Guard known-good hashes (SHA-256 of official PS5 homebrew releases).",
        "# Generated by scripts/fetch_trust_hashes.py on "
        + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC") + ".",
        "# One rule per line: <sha256>  <asset name>. Comments start with '#'.",
        "# Sources: official GitHub releases (last %d per project), the "
        "ps5-payloads-mirror release," % MAX_RELEASES_PER_REPO,
        "# PS5 Guard's own releases and the ps5-homebrew-catalog "
        "(homebrew.page) app artifacts + approved helpers.",
        "",
    ]

    def section(title, key):
        rows = [x for x in found if x["section"] == key]
        if not rows:
            return
        lines.append(f"# === {title} ({len(rows)}) ===")
        for x in rows:
            src = " ".join(str(p) for p in x["rest"] if p)
            lines.append(f"# {src}" if src else "#")
            lines.append(f"{x['sha']}  {x['name']}")

    section("Official project releases (GitHub)", "releases")
    section("ps5-payloads-mirror release assets", "mirror")

    lines.append("# === PS5 Guard own releases ===")
    for own_sha, own_name in OWN_RELEASES:
        if own_sha in seen:
            continue
        seen.add(own_sha)
        lines.append(f"# PS5 Guard release -> {own_name}")
        lines.append(f"{own_sha}  {own_name}")

    section("ps5-homebrew-catalog app artifacts (homebrew.page release zips)",
            "catalog_apps")
    section("ps5-homebrew-catalog approved helper payloads", "catalog_helpers")

    text = "\n".join(lines) + "\n"
    total = len(seen)
    log("")
    log(f"Collected {total} known-good hashes "
        f"({len([x for x in found if x['section'] == 'releases'])} releases, "
        f"{len([x for x in found if x['section'] == 'mirror'])} mirror, "
        f"{len([x for x in found if x['section'] == 'catalog_apps'])} catalog apps, "
        f"{len([x for x in found if x['section'] == 'catalog_helpers'])} approved helpers, "
        f"+ own releases).")
    if total < 4:
        log("WARNING: fewer than 4 hashes; check network/rate limit and retry.")
    if dry:
        log("--dry-run: not writing " + str(OUT))
        print(text)
        return 0 if total >= 1 else 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    log(f"Wrote {OUT} ({total} hashes, {len(text.encode('utf-8'))} bytes)")
    return 0 if total >= 1 else 1


if __name__ == "__main__":
    sys.exit(main())
