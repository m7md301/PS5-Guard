#!/usr/bin/env python3
"""Fetch official PS5 homebrew release assets and seed rules/known_good.txt.

Standard library only. Uses the GitHub REST API (unauthenticated is fine for
a handful of repos; set GITHUB_TOKEN to raise the rate limit) and hashes the
downloaded release assets with SHA-256. Up to the last 3 releases per project
are collected, so several recent versions of each tool stay trusted.

The output file is:

    rules/known_good.txt

with one line per asset:

    <sha256>  <asset name>

Comments (lines starting with '#') record the repo/tag the asset came from.
The PS5 Guard v0.1.0 / v0.2.0 ELF hashes are always included.

Usage:
    python3 scripts/fetch_trust_hashes.py [--dry-run]
"""

import fnmatch
import hashlib
import json
import os
import sys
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
]
MAX_RELEASES_PER_REPO = 3

# Curated list of official PS5 homebrew projects. `match` patterns are checked
# against the lower-cased asset name; the first matching asset wins.
CANDIDATES = [
    {
        "repo": "drakmor/ShadowMountPlus",
        "match": ["shadowmountplus.elf"],
    },
    {
        "repo": "drakmor/nanoDNS",
        "match": ["nanodns.elf"],
    },
    {
        # LightningMods/etaHEN redirects to etaHEN/etaHEN; current releases
        # ship etaHEN-<ver>.bin instead of etaHEN.elf.
        "repo": "etaHEN/etaHEN",
        "alt_repos": ["LightningMods/etaHEN"],
        "match": ["etahen.elf", "etahen*.elf", "etahen*.bin"],
    },
    {
        "repo": "aydencharles/onionHEN",
        "match": ["onionhen.elf"],
    },
    {
        # kstuff-ng (eidobox/kstuff is gone; EchoStretch/kstuff-ng is the
        # maintained repo the pldmgr autoload entries point at).
        "repo": "EchoStretch/kstuff-ng",
        "alt_repos": ["eidobox/kstuff", "eidobox/kstuff-ng"],
        "match": ["kstuff.elf"],
    },
    {
        "repo": "manuumv/adblock-ps5",
        "match": ["ps5-adblock.elf"],
    },
    {
        "repo": "ps5-payload-dev/elfldr",
        "match": ["elfldr.elf", "elfldr-ps5.elf"],
    },
    {
        "repo": "ps5-payload-dev/ftpsrv",
        "match": ["ftpsrv-ps5.elf"],
    },
]

TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()


def log(msg):
    print(msg, flush=True)


def api_get(url, raw=False, timeout=30):
    """GET a GitHub API URL. Returns bytes (raw) or parsed JSON."""
    headers = {
        "User-Agent": "ps5-guard-trust-hashes/0.2",
        "Accept": "application/octet-stream" if raw else "application/vnd.github+json",
    }
    if TOKEN:
        headers["Authorization"] = "Bearer " + TOKEN
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read()
        if raw:
            return data, resp.headers.get("Content-Length")
        return json.loads(data.decode("utf-8"))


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
                f"{API}/repos/{repo}/releases?per_page=15"):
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


def pick_asset(assets, patterns):
    for pat in patterns:
        low = pat.lower()
        for a in assets:
            name = (a.get("name") or "").lower()
            if fnmatch.fnmatchcase(name, low):
                return a
    return None


def download(url, timeout=120):
    headers = {"User-Agent": "ps5-guard-trust-hashes/0.2"}
    if TOKEN:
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


def try_repo(cand):
    """Collect up to MAX_RELEASES_PER_REPO matching assets for one candidate.

    Returns a list of (sha, name, repo, tag), newest release first. Aliases in
    alt_repos are tried when the primary repo yields nothing.
    """
    repos = [cand["repo"]] + list(cand.get("alt_repos", []))
    for repo in repos:
        releases = latest_releases(repo)
        if not releases:
            continue
        out = []
        seen = set()
        for rel in releases:
            if len(out) >= MAX_RELEASES_PER_REPO:
                break
            asset = pick_asset(rel.get("assets") or [], cand["match"])
            if not asset:
                continue
            url = asset.get("browser_download_url") or asset.get("url")
            if not url:
                continue
            try:
                sha, _size = download(url)
            except Exception as e:
                log(f"  ! {repo}: download {asset.get('name')} failed: {e}")
                continue
            digest = (asset.get("digest") or "").strip()
            if digest.startswith("sha256:") and digest[7:] != sha:
                log(f"  ! {repo}: digest mismatch for {asset.get('name')} "
                    f"(api {digest[7:19]}… vs downloaded {sha[:12]}…)")
                continue
            if sha in seen:
                continue
            seen.add(sha)
            out.append((sha, asset.get("name") or "asset", repo,
                        rel.get("tag_name") or "?"))
        if out:
            return out
        log(f"  - {repo}: releases found but no asset matched {cand['match']}")
    return []


def main():
    dry = "--dry-run" in sys.argv[1:]
    found = []
    seen = set()
    log("Fetching official PS5 homebrew release hashes via GitHub API "
        f"(last {MAX_RELEASES_PER_REPO} releases per project)…")
    for cand in CANDIDATES:
        results = try_repo(cand)
        if not results:
            log(f"SKIP {cand['repo']} (nothing usable)")
            continue
        for sha, name, repo, tag in results:
            if sha in seen:
                log(f"  = {repo} {tag}: {name} already recorded")
                continue
            seen.add(sha)
            found.append((sha, name, repo, tag))
            log(f"OK   {repo} {tag}: {name}  sha256 {sha[:16]}…")

    lines = [
        "# PS5 Guard known-good hashes (SHA-256 of official PS5 homebrew releases).",
        "# Generated by scripts/fetch_trust_hashes.py on "
        + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC") + ".",
        "# One rule per line: <sha256>  <asset name>. Comments start with '#'.",
        "# Includes the last %d releases of each tracked project." % MAX_RELEASES_PER_REPO,
        "",
    ]
    own_added = 0
    for own_sha, own_name in OWN_RELEASES:
        if own_sha in seen:
            continue
        lines.append("# PS5 Guard own release -> " + own_name)
        lines.append(f"{own_sha}  {own_name}")
        seen.add(own_sha)
        own_added += 1
    for sha, name, repo, tag in found:
        lines.append(f"# {repo} {tag} -> {name}")
        lines.append(f"{sha}  {name}")
    text = "\n".join(lines) + "\n"

    log("")
    log(f"Collected {len(found)} GitHub release asset(s) + {own_added} own release ELF(s).")
    if len(found) + own_added < 4:
        log("WARNING: fewer than 4 hashes; check network/rate limit and retry.")
    if dry:
        log("--dry-run: not writing " + str(OUT))
        print(text)
        return 0 if len(found) >= 1 else 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8")
    log(f"Wrote {OUT} ({len(seen)} hashes)")
    return 0 if len(found) >= 1 else 1


if __name__ == "__main__":
    sys.exit(main())
