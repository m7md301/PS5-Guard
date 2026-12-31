<p align="center"><img src="docs/logo.png" width="120" alt="PS5 Guard logo"></p>

# PS5 Guard — v1.4.1 “Brother Eye sees more”

An intruder & tamper detector for modified PS5 consoles (FW 13.60, Y2JB, OnionHEN /
etaHEN, ShadowMount+). It snapshots the homebrew folders and watch-listed config
files as a **baseline**, diffs every scan, flags new/changed/removed files, explains
why a file is risky, and can quarantine suspicious files reversibly — wrapped in a
bilingual Arabic/English web UI with a Gotham City theme. Full plan in `PLAN.md`. **v1.0.1:** the Gotham police bulletin now rotates 24 jokes per language (was 6). **v1.0.3:** the Gotham police bulletin now carries 32 jokes per language (was 24). **v1.0.2:** fixes the console crash on opening the dashboard — the system-audit tables moved from the thread stack to the heap, and HTTP worker threads now get a 1 MiB stack (the console default is too small for that handler). **v1.1.3:** the Gotham police bulletin now carries 40 jokes per language (was 36). **v1.1.4:** the hero skyline drops the steeple cross and gets a light dusk tint.

- **Form factor:** single ELF payload (`ps5-guard.elf`) with an embedded HTTP server
  and a self-contained web UI (no external assets; the logo and favicon are embedded
  data URIs). The default theme is **Gotham**; a calm **Clean** theme is one tap away.
- **Port:** 5920 by default (`port=` in `guard.ini`), walking forward 5921..5929 when
  busy. On the test console it is pinned to 8080, a port forwarded by ps5ts.
- **Data directory:** `%GUARD_DATA%` or `/data/ps5guard` (host build: `./guard-data`).
- **Writes:** only inside the data directory (`guard.ini`, `hmac.key`, `history.jsonl`,
  `baseline.json`, `report.json`, `rules/`, `quarantine/`, `guard.log`). The only
  files ever moved out of a root are moved into `quarantine/` on request (or by the
  gate).
- **Install on the console:** send `ps5-guard.elf` to the payload loader on port 9021
  (or WFM → Launch ELF). A companion home-screen app lives in
  [`m7md301/PS5-Guard-App`](https://github.com/m7md301/PS5-Guard-App) and opens this UI
  with one tap.
- **Security docs:** [`SECURITY.md`](SECURITY.md) (reporting, posture, release
  integrity) and [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) (assets, adversaries,
  full detection catalog PG-001..PG-018, residual risks).

## New in v1.4.1 (2026-12-31)

- **UI hotfix:** a missing comma in the English Brother Eye bulletin jokes
  (introduced in 1.1.6) made the embedded script fail to parse with
  `SyntaxError: Unexpected string`; the whole dashboard stayed at
  «جارٍ الاتصال» with no cards. Added the comma; the embedded JS now passes
  `node --check` and the dashboard loads.
- No other changes.

## New in v1.4.0 (2026-12-31)

**696-feature Brother Eye.**

- The C classifier now extracts the full EMBER 696-feature ELF prefix:
  general 7 + byte histogram 256 + byte/entropy histogram 256 + string stats
  177 (numstrings, avlength, printables, printable histogram, entropy and 77
  regex counts ported from `thrember.StringExtractor`).
- Loads `ember696.bin` when present, otherwise keeps using the legacy
  `ember263.bin` (the 263 path is unchanged). Model header must match the
  feature count.
- Model: `ember696_hn_full.model` trained on EMBER2024 + all 253 SHA-verified
  PS5 homebrew ELFs (sample weight 5): test AUC .99313, TPR@1%FPR .8803,
  evasive challenge detection 62.7% @0.30 vs 54.2% for the deployed 263 model;
  repo-grouped 5-fold OOF PS5 only flags one project cluster (webkit-installer).
- Parity: C feature vectors reproduce `thrember` per-feature (<1e-4 prob, max
  diff 5e-5) and the host test suite still passes 75 checks.

## New in v1.3.0 (2026-12-29)

**Brother Eye now decides, not only reports.**

- **Gate auto-trust:** when the gate would quarantine a new/changed ELF in an autoload
  path, it first asks the EMBER263 model. A score under 0.30 is benign: the file is
  added to `local_good` (trusted) and stays where it is — no quarantine, no alert.
  For example a PRISM update's new `ps5sd-fan.elf` hash (score ~0.0001) no longer gets
  quarantined on every update. Higher scores are quarantined as before.
- **New rule PG-018 (high):** a new/changed ELF the model scores ≥ 0.90 (malicious)
  raises a finding; the item carries its `ember` value. So a suspicious file outside
  the autoload paths now reaches the alerts even when the static score is low.
- The relay drops a finding from the alert when every one of its items has an `ember`
  score under 0.30 (labels stay in the report).
- Host tests: 75 checks (gate auto-trust, PG-018, plus the previous suite).

## New in v1.2.0 (2026-12-28)

**Brother Eye** — an on-console ELF malware classifier. The guard scores every ELF
it scans with a small LightGBM model (EMBER2024 ELF, 263 features: file size/
entropy/first bytes + byte histogram; trained on 52k EMBER samples plus 43
homebrew hard negatives) and writes the probability as `"ember"` on the report's
file entries (0..1). Model file: `<data>/ember263.bin` (1 MB) — without it the
guard runs as before (no `ember` field). The hero skyline also gained a small
satellite. The old bulletin jokes stay (57 per language).

## New in v1.1.7 (2026-12-28)

The Gotham bulletin grew to **57 jokes per language** (was 44): thirteen new
Brother Eye lines — checkpoints, patrols, and Gotham after dark. No scanner change.

## New in v1.1.6 (2026-12-28)

The Gotham police bulletin grew to **44 jokes per language** (was 40): four new ones
introduce **Brother Eye** — the satellite that watches files instead of superheroes.
No scanner behaviour changed (v1.1.5's JSON fix is included).

## New in v1.1.5 (2026-12-28)

Fix: the report JSON was invalid when a finding had more than one item — the
finding's evidence list was missing the commas between entries, which broke
`/api/report` for the relay, the AI export and anything else that parsed it.
No other scanner or UI change.

## New in v1.1.4 (2026-12-28)

The Gotham hero skyline: the cross on the church steeple is gone, and the scene took
a light dusk tint — a deeper indigo sky with a violet-to-amber horizon glow. The
bulletin's 40 jokes per language are unchanged. No scanner or reporting behaviour
changed.

## New in v1.1.3 (2026-12-28)

The Gotham police bulletin grew to **40 jokes per language** (was 36). Four are
aimed at a certain assistant: it sees a virus and switches to the previous model,
asks whether it is safe, suggests calling a friend, or rules the file misunderstood —
PS5 Guard switches the file to quarantine, answers the question, has a quarantine
folder, and reads the hash. No scanner or reporting behaviour changed.

## New in v1.1.2 (2026-12-26)

The four developer-flavoured bulletin jokes were tightened: no explicit city name
and no meta lines — just dry society-page briefs about the developer's charity
foundation (annual gala, auction, an Arkham wing, free tickets for hackers). The
other bulletin jokes are untouched; still 36 per language.

## New in v1.1.1 (2026-12-26)

Developer-flavoured bulletin: the Gotham police bulletin grew from 32 to **36 jokes
per language**. Four are dry “civic news” flavours signed by the developer
(`m7md301`) — e.g. a charity gala whose proceeds fund a migraine clinic for hackers,
an Arkham wing for wrongfully quarantined files, and a line noting where the name
keeps showing up. The UI footer now carries the copyright/licence line
(`© 2026 m7md301 · GPL-3.0-or-later`), plus a small `AUTHORS` file. No scanner or
reporting behaviour changed.

## New in v1.1.0 (2026-12-26)

### 1) Findings layer — from raw diffs to explained findings
Every report now carries `findings[]` + `findings_summary` produced by 18 deterministic
rules (`PG-001..PG-018`; catalog in `docs/THREAT_MODEL.md`). Each finding has an id,
severity (`critical`/`high`/`medium`/`low`/`info`), category
(`integrity`/`persistence`/`config`/`code`/`hygiene`), bilingual `title`, `what`, `why`
and `check`, a `count`, and up to 24 evidence items (path, sha256, change, flags, ELF
object). Rules evaluate the diff against a baseline only; a first scan reports just
`PG-017` (no baseline). Findings are ordered by severity, for example:
`"findings_summary":{"critical":1,"high":2,"medium":4,"low":1,"info":0,"total":8}`.

### 2) AI-ready report export (client-side)
The new **Analysis findings** card lists findings with severity chips, what/why/check
text and evidence blocks. **Copy report for AI** copies a Markdown report (scope,
baseline sha256/HMAC, posture, counts, findings with evidence, raw suspicious list and
a ready triage prompt); **Download .md** saves it as
`ps5-guard-report-YYYYMMDD-HHMM.md`. Rendering happens in the browser from
`/api/report` — the payload still makes no outbound calls.

### 3) Scheduled scans
`scan_interval=<seconds>` in `guard.ini` (0 = off; the UI select offers off / 15m /
1h / 6h / 24h) starts a full scan on that interval while protection is on, a baseline
exists and no scan is running. Origin `sched` in history; background scans raise the
usual live alert. `POST /api/schedule {"interval_s":N}` persists the value;
`status.schedule` exposes `{interval_s,last_epoch,runs}`.

### 4) External relay + security docs
`relay/guard-relay.py` is a read-only pull relay for a second host (a VPS): it alerts
once on new/changed high+critical findings, baseline changes, scan errors and guard
silence, and once on recovery. `SECURITY.md` and `docs/THREAT_MODEL.md` document the
threat model and the full rule catalog. The host test suite grew from 61 to 75 checks.

## New in v1.0 (v0.4 + v0.5 plan items)

### 1) Deep ELF inspection (A3)
Every ELF found during a scan (≤ 32 MiB) is parsed read-only and the result is
attached to its report entry as `elf`:
- **ELF64 parser:** type, W+X PT_LOAD segment, section table, `.dynsym/.dynstr`
  import count.
- **Entropy:** whole-file Shannon entropy, 4 KiB sliding windows (50 % overlap) and
  per-section entropy. Windows/sections at ≥ 7.2 bits/byte are counted; normal code
  is lower, packed/encrypted data is ~7.8–8.0.
- **Aho-Corasick:** one multi-pattern pass over the bytes with a 21-token dictionary
  (network: `http://`, `socket`, `getaddrinfo`…; exec/persistence: `autoload`,
  `pldmgr`, `elfldr`, `sceKernelLoadStartModule`, `/data/`, `sh -c`, `rm -rf`…;
  debug: `ps5debug`, `ptrace`; packer: `upx!`). Matching is case-insensitive and
  completes in O(file size + matches).
- **Evidence score:** W+X (+2), high-entropy section (+2), high-entropy windows (+1),
  each category (+1, packer +2), W+X with zero imports (+1). Score ≥ 4 adds the
  `elf-risk` flag; the evidence is a hint, not a verdict.
- Report shape: `"elf":{"score":7,"type":3,"wx":true,"high_sec":false,
  "high_windows":1,"entropy_avg":7.02,"entropy_max":7.94,"imports":3,
  "cats":["net","exec"],"strings":["socket","sceKernelLoadStartModule"]}`.

### 2) HMAC-signed baseline
- On init the guard creates `<data>/hmac.key` (32 random bytes, hex, mode 0600) and
  computes `baseline_hmac = HMAC-SHA256(key, "ps5guard-baseline-v1\n<sha256>\n<epoch>\n<files>\n")`
  over the same baseline digest shown in the UI.
- `GET /api/status` returns `baseline_hmac` and `baseline_hmac_algo`; `POST
  /api/baseline` also returns `hmac`. The baseline card shows the first 16 hex.

### 3) Scan history
- After every successful scan a one-line JSON record is appended to
  `<data>/history.jsonl` (rotated to the newest half above 512 KiB): time/epoch,
  origin (`manual|boot|watch|gate`), files, bytes, elapsed_ms,
  added/changed/removed/suspicious/gated.
- `GET /api/history?limit=20` (max 200, newest first). The UI shows the last 15 scans
  in the new “Scan history” card and refreshes it when the scan epoch changes.

### 4) System audit (`/api/sysaudit`)
- Compares `/user/appmeta/<TITLE>/param.json` with `/user/app/<TITLE>/sce_sys/param.json`:
  titleId vs directory, contentId mismatch, contentVersion mismatch, missing app
  folder or param, duplicate contentId across titles.
- Lists `/user/app` folders without an appmeta registration (`unregistered`), and
  reports mounted USB paths (`/mnt/usb0..7`, `/mnt/ext0..1`) plus configured roots
  under `/mnt/`.
- Output: `{ok, titles:[{id,name,content_id,version,app_content_id,app_version,
  has_meta,has_app,flags}], issues:[{id,kind,detail}], unregistered:[…],
  summary:{titles,issues,unregistered}, usb:{found,roots}}`. New UI card
  “System audit”.

### 5) Fast boot gate
- When `gate=1` and a baseline exists, `guard_init` runs a **synchronous fast pass
  over the payload roots only** (paths containing `/payloads`) before the HTTP server
  starts: any new/changed untrusted ELF/script is quarantined immediately and a
  `gate` alert is raised. The normal auto-scan still runs afterwards.
- To make this a real pre-execution barrier, start the guard before the other
  payloads: in `/data/pldmgr/autoload.txt` place `local/ps5guard` before
  `repo/shadowmountplus…` and add a delay line after it (for example `!15000`).
  pldmgr `!<ms>` lines are delays; the guard needs only a few seconds for the
  payload roots. Without that ordering, the gate still catches changes on its next
  scan, as before.

### 6) Trust-list refresh on the console
- `scripts/refresh_console_rules.py` runs `fetch_trust_hashes.py`, validates the
  result (≥ 100 hashes, ≤ 1 MiB), uploads it via WFM to
  `/data/ps5guard/rules/known_good.txt`, verifies the remote SHA-256, reads
  `api_key` from `guard.ini`, auto-detects the Guard port, and POSTs
  `/api/rules/reload`. Tested: 498 hashes uploaded and reloaded.
- Usage: `GITHUB_TOKEN=$(gh auth token) python3 scripts/refresh_console_rules.py`
  (`--skip-fetch`, `--no-upload`, `--wfm`, `--guard`).

### 7) Still deferred (documented in PLAN.md)
- External notifications (Telegram/webhook) need a LAN relay or TLS; not built.
- `app.db` binary inspection beyond `param.json`.

## v0.3 “Gotham” features (still in v1)

### 1) API authentication + session
- On first run a random **`api_key`** (32 hex = 128 bits, `/dev/urandom`) is generated
  and stored in `guard.ini` (mode 0600). It is never logged or echoed.
- Every `/api/*` route except `/api/auth`, `/api/login`, `/api/logout` requires it:
  `X-API-Key: <key>`, `Authorization: Bearer <key>`, `?key=<key>`, or the session
  cookie from `/api/login`.
- Missing credentials → `401 {"ok":false,"error":"unauthorized"}` (even from
  localhost).
- The UI shows a login screen when needed. `POST /api/login {"key":"…"}` sets an
  `HttpOnly; SameSite=Strict; Path=/; Max-Age=2592000` cookie whose value is derived
  (`sha256("ps5-guard-session-v1:"+api_key)`) so it does not expose the key and
  survives guard restarts. Wrong keys incur a ~350 ms delay. `POST /api/logout`
  clears it.
- **One-click login:** `/?key=<api_key>` exchanges the key for the cookie client-side
  (login POST), removes it from the address bar, and opens the dashboard — used by
  the PS5 Guard home-screen app.
- `--no-auth` / `GUARD_AUTH=0` / `auth=0` disable auth (host tests only).

### 2) Baseline fingerprint + external anchor
- `baseline_sha256`: SHA-256 of `baseline.json` exactly as written. Shown in
  `/api/status` and in the `POST /api/baseline` response, with the first 16 hex on
  the baseline card.
- **“Anchor fingerprint”** saves that digest in `localStorage["guard_anchor_v1"]` on
  the device showing the UI (your phone/PC). If the baseline digest later differs
  from the anchor, a red warning strip appears, the police bulletin reports it, and
  the mood turns to `alert` (even with zero suspicious files). This detects
  `baseline.json` being swapped outside the guard. Accept the new fingerprint or
  forget the anchor from the strip.

### 3) Config file monitoring
- `config_paths=` (defaults to 8 files): `/data/pldmgr/autoload.txt`,
  `/data/pldmgr/pldmgr_config.txt`, `/data/ps5_tailscale/ps5ts.conf`,
  `/data/shadowmount/config.ini`, `/data/shadowmount/manual.lst`,
  `/data/OnionHEN/config.ini`, `/data/etaHEN/config-multifw-experimental.ini`,
  `/data/nanodns/nanodns.ini`.
- They are hashed like regular files, tagged `config` (plus `autoload-path` where the
  path matches), appear under Suspicious when changed, and get their own
  **“Config files”** section in the UI. Add more paths (comma separated) as needed.
- Host tests can point them at fixtures through `GUARD_SYSROOT`.

### 4) Large files: full hash up to 1 GiB, then edge hash
- Files ≤ **1 GiB**: full SHA-256 streamed with a fixed 64 KiB buffer.
- Larger files: **edges hash** = SHA-256(first 16 MiB + last 16 MiB), flagged
  `big:true, edges:true`. Every file now has a fingerprint (v0.2 left >128 MiB
  unhashed), at ~32 MiB of reads per huge file.

### 5) Trust lists — 498 known-good hashes, local additions, bad-name rules
- `rules/known_good.txt` seed: **498 SHA-256 hashes** from the trust-data script
  (v0.3.2):
  - 246 assets from the last 8 official GitHub releases of 43 PS5 homebrew projects
    (ShadowMountPlus, nanoDNS, etaHEN, OnionHEN, kstuff-ng/lite, elfldr, ftpsrv,
    websrv, shsrv, klogsrv, ps5upload, web file manager, pldmgr, CheatRunner,
    pkg manager, WebKit autoloader, app dumper, zftpd, ps5debug-NG, Linux loader,
    BFpilot, PSWloader, PS5Save, Orbit Play, LiveShell, SMB, Home Assistant…);
  - 42 assets of the `itsPLK/ps5-payloads-mirror` payload release;
  - 227 release artifacts and 11 approved helpers from the community
    `ps5-homebrew-catalog` (homebrew.page);
  - our own published Guard ELFs (v0.1.0, v0.2.0, v0.3.0, v0.3.1).
- `rules/known_bad.txt` (hash list) stays empty by design: there is no public,
  verifiable SHA-256 for a malicious PS5 payload at the time of writing. Do not
  invent threat hashes; add your own with `POST /api/trust` or by editing the file.
  The `rules/local_good.txt` / `rules/local_bad.txt` lists are merged with the
  official ones; `POST /api/trust {"sha256","verdict":"good"|"bad","name"}` appends
  to them (deduplicated, validated) and the UI has a **Trust** button for unknown
  ELFs (suspicious list, autoload files, quarantine).
- **Known-bad name patterns** (`rules/known_bad_names.txt`): case-insensitive globs
  matched against the file name, for documented malicious files without a reliable
  hash. Seeded with the October 2021 fake **“GoldHEN v2.0.1b”** bricking payload
  naming pattern (Wololo.net / GBAtemp PSA; the real 2.0.1b was never public). Files
  matching a pattern get the `known-bad` flag and land in Suspicious. `GET /api/rules`
  reports `known_bad_names` and its path; edit the file to add more globs
  (`*` and `?` supported).

### 6) Watch mode (stat-only)
- A light thread wakes every second; every `watch_interval` seconds (default 60;
  `watch_interval=` in `guard.ini`, `--watch-interval N`, `GUARD_WATCH_INTERVAL`) it
  walks the roots with **stat only** (no reads/hashes), compares size/mtime against
  the baseline, and counts new/missing files.
- Any difference starts a full scan (`scan_origin=watch`). A digest of the tree that
  triggered the last scan stops it from rescanning the same unacknowledged changes
  every minute.
- Enable/disable: `POST /api/watch {"enabled":true|false}` (persists `watch=`) or the
  “Auto watch” switch. Requires `enabled=1` and a baseline.
- Status: `watch:{enabled, interval_s, last_check_epoch, last_result
  ("never"|"clean"|"changed"), last_changed, triggers}`.

### 7) Quarantine + optional autoload gate
- **Quarantine:** `POST /api/quarantine {"path":"…"}` moves a file inside the scan
  roots into `<data>/quarantine/<id>/` (`file` + `meta.json` with path/time/size/
  sha256/reason). Paths outside the roots and symlinks are rejected
  (`400 path is outside the scan roots`). Uses rename, falling back to copy+unlink
  across filesystems.
  - `GET /api/quarantine` → `{ok, count, items:[{id,path,name,size,sha256,reason,time,time_epoch}]}`
  - `POST /api/quarantine/restore {"id":"…"}` puts the file back (refuses if a file
    already exists at the target).
  - `POST /api/quarantine/delete {"id":"…"}` deletes it permanently (UI asks first).
  - Moving/restoring requests a fresh scan automatically. The UI’s Quarantine card
    has Restore / Trust / Delete buttons.
- **Autoload gate** (`gate=1`, off by default): after a scan and before the report is
  built, any **new or changed ELF/script** in an autoload path (`/payloads/`,
  `autoload`, OnionHEN/etaHEN/pldmgr, `*.auto_start`) that is not known-good is
  moved to quarantine with `reason:"gate"`, listed in the report’s
  `gated:[{path,sha256,id}]`, and raises an alert (`alert.kind="gate"`). Requires a
  baseline (a first run never mass-quarantines). Toggle with
  `POST /api/gate {"enabled":…}` (persists `gate=`; the UI confirms first).
  - **Honest limit:** the gate acts after the guard itself runs. For a true
    pre-execution wall the guard must be the first autoload entry — ordering is not
    guaranteed. Treat it as an extra layer, not an absolute barrier.

### 8) Localhost port probe
- `GET /api/ports` probes common loopback ports (21,22,23,25,53,80,443,445,631,744,
  1337,2121,3000,3232,5000,5900,7860,7861,8000,8443,8888,8890,9000,10000,10101,
  5920–5929, 8080–8095, 9020–9029, plus the guard’s own port) with non-blocking
  connects (60 ms), and compares them with `ports_expected=` (default: 5920–5922,
  7860, 8080, 8081, 8084, 8888, 9021 + the bound port).
- Response: `{ok,time,own_port,expected_ports,open:[{port,expected}],unexpected:[…],scanned}`.
  The UI’s “Scan ports” button renders expected/unexpected chips.

### 9) Live alerts
- `/api/status.alert = {seq, epoch, kind ("gate"|"suspicious"|"changes"), count}`.
  `seq` increases when a boot/watch scan finds changes, or when the gate quarantines
  files.
- The UI compares `seq` and raises a toast + **browser notification** (after the
  “Enable notifications” button) + a short vibration on phones. Nothing is sent to
  an external service.
- A red alert strip appears in the page whenever suspicious files or gated files are
  present.

### 10) Gotham City scene (v0.3.1)
- An original **SVG illustration** (`docs/gotham-scene.svg`, ~76 KB): stormy night sky,
  clouds and a bat-signal-like emblem over the city, a cathedral spire, a glowing
  clock tower, elevated rail lights, warm windows and haze. Embedded as a data URI
  in CSS; no external images or links.
- **Hero** at the top of the page (replacing the old bulletin strip) shows the scene
  with the glassy “Gotham police bulletin” ticker inside its lower edge; hidden in
  the Clean theme.
- **Fixed page backdrop** (`body::before` + dark gradient) puts the city behind the
  cards and around the edges.
- **Police lights** strip at the very top reflects the mood: calm blue (clean),
  slow red/blue alternation (~0.55 Hz, seizure-safe) when suspicious/anchor-mismatch,
  pulsing blue while scanning, dim red when protection is OFF. Honors
  `prefers-reduced-motion`.
- **Gotham police bulletin** rotates messages every 8 s: real reports first when
  something is wrong (suspicious files, changes, gate, anchor mismatch); in peace
  time it shows dry-humor lines such as “All viruses will be arrested and executed.”
  and “Justice never sleeps in Gotham.” (AR + EN).

### 11) One-click Guard UI login (v0.3.2)
- `/?key=<api_key>` logs in through the normal `/api/login` endpoint, sets the
  HttpOnly cookie, strips the key from the address bar with `history.replaceState`,
  and opens the dashboard. Wrong keys fall back to the login screen.
- This is how the PS5 Guard home-screen app opens the UI without the user ever typing
  the API key.

## Build and test

```sh
cd projects/ps5-guard
make            # ps5-guard.elf (PS5_PAYLOAD_SDK, default /opt/ps5-payload-sdk)
make host       # build/guard-host (Linux, same sources with -DHOST_BUILD)
make test       # full HTTP test suite + python3 asserts (PASS — 75 checks)
```

`make` embeds `web/index.html` (full UI + base64 logo) via
`xxd -i -n GUARD_UI_HTML` into `build/assets.c`, and the rule seeds
(`rules/known_good.txt`, `rules/known_bad.txt`, `rules/known_bad_names.txt`) into
`build/rules_seed.c`. Seeds are written to the data directory **only on first run**;
existing files are never overwritten.

### Refreshing the trust data (optional)

```sh
GITHUB_TOKEN=$(gh auth token) python3 scripts/fetch_trust_hashes.py
python3 scripts/fetch_trust_hashes.py --skip-catalog      # releases only
# fetch + upload to the console + /api/rules/reload (WFM on :8888, Guard API auto):
python3 scripts/refresh_console_rules.py --skip-fetch
```

The script fetches the last 8 releases of each tracked project (GitHub API, SHA-256
compared against the API digest when present), the `itsPLK/ps5-payloads-mirror`
release assets, our own releases, and clones `BlackBearRevived/ps5-homebrew-catalog`
for app artifact digests + approved helpers. It writes `rules/known_good.txt`; run
`make` to embed the new seed. Existing `known_good.txt` files in a data directory are
not replaced automatically — use `refresh_console_rules.py` (WFM upload + reload)
or copy it, or add hashes via `POST /api/trust`.

### Run the host build manually

```sh
./build/guard-host --data /tmp/guard-data --roots /tmp/homebrew,/tmp/payloads \
                   --config-paths "" --port 45920 --bind 127.0.0.1
# or: GUARD_DATA=/tmp/guard-data GUARD_PORT=45920 ./build/guard-host --bind 127.0.0.1
KEY=$(sed -n 's/^api_key=//p' /tmp/guard-data/guard.ini)
curl -H "X-API-Key: $KEY" http://127.0.0.1:45920/api/status
```

CLI: `--data`, `--port`, `--bind`, `--roots`, `--config-paths`, `--no-autoscan`,
`--no-auth`, `--autoscan-delay-ms`, `--watch-interval`, `--help`.
Env: `GUARD_DATA`, `GUARD_PORT`, `GUARD_BIND`, `GUARD_ROOTS`, `GUARD_CONFIG_PATHS`,
`GUARD_NO_AUTOSCAN`, `GUARD_AUTH`, `GUARD_WATCH_INTERVAL`, `GUARD_SYSROOT`.
Precedence: CLI > env > `guard.ini` > defaults. `GUARD_SYSROOT` prefixes the
`/data/...` paths used by the config watch list and the autoload audit (host tests
only); it does not affect the scan roots.

## Running on the console (FW 13.60)

1. Send `ps5-guard.elf` to elfldr on port 9021 (or WFM → Launch ELF, or via pldmgr).
2. It creates `/data/ps5guard/{guard.ini,api_key,rules/,quarantine/,baseline.json,report.json}`.
3. Open `http://<console-ip>:5920/` — it asks for `api_key` from `guard.ini` (or use
   `?key=...`, or the PS5 Guard home-screen app).
4. Press **Scan now** then **Set baseline**. Press **Anchor fingerprint** on your phone
   to store the baseline anchor.

Measurements on the console:
- v0.1/v0.2: first scan 9,419 files / 1.38 GB in 22.4 s; rescan after baseline 0
  changes (22.2 s).
- **v0.3.0** (2026-12-24 23:02, ELF sent to 9021): boot auto-scan **9,427 files /
  3.05 GB in 41.3 s** (includes 8 config files and full hashes for the 128 MiB–1 GiB
  files that v0.2 skipped). Report `version:0.3.0`: `added:8` (configs), `changed:6`
  (previously unhashed big files), `suspicious:10`, `gated:0`. v0.3.2 adds the
  expanded trust seed and bad-name rules; re-run once after upgrading.
- After upgrading from v0.2: run **Scan now** then **Set baseline** again (config
  files appear as new on the first v0.3 scan).

**Tailscale access (`ps5ts`):** only ports listed in `forward` inside
`/data/ps5_tailscale/ps5ts.conf` are forwarded (test console: 8080,8081,7860,9021,
8084,8888). Either add 5920 there and restart ps5ts from the local network, or set
`port=` in `guard.ini` to a forwarded port (e.g. 8080) that is not already busy.
Never restart ps5ts over Tailscale.

**Upgrade note:** if an older copy occupies the starting port, v0.3 walks to the next
port, which may not be forwarded. Reboot the console (clears old payload instances)
or free the port first. Do not run two guard versions against the same data dir at
the same time.

## Configuration: `guard.ini`

```ini
enabled=1
port=5920
roots=/data/homebrew,/data/OnionHEN/payloads,/data/etaHEN/payloads,/data/pldmgr/payloads
config_paths=/data/pldmgr/autoload.txt,/data/pldmgr/pldmgr_config.txt,/data/ps5_tailscale/ps5ts.conf,/data/shadowmount/config.ini,/data/shadowmount/manual.lst,/data/OnionHEN/config.ini,/data/etaHEN/config-multifw-experimental.ini,/data/nanodns/nanodns.ini
ports_expected=5920,5921,5922,7860,8080,8081,8084,8888,9021
watch=0
watch_interval=60
gate=0
scan_interval=0
auth=1
api_key=<auto-generated 32 hex>
enabled_time=<epoch>
```

- All keys are preserved across writes (atomic replace). `api_key` is generated once
  and the file is chmod 0600.
- `roots`: comma-separated; missing roots are ignored. `config_paths`: individual
  files (not directories).
- `ports_expected`: ports you consider normal; the guard’s own bound port is always
  expected.
- `watch=1` and `gate=1` can be toggled from the UI or the API.
- `scan_interval`: 0 disables periodic scans; otherwise seconds between scheduled
  scans (1..604800). Requires `enabled=1`, a baseline and no running scan. Manage it
  with `POST /api/schedule` or the "Scheduled scan" select in the UI.

## API

Auth: every route below needs `X-API-Key`, `Authorization: Bearer`, `?key=` or the
session cookie — except `/api/auth`, `/api/login`, `/api/logout`. Without them:
`401 unauthorized`.

| Method | Path | Notes |
|---|---|---|
| GET | `/` | Embedded web UI (HTML) — public |
| GET | `/api/auth` | `{ok, version, auth_required, authenticated}` — public |
| POST | `/api/login` | `{"key":"…"}` → 200 + `Set-Cookie: guard_session=…` or 401 `invalid key` — public |
| POST | `/api/logout` | 200 and clears the cookie — public |
| GET | `/api/status` | `{ok, version, enabled, enabled_time, scanning, has_baseline, baseline_time, baseline_epoch, baseline_files, baseline_sha256, baseline_hmac, baseline_hmac_algo, can_baseline, last_scan:{…}, port, roots, autoscan:{…}, watch:{…}, gate:{enabled}, schedule:{interval_s,last_epoch,runs}, alert:{seq,epoch,kind,count}}` |
| GET | `/api/report` | Latest report JSON, now including `findings[]` + `findings_summary` (`404 no report yet`) |
| GET | `/api/history?limit=N` | `{ok, count, history:[{time,epoch,origin,files,bytes,elapsed_ms,added,changed,removed,suspicious,gated}]}` newest first |
| GET | `/api/sysaudit` | `{ok, titles:[…], issues:[…], unregistered:[…], summary:{…}, usb:{found,roots}}` |
| POST | `/api/scan` | `202 {ok,started}` or `409 scan in progress` |
| POST | `/api/baseline` | `200 {ok, files, time, time_epoch, sha256, hmac, hmac_algo}` or `409 scan first` |
| POST | `/api/enabled` | `{"enabled":true\|false}` → `200 {ok,enabled,enabled_time,enabled_time_text}` |
| GET | `/api/autoload` | `{ok,time,meta:{autoload_enabled,autoload_delay},entries:[{source,id,path,status,files:[{name,size,sha256,elf,edges,flags}]}],summary:{entries,present,missing,files,unknown_elfs}}` |
| GET | `/api/rules` | `{ok, known_good, known_bad, known_bad_names, local_good, local_bad, updated, updated_epoch, paths:{known_good,known_bad,local_good,local_bad,known_bad_names}, files:{…}}` |
| POST | `/api/rules/reload` | Re-reads all rule files and returns the `/api/rules` shape |
| POST | `/api/trust` | `{"sha256":"64 hex","verdict":"good"\|"bad","name":"…"}` → `{ok, added, verdict, sha256}`; 400 on bad hash |
| GET | `/api/quarantine` | `{ok, count, items:[{id,path,name,size,sha256,reason,time,time_epoch}]}` |
| POST | `/api/quarantine` | `{"path":"…"}` → 200 and starts a scan; 400/409 errors |
| POST | `/api/quarantine/restore` | `{"id":"…"}` → 200; `409 target already exists` if the file came back |
| POST | `/api/quarantine/delete` | `{"id":"…"}` → 200 |
| GET | `/api/ports` | `{ok,time,own_port,expected_ports,open:[{port,expected}],unexpected:[…],scanned}` |
| POST | `/api/watch` | `{"enabled":true\|false}` → `{ok,enabled}` (persists `watch=`) |
| POST | `/api/gate` | `{"enabled":true\|false}` → `{ok,enabled}` (persists `gate=`, enables the fast boot gate) |
| POST | `/api/schedule` | `{"interval_s":0..604800}` → `{ok,interval_s}` (persists `scan_interval=`; 400 on bad body/range) |
| any | unknown `/api/*` | `404 {ok:false,error}` |
| — | GET on POST routes | `405 {ok:false,error}` |

- Every response: `Connection: close`, `Cache-Control: no-store`,
  `X-Content-Type-Options: nosniff`.
- `HEAD` is supported (real headers and Content-Length, no body).
- Common errors: `scan in progress` (409), `scan first` (409), `unauthorized` (401),
  `path is outside the scan roots` (400), `target already exists` (409),
  `quarantine entry not found` (404), `not a regular file` (400), `invalid key` (401).

## Scanning, diffing, reporting

- Recursive walk (`opendir/readdir/lstat`), never follows symlinks, hashes SHA-256
  for ≤ 1 GiB and edges-hash above that; then adds watched config files (deduped by
  path). Files are sorted by path; duplicates removed.
- Comparison by path: `changed` when size, mtime or sha256 differ.
- Flags: `elf` (`\x7fELF` magic or `.elf`/`.bin` extension), `script`
  (`.sh/.py/.js`), `autoload-path` (path contains `/payloads/`, `autoload`,
  `OnionHEN`, `etaHEN`, `pldmgr`, or ends with `.auto_start`), `config` (from
  `config_paths`), `known-bad` (hash in bad lists or a `known_bad_names` glob match),
  `known-good` (hash in good lists), `elf-risk` (deep ELF evidence score ≥ 4).
- `suspicious` = added + changed files carrying any of elf/script/autoload-path/config/
  known-bad/elf-risk. Sorted by severity: known-bad → elf-risk → config →
  autoload-path → elf → script → path.
- Deep ELF evidence is attached to report entries (`elf` object; see “New in v1.0”).
- v1.1 findings: deterministic rules over the diff (catalog in
  `docs/THREAT_MODEL.md` §5) are attached as `findings[]` + `findings_summary`. Rules
  only evaluate when `has_baseline` is true. Per finding: id, severity, rank,
  category, bilingual title/what/why/check, `count` (total matches) and up to 24
  evidence entries in `items` (regular report entry shape; gate items use
  `{path, sha256, change:"gated", qid}`).
- Report list limits: 2000 items each (suspicious 1000) with
  `lists_truncated:true`; counts stay complete.
- **Baseline:** `POST /api/baseline` snapshots the file list of the latest completed
  scan in the same server run into `baseline.json`
  (`{time, time_epoch, files:[{path,size,mtime,sha256,big,edges,cfg,elf}]}`). After a
  restart, scan again before setting a new baseline (`409 scan first`).

## Web UI

- Arabic (RTL) / English (LTR): `?lang=ar|en` → `localStorage["guard_lang"]` →
  `navigator.language`. Theme: `localStorage["guard_theme"]` / `?theme=gotham|clean`
  (Gotham default, Clean hides the city scene and calms colors).
- Sections: Gotham hero with bulletin ticker, alert strip / anchor warning strip,
  power switch, Scan / Set baseline, progress card, baseline card (fingerprint,
  anchor state/buttons), last scan, counts, analysis findings (severity chips,
  what/why/check, evidence, copy/download report), hint/note, suspicious files (with
  Trust / Quarantine actions), quarantine, autoload audit, change lists + Config
  files, trust lists (known-good/bad/local + bad-name count note), scan history,
  system audit, advanced protection (scheduled scan select, auto watch, autoload
  gate, browser notifications, port check, log out), footer.
- Polling: 2 s while scanning, 10 s idle, 3 s when disconnected.
- Login overlay appears on 401 or when no session exists. `?key=` performs one-click
  login; the session survives reloads via the HttpOnly cookie.
- No external resources: PNG logo inline, SVG scene inline, icons via inline SVG/CSS.

Screenshots in `docs/screenshots/` (v0.3.1 UI; capture fresh ones for v1.0.0):
- `ar-desktop-full.png`, `en-desktop-full.png` — full page.
- `ar-desktop-1280x900.png`, `en-desktop-1280x900.png` — above-the-fold with the
  Gotham hero.
- `ar-clean-full.png` — Clean theme.
- `ar-anchor-warning.png` — baseline anchor mismatch warning.
- `ar-login.png` — login screen.
- `ar-mobile-full.png`, `en-mobile-full.png`, `ar-mobile-390x844.png`,
  `en-mobile-390x844.png` — phone layouts.
- `v1.1-findings-ar.png` — v1.1 findings card with severity chips (desktop 1280).
- `v1.1-findings-en-mobile.png` — v1.1 findings card, English, 390 px.
- `docs/logo.png` — logo (512×512, transparent).
- `docs/gotham-scene.svg` — source of the Gotham city illustration.

## Tests (`make test`)

`tests/host-test.sh` runs `build/guard-host` on `127.0.0.1:17xxx` with temporary
data and fixtures and verifies **75 checks** through curl + python3:

1. Auth: 32-hex `api_key`; `/api/auth` public; 401 without key; wrong login 401; login
   sets `Set-Cookie` (`HttpOnly`, `SameSite=Strict`); cookie and `?key=` work;
   `/api/auth` with cookie reports authenticated.
2. Initial status fields (version, ports, watch/gate/alert, empty baseline digest).
3. 409 before scan; 400 invalid `/api/enabled` body.
4. First scan: 5 files (3 roots + 2 configs), no baseline; report added=5,
   suspicious=4, config flags, hashes vs hashlib, ordering.
5. Baseline: files=5, `sha256` equals SHA-256(baseline.json), cfg/edges fields.
6. Enabled toggle persistence and `guard.ini` preservation.
7. Autoload audit fixture (`GUARD_SYSROOT`): present/missing, hashes, OnionHEN
   `.auto_start`, etaHEN daemons, summary.
8. Rule seeds (498 known-good, 0 bad, local=0) and `/api/rules/reload`.
9. Filesystem + config + rule changes → second scan: added=1 changed=2 removed=1
   suspicious=3 (known-bad first, config, then known-good elf), prev data correct.
10. `POST /api/trust` writes `local_good.txt`, duplicate, invalid hash.
11. 404/405, HEAD/Content-Length, UI strings, embedded logo data URI, Gotham/Clean/
    login/anchor/watch/gate/ports, reduced-motion CSS.
12. Quarantine: move, identical bytes + meta, restore, delete, `/etc/passwd` rejected.
13. Gate: baseline, enable, new ELF quarantined before report, clean counts +
    `gated[]`, quarantine reason `gate`, alert kind `gate`.
14. Port probe: own port open+expected, scanned > 40.
15. Port fallback: second instance on busy port walks +1.
16. Re-baseline + boot auto-scan clean; enabled=0: no boot scan, manual scan works.
17. Sparse > 1 GiB file: big+edges hash equals SHA-256(16 MiB + 16 MiB), ~32 MiB
    hashed.
18. Watch mode (interval 1 s): change triggers automatic scan and live alert; disable.
19. Known-bad names: seeded `known_bad_names.txt`, a file named
    `GoldHEN_v2.0.1b.bin` is flagged `known-bad`, a normal file is untouched.
20. Deep ELF: a synthetic risky ELF (W+X segment, random `.data`, imports
    `socket`/`sceKernelLoadStartModule`, strings) gets `elf-risk`, score ≥ 6, imports
    3, `net`+`exec` cats; a benign ELF stays below the threshold.
21. HMAC: `baseline.hmac` equals Python `hmac.new(hmac.key, "ps5guard-baseline-v1…")`,
    key file is 0600; status exposes the same HMAC.
22. History: the first scan appends one record with origin/files/counts; the API
    returns it newest-first.
23. System audit: version/content mismatch, duplicate contentId, missing app folder,
    unregistered app, and titleName parsing.
24. Fast boot gate: with `gate=1` + baseline, a new ELF in `/payloads` is quarantined
    at startup before any scan (alert `gate`, old baseline file untouched).
25. Findings layer: first scan without baseline reports only `PG-017`; after a
    baseline, a mixed change set fires `PG-001/002/005/006/008/009/012/016` in
    severity order with bilingual text and evidence items; gate quarantine raises
    `PG-004` with a `gated` item.
26. Scheduled scans: `POST /api/schedule` persists `scan_interval`, status exposes
    `schedule`, a scan with origin `sched` lands in history (`runs`/`last_epoch`
    increment), `0` disables; out-of-range/non-integer → 400, GET → 405.
27. v1.1 UI markers: findings card, evidence block, copy/download buttons, schedule
    select, `buildReportMarkdown` present in the embedded page.

Total: **75 checks**.

## Contributing suspicious samples

Found a fake menu, a lookalike payload or a suspicious ELF? Reports help us grow the
trust data without adding telemetry to the payload.

1. Open a **Suspicious sample report** issue (the issue template asks for the metadata
   and evidence).
2. Include the **SHA-256, file name, size, source URL** and why it looks suspicious
   (`elf-risk`, unknown autoload file, fake site, …) plus the Guard `elf` object.
3. **Do not attach or link the binary publicly** and do not include keys, tokens or
   personal data. If we need the file, we reply with a private drop method.
4. Confirmed indicators go into `rules/known_bad_names.txt`, the known-bad hash rules
   or the trust seed. You can also add a confirmed hash locally with
   `POST /api/trust {"sha256":"…","verdict":"bad"}` and send it with the report.

Security-sensitive reports (e.g. a Guard bypass) can use GitHub's private security
advisory instead of a public issue.

## Security model & limitations (v1.1.0)

- **Protects against:** LAN/Tailscale callers tampering with the API (now require a
  128-bit key or session cookie); tampering with homebrew/payload files or watched
  configs between scans; new unverified payloads in autoload paths (quarantine/gate);
  `baseline.json` swapped outside the guard (external SHA-256 anchor on another
  device, plus HMAC-SHA256 with a local 0600 key); huge files without a fingerprint
  (edge hash); unexpected listening ports (probe); packed/obfuscated ELF payloads
  (entropy + imports + string dictionary score).
- **Does not protect against (honestly):** a local payload running as root on the
  console can read `guard.ini` (including `api_key`), stop the process, or modify
  its data and `baseline.json`. The anchor detects tampering but cannot prevent it.
  There are no kernel hooks here. The gate is a true pre-execution barrier only when
  the guard runs first in `autoload.txt` before the other payloads and with a delay
  line after it; otherwise it quarantines on the next scan. Browser notifications only
  fire while the UI page is open. The ELF score can be fooled by benign high-entropy
  assets or custom packing; it is evidence, not a malware verdict.
- **The UI HTML is public** (labels only); all state/API data is protected.
- **No TLS:** the key/cookie travel in clear text on the LAN/Tailscale — never expose
  the port to the internet. Tailscale encrypts its tunnel.
- **mtime has 1-second resolution**; same-second rewrites are caught by the sha256
  comparison when scanned again.
- **No external calls / no self-update over the network from the payload**; trust
  seeds are refreshed by the host script (`refresh_console_rules.py`, WFM + API reload)
  and embedded at build time.
- **Known-bad hashes are empty on purpose** until a verifiable public malicious
  payload hash exists; use `known_bad_names.txt`, `local_bad.txt`, and
  `POST /api/trust` for your own confirmed findings.
- **Gate limits:** only with a baseline; only ELF/script files; only autoload paths;
  known-good files are skipped.
- **Scheduled scans** need `enabled=1` + a baseline; they never run while another scan
  is in progress and do not require outside scheduling.
- **Report export is offline:** Markdown is built in the browser; the payload makes no
  outbound requests. The relay in `relay/` is a separate read-only poller on the VPS
  with its own 0600 config.
- **Full threat model:** [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) ·
  [`SECURITY.md`](SECURITY.md).
- **Last updated:** 2026-12-26.

## License

Copyright © 2026 m7md301.

PS5 Guard is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.

It is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the [`LICENSE`](LICENSE) file for the full text (GNU GPL v3).

SPDX-License-Identifier: GPL-3.0-or-later
