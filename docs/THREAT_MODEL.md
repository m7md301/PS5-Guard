# PS5 Guard — Threat Model & Detection Catalog

Version 1.3.0 · 2026-12-29 · companion to [`SECURITY.md`](../SECURITY.md)

## 1. What PS5 Guard is

A read-only **integrity monitor** that runs as a payload on a modified PS5 (FW 13.60,
Y2JB entry, pldmgr/OnionHEN/etaHEN/ShadowMount+). It answers one question with
evidence: *"has anything on this console changed since I last trusted it, and does
any of it deserve attention?"*

It has three layers:

1. **Sensor** — recursive walk of payload/homebrew roots and watched config files;
   SHA-256 (edges hash above 1 GiB), deep static ELF inspection, watch mode, localhost
   port probe, system audit (`appmeta` vs `app` param files).
2. **Trust state** — baseline snapshot, HMAC-SHA256 over the baseline digest (key in
   `hmac.key`, 0600), known-good/known-bad hash lists + bad-name patterns, history,
   optional external fingerprint anchor held by the browser.
3. **Response** — alert banner/notifications, reversible quarantine, optional boot
   gate that moves new/changed unverified ELF/script files from autoload paths into
   quarantine before they run.

**v1.1 adds the analysis layer:** deterministic finding rules (`PG-001..PG-018`) with
severity, bilingual explanation (*what / why / check*), evidence items, a JSON
summary, and an AI-ready Markdown export rendered client-side. Scheduled scans let the
guard run by itself.

## 2. Assets

| Asset | Why it matters |
|---|---|
| Autoload paths (`/data/pldmgr/payloads`, OnionHEN/etaHEN payload dirs, `/data/homebrew`) | Anything there runs automatically with full console privileges |
| `autoload.txt`, `pldmgr_config.txt` | Decide which payloads run at boot and in what order |
| Watched configs (tailscale, ShadowMount, OnionHEN, etaHEN, nanoDNS) | Change network exposure, plugin loading, DNS behaviour |
| Baseline + `hmac.key` + `history.jsonl` | The guard's memory of "known good" |
| Guard binary/config (`guard.ini`, `api_key`) | Control of the guard itself |
| App registration (`/user/app*`, `appmeta`) | Consistency of installed apps; masquerade/injection surface |

## 3. Adversaries and abuse cases

| # | Actor / scenario | Capability | Guard coverage |
|---|---|---|---|
| A1 | Malicious or compromised payload dropped into an autoload path | Writes a file; may name it like a known tool | New-unverified-ELF/script findings, known-bad hash/name, ELF static evidence, boot gate, quarantine |
| A2 | Tampering with an existing trusted payload | Replaces bytes of a trusted file | Baseline hash diff (PG-003/007), ELF evidence on change (PG-010), HMAC/anchor for baseline |
| A3 | Boot persistence via autoload edits | Adds/reorders/removes a line in `autoload.txt` | Watched-config diff (PG-005), autoload audit |
| A4 | Disable or neuter protection payloads | Deletes a payload or config | Removed-file findings (PG-013/014) |
| A5 | Network/probe/remote access via guard's HTTP API | Connects from LAN/tailnet | API key / session cookie auth, no TLS (tailnet/LAN only) |
| A6 | Swap `baseline.json` to hide changes | Writes the data dir | HMAC (detects naive edits when compared with an exported digest) + browser-side external anchor; honest limit: a root payload can replace both |
| A7 | Rename script/archive as `.elf`/`.bin` | Masquerading | PG-016 extension/content mismatch; ELF static checks |
| A8 | Slow drift over weeks | Many small legitimate-looking changes | Scheduled scans, history, baseline-age reminder (PG-015) |
| A9 | Unregistered / duplicated app entries | Registers a title outside the normal flow | `/api/sysaudit` issues, duplicate contentId, unregistered app folders |
| A10 | Unexpected listener | Starts a service on a localhost port | `/api/ports` vs `ports_expected`; relay can poll it |
| A11 | Guard goes silent (crashed, killed, console off) | Stops the monitor | External relay detects unreachable > N checks; optional |

Out of scope actors: someone with physical access re-flashing the firmware; Sony-side
services; kernel-level rootkits that hide from `opendir/lstat`; hardware implants.

## 4. Trust boundaries and assumptions

- The guard runs **in the same root context** as the payloads it watches. It cannot
  isolate itself; an already-running root payload can read `guard.ini`, kill the
  process, or rewrite its data. Detection (anchor, relay) is the honest mitigation.
- The autoload gate is a true pre-execution barrier **only** when the guard runs
  before the other payloads in `autoload.txt` (with a delay line after it), as
  documented in `README.md`. Otherwise it quarantines on the next scan.
- `GUARD_DATA` (`/data/ps5guard`) is assumed root-owned and not shared.
- The API is plain HTTP; transport confidentiality comes from the tailnet or a
  trusted LAN only. Never expose the port to the internet.
- The browser-side anchor lives in `localStorage` of one browser profile and is only
  visible to the person who set it; it is not a console-side control.
- Sysaudit and config-path reads use `GUARD_SYSROOT` on the host test build; on the
  console the prefix is empty.

## 5. Detection catalog (v1.1)

Severity: `critical` > `high` > `medium` > `low` > `info`. Each finding carries
`what` (condition), `why` (risk), `check` (verification step), `count`, and up to 24
evidence items (path, sha256, change, flags, ELF details). Findings are evaluated only
when a baseline exists; a first scan reports only `PG-017`.

| ID | Sev | Category | Rule (condition) | Threat |
|---|---|---|---|---|
| PG-001 | critical | integrity | New/changed file matches known-bad hash or bad-name pattern | A1 |
| PG-002 | high | persistence | New ELF in autoload path, not known-good | A1 |
| PG-003 | high | persistence | Changed ELF in autoload path, not known-good | A2 |
| PG-004 | high | persistence | Boot gate quarantined new/changed unverified ELF/script | A1 |
| PG-005 | high | config | `autoload.txt` changed vs baseline | A3 |
| PG-018 | high | code | New/changed ELF that Brother Eye (EMBER263) scores ≥ 0.90 | A1/A2 |
| PG-006 | medium | persistence | New `.sh/.py/.js` in autoload path, not known-good | A1 |
| PG-007 | medium | persistence | Changed script in autoload path | A2 |
| PG-008 | medium | config | Other watched config changed | A3 |
| PG-009 | medium | code | New ELF (outside autoload) with static risk score ≥ 4 | A1 |
| PG-010 | medium | code | Changed ELF (outside autoload) with static risk score ≥ 4 | A2 |
| PG-011 | medium | code | ELF with W+X PT_LOAD and zero dynamic imports (packed/self-unpacking) | A1/A7 |
| PG-012 | medium | code | ELF strings hit network/download tokens | A1 |
| PG-013 | low | integrity | Autoload ELF/script removed since baseline | A4 |
| PG-014 | low | config | Watched config file missing since baseline | A4 |
| PG-015 | low | hygiene | Baseline older than 30 days | A8 |
| PG-016 | low | code | `.elf`/`.bin` extension but no ELF magic | A7 |
| PG-017 | info | hygiene | No baseline set yet | — |

Notes:
- Code rules (PG-011/012) intentionally exclude autoload paths; those files are
  already covered by PG-002/003, whose evidence includes the ELF evidence object.
- A rule fires once with `count` + evidence, not once per file, so a bulk change is
  one finding instead of noise. Evaluation is deterministic from the report data —
  no model, no network call.
- ELF evidence is **evidence, not a verdict**. Packed benign tools exist; the
  `check` text always tells the user how to verify.

## 6. Response model

- **Alerts:** live banner + optional browser notification while the UI is open; scan
  history; external relay for off-console alerts.
- **Quarantine:** moves a file out of a scan root into `<data>/quarantine/<id>/`
  (reversible). Manual or gate-initiated. The guard only *reads* everything else.
- **Gate:** limited to new/changed unverified ELF/script files in autoload paths and
  requires a baseline. `known-good` files are skipped. Since v1.3.0 an ELF that
  Brother Eye scores under 0.30 is **trusted instead of quarantined** (the gate's
  auto-trust; the hash goes to `local_good`).
- **Scheduled scans (v1.1):** `scan_interval` seconds (0 = off). Runs while
  `enabled=1`, a baseline exists and no scan is running; origin `sched`; alerts as a
  background scan. No external scheduler required.
- **Not performed:** deleting; killing processes; uninstalling apps; patching configs.

## 7. External relay (v1.1)

`relay/guard-relay.py` runs on a separate host (the VPS) and **pulls** from the guard
over the tailnet with `X-API-Key`:

- `GET /api/status` + `GET /api/report` every run (read-only; nothing is posted).
- Alerts once on: guard unreachable ≥ `down_after` runs and once on recovery; new or
  changed high/critical finding signature; baseline digest change; baseline missing;
  scan error.
- State (`fail_count`, last signature, last baseline sha, down flag) in a local JSON
  file; key + URL in a 0600 config file.
- Output is plain lines (`ALERT: ...`); delivery is handled by the harness that runs
  the script (a scheduled agent turn can forward the printed text to Telegram).

Limits: the relay sees only what the guard reports; if the guard is fully compromised
the relay can be fed a false story. Its value is silence detection and an off-console
record of finding state.

## 8. Residual risks

1. Root-level adversary on the console defeats the guard (by design, no kernel hooks).
2. False positives: legitimate payload updates, new tools, config edits and renamed
   files will raise findings until trusted/re-baselined. That is intended — triage is
   the user's decision.
3. False negatives: packed/obfuscated content can score below the risk threshold;
   static ELF heuristics are a hint only.
4. No TLS; no replay protection beyond bearer key secrecy. Tailnet only.
5. Gate ordering is a configuration property of `autoload.txt` and can be changed by
   the same attacker class as A3.
6. `app.db` binary analysis is not implemented; sysaudit reads `param.json` files.
7. Day-one known-bad hashes are empty on purpose: no verifiable public malicious PS5
   payload hashes existed at release; bad-name patterns and local verdicts fill the
   gap.

## 9. Verification

- `make test` → 75 checks driving the real host binary over HTTP: auth, scan/diff,
  deep ELF fixtures, gate + Brother Eye auto-trust, boot gate, known-bad name patterns, findings catalog
  expectations (PG-001/002/004/005/006/008/009/012/016/017/018), schedule + counters +
  validation, UI markers.
- `make` → ELF payload (ps5-payload-sdk, LLVM 18); release publishes its SHA-256.
- Bilingual UI checked in an isolated Chrome (desktop 1280 / mobile 390): findings
  card, severity chips, evidence blocks, copy/download buttons, schedule select; no
  horizontal overflow, no JS console errors.

## 10. Future work (candidates)

- Ship a curated, signed findings catalog update (data file) without recompiling.
- Localhost port findings inside the report (today `/api/ports` is standalone).
- Sysaudit-derived findings (unregistered app, duplicate contentId) in the report.
- Opt-in bundled relay deployment docs/unit files; richer escalation policies.
