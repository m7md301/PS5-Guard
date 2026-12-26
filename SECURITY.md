# Security Policy — PS5 Guard

PS5 Guard is a **read-only integrity monitor** for a modified PS5 console. It records
a signed baseline of the homebrew folders and watched configs, detects changes on
every scan, explains each finding with a stable rule id (`PG-xxx`), and can quarantine
untrusted payloads reversibly or hold them at boot (the autoload gate). It is not an
antivirus and makes no live-blocking claims.

## Supported versions

| Version | Supported |
|---|---|
| 1.1.x | ✅ current |
| 1.0.x and older | ❌ upgrade to 1.1.x |

The payload targets PS5 firmware 13.60 (Y2JB / OnionHEN / etaHEN / ShadowMount+).
Other firmware versions are untested.

## Reporting a vulnerability

- Use GitHub **private vulnerability reporting** on
  <https://github.com/m7md301/PS5-Guard> (Security tab → Report a vulnerability).
- Do **not** open a public issue for an exploitable finding; include:
  - version (`/api/status` → `version`), firmware, and how the guard was started;
  - steps to reproduce, expected vs. observed behaviour;
  - relevant excerpts of `guard.log` / API responses with secrets removed.
- Never attach real private keys, API keys, `hmac.key`, or personal save files.
- For suspicious *files* (not guard bugs), see the sample-submission template in
  `.github/ISSUE_TEMPLATE/` — metadata first, no public binaries.

Best-effort response: acknowledgement within a few days, triage, then a fix and a
GitHub release. Credit is given if requested.

## Security model (summary)

- **Protects against:** LAN/Tailscale callers tampering with the API (API key /
  session cookie), new or changed payloads in autoload paths (quarantine + fast boot
  gate), unexpected ELF characteristics (packed/W^X/high-entropy/network strings),
  watcher config drift, appmeta/app inconsistencies (`/api/sysaudit`), unexpected
  localhost ports, baseline swaps (external fingerprint anchor stored by the UI).
- **Does not protect against:** a root payload already running on the console. It can
  read `guard.ini`, stop the guard, or alter its data and baseline; the anchor only
  detects that after the fact. There are no kernel hooks, no live process/memory
  inspection, no remediation beyond quarantine/gate.
- **Network:** plain HTTP only; use it over LAN or a Tailscale tunnel. Never expose
  the guard port to the internet.
- **Read-only:** the guard writes only inside its data directory (`/data/ps5guard`).
  Files leave a scan root only when moved into `quarantine/` on an explicit request
  or by the boot gate.
- **Offline:** the payload makes no outbound connections. The finding report export
  (`Copy report for AI` / `Download .md`) is rendered in the browser; nothing is
  uploaded by the guard. The optional VPS relay (`relay/guard-relay.py`) polls the
  guard read-only over the tailnet and keeps its state/key in a 0600 config file.

Full threat model, finding catalog (PG-001..PG-017) and residual risks:
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Release integrity

Every GitHub release ships `ps5-guard.elf` with its SHA-256. Verify before deploying:

```sh
sha256sum ps5-guard.elf
```

Builds are reproducible from the tagged source with the ps5-payload-sdk
(`make`, `make host`, `make test`, 74 host checks).
