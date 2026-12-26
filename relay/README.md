# PS5 Guard relay (pull, read-only)

`guard-relay.py` is a tiny external watcher for places where the console cannot push
alerts itself. Run it on a second machine (the VPS) that can reach the guard over the
tailnet. It only performs `GET /api/status` and `GET /api/report` with `X-API-Key`;
it never posts to the guard and never touches the console filesystem.

## Setup

1. Create the config file (chmod 600), e.g. `/home/admin/.openclaw/guard-relay.json`:

   ```json
   {
     "url": "http://100.67.205.82:8081",
     "api_key": "<api_key from /data/ps5guard/guard.ini>",
     "state": "/home/admin/.openclaw/guard-relay-state.json",
     "down_after": 3,
     "severities": ["critical", "high"]
   }
   ```

   The key is the one the guard prints nowhere; read it from `guard.ini` on the
   console (WFM or an existing trusted shell). Keep the file 0600.

2. Run once to seed state (silent), then run on a schedule:

   ```sh
   python3 relay/guard-relay.py --config /home/admin/.openclaw/guard-relay.json
   ```

3. Hook it to a scheduler. With OpenClaw, a scheduled agent turn can run the script
   and forward any `ALERT: ...` lines to Telegram; with cron/systemd, pipe the output
   to your notification command:

   ```cron
   */10 * * * * /usr/bin/python3 /path/to/relay/guard-relay.py 2>&1 | logger -t ps5-guard-relay
   ```

   Or send stdout by mail/webhook when it contains `ALERT:`.

## Behaviour

- **Silent first run:** records the current findings signature, baseline digest and
  version; no alerts.
- **Guard unreachable:** after `down_after` consecutive failed checks (default 3),
  prints one alert; prints a recovery alert when it answers again.
- **Findings:** compares the sorted list of high/critical findings
  (`id:severity:count`). Any change prints the current high/critical findings; an
  empty list prints "cleared".
- **Baseline:** a changed `baseline_sha256` alerts once; a baseline that disappears
  alerts; a re-created baseline alerts once.
- **Scan error:** one alert per error episode (`last_scan.state == "error"`).
- State lives in a JSON file next to the config (0600), written atomically.

Exit codes: `0` after a completed check (alerts or not); `2` when the config is
missing/invalid (prints an `ALERT:` line).

No third-party modules; Python 3.8+.
