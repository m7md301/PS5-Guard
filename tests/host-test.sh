#!/bin/sh
# Host smoke test for PS5 Guard v1.0.
#
# Drives the real host binary over HTTP with curl and checks every response
# with python3 json asserts:
#   scan -> report -> baseline -> add/modify/delete -> scan -> report
#   auth (api_key/401/login cookie/?key=), baseline digest, config watch,
#   rules (known-bad/known-good/local), trust accept, quarantine cycle, gate,
#   1 GiB edges hash, watch mode, enabled toggle, auto-scan, port fallback,
#   HTTP 404/405, autoload audit fixture, bilingual Gotham UI + HEAD
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/build/guard-host"
[ -x "$BIN" ] || { echo "build first: make host"; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "curl is required"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "python3 is required"; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/ps5-guard-test.XXXXXX") || exit 1
DATA="$WORK/data"
FIX="$WORK/fix"
SYS="$WORK/sysroot"
PIDS=""
KEY=""
FAIL=0
CHECKS=0

cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null; done
  if [ "$FAIL" -eq 0 ]; then
    rm -rf "$WORK"
  else
    echo "artifacts kept in $WORK"
    for f in "$WORK"/server-*.log; do
      [ -f "$f" ] && { echo "--- $f"; tail -30 "$f"; }
    done
  fi
}
trap cleanup EXIT INT TERM

pass() { CHECKS=$((CHECKS + 1)); printf '  ok   %s\n' "$1"; }
bad()  { CHECKS=$((CHECKS + 1)); FAIL=$((FAIL + 1)); printf '  FAIL %s\n' "$1"; }

# A synthetic ELF the guard's EMBER263 model scores as malicious (0.9987):
# ELF magic + bytes 0..255 repeated. The gate tests need a file Brother Eye
# would not auto-trust; a tiny ELF stub scores ~0.03 and is trusted instead.
hot_elf() {
  { printf '\177ELF\002\001\001\000'; python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256))*16)'; } > "$1"
}

# Pick 8 consecutive free 17xxx ports: MAIN, FALLBACK = MAIN+1,
# AUTO = MAIN+4, OFF = MAIN+5.
PORT=$(python3 - <<'PY'
import socket

def free(p):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", p))
        return True
    except OSError:
        return False
    finally:
        s.close()

for base in range(17100, 17850):
    if all(free(base + i) for i in range(8)):
        print(base)
        break
PY
)
[ -n "$PORT" ] || { echo "no free 17xxx ports"; exit 1; }
MAIN=$PORT
FALLBACK=$((PORT + 1))
AUTO=$((PORT + 4))
OFF=$((PORT + 5))

mkdir -p "$DATA" "$FIX/homebrew/sub/dir" "$FIX/payloads"
cp "$ROOT/build/ember263.bin" "$DATA/ember263.bin" 2>/dev/null || true
printf 'alpha\n' > "$FIX/homebrew/a.txt"
printf '\177ELF\002\001\001\000' > "$FIX/homebrew/fake.elf"
head -c 4096 /dev/zero > "$FIX/homebrew/sub/dir/data.bin"
ROOTS="$FIX/homebrew,$FIX/payloads,$FIX/nonexistent"

# Autoload audit fixture tree, addressed through GUARD_SYSROOT.
mkdir -p "$SYS/data/pldmgr/payloads/local/ps5switch/sub" \
         "$SYS/data/OnionHEN/payloads" "$SYS/data/etaHEN/daemons"
printf '# pldmgr autoload list\n! disabled-entry\nlocal/ps5switch\n\nrepo/kstuff-ng@e8cce5d1\n' \
  > "$SYS/data/pldmgr/autoload.txt"
printf 'AUTOLOAD_ENABLED=true\nAUTOLOAD_DELAY=3\n' \
  > "$SYS/data/pldmgr/pldmgr_config.txt"
printf '\177ELF\002\001\001\000' > "$SYS/data/pldmgr/payloads/local/ps5switch/payload.elf"
printf 'local note\n' > "$SYS/data/pldmgr/payloads/local/ps5switch/sub/readme.txt"
printf 'hidden\n' > "$SYS/data/pldmgr/payloads/local/ps5switch/.hidden"
printf '\177ELF\002\001\001\000' > "$SYS/data/OnionHEN/payloads/x.elf.auto_start"
printf '\177ELF\002\001\001\000' > "$SYS/data/etaHEN/daemons/util.elf"
mkdir -p "$SYS/user/appmeta/PPSA90001" "$SYS/user/appmeta/PPSA90002" \
         "$SYS/user/appmeta/PPSA90003" \
         "$SYS/user/app/PPSA90001/sce_sys" "$SYS/user/app/PPSA90002/sce_sys" \
         "$SYS/user/app/PPSA90004/sce_sys"
cat > "$SYS/user/appmeta/PPSA90001/param.json" <<'EOF'
{"titleId":"PPSA90001","contentId":"UP9000-PPSA90001_00-TEST000000000000","contentVersion":"1.000.000","localizedParameters":{"en-US":{"titleName":"Audit One"}}}
EOF
cat > "$SYS/user/appmeta/PPSA90002/param.json" <<'EOF'
{"titleId":"PPSA90002","contentId":"UP9000-PPSA90001_00-TEST000000000000","contentVersion":"1.000.000","localizedParameters":{"en-US":{"titleName":"Audit Two"}}}
EOF
cat > "$SYS/user/appmeta/PPSA90003/param.json" <<'EOF'
{"titleId":"PPSA90003","contentId":"UP9000-PPSA90003_00-TEST000000000000","contentVersion":"1.000.000","localizedParameters":{"en-US":{"titleName":"Audit Three"}}}
EOF
cp "$SYS/user/appmeta/PPSA90001/param.json" "$SYS/user/app/PPSA90001/sce_sys/param.json"
sed 's/"1.000.000"/"1.000.100"/' "$SYS/user/appmeta/PPSA90002/param.json" > "$SYS/user/app/PPSA90002/sce_sys/param.json"
cat > "$SYS/user/app/PPSA90004/sce_sys/param.json" <<'EOF'
{"titleId":"PPSA90004","contentId":"UP9000-PPSA90004_00-TEST000000000000","contentVersion":"1.000.000","localizedParameters":{"en-US":{"titleName":"Unregistered"}}}
EOF

start_srv() { # <port> <log> [extra args...]
  port=$1; log=$2; shift 2
  GUARD_DATA="$DATA" GUARD_SYSROOT="$SYS" "$BIN" --port "$port" --bind 127.0.0.1 "$@" >"$log" 2>&1 &
  LAST_PID=$!
  PIDS="$PIDS $LAST_PID"
  i=0
  while [ "$i" -lt 60 ]; do
    if curl -s -H "X-API-Key: $KEY" --max-time 2 "http://127.0.0.1:$port/api/auth" >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 0.1
  done
  echo "server on port $port did not answer (log: $log)" >&2
  return 1
}

wait_scan() { # <port> <tries> ; prints the idle status json
  port=$1; n=$2; i=0; st=""
  while [ "$i" -lt "$n" ]; do
    st=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$port/api/status" 2>/dev/null) || st=""
    case "$st" in
      *'"scanning":false'*) printf '%s' "$st"; return 0 ;;
    esac
    i=$((i + 1))
    sleep 0.1
  done
  return 1
}

report_epoch() { # <port>
  curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$1/api/report" 2>/dev/null | \
    python3 -c 'import json,sys; print(json.load(sys.stdin).get("time_epoch", 0))' 2>/dev/null
}

echo "== start server (GUARD_DATA=$DATA, port $MAIN) =="
start_srv "$MAIN" "$WORK/server-main.log" --roots "$ROOTS" --no-autoscan || {
  echo "FAIL: host server did not start"; exit 1;
}
MAIN_PID=$LAST_PID

echo "== auth: API key required on /api/* except auth/login/logout =="
KEY=$(sed -n 's/^api_key=//p' "$DATA/guard.ini" | tr -d '\r\n')
[ "${#KEY}" -eq 32 ] && pass "guard.ini auto-generated 32-hex api_key" || bad "api_key length (${#KEY})"

AUTHJ=$(curl -sS --max-time 5 "http://127.0.0.1:$MAIN/api/auth")
if python3 - "$AUTHJ" <<'PYA'
import json, sys
d = json.loads(sys.argv[1])
assert d["ok"] is True and d["auth_required"] is True and d["authenticated"] is False, d
PYA
then pass "GET /api/auth (public): auth_required=true, authenticated=false"; else bad "GET /api/auth"; fi

CODE=$(curl -sS --max-time 5 -o "$WORK/unauth.json" -w '%{http_code}' "http://127.0.0.1:$MAIN/api/status")
if [ "$CODE" = "401" ] && python3 - "$WORK/unauth.json" <<'PYB'
import json, sys
d = json.load(open(sys.argv[1])); assert d == {"ok": False, "error": "unauthorized"}, d
PYB
then pass "GET /api/status without key -> 401 unauthorized"; else bad "unauth status ($CODE)"; fi

CODE=$(curl -sS --max-time 5 -o "$WORK/badlogin.json" -w '%{http_code}' -H 'Content-Type: application/json' \
       -d '{"key":"00000000000000000000000000000000"}' "http://127.0.0.1:$MAIN/api/login")
[ "$CODE" = "401" ] && pass "POST /api/login wrong key -> 401" || bad "wrong login ($CODE)"

curl -sS --max-time 5 -D "$WORK/login.hdr" -o "$WORK/login.json" -c "$WORK/cj" \
  -H 'Content-Type: application/json' -d "{\"key\":\"$KEY\"}" "http://127.0.0.1:$MAIN/api/login" >/dev/null 2>&1
if grep -qi '^set-cookie: guard_session=' "$WORK/login.hdr" && grep -qi 'HttpOnly' "$WORK/login.hdr" && \
   grep -qi 'SameSite=Strict' "$WORK/login.hdr"; then
  pass "POST /api/login -> Set-Cookie guard_session (HttpOnly, SameSite=Strict)"
else
  bad "login cookie headers"
fi

CODE=$(curl -sS --max-time 5 -b "$WORK/cj" -o "$WORK/cookie.json" -w '%{http_code}' "http://127.0.0.1:$MAIN/api/rules")
if [ "$CODE" = "200" ] && python3 - "$WORK/cookie.json" <<'PYC'
import json, sys
d = json.load(open(sys.argv[1])); assert d["ok"] is True
PYC
then pass "session cookie authenticates GET /api/rules"; else bad "cookie auth ($CODE)"; fi

AUTHJ2=$(curl -sS --max-time 5 -b "$WORK/cj" "http://127.0.0.1:$MAIN/api/auth")
if python3 - "$AUTHJ2" <<'PY'
import json, sys
d = json.loads(sys.argv[1]); assert d["ok"] is True and d["authenticated"] is True, d
PY
then pass "GET /api/auth with session cookie -> authenticated=true"; else bad "auth with cookie"; fi

CODE=$(curl -sS --max-time 5 -o "$WORK/qkey.json" -w '%{http_code}' "http://127.0.0.1:$MAIN/api/rules?key=$KEY")
[ "$CODE" = "200" ] && pass "?key= query auth works for scripts" || bad "query key auth ($CODE)"

echo "== initial status =="
ST=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/status")
if python3 - "$ST" "$MAIN" "$ROOTS" <<'PY'
import json, sys
d = json.loads(sys.argv[1]); port = int(sys.argv[2]); roots = sys.argv[3].split(",")
assert d["ok"] is True and d["version"] == "1.4.1"
assert d["enabled"] is True and d["scanning"] is False
assert d["has_baseline"] is False and d["baseline_files"] == 0
assert d["last_scan"]["state"] == "never"
assert d["last_scan"]["files"] == 0 and d["last_scan"]["elapsed_ms"] == 0
assert d["can_baseline"] is False
assert d["port"] == port
assert d["roots"] == roots and len(d["roots"]) == 3
assert d["autoscan"]["enabled"] is False
assert d["baseline_sha256"] == "" and d["watch"]["enabled"] is False
assert d["gate"]["enabled"] is False and d["alert"]["seq"] == 0
PY
then pass "initial status: defaults, port, roots, watch/gate/alert fields"; else bad "initial status"; fi

echo "== api errors before any scan =="
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/baseline")
if [ "$CODE" = "409" ] && python3 - "$WORK/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is False and d["error"] == "scan first", d
PY
then pass "POST /api/baseline before scan -> 409 scan first"; else bad "baseline-before-scan ($CODE)"; fi

CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
       -d '{"enabled":"maybe"}' "http://127.0.0.1:$MAIN/api/enabled")
if [ "$CODE" = "400" ] && python3 - "$WORK/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is False and "error" in d
PY
then pass "POST /api/enabled invalid body -> 400"; else bad "invalid enabled body ($CODE)"; fi

echo "== first scan (no baseline) =="
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/scan")
if [ "$CODE" = "202" ] && python3 - "$WORK/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is True and d["started"] is True, d
PY
then pass "POST /api/scan -> 202 {started:true}"; else bad "scan start ($CODE)"; fi

ST=$(wait_scan "$MAIN" 100) || ST=""
if python3 - "$ST" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
ls = d["last_scan"]
assert d["scanning"] is False and d["can_baseline"] is True
assert ls["state"] == "done" and ls["error"] == "", ls
assert ls["files"] == 5 and ls["elapsed_ms"] >= 0, ls
assert d["has_baseline"] is False and d["baseline_files"] == 0
PY
then pass "first scan finished: state done, files=5 (3 roots + 2 configs)"; else bad "first scan wait: $ST"; fi

curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/report" > "$WORK/report1.json"
if python3 - "$WORK/report1.json" "$FIX" "$DATA" <<'PY'
import json, sys, hashlib, os
d = json.load(open(sys.argv[1])); fix = sys.argv[2]; data = sys.argv[3]
assert d["ok"] is True and d["has_baseline"] is False and d["note"] == "no baseline yet"
c = d["counts"]
assert c["added"] == 5 and c["changed"] == 0 and c["removed"] == 0, c
assert c["suspicious"] == 4 and c["files"] == 5, c
assert len(d["added"]) == 5 and not d["changed"] and not d["removed"]
added = {os.path.basename(e["path"]): e for e in d["added"]}
sha_a = hashlib.sha256(open(os.path.join(fix, "homebrew/a.txt"), "rb").read()).hexdigest()
sha_f = hashlib.sha256(open(os.path.join(fix, "homebrew/fake.elf"), "rb").read()).hexdigest()
assert added["a.txt"]["sha256"] == sha_a, added["a.txt"]
assert added["a.txt"]["flags"] == []
assert added["a.txt"]["change"] == "added"
assert added["fake.elf"]["sha256"] == sha_f and added["fake.elf"]["flags"] == ["elf"]
assert "elf" in added["data.bin"]["flags"]
assert added["fake.elf"]["big"] is False and added["fake.elf"]["edges"] is False
assert "ember" in added["fake.elf"] and 0.0 <= float(added["fake.elf"]["ember"]) <= 1.0, added["fake.elf"].get("ember")
assert "ember" not in added["a.txt"]
for cf in ("autoload.txt", "pldmgr_config.txt"):
    assert cf in added, (cf, sorted(added))
    assert added[cf]["flags"] == ["autoload-path", "config"], (cf, added[cf]["flags"])
sp = {os.path.basename(e["path"]) for e in d["suspicious"]}
assert sp == {"fake.elf", "data.bin", "autoload.txt", "pldmgr_config.txt"}, sp
assert all(e["change"] == "added" for e in d["suspicious"])
assert [os.path.basename(e["path"]) for e in d["added"]] == ["a.txt", "fake.elf", "data.bin", "autoload.txt", "pldmgr_config.txt"], [e["path"] for e in d["added"]]
assert json.load(open(os.path.join(data, "report.json"))) == d, "GET report != report.json"
PY
then pass "first report: added=5 (incl. 2 configs, flagged config), suspicious=4, sha256 vs hashlib"; else bad "first report"; fi

curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/history?limit=5" > "$WORK/history1.json"
if python3 - "$WORK/history1.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is True and d["count"] == 1 and len(d["history"]) == 1, d
h = d["history"][0]
assert h["origin"] == "manual" and h["files"] == 5, h
assert h["added"] == 5 and h["suspicious"] == 4 and h["gated"] == 0, h
assert len(h["time"]) >= 19 and h["epoch"] > 0 and h["elapsed_ms"] >= 0, h
PY
then pass "scan history: first scan recorded (origin, files, counts, time)"; else bad "scan history"; fi

echo "== baseline =="
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/base1.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/baseline")
if [ "$CODE" = "200" ] && python3 - "$WORK/base1.json" "$DATA" "$FIX" <<'PY'
import json, sys, os, hashlib, hmac
r = json.load(open(sys.argv[1])); data = sys.argv[2]; fix = sys.argv[3]
assert r["ok"] is True and r["files"] == 5 and r["time_epoch"] > 0, r
assert isinstance(r["time"], str) and len(r["time"]) >= 19
raw = open(os.path.join(data, "baseline.json"), "rb").read()
assert r["sha256"] == hashlib.sha256(raw).hexdigest(), (r.get("sha256"), len(raw))
assert r["hmac_algo"] == "HMAC-SHA256" and len(r["hmac"]) == 64, r
keypath = os.path.join(data, "hmac.key"); key = open(keypath).read().strip()
assert len(key) == 64 and (os.stat(keypath).st_mode & 0o777) == 0o600
msg = ("ps5guard-baseline-v1\n%s\n%d\n%d\n" % (r["sha256"], r["time_epoch"], r["files"])).encode()
assert r["hmac"] == hmac.new(key.encode(), msg, hashlib.sha256).hexdigest(), r
b = json.loads(raw)
assert isinstance(b["time"], str) and len(b["files"]) == 5
for e in b["files"]:
    assert {"path", "size", "mtime", "sha256", "cfg", "edges"} <= set(e), e
by = {os.path.basename(e["path"]): e for e in b["files"]}
sha_a = hashlib.sha256(open(os.path.join(fix, "homebrew/a.txt"), "rb").read()).hexdigest()
assert by["a.txt"]["sha256"] == sha_a
assert by["fake.elf"]["size"] == 8
assert by["autoload.txt"]["cfg"] == 1 and by["pldmgr_config.txt"]["cfg"] == 1
PY
then pass "POST /api/baseline -> 200 files=5 + sha256 == sha256(baseline.json); cfg entries; HMAC verified"; else bad "baseline create ($CODE)"; fi

ST=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/status")
if python3 - "$ST" "$WORK/base1.json" <<'PY'
import json, sys
d = json.loads(sys.argv[1]); r = json.load(open(sys.argv[2]))
assert d["has_baseline"] is True and d["baseline_files"] == 5
assert d["baseline_epoch"] == r["time_epoch"] and d["baseline_time"] == r["time"]
assert d["baseline_sha256"] == r["sha256"] and len(d["baseline_sha256"]) == 64
assert d["baseline_hmac"] == r["hmac"] and d["baseline_hmac_algo"] == "HMAC-SHA256"
assert d["can_baseline"] is True
PY
then pass "status after baseline: has_baseline, baseline_files=5, baseline_sha256, baseline_hmac"; else bad "status after baseline"; fi

echo "== enabled toggle persists in guard.ini =="
printf '\n# custom comment kept by ps5-guard\ncustom_key=keepme\n' >> "$DATA/guard.ini"
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/off.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
       -d '{"enabled":false}' "http://127.0.0.1:$MAIN/api/enabled")
ST=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/status")
if [ "$CODE" = "200" ] && python3 - "$WORK/off.json" "$ST" "$DATA/guard.ini" "$ROOTS" "$MAIN" <<'PY'
import json, re, sys
r = json.load(open(sys.argv[1])); st = json.loads(sys.argv[2]); ini = open(sys.argv[3]).read()
roots = sys.argv[4]; port = sys.argv[5]
assert r["ok"] is True and r["enabled"] is False and r["enabled_time"] > 0, r
assert st["enabled"] is False and st["enabled_time"] == r["enabled_time"]
assert re.search(r"^enabled=0$", ini, re.M), ini
assert re.search(r"^enabled_time=%d$" % r["enabled_time"], ini, re.M), ini
assert ("port=" + port) in ini and ("roots=" + roots) in ini, ini
assert "# custom comment kept by ps5-guard" in ini
assert re.search(r"^custom_key=keepme$", ini, re.M), ini
PY
then pass "POST /api/enabled false -> 200, status + guard.ini updated, other keys kept"; else bad "enabled false persistence ($CODE)"; fi

CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/on.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
       -d '{"enabled":true}' "http://127.0.0.1:$MAIN/api/enabled")
ST=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/status")
if [ "$CODE" = "200" ] && python3 - "$WORK/on.json" "$ST" "$DATA/guard.ini" <<'PY'
import json, re, sys
r = json.load(open(sys.argv[1])); st = json.loads(sys.argv[2]); ini = open(sys.argv[3]).read()
assert r["ok"] is True and r["enabled"] is True and r["enabled_time"] > 0, r
assert st["enabled"] is True
assert re.search(r"^enabled=1$", ini, re.M) and "custom_key=keepme" in ini
PY
then pass "POST /api/enabled true -> 200, guard.ini enabled=1"; else bad "enabled true persistence ($CODE)"; fi

echo "== autoload audit (GUARD_SYSROOT fixture) =="
curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/autoload" > "$WORK/autoload.json"
if python3 - "$WORK/autoload.json" "$SYS" <<'PY'
import json, sys, hashlib, os
d = json.load(open(sys.argv[1])); sysroot = sys.argv[2]
assert d["ok"] is True and len(d["time"]) >= 19, d.get("time")
assert d["meta"] == {"autoload_enabled": True, "autoload_delay": "3"}, d["meta"]
e = d["entries"]
assert [x["source"] for x in e] == ["pldmgr", "pldmgr", "onionhen", "etahen"], [x["source"] for x in e]
by = {(x["source"], x["id"]): x for x in e}
p = by[("pldmgr", "local/ps5switch")]
assert p["status"] == "present", p
assert p["path"] == sysroot + "/data/pldmgr/payloads/local/ps5switch", p["path"]
assert [f["name"] for f in p["files"]] == ["payload.elf", "sub/readme.txt"], [f["name"] for f in p["files"]]
f0 = p["files"][0]
assert f0["elf"] is True and f0["flags"] == [] and f0["size"] == 8, f0
sha = hashlib.sha256(open(os.path.join(sysroot, "data/pldmgr/payloads/local/ps5switch/payload.elf"), "rb").read()).hexdigest()
assert f0["sha256"] == sha, (f0["sha256"], sha)
assert p["files"][1]["elf"] is False and p["files"][1]["flags"] == []
m = by[("pldmgr", "repo/kstuff-ng@e8cce5d1")]
assert m["status"] == "missing" and m["files"] == [], m
assert m["path"].endswith("/data/pldmgr/payloads/repo/kstuff-ng@e8cce5d1"), m["path"]
o = by[("onionhen", "payloads")]
assert o["status"] == "present" and [f["name"] for f in o["files"]] == ["x.elf.auto_start"], o
assert o["files"][0]["elf"] is True and o["files"][0]["sha256"]
t = by[("etahen", "daemons")]
assert t["status"] == "present" and [f["name"] for f in t["files"]] == ["util.elf"], t
assert t["files"][0]["elf"] is True
assert ("etahen", "payloads") not in by
assert d["summary"] == {"entries": 4, "present": 3, "missing": 1, "files": 4, "unknown_elfs": 3}, d["summary"]
PY
then pass "GET /api/autoload: pldmgr present/missing, hashes, OnionHEN .auto_start, etaHEN daemons, summary"; else bad "autoload audit"; fi

curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/sysaudit" > "$WORK/sysaudit.json"
if python3 - "$WORK/sysaudit.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is True, d
t = {x["id"]: x for x in d["titles"]}
assert set(t) == {"PPSA90001", "PPSA90002", "PPSA90003"}, sorted(t)
one = t["PPSA90001"]
assert one["name"] == "Audit One" and one["content_id"] != "" and one["flags"] == ["duplicate-content-id"], one
two = t["PPSA90002"]
assert "version-mismatch" in two["flags"] and "duplicate-content-id" in two["flags"], two["flags"]
assert two["version"] == "1.000.000" and two["app_version"] == "1.000.100", two
three = t["PPSA90003"]
assert three["has_app"] is False, three
kinds = {(i["id"], i["kind"]) for i in d["issues"]}
assert ("PPSA90002", "version-mismatch") in kinds, kinds
assert ("PPSA90003", "app-missing") in kinds, kinds
assert sum(1 for _, k in kinds if k == "duplicate-content-id") >= 1, kinds
assert "PPSA90004" in d["unregistered"], d["unregistered"]
assert d["summary"]["titles"] == 3 and d["summary"]["unregistered"] >= 1, d["summary"]
assert isinstance(d["usb"]["found"], list) and isinstance(d["usb"]["roots"], list)
PY
then pass "GET /api/sysaudit: param.json version/content mismatch, duplicates, unregistered apps, USB list"; else bad "system audit"; fi

echo "== trust lists: first-run seed + /api/rules =="
SEED_GOOD=$(python3 - "$ROOT/rules/known_good.txt" <<'PY'
import re, sys
n = 0
for line in open(sys.argv[1], encoding="utf-8"):
    tok = line.strip().split()
    if tok and not tok[0].startswith("#") and re.fullmatch(r"[0-9a-f]{64}", tok[0]):
        n += 1
print(n)
PY
)
curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/rules" > "$WORK/rules.json"
if [ "$SEED_GOOD" -ge 4 ] && cmp -s "$DATA/rules/known_good.txt" "$ROOT/rules/known_good.txt" && \
   cmp -s "$DATA/rules/known_bad.txt" "$ROOT/rules/known_bad.txt" && \
   python3 - "$WORK/rules.json" "$SEED_GOOD" "$DATA" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); exp = int(sys.argv[2]); data = sys.argv[3]
assert d["ok"] is True and d["known_good"] == exp, (d["known_good"], exp)
assert d["known_good"] >= 4 and d["known_bad"] == 0, d
assert isinstance(d["updated"], str) and len(d["updated"]) >= 10, d["updated"]
assert d["paths"]["known_good"] == data + "/rules/known_good.txt", d["paths"]
assert d["paths"]["known_bad"] == data + "/rules/known_bad.txt", d["paths"]
assert d["local_good"] == 0 and d["local_bad"] == 0, d
assert d["paths"]["local_good"] == data + "/rules/local_good.txt", d["paths"]
assert d["files"]["local_good"] is None and d["files"]["local_bad"] is None
PY
then pass "seed rules written on first run; GET /api/rules counts ($SEED_GOOD known-good), local=0, updated, paths"; else bad "trust-list seed / rules API"; fi

echo "== change the filesystem + config + rules, second scan =="
printf '\177ELF\002\001\001\000' > "$FIX/payloads/new.elf"
printf 'more-bytes-appended\n' >> "$FIX/homebrew/fake.elf"
rm -f "$FIX/homebrew/sub/dir/data.bin"
printf 'AUTOLOAD_ENABLED=true\nAUTOLOAD_DELAY=4\n' > "$SYS/data/pldmgr/pldmgr_config.txt"
NEW_SHA=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$FIX/payloads/new.elf")
FAKE_SHA=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$FIX/homebrew/fake.elf")
mkdir -p "$DATA/rules"
printf '# known-bad test rule\n%s  new.elf\n' "$NEW_SHA" > "$DATA/rules/known_bad.txt"
printf '%s\n' "$FAKE_SHA" > "$DATA/rules/known_good.txt"

CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/scan")
[ "$CODE" = "202" ] && pass "second POST /api/scan -> 202" || bad "second scan start ($CODE)"

ST=$(wait_scan "$MAIN" 100) || ST=""
if python3 - "$ST" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
ls = d["last_scan"]
assert d["scanning"] is False and d["can_baseline"] is True
assert ls["state"] == "done" and ls["error"] == "", ls
assert ls["files"] == 5, ls
assert d["has_baseline"] is True and d["baseline_files"] == 5
PY
then pass "second scan finished: files=5, baseline still loaded"; else bad "second scan wait: $ST"; fi

curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/report" > "$WORK/report2.json"
if python3 - "$WORK/report2.json" "$DATA" "$NEW_SHA" "$FAKE_SHA" <<'PY'
import json, sys, os
d = json.load(open(sys.argv[1])); data = sys.argv[2]; new_sha = sys.argv[3]; fake_sha = sys.argv[4]
c = d["counts"]
assert c == {"added": 1, "changed": 2, "removed": 1, "suspicious": 3, "files": 5}, c
assert d["has_baseline"] is True and "note" not in d
assert d["files"] == 5 and len(d["added"]) == 1 and len(d["changed"]) == 2 and len(d["removed"]) == 1

a = d["added"][0]
assert a["path"].endswith("/payloads/new.elf") and a["change"] == "added", a
assert a["flags"] == ["elf", "autoload-path", "known-bad"], a["flags"]
assert a["sha256"] == new_sha

ch = {os.path.basename(e["path"]): e for e in d["changed"]}
assert set(ch) == {"fake.elf", "pldmgr_config.txt"}, sorted(ch)
f = ch["fake.elf"]
assert f["change"] == "changed" and f["flags"] == ["elf", "known-good"], f["flags"]
assert f["sha256"] == fake_sha and f["prev"]["sha256"] != f["sha256"]
assert f["prev"]["size"] == 8 and f["size"] > 8, f
pc = ch["pldmgr_config.txt"]
assert pc["change"] == "changed" and pc["flags"] == ["autoload-path", "config"], pc["flags"]
assert pc["sha256"] != pc["prev"]["sha256"] and pc["size"] == pc["prev"]["size"]

rm = d["removed"][0]
assert rm["path"].endswith("/sub/dir/data.bin") and rm["change"] == "removed", rm
assert "elf" in rm["flags"]

s = d["suspicious"]
assert [os.path.basename(e["path"]) for e in s] == ["new.elf", "pldmgr_config.txt", "fake.elf"], [e["path"] for e in s]
assert s[0]["change"] == "added" and s[0]["sha256"] == new_sha
assert "elf" in s[0]["flags"] and "autoload-path" in s[0]["flags"] and "known-bad" in s[0]["flags"]
assert s[1]["change"] == "changed" and s[1]["flags"] == ["autoload-path", "config"]
assert s[2]["change"] == "changed" and s[2]["sha256"] == fake_sha
assert "elf" in s[2]["flags"] and "known-good" in s[2]["flags"]
assert all("size" in e and "flags" in e and "path" in e for e in s)
assert all(not e["path"].endswith("data.bin") for e in s), "removed file must not be suspicious"

disk = json.load(open(os.path.join(data, "report.json")))
assert disk["counts"] == c and disk["suspicious"] == s
PY
then pass "report: added=1 changed=2 removed=1 suspicious=3 (config change flagged, known-bad first)"; else bad "second report"; fi

echo "== trust lists: reload after edits =="
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/reload.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/rules/reload")
if [ "$CODE" = "200" ] && python3 - "$WORK/reload.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is True and d["known_good"] == 1 and d["known_bad"] == 1, d
assert isinstance(d["updated"], str) and len(d["updated"]) >= 10, d["updated"]
PY
then pass "POST /api/rules/reload -> 200, re-reads edited rules (known_good=1, known_bad=1)"; else bad "rules reload ($CODE)"; fi

echo "== local trust accept (rules/local_good.txt) =="
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/trust.json" -w '%{http_code}' -H 'Content-Type: application/json' \
       -d "{\"sha256\":\"$FAKE_SHA\",\"verdict\":\"good\",\"name\":\"fake.elf\"}" -X POST "http://127.0.0.1:$MAIN/api/trust")
if [ "$CODE" = "200" ] && python3 - "$WORK/trust.json" "$DATA" "$FAKE_SHA" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); data = sys.argv[2]; sha = sys.argv[3]
assert d["ok"] is True and d["added"] is True and d["verdict"] == "good" and d["sha256"] == sha, d
txt = open(data + "/rules/local_good.txt").read()
assert sha in txt and "fake.elf" in txt, txt
PY
then pass "POST /api/trust -> writes rules/local_good.txt (added=true)"; else bad "trust add ($CODE)"; fi

CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/trust2.json" -w '%{http_code}' -H 'Content-Type: application/json' \
       -d "{\"sha256\":\"$FAKE_SHA\",\"verdict\":\"good\"}" -X POST "http://127.0.0.1:$MAIN/api/trust")
if [ "$CODE" = "200" ] && python3 - "$WORK/trust2.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); assert d["ok"] is True and d["added"] is False, d
PY
then pass "POST /api/trust duplicate -> added=false"; else bad "trust duplicate ($CODE)"; fi

curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/rules" > "$WORK/rules2.json"
if python3 - "$WORK/rules2.json" "$DATA" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); data = sys.argv[2]
assert d["known_good"] == 1 and d["local_good"] == 1 and d["local_bad"] == 0, d
assert d["files"]["local_good"]["exists"] is True, d["files"]
assert d["paths"]["local_good"] == data + "/rules/local_good.txt", d["paths"]
PY
then pass "GET /api/rules: local_good=1 reported (union stays 1)"; else bad "rules after trust"; fi

CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/badtrust.json" -w '%{http_code}' -H 'Content-Type: application/json' \
       -d '{"sha256":"not-a-hash","verdict":"good"}' -X POST "http://127.0.0.1:$MAIN/api/trust")
[ "$CODE" = "400" ] && pass "POST /api/trust invalid sha256 -> 400" || bad "trust invalid ($CODE)"

echo "== HTTP edge cases + embedded UI =="
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' "http://127.0.0.1:$MAIN/api/nope")
if [ "$CODE" = "404" ] && python3 - "$WORK/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is False and "error" in d
PY
then pass "unknown /api -> 404 JSON"; else bad "unknown api ($CODE)"; fi

CODE=$(curl -s -H "X-API-Key: $KEY" -o /dev/null -w '%{http_code}' "http://127.0.0.1:$MAIN/api/scan")
[ "$CODE" = "405" ] && pass "GET /api/scan -> 405" || bad "GET /api/scan ($CODE)"

curl -s -H "X-API-Key: $KEY" -I --max-time 5 "http://127.0.0.1:$MAIN/" > "$WORK/head.txt"
curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/" > "$WORK/index.html"
if python3 - "$WORK/head.txt" "$WORK/index.html" <<'PY'
import re, sys
head = open(sys.argv[1], encoding="utf-8", errors="replace").read()
body = open(sys.argv[2], encoding="utf-8").read()
assert head.startswith("HTTP/1.1 200"), head
assert "Content-Type: text/html; charset=utf-8" in head
m = re.search(r"Content-Length: (\d+)", head, re.I)
assert m and int(m.group(1)) == len(body.encode("utf-8")), (m.group(1) if m else None, len(body))
assert '<html lang="ar" dir="rtl" data-theme="gotham">' in body
assert "PS5 Guard" in body
for label in ("ON — الحماية شغّالة", "OFF — الحماية متوقفة",
              "الحماية متوقفة — الكونسول غير مراقب الآن",
              "افحص الآن", "تعيين كلقطة أساس", "وأكثر",
              "ملفات مشبوهة", "جديد", "معدّل", "محذوف", "مشبوه",
              "نشرة شرطة جوثام", "العزل", "الحماية المتقدمة",
              "بصمة اللقطة", "دخول محطة الحراسة", "اعتماد البصمة",
              "افحص المنافذ", "ملفات الإعدادات"):
    assert label in body, label
assert "https://" not in body and "http://" not in body and "<script src" not in body
assert '<link rel="icon" type="image/png" href="data:image/png;base64,' in body
assert "data:image/png;base64," in body.split("<body", 1)[1]
assert "bulletinText" in body and "loginOverlay" in body
PY
then pass "GET / serves RTL Arabic Gotham UI (embedded logo); HEAD length matches; no external assets"; else bad "UI / HEAD check"; fi

echo "== bilingual UI strings =="
if python3 - "$WORK/index.html" <<'PY'
import sys
body = open(sys.argv[1], encoding="utf-8").read()
for s in ("Protection is OFF", "Protection is ON", "الحماية متوقفة",
          "ON — protection is active", "OFF — protection is off",
          "Autoload", "الأوتولود", "Trust lists", "قواعد الثقة",
          "Known good", "موثوق", "known bad", "خبيث معروف",
          'data-lang="en"', "guard_lang", "navigator.language",
          "GCPD BULLETIN", "Gotham", "Guard station login",
          "Quarantine", "Advanced protection", "Anchor fingerprint",
          "Auto watch", "Autoload gate", "Local port check",
          "guard_anchor_v1", "guard_theme", "prefers-reduced-motion",
          "document.documentElement", "data-theme"):
    assert s in body, s
PY
then pass "embedded UI carries AR+EN Gotham/Clean text, anchor/theme keys, reduced-motion CSS"; else bad "bilingual UI strings"; fi

echo "== quarantine: move/list/restore, delete, path safety =="
QELF="$FIX/payloads/new.elf"
cp "$QELF" "$WORK/new.elf.bak"
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -H 'Content-Type: application/json' \
       -d "{\"path\":\"$QELF\"}" -X POST "http://127.0.0.1:$MAIN/api/quarantine")
if [ "$CODE" = "200" ] && [ ! -e "$QELF" ]; then pass "POST /api/quarantine moved new.elf out of payloads"; else bad "quarantine move ($CODE)"; fi
ST=$(wait_scan "$MAIN" 100) || ST=""
curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/quarantine" > "$WORK/q1.json"
QID=$(python3 - "$WORK/q1.json" "$QELF" "$NEW_SHA" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); path = sys.argv[2]; sha = sys.argv[3]
assert d["ok"] is True and d["count"] == 1, d
it = d["items"][0]
assert it["path"] == path and it["sha256"] == sha and it["reason"] == "manual", it
print(it["id"])
PY
) || QID=""
if [ -n "$QID" ]; then pass "GET /api/quarantine lists 1 item (path, sha256, reason, id)"; else bad "quarantine list"; fi
QDIR="$DATA/quarantine/$QID"
if [ -f "$QDIR/file" ] && [ -f "$QDIR/meta.json" ] && cmp -s "$QDIR/file" "$WORK/new.elf.bak"; then
  pass "quarantine entry stores meta.json + identical file bytes"
else
  bad "quarantine entry files"
fi

CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -H 'Content-Type: application/json' \
       -d "{\"id\":\"$QID\"}" -X POST "http://127.0.0.1:$MAIN/api/quarantine/restore")
if [ "$CODE" = "200" ] && [ -f "$QELF" ]; then pass "POST /api/quarantine/restore -> new.elf back in payloads"; else bad "quarantine restore ($CODE)"; fi
ST=$(wait_scan "$MAIN" 100) || ST=""
QCNT=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/quarantine" | python3 -c 'import json,sys; print(json.load(sys.stdin)["count"])')
[ "$QCNT" = "0" ] && pass "quarantine list is empty after restore" || bad "quarantine count after restore ($QCNT)"

printf 'q\n' > "$FIX/homebrew/qtest.bin"
curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -H 'Content-Type: application/json' \
  -d "{\"path\":\"$FIX/homebrew/qtest.bin\"}" -X POST "http://127.0.0.1:$MAIN/api/quarantine" > /dev/null
ST=$(wait_scan "$MAIN" 100) || ST=""
QID2=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/quarantine" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["items"][0]["id"] if d["count"]==1 and d["items"][0]["name"]=="qtest.bin" else "")')
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -H 'Content-Type: application/json' \
       -d "{\"id\":\"$QID2\"}" -X POST "http://127.0.0.1:$MAIN/api/quarantine/delete")
if [ "$CODE" = "200" ] && [ ! -e "$FIX/homebrew/qtest.bin" ] && [ ! -e "$DATA/quarantine/$QID2" ]; then
  pass "POST /api/quarantine/delete removes the entry permanently"
else
  bad "quarantine delete ($CODE)"
fi

CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -H 'Content-Type: application/json' \
       -d '{"path":"/etc/passwd"}' -X POST "http://127.0.0.1:$MAIN/api/quarantine")
if [ "$CODE" = "400" ] && python3 - "$WORK/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); assert d["ok"] is False and d["error"] == "path is outside the scan roots", d
PY
then pass "POST /api/quarantine rejects a path outside the scan roots -> 400"; else bad "quarantine path safety ($CODE)"; fi

echo "== autoload gate: new unverified payload is quarantined before the report =="
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/basepregate.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/baseline")
if [ "$CODE" = "200" ] && python3 - "$WORK/basepregate.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1])); assert r["ok"] is True and r["files"] == 5, r
PY
then pass "pre-gate baseline -> files=5"; else bad "pre-gate baseline ($CODE)"; fi

CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -H 'Content-Type: application/json' \
       -d '{"enabled":true}' -X POST "http://127.0.0.1:$MAIN/api/gate")
if [ "$CODE" = "200" ] && grep -q '^gate=1$' "$DATA/guard.ini"; then pass "POST /api/gate enabled=true -> 200 and gate=1 persisted"; else bad "gate toggle ($CODE)"; fi

hot_elf "$FIX/payloads/gated.elf"
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/scan")
ST=$(wait_scan "$MAIN" 100) || ST=""
curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/report" > "$WORK/report-gate.json"
if [ "$CODE" = "202" ] && [ ! -e "$FIX/payloads/gated.elf" ] && python3 - "$WORK/report-gate.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["files"] == 5, d["files"]
assert d["counts"] == {"added": 0, "changed": 0, "removed": 0, "suspicious": 0, "files": 5}, d["counts"]
g = d.get("gated", [])
assert len(g) == 1 and g[0]["path"].endswith("/payloads/gated.elf") and g[0]["id"], g
PY
then pass "gate scan: gated.elf quarantined, report counts clean, gated[] lists it"; else bad "gate scan report"; fi

curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/quarantine" > "$WORK/qgate.json"
if python3 - "$WORK/qgate.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["count"] == 1 and d["items"][0]["reason"] == "gate" and d["items"][0]["name"] == "gated.elf", d
PY
then pass "quarantine shows gated.elf with reason=gate"; else bad "gate quarantine entry"; fi

ST=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/status")
if python3 - "$ST" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["gate"]["enabled"] is True
assert d["alert"]["kind"] == "gate" and d["alert"]["seq"] >= 1 and d["alert"]["count"] == 1, d["alert"]
PY
then pass "status: gate enabled + alert raised (kind=gate)"; else bad "gate alert status"; fi

echo "== Brother Eye auto-trust: a benign ELF is trusted, not quarantined =="
printf '\177ELF\002\001\001\000benign' > "$FIX/payloads/benign.elf"
BSHA=$(sha256sum "$FIX/payloads/benign.elf" | cut -d' ' -f1)
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/scan")
ST=$(wait_scan "$MAIN" 100) || ST=""
curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$MAIN/api/report" > "$WORK/report-benign.json"
if [ "$CODE" = "202" ] && [ -f "$FIX/payloads/benign.elf" ] && python3 - "$WORK/report-benign.json" "$FIX/payloads/benign.elf" "$DATA/rules/local_good.txt" "$BSHA" <<'PY'
import json, sys, os
d = json.load(open(sys.argv[1])); p = sys.argv[2]
lg = open(sys.argv[3]).read(); sha = sys.argv[4]
assert os.path.exists(p), "gate quarantined a benign ELF"
assert sha in lg, "benign ELF was not added to local_good"
assert d["files"] == 6, d["files"]
ent = {x["path"]: x for x in d.get("added", [])}
assert p in ent and "known-good" in ent[p]["flags"], ent.get(p, {}).get("flags")
for f in d["findings"]:
    if f["id"] in ("PG-002", "PG-004"):
        assert all(it.get("path") != p for it in f["items"]), f["id"]
PY
then pass "gate auto-trust: benign ELF kept, added to local_good, no PG-002/PG-004"; else bad "gate auto-trust"; fi
rm -f "$FIX/payloads/benign.elf"
curl -s -o /dev/null -H "X-API-Key: $KEY" -X POST "http://127.0.0.1:$MAIN/api/scan"
wait_scan "$MAIN" 100 >/dev/null 2>&1 || true

echo "== localhost port probe =="
curl -s -H "X-API-Key: $KEY" --max-time 10 "http://127.0.0.1:$MAIN/api/ports" > "$WORK/ports.json"
if python3 - "$WORK/ports.json" "$MAIN" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); own = int(sys.argv[2])
assert d["ok"] is True and d["own_port"] == own, d.get("own_port")
assert d["scanned"] > 40, d["scanned"]
o = {x["port"]: x for x in d["open"]}
assert own in o and o[own]["expected"] is True, d["open"]
assert all(p not in d["unexpected"] for p in o if o[p]["expected"])
PY
then pass "GET /api/ports: own port detected open+expected, scanned>40"; else bad "port probe"; fi

echo "== port fallback (MAIN busy -> FALLBACK) =="
GUARD_DATA="$DATA" GUARD_SYSROOT="$SYS" "$BIN" --port "$MAIN" --bind 127.0.0.1 --no-autoscan --roots "$ROOTS" \
  > "$WORK/server-fallback.log" 2>&1 &
FB_PID=$!
PIDS="$PIDS $FB_PID"
sleep 0.8
FB=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$FALLBACK/api/status")
if python3 - "$FB" "$FALLBACK" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d["port"] == int(sys.argv[2]), d["port"]
PY
then
  if grep -q "port $MAIN busy, using $FALLBACK" "$WORK/server-fallback.log"; then
    pass "second instance walked forward $MAIN -> $FALLBACK"
  else
    bad "port fallback log line missing"
  fi
else
  bad "port fallback: no status on $FALLBACK"
fi
kill "$FB_PID" 2>/dev/null

echo "== re-baseline then auto-scan on startup =="
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/base2.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/baseline")
if [ "$CODE" = "200" ] && python3 - "$WORK/base2.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["ok"] is True and r["files"] == 5 and r["time_epoch"] > 0
PY
then
  REBASE_EPOCH=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["time_epoch"])' "$WORK/base2.json")
  pass "re-baseline after changes -> 200, files=5"
else
  REBASE_EPOCH=0
  bad "re-baseline ($CODE)"
fi
PREV_EPOCH=$(report_epoch "$MAIN")
kill "$MAIN_PID" 2>/dev/null
sleep 0.25

if start_srv "$AUTO" "$WORK/server-auto.log" --roots "$ROOTS" --autoscan-delay-ms 300; then
  AUTO_PID=$LAST_PID
  NEW_EP=""
  i=0
  while [ "$i" -lt 80 ]; do
    NEW_EP=$(report_epoch "$AUTO")
    if [ -n "$NEW_EP" ] && [ "$NEW_EP" -gt "$PREV_EPOCH" ] 2>/dev/null; then break; fi
    i=$((i + 1))
    sleep 0.1
  done
  ST=$(wait_scan "$AUTO" 50) || ST=""
  curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$AUTO/api/report" > "$WORK/report-auto.json"
  if [ -n "$NEW_EP" ] && [ "$NEW_EP" -gt "$PREV_EPOCH" ] 2>/dev/null && python3 - "$WORK/report-auto.json" "$ST" "$REBASE_EPOCH" "$PREV_EPOCH" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); st = json.loads(sys.argv[2])
base_epoch = int(sys.argv[3]); prev = int(sys.argv[4])
assert d["has_baseline"] is True and d["baseline_epoch"] == base_epoch
assert d["time_epoch"] > prev, (d["time_epoch"], prev)
c = d["counts"]
assert c == {"added": 0, "changed": 0, "removed": 0, "suspicious": 0, "files": 5}, c
assert st["scanning"] is False and st["last_scan"]["state"] == "done"
assert st["last_scan"]["time_epoch"] == d["time_epoch"]
assert st["can_baseline"] is True
PY
  then
    grep -q "auto-scan started" "$WORK/server-auto.log" && \
      pass "enabled=1 + baseline: startup auto-scan ran, diff vs new baseline is clean" || \
      pass "enabled=1 + baseline: startup auto-scan ran (clean diff)"
  else
    bad "auto-scan on startup did not produce the expected report"
  fi
else
  bad "auto-scan server did not start"
fi

echo "== enabled=0: no auto-scan; manual scan still works =="
CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
       -d '{"enabled":false}' "http://127.0.0.1:$AUTO/api/enabled")
[ "$CODE" = "200" ] && pass "toggle enabled=false on auto server" || bad "toggle off before restart ($CODE)"
AUTO_EP=$(report_epoch "$AUTO")
kill "$AUTO_PID" 2>/dev/null
sleep 0.25

if start_srv "$OFF" "$WORK/server-off.log" --roots "$ROOTS" --autoscan-delay-ms 200 --watch-interval 1; then
  OFF_PID=$LAST_PID
  sleep 1.3
  OFF_EP=$(report_epoch "$OFF")
  ST=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$OFF/api/status")
  if [ "$OFF_EP" = "$AUTO_EP" ] && python3 - "$ST" "$AUTO_EP" <<'PY'
import json, sys
d = json.loads(sys.argv[1]); auto_ep = int(sys.argv[2])
assert d["enabled"] is False
assert d["has_baseline"] is True
assert d["scanning"] is False
assert d["last_scan"]["time_epoch"] == auto_ep, (d["last_scan"]["time_epoch"], auto_ep)
PY
  then
    if grep -q "auto-scan started" "$WORK/server-off.log"; then
      bad "disabled server auto-scanned anyway"
    else
      pass "enabled=0: no startup auto-scan after 1.3s (report epoch unchanged)"
    fi
  else
    bad "enabled=0: unexpected auto-scan behaviour"
  fi

  CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$OFF/api/scan")
  [ "$CODE" = "202" ] && pass "manual POST /api/scan while disabled -> 202" || bad "manual scan while disabled ($CODE)"
  ST=$(wait_scan "$OFF" 100) || ST=""
  MAN_EP=$(report_epoch "$OFF")
  curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$OFF/api/report" > "$WORK/report-off.json"
  if python3 - "$ST" "$WORK/report-off.json" "$AUTO_EP" "$OFF" <<'PY'
import json, sys
st = json.loads(sys.argv[1]); rep = json.load(open(sys.argv[2]))
auto_ep = int(sys.argv[3]); port = int(sys.argv[4])
assert st["enabled"] is False, "enabled must stay false"
assert st["scanning"] is False and st["last_scan"]["state"] == "done"
assert st["last_scan"]["time_epoch"] > auto_ep, (st["last_scan"]["time_epoch"], auto_ep)
assert st["last_scan"]["files"] == 5
assert st["port"] == port
assert rep["time_epoch"] > auto_ep
c = rep["counts"]
assert c == {"added": 0, "changed": 0, "removed": 0, "suspicious": 0, "files": 5}, c
PY
  then pass "disabled server manual scan completes; state stays enabled=false"; else bad "manual scan while disabled report"; fi

  echo "== big file (>1 GiB): edges hash (first 16 MiB + last 16 MiB) =="
  python3 - "$FIX/homebrew/huge.bin" <<'PY'
import sys
f = open(sys.argv[1], "wb")
f.truncate(1024 * 1024 * 1024 + 1)   # sparse 1 GiB + 1 byte file, no disk use
f.close()
PY
  CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$OFF/api/scan")
  ST=$(wait_scan "$OFF" 100) || ST=""
  curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$OFF/api/report" > "$WORK/report-big.json"
  if [ "$CODE" = "202" ] && python3 - "$WORK/report-big.json" "$ST" <<'PY'
import json, sys, hashlib
d = json.load(open(sys.argv[1])); st = json.loads(sys.argv[2])
assert d["files"] == 6, d["files"]
c = d["counts"]
assert c == {"added": 1, "changed": 0, "removed": 0, "suspicious": 1, "files": 6}, c
a = d["added"][0]
assert a["path"].endswith("/homebrew/huge.bin"), a["path"]
assert a["big"] is True and a["edges"] is True, a
assert a["size"] == 1024 * 1024 * 1024 + 1, a["size"]
assert "elf" in a["flags"]
h = hashlib.sha256(); z = bytes(16 * 1024 * 1024); h.update(z); h.update(z)
assert a["sha256"] == h.hexdigest(), a["sha256"]
assert d["suspicious"][0]["path"].endswith("/homebrew/huge.bin")
assert 32 * 1024 * 1024 <= d["bytes_hashed"] < 40 * 1024 * 1024, d["bytes_hashed"]
assert st["scanning"] is False and st["last_scan"]["state"] == "done"
assert st["last_scan"]["files"] == 6
PY
  then pass "big file (>1 GiB): big=true edges=true, sha256=first16M+last16M, ~32 MiB read"; else bad "big file handling"; fi

  echo "== watch mode: stat-only change detection triggers a scan + alert =="
  CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -H 'Content-Type: application/json' \
         -d '{"enabled":true}' -X POST "http://127.0.0.1:$OFF/api/enabled")
  [ "$CODE" = "200" ] || bad "re-enable protection for watch test ($CODE)"
  CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -H 'Content-Type: application/json' \
         -d '{"enabled":true}' -X POST "http://127.0.0.1:$OFF/api/watch")
  if [ "$CODE" = "200" ] && grep -q '^watch=1$' "$DATA/guard.ini"; then pass "POST /api/watch enabled=true -> 200 and watch=1 persisted"; else bad "watch toggle ($CODE)"; fi

  # The first tick sees huge.bin vs the baseline and runs a scan; wait for it.
  i=0; T1=""
  while [ "$i" -lt 40 ]; do
    ST=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$OFF/api/status")
    T1=$(printf '%s' "$ST" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["watch"]["triggers"] if not d["scanning"] else -1)' 2>/dev/null)
    [ -n "$T1" ] && [ "$T1" -ge 1 ] 2>/dev/null && break
    i=$((i + 1)); sleep 0.25
  done
  printf 'watch\n' > "$FIX/homebrew/watch-new.txt"
  i=0; T2=""
  while [ "$i" -lt 60 ]; do
    ST=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$OFF/api/status")
    T2=$(printf '%s' "$ST" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["watch"]["triggers"] if not d["scanning"] else -1)' 2>/dev/null)
    [ -n "$T2" ] && [ "$T2" -gt "$T1" ] 2>/dev/null && break
    i=$((i + 1)); sleep 0.25
  done
  curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$OFF/api/report" > "$WORK/report-watch.json"
  if python3 - "$ST" "$WORK/report-watch.json" "$T1" <<'PY'
import json, sys, os
st = json.loads(sys.argv[1]); rep = json.load(open(sys.argv[2])); t1 = int(sys.argv[3])
w = st["watch"]
assert w["enabled"] is True and w["interval_s"] == 1, w
assert w["triggers"] > t1 >= 1, (w["triggers"], t1)
assert w["last_result"] == "changed" and w["last_changed"] >= 1, w
assert st["scanning"] is False
assert st["alert"]["seq"] >= 1 and st["alert"]["kind"] in ("suspicious", "changes"), st["alert"]
names = [os.path.basename(e["path"]) for e in rep["added"]]
assert "watch-new.txt" in names and "huge.bin" in names, names
PY
  then pass "watch: interval 1s, new file triggered scan #$((T2)) and a live alert"; else bad "watch mode (T1=$T1 T2=$T2)"; fi

  CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -H 'Content-Type: application/json' \
         -d '{"enabled":false}' -X POST "http://127.0.0.1:$OFF/api/watch")
  ST=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$OFF/api/status")
  if [ "$CODE" = "200" ] && printf '%s' "$ST" | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["watch"]["enabled"] is False' 2>/dev/null; then
    pass "POST /api/watch enabled=false -> watch stops"
  else
    bad "watch disable ($CODE)"
  fi
  kill "$OFF_PID" 2>/dev/null
else
  bad "disabled server did not start"
fi

echo "== known-bad name patterns (rules/known_bad_names.txt) =="
NAME_PORT=$((PORT + 6))
NFIX="$WORK/namefix"; NDATA2="$WORK/namedata"
mkdir -p "$NFIX"
printf '\177ELF\002\001\001\000' > "$NFIX/GoldHEN_v2.0.1b.bin"
printf 'safe\n' > "$NFIX/readme.txt"
if start_srv "$NAME_PORT" "$WORK/server-name.log" --data "$NDATA2" --roots "$NFIX" --config-paths "" --no-auth --no-autoscan; then
  NAME_PID=$LAST_PID
  CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$NAME_PORT/api/scan")
  ST=$(wait_scan "$NAME_PORT" 100) || ST=""
  curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$NAME_PORT/api/report" > "$WORK/report-name.json"
  curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$NAME_PORT/api/rules" > "$WORK/rules-name.json"
  if [ "$CODE" = "202" ] && python3 - "$WORK/report-name.json" "$WORK/rules-name.json" "$NDATA2" "$ROOT/rules/known_bad_names.txt" <<'PY'
import json, sys, os
d = json.load(open(sys.argv[1])); r = json.load(open(sys.argv[2]))
data = sys.argv[3]; seed = sys.argv[4]
assert d["files"] == 2, d["files"]
assert len(d["suspicious"]) == 1, d["suspicious"]
hit = d["suspicious"][0]
assert hit["path"].endswith("GoldHEN_v2.0.1b.bin"), hit
assert "known-bad" in hit["flags"] and "elf" in hit["flags"], hit["flags"]
added = {os.path.basename(e["path"]): e for e in d["added"]}
assert added["readme.txt"]["flags"] == [], added["readme.txt"]
assert r["known_bad_names"] >= 3, r
assert r["paths"]["known_bad_names"] == data + "/rules/known_bad_names.txt", r["paths"]
assert r["files"]["known_bad_names"]["exists"] is True
assert open(data + "/rules/known_bad_names.txt").read() == open(seed).read()
PY
  then pass "known_bad_names: seeded patterns flag GoldHEN_v2.0.1b.bin as known-bad, clean file untouched"
  else bad "known-bad name patterns"; fi
  kill "$NAME_PID" 2>/dev/null
else
  bad "name-rule server did not start"
fi

echo "== deep ELF inspection (Aho-Corasick + entropy + imports) =="
ELFFIX="$WORK/elffix"; ELFDATA="$WORK/elfdata"
mkdir -p "$ELFFIX"
python3 - "$ELFFIX" <<'PYELF'
import struct, sys, os, random

def mkelf(path, wx, data, imports, text):
    ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    phoff = 64
    phentsize, phnum = 56, 1
    shoff_pos = 0x80
    out = bytearray(shoff_pos)
    strtab = b"\x00"
    offs = []
    for n in imports:
        offs.append(len(strtab))
        strtab += n.encode() + b"\x00"
    dynsym = b""
    for o in offs:
        dynsym += struct.pack("<IBBHQQ", o, 0, 0, 0, 0, 0)
    text_off = 0x1000
    data_off = (text_off + len(text) + 15) & ~15
    str_off = (data_off + len(data) + 15) & ~15
    sym_off = (str_off + len(strtab) + 15) & ~15
    sh_off = (sym_off + len(dynsym) + 15) & ~15
    total = sh_off + 5 * 64
    out.extend(b"\x00" * (total - len(out)))
    out[text_off:text_off + len(text)] = text
    out[data_off:data_off + len(data)] = data
    out[str_off:str_off + len(strtab)] = strtab
    out[sym_off:sym_off + len(dynsym)] = dynsym
    flags = 7 if wx else 5
    struct.pack_into("<IIQQQQQQ", out, phoff, 1, flags, data_off, 0, 0,
                     len(data), len(data), 0x1000)
    shdrs = [
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", 0, 1, 6, 0, text_off, len(text), 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", 0, 1, 3, 0, data_off, len(data), 0, 0, 16, 0),
        struct.pack("<IIQQQQIIQQ", 0, 3, 2, 0, str_off, len(strtab), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", 0, 11, 2, 0, sym_off, len(dynsym), 3, 0, 8, 24),
    ]
    for i, sh in enumerate(shdrs):
        out[sh_off + i * 64:sh_off + (i + 1) * 64] = sh
    struct.pack_into("<16sHHIQQQIHHHHHH", out, 0, ident, 3, 62, 1, 0,
                     phoff, sh_off, 0, 64, phentsize, phnum, 64, len(shdrs), 0)
    with open(path, "wb") as f:
        f.write(out)

mkelf(os.path.join(sys.argv[1], "benign.elf"), False, b"A" * 4096,
      ["puts", "malloc"], b"\x90" * 64 + b"just a normal tool\x00")
random.seed(7)
mkelf(os.path.join(sys.argv[1], "risky.elf"), True,
      bytes(random.getrandbits(8) for _ in range(4096)),
      ["socket", "sceKernelLoadStartModule", "system"],
      b"\x90" * 32 + b"/data/x\x00curl\x00")
PYELF
ELF_PORT=$((PORT + 7))
if start_srv "$ELF_PORT" "$WORK/server-elf.log" --data "$ELFDATA" --roots "$ELFFIX" --config-paths "" --no-auth --no-autoscan; then
  ELF_PID=$LAST_PID
  CODE=$(curl -s -H "X-API-Key: $KEY" -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$ELF_PORT/api/scan")
  ST=$(wait_scan "$ELF_PORT" 100) || ST=""
  curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$ELF_PORT/api/report" > "$WORK/report-elf.json"
  if [ "$CODE" = "202" ] && python3 - "$WORK/report-elf.json" <<'PYELF'
import json, os, sys
d = json.load(open(sys.argv[1]))
assert d["files"] == 2, d["files"]
entries = {os.path.basename(e["path"]): e for e in d["suspicious"] + d["added"]}
b = entries["benign.elf"]
r = entries["risky.elf"]
assert "elf" in b["flags"], b["flags"]
assert b["elf"]["wx"] is False and b["elf"]["high_sec"] is False, b["elf"]
assert b["elf"]["score"] < 4 and "elf-risk" not in b["flags"], b["elf"]
assert r["elf"]["wx"] is True and r["elf"]["high_sec"] is True, r["elf"]
assert r["elf"]["score"] >= 6, r["elf"]
assert r["elf"]["imports"] == 3, r["elf"]
assert "net" in r["elf"]["cats"] and "exec" in r["elf"]["cats"], r["elf"]["cats"]
assert "socket" in r["elf"]["strings"], r["elf"]["strings"]
assert r["elf"]["entropy_max"] > 7.2, r["elf"]["entropy_max"]
assert "elf-risk" in r["flags"], r["flags"]
PYELF
  then pass "deep ELF: risky.elf flagged (wx, high entropy, imports, strings), benign.elf clean"
  else bad "deep ELF analysis"; fi
  kill "$ELF_PID" 2>/dev/null
else
  bad "ELF server did not start"
fi

echo "== fast boot gate (before any scan starts) =="
GGFIX="$WORK/bootgate/root/payloads"; GGDATA="$WORK/bootgate/data"
mkdir -p "$GGFIX"
printf '\177ELF\002\001\001\000' > "$GGFIX/old.elf"
if start_srv "$ELF_PORT" "$WORK/server-bg1.log" --data "$GGDATA" --roots "$GGFIX" --config-paths "" --no-auth --no-autoscan; then
  BG_PID=$LAST_PID
  curl -s -H "X-API-Key: $KEY" -o /dev/null -X POST "http://127.0.0.1:$ELF_PORT/api/scan"
  wait_scan "$ELF_PORT" 100 >/dev/null 2>&1 || true
  CODEB=$(curl -s -H "X-API-Key: $KEY" -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$ELF_PORT/api/baseline")
  kill "$BG_PID" 2>/dev/null
  wait "$BG_PID" 2>/dev/null
  hot_elf "$GGFIX/new.elf"
  sed -i 's/^gate=0$/gate=1/' "$GGDATA/guard.ini"
  if [ "$CODEB" = "200" ] && start_srv "$ELF_PORT" "$WORK/server-bg2.log" --data "$GGDATA" --roots "$GGFIX" --config-paths "" --no-auth --no-autoscan; then
    BG_PID=$LAST_PID
    curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$ELF_PORT/api/quarantine" > "$WORK/bootgate-q.json"
    ST=$(curl -s -H "X-API-Key: $KEY" --max-time 5 "http://127.0.0.1:$ELF_PORT/api/status")
    if python3 - "$WORK/bootgate-q.json" "$ST" "$GGFIX" <<'PY'
import json, os, sys
q = json.load(open(sys.argv[1])); st = json.loads(sys.argv[2]); fix = sys.argv[3]
assert q["count"] == 1, q
it = q["items"][0]
assert it["name"] == "new.elf" and it["reason"] == "gate", it
assert not os.path.exists(os.path.join(fix, "new.elf")), "gate did not move new.elf"
assert os.path.exists(os.path.join(fix, "old.elf")), "gate touched the baseline file"
assert st["gate"]["enabled"] is True
assert st["alert"]["kind"] == "gate" and st["alert"]["count"] == 1, st["alert"]
assert st["scanning"] is False, st["scanning"]
PY
    then pass "boot gate: new untrusted autoload ELF quarantined at startup before any scan"
    else bad "boot gate"; fi
    kill "$BG_PID" 2>/dev/null
  else
    bad "boot gate second server did not start"
  fi
else
  bad "boot gate first server did not start"
fi

echo
echo "== findings layer (v1.1) =="
FDFIX="$WORK/findings/fix"; FDATA="$WORK/findings/data"; FCFG="$SYS/fcfg"
mkdir -p "$FDFIX/payloads" "$FDFIX/homebrew" "$FCFG"
mkdir -p "$FDATA"; cp "$ROOT/build/ember263.bin" "$FDATA/ember263.bin" 2>/dev/null || true
printf 'stable\n' > "$FDFIX/homebrew/tool.txt"
printf '\177ELF\002\001\001\000' > "$FDFIX/payloads/old.elf"
printf 'local/old\n' > "$FCFG/autoload.txt"
printf 'mode=1\n' > "$FCFG/other.ini"
sleep 0.3
if start_srv "$ELF_PORT" "$WORK/server-find.log" --data "$FDATA" --roots "$FDFIX" --config-paths "/fcfg/autoload.txt,/fcfg/other.ini" --no-auth --no-autoscan; then
  FIND_PID=$LAST_PID
  curl -s -o /dev/null -X POST "http://127.0.0.1:$ELF_PORT/api/scan"
  wait_scan "$ELF_PORT" 100 >/dev/null 2>&1 || true
  curl -s --max-time 5 "http://127.0.0.1:$ELF_PORT/api/report" > "$WORK/report-find0.json"
  if python3 - "$WORK/report-find0.json" <<'PYF'
import json, sys
d = json.load(open(sys.argv[1]))
fs = d["findings_summary"]
assert fs == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 1, "total": 1}, fs
assert len(d["findings"]) == 1 and d["findings"][0]["id"] == "PG-017", d["findings"]
f = d["findings"][0]
assert f["severity"] == "info" and f["category"] == "hygiene"
assert f["title"]["en"] and f["title"]["ar"] and f["what"]["en"] and f["why"]["ar"]
PYF
  then pass "findings: scan without baseline reports only PG-017 info"; else bad "findings no-baseline"; fi

  CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$ELF_PORT/api/baseline")
  [ "$CODE" = "200" ] && pass "findings: baseline set for the change fixture" || bad "findings baseline ($CODE)"

  printf '\177ELF\002\001\001\000\001' > "$FDFIX/payloads/new.elf"
  printf '#!/bin/sh\necho hi\n' > "$FDFIX/payloads/new.sh"
  printf 'local/old\nlocal/new\n' > "$FCFG/autoload.txt"
  printf 'mode=2\n' > "$FCFG/other.ini"
  printf 'not an elf\n' > "$FDFIX/homebrew/masq.elf"
  printf '\177ELF\002\001\001\000' > "$FDFIX/homebrew/GoldHEN_v2.0.1b.bin"
  cp "$ELFFIX/risky.elf" "$FDFIX/homebrew/risky.elf"
  { printf '\177ELF\002\001\001\000'; python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(256))*16)'; } > "$FDFIX/homebrew/hot.elf"

  curl -s -o /dev/null -X POST "http://127.0.0.1:$ELF_PORT/api/scan"
  wait_scan "$ELF_PORT" 100 >/dev/null 2>&1 || true
  curl -s --max-time 5 "http://127.0.0.1:$ELF_PORT/api/report" > "$WORK/report-find1.json"
  if python3 - "$WORK/report-find1.json" <<'PYG'
import json, sys
d = json.load(open(sys.argv[1]))
f = {x["id"]: x for x in d["findings"]}
fs = d["findings_summary"]
for want in ("PG-001", "PG-002", "PG-005", "PG-006", "PG-008", "PG-009", "PG-012", "PG-016", "PG-018"):
    assert want in f, (want, sorted(f))
assert f["PG-018"]["severity"] == "high" and f["PG-018"]["count"] == 1, f["PG-018"]["count"]
assert f["PG-018"]["items"][0]["path"].endswith("/homebrew/hot.elf"), f["PG-018"]["items"][0]["path"]
assert float(f["PG-018"]["items"][0]["ember"]) >= 0.90, f["PG-018"]["items"][0].get("ember")
assert f["PG-001"]["severity"] == "critical" and f["PG-001"]["count"] == 1, f["PG-001"]["count"]
assert f["PG-002"]["severity"] == "high" and f["PG-002"]["count"] == 1, f["PG-002"]["count"]
assert f["PG-005"]["count"] == 1 and f["PG-008"]["count"] == 1
assert f["PG-006"]["count"] == 1 and f["PG-006"]["category"] == "persistence"
assert f["PG-009"]["count"] >= 1 and f["PG-012"]["count"] >= 1
assert f["PG-016"]["count"] >= 1
ranks = [x["rank"] for x in d["findings"]]
assert ranks == sorted(ranks, reverse=True), ranks
assert fs["critical"] == 1 and fs["total"] == len(d["findings"])
for x in d["findings"]:
    assert x["items"], x["id"]
    for lang in ("en", "ar"):
        assert x["title"][lang] and x["what"][lang] and x["why"][lang] and x["check"][lang], (x["id"], lang)
item = f["PG-002"]["items"][0]
assert item["path"].endswith("/payloads/new.elf") and item["change"] == "added", item
assert "elf" in item["flags"] and "autoload-path" in item["flags"]
assert f["PG-001"]["items"][0]["path"].endswith("GoldHEN_v2.0.1b.bin")
PYG
  then pass "findings: PG-001/002/005/006/008/009/012/016/018 fire, severity ordered, bilingual, evidence attached"; else bad "findings catalog match"; fi

  CODE=$(curl -s -o /dev/null -w '%{http_code}' -X POST "http://127.0.0.1:$ELF_PORT/api/baseline")
  [ "$CODE" = "200" ] && pass "findings: re-baseline after reviewing the changes" || bad "findings rebaseline ($CODE)"

  CODE=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"enabled":true}' -X POST "http://127.0.0.1:$ELF_PORT/api/gate")
  hot_elf "$FDFIX/payloads/gated.elf"
  curl -s -o /dev/null -X POST "http://127.0.0.1:$ELF_PORT/api/scan"
  wait_scan "$ELF_PORT" 100 >/dev/null 2>&1 || true
  curl -s --max-time 5 "http://127.0.0.1:$ELF_PORT/api/report" > "$WORK/report-find2.json"
  if [ "$CODE" = "200" ] && python3 - "$WORK/report-find2.json" <<'PYH'
import json, sys
d = json.load(open(sys.argv[1]))
f = {x["id"]: x for x in d["findings"]}
assert "PG-004" in f, sorted(f)
g = f["PG-004"]
assert g["severity"] == "high" and g["count"] == 1, g["count"]
it = g["items"][0]
assert it["path"].endswith("/payloads/gated.elf") and it["change"] == "gated" and it["qid"], it
PYH
  then pass "findings: gate quarantine raises PG-004 with a gated evidence item"; else bad "findings gate rule"; fi

  echo "== scheduled scans (v1.1) =="
  CODE=$(curl -s -o "$WORK/sched.json" -w '%{http_code}' -H 'Content-Type: application/json' -d '{"interval_s":2}' -X POST "http://127.0.0.1:$ELF_PORT/api/schedule")
  ST=$(curl -s --max-time 5 "http://127.0.0.1:$ELF_PORT/api/status")
  if [ "$CODE" = "200" ] && grep -q '^scan_interval=2$' "$FDATA/guard.ini" && python3 - "$WORK/sched.json" "$ST" <<'PYI'
import json, sys
j = json.load(open(sys.argv[1])); st = json.loads(sys.argv[2])
assert j["ok"] is True and j["interval_s"] == 2, j
assert st["schedule"]["interval_s"] == 2, st["schedule"]
assert st["schedule"]["runs"] == 0
PYI
  then pass "schedule: POST /api/schedule -> scan_interval=2 persisted + exposed in status"; else bad "schedule set"; fi

  SCHED_OK=0; i=0
  while [ "$i" -lt 60 ]; do
    if curl -s --max-time 5 "http://127.0.0.1:$ELF_PORT/api/history?limit=5" | python3 -c 'import json,sys; h=json.load(sys.stdin).get("history",[]); sys.exit(0 if any(x.get("origin")=="sched" for x in h) else 1)' 2>/dev/null; then
      SCHED_OK=1; break
    fi
    i=$((i + 1)); sleep 0.2
  done
  [ "$SCHED_OK" = "1" ] && pass "schedule: periodic scan ran by itself (origin sched in history)" || bad "schedule tick"

  ST=$(curl -s --max-time 5 "http://127.0.0.1:$ELF_PORT/api/status")
  if python3 - "$ST" <<'PYJ'
import json, sys
st = json.loads(sys.argv[1]); sc = st["schedule"]
assert sc["runs"] >= 1 and sc["last_epoch"] > 0, sc
PYJ
  then pass "schedule: status counts runs and last run epoch"; else bad "schedule status counters"; fi

  CODE=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"interval_s":0}' -X POST "http://127.0.0.1:$ELF_PORT/api/schedule")
  ST=$(curl -s --max-time 5 "http://127.0.0.1:$ELF_PORT/api/status")
  if [ "$CODE" = "200" ] && grep -q '^scan_interval=0$' "$FDATA/guard.ini" && python3 - "$ST" <<'PYK'
import json, sys
d = json.loads(sys.argv[1]); assert d["schedule"]["interval_s"] == 0
PYK
  then pass "schedule: interval_s=0 disables and persists"; else bad "schedule off"; fi

  CODE=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"interval_s":999999}' -X POST "http://127.0.0.1:$ELF_PORT/api/schedule")
  [ "$CODE" = "400" ] && pass "schedule: out-of-range interval rejected 400" || bad "schedule range ($CODE)"
  CODE=$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"interval_s":"x"}' -X POST "http://127.0.0.1:$ELF_PORT/api/schedule")
  [ "$CODE" = "400" ] && pass "schedule: non-integer interval rejected 400" || bad "schedule bad body ($CODE)"
  CODE=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$ELF_PORT/api/schedule")
  [ "$CODE" = "405" ] && pass "schedule: GET /api/schedule -> 405" || bad "schedule method ($CODE)"

  echo "== findings UI + export (v1.1) =="
  curl -s --max-time 5 "http://127.0.0.1:$ELF_PORT/" > "$WORK/index-v11.html"
  if grep -q 'id="findingsCard"' "$WORK/index-v11.html" && grep -q 'id="copyReportBtn"' "$WORK/index-v11.html" && \
     grep -q 'id="downloadReportBtn"' "$WORK/index-v11.html" && grep -q 'function buildReportMarkdown' "$WORK/index-v11.html" && \
     grep -q 'id="schedSel"' "$WORK/index-v11.html" && grep -q 'function renderFindings' "$WORK/index-v11.html" && \
     grep -q 'findEvidence' "$WORK/index-v11.html"; then
    pass "UI v1.1: findings card, evidence, copy/download buttons, schedule select wired"
  else
    bad "UI v1.1 findings markup"
  fi

  kill "$FIND_PID" 2>/dev/null
else
  bad "findings server did not start"
fi

echo
if [ "$FAIL" -eq 0 ]; then
  echo "PASS — $CHECKS checks"
  exit 0
fi
echo "FAIL — $FAIL of $CHECKS checks failed"
exit 1
