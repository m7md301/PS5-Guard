#!/bin/sh
# Host smoke test for PS5 Guard v0.2.
#
# Drives the real host binary over HTTP with curl and checks every response
# with python3 json asserts:
#   scan -> report -> baseline -> add/modify/delete -> scan -> report
#   rules (known-bad / known-good), flags, counts, sha256 vs hashlib
#   enabled toggle persistence + guard.ini other keys kept
#   startup auto-scan semantics (enabled + baseline) and manual scan when off
#   port fallback 59xx walk-forward behaviour, HTTP 404/405, RTL UI + HEAD
#   autoload audit fixture (GUARD_SYSROOT) + trust-list seeds + bilingual UI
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

start_srv() { # <port> <log> [extra args...]
  port=$1; log=$2; shift 2
  GUARD_DATA="$DATA" GUARD_SYSROOT="$SYS" "$BIN" --port "$port" --bind 127.0.0.1 "$@" >"$log" 2>&1 &
  LAST_PID=$!
  PIDS="$PIDS $LAST_PID"
  i=0
  while [ "$i" -lt 60 ]; do
    if curl -s --max-time 2 "http://127.0.0.1:$port/api/status" >/dev/null 2>&1; then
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
    st=$(curl -s --max-time 5 "http://127.0.0.1:$port/api/status" 2>/dev/null) || st=""
    case "$st" in
      *'"scanning":false'*) printf '%s' "$st"; return 0 ;;
    esac
    i=$((i + 1))
    sleep 0.1
  done
  return 1
}

report_epoch() { # <port>
  curl -s --max-time 5 "http://127.0.0.1:$1/api/report" 2>/dev/null | \
    python3 -c 'import json,sys; print(json.load(sys.stdin).get("time_epoch", 0))' 2>/dev/null
}

echo "== start server (GUARD_DATA=$DATA, port $MAIN) =="
start_srv "$MAIN" "$WORK/server-main.log" --roots "$ROOTS" --no-autoscan || {
  echo "FAIL: host server did not start"; exit 1;
}
MAIN_PID=$LAST_PID

echo "== initial status =="
ST=$(curl -s --max-time 5 "http://127.0.0.1:$MAIN/api/status")
if python3 - "$ST" "$MAIN" "$ROOTS" <<'PY'
import json, sys
d = json.loads(sys.argv[1]); port = int(sys.argv[2]); roots = sys.argv[3].split(",")
assert d["ok"] is True and d["version"] == "0.2.0"
assert d["enabled"] is True and d["scanning"] is False
assert d["has_baseline"] is False and d["baseline_files"] == 0
assert d["last_scan"]["state"] == "never"
assert d["last_scan"]["files"] == 0 and d["last_scan"]["elapsed_ms"] == 0
assert d["can_baseline"] is False
assert d["port"] == port
assert d["roots"] == roots and len(d["roots"]) == 3
assert d["autoscan"]["enabled"] is False
PY
then pass "initial status: defaults, port, roots"; else bad "initial status"; fi

echo "== api errors before any scan =="
CODE=$(curl -s -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/baseline")
if [ "$CODE" = "409" ] && python3 - "$WORK/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is False and d["error"] == "scan first", d
PY
then pass "POST /api/baseline before scan -> 409 scan first"; else bad "baseline-before-scan ($CODE)"; fi

CODE=$(curl -s -o "$WORK/out.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
       -d '{"enabled":"maybe"}' "http://127.0.0.1:$MAIN/api/enabled")
if [ "$CODE" = "400" ] && python3 - "$WORK/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is False and "error" in d
PY
then pass "POST /api/enabled invalid body -> 400"; else bad "invalid enabled body ($CODE)"; fi

echo "== first scan (no baseline) =="
CODE=$(curl -s -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/scan")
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
assert ls["files"] == 3 and ls["elapsed_ms"] >= 0, ls
assert d["has_baseline"] is False and d["baseline_files"] == 0
PY
then pass "first scan finished: state done, files=3"; else bad "first scan wait: $ST"; fi

curl -s --max-time 5 "http://127.0.0.1:$MAIN/api/report" > "$WORK/report1.json"
if python3 - "$WORK/report1.json" "$FIX" "$DATA" <<'PY'
import json, sys, hashlib, os
d = json.load(open(sys.argv[1])); fix = sys.argv[2]; data = sys.argv[3]
assert d["ok"] is True and d["has_baseline"] is False and d["note"] == "no baseline yet"
c = d["counts"]
assert c["added"] == 3 and c["changed"] == 0 and c["removed"] == 0, c
assert c["suspicious"] == 2 and c["files"] == 3, c
assert len(d["added"]) == 3 and not d["changed"] and not d["removed"]
added = {os.path.basename(e["path"]): e for e in d["added"]}
sha_a = hashlib.sha256(open(os.path.join(fix, "homebrew/a.txt"), "rb").read()).hexdigest()
sha_f = hashlib.sha256(open(os.path.join(fix, "homebrew/fake.elf"), "rb").read()).hexdigest()
assert added["a.txt"]["sha256"] == sha_a, added["a.txt"]
assert added["a.txt"]["flags"] == []
assert added["a.txt"]["change"] == "added"
assert added["fake.elf"]["sha256"] == sha_f and added["fake.elf"]["flags"] == ["elf"]
assert "elf" in added["data.bin"]["flags"]
assert added["fake.elf"]["big"] is False
sp = {os.path.basename(e["path"]) for e in d["suspicious"]}
assert sp == {"fake.elf", "data.bin"}, sp
assert all(e["change"] == "added" for e in d["suspicious"])
assert json.load(open(os.path.join(data, "report.json"))) == d, "GET report != report.json"
PY
then pass "first report: no-baseline note, added=3, sha256 matches hashlib, elf flags"; else bad "first report"; fi

echo "== baseline =="
CODE=$(curl -s -o "$WORK/base1.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/baseline")
if [ "$CODE" = "200" ] && python3 - "$WORK/base1.json" "$DATA" "$FIX" <<'PY'
import json, sys, os, hashlib
r = json.load(open(sys.argv[1])); data = sys.argv[2]; fix = sys.argv[3]
assert r["ok"] is True and r["files"] == 3 and r["time_epoch"] > 0, r
assert isinstance(r["time"], str) and len(r["time"]) >= 19
b = json.load(open(os.path.join(data, "baseline.json")))
assert isinstance(b["time"], str) and len(b["files"]) == 3
for e in b["files"]:
    assert {"path", "size", "mtime", "sha256"} <= set(e), e
by = {os.path.basename(e["path"]): e for e in b["files"]}
sha_a = hashlib.sha256(open(os.path.join(fix, "homebrew/a.txt"), "rb").read()).hexdigest()
assert by["a.txt"]["sha256"] == sha_a
assert by["fake.elf"]["size"] == 8
PY
then pass "POST /api/baseline -> 200 {ok, files:3, time}; baseline.json written"; else bad "baseline create ($CODE)"; fi

ST=$(curl -s --max-time 5 "http://127.0.0.1:$MAIN/api/status")
if python3 - "$ST" "$WORK/base1.json" <<'PY'
import json, sys
d = json.loads(sys.argv[1]); r = json.load(open(sys.argv[2]))
assert d["has_baseline"] is True and d["baseline_files"] == 3
assert d["baseline_epoch"] == r["time_epoch"] and d["baseline_time"] == r["time"]
assert d["can_baseline"] is True
PY
then pass "status after baseline: has_baseline, baseline_files=3"; else bad "status after baseline"; fi

echo "== enabled toggle persists in guard.ini =="
printf '\n# custom comment kept by ps5-guard\ncustom_key=keepme\n' >> "$DATA/guard.ini"
CODE=$(curl -s -o "$WORK/off.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
       -d '{"enabled":false}' "http://127.0.0.1:$MAIN/api/enabled")
ST=$(curl -s --max-time 5 "http://127.0.0.1:$MAIN/api/status")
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

CODE=$(curl -s -o "$WORK/on.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
       -d '{"enabled":true}' "http://127.0.0.1:$MAIN/api/enabled")
ST=$(curl -s --max-time 5 "http://127.0.0.1:$MAIN/api/status")
if [ "$CODE" = "200" ] && python3 - "$WORK/on.json" "$ST" "$DATA/guard.ini" <<'PY'
import json, re, sys
r = json.load(open(sys.argv[1])); st = json.loads(sys.argv[2]); ini = open(sys.argv[3]).read()
assert r["ok"] is True and r["enabled"] is True and r["enabled_time"] > 0, r
assert st["enabled"] is True
assert re.search(r"^enabled=1$", ini, re.M) and "custom_key=keepme" in ini
PY
then pass "POST /api/enabled true -> 200, guard.ini enabled=1"; else bad "enabled true persistence ($CODE)"; fi

echo "== autoload audit (GUARD_SYSROOT fixture) =="
curl -s --max-time 5 "http://127.0.0.1:$MAIN/api/autoload" > "$WORK/autoload.json"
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
curl -s --max-time 5 "http://127.0.0.1:$MAIN/api/rules" > "$WORK/rules.json"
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
PY
then pass "seed rules written on first run; GET /api/rules counts ($SEED_GOOD known-good), updated, paths"; else bad "trust-list seed / rules API"; fi

echo "== change the filesystem + rules, second scan =="
printf '\177ELF\002\001\001\000' > "$FIX/payloads/new.elf"
printf 'more-bytes-appended\n' >> "$FIX/homebrew/fake.elf"
rm -f "$FIX/homebrew/sub/dir/data.bin"
NEW_SHA=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$FIX/payloads/new.elf")
FAKE_SHA=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$FIX/homebrew/fake.elf")
mkdir -p "$DATA/rules"
printf '# known-bad test rule\n%s  new.elf\n' "$NEW_SHA" > "$DATA/rules/known_bad.txt"
printf '%s\n' "$FAKE_SHA" > "$DATA/rules/known_good.txt"

CODE=$(curl -s -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/scan")
[ "$CODE" = "202" ] && pass "second POST /api/scan -> 202" || bad "second scan start ($CODE)"

ST=$(wait_scan "$MAIN" 100) || ST=""
if python3 - "$ST" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
ls = d["last_scan"]
assert d["scanning"] is False and d["can_baseline"] is True
assert ls["state"] == "done" and ls["error"] == "", ls
assert ls["files"] == 3, ls
assert d["has_baseline"] is True and d["baseline_files"] == 3
PY
then pass "second scan finished: files=3, baseline still loaded"; else bad "second scan wait: $ST"; fi

curl -s --max-time 5 "http://127.0.0.1:$MAIN/api/report" > "$WORK/report2.json"
if python3 - "$WORK/report2.json" "$DATA" "$NEW_SHA" "$FAKE_SHA" <<'PY'
import json, sys, os
d = json.load(open(sys.argv[1])); data = sys.argv[2]; new_sha = sys.argv[3]; fake_sha = sys.argv[4]
c = d["counts"]
assert c == {"added": 1, "changed": 1, "removed": 1, "suspicious": 2, "files": 3}, c
assert d["has_baseline"] is True and "note" not in d
assert d["files"] == 3 and len(d["added"]) == 1 and len(d["changed"]) == 1 and len(d["removed"]) == 1

a = d["added"][0]
assert a["path"].endswith("/payloads/new.elf") and a["change"] == "added", a
assert a["flags"] == ["elf", "autoload-path", "known-bad"], a["flags"]
assert a["sha256"] == new_sha

ch = d["changed"][0]
assert ch["path"].endswith("/homebrew/fake.elf") and ch["change"] == "changed", ch
assert ch["flags"] == ["elf", "known-good"], ch["flags"]
assert ch["sha256"] == fake_sha and ch["prev"]["sha256"] != ch["sha256"]
assert ch["prev"]["size"] == 8 and ch["size"] > 8, ch

rm = d["removed"][0]
assert rm["path"].endswith("/sub/dir/data.bin") and rm["change"] == "removed", rm
assert "elf" in rm["flags"]

s = d["suspicious"]
assert [os.path.basename(e["path"]) for e in s] == ["new.elf", "fake.elf"], [e["path"] for e in s]
assert s[0]["change"] == "added" and s[0]["sha256"] == new_sha
assert "elf" in s[0]["flags"] and "autoload-path" in s[0]["flags"] and "known-bad" in s[0]["flags"]
assert s[1]["change"] == "changed" and s[1]["sha256"] == fake_sha
assert "elf" in s[1]["flags"] and "known-good" in s[1]["flags"]
assert all("size" in e and "flags" in e and "path" in e for e in s)
assert all(not e["path"].endswith("data.bin") for e in s), "removed file must not be suspicious"

disk = json.load(open(os.path.join(data, "report.json")))
assert disk["counts"] == c and disk["suspicious"] == s
PY
then pass "report: added=1 changed=1 removed=1 suspicious=2 (+rules, prev, order)"; else bad "second report"; fi

echo "== trust lists: reload after edits =="
CODE=$(curl -s -o "$WORK/reload.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/rules/reload")
if [ "$CODE" = "200" ] && python3 - "$WORK/reload.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is True and d["known_good"] == 1 and d["known_bad"] == 1, d
assert isinstance(d["updated"], str) and len(d["updated"]) >= 10, d["updated"]
PY
then pass "POST /api/rules/reload -> 200, re-reads edited rules (known_good=1, known_bad=1)"; else bad "rules reload ($CODE)"; fi

echo "== HTTP edge cases + embedded UI =="
CODE=$(curl -s -o "$WORK/out.json" -w '%{http_code}' "http://127.0.0.1:$MAIN/api/nope")
if [ "$CODE" = "404" ] && python3 - "$WORK/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["ok"] is False and "error" in d
PY
then pass "unknown /api -> 404 JSON"; else bad "unknown api ($CODE)"; fi

CODE=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$MAIN/api/scan")
[ "$CODE" = "405" ] && pass "GET /api/scan -> 405" || bad "GET /api/scan ($CODE)"

curl -s -I --max-time 5 "http://127.0.0.1:$MAIN/" > "$WORK/head.txt"
curl -s --max-time 5 "http://127.0.0.1:$MAIN/" > "$WORK/index.html"
if python3 - "$WORK/head.txt" "$WORK/index.html" <<'PY'
import re, sys
head = open(sys.argv[1], encoding="utf-8", errors="replace").read()
body = open(sys.argv[2], encoding="utf-8").read()
assert head.startswith("HTTP/1.1 200"), head
assert "Content-Type: text/html; charset=utf-8" in head
m = re.search(r"Content-Length: (\d+)", head, re.I)
assert m and int(m.group(1)) == len(body.encode("utf-8")), (m.group(1) if m else None, len(body))
assert '<html lang="ar" dir="rtl">' in body
assert "PS5 Guard" in body
for label in ("ON — الحماية شغّالة", "OFF — الحماية متوقفة",
              "الحماية متوقفة — الكونسول غير مراقب الآن",
              "افحص الآن", "تعيين كلقطة أساس", "وأكثر",
              "ملفات مشبوهة", "جديد", "معدّل", "محذوف", "مشبوه"):
    assert label in body, label
assert "https://" not in body and "<script src" not in body and "<link" not in body
PY
then pass "GET / serves RTL Arabic UI; HEAD Content-Length matches body; no external assets"; else bad "UI / HEAD check"; fi

echo "== bilingual UI strings =="
if python3 - "$WORK/index.html" <<'PY'
import sys
body = open(sys.argv[1], encoding="utf-8").read()
for s in ("Protection is OFF", "Protection is ON", "الحماية متوقفة",
          "ON — protection is active", "OFF — protection is off",
          "Autoload", "الأوتولود", "Trust lists", "قواعد الثقة",
          "Known good", "موثوق", "known bad", "خبيث معروف",
          'data-lang="en"', "guard_lang", "navigator.language"):
    assert s in body, s
PY
then pass "embedded UI carries Arabic + English text, lang switch and guard_lang storage"; else bad "bilingual UI strings"; fi

echo "== port fallback (MAIN busy -> FALLBACK) =="
GUARD_DATA="$DATA" GUARD_SYSROOT="$SYS" "$BIN" --port "$MAIN" --bind 127.0.0.1 --no-autoscan --roots "$ROOTS" \
  > "$WORK/server-fallback.log" 2>&1 &
FB_PID=$!
PIDS="$PIDS $FB_PID"
sleep 0.8
FB=$(curl -s --max-time 5 "http://127.0.0.1:$FALLBACK/api/status")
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
CODE=$(curl -s -o "$WORK/base2.json" -w '%{http_code}' -X POST "http://127.0.0.1:$MAIN/api/baseline")
if [ "$CODE" = "200" ] && python3 - "$WORK/base2.json" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["ok"] is True and r["files"] == 3 and r["time_epoch"] > 0
PY
then
  REBASE_EPOCH=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["time_epoch"])' "$WORK/base2.json")
  pass "re-baseline after changes -> 200, files=3"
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
  curl -s --max-time 5 "http://127.0.0.1:$AUTO/api/report" > "$WORK/report-auto.json"
  if [ -n "$NEW_EP" ] && [ "$NEW_EP" -gt "$PREV_EPOCH" ] 2>/dev/null && python3 - "$WORK/report-auto.json" "$ST" "$REBASE_EPOCH" "$PREV_EPOCH" <<'PY'
import json, sys
d = json.load(open(sys.argv[1])); st = json.loads(sys.argv[2])
base_epoch = int(sys.argv[3]); prev = int(sys.argv[4])
assert d["has_baseline"] is True and d["baseline_epoch"] == base_epoch
assert d["time_epoch"] > prev, (d["time_epoch"], prev)
c = d["counts"]
assert c == {"added": 0, "changed": 0, "removed": 0, "suspicious": 0, "files": 3}, c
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
CODE=$(curl -s -o "$WORK/out.json" -w '%{http_code}' -X POST -H 'Content-Type: application/json' \
       -d '{"enabled":false}' "http://127.0.0.1:$AUTO/api/enabled")
[ "$CODE" = "200" ] && pass "toggle enabled=false on auto server" || bad "toggle off before restart ($CODE)"
AUTO_EP=$(report_epoch "$AUTO")
kill "$AUTO_PID" 2>/dev/null
sleep 0.25

if start_srv "$OFF" "$WORK/server-off.log" --roots "$ROOTS" --autoscan-delay-ms 200; then
  OFF_PID=$LAST_PID
  sleep 1.3
  OFF_EP=$(report_epoch "$OFF")
  ST=$(curl -s --max-time 5 "http://127.0.0.1:$OFF/api/status")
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

  CODE=$(curl -s -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$OFF/api/scan")
  [ "$CODE" = "202" ] && pass "manual POST /api/scan while disabled -> 202" || bad "manual scan while disabled ($CODE)"
  ST=$(wait_scan "$OFF" 100) || ST=""
  MAN_EP=$(report_epoch "$OFF")
  curl -s --max-time 5 "http://127.0.0.1:$OFF/api/report" > "$WORK/report-off.json"
  if python3 - "$ST" "$WORK/report-off.json" "$AUTO_EP" "$OFF" <<'PY'
import json, sys
st = json.loads(sys.argv[1]); rep = json.load(open(sys.argv[2]))
auto_ep = int(sys.argv[3]); port = int(sys.argv[4])
assert st["enabled"] is False, "enabled must stay false"
assert st["scanning"] is False and st["last_scan"]["state"] == "done"
assert st["last_scan"]["time_epoch"] > auto_ep, (st["last_scan"]["time_epoch"], auto_ep)
assert st["last_scan"]["files"] == 3
assert st["port"] == port
assert rep["time_epoch"] > auto_ep
c = rep["counts"]
assert c == {"added": 0, "changed": 0, "removed": 0, "suspicious": 0, "files": 3}, c
PY
  then pass "disabled server manual scan completes; state stays enabled=false"; else bad "manual scan while disabled report"; fi

  echo "== big file (>128 MiB) is marked big and not hashed =="
  python3 - "$FIX/homebrew/huge.bin" <<'PY'
import sys
f = open(sys.argv[1], "wb")
f.truncate(128 * 1024 * 1024 + 1)   # sparse 129 MiB file, no disk use
f.close()
PY
  CODE=$(curl -s -o "$WORK/out.json" -w '%{http_code}' -X POST "http://127.0.0.1:$OFF/api/scan")
  ST=$(wait_scan "$OFF" 100) || ST=""
  curl -s --max-time 5 "http://127.0.0.1:$OFF/api/report" > "$WORK/report-big.json"
  if [ "$CODE" = "202" ] && python3 - "$WORK/report-big.json" "$ST" <<'PY'
import json, sys, os
d = json.load(open(sys.argv[1])); st = json.loads(sys.argv[2])
assert d["files"] == 4, d["files"]
c = d["counts"]
assert c == {"added": 1, "changed": 0, "removed": 0, "suspicious": 1, "files": 4}, c
a = d["added"][0]
assert a["path"].endswith("/homebrew/huge.bin"), a["path"]
assert a["big"] is True and a["sha256"] == "", a
assert a["size"] == 128 * 1024 * 1024 + 1, a["size"]
assert "elf" in a["flags"]
assert d["suspicious"][0]["path"].endswith("/homebrew/huge.bin")
assert d["bytes_hashed"] < 1024 * 1024, d["bytes_hashed"]
assert st["scanning"] is False and st["last_scan"]["state"] == "done"
assert st["last_scan"]["files"] == 4 and st["last_scan"]["bytes"] < 1024 * 1024
PY
  then pass "big file (>128 MiB): big=true, empty sha256, skipped by hashing"; else bad "big file handling"; fi
  kill "$OFF_PID" 2>/dev/null
else
  bad "disabled server did not start"
fi

echo
if [ "$FAIL" -eq 0 ]; then
  echo "PASS — $CHECKS checks"
  exit 0
fi
echo "FAIL — $FAIL of $CHECKS checks failed"
exit 1
