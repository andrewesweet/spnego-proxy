#!/usr/bin/env bash
# Generator saturation probe: chosen generator (oha) straight to a trivial
# 1 KiB origin, no proxy.  Refuses to run while one-minute load average > LIMIT
# (other agents share this WSL2 guest) and records uptime before every batch.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
TMP=${TMP:-/tmp/opencode-load-sat}
OHA=${OHA:-$(command -v oha || echo /tmp/opencode-load/bin/oha)}
WRK=${WRK:-wrk}
WRK2=${WRK2:-$(command -v wrk2 || echo /tmp/opencode-load/bin/wrk2)}
LIMIT=${LIMIT:-1.0}
RATES=${RATES:-"10000 20000 40000 60000"}
OUT=${OUT:-$ROOT/spikes/load/results/saturation.txt}
mkdir -p "$TMP" "$(dirname "$OUT")"
CGO_ENABLED=0 go build -o "$TMP/helper" ./spikes/load/helpers

ORIGIN_PORT=19000
PORT_PID=""
cleanup() { [[ -n "$PORT_PID" ]] && kill "$PORT_PID" 2>/dev/null || true; }
trap cleanup EXIT

other_load() {
  python3 - <<'PY'
import os, time
def cpu_line():
    vals = list(map(int, open('/proc/stat').readline().split()[1:]))
    return sum(vals), vals[3] + vals[4]
def own_pids():
    out = set()
    for p in os.listdir('/proc'):
        if not p.isdigit(): continue
        try: cmd = open(f'/proc/{p}/cmdline', 'rb').read().replace(b'\0', b' ').decode(errors='ignore')
        except Exception: continue
        if any(x in cmd for x in ('opencode-load-sat/helper', '/opencode-load/bin/oha',
                '/opencode-load/bin/wrk2', '/usr/bin/wrk ', ' wrk ')):
            out.add(p)
    return out
def ticks(p):
    try:
        f = open(f'/proc/{p}/stat').read().rsplit(') ', 1)[1].split()
        return int(f[11]) + int(f[12])
    except Exception: return 0
t0, i0 = cpu_line(); o0 = {p: ticks(p) for p in own_pids()}
time.sleep(1.0)
t1, i1 = cpu_line(); o1 = {p: ticks(p) for p in own_pids()}
td = t1 - t0; busy = td - (i1 - i0)
own = sum(max(0, o1.get(p, 0) - o0.get(p, 0)) for p in set(o0) | set(o1))
print(f"{max(0.0, (busy - own) / td * (os.cpu_count() or 1)):.2f}" if td > 0 else "0.00")
PY
}
wait_idle() {
  while :; do
    local load other; load=$(cut -d' ' -f1 /proc/loadavg); other=$(other_load)
    if awk -v o="$other" -v lim="$LIMIT" 'BEGIN { exit !(o <= lim) }'; then return 0; fi
    echo "[$(date -u +%H:%M:%S)] DISCARD batch: other_load $other > $LIMIT (loadavg $load); uptime: $(uptime)" >&2
    sleep 10
  done
}

"$TMP/helper" -mode origin -addr 127.0.0.1:$ORIGIN_PORT -body 1024 >/dev/null 2>&1 &
PORT_PID=$!
for _ in $(seq 1 100); do
  (exec 3<>/dev/tcp/127.0.0.1/$ORIGIN_PORT) 2>/dev/null && { exec 3>&- 3<&-; break; } || sleep 0.05
done

: > "$OUT"
wait_idle
echo "[$(date -u +%H:%M:%S)] uptime: $(uptime)" >> "$OUT"
echo "== wrk closed-loop direct" | tee -a "$OUT"
"$WRK" -t4 -c64 -d5s http://127.0.0.1:$ORIGIN_PORT/ 2>&1 | tee -a "$OUT" | grep -E "Requests/sec|requests in|Socket errors"

wait_idle
echo "[$(date -u +%H:%M:%S)] uptime: $(uptime)" >> "$OUT"
echo "== oha unthrottled direct" | tee -a "$OUT"
"$OHA" -z 3s -c 64 --no-color -o "$TMP/oha-unthrottled.json" --output-format json \
  http://127.0.0.1:$ORIGIN_PORT/ >/dev/null
python3 - "$TMP/oha-unthrottled.json" <<'PY' | tee -a "$OUT"
import json, sys
d = json.load(open(sys.argv[1]))
print(f"unthrottled: rps={d['summary'].get('requestsPerSec', d.get('rps'))} "
      f"status={d.get('statusCodeDistribution')} errors={d.get('errorDistribution')}")
PY

for rate in $RATES; do
  wait_idle
  echo "[$(date -u +%H:%M:%S)] uptime: $(uptime)" >> "$OUT"
  "$OHA" -z 3s -c 64 -q "$rate" --latency-correction --no-color \
    -o "$TMP/oha-$rate.json" --output-format json http://127.0.0.1:$ORIGIN_PORT/ >/dev/null
  python3 - "$rate" "$TMP/oha-$rate.json" <<'PY' | tee -a "$OUT"
import json, sys
rate, path = sys.argv[1], sys.argv[2]
d = json.load(open(path))
s = d.get('summary', {})
p = d.get('latencyPercentiles', {})
print(f"rate={rate}: rps={s.get('requestsPerSec', d.get('rps'))} "
      f"p50={p.get('p50')} p99={p.get('p99')} "
      f"status={d.get('statusCodeDistribution')} errors={d.get('errorDistribution')}")
PY
done
echo "== wrote $OUT"
