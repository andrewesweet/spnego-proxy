#!/usr/bin/env bash
# A/A noise test for the spnego-proxy forward-proxy HTTP load path.
#
# Runs the SAME binary as two server instances (A and B), alternating 10-second
# fixed-rate open-loop runs (wrk2 via Lua absolute-form script against the
# direct route, -noproxy '*').  Records `uptime` before every pair and refuses
# to measure while the host is busy (> 1.0 one-minute load average), because
# other agents share this WSL2 guest.
#
# Usage:
#   spikes/load/run.sh
# Environment overrides:
#   PAIRS=10 DURATION=10s RATE=2000 CONNECTIONS=16 THREADS=4
#   MODES="unpinned pinned"   LIMIT=1.0  OUT=spikes/load/results/aa.csv
#   WAIT_S=1800  (give up waiting for an idle host after this many seconds)
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

PAIRS=${PAIRS:-10}
DURATION=${DURATION:-10s}
RATE=${RATE:-2000}
CONNECTIONS=${CONNECTIONS:-16}
THREADS=${THREADS:-4}
MODES=${MODES:-"unpinned pinned"}
LIMIT=${LIMIT:-1.0}
OUT=${OUT:-$ROOT/spikes/load/results/aa.csv}
WAIT_S=${WAIT_S:-1800}

TMP=${TMP:-/tmp/opencode-load-aa}
mkdir -p "$TMP" "$(dirname "$OUT")"

WRK2=${WRK2:-}
if [[ -z "$WRK2" ]]; then
  if [[ -x /tmp/opencode-load/bin/wrk2 ]]; then
    WRK2=/tmp/opencode-load/bin/wrk2
  elif command -v wrk2 >/dev/null 2>&1; then
    WRK2=$(command -v wrk2)
  else
    echo "== building wrk2 into $TMP/wrk2 (not found)" >&2
    rm -rf "$TMP/wrk2-src"
    git clone --depth 1 https://github.com/giltene/wrk2.git "$TMP/wrk2-src" >&2
    make -C "$TMP/wrk2-src" -j"$(nproc)" >&2
    WRK2="$TMP/wrk2-src/wrk"
  fi
fi
[[ -x "$WRK2" ]] || { echo "wrk2 not executable: $WRK2" >&2; exit 1; }
LUA=$ROOT/spikes/load/scripts/wrk-absolute.lua

echo "== building CGO_ENABLED=0 proxy and helper into $TMP"
CGO_ENABLED=0 go build -o "$TMP/spnego-proxy" .
CGO_ENABLED=0 go build -o "$TMP/helper" ./spikes/load/helpers

cat > "$TMP/krb5.conf" <<'EOF'
[libdefaults]
 default_realm = TEST.LOCAL
 dns_lookup_kdc = false
 dns_lookup_realm = false
[realms]
 TEST.LOCAL = {
  kdc = 127.0.0.1:1
 }
[domain_realm]
 .test.local = TEST.LOCAL
EOF
printf 'dummy\n' > "$TMP/password"
chmod 600 "$TMP/password"

ORIGIN_PORT=19000
A_PORT=18181
B_PORT=18182
export ORIGIN_URL="http://127.0.0.1:${ORIGIN_PORT}/"
PIDS=()

cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
}
trap cleanup EXIT

wait_port() {
  local port=$1
  for _ in $(seq 1 100); do
    if (exec 3<>/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then exec 3>&- 3<&-; return 0; fi
    sleep 0.05
  done
  echo "port $port did not open" >&2
  return 1
}

# run loads one proxy with the given mode, prints "throughput requests p50_ms p99_ms errors"
cpu_ticks() { awk '{print $14 + $15}' "/proc/$1/stat"; }

parse_wrk2() {
  local file=$1
  python3 - "$file" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
def pct(label):
    m = re.search(r'^\s*' + label + r'\s+([0-9.]+)\s*(ns|us|ms|s)\s*$', text, re.M)
    if not m:
        return float('nan')
    value, unit = float(m.group(1)), m.group(2)
    return value * {'ns': 1e-6, 'us': 1e-3, 'ms': 1.0, 's': 1000.0}[unit]
req = re.search(r'^\s*(\d+) requests in ', text, re.M)
rps = re.search(r'^Requests/sec:\s+([0-9.]+)', text, re.M)
errs = 0
for m in re.finditer(r'^\s*(?:Socket errors:.*|Non-2xx or 3xx responses:\s*(\d+).*)$', text, re.M):
    if m.group(1):
        errs += int(m.group(1))
    else:
        errs += sum(int(x) for x in re.findall(r'\d+', m.group(0)))
print(f"{float(rps.group(1)) if rps else float('nan'):.2f} "
      f"{int(req.group(1)) if req else 0} "
      f"{pct('50.000%'):.4f} {pct('99.000%'):.4f} {errs}")
PY
}

# CPU cores used by processes OTHER than our own test processes over a 1 s
# window (/proc/stat busy ticks minus CPU ticks of our helper/proxy/wrk2 pids).
# This measures "load from other processes" without counting our own run's load.
other_load() {
  python3 - <<'PY'
import os, time
def cpu_line():
    parts = open('/proc/stat').readline().split()[1:]
    vals = list(map(int, parts))
    return sum(vals), vals[3] + vals[4]  # total, idle+iowait
def own_pids():
    out = set()
    for p in os.listdir('/proc'):
        if not p.isdigit():
            continue
        try:
            cmd = open(f'/proc/{p}/cmdline', 'rb').read().replace(b'\0', b' ').decode(errors='ignore')
        except Exception:
            continue
        if ('opencode-load-aa/spnego-proxy' in cmd or 'opencode-load-aa/helper' in cmd
                or '/opencode-load/bin/wrk2' in cmd):
            out.add(p)
    return out
def ticks(p):
    try:
        f = open(f'/proc/{p}/stat').read().rsplit(') ', 1)[1].split()
        return int(f[11]) + int(f[12])
    except Exception:
        return 0
tot0, idle0 = cpu_line()
own0 = {p: ticks(p) for p in own_pids()}
time.sleep(1.0)
tot1, idle1 = cpu_line()
own1 = {p: ticks(p) for p in own_pids()}
nproc = os.cpu_count() or 1
td = tot1 - tot0
busy = td - (idle1 - idle0)
own = sum(max(0, own1.get(p, 0) - own0.get(p, 0)) for p in set(own0) | set(own1))
print(f"{max(0.0, (busy - own) / td * nproc):.2f}" if td > 0 else "0.00")
PY
}

# Waits until other-process load <= LIMIT, printing uptime before each pair.
wait_idle() {
  local deadline=$(( $(date +%s) + WAIT_S ))
  while :; do
    local load other
    load=$(cut -d' ' -f1 /proc/loadavg)
    other=$(other_load)
    if awk -v o="$other" -v lim="$LIMIT" 'BEGIN { exit !(o <= lim) }'; then
      return 0
    fi
    echo "[$(date -u +%H:%M:%S)] DISCARD batch: other_load $other > $LIMIT (loadavg $load)" >&2
    uptime >&2
    if [[ $(date +%s) -ge $deadline ]]; then
      echo "host did not become idle within ${WAIT_S}s" >&2
      return 1
    fi
    sleep 10
  done
}

run_one() {
  local mode=$1 side=$2 port=$3 pid=$4 pair=$5 order=$6
  local outfile="$TMP/wrk2-${mode}-${side}-${pair}.txt"
  local before_ticks after_ticks before_load after_load t0 t1
  before_load=$(cut -d' ' -f1 /proc/loadavg)
  before_ticks=$(cpu_ticks "$pid")
  local pin=""
  if [[ "$mode" == "pinned" ]]; then pin="taskset -c 6-11"; fi
  # shellcheck disable=SC2086
  $pin "$WRK2" -t"$THREADS" -c"$CONNECTIONS" -d"$DURATION" -R "$RATE" \
    -L -s "$LUA" "http://127.0.0.1:${port}/" > "$outfile" 2>&1
  after_ticks=$(cpu_ticks "$pid")
  after_load=$(cut -d' ' -f1 /proc/loadavg)
  local parsed rps reqs p50 p99 errs cpu_sec cpu_per_1k
  parsed=$(parse_wrk2 "$outfile")
  read -r rps reqs p50 p99 errs <<< "$parsed"
  cpu_sec=$(awk -v a="$before_ticks" -v b="$after_ticks" 'BEGIN { printf "%.4f", (b-a)/100.0 }')
  cpu_per_1k=$(awk -v c="$cpu_sec" -v n="$reqs" 'BEGIN { printf "%.5f", (n>0 ? c/n*1000 : 0) }')
  printf '%s,%d,%s,%s,%s,%s,%s,%s,%d,%.2f,%.4f,%.4f,%.4f,%.5f,%d\n' \
    "$mode" "$pair" "$order" "$side" "$before_load" "$after_load" "$RATE" \
    "$DURATION" "$reqs" "$rps" "$p50" "$p99" "$cpu_sec" "$cpu_per_1k" "$errs"
}

run_mode() {
  local mode=$1
  echo "== mode=$mode pairs=$PAIRS duration=$DURATION rate=$RATE conns=$CONNECTIONS threads=$THREADS" | tee -a "$OUT"
  local pin_origin="" pin_a="" pin_b=""
  if [[ "$mode" == "pinned" ]]; then
    pin_origin="taskset -c 2-3"
    pin_a="taskset -c 0-1"
    pin_b="taskset -c 0-1"
  fi
  # shellcheck disable=SC2086
  $pin_origin "$TMP/helper" -mode origin -addr 127.0.0.1:$ORIGIN_PORT -body 1024 &
  local hpid=$!
  # shellcheck disable=SC2086
  $pin_a "$TMP/spnego-proxy" -addr 127.0.0.1:$A_PORT -proxy 127.0.0.1:1 -noproxy '*' \
    -user u -realm TEST.LOCAL -config "$TMP/krb5.conf" -password-file "$TMP/password" \
    >"$TMP/proxy-a-$mode.log" 2>&1 &
  local apid=$!
  # shellcheck disable=SC2086
  $pin_b "$TMP/spnego-proxy" -addr 127.0.0.1:$B_PORT -proxy 127.0.0.1:1 -noproxy '*' \
    -user u -realm TEST.LOCAL -config "$TMP/krb5.conf" -password-file "$TMP/password" \
    >"$TMP/proxy-b-$mode.log" 2>&1 &
  local bpid=$!
  PIDS+=("$hpid" "$apid" "$bpid")
  wait_port $ORIGIN_PORT; wait_port $A_PORT; wait_port $B_PORT

  # 2s warm-up each side (not recorded)
  ORIGIN_URL="http://127.0.0.1:$ORIGIN_PORT/" "$WRK2" -t2 -c8 -d2s -R "$RATE" -L \
    -s "$LUA" "http://127.0.0.1:$A_PORT/" >/dev/null 2>&1 || true
  ORIGIN_URL="http://127.0.0.1:$ORIGIN_PORT/" "$WRK2" -t2 -c8 -d2s -R "$RATE" -L \
    -s "$LUA" "http://127.0.0.1:$B_PORT/" >/dev/null 2>&1 || true

  local pair=${PAIR_OFFSET:-0}
  local pair_end=$(( pair + PAIRS ))
  while (( pair < pair_end )); do
    wait_idle
    uptime | sed "s/^/[$(date -u +%H:%M:%S)] pair $pair uptime: /" >> "$OUT"
    local row_a row_b after_load
    if (( pair % 2 == 0 )); then
      row_a=$(run_one "$mode" A "$A_PORT" "$apid" "$pair" AB)
      row_b=$(run_one "$mode" B "$B_PORT" "$bpid" "$pair" AB)
    else
      row_a=$(run_one "$mode" B "$B_PORT" "$bpid" "$pair" BA)
      row_b=$(run_one "$mode" A "$A_PORT" "$apid" "$pair" BA)
    fi
    # discard the whole pair if other-process load exceeded LIMIT (1 s sample)
    other_after=$(other_load)
    if awk -v o="$other_after" -v lim="$LIMIT" 'BEGIN { exit !(o > lim) }'; then
      echo "[$(date -u +%H:%M:%S)] DISCARD pair $pair: other_load $other_after > $LIMIT" >&2
      continue
    fi
    printf '%s\n%s\n' "$row_a" "$row_b" >> "$OUT"
    ((pair+=1))
  done
  kill "$hpid" "$apid" "$bpid" 2>/dev/null || true
  wait "$hpid" "$apid" "$bpid" 2>/dev/null || true
}

if [[ ! -s "$OUT" || "${RESET:-1}" == "1" ]]; then
  echo "mode,pair,order,side,load_before,load_after,rate,duration,requests,throughput_rps,p50_ms,p99_ms,cpu_sec,cpu_per_1k_req,errors" > "$OUT"
fi
echo "== writing $OUT"
for m in $MODES; do run_mode "$m"; done
echo "== done: $OUT"
python3 - "$OUT" <<'PY'
import csv, statistics, sys
rows = [r for r in csv.DictReader(l for l in open(sys.argv[1]) if not l.startswith(('==', '[')))]
for mode in sorted({r['mode'] for r in rows}):
    for side in ('A', 'B'):
        s = [r for r in rows if r['mode'] == mode and r['side'] == side]
        if not s: continue
        med = lambda k: statistics.median(float(r[k]) for r in s)
        print(f"{mode} {side}: n={len(s)} rps_med={med('throughput_rps'):.1f} "
              f"p50_med={med('p50_ms'):.3f}ms p99_med={med('p99_ms'):.3f}ms "
              f"cpu1k_med={med('cpu_per_1k_req'):.5f}s errors={sum(int(r['errors']) for r in s)}")
PY
