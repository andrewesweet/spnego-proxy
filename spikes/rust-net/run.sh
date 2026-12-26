#!/usr/bin/env bash
# Reruns every measurement reported in docs/research/port-comparison/05-rust-stack.md.
# Requires: rustc/cargo 1.100.1, python3, lld, llvm-profdata (rustup component llvm-tools),
# cargo-audit, cargo-deny and sccache on PATH (~/.cargo/bin).
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"
ROOT="$(cd "$(dirname "$0")" && pwd)"
OUT="$ROOT/results"
TMP="/tmp/opencode-rust-net"
rm -rf "$TMP" "$OUT"
mkdir -p "$TMP" "$OUT"
CLEAN_PIDS=""
cleanup() {
  for p in $CLEAN_PIDS; do kill "$p" 2>/dev/null || true; done
  if command -v sccache >/dev/null 2>&1; then sccache --stop-server >/dev/null 2>&1 || true; fi
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM

now() { date +%s%N; }
secs() { python3 -c "print(f'{($2-$1)/1e9:.2f}')"; }
kill_wait() { for p in "$@"; do kill "$p" 2>/dev/null || true; done; for p in "$@"; do wait "$p" 2>/dev/null || true; done; }

echo "[1/6] build benchmark helpers and HTTP probes"
(cd "$ROOT/bench-tools" && cargo build --release >/dev/null 2>&1)
cp "$ROOT/bench-tools/target/release/bench-tools" "$TMP/bench-tools"

(
  cd "$ROOT/http-probe"
  cargo build --release --bin probe-hand >/dev/null 2>&1
  cargo build --release --bin probe-httparse --features httparse-probe >/dev/null 2>&1
  cargo build --release --bin probe-hyper --features hyper-probe >/dev/null 2>&1
  timeout 30 ./target/release/probe-httparse
  echo
  timeout 30 ./target/release/probe-hand
  echo
  timeout 30 ./target/release/probe-hyper
) > "$OUT/http-probes.txt"

echo "[2/6] dependency counts and audits"
(
  for crate in relay-tokio relay-blocking relay-compio relay-epoll; do
    (
      cd "$ROOT/$crate"
      echo "== $crate (normal deps, default features, external crates excluding root)"
      n=$(cargo tree -e normal --prefix none 2>/dev/null | sed 's/ (\*)$//' | sed 's/ (proc-macro)$//' | grep -v ' (/' | sort -u | wc -l)
      echo "external_crate_count=$n"
      cargo tree -d --prefix none 2>/dev/null | sed '/^$/d' || true
    )
  done
  (
    cd "$ROOT/relay-tokio"
    for feat in jemalloc mimalloc; do
      echo "== relay-tokio --features $feat"
      n=$(cargo tree -e normal --features "$feat" --prefix none 2>/dev/null | sed 's/ (\*)$//' | sed 's/ (proc-macro)$//' | grep -v ' (/' | sort -u | wc -l)
      echo "external_crate_count=$n"
    done
  )
  (
    cd "$ROOT/relay-blocking"
    echo "== relay-blocking --features splice"
    n=$(cargo tree -e normal --features splice --prefix none 2>/dev/null | sed 's/ (\*)$//' | sed 's/ (proc-macro)$//' | grep -v ' (/' | sort -u | wc -l)
    echo "external_crate_count=$n"
  )
  (
    cd "$ROOT/http-probe"
    echo "== http-probe hyper-probe (hyper 1.13.1 + hyper-util + tokio + http-body-util harness)"
    n=$(cargo tree -e normal --no-default-features --features hyper-probe --prefix none 2>/dev/null | sed 's/ (\*)$//' | sed 's/ (proc-macro)$//' | grep -v ' (/' | sort -u | wc -l)
    echo "external_crate_count=$n"
    echo "== http-probe httparse-probe (httparse only; own framing has no extra crates)"
    n=$(cargo tree -e normal --no-default-features --features httparse-probe --prefix none 2>/dev/null | sed 's/ (\*)$//' | sed 's/ (proc-macro)$//' | grep -v ' (/' | sort -u | wc -l)
    echo "external_crate_count=$n"
    echo "== http-probe hand (zero external crates)"
    n=$(cargo tree -e normal --no-default-features --prefix none 2>/dev/null | sed 's/ (\*)$//' | sed 's/ (proc-macro)$//' | grep -v ' (/' | sort -u | wc -l)
    echo "external_crate_count=$n"
  )
) > "$OUT/deps.txt"
(
  for crate in relay-tokio relay-blocking relay-compio relay-epoll http-probe; do
    echo "== $crate cargo audit"
    out=$(cd "$ROOT/$crate" && timeout 120 cargo audit 2>&1) && rc=0 || rc=$?
    echo "$out" | tail -4
    echo "cargo_audit_exit=$rc"
    echo "== $crate cargo deny check advisories"
    out=$(cd "$ROOT/$crate" && timeout 120 cargo deny check advisories 2>&1) && rc=0 || rc=$?
    echo "$out" | tail -3
    echo "cargo_deny_advisories_exit=$rc"
  done
) > "$OUT/audit.txt"

echo "[3/6] build-time and binary-size matrix"
cd "$ROOT/relay-tokio"
printf "label\tcold_s\tbinary_bytes\n" > "$OUT/build.tsv"
printf "label\tround\tseconds\n" > "$OUT/incremental.tsv"

# dev cold baseline
cargo clean >/dev/null 2>&1 || true
t0=$(now); cargo build >/dev/null 2>&1; t1=$(now)
printf "dev-cold\t%s\t%s\n" "$(secs "$t0" "$t1")" "$(stat -c%s target/debug/relay-tokio)" >> "$OUT/build.tsv"
# dev incremental (5 runs)
for i in 1 2 3 4 5; do
  touch src/main.rs
  t0=$(now); cargo build >/dev/null 2>&1; t1=$(now)
  printf "dev-incremental\t%s\t%s\n" "$i" "$(secs "$t0" "$t1")" >> "$OUT/incremental.tsv"
done

# release cold baseline
cargo clean >/dev/null 2>&1 || true
t0=$(now); cargo build --release >/dev/null 2>&1; t1=$(now)
printf "release-cold\t%s\t%s\n" "$(secs "$t0" "$t1")" "$(stat -c%s target/release/relay-tokio)" >> "$OUT/build.tsv"
cp target/release/relay-tokio "$TMP/relay-tokio"
# release incremental (5 runs)
for i in 1 2 3 4 5; do
  touch src/main.rs
  t0=$(now); cargo build --release >/dev/null 2>&1; t1=$(now)
  printf "release-incremental\t%s\t%s\n" "$i" "$(secs "$t0" "$t1")" >> "$OUT/incremental.tsv"
done

measure_cold() { # label cargo_args extra_env...
  local label="$1" cargo_args="$2"; shift 2
  cargo clean >/dev/null 2>&1 || true
  local a b
  a=$(now)
  # shellcheck disable=SC2086
  env "$@" cargo build --release $cargo_args >/dev/null 2>"$TMP/build-$label.err" || { cat "$TMP/build-$label.err"; return 1; }
  b=$(now)
  printf "%s\t%s\t%s\n" "$label" "$(secs "$a" "$b")" "$(stat -c%s target/release/relay-tokio)" >> "$OUT/build.tsv"
}

measure_cold lto-thin "" CARGO_PROFILE_RELEASE_LTO=thin
measure_cold lto-fat "" CARGO_PROFILE_RELEASE_LTO=fat
measure_cold codegen-units-1 "" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
measure_cold panic-abort "" CARGO_PROFILE_RELEASE_PANIC=abort
measure_cold opt-level-2 "" CARGO_PROFILE_RELEASE_OPT_LEVEL=2
measure_cold opt-level-s "" CARGO_PROFILE_RELEASE_OPT_LEVEL=s
measure_cold opt-level-z "" CARGO_PROFILE_RELEASE_OPT_LEVEL=z
measure_cold target-cpu-native "" "RUSTFLAGS=-C target-cpu=native"
cp target/release/relay-tokio "$TMP/relay-tokio-native"
measure_cold lld "" "RUSTFLAGS=-C link-arg=-fuse-ld=lld"
measure_cold strip "" CARGO_PROFILE_RELEASE_STRIP=true
measure_cold thin-cu1-abort "" CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1 CARGO_PROFILE_RELEASE_PANIC=abort
measure_cold jemalloc "--features jemalloc"
cp target/release/relay-tokio "$TMP/relay-tokio-jemalloc"
measure_cold mimalloc "--features mimalloc"
cp target/release/relay-tokio "$TMP/relay-tokio-mimalloc"

# sccache: fresh cold cache, then clean warm cache
if command -v sccache >/dev/null 2>&1; then
  rm -rf "$TMP/sccache-cache"; mkdir -p "$TMP/sccache-cache"
  measure_cold sccache-cold "" "RUSTC_WRAPPER=$(command -v sccache)" "SCCACHE_DIR=$TMP/sccache-cache"
  measure_cold sccache-warm "" "RUSTC_WRAPPER=$(command -v sccache)" "SCCACHE_DIR=$TMP/sccache-cache"
  sccache --stop-server >/dev/null 2>&1 || true
else
  printf "sccache-cold\tmissing\t0\nsccache-warm\tmissing\t0\n" >> "$OUT/build.tsv"
fi

# PGO: instrument, run one relay workload, merge profile, rebuild with profile-use
if [ -x "$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata" ]; then
  LLVM_PROFDATA="$(rustc --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/llvm-profdata"
  rm -rf "$TMP/pgo-data"; mkdir -p "$TMP/pgo-data"
  cargo clean >/dev/null 2>&1 || true
  RUSTFLAGS="-Cprofile-generate=$TMP/pgo-data" cargo build --release >/dev/null 2>&1
  cp target/release/relay-tokio "$TMP/relay-tokio-pgo-instr"
  "$TMP/bench-tools" sink 127.0.0.1:18281 >/dev/null 2>&1 & SP=$!
  sleep 0.2
  LLVM_PROFILE_FILE="$TMP/pgo-data/relay-%p.profraw" "$TMP/relay-tokio-pgo-instr" 127.0.0.1:18280 127.0.0.1:18281 mt >/dev/null 2>&1 & RP=$!
  sleep 0.4
  timeout 60 "$TMP/bench-tools" loadgen 127.0.0.1:18280 33554432 8 >/dev/null || true
  kill_wait "$RP" "$SP"
  "$LLVM_PROFDATA" merge -o "$TMP/pgo-data/merged.profdata" "$TMP"/pgo-data/*.profraw >/dev/null
  cargo clean >/dev/null 2>&1 || true
  t0=$(now)
  RUSTFLAGS="-Cprofile-use=$TMP/pgo-data/merged.profdata" cargo build --release >/dev/null 2>"$TMP/build-pgo.err"
  t1=$(now)
  printf "pgo-use\t%s\t%s\n" "$(secs "$t0" "$t1")" "$(stat -c%s target/release/relay-tokio)" >> "$OUT/build.tsv"
  cp target/release/relay-tokio "$TMP/relay-tokio-pgo"
else
  echo "llvm-profdata missing; PGO skipped" >&2
  printf "pgo-use\tmissing\t0\n" >> "$OUT/build.tsv"
fi

echo "[4/6] build other relay binaries for runtime comparison"
(cd "$ROOT/relay-blocking" && cargo build --release --bin relay-blocking >/dev/null 2>&1)
cp "$ROOT/relay-blocking/target/release/relay-blocking" "$TMP/relay-blocking"
(cd "$ROOT/relay-blocking" && cargo build --release --features splice --bin relay-blocking-splice >/dev/null 2>&1)
cp "$ROOT/relay-blocking/target/release/relay-blocking-splice" "$TMP/relay-blocking-splice"
(cd "$ROOT/relay-compio" && cargo build --release --bin relay-compio >/dev/null 2>&1)
cp "$ROOT/relay-compio/target/release/relay-compio" "$TMP/relay-compio"
(cd "$ROOT/relay-compio" && cargo build --release --features splice --bin relay-compio-splice >/dev/null 2>&1)
cp "$ROOT/relay-compio/target/release/relay-compio-splice" "$TMP/relay-compio-splice"
(cd "$ROOT/relay-epoll" && cargo build --release >/dev/null 2>&1)
cp "$ROOT/relay-epoll/target/release/relay-epoll" "$TMP/relay-epoll"

# candidate table: label|binary|mode
CANDIDATES=(
  "tokio-mt|$TMP/relay-tokio|mt"
  "tokio-ct|$TMP/relay-tokio|ct"
  "tokio-jemalloc|$TMP/relay-tokio-jemalloc|mt"
  "tokio-mimalloc|$TMP/relay-tokio-mimalloc|mt"
  "tokio-native|$TMP/relay-tokio-native|mt"
  "tokio-pgo|$TMP/relay-tokio-pgo|mt"
  "blocking|$TMP/relay-blocking|mt"
  "epoll|$TMP/relay-epoll|mt"
  "compio|$TMP/relay-compio|mt"
  "blocking-splice|$TMP/relay-blocking-splice|mt"
  "compio-splice|$TMP/relay-compio-splice|mt"
)
NCAND=${#CANDIDATES[@]}

echo "[5/6] 5 alternating throughput and 1000-idle-RSS runs"
printf "label\tround\tmib_s\tremaining_bytes\n" > "$OUT/throughput.tsv"
printf "label\tround\trss_kb\tthreads\tfds\n" > "$OUT/rss.tsv"

for round in 0 1 2 3 4; do
  for off in $(seq 0 $((NCAND - 1))); do
    idx=$(( (off + round) % NCAND ))
    IFS='|' read -r label bin mode <<< "${CANDIDATES[$idx]}"
    "$TMP/bench-tools" sink 127.0.0.1:18281 >"$TMP/sink.log" 2>&1 & SP=$!; CLEAN_PIDS="$CLEAN_PIDS $SP"
    sleep 0.15
    RELAY_THREADS=12 "$bin" 127.0.0.1:18280 127.0.0.1:18281 "$mode" >"$TMP/relay.log" 2>&1 & RP=$!; CLEAN_PIDS="$CLEAN_PIDS $RP"
    sleep 0.3
    if ! kill -0 "$RP" 2>/dev/null; then
      echo "FAIL $label round $round relay exited: $(cat "$TMP/relay.log")" >&2
      kill_wait "$SP"
      exit 1
    fi
    out=$(timeout 60 "$TMP/bench-tools" loadgen 127.0.0.1:18280 33554432 8)
    mib=$(echo "$out" | sed -n 's/.*mib_s \([0-9.]*\).*/\1/p')
    rem=$(echo "$out" | sed -n 's/.*remaining \([0-9]*\).*/\1/p')
    printf "%s\t%s\t%s\t%s\n" "$label" "$round" "$mib" "$rem" >> "$OUT/throughput.tsv"
    kill_wait "$RP" "$SP"
  done
done

for round in 0 1 2 3 4; do
  for off in $(seq 0 $((NCAND - 1))); do
    idx=$(( (off + round) % NCAND ))
    IFS='|' read -r label bin mode <<< "${CANDIDATES[$idx]}"
    "$TMP/bench-tools" sink 127.0.0.1:18281 hold >"$TMP/sink.log" 2>&1 & SP=$!; CLEAN_PIDS="$CLEAN_PIDS $SP"
    sleep 0.15
    RELAY_THREADS=12 "$bin" 127.0.0.1:18280 127.0.0.1:18281 "$mode" >"$TMP/relay.log" 2>&1 & RP=$!; CLEAN_PIDS="$CLEAN_PIDS $RP"
    sleep 0.3
    if ! kill -0 "$RP" 2>/dev/null; then
      echo "FAIL $label round $round relay exited: $(cat "$TMP/relay.log")" >&2
      kill_wait "$SP"
      exit 1
    fi
    "$TMP/bench-tools" idle 127.0.0.1:18280 1000 >"$TMP/idle.log" 2>&1 & IP=$!; CLEAN_PIDS="$CLEAN_PIDS $IP"
    ok=0
    for _ in $(seq 1 600); do
      sfds=$(ls "/proc/$SP/fd" 2>/dev/null | wc -l || echo 0)
      if [ "$sfds" -ge 1003 ]; then ok=1; break; fi
      if ! kill -0 "$RP" 2>/dev/null; then break; fi
      sleep 0.05
    done
    sleep 0.3
    rss=$(awk '/VmRSS/{print $2}' "/proc/$RP/status" 2>/dev/null || echo 0)
    th=$(awk '/Threads/{print $2}' "/proc/$RP/status" 2>/dev/null || echo 0)
    fds=$(ls "/proc/$RP/fd" 2>/dev/null | wc -l || echo 0)
    if [ "$ok" != 1 ]; then
      echo "WARN $label round $round idle connections not all established (sink_fds=$sfds)" >&2
    fi
    printf "%s\t%s\t%s\t%s\t%s\n" "$label" "$round" "$rss" "$th" "$fds" >> "$OUT/rss.tsv"
    kill_wait "$IP" "$RP" "$SP"
    sleep 0.2
  done
done

echo "[6/6] statistics"
python3 - "$OUT" <<'PY'
import csv, statistics, sys, os
out = sys.argv[1]
def summarize(path, col, outname, extra=None):
    rows = list(csv.DictReader(open(path), delimiter='\t'))
    labels = []
    for r in rows:
        if r['label'] not in labels: labels.append(r['label'])
    with open(os.path.join(out, outname), 'w') as f:
        cols = ['label', 'runs', 'median', 'min', 'max'] + (extra or [])
        f.write('\t'.join(cols) + '\n')
        for lab in labels:
            vals = [float(r[col]) for r in rows if r['label'] == lab]
            med = statistics.median(vals)
            line = [lab, str(len(vals)), f'{med:.2f}', f'{min(vals):.2f}', f'{max(vals):.2f}']
            if extra:
                for e in extra:
                    line.append(sorted({r[e] for r in rows if r['label'] == lab})[0])
            f.write('\t'.join(line) + '\n')
summarize(os.path.join(out, 'throughput.tsv'), 'mib_s', 'throughput-summary.tsv', ['remaining_bytes'])
summarize(os.path.join(out, 'rss.tsv'), 'rss_kb', 'rss-summary.tsv', ['threads', 'fds'])
# build stats
inc = list(csv.DictReader(open(os.path.join(out, 'incremental.tsv')), delimiter='\t'))
with open(os.path.join(out, 'incremental-summary.tsv'), 'w') as f:
    f.write('label\truns\tmedian_s\tmin_s\tmax_s\n')
    for lab in ['dev-incremental', 'release-incremental']:
        vals = [float(r['seconds']) for r in inc if r['label'] == lab]
        f.write(f"{lab}\t{len(vals)}\t{statistics.median(vals):.2f}\t{min(vals):.2f}\t{max(vals):.2f}\n")
PY

echo "--- throughput summary (MiB/s, 5 alternating runs) ---"
cat "$OUT/throughput-summary.tsv"
echo "--- RSS at 1000 idle connections (kB, 5 alternating runs) ---"
cat "$OUT/rss-summary.tsv"
echo "--- build matrix ---"
cat "$OUT/build.tsv"
echo "--- incremental summary ---"
cat "$OUT/incremental-summary.tsv"
echo "--- dependencies ---"
cat "$OUT/deps.txt"
echo "--- audits ---"
cat "$OUT/audit.txt"
echo "artifacts: $OUT"
