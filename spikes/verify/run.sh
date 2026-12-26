#!/usr/bin/env bash
# Run the P1/P2 conformance-tooling spikes in Go, Rust and Blood.
# Exit 0 only when every "ok" command passes and every "fail" command fails.
set -u

ROOT=$(cd "$(dirname "$0")" && pwd -P)
LOG="$ROOT/logs"
mkdir -p "$LOG"
failures=0

run_ok() {
  local name=$1; shift
  local t0 t1 rc
  t0=$(date +%s%N)
  "$@" >"$LOG/$name.log" 2>&1
  rc=$?
  t1=$(date +%s%N)
  if [ $rc -eq 0 ]; then
    echo "PASS  $name ($(( (t1 - t0) / 1000000 )) ms)"
  else
    echo "FAIL  $name expected success, rc=$rc"
    failures=$((failures + 1))
  fi
}

run_fail() {
  local name=$1; shift
  local t0 t1 rc
  t0=$(date +%s%N)
  "$@" >"$LOG/$name.log" 2>&1
  rc=$?
  t1=$(date +%s%N)
  if [ $rc -ne 0 ]; then
    echo "CAUGHT $name ($(( (t1 - t0) / 1000000 )) ms, rc=$rc)"
  else
    echo "MISSED $name expected failure, but rc=0"
    failures=$((failures + 1))
  fi
}

# ---- Go ----
GO="$ROOT/go"
( cd "$GO" && run_ok go-unit go test -v -count=1 ./... )
( cd "$GO" && run_ok go-race go test -race -v -count=1 -run TestBreakerGood . )
( cd "$GO" && SPIKE_BUG=1 run_fail go-p1-property-bug go test -v -count=1 -run TestPropertyQuick . )
( cd "$GO" && SPIKE_BUG=1 run_fail go-p1-fuzz-bug go test -fuzz=FuzzFraming -fuzztime=15s -run='^$' . )
( cd "$GO" && SPIKE_BUG=unserialised run_fail go-p2-bug-unserialised go test -race -v -count=1 -run TestBreakerBug . )
( cd "$GO" && SPIKE_BUG=max2 run_fail go-p2-bug-max2 go test -race -v -count=1 -run TestBreakerBug . )

# ---- Rust ----
RS="$ROOT/rust"
( cd "$RS" && run_ok rust-p1-proptest cargo test --test p1_proptest )
( cd "$RS" && SPIKE_BUG=1 run_fail rust-p1-proptest-bug cargo test --test p1_proptest p1_property_bug )
( cd "$RS" && SPIKE_BUG=1 run_fail rust-p1-fuzz-bug cargo +nightly fuzz run framing -- -runs=200000 )
( cd "$RS" && run_ok rust-p2-loom-good cargo test --features loom --test p2_loom )
( cd "$RS" && SPIKE_BUG=unserialised run_fail rust-p2-loom-bug-unserialised cargo test --features loom --test p2_loom )
( cd "$RS" && SPIKE_BUG=max2 run_fail rust-p2-loom-bug-max2 cargo test --features loom --test p2_loom )
( cd "$RS" && run_ok rust-p2-shuttle-good cargo test --features shuttle --test p2_shuttle )
( cd "$RS" && SPIKE_BUG=unserialised run_fail rust-p2-shuttle-bug-unserialised cargo test --features shuttle --test p2_shuttle )
( cd "$RS" && SPIKE_BUG=max2 run_fail rust-p2-shuttle-bug-max2 cargo test --features shuttle --test p2_shuttle )

# ---- Blood ----
BL="$ROOT/blood"
( cd "$BL" && run_ok blood-check blood check )
( cd "$BL" && run_ok blood-p1-table-good blood test -k 'p1 table good' )
( cd "$BL" && run_ok blood-p1-property-good blood test -k 'p1 property good' )
( cd "$BL" && run_ok blood-p1-fuzz-good blood test -k 'p1 fuzz good' --engine vm )
( cd "$BL" && run_fail blood-p1-property-bug blood test -k 'p1 property bug' )
( cd "$BL" && run_fail blood-p1-fuzz-bug blood test -k 'p1 fuzz bug' --fuzz 2000 --engine vm )
( cd "$BL" && run_ok blood-p2-model-good blood test -k 'p2 model breaker good' --show-output )
( cd "$BL" && run_ok blood-p2-model-bug-unserialised blood test -k 'p2 model breaker unserialised bug' --show-output )
( cd "$BL" && run_ok blood-p2-model-bug-max2 blood test -k 'p2 model breaker max2 bug' --show-output )
( cd "$BL" && run_ok blood-p2-mutation-gate blood test -k 'p2 model mutation break gate' )
( cd "$BL" && run_ok blood-p2-vm-good blood test -k 'p2 vm scheduler breaker good' --engine vm )
( cd "$BL" && run_ok blood-p2-vm-bug-unserialised blood test -k 'p2 vm scheduler breaker unserialised bug' --engine vm )
( cd "$BL" && run_ok blood-contracts-good blood test -k 'contract good' )
( cd "$BL" && run_fail blood-contracts-requires blood test -k 'contract requires runtime trap' )
( cd "$BL" && run_fail blood-contracts-ensures blood test -k 'contract ensures runtime trap' )

echo
if [ $failures -eq 0 ]; then
  echo "ALL EXPECTATIONS MET (logs in $LOG)"
  exit 0
fi
echo "$failures EXPECTATION(S) MISSED (logs in $LOG)"
exit 1
