#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
rm -f /tmp/opencode-facts-dev /tmp/opencode-facts-rel
echo '== cold (BLOOD_OBJ_CACHE=0) =='
/usr/bin/time -f 'dev cold wall=%e' env BLOOD_OBJ_CACHE=0 blood build blood_net.relay_poll.main --dev -o /tmp/opencode-facts-dev 2>&1 | tail -1
/usr/bin/time -f 'release cold wall=%e' env BLOOD_OBJ_CACHE=0 blood build blood_net.relay_poll.main --release -o /tmp/opencode-facts-rel 2>&1 | tail -1
echo '== warm =='
/usr/bin/time -f 'dev warm wall=%e' blood build blood_net.relay_poll.main --dev -o /tmp/opencode-facts-dev 2>&1 | tail -1
/usr/bin/time -f 'release warm wall=%e' blood build blood_net.relay_poll.main --release -o /tmp/opencode-facts-rel 2>&1 | tail -1
ls -l /tmp/opencode-facts-dev /tmp/opencode-facts-rel
ldd /tmp/opencode-facts-rel
echo '== opt sizes =='
cp relay_poll.blood /tmp/opencode-facts-relay.blood.bak
trap 'cp /tmp/opencode-facts-relay.blood.bak relay_poll.blood' EXIT
echo "// facts" >> relay_poll.blood
for opt in 0 1 2 3 s z; do blood build blood_net.relay_poll.main --release --opt=$opt -o /tmp/opencode-facts-opt-$opt >/dev/null 2>&1; echo "opt=$opt size=$(stat -c%s /tmp/opencode-facts-opt-$opt)"; done
echo '== lto =='
for lto in off thin full; do blood build blood_net.relay_poll.main --release --lto=$lto -o /tmp/opencode-facts-lto-$lto >/dev/null 2>&1; echo "lto=$lto size=$(stat -c%s /tmp/opencode-facts-lto-$lto)"; done
cp /tmp/opencode-facts-relay.blood.bak relay_poll.blood
echo '== pgo =='
rm -rf /tmp/opencode-facts-pgo && mkdir -p /tmp/opencode-facts-pgo
blood build blood_net.flags.main --release --pgo generate=/tmp/opencode-facts-pgo -o /tmp/opencode-facts-pgo-gen >/dev/null 2>&1
/tmp/opencode-facts-pgo-gen -addr x -timeout 30s 2>/dev/null || true
llvm-profdata-18 merge -o /tmp/opencode-facts-pgo/merged.profdata /tmp/opencode-facts-pgo/*.profraw
blood build blood_net.flags.main --release --pgo use=/tmp/opencode-facts-pgo/merged.profdata -o /tmp/opencode-facts-pgo-use 2>&1 | tail -2
echo "pgo-gen size=$(stat -c%s /tmp/opencode-facts-pgo-gen) profraw=$(ls /tmp/opencode-facts-pgo/*.profraw | wc -l) pgo-use size=$(stat -c%s /tmp/opencode-facts-pgo-use) base=$(stat -c%s /tmp/opencode-spike-flags 2>/dev/null || echo n/a)"
echo '== BLOOD_CPU =='
for cpu in native generic; do BLOOD_CPU=$cpu blood build blood_net.relay_poll.main --release -o /tmp/opencode-facts-cpu-$cpu >/dev/null 2>/tmp/opencode-facts-cpu-$cpu.err || true; echo "cpu=$cpu size=$(stat -c%s /tmp/opencode-facts-cpu-$cpu 2>/dev/null || echo n/a) warnings=$(grep -c 'not a recognized' /tmp/opencode-facts-cpu-$cpu.err || true)"; done
set +e
BLOOD_CPU=bogus blood build blood_net.bug_cpu.main --release -o /tmp/opencode-facts-cpu-bogus >/tmp/opencode-facts-cpu-bogus.out 2>&1
echo "cpu=bogus rc=$? first=$(head -1 /tmp/opencode-facts-cpu-bogus.out) last=$(grep -m1 'LLVM ERROR' /tmp/opencode-facts-cpu-bogus.out)"
