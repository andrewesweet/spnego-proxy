#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=/tmp/opencode-spike-ffi
blood build blood_net.ffi_sockets.main --release -o "$BIN" >/dev/null
out=$("$BIN")
echo "$out"
grep -q 'tcp_nodelay=1' <<<"$out"
grep -q 'keepalive=1 idle=7 intvl=5 cnt=3' <<<"$out"
grep -q 'recv_timeout_hit=true' <<<"$out"
grep -q 'splice_rc=6' <<<"$out"
