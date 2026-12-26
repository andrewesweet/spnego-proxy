#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=/tmp/opencode-spike-echo-pool
blood build blood_net.echo_pool.main --release -o "$BIN" >/dev/null
# quick echo + half-close
PORT=18201 MAX_CONN=1 "$BIN" & p=$!
sleep 0.2
python3 - <<'PY'
import socket
s=socket.create_connection(('127.0.0.1',18201),timeout=2); s.settimeout(2)
s.sendall(b'abc'); s.shutdown(socket.SHUT_WR)
print('echo_pool half-close:', s.recv(100)); s.close()
PY
wait $p
# 1000 idle connections
PORT=18202 MAX_CONN=1000 "$BIN" & p=$!
sleep 0.2
python3 scripts/idle.py 18202 $p 1000 1.5
wait $p
# width / carrier_limit probe
blood build blood_net.stats.main --release -o /tmp/opencode-spike-stats >/dev/null
env /tmp/opencode-spike-stats
BLOOD_THREADS=64 /tmp/opencode-spike-stats
BLOOD_THREADS=1000 /tmp/opencode-spike-stats
