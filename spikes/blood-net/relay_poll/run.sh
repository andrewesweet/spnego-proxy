#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
blood build blood_net.relay_poll.main --release -o /tmp/opencode-spike-relay-poll >/dev/null
blood build blood_net.echo_poll.main --release -o /tmp/opencode-spike-echo-poll >/dev/null
python3 scripts/upstream_echo.py 18231 & up=$!
sleep 0.2
PORT=18230 UPSTREAM_PORT=18231 MAX_CONN=1 /tmp/opencode-spike-relay-poll & p=$!
sleep 0.2
python3 - <<'PY'
import socket
s=socket.create_connection(('127.0.0.1',18230),timeout=2); s.settimeout(2)
s.sendall(b'abc'); s.shutdown(socket.SHUT_WR)
parts=b''
while True:
    d=s.recv(100)
    if not d: break
    parts+=d
print('relay_poll half-close:', parts); s.close()
PY
wait $p; kill $up 2>/dev/null || true; wait $up 2>/dev/null || true
PORT=18232 MAX_CONN=1000 /tmp/opencode-spike-echo-poll & up=$!
PORT=18233 UPSTREAM_PORT=18232 MAX_CONN=1000 /tmp/opencode-spike-relay-poll & p=$!
sleep 0.2
python3 scripts/idle.py 18233 $p 1000 1.5
wait $p; kill $up 2>/dev/null || true; wait $up 2>/dev/null || true
