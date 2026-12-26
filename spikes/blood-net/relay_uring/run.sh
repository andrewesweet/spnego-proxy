#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
blood build blood_net.relay_uring.main --release -o /tmp/opencode-spike-relay-uring >/dev/null
blood build blood_net.echo_poll.main --release -o /tmp/opencode-spike-echo-poll >/dev/null
python3 scripts/upstream_echo.py 18251 & up=$!
sleep 0.2
PORT=18250 UPSTREAM_PORT=18251 MAX_CONN=1 /tmp/opencode-spike-relay-uring & p=$!
sleep 0.2
python3 - <<'PY'
import socket
s=socket.create_connection(('127.0.0.1',18250),timeout=2); s.settimeout(2)
s.sendall(b'abc'); s.shutdown(socket.SHUT_WR)
parts=b''
while True:
    d=s.recv(100)
    if not d: break
    parts+=d
print('relay_uring half-close:', parts); s.close()
PY
wait $p; kill $up 2>/dev/null || true; wait $up 2>/dev/null || true
PORT=18252 MAX_CONN=1000 /tmp/opencode-spike-echo-poll & up=$!
PORT=18253 UPSTREAM_PORT=18252 MAX_CONN=1000 /tmp/opencode-spike-relay-uring & p=$!
sleep 0.2
python3 scripts/idle.py 18253 $p 1000 1.5
wait $p; kill $up 2>/dev/null || true; wait $up 2>/dev/null || true
