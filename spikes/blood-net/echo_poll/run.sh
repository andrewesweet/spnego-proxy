#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=/tmp/opencode-spike-echo-poll
blood build blood_net.echo_poll.main --release -o "$BIN" >/dev/null
PORT=18211 MAX_CONN=1 "$BIN" & p=$!
sleep 0.2
python3 - <<'PY'
import socket
s=socket.create_connection(('127.0.0.1',18211),timeout=2); s.settimeout(2)
s.sendall(b'abc'); s.shutdown(socket.SHUT_WR)
parts=b''
while True:
    d=s.recv(100)
    if not d: break
    parts+=d
print('echo_poll half-close:', parts); s.close()
PY
wait $p
PORT=18212 MAX_CONN=1000 "$BIN" & p=$!
sleep 0.2
python3 scripts/idle.py 18212 $p 1000 1.5
wait $p
