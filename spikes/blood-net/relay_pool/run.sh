#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
blood build blood_net.relay_pool.main --release -o /tmp/opencode-spike-relay-pool >/dev/null
blood build blood_net.echo_poll.main --release -o /tmp/opencode-spike-echo-poll >/dev/null
PORT=18241 MAX_CONN=1000 /tmp/opencode-spike-echo-poll & up=$!
PORT=18242 UPSTREAM_PORT=18241 MAX_CONN=1000 /tmp/opencode-spike-relay-pool & p=$!
sleep 0.2
python3 scripts/idle.py 18242 $p 1000 1.5
kill $p $up 2>/dev/null || true; wait $p $up 2>/dev/null || true
