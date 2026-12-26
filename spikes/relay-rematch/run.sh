#!/usr/bin/env bash
# Bulk relay comparison on a private loopback, one vCPU per relay.
# Usage: run.sh [rounds]. The host's 127.0.0.1 crosses a Hyper-V adapter; this does not.
set -euo pipefail
cd "$(dirname "$0")"; S=$(cd .. && pwd); B=$(mktemp -d); trap 'rm -rf "$B"' EXIT
(cd go && go build -o "$B/go" main.go) &
(cd "$S/blood-net" && blood build blood_net.relay_poll.main --release -o "$B/blood" >/dev/null) &
(cd "$S/rust-net/relay-tokio" && cargo build -q --release --target-dir "$B/t" && cp "$B/t/release/relay-tokio" "$B/tokio") &
(cd "$S/rust-net/bench-tools" && cargo build -q --release) &
(cd "$S/rust-net/relay-epoll" && cargo build -q --release) &
(cd "$S/rust-net/relay-compio" && cargo build -q --release --features splice) &
(cd "$S/rust-net/relay-blocking" && cargo build -q --release --features splice) &
for j in $(jobs -p); do wait "$j"; done
for f in bench-tools/target/release/bench-tools relay-epoll/target/release/relay-epoll \
  relay-compio/target/release/relay-compio{,-splice} relay-blocking/target/release/relay-blocking{,-splice}; do
  cp "$S/rust-net/$f" "$B/"
done
unshare -Un --map-current-user --keep-caps sh -c 'ip link set lo up; exec python3 -I "$@"' sh "$PWD/drive.py" "$B" "${1:-5}"
