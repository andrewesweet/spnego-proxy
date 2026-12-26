#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=/tmp/opencode-spike-dns
blood build blood_net.dns_probe.main --release -o "$BIN" >/dev/null
"$BIN"
