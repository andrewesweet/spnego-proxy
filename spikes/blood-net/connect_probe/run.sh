#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=/tmp/opencode-spike-connect
blood build blood_net.connect_probe.main --release -o "$BIN" >/dev/null
"$BIN"
