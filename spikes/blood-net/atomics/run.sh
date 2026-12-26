#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=/tmp/opencode-spike-atomics
blood build blood_net.atomics.main --release -o "$BIN" >/dev/null
"$BIN"
