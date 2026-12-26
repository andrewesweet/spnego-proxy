#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=/tmp/opencode-spike-workers
blood build blood_net.workers.main --release -o "$BIN" >/dev/null
"$BIN"
