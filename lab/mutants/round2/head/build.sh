#!/bin/sh
# Usage: build.sh output [large|small|edge|contact|connect|target|memory|partial|late-partial|early-idle|head-body|silent|lf|both]
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$dir/../../../.." && pwd)
out=$(realpath -m "$1")
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$root"
src=$root/internal/proxy
sed '/_, err := s.reqReader.Peek(1)/i\	if !s.trialHead() { return nil, errSessionShutdown }
' "$src/forward.go" > "$tmp/forward.go"
cat > "$tmp/overlay.json" <<JSON
{"Replace":{"$src/forward.go":"$tmp/forward.go","$src/trial.go":"$dir/guard.go.txt"}}
JSON
go build -overlay="$tmp/overlay.json" -ldflags "-X $(go list -m)/internal/proxy.headFault=${2:-none}" -o "$out" .
