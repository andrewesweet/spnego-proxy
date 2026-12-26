#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
HTTP_DIR=$(for d in "$HOME"/.cache/blood/v1/pkgs/*/; do if grep -q 'name: "http"' "$d/package.blood" 2>/dev/null; then echo "$d"; break; fi; done)
if [ -z "$HTTP_DIR" ]; then
  echo "http package not in cache; run blood pkg add http in a temp package first" >&2
  exit 1
fi
echo "http source: $HTTP_DIR"
grep -n 'pub struct http.RequestHead\|pub struct http.WireRequest\|headers: std.bytes.Span\|fn note_content_length_slow\|pub fn http.next_request\|pub struct http.Request {' "$HTTP_DIR/http.blood" "$HTTP_DIR/app/app.blood" | head -20
grep -n 'chunk_ext_step\|ChunkExt\|trailers\|Trailer' "$HTTP_DIR/h1/chunked.blood" | head -20
grep -n 'final_wire_head\|Interim\|interim 1xx\|1xx' "$HTTP_DIR/h1/conn.blood" | head -20
