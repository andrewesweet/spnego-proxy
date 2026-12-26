#!/bin/sh
# Downloads the RFC texts that the rules quote, and checks them against rfc.sha256.
set -eu
cd "$(dirname "$0")"
mkdir -p rfc
while read -r _ name; do
	[ -f "rfc/$name" ] || curl -fsS -o "rfc/$name" "https://www.rfc-editor.org/rfc/$name"
done <rfc.sha256
cd rfc && sha256sum --quiet -c ../rfc.sha256
