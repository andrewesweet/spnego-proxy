#!/bin/sh
# Downloads the RFC texts that the rules quote, and checks them against rfc.sha256.
set -eu
cd "$(dirname "$0")"
mkdir -p rfc
while read -r sum name; do
	echo "$sum  rfc/$name" | sha256sum --status -c 2>/dev/null && continue
	curl -fsS -o "rfc/$name.part" "https://www.rfc-editor.org/rfc/$name"
	echo "$sum  rfc/$name.part" | sha256sum --quiet -c
	mv "rfc/$name.part" "rfc/$name"
done <rfc.sha256
