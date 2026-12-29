#!/usr/bin/env bash
# The checks of the Goose version: test.sh format|lint|unit
set -euo pipefail
cd "$(dirname "$0")"
goose=${GOOSE:-$HOME/.local/share/goose-toolchain/939062aa/bin/goose}

case "${1:-}" in
format) "$goose" format --check src ;;
lint) "$goose" check src/main.goose ;;
unit) "$goose" check src/main.goose ;;
*) echo "usage: test.sh format|lint|unit" >&2; exit 2 ;;
esac
