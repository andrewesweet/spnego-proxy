#!/usr/bin/env bash
# The checks of the Goose version: test.sh format | lint | unit [NAME...]
set -euo pipefail
cd "$(dirname "$0")"
goose=${GOOSE:-$HOME/.local/share/goose-toolchain/939062aa/bin/goose}
cc=/usr/bin/clang-20
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Tests import the sources by name, so both are copied into one folder. Each
# build has a GOOSE_HOME of its own, because parallel builds must not share one.
stage() { cp src/*.goose tests/*.goose "$work"; }
build() { # NAME [OPTION...]
	local name=$1
	shift
	(cd "$work" && GOOSE_HOME="$work/home-$name" "$goose" build --cc "$cc" --stack-reserve 16M "$@" \
		-o "$work/$name" "$name.goose" >"$work/$name.log" 2>&1) || { cat "$work/$name.log" >&2; return 1; }
}
# The log lines of the proxy matter only after a failure.
run() {
	build "$1" --debug
	timeout 120 "$work/$1" 2>"$work/$1.err" || { tail -5 "$work/$1.err" >&2; echo "FAIL: $1" >&2; return 1; }
}

lint() {
	python3 tests/patterns.py --self
	python3 tests/patterns.py src/*.goose tests/*.goose
	"$goose" check src/main.goose
	stage
	tests/constants.sh src >"$work/constants.c"
	"$cc" -c -o /dev/null "$work/constants.c"
	"$cc" -O1 -Wall -Wextra -Werror -o "$work/layout_c" tests/layout.c
	build layout
	"$work/layout" | "$work/layout_c"
}

unit() {
	local names=("$@") name pids=()
	[ $# -gt 0 ] || mapfile -t names < <(cd tests && ls ./*_test.goose | sed 's/^\.\///; s/\.goose$//')
	stage
	for name in "${names[@]}"; do run "$name" & pids+=($!); done
	for name in "${pids[@]}"; do wait "$name"; done
}

case "${1:-}" in
format) "$goose" format --check src tests ;;
lint) lint ;;
unit) shift; unit "$@" ;;
*) echo "usage: test.sh format | lint | unit [NAME...]" >&2; exit 2 ;;
esac
