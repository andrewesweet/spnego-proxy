#!/usr/bin/env bash
# The checks of the Goose version.
#   test.sh format | lint | unit [NAME...]
#   test.sh live CASE...    checks of the whole proxy, listed in tests/live.py
#   test.sh faults          plants a fault for each check, which must then fail
# live and faults need a KDC (krb5-kdc, krb5-admin-server), unshare, openssl and strace.
set -euo pipefail
cd "$(dirname "$0")"
goose=${GOOSE:-$HOME/.local/share/goose-toolchain/939062aa/bin/goose}
cc=/usr/bin/clang-20
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Tests import the sources by name, so both are copied into one folder. Each
# build has a GOOSE_HOME of its own, because parallel builds must not share one.
build() { # OUT PROGRAM PLANTS [OPTION...]
	local out=$1 program=$2 plants=$3 dir=$work/src-$1
	shift 3
	mkdir "$dir"
	cp src/*.goose tests/*.goose "$dir"
	# shellcheck disable=SC2086
	python3 tests/plant.py "$dir" $plants
	(cd "$dir" && GOOSE_HOME="$dir/home" "$goose" build --cc "$cc" --stack-reserve 16M "$@" \
		-o "$work/$out" "$program.goose" >"$work/$out.log" 2>&1) || { cat "$work/$out.log" >&2; echo "BUILD FAILED" >&2; return 1; }
}

all() { # waits for the processes given and fails if one of them did
	local pid bad=0
	for pid in "$@"; do wait "$pid" || bad=1; done
	return $bad
}

# The log lines of the proxy matter only after a failure.
run() { # NAME [PLANTS]
	local out=$1${2:+-$2}
	build "$out" "$1" "$(sed -n 's/^\/\/ plant: //p' "tests/$1.goose") ${2:-}" --debug
	timeout 120 "$work/$out" 2>"$work/$out.err" || { tail -5 "$work/$out.err" >&2; echo "FAIL: $out" >&2; return 1; }
}

lint() {
	python3 tests/patterns.py --self
	python3 tests/patterns.py src/*.goose tests/*.goose
	"$goose" check src/main.goose
	tests/constants.sh src >"$work/constants.c"
	"$cc" -c -o /dev/null "$work/constants.c"
	"$cc" -O1 -Wall -Wextra -Werror -o "$work/layout_c" tests/layout.c
	build layout layout ""
	"$work/layout" | "$work/layout_c"
}

unit() {
	local names=("$@") name pids=()
	[ $# -gt 0 ] || mapfile -t names < <(cd tests && ls ./*_test.goose | sed 's/^\.\///; s/\.goose$//')
	for name in "${names[@]}"; do run "$name" & pids+=($!); done
	all "${pids[@]}"
}

# The binaries that a case needs besides the plain one. Each has the plant of its name.
planted() {
	case $1 in
	close) echo closing ;;
	grant) echo grant ;;
	adoption | adoption-in-drain) echo loop ;;
	adoption-of-login) echo login login-locked ;;
	esac
}

live() { # [-FAULT] CASE...
	local fault= name case pids=() options=()
	[[ $1 != -* ]] || { fault=${1#-}; shift; }
	for name in plain $(for case in "$@"; do planted "$case"; done | sort -u); do
		build "$name$fault" main "${name/plain/} $fault" & pids+=($!)
		options+=("$name=$work/$name$fault")
	done
	all "${pids[@]}"
	pids=()
	for case in "$@"; do timeout 120 python3 -B tests/live.py "${options[@]}" "$case" & pids+=($!); done
	all "${pids[@]}"
}

finds() { # FAULT COMMAND...
	local fault=$1
	shift
	if "$@" >"$work/finds-$fault" 2>&1; then echo "NOT FOUND: $fault by $*"; return 1; fi
	# A check that could not be built has found nothing.
	if grep -q 'BUILD FAILED\|^plant ' "$work/finds-$fault"; then cat "$work/finds-$fault"; return 1; fi
	echo "found: $fault"
}

faults() {
	local pids=() pair fault case
	for pair in high-water:kerberos same-micros:kerberos keep-typed:kerberos one-suffix:rules mapped:rules case-host:rules; do
		finds "${pair%:*}" run "${pair#*:}_test" "${pair%:*}" & pids+=($!)
	done
	all "${pids[@]}"
	pids=()
	for pair in accept-grant:grant void-grant:grant mark-any:rejection no-join:burst close-twice:close whole-records:record \
		any-record:control slow-ticket:control no-header:control \
		early-end:half-close no-write-clock:idle small-pieces:calls late-look:discovery \
		lost-place:adoption lost-mutex:adoption-of-login late-stop:adoption-in-drain; do
		fault=${pair%:*} case=${pair#*:}
		finds "$fault" live "-$fault" "$case" & pids+=($!)
		[ $((${#pids[@]} % 5)) -ne 0 ] || { all "${pids[@]}"; pids=(); }
	done
	all "${pids[@]}"
}

case "${1:-}" in
format) "$goose" format --check src tests ;;
lint) lint ;;
unit) shift; unit "$@" ;;
live) shift; live "$@" ;;
faults) faults ;;
*) sed -n '2,6s/^# \?//p' "$0" >&2; exit 2 ;;
esac
