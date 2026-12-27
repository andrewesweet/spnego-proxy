#!/usr/bin/env bash
# Checks Places.tla: the clients above K (TUNNEL-19), and the changes that must break it.
# Needs TLA2TOOLS (the path of tla2tools.jar, 1.7.4) and Java 11 or later.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${TLA2TOOLS:?set it to the path of tla2tools.jar}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
runs=0 good=0
check() { # name, property to break or -, fault, number of clients, K, Q, W, F
	local name=$1 breaks=$2 fault=$3 got=broken want=holds what
	runs=$((runs + 1))
	mkdir "$work/$name"
	cp "$here/Places.tla" "$work/$name/"
	what=$(printf 'INVARIANT Counts NotEarly Short Answered Quiet\nPROPERTY Stopped Filled Turn Over')
	case $breaks in
	-) ;;
	safe) want=holds what=$(printf 'SYMMETRY Same\nINVARIANT Counts NotEarly Short Answered Quiet\nPROPERTY Stopped Filled') ;;
	Turn | Stopped | Filled) want="breaks $breaks" what="PROPERTY $breaks" ;;
	*) want="breaks $breaks" what="INVARIANT $breaks" ;;
	esac
	cat >"$work/$name/Places.cfg" <<-CFG
		SPECIFICATION Spec
		CHECK_DEADLOCK FALSE
		$what
		CONSTANTS C={$(seq -s, -f c%g "$4")} K=$5 Q=$6 W=$7 F=$8 Fault="$fault"
	CFG
	(cd "$work/$name" && "${JAVA:-java}" -Xmx3g -XX:+UseParallelGC -jar "$TLA2TOOLS" -lncheck final -workers 1 Places.tla >out 2>&1) || true
	grep -q 'No error has been found' "$work/$name/out" && got=holds
	grep -Eq "(Invariant|Action property) $breaks is violated|Temporal properties were violated" "$work/$name/out" && got="breaks $breaks"
	echo "$name: $got, want $want ($(grep -o '[0-9]* distinct states' "$work/$name/out" | tail -1))"
	if [ "$got" = "$want" ]; then good=$((good + 1)); else tail -40 "$work/$name/out" >&2; fi
}
check one - - 3 1 1 1 1
check wide safe - 4 1 2 1 1
check long - - 3 1 1 2 3
check two - - 4 2 1 1 1
check wideLong safe - 3 1 2 2 3
# What must be possible: each check looks for a state that a correct proxy reaches.
check latePlace NoLatePlace - 2 1 1 2 2
check silent NoSilent - 2 1 1 2 2
check third NoThird - 3 1 1 1 1
check stopDrain NoStopDrain - 2 1 1 1 1
# Planted faults.
check atOnce NotEarly atOnce 3 1 1 1 1
check noLook NotEarly noLook 3 1 1 1 1
check forever Short forever 3 1 1 1 1
check foreverTurn Turn forever 3 1 1 1 1
check silentHold Short silentHold 3 1 1 1 1
check holdDrain Short holdDrain 3 1 1 1 1
check drainFree Counts drainFree 3 1 1 1 1
check noSmallLimit Counts noSmallLimit 3 1 1 1 1
check overK Counts overK 3 1 1 1 1
check drop Answered drop 3 1 1 1 1
check contact Quiet contact 3 1 1 1 1
check lateServe Stopped lateServe 3 1 1 1 1
check ignore Filled ignore 3 1 1 1 1
echo "$good/$runs matched"
[ "$good" = "$runs" ]
