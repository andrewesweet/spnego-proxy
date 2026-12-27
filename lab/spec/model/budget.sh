#!/usr/bin/env bash
# Checks Budget.tla: the bound of BREAKER-15 (PROMISE-B2), and five changes that must break it.
# Needs TLA2TOOLS (the path of tla2tools.jar, 1.7.4) and Java 11 or later.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
: "${TLA2TOOLS:?set it to the path of tla2tools.jar}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
bad=0
check() { # name, invariant, wanted verdict, constants...
	local name=$1 inv=$2 want=$3 got=broken
	shift 3
	mkdir "$work/$name"
	cp "$here/Budget.tla" "$work/$name/"
	{
		printf 'SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\nINVARIANT %s\nCONSTANTS\n' "$inv"
		printf ' %s\n' "$@"
	} >"$work/$name/Budget.cfg"
	(cd "$work/$name" && "${JAVA:-java}" -Xmx2g -XX:+UseParallelGC -jar "$TLA2TOOLS" -workers 1 Budget.tla >out 2>&1) || true
	grep -q 'No error has been found' "$work/$name/out" && got=holds
	grep -q "Invariant $inv is violated" "$work/$name/out" && got=fails
	echo "$name: $got, want $want ($(grep -o '[0-9]* distinct states' "$work/$name/out" | tail -1))"
	[ "$got" = "$want" ] || bad=1
}
timing="L=1 Late=2"
# shellcheck disable=SC2086
{
	check four AtMostB holds B=4 Pause=34 Reset=30 Others=FALSE Refund=\"one\" EndClock=TRUE $timing
	check two AtMostB holds B=2 Pause=34 Reset=30 Others=FALSE Refund=\"one\" EndClock=TRUE $timing
	check reached NotB fails B=4 Pause=34 Reset=30 Others=FALSE Refund=\"one\" EndClock=TRUE $timing
	check wait16 AtMostB fails B=4 Pause=32 Reset=30 Others=FALSE Refund=\"one\" EndClock=TRUE $timing
	check fromSending AtMostB holds B=4 Pause=34 Reset=30 Others=FALSE Refund=\"one\" EndClock=FALSE $timing
	check refundsAll AtMostB fails B=4 Pause=34 Reset=30 Others=FALSE Refund=\"all\" EndClock=TRUE $timing
	check refundsCopies AtMostB fails B=4 Pause=34 Reset=30 Others=FALSE Refund=\"group\" EndClock=TRUE $timing
	check forgets30 AtMostB fails B=4 Pause=34 Reset=60 Others=FALSE Refund=\"one\" EndClock=TRUE $timing
	check otherClient AtMostB fails B=4 Pause=34 Reset=30 Others=TRUE Refund=\"one\" EndClock=TRUE $timing
}
exit $bad
