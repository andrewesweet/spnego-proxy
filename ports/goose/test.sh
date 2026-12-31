#!/usr/bin/env bash
# The checks of the Goose version.
#   test.sh format | lint | unit [NAME...]
#   test.sh live CASE...    checks of the whole proxy, listed in tests/live.py
#   test.sh faults [FAULT...]  plants a fault for each check, which must then fail
# live and faults need a KDC (krb5-kdc, krb5-admin-server), unshare, openssl and strace.
# unit needs unshare: the loopback of a host may deliver late, as that of WSL does.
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
	timeout 120 unshare -rn sh -c 'ip link set lo up && exec "$0"' "$work/$out" 2>"$work/$out.err" || { tail -5 "$work/$out.err" >&2; echo "FAIL: $out" >&2; return 1; }
}

lint() {
	python3 tests/patterns.py --self
	python3 tests/patterns.py src/*.goose tests/*.goose
	"$goose" check src/main.goose
	tests/constants.sh src >"$work/constants.c"
	"$cc" -c -o /dev/null "$work/constants.c"
	python3 tests/signatures.py src/*.goose >"$work/signatures.cc"
	"$cc" -std=c++20 -fsyntax-only "$work/signatures.cc"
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
	adoption | adoption-in-drain | spread) echo loop ;;
	adoption-of-login) echo login login-locked ;;
	refusal) echo login ;;
	guests) echo guest-late guest-lost ;;
	places) echo places ;;
	quick-close) echo pause ;;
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

# A fault, the check that must find it, and what that check then says.
FAULTS='
high-water    unit kerberos_test and the clock 20270115080000
same-micros   unit kerberos_test two authenticators are the same
keep-typed    unit kerberos_test a password is left
late-token    unit kerberos_test a ticket at 1800036301
one-suffix    unit rules_test -noproxy *.corp.com with notcorp.com gives *.corp.com
mapped        unit rules_test -noproxy 10.0.0.0/8 with ::ffff:10.1.2.3 gives
small-entry   unit rules_test -noproxy Example.COM with example.com gives example.com
case-host     unit rules_test the case of the host matters
blank-gap     unit pattern_test the short way of a request differs
any-octet     unit pattern_test the short way of a request differs
zero-length   unit pattern_test the short way of a request differs
free-fields   unit pattern_test the short way of a request differs
keep-407      unit pattern_test the short way of a response differs
no-gaps       unit pattern_test assert failed
side-of-all   unit limits_test small extensions of many chunks end the body
short-hops    unit limits_test was sent on as
short-time    unit limits_test the duration 2500001h gives false
early-refresh unit breaker_test a refresh came too early
no-refresh    unit breaker_test a refresh was due
wrong-reason  unit tunnel_test wrong log line
changed-byte  unit tunnel_test got "blient 1
short-pipe    unit tunnel_test wrong log line
old-name      live referral Keytab contains no suitable keys
trust-short   live quick-close 502
refusal-as-tunnel live broken-refusal the refusal does not end
accept-grant  live grant assert p.get()[0] == 503 and not trigger.exists()
void-grant    live grant not in time: open
mark-any      live rejection AssertionError: skew
no-join       live burst an answer before the attempt has ended
close-twice   live close assert len(p.said("planted: the source is closed")) == 1
whole-records live record a slow record is cut
any-record    live control whole updates count as progress
slow-ticket   live control a slow update counts after its end
no-header     live control a slow update is not waited for
bare-end      live last-word no close_notify
early-end     live half-close assert facts["1.3"] == facts["1.2"]
no-write-clock live idle p.said("tunnel closed", reason="write_timeout")
no-idle-clock live idle a silent tunnel lives on
small-pieces  live calls too many calls: [505, 505], 0
busy-clock    live calls AssertionError: the clock was set
late-look     live discovery assert p.get(c=c)[0] == 503
any-interim   live hints the connection stays open after a final answer
sixteen       live addresses assert p.get(f"http://many.test:{port}/")[0] == 200
dropped-date  live date assert len(dates) == 1
left-key      live secrets parts of the derived key are in memory
left-password live secrets the password is in memory 1 times
open-refusal  live refusal assert ("Connection: close" in fields) != stays
crowd         live spread an even spread of tunnels:
near-even     live spread an even spread of tunnels:
lost-count    live spread an even spread of tunnels beside older ones:
lost-guest    live spread TimeoutError
lost-turn     live spread many clients for few places:
lost-place    live adoption bads = [p.connect("burst.test:443") for _ in range(3)]
left-open     live places timed out
unwoken       live places timed out
lost-mutex    live adoption-of-login assert [answer(c)[0] for c in clients] == [503] * 3
no-hold       live slow-answer for a slow client:
hold-always   live slow-answer for a client that was quick:
hold-far      live slow-answer from a far server:
generous      live slow-client for a response:
stingy        live slow-client for a tunnel on a fresh connection:
stingy-kept   live slow-client for a tunnel on a kept connection:
unrelenting   live late-reader the client waits for the proxy, and the proxy for the client:
patient       live two-connections clients wait for an answer behind the one that they have not read
hold-on       live two-connections clients wait for an answer behind the one that they have not read
impatient     live two-connections for a client that pauses:
last-write    live two-connections for a client that sips:
late-answer   live stalled an answer within -response-timeout 2s,
late-tunnel   live stalled a tunnel within -idle-timeout 2s,
late-connect  live stalled a CONNECT within -tunnel-setup-timeout 2s,
late-shake    live stalled a handshake within -dial-timeout 2s,
unheard       live stalled an answer within -response-timeout 700ms,
sits-on       live stalled the next client at -max-conns, a half-closed client: 503
sits-on-read  live stalled the next client at -max-conns, a short -read-timeout: 503
cut-drain     live stalled kept answers in KiB in the drain:
cut-next      live stalled kept answers in KiB
guest-anew    live guests a guest waits for a place for 4.0 s: 503
guest-admitted live guests a guest is served after the signal:
guest-unseen  live guests a place is lost with a guest: [200, 503]
cut-last      live stalled last answers in KiB:
cut-refusal   live stalled refusals in KiB:
relenting     live slow-client for a response to an upload:
late-stop     live adoption-in-drain assert took < 1.5 and p.said("all connections drained")
'

finds() { # FAULT KIND CHECK EVIDENCE
	local fault=$1 kind=$2 check=$3 evidence=$4 out=$work/finds-$1
	if [ "$kind" = unit ]; then
		if run "$check" "$fault" >"$out" 2>&1; then echo "NOT FOUND: $fault by $check"; return 1; fi
	elif live "-$fault" "$check" >"$out" 2>&1; then echo "NOT FOUND: $fault by $check"; return 1; fi
	# Another failure than the expected one has found nothing.
	if ! grep -qF -- "$evidence" "$out"; then
		echo "NOT FOUND: $fault by $check, which failed without saying: $evidence"
		grep -v '^{' "$out" | tail -8
		return 1
	fi
	echo "found: $fault by $check: $evidence"
}

faults() { # [FAULT...]
	local fault kind check evidence pids=() checks=() units=() names=() bad=0
	while read -r fault kind check evidence; do
		[ -n "$fault" ] && { [ $# = 0 ] || [[ " $* " = *" $fault "* ]]; } || continue
		names+=("$fault")
		[ "$kind" = live ] && [[ " ${checks[*]} " != *" $check "* ]] && checks+=("$check")
		[ "$kind" = unit ] && [[ " ${units[*]} " != *" $check "* ]] && units+=("$check")
	done <<<"$FAULTS"
	[ $# = 0 ] || [ $# = ${#names[@]} ] || { echo "unknown fault" >&2; return 1; }
	# Without a fault every one of the checks passes.
	[ ${#units[@]} = 0 ] || unit "${units[@]}" >/dev/null || { echo "the checks fail without a fault" >&2; return 1; }
	[ ${#checks[@]} = 0 ] || live "${checks[@]}" >/dev/null 2>&1 || { echo "the checks fail without a fault" >&2; return 1; }
	while read -r fault kind check evidence; do
		[[ " ${names[*]} " = *" $fault "* ]] && [ -n "$fault" ] || continue
		finds "$fault" "$kind" "$check" "$evidence" & pids+=($!)
		[ $((${#pids[@]} % 6)) -ne 0 ] || { all "${pids[@]}" || bad=1; pids=(); }
	done <<<"$FAULTS"
	all "${pids[@]}" || bad=1
	return $bad
}

case "${1:-}" in
format) "$goose" format --check src tests ;;
lint) lint ;;
unit) shift; unit "$@" ;;
live) shift; live "$@" ;;
faults) shift; faults "$@" ;;
*) sed -n '2,7s/^# \?//p' "$0" >&2; exit 2 ;;
esac
