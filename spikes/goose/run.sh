#!/usr/bin/env bash
# Builds and runs every program of the go/no-go test, in about a minute.
#   flock /tmp/spnego-proxy-lab.lock spikes/goose/run.sh
# It takes no lock itself. GOOSE names another compiler, WORK another folder.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
goose=${GOOSE:-$HOME/.local/share/goose-toolchain/939062aa/bin/goose}
work=${WORK:-$(mktemp -d)}
bin=$work/bin
export GOOSE_HOME=$work/goose-home
mkdir -p "$bin"
pids=()
finish() {
	for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done
	[ -n "${WORK:-}" ] || rm -rf "$work"
}
trap finish EXIT
cd "$here"

build() { # NAME SOURCE [OPTION...]
	local name=$1 source=$2
	shift 2
	"$goose" build --cc "${CC:-/usr/bin/clang-20}" -o "$bin/$name" "$@" "$source" >"$work/$name.log" 2>&1 ||
		{ cat "$work/$name.log" >&2; exit 1; }
}
serve() { # PROGRAM [ARGUMENT...]: sets pid and port
	"$bin/$1" "${@:2}" >"$work/served" 2>&1 &
	pid=$!
	pids+=("$pid")
	for _ in $(seq 100); do
		port=$(awk '/^port/ { print $2 }' "$work/served")
		[ -z "$port" ] || return 0
		sleep 0.02
	done
	cat "$work/served" >&2
	return 1
}
stop() { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
refused() {
	if "$bin/login" "$@" >"$work/login"; then echo "FAIL: accepted" >&2; exit 1; fi
	tail -1 "$work/login"
}
load() { "$bin/load" -proxy "127.0.0.1:$port" -pid "$pid" "$@"; }

if [ "${1:-}" = kdc ]; then
	ip link set lo up
	rm -rf "$work/kdc"
	kdc=$("$here/../kerberos/kdc.sh" start "$work/kdc")
	trap '"$here/../kerberos/kdc.sh" stop "$kdc"' EXIT
	# shellcheck disable=SC1091
	. "$kdc/env.sh"
	export KRB5CCNAME=FILE:/nonexistent/cache
	who=$KRB5_USER@$KRB5_REALM spn=$KRB5_SPN@$KRB5_REALM
	"$bin/login" "$who" "$spn" "$KRB5_PASSWORD_FILE" 2000 | tee "$work/login" | grep -v '^token'
	echo "MIT accepts it: $("$bin/verify" "$(awk '/^token/ { print $2 }' "$work/login")")"
	echo wrong >"$work/wrong"
	refused "$who" "$spn" "$work/wrong"
	refused "$who" "HTTP/nobody@$KRB5_REALM" "$KRB5_PASSWORD_FILE"
	"$here/../kerberos/kdc.sh" stop "$kdc"
	refused "$who" "$spn" "$KRB5_PASSWORD_FILE"
	exit 0
fi

echo "== build with $("$goose" version | head -1)"
for p in reach layout tunnels login contain beyond space upstream_tls; do build $p $p.goose; done
build beyond beyond.goose --stack-reserve 16M
printf '#!/bin/sh\nexec %s -rdynamic "$@"\n' "${CC:-/usr/bin/clang-20}" >"$work/cc-rdynamic"
chmod +x "$work/cc-rdynamic"
CC=$work/cc-rdynamic build callback callback.goose
cc -O2 -Wall -Wextra -o "$bin/layout_test" layout_test.c
cc -O2 -o "$bin/verify" ../kerberos/verify.c -lgssapi_krb5 -lkrb5
(cd .. && go build -o "$bin/load" ./goose/load && go build -o "$bin/tlsserver" ./goose/tlsserver)
echo "lines of C of our own in these programs: $(cat ./*.build ./*.h 2>/dev/null | wc -l)"

echo "== how far extern fn goes"
"$bin/reach"
"$bin/layout" | "$bin/layout_test"
echo "a callback: $("$bin/callback" 2>&1 | tail -1 || true)"

echo "== 1. one loop, one thread, a coroutine for each tunnel"
for n in 1000 4096; do
	serve tunnels splice
	load -n $n -bytes 1048576
	stop
done

echo "== 2. Kerberos"
WORK=$work unshare -rn "$here/run.sh" kdc

echo "== 3. a failed run-time check"
for mode in bare leave unshare adopt; do
	echo "-- $mode"
	serve contain $mode 4
	load -mode crash -n 1000 -wait 1s
	stop
	grep -v '^port' "$work/served" || true
done
echo "-- adopt, one worker, 100 losses while 1000 tunnels carry bytes"
serve contain adopt 1
load -n 1000 -bytes 2097152 -poison 100
stop
grep '^adopted' "$work/served" | tr -d , | sort -n -k6 | tail -1 | sed 's/^/the slowest: /'
echo "-- what a contained worker does not contain"
for how in bounds data native exit pointer; do
	code=0
	{ (ulimit -c 0; "$bin/beyond" $how) >"$work/beyond" 2>&1 || code=$?; } 2>/dev/null
	echo "$how: exit $code, $(head -c 90 "$work/beyond" | head -1)"
done

echo "== 4. address space"
"$goose" check --stacks contain.goose 2>&1 | grep -E 'regions'
"$bin/space" 4096
echo "mappings that a process may have here: $(cat /proc/sys/vm/max_map_count)"
for reserve in 2G 64M 16M 1M; do
	build contain-$reserve contain.goose --stack-reserve $reserve
	for limit in 32000000 8000000 2000000; do
		ran=
		if (ulimit -v $limit; serve contain-$reserve adopt 8; echo "$pid $port" >"$work/at") 2>/dev/null; then
			read -r pid port <"$work/at"
			sleep 0.1
			size=$(awk '/VmSize/ { print $2 }' "/proc/$pid/status" 2>/dev/null || true)
			if [ -n "$size" ] && load -n 200 -bytes 65536 -poison 3 >"$work/out" 2>&1; then ran="runs, $size kB"; fi
			kill "$pid" 2>/dev/null || true
		fi
		[ -n "$ran" ] || ran=$(grep -v '^port' "$work/served" | head -1)
		echo "$reserve for each stack, 8 workers, ulimit -v $limit: $ran"
	done
done

echo "== 5. splice against a copy through Goose"
for _ in 1 2 3; do
	for how in splice copy; do
		serve tunnels $how
		echo "$how $(load -mode bulk -n 16 -bytes 536870912)"
		stop
	done
done

echo "== 6. TLS to an upstream"
"$bin/tlsserver" "$work/ca.pem" >"$work/ports" &
pids+=($!)
until [ -s "$work/ports" ]; do sleep 0.02; done
read -r secure silent plain <"$work/ports"
"$bin/upstream_tls" "$work/ca.pem" upstream.test "$secure" "$silent" "$plain" 200
echo "== done"
