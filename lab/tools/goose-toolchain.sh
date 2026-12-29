#!/bin/bash
# goose-toolchain.sh build COMMIT VERSION FILE | install FILE SHA256 VERSION | test VERSION
# build:   compiles the Goose compiler from its source at COMMIT and packs it into FILE.
# install: unpacks FILE into ~/.local/share/goose-toolchain/VERSION and tests it. It changes nothing
#          outside that folder, and refuses one that exists.
# test:    builds and runs a small program with C of its own, and the samples of Goose.
set -euo pipefail
case ${1:-} in
build)
	commit=$2 version=$3 file=$(realpath -m "$4") work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	git clone -q --no-checkout https://github.com/aardappel/goose "$work/src"
	git -C "$work/src" checkout -q --detach "$commit"
	[ "$(git -C "$work/src" rev-parse HEAD)" = "$commit" ] || { echo "give the full commit" >&2; exit 1; }
	cmake -S "$work/src" -B "$work/build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang-20 -DCMAKE_CXX_COMPILER=clang++-20 -DGOOSE_VERSION="$version" -DCMAKE_INSTALL_PREFIX="$work/$version" >"$work/log" ||
		{ tail -20 "$work/log" >&2; exit 1; }
	nice cmake --build "$work/build" --parallel "${JOBS:-2}" >>"$work/log" 2>&1 || { tail -30 "$work/log" >&2; exit 1; }
	cmake --install "$work/build" >>"$work/log"
	cp -R "$work/src/docs" "$work/src/samples" "$work/src/LICENSE" "$work/$version/"
	echo "$commit" >"$work/$version/COMMIT"
	tar -C "$work" --sort=name --owner=0 --group=0 --mtime="$(git -C "$work/src" log -1 --format=%cI)" -cf - "$version" | gzip -n >"$file"
	sha256sum "$file"
	;;
install)
	file=$2 sum=$3 version=$4 root=$HOME/.local/share/goose-toolchain
	echo "$sum  $file" | sha256sum -c --quiet
	[ ! -e "$root/$version" ] || { echo "$root/$version exists" >&2; exit 1; }
	mkdir -p "$root"
	tar -C "$root" -xzf "$file"
	"$0" test "$version"
	;;
test)
	version=$2 root=$HOME/.local/share/goose-toolchain
	goose=$root/$version/bin/goose work=$(mktemp -d)
	trap 'rm -rf "$work"' EXIT
	export GOOSE_HOME=$work/home
	"$goose" version
	printf 'extern fn goose_probe(x: i32) -> i32;\nfn main() { print("probe ", goose_probe(41)); }\n' >"$work/probe.goose"
	printf '#include <stdint.h>\nint32_t goose_probe(int32_t x) { return x + 1; }\n' >"$work/probe.c"
	printf 'c_sources = ["probe.c"];\n' >"$work/probe.build"
	"$goose" build --cc /usr/bin/clang-20 -o "$work/probe" "$work/probe.goose"
	[ "$("$work/probe")" = "probe 42" ] || { echo "the test program does not work" >&2; exit 1; }
	# The samples with a window need packages from the network, and are left out.
	n=0
	cd "$root/$version/samples"
	for source in [0-9]*.goose; do
		case $source in 27_* | 28_* | 29_* | 30_* | 31_*) continue ;; esac
		name=${source#*_} name=${name%.goose}
		include=() input=/dev/null
		[ ! -e "$name.h" ] || include=(--include "$name.h")
		[ ! -e "data/$name.stdin" ] || input=data/$name.stdin
		if ! "$goose" build --cc /usr/bin/clang-20 "${include[@]}" -o "$work/$name" "$source" >"$work/log" 2>&1 ||
			! "$work/$name" <"$input" >"$work/out" 2>>"$work/log" ||
			{ [ -e "expected/$name.out" ] && ! cmp "$work/out" "expected/$name.out"; }; then
			cat "$work/log" >&2
			echo "sample $name fails" >&2
			exit 1
		fi
		n=$((n + 1))
	done
	echo "$n samples build, run and give the expected output"
	echo "works: $goose"
	;;
*) sed -n '2,6p' "$0"; exit 2 ;;
esac
