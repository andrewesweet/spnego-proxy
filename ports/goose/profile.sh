#!/usr/bin/env bash
# Takes the profile that the release build uses: profile.sh writes goose.profdata.
# The load is that of the lab's published scenarios, so it needs the lab and its KDC.
# Take it again when the sources or the compiler change. An old one is ignored, function by function.
set -euo pipefail
cd "$(dirname "$0")"
goose=${GOOSE:-$HOME/.local/share/goose-toolchain/939062aa/bin/goose}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
here=$PWD
# The variable adds options to those that Goose gives clang. Goose ends a program with _Exit, which writes no
# profile. The names of functions must not hold the folder of this build.
CCC_OVERRIDE_OPTIONS="# +-fprofile-generate=$work/raw +-D_Exit=exit +-mllvm +-static-func-full-module-prefix=false" GOOSE_HOME=$work/home \
	"$goose" build --cc /usr/bin/clang-20 --stack-reserve 16M -o "$work/proxy" src/main.goose
cd ../../lab
go build -o "$work/lab" ./cmd/lab
"$work/lab" bench -c goose -bins "train=$work/proxy" -scenarios S1max,S1,S2,S3,S4 -rate-s1 4000 -rate-s2 300 \
	-quick -sigterm -out "$work/out"
llvm-profdata-20 merge -sparse -o "$here/goose.profdata" "$work"/raw/*.profraw
