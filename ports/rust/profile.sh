#!/bin/sh
# Tells the compiler which code is hot. The release build of the lab reads the answer from
# proxy.profdata.
#
#   ./profile.sh        builds the program with counters, puts the load of the lab on it, and writes
#                       proxy.profdata. Takes three minutes and needs `rustup component add llvm-tools`.
#   ./profile.sh check  fails if the release build would ignore proxy.profdata.
#
# The compiler finds the counts of a function by its name, and names hold a hash of the features and
# versions of a crate. It says nothing about a profile whose names all differ. So a change of a
# dependency calls for a new profile, and so does a change to the hot paths.
set -eu
cd "$(dirname "$0")"
profdata=$(rustc --print target-libdir)/../bin/llvm-profdata
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

build() { # FLAG
    RUSTFLAGS="-C target-cpu=x86-64-v3 -C $1" CARGO_TARGET_DIR="$work/target" \
        cargo build --release --locked
}

# The names of the crates with the most functions, in the profile or in a program.
crates() {
    grep -oE 'Cs[0-9A-Za-z]+_(12spnego_proxy|5tokio)' | sort | uniq -c | sort -rn |
        awk '!seen[substr($2, length($2) - 5)]++ { print $2 }' | sort
}

if [ "${1-}" != check ]; then
    build "profile-generate=$work/raw"
    rm -rf "$work/raw" # Macros and build scripts have counters too.
    (cd ../../lab && go run ./cmd/lab bench -c rust -quick -sigterm -out "$work/bench" \
        -bins "counting=$work/target/release/spnego-proxy" \
        -scenarios S1,S1max,S2,S3,S4,S5,S8 -rate-s1 4000 -rate-s2 800)
    "$profdata" merge -sparse -o proxy.profdata "$work"/raw/*.profraw
fi
build "profile-use=$PWD/proxy.profdata"
# The names in the profile are compressed.
"$profdata" show --all-functions proxy.profdata | crates > "$work/profile"
nm "$work/target/release/spnego-proxy" | crates > "$work/program"
if ! cmp "$work/profile" "$work/program"; then
    echo "proxy.profdata does not fit this program. Run ./profile.sh" >&2
    exit 1
fi
