#!/bin/sh
# Takes the profile that the release build uses, and writes it to proxy.profdata.
# Run it on Linux after every change of the code, with nothing else running.
#
# It builds a proxy that counts, puts it under the load of the lab, one core and
# one scenario after the other, and merges what they counted. The run needs what
# the lab needs, and also clang 20 with its runtime and llvm-profdata 20 (Debian
# and Ubuntu: clang-20, libclang-rt-20-dev and llvm-20). LLVM_PROFDATA names
# another llvm-profdata. LAB_GENERATOR_CPUS and LAB_UPSTREAM_CPUS choose the
# CPUs of the helpers on a machine with fewer than 12.
set -eu
cd "$(dirname "$0")/.."
# So blood takes the newest clang that it finds, as the lab does.
unset BLOOD_CC
merge=${LLVM_PROFDATA:-llvm-profdata-20}
command -v "$merge" >/dev/null || { echo "no $merge" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/raw"
blood build proxy.main --pgo "generate=$tmp/raw" -o "$tmp/proxy"

# The lab ends a proxy with SIGKILL, and then no counts are written. So each one
# gets SIGTERM while its load still runs. The rows of the lab do not count.
cat >"$tmp/counted" <<END
#!/bin/sh
export LLVM_PROFILE_FILE='$tmp/raw/%p-%m.profraw'
(sleep 4; exec kill -TERM \$\$) &
exec '$tmp/proxy' "\$@"
END
chmod +x "$tmp/counted"

# With 512 connections the loop finds many more events in a round than with the
# 64 of S1max.
echo '{"name":"crowd","conns":512}' >"$tmp/crowd.json"

had=0
for scenario in S1max crowd S2 S3 S4; do
    set -- -scenarios "$scenario"
    [ "$scenario" = crowd ] && set -- -scenarios S1max -workload "$tmp/crowd.json"
    (cd ../../lab && go run ./cmd/lab bench -c blood -bins "counted=$tmp/counted" \
        "$@" -rate-s2 200 -out "$tmp/$scenario") >"$tmp/log" 2>&1 || :
    now=$(find "$tmp/raw" -name '*.profraw' | wc -l)
    if [ "$now" -le "$had" ]; then
        cat "$tmp/log" >&2
        echo "$scenario left no counts" >&2
        exit 1
    fi
    echo "$scenario: $((now - had)) runs counted"
    had=$now
done
"$merge" merge -o proxy.profdata "$tmp"/raw/*.profraw
"$merge" show proxy.profdata
