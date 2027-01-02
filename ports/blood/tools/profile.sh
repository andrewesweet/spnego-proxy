#!/bin/sh
# Needs Linux, the lab, clang 20 with runtime and llvm-profdata 20 (clang-20, libclang-rt-20-dev, llvm-20; LLVM_PROFDATA overrides).
# LAB_GENERATOR_CPUS and LAB_UPSTREAM_CPUS choose helper CPUs under 12.
set -eu
cd "$(dirname "$0")/.."
# Without it blood takes the newest clang that it finds, as the lab does.
unset BLOOD_CC
merge=${LLVM_PROFDATA:-llvm-profdata-20}
command -v "$merge" >/dev/null || { echo "no $merge" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/raw"
blood build proxy.main --lto full --pgo "generate=$tmp/raw" -o "$tmp/proxy"

# The lab sends SIGKILL, which writes no counts; give each proxy SIGTERM while its load runs.
cat >"$tmp/counted" <<END
#!/bin/sh
export LLVM_PROFILE_FILE='$tmp/raw/%p-%m.profraw'
(sleep 4; exec kill -TERM \$\$) &
exec '$tmp/proxy' "\$@"
END
chmod +x "$tmp/counted"

echo '{"name":"crowd","conns":512}' >"$tmp/crowd.json"
# Each request has a new trace id.
echo '{"name":"changing","changing":100}' >"$tmp/changing.json"

had=0
for scenario in S1max crowd changing S2 S3 S4; do
    set -- -scenarios "$scenario"
    [ -f "$tmp/$scenario.json" ] && set -- -scenarios S1max -workload "$tmp/$scenario.json"
    now=$had
    # The tunnels of S4 end together with the scenario, and the lab may kill the proxy before it
    # has written its counts.
    for try in 1 2 3; do
        [ "$now" -le "$had" ] || break
        (cd ../../lab && go run ./cmd/lab bench -c blood -bins "counted=$tmp/counted" \
            "$@" -rate-s2 200 -out "$tmp/$scenario-$try") >"$tmp/log" 2>&1 || :
        now=$(find "$tmp/raw" -name '*.profraw' | wc -l)
    done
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
