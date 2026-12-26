#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
blood build blood_net.relay_poll.main --release -o /tmp/opencode-bench-blood-relay >/dev/null
go build -o /tmp/opencode-bench-go-relay relay_go.go
go build -o /tmp/opencode-bench-harness bench_relay.go
python3 - <<'PY'
import os,subprocess,statistics
blood=[]; go=[]
for i in range(5):
    for kind,bin_,store in [('blood','/tmp/opencode-bench-blood-relay',blood),('go','/tmp/opencode-bench-go-relay',go)]:
        env=dict(os.environ, PORT=str(19500+i*4+(0 if kind=='blood' else 2)), UPSTREAM_PORT=str(19600+i*4+(0 if kind=='blood' else 2)))
        out=subprocess.check_output(['/tmp/opencode-bench-harness',bin_],env=env,text=True).strip()
        parts=out.split(); ms=parts[0]; mbs=parts[2]
        store.append((float(ms),float(mbs)))
        print(f'{kind:5s} run {i+1}: {ms} ms {mbs} MB/s')
for kind,vals in [('blood',blood),('go',go)]:
    ts=[v[0] for v in vals]; rs=[v[1] for v in vals]
    print(f'{kind} median: {statistics.median(ts):.1f} ms {statistics.median(rs):.1f} MB/s range: {min(ts):.1f}-{max(ts):.1f} ms {min(rs):.1f}-{max(rs):.1f} MB/s')
PY
