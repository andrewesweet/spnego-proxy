#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=/tmp/opencode-spike-flags
blood build blood_net.flags.main --release -o "$BIN" >/dev/null
python3 - "$BIN" <<'PY'
import json,subprocess,sys
bin=sys.argv[1]
cases=[
    (['-addr','x','-timeout','30s'],'x',30_000_000_000),
    (['-addr=y','--timeout=5m'],'y',300_000_000_000),
    (['--addr','z','--timeout','2m30s'],'z',150_000_000_000),
]
for args,addr,ns in cases:
    r=subprocess.run([bin]+args,capture_output=True,text=True)
    assert r.returncode==0, (args,r.returncode,r.stderr)
    assert r.stdout=='', (args,r.stdout)
    line=json.loads(r.stderr)
    assert line['addr']==addr and line['timeout_ns']==ns and line['flags']==3, line
    assert isinstance(line['ts_ns'],int) and line['ts_ns']>0
    print('flags', ' '.join(args), '->', r.stderr.strip())
PY
