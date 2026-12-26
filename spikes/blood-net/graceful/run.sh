#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=/tmp/opencode-spike-graceful
blood build blood_net.graceful.main --release -o "$BIN" >/dev/null
python3 - "$BIN" <<'PY'
import socket,os,signal,subprocess,sys,time
bin=sys.argv[1]
env=dict(os.environ, PORT='18261', DRAIN_MS='500')
p=subprocess.Popen([bin], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
s=None
for _ in range(100):
    try:
        s=socket.create_connection(('127.0.0.1',18261),timeout=0.2); break
    except Exception:
        time.sleep(0.02)
assert s is not None, 'server did not start'
s.settimeout(2)
s.sendall(b'before'); assert s.recv(100)==b'before'
t0=time.monotonic()
os.kill(p.pid, signal.SIGTERM)
time.sleep(0.15)
refused=False
try:
    s2=socket.create_connection(('127.0.0.1',18261),timeout=0.3); s2.close()
except Exception:
    refused=True
assert refused, 'new connection accepted during drain'
s.sendall(b'during'); assert s.recv(100)==b'during'
rc=p.wait(timeout=3)
elapsed=time.monotonic()-t0
err=p.stderr.read()
assert rc==0, f'rc={rc} stderr={err}'
assert 0.35 <= elapsed <= 1.5, f'drain elapsed={elapsed}'
assert 'drain' in err and 'stopped' in err, err
print(f'graceful SIGTERM rc=0 refused_new={refused} drain_elapsed={elapsed:.3f}s')
s.close()
# SIGINT with immediate client close should exit early with 0
env=dict(os.environ, PORT='18262', DRAIN_MS='2000')
p=subprocess.Popen([bin], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
s=None
for _ in range(100):
    try:
        s=socket.create_connection(('127.0.0.1',18262),timeout=0.2); break
    except Exception:
        time.sleep(0.02)
assert s is not None
os.kill(p.pid, signal.SIGINT)
time.sleep(0.1); s.close()
t0=time.monotonic(); rc=p.wait(timeout=2); elapsed=time.monotonic()-t0
assert rc==0 and elapsed < 1.0, f'rc={rc} elapsed={elapsed}'
print(f'graceful SIGINT early-drain rc=0 elapsed={elapsed:.3f}s')
PY
