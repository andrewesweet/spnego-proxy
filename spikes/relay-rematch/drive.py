import os, statistics, subprocess, sys, time

B, rounds = sys.argv[1], int(sys.argv[2])
L, U, MIB, CONNS = "127.0.0.1:18280", "127.0.0.1:18281", 192, 8
RUST = lambda name, mode="mt": ([f"{B}/{name}", L, U, mode], {"RELAY_THREADS": "1", "TOKIO_WORKER_THREADS": "1"})
CANDIDATES = {
    "go copy 64K": ([f"{B}/go", L, U, "copy"], {"GOMAXPROCS": "1"}),
    "go splice": ([f"{B}/go", L, U, "splice"], {"GOMAXPROCS": "1"}),
    "blood poll copy 64K": ([f"{B}/blood"], {"PORT": "18280", "UPSTREAM_PORT": "18281"}),
    "rust tokio copy 16K": RUST("tokio"),
    "rust epoll copy": RUST("relay-epoll"),
    "rust compio copy": RUST("relay-compio"),
    "rust compio splice": RUST("relay-compio-splice"),
    "rust threads copy": RUST("relay-blocking"),
    "rust threads splice": RUST("relay-blocking-splice"),
}

def pinned(cpus, args, env=None, **kw):
    return subprocess.Popen(["taskset", "-c", cpus, *args], env={**os.environ, **(env or {})}, stderr=subprocess.DEVNULL, **kw)

def cpu(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()
    return (int(f[11]) + int(f[12])) / 100

def one(args, env):
    sink, relay = pinned("4-7", [f"{B}/bench-tools", "sink", U]), None
    time.sleep(0.1)
    relay = pinned("0", args, env, stdout=subprocess.DEVNULL)
    time.sleep(0.25)
    try:
        before = cpu(relay.pid)
        out = subprocess.run(["taskset", "-c", "8-11", f"{B}/bench-tools", "loadgen", L, str(MIB << 20), str(CONNS)],
                             capture_output=True, text=True, timeout=40).stdout.split()
        used = cpu(relay.pid) - before
        if not out or out[out.index("remaining") + 1] != "0":
            return None
        gib = MIB * CONNS * 2 / 1024
        return float(out[out.index("mib_s") + 1]) / 1024, used / gib
    except (OSError, subprocess.TimeoutExpired):
        return None
    finally:
        for p in (relay, sink):
            p.kill()
            p.wait()

rows = {k: [] for k in CANDIDATES}
names = list(CANDIDATES)
for r in range(rounds):
    for name in names[r % len(names):] + names[:r % len(names)]:
        rows[name].append(one(*CANDIDATES[name]))
print(f"{'relay, 1 vCPU':22} {'CPU s/GiB median (range)':28} {'GiB/s median (range)':26} ok")
fmt = lambda v: f"{statistics.median(v):.3f} ({min(v):.3f}-{max(v):.3f})"
for name, got in sorted(rows.items(), key=lambda kv: min((x[1] for x in kv[1] if x), default=9)):
    good = [x for x in got if x]
    print(f"{name:22} " + (f"{fmt([x[1] for x in good]):28} {fmt([x[0] for x in good]):26} " if good else "-" * 40) + f" {len(good)}/{len(got)}")
