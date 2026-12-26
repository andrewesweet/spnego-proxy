#!/usr/bin/env python3
"""Does a slow login hold up the event loops? Usage: slow_login.py BINARY DELAY WORKERS

A relay in front of a disposable KDC holds every answer back by DELAY seconds.
While several requests wait for that login, eight tunnels that need no token
echo small messages, and new connections keep arriving. The script reports the
worst round trip of each kind and the CPU time of every thread.
"""
import os, re, socket, subprocess, sys, tempfile, threading, time

here = os.path.dirname(os.path.abspath(__file__))
kdc = os.path.join(here, "../../../spikes/kerberos/kdc.sh")
binary, delay, workers = os.path.abspath(sys.argv[1]), float(sys.argv[2]), sys.argv[3]
delays = [0.0]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(handler):
    ls = socket.create_server(("127.0.0.1", 0))
    def run(c):
        with c:
            handler(c)
    def loop():
        while True:
            c, _ = ls.accept()
            threading.Thread(target=run, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return ls.getsockname()[1]


def echo(c):
    while data := c.recv(65536):
        c.sendall(data)


tokens = []


def upstream(c):
    head = b""
    while b"\r\n\r\n" not in head:
        data = c.recv(65536)
        if not data:
            return
        head += data
    tokens.append(re.search(rb"Negotiate (\S+)", head).group(1))
    c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
    while data := c.recv(65536):
        c.sendall(data)


with tempfile.TemporaryDirectory() as tmp:
    d = os.path.join(tmp, "kdc")
    subprocess.run([kdc, "start", d], check=True, stdout=subprocess.DEVNULL)
    conf = open(d + "/krb5.conf").read()
    real = int(re.search(r"kdc = 127.0.0.1:(\d+)", conf).group(1))

    def slow(c):
        up = socket.create_connection(("127.0.0.1", real))
        def back():
            try:
                while data := up.recv(65536):
                    time.sleep(delays[0])
                    c.sendall(data)
                c.shutdown(socket.SHUT_WR)
            except OSError:
                pass  # the client library has its answer and has gone
        threading.Thread(target=back, daemon=True).start()
        with up:
            while data := c.recv(65536):
                up.sendall(data)

    slow_port = serve(slow)
    open(tmp + "/krb5.conf", "w").write(conf.replace(f"kdc = 127.0.0.1:{real}", f"kdc = 127.0.0.1:{slow_port}"))
    port, plain = free_port(), serve(echo)
    secret = tmp + "/password"
    with open(os.open(secret, os.O_CREAT | os.O_WRONLY, 0o600), "w") as f:
        f.write("correct-horse-1")
    p = subprocess.Popen([binary, "-addr", f"127.0.0.1:{port}", "-proxy", f"localhost:{serve(upstream)}",
                          "-user", "alice", "-realm", "TEST.LOCAL", "-config", tmp + "/krb5.conf",
                          "-password-file", secret, "-noproxy", "127.0.0.1", "-connect-ports", "*"],
                         env=dict(os.environ, BLOOD_THREADS=workers), stderr=subprocess.PIPE)
    try:
        while b"listening" not in (line := p.stderr.readline()):
            if not line:
                raise RuntimeError(f"the proxy ended before it listened, status {p.wait(5)}")

        def tunnel(target):
            s = socket.create_connection(("127.0.0.1", port))
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
            return s

        def answer(s):
            # The echo server says nothing first, so nothing follows the head.
            head = b""
            s.settimeout(30)
            while not head.endswith(b"\r\n\r\n"):
                data = s.recv(4096)
                if not data:
                    raise ConnectionError(f"closed after {head!r}")
                head += data
            assert b" 200 " in head, head

        def open_tunnel(target):
            s = tunnel(target)
            answer(s)
            return s

        def trip(s):
            t, got = time.monotonic(), 0
            s.sendall(b"x" * 512)
            while got < 512:
                data = s.recv(4096)
                if not data:
                    raise ConnectionError("the tunnel closed before the echo was complete")
                got += len(data)
            return time.monotonic() - t

        done, echoes, opens = threading.Event(), [], []

        def talk(s):
            while not done.is_set():
                echoes.append(trip(s))

        def arrive():
            while not done.is_set():
                t = time.monotonic()
                open_tunnel(f"127.0.0.1:{plain}").close()
                opens.append(time.monotonic() - t)

        steady = [open_tunnel(f"127.0.0.1:{plain}") for _ in range(8)]
        delays[0] = delay
        busy = [threading.Thread(target=talk, args=(s,), daemon=True) for s in steady]
        busy.append(threading.Thread(target=arrive, daemon=True))
        for t in busy:
            t.start()
        started = time.monotonic()
        waiting = [tunnel("echo:443") for _ in range(6)]
        for s in waiting:
            answer(s)
        took = time.monotonic() - started
        done.set()
        for t in busy:
            t.join(30)
        for s in waiting + steady:
            trip(s)
        ticks = [sum(map(int, open(f"/proc/{p.pid}/task/{t}/stat").read().rsplit(")", 1)[1].split()[11:13]))
                 for t in os.listdir(f"/proc/{p.pid}/task")]
        print(f"workers={workers} delay_s={delay} login_ms={took * 1000:.0f} distinct_tokens={len(set(tokens))}/{len(tokens)}")
        for name, xs in ("echo", sorted(echoes)), ("connect", sorted(opens)):
            print(f"  {name}: n={len(xs)} p50_us={xs[len(xs) // 2] * 1e6:.0f} p99_us={xs[len(xs) * 99 // 100] * 1e6:.0f} worst_ms={xs[-1] * 1000:.1f}")
        print(f"  cpu ms per thread: {sorted((t * 10 for t in ticks), reverse=True)}")
        for s in waiting + steady:
            s.close()
        p.terminate()
        print(f"  exit status {p.wait(10)}, log: {p.stderr.read().decode().count(chr(10))} lines after start-up")
    finally:
        p.kill()
        subprocess.run([kdc, "stop", d], stdout=subprocess.DEVNULL)
