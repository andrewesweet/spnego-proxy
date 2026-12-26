#!/usr/bin/env python3
"""Runs the walking skeleton: does a login through the C shim stall the loop?

A relay in front of a disposable KDC holds every answer back by DELAY seconds.
While tunnel 2 waits for its login, tunnel 1 echoes small messages, and the
script reports the worst round trip. Usage: run.py BINARY DELAY [THREADS]
"""
import os, re, socket, subprocess, sys, tempfile, threading, time

here = os.path.dirname(os.path.abspath(__file__))
kdc = os.path.join(here, "../../../spikes/kerberos/kdc.sh")
binary, delay, threads = os.path.abspath(sys.argv[1]), float(sys.argv[2]), (sys.argv[3:] or ["1"])[0]
delays = [0.0]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(handler):
    ls = socket.create_server(("127.0.0.1", 0))
    def loop():
        while True:
            c, _ = ls.accept()
            threading.Thread(target=handler, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return ls.getsockname()[1]


tokens = []


def upstream(c):
    head = b""
    while b"\r\n\r\n" not in head:
        head += c.recv(65536)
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
            while data := up.recv(65536):
                time.sleep(delays[0])
                c.sendall(data)
            c.close()
        threading.Thread(target=back, daemon=True).start()
        while data := c.recv(65536):
            up.sendall(data)

    slow_port = serve(slow)
    open(tmp + "/krb5.conf", "w").write(conf.replace(f"kdc = 127.0.0.1:{real}", f"kdc = 127.0.0.1:{slow_port}"))
    port = free_port()
    env = dict(os.environ, BLOOD_THREADS=threads)
    p = subprocess.Popen([binary, str(port), str(serve(upstream)), "correct-horse-1", tmp + "/krb5.conf"], env=env)
    try:
        time.sleep(0.3)
        def tunnel():
            s = socket.create_connection(("127.0.0.1", port))
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(b"CONNECT echo:443 HTTP/1.1\r\nHost: echo:443\r\n\r\n")
            return s
        one = tunnel()
        assert b"200" in one.recv(4096)
        delays[0] = delay
        started = time.monotonic()
        two, opened = tunnel(), []
        threading.Thread(target=lambda: opened.append((two.recv(4096), time.monotonic())), daemon=True).start()
        trips = []
        while not opened and time.monotonic() - started < 30:
            t = time.monotonic()
            one.sendall(b"x" * 512)
            got = 0
            while got < 512:
                got += len(one.recv(4096))
            trips.append(time.monotonic() - t)
        took = opened[0][1] - started
        two.sendall(b"hello")
        assert two.recv(100) == b"hello"
        trips.sort()
        print(f"threads={threads} login_ms={took*1000:.0f} round_trips={len(trips)} "
              f"p50_us={trips[len(trips)//2]*1e6:.0f} worst_ms={trips[-1]*1000:.1f} "
              f"tokens={len(tokens)} token_bytes={len(tokens[0])}")
    finally:
        p.kill()
        subprocess.run([kdc, "stop", d], stdout=subprocess.DEVNULL)
