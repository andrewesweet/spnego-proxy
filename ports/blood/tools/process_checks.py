#!/usr/bin/env python3
"""Checks that need the whole process. Usage: process_checks.py prompt|tunnel BINARY

prompt  FEAT-AUTH-5: the password typed at a terminal is not echoed, and it logs in.
tunnel  FEAT-TUNNEL-3: strace counts the writes and timed waits of a 1 MiB transfer.
"""
import hashlib, os, pty, re, select, signal, socket, subprocess, sys, tempfile, threading, time

here = os.path.dirname(os.path.abspath(__file__))
kdc = os.path.join(here, "../../../spikes/kerberos/kdc.sh")
what, binary = sys.argv[1], os.path.abspath(sys.argv[2])
PASSWORD = b"correct-horse-1"
MIB = 1 << 20


def read_head(s):
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        data = s.recv(1)
        if not data:
            raise ConnectionError(f"closed after {head!r}")
        head += data
    return head


def connect(port, target):
    s = socket.create_connection(("127.0.0.1", port), 20)
    s.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
    head = read_head(s)
    assert b" 200 " in head, head
    return s


def read_until(fd, mark, seconds=20):
    got, end = b"", time.monotonic() + seconds
    while mark not in got:
        ready, _, _ = select.select([fd], [], [], max(0, end - time.monotonic()))
        data = os.read(fd, 65536) if ready else b""
        assert data, f"no {mark!r} in {got!r}"
        got += data
    return got


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def prompt(tmp):
    d = tmp + "/kdc"
    subprocess.run([kdc, "start", d], check=True, stdout=subprocess.DEVNULL)
    try:
        ls, heads = socket.create_server(("127.0.0.1", 0)), []

        def upstream():
            c, _ = ls.accept()
            heads.append(read_head(c))
            c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")

        threading.Thread(target=upstream, daemon=True).start()
        port = free_port()
        args = [binary, "-addr", f"127.0.0.1:{port}", "-proxy", f"localhost:{ls.getsockname()[1]}", "-user", "alice",
                "-realm", "TEST.LOCAL", "-config", d + "/krb5.conf"]
        master, slave = pty.openpty()
        p = subprocess.Popen(args, stdin=slave, stderr=subprocess.PIPE)
        try:
            err = p.stderr.fileno()
            first = read_until(err, b"Password: ")
            assert first.endswith(b"\nPassword: "), first
            os.write(master, PASSWORD + b"\n")
            log = read_until(err, b"listening")
            log += read_until(err, b"\n") if not log.endswith(b"\n") else b""
            assert log.startswith(b"\n"), log
            echoed = os.read(master, 4096) if select.select([master], [], [], 0.2)[0] else b""
            assert PASSWORD not in echoed + log, "the password was shown"
            connect(port, "example.com:443").close()
            assert re.search(rb"Proxy-Authorization: Negotiate \S+", heads[0], re.I), heads[0]
        finally:
            p.kill()
            p.wait()
        none = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        assert none.returncode != 0 and b"not a terminal" in none.stderr, none
        print("PASS prompt: hidden, used for the login, refused without a terminal")
    finally:
        subprocess.run([kdc, "stop", d], stdout=subprocess.DEVNULL)


def tunnel(tmp, idle):
    trace, secret = tmp + "/trace", tmp + "/password"
    with open(os.open(secret, os.O_CREAT | os.O_WRONLY, 0o600), "w") as f:
        f.write("unused")
    with open(tmp + "/krb5.conf", "w") as f:
        f.write("[libdefaults]\n default_realm = X\n[realms]\n X = {\n  kdc = 127.0.0.1:1\n }\n")
    ls, got = socket.create_server(("127.0.0.1", 0)), []

    def sink():
        c, _ = ls.accept()
        data = bytearray()
        while part := c.recv(MIB):
            data += part
        got.append(bytes(data))
        c.close()

    t = threading.Thread(target=sink, daemon=True)
    t.start()
    port = free_port()
    p = subprocess.Popen(["strace", "-f", "-qq", "-e", "trace=/write|send|epoll_p?wait|timer|alarm", "-o", trace,
                          binary, "-addr", f"127.0.0.1:{port}", "-proxy", "127.0.0.1:1", "-user", "a", "-realm", "X",
                          "-config", tmp + "/krb5.conf", "-password-file", secret, "-noproxy", "*",
                          "-connect-ports", "*", "-idle-timeout", idle],
                         env=dict(os.environ, BLOOD_THREADS="1"), stderr=subprocess.PIPE, start_new_session=True)
    try:
        read_until(p.stderr.fileno(), b"listening")
        s = connect(port, f"127.0.0.1:{ls.getsockname()[1]}")
        before = len(open(trace).readlines())
        payload = os.urandom(MIB)
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        t.join(20)
        assert got and hashlib.sha256(got[0]).digest() == hashlib.sha256(payload).digest(), "the payload changed"
        assert s.recv(1) == b""
        time.sleep(0.2)
        lines = open(trace).readlines()[before:]
    finally:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
    writes = sum(bool(re.search(r"\b(write|writev|sendto|sendmsg)\(", x)) for x in lines)
    # The proxy keeps its time limits itself and passes the next one to the wait,
    # which `std.sys.Poll` cuts to one second at most, with or without a limit.
    waits = sum(bool(re.search(r"epoll_p?wait2?\(", x)) for x in lines)
    timers = sum(bool(re.search(r"timer|alarm", x)) for x in lines)
    print(f"idle-timeout={idle} writes={writes} waits={waits} timer_calls={timers}")
    return writes, waits, timers


with tempfile.TemporaryDirectory() as tmp:
    if what == "prompt":
        prompt(tmp)
    else:
        for idle in "30s", "0s":
            writes, waits, timers = tunnel(tmp, idle)
            assert 0 < writes <= 64 and waits + timers <= 1024
            assert timers == 0 or idle != "0s"
            os.unlink(tmp + "/password")
        print("PASS tunnel: the calls for 1 MiB are bounded")
