#!/usr/bin/env python3
"""The native rules that need a KDC, a network or the whole process.

    live.py plain=BINARY [PLANT=BINARY...] CASE...

test.sh live builds the binaries, with the plants that a case needs.
"""
import contextlib
import ctypes
import fcntl
import hashlib
import os
import pty
import re
import select
import socket
import ssl
import struct
import subprocess
import threading
import time
import traceback
from pathlib import Path

import lab
from lab import Kdc, Proxy, Upstream, answer, echo, ending, threaded, until

LOST = "event loop lost and started again"


# ---- what the kernel holds for a slow client

def held(c):
    """The bytes of the proxy that the kernel has not sent to the client c yet."""
    own, port = c.getsockname()[1], c.getpeername()[1]
    facts = subprocess.run(["ss", "-tinHO", f"sport = :{port} and dport = :{own}"], capture_output=True, text=True, check=True).stdout
    assert facts, "ss does not know the connection"
    return int(re.search(r"notsent:(\d+)|$", facts)[1] or 0)


def slow_client(work, use):
    kdc = Kdc(work)
    size = 8 << 20
    big = os.urandom(size)

    def get(c, head):
        if head.startswith("POST"):
            c.recv(200000, socket.MSG_WAITALL)
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + big)

    def most(c, enough=None):
        """The most that waited while the client read nothing."""
        seen = 0
        end = time.monotonic() + 1
        while time.monotonic() < end and not (enough and seen > enough):
            seen = max(seen, held(c))
            time.sleep(0.02)
        return seen

    def whole(c):
        got = b""
        while len(got) < size or not got.endswith(big[-1000:]):
            got += c.recv(1 << 20)
        return got.endswith(big)

    def tunnel(c, rest):
        c.sendall(big)
        c.close()

    p = Proxy(use["plain"], kdc, Upstream(get=get, tunnel=tunnel))
    c = p.client()
    c.sendall(b"GET http://far.test/ HTTP/1.1\r\nHost: x\r\n\r\n")
    response = most(c)
    # One piece of the last write may stand above the limit.
    assert 0 < response <= 131072 + 65536, f"for a response: {response}"
    assert whole(c)
    c.sendall(b"POST http://far.test/ HTTP/1.1\r\nHost: x\r\nContent-Length: 200000\r\n\r\n")
    time.sleep(0.1)
    c.sendall(bytes(200000))
    response = most(c)
    assert 0 < response <= 131072 + 65536, f"for a response to an upload: {response}"
    assert whole(c)
    # A tunnel on a fresh connection, and one after a large response.
    c.sendall(b"CONNECT far.test:443 HTTP/1.1\r\nHost: far.test:443\r\n\r\n")
    for name, t in [("fresh", p.connect()), ("kept", c)]:
        waiting = most(t, 400000)
        assert waiting > 400000, f"for a tunnel on a {name} connection: {waiting}"
        assert whole(t)
        t.close()
    p.stop()
    print(f"  waiting in the kernel: {response} bytes for a response, more than 400000 for a tunnel")


def late_reader(work, use):
    """The client reads nothing until a large request has left after the one before it."""
    kdc = Kdc(work)
    piece = os.urandom(32768)
    post = b"POST http://far.test/last HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n"

    def serve(c):
        with c, c.makefile("rb") as sent:
            while line := sent.readline():
                size = 0
                while (field := sent.readline()) != b"\r\n":
                    if field.lower().startswith(b"content-length:"):
                        size = int(field[15:])
                while size:
                    size -= len(sent.read(min(size, 1 << 20)))
                if b"/last" in line:
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    continue
                pieces = int(line.split()[1].split(b"/")[-1])
                if b"/chunked/" in line:
                    c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                    for _ in range(pieces):
                        c.sendall(b"8000\r\n" + piece + b"\r\n")
                    c.sendall(b"0\r\n\r\n")
                else:
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % (pieces * len(piece)))
                    for _ in range(pieces):
                        c.sendall(piece)

    up = Upstream()
    up.socket, up.port = lab.listener("127.0.0.1", 0, serve)
    p = Proxy(use["plain"], kdc, up)
    for form in ["sized", "chunked"]:
        for size in [512, 1024, 2048]:
            for body, urgent in [(0, False), (0, True), (200000, False)]:
                name = f"{size} KiB, {form}, after a body of {body} bytes{', behind an urgent byte' if urgent else ''}"
                url = b"http://far.test/%s/%d" % (form.encode(), size // 32)
                first = b"POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % (url, body) + bytes(body)
                c = p.client(3)
                c.sendall(first if body else b"GET %s HTTP/1.1\r\nHost: x\r\n\r\n" % url)
                time.sleep(0.05)
                if urgent:
                    c.send(b"!", socket.MSG_OOB)
                try:
                    c.sendall(post % (16 << 20) + bytes(16 << 20))
                except TimeoutError:
                    raise AssertionError(f"the client waits for the proxy, and the proxy for the client: {name}") from None
                got = b""
                while not got.endswith(b"\r\n\r\nok"):
                    got += c.recv(1 << 20)
                assert got.count(b"HTTP/1.1 200") == 2 and len(got) > size << 10, name
                c.close()
    p.stop()
    print("  answers of 512 KiB to 2 MiB before an upload of 16 MiB that ends before the first read")


def slow_answer(work, use):
    size = 8 << 20
    big = os.urandom(size)

    def get(c, head):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size)
        at = 0
        while "a.test/far" in head and at < 131072:
            c.sendall(big[at:at + 32768])
            at += 32768
            time.sleep(0.03)
        c.sendall(big[at:])

    up = Upstream(get=get)
    p = Proxy(use["plain"], Kdc(work), up)

    def ask(c, path):
        c.sendall(b"GET http://a.test/%s HTTP/1.1\r\nHost: a.test\r\n\r\n" % path)

    def waiting():
        """The bytes of the upstream proxy that wait in the kernel, for each connection."""
        facts = subprocess.run(["ss", "-tnHO", f"dport = :{up.port}"], capture_output=True, text=True, check=True).stdout
        return [int(line.split()[1]) for line in facts.splitlines()]

    def most():
        seen = 0
        for _ in range(40):
            seen = max([seen] + waiting())
            time.sleep(0.02)
        return seen

    def drain(c, want):
        while want > 0:
            got = c.recv(1 << 20)
            assert got
            want -= len(got)

    seen = {}
    for kind in "slow", "quick", "far":
        c = p.client()
        if kind == "quick":
            for _ in range(2):
                ask(c, b"")
                drain(c, size)
        ask(c, kind.encode())
        seen[kind] = most()
        c.close()
        until("the end of the last connection", lambda: not waiting())
    p.stop()
    assert 0 < seen["slow"] <= 131072, f"for a slow client: {seen}"
    assert seen["quick"] > 150000, f"for a client that was quick: {seen}"
    assert seen["far"] > 150000, f"from a far server: {seen}"
    print(f"  waiting in the kernel for the proxy: {seen}")


def two_connections(work, use):
    """Each client reads its second answer first. Its server sends that only after the first one."""
    kdc = Kdc(work)
    sizes = [1 << 20] * 4 + [4 << 20] * 20
    turns = [(threading.Lock(), threading.Event()) for _ in range(len(sizes) + 2)]

    def serve(c):
        c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
        with c:
            head = lab.head_of(c)[0]
            turn, begun = turns[int(head.split()[1].split("/")[-1])]
            if "/second" in head:
                begun.wait(5)
            with turn:
                begun.set()
                length = 2 if "/second" in head else sizes[0] * 16 if "/slow" in head else sizes[int(head.split()[1].split("/")[-1])]
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % length)
                for _ in range(length // 32768):
                    c.sendall(bytes(32768))
                if length == 2:
                    c.sendall(b"ok")
            c.recv(1)

    up = Upstream()
    up.socket, up.port = lab.listener("127.0.0.1", 0, serve)
    p = Proxy(use["plain"], kdc, up)
    took = [None] * len(sizes)
    kept = []

    def client(k):
        first, second = p.client(12), p.client(12)
        kept.append(first)
        begin = time.monotonic()
        for c, name in [(first, "first"), (second, "second")]:
            c.sendall(f"GET http://far.test/{name}/{k} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        if answer(second)[0] == 200:
            took[k] = time.monotonic() - begin
        assert len(answer(first)[2]) == sizes[k]
        second.close()

    steady = []

    def sip():
        """Takes so little that nothing is written for longer than all looks, but acknowledges it."""
        c = p.connected(16384)
        c.sendall(f"GET http://far.test/slow/{len(sizes) + 1} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        for _ in range(20):
            time.sleep(0.5)
            steady.append(held(c))
            c.recv(4096, socket.MSG_WAITALL)
        c.close()

    wrong = []
    clients = [threaded(guard, wrong, client, k) for k in range(len(sizes))] + [threaded(guard, wrong, sip)]
    # One that only pauses keeps the limit.
    slow = p.client()
    slow.sendall(f"GET http://far.test/slow/{len(sizes)} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
    for _ in range(3):
        time.sleep(3.5)
        waiting = held(slow)
        assert 0 < waiting <= 131072 + 65536, f"for a client that pauses: {waiting}"
        for _ in range(4):
            slow.recv(1 << 20)
    slow.close()
    for t in clients:
        t.join(15)
    assert len(steady) == 20 and 0 < max(steady) <= 131072 + 65536, f"for a client that sips: {steady}"
    stuck = took.count(None)
    assert not stuck, f"{stuck} of {len(sizes)} clients wait for an answer behind the one that they have not read"
    assert max(took) < 10, took
    assert not wrong, wrong
    p.stop()
    print(f"  the last of {len(sizes)} second answers came after {max(took):.1f} s, and {waiting} bytes wait for a client that pauses")


# ---- several loops

def stalled(work, use):
    """What waits for a client that reads little has a limit. No clock may run out because of
    it, neither of this client nor of another one, and no byte may be lost."""
    kdc = Kdc(work)
    ca = lab.certificates(work)

    class Server(Upstream):
        """/N is answered with N KiB, after a delay. All else waits until that is written."""

        def __init__(self, delay=0.0, tls=None):
            self.written = threading.Event()
            self.delay = delay
            super().__init__(tls)

        def serve(self, c):
            c.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
            self.contacts += 1
            if self.tls:
                if self.contacts > 2:
                    self.written.wait(20)
                c = self.tls.wrap_socket(c, server_side=True)
            while head := lab.head_of(c)[0]:
                target = head.split()[1]
                if head.startswith("GET") and not target.endswith("/second"):
                    time.sleep(self.delay)
                    self.send(c, 200, int(target.split("/")[-1]) << 10)
                elif target.endswith(".refused.test:443"):
                    self.send(c, 403, int(target.split(".")[0]) << 10)
                elif target == "open.test:443":
                    c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                    got = c.recv(100)
                    self.written.wait(20)
                    c.sendall(got)
                    return c.recv(1)
                else:
                    self.written.wait(20)
                    self.send(c, 200 if head.startswith("GET") else 403, 2)

        def send(self, c, status, n):
            c.sendall(b"HTTP/1.1 %d X\r\nContent-Length: %d\r\n\r\n" % (status, n))
            for at in range(0, n, 16384):
                c.sendall(bytes(min(n - at, 16384)))
            self.written.set()

    wrong = []

    def want(what, got, wanted):
        if got != wanted:
            wrong.append(f"{what}: {got}, not {wanted}")

    def ask(p, up, size, fields=""):
        """Not the first request, which would also wait for the login."""
        assert status(p, "GET http://far.test/0") == 200
        up.written.clear()
        before = up.contacts
        c = p.connected(16384)
        c.settimeout(15)
        c.sendall(f"GET http://far.test/{size} HTTP/1.1\r\nHost: x\r\n{fields}\r\n".encode())
        until("the request", lambda: up.contacts > before)
        time.sleep(0.1)
        return c

    def body(c):
        """How many KiB of an answer come."""
        try:
            return len(answer(c)[2]) / 1024
        except OSError as e:
            return repr(e)

    def status(p, request):
        try:
            return answer(p.ask(request + " HTTP/1.1\nHost: x\n\n"))[0]
        except OSError as e:
            return repr(e)

    def echoed(t):
        try:
            t.sendall(b"now")
            return t.recv(3)
        except OSError as e:
            return repr(e)

    # The client begins with the second answer, whose clock may run for long before the first
    # one meets the limit. Or it takes the first one slowly at the same time.
    def beside(flag, what, second, wanted, sips, tls=False, clock="2s"):
        what = f"{what} within {flag} {clock}, {'the client sips' if sips else 'the first answer begins late'}"
        up = Server(0 if sips or clock != "2s" else 1.2, lab.server_context(work, ssl.TLSVersion.TLSv1_3) if tls else None)
        p = Proxy(use["plain"], kdc, up, flag, clock, *(["-upstream-tls", "-upstream-ca", str(ca)] if tls else []), loops=2)
        t = p.connect("open.test:443") if what.startswith("a tunnel") else None
        c = ask(p, up, 1024)
        got = []
        waits = threaded(lambda: got.append(second(p, t)))
        taken = 0
        while waits.is_alive() and sips:
            time.sleep(0.15)
            taken += len(c.recv(4096))
        waits.join(20)
        want(what, got, [wanted])
        if not sips:
            want("the first answer beside " + what, body(c), 1024)
        c.close()
        p.stop()

    get = lambda p, t: status(p, "GET http://far.test/second")
    connect = lambda p, t: status(p, "CONNECT late.test:443")
    parts = [(beside, *case, sips) for sips in (False, True) for case in [
        ("-response-timeout", "an answer", get, 200),
        ("-idle-timeout", "a tunnel", lambda p, t: echoed(t), b"now"),
        ("-tunnel-setup-timeout", "a CONNECT", connect, 403)]]
    parts += [(beside, "-dial-timeout", "a handshake", get, 200, sips, True) for sips in (False, True)]
    # No look at the client of the first answer comes in this time. Now and then the kernel
    # takes that answer as a whole, so it is asked for more than once.
    parts += 3 * [(beside, "-response-timeout", "an answer", get, 200, False, False, "700ms")]

    # Another client waits for the place of this one, which has asked for its last answer, or
    # which would soon be sent away.
    def place(name, fields, half, *flags):
        up = Server()
        p = Proxy(use["plain"], kdc, up, "-max-conns", "1", *flags, loops=2)
        c = ask(p, up, 512, fields)
        if half:
            c.shutdown(socket.SHUT_WR)
        want(f"the next client at -max-conns, {name}", status(p, "GET http://far.test/second"), 200)
        want(f"the answer at -max-conns, {name}", body(c), 512)
        p.stop()

    parts += [(place, "the last answer", "Connection: close\r\n", True), (place, "a half-closed client", "", True),
              (place, "a short -read-timeout", "", False, "-read-timeout", "500ms")]

    # The end of an answer may still wait in the proxy when the connection ends. Whether it
    # does depends on the size.
    def ends(what, request, end, *flags):
        p = Proxy(use["plain"], kdc, Server(), "-drain-timeout", "1s", *flags)
        sizes = [*range(96, 297, 4), 384, 448, 512]
        clients = []
        for n in sizes:
            c = p.connected(16384)
            c.settimeout(15)
            c.sendall(request.format(n).replace("\n", "\r\n").encode())
            clients.append(c)
        time.sleep(end)
        if "drain" in what:
            p.signal()
            want("the exit status", p.end(), 0)
        want(what, [body(c) for c in clients], [float(n) for n in sizes])
        p.p.kill()

    plain = "GET http://far.test/{} HTTP/1.1\nHost: x\n"
    parts += [(ends, "last answers in KiB", plain + "Connection: close\n\n", 7.5),
              (ends, "refusals in KiB", "CONNECT {}.refused.test:443 HTTP/1.1\nHost: x\n\n", 7.5),
              (ends, "kept answers in KiB at -read-timeout", plain + "\n", 6, "-read-timeout", "500ms"),
              (ends, "kept answers in KiB in the drain", plain + "\n", 0.5)]

    for t in [threaded(guard, wrong, *part) for part in parts]:
        t.join(60)
    assert not wrong, "; ".join(wrong)
    print(f"  {len(parts)} clocks and ends are not disturbed by a client that reads little")


def guard(wrong, part, *args):
    """A thread cannot fail a case by itself."""
    try:
        part(*args)
    except Exception as e:
        where = [line.lineno for line in traceback.extract_tb(e.__traceback__)]
        wrong.append(f"{part.__name__}{args[:2]}, lines {where}: {e!r}")


def guests(work, use):
    """Each client is handed to the other loop, which is late once, or fails once with it."""
    kdc, up = Kdc(work), Upstream()
    trigger = work / "trigger"
    env = {"PLANT": str(trigger)}

    p = Proxy(use["guest-late"], kdc, up, "-max-conns", "1", loops=2, env=env)
    kept = p.client()
    assert p.get(c=kept)[0] == 200
    trigger.touch()
    begin = time.monotonic()
    status = answer(p.client())[0]
    took = time.monotonic() - begin
    assert not trigger.exists() and status == 503 and 2.9 < took < 3.5, f"a guest waits for a place for {took:.1f} s: {status}"
    kept.close()
    p.stop()

    p = Proxy(use["guest-late"], kdc, up, "-drain-timeout", "3s", loops=2, env=env)
    trigger.touch()
    c = p.client()
    until("the guest", lambda: not trigger.exists())
    p.signal()
    until("the drain", lambda: p.said("shutting down, draining connections..."))
    before = len(up.heads)
    c.sendall(b"GET http://far.test/ HTTP/1.1\r\nHost: x\r\n\r\n")
    got = ending(c)[0]
    assert got == b"" and len(up.heads) == before, f"a guest is served after the signal: {got}"
    assert p.end() == 0 and p.said("all connections drained")

    p = Proxy(use["guest-lost"], kdc, up, "-max-conns", "2", loops=2, env=env)
    trigger.touch()
    assert ending(p.client())[1] == "reset"
    until("a lost loop", lambda: len(p.said(LOST)) == 1)
    kept = [p.client() for _ in range(2)]
    seen = [p.get(c=c)[0] for c in kept]
    assert seen == [200] * 2, f"a place is lost with a guest: {seen}"
    for c in kept:
        c.close()
    p.stop()
    print(f"  a late loop refuses its guest after {took:.1f} s, serves none after the signal, and a lost one gives the place back")


def places(work, use):
    """A loop fails between two states of one client. Then the places are as many as before."""
    kdc, up = Kdc(work), Upstream()
    trigger = work / "trigger"
    for spot in ("sent", "new", "given", "taken"):
        p = Proxy(use["places"], kdc, up, "-max-conns", "1", loops=2, env={"PLANT": str(trigger)})
        plant = Path(f"{trigger}{spot}")
        if spot == "taken":
            kept = p.client()
            assert p.get(c=kept)[0] == 200
            c = p.client()
            time.sleep(0.2)
            plant.touch()
            kept.close()
            assert ending(c)[1] == "reset", spot
        elif spot == "given":
            c = p.client()
            assert p.get(c=c)[0] == 200
            plant.touch()
            c.close()
        else:
            plant.touch()
            c = p.client()
            if spot == "sent":
                assert p.get(c=c)[0] == 200, "a guest is not served after the loss of the loop that sent it"
                c.close()
            else:
                assert ending(c)[1] == "reset", spot
        until("a lost loop", lambda: len(p.said(LOST)) == 1)
        assert not plant.exists()
        kept = p.client()
        first = p.get(c=kept)[0]
        begin = time.monotonic()
        second = answer(p.client())[0]
        took = time.monotonic() - begin
        assert (first, second) == (200, 503) and took > 2.9, f"{spot}: one place gave {first} and {second} after {took:.1f} s"
        kept.close()
        p.stop()
    print("  lost while a guest is sent, a client is new, a place is given back and one is taken: one place stays one")


def spread(work, use):
    """epoll wakes the same one of two sleeping loops each time, so without help it gets all clients."""
    kdc = Kdc(work)
    lab.listener("127.0.0.2", 443, echo)
    p = Proxy(use["loop"], kdc, Upstream(), "-noproxy", "burst.test", "-max-conns", "40", loops=2)

    def shares():
        """The sockets of each loop, without its listener and its messages."""
        found = []
        for fd in Path(f"/proc/{p.p.pid}/fd").iterdir():
            with contextlib.suppress(OSError):
                if "eventpoll" in os.readlink(fd):
                    found.append(Path(f"/proc/{p.p.pid}/fdinfo/{fd.name}").read_text().count("tfd:") - 2)
        return found

    def check(name, clients):
        until(f"an even spread of {name}: {shares()}", lambda: sum(shares()) == 2 * clients and abs(shares()[0] - shares()[1]) <= 2)

    until("two loops", lambda: shares() == [0, 0])
    tunnels, home = [], []
    for k in range(16):
        before = shares()
        tunnels.append(p.connect())
        check("tunnels", k + 1)
        home.append(shares()[0] > before[0])
    seen = shares()
    # When one loop has lost its tunnels, the next ones go there.
    for c, first in zip(tunnels, home):
        if first:
            c.close()
    until("the end of the tunnels of one loop", lambda: shares()[0] == 0)
    tunnels = [c for c, first in zip(tunnels, home) if not first]
    tunnels += [p.connect() for _ in range(home.count(True))]
    check("tunnels beside older ones", 16)
    kept = [p.client() for _ in range(16)]
    assert all(p.get(c=c)[0] == 200 for c in kept)
    check("requests", 32)
    for c in tunnels + kept:
        c.close()
    until("the end of all", lambda: shares() == [0, 0])
    bad = p.connect("burst.test:443")
    bad.sendall(bytes(5000))
    assert ending(bad)[1] == "reset"
    until("a lost loop", lambda: len(p.said(LOST)) == 1)
    tunnels = [p.connect() for _ in range(16)]
    check("tunnels after a lost loop", 16)
    # The stop comes while clients arrive.
    ends = []

    def arrive():
        with contextlib.suppress(ConnectionError):
            ends.append(p.get()[0])

    wrong = []
    clients = [threaded(guard, wrong, arrive) for _ in range(24)]
    p.signal()
    for t in clients:
        t.join(5)
    assert not any(t.is_alive() for t in clients) and set(ends) <= {200, 503, 0} and not wrong, (ends, wrong)
    for c in tunnels:
        c.close()
    begin = time.monotonic()
    assert p.end() == 0 and time.monotonic() - begin < 2 and p.said("all connections drained"), p.lines[-3:]
    # A few places and many clients: each one is served once, and no place is lost.
    up = Upstream()
    p = Proxy(use["plain"], kdc, up, "-max-conns", "4", loops=4)
    ends = []
    clients = [threaded(lambda k=k: ends.append(p.get(f"http://far.test/{k}")[0])) for k in range(60)]
    for t in clients:
        t.join(8)
    assert ends == [200] * 60, f"many clients for few places: {ends}"
    paths = sorted(head.split()[1] for head in up.heads if head.startswith("GET"))
    assert len(paths) == len(set(paths)) == 60, "a client was served twice"
    tunnels = [p.connect() for _ in range(4)]
    assert p.get()[0] == 503, "more clients than places"
    tunnels.pop().close()
    assert p.get()[0] == 200, "a place is lost"
    for c in tunnels:
        c.close()
    p.stop()
    print(f"  16 tunnels on two loops have {seen[0]} and {seen[1]} sockets")


# ---- STD-N1

def early_data(work, use):
    kdc, up = Kdc(work), Upstream()
    p = Proxy(use["plain"], kdc, up)
    assert p.get()[0] == 200 and p.get(extra="Early-Data: 1\r\n")[0] == 200
    assert "early-data" not in up.heads[0].lower()
    assert re.findall(r"(?i)early-data: *(\S+)", up.heads[1]) == ["1"]
    p.stop()


# ---- another realm knows the user

def referral(work, use):
    kdc, up = Kdc(work), Upstream()
    other = Kdc(work, realm="OTHER.LOCAL", real=8801)
    kdc.rule = lambda kind: (68, "elsewhere", b"OTHER.LOCAL")
    conf = kdc.dir / "referral.conf"
    conf.write_text("[libdefaults]\n default_realm = TEST.LOCAL\n canonicalize = true\n[realms]\n"
                    f" TEST.LOCAL = {{\n  kdc = 127.0.0.1:{kdc.port}\n }}\n OTHER.LOCAL = {{\n  kdc = 127.0.0.1:{other.port}\n }}\n"
                    "[domain_realm]\n localhost = OTHER.LOCAL\n")
    p = Proxy(use["plain"], kdc, up, conf=conf)
    status = p.get()[0]
    assert (status, other.seen) == (200, ["as", "proof", "tgs"]), (status, kdc.seen, other.seen, p.lines)
    p.stop()


# ---- FEAT-AUTH-5

def terminal(work, use):
    kdc, up = Kdc(work), Upstream()
    command = [use["plain"], "-addr", "127.0.0.1:8181", "-proxy", f"localhost:{up.port}", "-user", "alice", "-realm", "TEST.LOCAL",
               "-config", str(kdc.conf)]
    pipe = subprocess.run(command, capture_output=True, input=b"x\n", timeout=5)
    assert pipe.returncode == 1 and b"Password: " not in pipe.stderr

    pid, tty = pty.fork()
    if pid == 0:
        os.execv(command[0], command)
    seen = b""
    while b"Password: " not in seen:
        seen += os.read(tty, 4096)
    time.sleep(0.1)
    os.write(tty, lab.PASSWORD.encode() + b"\n")
    while b"listening" not in seen:
        seen += os.read(tty, 4096)
    after = seen.split(b"Password: ", 1)[1]
    assert after.startswith(b"\r\n") and lab.PASSWORD.encode() not in seen
    with socket.create_connection(("127.0.0.1", 8181)) as c:
        c.sendall(b"GET http://far.test/ HTTP/1.1\r\nHost: x\r\n\r\n")
        assert answer(c)[0] == 200
    assert kdc.seen == ["as", "proof", "tgs"]
    # No thread has the typed password in its memory but the shared page.
    os.kill(pid, 15)
    assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0


# ---- FEAT-AUTH-7

def rejection(work, use):
    kdc, up = Kdc(work), Upstream()
    p = Proxy(use["plain"], kdc, up, "-cb-threshold", "20")
    for name, what, status in [("skew", 37, 503), ("a text with the words", (60, "KDC_ERR_PREAUTH_FAILED"), 503), ("no answer", "drop", 503)]:
        before = kdc.count("proof")
        kdc.rule = lambda kind: what if kind == "proof" else None
        assert p.get()[0] == status, name
        assert kdc.count("proof") == before + 1, name
        # The same password is tried again, so it was not marked.
        assert p.get()[0] == status and kdc.count("proof") == before + 2, name
        p.stop()
        p = Proxy(use["plain"], kdc, up, "-cb-threshold", "20")
    kdc.socket.shutdown(socket.SHUT_RDWR), kdc.socket.close()
    port, seen = kdc.port, len(kdc.seen)
    assert p.get()[0] == 503 and len(kdc.seen) == seen
    kdc.socket, _ = lab.listener("127.0.0.1", port, kdc.serve)
    kdc.rule = lambda kind: 37 if kind == "proof" else None
    assert p.get()[0] == 503
    kdc.rule = lambda kind: None
    assert p.get()[0] == 200 and not p.said("KDC rejected the configured password; refusing Kerberos logins until the password changes")
    p.stop()

    p = Proxy(use["plain"], kdc, up, "-cb-threshold", "20")
    kdc.rule = lambda kind: 24 if kind == "proof" else None
    before = kdc.count("proof")
    assert p.get()[0] == 500 and p.get()[0] == 500 and kdc.count("proof") == before + 1
    p.stop()


# ---- FEAT-BREAKER-3

def burst(work, use):
    kdc, up = Kdc(work), Upstream()
    p = Proxy(use["plain"], kdc, up, "-cb-threshold", "1", "-cb-timeout", "2s", loops=4)
    gate = threading.Event()
    gate.then = "drop"
    kdc.rule = lambda kind: gate
    clients = [p.ask("GET http://far.test/ HTTP/1.1\nHost: x\n\n") for _ in range(10)]
    until("ten requests in one attempt", lambda: len(p.said("proxy request")) == 10 and kdc.seen)
    time.sleep(0.3)
    for c in clients:
        c.setblocking(False)
        try:
            raise AssertionError(f"an answer before the attempt has ended: {c.recv(100)}")
        except BlockingIOError:
            c.settimeout(5)
    assert kdc.seen == ["as"]
    gate.set()
    begin = time.monotonic()
    got = [answer(c) for c in clients]
    spread = time.monotonic() - begin
    assert {g[0] for g in got} == {503} and len({g[2] for g in got}) == 1 and spread < 0.5
    assert all("Proxy-Status: spnego-proxy; error=proxy_internal_error" in g[1] and "\nVia" not in g[1] and "\nDate" not in g[1] for g in got)
    assert kdc.seen == ["as"] and up.contacts == 0
    print(f"  closed: 10 callers, 1 attempt, the same refusal for all within {spread * 1000:.0f} ms")

    time.sleep(2.1)
    kdc.seen.clear()
    kdc.most = 0
    gate = threading.Event()
    kdc.rule = lambda kind: gate
    clients = [p.ask("GET http://far.test/ HTTP/1.1\nHost: x\n\n") for _ in range(5)]
    until("the probe", lambda: len(p.said("proxy request")) == 15 and kdc.seen)
    time.sleep(0.3)
    assert kdc.seen == ["as"] and p.said("circuit breaker state change", to="half-open")
    gate.set()
    assert [answer(c)[0] for c in clients] == [200] * 5
    assert kdc.seen == ["as", "proof", "tgs"] and kdc.most == 1
    p.stop()
    print("  half-open: 5 callers, 1 login, 5 successes, 1 message under way at most")


# ---- FEAT-BREAKER-4

def close(work, use):
    kdc, up = Kdc(work), Upstream()
    for threshold in ("0", "3"):
        p = Proxy(use["closing"], kdc, up, "-cb-threshold", threshold) if threshold != "0" else Proxy(use["closing"], kdc, up)
        assert p.get()[0] == 200
        p.stop()
        assert len(p.said("planted: the source is closed")) == 1 and not p.said("failed to close the credential source")
    # A close that fails: an attempt whose client has left is still running.
    kdc.rule = lambda kind: "silent"
    p = Proxy(use["closing"], kdc, up)
    c = p.ask("GET http://far.test/ HTTP/1.1\nHost: x\n\n")
    until("the attempt", lambda: kdc.seen[-1] == "as")
    lab.abort(c)
    time.sleep(0.2)
    p.stop()
    assert len(p.said("planted: the source is closed")) == 1
    assert len(p.said("failed to close the credential source", error="a Kerberos attempt was still running")) == 1


# ---- FEAT-RULE-69

def grant(work, use):
    kdc, up = Kdc(work), Upstream()
    trigger = work / "trigger"
    p = Proxy(use["grant"], kdc, up, "-cb-threshold", "2", "-cb-timeout", "1s", env={"PLANT": str(trigger)})
    trigger.touch()
    assert p.get()[0] == 503 and not trigger.exists() and up.contacts == 0
    assert not p.said("circuit breaker state change")
    trigger.touch()
    # The second failure in a row opens the breaker, so the first one was counted once.
    assert p.get()[0] == 503 and not trigger.exists()
    until("open", lambda: p.said("circuit breaker state change", to="open"))
    assert kdc.count("tgs") == 2 and up.contacts == 0
    time.sleep(1.1)
    assert p.get()[0] == 200 and kdc.count("tgs") == 3 and kdc.count("proof") == 1
    p.stop()


# ---- FEAT-RULE-49

class Dns:
    """Answers SRV questions with the records given, and knows no other name."""

    def __init__(self):
        self.records, self.silent, self.asked = [], False, []
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 53))
        threaded(self.serve)

    def serve(self):
        while True:
            q, a = self.udp.recvfrom(4096)
            at, labels = 12, []
            while q[at]:
                labels.append(q[at + 1:at + 1 + q[at]].decode())
                at += 1 + q[at]
            kind = int.from_bytes(q[at + 1:at + 3], "big")
            self.asked.append((".".join(labels), kind))
            if self.silent:
                continue
            found = self.records if kind == 33 else []
            out = q[:2] + (b"\x85\x80" if found else b"\x85\x83") + b"\0\1" + len(found).to_bytes(2, "big") + b"\0\0\0\0" + q[12:at + 5]
            for priority, weight, port, host in found:
                name = b"".join(bytes([len(x)]) + x.encode() for x in host.split(".") if x) + b"\0"
                data = priority.to_bytes(2, "big") + weight.to_bytes(2, "big") + port.to_bytes(2, "big") + name
                out += b"\xc0\x0c\0\x21\0\1\0\0\0\0" + len(data).to_bytes(2, "big") + data
            self.udp.sendto(out, a)

    def srv(self):
        return [name for name, kind in self.asked if kind == 33]


def discovery(work, use):
    kdc, up, dns = Kdc(work), Upstream(), Dns()
    where = {"on": " dns_lookup_kdc = true\n", "off": " dns_lookup_kdc = false\n", "absent": ""}
    conf = {k: kdc.write_conf(k, "", v) for k, v in where.items()}
    listed = kdc.write_conf("listed", f"  kdc = 127.0.0.1:{kdc.port}\n", where["on"])
    met = []

    def other(name):
        def serve(c):
            met.append(name)
            c.close()
        return lab.listener("127.0.0.1", 0, serve)[1]

    def fresh(which):
        met.clear(), dns.asked.clear(), kdc.seen.clear()
        return Proxy(use["plain"], kdc, up, conf=which)

    with socket.create_server(("127.0.0.1", 0)) as s:
        closed = s.getsockname()[1]
    later, last = other("later"), other("last")

    # The lowest priority number that can be reached, on the port that DNS names.
    dns.records = [(30, 9, last, "localhost"), (10, 0, closed, "localhost"), (20, 1, kdc.port, "localhost"), (20, 60, kdc.port, "localhost"),
                   (30, 0, later, "localhost")]
    for which in ("on", "absent"):
        p = fresh(conf[which])
        time.sleep(0.3)
        assert not dns.srv(), "a question before any request"
        assert p.get()[0] == 200 and kdc.seen == ["as", "proof", "tgs"] and not met
        assert set(dns.srv()) == {"_kerberos._tcp.TEST.LOCAL"}
        asked = len(dns.srv())
        assert p.get()[0] == 200 and len(dns.srv()) == asked, "a question outside an attempt"
        p.stop()
    # A KDC of the file wins.
    dns.records = [(1, 1, later, "localhost")]
    p = fresh(listed)
    assert p.get()[0] == 200 and not met and not dns.srv()
    p.stop()
    # Nothing found is as bad as nobody there.
    for records in ([(0, 0, 0, ".")], [], [(1, 1, closed, "localhost")]):
        dns.records = records
        p = fresh(conf["on"])
        status, head, body = p.get()
        assert status == 503 and b"failed to acquire a SPNEGO" in body and "Retry-After: 1\r" in head + "\r" and dns.srv()
        p.stop()
    p = fresh(conf["off"])
    assert p.get()[0] == 503 and not dns.srv()
    p.stop()
    print("  priority, port, listed KDC, no service, no records and the switch")
    # A silent resolver holds a request until L, and not longer.
    dns.silent = True
    p = fresh(conf["on"])
    begin = time.monotonic()
    c = p.client(40)
    assert p.get(c=c)[0] == 503
    took = time.monotonic() - begin
    assert 29 < took < 31.5, took
    dns.silent = False
    dns.records = [(20, 1, kdc.port, "localhost")]
    assert p.get()[0] == 200
    p.stop()
    print(f"  a silent resolver ended the attempt after {took:.1f} s, and the next one worked")


# ---- FEAT-TUNNEL-1

def paced(c, pieces, pause):
    for piece in pieces:
        c.sendall(piece)
        time.sleep(pause)


def idle(work, use):
    kdc = Kdc(work)
    wrong = subprocess.run([use["plain"], "-addr", "127.0.0.1:0", "-proxy", "localhost:1", "-idle-timeout", "-1s"], capture_output=True, timeout=5)
    assert wrong.returncode == 1 and b"idle-timeout" in wrong.stderr
    far = []
    up = Upstream(tunnel=lambda c, rest: far.append(c))

    def tunnel(p, **more):
        c = p.connect(**more)
        s = until("the far side", lambda: far and far.pop())
        s.settimeout(8)
        return c, s

    p = Proxy(use["plain"], kdc, up, "-idle-timeout", "0")
    c, s = tunnel(p)
    time.sleep(3)
    c.sendall(b"still here")
    assert s.recv(100) == b"still here"
    c.close(), s.close()
    p.stop()

    p = Proxy(use["plain"], kdc, up, "-idle-timeout", "1s")
    failed = []

    def one_way(swap):
        a, b = tunnel(p)
        a, b = (b, a) if swap else (a, b)
        sent = [bytes([k]) * 1000 for k in range(12)]
        t = threaded(paced, a, sent, 0.3)
        got = b""
        while len(got) < 12000:
            got += b.recv(65536)
        t.join()
        if got != b"".join(sent):
            failed.append("one way")
        a.close(), b.close()

    def slow():
        # 1.5 MB at 100 KB each 0.3 s: more than the sockets hold, for over 4 s.
        a, b = tunnel(p, rcvbuf=65536)
        data = os.urandom(1500000)
        threaded(b.sendall, data)
        got = b""
        while len(got) < len(data):
            got += a.recv(100000)
            time.sleep(0.02)
            if len(got) % 5 == 0:
                time.sleep(0.2)
        if got != data:
            failed.append("slow reader")
        a.close(), b.close()

    one_way(False)
    one_way(True)
    slow()
    # A reader that stops while it goes on to send: only the clock of the write can end this.
    a, b = tunnel(p, rcvbuf=65536)
    threaded(lab.guarded, lambda c: paced(c, [b"x"] * 100, 0.1), a)
    threaded(lab.guarded, lambda c: [c.recv(100) for _ in range(100)], b)
    begin = time.monotonic()
    try:
        while True:
            b.sendall(bytes(65536))
    except (ConnectionResetError, BrokenPipeError):
        took = time.monotonic() - begin
    assert 0.9 < took < 2.5, took
    assert ending(a)[1] == "reset"
    until("the log", lambda: p.said("tunnel closed", reason="write_timeout"))
    # Silence: only the other clock can end this.
    a, b = tunnel(p)
    begin = time.monotonic()
    try:
        assert ending(a)[1] == ending(b)[1] == "reset" and 0.9 < time.monotonic() - begin < 1.5
    except TimeoutError:
        raise AssertionError("a silent tunnel lives on") from None
    until("the log", lambda: p.said("tunnel closed", reason="idle_timeout"))
    p.stop()
    assert not failed, failed


# ---- a refusal with a broken body, all in one piece

def broken_refusal(work, use):
    kdc = Kdc(work)

    class Refuses(Upstream):
        def serve(self, c):
            lab.head_of(c)
            c.sendall(b"HTTP/1.1 403 Forbidden\r\nTransfer-Encoding: chunked\r\n\r\n" + self.body)
            ending(c)
            c.close()

    up = Refuses()
    p = Proxy(use["plain"], kdc, up)
    for body, want in [(b"4\r\nnope\r\n0\r\n\r\n", b"4\r\nnope\r\n0\r\n\r\n"), (b"zz\r\nnope", b""), (b"4\r\nnope\r\nzz\r\n", b"4\r\nnope\r\n")]:
        up.body = body
        c = p.ask("CONNECT far.test:443 HTTP/1.1\nHost: far.test:443\n\n")
        c.settimeout(8)
        try:
            got, how = ending(c)
        except TimeoutError:
            raise AssertionError(f"the refusal does not end: {body}") from None
        head, rest = got.split(b"\r\n\r\n", 1)
        assert head.startswith(b"HTTP/1.1 403 ") and rest == want, (body, got, how)
        c.close()
    assert not p.said("tunnel closed"), p.lines
    p.stop()


# ---- the server closes right behind an answer

def quick_close(work, use):
    """The pause plant lets the close arrive between the event of the answer and its receive."""
    kdc = Kdc(work)

    def get(c, head):
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
        time.sleep(0.02)
        c.close()

    up = Upstream(get=get)
    p = Proxy(use["pause"], kdc, up)
    assert p.get()[0] == 200
    for k in range(5):
        c = p.client()
        c.sendall(b"GET http://far.test/ HTTP/1.1\r\nHost: x\r\n\r\n"
                  b"POST http://far.test/ HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhi")
        got = b""
        while len(codes := re.findall(rb"HTTP/1.1 (\d+)", got)) < 2:
            got += c.recv(65536)
        assert codes == [b"200", b"200"], f"round {k}: {codes} after a close behind the answer"
        c.close()
    p.stop()


# ---- FEAT-TUNNEL-2 and FEAT-TLS-3

def tls_upstream(work, version, tunnel):
    if not (work / "ca.pem").exists():
        lab.certificates(work)
    return Upstream(tls=lab.server_context(work, version), tunnel=tunnel)


def tls_flags(work):
    return ["-upstream-tls", "-upstream-ca", str(work / "ca.pem"), "-spn", "HTTP/localhost"]


def half_close(work, use):
    kdc = Kdc(work)
    big = os.urandom(300000)
    facts = {}

    def plain(c, rest):
        got, how = ending(c)
        facts["plain"] = (rest + got, how)
        c.sendall(big)
        c.close()

    def new(c, rest):
        got = rest + c.recv(65536)
        while piece := c.recv(65536):       # b"" is a close_notify, a bare end raises
            got += piece
        facts["1.3"] = got
        c.sendall(big)
        c.unwrap()
        c.close()

    def old(c, rest):
        got = rest + c.recv(65536)
        c.settimeout(0.7)
        try:
            c.recv(1)
            facts["1.2 early end"] = True
        except TimeoutError:
            facts["1.2 early end"] = False
        c.settimeout(8)
        c.sendall(big)
        c.unwrap()          # sends close_notify and waits for the other one
        facts["1.2"] = got
        c.close()

    for name, up in [("plain", Upstream(tunnel=plain)), ("1.3", tls_upstream(work, ssl.TLSVersion.TLSv1_3, new)),
                     ("1.2", tls_upstream(work, ssl.TLSVersion.TLSv1_2, old))]:
        p = Proxy(use["plain"], kdc, up, "-idle-timeout", "5s", *(tls_flags(work) if up.tls else []))
        c = p.connect()
        c.sendall(b"the whole question")
        c.shutdown(socket.SHUT_WR)
        got, how = ending(c)
        assert got == big and how == "end", (name, len(got), how)
        until(name, lambda: name in facts)
        until("the log", lambda: p.said("tunnel closed", reason="completed"))
        p.stop()
        print(f"  {name}: the client ended first, and the reply came whole")
    assert facts["plain"] == (b"the whole question", "end")
    assert facts["1.3"] == facts["1.2"] == b"the whole question" and facts["1.2 early end"] is False

    for name, version in [("plain", None), ("1.3", ssl.TLSVersion.TLSv1_3), ("1.2", ssl.TLSVersion.TLSv1_2)]:
        gate = threading.Event()
        still = lambda c, rest: gate.wait(20)
        up = tls_upstream(work, version, still) if version else Upstream(tunnel=still)
        p = Proxy(use["plain"], kdc, up, "-idle-timeout", "1s", *(tls_flags(work) if version else []))
        c = p.connect()
        begin = time.monotonic()
        try:
            while True:
                c.sendall(bytes(65536))
        except (ConnectionResetError, BrokenPipeError):
            took = time.monotonic() - begin
        assert 0.9 < took < 3, (name, took)
        # The server acknowledges nothing more, so its side ends after F. Nothing else moves, so both clocks end together.
        until("the log", lambda: p.said("tunnel closed", reason="write_timeout") + p.said("tunnel closed", reason="idle_timeout"), 7)
        gate.set()
        p.stop()
        print(f"  {name}: a server that never reads ended the blocked write after {took:.1f} s")


def record(work, use):
    """One record that takes longer than T, byte by byte, in both directions."""
    kdc = Kdc(work)
    data = os.urandom(16000)
    raw = {}

    class Slow(Upstream):
        def serve(self, c):
            # TLS by hand, so that the bytes of a record can be paced.
            into, out = ssl.MemoryBIO(), ssl.MemoryBIO()
            t = self.tls.wrap_bio(into, out, server_side=True)

            def step(f, *a):
                while True:
                    try:
                        got = f(*a)
                        c.sendall(out.read())
                        return got
                    except ssl.SSLWantReadError:
                        c.sendall(out.read())
                        more = c.recv(65536)
                        if not more:
                            raise ConnectionError from None
                        into.write(more)

            step(t.do_handshake)
            head = b""
            while b"\r\n\r\n" not in head:
                head += step(t.read, 65536)
            step(t.write, b"HTTP/1.1 200 OK\r\n\r\n")
            t.write(data)
            whole = out.read()
            raw["record"] = len(whole)
            n = len(whole) // 16 + 1
            for at in range(0, len(whole), n):
                c.sendall(whole[at:at + n])
                time.sleep(0.25)
            got = b""
            while len(got) < 2000000:
                time.sleep(0.002)
                got += step(t.read, 65536)
            raw["up"] = got
            raw["socket"] = c

    lab.certificates(work)
    for version in (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2):
        raw.clear()
        up = Slow(tls=lab.server_context(work, version))
        p = Proxy(use["plain"], kdc, up, "-idle-timeout", "1s", *tls_flags(work))
        c = p.connect()
        begin = time.monotonic()
        got = b""
        try:
            while len(got) < len(data):
                got += c.recv(65536)
        except ConnectionResetError:
            raise AssertionError("a slow record is cut") from None
        took = time.monotonic() - begin
        assert got == data and took > 3, took
        upload = os.urandom(2000000)
        threaded(c.sendall, upload)
        until("the upload", lambda: "socket" in raw, 20)
        assert raw["up"] == upload
        # The transport fails while the proxy writes: the server resets with bytes unread.
        broken = threading.Event()

        def flood_on():
            try:
                while True:
                    c.sendall(bytes(65536))
            except (ConnectionResetError, BrokenPipeError):
                broken.set()

        threaded(flood_on)
        time.sleep(0.3)
        lab.abort(raw["socket"])
        assert broken.wait(5)
        until("the log", lambda: p.said("tunnel closed", reason="remote_aborted"))
        p.stop()
        print(f"  {version.name}: a record of {raw['record']} bytes took {took:.1f} s with T = 1 s, and a failed write ended both sides")


class Commanded:
    """A TLS server that sends a key update for each line k on its input. Each goes on
    after the pauses of the iterator that pace() gives, one byte after each pause."""

    def __init__(self, work):
        self.pace = lambda: iter(())
        self.junk = 0
        self.reads = threading.Event()
        self.reads.set()
        with socket.create_server(("127.0.0.1", 0)) as s:
            inner = s.getsockname()[1]
        self.s = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{inner}", "-cert", work / "server.pem", "-key",
                                   work / "server.key", "-tls1_3"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.said = b""
        threaded(self.read)
        until("the server", lambda: b"ACCEPT" in self.said)

        def upward(c, far):
            while got := c.recv(65536):
                self.reads.wait()
                drop = min(self.junk, len(got))
                self.junk -= drop
                far.sendall(got[drop:])
            far.shutdown(socket.SHUT_WR)

        def serve(c):
            far = socket.create_connection(("127.0.0.1", inner))
            threaded(lab.guarded, lambda c: upward(c, far), c)
            while got := far.recv(65536):
                at = 0
                for at, pause in enumerate(self.pace(), 1):
                    time.sleep(pause)
                    c.sendall(got[at - 1:at])
                c.sendall(got[at:])

        self.socket, self.port = lab.listener("127.0.0.1", 0, serve)

    def read(self):
        while got := os.read(self.s.stdout.fileno(), 65536):
            self.said += got

    def say(self, text):
        self.s.stdin.write(text)
        self.s.stdin.flush()


def control(work, use):
    """Records without payload do not keep a tunnel open longer than they take."""
    kdc = Kdc(work)
    lab.certificates(work)

    def lasted(pace, updates):
        up = Commanded(work)
        p = Proxy(use["plain"], kdc, up, "-idle-timeout", "1s", *tls_flags(work))
        opening = threaded(lambda: (until("the CONNECT", lambda: b"CONNECT far.test" in up.said), up.say(b"HTTP/1.1 200 OK\r\n\r\n")))
        c = p.connect()
        begin = time.monotonic()
        opening.join()
        up.pace = pace
        for _ in range(updates):
            up.say(b"k\n")
            if updates > 1:
                time.sleep(0.3)
        assert ending(c) == (b"", "reset")
        took = time.monotonic() - begin
        p.stop()
        up.s.kill()
        return took

    # The proxy may see the end only after the last update of the loop.
    whole = lasted(lambda: iter(()), 4)
    # The header alone takes longer than T.
    slow = lasted(lambda: iter([0.3] * 8 + [0.05] * 13), 1)
    print(f"  T = 1 s: with whole key updates the tunnel lasted {whole:.2f} s, with one that took 3.05 s {slow:.2f} s")
    assert whole < 1.6, "whole updates count as progress"
    assert slow > 2.9, "a slow update is not waited for"
    assert slow < 3.5, "a slow update counts after its end"


def borrowed(p, port):
    """A second descriptor for the socket on which the proxy talks to that port."""
    pid = os.pidfd_open(p.p.pid)
    try:
        for n in os.listdir(f"/proc/{p.p.pid}/fd"):
            if not os.readlink(f"/proc/{p.p.pid}/fd/{n}").startswith("socket:"):
                continue
            # pidfd_getfd
            s = socket.socket(fileno=ctypes.CDLL(None).syscall(438, pid, int(n), 0))
            with contextlib.suppress(OSError):
                if s.getpeername()[1] == port:
                    return s
            s.close()
    finally:
        os.close(pid)
    raise AssertionError("no such socket")


def last_word(work, use):
    """The end of the client reaches a TLS server as close_notify, also when it comes while the transport is full."""
    kdc = Kdc(work)
    lab.certificates(work)
    up = Commanded(work)
    p = Proxy(use["plain"], kdc, up, *tls_flags(work))
    opening = threaded(lambda: (until("the CONNECT", lambda: b"CONNECT far.test" in up.said), up.say(b"HTTP/1.1 200 OK\r\n\r\n")))
    c = p.connect()
    opening.join()
    c.sendall(b"last")
    until("the bytes", lambda: up.said.endswith(b"last"))
    # The junk fills the transport to the last byte. It is dropped on the way.
    up.reads.clear()
    junk, refused = 0, 0
    with borrowed(p, up.port) as s:
        while refused < 5:
            try:
                junk += s.send(bytes(65536), socket.MSG_DONTWAIT)
                refused = 0
            except BlockingIOError:
                refused += 1
                time.sleep(0.02)
    c.shutdown(socket.SHUT_WR)
    time.sleep(0.1)
    up.junk = junk
    up.reads.set()
    until("the end", lambda: up.said.endswith((b"DONE\n", b"ERROR\n")))
    assert up.said.endswith(b"DONE\n"), "no close_notify"
    p.stop()
    up.s.kill()


# ---- FEAT-TUNNEL-3

def outputs(lines):
    """Each splice counts, also the one into the pipe."""
    return [x for x in lines if re.search(r"\b(sendto|sendmsg|write|writev)\(", x) or re.search(r"splice\(\d+, NULL, \d+, NULL, \d+", x) and " = -1" not in x]


def clock_moves(lines):
    """How often a thread waits until another moment than in its wait before that."""
    moves, last = 0, {}
    for x in lines:
        w = re.search(r"^(\d+) +(\d+\.\d+) epoll_wait\(.*?, (\d+)(\)| <)", x)
        if not w or int(w[3]) == 0:
            continue
        moment = float(w[2]) + int(w[3]) / 1000
        moves += w[1] in last and abs(moment - last[w[1]]) > 0.01
        last[w[1]] = moment
    return moves


def calls(work, use):
    known = [f"7 {k * 0.001:.6f} epoll_wait(5, [], 64, {1000 + k * 20 % 3000}) = 0" for k in range(2000)]
    assert clock_moves(known) == 1999 and clock_moves(known[:1] * 9) == 0
    assert clock_moves(["7 1.0 epoll_wait(5, [], 64, 500) = 0", "8 1.0 epoll_wait(5, [], 64, 900) = 0", "7 1.2 epoll_wait(5, [], 64, 300 <unfinished ...>"]) == 0
    ends = os.pipe()
    size = fcntl.fcntl(ends[0], fcntl.F_GETPIPE_SZ)
    assert size == 65536, f"other programs of this user hold so many pipes that a new one has only {size} bytes"
    kdc = Kdc(work)
    data = os.urandom(1 << 20)
    for limit in ("5m", "0"):
        got = {}
        done, back = threading.Event(), threading.Event()

        def take(c, rest):
            b = rest
            while len(b) < len(data):
                b += c.recv(1 << 20)
            got["up"] = b
            done.set()
            back.wait(10)
            c.sendall(data)
            back.clear()
            back.wait(10)
            c.close()

        up = Upstream(tunnel=take)
        trace = work / f"calls-{limit}"
        p = Proxy(use["plain"], kdc, up, "-idle-timeout", limit, before=["strace", "-f", "-ttt", "-qq", "-o", trace])
        c = p.connect()
        time.sleep(0.3)
        read = lambda: (time.sleep(0.2), trace.read_text().splitlines())[1]
        start = len(read())
        c.sendall(data)
        assert done.wait(10) and got["up"] == data
        middle = len(read())
        back.set()
        b = b""
        while len(b) < len(data):
            b += c.recv(1 << 20)
        assert b == data
        ways = read()[start:middle], read()[middle:]
        lines = ways[0] + ways[1]
        back.set()
        writes = [len(outputs(x)) for x in ways]
        clocks = [x for x in lines if re.search(r"timer|alarm|SO_RCVTIMEO|SO_SNDTIMEO", x)]
        # A timeout of epoll_wait is the only clock. With T = 0 one of before the tunnel may be left, which stays.
        moves = clock_moves(lines)
        assert max(writes) <= 64 and not clocks, f"too many calls: {writes}, {len(clocks)}"
        assert moves <= (1024 if limit == "5m" else 0), f"the clock was set {moves} times"
        c.close()
        until("the end of the tunnel", lambda: p.said("tunnel closed", reason="completed"))
        inner = Path(f"/proc/{p.p.pid}/task/{p.p.pid}/children").read_text().split()[0]
        os.kill(int(inner), 15)
        assert p.end() == 0
        print(f"  T = {limit}: 1 MiB up and 1 MiB down took {writes[0]} and {writes[1]} writes and splices, {len(lines)} calls in all, and the clock was set {moves} times")


# ---- FEAT-ERRORS-4 and FEAT-AUTH-2

REFUSAL = (b"spnego-proxy error: proxy_internal_error\n\nThe proxy failed to acquire a SPNEGO authentication token.\n\n"
           b"Suggested action: Check Kerberos credentials. Run 'klist' to verify a valid ticket exists, or 'kinit' to obtain a new one.\n")


def refusal(work, use):
    """An attempt that ends without a cause that has a name: the refusal on the wire."""
    kdc, up = Kdc(work), Upstream()
    trigger = work / "trigger"
    p = Proxy(use["login"], kdc, up, "-cb-threshold", "9", env={"PLANT": str(trigger)})

    def refused(c, text, stays):
        trigger.touch()
        c.sendall(text.replace("\n", "\r\n").encode())
        status, head, body = answer(c)
        fields = head.split("\r\n")[1:]
        assert status == 503 and body == REFUSAL and "Content-Length: 225" in fields and "Retry-After: 1" in fields, head
        assert "Content-Type: text/plain; charset=utf-8" in fields and not re.search(r"(?im)^(via|date):", head)
        assert [f for f in fields if f.startswith("Proxy-Status:")] == ["Proxy-Status: spnego-proxy; error=proxy_internal_error"]
        assert ("Connection: close" in fields) != stays, head

    c = p.client()
    refused(c, "GET http://far.test/ HTTP/1.1\nHost: x\n\n", True)
    refused(c, "POST http://far.test/ HTTP/1.1\nHost: x\nContent-Length: 0\n\n", True)
    assert up.contacts == 0
    # The same connection serves the next request, and its answer is the first that the upstream proxy made.
    assert p.get(c=c)[0] == 200 and len(up.heads) == 1
    p.stop()
    # A content that is still to come, and a CONNECT, cannot be followed by a request.
    for text in ("POST http://far.test/ HTTP/1.1\nHost: x\nContent-Length: 5\n\n", "CONNECT far.test:443 HTTP/1.1\nHost: x\n\n"):
        p = Proxy(use["login"], kdc, up, env={"PLANT": str(trigger)})
        c = p.client()
        refused(c, text, False)
        assert c.recv(1) == b"" and len(up.heads) == 1
        c.close()
        p.stop()
    print("  a lost attempt: the refusal of 225 bytes, the connection goes on or closes, and nothing reached the upstream proxy")


# ---- the wire, where the lab does not look

def hints(work, use):
    """A 103 is no leave to send the content: a final answer after it still ends the connection."""
    def reply(c, head):
        c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n" if "/go" in head else b"HTTP/1.1 103 Early Hints\r\n\r\n")
        if "/go" in head:
            assert c.recv(100) == b"0123456789"
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

    kdc, up = Kdc(work), Upstream(get=reply)
    for flags, url in ((["-noproxy", "*"], f"http://127.0.0.1:{up.port}"), ([], "http://far.test")):
        p = Proxy(use["plain"], kdc, up, *flags)
        c = p.ask(f"POST {url}/early HTTP/1.1\nHost: x\nContent-Length: 10\nExpect: 100-continue\n\n")
        c.settimeout(2)
        try:
            got = ending(c)
        except TimeoutError:
            raise AssertionError("the connection stays open after a final answer") from None
        assert got[0].count(b"HTTP/1.1 ") == 2 and b"\r\nConnection: close\r\n" in got[0] and got[1] == "end", got
        c = p.ask(f"POST {url}/go HTTP/1.1\nHost: x\nContent-Length: 10\nExpect: 100-continue\n\n")
        assert lab.head_of(c)[0].startswith("HTTP/1.1 100")
        c.sendall(b"0123456789")
        status, head, _ = answer(c)
        assert status == 200 and "Connection: close" not in head
        c.close()
        p.stop()


def addresses(work, use):
    """The only address that answers is the last of 40."""
    pool = [f"127.0.0.{k}" for k in range(10, 50)]
    kdc, up = Kdc(work), Upstream()
    _, port = lab.listener(pool[-1], 0, up.serve)
    lab.bind("/etc/hosts", "".join(f"{a} many.test localhost\n" for a in pool), work)
    names = [a[4][0] for a in socket.getaddrinfo("many.test", 0, 0, socket.SOCK_STREAM)]
    assert len(names) == 40 and names[-1] == pool[-1], names
    up.port = port
    p = Proxy(use["plain"], kdc, up, "-noproxy", "many.test")
    assert p.get(f"http://many.test:{port}/")[0] == 200 and p.get()[0] == 200
    p.stop()


def date(work, use):
    """A Date that Connection names goes, and the proxy adds its own."""
    old = "Tue, 15 Nov 1994 08:12:31 GMT"
    head = f"HTTP/1.1 200 OK\r\nConnection: Date\r\nDate: {old}\r\n".encode()

    def serve(c):
        with c:
            lab.head_of(c)
            c.sendall(b"HTTP/1.1 103 Early Hints\r\n" + head.split(b"\r\n", 1)[1] + b"\r\n" + head + b"Content-Length: 0\r\n\r\n")
            c.recv(1)

    def agree(c):
        with c:
            lab.head_of(c)
            c.sendall(head + b"\r\n")
            c.recv(1)

    kdc = Kdc(work)
    for far, text in ((serve, "GET http://far.test/ HTTP/1.1\nHost: x\n\n"), (agree, "CONNECT far.test:443 HTTP/1.1\nHost: x\n\n")):
        up = Upstream()
        _, up.port = lab.listener("127.0.0.1", 0, far)
        p = Proxy(use["plain"], kdc, up)
        c = p.ask(text)
        rest = b""
        for _ in range(2 if far is serve else 1):
            got, rest = lab.head_of(c, rest)
            dates = re.findall(r"(?im)^date: (.*?)\r?$", got)
            assert len(dates) == 1 and dates[0] != old, got
        c.close()
        p.stop()


# ---- secrets

def memory_of(pid):
    """Every writable page of the process."""
    pages = b""
    with open(f"/proc/{pid}/mem", "rb", 0) as mem:
        for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
            ends, rights = line.split()[:2]
            if "rw" not in rights or line.endswith(("[vvar]", "[vsyscall]")):
                continue
            a, b = (int(x, 16) for x in ends.split("-"))
            for at in range(a, b, 1 << 24):
                try:
                    mem.seek(at)
                    pages += mem.read(min(b - at, 1 << 24)).replace(bytes(4096), b"")
                except OSError:
                    break
    return pages


def derived(password):
    """The key of alice, and what comes before it, in the forms that memory may have."""
    base = hashlib.pbkdf2_hmac("sha1", password.encode(), b"TEST.LOCALalice", 4096, 32)
    block = bytes.fromhex("6b65726265726f737b9b5b2b93132b93")       # "kerberos", folded (RFC 3961 5.1)
    key = b""
    for _ in range(2):
        block = subprocess.run(["openssl", "enc", "-aes-256-ecb", "-nopad", "-K", base.hex()], input=block, capture_output=True, check=True).stdout
        key += block
    parts = {"PBKDF2": base[:16], "PBKDF2, second block": base[20:32], "key": key[:16], "end of the key": key[16:]}
    words = {name + ", in words": struct.pack(f"<{len(p) // 4}I", *struct.unpack(f">{len(p) // 4}I", p)) for name, p in parts.items()}
    return parts | words


def secrets(work, use):
    """The password is in memory only while a login needs it, and no log line has it or a token."""
    kdc, up = Kdc(work), Upstream()
    word = "Zq7-unlikely-word-81"
    p = Proxy(use["plain"], kdc, up)
    assert p.get()[0] == 200 and p.get()[0] == 200
    time.sleep(0.2)
    pages = memory_of(p.p.pid)
    # That the search works: it finds something that the proxy does hold.
    assert b"TEST.LOCAL" in pages
    assert pages.count(lab.PASSWORD.encode()) == 0, f"the password is in memory {pages.count(lab.PASSWORD.encode())} times"
    left = [name for name, value in derived(lab.PASSWORD).items() if value in pages]
    assert not left, f"parts of the derived key are in memory: {left}"
    # A rejected one is kept, so that it is not tried again, and once only.
    q = Proxy(use["plain"], kdc, up)
    kdc.set_password(word)
    assert q.get()[0] == 500
    time.sleep(0.2)
    n = memory_of(q.p.pid).count(word.encode())
    assert n == 1, f"a rejected password is in memory {n} times"
    tokens = [h.split("Negotiate ")[1].split()[0] for h in up.heads]
    for x in (p, q):
        x.stop()
        text = repr(x.lines)
        assert lab.PASSWORD not in text and word not in text and not any(t[:40] in text for t in tokens)
    print("  no password in memory after a login, a rejected one once, and none in the log")


# ---- a failed check loses one thing, and the rest goes on

class Flood:
    """Sends numbers through an echo until it is told to stop, and compares what comes back."""

    def __init__(self, c):
        self.c, self.over, self.sent, self.got = c, False, 0, 0
        self.threads = [threaded(self.send), threaded(self.receive)]

    def block(self, k):
        return struct.pack("<Q", k) * 8192

    def send(self):
        while not self.over:
            # Counted first, or else the receiver may stop before the last block is back.
            self.sent += 1
            self.c.sendall(self.block(self.sent - 1))

    def receive(self):
        rest = b""
        # Not blocked in recv, or else a close by another thread would have no effect.
        while not self.over or self.got < self.sent:
            if not select.select([self.c], [], [], 0.1)[0]:
                continue
            rest += self.c.recv(1 << 20)
            while len(rest) >= 65536:
                assert rest[:65536] == self.block(self.got), "the tunnel lost or changed a byte"
                rest, self.got = rest[65536:], self.got + 1

    def stop(self):
        self.over = True
        for t in self.threads:
            t.join(10)
        assert self.sent == self.got > 0, (self.sent, self.got)
        lab.abort(self.c)
        return self.got / 16


def adoption(work, use):
    kdc = Kdc(work)
    lab.certificates(work)
    lab.listener("127.0.0.2", 443, echo)
    for tls in (None, ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2):
        kdc.seen.clear()
        adopt(work, use, kdc, tls)


def adopt(work, use, kdc, tls):
    gate = threading.Event()

    def get(c, head):
        if "/slow" in head:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst")
            gate.wait(10)
            c.sendall(b"other")
        else:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")

    up = Upstream(get=get, tls=lab.server_context(work, tls) if tls else None)
    p = Proxy(use["loop"], kdc, up, "-noproxy", "burst.test", "-max-conns", "7", *(tls_flags(work) if tls else []))
    print(f"  upstream proxy over {tls.name if tls else 'plain TCP'}")

    # A login is under way while the loop is lost.
    hold = threading.Event()
    kdc.rule = lambda kind: hold if kind == "proof" else None
    waiting = p.ask("GET http://far.test/ HTTP/1.1\nHost: x\n\n")
    until("the login", lambda: "proof" in kdc.seen)
    bad = p.connect("burst.test:443")
    bad.sendall(bytes(5000))
    assert ending(bad)[1] == "reset"
    until("a lost loop", lambda: len(p.said(LOST)) == 1)
    hold.set()
    assert answer(waiting)[0] == 200 and kdc.count("proof") == 1
    waiting.close()
    print("  one fault: a request that waited for a login got its answer from the next worker")

    keep, idle = p.client(), p.client()
    assert p.get("http://keep.test/", keep)[0] == 200 and p.get("http://adopt.test/", idle)[0] == 200
    slow = p.ask("GET http://keep.test/slow HTTP/1.1\nHost: x\n\n")
    head = slow.recv(65536)
    assert head.endswith(b"first") or slow.recv(100).endswith(b"first")
    tunnel = p.connect("keep.test:443")
    bads = [p.connect("burst.test:443") for _ in range(3)]
    for b in bads:
        b.sendall(bytes(4500))
        until("the echo", lambda: b.recv(65536))
    files, _ = p.files()
    flood = Flood(tunnel)
    until("bytes in flight", lambda: flood.got > 10)
    for b in bads:
        b.sendall(bytes(500))
    # Three connections break a check, and the first new worker breaks one while it
    # takes over the connection to adopt.test: four losses in a row.
    until("four more lost loops", lambda: len(p.said(LOST)) == 5)
    assert all(ending(b)[1] == "reset" for b in bads) and ending(idle)[1] == "reset"
    got = flood.got
    until("more bytes", lambda: flood.got > got + 10)
    size = flood.stop()
    gate.set()
    assert slow.recv(100) == b"other"
    assert p.get("http://keep.test/", keep)[0] == 200
    # Two for each lost connection: the client and the server.
    # Two more for the tunnel that has ended.
    until(f"the descriptors, {p.files()} of {files}", lambda: p.files()[0] == files - 10, 2)
    # A new worker takes the free pipes over: one for each direction, beside the two outputs.
    pipes = p.files()[1]
    assert pipes <= 6, f"{pipes} descriptors of pipes"
    # The places are free again: 7 at once, of which one is held.
    slow.close()
    more = [p.client() for _ in range(6)]
    assert all(p.get("http://keep.test/", c)[0] == 200 for c in more)
    assert len(p.said(LOST)) == 5
    tunnel.close()
    p.stop()
    print(f"  four faults in a row: a tunnel with {size:.0f} MiB in flight, a download and two idle connections went on, and each place and descriptor came back")


def adoption_in_drain(work, use):
    kdc, up = Kdc(work), Upstream()
    lab.listener("127.0.0.2", 443, echo)
    for name, finish in [("until the last tunnel ends", True), ("until D", False)]:
        p = Proxy(use["loop"], kdc, up, "-noproxy", "burst.test", "-drain-timeout", "2s", loops=2)
        tunnels = [p.connect("keep.test:443") for _ in range(4)]
        bads = [p.connect("burst.test:443") for _ in range(4)]
        p.signal()
        begin = time.monotonic()
        until("the drain", lambda: p.said("shutting down, draining connections..."))
        time.sleep(0.1)
        for b in bads:
            b.sendall(bytes(5000))
        until("four lost loops", lambda: len(p.said(LOST)) == 4)
        for c in tunnels:
            c.sendall(b"after")
            assert c.recv(100) == b"after"
        try:
            with p.client(1) as c:
                assert c.recv(1) == b""
        except (ConnectionRefusedError, ConnectionResetError):
            pass
        assert p.p.poll() is None
        if finish:
            for c in tunnels:
                c.close()
        code = p.end()
        took = time.monotonic() - begin
        assert code == 0
        if finish:
            assert took < 1.5 and p.said("all connections drained"), took
        else:
            assert 1.9 < took < 2.5 and p.said("drain timeout exceeded, forcing exit"), took
            assert all(ending(c)[1] == "reset" for c in tunnels) and len(p.said("tunnel closed", reason="shutdown")) == 4
        print(f"  four faults in the drain: the tunnels went on, and the process ended after {took:.1f} s, {name}")


def adoption_of_login(work, use):
    kdc, up = Kdc(work), Upstream()
    lab.listener("127.0.0.2", 443, echo)
    trigger = work / "trigger"
    for plant in ("login", "login-locked"):
        p = Proxy(use[plant], kdc, up, "-cb-threshold", "2", "-cb-timeout", "1s", "-noproxy", "keep.test", env={"PLANT": str(trigger)})
        tunnel = p.connect("keep.test:443")
        lost = lambda: len(p.said("Kerberos attempt lost"))
        kdc.seen.clear()
        trigger.touch()
        begin = time.monotonic()
        clients = [p.ask("GET http://far.test/ HTTP/1.1\nHost: x\n\n") for _ in range(3)]
        assert [answer(c)[0] for c in clients] == [503] * 3 and time.monotonic() - begin < 1
        until("the log", lambda: lost() == 1)
        assert not p.said("circuit breaker state change")
        trigger.touch()
        assert p.get()[0] == 503
        until("the log", lambda: lost() == 2)
        until("open", lambda: p.said("circuit breaker state change", to="open"))
        time.sleep(1.1)
        assert p.get()[0] == 200 and lost() == 2 and kdc.count("proof") == 1
        tunnel.sendall(b"still here")
        assert tunnel.recv(100) == b"still here"
        tunnel.close()
        p.stop()
        print(f"  {plant}: twice in a row, each refused at once and counted once, then a probe worked with the held login")

    # In the drain: an admitted request waits for the login that is lost.
    p = Proxy(use["login"], kdc, up, "-drain-timeout", "5s", env={"PLANT": str(trigger)})
    hold = threading.Event()
    kdc.seen.clear()
    kdc.rule = lambda kind: hold if kind == "proof" else None
    c = p.ask("GET http://far.test/ HTTP/1.1\nHost: x\n\n")
    until("the login", lambda: "proof" in kdc.seen)
    p.signal()
    until("the drain", lambda: p.said("shutting down, draining connections..."))
    trigger.touch()
    begin = time.monotonic()
    hold.set()
    status, head, body = answer(c)
    assert status == 503 and "Connection: close" in head
    c.close()
    code, took = p.end(), time.monotonic() - begin
    assert code == 0 and took < 1 and p.said("all connections drained"), (code, took, p.lines)
    print("  login lost in the drain: the request got its refusal, and the process ended")


lab.run({
    "slow-client": slow_client, "stalled": stalled, "guests": guests, "spread": spread, "places": places, "late-reader": late_reader, "referral": referral, "broken-refusal": broken_refusal,
    "quick-close": quick_close, "slow-answer": slow_answer, "two-connections": two_connections,
    "early-data": early_data, "terminal": terminal, "rejection": rejection, "burst": burst, "close": close,
    "grant": grant, "discovery": discovery, "idle": idle, "half-close": half_close, "record": record,
    "control": control, "last-word": last_word, "calls": calls, "refusal": refusal, "hints": hints,
    "addresses": addresses, "date": date, "secrets": secrets, "adoption": adoption,
    "adoption-in-drain": adoption_in_drain, "adoption-of-login": adoption_of_login,
})
