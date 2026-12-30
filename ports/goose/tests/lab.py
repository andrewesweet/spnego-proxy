"""What the live tests need around the proxy: a private network, a KDC behind a
relay that a test controls, an upstream proxy, name servers and TLS.

Everything runs in network, mount and process namespaces of its own, so nothing
here reaches the machine.
"""
import contextlib
import itertools
import json
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
KDC_SCRIPT = HERE.parents[2] / "spikes/kerberos/kdc.sh"
PASSWORD = "correct-horse-1"
HOSTS = ["burst.test", "adopt.test", "keep.test", "far.test"]


def enter(work):
    """Starts this program again inside the namespaces."""
    if os.environ.get("LIVE_INSIDE"):
        return
    os.execvpe("unshare", ["unshare", "-rnmpf", "--mount-proc", "--kill-child", sys.executable, "-B", *sys.argv],
               dict(os.environ, LIVE_INSIDE="1", LIVE_WORK=work))


def bind(path, text, work):
    copy = Path(work) / Path(path).name
    copy.write_text(text)
    subprocess.run(["mount", "--bind", copy, path], check=True)


def settle(work):
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
    bind("/etc/hosts", "127.0.0.1 localhost up.test\n127.0.0.2 " + " ".join(HOSTS) + "\n", work)
    bind("/etc/resolv.conf", "nameserver 127.0.0.1\noptions timeout:20 attempts:5\n", work)
    bind("/etc/nsswitch.conf", "hosts: files dns\n", work)


def threaded(f, *args):
    t = threading.Thread(target=f, args=args, daemon=True)
    t.start()
    return t


def listener(host, port, serve):
    s = socket.create_server((host, port), backlog=128, family=socket.AF_INET)

    def accept():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threaded(guarded, serve, c)

    threaded(accept)
    return s, s.getsockname()[1]


def guarded(serve, c):
    with contextlib.suppress(OSError):
        serve(c)


def until(what, test, limit=5.0):
    end = time.monotonic() + limit
    while not (got := test()):
        if time.monotonic() > end:
            raise AssertionError(f"not in time: {what}")
        time.sleep(0.005)
    return got


# ---- the KDC

def der(tag, inner):
    n = len(inner)
    size = bytes([n]) if n < 128 else bytes([0x81, n]) if n < 256 else bytes([0x82, n >> 8, n & 255])
    return bytes([tag]) + size + inner


def krb_error(code, text="REFUSED", client=b""):
    """client names the realm that a referral leads to."""
    def number(tag, n):
        return der(tag, der(2, n.to_bytes(4, "big").lstrip(b"\0") or b"\0"))

    names = der(0x30, der(0x1B, b"krbtgt") + der(0x1B, b"TEST.LOCAL"))
    who = (der(0xA7, der(0x1B, client)) + der(0xA8, der(0x30, number(0xA0, 1) + der(0xA1, der(0x30, der(0x1B, b"alice")))))) if client else b""
    fields = (number(0xA0, 5) + number(0xA1, 30) + der(0xA4, der(0x18, time.strftime("%Y%m%d%H%M%SZ", time.gmtime()).encode()))
              + number(0xA5, 7) + number(0xA6, code) + who + der(0xA9, der(0x1B, b"TEST.LOCAL"))
              + der(0xAA, der(0x30, number(0xA0, 2) + der(0xA1, names))) + der(0xAB, der(0x1B, text.encode())))
    return der(0x7E, der(0x30, fields))


class Kdc:
    """A relay in front of a real KDC. rule(kind) says what happens to a message:
    None passes it on, a number answers with that error, "drop" closes, "silent"
    keeps still, and an Event holds the message until it is set."""

    def __init__(self, work, port=0, realm="TEST.LOCAL", real=8800):
        self.dir = Path(work) / f"kdc{port}-{realm}"
        self.real = real
        script = Path(work) / f"kdc-{realm}.sh"
        script.write_text(KDC_SCRIPT.read_text().replace("REALM=TEST.LOCAL\n", f"REALM={realm}\n"))
        subprocess.run(["bash", script, "start", self.dir, str(real)], check=True, stdout=subprocess.DEVNULL)
        self.rule = lambda kind: None
        self.seen = []
        self.busy = self.most = 0
        self.lock = threading.Lock()
        self.socket, self.port = listener("127.0.0.1", port, self.serve)
        self.conf = self.write_conf("krb5.conf", f"  kdc = 127.0.0.1:{self.port}\n")
        self.password = self.dir / "pw"
        self.set_password(PASSWORD)

    def write_conf(self, name, kdcs, extra=""):
        path = self.dir / f"live-{name}"
        path.write_text(f"[libdefaults]\n default_realm = TEST.LOCAL\n dns_lookup_realm = false\n{extra}[realms]\n"
                        f" TEST.LOCAL = {{\n{kdcs} }}\n[domain_realm]\n localhost = TEST.LOCAL\n")
        return path

    def set_password(self, value):
        fresh = self.dir / "pw.new"
        fresh.write_text(value + "\n")
        fresh.chmod(0o600)
        fresh.rename(self.password)

    def count(self, kind):
        return self.seen.count(kind)

    def serve(self, c):
        with c:
            head = c.recv(4, socket.MSG_WAITALL)
            if len(head) < 4:
                return
            message = c.recv(struct.unpack(">I", head)[0], socket.MSG_WAITALL)
            proof = b"\xa1\x03\x02\x01\x02" in message
            kind = "tgs" if message[0] == 0x6C else "proof" if proof else "as"
            with self.lock:
                self.seen.append(kind)
                self.busy += 1
                self.most = max(self.most, self.busy)
            try:
                self.answer(c, head + message, self.rule(kind))
            finally:
                with self.lock:
                    self.busy -= 1

    def answer(self, c, message, what):
        if isinstance(what, threading.Event):
            what.wait(30)
            what = getattr(what, "then", None)
        if what == "drop":
            return
        if what == "silent":
            c.recv(1)
            return
        if isinstance(what, (int, tuple)):
            reply = krb_error(*what) if isinstance(what, tuple) else krb_error(what)
            c.sendall(struct.pack(">I", len(reply)) + reply)
            return
        with socket.create_connection(("127.0.0.1", self.real)) as real:
            real.sendall(message)
            size = real.recv(4, socket.MSG_WAITALL)
            c.sendall(size + real.recv(struct.unpack(">I", size)[0], socket.MSG_WAITALL))


# ---- the upstream proxy and other servers

def head_of(c, early=b""):
    data = early
    while b"\r\n\r\n" not in data:
        got = c.recv(65536)
        if not got:
            return None, b""
        data += got
    head, rest = data.split(b"\r\n\r\n", 1)
    return head.decode("latin-1"), rest


def echo(c, early=b""):
    with c:
        if early:
            c.sendall(early)
        while got := c.recv(65536):
            c.sendall(got)
        if isinstance(c, ssl.SSLSocket):
            c.unwrap()


class Upstream:
    """Answers each GET with 200 and hands each CONNECT to tunnel(connection, bytes)."""

    def __init__(self, tls=None, tunnel=echo, get=None):
        self.heads = []
        self.contacts = 0
        self.tls, self.tunnel, self.get = tls, tunnel, get
        self.socket, self.port = listener("127.0.0.1", 0, self.serve)

    def serve(self, c):
        self.contacts += 1
        if self.tls:
            c = self.tls.wrap_socket(c, server_side=True, suppress_ragged_eofs=False)
        rest = b""
        while True:
            head, rest = head_of(c, rest)
            if head is None:
                c.close()
                return
            self.heads.append(head)
            if head.startswith("CONNECT"):
                c.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                self.tunnel(c, rest)
                return
            if self.get:
                self.get(c, head)
            else:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")


def certificates(work):
    """A CA, and a server context for localhost."""
    d = Path(work)
    run = lambda *a: subprocess.run(["openssl", *a], cwd=d, check=True, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    new = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    run("req", "-x509", *new, "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=test CA", "-days", "2")
    (d / "ext").write_text("subjectAltName=DNS:localhost\n")
    run("req", *new, "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-extfile", "ext", "-out", "server.pem", "-days", "2")
    return d / "ca.pem"


def server_context(work, version):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(Path(work) / "server.pem", Path(work) / "server.key")
    c.minimum_version = c.maximum_version = version
    return c


# ---- the proxy

class Proxy:
    all = []
    # Below the range from which the kernel takes the port of a connection.
    ports = itertools.count(20000)

    def __init__(self, binary, kdc, upstream, *flags, env=None, conf=None, before=(), password=True, loops=1, user="alice"):
        self.port = next(self.ports)
        command = [*before, binary, "-addr", f"127.0.0.1:{self.port}", "-proxy", f"localhost:{upstream.port if upstream else 1}",
                   "-user", user, "-realm", "TEST.LOCAL", "-config", conf or kdc.conf, "-debug", *flags]
        if password:
            command += ["-password-file", kdc.password]
        self.lines = []
        self.all.append(self)
        clean = {k: v for k, v in os.environ.items() if k.upper() not in ("NO_PROXY", "KRB5_CONFIG")}
        self.p = subprocess.Popen([str(c) for c in command], stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                                  env=dict(clean, SPNEGO_PROXY_LOOPS=str(loops), **(env or {})))
        self.reader = threaded(self.read)
        until("listening", lambda: self.said("listening") or self.p.poll() is not None)

    def read(self):
        for line in self.p.stderr:
            try:
                self.lines.append(json.loads(line))
            except ValueError:
                self.lines.append({"msg": line.decode("latin-1").strip()})

    def said(self, message, **fields):
        return [r for r in list(self.lines) if r["msg"] == message and all(r.get(k) == v for k, v in fields.items())]

    def client(self, limit=8.0):
        c = socket.create_connection(("127.0.0.1", self.port))
        c.settimeout(limit)
        return c

    def ask(self, text):
        c = self.client()
        c.sendall(text.replace("\n", "\r\n").encode())
        return c

    def get(self, url="http://far.test/", c=None, extra=""):
        """Gives the status, the header section and the body."""
        own = c is None
        c = c or self.client()
        c.sendall(f"GET {url} HTTP/1.1\r\nHost: x\r\n{extra}\r\n".encode())
        got = answer(c)
        if own:
            c.close()
        return got

    def connected(self, rcvbuf=0):
        c = socket.socket()
        if rcvbuf:
            c.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        c.settimeout(8)
        c.connect(("127.0.0.1", self.port))
        return c

    def connect(self, target="far.test:443", rcvbuf=0):
        c = self.connected(rcvbuf)
        c.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode())
        head = b""
        while not head.endswith(b"\r\n\r\n"):
            got = c.recv(1)
            if not got:
                raise AssertionError(f"CONNECT got {head!r}")
            head += got
        if b" 200 " not in head.split(b"\r\n")[0]:
            raise AssertionError(f"CONNECT got {head!r}")
        return c

    def files(self):
        """How many descriptors it has besides pipes, and how many of pipes."""
        here = Path(f"/proc/{self.p.pid}/fd")
        kinds = [os.readlink(x).startswith("pipe:") for x in here.iterdir()]
        return kinds.count(False), kinds.count(True)

    def signal(self):
        self.p.send_signal(signal.SIGTERM)

    def end(self, limit=10):
        code = self.p.wait(limit)
        self.reader.join(limit)
        return code

    def stop(self):
        self.signal()
        code = self.end()
        assert code == 0, f"exit status {code}: {self.lines[-3:]}"


def abort(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()


def answer(c):
    head, body = head_of(c)
    if head is None:
        return 0, "", b""
    size = re.search(r"(?i)\r\ncontent-length: (\d+)", head)
    while size and len(body) < int(size[1]):
        got = c.recv(65536)
        if not got:
            break
        body += got
    return int(head.split()[1]), head, body


def ending(c):
    """Reads to the end: the bytes, and whether a reset ended them."""
    data = b""
    try:
        while got := c.recv(65536):
            data += got
    except ConnectionResetError:
        return data, "reset"
    return data, "end"


def run(cases):
    """The names of the cases follow --; the options name binaries."""
    work = os.environ.get("LIVE_WORK") or tempfile.mkdtemp(prefix="goose-live-")
    enter(work)
    settle(work)
    options = dict(a.split("=", 1) for a in sys.argv[1:] if "=" in a)
    for name in [a for a in sys.argv[1:] if "=" not in a]:
        folder = Path(work) / name
        folder.mkdir()
        begin = time.monotonic()
        try:
            cases[name](folder, options)
        except BaseException:
            for p in Proxy.all:
                print(*p.lines[-6:], sep="\n")
            raise
        print(f"ok live {name} ({time.monotonic() - begin:.1f} s)", flush=True)
