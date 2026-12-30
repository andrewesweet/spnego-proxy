#!/usr/bin/env python3
"""Checks that need the whole process. Usage: process_checks.py prompt|password|agreement|tunnel|tls13|clocks|slow|early|refused|forced BINARY

prompt  FEAT-AUTH-5: the password typed at a terminal is not echoed, and it logs in.
password  BREAKER-3 and 10: a hung password file cannot strand clients or shutdown.
agreement  TUNNEL-12, 15 and 16: a blocked or slowly draining 2xx head. It runs in a network
        namespace of its own with small send buffers, because the kernel's own take a whole head.
tunnel  FEAT-TUNNEL-3: strace checks TCP keep-alive and counts the writes and timed waits of a 1 MiB transfer.
tls13   FEAT-TUNNEL-2.native: a TLS 1.3 upstream passes a half-close as close_notify,
        keeps the reverse direction open for the reply, and enforces the idle timeout.
clocks  the limits and the end of a TLS 1.2 upstream come on time while bulk tunnels keep the
        only event loop busy. It loads several cores for some seconds.
refused  a server refuses an upload. Either it waits for the end of the request before it sends the
        rest of its answer, or it drops the rest at that end. So the end has to come, but only
        after the answer has paused for 5 s, or for half of a shorter -response-timeout. It
        never comes if only the end of the connection ends the answer.
slow    the time in which a server takes a request slowly does not count for -response-timeout.
early   a client that sends a large request behind its first one, and reads nothing before all of
        that has gone, gets both answers. So does the client of a server that answers before it
        reads the body, one that sends an urgent byte before its second request, and one that first
        reads another answer of a server that handles one request at a time.
forced  TUNNEL-17: at the end of the drain every open tunnel is reset and logged before the exit.
"""
import hashlib, multiprocessing, os, pty, re, select, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time

here = os.path.dirname(os.path.abspath(__file__))
kdc = os.path.join(here, "../../../spikes/kerberos/kdc.sh")
what, binary = sys.argv[1], os.path.abspath(sys.argv[2])
PASSWORD = b"correct-horse-1"
MIB = 1 << 20
if what == "agreement" and "SMALL_BUFFERS" not in os.environ:
    small = 'ip link set lo up && echo "4096 16384 65536" >/proc/sys/net/ipv4/tcp_wmem && exec "$@"'
    os.execvpe("unshare", ["unshare", "-rn", "sh", "-c", small, "sh", sys.executable, *sys.argv], dict(os.environ, SMALL_BUFFERS="1"))


def read_head(s):
    head = b""
    while not head.endswith(b"\r\n\r\n"):
        data = s.recv(1)
        if not data:
            raise ConnectionError(f"closed after {head!r}")
        head += data
    return head


def read_exact(s, size):
    data = bytearray()
    while len(data) < size:
        part = s.recv(size - len(data))
        if not part:
            raise ConnectionError(f"closed after {len(data)} of {size} bytes")
        data.extend(part)
    return data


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


def certificate(tmp, name, issuer=None, san=None):
    cert, key = tmp + "/" + name + ".pem", tmp + "/" + name + ".key"
    subprocess.run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=" + name,
                    *(["-CA", issuer[0], "-CAkey", issuer[1]] if issuer else ["-x509"]),
                    "-addext", "basicConstraints=critical,CA:" + ("TRUE" if san is None else "FALSE"),
                    *(["-addext", "subjectAltName=" + san] if san else [])],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key


def tls13_context(tmp, issuer, san):
    cert, key = certificate(tmp, "localhost", issuer, san)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    return ctx


def start_proxy(binary, kdc_dir, cert, upstream_port, idle, host="127.0.0.1", more=()):
    port = free_port()
    args = [binary, "-addr", f"127.0.0.1:{port}", "-proxy", f"{host}:{upstream_port}",
            "-spn", "HTTP/localhost", "-upstream-tls", "-upstream-ca", cert,
            "-user", "alice", "-realm", "TEST.LOCAL", "-config", kdc_dir + "/krb5.conf",
            "-password-file", kdc_dir + "/password.txt", "-idle-timeout", idle,
            "-dial-timeout", "5s", "-tunnel-setup-timeout", "10s", "-response-timeout", "10s", *more]
    if host.rstrip(".").endswith(".test"):
        hosts = kdc_dir + "/hosts"
        with open(hosts, "w") as f:
            f.write("127.0.0.1 localhost foo.tls.test foo.tls.test.\n")
        args = ["unshare", "-Ur", "-m", "--propagation", "private", "sh", "-ec",
                'mount --bind "$0" /etc/hosts && exec "$@"', hosts, *args]
    p = subprocess.Popen(args, env=dict(os.environ, BLOOD_THREADS="1", NO_PROXY="", no_proxy=""), stderr=subprocess.PIPE)
    try:
        read_until(p.stderr.fileno(), b"listening")
    except Exception:
        p.kill()
        p.wait()
        raise
    return p, port


def open_tls13_tunnel(port, listener, ctx):
    client = socket.create_connection(("127.0.0.1", port), 15)
    client.settimeout(15)
    client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
    conn, _ = listener.accept()
    conn.settimeout(15)
    tls = ctx.wrap_socket(conn, server_side=True, suppress_ragged_eofs=False)
    tls.settimeout(15)
    assert tls.version() == "TLSv1.3", tls.version()
    head = read_head(tls)
    assert head.startswith(b"CONNECT example.com:443 ") and re.search(rb"Proxy-Authorization: Negotiate \S+", head, re.I), head
    tls.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    head = read_head(client)
    assert b" 200 " in head, head
    return client, tls


def read_clean_tls(tls):
    data = bytearray()
    while True:
        try:
            part = tls.recv(65536)
        except ssl.SSLEOFError as exc:
            raise AssertionError("the TLS peer saw EOF without close_notify") from exc
        if not part:
            return bytes(data)
        data += part


def tls13_reply(client, tls):
    payload, reply = b"TLS-1.3-QUESTION", b"TLS-1.3-ANSWER"
    client.sendall(payload)
    client.shutdown(socket.SHUT_WR)
    assert read_clean_tls(tls) == payload
    tls.sendall(reply)
    tls.unwrap().close()
    client.settimeout(15)
    answer = bytearray()
    while part := client.recv(65536):
        answer += part
    assert bytes(answer) == reply, bytes(answer)


def tls13_silent_timeout(client, tls):
    payload = b"TLS-1.3-QUESTION"
    client.sendall(payload)
    client.shutdown(socket.SHUT_WR)
    assert read_clean_tls(tls) == payload
    client.settimeout(8)
    try:
        data = client.recv(4096)
    except socket.timeout as exc:
        raise AssertionError("a silent TLS 1.3 peer held the tunnel past the idle timeout") from exc
    except ConnectionResetError:
        return
    raise AssertionError(f"expected a reset at the idle timeout, got {data!r}")


def tls13_stopped_reader(client, tls):
    client.setblocking(False)
    chunk = b"x" * 65536
    sent, blocked, closed = 0, False, False
    deadline = time.monotonic() + 8
    while not blocked and not closed and time.monotonic() < deadline:
        try:
            sent += client.send(chunk)
        except InterruptedError:
            continue
        except BlockingIOError:
            blocked = True
        except OSError:
            closed = True
        if sent > 64 << 20:
            raise AssertionError("the path to the stopped TLS reader never filled")
    if blocked:
        try:
            client.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    while not closed and time.monotonic() < deadline:
        ready, _, _ = select.select([client], [], [], 0.05)
        if not ready:
            continue
        try:
            data = client.recv(4096)
        except (BlockingIOError, InterruptedError):
            continue
        except ConnectionResetError:
            closed = True
            break
        if not data:
            raise AssertionError("stalled upload ended with FIN instead of reset")
        raise AssertionError(f"unexpected tunnel data {data!r}")
    assert blocked, "the path to the stopped TLS reader did not fill"
    assert closed, "a TLS peer that never reads held the tunnel past the idle timeout"


def tls13_case(tmp, binary, kdc_dir, cert, ctx, idle, body):
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(15)
    p = client = tls = None
    try:
        p, port = start_proxy(binary, kdc_dir, cert, listener.getsockname()[1], idle)
        client, tls = open_tls13_tunnel(port, listener, ctx)
        body(client, tls)
    finally:
        for s in tls, client:
            if s is not None:
                try:
                    s.close()
                except (OSError, ValueError):
                    pass
        if p is not None:
            p.kill()
            p.wait()
            p.stderr.close()
        listener.close()


def tls_identity(tmp, binary, d, issuer):
    cases = [
        ("localhost", "", False),
        ("127.0.0.1", "DNS:127.0.0.1", False),
        ("127.0.0.1", "IP:127.0.0.1", True),
    ]
    namespaces = subprocess.run(["sh", "-c", "unshare -Ur -m --propagation private true"]).returncode == 0
    if namespaces:
        cases.extend([("foo.tls.test", "DNS:f*.tls.test", False), ("foo.tls.test.", "DNS:*.tls.test", True)])
    else:
        print("NOT-MEASURED TLS wildcard and absolute SNI: no private mount namespace")
    for host, san, accept in cases:
        ctx = tls13_context(tmp, issuer, san)
        names = []
        ctx.set_servername_callback(lambda sock, name, context: names.append(name))
        with socket.create_server(("127.0.0.1", 0)) as listener:
            listener.settimeout(10)
            p, port = start_proxy(binary, d, issuer[0], listener.getsockname()[1], "10s", host)
            try:
                with socket.create_connection(("127.0.0.1", port), 10) as client:
                    client.sendall(b"GET http://example.org/ HTTP/1.1\r\nHost: example.org\r\n\r\n")
                    conn, _ = listener.accept()
                    conn.settimeout(10)
                    try:
                        with ctx.wrap_socket(conn, server_side=True) as peer:
                            assert accept, (host, san, "unexpected handshake")
                            assert read_head(peer).startswith(b"GET ")
                            peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    except ssl.SSLError:
                        if accept:
                            raise
                    assert names == [None if host == "127.0.0.1" else host.rstrip(".")], names
                    head = read_head(client)
                    assert (b" 200 " if accept else b" 502 ") in head, (host, san, head)
                    if not accept:
                        assert b"error=tls_certificate_error" in head, head
            finally:
                p.kill()
                p.wait()
                p.stderr.close()
    print("PASS TLS identity: issuing CA, SAN only and IP address")
    if namespaces:
        print("PASS TLS wildcard and absolute SNI")


def tls13(tmp, binary):
    d = tmp + "/kdc"
    subprocess.run([kdc, "start", d], check=True, stdout=subprocess.DEVNULL)
    try:
        root = certificate(tmp, "root")
        ctx = tls13_context(tmp, root, "IP:127.0.0.1")
        for idle, body in (("10s", tls13_reply), ("1s", tls13_silent_timeout), ("1s", tls13_stopped_reader)):
            tls13_case(tmp, binary, d, root[0], ctx, idle, body)
        print("PASS tls13: close_notify on half-close, reverse reply whole, idle timeout on silent and non-reading peers")
        tls_identity(tmp, binary, d, certificate(tmp, "issuer", root))
    finally:
        subprocess.run([kdc, "stop", d], stdout=subprocess.DEVNULL)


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


def password_wait(tmp):
    d = tmp + "/kdc"
    subprocess.run([kdc, "start", d], check=True, stdout=subprocess.DEVNULL)
    try:
        config = d + "/krb5.conf"
        with open(config) as f:
            text = f.read().replace("[libdefaults]", "[libdefaults]\n ticket_lifetime = 18s")
        with open(config, "w") as f:
            f.write(text)
        with socket.create_server(("127.0.0.1", 0)) as upstream:
            upstream.settimeout(2)
            port = free_port()
            path = d + "/password.txt"
            args = [binary, "-addr", f"127.0.0.1:{port}", "-proxy", f"127.0.0.1:{upstream.getsockname()[1]}",
                    "-spn", "HTTP/localhost", "-user", "alice", "-realm", "TEST.LOCAL",
                    "-config", config, "-drain-timeout", "1s", "-password-file"]
            env = dict(os.environ, BLOOD_THREADS="1", NO_PROXY="", no_proxy="")
            r, w = os.pipe()
            with os.fdopen(w, "wb") as writer:
                writer.write(PASSWORD)
            with os.fdopen(r, "rb"):
                p = subprocess.Popen([*args, f"/dev/fd/{r}"], pass_fds=(r,),
                                     stderr=subprocess.PIPE, env=env)
                try:
                    read_until(p.stderr.fileno(), b"listening")
                finally:
                    p.kill()
                    p.wait()
            print("PASS password: start-up accepts a pipe with a value", flush=True)
            p = subprocess.Popen([*args, path], stderr=subprocess.PIPE, env=env)

            def get(held):
                with socket.create_connection(("127.0.0.1", port), 31) as client:
                    client.sendall(b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n")
                    if held:
                        with upstream.accept()[0] as server:
                            server.settimeout(2)
                            assert b"Proxy-Authorization: Negotiate " in read_head(server)
                            server.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        assert read_head(client).startswith(b"HTTP/1.1 200 ")
                    else:
                        head = read_head(client)
                        assert head.startswith(b"HTTP/1.1 500 ") and b"error=proxy_configuration_error" in head

            try:
                read_until(p.stderr.fileno(), b"listening")
                os.rename(path, path + ".saved")
                os.mkfifo(path, 0o600)
                start = time.monotonic()
                get(False)
                assert time.monotonic() - start < 1
                # A writer can open only if a reader is still waiting. End the
                # old read empty, with the regular file already back in place.
                with os.fdopen(os.open(path, os.O_WRONLY | os.O_NONBLOCK), "wb"):
                    os.replace(path + ".saved", path)
                time.sleep(0.1)
                get(True)
                print("PASS password: a first read times out and a fresh login recovers", flush=True)
                login = time.monotonic()
                os.unlink(path)
                os.mkfifo(path, 0o600)
                time.sleep(15.1)
                start = time.monotonic()
                get(True)
                get(True)
                assert time.monotonic() - start < 1
                print("PASS password: a due refresh leaves the held ticket usable", flush=True)
                time.sleep(max(0, login + 19 - time.monotonic()))
                start = time.monotonic()
                get(False)
                assert time.monotonic() - start < 1
                assert not select.select([upstream], [], [], 0)[0]
                print("PASS password: expired tickets give a bounded configuration error", flush=True)
            finally:
                p.terminate()
                try:
                    assert p.wait(timeout=2) == 0
                    print("PASS password: shutdown with a blocked read", flush=True)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
                    raise
    finally:
        subprocess.run([kdc, "stop", d], check=True)


def agreement(tmp):
    d = tmp + "/kdc"
    subprocess.run([kdc, "start", d], check=True, stdout=subprocess.DEVNULL)
    try:
        for idle in ("0", "3s"):
            with socket.create_server(("127.0.0.1", 0)) as upstream:
                upstream.settimeout(5)
                port = free_port()
                args = [binary, "-addr", f"127.0.0.1:{port}", "-proxy", f"127.0.0.1:{upstream.getsockname()[1]}",
                        "-spn", "HTTP/localhost", "-user", "alice", "-realm", "TEST.LOCAL",
                        "-config", d + "/krb5.conf", "-password-file", d + "/password.txt", "-idle-timeout", idle]
                p = subprocess.Popen(args, stderr=subprocess.PIPE,
                                     env=dict(os.environ, BLOOD_THREADS="1", NO_PROXY="", no_proxy=""))
                try:
                    read_until(p.stderr.fileno(), b"listening")
                    with socket.socket() as client:
                        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
                        client.settimeout(5)
                        client.connect(("127.0.0.1", port))
                        client.sendall(b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n")
                        with upstream.accept()[0] as server:
                            server.settimeout(5)
                            assert b"Proxy-Authorization: Negotiate " in read_head(server)
                            # Below the 1 MiB budget of HTTP-17, above what the small buffers hold.
                            server.sendall(b"HTTP/1.1 200 OK\r\nX-Large: " + b"a" * 1_000_000 + b"\r\n\r\n")
                            assert client.recv(1) == b"H"
                            if idle == "0":
                                client.sendall(b"ping")
                                assert read_exact(server, 4) == b"ping"
                                print("PASS agreement: upload during blocked head", flush=True)
                                server.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                                start = time.monotonic()
                                server.close()
                                log = read_until(p.stderr.fileno(), b'"reason":"remote_aborted"', 6)
                                assert 4 <= time.monotonic() - start <= 6
                                assert b'"bytes_up":4,"bytes_down":0' in log
                                print("PASS agreement: reset starts the five-second drain", flush=True)
                            else:
                                # Drain longer than T to restart the write clock; a head is no progress for TUNNEL-16's idle clock.
                                for _ in range(3):
                                    time.sleep(1.2)
                                    assert read_exact(client, 300_000).endswith(b"a")
                                    client.sendall(b"live")
                                    assert read_exact(server, 4) == b"live"
                                print("PASS agreement: head writes restart the write limit", flush=True)
                finally:
                    p.kill()
                    p.wait()
    finally:
        subprocess.run([kdc, "stop", d], check=True)


def tunnel(tmp, idle, keepalive):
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
    p = subprocess.Popen(["strace", "-f", "-qq", "-e", "trace=/write|send|epoll_p?wait|timer|alarm|setsockopt", "-o", trace,
                          binary, "-addr", f"127.0.0.1:{port}", "-proxy", "127.0.0.1:1", "-user", "a", "-realm", "X",
                          "-config", tmp + "/krb5.conf", "-password-file", secret, "-noproxy", "*",
                          "-connect-ports", "*", "-idle-timeout", idle, "-keepalive", keepalive],
                         env=dict(os.environ, BLOOD_THREADS="1"), stderr=subprocess.PIPE, start_new_session=True)
    try:
        read_until(p.stderr.fileno(), b"listening")
        s = connect(port, f"127.0.0.1:{ls.getsockname()[1]}")
        with open(trace) as f:
            setup = f.readlines()
        enabled = set(re.findall(r"setsockopt\((\d+), SOL_SOCKET, SO_KEEPALIVE, \[1\]", "".join(setup)))
        assert len(enabled) == (0 if keepalive == "0" else 2), (keepalive, enabled)
        payload = os.urandom(MIB)
        s.sendall(payload)
        s.shutdown(socket.SHUT_WR)
        t.join(20)
        assert got and hashlib.sha256(got[0]).digest() == hashlib.sha256(payload).digest(), "the payload changed"
        assert s.recv(1) == b""
        time.sleep(0.2)
        lines = open(trace).readlines()[len(setup):]
    finally:
        os.killpg(p.pid, signal.SIGKILL)
        p.wait()
    writes = sum(bool(re.search(r"\b(write|writev|sendto|sendmsg)\(", x)) for x in lines)
    # The proxy keeps its time limits; `std.sys.Poll` cuts the wait to one second at most.
    waits = sum(bool(re.search(r"epoll_p?wait2?\(", x)) for x in lines)
    timers = sum(bool(re.search(r"timer|alarm", x)) for x in lines)
    print(f"idle-timeout={idle} writes={writes} waits={waits} timer_calls={timers}")
    return writes, waits, timers


def swallow(ls):
    c, _ = ls.accept()
    try:
        while c.recv(MIB, socket.MSG_TRUNC):
            pass
    except OSError:
        pass


def pour(port, target):
    s = connect(port, target)
    data = b"x" * MIB
    try:
        while True:
            s.sendall(data)
    except OSError:
        pass


class Load:
    """Tunnels that send all the time, to servers that take everything."""

    def __init__(self, p, port, tunnels=4):
        cores = sorted(os.sched_getaffinity(0))
        for task in os.listdir(f"/proc/{p.pid}/task"):
            os.sched_setaffinity(int(task), cores[:1])
        self.p, self.tasks = p, []
        for _ in range(tunnels):
            ls = socket.create_server(("127.0.0.1", 0))
            for job in (swallow, (ls,)), (pour, (port, f"127.0.0.1:{ls.getsockname()[1]}")):
                t = multiprocessing.Process(target=job[0], args=job[1], daemon=True)
                t.start()
                os.sched_setaffinity(t.pid, cores[1:] or cores)
                self.tasks.append(t)
            ls.close()
        time.sleep(0.5)
        self.start = self.used()

    def used(self):
        with open(f"/proc/{self.p.pid}/stat") as f:
            ticks = f.read().rsplit(")", 1)[1].split()[11:13]
        return time.monotonic(), sum(map(int, ticks)) / os.sysconf("SC_CLK_TCK")

    def share(self):
        (t0, c0), (t1, c1) = self.start, self.used()
        return (c1 - c0) / (t1 - t0)

    def end(self):
        for t in self.tasks:
            t.kill()
            t.join()


def tls_context(tmp, issuer, version):
    cert, key = certificate(tmp, "localhost", issuer, "IP:127.0.0.1")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = version
    ctx.load_cert_chain(cert, key)
    return ctx


def tls12_tunnel(port, listener, ctx):
    client = socket.create_connection(("127.0.0.1", port), 15)
    client.sendall(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
    conn, _ = listener.accept()
    conn.settimeout(15)
    tls = ctx.wrap_socket(conn, server_side=True)
    assert tls.version() == "TLSv1.2", tls.version()
    read_head(tls)
    tls.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
    assert b" 200 " in read_head(client)
    return client, tls


def close_notify(tls):
    """Sends the alert alone. The connection stays open, without a FIN."""
    tls.setblocking(False)
    try:
        tls.unwrap()
    except (ssl.SSLWantReadError, BlockingIOError):
        pass


def answer_end(client, size, pause):
    """How long the end of the stream took after the pause, with all bytes."""
    time.sleep(pause)
    start, got = time.monotonic(), 0
    while data := client.recv(MIB):
        got += len(data)
    assert got == size, (got, size)
    return time.monotonic() - start


def clocks_case(binary, d, root, ctx, loaded):
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(15)
    p, port = start_proxy(binary, d, root, listener.getsockname()[1], "1s", more=(
        "-noproxy", "127.0.0.1", "-connect-ports", "*", "-response-timeout", "1s", "-drain-timeout", "1s"))
    threading.Thread(target=p.stderr.read, daemon=True).start()
    load = None
    try:
        if loaded:
            load = Load(p, port)
        took = {}
        silent = socket.create_server(("127.0.0.1", 0))
        at = f"127.0.0.1:{silent.getsockname()[1]}"
        idle, start = connect(port, at), time.monotonic()
        try:
            assert idle.recv(1) == b"", "data in an idle tunnel"
        except ConnectionResetError:
            pass
        took["idle"] = time.monotonic() - start - 1
        asks = socket.create_connection(("127.0.0.1", port), 15)
        start = time.monotonic()
        asks.sendall(f"GET http://{at}/ HTTP/1.1\r\nHost: {at}\r\n\r\n".encode())
        assert b" 504 " in read_head(asks)
        took["response"] = time.monotonic() - start - 1
        for name, size, pause in ("tls12 end", 100, 0), ("tls12 late reader", 300_000, 0.5):
            client, tls = tls12_tunnel(port, listener, ctx)
            tls.sendall(b"y" * size)
            close_notify(tls)
            took[name] = answer_end(client, size, pause)
        still = tls12_tunnel(port, listener, ctx)
        half = tls12_tunnel(port, listener, ctx)
        half[1].setblocking(False)
        try:
            while True:
                half[1].send(b"z" * 16384)
        except (ssl.SSLWantWriteError, BlockingIOError):
            pass
        busy = load.share() if load else 0
        start = time.monotonic()
        p.send_signal(signal.SIGTERM)
        p.wait(10)
        took["drain"] = time.monotonic() - start - 1
        for s in still + half:
            s.close()
    finally:
        if load:
            load.end()
        p.kill()
        p.wait()
        listener.close()
    print(f"loaded={loaded} cpu={busy:.0%} late by", {k: f"{v * 1000:.0f} ms" for k, v in took.items()})
    assert not loaded or busy > 0.9, "the load did not fill the event loop"
    assert all(-0.05 < v < 0.6 for v in took.values()), took


def clocks(tmp):
    d = tmp + "/kdc"
    subprocess.run([kdc, "start", d], check=True, stdout=subprocess.DEVNULL)
    try:
        root = certificate(tmp, "root")
        ctx = tls_context(tmp, root, ssl.TLSVersion.TLSv1_2)
        for loaded in False, True:
            clocks_case(binary, d, root[0], ctx, loaded)
        print("PASS clocks: the limits, the end of a TLS 1.2 upstream and the end of the drain come on time under load")
    finally:
        subprocess.run([kdc, "stop", d], stdout=subprocess.DEVNULL)


def refusing_server(ctx, gap, long_gap):
    """Refuses every upload. Without a word in the path it waits for the end of
    the request before it goes on. In these cases it drops the rest at that end:
    /parts    two pauses of gap
    /unsized  one pause of long_gap in an answer without a length
    With /unread it takes nothing and goes on after long_gap."""
    ls = socket.create_server(("127.0.0.1", 0))

    def serve(c):
        try:
            c.settimeout(20)
            if ctx:
                c = ctx.wrap_socket(c, server_side=True)
            head = read_head(c)
            if b"/busy" in head:
                time.sleep(0.5)
            length = b"" if b"/unsized" in head else b"Content-Length: 7\r\n"
            c.sendall(b"HTTP/1.1 413 Content Too Large\r\n" + length + b"\r\nref")
            if b"/unread" in head:
                time.sleep(long_gap)
                c.sendall(b"used")
                time.sleep(1)
            elif b"/parts" in head or b"/unsized" in head:
                parts = b"/parts" in head
                for part in (b"us", b"ed") if parts else (b"used",):
                    end = time.monotonic() + (gap if parts else long_gap)
                    while (left := end - time.monotonic()) > 0:
                        c.settimeout(left)
                        try:
                            if not c.recv(65536):
                                return
                        except TimeoutError:
                            break
                    c.settimeout(20)
                    c.sendall(part)
                if ctx:
                    close_notify(c)
            else:
                while c.recv(65536):
                    pass
                c.sendall(b"used")
        except OSError as e:
            print("server:", repr(e))
        finally:
            c.close()

    def accept():
        while True:
            try:
                c, _ = ls.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return ls


def refused_upload(port, at, path):
    """The answer to an upload of 16 MiB, and how long it took."""
    s = socket.create_connection(("127.0.0.1", port), 5)
    s.sendall(f"POST http://{at}{path} HTTP/1.1\r\nHost: {at}\r\nContent-Length: {16 * MIB}\r\n\r\n".encode())

    def pour_body():
        try:
            for _ in range(256):
                s.sendall(b"x" * 65536)
        except OSError:
            pass

    s.settimeout(12)
    if "/busy" in path:
        threading.Thread(target=pour_body, daemon=True).start()
    else:
        s.sendall(b"x" * 8192)
    start, got = time.monotonic(), b""
    try:
        # Without a length only a clean end of the connection ends the answer.
        while ("/unsized" in path or not got.endswith(b"refused")) and (data := s.recv(4096)):
            got += data
    except OSError as e:
        got += repr(e).encode()
    return got, time.monotonic() - start


def refused(tmp):
    d = tmp + "/kdc"
    subprocess.run([kdc, "start", d], check=True, stdout=subprocess.DEVNULL)
    started, cases, results = [], [], []
    try:
        root = certificate(tmp, "root")
        for name, version in (("direct", None), ("upstream proxy", None), ("TLS 1.2 upstream", ssl.TLSVersion.TLSv1_2),
                              ("TLS 1.3 upstream", ssl.TLSVersion.TLSv1_3)):
            ctx = tls_context(tmp, root, version) if version else None
            for limit, pause, gap, long_gap in ("5m", 5, 4, 7), ("0", 5, 4, 7), ("2s", 1, 0.6, 1.5):
                ls = refusing_server(ctx, gap, long_gap)
                p, port = start_proxy(binary, d, root[0], ls.getsockname()[1], "10s", more=(
                    "-response-timeout", limit, *(() if ctx else ("-upstream-tls=false", "-upstream-ca", "")),
                    *(("-noproxy", "127.0.0.1") if name == "direct" else ())))
                started.append((p, ls))
                at = f"127.0.0.1:{ls.getsockname()[1]}" if name == "direct" else "far.example"
                for form in "/stalled", "/busy":
                    cases.append((name, limit, port, at, form, pause))
                    cases.append((name, limit, port, at, form + "/parts", 2 * gap))
                    cases.append((name, limit, port, at, form + "/unsized", long_gap))
                    cases.append((name, limit, port, at, form + "/unread", long_gap))

        def run(name, limit, port, at, path, after):
            got, took = refused_upload(port, at, path)
            ok = got.startswith(b"HTTP/1.1 413 ") and got.endswith(b"refused") and after - 0.1 < took < after + 2
            results.append(ok)
            print(f"{'ok  ' if ok else 'FAIL'} {name}, limit {limit}, {path}: {took:.2f} s {got[-12:]!r}")

        for route in dict.fromkeys(case[0] for case in cases):
            threads = [threading.Thread(target=run, args=case) for case in cases if case[0] == route]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
    finally:
        for p, ls in started:
            p.kill()
            p.wait()
            p.stderr.close()
            ls.close()
        subprocess.run([kdc, "stop", d], stdout=subprocess.DEVNULL)
    assert len(results) == 96 and all(results), f"{results.count(False)} of {len(results)} failed"
    print("PASS refused: a refused upload ends at the server once its answer pauses, and every answer comes through whole")


def early(tmp):
    size, upload, longest = 1 << 20, 16 << 20, 6 << 20
    with open(os.open(tmp + "/password", os.O_CREAT | os.O_WRONLY, 0o600), "w") as f:
        f.write("unused")
    with open(tmp + "/krb5.conf", "w") as f:
        f.write("[libdefaults]\n default_realm = X\n[realms]\n X = {\n  kdc = 127.0.0.1:1\n }\n")
    ls = socket.create_server(("127.0.0.1", 0))
    # The answer has to wait in the proxy and not in the server.
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 32768)
    # One segment of the loopback would fill that buffer, and each would wait 40 ms for its acknowledgment.
    ls.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1448)
    at = f"127.0.0.1:{ls.getsockname()[1]}"
    turn = threading.Lock()

    def serve(c):
        while True:
            head = read_head(c)
            path = head.split()[1]
            length = int((re.search(rb"content-length: (\d+)", head.lower()) or [0, 0])[1])
            if b"alone" in path:
                with turn:
                    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % longest + bytes(longest))
                continue
            if b"first" not in path:
                read_exact(c, length)
            if b"chunked" in path:
                c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + b"%x\r\n" % size + bytes(size) + b"\r\n0\r\n\r\n")
            else:
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n%s\r\n" % (size, b"Connection: close\r\n" if b"place" in path else b"") + bytes(size))
            if b"first" in path:
                read_exact(c, length)

    def serve_quietly(c):
        try:
            serve(c)
        except OSError:
            pass

    def accept():
        while True:
            threading.Thread(target=serve_quietly, args=(ls.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    port, hasty_port, narrow_port = free_port(), free_port(), free_port()
    p, hasty, narrow = [subprocess.Popen([binary, "-addr", f"127.0.0.1:{at_port}", "-proxy", "127.0.0.1:1", "-user", "a", "-realm", "X",
                                  "-config", tmp + "/krb5.conf", "-password-file", tmp + "/password", "-noproxy", "*",
                                  *more], stderr=subprocess.PIPE)
                for at_port, more in [(port, []), (hasty_port, ["-response-timeout", "2s"]), (narrow_port, ["-max-conns", "1"])]]

    def read_line(s):
        line = b""
        while not line.endswith(b"\r\n"):
            byte = s.recv(1)
            assert byte, line
            line += byte
        return line

    def request(path, body):
        return f"POST http://{at}/{path} HTTP/1.1\r\nHost: {at}\r\nContent-Length: {body}\r\n\r\n".encode() + bytes(body)

    def answer(s, size=size):
        head, got = read_head(s), 0
        assert b" 200 " in head, head
        # The proxy may cut a body into other chunks than the server.
        while b"chunked" in head and (chunk := int(read_line(s), 16)):
            read_exact(s, chunk + 2)
            got += chunk
        read_exact(s, 2 if b"chunked" in head else size)
        assert got == (size if b"chunked" in head else 0), got

    try:
        read_until(p.stderr.fileno(), b"listening")
        read_until(hasty.stderr.fileno(), b"listening")
        read_until(narrow.stderr.fileno(), b"listening")
        for body, pause, urgent in [(0, 0, b""), (1000, 0, b""), (0, 0.5, b""), (1000, 0.5, b""), (0, 0.5, b"!")]:
            for path in ["plain", "chunked"]:
                s = socket.create_connection(("127.0.0.1", port), 10)
                s.sendall(request(path, body))
                time.sleep(pause)
                s.sendall(urgent, socket.MSG_OOB)
                s.sendall(request("last", upload))
                answer(s)
                answer(s)
        s = socket.create_connection(("127.0.0.1", port), 10)
        for path in ["plain", "first"]:
            s.sendall(request(path, upload))
            answer(s)
        for at_port in [port, hasty_port]:
            waiting, asked = [], time.monotonic()
            for _ in range(2):
                waiting.append(socket.create_connection(("127.0.0.1", at_port), 20))
                waiting[-1].sendall(request("alone", 0))
                time.sleep(0.5)
            answer(waiting[1], longest)
            assert time.monotonic() - asked < 11
            answer(waiting[0], longest)
        # The first client has the only place, and the second one waits for it for 3 s at most.
        waiting = [socket.create_connection(("127.0.0.1", narrow_port), 20)]
        waiting[0].sendall(request("place", 0))
        time.sleep(0.5)
        waiting.append(socket.create_connection(("127.0.0.1", narrow_port), 20))
        waiting[1].sendall(request("place", 0))
        answer(waiting[1])
        answer(waiting[0])
        # A proxy that stops owes both answers, and does not wait for a client to give up.
        waiting = []
        for _ in range(2):
            waiting.append(socket.create_connection(("127.0.0.1", port), 20))
            waiting[-1].sendall(request("alone", 0))
            time.sleep(0.5)
        stopped = time.monotonic()
        p.send_signal(signal.SIGTERM)
        answer(waiting[1], longest)
        assert time.monotonic() - stopped < 4
        answer(waiting[0], longest)
        read_until(p.stderr.fileno(), b"all connections drained")
        print("PASS early: no client waits for a proxy that waits for the client")
    finally:
        p.kill()
        hasty.kill()
        narrow.kill()


def slow(tmp):
    size, rate = 12_000_000, 2_000_000
    with open(os.open(tmp + "/password", os.O_CREAT | os.O_WRONLY, 0o600), "w") as f:
        f.write("unused")
    with open(tmp + "/krb5.conf", "w") as f:
        f.write("[libdefaults]\n default_realm = X\n[realms]\n X = {\n  kdc = 127.0.0.1:1\n }\n")
    ls = socket.socket()
    # What lies in the server's own buffer is invisible to the proxy.
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
    ls.bind(("127.0.0.1", 0))
    ls.listen()

    def serve():
        c, _ = ls.accept()
        read_head(c)
        got, start = 0, time.monotonic()
        while got < size and (data := c.recv(65536)):
            got += len(data)
            time.sleep(max(0, start + got / rate - time.monotonic()))
        if got == size:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        while c.recv(65536):
            pass

    threading.Thread(target=serve, daemon=True).start()
    port = free_port()
    p = subprocess.Popen([binary, "-addr", f"127.0.0.1:{port}", "-proxy", "127.0.0.1:1", "-user", "a", "-realm", "X",
                          "-config", tmp + "/krb5.conf", "-password-file", tmp + "/password", "-noproxy", "*",
                          "-response-timeout", "1s"], env=dict(os.environ, BLOOD_THREADS="1"), stderr=subprocess.PIPE)
    try:
        read_until(p.stderr.fileno(), b"listening")
        at = f"127.0.0.1:{ls.getsockname()[1]}"
        s = socket.create_connection(("127.0.0.1", port), 20)
        s.sendall(f"POST http://{at}/ HTTP/1.1\r\nHost: {at}\r\nContent-Length: {size}\r\n\r\n".encode())
        s.sendall(b"x" * size)
        head = read_head(s)
        assert b" 200 " in head, head
        start = time.monotonic()
        s.sendall(f"GET http://{at}/ HTTP/1.1\r\nHost: {at}\r\n\r\n".encode())
        head, took = read_head(s), time.monotonic() - start
        assert b" 504 " in head and 0.9 < took < 1.5, (head, took)
        # This server reads nothing. Its request fits into the kernel's buffers.
        deaf = socket.socket()
        deaf.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        deaf.bind(("127.0.0.1", 0))
        deaf.listen()
        at = f"127.0.0.1:{deaf.getsockname()[1]}"
        s = socket.create_connection(("127.0.0.1", port), 20)
        start = time.monotonic()
        s.sendall(f"POST http://{at}/ HTTP/1.1\r\nHost: {at}\r\nContent-Length: 500000\r\n\r\n".encode() + b"x" * 500_000)
        head, gone = read_head(s), time.monotonic() - start
        assert b" 504 " in head and 0.9 < gone < 2.5, (head, gone)
        print(f"PASS slow: an upload of 6 s passes a limit of 1 s. Silence ends after {took:.2f} s, "
              f"and a server that reads nothing gets {gone:.2f} s")
    finally:
        p.kill()
        p.wait()


def forced(tmp):
    count, drain = 40, 0.3
    with open(os.open(tmp + "/password", os.O_CREAT | os.O_WRONLY, 0o600), "w") as f:
        f.write("unused")
    with open(tmp + "/krb5.conf", "w") as f:
        f.write("[libdefaults]\n default_realm = X\n[realms]\n X = {\n  kdc = 127.0.0.1:1\n }\n")
    port = free_port()
    p = subprocess.Popen([binary, "-addr", f"127.0.0.1:{port}", "-proxy", "127.0.0.1:1", "-user", "a", "-realm", "X",
                          "-config", tmp + "/krb5.conf", "-password-file", tmp + "/password", "-noproxy", "*",
                          "-connect-ports", "*", "-drain-timeout", f"{drain}s"],
                         env=dict(os.environ, BLOOD_THREADS="2"), stderr=subprocess.PIPE)
    try:
        read_until(p.stderr.fileno(), b"listening")
        with socket.create_server(("127.0.0.1", 0)) as ls:
            ends = []
            for _ in range(count):
                ends += [connect(port, f"127.0.0.1:{ls.getsockname()[1]}"), ls.accept()[0]]
            start = time.monotonic()
            p.send_signal(signal.SIGTERM)
            log = p.communicate(timeout=10)[1]
            assert p.returncode == 0
            took = time.monotonic() - start
            assert drain <= took < drain + 1, took
            lost = 0
            for s in ends:
                s.settimeout(5)
                try:
                    assert s.recv(1) == b""
                except ConnectionResetError:
                    lost += 1
            closed = sum(b"tunnel closed" in line and b"shutdown" in line for line in log.splitlines())
            assert (closed, lost) == (count, len(ends)), f"{closed} tunnels logged, {lost} ends reset"
        print(f"PASS forced: {count} tunnels are reset and logged {took - drain:.2f} s after the end of the drain")
    finally:
        p.kill()
        p.wait()


with tempfile.TemporaryDirectory() as tmp:
    if what == "prompt":
        prompt(tmp)
    elif what == "password":
        password_wait(tmp)
    elif what == "agreement":
        agreement(tmp)
    elif what == "clocks":
        clocks(tmp)
    elif what == "refused":
        refused(tmp)
    elif what == "slow":
        slow(tmp)
    elif what == "early":
        early(tmp)
    elif what == "forced":
        forced(tmp)
    elif what == "tls13":
        tls13(tmp, binary)
    else:
        for idle, keepalive in [("30s", "0"), ("0s", "30s")]:
            writes, waits, timers = tunnel(tmp, idle, keepalive)
            assert 0 < writes <= 64 and waits + timers <= 1024
            assert timers == 0 or idle != "0s"
            os.unlink(tmp + "/password")
        print("PASS tunnel: the calls for 1 MiB are bounded")
