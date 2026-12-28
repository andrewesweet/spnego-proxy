#!/usr/bin/env python3
"""Checks that need the whole process. Usage: process_checks.py prompt|password|agreement|tunnel|tls13 BINARY

prompt  FEAT-AUTH-5: the password typed at a terminal is not echoed, and it logs in.
password  BREAKER-3 and 10: a hung password file cannot strand clients or shutdown.
agreement  TUNNEL-12, 15 and 16: a blocked or slowly draining 2xx head.
tunnel  FEAT-TUNNEL-3: the kernel shows TCP keep-alive on both ends. strace counts the writes and
        timed waits of a 1 MiB transfer.
tls13   FEAT-TUNNEL-2.native: a TLS 1.3 upstream passes a half-close as close_notify,
        keeps the reverse direction open for the reply, and enforces the idle timeout.
"""
import hashlib, os, pty, re, select, signal, socket, ssl, struct, subprocess, sys, tempfile, threading, time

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


def start_proxy(binary, kdc_dir, cert, upstream_port, idle, host="127.0.0.1"):
    port = free_port()
    args = [binary, "-addr", f"127.0.0.1:{port}", "-proxy", f"{host}:{upstream_port}",
            "-spn", "HTTP/localhost", "-upstream-tls", "-upstream-ca", cert,
            "-user", "alice", "-realm", "TEST.LOCAL", "-config", kdc_dir + "/krb5.conf",
            "-password-file", kdc_dir + "/password.txt", "-idle-timeout", idle,
            "-dial-timeout", "5s", "-tunnel-setup-timeout", "10s", "-response-timeout", "10s"]
    if host.rstrip(".").endswith(".test"):
        # Only this proxy sees the test name. The host's files stay untouched.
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
        # Supply the issuing CA alone, with no root on either side.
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
        # Give the last sixth three seconds, including the KDC's rounding.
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
            # A pipe with a writer is valid input at start-up, as in process substitution.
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
                # With no tickets, the first reader must time out on its own.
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
                            server.sendall(b"HTTP/1.1 200 OK\r\nX-Large: " + b"a" * (8 * MIB) + b"\r\n\r\n")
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
                                # Drain enough to wake a writer, for longer than T.
                                # Leave part of the head outstanding throughout.
                                for _ in range(5):
                                    time.sleep(0.75)
                                    assert read_exact(client, MIB).endswith(b"a")
                                client.sendall(b"live")
                                assert read_exact(server, 4) == b"live"
                                print("PASS agreement: head writes restart the idle limit", flush=True)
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
    p = subprocess.Popen(["strace", "-f", "-qq", "-e", "trace=/write|send|epoll_p?wait|timer|alarm", "-o", trace,
                          binary, "-addr", f"127.0.0.1:{port}", "-proxy", "127.0.0.1:1", "-user", "a", "-realm", "X",
                          "-config", tmp + "/krb5.conf", "-password-file", secret, "-noproxy", "*",
                          "-connect-ports", "*", "-idle-timeout", idle, "-keepalive", keepalive],
                         env=dict(os.environ, BLOOD_THREADS="1"), stderr=subprocess.PIPE, start_new_session=True)
    try:
        read_until(p.stderr.fileno(), b"listening")
        s = connect(port, f"127.0.0.1:{ls.getsockname()[1]}")
        with open(trace) as f:
            setup = f.readlines()
        # The client's socket inherits keep-alive from the listener, so ask the
        # kernel and not strace. Timer 2 is the keep-alive timer.
        ends = {(port, None), (None, ls.getsockname()[1])}
        armed = {end for end in ends for x in open("/proc/net/tcp").readlines()[1:]
                 if (f := x.split())[3] == "01" and f[5].startswith("02:")
                 and end in ((int(f[1][-4:], 16), None), (None, int(f[2][-4:], 16)))}
        assert armed == (set() if keepalive == "0" else ends), (keepalive, armed)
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
    # The proxy keeps its time limits itself and passes the next one to the wait,
    # which `std.sys.Poll` cuts to one second at most, with or without a limit.
    waits = sum(bool(re.search(r"epoll_p?wait2?\(", x)) for x in lines)
    timers = sum(bool(re.search(r"timer|alarm", x)) for x in lines)
    print(f"idle-timeout={idle} writes={writes} waits={waits} timer_calls={timers}")
    return writes, waits, timers


with tempfile.TemporaryDirectory() as tmp:
    if what == "prompt":
        prompt(tmp)
    elif what == "password":
        password_wait(tmp)
    elif what == "agreement":
        agreement(tmp)
    elif what == "tls13":
        tls13(tmp, binary)
    else:
        for idle, keepalive in [("30s", "0"), ("0s", "30s")]:
            writes, waits, timers = tunnel(tmp, idle, keepalive)
            assert 0 < writes <= 64 and waits + timers <= 1024
            assert timers == 0 or idle != "0s"
            os.unlink(tmp + "/password")
        print("PASS tunnel: the calls for 1 MiB are bounded")
