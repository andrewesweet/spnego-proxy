// The connection to the server: name lookup, TCP to one address after the other
// (RFC 8305) and TLS, all within one time limit.
import std;
import ffi;
import sys;
import net;
import blob;
import conn;
import config;
import answer;
import lookup;
import shared;
import tls;
namespace dial;

const HEAD_START = 250 * 1000000;
const NO_PLACE_WAIT = 10 * 1000000;
const EAI_NONAME = -2;

// The upstream proxy, from -proxy.
var proxy_host: u8[..256] = "";
var proxy_port: i64       = 0;
// What the log gets about the last failure.
var detail: u8[..128] = "";

fn far_host() -> const u8[:] { if conn::cur.direct { conn::cur.host } else { proxy_host } }
fn far_port() -> i64 { if conn::cur.direct { conn::cur.port } else { proxy_port } }

fn deadline() -> i64 {
    let c = if config::v.dial > 0 { conn::cur.dialled + config::v.dial } else { 0 };
    return conn::earlier(c, conn::cur.setup);
}
fn late() -> bool { let d = deadline(); return d > 0 && net::now >= d; }

fn because(text: const u8[:]) { detail.clear(); detail.append(text[..min(text.len, 128)]); }

fn cause_of(e: i32) -> answer::Cause {
    because(sys::error_text(e));
    return match e {
        sys::ETIMEDOUT => answer::Cause.ConnectTimeout,
        sys::ENETUNREACH, sys::EHOSTUNREACH, sys::ENETDOWN, sys::EHOSTDOWN => answer::Cause.NoRoute,
        _ => answer::Cause.ConnectRefused,
    };
}

// ---- addresses, kept as they are in the C heap

const ADDR = 32;

fn add_address(a: const sys::Addr&) {
    let all: sys::Addr[1] = [a];
    blob::append(conn::cur.route, bytes_of(all));
}

fn address(k: i64) -> sys::Addr {
    var a = sys::Addr { .. };
    assert(k >= 0 && (k + 1) * ADDR <= blob::len(conn::cur.route));
    sys::copy_address(a, conn::cur.route.p + (conn::cur.route.at + k * ADDR) as u64, ADDR);
    return a;
}

fn addresses() -> i64 { blob::len(conn::cur.route) / ADDR }

// The families take turns, so that one which stalls does not hold up the other.
fn interleave(l: const shared::Lookup&) {
    var used: bool[16] = [false; 16];
    var family = 0;
    for turn in l.count {
        var pick = -1;
        for k in l.count {
            if !used[k] && (pick < 0 || (sys::family(l.found[pick]) == family && sys::family(l.found[k]) != family)) {
                pick = k;
            }
        }
        used[pick] = true;
        family = sys::family(l.found[pick]);
        add_address(l.found[pick]);
    }
}

coro fn resolve() -> answer::Cause {
    blob::drop(conn::cur.route);
    if with_literal() { return answer::Cause.None; }
    conn::cur.lookup = -1;
    loop {
        if conn::cur.lookup < 0 { ask(); }
        if conn::cur.lookup >= 0 {
            let done, cause = answered();
            if done { return cause; }
        }
        if late() || conn::client_gone() {
            forget();
            because("name lookup timed out");
            return if conn::client_gone() { answer::Cause.ClientGone } else { answer::Cause.DnsTimeout };
        }
        conn::cur.sleep = conn::Sleep.Lookup;
        conn::cur.limit = if conn::cur.lookup < 0 { conn::earlier(net::now + NO_PLACE_WAIT, deadline()) }
            else { deadline() };
        yield;
    }
}

fn with_literal() -> bool {
    var a = sys::Addr { .. };
    if !sys::literal(far_host(), far_port(), a) { return false; }
    add_address(a);
    return true;
}

fn ask() {
    conn::cur.lookup = shared::take_lookup(conn::wake_fd);
    if conn::cur.lookup < 0 { return; }
    let host: u8[..256] = far_host();
    thread_spawn_contained(lookup::worker, conn::cur.lookup, host, far_port());
}

fn answered() -> bool, answer::Cause {
    var l = shared::Lookup { .. };
    if !shared::read_lookup(conn::cur.lookup, l) { return false, answer::Cause.None; }
    conn::cur.lookup = -1;
    if l.code != 0 || l.count == 0 {
        because(ffi::cstr(sys::gai_strerror(if l.code != 0 { l.code } else { EAI_NONAME })));
        return true, answer::Cause.DnsError;
    }
    interleave(l);
    return true, answer::Cause.None;
}

fn forget() {
    if conn::cur.lookup >= 0 { shared::leave_lookup(conn::cur.lookup); }
    conn::cur.lookup = -1;
}

// ---- TCP

fn pending() -> i64 { count(conn::cur.tries) { it.fd >= 0 } }

// Starts the next address. None is a start that goes on.
fn start() -> answer::Cause {
    let a = address(conn::cur.next);
    conn::cur.next += 1;
    let k = find_index(conn::cur.tries) { it.fd < 0 };
    let fd = sys::socket(sys::family(a) as! i32, sys::SOCK_STREAM | sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC, 0);
    if fd < 0 { return cause_of(sys::errno()); }
    conn::note(conn::FIRST_TRY + k, fd);
    net::tune(fd);
    if sys::connect(fd, a.b[0], a.len) != 0 && sys::errno() != sys::EINPROGRESS {
        let cause = cause_of(sys::errno());
        conn::note(conn::FIRST_TRY + k, -1);
        sys::close(fd);
        return cause;
    }
    conn::cur.tries[k] = conn::Try { fd: fd, tag: conn::watch(conn::FIRST_TRY + k, fd, sys::EPOLL_CTL_ADD), ready: false };
    return answer::Cause.None;
}

// Looks at the attempts that epoll has told of. Gives the one that is connected, or -1.
fn finished(cause: answer::Cause&) -> i64 {
    for k in conn::TRIES {
        if conn::cur.tries[k].fd < 0 || !conn::cur.tries[k].ready { continue; }
        var failed: i32 = 0;
        var n:      u32 = 4;
        sys::getsockopt(conn::cur.tries[k].fd, sys::SOL_SOCKET, sys::SO_ERROR, failed, n);
        if failed == 0 { return k; }
        cause = cause_of(failed);
        conn::note(conn::FIRST_TRY + k, -1);
        sys::close(conn::cur.tries[k].fd);
        conn::cur.tries[k].fd = -1;
    }
    return -1;
}

fn keep(k: i64) {
    let fd = conn::cur.tries[k].fd;
    conn::cur.tries[k].fd = -1;
    conn::note(conn::SERVER, fd);
    conn::note(conn::FIRST_TRY + k, -1);
    conn::cur.server = net::over(fd);
    conn::cur.tags[conn::SERVER] = conn::watch(conn::SERVER, fd, sys::EPOLL_CTL_MOD);
    conn::drop_tries();
    blob::drop(conn::cur.route);
}

coro fn connect() -> answer::Cause {
    var cause = answer::Cause.ConnectRefused;
    var last = 0;
    conn::cur.next = 0;
    loop {
        let k = finished(cause);
        if k >= 0 { keep(k); return answer::Cause.None; }
        if conn::client_gone() { conn::drop_tries(); return answer::Cause.ClientGone; }
        if late() { conn::drop_tries(); because("connection attempt timed out"); return answer::Cause.ConnectTimeout; }
        while conn::cur.next < addresses() && pending() < conn::TRIES
            && (pending() == 0 || net::now >= last + HEAD_START) {
            last = net::now;
            let failed = start();
            if failed != answer::Cause.None { cause = failed; }
        }
        if pending() == 0 { return cause; }
        let more = conn::cur.next < addresses() && pending() < conn::TRIES;
        conn::cur.limit = conn::earlier(if more { last + HEAD_START } else { 0 }, deadline());
        yield;
    }
}

// ---- TLS

fn shake() -> tls::Went, answer::Cause {
    if conn::cur.server.ssl == 0 {
        conn::cur.server.ssl = tls::session(conn::cur.server.fd, proxy_host);
        if conn::cur.server.ssl == 0 { because("no TLS session"); return tls::Went.Failed, answer::Cause.TlsProtocol; }
    }
    let went, fault = tls::handshake(conn::cur.server.ssl);
    if went == tls::Went.On { conn::cur.server.old_tls = tls::SSL_version(conn::cur.server.ssl) == tls::TLS1_2; }
    if went == tls::Went.Failed { because("TLS handshake failed"); }
    return went, cause_of_fault(fault);
}

fn cause_of_fault(f: tls::Fault) -> answer::Cause {
    match f {
        Alert => answer::Cause.TlsAlert,
        Certificate => answer::Cause.TlsCertificate,
        Protocol => answer::Cause.TlsProtocol,
        Lost, None => answer::Cause.Terminated,
    }
}

coro fn secure() -> answer::Cause {
    loop {
        let went, cause = shake();
        if went == tls::Went.On { return answer::Cause.None; }
        if went != tls::Went.Wait { return cause; }
        if conn::client_gone() { return answer::Cause.ClientGone; }
        if late() { because("TLS handshake timed out"); return answer::Cause.ConnectTimeout; }
        conn::cur.limit = deadline();
        yield;
    }
}

// Opens a new connection to the target or to the upstream proxy. The caller
// closes what is left of it after a failure.
coro fn dial() -> answer::Cause {
    conn::cur.dialled = net::now;
    let named = resolve();
    if named != answer::Cause.None { return named; }
    let connected = connect();
    if connected != answer::Cause.None { return connected; }
    if conn::cur.direct || !config::v.tls { return answer::Cause.None; }
    let secured = secure();
    return secured;
}
