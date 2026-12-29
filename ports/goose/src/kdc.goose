// Finding the KDCs of a realm and talking to them over TCP. It blocks, so only
// the thread of an attempt calls it.
import std;
import os;
import ffi;
import sys;
import krb;
import lookup;
namespace kdc;

struct Server { host: u8[..256], port: i64 }
struct Srv { priority: i64, weight: i64, server: Server }
struct PollFd { fd: i32, events: u16, revents: u16 }

const POLLIN = 1;
const POLLOUT = 4;
const REPLY_LIMIT = 1048576;
const SECOND = 1000000000;
const CONNECT_WAIT = 3 * SECOND;
// A silent KDC keeps an exchange this long if another one is left to ask.
const REPLY_WAIT = 10 * SECOND;
const TYPE_SRV = 33;

extern "libc.so.6" { fn poll(p: PollFd&, n: u64, ms: i32) -> i32; }
extern "libresolv.so.2" { fn res_query(name: const u8&, class: i32, kind: i32, answer: u8&, n: i32) -> i32; }

fn wait_for(fd: i32, events: u16, limit: i64) -> bool {
    loop {
        let left = limit - clock_ns();
        if left <= 0 { return false; }
        var p = PollFd { fd, events, 0 };
        let n = poll(p, 1, min(left / 1000000 + 1, 60000) as! i32);
        if n > 0 { return true; }
        if n < 0 && sys::errno() != sys::EINTR { return false; }
    }
}

// host, host:port or [address]:port, with an optional tcp/ or udp/ before it.
fn listed(text: const u8[:], out: Server[>..]&) {
    if find(text, "://") >= 0 { return; }
    let slash = position(text, '/');
    let s = text[slash + 1..];
    let bracket = if s.len > 0 && s[0] == '[' { position(s, ']') } else { -1 };
    let colon = position(s[max(bracket, 0)..], ':');
    let end = if colon < 0 { s.len } else { max(bracket, 0) + colon };
    var port = 88;
    if colon >= 0 {
        let n, ok = parse_int(s[end + 1..]);
        if !ok || n < 1 || n > 65535 { return; }
        port = n;
    }
    let host = if bracket > 0 { s[1..bracket] } else { s[..end] };
    if host.len == 0 || host.len > 255 { return; }
    out.push(Server { host: host, port: port });
}

// The KDCs of the realm: those of krb5.conf, or else those of DNS unless the
// file forbids it.
fn servers(ctx: u64, realm: const u8[:], out: Server[>..]&) {
    var values: u8[>..] = [];
    krb::setting(ctx, ["realms", realm, "kdc"], values);
    each_split(values, '\n') { if it.len > 0 { listed(it, out); } };
    if out.len > 0 { return; }
    var switches: u8[>..] = [];
    if krb::setting(ctx, ["libdefaults", "dns_lookup_kdc"], switches) > 0 {
        let first, rest, more = split_once(switches, '\n');
        if !krb::is_true(first) { return; }
    }
    discover(realm, out);
}

fn u16_at(b: const u8[:], i: i64) -> i64 { if i + 2 <= b.len { (b[i] as i64) << 8 | b[i + 1] } else { 0 } }

// Reads the name at the offset, which may point elsewhere (RFC 1035 4.1.4). Gives
// the offset behind it, -1 if it is cut.
fn dns_name(b: const u8[:], start: i64, out: u8[>..]&) -> i64 {
    var at = start;
    var after = -1;
    for step in 128 {
        if at >= b.len { return -1; }
        let n: i64 = b[at];
        if n == 0 { return if after < 0 { at + 1 } else { after }; }
        if n >= 192 {
            if after < 0 { after = at + 2; }
            at = u16_at(b, at) & 0x3fff;
            continue;
        }
        if n > 63 || at + 1 + n > b.len { return -1; }
        if out.len > 0 { out.push('.'); }
        out.append(b[at + 1..at + 1 + n]);
        at += 1 + n;
    }
    return -1;
}

fn discover(realm: const u8[:], out: Server[>..]&) {
    let name = krb::z(str("_kerberos._tcp.", realm, "."));
    var answer: u8[>..] = [];
    answer.push_n(0, 65536);
    let n = res_query(name[0], 1, TYPE_SRV, answer[0], 65536);
    if n < 12 { return; }
    var found: Srv[>..] = [];
    read_srv(answer[..n], found);
    order(found);
    for f in found { out.push(f.server); }
}

fn read_srv(b: const u8[:], found: Srv[>..]&) {
    var at = 12;
    for q in u16_at(b, 4) {
        var ignored: u8[>..] = [];
        at = dns_name(b, at, ignored);
        if at < 0 { return; }
        at += 4;
    }
    for a in u16_at(b, 6) {
        var owner: u8[>..] = [];
        at = dns_name(b, at, owner);
        if at < 0 || at + 10 > b.len { return; }
        let kind = u16_at(b, at);
        let size = u16_at(b, at + 8);
        at += 10;
        if kind == TYPE_SRV && size >= 7 {
            var target: u8[>..] = [];
            // A target of "." is empty here: there is no service.
            if dns_name(b, at + 6, target) > 0 && target.len > 0 && target.len < 256 {
                found.push(Srv { priority: u16_at(b, at), weight: u16_at(b, at + 2),
                                 server: Server { host: target, port: u16_at(b, at + 4) } });
            }
        }
        at += size;
    }
}

// By priority, and by weight within one priority (RFC 2782).
fn order(found: Srv[:]) {
    stable_sort(found) { a, b => a.priority < b.priority };
    var r = rng { random_seed() };
    for i in found.len {
        var total = 0;
        var last = i;
        while last < found.len && found[last].priority == found[i].priority { total += found[last].weight; last += 1; }
        var pick = r.rand_int(total + 1);
        var k = i;
        while k + 1 < last && pick > found[k].weight { pick -= found[k].weight; k += 1; }
        let chosen = found[k];
        found[k] = found[i];
        found[i] = chosen;
    }
}

enum Sent { Reply, Unreachable, Barred }

fn open(a: const sys::Addr&, limit: i64) -> i32 {
    let fd = sys::socket(sys::family(a) as! i32, sys::SOCK_STREAM | sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC, 0);
    if fd < 0 { return -1; }
    if sys::connect(fd, a.b[0], a.len) == 0 { return fd; }
    var failed: i32 = 1;
    if sys::errno() == sys::EINPROGRESS && wait_for(fd, POLLOUT, limit) {
        var n: u32 = 4;
        sys::getsockopt(fd, sys::SOL_SOCKET, sys::SO_ERROR, failed, n);
    }
    if failed == 0 { return fd; }
    sys::close(fd);
    return -1;
}

fn send_all(fd: i32, bytes: const u8[:], limit: i64) -> bool {
    var at = 0;
    while at < bytes.len {
        let n = sys::send(fd, bytes[at], (bytes.len - at) as u64, sys::MSG_NOSIGNAL);
        if n > 0 { at += n; continue; }
        if n < 0 && sys::errno() == sys::EAGAIN && wait_for(fd, POLLOUT, limit) { continue; }
        return false;
    }
    return true;
}

fn receive_all(fd: i32, n: i64, limit: i64, out: u8[>..]&) -> bool {
    var piece: u8[4096] = [0; 4096];
    var left = n;
    while left > 0 {
        let got = sys::recv(fd, piece[0], min(left, 4096) as u64, 0);
        if got > 0 { out.append(piece[..got]); left -= got; continue; }
        if got < 0 && sys::errno() == sys::EAGAIN && wait_for(fd, POLLIN, limit) { continue; }
        return false;
    }
    return true;
}

// Sends the message to one KDC after the other until one answers. The block says
// whether the message may be sent now, and counts it.
fn ask<F>(list: const Server[:], message: const u8[:], limit: i64, reply: u8[>..]&) -> Sent {
    var framed: u8[>..] = [];
    for shift in [24, 16, 8, 0] { framed.push(((message.len >> shift) & 0xff) as! u8); }
    framed.append(message);
    for s, i in list {
        var addrs: sys::Addr[..16] = [];
        if lookup::resolve(s.host, s.port, addrs) != 0 { continue; }
        for a, k in addrs {
            let more = i + 1 < list.len || k + 1 < addrs.len;
            let now = clock_ns();
            let fd = open(a, if more { min(limit, now + CONNECT_WAIT) } else { limit });
            if fd < 0 { continue; }
            if !F() { sys::close(fd); return Sent.Barred; }
            let until = if more { min(limit, clock_ns() + REPLY_WAIT) } else { limit };
            var head: u8[>..] = [];
            var ok = send_all(fd, framed, until) && receive_all(fd, 4, until, head);
            if ok {
                let n = u16_at(head, 0) << 16 | u16_at(head, 2);
                reply.clear();
                ok = n > 0 && n <= REPLY_LIMIT && receive_all(fd, n, until, reply);
            }
            sys::close(fd);
            if ok { return Sent.Reply; }
        }
    }
    return Sent.Unreachable;
}
