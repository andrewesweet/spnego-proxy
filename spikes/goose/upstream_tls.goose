// Point 6: TLS clients on one epoll loop. Every session is a coroutine.
//   upstream_tls CA_FILE NAME PORT SILENT_PORT PLAIN_PORT SESSIONS
import std;
import os;
import ffi;
import sys;
import ossl;

enum Event { Ready, Timeout }
struct Peer { name: u8[..64], port: i64, fd: i32, ssl: u64, bytes: i64, buf: u8[16384], end: u8[..160],
              expect: u8[..16], deadline: i64, live: bool }

let LIMIT_NS = 300000000;

var peers:   Peer[>..] = [];
var frames:  talk[>..] = [];
var ctx:     u64       = 0;
var ep:      i32       = -1;
var longest: i64       = 0;

fn again(i: i64, ret: i32) -> bool {
    let e = ossl::SSL_get_error(peers[i].ssl, ret);
    return e == ossl::ERROR_WANT_READ || e == ossl::ERROR_WANT_WRITE;
}

fn finish(i: i64, text: const u8[:]) {
    peers[i].end.clear();
    peers[i].end.append(text[..min(text.len, 160)]);
}

coro fn talk(i: i64) resume Event {
    loop {
        ossl::ERR_clear_error();
        let r = ossl::SSL_connect(peers[i].ssl);
        if r == 1 { break; }
        if !again(i, r) { finish(i, str("refused: ", ossl::reason(peers[i].ssl))); return; }
        if (yield) == Event.Timeout { finish(i, "timeout"); return; }
    }
    let ask = "GET / HTTP/1.0\r\n\r\n";
    loop {
        ossl::ERR_clear_error();
        let r = ossl::SSL_write(peers[i].ssl, ask[0], ask.len as i32);
        if r > 0 { break; }
        if !again(i, r) { finish(i, "write failed"); return; }
        if (yield) == Event.Timeout { finish(i, "timeout"); return; }
    }
    loop {
        ossl::ERR_clear_error();
        let r = ossl::SSL_read(peers[i].ssl, peers[i].buf[0], 16384);
        if r > 0 { peers[i].bytes += r; continue; }
        if ossl::SSL_get_error(peers[i].ssl, r) == ossl::ERROR_ZERO_RETURN { break; }
        if !again(i, r) { finish(i, "read failed"); return; }
        if (yield) == Event.Timeout { finish(i, "timeout"); return; }
    }
    finish(i, str("verified: ", ffi::cstr(ossl::SSL_get_version(peers[i].ssl))));
}

fn begin(name: const u8[:], port: i64, expect: const u8[:]) {
    let fd = sys::socket(sys::AF_INET, sys::SOCK_STREAM | sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC, 0);
    sys::check(fd >= 0, "socket");
    let a = sys::loopback(port);
    sys::check(sys::connect(fd, a, 16) == 0 || sys::errno() == sys::EINPROGRESS, "connect");
    let i = peers.len;
    peers.push(Peer { name: name, port: port, fd: fd, ssl: ossl::session(ctx, fd, name), bytes: 0,
                      buf: [0; 16384], end: "", expect: expect, deadline: clock_ns() + LIMIT_NS, live: true });
    frames.push(talk { i });
    var ev = sys::EpollEvent {
        events: sys::EPOLLIN | sys::EPOLLOUT | sys::EPOLLRDHUP | sys::EPOLLET, data: i as u64,
    };
    sys::check(sys::epoll_ctl(ep, sys::EPOLL_CTL_ADD, fd, ev) == 0, "epoll_ctl");
}

fn step(i: i64, e: Event) {
    guard peers[i].live else { return; }
    let from = clock_ns();
    let more = resume(frames[i], e);
    longest = max(longest, clock_ns() - from);
    if !more {
        peers[i].live = false;
        ossl::SSL_free(peers[i].ssl);
        sys::close(peers[i].fd);
    }
}

fn number(s: const u8[:]) -> i64 {
    let n, ok = parse_int(s);
    if !ok { abort("a number is expected"); }
    return n;
}

fn main() {
    let a = args();
    if a.len < 7 { print("usage: upstream_tls CA_FILE NAME PORT SILENT_PORT PLAIN_PORT SESSIONS"); exit(2); }
    sys::signal(sys::SIGPIPE, sys::SIG_IGN);
    ctx = ossl::client(a[1]);
    ep = sys::epoll_create1(0);
    let start = clock_ns();
    begin("wrong.test", number(a[3]), "refused");
    begin(a[2], number(a[4]), "timeout");
    begin(a[2], number(a[5]), "refused");
    for i in number(a[6]) { begin(a[2], number(a[3]), "verified"); }

    var evs: sys::EpollEvent[64] = [sys::EpollEvent { 0, 0 }; 64];
    var turns = 0;
    loop {
        let n = sys::epoll_wait(ep, evs[0], 64, 1);
        let from = clock_ns();
        for k in n { step(evs[k].data as i64, Event.Ready); }
        var live = 0;
        for i in peers.len {
            if peers[i].live && from >= peers[i].deadline { step(i, Event.Timeout); }
            if peers[i].live { live += 1; }
        }
        turns += 1;
        if live == 0 { break; }
    }
    var bad = 0;
    var good = 0;
    var bytes = 0;
    for &p, i in peers {
        if !starts_with(p.end, p.expect) { bad += 1; print("not as expected: ", p.name, " ", p.end); }
        if i < 4 { print(p.name, " port ", p.port, ": ", p.end); }
        if starts_with(p.end, "verified") { good += 1; bytes += p.bytes; }
    }
    print(good, " sessions verified the name and read ", bytes, " bytes; the loop turned ", turns, " times in ",
          (clock_ns() - start) / 1000000, " ms, the longest step took ", longest / 1000, " us");
    exit(if bad == 0 { 0 } else { 1 });
}
