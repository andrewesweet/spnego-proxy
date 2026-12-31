// A socket of a connection, plain or with TLS. It never blocks. What the peer has
// no room for waits in the C heap, so the socket outlives the thread that serves it.
import std;
import ffi;
import sys;
import blob;
import config;
import tls;
namespace net;

const WIRE = 65536;
const FIRST = 16384;
// The bytes that wait in the kernel for a slow client, beside those under way to it.
const UNSENT = 131072;
// A receive buffer that was held has seen its fastest round trip and would not grow by
// itself. It goes on from this size.
const GROWN = 1048576;
// The bytes of the last receive. They are used or kept before the next one.
// Each new thread gets a copy of every global, so only a loop makes room for them. Most
// loops never fill the first part, and one that does gets the rest.
var wire: u8[>..<] = [];
fn make_room() { wire.resize(FIRST, 0); }
fn widen() { wire.resize(WIRE, 0); }
// Counts the times that this loop has asked epoll.
var turn: i32 = 1;
// Monotonic nanoseconds at the start of the running step.
var now: i64 = 0;

struct Sock {
    fd:       i32,
    turn:     i32,          // of the loop, when a short receive was believed
    ssl:      u64,
    readable: bool,         // as far as epoll has told
    writable: bool,
    ended:    bool,         // the peer has ended its sending
    gone:     bool,         // the peer has aborted, or the connection has failed
    aborted:  bool,         // epoll has said so, and bytes may still be there to read
    shut:     bool,         // this side has ended its sending
    owing:    bool,         // the transport had no room yet for the close_notify
    urgent:   bool,         // the peer has sent an urgent mark
    leaving:  bool,         // epoll has told of an end or an error, which a receive has to fetch
    old_tls:  bool,         // TLS 1.2, which cannot end one direction alone
    sparing:  bool,         // the kernel takes at most UNSENT bytes for later
    still:    bool,         // the receive buffer in the kernel does not grow
    fault:    tls::Fault,
    out:      blob::Blob,   // received, and not yet passed on to this peer
    passed:   i64,          // bytes passed on so far
    got:      i64,          // bytes received so far
    wire:     u32,          // bytes of TLS that the transport had brought at the last look, the low half
    part:     i64,          // when the last bytes of an unfinished TLS record came, 0 without one
}

fn none() -> Sock { Sock { fd: -1, .. } }
fn over(fd: i32) -> Sock { Sock { fd: fd, readable: true, writable: true, .. } }

// A bulk transfer needs what the kernel can hold.
fn spare_no_more(s: net::Sock&) {
    if !s.sparing { return; }
    s.sparing = false;
    sys::set_option(s.fd, sys::IPPROTO_TCP, sys::TCP_NOTSENT_LOWAT, 0);
}

// The limit ends, and what is held for the peer has room again.
fn ease(s: net::Sock&) {
    if !s.sparing { return; }
    spare_no_more(s);
    s.writable = true;
}

// A client may read only after it has sent all, so more of its bytes in the socket mean
// that it may never read while the limit stands. True when the limit has ended for that.
fn relent(s: net::Sock&) -> bool {
    if !s.sparing || s.writable || !s.readable || s.gone { return false; }
    var first: u8[1] = [0];
    let n = sys::recv(s.fd, first[0], 1, sys::MSG_PEEK);
    if n > 0 { ease(s); return true; }
    let e = if n < 0 { sys::errno() } else { 0 };
    if e == sys::EAGAIN && s.ssl == 0 { s.readable = false; }
    // The error is reported once.
    if e != 0 && e != sys::EAGAIN && e != sys::EINTR { fail(s, tls::Fault.Lost); }
    return false;
}

// Keeps the receive buffer in the kernel as small as it is, or lets it grow again. Linux
// before 5.14 does not know the option, and the buffer grows there.
fn keep_still(s: net::Sock&, on: bool) {
    if s.still == on || s.fd < 0 { return; }
    s.still = on;
    if !on {
        sys::set_option(s.fd, sys::SOL_SOCKET, sys::SO_RCVBUF, GROWN);
        sys::set_option(s.fd, sys::IPPROTO_TCP, sys::TCP_WINDOW_CLAMP, GROWN);
    }
    sys::set_option(s.fd, sys::SOL_SOCKET, sys::SO_BUF_LOCK, if on { sys::SOCK_RCVBUF_LOCK } else { 0 });
}

// Room for as much as Linux would ever give this socket. SO_RCVBUF ends at rmem_max, but
// a low-water mark makes room for twice its size, and the room stays when the mark goes.
const MARK = 3145728;
fn make_wide(s: net::Sock&) {
    if s.fd < 0 { return; }
    sys::set_option(s.fd, sys::SOL_SOCKET, sys::SO_RCVLOWAT, MARK);
    sys::set_option(s.fd, sys::SOL_SOCKET, sys::SO_RCVLOWAT, 1);
}

// Notes what epoll has told.
fn mark(s: net::Sock&, events: u32) {
    let bad = (events & sys::EPOLLERR) != 0 || ((events & sys::EPOLLHUP) != 0 && !s.shut);
    if bad { s.aborted = true; }
    if bad || (events & (sys::EPOLLIN | sys::EPOLLRDHUP | sys::EPOLLPRI | sys::EPOLLHUP)) != 0 { s.readable = true; }
    if bad || (events & sys::EPOLLOUT) != 0 { s.writable = true; }
    if (events & sys::EPOLLPRI) != 0 { s.urgent = true; }
    if bad || (events & (sys::EPOLLRDHUP | sys::EPOLLHUP)) != 0 { s.leaving = true; }
}

fn held(s: const Sock&) -> i64 { blob::len(s.out) }

fn fail(s: Sock&, fault: tls::Fault) {
    s.gone = true;
    if s.fault == tls::Fault.None { s.fault = fault; }
    blob::drop(s.out);
}

// The next receive looks again if epoll has not been asked since a short one. What came
// between that event and that receive has not been told yet.
fn doubt(s: Sock&) { if s.turn == turn { s.readable = true; } }

// Receives into wire. Gives the number of bytes, 0 if none is there yet, and -1
// if none will come any more.
fn receive(s: Sock&, room: i64) -> i64 {
    if s.fd < 0 || s.ended || s.gone { return -1; }
    if !s.readable { return 0; }
    let n = min(room, wire.len);
    if s.ssl != 0 { return receive_tls(s, n); }
    loop {
        let got = sys::recv(s.fd, wire[0], n as u64, 0);
        // A receive also ends short at an urgent mark. What comes later is a new event.
        if got > 0 {
            s.got += got;
            s.readable = got == n || s.leaving || s.urgent;
            if !s.readable { s.turn = turn; }
            if got == wire.len && got < room { widen(); }
            return got;
        }
        if got == 0 { s.ended = true; return -1; }
        let e = sys::errno();
        if e == sys::EINTR { continue; }
        if e == sys::EAGAIN { s.readable = false; return 0; }
        fail(s, tls::Fault.Lost);
        return -1;
    }
}

fn receive_tls(s: Sock&, n: i64) -> i64 {
    tls::ERR_clear_error();
    let got = tls::SSL_read(s.ssl, wire[0], n as! i32);
    if got > 0 { s.got += got; s.wire = from_wire(s); return got; }
    let went, fault = tls::judge(s.ssl, got, false);
    match went {
        On, Wait => { s.readable = false; look_at_part(s); return 0; },
        End => { s.ended = true; return -1; },
        Failed => { fail(s, fault); return -1; },
    }
}

// The low half of the count is enough: it is noted again after each record.
fn from_wire(s: const Sock&) -> u32 { (tls::BIO_number_read(tls::SSL_get_rbio(s.ssl)) & 0xffffffff) as! u32 }

// A record can take long, and each part of it is progress (TUNNEL-16). A record without
// payload, such as a session ticket, is none, which shows only when it is complete.
fn look_at_part(s: Sock&) {
    let wire = from_wire(s);
    if !tls::in_record(s.ssl) { s.part = 0; } else if wire != s.wire { s.part = now; }
    s.wire = wire;
}

// Passes on what the transport has room for, and gives how much that was.
fn push(s: Sock&, p: u64, n: i64) -> i64 {
    var at = 0;
    while at < n && s.writable {
        if s.ssl != 0 {
            tls::ERR_clear_error();
            let sent = tls::write_from(s.ssl, p + at as u64, min(n - at, 1 << 30) as! i32);
            if sent > 0 { at += sent; continue; }
            let went, fault = tls::judge(s.ssl, sent, false);
            if went == tls::Went.Failed || went == tls::Went.End { fail(s, fault); }
            s.writable = false;
            break;
        }
        let sent = sys::send_from(s.fd, p + at as u64, (n - at) as u64, sys::MSG_NOSIGNAL);
        if sent > 0 { at += sent; continue; }
        let e = sys::errno();
        if e == sys::EINTR { continue; }
        s.writable = false;
        if e != sys::EAGAIN { fail(s, tls::Fault.Lost); }
    }
    s.passed += at;
    return at;
}

// Passes bytes on, now or as soon as there is room.
fn give(s: Sock&, bytes: const u8[:]) {
    if s.fd < 0 || s.gone || s.shut || bytes.len == 0 { return; }
    let at = if held(s) > 0 { 0 } else { push(s, sys::address_of(bytes[0]), bytes.len) };
    if at < bytes.len && !s.gone { blob::append(s.out, bytes[at..]); }
}

fn flush(s: Sock&) {
    if s.fd < 0 || s.gone { return; }
    if s.owing && s.writable { say_end(s); }
    if held(s) == 0 { return; }
    let n = push(s, s.out.p + s.out.at as u64, held(s));
    if !s.gone { blob::skip(s.out, n); }
}

// Ends the sending. Only for a socket that holds nothing.
fn end(s: Sock&) {
    if s.fd < 0 || s.gone || s.shut { return; }
    s.shut = true;
    if s.ssl != 0 { say_end(s); } else { sys::shutdown(s.fd, sys::SHUT_WR); }
}

fn say_end(s: Sock&) {
    s.owing = false;
    tls::ERR_clear_error();
    let r = tls::SSL_shutdown(s.ssl);
    if r >= 0 { return; }
    if tls::SSL_get_error(s.ssl, r) == tls::ERROR_WANT_WRITE { s.owing = true; s.writable = false; return; }
    // A record that is only partly out leaves no room for a close_notify.
    sys::shutdown(s.fd, sys::SHUT_WR);
}

fn said_end(s: const Sock&) -> bool { s.fd < 0 || (s.shut && !s.owing) }

fn leave(s: Sock&) {
    if s.ssl != 0 { tls::SSL_free(s.ssl); }
    blob::drop(s.out);
    s = none();
}

fn close(s: Sock&) {
    let fd = s.fd;
    leave(s);
    if fd >= 0 { sys::close(fd); }
}

fn reset(s: Sock&) {
    let fd = s.fd;
    leave(s);
    if fd >= 0 { sys::close_with_reset(fd); }
}

// What the transport has taken, parts of a TLS record too.
fn moved_out(s: const Sock&) -> i64 { if s.ssl == 0 { s.passed } else { tls::BIO_number_written(tls::SSL_get_wbio(s.ssl)) as i64 } }

// The peer has every byte that was passed on.
fn acknowledged(s: const Sock&) -> bool { s.fd < 0 || s.gone || sys::unacknowledged(s.fd) == 0 }

fn tune(fd: i32) {
    sys::set_option(fd, sys::IPPROTO_TCP, sys::TCP_NODELAY, 1);
    if config::v.keepalive == 0 { sys::set_option(fd, sys::SOL_SOCKET, sys::SO_KEEPALIVE, 0); return; }
    let seconds = clamp((config::v.keepalive + 999999999) / 1000000000, 1, 32767) as! i32;
    sys::set_option(fd, sys::SOL_SOCKET, sys::SO_KEEPALIVE, 1);
    sys::set_option(fd, sys::IPPROTO_TCP, sys::TCP_KEEPIDLE, seconds);
    sys::set_option(fd, sys::IPPROTO_TCP, sys::TCP_KEEPINTVL, seconds);
}
