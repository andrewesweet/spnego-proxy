// What plain sockets send to each other goes through a pipe, without a copy. A
// connection has a pipe only while bytes wait in it, and without one it copies.
import std;
import sys;
import net;
import conn;
import tls;
namespace pipe;

// A pipe of this loop. The process stays below half of what Linux gives a user.
const SIZE = 262144;
// Large ones save calls. They come first and take only what the others leave over, so a
// loop that gets all the bulk still has as many pipes as the others.
const LARGE = 1048576;
const SPARE = 65536;
// So many large ones are worth more than a middle size for the others.
const ENOUGH = 12;
const PAGES = 8192;
const PAGE = 4096;
// So many bytes at once make a direction bulky.
const GLANCE = 16384;
const SPLICE = 3;       // SPLICE_F_MOVE | SPLICE_F_NONBLOCK

var free: i64[>..<] = [];

// The bytes that each pipe may hold, a power of two, and how many of a loop's pipes may be large.
fn sizes_for(pipes: i64, loops: i64) -> i64, i64 {
    let large = large_for(pipes, loops, SPARE);
    if large >= ENOUGH { return SPARE, large; }
    var size = SIZE;
    while size > SPARE && pipes * loops * (size / PAGE) > PAGES { size /= 2; }
    return size, if size < SIZE { 0 } else { large_for(pipes, loops, SIZE) };
}

fn large_for(pipes: i64, loops: i64, size: i64) -> i64 {
    return clamp((PAGES / loops - pipes * (size / PAGE)) / ((LARGE - size) / PAGE), 0, pipes);
}

// Without a new pipe the bytes are copied.
fn open() -> i64 {
    let k = find_index(conn::header.pipes) { it.r < 0 };
    if k < 0 || k >= conn::header.pipes_room { return -1; }
    var fds: i32[2] = [-1, -1];
    if sys::pipe2(fds[0], sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC) != 0 { return -1; }
    conn::header.pipes[k] = conn::Pipe { fds[0], fds[1] };
    conn::save_header();
    let size = if k < conn::header.pipes_large { LARGE } else { conn::header.pipe_size };
    if size > SPARE { sys::set_pipe_size(fds[1], size); }
    return k;
}

fn take(f: conn::Flow&) -> bool {
    if f.pipe >= 0 { return true; }
    f.pipe = if free.len > 0 { free.pop() } else { open() };
    return f.pipe >= 0;
}

fn give(f: conn::Flow&) {
    if f.pipe < 0 { return; }
    if f.held > 0 { renew(f.pipe); }
    put_back(f.pipe);
    f.pipe = -1;
    f.held = 0;
}

// The next user gets a large one, if there is one.
fn put_back(p: i64) { if p < conn::header.pipes_large { free.push(p); } else { free.insert_at(0, p); } }

// Empties a pipe for the next user.
fn renew(p: i64) {
    var left = sys::waiting(conn::header.pipes[p].r);
    while left > 0 {
        let n = sys::read(conn::header.pipes[p].r, net::wire[0], min(left, net::WIRE) as u64);
        if n <= 0 { break; }
        left -= n;
    }
}

// Passes on what waits. True when nothing is left.
fn drain(f: conn::Flow&, to: net::Sock&) -> bool {
    net::flush(to);
    if net::held(to) > 0 { return false; }
    while f.held > 0 && to.writable && !to.gone {
        let n = sys::splice(conn::header.pipes[f.pipe].r, 0, to.fd, 0, f.held as u64, SPLICE);
        if n > 0 { f.held -= n; to.passed += n; continue; }
        let e = sys::errno();
        if e == sys::EINTR { continue; }
        to.writable = false;
        if e != sys::EAGAIN { net::fail(to, tls::Fault.Lost); }
    }
    if f.held == 0 { give(f); }
    return f.held == 0;
}

// Fills a pipe from the socket. False when there is nothing now, or when only a
// receive can say more: at an end, and at an urgent mark, where splice stops.
fn fill(f: conn::Flow&, from: net::Sock&, room: i64) -> bool {
    let n = sys::splice(from.fd, 0, conn::header.pipes[f.pipe].w, 0, room as u64, SPLICE);
    if n > 0 { f.held = n; from.got += n; return true; }
    let e = if n < 0 { sys::errno() } else { 0 };
    give(f);
    if e == sys::EAGAIN { from.readable = false; }
    // The error is reported once: a receive after it would see an ordinary end.
    if e != 0 && e != sys::EAGAIN && e != sys::EINTR { net::fail(from, tls::Fault.Lost); }
    return false;
}

// Moves up to room bytes of content, and gives how many. What `to` has no room for
// waits there as after a copy. 0 means that only a receive can say more.
fn relay(f: conn::Flow&, from: net::Sock&, to: net::Sock&, room: i64) -> i64 {
    if !f.bulk || room <= 0 || from.ssl != 0 || to.ssl != 0 || from.urgent || !from.readable || !to.writable { return 0; }
    if from.ended || from.gone || to.gone || to.shut || from.fd < 0 || to.fd < 0 || !take(f) { return 0; }
    if !fill(f, from, min(room, if f.slow { net::WIRE } else { LARGE })) {
        if !from.readable && f.small { f.bulk = false; }
        return 0;
    }
    let n = f.held;
    f.small = n < GLANCE;
    if !drain(f, to) { f.slow = true; take_out(f, to); }
    return n;
}

fn take_out(f: conn::Flow&, to: net::Sock&) {
    while f.held > 0 && !to.gone {
        let n = sys::read(conn::header.pipes[f.pipe].r, net::wire[0], min(f.held, net::WIRE) as u64);
        assert(n > 0);
        f.held -= n;
        net::give(to, net::wire[..n]);
    }
    give(f);
}
