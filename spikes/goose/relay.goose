// A CONNECT proxy for loopback targets: one coroutine for each connection, one
// epoll loop for each thread, edge-triggered. It is as much of a proxy as the
// go/no-go test needs, and no more.
import std;
import os;
import sys;
namespace relay;

const HEAD = 1024;
const CHUNK = 16384;
const PIPE = 65536;

enum Event { Ready }

struct Conn {
    client:   i32,
    upstream: i32,
    adopted:  bool,
    len:      i64,       // bytes of the head
    head:     u8[HEAD],
    // Direction 0 is client to upstream, 1 the way back.
    done: bool[2],
    pipe: i64[2],        // an index into pipes while bytes wait in it, else -1
    held: i64[2],        // bytes in that pipe, or in buf
    at:   i64[2],
    buf:  i64[2],        // an index into bufs while bytes wait there, else -1
}

struct Pipe { r: i32, w: i32 }
struct Buf { b: u8[CHUNK] }

// A record of what a worker has open, in memory that outlives the worker.
// Offsets in bytes: 0 epoll, 4 the connection that runs, 8 and 12 the number of
// connection and pipe slots; then the connection slots, then the pipe slots.
const MAX_CONN = 8192;
const J_CONN = 16;                       // client, upstream, phase, unused
const J_PIPE = J_CONN + MAX_CONN * 16;   // read end, write end, connection or -1, direction
const J_SIZE = J_PIPE + MAX_CONN * 2 * 16;
const FREE:      i32 = 0;
const IN_HEAD:   i32 = 1;
const IN_TUNNEL: i32 = 2;

var conns:      Conn[>..]  = [];
var frames:     serve[>..] = [];
var free_conns: i64[>..<]  = [];
var closing:    i64[>..<]  = [];
var pipes:      Pipe[>..]  = [];
var free_pipes: i64[>..<]  = [];
var bufs:       Buf[>..]   = [];
var free_bufs:  i64[>..<]  = [];
var epfd:       i32        = -1;
var journal:    u64        = 0;
var by_splice:  bool       = true;
var open_now:   i64        = 0;
var most:       i64        = 0;
var resumes:    i64        = 0;

fn new_journal() -> u64 {
    let p = sys::mmap(0, J_SIZE, 3, 0x22, -1, 0);
    sys::check(p != 0xffffffffffffffff, "mmap");
    return p;
}

fn note(at: i64, v: i32) { if journal != 0 { sys::poke_i32(journal + at as u64, v); } }
fn note_conn(i: i64, client: i32, upstream: i32, phase: i32) {
    let at = J_CONN + i * 16;
    note(at, client);
    note(at + 4, upstream);
    note(at + 8, phase);
}
fn note_owner(p: i64, i: i64, dir: i64) {
    note(J_PIPE + p * 16 + 8, i as i32);
    note(J_PIPE + p * 16 + 12, dir as i32);
}

fn take_pipe() -> i64 {
    if free_pipes.len > 0 { return free_pipes.pop(); }
    var fds: i32[2] = [-1, -1];
    guard sys::pipe2(fds[0], sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC) == 0 else { return -1; }
    let p = pipes.len;
    pipes.push(Pipe { fds[0], fds[1] });
    note(J_PIPE + p * 16, fds[0]);
    note(J_PIPE + p * 16 + 4, fds[1]);
    note_owner(p, -1, 0);
    note(12, pipes.len as i32);
    return p;
}

fn take_buf() -> i64 {
    if free_bufs.len > 0 { return free_bufs.pop(); }
    bufs.push(Buf { [0; CHUNK] });
    return bufs.len - 1;
}

// Moves one direction as far as it goes now. False when the connection has failed.
fn pump_splice(i: i64, dir: i64) -> bool {
    let c .= conns[i];
    let from = if dir == 0 { c.client } else { c.upstream };
    let to = if dir == 0 { c.upstream } else { c.client };
    let flags: u32 = sys::SPLICE_F_MOVE | sys::SPLICE_F_NONBLOCK;
    var p = c.pipe[dir];
    var held = c.held[dir];
    let parked = p >= 0;
    var ok = true;
    loop {
        if held == 0 {
            if c.done[dir] { break; }
            if p < 0 { p = take_pipe(); }
            if p < 0 { return false; }
            let n = sys::splice(from, 0, pipes[p].w, 0, PIPE, flags);
            if n < 0 { ok = sys::errno() == sys::EAGAIN; break; }
            if n == 0 { c.done[dir] = true; sys::shutdown(to, sys::SHUT_WR); break; }
            held = n;
        }
        let n = sys::splice(pipes[p].r, 0, to, 0, held as u64, flags);
        if n < 0 { ok = sys::errno() == sys::EAGAIN; break; }
        held -= n;
    }
    c.held[dir] = held;
    if held > 0 {
        c.pipe[dir] = p;
        if !parked { note_owner(p, i, dir); }
    } else {
        c.pipe[dir] = -1;
        if parked { note_owner(p, -1, 0); }
        if p >= 0 { free_pipes.push(p); }
    }
    return ok;
}

fn pump_copy(i: i64, dir: i64) -> bool {
    let c .= conns[i];
    let from = if dir == 0 { c.client } else { c.upstream };
    let to = if dir == 0 { c.upstream } else { c.client };
    if c.buf[dir] < 0 { c.buf[dir] = take_buf(); }
    let b .= bufs[c.buf[dir]].b;
    var ok = true;
    loop {
        if c.held[dir] == 0 {
            if c.done[dir] { break; }
            let n = sys::recv(from, b[0], CHUNK, 0);
            if n < 0 { ok = sys::errno() == sys::EAGAIN; break; }
            if n == 0 { c.done[dir] = true; sys::shutdown(to, sys::SHUT_WR); break; }
            c.held[dir] = n;
            c.at[dir] = 0;
        }
        let n = sys::send(to, b[c.at[dir]], c.held[dir] as u64, sys::MSG_NOSIGNAL);
        if n < 0 { ok = sys::errno() == sys::EAGAIN; break; }
        c.held[dir] -= n;
        c.at[dir] += n;
    }
    if c.held[dir] == 0 {
        free_bufs.push(c.buf[dir]);
        c.buf[dir] = -1;
    }
    return ok;
}

fn pump(i: i64) -> bool {
    if by_splice { return pump_splice(i, 0) && pump_splice(i, 1); }
    return pump_copy(i, 0) && pump_copy(i, 1);
}

fn watch(fd: i32, i: i64) {
    var ev = sys::EpollEvent {
        events: sys::EPOLLIN | sys::EPOLLOUT | sys::EPOLLRDHUP | sys::EPOLLET, data: i as u64,
    };
    sys::check(sys::epoll_ctl(epfd, sys::EPOLL_CTL_ADD, fd, ev) == 0, "epoll_ctl");
}

fn say(fd: i32, text: const u8[:]) { sys::send(fd, text[0], text.len as u64, sys::MSG_NOSIGNAL); }

// The head stays in the socket until it is whole, so a worker that takes over finds it there.
coro fn read_head(i: i64) -> i64 resume Event {
    loop {
        let c .= conns[i];
        let n = sys::recv(c.client, c.head[0], HEAD, sys::MSG_PEEK);
        if n == 0 || (n < 0 && sys::errno() != sys::EAGAIN) { return -1; }
        if n > 0 {
            let end = find(c.head[..n], "\r\n\r\n");
            if end >= 0 {
                sys::recv(c.client, c.head[0], (end + 4) as u64, 0);
                c.len = end;
                return end;
            }
            if n == HEAD { return -1; }
        }
        yield;
    }
}

coro fn connected(i: i64) -> bool resume Event {
    loop {
        var err: i32 = 0;
        var len: u32 = 4;
        let c .= conns[i];
        sys::getsockopt(c.upstream, sys::SOL_SOCKET, sys::SO_ERROR, err, len);
        if err != 0 { return false; }
        var name = sys::loopback(0);
        len = 16;
        if sys::getpeername(c.upstream, name, len) == 0 { return true; }
        yield;
    }
}

fn target_port(head: const u8[:]) -> i64 {
    guard starts_with(head, "CONNECT 127.0.0.1:") else { return -1; }
    let rest = head[18..];
    let sp = find(rest, " ");
    guard sp > 0 else { return -1; }
    let port, ok = parse_int(rest[..sp]);
    return if ok && port > 0 && port < 65536 { port } else { -1 };
}

// The deliberate defect: an index that came from the network and was not checked.
fn defect(c: Conn&) {
    if starts_with(c.head[..c.len], "CONNECT poison:") {
        let n, ok = parse_int(c.head[15..20]);
        print("not reached ", c.head[n], " ", ok);
    }
}

coro fn serve(i: i64) resume Event {
    if !conns[i].adopted {
        guard read_head(i) >= 0 else { return; }
        defect(conns[i]);
        let port = target_port(conns[i].head[..conns[i].len]);
        if port < 0 {
            say(conns[i].client, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        let fd = sys::socket(sys::AF_INET, sys::SOCK_STREAM | sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC, 0);
        if fd < 0 { return; }
        conns[i].upstream = fd;
        note_conn(i, conns[i].client, fd, IN_HEAD);
        let one: i32 = 1;
        sys::setsockopt(fd, sys::IPPROTO_TCP, sys::TCP_NODELAY, one, 4);
        let a = sys::loopback(port);
        if sys::connect(fd, a, 16) != 0 && sys::errno() != sys::EINPROGRESS { return; }
        watch(fd, i);
        guard connected(i) else {
            say(conns[i].client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
            return;
        }
        say(conns[i].client, "HTTP/1.1 200 Connection established\r\n\r\n");
        note_conn(i, conns[i].client, fd, IN_TUNNEL);
    }
    loop {
        guard pump(i) else { return; }
        if conns[i].done[0] && conns[i].done[1] && conns[i].held[0] == 0 && conns[i].held[1] == 0 { return; }
        yield;
    }
}

fn blank(client: i32) -> Conn {
    Conn { client: client, upstream: -1, adopted: false, len: 0, head: [0; HEAD], done: [false, false],
           pipe: [-1, -1], held: [0, 0], at: [0, 0], buf: [-1, -1] }
}

fn place(c: Conn) -> i64 {
    if free_conns.len > 0 {
        let i = free_conns.pop();
        conns[i] = c;
        frames[i] = serve { i };
        return i;
    }
    let i = conns.len;
    conns.push(c);
    frames.push(serve { i });
    note(8, conns.len as i32);
    return i;
}

fn opened() {
    open_now += 1;
    if open_now > most { most = open_now; }
}

fn step(i: i64) {
    note(4, i as i32);
    resumes += 1;
    if !resume(frames[i], Event.Ready) {
        let c .= conns[i];
        note_conn(i, -1, -1, FREE);
        sys::close(c.client);
        if c.upstream >= 0 { sys::close(c.upstream); }
        for dir in 2 {
            if c.pipe[dir] >= 0 {
                // Bytes are left in it, so it is not reused. Its slot is.
                let p = c.pipe[dir];
                sys::close(pipes[p].r);
                sys::close(pipes[p].w);
                var fds: i32[2] = [-1, -1];
                note_owner(p, -1, 0);
                if sys::pipe2(fds[0], sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC) == 0 {
                    pipes[p] = Pipe { fds[0], fds[1] };
                    note(J_PIPE + p * 16, fds[0]);
                    note(J_PIPE + p * 16 + 4, fds[1]);
                    free_pipes.push(p);
                }
            }
            if c.buf[dir] >= 0 { free_bufs.push(c.buf[dir]); }
        }
        c.client = -1;
        closing.push(i);
        open_now -= 1;
    }
    note(4, -1);
}

const LISTENER: u64 = 0xffffffff;

fn accept_all(listener: i32) {
    loop {
        let fd = sys::accept4(listener, 0, 0, sys::SOCK_NONBLOCK | sys::SOCK_CLOEXEC);
        if fd < 0 { return; }
        let one: i32 = 1;
        sys::setsockopt(fd, sys::IPPROTO_TCP, sys::TCP_NODELAY, one, 4);
        let i = place(blank(fd));
        note_conn(i, fd, -1, IN_HEAD);
        opened();
        watch(fd, i);
        step(i);
    }
}

// Takes over what the journal says a lost worker had open: every connection but
// the one that was running. Gives how many it kept and how many it closed.
fn adopt() -> i64, i64 {
    let old_ep = sys::peek_i32(journal);
    let culprit = sys::peek_i32(journal + 4) as i64;
    let nconn = sys::peek_i32(journal + 8) as i64;
    let npipe = sys::peek_i32(journal + 12) as i64;
    if old_ep > 0 { sys::close(old_ep); }
    var kept = 0;
    var lost = 0;
    for i in nconn {
        let at = journal + (J_CONN + i * 16) as u64;
        let client = sys::peek_i32(at);
        let upstream = sys::peek_i32(at + 4);
        let phase = sys::peek_i32(at + 8);
        conns.push(blank(-1));
        frames.push(serve { i });
        if phase == FREE { free_conns.push(i); continue; }
        if i == culprit {
            sys::close(client);
            if upstream >= 0 { sys::close(upstream); }
            note_conn(i, -1, -1, FREE);
            free_conns.push(i);
            lost += 1;
            continue;
        }
        conns[i].client = client;
        if phase == IN_TUNNEL {
            conns[i].upstream = upstream;
            conns[i].adopted = true;
        } else if upstream >= 0 {
            sys::close(upstream);
            sys::close(client);
            note_conn(i, -1, -1, FREE);
            conns[i].client = -1;
            free_conns.push(i);
            lost += 1;
            continue;
        }
        kept += 1;
    }
    for p in npipe {
        let at = journal + (J_PIPE + p * 16) as u64;
        let r = sys::peek_i32(at);
        let w = sys::peek_i32(at + 4);
        let owner = sys::peek_i32(at + 8) as i64;
        let dir = sys::peek_i32(at + 12) as i64;
        pipes.push(Pipe { r, w });
        if owner >= 0 && owner < nconn && conns[owner].client >= 0 {
            conns[owner].pipe[dir] = p;
            conns[owner].held[dir] = sys::waiting(r);
        } else {
            // The lost connection may have left bytes in it.
            var scratch: u8[4096] = [0; 4096];
            while sys::read(r, scratch[0], 4096) > 0 {}
            note_owner(p, -1, 0);
            free_pipes.push(p);
        }
    }
    return kept, lost;
}

fn start(listener: i32) {
    epfd = sys::epoll_create1(sys::SOCK_CLOEXEC);
    sys::check(epfd >= 0, "epoll_create1");
    note(0, epfd);
    note(4, -1);
    var ev = sys::EpollEvent { events: sys::EPOLLIN | sys::EPOLLEXCLUSIVE, data: LISTENER };
    sys::check(sys::epoll_ctl(epfd, sys::EPOLL_CTL_ADD, listener, ev) == 0, "epoll_ctl listener");
    for i in conns.len {
        guard conns[i].client >= 0 else { continue; }
        opened();
        watch(conns[i].client, i);
        if conns[i].upstream >= 0 { watch(conns[i].upstream, i); }
        step(i);
    }
}

fn run(listener: i32) {
    var evs: sys::EpollEvent[256] = [sys::EpollEvent { 0, 0 }; 256];
    loop {
        let n = sys::epoll_wait(epfd, evs[0], 256, -1);
        for k in n {
            let d = evs[k].data;
            if d == LISTENER { accept_all(listener); continue; }
            let i = d as i64;
            if conns[i].client >= 0 { step(i); }
        }
        // A slot is given out again only when no event of this round can name it.
        while closing.len > 0 { free_conns.push(closing.pop()); }
    }
}
