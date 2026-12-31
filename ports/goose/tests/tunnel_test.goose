// Every sequence of a few events in the life of a plain tunnel, over real TCP
// connections, against a model of TUNNEL-13 to 17: who gets which bytes, who gets an
// end, who gets a reset, and what the log line says.
import std;
import os;
import sys;
import net;
import kdc;
import conn;
import config;
import events;
import pipe;
import tunnel;
import log;

const LENGTH = 4;
const T = 60 * conn::SECOND;

// A client or server talks, ends its sending, or aborts. Then T passes, or the
// process is told to end and D passes.
enum Event { ClientTalks, ServerTalks, ClientEnds, ServerEnds, ClientAborts, ServerAborts, TimePasses, DrainOver }
let ALL = [Event.ClientTalks, Event.ServerTalks, Event.ClientEnds, Event.ServerEnds, Event.ClientAborts,
           Event.ServerAborts, Event.TimePasses, Event.DrainOver];

// One end of the tunnel outside of the proxy, and what it should have seen.
struct Peer { fd: i32, sent: i64, wants: i64, bytes: u8[..64], ended: bool, gone: bool, gets_end: bool }

var peers: Peer[2] = [Peer { .. }; 2];
var over = false;
var reason: u8[..16] = "";
var said = 0;
var frame = tunnel::run {};
var alive = false;
var shift = 0;          // how far the clock of the proxy is ahead

// ---- the network

var listener: i32 = -1;
var address = sys::Addr { .. };

fn open_listener() {
    listener = sys::socket(sys::AF_INET, sys::SOCK_STREAM, 0);
    sys::literal("127.0.0.1", 0, address);
    sys::check(sys::bind(listener, address.b[0], address.len) == 0 && sys::listen(listener, 16) == 0, "listen");
    var n: u32 = 28;
    sys::getsockname(listener, address.b[0], n);
}

// Gives the end for the peer and the end for the proxy.
fn pair() -> i32, i32 {
    let a = sys::socket(sys::AF_INET, sys::SOCK_STREAM, 0);
    sys::check(sys::connect(a, address.b[0], address.len) == 0, "connect");
    var from = sys::Addr { .. };
    from.len = 28;
    let b = sys::accept4(listener, from.b[0], from.len, sys::SOCK_NONBLOCK);
    sys::check(b >= 0, "accept");
    net::tune(a);
    net::tune(b);
    return a, b;
}

// ---- the proxy

fn wake_up() {
    var evs: sys::EpollEvent[8] = [sys::EpollEvent { 0, 0 }; 8];
    let n = sys::epoll_wait(conn::header.epoll, evs[0], 8, 0);
    for i in n {
        if evs[i].data == conn::cur.tags[conn::CLIENT] { net::mark(conn::cur.client, evs[i].events); }
        if evs[i].data == conn::cur.tags[conn::SERVER] { net::mark(conn::cur.server, evs[i].events); }
    }
}

fn run() {
    for k in 200 {
        if !alive { return; }
        wake_up();
        net::now = clock_ns() + shift;
        conn::cur.again = false;
        conn::cur.limit = 0;
        net::flush(conn::cur.client);
        net::flush(conn::cur.server);
        alive = resume(frame);
        if conn::cur.mode == conn::Mode.Tunnel && !conn::cur.again { return; }
        // The end of a cut waits for acknowledgements, which can take a moment.
        if k > 10 { sleep_ms(1); }
    }
}

fn start() {
    let a, client = pair();
    let b, server = pair();
    peers[0] = Peer { fd: a, .. };
    peers[1] = Peer { fd: b, .. };
    let seq = conn::cur.seq;
    conn::cur = conn::fresh();
    conn::cur.seq = seq;
    conn::cur.client = net::over(client);
    conn::cur.server = net::over(server);
    conn::cur.tags[conn::CLIENT] = conn::watch(conn::CLIENT, client, sys::EPOLL_CTL_ADD);
    conn::cur.tags[conn::SERVER] = conn::watch(conn::SERVER, server, sys::EPOLL_CTL_ADD);
    blob::refill(conn::cur.host, "a.test");
    over = false;
    reason = "";
    shift = 0;
    frame = tunnel::run {};
    alive = true;
    log::record.clear();
    run();
}

// The kernel may deliver late, so the proxy runs only after the event is there.
fn arrived(k: i64, what: u16) {
    let fd = if k == 0 { conn::cur.client.fd } else { conn::cur.server.fd };
    var one = kdc::PollFd { fd, what, 0 };
    sys::check(kdc::poll(one, 1, 10000) == 1, "nothing arrived");
}

// ---- the model

var pipes = 0;          // that the tunnels may use

fn finish(why: const u8[:]) { if !over { over = true; reason = why; } }

fn talk(k: i64) {
    if peers[k].ended || peers[k].gone { return; }
    // No two messages are the same.
    said += 1;
    let text = str(if k == 0 { "client " } else { "server says " }, said % 10);
    sys::send(peers[k].fd, text[0], text.len as u64, sys::MSG_NOSIGNAL);
    arrived(k, kdc::POLLIN);
    peers[k].sent += text.len;
    peers[1 - k].wants += text.len;
    if peers[1 - k].bytes.len + text.len <= 64 { peers[1 - k].bytes.append(text); }
}

fn end_sending(k: i64) {
    if peers[k].ended || peers[k].gone { return; }
    sys::shutdown(peers[k].fd, sys::SHUT_WR);
    arrived(k, sys::EPOLLRDHUP as! u16);
    peers[k].ended = true;
    peers[1 - k].gets_end = true;
    if peers[1 - k].ended { finish("completed"); }
}

fn abort_peer(k: i64) {
    if peers[k].gone { return; }
    peers[k].gone = true;
    sys::close_with_reset(peers[k].fd);
    arrived(k, 0);
    finish(if k == 0 { "client_aborted" } else { "remote_aborted" });
}

fn happen(e: Event) {
    if over { return; }
    match e {
        ClientTalks => talk(0),
        ServerTalks => talk(1),
        ClientEnds => end_sending(0),
        ServerEnds => end_sending(1),
        ClientAborts => abort_peer(0),
        ServerAborts => abort_peer(1),
        TimePasses => { shift += T; finish("idle_timeout"); },
        DrainOver => {
            finish("shutdown");
            events::end_now();
            alive = false;
        },
    }
}

// Reads what a peer got: the bytes, then an end or a reset.
fn look(k: i64) {
    let p .= peers[k];
    if p.gone { return; }
    var b:     u8[256] = [0; 256];
    var bytes: u8[>..] = [];
    var got = 0;
    var end = false;
    var reset = false;
    loop {
        let n = sys::recv(p.fd, b[0], 256, 0);
        if n > 0 { bytes.append(b[..n]); got += n; continue; }
        end = n == 0;
        reset = n < 0 && sys::errno() == sys::ECONNRESET;
        break;
    }
    if got != p.wants { abort(str("peer ", k, " got ", got, " of ", p.wants, " end ", end, " reset ", reset, " reason ", reason)); }
    if bytes != p.bytes { abort(str("peer ", k, " got \"", bytes, "\" and not \"", p.bytes, "\"")); }
    if reason == "completed" || p.gets_end { assert(end || (reset && reason != "completed")); } else { assert(reset); }
    sys::close(p.fd);
}

fn judge() {
    if alive { abort(str("alive, mode ", conn::cur.mode, " reason ", tunnel::shown(conn::cur.reason), " idle ", conn::cur.idle - net::now, " c ", conn::cur.client.fd, " s ", conn::cur.server.fd)); }
    assert(!alive && conn::cur.client.fd < 0 && conn::cur.server.fd < 0);
    var line: u8[>..] = [];
    format(line, "\"reason\":\"", reason, "\",\"bytes_up\":", peers[1].wants, ",\"bytes_down\":", peers[0].wants, "}\n");
    if !ends_with(log::record, line) { print("log: ", log::record, "want: ", line); abort("wrong log line"); }
    look(0);
    look(1);
    for f in conn::cur.flows { assert(f.pipe < 0); }
    assert(pipe::free.len == count(conn::header.pipes) { it.r >= 0 });
}

// A client that takes nothing, while it goes on to talk.
fn test_blocked() {
    start();
    var piece: u8[65536] = [7; 65536];
    // Full means that no byte moved for a while.
    var still = 0;
    while still < 50 {
        let before = conn::cur.client.passed;
        let n = sys::send(peers[1].fd, piece[0], 65536, sys::MSG_NOSIGNAL | 0x40);
        run();
        still = if n <= 0 && conn::cur.client.passed == before { still + 1 } else { 0 };
        if still > 0 { sleep_ms(1); }
    }
    assert(alive && (conn::cur.flows[1].held > 0 || net::held(conn::cur.client) > 0));
    let held = conn::cur.flows[1].held + net::held(conn::cur.client);
    assert(held <= pipe::SIZE + net::WIRE);
    for k in 3 {
        shift += T / 4;
        talk(0);
        run();
        assert(conn::cur.mode == conn::Mode.Tunnel);
    }
    shift += T / 4 + conn::SECOND;
    talk(0);
    run();
    if conn::cur.mode != conn::Mode.Cut || conn::cur.reason != conn::Reason.WriteTimeout {
        abort(str("mode ", conn::cur.mode, ", reason ", tunnel::shown(conn::cur.reason), ", from the client ", conn::cur.server.passed, " of ", peers[0].sent));
    }
    assert(conn::cur.flows[1].held == 0 && net::held(conn::cur.client) == 0);
    // The client acknowledges nothing more, so its reset comes after F.
    assert(alive && conn::cur.client.fd >= 0);
    shift += conn::DRAIN;
    run();
    assert(!alive && conn::cur.client.fd < 0 && conn::cur.server.fd < 0);
    sys::close(peers[0].fd);
    sys::close(peers[1].fd);
}

fn main() {
    config::v.idle = T;
    open_listener();
    net::make_room();
    conn::memory = conn::new_memory(4, 0, pipe::SIZE, 4);
    conn::get_header(conn::header, conn::memory, conn::header_size as u64);
    conn::header.epoll = sys::epoll_create1(0);
    var runs = 0;
    var total = 1;
    for k in LENGTH { total *= ALL.len; }
    // Once with splice, and once without a pipe, where the tunnel copies.
    for round in 2 * total {
        if round == total { pipes = conn::PIPES; conn::header.pipes_room = conn::PIPES; }
        let code = round % total;
        start();
        var c = code;
        for k in LENGTH {
            happen(ALL[c % ALL.len]);
            // Little is copied, and only much is spliced. The rounds with pipes splice all.
            for k in 2 { conn::cur.flows[k].bulk = pipes > 0; }
            run();
            c /= ALL.len;
        }
        if !over { happen(Event.TimePasses); run(); }
        judge();
        runs += 1;
    }
    test_blocked();
    print("tunnel: ", runs, " sequences of ", LENGTH, " events");
}
