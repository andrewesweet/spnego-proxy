// CONNECT: the agreement with the far side, and the tunnel after it.
import std;
import sys;
import net;
import blob;
import http;
import conn;
import answer;
import request;
import response;
import client;
import exchange;
import config;
import ticket;
import dial;
import tls;
import log;
namespace tunnel;

const ROUNDS = 16;
// So many bytes at once make a direction bulky.
const GLANCE = 16384;
const SPLICE = 3;       // SPLICE_F_MOVE | SPLICE_F_NONBLOCK
const FIRST_POLL = 1000000;
const LAST_POLL = 50 * 1000000;

// ---- pipes. A connection has one only while bytes wait in it.

var free: i64[>..<] = [];

fn take_pipe(f: conn::Flow&) -> bool {
    if f.pipe >= 0 { return true; }
    if free.len == 0 { return false; }
    f.pipe = free.pop();
    return true;
}

fn give_pipe(f: conn::Flow&) {
    if f.pipe < 0 { return; }
    if f.held > 0 { renew(f.pipe); }
    free.push(f.pipe);
    f.pipe = -1;
    f.held = 0;
}

// Empties a pipe for the next tunnel.
fn renew(p: i64) {
    var left = sys::waiting(conn::header.pipes[p].r);
    while left > 0 {
        let n = sys::read(conn::header.pipes[p].r, net::wire[0], min(left, net::WIRE) as u64);
        if n <= 0 { break; }
        left -= n;
    }
}

// ---- one direction

fn holds(f: const conn::Flow&, to: const net::Sock&) -> bool { f.held > 0 || net::held(to) > 0 }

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
    if f.held == 0 { give_pipe(f); }
    return f.held == 0;
}

// Fills a pipe from the socket. False when there is nothing now, or when only a
// receive can say more: at an end, and at an urgent mark, where splice stops.
fn fill(f: conn::Flow&, from: net::Sock&) -> bool {
    let n = sys::splice(from.fd, 0, conn::header.pipes[f.pipe].w, 0, conn::PIPE_SIZE, SPLICE);
    if n > 0 { f.held = n; from.got += n; return true; }
    let e = if n < 0 { sys::errno() } else { 0 };
    give_pipe(f);
    if e == sys::EAGAIN { from.readable = false; }
    // The error is reported once: a receive after it would see an ordinary end.
    if e != 0 && e != sys::EAGAIN && e != sys::EINTR { net::fail(from, tls::Fault.Lost); }
    return false;
}

fn pump(f: conn::Flow&, from: net::Sock&, to: net::Sock&) {
    let plain = from.ssl == 0 && to.ssl == 0;
    let before = from.got;
    for round in ROUNDS {
        if !drain(f, to) || to.gone || f.ended { return; }
        if from.ended { f.ended = true; return; }
        if from.gone || !from.readable { return; }
        if plain && f.bulk && !from.urgent && take_pipe(f) {
            if fill(f, from) { continue; }
            if !from.readable { f.bulk = from.got - before >= GLANCE; return; }
        }
        let n = net::receive(from, if plain && !f.bulk { GLANCE } else { net::WIRE });
        if n == GLANCE { f.bulk = true; }
        if n > 0 { net::give(to, net::wire[..n]); }
        else if !from.ended { return; }
    }
    conn::cur.again = true;
}

// ---- the whole tunnel

fn finish(why: const u8[:]) { if conn::cur.reason.len == 0 { conn::cur.reason = why; } }

fn received() -> i64 { conn::cur.client.got + conn::cur.server.got }
// The totals stay as they were when the connection was closed.
fn passed_up() -> i64 {
    if conn::cur.server.fd >= 0 { conn::cur.up_total = conn::cur.server.passed - conn::cur.marks[0]; }
    return conn::cur.up_total;
}
// The head of the 2xx is no byte of the tunnel.
fn passed_down() -> i64 {
    if conn::cur.client.fd >= 0 { conn::cur.down_total = max(conn::cur.client.passed - conn::cur.marks[1], 0); }
    return conn::cur.down_total;
}
fn count_bytes() { passed_up(); passed_down(); }

fn open() {
    conn::cur.mode = conn::Mode.Tunnel;
    conn::cur.setup = 0;
    conn::cur.reason = "";
    conn::cur.idle = net::now;
    conn::cur.marks[0] = conn::cur.server.passed;
    conn::cur.up_total = 0;
    conn::cur.down_total = 0;
    net::give(conn::cur.client, request::out);
    conn::cur.marks[1] = conn::cur.client.passed + net::held(conn::cur.client);
    // What each side has sent early is a part of the tunnel.
    hand_over(conn::cur.inbox, conn::cur.server);
    hand_over(conn::cur.back, conn::cur.client);
}

fn hand_over(early: blob::Blob&, to: net::Sock&) {
    if blob::len(early) == 0 { return; }
    request::text.clear();
    blob::read_all(early, request::text);
    blob::drop(early);
    net::give(to, request::text);
}

fn write_clock(f: conn::Flow&, to: const net::Sock&) -> bool {
    let out = net::moved_out(to);
    let moved = out != f.seen;
    f.seen = out;
    if !holds(f, to) { f.since = 0; return false; }
    if f.since == 0 || moved { f.since = net::now; }
    conn::cur.limit = conn::earlier(conn::cur.limit, f.since + config::v.idle);
    return net::now >= f.since + config::v.idle;
}

// True when a clock of TUNNEL-16 has run out.
fn late(moved: bool) -> bool {
    if config::v.idle == 0 { return false; }
    if moved { conn::cur.idle = net::now; }
    let idle = max(conn::cur.idle, conn::cur.server.part) + config::v.idle;
    conn::cur.limit = conn::earlier(conn::cur.limit, idle);
    let first = write_clock(conn::cur.flows[0], conn::cur.server);
    let second = write_clock(conn::cur.flows[1], conn::cur.client);
    if net::now >= idle { finish("idle_timeout"); return true; }
    if first || second { finish("write_timeout"); }
    return first || second;
}

// Whether that side has gone. What it sent before it left is read first, as far
// as the other side takes it.
fn aborted(s: const net::Sock&, moved: bool) -> bool { s.gone || (s.aborted && !moved && !conn::cur.again) }

// True when the tunnel is over: completed, or to be cut.
fn step() -> bool {
    // What was held may have been passed on since the last step.
    let up = conn::cur.up_total;
    let down = conn::cur.down_total;
    let got = received();
    let out = net::moved_out(conn::cur.server);
    pump(conn::cur.flows[0], conn::cur.client, conn::cur.server);
    pump(conn::cur.flows[1], conn::cur.server, conn::cur.client);
    count_bytes();
    // Without anything that waits, TLS has sent a message of its own.
    let part = holds(conn::cur.flows[0], conn::cur.server) && net::moved_out(conn::cur.server) != out;
    let moved = part || received() != got || conn::cur.up_total != up || conn::cur.down_total != down;
    if aborted(conn::cur.client, moved) { finish("client_aborted"); return true; }
    if aborted(conn::cur.server, moved) { finish("remote_aborted"); return true; }
    if conn::cur.server.old_tls && conn::cur.server.ended { answer_old_end(); }
    if conn::cur.flows[1].ended && !holds(conn::cur.flows[1], conn::cur.client) { end_side(conn::cur.client, conn::cur.server); }
    if conn::cur.flows[0].ended && !holds(conn::cur.flows[0], conn::cur.server) && !conn::cur.server.old_tls {
        end_side(conn::cur.server, conn::cur.client);
    }
    if conn::cur.client.shut && net::said_end(conn::cur.server) { finish("completed"); return true; }
    if late(moved) { return true; }
    if moved && (conn::cur.client.aborted || conn::cur.server.aborted) { conn::cur.again = true; }
    return false;
}

// The last of the four ends needs no call: the close that follows sends it.
fn end_side(s: net::Sock&, other: const net::Sock&) {
    if s.ssl == 0 && s.ended && other.shut && net::said_end(other) { s.shut = true; } else { net::end(s); }
}

// TLS 1.2 ends both directions at once: the proxy replies, and what waits for the
// server is lost (TUNNEL-14).
fn answer_old_end() {
    count_bytes();
    net::end(conn::cur.server);
    conn::close_server();
    conn::cur.server.ended = true;
    conn::cur.flows[1].ended = true;
    conn::cur.flows[0].ended = true;
    give_pipe(conn::cur.flows[0]);
}

// ---- the end of a tunnel that was cut

fn cut_side(f: conn::Flow&, to: net::Sock&, side: i64, over: bool) {
    if to.fd < 0 { return; }
    let empty = drain(f, to);
    for k in 4 { if net::receive(to, net::WIRE) <= 0 { break; } }
    count_bytes();
    if over || to.gone || to.aborted || (empty && net::acknowledged(to)) {
        conn::note(side, -1);
        net::reset(to);
    }
}

// After T nothing that found no room is passed on.
fn discard_held() {
    drain(conn::cur.flows[0], conn::cur.server);
    drain(conn::cur.flows[1], conn::cur.client);
    give_pipe(conn::cur.flows[0]);
    give_pipe(conn::cur.flows[1]);
    blob::drop(conn::cur.server.out);
    blob::drop(conn::cur.client.out);
}

// Resets both sides, each as soon as it has everything that was passed on.
coro fn cut() {
    conn::cur.mode = conn::Mode.Cut;
    let start = net::now;
    var poll = FIRST_POLL;
    loop {
        let over = net::now >= start + conn::DRAIN;
        cut_side(conn::cur.flows[0], conn::cur.server, conn::SERVER, over);
        cut_side(conn::cur.flows[1], conn::cur.client, conn::CLIENT, over);
        if conn::cur.client.fd < 0 && conn::cur.server.fd < 0 { return; }
        conn::cur.limit = min(net::now + poll, start + conn::DRAIN);
        poll = min(poll * 2, LAST_POLL);
        yield;
    }
}

fn log_end() {
    if conn::cur.reason.len == 0 { return; }
    log::begin("INFO", "tunnel closed");
    log::text("client_addr", conn::address());
    log::text("target", str(conn::cur.host, ":", conn::cur.port));
    if !conn::cur.direct { log::text("upstream_addr", config::v.proxy); }
    log::text("reason", conn::cur.reason);
    log::number("bytes_up", conn::cur.up_total);
    log::number("bytes_down", conn::cur.down_total);
    log::end();
    conn::cur.reason = "";
}

fn log_idle() {
    if conn::cur.reason != "idle_timeout" || !log::verbose { return; }
    log::begin("DEBUG", "tunnel closed after idle timeout");
    log::text("from", conn::address());
    log::text("to", str(conn::cur.host, ":", conn::cur.port));
    log::end();
}

coro fn run() {
    open();
    loop {
        if step() { break; }
        yield;
    }
    count_bytes();
    if conn::cur.reason == "completed" {
        let old = conn::cur.server.fd < 0;
        conn::cur.mode = conn::Mode.Ended;
        conn::close_server();
        if old { client::linger(conn::DRAIN); }
        conn::close_client();
        log_end();
        return;
    }
    let timeout = conn::cur.reason == "idle_timeout" || conn::cur.reason == "write_timeout";
    if timeout { discard_held(); log_idle(); }
    cut();
    log_end();
}

// ---- before the tunnel

fn setup_late() -> bool {
    conn::cur.limit = conn::earlier(conn::cur.limit, conn::cur.setup);
    return conn::cur.setup > 0 && net::now >= conn::cur.setup;
}

fn sending() -> bool { net::held(conn::cur.server) > 0 }

// Reads what the upstream proxy says to the CONNECT. True when it is settled.
fn heard(c: answer::Cause&) -> bool {
    loop {
        match exchange::listen() {
            Nothing => { return false; },
            TooLong => { c = exchange::unparseable("response head too long"); return true; },
            Garbage => { c = exchange::unparseable("the answer does not begin like HTTP"); return true; },
            End => { c = exchange::lost(); return true; },
            Head => {
                var r = http::Response { .. };
                let fault = http::read_response(request::text, false, true, r);
                if fault != http::Fault.None { c = exchange::cause_of_fault(fault); return true; }
                if r.status < 200 { exchange::interim(r); continue; }
                c = answer::Cause.None;
                conn::cur.code = r.status;
                if r.status < 300 { response::write_bare(r); }
                else if r.status == 407 { c = answer::Cause.Challenged; }
                else { conn::cur.mode = conn::Mode.Refusal; exchange::begin(r, true); }
                return true;
            },
        }
    }
}

coro fn agreement() -> answer::Cause {
    var c = answer::Cause.None;
    conn::cur.down_since = net::now;
    loop {
        if heard(c) { return c; }
        if conn::client_gone() { return answer::Cause.ClientGone; }
        if setup_late() { return if sending() { answer::Cause.WriteTimeout } else { answer::Cause.AnswerTimeout }; }
        if exchange::answer_late() { return answer::Cause.ReadTimeout; }
        yield;
    }
}

fn send_connect() -> bool {
    exchange::expect_head();
    // The end of the upload is the end of the head.
    conn::cur.up_done = true;
    return exchange::send_head(true);
}

coro fn agree_upstream() -> answer::Cause {
    let first = ticket::credential();
    if first != answer::Cause.None {
        if first != answer::Cause.ClientGone { exchange::log_token(first); }
        return first;
    }
    for round in 2 {
        let d = dial::dial();
        if d != answer::Cause.None {
            if d != answer::Cause.ClientGone { exchange::log_dial(d); }
            return d;
        }
        if !send_connect() { exchange::log_token(answer::Cause.TokenOther); return answer::Cause.TokenOther; }
        let a = agreement();
        if a != answer::Cause.Challenged || round == 1 { return a; }
        conn::close_server();
        let again = ticket::replacement();
        if again != answer::Cause.None { return again; }
    }
    return answer::Cause.Challenged;
}

coro fn agree_directly() -> answer::Cause {
    let d = dial::dial();
    if d != answer::Cause.None {
        if d != answer::Cause.ClientGone { exchange::log_dial(d); }
        return d;
    }
    request::out.clear();
    request::out.append(str("HTTP/1.1 200 OK\r\nVia: 1.", conn::cur.minor, " ", request::pseudonym, "\r\n\r\n"));
    return answer::Cause.None;
}

// Serves a CONNECT to its end. It is the last request on its connection.
coro fn connect() {
    conn::close_server();
    conn::cur.close = true;
    conn::cur.up_done = true;
    conn::cur.setup = if config::v.setup > 0 { net::now + config::v.setup } else { 0 };
    var c = answer::Cause.None;
    if conn::cur.direct { c = agree_directly(); } else { c = agree_upstream(); }
    blob::drop(conn::cur.head);
    conn::cur.setup = 0;
    if c != answer::Cause.None {
        conn::close_server();
        if !exchange::quiet(c) { exchange::log_forward(c); }
        client::refuse(c);
        client::linger(conn::DRAIN);
        return;
    }
    if conn::cur.mode != conn::Mode.Refusal { run(); return; }
    conn::cur.marks[1] = conn::cur.client.passed;
    conn::cur.flows[1].since = net::now;
    exchange::relay();
    conn::close_server();
    if conn::cur.mode == conn::Mode.Cut { cut(); } else { client::linger(conn::DRAIN); }
}
