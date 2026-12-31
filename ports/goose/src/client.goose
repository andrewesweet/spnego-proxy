// The client's side of a connection: a place, the next request head, an answer of
// the proxy's own, and the end.
import std;
import sys;
import net;
import blob;
import http;
import conn;
import pipe;
import answer;
import breaker;
import request;
import rules;
import shared;
import config;
import log;
import log;
namespace client;

// The moment of the stop signal in this loop's eyes, 0 before.
var stop_at: i64 = 0;
var hub = shared::Hub { .. };

// Takes a free place. The stop signal ends the wait of all.
fn take_place() -> bool {
    var taken = false;
    shared::with(hub) {
        let served, _ = shared::places(hub);
        if served < config::v.max_conns && hub.stop_at == 0 {
            shared::change(shared::me, shared::WAITING, -1);
            shared::change(shared::me, shared::SERVED, 1);
            taken = true;
        }
    };
    if taken { conn::cur.place = conn::Place.Served; }
    return taken;
}

fn asks_head() -> bool {
    var first: u8[5] = [0; 5];
    let n = sys::recv(conn::cur.client.fd, first[0], 5, sys::MSG_PEEK);
    return n == 5 && first == "HEAD ";
}

// False when the client got its last answer here.
coro fn admitted() -> bool {
    if !rules::admits(conn::cur.from) {
        request::log_client("WARN", "client IP not in allowlist");
        log::end();
        refuse(answer::Cause.AddressDenied);
        linger(conn::SECOND);
        return false;
    }
    while conn::cur.place == conn::Place.Waiting {
        if conn::client_gone() { return false; }
        if take_place() { break; }
        if stop_at > 0 || net::now >= conn::cur.since + conn::PLACE_WAIT {
            conn::cur.method = if asks_head() { http::Method.Head } else { http::Method.Other };
            refuse(if stop_at > 0 { answer::Cause.Stopping } else { answer::Cause.Full });
            linger(conn::DRAIN);
            return false;
        }
        conn::cur.sleep = conn::Sleep.Place;
        conn::cur.limit = conn::cur.since + conn::PLACE_WAIT;
        let crowds = conn::cur.since + conn::PLACE_WAIT / 3;
        if net::now >= crowds { conn::crowded = conn::cur.limit; } else { conn::cur.limit = crowds; }
        yield;
    }
    return true;
}

// Looks for the end of the head in what the client has sent so far.
fn look() -> http::Seen {
    loop {
        while conn::cur.seen < blob::len(conn::cur.inbox) {
            request::text.clear();
            let n = min(blob::len(conn::cur.inbox) - conn::cur.seen, net::WIRE);
            blob::read(conn::cur.inbox, conn::cur.seen, n, request::text);
            let seen, used = http::scan(conn::cur.scan, request::text, true);
            conn::cur.seen += used;
            if seen != http::Seen.Part { return seen; }
        }
        let n = net::receive(conn::cur.client, pipe::GLANCE);
        if n <= 0 { return http::Seen.Part; }
        let used = if blob::len(conn::cur.inbox) == 0 { request::recall(net::wire[..n]) } else { 0 };
        blob::append(conn::cur.inbox, net::wire[used..n]);
        if used > 0 { return http::Seen.Whole; }
    }
}

// Whether the kept connection to the server is still of use. A server that says
// anything without a request is not listened to any more. It is read all the same: a
// close with unread bytes is a reset, which may overtake the acknowledgement of the answer.
fn watch_server() {
    if conn::cur.server.fd >= 0 && net::receive(conn::cur.server, net::WIRE) != 0 { conn::close_server(); }
}

// Waits for the next request head and puts it into request::text. ClientGone means
// that the connection ends without an answer.
coro fn head() -> answer::Cause {
    let start = net::now;
    conn::cur.scan = http::Scan { .. };
    conn::cur.seen = 0;
    conn::cur.started = false;
    conn::cur.told = false;
    conn::cur.method = http::Method.Other;
    loop {
        watch_server();
        if conn::client_gone() || stop_at > 0 { return answer::Cause.ClientGone; }
        let seen = if net::held(conn::cur.client) > 0 { http::Seen.Part } else { look() };
        if seen == http::Seen.Whole { if !request::known { take_head(); } return answer::Cause.None; }
        if seen == http::Seen.BareLf { return answer::Cause.Malformed; }
        if seen == http::Seen.TooLong {
            return if conn::cur.scan.lines == 0 { answer::Cause.TargetLong } else { answer::Cause.HeadLong };
        }
        if conn::cur.client.ended || conn::cur.client.gone { return answer::Cause.ClientGone; }
        if config::v.read > 0 && net::now >= start + config::v.read {
            return if blob::len(conn::cur.inbox) > 0 { answer::Cause.HeadLate } else { answer::Cause.ClientGone };
        }
        conn::cur.limit = if config::v.read > 0 { start + config::v.read } else { 0 };
        yield;
    }
}

fn take_head() {
    let lead = conn::cur.scan.lead;
    request::text.clear();
    blob::read(conn::cur.inbox, lead, conn::cur.seen - lead, request::text);
    blob::skip(conn::cur.inbox, conn::cur.seen);
}

// Answers in place of the server. HTTP-14 says whether the client may go on.
fn refuse(c: answer::Cause) {
    if c == answer::Cause.ClientGone { conn::cur.close = true; return; }
    let own = match c {
        Malformed, HeadLate, TargetLong, HeadLong, CodingUnknown, PortDenied, AddressDenied, Full, Stopping => true,
        _ => false,
    };
    if own || !conn::cur.up_done || conn::cur.started || stop_at > 0 || conn::cur.method == http::Method.Connect {
        conn::cur.close = true;
    }
    var out: u8[>..] = [];
    answer::write(out, c, conn::cur.direct, conn::cur.method == http::Method.Head, conn::cur.close, conn::cur.retry);
    conn::cur.retry = 0;
    net::give(conn::cur.client, out);
}

fn discard() {
    blob::drop(conn::cur.inbox);
    for k in 16 { if net::receive(conn::cur.client, net::WIRE) <= 0 { return; } }
    conn::cur.again = true;
}

const POLL = 10 * 1000000;

// While the process drains, a client that has all bytes and still owes none of its
// request is not waited for. After a CONNECT it still has something to send.
fn released() -> bool {
    if stop_at == 0 || conn::cur.method == http::Method.Connect { return false; }
    if !conn::cur.client.shut || !conn::cur.up_done || conn::cur.again { return false; }
    if net::acknowledged(conn::cur.client) { return true; }
    conn::cur.limit = conn::earlier(conn::cur.limit, net::now + POLL);
    return false;
}

// The last stage of the client connection: it gets what is held for it and an end,
// and what it still sends is read, because a close with unread input is a reset.
coro fn linger(limit: i64) {
    conn::cur.setup = 0;
    // The time for this stage is shorter than the wait for a client that takes nothing.
    if net::held(conn::cur.client) > 0 { net::ease(conn::cur.client); net::flush(conn::cur.client); }
    var since = net::now;
    var passed = conn::cur.client.passed;
    loop {
        if conn::client_gone() || net::now >= since + limit { return; }
        if passed != conn::cur.client.passed && net::held(conn::cur.client) > 0 {
            passed = conn::cur.client.passed;
            since = net::now;
        }
        if net::held(conn::cur.client) == 0 && !conn::cur.client.shut {
            net::end(conn::cur.client);
            since = net::now;
        }
        discard();
        if conn::cur.client.shut && (conn::cur.client.ended || conn::cur.client.gone) { return; }
        conn::cur.limit = since + limit;
        if released() { return; }
        yield;
    }
}
