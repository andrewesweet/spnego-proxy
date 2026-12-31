// One request and its answer: the upload and the download go on side by side.
import std;
import net;
import blob;
import http;
import conn;
import pipe;
import answer;
import request;
import response;
import client;
import config;
import breaker;
import ticket;
import dial;
import tls;
import log;
namespace exchange;

const ROUNDS = 16;
// Content up to this size is copied behind its head, so that both go out with one call.
const GATHERED = 16384;
const VERSION = "HTTP/1.";

// Scratch space for one piece of a body.
var piece:  u8[>..<] = [];
var plain:  u8[>..<] = [];
var framed: u8[>..<] = [];
// While it is set, content is added to request::out and not sent.
var gathers: bool = false;
// The cause that ends the exchange, set in the step that finds it.
var trouble: answer::Cause = answer::Cause.None;

// ---- the head of an answer

enum Heard { Nothing, Head, TooLong, Garbage, End }

// What has come so far can begin a response. Checked before the end of the head,
// which something else than HTTP may never have.
fn begins_well() -> bool {
    piece.clear();
    blob::read(conn::cur.back, 0, min(blob::len(conn::cur.back), VERSION.len), piece);
    return starts_with(VERSION, piece);
}

// Reads until a whole response head is in request::text. A plain request whose upload is
// over may get an answer like the last one, which goes on at once and ends this stage.
fn listen(plain: bool) -> Heard {
    loop {
        while conn::cur.seen < blob::len(conn::cur.back) {
            let n = min(blob::len(conn::cur.back) - conn::cur.seen, net::WIRE);
            piece.clear();
            blob::read(conn::cur.back, conn::cur.seen, n, piece);
            let seen, used = http::scan(conn::cur.scan, piece, false);
            conn::cur.seen += used;
            if seen == http::Seen.TooLong { return Heard.TooLong; }
            if seen == http::Seen.Whole {
                request::text.clear();
                blob::read(conn::cur.back, 0, conn::cur.seen, request::text);
                blob::skip(conn::cur.back, conn::cur.seen);
                expect_head();
                return Heard.Head;
            }
        }
        let n = net::receive(conn::cur.server, pipe::GLANCE);
        if n == 0 { return Heard.Nothing; }
        if n < 0 { return Heard.End; }
        if plain && blob::len(conn::cur.back) == 0 && recall(n) { return Heard.Head; }
        blob::append(conn::cur.back, net::wire[..n]);
        conn::cur.down_since = net::now;
        if !begins_well() { return Heard.Garbage; }
    }
}

fn expect_head() {
    conn::cur.stage = conn::Stage.Head;
    conn::cur.scan = http::Scan { .. };
    conn::cur.seen = 0;
}

fn lost() -> answer::Cause { dial::cause_of_fault(conn::cur.server.fault) }

fn log_response(level: const u8[:], message: const u8[:], error: const u8[:]) {
    log::begin(level, message);
    log::text("error", error);
    log::text("error_type", "http_protocol_error");
    log::text("client_addr", conn::address());
    if !conn::cur.direct { log::text("upstream_addr", config::v.proxy); }
    log::end();
}

fn cause_of_fault(f: http::Fault) -> answer::Cause {
    if f == http::Fault.Length {
        log_response("ERROR", "invalid Content-Length in upstream response", "invalid Content-Length");
        return answer::Cause.BadLength;
    }
    if f == http::Fault.Octet {
        log_response("ERROR", "malformed upstream response header", "forbidden octet in a header field");
        return answer::Cause.BadField;
    }
    return unparseable("malformed response head");
}

fn unparseable(why: const u8[:]) -> answer::Cause {
    log_response("WARN", "unparseable upstream response", why);
    return answer::Cause.BadResponse;
}

// Passes an interim response on, but not to a client of HTTP/1.0.
fn interim(r: const http::Response&) {
    if conn::cur.minor == 0 { return; }
    response::write_bare(r);
    net::give(conn::cur.client, request::out);
    conn::cur.started = true;
    if r.status == 100 { conn::cur.told = true; }
}

// ---- the upload

fn stop_upload() {
    conn::cur.up_stop = true;
    conn::cur.close = true;
    blob::drop(conn::cur.server.out);
}

fn uploading() -> bool {
    !conn::cur.up_stop && (!conn::cur.up_done || net::held(conn::cur.server) > 0)
}

// Uses the next bytes of the content, and gives how many belong to it.
fn feed_up(bytes: const u8[:]) -> i64 {
    conn::cur.up_begun = true;
    if conn::cur.up == http::Framing.Length {
        let n = min(conn::cur.up_left, bytes.len);
        if gathers { request::out.append(bytes[..n]); } else { net::give(conn::cur.server, bytes[..n]); }
        conn::cur.up_left -= n;
        conn::cur.up_done = conn::cur.up_left == 0;
        return n;
    }
    plain.clear();
    framed.clear();
    let used = http::decode(conn::cur.up_parts, bytes, plain);
    http::encode(plain, framed);
    if conn::cur.up_parts.part == http::Part.Bad {
        trouble = answer::Cause.Malformed;
        return used;
    }
    if conn::cur.up_parts.part == http::Part.Done {
        framed.append("0\r\n\r\n");
        conn::cur.up_done = true;
    }
    net::give(conn::cur.server, framed);
    return used;
}

fn upload() -> bool {
    if conn::cur.up_done || conn::cur.up_stop || net::held(conn::cur.server) > 0 { return false; }
    let waiting = blob::len(conn::cur.inbox);
    if waiting > 0 {
        piece.clear();
        blob::read(conn::cur.inbox, 0, min(waiting, net::WIRE), piece);
        blob::skip(conn::cur.inbox, feed_up(piece));
        return true;
    }
    let moved = if conn::cur.up == http::Framing.Length { pipe::relay(conn::cur.flows[0], conn::cur.client, conn::cur.server, conn::cur.up_left) } else { 0 };
    if moved > 0 {
        conn::cur.up_begun = true;
        conn::cur.up_left -= moved;
        conn::cur.up_done = conn::cur.up_left == 0;
        return true;
    }
    let n = net::receive(conn::cur.client, net::WIRE);
    if n >= pipe::GLANCE { conn::cur.flows[0].bulk = true; }
    if n > 0 {
        let used = feed_up(net::wire[..n]);
        blob::append(conn::cur.inbox, net::wire[used..n]);
        return true;
    }
    if n < 0 {
        // The content is cut, and the server has to see that.
        stop_upload();
        net::end(conn::cur.server);
    }
    return false;
}

// ---- the download

fn broken() { conn::cur.mode = conn::Mode.Cut; }

fn on_head() {
    var r = http::Response { .. };
    let fault = http::read_response(request::text, conn::cur.method == http::Method.Head, false, r);
    if fault != http::Fault.None { trouble = cause_of_fault(fault); return; }
    if r.status < 200 { interim(r); return; }
    if r.status == 407 && !conn::cur.direct {
        if conn::cur.serial > 0 { ticket::judge(true, false); }
        trouble = answer::Cause.Challenged;
        return;
    }
    conn::cur.known = !conn::cur.direct;
    if r.both { response::log_conflict(); }
    let unasked = conn::cur.expects && !conn::cur.up_begun && !conn::cur.told;
    if uploading() && (r.status >= 400 || unasked) { stop_upload(); }
    begin(r, false);
}

// An answer that begins like the last one is passed on without the parser.
fn recall(n: i64) -> bool {
    if conn::cur.close || client::stop_at > 0 || uploading() { return false; }
    var r = http::Response { .. };
    let used = response::recall(net::wire[..n], r);
    if used == 0 { return false; }
    expect_head();
    conn::cur.down_since = net::now;
    conn::cur.known = !conn::cur.direct;
    ready(r, r.body);
    var at = used;
    if conn::cur.stage == conn::Stage.Body && at < n {
        gathers = true;
        at += feed_down(net::wire[at..n]);
        gathers = false;
    }
    blob::append(conn::cur.back, net::wire[at..n]);
    net::give(conn::cur.client, request::out);
    return true;
}

fn ready(r: const http::Response&, to: http::Framing) {
    conn::cur.down = r.body;
    conn::cur.down_left = max(r.length, 0);
    conn::cur.flows[1] = conn::Flow { pipe: -1, bulk: r.length > net::WIRE, .. };
    conn::cur.down_parts = http::Chunks { .. };
    conn::cur.pauses = 0;
    conn::cur.dry = 0;
    conn::cur.server_close = r.close;
    conn::cur.down_to = to;
    conn::cur.started = true;
    conn::cur.stage = if r.body == http::Framing.None { conn::Stage.Done } else { conn::Stage.Body };
}

// Passes the final head on and gets ready for the content.
fn begin(r: const http::Response&, connect: bool) {
    let to = if r.body == http::Framing.Chunked && conn::cur.minor == 0 { http::Framing.Close }
        else if r.body == http::Framing.Close && connect && conn::cur.minor > 0 { http::Framing.Chunked }
        else { r.body };
    ready(r, to);
    if to == http::Framing.Close || r.close || client::stop_at > 0 { conn::cur.close = true; }
    response::write(r, to, conn::cur.close, connect);
    if !connect && !conn::cur.close && !r.both { response::keep(r); }
    let waiting = blob::len(conn::cur.back);
    if conn::cur.stage == conn::Stage.Body && waiting > 0 && waiting <= GATHERED {
        gathers = true;
        feed_waiting(waiting);
        gathers = false;
    }
    net::give(conn::cur.client, request::out);
}

fn say(bytes: const u8[:]) {
    if gathers { request::out.append(bytes); } else { net::give(conn::cur.client, bytes); }
}

// Uses the next n bytes that came with a head.
fn feed_waiting(n: i64) {
    piece.clear();
    blob::read(conn::cur.back, 0, n, piece);
    let used = feed_down(piece);
    // Dropped with the connection, if feeding it has ended the exchange.
    blob::skip(conn::cur.back, used);
}

fn end_content() {
    if conn::cur.down_to == http::Framing.Chunked { say("0\r\n\r\n"); }
    conn::cur.stage = conn::Stage.Done;
}

fn pass(content: const u8[:]) {
    if conn::cur.down_to != http::Framing.Chunked { say(content); return; }
    framed.clear();
    http::encode(content, framed);
    say(framed);
}

fn feed_down(bytes: const u8[:]) -> i64 {
    if conn::cur.down == http::Framing.Close { pass(bytes); return bytes.len; }
    if conn::cur.down == http::Framing.Length {
        let n = min(conn::cur.down_left, bytes.len);
        pass(bytes[..n]);
        conn::cur.down_left -= n;
        if conn::cur.down_left == 0 { end_content(); }
        return n;
    }
    plain.clear();
    let used = http::decode(conn::cur.down_parts, bytes, plain);
    pass(plain);
    if conn::cur.down_parts.part == http::Part.Bad { broken(); }
    if conn::cur.down_parts.part == http::Part.Done { end_content(); }
    return used;
}

// Moves content that goes on as it came.
fn relay_down() -> i64 {
    let sized = conn::cur.down == http::Framing.Length;
    if !sized && conn::cur.down_to != http::Framing.Close || conn::cur.down == http::Framing.Chunked { return 0; }
    let n = pipe::relay(conn::cur.flows[1], conn::cur.server, conn::cur.client, if sized { conn::cur.down_left } else { pipe::LARGE });
    if n == 0 { return 0; }
    conn::cur.down_since = net::now;
    if sized {
        conn::cur.down_left -= n;
        if conn::cur.down_left == 0 { end_content(); }
    }
    return n;
}

const QUICK = 1048576;
const NEAR = 5 * 1000000;

// The server's side of the kernel holds little of a large answer until the client has
// taken QUICK within a second. A server that lets the proxy wait twice is far away, and
// it needs a buffer that can grow.
fn pace() {
    if conn::cur.quick || !conn::cur.flows[1].bulk { return; }
    if conn::cur.paced == 0 || net::now > conn::cur.paced + conn::SECOND {
        conn::cur.paced = net::now;
        conn::cur.taken = conn::cur.client.passed;
    }
    if conn::cur.dry > 0 && net::now >= conn::cur.dry + NEAR { conn::cur.pauses += 1; }
    conn::cur.dry = 0;
    conn::cur.quick = conn::cur.pauses == 2 || conn::cur.client.passed >= conn::cur.taken + QUICK;
    net::keep_still(conn::cur.server, !conn::cur.quick);
}

fn download() -> bool {
    if conn::cur.stage == conn::Stage.Head {
        match listen(true) {
            Nothing => { return false; },
            Head => { if conn::cur.stage == conn::Stage.Head { on_head(); } return true; },
            TooLong => { trouble = unparseable("response head too long"); return false; },
            Garbage => { trouble = unparseable("the answer does not begin like HTTP"); return false; },
            End => { trouble = lost(); return false; },
        }
    }
    if conn::cur.stage == conn::Stage.Done { return after_answer(); }
    if net::held(conn::cur.client) > 0 { return false; }
    let waiting = blob::len(conn::cur.back);
    if waiting > 0 { feed_waiting(min(waiting, net::WIRE)); return true; }
    if conn::cur.server.readable { pace(); }
    let moved = relay_down();
    if moved > 0 { return true; }
    let n = net::receive(conn::cur.server, net::WIRE);
    if n >= pipe::GLANCE { conn::cur.flows[1].bulk = true; }
    if n == 0 { if conn::cur.dry == 0 { conn::cur.dry = net::now; } return false; }
    if n < 0 {
        if conn::cur.down == http::Framing.Close && !conn::cur.server.gone { end_content(); } else { broken(); }
        return false;
    }
    conn::cur.down_since = net::now;
    let used = feed_down(net::wire[..n]);
    blob::append(conn::cur.back, net::wire[used..n]);
    return true;
}

// The answer is complete and the upload is not. The server may still read it.
fn after_answer() -> bool {
    if uploading() && net::receive(conn::cur.server, 1) != 0 { stop_upload(); conn::cur.server_close = true; }
    return false;
}

fn finished() -> bool { conn::cur.stage == conn::Stage.Done && !uploading() }

// ---- the clocks

// The wait for the next byte of the answer. It counts only while nothing else is
// under way: no upload, and nothing that the client has not taken.
fn answer_late() -> bool {
    let busy = uploading() || net::held(conn::cur.client) > 0;
    // What was held may have left before this step, so the end of it counts too.
    if busy || conn::cur.busy { conn::cur.down_since = net::now; }
    conn::cur.busy = busy;
    if busy { return false; }
    if config::v.response == 0 { return false; }
    let until = max(conn::cur.down_since, conn::cur.server.part) + config::v.response;
    conn::cur.limit = conn::earlier(conn::cur.limit, until);
    conn::hurry(until - config::v.response, until);
    return net::now >= until;
}

const PAUSE = 5 * conn::SECOND;

// After a stopped upload the server learns of the end when its answer pauses,
// unless only the end of the connection ends that answer (HTTP-18).
fn end_stopped_upload() {
    if !conn::cur.up_stop || conn::cur.server.shut || conn::cur.stage != conn::Stage.Body
        || conn::cur.down == http::Framing.Close { return; }
    let r = config::v.response;
    let until = conn::cur.down_since + (if r > 0 && r < 2 * PAUSE { r / 2 } else { PAUSE });
    if net::now >= until { net::end(conn::cur.server); return; }
    conn::cur.limit = conn::earlier(conn::cur.limit, until);
}

// A client that takes nothing of a refusal is given up after F (TUNNEL-9).
fn refusal_stuck() -> bool {
    if conn::cur.mode != conn::Mode.Refusal || net::held(conn::cur.client) == 0 {
        conn::cur.flows[1].since = net::now;
        return false;
    }
    if conn::cur.client.passed != conn::cur.marks[1] {
        conn::cur.marks[1] = conn::cur.client.passed;
        conn::cur.flows[1].since = net::now;
    }
    let until = conn::cur.flows[1].since + conn::DRAIN;
    conn::cur.limit = conn::earlier(conn::cur.limit, until);
    return net::now >= until;
}

// Moves what can be moved now. True when the exchange is over.
fn advance() -> bool {
    trouble = answer::Cause.None;
    for round in ROUNDS {
        if conn::client_gone() { trouble = answer::Cause.ClientGone; return true; }
        let up = upload();
        let down = if trouble == answer::Cause.None { download() } else { false };
        if trouble != answer::Cause.None || conn::cur.mode == conn::Mode.Cut || finished() { return true; }
        if !up && !down { break; }
        if round == ROUNDS - 1 { conn::cur.again = true; }
    }
    end_stopped_upload();
    if refusal_stuck() { conn::reset_client(); broken(); return true; }
    if answer_late() {
        if conn::cur.stage == conn::Stage.Head { trouble = answer::Cause.ReadTimeout; } else { broken(); }
        return true;
    }
    return false;
}

coro fn relay() -> answer::Cause {
    conn::cur.down_since = net::now;
    loop {
        if advance() { return trouble; }
        yield;
    }
}

// ---- plain requests

fn set_peer() {
    if conn::cur.direct { blob::refill(conn::cur.peer, str(conn::host(), ":", conn::cur.port)); } else { blob::drop(conn::cur.peer); }
}

// The kept connection leads to the right host, and nothing has come on it.
fn fits() -> bool {
    net::doubt(conn::cur.server);
    client::watch_server();
    if conn::cur.server.fd < 0 || conn::cur.server.gone || conn::cur.server.aborted { return false; }
    if blob::len(conn::cur.back) > 0 || conn::cur.known == conn::cur.direct { return false; }
    return !conn::cur.direct || str(conn::host(), ":", conn::cur.port) == blob::text(conn::cur.peer);
}

// Sends the head in request::out, and with it the start of a sized upload that came with it.
fn send() {
    let waiting = blob::len(conn::cur.inbox);
    if conn::cur.up == http::Framing.Length && !conn::cur.up_done && waiting > 0 && waiting <= GATHERED {
        gathers = true;
        piece.clear();
        blob::read_all(conn::cur.inbox, piece);
        blob::skip(conn::cur.inbox, feed_up(piece));
        gathers = false;
    }
    net::give(conn::cur.server, request::out);
}

// Sends the head, and a token when the upstream proxy needs one.
fn send_head(with_token: bool) -> bool {
    request::out.clear();
    blob::read_all(conn::cur.head, request::out);
    if with_token {
        request::out.append("Proxy-Authorization: ");
        if !ticket::write(request::out) { return false; }
        request::out.append("\r\n");
    }
    request::out.append("\r\n");
    send();
    return true;
}

fn log_dial(c: answer::Cause) {
    let timeout = c == answer::Cause.ConnectTimeout || c == answer::Cause.DnsTimeout;
    let message = if !conn::cur.direct { "failed to connect to proxy" }
        else if timeout { "noproxy direct dial timeout" } else { "noproxy direct dial failed" };
    log::begin(if timeout { "WARN" } else { "ERROR" }, message);
    log::text("error", dial::detail);
    log::text("error_type", answer::text(c).error);
    log::text("client_addr", conn::address());
    if conn::cur.direct {
        log::text("target", str(conn::host(), ":", conn::cur.port));
        log::text("path", if conn::cur.method == http::Method.Connect { "CONNECT" } else { "HTTP" });
    } else {
        log::text("upstream_addr", config::v.proxy);
    }
    log::end();
}

fn log_token(c: answer::Cause) {
    log::begin("ERROR", "failed to get SPNEGO token");
    log::text("error", ticket::detail);
    log::text("error_type", answer::text(c).error);
    log::text("client_addr", conn::address());
    log::text("upstream_addr", config::v.proxy);
    log::text("method", conn::cur.name);
    log::text("host", conn::host());
    log::end();
}

fn log_forward(c: answer::Cause) {
    log::begin("WARN", "failed to forward request");
    log::text("error", answer::text(c).message);
    log::text("error_type", answer::text(c).error);
    log::text("from", conn::address());
    if conn::cur.direct { log::text("to", str(conn::host(), ":", conn::cur.port)); }
    else { log::text("to", config::v.proxy); }
    log::end();
}

fn quiet(c: answer::Cause) -> bool {
    return any([answer::Cause.ClientGone, answer::Cause.BadLength, answer::Cause.BadField,
                answer::Cause.BadResponse]) { it == c };
}

// Keeps the connection to the server for the next request, if all allows it.
fn settle() {
    let clean = conn::cur.mode != conn::Mode.Cut && !conn::cur.server_close && conn::cur.up_done && !conn::cur.up_stop
        && !conn::cur.close && blob::len(conn::cur.back) == 0;
    if !clean { conn::close_server(); }
}

coro fn connected() -> answer::Cause {
    conn::cur.serial = 0;
    if fits() {
        request::out.append("\r\n");
        send();
        return answer::Cause.None;
    }
    blob::set(conn::cur.head, request::out);
    conn::close_server();
    if !conn::cur.direct {
        let c = ticket::credential();
        if c != answer::Cause.None {
            if c != answer::Cause.ClientGone { log_token(c); }
            return c;
        }
    }
    let d = dial::dial();
    if d != answer::Cause.None {
        if d != answer::Cause.ClientGone { log_dial(d); }
        return d;
    }
    set_peer();
    if !send_head(!conn::cur.direct) { log_token(answer::Cause.TokenOther); return answer::Cause.TokenOther; }
    return answer::Cause.None;
}

coro fn forward() {
    expect_head();
    var c = connected();
    if c == answer::Cause.None {
        blob::drop(conn::cur.head);
        c = relay();
        if !quiet(c) && c != answer::Cause.None { log_forward(c); }
    }
    blob::drop(conn::cur.head);
    if c != answer::Cause.None {
        conn::close_server();
        client::refuse(c);
        return;
    }
    settle();
}
