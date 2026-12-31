// What the proxy does with a request head: whom it goes to, and in which form.
import std;
import os;
import http;
import conn;
import blob;
import sys;
import rules;
import answer;
import config;
import log;
import pattern;
namespace request;

enum Next { Refuse, Reply, Connect, Forward }

// The head that was read, and the one that is written.
var text:      u8[>..<] = [];
var out:       u8[>..<] = [];
var pseudonym: u8[..32] = "";

fn field(name: const u8[:], value: const u8[:]) {
    out.append(name);
    out.append(": ");
    out.append(value);
    out.append("\r\n");
}

// Writes all values of a list field in one line, with the proxy's own after them.
fn listed(kind: http::Name, name: const u8[:], own: const u8[:]) {
    out.append(name);
    out.append(": ");
    for f in http::fields {
        if f.dropped || f.value.to == f.value.from || f.kind != kind { continue; }
        out.append(http::of(text, f.value));
        out.append(", ");
    }
    out.append(own);
    out.append("\r\n");
    http::drop_named(kind);
}

fn rest() {
    for f in http::fields {
        if !f.dropped { field(http::of(text, f.name), http::of(text, f.value)); }
        pattern::note_field(f, if f.dropped { -1 } else { out.len - 2 - (f.value.to - f.value.from) });
    }
}

fn length_field(n: i64) {
    out.append(str("Content-Length: ", n));
    pattern::note_length(out.len - str(n).len);
    out.append("\r\n");
}

fn via(minor: u8) {
    var own: u8[..48] = [];
    format(own, "1.", minor, " ", pseudonym);
    listed(http::Name.Via, "Via", own);
}

// The Via field that already names this proxy, -1 for none.
fn loop_at() -> i64 {
    return find_index(http::fields) {
        it.kind == http::Name.Via && find(http::of(text, it.value), pseudonym) >= 0
    };
}

fn note_target(r: const http::Request&) {
    let host, port = http::split_authority(http::of(text, r.authority));
    let bare = if host.len > 2 && host[0] == '[' { host[1..host.len - 1] } else { host };
    var name: u8[..256] = [];
    for c in bare[..min(bare.len, 255)] { name.push(http::lower(c)); }
    blob::refill(conn::cur.host, name);
    conn::cur.port = (if port < 0 { 80 } else { port }) as! i32;
}

fn log_client(level: const u8[:], message: const u8[:]) {
    log::begin(level, message);
    log::text("client_addr", conn::address());
}

fn log_unread(why: const u8[:]) {
    log_client("WARN", "failed to read request");
    log::text("error", why);
    log::text("error_type", "http_request_error");
    log::end();
}

fn log_request() {
    if !log::verbose { return; }
    log_client("DEBUG", "proxy request");
    log::text("method", conn::cur.name);
    log::text("host", conn::host());
    log::end();
}

fn log_bypass(pattern: const u8[:]) {
    log_client("DEBUG", "noproxy bypass");
    log::text("host", conn::host());
    log::text("pattern", pattern);
    log::end();
}

// ---- requests like the last one

struct Shape { form: pattern::Form, r: http::Request, host: u8[..256], port: i32, direct: bool }

// Connections share these, so that they cost the same for a thousand as for one.
const SHAPES = 16;
var shapes: Shape[>..] = [];
// The head for the server is written, and nothing of the request is in text.
var known: bool = false;

fn keep(r: const http::Request&) {
    if config::v.forwarded || config::v.x_forwarded { return; }
    if r.method == http::Method.Connect || r.method == http::Method.Options || r.method == http::Method.Trace { return; }
    let k = conn::header.running as i64 % SHAPES;
    while shapes.len <= k { shapes.push(Shape { .. }); }
    if !pattern::learn(shapes[k].form, text, out, -1) { return; }
    shapes[k].r = r;
    shapes[k].host = blob::text(conn::cur.host)[..];
    shapes[k].port = conn::cur.port;
    shapes[k].direct = conn::cur.direct;
}

// Takes a request that is like the last one from the bytes that a client has sent, and
// gives how many of them it has, 0 if it needs the parser.
fn recall(bytes: const u8[:]) -> i64 {
    let k = conn::header.running as i64 % SHAPES;
    if k >= shapes.len { return 0; }
    let n = pattern::fits(shapes[k].form, bytes);
    if n < 0 { return 0; }
    known = true;
    shapes[k].form.fails = 0;
    var r = shapes[k].r;
    r.length = pattern::length(shapes[k].form, bytes, r.length);
    begin(r, http::of(bytes, r.name));
    conn::cur.close = false;
    blob::refill(conn::cur.host, shapes[k].host);
    conn::cur.port = shapes[k].port;
    conn::cur.direct = shapes[k].direct;
    log_request();
    if conn::cur.direct && log::verbose { log_bypass(rules::bypass(conn::host())); }
    pattern::fill(shapes[k].form, bytes, out);
    return n;
}

fn begin(r: const http::Request&, name: const u8[:]) {
    conn::cur.method = r.method;
    conn::cur.minor = r.minor;
    conn::cur.name = name[..min(name.len, 24)];
    conn::cur.expects = r.expects;
    conn::cur.up = r.body;
    conn::cur.up_left = max(r.length, 0);
    conn::cur.flows[0] = conn::Flow { pipe: -1, bulk: r.length > net::WIRE, .. };
    conn::cur.up_parts = http::Chunks { .. };
    conn::cur.up_done = r.body == http::Framing.None;
    conn::cur.up_stop = false;
    conn::cur.up_begun = false;
}

// Reads the request in text. For Refuse the cause is given too, for Reply the
// answer is in out, and else the head for the server is in the connection.
fn read() -> Next, answer::Cause {
    if known { known = false; return Next.Forward, answer::Cause.None; }
    var r = http::Request { .. };
    let fault = http::read_request(text, r);
    conn::cur.method = r.method;
    conn::cur.minor = r.minor;
    conn::cur.close = r.close || fault != http::Fault.None || r.method == http::Method.Connect;
    if fault != http::Fault.None {
        log_unread(if r.unknown_coding { "unsupported transfer coding" } else { "malformed request head" });
        return Next.Refuse, if r.unknown_coding { answer::Cause.CodingUnknown } else { answer::Cause.Malformed };
    }
    begin(r, http::of(text, r.name));
    note_target(r);
    log_request();
    let k = loop_at();
    if k >= 0 {
        log_client("ERROR", "proxy loop detected");
        log::text("via", http::of(text, http::fields[k].value));
        log::text("pseudonym", pseudonym);
        log::text("method", conn::cur.name);
        log::text("host", conn::host());
        log::end();
        return Next.Refuse, answer::Cause.Loop;
    }
    if r.method == http::Method.Connect && !rules::may_connect(conn::cur.port) {
        log_client("WARN", "CONNECT port not allowed");
        log::text("host", conn::host());
        log::number("port", conn::cur.port);
        log::end();
        return Next.Refuse, answer::Cause.PortDenied;
    }
    var hops: u8[>..] = [];
    let limited = r.method == http::Method.Options || r.method == http::Method.Trace;
    let at = if limited { http::first_named(http::Name.MaxForwards) } else { -1 };
    if at >= 0 {
        let value = http::of(text, http::fields[at].value);
        let signed = value.len > 0 && (value[0] == '-' || value[0] == '+');
        let digits = if signed { value[1..] } else { value };
        let number = http::is_digits(digits);
        if number && (value[0] == '-' || all(digits) { it == '0' }) {
            conn::cur.close = true;
            if r.method == http::Method.Trace { reflect(r); } else { options(); }
            return Next.Reply, answer::Cause.None;
        }
        if number { hops = one_less(digits); }
    }
    let pattern = rules::bypass(conn::host());
    conn::cur.direct = pattern.len > 0;
    if conn::cur.direct && log::verbose { log_bypass(pattern); }
    write(r, hops);
    if r.method == http::Method.Connect { blob::set(conn::cur.head, out); return Next.Connect, answer::Cause.None; }
    if hops.len == 0 && !conn::cur.close { keep(r); }
    return Next.Forward, answer::Cause.None;
}

// A decimal number above zero, which may have more digits than an integer holds.
fn one_less(digits: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(digits);
    var k = out.len - 1;
    while out[k] == '0' { out[k] = '9'; k -= 1; }
    out[k] -= 1;
    let zeros = find_index(out) { it != '0' };
    let from = if zeros < 0 { out.len - 1 } else { zeros };
    return str(out[from..]);
}

fn options() {
    out.clear();
    out.append("HTTP/1.1 200 OK\r\nAllow: GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS, TRACE, CONNECT\r\n");
    out.append("Connection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 0\r\n\r\n");
}

let PRIVATE = ["auth", "cookie", "token", "secret", "password", "session", "key", "jwt", "signature"];

fn is_private(name: const u8[:]) -> bool {
    var small: u8[>..] = [];
    for c in name { small.push(http::lower(c)); }
    return any(PRIVATE) { find(small, it) >= 0 };
}

// The answer to a TRACE that ends here (HTTP-13).
fn reflect(r: const http::Request&) {
    var echo: u8[>..] = [];
    let line, first = http::line_at(text, 0);
    echo.append(text[..r.userinfo.from]);
    echo.append(text[r.userinfo.to..first]);
    for f in http::fields {
        let whole, next = http::line_at(text, f.line);
        if !is_private(http::of(text, f.name)) { echo.append(text[f.line..next]); }
    }
    echo.append("\r\n");
    out.clear();
    out.append(str("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: message/http\r\nContent-Length: ", echo.len, "\r\n\r\n"));
    out.append(echo);
}

// Writes the head for the server without a token and without the empty line.
fn write(r: const http::Request&, hops: const u8[:]) {
    let authority = http::of(text, r.authority);
    let path = http::of(text, r.path);
    let connect = r.method == http::Method.Connect;
    let options = r.method == http::Method.Options;
    pattern::start();
    out.clear();
    out.append(http::of(text, r.name));
    out.push(' ');
    if connect {
        out.append(authority);
    } else if conn::cur.direct {
        if path.len == 0 { out.push(if options { '*' } else { '/' }); }
        else if path[0] == '?' { out.push('/'); }
        out.append(path);
    } else {
        out.append("http://");
        out.append(authority);
        if path != "*" { out.append(path); }
    }
    if path.len > 0 && path[0] == '/' {
        pattern::note(http::Range { r.path.from + 1, r.path.to }, out.len - path.len + 1, pattern::Rule.Path);
    }
    out.append(" HTTP/1.1\r\n");
    field("Host", authority);
    http::drop_hop(text);
    http::drop_named(http::Name.Host);
    http::drop_named(http::Name.ProxyAuthorization);
    if hops.len > 0 {
        http::drop_named(http::Name.MaxForwards);
        field("Max-Forwards", hops);
    }
    via(r.minor);
    if !conn::cur.direct { forwarding(r, authority); }
    rest();
    if r.body == http::Framing.Chunked { field("Transfer-Encoding", "chunked"); }
    else if r.length >= 0 && !connect { length_field(r.length); }
}

fn forwarding(r: const http::Request&, authority: const u8[:]) {
    if config::v.x_forwarded {
        var client: u8[..64] = [];
        sys::host_text(conn::cur.from, client);
        listed(http::Name.ForwardedFor, "X-Forwarded-For", client);
        http::drop_named(http::Name.ForwardedProto);
        http::drop_named(http::Name.ForwardedHost);
        field("X-Forwarded-Proto", "http");
        field("X-Forwarded-Host", authority);
    }
    if config::v.forwarded {
        var own: u8[..48] = [];
        format(own, "for=_");
        format_uint(own, random_seed() & 0xffffffff, 16, 8, '0');
        format(own, ";proto=http");
        listed(http::Name.Forwarded, "Forwarded", own);
    }
}
