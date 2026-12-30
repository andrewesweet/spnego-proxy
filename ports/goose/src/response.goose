// What the proxy does with a response head. The head that was read is in
// request::text, and the one for the client goes into request::out.
import std;
import http;
import conn;
import clock;
import answer;
import request;
import log;
import pattern;
namespace response;

fn begin(status: i64, reason: const u8[:]) {
    request::out.clear();
    request::out.append(str("HTTP/1.1 ", status, " "));
    request::out.append(if reason.len > 0 { reason } else { answer::reason(status) });
    request::out.append("\r\n");
}

// The fields that belong to the client. What frames the content is written anew.
fn fields(r: const http::Response&) {
    http::drop_hop(request::text);
    http::drop_named(http::Name.ProxyAuthenticate);
    http::drop_named(http::Name.ProxyAuthenticationInfo);
    let dated = http::first_named(http::Name.Date) >= 0;
    request::via(r.minor);
    own_date = if dated { -1 } else { request::out.len + "Date: ".len };
    if !dated { request::field("Date", clock::date()); }
}

// Where the date of the proxy's own stands in the head for the client, -1 for none.
var own_date: i64 = -1;

// ---- responses like the last one

struct Shape { form: pattern::Form, r: http::Response, head_only: bool }

var shapes: Shape[>..] = [];

// Keeps a final response that leaves both connections open. A 407 is for the proxy itself.
fn keep(r: const http::Response&) {
    if r.status == 407 { return; }
    let k = conn::header.running as i64 % request::SHAPES;
    while shapes.len <= k { shapes.push(Shape { .. }); }
    if !pattern::learn(shapes[k].form, request::text, request::out, own_date) { return; }
    shapes[k].r = r;
    shapes[k].head_only = conn::cur.method == http::Method.Head;
}

// Writes the head for the client if the bytes begin with a head like the last one. Gives
// the bytes of that head, 0 if it needs the parser.
fn recall(bytes: const u8[:], r: http::Response&) -> i64 {
    let k = conn::header.running as i64 % request::SHAPES;
    if k >= shapes.len || shapes[k].head_only != (conn::cur.method == http::Method.Head) { return 0; }
    let n = pattern::fits(shapes[k].form, bytes);
    if n < 0 { return 0; }
    shapes[k].form.fails = 0;
    r = shapes[k].r;
    r.length = pattern::length(shapes[k].form, bytes, r.length);
    pattern::fill(shapes[k].form, bytes, request::out);
    return n;
}

// An interim response, or the 2xx that begins a tunnel.
fn write_bare(r: const http::Response&) {
    begin(r.status, http::of(request::text, r.reason));
    fields(r);
    request::rest();
    request::out.append("\r\n");
}

// A final response. to is the framing of its content towards the client.
fn write(r: const http::Response&, to: http::Framing, close: bool, connect: bool) {
    pattern::start();
    begin(r.status, http::of(request::text, r.reason));
    if close { request::field("Connection", "close"); }
    fields(r);
    if connect {
        var own: u8[..48] = [];
        format(own, "spnego-proxy; received-status=", r.status);
        request::listed(http::Name.ProxyStatus, "Proxy-Status", own);
    }
    request::rest();
    if to == http::Framing.Chunked { request::field("Transfer-Encoding", "chunked"); }
    else if r.length >= 0 && r.status != 204 && !r.both {
        request::length_field(r.length);
    }
    request::out.append("\r\n");
}

fn log_conflict() {
    let te = http::first_named(http::Name.TransferEncoding);
    let cl = http::first_named(http::Name.ContentLength);
    if te < 0 || cl < 0 { return; }
    log::begin("WARN", "TE/CL conflict resolved");
    log::text("direction", "response");
    log::text("action", "removed Content-Length");
    log::text("transfer_encoding", http::of(request::text, http::fields[te].value));
    log::text("content_length", http::of(request::text, http::fields[cl].value));
    log::end();
}
