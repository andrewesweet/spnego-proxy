// What the proxy does with a response head. The head that was read is in
// request::text, and the one for the client goes into request::out.
import std;
import http;
import conn;
import clock;
import answer;
import request;
import log;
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
    http::drop_named(request::text, "proxy-authenticate");
    http::drop_named(request::text, "proxy-authentication-info");
    let dated = http::first_named(request::text, "date") >= 0;
    request::via(r.minor);
    if !dated { request::field("Date", clock::date()); }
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
    begin(r.status, http::of(request::text, r.reason));
    if close { request::field("Connection", "close"); }
    fields(r);
    if connect {
        var own: u8[..48] = [];
        format(own, "spnego-proxy; received-status=", r.status);
        request::listed("Proxy-Status", own);
    }
    request::rest();
    if to == http::Framing.Chunked { request::field("Transfer-Encoding", "chunked"); }
    else if r.length >= 0 && r.status != 204 && !r.both {
        request::out.append(str("Content-Length: ", r.length, "\r\n"));
    }
    request::out.append("\r\n");
}

fn log_conflict() {
    let te = http::first_named(request::text, "transfer-encoding");
    let cl = http::first_named(request::text, "content-length");
    if te < 0 || cl < 0 { return; }
    log::begin("WARN", "conflicting Transfer-Encoding and Content-Length");
    log::text("direction", "response");
    log::text("action", "removed Content-Length");
    log::text("transfer_encoding", http::of(request::text, http::fields[te].value));
    log::text("content_length", http::of(request::text, http::fields[cl].value));
    log::end();
}
