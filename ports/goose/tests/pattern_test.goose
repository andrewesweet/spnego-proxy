// The short way of a head that is like the last one, against the parser: random heads of
// one family after another, some of them damaged. Both ways have to agree on every byte
// and every fact, and most heads have to take the short way.
import std;
import http;
import conn;
import blob;
import request;
import response;
import pattern;

const FAMILIES = 4000;
const HEADS = 24;

var dice = rng { 20261231 };
fn roll(n: i64) -> i64 { rand_int(dice, n) }

let NAMES = ["Accept", "User-Agent", "Cookie", "X-A", "traceparent", "Referer", "Date", "Authorization", "Via", "Keep-Alive", "Te", "Expect",
             "X-Forwarded-For", "Proxy-Status", "Proxy-Authorization", "Max-Forwards", "Upgrade", "Trailer"];
let VALUES = ["", "a", "*/*", "x-a", "text/html, a;q=0.5", "a b\tc", "\x80\xff", "100-continue", "0123456789abcdef0123456789abcdef", "1.1 other", "close"];
let PATHS = ["/", "/a", "/a?b=c#d", "/%41/..//b", "/\x80", "/a b", "*", "?a", "", "/bytes/1024?seed=1", "http://b.test/"];
let NUMBERS = ["0", "1", "17", "1024", "65536", "65537", "007", "+5", "5, 5", "999999999999999", "1000000000000000", "99999999999999999999", "", "5a", "-1"];
let DAMAGE = ["\r", "\n", "\r\n", "\0", " ", "\t", "\x7f", "\x80", ",", ":", "/", "?", "#", "@", "a", "7", "\r\n\r\n", "\r\nContent-Length: 9", "\n\n"];

// What one family has in common, and what differs from head to head.
struct Line { name: i64, value: i64, moves: bool }
var lines:    Line[..8] = [];
var target:   i64       = 0;
var absolute: bool      = false;
var sized:    bool      = false;

fn new_family() {
    lines.clear();
    for k in roll(7) { lines.push(Line { roll(NAMES.len), roll(VALUES.len), roll(3) == 0 }); }
    target = roll(PATHS.len);
    absolute = roll(2) == 0;
    sized = roll(3) == 0;
}

fn finish_head(head: u8[>..]&, before: i64) {
    for l, i in lines {
        if i == before && sized { head.append(str("Content-Length: ", NUMBERS[if roll(4) > 0 { 1 + roll(4) } else { roll(NUMBERS.len) }], "\r\n")); }
        head.append(str(NAMES[l.name], ": ", VALUES[if l.moves { roll(VALUES.len) } else { l.value }], if roll(40) == 0 { " " } else { "" }, "\r\n"));
    }
    if roll(60) == 0 { head.append("Connection: x-a\r\n"); }
    head.append("\r\n");
}

// Changes some heads in one place, and puts bytes behind them.
fn damaged(head: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    let at = if roll(8) == 0 { roll(head.len) } else { head.len };
    out.append(head[..at]);
    if at < head.len { out.append(DAMAGE[roll(DAMAGE.len)]); out.append(head[at + roll(2)..]); }
    if roll(3) == 0 { out.append("GET / HTTP/1.1\r\n\r\n"[..roll(18)]); }
    return out;
}

// The length of the head at the start, by the scan that the parser is used with.
fn head_length(bytes: const u8[:], strict: bool) -> i64 {
    var s = http::Scan { .. };
    let seen, used = http::scan(s, bytes, strict);
    return if seen == http::Seen.Whole && s.lead == 0 { used } else { -1 };
}

fn request_facts() -> u8[>..] {
    str(conn::cur.method, " ", conn::cur.minor, " ", conn::cur.close, " ", conn::cur.name, " ", conn::cur.expects, " ", conn::cur.up, " ",
        conn::cur.up_left, " ", conn::cur.up_done, " ", conn::cur.flows[0].bulk, " ", conn::host(), " ", conn::cur.port, " ", conn::cur.direct, "\n", request::out)
}

fn response_facts(r: const http::Response&) -> u8[>..] {
    str(r.status, " ", r.minor, " ", r.body, " ", r.length, " ", r.close, " ", r.both, "\n", request::out)
}

fn check(kind: const u8[:], bytes: const u8[:], short: const u8[:], long: const u8[:], used: i64, whole: i64) {
    if used == whole && short == long { return; }
    abort(str(bytes, "\n--- short\n", short, "\n--- long\n", long, "\nthe short way of a ", kind, " differs: ", used, " and ", whole, " bytes"));
}

// One request: gives whether it took the short way. The parser learns in slot 1 when it
// only checks, so that it leaves the pattern in slot 0 as it was.
fn ask(bytes: const u8[:]) -> bool {
    conn::cur = conn::fresh();
    conn::header.running = 0;
    let used = request::recall(bytes);
    let short: u8[>..] = if used > 0 { request_facts() } else { "" };
    request::known = false;
    if used > 0 { conn::header.running = 1; }
    let whole = head_length(bytes, true);
    var long: u8[>..] = [];
    if whole > 0 {
        request::text.clear();
        request::text.append(bytes[..whole]);
        conn::cur = conn::fresh();
        let next, cause = request::read();
        if next == request::Next.Forward { long.append(request_facts()); }
    }
    if used > 0 { check("request", bytes, short, long, used, if long.len > 0 { whole } else { -1 }); }
    return used > 0;
}

fn answer(bytes: const u8[:]) -> bool {
    conn::header.running = 0;
    var r = http::Response { .. };
    let used = response::recall(bytes, r);
    let short: u8[>..] = if used > 0 { response_facts(r) } else { "" };
    if used > 0 { conn::header.running = 1; }
    let whole = head_length(bytes, false);
    var long: u8[>..] = [];
    if whole > 0 {
        request::text.clear();
        request::text.append(bytes[..whole]);
        let fault = http::read_response(request::text, conn::cur.method == http::Method.Head, false, r);
        if fault == http::Fault.None && r.status >= 200 && !r.close {
            response::write(r, r.body, false, false);
            if r.status != 407 { long.append(response_facts(r)); }
            if !r.both { response::keep(r); }
        }
    }
    if used > 0 { check("response", bytes, short, long, used, if long.len > 0 { whole } else { -1 }); }
    return used > 0;
}

fn test_requests() {
    var short = 0;
    var paths = 0;
    var values = 0;
    var lengths = 0;
    for family in FAMILIES {
        new_family();
        let method = ["GET", "POST", "HEAD", "PUT"][roll(4)];
        let place = if lines.len > 0 { roll(lines.len) } else { 0 };
        for k in HEADS {
            let path = PATHS[if roll(5) == 0 { roll(PATHS.len) } else { target }];
            var head = str(method, " ", if absolute { "http://a.test" } else { "" }, path, " HTTP/1.1\r\nHost: a.test\r\n");
            finish_head(head, place);
            if ask(damaged(head)) {
                short += 1;
                paths += count(request::shapes[0].form.gaps) { it.rule == pattern::Rule.Path };
                values += count(request::shapes[0].form.gaps) { it.rule == pattern::Rule.Value };
                lengths += count(request::shapes[0].form.gaps) { it.rule == pattern::Rule.Length };
            }
        }
    }
    assert(paths > 500 && values > 500 && lengths > 500);
    assert(short > FAMILIES * HEADS / 10);
    print("ok requests: ", FAMILIES * HEADS, " heads, ", short, " the short way");
}

fn test_responses() {
    var short = 0;
    var dated = 0;
    for family in FAMILIES {
        new_family();
        let status = ["200 OK", "404 Not Found", "204 No Content", "304 Not Modified", "407 No", "200", "599 "][roll(7)];
        conn::cur = conn::fresh();
        conn::cur.method = if roll(4) == 0 { http::Method.Head } else { http::Method.Other };
        let place = if lines.len > 0 { roll(lines.len) } else { 0 };
        let chunked = !sized && roll(2) == 0;
        for k in HEADS {
            var head = str("HTTP/1.1 ", status, "\r\n", if chunked { "Transfer-Encoding: chunked\r\n" } else { "" });
            finish_head(head, place);
            if answer(damaged(head)) {
                short += 1;
                if response::shapes[0].form.dated >= 0 { dated += 1; }
            }
        }
    }
    assert(short > FAMILIES * HEADS / 10 && dated > 1000);
    print("ok responses: ", FAMILIES * HEADS, " heads, ", short, " the short way, ", dated, " with a date of the proxy's own");
}

// The second change of a field takes the short way, and so does one of the length.
fn test_gaps() {
    let head = "POST http://a.test/a HTTP/1.1\r\nHost: a.test\r\nX-Id: 1\r\nContent-Length: 5\r\nAccept: x\r\n\r\n";
    let other = "POST http://a.test/bcd HTTP/1.1\r\nHost: a.test\r\nX-Id: 234\r\nContent-Length: 70000\r\nAccept: y\r\n\r\n";
    let third = "POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\nX-Id: \r\nContent-Length: 12\r\nAccept: zzz\r\n\r\n";
    let host = "POST http://a.test/ HTTP/1.1\r\nHost: b.test\r\nX-Id: \r\nContent-Length: 12\r\nAccept: zzz\r\n\r\n";
    request::shapes.push(request::Shape { .. });
    assert(!ask(head) && ask(head) && !ask(other) && ask(third) && ask(head) && ask(other));
    assert(!ask(host) && ask(host) && !ask(third) && ask(other));
    print("ok gaps");
}

fn main() {
    request::pseudonym = "spnego-proxy-test";
    test_gaps();
    test_requests();
    test_responses();
}
