// Property and differential tests of the HTTP parser. Heads and chunked bodies are
// made from fragments that are often wrong, with a fixed seed.
//
// The reference below reads a head in another way: it cuts the text into lines and
// words, and knows only what a strict reader must refuse. The direction that
// matters is checked: what the proxy accepts, the reference accepts too, and both
// see the same method, target, length and framing.
import std;
import os;
import http;

const ROUNDS = 60000;

var dice = rng { 20261229 };
fn roll(n: i64) -> i64 { rand_int(dice, n) }

fn pick(from: const u8[..64][:]) -> const u8[:] { from[roll(from.len)] }

let METHODS: u8[..64][>..] = ["GET", "GET", "POST", "HEAD", "CONNECT", "CONNECT", "OPTIONS", "TRACE", "get", "G@T", "M-SEARCH", ""];
let TARGETS: u8[..64][>..] = ["http://a.test/x?y=1", "http://a.test", "HTTP://A.test:8080/", "a.test:443", "a.test", "a.test:0",
                              "a.test:65536", "a.test:00443", "[::1]:443", "[::1:443", "/p", "*", "http://u:p@a.test/", "http:///x",
                              "http://a.test:x/", "http://a.test/#f", "https://a.test/", "a.test:443/x", "u@a.test:443", "http://[::1]/",
                              "http://a b/", "http://a.test?q"];
let VERSIONS: u8[..64][>..] = ["HTTP/1.1", "HTTP/1.1", "HTTP/1.1", "HTTP/1.0", "HTTP/1.9", "HTTP/2.0", "HTTP/1.", "http/1.1", "HTTP/1.1 "];
let NAMES: u8[..64][>..] = ["Host", "host", "Content-Length", "content-length", "Transfer-Encoding", "Connection", "Expect", "X-A",
                            "X A", "Content-Length ", "", "X-\x01", "Via"];
let VALUES: u8[..64][>..] = ["a.test", "a.test:443", "", "5", "5", "0", "5, 5", "5,6", "+5", "0x5", "05", "5,", "chunked", "Chunked", "gzip",
                             "gzip, chunked", "chunked, gzip", "chunked, chunked", "close", "keep-alive, close", "100-continue",
                             "a.test\x0bb", "a\tb", "caf\xc3\xa9", "99999999999999999999", "b.test, a.test"];
let ENDS: u8[..64][>..] = ["\r\n", "\r\n", "\r\n", "\r\n", "\r\n", "\r\n", "\r\n", "\r\n", "\r\n", "\r\n", "\n", "\r", "\r\r\n"];

fn make_head(out: u8[>..]&) {
    out.clear();
    if roll(12) == 0 { out.append("\r\n"); }
    out.append(pick(METHODS));
    out.append(if roll(30) == 0 { "  " } else { " " });
    out.append(pick(TARGETS));
    out.append(" ");
    out.append(pick(VERSIONS));
    out.append(pick(ENDS));
    if roll(5) > 0 { out.append("Host: a.test\r\n"); }
    for k in roll(4) {
        if roll(40) == 0 { out.append(" "); }
        out.append(pick(NAMES));
        out.append(if roll(20) == 0 { " " } else { ":" });
        out.append(if roll(3) == 0 { "\t " } else { " " });
        out.append(pick(VALUES));
        out.append(pick(ENDS));
    }
    out.append("\r\n");
}

// ---- the reference

struct Verdict { good: bool, method: u8[..64], target: u8[..64], length: i64, chunked: bool, close: bool }

fn small(s: const u8[:]) -> u8[>..] { return map(s) { if it >= 'A' && it <= 'Z' { it + 32 } else { it } }; }

fn name_chars(s: const u8[:]) -> bool {
    let marks = "!#$%&'*+-.^_`|~";
    return s.len > 0 && all(s) { ascii::is_alnum(it) || contains_byte(marks, it) };
}
fn contains_byte(s: const u8[:], b: u8) -> bool { any(s) { it == b } }

fn trim_blank(s: const u8[:]) -> const u8[:] {
    var a = 0;
    var b = s.len;
    while a < b && contains_byte(" \t", s[a]) { a += 1; }
    while a < b && contains_byte(" \t", s[b - 1]) { b -= 1; }
    return s[a..b];
}

fn reference(text: const u8[:]) -> Verdict {
    let no = Verdict { .. };
    var v = Verdict { length: -1, .. };
    // Every line ends with CRLF, and neither CR nor LF is anywhere else.
    var lines: i64[>..] = [0];
    for i in text.len {
        if text[i] == '\n' && (i == 0 || text[i - 1] != '\r') { return no; }
        if text[i] == '\r' && (i + 1 == text.len || text[i + 1] != '\n') { return no; }
        if text[i] == '\n' { lines.push(i + 1); }
    }
    if lines.len < 3 || lines.last() != text.len { return no; }
    let first = text[..lines[1] - 2];
    let method, more, a = split_once(first, ' ');
    let target, version, b = split_once(more, ' ');
    if !a || !b || !name_chars(method) || target.len == 0 { return no; }
    if version.len != 8 || version[..7] != "HTTP/1." || !ascii::is_digit(version[7]) { return no; }
    v.method = method;
    v.target = target;
    v.close = version[7] == '0';
    var hosts = 0;
    var codings = 0;
    for k in 1..lines.len - 1 {
        let line = text[lines[k]..lines[k + 1] - 2];
        if line.len == 0 { if k != lines.len - 2 { return no; } break; }
        let name, raw, has = split_once(line, ':');
        if !has || !name_chars(name) { return no; }
        let value = trim_blank(raw);
        if controls(value) { return no; }
        let key = small(name);
        if key == "host" { hosts += 1; }
        if key == "content-length" {
            each_split(value, ',') {
                let one = trim_blank(it);
                let n, ok = parse_int(one);
                let digits = one.len > 0 && all(one) { ascii::is_digit(it) };
                if !ok || !digits || (v.length >= 0 && v.length != n) { hosts = 9; }
                v.length = n;
            };
        }
        if key == "transfer-encoding" {
            codings += 1;
            v.chunked = true;
            if small(value) != "chunked" { return no; }
        }
        if key == "connection" { each_split(value, ',') { if small(trim_blank(it)) == "close" { v.close = true; } }; }
    }
    if hosts > 1 || (hosts == 0 && version[7] != '0') { return no; }
    if codings > 1 || (v.chunked && (v.length >= 0 || version[7] == '0')) { return no; }
    if method == "CONNECT" && (v.chunked || v.length > 0) { return no; }
    v.good = true;
    return v;
}

// ---- the properties

// Bytes outside of printable ASCII as numbers.
fn repr(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in s { if c >= 32 && c < 127 { out.push(c); } else { format(out, "<", c, ">"); } }
    return out;
}

fn show(text: const u8[:]) { print("head: ", repr(text)); }

// Cutting the input anywhere changes nothing.
fn whole_and_cut(text: const u8[:], strict: bool) -> http::Seen, i64 {
    var one = http::Scan { .. };
    let seen, used = http::scan(one, text, strict);
    var many = http::Scan { .. };
    var at = 0;
    var last = http::Seen.Part;
    while at < text.len && last == http::Seen.Part {
        let n = min(1 + roll(7), text.len - at);
        let s, u = http::scan(many, text[at..at + n], strict);
        last = s;
        at += u;
        if s == http::Seen.Part { assert(u == n); }
    }
    if last != seen || at != used { show(text); abort("a cut changes the end of the head"); }
    return seen, if seen == http::Seen.Whole { one.lead } else { -1 };
}

fn agree(text: const u8[:]) -> bool {
    var r = http::Request { .. };
    let fault = http::read_request(text, r);
    if fault != http::Fault.None { return false; }
    let v = reference(text);
    if !v.good { show(text); abort("accepted what a strict reader refuses"); }
    let same = http::of(text, r.name) == v.method && http::of(text, r.target) == v.target && r.close == v.close
        && (r.body == http::Framing.Chunked) == v.chunked && r.length == v.length;
    if !same { show(text); abort("the two readers differ"); }
    let host, port = http::split_authority(http::of(text, r.authority));
    if host.len == 0 || contains_byte(host, '@') || contains_byte(host, ' ') { show(text); abort("wrong authority"); }
    if r.method == http::Method.Connect && (port < 1 || port > 65535) { show(text); abort("CONNECT without a port"); }
    return true;
}

// The reader in one pass gives up a line, or agrees with the careful one.
fn quick_agrees(text: const u8[:]) -> i64 {
    var n = 0;
    var from = 0;
    while from < text.len {
        let line, next = http::line_at(text, from);
        for request in [true, false] {
            var a = http::Field { .. };
            var b = http::Field { .. };
            let end = http::quick_field(text, from, a);
            if end < 0 { continue; }
            let fault, after = http::field_at(text, from, request, b);
            let same = fault == http::Fault.None && end == after && a.line == b.line && a.name.from == b.name.from
                && a.name.to == b.name.to && a.value.from == b.value.from && a.value.to == b.value.to && a.kind == b.kind;
            if !same { show(text[line.from..next]); abort("the quick reader differs"); }
            n += 1;
        }
        from = next;
    }
    return n;
}

let KNOWN: u8[..64][>..] = ["Connection", "Keep-Alive", "Proxy-Connection", "TE", "Trailer", "Upgrade", "Transfer-Encoding",
                            "Content-Length", "Host", "Expect", "Date", "Via", "Max-Forwards", "Proxy-Authorization",
                            "Proxy-Authenticate", "Proxy-Authentication-Info", "Proxy-Status", "Forwarded", "X-Forwarded-For",
                            "X-Forwarded-Proto", "X-Forwarded-Host"];

// Each name has a kind of its own, in any case of its letters, and no other name has one.
fn test_names() {
    var seen: http::Name[>..] = [];
    for name in KNOWN {
        let kind = http::name_of(name);
        assert(kind != http::Name.Other && !any(seen) { it == kind });
        seen.push(kind);
        assert(http::name_of(small(name)) == kind);
        for i in name.len {
            var other: u8[>..] = str(name);
            other[i] = if other[i] == 'x' { 'y' } else { 'x' };
            if small(other) != small(name) && http::name_of(other) != http::Name.Other { abort(str("a kind for ", other)); }
            assert(http::name_of(name[..i]) == http::Name.Other || i == 0);
        }
    }
}

fn test_heads() {
    var text: u8[>..] = [];
    var whole = 0;
    var good = 0;
    var quick = 0;
    for k in ROUNDS {
        make_head(text);
        quick += quick_agrees(text);
        let seen, lead = whole_and_cut(text, true);
        whole_and_cut(text, false);
        if seen != http::Seen.Whole { continue; }
        whole += 1;
        if agree(text[lead..]) { good += 1; }
    }
    // The generator has to reach both sides.
    assert(good > ROUNDS / 50 && whole - good > ROUNDS / 50 && quick > ROUNDS);
    print("heads: ", ROUNDS, ", whole ", whole, ", accepted ", good, ", lines read in one pass ", quick);
}

// ---- the chunked coding

// Gives the content and how many bytes the body has, -1 for a wrong or cut body.
fn dechunk(s: const u8[:], out: u8[>..]&) -> i64 {
    var at = 0;
    loop {
        let end = find(s[at..], "\r\n");
        if end < 0 { return -1; }
        let line = s[at..at + end];
        let digits = count_hex(line);
        if digits == 0 || (digits < line.len && !contains_byte("; \t", line[digits])) || controls(line) { return -1; }
        var n = 0;
        for c in line[..digits] { n = min(n * 16 + ascii::hex_value(c), 1 << 40); }
        at += end + 2;
        if n == 0 { break; }
        if at + n + 2 > s.len || s[at + n..at + n + 2] != "\r\n" { return -1; }
        out.append(s[at..at + n]);
        at += n + 2;
    }
    loop {
        let end = find(s[at..], "\r\n");
        if end < 0 { return -1; }
        if end == 0 { return at + 2; }
        if !name_chars(s[at..at + 1]) || controls(s[at..at + end]) { return -1; }
        at += end + 2;
    }
}
fn count_hex(s: const u8[:]) -> i64 { let k = find_index(s) { ascii::hex_value(it) < 0 }; return if k < 0 { s.len } else { k }; }
fn controls(s: const u8[:]) -> bool { any(s) { (it < 32 && it != 9) || it == 127 } }

let SIZES: u8[..64][>..] = ["1", "2", "3", "a", "0A", "0", "0", "00", "3;x=1", "2 ", "", "g", "-1", "fffffffffffffffff"];

fn make_body(out: u8[>..]&) {
    out.clear();
    for k in 1 + roll(4) {
        let size = pick(SIZES);
        out.append(size);
        out.append(pick(ENDS));
        var n = 0;
        for c in size[..count_hex(size)] { n = min(n * 16 + ascii::hex_value(c), 20); }
        if n == 0 { break; }
        for j in n { out.push("ab\r\n0"[roll(5)]); }
        out.append(pick(ENDS));
    }
    if roll(4) == 0 { out.append("Trailer: x\r\n"); }
    out.append(pick(ENDS));
    if roll(3) == 0 { out.append("GET"); }
}

fn test_chunks() {
    var body: u8[>..] = [];
    var bad = 0;
    var good = 0;
    for k in ROUNDS {
        make_body(body);
        var c = http::Chunks { .. };
        var got: u8[>..<] = [];
        var at = 0;
        while at < body.len && c.part != http::Part.Bad && c.part != http::Part.Done {
            let n = min(1 + roll(9), body.len - at);
            at += http::decode(c, body[at..at + n], got);
        }
        var want: u8[>..] = [];
        let end = dechunk(body, want);
        let done = c.part == http::Part.Done;
        if done != (end >= 0) || (done && (at != end || got != want)) {
            print("body: ", repr(body), " end ", end, " used ", at, " part ", c.part);
            abort("the chunked coding is read wrongly");
        }
        if done { good += 1; } else { bad += 1; }
    }
    assert(good > ROUNDS / 50 && bad > ROUNDS / 50);
    print("chunked bodies: ", good, " whole, ", bad, " wrong");
}

fn test_round_trip() {
    for k in 2000 {
        var content: u8[>..] = [];
        for j in roll(300) { content.push(roll(256) as! u8); }
        var framed: u8[>..<] = [];
        http::encode(content, framed);
        framed.append("0\r\n\r\n");
        var c = http::Chunks { .. };
        var got: u8[>..<] = [];
        assert(http::decode(c, framed, got) == framed.len && c.part == http::Part.Done);
        assert(got == content);
    }
}

fn main() {
    test_names();
    test_heads();
    test_chunks();
    test_round_trip();
}
