// The lists of -noproxy and -allowed-ips, and the host that a kept connection leads
// to: tables, and then random input against a second reading of the same grammar.
import std;
import os;
import sys;
import http;
import rules;
import request;
import conn;
import exchange;

const ROUNDS = 200000;

var dice = rng { 20261230 };
fn roll(n: i64) -> i64 { rand_int(dice, n) }
fn pick(from: const u8[..64][:]) -> const u8[:] { from[roll(from.len)] }

// ---- the second reading of an address: 16 bytes, IPv4 as ::ffff:a.b.c.d

struct Ip { good: bool, four: bool, b: u8[16] }

fn number(s: const u8[:], base: i64, longest: i64) -> i64 {
    if s.len == 0 || s.len > longest { return -1; }
    var n = 0;
    for c in s {
        let low = http::lower(c);
        let d = if c >= '0' && c <= '9' { (c - '0') as i64 } else if base == 16 && low >= 'a' && low <= 'f' { (low - 'a') as i64 + 10 } else { 99 };
        if d >= base { return -1; }
        n = n * base + d;
    }
    return n;
}

fn four(s: const u8[:]) -> Ip {
    var ip = Ip { four: true, .. };
    ip.b[10] = 255;
    ip.b[11] = 255;
    var k = 0;
    var good = true;
    each_split(s, '.') {
        let n = number(it, 10, 3);
        if n < 0 || n > 255 || k > 3 || (it.len > 1 && it[0] == '0') { good = false; } else { ip.b[12 + k] = n as! u8; }
        k += 1;
    };
    ip.good = good && k == 4;
    return ip;
}

// Groups of one side of the ::, with an IPv4 address as the last two of them.
fn groups(s: const u8[:], last: bool, out: i64[..16]&) -> bool {
    if s.len == 0 { return true; }
    var good = true;
    let pieces = count(s) { it == ':' } + 1;
    var k = 0;
    each_split(s, ':') {
        k += 1;
        let v4 = if last && k == pieces { four(it) } else { Ip { .. } };
        let n = number(it, 16, 4);
        if out.len > 8 { good = false; }
        else if v4.good { out.push((v4.b[12] as i64) << 8 | v4.b[13]); out.push((v4.b[14] as i64) << 8 | v4.b[15]); }
        else if n >= 0 { out.push(n); }
        else { good = false; }
    };
    return good;
}

fn address(s: const u8[:]) -> Ip {
    if position(s, ':') < 0 { return four(s); }
    var left:  i64[..16] = [];
    var right: i64[..16] = [];
    let at = find(s, "::");
    let ok = if at >= 0 { groups(s[..at], false, left) && groups(s[at + 2..], true, right) } else { groups(s, true, left) };
    let n = left.len + right.len;
    if !ok || (at < 0 && n != 8) || (at >= 0 && n > 7) { return Ip { .. }; }
    for k in 8 - n { left.push(0); }
    for g in right { left.push(g); }
    var ip = Ip { good: true, .. };
    for g, i in left { ip.b[2 * i] = (g >> 8) as! u8; ip.b[2 * i + 1] = (g & 255) as! u8; }
    ip.four = all(ip.b[..10]) { it == 0 } && ip.b[10] == 255 && ip.b[11] == 255;
    return ip;
}

// One bit after the other. -1 for a text that is neither an address nor a range.
fn covers(entry: const u8[:], ip: const Ip&) -> i64 {
    let host, digits, range = split_once(entry, '/');
    let net = address(host);
    if !net.good { return -1; }
    let width = if position(host, ':') < 0 { 32 } else { 128 };
    var bits = width;
    if range {
        bits = number(digits, 10, 3);
        if bits < 0 || bits > width || (digits.len > 1 && digits[0] == '0') { return -1; }
    }
    // A range of IPv6 that is wider than all of IPv4 has no IPv4 address in it.
    let whole = bits + 128 - width;
    if ip.four && (!net.four || whole < 96) { return 0; }
    for k in whole {
        if (net.b[k / 8] ^ ip.b[k / 8]) >> (7 - k % 8) & 1 != 0 { return 0; }
    }
    return 1;
}

fn small(s: const u8[:]) -> u8[>..] { return map(s) { http::lower(it) }; }

// The first entry that the host matches, as it stands in the list.
fn bypass(list: const u8[:], host: const u8[:]) -> u8[>..] {
    var first: u8[>..] = [];
    let ip = address(host);
    let name = if ends_with(host, ".") { host[..host.len - 1] } else { host };
    each_split(list, ',') {
        let entry = small(trim(it));
        let in_net = covers(entry, ip);
        var hit = entry == "*";
        if in_net >= 0 { hit = ip.good && in_net == 1; }
        else if entry.len > 0 && !hit {
            let from = if starts_with(entry, "*.") { 1 } else { 0 };
            let base = entry[min(from + 1, entry.len)..];
            if entry[from] == '.' && base.len > 0 {
                let longer = name.len > base.len && ends_with(name, base) && name[name.len - base.len - 1] == '.';
                hit = !ip.good && (name == base || longer);
            } else { hit = name == entry; }
        }
        if hit && first.len == 0 { first.append(trim(it)); }
    };
    return first;
}

// ---- the lists of the proxy

fn matched(list: const u8[:], host: const u8[:]) -> u8[..256] {
    rules::bypasses.clear();
    rules::read_bypasses(list);
    return rules::bypass(host);
}

fn sock(ip: const u8[:]) -> sys::Addr {
    var a = sys::Addr { .. };
    assert(sys::literal(ip, 1, a));
    return a;
}

// 1 for a member, 0 for none, -1 for a list with a wrong entry.
fn allowed(list: const u8[:], ip: const u8[:]) -> i64 {
    rules::allowed.clear();
    let wrong = rules::read_allowed(list);
    if wrong.len > 0 { return -1; }
    let from = sock(ip);
    return if rules::admits(from) { 1 } else { 0 };
}

struct Case { list: u8[..64], host: u8[..64], entry: u8[..64] }

fn test_noproxy() {
    let cases: Case[>..] = [
        Case { "example.com", "example.com", "example.com" }, Case { "example.com", "sub.example.com", "" },
        Case { "example.com", "notexample.com", "" }, Case { "Example.COM", "example.com", "Example.COM" },
        Case { "example.com", "example.com.", "example.com" }, Case { "*.corp.com", "corp.com", "*.corp.com" },
        Case { ".corp.com", "corp.com", ".corp.com" }, Case { "*.corp.com", "nested.foo.corp.com", "*.corp.com" },
        Case { ".corp.com", "foo.corp.com", ".corp.com" }, Case { "*.corp.com", "notcorp.com", "" },
        Case { ".corp.com", "corp.com.evil.com", "" }, Case { "10.0.0.0/8", "10.1.2.3", "10.0.0.0/8" },
        Case { "10.0.0.0/8", "11.0.0.1", "" }, Case { "192.168.0.0/16", "192.168.255.1", "192.168.0.0/16" },
        Case { "192.168.0.0/16", "192.169.0.1", "" }, Case { "10.1.2.3", "10.1.2.3", "10.1.2.3" },
        Case { "::1", "::1", "::1" }, Case { "fd00::/8", "fd12::7", "fd00::/8" }, Case { "fd00::/8", "fe80::1", "" },
        Case { "10.0.0.0/8", "::ffff:10.1.2.3", "10.0.0.0/8" }, Case { "10.0.0.0/8", "10.example.com", "" },
        Case { "*", "anything.test", "*" }, Case { "*", "10.0.0.1", "*" }, Case { "", "a.test", "" },
        Case { " a.test , b.test ", "b.test", "b.test" }, Case { "a.test,,b.test", "b.test", "b.test" },
        Case { "10.0.0.0/33", "10.0.0.1", "" }, Case { "10.0.0.0/33", "10.0.0.0/33", "10.0.0.0/33" },
        Case { "*.Corp.COM", "a.corp.com", "*.Corp.COM" }, Case { "x.test, .Corp.Com ,*", "corp.com", ".Corp.Com" },
        Case { "FD00::/8", "fd12::7", "FD00::/8" }, Case { "*bad", "*bad", "*bad" }, Case { "*bad", "verybad", "" },
    ];
    for c in cases {
        let got = matched(c.list, c.host);
        if got != c.entry { abort(str("-noproxy ", c.list, " with ", c.host, " gives ", got)); }
        if bypass(c.list, c.host) != c.entry { abort(str("the reference: ", c.list, " with ", c.host)); }
    }
    print("ok noproxy table");
}

fn test_allowed() {
    assert(allowed("", "10.0.0.1") == 1 && rules::allowed.len == 0);
    assert(allowed("192.168.1.1", "192.168.1.1") == 1 && rules::allowed.len == 1);
    assert(allowed("192.168.1.0/24", "192.168.1.5") == 1 && rules::allowed.len == 1);
    assert(allowed("192.168.1.0/24, 10.0.0.1", "10.0.0.1") == 1 && rules::allowed.len == 2);
    assert(allowed("192.168.1.0/24, 10.0.0.1", "10.0.0.2") == 0);
    assert(allowed("not-an-ip", "10.0.0.1") == -1 && allowed("10.0.0.1,not-an-ip", "10.0.0.1") == -1);
    assert(allowed("127.0.0.0/8", "::ffff:127.0.0.1") == 1 && allowed("::ffff:127.0.0.1", "127.0.0.1") == 1);
    assert(allowed("::1", "127.0.0.1") == 0 && allowed("::/0", "127.0.0.1") == 0 && allowed("0.0.0.0/0", "::1") == 0);
    print("ok allowed-ips table");
}

let HOSTS: u8[..64][>..] = ["a.test", "b.a.test", "ba.test", "a.test.", "10.1.2.3", "10.255.0.1", "192.168.7.7", "::1", "fd00::1:2",
                            "::ffff:10.1.2.3", "1.2.3", "010.1.2.3", "::", "1:2:3:4:5:6:7:8", "fe80::1.2.3.4", "test"];
let ENTRIES: u8[..64][>..] = ["a.test", "A.Test", "*.a.test", ".a.test", ".test", "*.", ".", "*", "*a", "10.1.2.3", "10.1.2.3/32", "10.0.0.0/8",
                              "10.1.2.3/7", "0.0.0.0/0", "192.168.0.0/16", "10.0.0.0/33", "10.0.0.0/08", "10.0.0.0/", "::1", "::1/128",
                              "fd00::/8", "::/0", "::ffff:10.1.2.3", "::ffff:10.0.0.0/104", "::ffff:0:0/96", "1:2::/33", "010.1.2.3", "1.2.3",
                              "fe80::1.2.3.4/120", ":::", "1::2::3", "", " ", "a.test/8"];
const LETTERS = "abt.:*/0123456789f -";

// Now and then with a letter that is wrong, missing or too many.
fn bent(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(s);
    if roll(4) > 0 || s.len == 0 { return out; }
    let at = roll(s.len);
    match roll(3) {
        0 => { out[at] = LETTERS[roll(LETTERS.len)]; },
        1 => { out.clear(); out.append(s[..at]); out.append(s[at + 1..]); },
        _ => { out.clear(); out.append(s[..at]); out.push(LETTERS[roll(LETTERS.len)]); out.append(s[at..]); },
    }
    return out;
}

fn make_list() -> u8[>..] {
    var out: u8[>..] = [];
    for k in 1 + roll(3) {
        if k > 0 { out.append(if roll(3) == 0 { " ," } else { "," }); }
        out.append(bent(pick(ENTRIES)));
    }
    return out;
}

fn test_random() {
    var hits = 0;
    var members = 0;
    var wrong = 0;
    for round in ROUNDS {
        let list = make_list();
        let host = small(bent(pick(HOSTS)));
        let entry = bypass(list, host);
        if matched(list, host) != entry { abort(str("-noproxy \"", list, "\" with \"", host, "\": want ", entry)); }
        if entry.len > 0 { hits += 1; }
        let ip = address(host);
        if !ip.good { continue; }
        let blank = all(list) { it == ',' || it == ' ' };
        var want = if blank { 1 } else { 0 };
        each_split(list, ',') {
            let entry = trim(it);
            let c = if entry.len > 0 { covers(entry, ip) } else { 0 };
            want = if c < 0 || want < 0 { -1 } else { max(want, c) };
        };
        if allowed(list, host) != want { abort(str("-allowed-ips \"", list, "\" with ", host, ": want ", want)); }
        if want > 0 { members += 1; }
        if want < 0 { wrong += 1; }
    }
    assert(hits > ROUNDS / 20 && members > ROUNDS / 50 && wrong > ROUNDS / 50);
    print("ok noproxy random: ", ROUNDS, " lists, ", hits, " hits");
    print("ok allowed-ips random: ", members, " members, ", wrong, " wrong lists");
}

// ---- the same host

// The host that a kept connection for this target leads to, empty for a refused one.
fn peer_of(target: const u8[:]) -> u8[>..] {
    request::text.clear();
    request::text.append(str("GET ", target, " HTTP/1.1\r\nHost: \t a.test \r\n\r\n"));
    conn::cur = conn::fresh();
    let next, cause = request::read();
    if next != request::Next.Forward { return []; }
    assert(conn::cur.direct);
    exchange::set_peer();
    return blob::text(conn::cur.peer);
}

fn same(a: const u8[:], b: const u8[:]) -> bool {
    let one = peer_of(a);
    let two = peer_of(b);
    return one.len > 0 && one == two;
}

fn test_same_host() {
    matched("*", "x");
    if !same("http://a.test/", "http://A.TEST/") { abort("the case of the host matters"); }
    assert(same("http://example.com/", "http://example.com:80/") && same("http://example.com/a", "http://EXAMPLE.Com/b?c"));
    assert(same("http://[::1]/", "http://[::1]:80/") && same("http://example.com", "HTTP://example.com:80"));
    assert(same("http://[FE80::A]/", "http://[fe80::a]:80/"));
    assert(!same("http://example.com/", "http://example.com:8080/") && !same("http://example.com/", "http://example.org/"));
    assert(!same("http://example.com/", "http://www.example.com/") && !same("http://[::1]/", "http://[::2]/"));
    assert(!same("http://[::1]:80/", "http://[::1]:81/") && !same("http://a.test:80/", "http://a.test:8/"));
    print("ok same host table");
    let names: u8[..64][>..] = ["a.test", "A.TEST", "b.test", "a.tes", "[::1]", "[::2]", "10.0.0.1", "a_b", "x y", "", "a.test.", "[::1", "u@a.test"];
    let ports: u8[..64][>..] = ["", ":80", ":81", ":8080", ":080", ":0", ":65535", ":65536", ":", ":x", ":+80", ":80:80"];
    var equal = 0;
    for round in ROUNDS / 4 {
        let host_a = pick(names);
        let host_b = pick(names);
        let port_a = pick(ports);
        let port_b = pick(ports);
        let one = peer_of(str("http://", host_a, port_a, "/"));
        let two = peer_of(str("http://", host_b, port_b, "/"));
        if one.len == 0 || two.len == 0 { continue; }
        let number_a = if port_a.len < 2 { 80 } else { number(port_a[1..], 10, 5) };
        let number_b = if port_b.len < 2 { 80 } else { number(port_b[1..], 10, 5) };
        let want = small(host_a[find(host_a, "@") + 1..]) == small(host_b[find(host_b, "@") + 1..]) && number_a == number_b;
        if (one == two) != want { abort(str(host_a, port_a, " and ", host_b, port_b, ": want ", want)); }
        if want { equal += 1; }
    }
    assert(equal > 100);
    print("ok same host random: ", equal, " equal pairs");
}

fn main() {
    test_noproxy();
    test_allowed();
    test_random();
    test_same_host();
}
