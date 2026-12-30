// The three lists of the operator: hosts that bypass the upstream proxy, client
// addresses that may connect, and ports that CONNECT may name.
import std;
import sys;
import http;
namespace rules;

// The first bits of an address. IPv4 inside IPv6 counts as IPv4.
struct Net { four: bool, bits: i64, b: u8[16] }

enum Kind { All, Net, Suffix, Name }
struct Bypass { kind: Kind, net: Net, name: u8[..256], entry: u8[..256] }

var allowed:  Net[>..]    = [];
var bypasses: Bypass[>..] = [];
var ports:    u64         = 0;          // where the bits of all ports are
const PORTS = 65536;

fn net_of(a: const sys::Addr&) -> Net {
    var n = Net { .. };
    if sys::family(a) == sys::AF_INET {
        for i in 4 { n.b[i] = a.b[4 + i]; }
        n.four = true;
        n.bits = 32;
        return n;
    }
    for i in 16 { n.b[i] = a.b[8 + i]; }
    n.bits = 128;
    return unmapped(n);
}

fn unmapped(n: Net) -> Net {
    let zeros = all(n.b[..10]) { it == 0 };
    if n.four || n.bits < 96 || !zeros || n.b[10] != 255 || n.b[11] != 255 { return n; }
    var four = Net { four: true, bits: n.bits - 96, .. };
    for i in 4 { four.b[i] = n.b[12 + i]; }
    return four;
}

// An address, or a range as in 10.0.0.0/8.
fn parse_net(text: const u8[:]) -> Net, bool {
    let host, digits, range = split_once(text, '/');
    var a = sys::Addr { .. };
    if !sys::literal(host, 0, a) { return Net { .. }, false; }
    let mapped = sys::family(a) == sys::AF_INET6;
    var n = Net { .. };
    if mapped { for i in 16 { n.b[i] = a.b[8 + i]; } n.bits = 128; } else { n = net_of(a); }
    if range {
        let bits, ok = parse_int(digits);
        let plain = all(digits) { ascii::is_digit(it) };
        let padded = digits.len > 1 && digits[0] == '0';
        if !ok || !plain || padded || bits > n.bits { return Net { .. }, false; }
        n.bits = bits;
    }
    return unmapped(n), true;
}

fn contains(n: const Net&, a: const Net&) -> bool {
    if n.four != a.four { return false; }
    let whole = n.bits / 8;
    for i in whole { if n.b[i] != a.b[i] { return false; } }
    let rest = n.bits % 8;
    return rest == 0 || (n.b[whole] ^ a.b[whole]) >> (8 - rest) == 0;
}

// Gives the first entry that is wrong, empty if all are good.
fn read_allowed(list: const u8[:]) -> u8[>..] {
    var wrong: u8[>..] = [];
    each_split(list, ',') {
        let entry = trim(it);
        if entry.len > 0 && wrong.len == 0 {
            let n, ok = parse_net(entry);
            if ok { allowed.push(n); } else { wrong.append(entry); }
        }
    };
    return wrong;
}

fn admits(a: const sys::Addr&) -> bool {
    let n = net_of(a);
    return allowed.len == 0 || any(allowed) { contains(it, n) };
}

fn open_port(n: i64) {
    let at = ports + (n / 8) as u64;
    sys::poke_u8(at, sys::peek_u8(at) | (1 as u8) << (n % 8));
}
fn may_connect(n: i64) -> bool { n >= 0 && n < PORTS && ((sys::peek_u8(ports + (n / 8) as u64) >> (n % 8)) & 1) != 0 }

fn read_ports(list: const u8[:]) -> u8[>..] {
    var wrong: u8[>..] = [];
    ports = sys::shared_memory(PORTS / 8);
    each_split(list, ',') {
        let entry = trim(it);
        let n, ok = parse_int(entry);
        if entry == "*" { for p in PORTS { open_port(p); } }
        else if ok && n > 0 && n < PORTS { open_port(n); }
        else if entry.len > 0 && wrong.len == 0 { wrong.append(entry); }
    };
    return wrong;
}

fn is_blank(list: const u8[:]) -> bool { all(list) { it == ',' || it == ' ' || it == 9 || it == '\n' || it == '\r' } }

fn read_bypasses(list: const u8[:]) {
    each_split(list, ',') { let entry = trim(it); if entry.len > 0 && entry.len < 256 { bypasses.push(pattern(entry)); } };
}

fn pattern(entry: const u8[:]) -> Bypass {
    var p = Bypass { entry: entry, .. };
    let n, address = parse_net(entry);
    if entry == "*" { p.kind = Kind.All; return p; }
    if address { p.kind = Kind.Net; p.net = n; return p; }
    let dot = if starts_with(entry, "*.") { 1 } else { 0 };
    let suffix = entry.len > dot + 1 && entry[dot] == '.';
    p.kind = if suffix { Kind.Suffix } else { Kind.Name };
    let name = if suffix { entry[dot..] } else { entry };
    for c in name { p.name.push(http::lower(c)); }
    return p;
}

// The first entry that the host matches, as it was written, and empty without one.
// The host is in small letters and without brackets.
fn bypass(host: const u8[:]) -> u8[..256] {
    if bypasses.len == 0 { return ""; }
    var a = sys::Addr { .. };
    let address = sys::literal(host, 0, a);
    let n = if address { net_of(a) } else { Net { .. } };
    let name = if ends_with(host, ".") { host[..host.len - 1] } else { host };
    let k = find_index(bypasses) { hits(it, address, n, name) };
    return if k < 0 { "" } else { bypasses[k].entry };
}

fn hits(p: const Bypass&, address: bool, n: const Net&, name: const u8[:]) -> bool {
    match p.kind {
        All => true,
        Net => address && contains(p.net, n),
        Suffix => !address && (ends_with(name, p.name) || name == p.name[1..]),
        Name => name == p.name,
    }
}
