// The command line. Its syntax, its messages and its exit codes are those of
// the flag package of Go, because they are a part of the contract.
import std;
import os;
import blob;
namespace config;

const SECOND = 1000000000;
const MINUTE = 60 * SECOND;

enum Kind { Text, Switch, Number, Time }

struct Flag { name: u8[..24], kind: Kind, usage: u8[..160], shown: u8[..32] }

let FLAGS: Flag[>..] = [
    Flag { "addr", Kind.Text, "TCP address to listen on", "\"127.0.0.1:8080\"" },
    Flag { "allowed-ips", Kind.Text, "comma-separated client IP addresses or CIDR ranges that may connect (empty: all)", "" },
    Flag { "cb-threshold", Kind.Number, "consecutive token failures before the circuit breaker opens", "3" },
    Flag { "cb-timeout", Kind.Time, "time that the circuit breaker stays open", "30s" },
    Flag { "config", Kind.Text, "path to krb5.conf, for password authentication", "" },
    Flag { "connect-ports", Kind.Text, "comma-separated ports allowed for CONNECT, or * for all", "\"443\"" },
    Flag { "debug", Kind.Switch, "log debug messages", "" },
    Flag { "dial-timeout", Kind.Time, "limit for name lookup, TCP and TLS together (0: none)", "30s" },
    Flag { "drain-timeout", Kind.Time, "time from the stop signal to the end of the process (0: end at the signal)", "30s" },
    Flag { "forwarded", Kind.Switch, "append an RFC 7239 Forwarded entry on the upstream route", "" },
    Flag { "idle-timeout", Kind.Time, "limit for silence and for a blocked write in a tunnel (0: none)", "5m0s" },
    Flag { "keepalive", Kind.Time, "TCP keep-alive period on all connections (0: off)", "30s" },
    Flag { "max-conns", Kind.Number, "client connections served at once (0 or less: no limit)", "512" },
    Flag { "noproxy", Kind.Text, "comma-separated hosts, domains, IP addresses or CIDR ranges that bypass the upstream proxy", "" },
    Flag { "password-file", Kind.Text, "file with the password, readable by its owner alone", "" },
    Flag { "password-pause", Kind.Time, "wait after the limit of unconfirmed password proofs", "17m0s" },
    Flag { "password-tries", Kind.Number, "unconfirmed password proofs before a pause (0: no pause)", "4" },
    Flag { "proxy", Kind.Text, "upstream proxy address", "" },
    Flag { "read-timeout", Kind.Time, "limit for a request head (0: none)", "30s" },
    Flag { "realm", Kind.Text, "Kerberos realm, for password authentication", "" },
    Flag { "response-timeout", Kind.Time, "limit for the next bytes of a response (0: none)", "5m0s" },
    Flag { "spn", Kind.Text, "service principal name (default HTTP/<proxy-host>)", "" },
    Flag { "tunnel-setup-timeout", Kind.Time, "limit from the admission of a CONNECT to its outcome (0: none)", "10m0s" },
    Flag { "upstream-ca", Kind.Text, "PEM file with the CA certificates for the upstream proxy", "" },
    Flag { "upstream-tls", Kind.Switch, "use TLS to the upstream proxy", "" },
    Flag { "upstream-tls-insecure", Kind.Switch, "do not verify the certificate of the upstream proxy", "" },
    Flag { "user", Kind.Text, "Kerberos user name; selects password authentication", "" },
    Flag { "version", Kind.Switch, "print version information and exit", "" },
    Flag { "x-forwarded-for", Kind.Switch, "add X-Forwarded-For, -Proto and -Host on the upstream route", "" },
];

// The texts are in the C heap, because each thread copies all of this.
struct Values {
    addr:           blob::Blob,
    proxy:          blob::Blob,
    spn:            blob::Blob,
    user:           blob::Blob,
    realm:          blob::Blob,
    config:         blob::Blob,
    password_file:  blob::Blob,
    upstream_ca:    blob::Blob,
    cb_threshold:   i64,
    max_conns:      i64,
    password_tries: i64,
    cb_timeout:     i64,
    dial:           i64,
    drain:          i64,
    idle:           i64,
    keepalive:      i64,
    password_pause: i64,
    read:           i64,
    response:       i64,
    setup:          i64,
    debug:          bool,
    forwarded:      bool,
    tls:            bool,
    tls_insecure:   bool,
    version:        bool,
    x_forwarded:    bool,
}

var v = Values {
    cb_threshold:   3,
    max_conns:      512,
    password_tries: 4,
    cb_timeout:     30 * SECOND,
    dial:           30 * SECOND,
    drain:          30 * SECOND,
    idle:           5 * MINUTE,
    keepalive:      30 * SECOND,
    password_pause: 17 * MINUTE,
    read:           30 * SECOND,
    response:       5 * MINUTE,
    setup:          10 * MINUTE,
    ..
};
var allowed_ips:   u8[>..] = [];
var noproxy:       u8[>..] = [];
var connect_ports: u8[>..] = ['4', '4', '3'];

fn shown_name(k: Kind) -> const u8[:] {
    match k {
        Text => " string",
        Switch => "",
        Number => " int",
        Time => " duration",
    }
}

fn usage(out: u8[>..]&) {
    out.append("Usage of spnego-proxy:\n");
    for f in FLAGS {
        format(out, "  -", f.name, shown_name(f.kind), "\n    \t", f.usage);
        if f.shown.len > 0 { format(out, " (default ", f.shown, ")"); }
        out.push('\n');
    }
}

fn unit(name: const u8[:]) -> u64 {
    if name == "ns" { return 1; }
    if name == "us" || name == "\xc2\xb5s" || name == "\xce\xbcs" { return 1000; }
    if name == "ms" { return 1000000; }
    if name == "s" { return SECOND; }
    if name == "m" { return MINUTE; }
    if name == "h" { return 60 * MINUTE as u64; }
    return 0;
}

// The size of the smallest i64. A duration may be as large with a minus sign.
const HALF: u64 = 9223372036854775808;

// The whole part and the fraction of a number, such as 1.5, times the unit. False
// if it is above HALF.
fn scaled(whole: const u8[:], part: const u8[:], size: u64) -> u64, bool {
    var n: u64 = 0;
    for c in whole {
        if n > HALF / 10 { return 0, false; }
        n = n * 10 + (c - '0');
        if n > HALF { return 0, false; }
    }
    if n > HALF / size { return 0, false; }
    var digit = size as f64;
    var rest = 0.0;
    for c in part { digit /= 10.0; rest += digit * (c - '0'); }
    n = n * size + (rest as! u64);
    return n, n <= HALF;
}

// A duration as Go writes it, such as 1h30m or 1.5s, in nanoseconds.
fn parse_duration(text: const u8[:]) -> i64, bool {
    var s = text;
    var negative = false;
    if s.len > 0 && (s[0] == '-' || s[0] == '+') {
        negative = s[0] == '-';
        s = s[1..];
    }
    if s == "0" { return 0, true; }
    if s.len == 0 { return 0, false; }
    var total: u64 = 0;
    while s.len > 0 {
        var n = 0;
        while n < s.len && (ascii::is_digit(s[n]) || s[n] == '.') { n += 1; }
        var u = n;
        while u < s.len && !ascii::is_digit(s[u]) && s[u] != '.' { u += 1; }
        let digits = s[..n];
        let scale = unit(s[n..u]);
        if n == 0 || digits == "." || scale == 0 { return 0, false; }
        let whole, part, dotted = split_once(digits, '.');
        if find(part, ".") >= 0 { return 0, false; }
        let units, ok = scaled(whole, part, scale);
        if !ok || units > HALF - total { return 0, false; }
        total += units;
        s = s[u..];
    }
    if negative { return if total == 0 { 0 } else { -((total - 1) as! i64) - 1 }, true; }
    return if total < HALF { total as! i64 } else { 0 }, total < HALF;
}

// As Go prints a duration: 5m0s, 1.5s, 20ms.
fn format_duration(out: u8[>..]&, ns: i64) {
    if ns < 0 { out.push('-'); }
    // The smallest i64 has no counterpart, so the last nanosecond of it is dropped.
    var d = if ns < 0 { -max(ns, -9223372036854775807) } else { ns };
    if d == 0 { out.append("0s"); return; }
    if d < SECOND {
        let size = if d >= 1000000 { 1000000 } else if d >= 1000 { 1000 } else { 1 };
        decimal(out, d, size);
        out.append(if size == 1000000 { "ms" } else if size == 1000 { "\xc2\xb5s" } else { "ns" });
        return;
    }
    let hours = d / (60 * MINUTE);
    let minutes = d / MINUTE % 60;
    if hours > 0 { format(out, hours, "h"); }
    if hours > 0 || minutes > 0 { format(out, minutes, "m"); }
    decimal(out, d % MINUTE, SECOND);
    out.push('s');
}

fn decimal(out: u8[>..]&, v: i64, size: i64) {
    format(out, v / size);
    var rest = v % size;
    if rest == 0 { return; }
    out.push('.');
    var place = size / 10;
    while rest > 0 {
        out.push(('0' + rest / place) as! u8);
        rest %= place;
        place /= 10;
    }
}

fn duration(ns: i64) -> u8[>..] { var out: u8[>..] = []; format_duration(out, ns); return out; }

fn parse_bool(s: const u8[:]) -> bool, bool {
    for t in ["1", "t", "T", "true", "TRUE", "True"] { if s == t { return true, true; } }
    for f in ["0", "f", "F", "false", "FALSE", "False"] { if s == f { return false, true; } }
    return false, false;
}

fn store_text(name: const u8[:], value: const u8[:]) -> bool {
    if name == "allowed-ips" { allowed_ips = str(value); return true; }
    if name == "noproxy" { noproxy = str(value); return true; }
    if name == "connect-ports" { connect_ports = str(value); return true; }
    if name == "config" || name == "password-file" || name == "upstream-ca" {
        if value.len > 4095 { return false; }
        if name == "config" { blob::set(v.config, value); }
        else if name == "password-file" { blob::set(v.password_file, value); }
        else { blob::set(v.upstream_ca, value); }
        return true;
    }
    if value.len > 1023 { return false; }
    if name == "addr" { blob::set(v.addr, value); }
    else if name == "proxy" { blob::set(v.proxy, value); }
    else if name == "spn" { blob::set(v.spn, value); }
    else if name == "user" { blob::set(v.user, value); }
    else { blob::set(v.realm, value); }
    return true;
}

fn store_switch(name: const u8[:], on: bool) {
    if name == "debug" { v.debug = on; }
    else if name == "forwarded" { v.forwarded = on; }
    else if name == "upstream-tls" { v.tls = on; }
    else if name == "upstream-tls-insecure" { v.tls_insecure = on; }
    else if name == "version" { v.version = on; }
    else { v.x_forwarded = on; }
}

fn store_number(name: const u8[:], n: i64) {
    if name == "cb-threshold" { v.cb_threshold = n; }
    else if name == "max-conns" { v.max_conns = n; }
    else { v.password_tries = n; }
}

// 31 years. A longer time cannot be told from it, and it can be added to the clock.
const LONGEST = 1000000000000000000;

fn store_time(name: const u8[:], given: i64) {
    let ns = min(given, LONGEST);
    if name == "cb-timeout" { v.cb_timeout = ns; }
    else if name == "dial-timeout" { v.dial = ns; }
    else if name == "drain-timeout" { v.drain = ns; }
    else if name == "idle-timeout" { v.idle = ns; }
    else if name == "keepalive" { v.keepalive = ns; }
    else if name == "password-pause" { v.password_pause = ns; }
    else if name == "read-timeout" { v.read = ns; }
    else if name == "response-timeout" { v.response = ns; }
    else { v.setup = ns; }
}

fn store(f: const Flag&, value: const u8[:]) -> bool {
    match f.kind {
        Text => { return store_text(f.name, value); },
        Switch => {
            let on, ok = parse_bool(value);
            if ok { store_switch(f.name, on); }
            return ok;
        },
        Number => {
            let hex = starts_with(value, "0x") || starts_with(value, "0X");
            let n, ok = parse_int(if hex { value[2..] } else { value }, if hex { 16 } else { 10 });
            if ok { store_number(f.name, n); }
            return ok;
        },
        Time => {
            let ns, ok = parse_duration(value);
            if ok { store_time(f.name, ns); }
            return ok;
        },
    }
}

enum Outcome { Run, Help, Wrong }

// Reads the arguments behind the program's name. For Wrong, why has the message.
fn parse(argv: u8[:][:], why: u8[>..]&) -> Outcome {
    var i = 0;
    while i < argv.len {
        let a = argv[i];
        i += 1;
        if a.len < 2 || a[0] != '-' || a == "--" { return Outcome.Run; }
        let body = if a[1] == '-' { a[2..] } else { a[1..] };
        if body.len == 0 || body[0] == '-' || body[0] == '=' {
            format(why, "bad flag syntax: ", a);
            return Outcome.Wrong;
        }
        let name, given, has_value = split_once(body, '=');
        if name == "h" || name == "help" { return Outcome.Help; }
        let k = find_index(FLAGS) { it.name == name };
        if k < 0 { format(why, "flag provided but not defined: -", name); return Outcome.Wrong; }
        let f .= FLAGS[k];
        let next = !has_value && f.kind != Kind.Switch;
        if next && i >= argv.len { format(why, "flag needs an argument: -", name); return Outcome.Wrong; }
        let value = if has_value { given } else if next { argv[i] } else { "true" };
        if next { i += 1; }
        if !store(f, value) {
            if f.kind == Kind.Switch {
                format(why, "invalid boolean value \"", value, "\" for -", name, ": parse error");
            } else {
                format(why, "invalid value \"", value, "\" for flag -", name, ": parse error");
            }
            return Outcome.Wrong;
        }
    }
    return Outcome.Run;
}

// The message for the first value outside its range, empty if all are good.
fn out_of_range() -> u8[>..] {
    if v.cb_threshold < 1 || v.cb_threshold > 4294967295 {
        return str("-cb-threshold must be between 1 and 4294967295, got ", v.cb_threshold);
    }
    if v.password_tries < 0 || v.password_tries > 4294967295 {
        return str("-password-tries must be between 0 and 4294967295, got ", v.password_tries);
    }
    if v.cb_timeout <= 0 { return str("-cb-timeout must be greater than 0, got ", duration(v.cb_timeout)); }
    if v.password_pause <= 0 {
        return str("-password-pause must be greater than 0, got ", duration(v.password_pause));
    }
    let names = ["dial-timeout", "drain-timeout", "idle-timeout", "keepalive", "read-timeout", "response-timeout",
                 "tunnel-setup-timeout"];
    let times = [v.dial, v.drain, v.idle, v.keepalive, v.read, v.response, v.setup];
    for t, k in times {
        if t < 0 { return str("-", names[k], " must not be negative, got ", duration(t)); }
    }
    return [];
}
