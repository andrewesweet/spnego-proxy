// Values at the edges: durations, Max-Forwards, the bytes beside the content of a
// chunked body, and the order of many addresses.
import std;
import blob;
import os;
import sys;
import config;
import http;
import request;
import lookup;

const HOUR = 60 * config::MINUTE;
const MOST = 9223372036854775807;

struct Time { text: u8[..32], good: bool, ns: i64 }

fn test_durations() {
    let cases: Time[>..] = [
        Time { "0", true, 0 }, Time { "-0", true, 0 }, Time { "1.5s", true, 1500000000 }, Time { ".5s", true, 500000000 },
        Time { "1h30m", true, HOUR * 3 / 2 }, Time { "-1ns", true, -1 }, Time { "1.0000000001s", true, 1000000000 },
        Time { "2500001h", true, 2500001 * HOUR }, Time { "-2500001h", true, -2500001 * HOUR },
        Time { "2562047h47m16.854775807s", true, MOST }, Time { "9223372036854775807ns", true, MOST },
        Time { "2562047h47m16.854775808s", false, 0 }, Time { "9223372036854775808ns", false, 0 },
        Time { "-2562047h47m16.854775808s", true, -MOST - 1 }, Time { "-9223372036854775808ns", true, -MOST - 1 },
        Time { "-2562047h47m16.854775809s", false, 0 }, Time { "2562048h", false, 0 }, Time { "-2562048h", false, 0 },
        Time { "18446744073709551617ns", false, 0 }, Time { "99999999999999999999h", false, 0 },
        Time { "", false, 0 }, Time { "-", false, 0 }, Time { ".s", false, 0 }, Time { "5", false, 0 }, Time { "1.2.3s", false, 0 },
        Time { "1h5", false, 0 }, Time { "1d", false, 0 },
    ];
    for c in cases {
        let ns, ok = config::parse_duration(c.text);
        if ok != c.good || (ok && ns != c.ns) { abort(str("the duration ", c.text, " gives ", ok, " ", ns)); }
    }
    assert(config::duration(-MOST - 1) == "-2562047h47m16.854775807s" && config::duration(MOST) == "2562047h47m16.854775807s");
    config::store_time("read-timeout", MOST);
    assert(clock_ns() + 2 * config::v.read > config::v.read);
    print("ok durations");
}

fn sent_on(value: const u8[:]) -> u8[>..] {
    request::text.clear();
    request::text.append(str("OPTIONS http://a.test/ HTTP/1.1\r\nHost: a.test\r\nMax-Forwards: ", value, "\r\n\r\n"));
    let next, cause = request::read();
    if next == request::Next.Reply { return str("reply"); }
    let lead = "\r\nMax-Forwards: ";
    let at = find(request::out, lead) + lead.len;
    return str(request::out[at..at + find(request::out[at..], "\r\n")]);
}

struct Hops { value: u8[..48], sent: u8[..48] }

fn test_hops() {
    let cases: Hops[>..] = [
        Hops { "1", "0" }, Hops { "3", "2" }, Hops { "10", "9" }, Hops { "1000", "999" }, Hops { "007", "6" }, Hops { "0", "reply" },
        Hops { "000", "reply" }, Hops { "-1", "reply" }, Hops { "-99999999999999999999", "reply" },
        Hops { "9223372036854775807", "9223372036854775806" }, Hops { "9223372036854775808", "9223372036854775807" },
        Hops { "10000000000000000000", "9999999999999999999" },
        Hops { "100000000000000000000000000000000000000", "99999999999999999999999999999999999999" },
        Hops { "not-a-number", "not-a-number" }, Hops { "1x", "1x" }, Hops { "-", "-" },
    ];
    for c in cases {
        let got = sent_on(c.value);
        if got != c.sent { abort(str("Max-Forwards ", c.value, " was sent on as ", got)); }
    }
    print("ok max-forwards");
}

// Whether the body is read to its end, and its content.
fn decoded(body: const u8[:], out: u8[>..<]&) -> bool {
    var c = http::Chunks { .. };
    out.clear();
    var at = 0;
    while at < body.len && c.part != http::Part.Bad {
        let n = min(1000, body.len - at);
        at += http::decode(c, body[at..at + n], out);
    }
    return c.part == http::Part.Done;
}

fn test_extensions() {
    var got:  u8[>..<] = [];
    var body: u8[>..]  = [];
    var want: u8[>..]  = [];
    // 1.5 MB of extensions in all, but only 100 bytes for each chunk.
    for k in 15000 {
        let letter = "abcdefg"[k % 7];
        body.append("2;x=");
        for j in 97 { body.push('e'); }
        body.append("\r\n");
        for j in 2 { body.push(letter); want.push(letter); }
        body.append("\r\n");
    }
    body.append("0\r\n\r\n");
    if !decoded(body, got) || got != want { abort("small extensions of many chunks end the body"); }

    // One line without an end, and trailers without an end, are refused.
    body.clear();
    body.append("2;");
    for k in http::SIDE_LIMIT + 10 { body.push('e'); }
    body.append("\r\nab\r\n0\r\n\r\n");
    assert(!decoded(body, got));
    body.clear();
    body.append("0\r\n");
    for k in http::SIDE_LIMIT / 100 + 10 { body.append("T: "); for j in 100 { body.push('t'); } body.append("\r\n"); }
    body.append("\r\n");
    assert(!decoded(body, got));
    print("ok extensions");
}

fn test_turns() {
    var found: sys::Addr[>..] = [];
    var one = sys::Addr { .. };
    for k in 40 {
        let six = k % 10 < 7;
        assert(sys::literal(if six { "::1" } else { "127.0.0.1" }, k + 1, one));
        found.push(one);
    }
    let turns = lookup::interleave(found);
    assert(turns.len == 40);
    // Each address comes once, in its order within the family, and the first stays first.
    var last = [0, 0];
    var seen = 0;
    for a, k in turns {
        let port = a.b[2] as i64 << 8 | a.b[3];
        let four = if sys::family(a) == sys::AF_INET { 1 } else { 0 };
        assert(port > last[four]);
        last[four] = port;
        seen += port;
        if k < 24 { assert(four == k % 2); }
    }
    assert(seen == 40 * 41 / 2 && lookup::interleave(found[..0]).len == 0);
    print("ok turns of the families");
}

// A size that fits is given, however little room it leaves for more.
fn test_growth() {
    let most = blob::MOST;
    assert(blob::grown(0, 10) == 10 && blob::grown(100, 101) == 200 && blob::grown(1000000, 1000001) == 1262144);
    assert(blob::grown(most - 262143, most - 100000) == most && blob::grown(most - 1, most) == most);
    assert(blob::grown(most - 1, most + 1) == most + 1);
    print("ok growth");
}

fn main() {
    test_growth();
    request::pseudonym = "spnego-proxy-test";
    test_durations();
    test_hops();
    test_extensions();
    test_turns();
}
