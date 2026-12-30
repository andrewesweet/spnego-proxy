// plant: clock
// What the wire does not show about the credentials: the form of -spn, the refusal
// for each kind of failure, the times in the tokens, and the end of the source.
import std;
import os;
import base64;
import ffi;
import sys;
import clock;
import krb;
import der;
import derive;
import attempt;
import net;
import conn;
import shared;
import source;
import breaker;
import ticket;
import answer;

const HOUR = 3600;
var dice = rng { 20261230 };

// The library makes an AP-REQ in one call. The proxy builds the same by itself.
const USE_SEQUENCE = 4;
extern "libkrb5.so.3" {
    fn krb5_set_debugging_time(ctx: u64, seconds: i32, micros: i32) -> i32;
    fn krb5_auth_con_init(ctx: u64, ac: u64&) -> i32;
    fn krb5_auth_con_free(ctx: u64, ac: u64) -> i32;
    fn krb5_auth_con_setflags(ctx: u64, ac: u64, flags: i32) -> i32;
    fn krb5_auth_con_set_req_cksumtype(ctx: u64, ac: u64, kind: i32) -> i32;
    fn krb5_mk_req_extended(ctx: u64, ac: u64&, options: i32, data: const krb::Data&, creds: u64, out: krb::Data&) -> i32;
}

extern "libkrb5.so.3" { fn krb5_free_keyblock_contents(ctx: u64, key: krb::Key&); }
extern "libk5crypto.so.3" {
    fn krb5_c_string_to_key_with_params(ctx: u64, enctype: i32, text: const krb::Data&, salt: const krb::Data&, params: const krb::Data&, key: krb::Key&) -> i32;
    fn krb5_c_decrypt(ctx: u64, key: const krb::Key&, use: i32, state: u64, from: const krb::Sealed&, to: krb::Data&) -> i32;
}

// ---- a service ticket made here. Its content is for nobody, its key is known.

let SECRET = "0123456789abcdef0123456789abcdef";

fn wrap(tag: u8, inner: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.push(tag);
    assert(inner.len < 128);
    out.push(inner.len as! u8);
    out.append(inner);
    return out;
}

fn ticket_text() -> u8[>..] {
    let name = wrap(0x30, str(wrap(0xa0, "\x02\x01\x01"), wrap(0xa1, wrap(0x30, str(wrap(0x1b, "HTTP"), wrap(0x1b, "up.test"))))));
    let sealed = wrap(0x30, str(wrap(0xa0, "\x02\x01\x12"), wrap(0xa2, wrap(0x04, "nobody reads this"))));
    let fields = str(wrap(0xa0, "\x02\x01\x05"), wrap(0xa1, wrap(0x1b, "TEST.LOCAL")), wrap(0xa2, name), wrap(0xa3, sealed));
    return wrap(0x61, wrap(0x30, fields));
}

fn principal(ctx: u64, name: const u8[:]) -> u64 {
    var out: u64 = 0;
    let z = krb::z(name);
    assert(krb::krb5_parse_name(ctx, z[0], out) == 0);
    return out;
}

fn key() -> krb::Key { krb::Key { magic: 0, enctype: 18, length: 32, contents: sys::address_of(SECRET[0]) } }

// The hub holds a TGT and a service ticket that are good for an hour.
fn hold(ctx: u64) {
    let text = ticket_text();
    let wall = ticket::wall();
    var c = krb::Creds {
        client:   principal(ctx, "alice@TEST.LOCAL"), server: principal(ctx, "HTTP/up.test@TEST.LOCAL"), key: key(),
        authtime: wall as! i32, endtime: (wall + HOUR) as! i32,
        ticket:   krb::Data { magic: 0, length: text.len as! u32, data: sys::address_of(text[0]) }, ..
    };
    shared::with(ticket::hub) {
        assert(krb::copy_creds_of(ctx, c, ticket::hub.service) == 0 && krb::copy_creds_of(ctx, c, ticket::hub.tgt) == 0);
        ticket::hub.state.service = breaker::Ticket { held: true, start: wall, ends: wall + HOUR, .. };
        ticket::hub.state.tgt = ticket::hub.state.service;
        ticket::hub.state.serial += 1;
    };
}

// ---- the time and the microseconds in a token

struct Stamp { time: u8[..16], micros: i64 }

fn stamp_of(ctx: u64, line: const u8[:]) -> Stamp {
    var raw: u8[>..] = [];
    assert(starts_with(line, "Negotiate ") && base64::decode(raw, line[10..]));
    // The sealed authenticator is the last thing in the token.
    var plain: u8[1024] = [0; 1024];
    let k = key();
    for at in raw.len - 30 {
        let left = raw.len - at;
        let from = krb::Sealed { magic: 0, enctype: 18, kvno: 0,
                               text: krb::Data { magic: 0, length: left as! u32, data: sys::address_of(raw[at]) } };
        var to = krb::Data { magic: 0, length: 1024, data: sys::address_of(plain[0]) };
        if krb5_c_decrypt(ctx, k, krb::KEY_USE, 0, from, to) != 0 { continue; }
        let text = plain[..to.length];
        let t = find(text, "\xa5\x11\x18\x0f");
        assert(t > 0);
        var micros = 0;
        let m = rfind_tag(text[..t]);
        for b in text[m..t] { micros = micros << 8 | b; }
        return Stamp { text[t + 4..t + 18], micros };
    }
    abort("no authenticator in the token");
}

// The digits of the INTEGER at the end of the text, which is the field [4].
fn rfind_tag(text: const u8[:]) -> i64 {
    for n in 5 {
        let at = text.len - n - 4;
        if text[at] == 0xa4 && text[at + 1] == n + 2 && text[at + 2] == 2 && text[at + 3] == n { return at + 4; }
    }
    abort("no microseconds");
}

fn next_stamp(ctx: u64) -> Stamp {
    var line: u8[>..<] = [];
    if !ticket::write(line) { abort(ticket::detail); }
    return stamp_of(ctx, line);
}

// ---- a token of the proxy and one of the library

fn library_says(ctx: u64, creds: u64, seconds: i64) -> i32 {
    var ac: u64 = 0;
    assert(krb5_set_debugging_time(ctx, seconds as! i32, 0) == 0 && krb5_auth_con_init(ctx, ac) == 0);
    krb5_auth_con_set_req_cksumtype(ctx, ac, krb::GSS_CHECKSUM);
    let sum = krb::Data { magic: 0, length: 24, data: sys::address_of(krb::NO_BINDINGS[0]) };
    var request = krb::Data { .. };
    let code = krb5_mk_req_extended(ctx, ac, 0, sum, creds, request);
    krb::krb5_free_data_contents(ctx, request);
    krb5_auth_con_free(ctx, ac);
    return code;
}

// A request may wait long for its connection after it got the ticket.
fn test_ends(ctx: u64) {
    let text = ticket_text();
    var refused = 0;
    for start in [0, 1800000000] {
        let c = krb::Creds { client: principal(ctx, "alice@TEST.LOCAL"), server: principal(ctx, "HTTP/up.test@TEST.LOCAL"), key: key(),
                             authtime: 1700000000, starttime: start as! i32, endtime: 1800036000,
                             ticket: krb::Data { magic: 0, length: text.len as! u32, data: sys::address_of(text[0]) }, .. };
        var creds: u64 = 0;
        assert(krb::copy_creds_of(ctx, c, creds) == 0);
        var maker = krb::Maker { .. };
        assert(krb::prepare(ctx, creds, maker) == 0);
        for around in [if start > 0 { start } else { 1700000000 }, 1800036000] {
            for off in [-301, -300, -299, 0, 299, 300, 301] {
                var token: u8[>..] = [];
                let ours = krb::token(ctx, maker, around + off, 0, token);
                let theirs = library_says(ctx, creds, around + off);
                if ours != theirs { abort(str("a ticket at ", around + off, ": ", krb::message(ctx, ours), ", and the library: ", krb::message(ctx, theirs))); }
                if ours != 0 { refused += 1; }
            }
        }
        krb::forget(ctx, maker);
        krb::krb5_free_creds(ctx, creds);
    }
    assert(refused == 4);
    print("ok the ends of a ticket: as the library");
}

fn library_request(ctx: u64, creds: u64, seconds: i64, micros: i64) -> u8[>..] {
    var ac: u64 = 0;
    assert(krb5_set_debugging_time(ctx, seconds as! i32, micros as! i32) == 0 && krb5_auth_con_init(ctx, ac) == 0);
    krb5_auth_con_setflags(ctx, ac, USE_SEQUENCE);
    krb5_auth_con_set_req_cksumtype(ctx, ac, krb::GSS_CHECKSUM);
    let sum = krb::Data { magic: 0, length: 24, data: sys::address_of(krb::NO_BINDINGS[0]) };
    var request = krb::Data { .. };
    let code = krb5_mk_req_extended(ctx, ac, 0, sum, creds, request);
    if code != 0 { abort(krb::message(ctx, code)); }
    var out: u8[>..] = [];
    ffi::bytes(request.data, request.length, out);
    krb::krb5_free_data_contents(ctx, request);
    krb5_auth_con_free(ctx, ac);
    return out;
}

fn inside(s: const u8[:], tag: u8) -> const u8[:] {
    let content, rest, ok = der::open(s, tag);
    if !ok || rest.len > 0 { abort(str("no element ", tag as i64, " that fills its place")); }
    return content;
}

// The clear part of an AP-REQ, and its Authenticator without the sequence number.
fn parts(ctx: u64, key: const krb::Key&, request: const u8[:]) -> u8[>..], u8[>..] {
    let fields = inside(inside(request, 0x6e), 0x30);
    var clear: u8[>..] = [];
    var at = 0;
    while fields[at] != 0xa4 {
        let content, rest, ok = der::open(fields[at..], fields[at]);
        assert(ok);
        at = fields.len - rest.len;
    }
    clear.append(fields[..at]);
    let sealed = inside(inside(fields[at..], 0xa4), 0x30);
    let kind, cipher, ok = der::open(sealed, 0xa0);
    assert(ok);
    clear.append(kind);
    let text = inside(inside(cipher, 0xa2), 0x04);
    var plain: u8[1024] = [0; 1024];
    let from = krb::Sealed { enctype: key.enctype, text: krb::Data { magic: 0, length: text.len as! u32, data: sys::address_of(text[0]) }, .. };
    var to = krb::Data { magic: 0, length: 1024, data: sys::address_of(plain[0]) };
    assert(krb5_c_decrypt(ctx, key, krb::KEY_USE, 0, from, to) == 0);
    // Old kinds of keys leave a padding behind the element.
    let element, padding, whole = der::open(plain[..to.length], 0x62);
    assert(whole && padding.len < 8);
    let all = inside(element, 0x30);
    var last = 0;
    var left = all;
    while left.len > 0 {
        last = all.len - left.len;
        let content, rest, fits = der::open(left, left[0]);
        assert(fits);
        left = rest;
    }
    let digits = inside(inside(all[last..], 0xa7), 0x02);
    assert(digits.len <= 4 && digits[0] < 0x80 && any(digits) { it != 0 });
    var out: u8[>..] = [];
    out.append(all[..last]);
    return clear, out;
}

fn test_same_as_library(ctx: u64) {
    let text = ticket_text();
    var made = 0;
    for name in ["alice@TEST.LOCAL", "a/b/c@R", str(filled(150, 'n'), "@", filled(200, 'R'))] {
        for enctype in [17, 18, 19, 20] {
            let length = if enctype % 2 == 1 { 16 } else { 32 };
            let k = krb::Key { magic: 0, enctype: enctype as! i32, length: length as! u32, contents: sys::address_of(SECRET[0]) };
            let c = krb::Creds { client: principal(ctx, name), server: principal(ctx, "HTTP/up.test@TEST.LOCAL"), key: k, endtime: 1900000000,
                                 ticket: krb::Data { magic: 0, length: text.len as! u32, data: sys::address_of(text[0]) }, .. };
            var creds: u64 = 0;
            assert(krb::copy_creds_of(ctx, c, creds) == 0);
            var maker = krb::Maker { .. };
            assert(krb::prepare(ctx, creds, maker) == 0);
            for micros in [0, 127, 128, 32768, 999999] {
                var token: u8[>..] = [];
                assert(krb::token(ctx, maker, 1800000000 + micros, micros, token) == 0);
                let negotiation, after, framed = der::open(inside(token, 0x60), 0x06);
                assert(framed && negotiation == der::SPNEGO[2..]);
                let offer, answer, listed = der::open(inside(inside(after, 0xa0), 0x30), 0xa0);
                assert(listed && inside(offer, 0x30) == der::KRB5);
                let mechanism = inside(inside(inside(answer, 0xa2), 0x04), 0x60);
                let request = mechanism[der::KRB5.len + 2..];
                assert(mechanism[..der::KRB5.len] == der::KRB5 && mechanism[der::KRB5.len] == 1 && mechanism[der::KRB5.len + 1] == 0);
                let clear, sealed = parts(ctx, k, request);
                let want, secret = parts(ctx, k, library_request(ctx, creds, 1800000000 + micros, micros));
                if clear != want { abort(str("the AP-REQ for ", name, " differs from that of the library")); }
                if sealed != secret { abort(str("the Authenticator for ", name, " differs from that of the library")); }
                made += 1;
            }
            krb::forget(ctx, maker);
            krb::krb5_free_creds(ctx, creds);
        }
    }
    print("ok same as the library: ", made, " tokens");
}

fn filled(n: i64, c: u8) -> u8[>..] {
    var out: u8[>..] = [];
    out.resize(n, c);
    return out;
}

fn test_authenticators(ctx: u64) {
    hold(ctx);
    var seen: Stamp[>..] = [];
    for shift in [0, 0, 1000, 0, 0, -50, 0, 1, 1000, 0] {
        ticket::shift = shift;
        let s = next_stamp(ctx);
        let want = 1800000000 + shift;
        // 1800000000 is 2027-01-15 08:00:00.
        let c = clock::civil(want);
        var text: u8[..16] = [];
        for part in [c.year, c.month, c.day, c.hour, c.minute, c.second] { format_int(text, part, 10, if part == c.year { 4 } else { 2 }, '0'); }
        if s.time != text { abort(str("the token says ", s.time, " and the clock ", text)); }
        for o in seen { if o.time == s.time && o.micros == s.micros { abort("two authenticators are the same"); } }
        seen.push(s);
    }
    ticket::shift = 0;
    print("ok authenticators: ", seen.len, " tokens, no pair twice, and each with the time of the clock");
}

// ---- the key of a password

fn data_of(text: const u8[:]) -> krb::Data { krb::Data { magic: 0, length: text.len as! u32, data: sys::address_of(text[0]) } }

fn some_bytes(n: i64) -> u8[>..] {
    var out: u8[>..] = [];
    for k in n { out.push((rand_int(dice, 255) + 1) as! u8); }
    return out;
}

fn hex(bytes: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for b in bytes { format_int(out, b, 16, 2, '0'); }
    return out;
}

fn test_keys(ctx: u64) {
    // RFC 3962, appendix B.
    var long: u8[32] = [0; 32];
    derive::key("password", "ATHENA.MIT.EDUraeburn", 1200, long);
    assert(hex(long) == "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a");
    var made = 0;
    for n in [1, 8, 19, 20, 55, 56, 63, 64, 65, 119, 120, 128, 129, 300, 4095] {
        for enctype in [derive::AES128, derive::AES256] {
            let password = some_bytes(n);
            let salt = some_bytes(1 + n % 67);
            let rounds = 4096 + n % 40;
            var out: u8[..32] = [];
            out.resize(if enctype == derive::AES256 { 32 } else { 16 }, 0);
            derive::key(password, salt, rounds, out);
            let params: u8[4] = [0, 0, 16, (rounds - 4096) as! u8];
            var want = krb::Key { .. };
            let a = data_of(password);
            let b = data_of(salt);
            let c = data_of(params);
            let code = krb5_c_string_to_key_with_params(ctx, enctype as! i32, a, b, c, want);
            if code != 0 { abort(krb::message(ctx, code)); }
            if ffi::bytes(want.contents, want.length) != out { abort(str("the key of a password of ", n, " bytes is wrong")); }
            krb5_free_keyblock_contents(ctx, want);
            made += 1;
        }
    }
    print("ok keys: ", made, " as the library makes them");
}

fn wrapped(tag: u8, content: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    der::wrap(out, tag, content);
    return out;
}

fn info_entry(enctype: u8, more: const u8[:]) -> u8[>..] {
    var number: u8[..3] = [2, 1, enctype];
    return wrapped(0x30, str(wrapped(0xa0, number), more));
}

fn refusal_with(entries: const u8[:]) -> u8[>..] {
    let info = wrapped(0x30, str(wrapped(0xa1, "\x02\x01\x13"), wrapped(0xa2, wrapped(0x04, wrapped(0x30, entries)))));
    let other = wrapped(0x30, str(wrapped(0xa1, "\x02\x02\x00\x88"), wrapped(0xa2, wrapped(0x04, ""))));
    let list = wrapped(0xac, wrapped(0x04, wrapped(0x30, str(other, info))));
    return wrapped(0x7e, wrapped(0x30, str(wrapped(0xa0, "\x02\x01\x05"), wrapped(0xa1, "\x02\x01\x1e"), wrapped(0xa6, "\x02\x01\x19"), list)));
}

fn request_for(types: const u8[:]) -> u8[>..] {
    let body = wrapped(0x30, str(wrapped(0xa0, "\x03\x05\0\0\0\0\x10"), wrapped(0xa8, wrapped(0x30, types))));
    return wrapped(0x6a, wrapped(0x30, str(wrapped(0xa1, "\x02\x01\x05"), wrapped(0xa4, body))));
}

fn test_wanted() {
    let request = request_for("\x02\x01\x12\x02\x01\x17");
    let salt = wrapped(0xa1, wrapped(0x1b, "TEST.LOCALalice"));
    let count = wrapped(0xa2, wrapped(0x04, "\0\0\x20\0"));
    let plain = refusal_with(str(info_entry(18, salt), info_entry(17, salt)));
    let one, known = attempt::wanted(plain, request);
    assert(known && one.enctype == 18 && one.salt == "TEST.LOCALalice" && one.rounds == 4096 && der::krb_error(plain) == 25);
    let two, counted = attempt::wanted(refusal_with(info_entry(18, str(salt, count))), request);
    assert(counted && two.rounds == 8192);
    // krb5.conf prefers 17. A key of type 18 would turn that around.
    let other = request_for("\x02\x01\x11\x02\x01\x12");
    let three, turned = attempt::wanted(plain, other);
    let four, kept = attempt::wanted(refusal_with(info_entry(17, salt)), other);
    assert(!turned && kept && four.enctype == 17);
    let nobody = wrapped(0xa2, wrapped(0x04, "\0\0\0\0"));
    let few = wrapped(0xa2, wrapped(0x04, "\0\0\x0f\xff"));
    let many = wrapped(0xa2, wrapped(0x04, "\x7f\0\0\0"));
    // Not asked for, not known, without a salt, with a count that is none, and first in the list all the same.
    for entry in [info_entry(17, salt)[..], info_entry(23, salt), info_entry(18, ""), info_entry(18, str(salt, nobody)), info_entry(18, str(salt, many)), info_entry(18, str(salt, few))] {
        let w, bad = attempt::wanted(refusal_with(str(entry, info_entry(18, salt))), request);
        assert(!bad);
    }
    let sealed = wrapped(0xa6, wrapped(0x30, str(wrapped(0xa0, "\x02\x01\x11"), wrapped(0xa2, wrapped(0x04, "secret")))));
    let reply = wrapped(0x6b, wrapped(0x30, str(wrapped(0xa0, "\x02\x01\x05"), sealed)));
    assert(attempt::sealed_with(reply) == 17 && attempt::sealed_with(plain) == -1);
    // Damaged and cut replies are read without a failed check.
    var taken = 0;
    for k in 100000 {
        var bad: u8[>..] = [];
        if k % 2 == 0 { bad.append(plain); } else { bad.append(reply); }
        for n in 1 + rand_int(dice, 3) { bad[rand_int(dice, bad.len)] = rand_int(dice, 256) as! u8; }
        let cut = if k % 5 == 0 { rand_int(dice, bad.len) } else { bad.len };
        let w, good = attempt::wanted(bad[..cut], request);
        if good { taken += 1; }
        attempt::sealed_with(bad[..cut]);
        der::krb_error(bad[..cut]);
    }
    print("ok wanted keys: 100000 damaged replies, ", taken, " of them still name a key");
}

// ---- refusals

fn text_of(c: answer::Cause) -> u8[>..] {
    var out: u8[>..] = [];
    answer::write(out, c, false, false, false, conn::cur.retry);
    return out;
}

const HEAD = "\r\nContent-Type: text/plain; charset=utf-8\r\nProxy-Status: spnego-proxy; error=";
const KINIT = "Run 'kinit' to obtain or refresh Kerberos credentials, then retry. Run 'klist' to check current ticket status.";
const SPN = "Check the service principal name (-spn flag) and Kerberos realm configuration. Verify the KDC is reachable.";

fn expect(name: const u8[:], value: breaker::Value, error: i64, status: const u8[:], kind: const u8[:], retry: i64,
          text: const u8[:], action: const u8[:]) {
    let got = text_of(ticket::refuse(value, error as! i32));
    let body = str("spnego-proxy error: ", kind, "\n\n", text, "\n\nSuggested action: ", action, "\n");
    var wait: u8[>..] = [];
    if retry > 0 { format(wait, "Retry-After: ", retry, "\r\n"); }
    let want = str("HTTP/1.1 ", status, "\r\nContent-Length: ", body.len, HEAD, kind, "\r\n", wait, "\r\n", body);
    if got != want { abort(str(name, ": got\n", got, "\nwant\n", want)); }
    print("ok refusal: ", name);
}

fn test_refusals() {
    let config = "proxy_configuration_error";
    let internal = "proxy_internal_error";
    let failed = "The proxy failed to acquire a SPNEGO authentication token.";
    let klist = "Check Kerberos credentials. Run 'klist' to verify a valid ticket exists, or 'kinit' to obtain a new one.";
    let negotiation = "SPNEGO negotiation with the KDC failed.";
    shared::with(ticket::hub) { ticket::hub.state = breaker::State { limits: breaker::Limits { 2, 30 * conn::SECOND, 4, HOUR * conn::SECOND }, .. }; };
    net::now = 100 * conn::SECOND;
    expect("generic", breaker::Value.Fit, 0, "503 Service Unavailable", internal, 1, failed, klist);
    assert(find(text_of(answer::Cause.TokenOther), "Content-Length: 225\r\n") > 0);
    for value in [breaker::Value.Missing, breaker::Value.Marked] {
        expect("credential", value, 0, "500 Internal Server Error", config, 0, "Kerberos credentials are expired or unavailable.", KINIT);
    }
    for error in [18, 37, 60] {
        expect("negotiation that may pass", breaker::Value.Fit, error, "503 Service Unavailable", internal, 1, negotiation, SPN);
    }
    shared::with(ticket::hub) { ticket::hub.state.tgt = breaker::Ticket { held: true, start: ticket::wall(), ends: ticket::wall() + HOUR, .. }; };
    for error in [6, 7, 23] {
        expect("negotiation with a wrong name", breaker::Value.Fit, error, "500 Internal Server Error", config, 0, negotiation, SPN);
    }
    shared::with(ticket::hub) {
        for k in 2 {
            breaker::arrive(ticket::hub.state, net::now, ticket::wall());
            breaker::end(ticket::hub.state, ticket::hub.ends, ticket::hub.state.attempt, net::now, breaker::Outcome.Failure, breaker::Value.Fit, 0);
        }
    };
    net::now += 10 * conn::SECOND;
    let open = "Token acquisition is temporarily disabled after repeated failures (circuit breaker open).";
    let later = "The proxy will automatically retry after a cooldown period. Check Kerberos credentials and the KDC. Run 'klist' to verify ticket status.";
    for shift in [0, HOUR / 2, -HOUR / 2] {
        // The cooldown does not follow the clock of the day.
        ticket::shift = shift;
        expect("breaker open", breaker::Value.Fit, 0, "503 Service Unavailable", internal, 20, open, later);
    }
    ticket::shift = 0;
}

// ---- the end

var cause = answer::Cause.None;
coro fn ask() { let c = ticket::credential(); cause = c; }

fn wiped() -> bool {
    var left = false;
    for k in 2 * shared::VALUE / 8 { if sys::peek_u64(shared::value_at() + (8 * k) as u64) != 0 { left = true; } }
    return !left;
}

fn test_close(ctx: u64) {
    var typed: u8[..4096] = [];
    shared::with(ticket::hub) { ticket::hub.closed = false; ticket::hub.state.attempt = 0; ticket::hub.warned_at = 5; };
    shared::keep_typed("typed-secret");
    shared::with(ticket::hub) { shared::mark(ticket::hub, "another-secret"); };
    hold(ctx);
    assert(shared::read_typed(typed) && typed == "typed-secret" && !wiped());
    var frame = ask {};
    assert(!resume(frame) && cause == answer::Cause.None);

    let first = source::close(ticket::hub);
    let second = source::close(ticket::hub);
    assert(first.len == 0 && second.len == 0);
    if !wiped() || shared::read_typed(typed) || typed.len > 0 || ticket::hub.marked_len != -1 { abort("a password is left"); }
    assert(ticket::hub.tgt == 0 && ticket::hub.service == 0 && ticket::hub.warned_at == 0);
    frame = ask {};
    assert(!resume(frame) && cause == answer::Cause.Credentials && find(ticket::detail, "closed") >= 0);
    print("ok close: twice, no ticket and no password left, and no token after it");

    shared::with(ticket::hub) { ticket::hub.closed = false; };
    shared::with(ticket::hub) { breaker::arrive(ticket::hub.state, net::now + HOUR * conn::SECOND, ticket::wall()); };
    let id = ticket::hub.state.attempt;
    let problem = source::close(ticket::hub);
    assert(id != 0 && find(problem, "still running") > 0 && !breaker::may_send(ticket::hub.state, id, net::now));
    let again = source::close(ticket::hub);
    assert(again.len == 0);
    print("ok close with an attempt: reported once, and the attempt sends nothing more");
}

// ---- -spn

fn test_spn() {
    let cases = [["HTTP@host.test", "HTTP/host.test"], ["HTTP/host.test", "HTTP/host.test"], ["HTTP/host@REALM", "HTTP/host@REALM"],
                 ["alone", "alone"], ["", ""], ["HTTP@", "HTTP/"], ["HTTP@a@b", "HTTP/a@b"]];
    for c in cases {
        let got = krb::normal(c[0]);
        if got != c[1] { abort(str("-spn ", c[0], " became ", got)); }
    }
    print("ok spn forms");
}

fn main() {
    shared::create();
    ticket::create();
    test_spn();
    test_same_as_library(ticket::ctx);
    test_ends(ticket::ctx);
    test_keys(ticket::ctx);
    test_wanted();
    test_authenticators(ticket::ctx);
    test_refusals();
    test_close(ticket::ctx);
}
