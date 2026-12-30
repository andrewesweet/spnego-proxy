// MIT Kerberos, declared in Goose from krb5.h and profile.h. The library builds
// and reads the messages. It never uses the network here: kdc.goose does.
import std;
import os;
import ffi;
import sys;
import der;
import clock;
namespace krb;

struct Data { magic: i32, length: u32, data: u64 }
struct Key { magic: i32, enctype: i32, length: u32, pad 4, contents: u64 }
struct Creds {
    magic: i32,
    pad 4,
    client:        u64,
    server:        u64,
    key:           Key,
    authtime:      i32,
    starttime:     i32,
    endtime:       i32,
    renew_till:    i32,
    is_skey:       u32,
    ticket_flags:  i32,
    addresses:     u64,
    ticket:        Data,
    second_ticket: Data,
    authdata:      u64,
}
struct Principal { magic: i32, pad 4, realm: Data, parts: u64, count: i32, kind: i32 }
struct Sealed { magic: i32, enctype: i32, kvno: u32, pad 4, text: Data }
struct Entry { magic: i32, pad 4, client: u64, time: i32, vno: u32, key: Key }
const CREDS = 120;
const PRINCIPAL = 40;
const DATA = 16;
const STEP_CONTINUE = 1;
const GSS_CHECKSUM = 0x8003;
const AP_REQ = 14;
// KRB_AP_ERR_TKT_EXPIRED and KRB_AP_ERR_TKT_NYV in the table of com_err.
const TICKET_EXPIRED = -1765328352;
const NOT_YET_VALID = -1765328351;
const KEY_USE = 11;         // RFC 4120 7.5.1: the authenticator of an AP-REQ

extern "libkrb5.so.3" {
    fn krb5_init_context(ctx: u64&) -> i32;
    fn krb5_free_context(ctx: u64);
    fn krb5_parse_name(ctx: u64, name: const u8&, princ: u64&) -> i32;
    fn krb5_free_principal(ctx: u64, princ: u64);
    fn krb5_get_error_message(ctx: u64, code: i32) -> u64;
    fn krb5_free_error_message(ctx: u64, msg: u64);
    fn krb5_free_data_contents(ctx: u64, d: Data&);
    fn krb5_copy_creds(ctx: u64, from: u64, to: u64&) -> i32;
    fn copy_creds_of(ctx: u64, from: Creds&, to: u64&) -> i32 = "krb5_copy_creds";
    fn krb5_free_creds(ctx: u64, creds: u64);
    fn krb5_free_cred_contents(ctx: u64, creds: Creds&);

    fn krb5_get_init_creds_opt_alloc(ctx: u64, opt: u64&) -> i32;
    fn krb5_get_init_creds_opt_free(ctx: u64, opt: u64);
    fn krb5_get_init_creds_opt_set_renew_life(opt: u64, seconds: i32);
    fn krb5_get_init_creds_opt_set_forwardable(opt: u64, on: i32);
    fn krb5_get_init_creds_opt_set_proxiable(opt: u64, on: i32);
    fn krb5_init_creds_init(ctx: u64, client: u64, prompter: u64, data: u64, start: i32, opt: u64, out: u64&) -> i32;
    fn krb5_init_creds_set_password(ctx: u64, icc: u64, password: const u8&) -> i32;
    fn krb5_init_creds_set_keytab(ctx: u64, icc: u64, keytab: u64) -> i32;
    fn krb5_kt_resolve(ctx: u64, name: const u8&, keytab: u64&) -> i32;
    fn krb5_kt_add_entry(ctx: u64, keytab: u64, entry: Entry&) -> i32;
    fn krb5_kt_close(ctx: u64, keytab: u64) -> i32;
    fn krb5_init_creds_step(ctx: u64, icc: u64, reply: const Data&, request: Data&, realm: Data&, flags: u32&) -> i32;
    fn krb5_init_creds_get_creds(ctx: u64, icc: u64, creds: Creds&) -> i32;
    fn krb5_init_creds_free(ctx: u64, icc: u64);

    fn krb5_tkt_creds_init(ctx: u64, cache: u64, want: const Creds&, options: i32, out: u64&) -> i32;
    fn krb5_tkt_creds_step(ctx: u64, tcc: u64, reply: const Data&, request: Data&, realm: Data&, flags: u32&) -> i32;
    fn krb5_tkt_creds_get_creds(ctx: u64, tcc: u64, creds: Creds&) -> i32;
    fn krb5_tkt_creds_free(ctx: u64, tcc: u64);

    fn krb5_cc_new_unique(ctx: u64, kind: const u8&, hint: u64, cc: u64&) -> i32;
    fn krb5_cc_initialize(ctx: u64, cc: u64, princ: u64) -> i32;
    fn krb5_cc_store_cred(ctx: u64, cc: u64, creds: u64) -> i32;
    fn krb5_cc_destroy(ctx: u64, cc: u64) -> i32;

    fn krb5_get_profile(ctx: u64, profile: u64&) -> i32;
    fn profile_get_values(profile: u64, names: const u64&, out: u64&) -> i64;
    fn profile_free_list(list: u64);
    fn profile_release(profile: u64);
    fn krb5_get_host_realm(ctx: u64, host: const u8&, realms: u64&) -> i32;
    fn krb5_free_host_realm(ctx: u64, realms: u64) -> i32;

    fn krb5_string_to_deltat(text: const u8&, seconds: i32&) -> i32;
}

extern "libk5crypto.so.3" {
    fn krb5_k_create_key(ctx: u64, from: const Key&, key: u64&) -> i32;
    fn krb5_k_free_key(ctx: u64, key: u64);
    fn krb5_c_encrypt_length(ctx: u64, enctype: i32, n: u64, sealed: u64&) -> i32;
    fn krb5_k_encrypt(ctx: u64, key: u64, use: i32, state: u64, from: const Data&, to: Sealed&) -> i32;
}

extern "libc.so.6" {
    fn read_creds(to: Creds&, from: u64, n: u64) -> u64 = "memcpy";
    fn read_principal(to: Principal&, from: u64, n: u64) -> u64 = "memcpy";
    fn read_data(to: Data&, from: u64, n: u64) -> u64 = "memcpy";
}

fn message(ctx: u64, code: i32) -> u8[>..] {
    let p = krb5_get_error_message(ctx, code);
    var out = ffi::cstr(p);
    krb5_free_error_message(ctx, p);
    return out;
}

fn text_at(p: u64) -> u8[>..] { return ffi::cstr(p); }

// The service principal in the form service/host. service@host means the same.
fn normal(spn: const u8[:]) -> u8[>..] {
    let service, host, other = split_once(spn, '@');
    if find(spn, "/") >= 0 || !other { return str(spn); }
    return str(service, "/", host);
}

fn z(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(s);
    out.push(0);
    return out;
}

// The values of a setting in krb5.conf, such as ["realms", REALM, "kdc"].
fn setting(ctx: u64, path: const u8[:][:], out: u8[>..]&) -> i64 {
    var profile: u64 = 0;
    if krb5_get_profile(ctx, profile) != 0 { return 0; }
    var names:  u8[>..]  = [];
    var starts: i64[..4] = [];
    for p in path {
        starts.push(names.len);
        names.append(p);
        names.push(0);
    }
    var at: u64[5] = [0; 5];
    for s, i in starts { at[i] = sys::address_of(names[s]); }
    var list: u64 = 0;
    var n = 0;
    if profile_get_values(profile, at[0], list) == 0 {
        loop {
            let p = sys::peek_u64(list + (n * 8) as u64);
            if p == 0 { break; }
            ffi::cstr(p, out);
            out.push('\n');
            n += 1;
        }
        profile_free_list(list);
    }
    profile_release(profile);
    return n;
}

fn is_true(s: const u8[:]) -> bool {
    return any(["true", "True", "TRUE", "yes", "on", "y", "t", "1"]) { it == s };
}

// The realm that krb5.conf names for a host, empty if it names none.
fn realm_of(ctx: u64, host: const u8[:]) -> u8[>..] {
    var out:    u8[>..] = [];
    var realms: u64     = 0;
    let name = z(host);
    if krb5_get_host_realm(ctx, name[0], realms) != 0 { return out; }
    let first = sys::peek_u64(realms);
    if first != 0 { ffi::cstr(first, out); }
    krb5_free_host_realm(ctx, realms);
    return out;
}

// The difference between two clocks that krb5.conf allows, in seconds.
fn tolerance(ctx: u64) -> i64 {
    var text: u8[>..] = [];
    if setting(ctx, ["libdefaults", "clockskew"], text) > 0 {
        let one, rest, more = split_once(text, '\n');
        let given = z(one);
        var seconds: i32 = 0;
        if krb5_string_to_deltat(given[0], seconds) == 0 { return seconds; }
    }
    return 300;
}

// The checksum of RFC 4121 4.1.1 without channel bindings and without flags.
let NO_BINDINGS = "\x10\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

// What makes the tokens of one service ticket: its key, which keeps the keys derived
// from it, and the fields that are the same in every token.
struct Maker {
    key:     u64,
    enctype: i32,
    start:   i64,       // the time of the ticket, with the tolerance
    ends:    i64,
    split:   i64,
    fixed:   u8[>..<],  // up to split the fields [0] to [3] of the Authenticator, then those of the AP-REQ
}

fn prepare(ctx: u64, creds: u64, maker: Maker&) -> i32 {
    forget(ctx, maker);
    var held = Creds { .. };
    read_creds(held, creds, CREDS);
    let code = krb5_k_create_key(ctx, held.key, maker.key);
    if code != 0 { maker.key = 0; return code; }
    maker.enctype = held.key.enctype;
    let skew = tolerance(ctx);
    maker.start = (if held.starttime != 0 { held.starttime } else { held.authtime }) - skew;
    maker.ends = held.endtime + skew;

    var client = Principal { .. };
    read_principal(client, held.client, PRINCIPAL);
    var parts: u8[>..] = [];
    for k in client.count {
        var part = Data { .. };
        read_data(part, client.parts + (k * DATA) as u64, DATA);
        der::wrap(parts, 0x1b, ffi::bytes(part.data, part.length));
    }
    var name: u8[>..] = [];
    der::number(name, 0xa0, client.kind);
    der::begin(name, 0xa1, der::size(parts.len));
    der::wrap(name, 0x30, parts);
    var sum: u8[>..] = [];
    der::number(sum, 0xa0, GSS_CHECKSUM);
    der::begin(sum, 0xa1, der::size(NO_BINDINGS.len));
    der::wrap(sum, 0x04, NO_BINDINGS);

    der::number(maker.fixed, 0xa0, 5);
    der::begin(maker.fixed, 0xa1, der::size(client.realm.length));
    der::wrap(maker.fixed, 0x1b, ffi::bytes(client.realm.data, client.realm.length));
    der::begin(maker.fixed, 0xa2, der::size(name.len));
    der::wrap(maker.fixed, 0x30, name);
    der::begin(maker.fixed, 0xa3, der::size(sum.len));
    der::wrap(maker.fixed, 0x30, sum);

    maker.split = maker.fixed.len;
    der::number(maker.fixed, 0xa0, 5);
    der::number(maker.fixed, 0xa1, AP_REQ);
    maker.fixed.append("\xa2\x07\x03\x05\0\0\0\0\0");
    der::wrap(maker.fixed, 0xa3, ffi::bytes(held.ticket.data, held.ticket.length));
    return 0;
}

fn forget(ctx: u64, maker: Maker&) {
    if maker.key != 0 { krb5_k_free_key(ctx, maker.key); }
    maker.key = 0;
    maker.fixed.clear();
}

// Random bytes for the sequence numbers. One call to the system fills them.
var random: u8[256] = [0; 256];
var unused: i64     = 0;

// The first sequence number: random, and as in MIT Kerberos below 2^30 and not 0.
fn first_number() -> i64 {
    if unused == 0 {
        random_bytes(random);
        unused = random.len;
    }
    unused -= 4;
    var n = 0;
    for b in random[unused..unused + 4] { n = n << 8 | b; }
    return max(n & 0x3fffffff, 1);
}

// Appends a SPNEGO token. The authenticator has the time that is given, because the
// proxy guarantees that no pair repeats. The ticket may have ended since the request got it.
fn token(ctx: u64, maker: Maker&, seconds: i64, micros: i64, out: u8[>..]&) -> i32 {
    if seconds < maker.start { return NOT_YET_VALID; }
    if seconds > maker.ends { return TICKET_EXPIRED; }
    var fields: u8[>..] = [];
    fields.append(maker.fixed[..maker.split]);
    der::number(fields, 0xa4, micros);
    fields.append("\xa5\x11\x18\x0f");
    clock::kerberos(fields, seconds);
    der::number(fields, 0xa7, first_number());
    var plain: u8[>..] = [];
    der::begin(plain, 0x62, der::size(fields.len));
    der::wrap(plain, 0x30, fields);

    var n: u64 = 0;
    let code = krb5_c_encrypt_length(ctx, maker.enctype, plain.len as u64, n);
    if code != 0 { return code; }
    let sealed = n as i64;
    let ticket = maker.fixed[maker.split..];
    var kind: u8[..16] = [];
    der::number(kind, 0xa0, maker.enctype);
    let cipher = kind.len + der::size(der::size(sealed));
    let request = ticket.len + der::size(der::size(cipher));
    der::negotiate(out, der::size(der::size(request)));
    der::begin(out, 0x6e, der::size(request));
    der::begin(out, 0x30, request);
    out.append(ticket);
    der::begin(out, 0xa4, der::size(cipher));
    der::begin(out, 0x30, cipher);
    out.append(kind);
    der::begin(out, 0xa2, der::size(sealed));
    der::begin(out, 0x04, sealed);
    let at = out.len;
    out.resize(at + sealed, 0);
    let from = Data { magic: 0, length: plain.len as! u32, data: sys::address_of(plain[0]) };
    var to = Sealed { text: Data { magic: 0, length: n as! u32, data: sys::address_of(out[at]) }, .. };
    return krb5_k_encrypt(ctx, maker.key, KEY_USE, 0, from, to);
}
