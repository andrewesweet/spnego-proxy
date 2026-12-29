// MIT Kerberos and its GSS-API, declared in Goose from krb5.h and gssapi.h.
import std;
import ffi;
import sys;
namespace krb;

struct Data { magic: i32, length: u32, data: u64 }
struct Key { magic: i32, enctype: i32, length: u32, pad 4, contents: u64 }
struct Creds {
    magic:         i32,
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
struct Buffer { length: u64, value: u64 }
struct Oid { length: u32, pad 4, elements: u64 }
struct OidSet { count: u64, elements: u64 }
struct KeyValue { key: u64, value: u64 }
struct Store { count: u32, pad 4, elements: u64 }

const GSS_C_INITIATE = 1;
const PREAUTH_FAILED = -1765328360;
const BAD_INTEGRITY = -1765328353;
const KDC_UNREACH = -1765328228;

extern "libkrb5.so.3" {
    fn krb5_init_context(ctx: u64&) -> i32;
    fn krb5_free_context(ctx: u64);
    fn krb5_parse_name(ctx: u64, name: const u8&, princ: u64&) -> i32;
    fn krb5_free_principal(ctx: u64, princ: u64);
    fn krb5_get_init_creds_password(ctx: u64, creds: Creds&, client: u64, password: const u8&,
                                    prompter: u64, data: u64, start: i32, service: u64, opt: u64) -> i32;
    fn krb5_free_cred_contents(ctx: u64, creds: Creds&);
    fn krb5_cc_new_unique(ctx: u64, kind: const u8&, hint: u64, cc: u64&) -> i32;
    fn krb5_cc_initialize(ctx: u64, cc: u64, princ: u64) -> i32;
    fn krb5_cc_store_cred(ctx: u64, cc: u64, creds: Creds&) -> i32;
    fn krb5_cc_get_name(ctx: u64, cc: u64) -> u64;
    fn krb5_cc_close(ctx: u64, cc: u64) -> i32;
    fn krb5_cc_destroy(ctx: u64, cc: u64) -> i32;
    fn krb5_get_error_message(ctx: u64, code: i32) -> u64;
    fn krb5_free_error_message(ctx: u64, msg: u64);
}

extern "libgssapi_krb5.so.2" {
    fn gss_import_name(minor: u32&, name: Buffer&, kind: Oid&, out: u64&) -> u32;
    fn gss_release_name(minor: u32&, name: u64&) -> u32;
    fn gss_acquire_cred_from(minor: u32&, name: u64, time: u32, mechs: OidSet&, usage: i32,
                             store: Store&, cred: u64&, actual: u64, time_rec: u64) -> u32;
    fn gss_release_cred(minor: u32&, cred: u64&) -> u32;
    fn gss_init_sec_context(minor: u32&, cred: u64, ctx: u64&, target: u64, mech: Oid&, flags: u32,
                            time: u32, bindings: u64, input: u64, actual: u64, out: Buffer&,
                            ret_flags: u64, time_rec: u64) -> u32;
    fn gss_delete_sec_context(minor: u32&, ctx: u64&, out: u64) -> u32;
    fn gss_release_buffer(minor: u32&, b: Buffer&) -> u32;
    fn gss_display_status(minor: u32&, status: u32, kind: i32, mech: u64, more: u32&, out: Buffer&) -> u32;
}

let SPNEGO = "\x2b\x06\x01\x05\x05\x02";
// GSS_KRB5_NT_PRINCIPAL_NAME: the name is taken as it is written, with no DNS lookup.
let PRINCIPAL_NAME = "\x2a\x86\x48\x86\xf7\x12\x01\x02\x02\x01";

fn message(ctx: u64, code: i32) -> u8[>..] {
    let p = krb5_get_error_message(ctx, code);
    var out = ffi::cstr(p);
    krb5_free_error_message(ctx, p);
    return out;
}

// A login with a password. The ticket goes to a new cache in memory, whose name is
// appended to cache. Gives the library's code, 0 for success, and the ticket's end.
fn login(who: const u8[:], password: const u8[:], cache: u8[>..]&, why: u8[>..]&) -> i32, i64 {
    var ctx: u64 = 0;
    var code = krb5_init_context(ctx);
    if code != 0 { return code, 0; }
    defer krb5_free_context(ctx);

    var name: u8[>..] = [];
    name.append(who);
    name.push(0);
    var princ: u64 = 0;
    code = krb5_parse_name(ctx, name[0], princ);
    if code != 0 { why.append(message(ctx, code)); return code, 0; }
    defer krb5_free_principal(ctx, princ);

    var secret: u8[>..] = [];
    secret.append(password);
    secret.push(0);
    var creds = Creds { .. };
    code = krb5_get_init_creds_password(ctx, creds, princ, secret[0], 0, 0, 0, 0, 0);
    if code != 0 { why.append(message(ctx, code)); return code, 0; }
    defer krb5_free_cred_contents(ctx, creds);

    var cc: u64 = 0;
    let kind = "MEMORY\0";
    code = krb5_cc_new_unique(ctx, kind[0], 0, cc);
    if code == 0 { code = krb5_cc_initialize(ctx, cc, princ); }
    if code == 0 { code = krb5_cc_store_cred(ctx, cc, creds); }
    if code != 0 { why.append(message(ctx, code)); return code, 0; }
    format(cache, "MEMORY:", ffi::cstr(krb5_cc_get_name(ctx, cc)));
    // A cache in memory lives in the process until it is destroyed, whatever the thread.
    krb5_cc_close(ctx, cc);
    return 0, creds.endtime;
}

fn status(what: const u8[:], major: u32, minor: u32) -> u8[>..] {
    var out: u8[>..] = [];
    format(out, what, ": ", major >> 16);
    var m: u32 = 0;
    for kind: i32 in 1..3 {
        var more: u32 = 0;
        var b = Buffer { 0, 0 };
        gss_display_status(m, if kind == 1 { major } else { minor }, kind, 0, more, b);
        format(out, "; ", ffi::bytes(b.value, b.length as i64));
        gss_release_buffer(m, b);
    }
    return out;
}

// A credential for SPNEGO from the cache of that name. Not bound to a thread.
fn acquire(cache: const u8[:], cred: u64&) -> u8[>..] {
    var minor: u32 = 0;
    var mech = Oid { SPNEGO.len as u32, sys::address_of(SPNEGO[0]) };
    var mechs = OidSet { 1, address_of_oid(mech, 0, 0) };
    let key = "ccache\0";
    var value: u8[>..] = [];
    value.append(cache);
    value.push(0);
    var kv = KeyValue { sys::address_of(key[0]), sys::address_of(value[0]) };
    var store = Store { 1, address_of_kv(kv, 0, 0) };
    let major = gss_acquire_cred_from(minor, 0, 0xffffffff, mechs, GSS_C_INITIATE, store, cred, 0, 0);
    if major != 0 { return status("gss_acquire_cred_from", major, minor); }
    return [];
}

extern "libc.so.6" {
    fn address_of_oid(p: Oid&, from: u64, n: u64) -> u64 = "memmove";
    fn address_of_kv(p: KeyValue&, from: u64, n: u64) -> u64 = "memmove";
}

fn target(spn: const u8[:], name: u64&) -> u8[>..] {
    var minor: u32 = 0;
    var b = Buffer { spn.len as u64, sys::address_of(spn[0]) };
    var kind = Oid { PRINCIPAL_NAME.len as u32, sys::address_of(PRINCIPAL_NAME[0]) };
    let major = gss_import_name(minor, b, kind, name);
    if major != 0 { return status("gss_import_name", major, minor); }
    return [];
}

// Appends the first token of a new context to out. Gives an error text, empty for success.
fn token(cred: u64, name: u64, out: u8[>..]&) -> u8[>..] {
    var minor: u32 = 0;
    var ignored: u32 = 0;
    var ctx: u64 = 0;
    var mech = Oid { SPNEGO.len as u32, sys::address_of(SPNEGO[0]) };
    var b = Buffer { 0, 0 };
    let major = gss_init_sec_context(minor, cred, ctx, name, mech, 0, 0, 0, 0, 0, b, 0, 0);
    let failed = (major & 0xffff0000) != 0;
    if !failed { ffi::bytes(b.value, b.length as i64, out); }
    gss_release_buffer(ignored, b);
    gss_delete_sec_context(ignored, ctx, 0);
    if failed { return status("gss_init_sec_context", major, minor); }
    return [];
}
