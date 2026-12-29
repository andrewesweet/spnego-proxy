// MIT Kerberos, declared in Goose from krb5.h and profile.h. The library builds
// and reads the messages. It never uses the network here: kdc.goose does.
import std;
import ffi;
import sys;
import der;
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
struct Entry { magic: i32, pad 4, client: u64, time: i32, vno: u32, key: Key }
const CREDS = 120;
const STEP_CONTINUE = 1;
const USE_SEQUENCE = 4;
const GSS_CHECKSUM = 0x8003;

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

    fn krb5_auth_con_init(ctx: u64, ac: u64&) -> i32;
    fn krb5_auth_con_free(ctx: u64, ac: u64) -> i32;
    fn krb5_auth_con_setflags(ctx: u64, ac: u64, flags: i32) -> i32;
    fn krb5_auth_con_set_req_cksumtype(ctx: u64, ac: u64, kind: i32) -> i32;
    fn krb5_mk_req_extended(ctx: u64, ac: u64&, options: i32, data: const Data&, creds: u64, out: Data&) -> i32;
    fn krb5_string_to_deltat(text: const u8&, seconds: i32&) -> i32;
    fn krb5_set_debugging_time(ctx: u64, seconds: i32, micros: i32) -> i32;
}

extern "libc.so.6" { fn read_creds(to: Creds&, from: u64, n: u64) -> u64 = "memcpy"; }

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

// The checksum of RFC 4121 4.1.1 without channel bindings and without flags.
let NO_BINDINGS = "\x10\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

// Appends a SPNEGO token made from a service ticket. The authenticator has the
// time that is given, because the proxy guarantees that no pair repeats.
fn token(ctx: u64, creds: u64, seconds: i64, micros: i64, out: u8[>..]&) -> i32 {
    var code = krb5_set_debugging_time(ctx, seconds as! i32, micros as! i32);
    if code != 0 { return code; }
    var ac: u64 = 0;
    code = krb5_auth_con_init(ctx, ac);
    if code != 0 { return code; }
    krb5_auth_con_setflags(ctx, ac, USE_SEQUENCE);
    krb5_auth_con_set_req_cksumtype(ctx, ac, GSS_CHECKSUM);
    let sum = Data { magic: 0, length: 24, data: sys::address_of(NO_BINDINGS[0]) };
    var request = Data { .. };
    code = krb5_mk_req_extended(ctx, ac, 0, sum, creds, request);
    if code == 0 {
        der::negotiate(ffi::bytes(request.data, request.length), out);
        krb5_free_data_contents(ctx, request);
    }
    krb5_auth_con_free(ctx, ac);
    return code;
}
