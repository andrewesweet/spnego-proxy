// OpenSSL 3 as a client, declared in Goose from ssl.h and x509_vfy.h.
import std;
import ffi;
import sys;
import config;
namespace tls;

const VERIFY_PEER = 1;
const CTRL_MODE = 33;
const CTRL_SET_TLSEXT_HOSTNAME = 55;
const CTRL_SET_MIN_PROTO_VERSION = 123;
const MODE_PARTIAL_AND_MOVING_WRITE = 3;
const TLS1_2 = 0x303;
const ERROR_WANT_READ = 2;
const ERROR_WANT_WRITE = 3;
const ERROR_SYSCALL = 5;
const ERROR_ZERO_RETURN = 6;
const NO_PARTIAL_WILDCARDS_NEVER_SUBJECT = 0x24;
const PARTIAL_CHAIN = 0x80000;
const REASON_MASK = 0x7fffff;
const REASON_UNEXPECTED_EOF = 294;
const REASON_VERIFY_FAILED = 134;
// Reasons from here to ALERTS_END are alerts of the peer.
const ALERTS = 1000;
const ALERTS_END = 1256;

extern "libssl.so.3" {
    fn TLS_client_method() -> u64;
    fn SSL_CTX_new(method: u64) -> u64;
    fn SSL_CTX_ctrl(ctx: u64, cmd: i32, n: i64, p: u64) -> i64;
    fn SSL_CTX_set_verify(ctx: u64, mode: i32, callback: u64);
    fn SSL_CTX_load_verify_file(ctx: u64, file: const u8&) -> i32;
    fn SSL_CTX_set_default_verify_paths(ctx: u64) -> i32;
    fn SSL_CTX_get0_param(ctx: u64) -> u64;
    fn SSL_new(ctx: u64) -> u64;
    fn SSL_free(ssl: u64);
    fn SSL_set_fd(ssl: u64, fd: i32) -> i32;
    fn SSL_ctrl(ssl: u64, cmd: i32, n: i64, p: const u8&) -> i64;
    fn SSL_set1_host(ssl: u64, name: const u8&) -> i32;
    fn SSL_get0_param(ssl: u64) -> u64;
    fn SSL_connect(ssl: u64) -> i32;
    fn SSL_get_error(ssl: u64, ret: i32) -> i32;
    fn SSL_get_verify_result(ssl: u64) -> i64;
    fn SSL_version(ssl: u64) -> i32;
    fn SSL_get_rbio(ssl: u64) -> u64;
    fn SSL_has_pending(ssl: u64) -> i32;
    fn SSL_rstate_string(ssl: u64) -> u64;
    fn SSL_get_wbio(ssl: u64) -> u64;
    fn SSL_read(ssl: u64, p: u8&, n: i32) -> i32;
    fn write_from(ssl: u64, p: u64, n: i32) -> i32 = "SSL_write";
    fn SSL_shutdown(ssl: u64) -> i32;
}

extern "libcrypto.so.3" {
    fn BIO_number_read(bio: u64) -> u64;
    fn BIO_number_written(bio: u64) -> u64;
    fn ERR_clear_error();
    fn ERR_get_error() -> u64;
    fn ERR_error_string_n(e: u64, p: u8&, n: u64);
    fn X509_VERIFY_PARAM_set_flags(param: u64, flags: u64) -> i32;
    fn X509_VERIFY_PARAM_set_hostflags(param: u64, flags: u32);
    fn X509_VERIFY_PARAM_set1_ip_asc(param: u64, text: const u8&) -> i32;
}

// What went wrong on a connection, in the words of TUNNEL-6.
enum Fault { None, Lost, Alert, Certificate, Protocol }

// A handle that all threads use. Main makes it before they start.
var ctx: u64 = 0;

// Gives an error text, empty for success.
fn create() -> u8[>..] {
    ctx = SSL_CTX_new(TLS_client_method());
    if ctx == 0 { return str("SSL_CTX_new failed"); }
    SSL_CTX_ctrl(ctx, CTRL_SET_MIN_PROTO_VERSION, TLS1_2, 0);
    SSL_CTX_ctrl(ctx, CTRL_MODE, MODE_PARTIAL_AND_MOVING_WRITE, 0);
    if config::v.tls_insecure { return []; }
    SSL_CTX_set_verify(ctx, VERIFY_PEER, 0);
    let param = SSL_CTX_get0_param(ctx);
    X509_VERIFY_PARAM_set_hostflags(param, NO_PARTIAL_WILDCARDS_NEVER_SUBJECT);
    // An issuing CA that is listed alone is an anchor (LIBRARY-2).
    X509_VERIFY_PARAM_set_flags(param, PARTIAL_CHAIN);
    if blob::len(config::v.upstream_ca) == 0 { SSL_CTX_set_default_verify_paths(ctx); return []; }
    var path: u8[>..] = [];
    path.append(blob::text(config::v.upstream_ca));
    path.push(0);
    if SSL_CTX_load_verify_file(ctx, path[0]) != 1 {
        return str("no CA certificate in ", blob::text(config::v.upstream_ca), ": ", queued());
    }
    return [];
}

fn queued() -> u8[>..] {
    var b: u8[256] = [0; 256];
    ERR_error_string_n(ERR_get_error(), b[0], 256);
    let end = position(b, 0);
    return str(b[..end]);
}

// A session for the host on a connected socket, 0 if there is none.
fn session(fd: i32, host: const u8[:]) -> u64 {
    let ssl = SSL_new(ctx);
    if ssl == 0 { return 0; }
    var name: u8[>..] = [];
    name.append(if ends_with(host, ".") { host[..host.len - 1] } else { host });
    name.push(0);
    var parsed = sys::Addr { .. };
    var ok = SSL_set_fd(ssl, fd) == 1;
    if sys::literal(host, 0, parsed) {
        ok = ok && X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), name[0]) == 1;
    } else {
        ok = ok && SSL_ctrl(ssl, CTRL_SET_TLSEXT_HOSTNAME, 0, name[0]) == 1 && SSL_set1_host(ssl, name[0]) == 1;
    }
    if ok { return ssl; }
    SSL_free(ssl);
    return 0;
}

enum Went { On, Wait, End, Failed }

// Judges the result of a call that did not succeed. shaking says that the
// handshake is not complete.
fn judge(ssl: u64, result: i32, shaking: bool) -> Went, Fault {
    let kind = SSL_get_error(ssl, result);
    if kind == ERROR_WANT_READ || kind == ERROR_WANT_WRITE { return Went.Wait, Fault.None; }
    if kind == ERROR_ZERO_RETURN && !shaking { return Went.End, Fault.None; }
    let reason = (ERR_get_error() & REASON_MASK) as i64;
    if shaking && (reason == REASON_VERIFY_FAILED || SSL_get_verify_result(ssl) != 0) {
        return Went.Failed, Fault.Certificate;
    }
    if kind != ERROR_SYSCALL && reason >= ALERTS && reason < ALERTS_END { return Went.Failed, Fault.Alert; }
    if !shaking && (kind == ERROR_SYSCALL || reason == REASON_UNEXPECTED_EOF) { return Went.Failed, Fault.Lost; }
    return Went.Failed, Fault.Protocol;
}

// After a read that waits: a record has come in part. The second question is for one
// of which only the header has come, which is not pending.
fn in_record(ssl: u64) -> bool { SSL_has_pending(ssl) == 1 || ffi::bytes(SSL_rstate_string(ssl), 2) == "RB" }

fn handshake(ssl: u64) -> Went, Fault {
    ERR_clear_error();
    let r = SSL_connect(ssl);
    if r == 1 { return Went.On, Fault.None; }
    let went, fault = judge(ssl, r, true);
    return went, fault;
}
