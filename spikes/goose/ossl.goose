// OpenSSL 3 as a client, declared in Goose from ssl.h.
import std;
import ffi;
import sys;
namespace ossl;

const VERIFY_PEER = 1;
const CTRL_SET_TLSEXT_HOSTNAME = 55;
const CTRL_SET_MIN_PROTO_VERSION = 123;
const TLS1_2_VERSION = 0x303;
const ERROR_WANT_READ:   i32 = 2;
const ERROR_WANT_WRITE:  i32 = 3;
const ERROR_ZERO_RETURN: i32 = 6;

extern "libssl.so.3" {
    fn TLS_client_method() -> u64;
    fn SSL_CTX_new(method: u64) -> u64;
    fn SSL_CTX_ctrl(ctx: u64, cmd: i32, n: i64, p: u64) -> i64;
    fn SSL_CTX_set_verify(ctx: u64, mode: i32, callback: u64);
    fn SSL_CTX_load_verify_file(ctx: u64, file: const u8&) -> i32;
    fn SSL_CTX_set_default_verify_paths(ctx: u64) -> i32;
    fn SSL_new(ctx: u64) -> u64;
    fn SSL_free(ssl: u64);
    fn SSL_set_fd(ssl: u64, fd: i32) -> i32;
    fn SSL_ctrl(ssl: u64, cmd: i32, n: i64, p: const u8&) -> i64;
    fn SSL_set1_host(ssl: u64, name: const u8&) -> i32;
    fn SSL_connect(ssl: u64) -> i32;
    fn SSL_get_error(ssl: u64, ret: i32) -> i32;
    fn SSL_get_verify_result(ssl: u64) -> i64;
    fn SSL_get_version(ssl: u64) -> u64;
    fn SSL_read(ssl: u64, p: u8&, n: i32) -> i32;
    fn SSL_write(ssl: u64, p: const u8&, n: i32) -> i32;
}

extern "libcrypto.so.3" {
    fn ERR_clear_error();
    fn ERR_get_error() -> u64;
    fn ERR_error_string_n(e: u64, p: u8&, n: u64);
    fn X509_verify_cert_error_string(e: i64) -> u64;
}

// The context is a handle that any thread may use.
fn client(ca_file: const u8[:]) -> u64 {
    let ctx = SSL_CTX_new(TLS_client_method());
    if ctx == 0 { abort("SSL_CTX_new"); }
    SSL_CTX_ctrl(ctx, CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, 0);
    SSL_CTX_set_verify(ctx, VERIFY_PEER, 0);
    if ca_file.len > 0 {
        var path: u8[>..] = [];
        path.append(ca_file);
        path.push(0);
        if SSL_CTX_load_verify_file(ctx, path[0]) != 1 { abort(str("cannot load ", ca_file)); }
    } else {
        SSL_CTX_set_default_verify_paths(ctx);
    }
    return ctx;
}

fn session(ctx: u64, fd: i32, name: const u8[:]) -> u64 {
    let ssl = SSL_new(ctx);
    if ssl == 0 { return 0; }
    var z: u8[>..] = [];
    z.append(name);
    z.push(0);
    if SSL_set1_host(ssl, z[0]) != 1 || SSL_ctrl(ssl, CTRL_SET_TLSEXT_HOSTNAME, 0, z[0]) != 1
        || SSL_set_fd(ssl, fd) != 1 {
        SSL_free(ssl);
        return 0;
    }
    return ssl;
}

fn reason(ssl: u64) -> u8[>..] {
    let v = SSL_get_verify_result(ssl);
    if v != 0 { return str("certificate: ", ffi::cstr(X509_verify_cert_error_string(v))); }
    var b: u8[256] = [0; 256];
    ERR_error_string_n(ERR_get_error(), b[0], 256);
    return str(b[..max(find(b, "\0"), 0)]);
}
