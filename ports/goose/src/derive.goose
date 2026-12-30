// The key that Kerberos derives from a password for its AES types with SHA-1
// (RFC 3962): PBKDF2, then the key derivation of RFC 3961. MIT does the same with
// SHA-1 in plain C, and takes most of a login for it.
import std;
import sys;
namespace derive;

const BLOCK = 64;
const DIGEST = 20;
const ROUNDS = 4096;
const AES128 = 17;
const AES256 = 18;
// SHA_CTX and AES_KEY of OpenSSL.
struct Sha { h: u32[5], count: u32[2], data: u32[16], num: u32 }
struct Aes { rounds: u32[60], n: i32 }

extern "libcrypto.so.3" {
    // One block. It uses the SHA instructions of the processor, and starts no OpenSSL.
    fn SHA1_Transform(to: Sha&, piece: const u8&);
    fn AES_set_encrypt_key(key: const u8&, bits: i32, to: Aes&) -> i32;
    fn AES_encrypt(from: const u8&, to: u8&, key: const Aes&);
}

extern "libc.so.6" {
    fn wipe(p: Sha&, n: u64) = "explicit_bzero";
    fn wipe(p: Aes&, n: u64) = "explicit_bzero";
    fn wipe(p: u32&, n: u64) = "explicit_bzero";
}

let FRESH: u32[5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
// "kerberos", folded to 16 bytes as in RFC 3961 5.1.
let KERBEROS = "kerberos\x7b\x9b\x5b\x2b\x93\x13\x2b\x93";

fn put(to: u8[:], at: i64, v: u32) {
    to[at] = (v >> 24) as! u8;
    to[at + 1] = ((v >> 16) & 0xff) as! u8;
    to[at + 2] = ((v >> 8) & 0xff) as! u8;
    to[at + 3] = (v & 0xff) as! u8;
}

fn digest(s: const Sha&, to: u8[:]) { for k in 5 { put(to, 4 * k, s.h[k]); } }

// Ends a hash that has taken `before` bytes with the bytes of text.
fn finish(s: Sha&, before: i64, text: const u8[:]) {
    var rest: u8[>..] = [];
    rest.append(text);
    rest.push(0x80);
    while rest.len % BLOCK != BLOCK - 8 { rest.push(0); }
    let bits = 8 * (before + text.len);
    rest.resize(rest.len + 8, 0);
    put(rest, rest.len - 8, (bits >> 32) as! u32);
    put(rest, rest.len - 4, (bits & 0xffffffff) as! u32);
    for k in rest.len / BLOCK { SHA1_Transform(s, rest[k * BLOCK]); }
    sys::wipe(rest[0], rest.len as u64);
}

// Sets s to a hash after the key of HMAC, with each byte changed by mask.
fn take_key(s: Sha&, key: const u8[:], mask: u8) {
    var piece: u8[BLOCK] = [mask; BLOCK];
    for b, k in key { piece[k] ^= b; }
    SHA1_Transform(s, piece[0]);
    sys::wipe(piece[0], BLOCK);
}

fn pbkdf2(password: const u8[:], salt: const u8[:], rounds: i64, out: u8[:]) {
    var key: u8[..BLOCK] = [];
    if password.len > BLOCK {
        var s = Sha { h: FRESH, .. };
        finish(s, 0, password);
        key.resize(DIGEST, 0);
        digest(s, key);
        wipe(s, 96);
    } else { key.append(password); }
    var inner = Sha { h: FRESH, .. };
    var outer = Sha { h: FRESH, .. };
    take_key(inner, key, 0x36);
    take_key(outer, key, 0x5c);
    // Each later round hashes one digest, and only that part of the block changes.
    var piece: u8[BLOCK] = [0; BLOCK];
    piece[DIGEST] = 0x80;
    put(piece, BLOCK - 4, 8 * (BLOCK + DIGEST) as! u32);
    for part in (out.len + DIGEST - 1) / DIGEST {
        var first: u8[>..] = [];
        first.append(salt);
        for k in 4 { first.push(0); }
        put(first, salt.len, (part + 1) as! u32);
        var s = inner;
        finish(s, BLOCK, first);
        var sum: u32[5] = [0; 5];
        for round in rounds {
            if round > 0 {
                digest(s, piece);
                s = inner;
                SHA1_Transform(s, piece[0]);
            }
            digest(s, piece);
            s = outer;
            SHA1_Transform(s, piece[0]);
            for k in 5 { sum[k] ^= s.h[k]; }
        }
        for k in 5 { put(piece, 4 * k, sum[k]); }
        let at = part * DIGEST;
        for k in min(DIGEST, out.len - at) { out[at + k] = piece[k]; }
        wipe(s, 96);
        wipe(sum[0], 20);
    }
    key.resize(BLOCK, 0);
    sys::wipe(key[0], BLOCK);
    sys::wipe(piece[0], BLOCK);
    wipe(inner, 96);
    wipe(outer, 96);
}

// The key for a type of 16 or 32 bytes.
fn key(password: const u8[:], salt: const u8[:], rounds: i64, out: u8[:]) {
    pbkdf2(password, salt, rounds, out);
    var aes = Aes { .. };
    AES_set_encrypt_key(out[0], 8 * out.len as! i32, aes);
    var from: u8[..16] = KERBEROS;
    for part in out.len / 16 {
        AES_encrypt(from[0], out[16 * part], aes);
        for k in 16 { from[k] = out[16 * part + k]; }
    }
    wipe(aes, 244);
    sys::wipe(from[0], 16);
}
