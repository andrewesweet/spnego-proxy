// Bytes in the C heap. They belong to a connection and not to the thread that
// serves it, so they outlive a worker that failed a run-time check.
import std;
import ffi;
import sys;
namespace blob;

struct Blob { p: u64, at: i64, end: i64, cap: i64 }

fn len(b: const Blob&) -> i64 { b.end - b.at }

fn drop(b: Blob&) {
    if b.p != 0 { sys::free(b.p); }
    b = Blob { .. };
}

fn reserve(b: Blob&, more: i64) {
    assert(more >= 0 && b.at <= b.end && b.end <= b.cap);
    if b.end + more <= b.cap { return; }
    let held = b.end - b.at;
    if b.at > 0 && held + more <= b.cap && b.at >= held {
        sys::memmove_raw(b.p, b.p + b.at as u64, held as u64);
    } else {
        let cap = max(held + more, min(b.cap * 2, b.cap + 262144));
        let p = sys::malloc(cap as u64);
        if p == 0 { abort("out of memory"); }
        if held > 0 { sys::memmove_raw(p, b.p + b.at as u64, held as u64); }
        if b.p != 0 { sys::free(b.p); }
        b.p = p;
        b.cap = cap;
    }
    b.at = 0;
    b.end = held;
}

fn append(b: Blob&, bytes: const u8[:]) {
    if bytes.len == 0 { return; }
    reserve(b, bytes.len);
    sys::copy_out(b.p + b.end as u64, bytes[0], bytes.len as u64);
    b.end += bytes.len;
}

// Copies n bytes that begin at the offset from.
fn read(b: const Blob&, from: i64, n: i64, out: u8[>..<]&) {
    assert(from >= 0 && n >= 0 && from + n <= b.end - b.at);
    if n == 0 { return; }
    let start = out.len;
    out.resize(start + n, 0);
    sys::copy_in(out[start], b.p + (b.at + from) as u64, n as u64);
}

fn read_all(b: const Blob&, out: u8[>..<]&) { read(b, 0, len(b), out); }

// Forgets the first n bytes. Gives the memory back when none is left.
fn skip(b: Blob&, n: i64) {
    assert(n >= 0 && n <= b.end - b.at);
    b.at += n;
    if b.at == b.end { drop(b); }
}

// A copy of all bytes.
fn text(b: const Blob&) -> u8[>..] {
    var out: u8[>..] = [];
    ffi::bytes(b.p + b.at as u64, len(b), out);
    return out;
}

// Replaces the bytes, and keeps the memory if they fit.
fn refill(b: Blob&, bytes: const u8[:]) {
    if bytes.len > b.cap || bytes.len == 0 { set(b, bytes); return; }
    b.at = 0;
    b.end = 0;
    append(b, bytes);
}

fn set(b: Blob&, bytes: const u8[:]) {
    drop(b);
    append(b, bytes);
}
