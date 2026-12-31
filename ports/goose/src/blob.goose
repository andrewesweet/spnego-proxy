// Bytes in the C heap. They belong to a connection and not to the thread that
// serves it, so they outlive a worker that failed a run-time check.
import std;
import ffi;
import sys;
namespace blob;

struct Blob { p: u64, at: i32, end: i32, cap: i32 }
const MOST = 0x7fffffff;

fn len(b: const Blob&) -> i64 { (b.end as i64) - b.at }

fn drop(b: Blob&) {
    if b.p != 0 { sys::free(b.p); }
    b = Blob { .. };
}

// The next size, which leaves room for more as long as it fits.
fn grown(cap: i64, need: i64) -> i64 { max(need, min(min(cap * 2, cap + 262144), MOST)) }

fn reserve(b: Blob&, more: i64) {
    assert(more >= 0 && b.at <= b.end && b.end <= b.cap);
    let cap = b.cap as i64;
    if more <= cap - b.end { return; }
    let held = len(b);
    if b.at > 0 && held + more <= cap && b.at >= held {
        sys::memmove_raw(b.p, b.p + b.at as u64, held as u64);
    } else {
        let room = grown(cap, held + more);
        assert(room <= MOST);
        let p = sys::malloc(room as u64);
        if p == 0 { abort("out of memory"); }
        if held > 0 { sys::memmove_raw(p, b.p + b.at as u64, held as u64); }
        if b.p != 0 { sys::free(b.p); }
        b.p = p;
        b.cap = room as! i32;
    }
    b.at = 0;
    b.end = held as! i32;
}

fn append(b: Blob&, bytes: const u8[:]) {
    if bytes.len == 0 { return; }
    reserve(b, bytes.len);
    sys::copy_out(b.p + b.end as u64, bytes[0], bytes.len as u64);
    b.end = (b.end + bytes.len) as! i32;
}

// Copies n bytes that begin at the offset from.
fn read(b: const Blob&, from: i64, n: i64, out: u8[>..<]&) {
    assert(from >= 0 && n >= 0 && from + n <= len(b));
    if n == 0 { return; }
    let start = out.len;
    out.resize(start + n, 0);
    sys::copy_in(out[start], b.p + (b.at + from) as u64, n as u64);
}

fn read_all(b: const Blob&, out: u8[>..<]&) { read(b, 0, len(b), out); }

// Forgets the first n bytes. Gives the memory back when none is left.
fn skip(b: Blob&, n: i64) {
    assert(n >= 0 && n <= len(b));
    b.at = (b.at + n) as! i32;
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
