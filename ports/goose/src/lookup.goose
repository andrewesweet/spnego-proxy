// Name lookup with the resolver of the system, which blocks.
import std;
import ffi;
import sys;
import blob;
import shared;
namespace lookup;

// The addresses of a host. Blocks as long as the resolver of the system does.
fn resolve(host: const u8[:], port: i64, out: sys::Addr[>..]&) -> i32 {
    var one = sys::Addr { .. };
    if sys::literal(host, port, one) { out.push(one); return 0; }
    let name = str(host, "\0");
    let service = "0\0";
    let hints = sys::AddrInfo { flags: 0, family: sys::AF_UNSPEC, socktype: sys::SOCK_STREAM, protocol: 0,
                                addrlen: 0, addr: 0, canon: 0, next: 0 };
    var list: u64 = 0;
    let code = sys::getaddrinfo(name[0], service[0], hints, list);
    if code != 0 { return code; }
    var p = list;
    while p != 0 {
        var info = sys::AddrInfo { .. };
        sys::copy_in(info, p, 48);
        if info.addrlen <= 28 && (info.family == sys::AF_INET || info.family == sys::AF_INET6) {
            one.b = [0; 28];
            one.len = info.addrlen;
            sys::copy_in(one.b[0], info.addr, info.addrlen);
            sys::set_port(one, port);
            out.push(one);
        }
        p = info.next;
    }
    sys::freeaddrinfo(list);
    return 0;
}

// The families take turns, so that one which stalls does not hold up the other
// (RFC 8305). The order within a family stays.
fn interleave(found: const sys::Addr[:]) -> sys::Addr[>..] {
    var turns: sys::Addr[>..] = [];
    var next = [0, 0];
    var family = if found.len > 0 { sys::family(found[0]) } else { 0 };
    while turns.len < found.len {
        for side in 2 {
            while next[side] < found.len && (sys::family(found[next[side]]) == family) != (side == 0) { next[side] += 1; }
            if next[side] < found.len { turns.push(found[next[side]]); next[side] += 1; }
        }
    }
    return turns;
}

// Looks a name up for a loop. The place k in the shared memory gets the answer.
thread_fn worker(k: i64, host: u8[..256], port: i64) {
    var found: sys::Addr[>..] = [];
    let code = resolve(host, port, found);
    var route = blob::Blob { .. };
    blob::append(route, bytes_of(interleave(found)));
    shared::finish_lookup(k, code, route);
}
