// How far extern fn goes: each kind of C interface that the proxy needs, with no C of
// our own. Ends with an error if one does not work.
import std;
import os;
import ffi;
import sys;

struct AddrInfo { flags: i32, family: i32, kind: i32, proto: i32, len: u32, pad 4, addr: u64, name: u64, next: u64 }
struct IoVec { base: u64, len: u64 }
struct TimeSpec { sec: i64, nsec: i64 }

const SIGTERM = 15;
const F_GETFL = 3;
const SYS_FCNTL = 72;

extern "libc.so.6" {
    fn getaddrinfo(node: const u8&, service: const u8&, hints: AddrInfo&, out: u64&) -> i32;
    fn freeaddrinfo(p: u64);
    fn copy_in(to: AddrInfo&, from: u64, n: u64) -> u64 = "memcpy";
    fn copy_in(to: sys::SockAddr4&, from: u64, n: u64) -> u64 = "memcpy";
    fn writev(fd: i32, v: const IoVec&, n: i32) -> i64;
    fn clock_gettime(id: i32, t: TimeSpec&) -> i32;
    fn sigaddset(set: u64[16]&, sig: i32) -> i32;
    fn pthread_sigmask(how: i32, set: u64[16]&, old: u64) -> i32;
    fn signalfd(fd: i32, set: u64[16]&, flags: i32) -> i32;
    fn getpid() -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn dlsym(lib: u64, name: const u8&) -> u64;
}

extern "libcrypto.so.3" {
    fn EVP_MD_fetch(ctx: u64, name: const u8&, props: u64) -> u64;
    fn EVP_Digest(data: const u8&, n: u64, out: u8&, len: u32&, md: u64, engine: u64) -> i32;
}

fn show(what: const u8[:], ok: bool) {
    print(if ok { "works  " } else { "FAILS  " }, what);
    if !ok { exit(1); }
}

fn main() {
    var t = TimeSpec { 0, 0 };
    show("a structure that C fills", clock_gettime(0, t) == 0 && t.sec > 1700000000);

    show("errno", sys::close(-1) == -1 && sys::errno() == 9 && sys::error_text() == "Bad file descriptor");

    var hints = AddrInfo { family: sys::AF_INET, kind: sys::SOCK_STREAM, .. };
    var list: u64 = 0;
    let host = "localhost\0";
    let port = "8080\0";
    let r = getaddrinfo(host[0], port[0], hints, list);
    var info = AddrInfo { .. };
    copy_in(info, list, 48);
    var a = sys::loopback(0);
    copy_in(a, info.addr, 16);
    freeaddrinfo(list);
    show("a pointer to a pointer, and a list that C owns", r == 0 && a == sys::loopback(8080));

    var fds: i32[2] = [0, 0];
    sys::pipe2(fds[0], sys::SOCK_NONBLOCK);
    let one = "two ";
    let two = "pieces";
    let v = [IoVec { sys::address_of(one[0]), 4 }, IoVec { sys::address_of(two[0]), 6 }];
    var got: u8[32] = [0; 32];
    let n = writev(fds[1], v[0], 2);
    show("a structure that points into Goose storage", n == 10 && sys::read(fds[0], got[0], 32) == 10
        && got[..10] == "two pieces");

    show("fcntl, through syscall()", (sys::syscall3(SYS_FCNTL, fds[0], F_GETFL, 0) & sys::SOCK_NONBLOCK) != 0);

    var set: u64[16] = [0; 16];
    sigaddset(set, SIGTERM);
    pthread_sigmask(0, set, 0);
    let sfd = signalfd(-1, set, sys::SOCK_NONBLOCK);
    kill(getpid(), SIGTERM);
    var info_bytes: u8[128] = [0; 128];
    show("a signal without a handler", sys::read(sfd, info_bytes[0], 128) == 128 && info_bytes[0] == SIGTERM);

    let sha = "SHA256\0";
    let md = EVP_MD_fetch(0, sha[0], 0);
    var out: u8[32] = [0; 32];
    var len: u32    = 0;
    let empty = "\0";
    EVP_Digest(empty[0], 0, out[0], len, md, 0);
    show("a handle that lives long", len == 32 && out[0] == 0xe3 && out[31] == 0x55);

    let puts = "puts\0";
    show("a pointer to a function of a library", dlsym(0, puts[0]) != 0);

    // What a call and a copy through a declaration cost.
    let cell = sys::calloc(1, 8);
    let from = clock_ns();
    var sum = 0;
    for i in 10000000 { sys::poke_i32(cell, i as i32); sum += sys::peek_i32(cell); }
    let ns = (clock_ns() - from) / 100000;
    show("foreign memory", sum == 49999995000000);
    print("a write and a read of four foreign bytes take ", ns / 100, ".", if ns % 100 < 10 { "0" } else { "" }, ns % 100, " ns");
}
