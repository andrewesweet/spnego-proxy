// The kernel and libc, declared in Goose. The numbers and layouts are those of
// Linux on x86-64 with glibc.
import std;
import ffi;
namespace sys;

struct SockAddr4 { family: u16, port_be: u16, addr: u8[4], zero: u64 }
// The kernel packs struct epoll_event on x86-64 only. arm64 needs `pad 4` before data.
struct EpollEvent { events: u32, data: u64 }

const AF_INET = 2;
const SOCK_STREAM = 1;
const SOCK_NONBLOCK = 0x800;
const SOCK_CLOEXEC = 0x80000;
const SOL_SOCKET = 1;
const SO_REUSEADDR = 2;
const SO_ERROR = 4;
const IPPROTO_TCP = 6;
const TCP_NODELAY = 1;
const SHUT_WR = 1;
const MSG_PEEK = 2;
const MSG_NOSIGNAL = 0x4000;

const EPOLL_CTL_ADD = 1;
const EPOLLIN = 0x1;
const EPOLLOUT = 0x4;
const EPOLLRDHUP = 0x2000;
const EPOLLEXCLUSIVE = 0x10000000;
const EPOLLET = 0x80000000;

const SPLICE_F_MOVE = 1;
const SPLICE_F_NONBLOCK = 2;

const CLOSE_RANGE_UNSHARE = 2;
const FIONREAD = 0x541B;
const SYS_IOCTL = 16;
const SIGPIPE = 13;
const SIG_IGN = 1;

const EINTR = 4;
const EAGAIN = 11;
const EINPROGRESS = 115;

extern "libc.so.6" {
    fn errno_location() -> u64 = "__errno_location";
    fn strerror(e: i32) -> u64;
    fn close(fd: i32) -> i32;
    fn socket(domain: i32, kind: i32, proto: i32) -> i32;
    fn bind(fd: i32, a: const SockAddr4&, len: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn getsockname(fd: i32, a: SockAddr4&, len: u32&) -> i32;
    fn connect(fd: i32, a: const SockAddr4&, len: u32) -> i32;
    // The address is not wanted, so both pointers are passed as null.
    fn accept4(fd: i32, a: u64, len: u64, flags: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, opt: i32, v: const i32&, len: u32) -> i32;
    fn getsockopt(fd: i32, level: i32, opt: i32, v: i32&, len: u32&) -> i32;
    fn getpeername(fd: i32, a: SockAddr4&, len: u32&) -> i32;
    fn shutdown(fd: i32, how: i32) -> i32;
    fn recv(fd: i32, p: u8&, n: u64, flags: i32) -> i64;
    fn send(fd: i32, p: const u8&, n: u64, flags: i32) -> i64;
    fn read(fd: i32, p: u8&, n: u64) -> i64;
    fn write(fd: i32, p: const u8&, n: u64) -> i64;
    fn pipe2(fds: i32&, flags: i32) -> i32;
    // Null offsets: sockets and pipes have none.
    fn splice(from: i32, off_in: u64, to: i32, off_out: u64, n: u64, flags: u32) -> i64;
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(ep: i32, op: i32, fd: i32, ev: EpollEvent&) -> i32;
    fn epoll_wait(ep: i32, evs: EpollEvent&, max: i32, ms: i32) -> i32;
    fn eventfd(init: u32, flags: i32) -> i32;
    fn close_range(first: u32, last: u32, flags: i32) -> i32;
    fn signal(sig: i32, handler: u64) -> u64;
    fn mmap(at: u64, len: u64, prot: i32, flags: i32, fd: i32, off: i64) -> u64;
    fn calloc(n: u64, size: u64) -> u64;
    fn free(p: u64);
    // glibc writes syscall() in assembly: it reads no variable argument list.
    fn syscall3(n: i64, a: i64, b: i64, c: u64) -> i64 = "syscall";

    // Foreign memory is read and written by copy, one shape for each declaration.
    fn copy_in(to: u8&, from: u64, n: u64) -> u64 = "memcpy";
    fn copy_in(to: i32&, from: u64, n: u64) -> u64 = "memcpy";
    fn copy_in(to: u64&, from: u64, n: u64) -> u64 = "memcpy";
    fn copy_out(to: u64, from: const u8&, n: u64) -> u64 = "memcpy";
    fn copy_out(to: u64, from: const i32&, n: u64) -> u64 = "memcpy";
    fn copy_out(to: u64, from: const u64&, n: u64) -> u64 = "memcpy";
    // memmove returns its first argument: with n = 0, the address of a Goose value.
    fn move_none(p: const u8&, from: u64, n: u64) -> u64 = "memmove";
}

fn errno() -> i32 {
    var e: i32 = 0;
    copy_in(e, errno_location(), 4);
    return e;
}

fn error_text() -> u8[>..] { ffi::cstr(strerror(errno())) }

// For a structure that holds a pointer into Goose storage. The storage has to outlive its use.
fn address_of(p: const u8&) -> u64 { move_none(p, 0, 0) }

fn peek_i32(p: u64) -> i32 { var v: i32 = 0; copy_in(v, p, 4); return v; }
fn peek_u64(p: u64) -> u64 { var v: u64 = 0; copy_in(v, p, 8); return v; }
fn poke_i32(p: u64, v: i32) { let x = v; copy_out(p, x, 4); }

fn check(ok: bool, what: const u8[:]) {
    if !ok { abort(str(what, ": ", error_text())); }
}

fn swap16(v: i64) -> u16 { (((v & 0xff) << 8) | ((v >> 8) & 0xff)) as! u16 }

fn loopback(port: i64) -> SockAddr4 {
    SockAddr4 { family: AF_INET, port_be: swap16(port), addr: [127, 0, 0, 1], zero: 0 }
}

fn listen_loopback(port: i64) -> i32 {
    let fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    check(fd >= 0, "socket");
    let one: i32 = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, one, 4);
    let a = loopback(port);
    check(bind(fd, a, 16) == 0, "bind");
    check(listen(fd, 4096) == 0, "listen");
    return fd;
}

fn local_port(fd: i32) -> i64 {
    var a = loopback(0);
    var len: u32 = 16;
    check(getsockname(fd, a, len) == 0, "getsockname");
    return swap16(a.port_be);
}

// Bytes that wait in a pipe or a socket.
fn waiting(fd: i32) -> i64 {
    let p = calloc(1, 8);
    syscall3(SYS_IOCTL, fd, FIONREAD, p);
    let n = peek_i32(p);
    free(p);
    return n;
}
