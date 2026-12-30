// The kernel and libc, declared in Goose. Numbers and layouts are those of Linux
// on x86-64 with glibc.
import std;
import ffi;
namespace sys;

// sockaddr_in or sockaddr_in6, as the kernel writes it.
struct Addr { len: u32, b: u8[28] }
// The kernel packs struct epoll_event on x86-64 only.
struct EpollEvent { events: u32, data: u64 }
struct Linger { on: i32, seconds: i32 }
struct AddrInfo {
    flags:    i32,
    family:   i32,
    socktype: i32,
    protocol: i32,
    addrlen:  u32,
    pad 4,
    addr:  u64,
    canon: u64,
    next:  u64,
}
struct SigInfo { signo: i32, rest: u8[124] }

const AF_UNSPEC = 0;
const AF_INET = 2;
const AF_INET6 = 10;
const SOCK_STREAM = 1;
const SOCK_NONBLOCK = 0x800;
const SOCK_CLOEXEC = 0x80000;
const SOL_SOCKET = 1;
const SO_REUSEADDR = 2;
const SO_ERROR = 4;
const SO_KEEPALIVE = 9;
const SO_LINGER = 13;
const SO_RCVBUF = 8;
const SO_RCVLOWAT = 18;
const SO_BUF_LOCK = 72;
const SOCK_RCVBUF_LOCK = 2;
const IPPROTO_TCP = 6;
const IPPROTO_IPV6 = 41;
const IPV6_V6ONLY = 26;
const TCP_NODELAY = 1;
const TCP_KEEPIDLE = 4;
const TCP_KEEPINTVL = 5;
const TCP_WINDOW_CLAMP = 10;
const TCP_NOTSENT_LOWAT = 25;
const SHUT_WR = 1;
const SHUT_RDWR = 2;
const MSG_PEEK = 2;
const MSG_NOSIGNAL = 0x4000;

const EPOLL_CTL_ADD = 1;
const EPOLL_CTL_DEL = 2;
const EPOLL_CTL_MOD = 3;
const EPOLLIN = 0x1;
const EPOLLPRI = 0x2;
const EPOLLOUT = 0x4;
const EPOLLERR = 0x8;
const EPOLLHUP = 0x10;
const EPOLLRDHUP = 0x2000;
const EPOLLEXCLUSIVE = 0x10000000;
const EPOLLET = 0x80000000;

const SPLICE_F_MOVE = 1;
const SPLICE_F_NONBLOCK = 2;

const SIOCOUTQ = 0x5411;
const FIONREAD = 0x541B;
const SYS_IOCTL = 16;
const SYS_FCNTL = 72;
const F_SETPIPE_SZ = 1031;
const SIGINT = 2;
const SIGPIPE = 13;
const SIGTERM = 15;
const SIG_IGN = 1;

const EINTR = 4;
const EAGAIN = 11;
const RLIMIT_NOFILE = 7;
const EINVAL = 22;
const EAFNOSUPPORT = 97;
const ENETDOWN = 100;
const ENETUNREACH = 101;
const ECONNABORTED = 103;
const ECONNRESET = 104;
const ETIMEDOUT = 110;
const ECONNREFUSED = 111;
const EHOSTDOWN = 112;
const EHOSTUNREACH = 113;
const EINPROGRESS = 115;
const EOWNERDEAD = 130;

const EAI_AGAIN = -3;

extern "libc.so.6" {
    fn errno_location() -> u64 = "__errno_location";
    fn strerror(e: i32) -> u64;
    fn close(fd: i32) -> i32;
    fn socket(domain: i32, kind: i32, proto: i32) -> i32;
    fn bind(fd: i32, a: const u8&, len: u32) -> i32;
    fn listen(fd: i32, backlog: i32) -> i32;
    fn connect(fd: i32, a: const u8&, len: u32) -> i32;
    fn accept4(fd: i32, a: u8&, len: u32&, flags: i32) -> i32;
    fn getsockname(fd: i32, a: u8&, len: u32&) -> i32;
    fn setsockopt(fd: i32, level: i32, opt: i32, v: const i32&, len: u32) -> i32;
    fn setsockopt(fd: i32, level: i32, opt: i32, v: const Linger&, len: u32) -> i32;
    fn getsockopt(fd: i32, level: i32, opt: i32, v: i32&, len: u32&) -> i32;
    fn shutdown(fd: i32, how: i32) -> i32;
    fn getrlimit(what: i32, limits: u64&) -> i32;
    fn setrlimit(what: i32, limits: const u64&) -> i32;
    fn recv(fd: i32, p: u8&, n: u64, flags: i32) -> i64;
    fn send(fd: i32, p: const u8&, n: u64, flags: i32) -> i64;
    fn send_from(fd: i32, p: u64, n: u64, flags: i32) -> i64 = "send";
    fn read(fd: i32, p: u8&, n: u64) -> i64;
    fn write(fd: i32, p: const u8&, n: u64) -> i64;
    fn pipe2(fds: i32&, flags: i32) -> i32;
    // Null offsets: sockets and pipes have none.
    fn splice(from: i32, off_in: u64, to: i32, off_out: u64, n: u64, flags: u32) -> i64;
    fn epoll_create1(flags: i32) -> i32;
    fn epoll_ctl(ep: i32, op: i32, fd: i32, ev: EpollEvent&) -> i32;
    fn epoll_wait(ep: i32, evs: EpollEvent&, max: i32, ms: i32) -> i32;
    fn eventfd(init: u32, flags: i32) -> i32;
    fn signal(sig: i32, handler: u64) -> u64;
    fn sigemptyset(set: u8&) -> i32;
    fn sigaddset(set: u8&, sig: i32) -> i32;
    fn pthread_sigmask(how: i32, set: const u8&, old: u64) -> i32;
    // struct timespec is two i64.
    fn sigtimedwait(set: const u8&, info: u64, time: const i64&) -> i32;
    fn setenv(name: const u8&, value: const u8&, overwrite: i32) -> i32;
    fn isatty(fd: i32) -> i32;

    fn inet_pton(family: i32, text: const u8&, out: u8&) -> i32;
    fn inet_ntop(family: i32, from: const u8&, out: u8&, n: u32) -> u64;
    fn getaddrinfo(node: const u8&, service: const u8&, hints: const AddrInfo&, out: u64&) -> i32;
    fn freeaddrinfo(p: u64);
    fn gai_strerror(e: i32) -> u64;

    fn mmap(at: u64, len: u64, prot: i32, flags: i32, fd: i32, off: i64) -> u64;
    fn malloc(n: u64) -> u64;
    fn free(p: u64);
    fn memmove_raw(to: u64, from: u64, n: u64) -> u64 = "memmove";

    // glibc writes syscall() in assembly: it reads no variable argument list.
    fn syscall3(n: i64, a: i64, b: i64, c: i32&) -> i64 = "syscall";
    fn syscall_number(n: i64, a: i64, b: i64, c: i64) -> i64 = "syscall";

    // Foreign memory is read and written by copy, one declaration for each shape.
    fn copy_in(to: u8&, from: u64, n: u64) -> u64 = "memcpy";
    fn copy_in(to: i32&, from: u64, n: u64) -> u64 = "memcpy";
    fn copy_in(to: u64&, from: u64, n: u64) -> u64 = "memcpy";
    fn copy_address(to: Addr&, from: u64, n: u64) -> u64 = "memcpy";
    fn copy_in(to: AddrInfo&, from: u64, n: u64) -> u64 = "memcpy";
    fn copy_out(to: u64, from: const u8&, n: u64) -> u64 = "memcpy";
    // No compiler leaves this one out.
    fn wipe_at(p: u64, n: u64) = "explicit_bzero";
    fn wipe(p: u8&, n: u64) = "explicit_bzero";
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

fn error_text(e: i32) -> u8[>..] { ffi::cstr(strerror(e)) }

// For a structure that holds a pointer into Goose storage. The storage has to outlive its use.
fn address_of(p: const u8&) -> u64 { move_none(p, 0, 0) }

fn peek_u8(p: u64) -> u8 { var v: u8 = 0; copy_in(v, p, 1); return v; }
fn peek_i32(p: u64) -> i32 { var v: i32 = 0; copy_in(v, p, 4); return v; }
fn peek_u64(p: u64) -> u64 { var v: u64 = 0; copy_in(v, p, 8); return v; }
fn poke_i32(p: u64, v: i32) { let x = v; copy_out(p, x, 4); }
fn poke_u8(p: u64, v: u8) { let x = v; copy_out(p, x, 1); }
fn poke_u64(p: u64, v: u64) { let x = v; copy_out(p, x, 8); }

fn check(ok: bool, what: const u8[:]) {
    if !ok { abort(str(what, ": ", error_text(errno()))); }
}

// Raises the limit of open files as far as it goes, and gives it.
fn raise_files() -> i64 {
    var limit: u64[2] = [0, 0];
    if getrlimit(RLIMIT_NOFILE, limit[0]) != 0 { return 0; }
    limit[0] = limit[1];
    setrlimit(RLIMIT_NOFILE, limit[0]);
    return min(limit[1], 1 << 30) as! i64;
}

// Zeroed memory that no thread owns, so it survives the loss of a worker.
fn shared_memory(n: i64) -> u64 {
    let p = mmap(0, n as u64, 3, 0x4022, -1, 0);
    check(p != 0xffffffffffffffff, "mmap");
    return p;
}

fn set_option(fd: i32, level: i32, opt: i32, v: i32) {
    let x = v;
    setsockopt(fd, level, opt, x, 4);
}

// Bytes that the peer has not acknowledged.
fn unacknowledged(fd: i32) -> i64 {
    var n: i32 = 0;
    if syscall3(SYS_IOCTL, fd, SIOCOUTQ, n) < 0 { return 0; }
    return n;
}

fn waiting(fd: i32) -> i64 {
    var n: i32 = 0;
    if syscall3(SYS_IOCTL, fd, FIONREAD, n) < 0 { return 0; }
    return n;
}

// A refusal leaves the pipe as it was.
fn set_pipe_size(fd: i32, n: i64) { syscall_number(SYS_FCNTL, fd, F_SETPIPE_SZ, n); }

fn close_with_reset(fd: i32) {
    let hard = Linger { 1, 0 };
    setsockopt(fd, SOL_SOCKET, SO_LINGER, hard, 8);
    close(fd);
}

fn wake(efd: i32) {
    let one: u8[8] = [1, 0, 0, 0, 0, 0, 0, 0];
    write(efd, one[0], 8);
}

// ---- addresses

fn family(a: const Addr&) -> i64 { a.b[0] | ((a.b[1] as i64) << 8) }
fn port(a: const Addr&) -> i64 { ((a.b[2] as i64) << 8) | a.b[3] }
fn set_port(a: Addr&, p: i64) {
    a.b[2] = (p >> 8) as! u8;
    a.b[3] = (p & 0xff) as! u8;
}

// The host is an address, not a name. False for a name.
fn literal(host: const u8[:], port: i64, out: Addr&) -> bool {
    if host.len == 0 || host.len > 45 { return false; }
    var z: u8[..48] = [];
    z.append(host);
    z.push(0);
    var raw: u8[16] = [0; 16];
    out.b = [0; 28];
    if inet_pton(AF_INET, z[0], raw[0]) == 1 {
        out.len = 16;
        out.b[0] = AF_INET;
        for i in 4 { out.b[4 + i] = raw[i]; }
    } else if inet_pton(AF_INET6, z[0], raw[0]) == 1 {
        out.len = 28;
        out.b[0] = AF_INET6;
        for i in 16 { out.b[8 + i] = raw[i]; }
    } else {
        return false;
    }
    set_port(out, port);
    return true;
}

fn host_text(a: const Addr&, out: u8[..64]&) {
    var text: u8[64] = [0; 64];
    let at = if family(a) == AF_INET6 { 8 } else { 4 };
    inet_ntop(family(a) as! i32, a.b[at], text[0], 64);
    let end = position(text, 0);
    out.append(text[..end]);
}

fn text(a: const Addr&) -> u8[..64] {
    var out: u8[..64] = [];
    if family(a) == AF_INET6 {
        out.push('[');
        host_text(a, out);
        out.push(']');
    } else {
        host_text(a, out);
    }
    format(out, ":", port(a));
    return out;
}
