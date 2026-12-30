// The password, from its file or from the terminal at the start.
import std;
import os;
import ffi;
import sys;
import config;
import shared;
namespace password;

const LIMIT = 4096;
const EMPTY = "password file is empty";
// How long a read waits for the writer of a pipe to finish. The README names it.
const PIPE_WAIT = 500 * 1000000;

const O_NONBLOCK = 0x800;
const O_CLOEXEC = 0x80000;
const O_RDWR = 2;
const S_IFMT = 0xf000;
const S_IFREG = 0x8000;
const S_IFIFO = 0x1000;
const ECHO = 8;

extern "libc.so.6" {
    // open() takes its third argument only with O_CREAT.
    fn open(path: const u8&, flags: i32) -> i32;
    // struct stat of x86-64: st_mode is at 24, st_size at 48.
    fn fstat(fd: i32, out: u8&) -> i32;
    // struct termios: c_lflag is at 12.
    fn tcgetattr(fd: i32, t: u8&) -> i32;
    fn tcsetattr(fd: i32, when: i32, t: const u8&) -> i32;
}

fn mode_of(st: const u8[:]) -> i64 { st[24] | (st[25] as i64) << 8 }

// Reads the file into out without trailing CR and LF. Gives an error text without
// the path, because a log must not name the file.
fn read_file(path: const u8[:], wait: i64, out: u8[..4096]&) -> u8[>..] {
    out.clear();
    var p: u8[>..] = [];
    p.append(path);
    p.push(0);
    let fd = open(p[0], O_NONBLOCK | O_CLOEXEC);
    if fd < 0 { return str("failed to open password file: ", sys::error_text(sys::errno())); }
    defer sys::close(fd);
    var st: u8[256] = [0; 256];
    if fstat(fd, st[0]) != 0 { return str("failed to open password file: ", sys::error_text(sys::errno())); }
    let mode = mode_of(st);
    if (mode & 0x3f) != 0 {
        var text: u8[>..] = [];
        format(text, "password file has insecure permissions ");
        format_int(text, mode & 0x1ff, 8, 4, '0');
        text.append(", want 0600 or stricter");
        return text;
    }
    let kind = mode & S_IFMT;
    if kind != S_IFREG && kind != S_IFIFO { return str("password file is neither a file nor a pipe"); }
    let limit = clock_ns() + wait;
    var buffer: u8[LIMIT + 1] = [0; LIMIT + 1];
    defer sys::wipe(buffer[0], LIMIT + 1);
    var n = 0;
    loop {
        if n > LIMIT { return str("password file is larger than 4096 bytes"); }
        let got = sys::read(fd, buffer[n], (LIMIT + 1 - n) as u64);
        if got > 0 { n += got; continue; }
        let e = if got < 0 { sys::errno() } else { 0 };
        if e != 0 && e != sys::EAGAIN && e != sys::EINTR { return str("failed to read password file: ", sys::error_text(e)); }
        // The end of a file, or of a pipe whose writer has closed it.
        if got == 0 && (kind == S_IFREG || n > 0) { break; }
        if clock_ns() >= limit { return str("password file: no complete value in time"); }
        sleep_ms(2);
    }
    while n > 0 && (buffer[n - 1] == '\n' || buffer[n - 1] == '\r') { n -= 1; }
    if n == 0 { return str(EMPTY); }
    out.append(buffer[..n]);
    return [];
}

fn current(wait: i64, out: u8[..4096]&) -> u8[>..] {
    if blob::len(config::v.password_file) > 0 { return read_file(blob::text(config::v.password_file), wait, out); }
    return if shared::read_typed(out) { [] } else { str("no password is kept") };
}

// Asks on the terminal, without an echo.
fn ask(out: u8[..4096]&) -> u8[>..] {
    out.clear();
    if sys::isatty(0) != 1 { return str("no -password-file, and stdin is not a terminal"); }
    write_stderr("Password: ");
    var t: u8[64] = [0; 64];
    let known = tcgetattr(0, t[0]) == 0;
    let before = t;
    if known { t[12] = t[12] & ~(ECHO as u8); tcsetattr(0, 0, t[0]); }
    var line: u8[>..] = [];
    let got = read_line(line);
    if known { tcsetattr(0, 0, before[0]); }
    write_stderr("\n");
    let value = trim_end_of_line(line);
    if !got || value.len == 0 { return str("no password was given"); }
    if value.len > LIMIT { return str("the password is larger than 4096 bytes"); }
    out.append(value);
    sys::wipe(line[0], line.len as u64);
    return [];
}

fn trim_end_of_line(s: const u8[:]) -> const u8[:] {
    var n = s.len;
    while n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r') { n -= 1; }
    return s[..n];
}
