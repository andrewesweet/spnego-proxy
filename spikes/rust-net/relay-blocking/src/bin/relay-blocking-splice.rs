use std::env;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::thread;

struct Pipe(i32, i32);
impl Drop for Pipe {
    fn drop(&mut self) {
        unsafe { libc::close(self.0); libc::close(self.1); }
    }
}

fn splice_copy(src: TcpStream, dst: TcpStream) {
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 { return; }
    let pipe = Pipe(fds[0], fds[1]);
    loop {
        let n = unsafe { libc::splice(src_fd, std::ptr::null_mut(), pipe.1, std::ptr::null_mut(), 64 * 1024, 0) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted { continue; }
            break;
        }
        if n == 0 { break; }
        let mut left = n;
        while left > 0 {
            let m = unsafe { libc::splice(pipe.0, std::ptr::null_mut(), dst_fd, std::ptr::null_mut(), left as usize, 0) };
            if m < 0 {
                let e = std::io::Error::last_os_error();
                if e.kind() == std::io::ErrorKind::Interrupted { continue; }
                return;
            }
            if m == 0 { return; }
            left -= m;
        }
    }
    unsafe { libc::shutdown(dst_fd, libc::SHUT_WR); }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let listen = args.get(1).cloned().unwrap_or_else(|| "127.0.0.1:18080".into());
    let upstream = args.get(2).cloned().unwrap_or_else(|| "127.0.0.1:18081".into());
    let listener = TcpListener::bind(&listen).unwrap();
    for client in listener.incoming() {
        let client = match client { Ok(c) => c, Err(_) => continue };
        let upstream = upstream.clone();
        thread::spawn(move || {
            let peer = match TcpStream::connect(&upstream) { Ok(p) => p, Err(_) => return };
            let (c2, p2) = match (client.try_clone(), peer.try_clone()) {
                (Ok(a), Ok(b)) => (a, b),
                _ => return,
            };
            let t = thread::spawn(move || splice_copy(peer, client));
            splice_copy(c2, p2);
            let _ = t.join();
        });
    }
}
