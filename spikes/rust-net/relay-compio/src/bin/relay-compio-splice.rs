use std::env;
use std::os::fd::{AsRawFd, OwnedFd};
use std::thread;

use compio::driver::op::{Splice, SpliceFlags};
use compio::driver::SharedFd;
use compio::net::{TcpListener, TcpSocket, TcpStream};
use compio::runtime::Runtime;

const BUF: usize = 16 * 1024;

fn pipe() -> (OwnedFd, OwnedFd) {
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        panic!("pipe2: {}", std::io::Error::last_os_error());
    }
    unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
}
use std::os::fd::FromRawFd;

async fn splice_copy(src: SharedFd<TcpStream>, dst: SharedFd<TcpStream>) -> std::io::Result<()> {
    let (r, w) = pipe();
    let r = SharedFd::new(r);
    let w = SharedFd::new(w);
    'outer: loop {
        let op = Splice::new(src.clone(), -1, w.clone(), -1, 64 * 1024, SpliceFlags::empty());
        let out = compio::runtime::submit(op).await;
        let n = out.0?;
        drop(out.1);
        if n == 0 { break; }
        let mut left = n;
        while left > 0 {
            let op = Splice::new(r.clone(), -1, dst.clone(), -1, left, SpliceFlags::empty());
            let out = compio::runtime::submit(op).await;
            let m = match out.0 {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => { drop(out.1); continue; }
                Err(e) => return Err(e),
            };
            drop(out.1);
            if m == 0 { break 'outer; }
            left -= m;
        }
    }
    unsafe { libc::shutdown(dst.as_raw_fd(), libc::SHUT_WR); }
    Ok(())
}

async fn worker(listener: TcpListener, upstream: String) {
    loop {
        let (stream, _) = match listener.accept().await { Ok(x) => x, Err(_) => continue };
        let upstream = upstream.clone();
        compio::runtime::spawn(async move {
            if let Ok(peer) = TcpStream::connect(&upstream).await {
                let c = SharedFd::new(stream);
                let u = SharedFd::new(peer);
                let c2 = c.clone();
                let u2 = u.clone();
                let a = compio::runtime::spawn(async move {
                    let _ = splice_copy(c.clone(), u.clone()).await;
                    drop(c); drop(u);
                });
                let b = compio::runtime::spawn(async move {
                    let _ = splice_copy(u2.clone(), c2.clone()).await;
                    drop(u2); drop(c2);
                });
                a.await;
                b.await;
            }
        }).detach();
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let listen = args.get(1).cloned().unwrap_or_else(|| "127.0.0.1:18080".into());
    let upstream = args.get(2).cloned().unwrap_or_else(|| "127.0.0.1:18081".into());
    let nthr: usize = env::var("RELAY_THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or(12);
    let mut handles = Vec::new();
    for _ in 0..nthr {
        let listen = listen.clone();
        let upstream = upstream.clone();
        handles.push(thread::spawn(move || {
            let rt = Runtime::new().unwrap();
            rt.block_on(async move {
                let socket = TcpSocket::new_v4().await.unwrap();
                socket.set_reuseaddr(true).unwrap();
                socket.set_reuseport(true).unwrap();
                let addr = listen.parse().unwrap();
                socket.bind(addr).await.unwrap();
                let listener = socket.listen(1024).await.unwrap();
                worker(listener, upstream).await;
            });
        }));
    }
    for h in handles { let _ = h.join(); }
}
