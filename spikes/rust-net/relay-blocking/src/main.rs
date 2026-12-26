use std::env;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;

const BUF: usize = 16 * 1024;

fn copy_loop(mut src: TcpStream, mut dst: TcpStream) {
    let mut buf = [0u8; BUF];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if dst.write_all(&buf[..n]).is_err() { break; }
    }
    let _ = dst.shutdown(Shutdown::Write);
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
            let t = thread::spawn(move || copy_loop(peer, client));
            copy_loop(c2, p2);
            let _ = t.join();
        });
    }
}
