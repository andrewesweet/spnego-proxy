use std::env;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;
use std::time::Instant;

const BUF: usize = 64 * 1024;

fn echo_conn(mut s: TcpStream) {
    let mut buf = vec![0u8; BUF];
    loop {
        let n = match s.read(&mut buf) { Ok(0) | Err(_) => break, Ok(n) => n };
        if s.write_all(&buf[..n]).is_err() { break; }
    }
}

fn sink(listen: &str, hold: bool) {
    let listener = TcpListener::bind(listen).unwrap();
    eprintln!("READY {}", listener.local_addr().unwrap());
    if hold {
        let mut keep = Vec::new();
        for c in listener.incoming() {
            match c { Ok(c) => keep.push(c), Err(_) => continue }
        }
    } else {
        for c in listener.incoming() {
            let c = match c { Ok(c) => c, Err(_) => continue };
            thread::spawn(move || echo_conn(c));
        }
    }
}

fn one_connection(addr: &str, bytes: u64) -> (f64, u64) {
    let mut w = TcpStream::connect(addr).unwrap();
    let mut r = w.try_clone().unwrap();
    let start = Instant::now();
    let wt = thread::spawn(move || {
        let buf = vec![0x5au8; BUF];
        let mut left = bytes;
        while left > 0 {
            let n = left.min(BUF as u64) as usize;
            if w.write_all(&buf[..n]).is_err() { return left; }
            left -= n as u64;
        }
        let _ = w.shutdown(Shutdown::Write);
        left
    });
    let rt = thread::spawn(move || {
        let mut buf = vec![0u8; BUF];
        let mut left = bytes;
        while left > 0 {
            let n = match r.read(&mut buf[..left.min(BUF as u64) as usize]) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            left -= n as u64;
        }
        left
    });
    let wl = wt.join().unwrap();
    let rl = rt.join().unwrap();
    (start.elapsed().as_secs_f64(), wl + rl)
}

fn loadgen(addr: &str, bytes: u64, conns: usize) {
    let start = Instant::now();
    let mut hs = Vec::new();
    for _ in 0..conns {
        let a = addr.to_owned();
        hs.push(thread::spawn(move || one_connection(&a, bytes)));
    }
    let mut remaining = 0u64;
    for h in hs { remaining += h.join().unwrap().1; }
    let elapsed = start.elapsed().as_secs_f64();
    let total = bytes * conns as u64 * 2;
    println!("conns {} bytes_per_conn {} elapsed {:.6} total_bytes {} mib_s {:.2} remaining {}",
        conns, bytes, elapsed, total, total as f64 / elapsed / (1024.0 * 1024.0), remaining);
}

fn idle(addr: &str, n: usize) {
    let mut conns = Vec::with_capacity(n);
    for _ in 0..n {
        match TcpStream::connect(addr) {
            Ok(c) => conns.push(c),
            Err(e) => { eprintln!("connect error {e}"); break; }
        }
    }
    eprintln!("CONNECTED {}", conns.len());
    loop { thread::sleep(std::time::Duration::from_secs(3600)); }
}

fn main() {
    let a: Vec<String> = env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("sink") => sink(
            a.get(2).map(|s| s.as_str()).unwrap_or("127.0.0.1:18081"),
            a.get(3).map(|s| s == "hold").unwrap_or(false),
        ),
        Some("loadgen") => loadgen(
            a.get(2).unwrap(),
            a.get(3).and_then(|s| s.parse().ok()).unwrap_or(32 * 1024 * 1024),
            a.get(4).and_then(|s| s.parse().ok()).unwrap_or(8),
        ),
        Some("idle") => idle(a.get(2).unwrap(), a.get(3).and_then(|s| s.parse().ok()).unwrap_or(1000)),
        _ => { eprintln!("usage: bench-tools sink|loadgen|idle ..."); std::process::exit(2); }
    }
}
