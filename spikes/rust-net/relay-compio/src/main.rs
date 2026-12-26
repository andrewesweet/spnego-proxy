use std::env;
use std::thread;

use compio::io::util::copy_bidirectional_with_sizes;
use compio::net::{TcpListener, TcpSocket, TcpStream};
use compio::runtime::Runtime;

const BUF: usize = 16 * 1024;

async fn worker(listener: TcpListener, upstream: String) {
    loop {
        let (stream, _) = match listener.accept().await { Ok(x) => x, Err(_) => continue };
        let upstream = upstream.clone();
        compio::runtime::spawn(async move {
            if let Ok(peer) = TcpStream::connect(&upstream).await {
                let _ = copy_bidirectional_with_sizes(stream, peer, BUF, BUF).await;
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
