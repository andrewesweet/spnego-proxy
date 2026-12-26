use std::env;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[cfg(feature = "jemalloc")]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

const BUF: usize = 16 * 1024;

async fn relay_once(mut client: TcpStream, mut upstream: TcpStream) {
    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();
    let up = async {
        let mut buf = [0u8; BUF];
        loop {
            let n = match cr.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => n };
            if uw.write_all(&buf[..n]).await.is_err() { break; }
        }
        let _ = uw.shutdown().await;
    };
    let down = async {
        let mut buf = [0u8; BUF];
        loop {
            let n = match ur.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => n };
            if cw.write_all(&buf[..n]).await.is_err() { break; }
        }
        let _ = cw.shutdown().await;
    };
    tokio::join!(up, down);
}

async fn worker(listener: TcpListener, upstream: String) {
    loop {
        let (client, _) = match listener.accept().await { Ok(x) => x, Err(_) => continue };
        let upstream = upstream.clone();
        tokio::spawn(async move {
            if let Ok(u) = TcpStream::connect(upstream).await {
                relay_once(client, u).await;
            }
        });
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let listen = args.get(1).cloned().unwrap_or_else(|| "127.0.0.1:18080".into());
    let upstream = args.get(2).cloned().unwrap_or_else(|| "127.0.0.1:18081".into());
    let mode = args.get(3).cloned().unwrap_or_else(|| "mt".into());
    if mode == "ct" {
        let nthr: usize = env::var("RELAY_THREADS").ok().and_then(|s| s.parse().ok()).unwrap_or(12);
        let mut handles = Vec::new();
        for _ in 0..nthr {
            let listen = listen.clone();
            let upstream = upstream.clone();
            handles.push(std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                rt.block_on(async move {
                    let socket = tokio::net::TcpSocket::new_v4().unwrap();
                    socket.set_reuseaddr(true).unwrap();
                    socket.set_reuseport(true).unwrap();
                    socket.bind(listen.parse().unwrap()).unwrap();
                    let listener = socket.listen(1024).unwrap();
                    worker(listener, upstream).await;
                });
            }));
        }
        for h in handles { let _ = h.join(); }
    } else {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let listener = TcpListener::bind(&listen).await.unwrap();
            worker(listener, upstream).await;
        });
    }
}
