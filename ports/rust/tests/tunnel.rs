//! The relay behind a CONNECT, on a simulated clock and in-memory connections.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::BytesMut;
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion};
use socket2::SockRef;
use spnego_proxy::dial::Stream;
use spnego_proxy::splice::Socket;
use spnego_proxy::tunnel::{Activity, End, Prefixed, Side, Tracked, relay};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const IDLE: Duration = Duration::from_millis(100);
const HOUR: Duration = Duration::from_hours(1);

struct Tunnel {
    client: DuplexStream,
    server: DuplexStream,
    relay: JoinHandle<End>,
}

/// Starts a relay between two connections that each hold `capacity` bytes in flight.
fn tunnel(idle: Option<Duration>, capacity: usize) -> Tunnel {
    let (client, client_inner) = duplex(capacity);
    let (server, server_inner) = duplex(capacity);
    let relay = tokio::spawn(async move {
        let activity = Arc::new(Activity::new());
        let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
        let server = Tracked::new(server_inner, Side::Server, Arc::clone(&activity));
        relay(client, server, &activity, idle).await
    });
    Tunnel {
        client,
        server,
        relay,
    }
}

async fn pass(
    from: &mut (impl AsyncWrite + Unpin),
    to: &mut (impl AsyncRead + Unpin),
    data: &[u8],
) {
    from.write_all(data).await.expect("the tunnel takes data");
    from.flush().await.expect("the tunnel takes data");
    let mut got = vec![0; data.len()];
    to.read_exact(&mut got).await.expect("the data arrives");
    assert_eq!(got, data);
}

async fn assert_ended(stream: &mut (impl AsyncRead + Unpin)) {
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.expect("a clean end");
    assert_eq!(rest, b"");
}

#[tokio::test(start_paused = true)]
async fn without_a_timeout_a_silent_tunnel_stays_open() {
    let mut t = tunnel(None, 1024);
    pass(&mut t.client, &mut t.server, b"before").await;
    sleep(24 * HOUR).await;
    pass(&mut t.client, &mut t.server, b"after").await;
    pass(&mut t.server, &mut t.client, b"reply").await;
    assert!(!t.relay.is_finished());
}

#[tokio::test(start_paused = true)]
async fn a_silent_tunnel_closes_on_both_sides_when_the_timeout_ends() {
    let mut t = tunnel(Some(IDLE), 1024);
    let start = Instant::now();
    assert_ended(&mut t.client).await;
    assert_ended(&mut t.server).await;
    assert!(start.elapsed() >= IDLE && start.elapsed() < IDLE + IDLE / 10);
    assert!(matches!(t.relay.await.unwrap(), End::Idle));
}

#[tokio::test(start_paused = true)]
async fn bytes_in_one_direction_keep_the_whole_tunnel_open() {
    for upload in [true, false] {
        let mut t = tunnel(Some(IDLE), 1024);
        for _ in 0..20 {
            sleep(IDLE * 9 / 10).await;
            if upload {
                pass(&mut t.client, &mut t.server, b"x").await;
            } else {
                pass(&mut t.server, &mut t.client, b"x").await;
            }
        }
        sleep(IDLE * 11 / 10).await;
        assert!(matches!(t.relay.await.unwrap(), End::Idle));
    }
}

#[tokio::test(start_paused = true)]
async fn a_slow_but_steady_reader_gets_every_byte() {
    let mut t = tunnel(Some(IDLE), 64);
    let data: Vec<u8> = (0..4096_u32).map(|i| i.to_le_bytes()[0]).collect();
    let sent = data.clone();
    let sender = tokio::spawn(async move {
        t.server
            .write_all(&sent)
            .await
            .expect("the tunnel stays open");
        t.server
    });
    let mut got = vec![0; data.len()];
    for part in got.chunks_mut(64) {
        sleep(IDLE / 2).await;
        t.client.read_exact(part).await.expect("the data arrives");
    }
    assert_eq!(got, data);
    sender.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_reader_that_stops_ends_both_directions() {
    let mut t = tunnel(Some(IDLE), 64);
    // Nobody reads at the server's end, so this fills the tunnel and then waits.
    let start = Instant::now();
    let failed = t.client.write_all(&vec![7; 1 << 20]).await;
    assert!(failed.is_err());
    assert!(start.elapsed() < IDLE * 2);
    assert!(matches!(t.relay.await.unwrap(), End::Idle));
}

#[tokio::test(start_paused = true)]
async fn a_stalled_reader_ends_the_tunnel_even_when_the_other_direction_is_busy() {
    let mut t = tunnel(Some(IDLE), 64);
    let (mut client_read, mut client_write) = tokio::io::split(t.client);
    let stuck = tokio::spawn(async move { client_write.write_all(&vec![7; 1 << 16]).await });
    let start = Instant::now();
    let mut byte = [0];
    while t.server.write_all(b"x").await.is_ok() && client_read.read_exact(&mut byte).await.is_ok()
    {
        assert!(
            start.elapsed() < IDLE * 3,
            "the stalled direction went unnoticed"
        );
        sleep(IDLE / 10).await;
    }
    assert!(stuck.await.unwrap().is_err());
    assert!(matches!(t.relay.await.unwrap(), End::Idle));
}

#[tokio::test(start_paused = true)]
async fn after_one_side_ends_the_reply_still_arrives() {
    for idle in [None, Some(IDLE)] {
        let mut t = tunnel(idle, 1024);
        pass(&mut t.client, &mut t.server, b"question").await;
        t.client.shutdown().await.unwrap();
        assert_ended(&mut t.server).await;
        sleep(IDLE / 2).await;
        pass(&mut t.server, &mut t.client, b"answer").await;
        t.server.shutdown().await.unwrap();
        assert_ended(&mut t.client).await;
        assert!(matches!(t.relay.await.unwrap(), End::Finished));
    }
}

#[tokio::test]
async fn bytes_read_ahead_come_first_and_only_once() {
    let (mut far, near) = duplex(64);
    let mut stream = Prefixed::new(BytesMut::from(&b"early "[..]), near);
    far.write_all(b"late").await.unwrap();
    far.shutdown().await.unwrap();
    let mut got = String::new();
    stream.read_to_string(&mut got).await.unwrap();
    assert_eq!(got, "early late");
}

/// Counts completed writes, and fails all of them after `fail_after`.
struct Probe<S> {
    inner: S,
    writes: Arc<AtomicUsize>,
    fail_after: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for Probe<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Probe<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.writes.load(Ordering::Relaxed) >= self.fail_after {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        if result.is_ready() {
            self.writes.fetch_add(1, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S> Socket for Probe<S> {}

/// A tunnel whose server side goes through a [`Probe`].
fn probed(
    idle: Option<Duration>,
    capacity: usize,
    fail_after: usize,
) -> (Tunnel, Arc<AtomicUsize>) {
    let (client, client_inner) = duplex(capacity);
    let (server, server_inner) = duplex(capacity);
    let writes = Arc::new(AtomicUsize::new(0));
    let probe = Probe {
        inner: server_inner,
        writes: Arc::clone(&writes),
        fail_after,
    };
    let relay = tokio::spawn(async move {
        let activity = Arc::new(Activity::new());
        let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
        let server = Tracked::new(probe, Side::Server, Arc::clone(&activity));
        relay(client, server, &activity, idle).await
    });
    let tunnel = Tunnel {
        client,
        server,
        relay,
    };
    (tunnel, writes)
}

#[tokio::test(start_paused = true)]
async fn a_failed_write_releases_both_connections() {
    let (mut t, _) = probed(Some(IDLE), 1024, 0);
    t.client.write_all(b"data").await.unwrap();
    assert_ended(&mut t.client).await;
    assert_ended(&mut t.server).await;
    assert!(matches!(t.relay.await.unwrap(), End::Failed(_)));
}

#[tokio::test(start_paused = true)]
async fn a_mebibyte_takes_at_most_64_writes() {
    const SIZE: usize = 1 << 20;
    for idle in [None, Some(IDLE)] {
        let (mut t, writes) = probed(idle, SIZE, usize::MAX);
        let data: Vec<u8> = (0..SIZE).map(|i| i.to_le_bytes()[0]).collect();
        pass(&mut t.client, &mut t.server, &data).await;
        let writes = writes.load(Ordering::Relaxed);
        assert!(writes <= 64, "{writes} writes");
    }
}

/// A tunnel to a TLS server, as with `-upstream-tls`. Bytes on the wire, in both directions, go
/// through `wire`, which returns the server's end of it.
async fn tls_tunnel(
    capacity: usize,
    wire: impl FnOnce(DuplexStream) -> DuplexStream,
) -> (
    DuplexStream,
    tokio_rustls::server::TlsStream<DuplexStream>,
    JoinHandle<End>,
) {
    tls_tunnel_of(&rustls::version::TLS13, capacity, wire).await
}

async fn tls_tunnel_of(
    version: &'static SupportedProtocolVersion,
    capacity: usize,
    wire: impl FnOnce(DuplexStream) -> DuplexStream,
) -> (
    DuplexStream,
    tokio_rustls::server::TlsStream<DuplexStream>,
    JoinHandle<End>,
) {
    let (client_config, server_config) = tls_configs(version);
    let (client, client_inner) = duplex(capacity);
    let (near, far) = duplex(capacity);
    let activity = Arc::new(Activity::new());
    let connect = TlsConnector::from(Arc::new(client_config)).connect(
        ServerName::try_from("proxy.test").unwrap(),
        Tracked::below_tls(near, Side::Server, Arc::clone(&activity)),
    );
    let accept = TlsAcceptor::from(Arc::new(server_config)).accept(wire(far));
    let (near, server) = tokio::join!(connect, accept);
    let near = near.expect("the handshake works");
    let relay = tokio::spawn(async move {
        let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
        relay(client, near, &activity, Some(IDLE)).await
    });
    (client, server.expect("the handshake works"), relay)
}

#[tokio::test(start_paused = true)]
async fn over_tls_the_end_of_one_side_is_a_close_notify() {
    let (mut client, mut server, relay) = tls_tunnel(1 << 16, |far| far).await;
    pass(&mut client, &mut server, b"question").await;
    client.shutdown().await.unwrap();
    // Without a close_notify, rustls would report an unexpected end of file here.
    assert_ended(&mut server).await;
    pass(&mut server, &mut client, b"answer").await;
    server.shutdown().await.unwrap();
    assert_ended(&mut client).await;
    assert!(matches!(relay.await.unwrap(), End::Finished));
}

#[tokio::test(start_paused = true)]
async fn a_tls_peer_that_stopped_reading_cannot_hold_the_tunnel_open() {
    let (mut client, _server, relay) = tls_tunnel(4096, |far| far).await;
    let start = Instant::now();
    let _ = client.write_all(&vec![7; 1 << 16]).await;
    let _ = client.shutdown().await;
    assert!(matches!(relay.await.unwrap(), End::Idle));
    assert!(start.elapsed() < IDLE * 2);
}

/// Passes 1 KiB at a time from the server, each a little before the idle timeout would end.
fn slow_wire(far: DuplexStream) -> DuplexStream {
    wire(far, |length| vec![(IDLE * 9 / 10, length)])
}

/// Passes on what the server sends, at most 1 KiB at a time. For each piece `plan` tells how long to
/// wait and how much to pass on then.
fn wire(far: DuplexStream, plan: fn(usize) -> Vec<(Duration, usize)>) -> DuplexStream {
    let (near, end) = duplex(1 << 16);
    let (mut from_client, mut to_client) = tokio::io::split(far);
    let (mut from_server, mut to_server) = tokio::io::split(near);
    tokio::spawn(async move { tokio::io::copy(&mut from_client, &mut to_server).await });
    tokio::spawn(async move {
        let mut piece = [0; 1024];
        while let Ok(read @ 1..) = from_server.read(&mut piece).await {
            let mut piece = &piece[..read];
            for (wait, count) in plan(read) {
                sleep(wait).await;
                let (part, rest) = piece.split_at(count);
                if to_client.write_all(part).await.is_err() {
                    return;
                }
                piece = rest;
            }
        }
    });
    end
}

#[tokio::test(start_paused = true)]
async fn a_tls_record_slower_than_the_timeout_arrives_whole() {
    let (mut client, mut server, relay) = tls_tunnel(1 << 16, slow_wire).await;
    let start = Instant::now();
    // The largest record TLS allows.
    pass(&mut server, &mut client, &vec![9; 16 * 1024]).await;
    assert!(start.elapsed() > IDLE * 10);
    assert!(!relay.is_finished());
}

/// TUNNEL-16: only bytes of the tunnel are progress. The last one moves at the start, and `step`
/// comes a little later.
async fn is_no_progress(
    version: &'static SupportedProtocolVersion,
    step: impl AsyncFnOnce(&mut DuplexStream, &mut tokio_rustls::server::TlsStream<DuplexStream>),
) {
    let (mut client, mut server, relay) = tls_tunnel_of(version, 1 << 16, |far| far).await;
    pass(&mut client, &mut server, b"question").await;
    pass(&mut server, &mut client, b"answer").await;
    let start = Instant::now();
    sleep(IDLE * 3 / 5).await;
    step(&mut client, &mut server).await;
    assert!(matches!(relay.await.unwrap(), End::Idle));
    let taken = start.elapsed();
    assert!(taken >= IDLE * 9 / 10 && taken < IDLE * 6 / 5, "{taken:?}");
}

#[tokio::test(start_paused = true)]
async fn the_end_of_the_upstream_over_tls_is_no_progress() {
    is_no_progress(&rustls::version::TLS13, async |client, server| {
        server.shutdown().await.unwrap();
        assert_ended(client).await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn the_end_of_the_client_is_no_progress_over_tls() {
    is_no_progress(&rustls::version::TLS13, async |client, server| {
        client.shutdown().await.unwrap();
        assert_ended(server).await;
    })
    .await;
    is_no_progress(&rustls::version::TLS12, async |client, _| {
        client.shutdown().await.unwrap();
    })
    .await;
}

/// The rest of the record comes just after the limit.
#[tokio::test(start_paused = true)]
async fn an_end_in_two_parts_is_no_progress() {
    const CLOSE_NOTIFY: usize = 24;
    let in_two = |far| {
        wire(far, |length| match length {
            CLOSE_NOTIFY => vec![(Duration::ZERO, 10), (IDLE / 2, length - 10)],
            _ => vec![(Duration::ZERO, length)],
        })
    };
    let (mut client, mut server, relay) = tls_tunnel(1 << 16, in_two).await;
    pass(&mut server, &mut client, b"answer").await;
    let start = Instant::now();
    sleep(IDLE * 3 / 5).await;
    server.shutdown().await.unwrap();
    assert!(matches!(relay.await.unwrap(), End::Idle));
    let taken = start.elapsed();
    assert!(taken >= IDLE && taken < IDLE * 6 / 5, "{taken:?}");
}

/// The proxy answers with a key update of its own, which is none either.
#[tokio::test(start_paused = true)]
async fn a_key_update_is_no_progress() {
    is_no_progress(&rustls::version::TLS13, async |_, server| {
        server.get_mut().1.refresh_traffic_keys().unwrap();
        server.flush().await.unwrap();
    })
    .await;
}

/// The server sends its session tickets right after the handshake. This wire holds them back.
#[tokio::test(start_paused = true)]
async fn a_late_session_ticket_is_no_progress() {
    let (_client, _server, relay) = tls_tunnel(1 << 16, slow_wire).await;
    let start = Instant::now();
    assert!(matches!(relay.await.unwrap(), End::Idle));
    let taken = start.elapsed();
    assert!(taken < IDLE * 6 / 5, "{taken:?}");
}

#[tokio::test(start_paused = true)]
async fn a_tls_connection_that_breaks_releases_the_client() {
    let (mut client, server, relay) = tls_tunnel(1 << 16, |far| far).await;
    drop(server.into_inner().0);
    let _ = client.write_all(b"data").await;
    let mut rest = Vec::new();
    let _ = client.read_to_end(&mut rest).await;
    assert_eq!(rest, b"");
    assert!(matches!(relay.await.unwrap(), End::Failed(_)));
}

async fn pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let far = tokio::net::TcpStream::connect(listener.local_addr().unwrap());
    let (far, near) = tokio::join!(far, listener.accept());
    (far.unwrap(), near.unwrap().0)
}

/// A relay between two real sockets, which uses `splice` when a lot arrives at once.
async fn socket_tunnel(
    idle: Option<Duration>,
) -> (
    tokio::net::TcpStream,
    tokio::net::TcpStream,
    JoinHandle<End>,
) {
    let (client, client_inner) = pair().await;
    let (server, server_inner) = pair().await;
    let relay = tokio::spawn(async move {
        let activity = Arc::new(Activity::new());
        let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
        let server = Tracked::new(server_inner, Side::Server, Arc::clone(&activity));
        relay(client, server, &activity, idle).await
    });
    (client, server, relay)
}

fn pattern(len: usize, seed: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i + seed).wrapping_mul(0x9e37_79b1) >> 11).to_le_bytes()[0])
        .collect()
}

/// After a burst the tunnel is idle again, and nothing may wake it.
#[tokio::test]
async fn an_idle_tunnel_rests_also_after_a_burst() {
    let (mut client, client_inner) = pair().await;
    let (mut server, server_inner) = pair().await;
    let steps = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&steps);
    let relay = tokio::spawn(async move {
        let activity = Arc::new(Activity::new());
        let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
        let server = Tracked::new(server_inner, Side::Server, Arc::clone(&activity));
        let mut relay = std::pin::pin!(relay(client, server, &activity, Some(HOUR)));
        std::future::poll_fn(|cx| {
            count.fetch_add(1, Ordering::Relaxed);
            relay.as_mut().poll(cx)
        })
        .await
    });
    let burst = vec![7; 1 << 20];
    let mut got = burst.clone();
    let (sent, received) = tokio::join!(client.write_all(&burst), server.read_exact(&mut got));
    sent.unwrap();
    received.unwrap();
    // One timer may still ring, for a write that waited.
    sleep(IDLE).await;
    let before = steps.load(Ordering::Relaxed);
    sleep(IDLE * 3).await;
    assert_eq!(steps.load(Ordering::Relaxed), before);
    drop((client, server));
    assert!(matches!(relay.await.unwrap(), End::Finished));
}

/// Bursts of every size, in both directions at once, with a reader that is at times too slow.
#[tokio::test]
async fn bulk_through_real_sockets_arrives_whole_and_in_order() {
    let (client, server, relay) = socket_tunnel(Some(HOUR)).await;
    let one_way = async |mut from: tokio::net::tcp::OwnedWriteHalf,
                         mut to: tokio::net::tcp::OwnedReadHalf,
                         seed: usize| {
        let sizes = [
            1,
            70_000,
            3,
            16_384,
            16_383,
            5 << 20,
            100,
            65_536,
            65_537,
            1 << 20,
            7,
        ];
        let data = pattern(sizes.iter().sum(), seed);
        let sent = async {
            let mut rest = &data[..];
            for size in sizes {
                from.write_all(&rest[..size]).await.unwrap();
                rest = &rest[size..];
                sleep(Duration::from_millis(2)).await;
            }
            from.shutdown().await.unwrap();
        };
        let received = async {
            let mut got = Vec::new();
            let mut part = vec![0; 300_000];
            loop {
                let read = to.read(&mut part).await.unwrap();
                if read == 0 {
                    return got;
                }
                got.extend_from_slice(&part[..read]);
                sleep(Duration::from_micros(500)).await;
            }
        };
        let ((), got) = tokio::join!(sent, received);
        assert!(got == data, "{} of {} bytes", got.len(), data.len());
    };
    let (client_read, client_write) = client.into_split();
    let (server_read, server_write) = server.into_split();
    tokio::join!(
        one_way(client_write, server_read, 1),
        one_way(server_write, client_read, 2)
    );
    assert!(matches!(relay.await.unwrap(), End::Finished));
}

#[tokio::test]
async fn a_socket_whose_reader_stopped_counts_as_idle_while_splicing() {
    let (mut client, _server, relay) = socket_tunnel(Some(IDLE)).await;
    let start = Instant::now();
    let failed = client.write_all(&vec![7; 64 << 20]).await;
    assert!(failed.is_err());
    assert!(start.elapsed() < HOUR);
    assert!(matches!(relay.await.unwrap(), End::Idle));
}

#[tokio::test]
async fn a_socket_that_breaks_while_splicing_ends_the_tunnel() {
    let (mut client, server, relay) = socket_tunnel(None).await;
    let sender = tokio::spawn(async move {
        let _ = client.write_all(&vec![7; 64 << 20]).await;
    });
    sleep(Duration::from_millis(50)).await;
    server.set_zero_linger().unwrap();
    drop(server);
    assert!(matches!(relay.await.unwrap(), End::Failed(_)));
    sender.await.unwrap();
}

/// TUNNEL-16: a timeout cuts an open TCP tunnel with a reset on both connections.
#[tokio::test]
async fn a_timeout_on_tcp_resets_both_sides() {
    let (mut client, mut server, relay) = socket_tunnel(Some(IDLE)).await;
    pass(&mut client, &mut server, b"ping").await;
    let start = Instant::now();
    let mut client_rest = Vec::new();
    let mut server_rest = Vec::new();
    let (client_end, server_end) = tokio::join!(
        client.read_to_end(&mut client_rest),
        server.read_to_end(&mut server_rest)
    );
    assert_eq!(
        client_end.expect_err("the client is reset").kind(),
        io::ErrorKind::ConnectionReset
    );
    assert_eq!(
        server_end.expect_err("the server is reset").kind(),
        io::ErrorKind::ConnectionReset
    );
    assert!(client_rest.is_empty());
    assert!(server_rest.is_empty());
    assert!(start.elapsed() < IDLE + Duration::from_secs(1));
    assert!(matches!(relay.await.unwrap(), End::Idle));
}

/// TUNNEL-15: an abort on TCP preserves what the surviving side was sent, then resets it
/// promptly instead of ending it cleanly or waiting for F.
#[tokio::test]
async fn an_abort_on_tcp_resets_the_surviving_peer_promptly() {
    let (mut client, mut server, relay) = socket_tunnel(None).await;
    let data = pattern(1 << 16, 13);
    pass(&mut server, &mut client, &data).await;
    let start = Instant::now();
    server.set_zero_linger().unwrap();
    drop(server);
    let mut rest = Vec::new();
    let error = client
        .read_to_end(&mut rest)
        .await
        .expect_err("the surviving side is reset");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert!(rest.is_empty());
    assert!(start.elapsed() < Duration::from_secs(1));
    assert!(matches!(relay.await.unwrap(), End::Failed(_)));
}

fn tls_configs(version: &'static SupportedProtocolVersion) -> (ClientConfig, ServerConfig) {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(["proxy.test".to_owned()]).unwrap();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_config = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).unwrap();
    let client_config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    (client_config, server_config)
}

/// TUNNEL-14: with TLS 1.2 to the upstream, the client's end is not passed on, the answer
/// still flows, and the upstream's `close_notify` gets a `close_notify` reply and a clean client end.
#[tokio::test]
async fn tls12_keeps_the_client_half_close_and_replies_to_upstream_close_notify() {
    let (client_config, server_config) = tls_configs(&rustls::version::TLS12);
    let (mut client, client_inner) = duplex(1 << 16);
    let (far, near) = pair().await;
    let activity = Arc::new(Activity::new());
    let connect = TlsConnector::from(Arc::new(client_config)).connect(
        ServerName::try_from("proxy.test").unwrap(),
        Tracked::below_tls(near, Side::Server, Arc::clone(&activity)),
    );
    let accept = TlsAcceptor::from(Arc::new(server_config)).accept(far);
    let (near, server) = tokio::join!(connect, accept);
    let near = near.expect("the handshake works");
    let mut server = server.expect("the handshake works");
    let relay = tokio::spawn(async move {
        let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
        let server = Stream::Tls(Box::new(near));
        relay(client, server, &activity, None).await
    });

    pass(&mut client, &mut server, b"question").await;
    client.shutdown().await.unwrap();
    let mut byte = [0_u8; 1];
    assert!(
        tokio::time::timeout(IDLE * 5, server.read(&mut byte))
            .await
            .is_err(),
        "the client's end reached the TLS 1.2 upstream"
    );
    assert!(!relay.is_finished());
    pass(&mut server, &mut client, b"answer").await;
    server.shutdown().await.unwrap();
    assert_ended(&mut server).await;
    assert_ended(&mut client).await;
    assert!(matches!(relay.await.unwrap(), End::Finished));
}

/// TUNNEL-14: the end of a TLS 1.2 upstream may arrive together with its last data, while the client
/// reads nothing and still sends. Neither may hide it.
#[tokio::test]
async fn tls12_end_behind_unread_data_ends_the_tunnel() {
    let (client_config, server_config) = tls_configs(&rustls::version::TLS12);
    let (client, client_inner) = duplex(1 << 10);
    let (far, near) = pair().await;
    let activity = Arc::new(Activity::new());
    let connect = TlsConnector::from(Arc::new(client_config)).connect(
        ServerName::try_from("proxy.test").unwrap(),
        Tracked::below_tls(near, Side::Server, Arc::clone(&activity)),
    );
    let accept = TlsAcceptor::from(Arc::new(server_config)).accept(far);
    let (near, server) = tokio::join!(connect, accept);
    let (near, server) = (near.unwrap(), server.unwrap());
    let relay = tokio::spawn(async move {
        let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
        relay(client, Stream::Tls(Box::new(near)), &activity, None).await
    });
    let (mut answers, mut last) = tokio::io::split(server);
    let (mut download, mut upload) = tokio::io::split(client);
    let upstream =
        tokio::spawn(async move { tokio::io::copy(&mut answers, &mut tokio::io::sink()).await });
    let uploader = tokio::spawn(async move { while upload.write_all(&[7; 512]).await.is_ok() {} });

    let data = pattern(100_000, 3);
    last.write_all(&data).await.unwrap();
    last.shutdown().await.unwrap();
    sleep(IDLE).await;
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), download.read_to_end(&mut got))
        .await
        .expect("the end arrives")
        .expect("the end is clean");
    assert!(got == data, "{} bytes", got.len());
    // Until the client stops too, the relay reads on for a while.
    uploader.abort();
    drop((uploader.await, download));
    let end = tokio::time::timeout(Duration::from_secs(2), relay).await;
    assert!(matches!(end.unwrap().unwrap(), End::Finished));
    let _ = upstream.await.unwrap();
}

/// Keeps a connection busy from two threads of its own, and returns how much came back.
fn load(from: tokio::net::TcpStream, to: tokio::net::TcpStream) -> std::thread::JoinHandle<u64> {
    use std::io::{Read, Write};
    let [mut from, mut to] = [from, to].map(|stream| {
        let stream = stream.into_std().unwrap();
        stream.set_nonblocking(false).unwrap();
        stream
    });
    std::thread::spawn(move || while from.write_all(&vec![1; 1 << 18]).is_ok() {});
    std::thread::spawn(move || {
        let (mut buffer, mut total) = (vec![0; 1 << 18], 0);
        while let Ok(count @ 1..) = to.read(&mut buffer) {
            total += count as u64;
        }
        total
    })
}

/// The only thread always has bytes to move here. The clocks have to get their turn all the same.
#[tokio::test]
async fn a_silent_tunnel_ends_on_time_beside_busy_ones() {
    const LIMIT: Duration = Duration::from_millis(400);
    let mut busy = Vec::new();
    for _ in 0..3 {
        let (client, server, relay) = socket_tunnel(Some(HOUR)).await;
        busy.push((load(client, server), relay));
    }
    sleep(IDLE).await;
    let (_client, _server, silent) = socket_tunnel(Some(LIMIT)).await;
    let start = Instant::now();
    assert!(matches!(silent.await.unwrap(), End::Idle));
    let taken = start.elapsed();
    assert!(taken >= LIMIT && taken < LIMIT * 2, "{taken:?}");
    for (reader, relay) in busy {
        assert!(!relay.is_finished());
        relay.abort();
        assert!(relay.await.unwrap_err().is_cancelled());
        let moved = reader.join().unwrap();
        assert!(moved > 10 << 20, "{moved} bytes");
    }
}

/// Reports when an armed write to the underlying stream has blocked.
struct BlockingWire<S> {
    inner: S,
    armed: Arc<AtomicBool>,
    blocked: Arc<Notify>,
}

impl<S: AsyncRead + Unpin> AsyncRead for BlockingWire<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for BlockingWire<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let armed = self.armed.load(Ordering::Relaxed);
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        if armed && result.is_pending() {
            self.blocked.notify_one();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: Socket> Socket for BlockingWire<S> {
    fn tcp(&self) -> Option<&tokio::net::TcpStream> {
        self.inner.tcp()
    }

    fn tls12(&self) -> bool {
        self.inner.tls12()
    }

    fn socket(&self) -> Option<&tokio::net::TcpStream> {
        self.inner.socket()
    }
}

/// Counts shutdown calls on a stream, to see that a `close_notify` was attempted.
struct ShutdownProbe<S> {
    inner: S,
    shutdowns: Arc<AtomicUsize>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ShutdownProbe<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ShutdownProbe<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shutdowns.fetch_add(1, Ordering::Relaxed);
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: Socket> Socket for ShutdownProbe<S> {
    fn tcp(&self) -> Option<&tokio::net::TcpStream> {
        self.inner.tcp()
    }

    fn tls12(&self) -> bool {
        self.inner.tls12()
    }

    fn socket(&self) -> Option<&tokio::net::TcpStream> {
        self.inner.socket()
    }
}

/// TUNNEL-14: a TLS 1.2 upstream that sends `close_notify` and stops reading must not hold a
/// blocked upload or the client's download open, and must still see a `close_notify` attempt.
#[tokio::test]
async fn tls12_blocked_upload_does_not_hold_the_client_download_open() {
    let (client_config, server_config) = tls_configs(&rustls::version::TLS12);
    let (client, client_inner) = duplex(1 << 16);
    let (far, near) = pair().await;
    SockRef::from(&near).set_send_buffer_size(4096).unwrap();
    SockRef::from(&far).set_recv_buffer_size(4096).unwrap();

    let activity = Arc::new(Activity::new());
    let armed = Arc::new(AtomicBool::new(false));
    let blocked = Arc::new(Notify::new());
    let connect = TlsConnector::from(Arc::new(client_config)).connect(
        ServerName::try_from("proxy.test").unwrap(),
        BlockingWire {
            inner: Tracked::below_tls(near, Side::Server, Arc::clone(&activity)),
            armed: Arc::clone(&armed),
            blocked: Arc::clone(&blocked),
        },
    );
    let accept = TlsAcceptor::from(Arc::new(server_config)).accept(far);
    let (near, server) = tokio::join!(connect, accept);
    let near = near.expect("the handshake works");
    let mut upstream = server.expect("the handshake works");
    let shutdowns = Arc::new(AtomicUsize::new(0));
    let proxy = ShutdownProbe {
        inner: near,
        shutdowns: Arc::clone(&shutdowns),
    };
    let relay = tokio::spawn(async move {
        let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
        relay(client, proxy, &activity, None).await
    });

    armed.store(true, Ordering::SeqCst);
    let (mut download, mut upload) = tokio::io::split(client);
    let uploader = tokio::spawn(async move {
        upload
            .write_all(&vec![7; 1 << 20])
            .await
            .expect("the tunnel takes the upload");
        upload.shutdown().await.expect("the upload ends");
    });
    tokio::time::timeout(Duration::from_secs(2), blocked.notified())
        .await
        .expect("the upload blocks the upstream write");
    upstream
        .shutdown()
        .await
        .expect("the upstream sends close_notify");

    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), download.read_to_end(&mut rest))
        .await
        .expect("the download ends promptly")
        .expect("the download ends cleanly");
    assert!(rest.is_empty());
    let end = tokio::time::timeout(Duration::from_secs(2), relay)
        .await
        .expect("the relay finishes promptly")
        .expect("the relay task does not panic");
    assert!(matches!(end, End::Finished));
    tokio::time::timeout(Duration::from_secs(2), uploader)
        .await
        .expect("the client's sending ends promptly")
        .expect("the upload task does not panic");
    assert!(
        shutdowns.load(Ordering::SeqCst) > 0,
        "the proxy did not try to reply with close_notify"
    );
}

/// TUNNEL-14: a TLS 1.2 upstream reset before `close_notify` fails the tunnel and resets the client.
#[tokio::test]
async fn tls12_reset_before_close_notify_fails_the_tunnel() {
    let (client_config, server_config) = tls_configs(&rustls::version::TLS12);
    let (mut client, client_inner) = pair().await;
    let (far, near) = pair().await;

    let activity = Arc::new(Activity::new());
    let connect = TlsConnector::from(Arc::new(client_config)).connect(
        ServerName::try_from("proxy.test").unwrap(),
        Tracked::below_tls(near, Side::Server, Arc::clone(&activity)),
    );
    let accept = TlsAcceptor::from(Arc::new(server_config)).accept(far);
    let (near, server) = tokio::join!(connect, accept);
    let near = near.expect("the handshake works");
    let mut server = server.expect("the handshake works");
    let relay = tokio::spawn(async move {
        let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
        let server = Stream::Tls(Box::new(near));
        relay(client, server, &activity, None).await
    });

    pass(&mut client, &mut server, b"question").await;
    client.shutdown().await.unwrap();
    server.get_ref().0.set_zero_linger().unwrap();
    drop(server);

    let mut rest = Vec::new();
    let error = tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut rest))
        .await
        .expect("the client is reset promptly")
        .expect_err("the reset is not reported as a clean end");
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    assert!(rest.is_empty());
    let end = tokio::time::timeout(Duration::from_secs(2), relay)
        .await
        .expect("the relay finishes promptly")
        .expect("the relay task does not panic");
    assert!(matches!(end, End::Failed(_)));
}

/// TUNNEL-12: a read ends at an urgent mark, so a short read does not mean that nothing is left. A
/// tunnel over TLS never rests, so nothing else would look again.
#[tokio::test]
async fn bytes_behind_an_urgent_mark_do_not_wait_over_tls() {
    let (client_config, server_config) = tls_configs(&rustls::version::TLS13);
    let ((client, client_inner), (far, near)) = (pair().await, pair().await);
    let activity = Arc::new(Activity::new());
    let connect = TlsConnector::from(Arc::new(client_config)).connect(
        ServerName::try_from("proxy.test").unwrap(),
        Tracked::below_tls(near, Side::Server, Arc::clone(&activity)),
    );
    let accept = TlsAcceptor::from(Arc::new(server_config)).accept(far);
    let (near, server) = tokio::join!(connect, accept);
    let (near, mut server) = (near.unwrap(), server.unwrap());
    tokio::spawn(async move {
        let client = Tracked::new(client_inner, Side::Client, Arc::clone(&activity));
        // As if this byte had come together with the CONNECT.
        let client = Prefixed::new(BytesMut::from(&b"-"[..]), client);
        relay(
            client,
            Stream::Tls(Box::new(near)),
            &activity,
            Some(IDLE * 4),
        )
        .await
    });
    assert_eq!(server.read_u8().await.unwrap(), b'-');
    // All of it is there before the proxy looks.
    let socket = socket2::SockRef::from(&client);
    socket.send(b"a").unwrap();
    socket.send_out_of_band(b"!").unwrap();
    socket.send(b"b").unwrap();
    let start = Instant::now();
    let mut got = [0; 2];
    let read = server.read_exact(&mut got).await;
    assert!(
        read.is_ok(),
        "{read:?}, got {got:?} after {:?}",
        start.elapsed()
    );
    assert_eq!(&got, b"ab");
    assert!(start.elapsed() < IDLE);
}

/// Splicing never gets past the mark.
#[tokio::test]
async fn bytes_behind_an_urgent_mark_do_not_wait_after_a_lot_of_data() {
    let ((mut client, near), (mut server, far)) = (pair().await, pair().await);
    let activity = Arc::new(Activity::new());
    tokio::spawn(async move {
        let client = Tracked::new(near, Side::Client, Arc::clone(&activity));
        let server = Tracked::new(far, Side::Server, Arc::clone(&activity));
        relay(client, server, &activity, None).await
    });
    let data = pattern(3 << 20, 5);
    let sent = data.clone();
    tokio::spawn(async move {
        client.write_all(&sent).await.unwrap();
        // The proxy has not seen the end of the data yet.
        let socket = socket2::SockRef::from(&client);
        socket.send_out_of_band(b"!").unwrap();
        socket.send(b"behind").unwrap();
        std::future::pending::<()>().await;
    });
    let mut got = vec![0; data.len() + 6];
    let read = tokio::time::timeout(IDLE * 20, server.read_exact(&mut got));
    read.await.expect("all of it arrives").unwrap();
    assert!(got[..data.len()] == data && &got[data.len()..] == b"behind");
}

/// The mark is behind the head of the CONNECT, so tokio has already seen the only event.
#[tokio::test]
async fn bytes_behind_an_early_urgent_mark_do_not_wait() {
    let ((client, mut near), (mut server, far)) = (pair().await, pair().await);
    let data = pattern(40_000, 5);
    let socket = socket2::SockRef::from(&client);
    socket.send(b"head").unwrap();
    socket.send_out_of_band(b"!").unwrap();
    assert_eq!(socket.send(&data).unwrap(), data.len());
    // tokio sees the event, and this read ends its effect.
    sleep(IDLE / 10).await;
    let mut head = [0; 8192];
    assert_eq!(near.read(&mut head).await.unwrap(), 4);
    let activity = Arc::new(Activity::new());
    tokio::spawn(async move {
        let client = Tracked::new(near, Side::Client, Arc::clone(&activity));
        let server = Tracked::new(far, Side::Server, Arc::clone(&activity));
        relay(client, server, &activity, None).await
    });
    let mut got = vec![0; data.len()];
    let read = tokio::time::timeout(IDLE * 20, server.read_exact(&mut got));
    read.await.expect("all of it arrives").unwrap();
    assert!(got == data);
}
