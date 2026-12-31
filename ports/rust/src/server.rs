use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Poll, ready};
use std::time::Duration;

use socket2::{SockAddr, SockRef};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::runtime::Handle;
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};

use crate::dial::tune;
use crate::log;
use crate::receive::count_left;
use crate::rest::Lot;
use crate::session::{Config, refuse_full, serve};

const SLOT_WAIT: Duration = Duration::from_secs(3);
const RETRY_MIN: Duration = Duration::from_millis(5);
const RETRY_MAX: Duration = Duration::from_secs(1);

pub async fn listen(address: &str, keepalive: Option<Duration>) -> io::Result<TcpListener> {
    let bind = |address| bind(address, keepalive);
    match address.strip_prefix(':') {
        Some(port) => match bind(format!("[::]:{port}")).await {
            Ok(listener) => Ok(listener),
            Err(error)
                if error.raw_os_error() == Some(libc::EAFNOSUPPORT)
                    || error.kind() == io::ErrorKind::AddrNotAvailable =>
            {
                bind(format!("0.0.0.0:{port}")).await
            }
            Err(error) => Err(error),
        },
        None => bind(address.into()).await,
    }
}

async fn bind(address: String, keepalive: Option<Duration>) -> io::Result<TcpListener> {
    let mut result = Err(io::ErrorKind::InvalidInput.into());
    for address in tokio::net::lookup_host(address).await? {
        result = open(address, keepalive);
        if result.is_ok() {
            break;
        }
    }
    result
}

fn open(address: SocketAddr, keepalive: Option<Duration>) -> io::Result<TcpListener> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    tune(&SockRef::from(&socket), keepalive);
    count_left(&socket);
    socket.bind(address)?;
    socket.listen(128)
}

/// Listener wrapper for one accepting task. tokio accepts again after each connection, and Linux
/// allocates a socket and file before it reports none, so this asks poll first.
struct Door(AsyncFd<std::net::TcpListener>);

impl Door {
    fn new(listener: TcpListener) -> io::Result<Self> {
        let listener = listener.into_std()?;
        // SAFETY: the listener owns its descriptor, and nothing replaces it.
        let door = unsafe { AsyncFd::register_with_interest(listener, Interest::READABLE) };
        door.map(Self).map_err(|error| error.into_parts().1)
    }

    async fn accept(&self) -> io::Result<(TcpStream, SocketAddr)> {
        poll_fn(|cx| {
            loop {
                let mut event = ready!(self.0.poll_read_ready(cx))?;
                let mut client = None;
                let result = event.try_io(|listener| {
                    client = Some(accept_one(listener)?);
                    if waits(listener) {
                        return Ok(());
                    }
                    // The next connection makes a new event, also if it has come since the look.
                    Err(io::ErrorKind::WouldBlock.into())
                });
                if let Some((client, address)) = client {
                    return Poll::Ready(Ok((TcpStream::from_std(client)?, address)));
                }
                if let Ok(Err(error)) = result {
                    return Poll::Ready(Err(error));
                }
            }
        })
        .await
    }
}

fn accept_one(listener: &impl AsRawFd) -> io::Result<(std::net::TcpStream, SocketAddr)> {
    let flags = libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: the call fills in the address and its length. What it returns is a new descriptor.
    let (client, address) = unsafe {
        SockAddr::try_init(|address, length| {
            match libc::accept4(listener.as_raw_fd(), address.cast(), length, flags) {
                -1 => Err(io::Error::last_os_error()),
                client => Ok(OwnedFd::from_raw_fd(client)),
            }
        })
    }?;
    let address = address.as_socket().ok_or(io::ErrorKind::InvalidData)?;
    Ok((client.into(), address))
}

fn waits(listener: &impl AsRawFd) -> bool {
    let mut poll = libc::pollfd {
        fd: listener.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: the call reads and writes one entry, and doesn't wait.
    unsafe { libc::poll(&raw mut poll, 1, 0) != 0 }
}

#[derive(Default)]
struct Backoff(Option<Duration>);

impl Backoff {
    fn next(&mut self) -> Duration {
        let delay = self.0.map_or(RETRY_MIN, |last| (last * 2).min(RETRY_MAX));
        self.0 = Some(delay);
        delay
    }

    fn reset(&mut self) {
        self.0 = None;
    }
}

/// Rings while clients arrive. A new timer that would ring before all others wakes the thread that waits for events,
/// and in a quiet proxy each limit of a new tunnel was such a timer.
struct Pulse {
    beats: Arc<Beats>,
    _task: AbortOnDropHandle<()>,
}

#[derive(Default)]
struct Beats {
    fresh: AtomicBool,
    start: Notify,
}

/// Shorter than every limit that a tunnel sets while it opens and closes.
const PULSE: Duration = Duration::from_millis(20);

impl Pulse {
    fn begin() -> Option<Self> {
        if Handle::current().metrics().num_workers() < 2 {
            return None;
        }
        let beats = Arc::<Beats>::default();
        let task = tokio::spawn(Arc::clone(&beats).run());
        Some(Self {
            beats,
            _task: AbortOnDropHandle::new(task),
        })
    }

    fn connected(&self) {
        if !self.beats.fresh.swap(true, Ordering::Relaxed) {
            self.beats.start.notify_one();
        }
    }
}

impl Beats {
    async fn run(self: Arc<Self>) {
        loop {
            self.start.notified().await;
            while self.fresh.swap(false, Ordering::Relaxed) {
                tokio::time::sleep(PULSE).await;
            }
        }
    }
}

pub async fn run(
    listener: TcpListener,
    config: Arc<Config>,
    max_conns: Option<usize>,
    drain: Option<Duration>,
    shutdown: CancellationToken,
) -> bool {
    let sessions = TaskTracker::new();
    let force = CancellationToken::new();
    tokio::select! {
        () = shutdown.cancelled() => {}
        () = accept(listener, &config, max_conns, &sessions, &shutdown, &force) => {}
    }
    log!(Info, "shutting down, draining connections...");
    sessions.close();
    let drained = tokio::time::timeout(drain.unwrap_or_default(), sessions.wait())
        .await
        .is_ok();
    if drained {
        log!(Info, "all connections drained");
    } else {
        log!(Warn, "drain timeout exceeded, forcing exit");
        force.cancel();
        sessions.wait().await;
    }
    force.cancel();
    drained
}

async fn accept(
    listener: TcpListener,
    config: &Arc<Config>,
    max_conns: Option<usize>,
    sessions: &TaskTracker,
    shutdown: &CancellationToken,
    force: &CancellationToken,
) {
    let slots = max_conns.map(|n| Arc::new(Semaphore::new(n.min(Semaphore::MAX_PERMITS))));
    let capacity = max_conns.map(|n| {
        Arc::new(Semaphore::new(
            n.saturating_add(64).min(Semaphore::MAX_PERMITS),
        ))
    });
    let door = match Door::new(listener) {
        Ok(door) => door,
        Err(error) => {
            log!(Error, "accept error", "error" => error.to_string());
            return;
        }
    };
    let lot = Lot::new(sessions.clone(), force.clone());
    let pulse = Pulse::begin();
    let mut backoff = Backoff::default();
    loop {
        let place = match &capacity {
            Some(limit) => Arc::clone(limit).acquire_owned().await.ok(),
            None => None,
        };
        match door.accept().await {
            Ok((client, address)) => {
                backoff.reset();
                if let Some(pulse) = &pulse {
                    pulse.connected();
                }
                let (config, shutdown, force, slots) = (
                    Arc::clone(config),
                    shutdown.clone(),
                    force.clone(),
                    slots.clone(),
                );
                let lot = Arc::clone(&lot);
                sessions.spawn(async move {
                    let serve_client = std::pin::pin!(async {
                        let free = slots
                            .as_ref()
                            .and_then(|s| Arc::clone(s).try_acquire_owned().ok());
                        let slot = match (free, slots) {
                            (None, Some(slots))
                                if config.allow_list.allows(address.ip().to_canonical()) =>
                            {
                                config.waiting.fetch_add(1, Ordering::Relaxed);
                                let slot = Box::pin(wait(&shutdown, slots)).await;
                                config.waiting.fetch_sub(1, Ordering::Relaxed);
                                match slot {
                                    Some(slot) => Some(slot),
                                    None if shutdown.is_cancelled() => return None,
                                    None => {
                                        Box::pin(refuse_full(client)).await;
                                        return None;
                                    }
                                }
                            }
                            (free, _) => free,
                        };
                        let tunnel = serve(client, address, config, shutdown).await?;
                        Some((tunnel, slot))
                    });
                    let end = until_cut(&force, serve_client).await;
                    if let Some(Some((tunnel, slot))) = end {
                        lot.run(tunnel, (place, slot));
                    }
                });
            }
            Err(error) => {
                let delay = backoff.next();
                log!(Error, "accept error",
                    "error" => error.to_string(), "retry_in" => format!("{delay:?}"));
                tokio::time::sleep(delay).await;
            }
        }
    }
}

pub(crate) async fn until_cut<T>(
    force: &CancellationToken,
    work: Pin<&mut impl Future<Output = T>>,
) -> Option<T> {
    tokio::select! {
        biased;
        () = force.cancelled() => None,
        end = work => Some(end),
    }
}

async fn wait(
    shutdown: &CancellationToken,
    slots: Arc<Semaphore>,
) -> Option<tokio::sync::OwnedSemaphorePermit> {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => None,
        slot = slots.acquire_owned() => slot.ok(),
        () = tokio::time::sleep(SLOT_WAIT) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::task::Context;

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

    use super::*;
    use crate::splice::Socket;
    use crate::tunnel::{Activity, relay};

    struct Cutting(CancellationToken);

    impl AsyncRead for Cutting {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            self.0.cancel();
            Poll::Pending
        }
    }

    impl AsyncWrite for Cutting {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            data: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(data.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl Socket for Cutting {}

    /// TUNNEL-17: only the cut can end this read.
    #[tokio::test]
    async fn a_cut_in_the_middle_of_a_read_ends_the_tunnel() {
        let force = CancellationToken::new();
        let (_client, near) = tokio::io::duplex(64);
        let server = Cutting(force.clone());
        let work = std::pin::pin!(async {
            relay(near, server, &Activity::new(), None).await;
        });
        tokio::time::timeout(Duration::from_secs(5), until_cut(&force, work))
            .await
            .expect("the cut counts");
    }

    /// How often a thread of the runtime wakes up while this other one sets the limits of new
    /// tunnels.
    async fn wakes(pulse: bool) -> u64 {
        let pulse = pulse.then(|| Pulse::begin().expect("two threads"));
        let (mut near, mut far) = tokio::io::duplex(1);
        let (mut event, socket) = std::os::unix::net::UnixStream::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut socket = tokio::net::UnixStream::from_std(socket).unwrap();
        tokio::spawn(async move { tokio::io::copy(&mut socket, &mut far).await });
        let metrics = Handle::current().metrics();
        let parks = || (0..2).map(|n| metrics.worker_park_count(n)).sum::<u64>();
        let settle = || std::thread::sleep(Duration::from_millis(3));
        let mut wakes = 0;
        for _ in 0..20 {
            if let Some(pulse) = &pulse {
                pulse.connected();
            }
            // Something happens elsewhere. After that a thread waits for the next timer it knows.
            event.write_all(b"x").unwrap();
            near.read_u8().await.unwrap();
            settle();
            let before = parks();
            let mut limit = std::pin::pin!(tokio::time::sleep(PULSE * 2));
            std::future::poll_fn(|cx| {
                assert!(limit.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            settle();
            wakes += parks() - before;
        }
        wakes
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn new_limits_do_not_wake_another_thread() {
        let (without, with) = (wakes(false).await, wakes(true).await);
        assert!(
            without >= 10 && with <= without / 2,
            "{without} without, {with} with"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_pulse_stops_when_nobody_comes() {
        let pulse = Pulse::begin().unwrap();
        let metrics = Handle::current().metrics();
        let parks = || (0..2).map(|n| metrics.worker_park_count(n)).sum::<u64>();
        for _ in 0..2 {
            pulse.connected();
            std::thread::sleep(PULSE * 5);
            let before = parks();
            std::thread::sleep(PULSE * 10);
            assert_eq!(parks(), before, "a thread woke up");
        }
    }

    #[test]
    fn accept_errors_wait_longer_each_time_up_to_a_second() {
        let mut backoff = Backoff::default();
        let waits: Vec<_> = (0..10).map(|_| backoff.next().as_millis()).collect();
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
        backoff.reset();
        assert_eq!(backoff.next().as_millis(), 5);
    }

    #[tokio::test]
    async fn everybody_who_waits_is_let_in() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let door = Door::new(listener).unwrap();
        for count in [1, 3, 1, 20] {
            let mut clients = Vec::new();
            for _ in 0..count {
                clients.push(TcpStream::connect(address).await.unwrap());
            }
            for client in &clients {
                let (accepted, from) = door.accept().await.unwrap();
                assert_eq!(from, client.local_addr().unwrap());
                assert_eq!(accepted.peer_addr().unwrap(), from);
            }
            let ((_, from), late) = tokio::join!(async { door.accept().await.unwrap() }, async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                TcpStream::connect(address).await.unwrap()
            });
            assert_eq!(from, late.local_addr().unwrap());
        }
    }
}
