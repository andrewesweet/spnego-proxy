//! Accepting connections, and draining them on shutdown.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::runtime::Handle;
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};

use crate::log;
use crate::rest::Lot;
use crate::session::{Config, refuse_full, serve};

const RETRY_MIN: Duration = Duration::from_millis(5);
const RETRY_MAX: Duration = Duration::from_secs(1);

/// Opens the listener. An empty host, as in `:8080`, means every address of the machine.
pub async fn listen(address: &str) -> io::Result<TcpListener> {
    match address.strip_prefix(':') {
        Some(port) => match TcpListener::bind(format!("[::]:{port}")).await {
            Ok(listener) => Ok(listener),
            // The machine has no IPv6. Any other error, such as a port in use, is the answer.
            Err(error)
                if error.raw_os_error() == Some(libc::EAFNOSUPPORT)
                    || error.kind() == io::ErrorKind::AddrNotAvailable =>
            {
                TcpListener::bind(format!("0.0.0.0:{port}")).await
            }
            Err(error) => Err(error),
        },
        None => TcpListener::bind(address).await,
    }
}

/// How long to wait after each accept error in a row, so that a lasting one, such as running out
/// of file descriptors, does not spin.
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

/// Keeps a timer of tokio's set while connections arrive.
///
/// tokio wakes the thread that waits for events whenever a timer is set that would ring before all
/// others, as that thread has to wait for less time. In a quiet proxy each limit of a new tunnel is
/// the next to ring, so each one woke a second thread for nothing. One that rings even earlier
/// spares that. It has no part in any limit, and rests when nobody has come for a while.
struct Pulse {
    beats: Arc<Beats>,
    _task: AbortOnDropHandle<()>,
}

#[derive(Default)]
struct Beats {
    /// Somebody has come since it last rang.
    fresh: AtomicBool,
    start: Notify,
}

/// Shorter than every usual limit of a new connection, and than the time until a tunnel rests.
const PULSE: Duration = Duration::from_millis(200);

impl Pulse {
    /// With a single thread there is no other one to wake.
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
        if !self.beats.fresh.load(Ordering::Relaxed) {
            self.beats.fresh.store(true, Ordering::Relaxed);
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

/// Serves connections until `shutdown`, then waits up to `drain` for those in progress.
/// Up to 64 clients beyond the service limit wait here before the listen queue takes over.
/// Returns whether every session ended in time.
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
        () = accept(&listener, &config, max_conns, &sessions, &shutdown, &force) => {}
    }
    log!(Info, "shutting down, draining connections...");
    drop(listener);
    sessions.close();
    let drained = tokio::time::timeout(drain.unwrap_or_default(), sessions.wait())
        .await
        .is_ok();
    if drained {
        log!(Info, "all connections drained");
    } else {
        log!(Warn, "drain timeout exceeded, forcing exit");
        force.cancel();
        // Dropping the session futures resets open tunnels and emits their final records.
        sessions.wait().await;
    }
    // Nothing is left to cut off, but the table of resting tunnels ends with this too.
    force.cancel();
    drained
}

async fn accept(
    listener: &TcpListener,
    config: &Arc<Config>,
    max_conns: Option<usize>,
    sessions: &TaskTracker,
    shutdown: &CancellationToken,
    force: &CancellationToken,
) {
    let slots = max_conns.map(|n| Arc::new(Semaphore::new(n.min(Semaphore::MAX_PERMITS))));
    // Reserve only the combined capacity before accept. Reserving a service
    // slot here can strand it in accept while a client already waits for it.
    let capacity = max_conns.map(|n| {
        Arc::new(Semaphore::new(
            n.saturating_add(64).min(Semaphore::MAX_PERMITS),
        ))
    });
    let lot = Lot::new(sessions.clone(), force.clone());
    let pulse = Pulse::begin();
    let mut backoff = Backoff::default();
    loop {
        let place = match &capacity {
            Some(limit) => Arc::clone(limit).acquire_owned().await.ok(),
            None => None,
        };
        match listener.accept().await {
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
                let reserved = slots
                    .as_ref()
                    .and_then(|s| Arc::clone(s).try_acquire_owned().ok());
                let lot = Arc::clone(&lot);
                // Rare paths have their own memory. The task would have room twice for a future that
                // is made outside.
                sessions.spawn(async move {
                    let serve_client = std::pin::pin!(async {
                        let slot = match (reserved, slots) {
                            (None, Some(slots))
                                if config.allow_list.allows(address.ip().to_canonical()) =>
                            {
                                match Box::pin(wait(&shutdown, slots)).await {
                                    Some(slot) => Some(slot),
                                    None if shutdown.is_cancelled() => return None,
                                    None => {
                                        Box::pin(refuse_full(client)).await;
                                        return None;
                                    }
                                }
                            }
                            (reserved, _) => reserved,
                        };
                        let tunnel = serve(client, address, config, shutdown).await?;
                        Some((tunnel, slot))
                    });
                    let end = until_cut(&force, serve_client).await;
                    // This task has room for all that a request may need. A tunnel lives long and
                    // needs little, so it gets one of its own.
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

/// Runs `work` until it is done or cut off. A cut may come at any moment, also from within a step of
/// `work`. The work sits elsewhere, as a future has room for each argument twice.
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
        () = tokio::time::sleep(Duration::from_secs(3)) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

    use super::*;
    use crate::splice::Socket;
    use crate::tunnel::{Activity, relay};

    /// Cuts the tunnel from within a read, after the cut has been looked for, and never wakes again.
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

    /// TUNNEL-17. No timer runs here, so only the cut can end the read.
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
        if let Some(pulse) = &pulse {
            pulse.connected();
            tokio::time::sleep(PULSE / 10).await;
        }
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
        assert!(without >= 10 && with <= 5, "{without} without, {with} with");
    }

    /// A proxy that nobody uses has no timer of this kind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_pulse_stops_when_nobody_comes() {
        let pulse = Pulse::begin().unwrap();
        let metrics = Handle::current().metrics();
        let parks = || (0..2).map(|n| metrics.worker_park_count(n)).sum::<u64>();
        for _ in 0..2 {
            pulse.connected();
            tokio::time::sleep(PULSE * 3).await;
            assert!(!pulse.beats.fresh.load(Ordering::Relaxed));
            // One wake-up is for the timer of this test.
            let before = parks();
            tokio::time::sleep(PULSE * 6).await;
            let wakes = parks() - before;
            assert!(wakes <= 3, "{wakes} wake-ups");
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
}
