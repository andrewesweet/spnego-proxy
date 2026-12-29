//! Accepting connections, and draining them on shutdown.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use socket2::SockRef;
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::dial::tune;
use crate::log;
use crate::receive::count_left;
use crate::rest::Lot;
use crate::session::{Config, refuse_full, serve};

const RETRY_MIN: Duration = Duration::from_millis(5);
const RETRY_MAX: Duration = Duration::from_secs(1);

/// Opens the listener. An empty host, as in `:8080`, means every address of the machine.
///
/// Every connection that it accepts has the options that are set here, `keepalive` among them. To
/// set them on each one would take five system calls more.
pub async fn listen(address: &str, keepalive: Option<Duration>) -> io::Result<TcpListener> {
    let bind = |address| bind(address, keepalive);
    match address.strip_prefix(':') {
        Some(port) => match bind(format!("[::]:{port}")).await {
            Ok(listener) => Ok(listener),
            // The machine has no IPv6. Any other error, such as a port in use, is the answer.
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

/// Listens on the first address of the name that works.
async fn bind(address: String, keepalive: Option<Duration>) -> io::Result<TcpListener> {
    let mut result = Err(io::ErrorKind::InvalidInput.into());
    for address in tokio::net::lookup_host(address).await? {
        let open = || {
            let socket = if address.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            socket.set_reuseaddr(true)?;
            tune(&SockRef::from(&socket), keepalive);
            count_left(&socket);
            socket.bind(address)?;
            // The same length that tokio takes.
            socket.listen(128)
        };
        result = open();
        if result.is_ok() {
            break;
        }
    }
    result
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
    let mut backoff = Backoff::default();
    loop {
        let place = match &capacity {
            Some(limit) => Arc::clone(limit).acquire_owned().await.ok(),
            None => None,
        };
        match listener.accept().await {
            Ok((client, address)) => {
                backoff.reset();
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
    use std::task::{Context, Poll};

    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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

    #[test]
    fn accept_errors_wait_longer_each_time_up_to_a_second() {
        let mut backoff = Backoff::default();
        let waits: Vec<_> = (0..10).map(|_| backoff.next().as_millis()).collect();
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
        backoff.reset();
        assert_eq!(backoff.next().as_millis(), 5);
    }
}
