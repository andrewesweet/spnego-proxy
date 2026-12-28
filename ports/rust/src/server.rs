//! Accepting connections, and draining them on shutdown.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, ToSocketAddrs, lookup_host};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::dial::tune;
use crate::log;
use crate::session::{Config, refuse_full, serve};

const RETRY_MIN: Duration = Duration::from_millis(5);
const RETRY_MAX: Duration = Duration::from_secs(1);

/// Opens the listener. An empty host, as in `:8080`, means every address of the machine.
pub async fn listen(address: &str, keepalive: Option<Duration>) -> io::Result<TcpListener> {
    match address.strip_prefix(':') {
        Some(port) => match bind(format!("[::]:{port}"), keepalive).await {
            Ok(listener) => Ok(listener),
            // The machine has no IPv6. Any other error, such as a port in use, is the answer.
            Err(error)
                if error.raw_os_error() == Some(libc::EAFNOSUPPORT)
                    || error.kind() == io::ErrorKind::AddrNotAvailable =>
            {
                bind(format!("0.0.0.0:{port}"), keepalive).await
            }
            Err(error) => Err(error),
        },
        None => bind(address, keepalive).await,
    }
}

/// Linux gives an accepted connection the options of its listener, as they are at the end of the
/// handshake. So they are set before the first client can come, and never again.
async fn bind(address: impl ToSocketAddrs, keepalive: Option<Duration>) -> io::Result<TcpListener> {
    let mut last = io::ErrorKind::InvalidInput.into();
    for address in lookup_host(address).await? {
        let open = || {
            let socket = if address.is_ipv4() {
                TcpSocket::new_v4()?
            } else {
                TcpSocket::new_v6()?
            };
            socket.set_reuseaddr(true)?;
            tune(&socket, keepalive);
            socket.bind(address)?;
            // The length of the queue that `TcpListener::bind` asks for.
            socket.listen(128)
        };
        match open() {
            Ok(listener) => return Ok(listener),
            Err(error) => last = error,
        }
    }
    Err(last)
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
                // An idle tunnel keeps the task, so rare paths have their own memory. The task would
                // have room twice for a future that is made outside.
                sessions.spawn(async move {
                    let serve_client = async {
                        let _place = place;
                        let _slot = match (reserved, slots) {
                            (None, Some(slots))
                                if config.allow_list.allows(address.ip().to_canonical()) =>
                            {
                                match Box::pin(wait(&shutdown, slots)).await {
                                    Some(slot) => Some(slot),
                                    None if shutdown.is_cancelled() => return,
                                    None => {
                                        Box::pin(refuse_full(client)).await;
                                        return;
                                    }
                                }
                            }
                            (reserved, _) => reserved,
                        };
                        serve(client, address, config, shutdown).await;
                    };
                    tokio::select! {
                        biased;
                        () = force.cancelled() => {}
                        () = serve_client => {}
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
    use socket2::SockRef;

    use super::*;

    #[tokio::test]
    async fn accepted_connections_have_the_options_of_the_listener() {
        for keepalive in [None, Some(Duration::from_secs(7))] {
            let listener = listen("127.0.0.1:0", keepalive).await.unwrap();
            let address = listener.local_addr().unwrap();
            let _client = tokio::net::TcpStream::connect(address).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            let socket = SockRef::from(&server);
            assert!(socket.tcp_nodelay().unwrap());
            assert_eq!(socket.keepalive().unwrap(), keepalive.is_some());
            if let Some(period) = keepalive {
                assert_eq!(socket.tcp_keepalive_time().unwrap(), period);
                assert_eq!(socket.tcp_keepalive_interval().unwrap(), period);
            }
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
