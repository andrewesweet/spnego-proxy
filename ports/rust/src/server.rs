//! Accepting connections, and draining them on shutdown.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::log;
use crate::session::{Config, serve};
use crate::workers::Workers;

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

/// Serves connections until `shutdown`, then waits up to `drain` for those in progress.
/// `max_conns` limits how many are served at once; further clients wait in the listen queue.
/// Returns whether every session ended in time.
pub async fn run(
    listener: TcpListener,
    mut workers: Workers,
    config: Arc<Config>,
    max_conns: Option<usize>,
    drain: Option<Duration>,
    shutdown: CancellationToken,
) -> bool {
    let sessions = TaskTracker::new();
    tokio::select! {
        () = shutdown.cancelled() => {}
        () = accept(&listener, &mut workers, &config, max_conns, &sessions, &shutdown) => {}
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
    }
    drained
}

async fn accept(
    listener: &TcpListener,
    workers: &mut Workers,
    config: &Arc<Config>,
    max_conns: Option<usize>,
    sessions: &TaskTracker,
    shutdown: &CancellationToken,
) {
    let slots = max_conns.map(|n| Arc::new(Semaphore::new(n.min(Semaphore::MAX_PERMITS))));
    let mut backoff = Backoff::default();
    loop {
        let slot = match &slots {
            // The semaphore is never closed, so this cannot fail.
            Some(slots) => Arc::clone(slots).acquire_owned().await.ok(),
            None => None,
        };
        let accepted = listener.accept().await.and_then(|(client, address)| {
            let (config, shutdown) = (Arc::clone(config), shutdown.clone());
            workers.spawn(sessions, client, move |client| {
                let session = serve(client, address, config, shutdown);
                async move {
                    session.await;
                    drop(slot);
                }
            })
        });
        match accepted {
            Ok(()) => backoff.reset(),
            Err(error) => {
                let delay = backoff.next();
                log!(Error, "accept error",
                    "error" => error.to_string(), "retry_in" => format!("{delay:?}"));
                tokio::time::sleep(delay).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_errors_wait_longer_each_time_up_to_a_second() {
        let mut backoff = Backoff::default();
        let waits: Vec<_> = (0..10).map(|_| backoff.next().as_millis()).collect();
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
        backoff.reset();
        assert_eq!(backoff.next().as_millis(), 5);
    }
}
