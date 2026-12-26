//! The threads that serve connections. Each has its own runtime, and a connection stays on one
//! thread for its life, so that its two sockets never wake a second one.

use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;

use tokio::net::TcpStream;
use tokio::runtime::{Builder, Handle, Runtime};
use tokio_util::sync::{CancellationToken, DropGuard};
use tokio_util::task::TaskTracker;

/// Counts the connections of one thread while they live.
struct Seat(Arc<AtomicUsize>);

impl Seat {
    fn take(taken: &Arc<AtomicUsize>) -> Self {
        taken.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(taken))
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Worker {
    runtime: Handle,
    taken: Arc<AtomicUsize>,
}

/// The current thread, and others that start when there is work for them.
pub struct Workers {
    /// How many threads there may be, the current one included.
    most: usize,
    taken: Arc<AtomicUsize>,
    others: Vec<Worker>,
    /// Ends the other threads when this is dropped.
    stop: DropGuard,
}

pub fn runtime() -> io::Result<Runtime> {
    Builder::new_current_thread().enable_all().build()
}

/// How many threads to use: the variable that tokio's own runtime reads, or one per processor.
pub fn count() -> usize {
    std::env::var("TOKIO_WORKER_THREADS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|&count| count > 0)
        .or_else(|| thread::available_parallelism().ok().map(Into::into))
        .unwrap_or(1)
}

impl Worker {
    /// The thread ends when `stop` is cancelled.
    fn start(stop: CancellationToken) -> io::Result<Self> {
        let (sender, started) = mpsc::channel();
        // The thread makes its runtime itself: one that this thread made could not be dropped
        // here if the new thread failed to start.
        thread::Builder::new()
            .name("worker".into())
            .spawn(move || match runtime() {
                Ok(runtime) => {
                    let _ = sender.send(Ok(runtime.handle().clone()));
                    runtime.block_on(stop.cancelled());
                }
                Err(error) => {
                    let _ = sender.send(Err(error));
                }
            })?;
        let runtime = started.recv().map_err(io::Error::other)??;
        Ok(Self {
            runtime,
            taken: Arc::default(),
        })
    }
}

impl Workers {
    pub fn new(most: usize) -> Self {
        Self {
            most,
            taken: Arc::default(),
            others: Vec::new(),
            stop: CancellationToken::new().drop_guard(),
        }
    }

    /// Starts one more thread if there may be one and all of them have work. Without the means
    /// for it, such as file descriptors, the others go on alone.
    fn grow(&mut self) {
        let busy = |taken: &AtomicUsize| taken.load(Ordering::Relaxed) > 0;
        let all_busy = busy(&self.taken) && self.others.iter().all(|other| busy(&other.taken));
        if all_busy
            && self.others.len() + 1 < self.most
            && let Ok(worker) = Worker::start(self.stop.token().clone())
        {
            self.others.push(worker);
        }
    }

    /// Runs `session` on the thread that has the fewest connections.
    pub fn spawn<F>(
        &mut self,
        sessions: &TaskTracker,
        client: TcpStream,
        session: impl FnOnce(TcpStream) -> F + Send + 'static,
    ) -> io::Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.grow();
        let load = |taken: &AtomicUsize| taken.load(Ordering::Relaxed);
        let other = self
            .others
            .iter()
            .min_by_key(|worker| load(&worker.taken))
            .filter(|worker| load(&worker.taken) < load(&self.taken));
        let Some(worker) = other else {
            let seat = Seat::take(&self.taken);
            let session = session(client);
            sessions.spawn(async move {
                session.await;
                drop(seat);
            });
            return Ok(());
        };
        let seat = Seat::take(&worker.taken);
        // The socket reports to the runtime it was accepted on, so it has to move.
        let client = client.into_std()?;
        let entered = worker.runtime.enter();
        let session = session(TcpStream::from_std(client)?);
        drop(entered);
        let session = async move {
            session.await;
            drop(seat);
        };
        sessions.spawn_on(session, &worker.runtime);
        Ok(())
    }
}
