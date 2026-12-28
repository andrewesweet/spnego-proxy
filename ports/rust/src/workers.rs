//! The threads that serve connections. Each has a runtime of its own, and a connection stays on one
//! thread for its life. So its two sockets never wake a second thread, and their data stays in the
//! caches of one processor.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::thread;

use tokio::runtime::{Builder, Handle, Runtime};
use tokio_util::task::TaskTracker;

/// A place on one thread, for as long as a connection lives.
pub struct Seat(Arc<AtomicUsize>);

impl Drop for Seat {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Worker {
    runtime: Handle,
    /// How many connections it has.
    taken: Arc<AtomicUsize>,
}

impl Worker {
    fn new(runtime: Handle) -> Self {
        Self {
            runtime,
            taken: Arc::default(),
        }
    }

    fn start() -> io::Result<Self> {
        let runtime = runtime()?;
        let worker = Self::new(runtime.handle().clone());
        thread::Builder::new()
            .name("worker".into())
            .spawn(move || runtime.block_on(std::future::pending::<()>()))?;
        Ok(worker)
    }

    fn load(&self) -> usize {
        self.taken.load(Ordering::Relaxed)
    }
}

pub fn runtime() -> io::Result<Runtime> {
    Builder::new_current_thread().enable_all().build()
}

/// How many threads to use: the variable that tokio's own runtime reads, or one for each processor.
pub fn count() -> usize {
    std::env::var("TOKIO_WORKER_THREADS")
        .ok()
        .and_then(|count| count.trim().parse().ok())
        .filter(|&count| count > 0)
        .or_else(|| thread::available_parallelism().ok().map(Into::into))
        .unwrap_or(1)
}

/// The thread that accepts, which comes first, and others that start when there is work for them.
pub struct Workers {
    most: usize,
    all: Vec<Worker>,
}

impl Workers {
    /// To be called on the runtime that accepts.
    pub fn new(most: usize) -> Self {
        Self {
            most,
            all: vec![Worker::new(Handle::current())],
        }
    }

    /// Starts one more thread if there may be one and all of them have work. Without the means for
    /// it, such as file descriptors, the others go on alone.
    pub fn grow(&mut self) {
        if self.all.len() < self.most
            && self.all.iter().all(|worker| worker.load() > 0)
            && let Ok(worker) = Worker::start()
        {
            self.all.push(worker);
        }
    }

    /// Lets `accept` make a socket on the thread with the fewest connections. That socket reports
    /// to the runtime it was made in. Returns the number of that thread too.
    pub fn poll_accept<T>(
        &self,
        cx: &mut Context<'_>,
        accept: impl FnOnce(&mut Context<'_>) -> Poll<T>,
    ) -> Poll<(usize, T)> {
        let (number, worker) = self
            .all
            .iter()
            .enumerate()
            .min_by_key(|(_, worker)| worker.load())
            .expect("the first is always there");
        let _entered = (number > 0).then(|| worker.runtime.enter());
        Poll::Ready((number, ready!(accept(cx))))
    }

    /// Takes a place on that thread.
    pub fn seat(&self, number: usize) -> Seat {
        let taken = &self.all[number].taken;
        taken.fetch_add(1, Ordering::Relaxed);
        Seat(Arc::clone(taken))
    }

    pub fn spawn(
        &self,
        number: usize,
        sessions: &TaskTracker,
        session: impl Future<Output = ()> + Send + 'static,
    ) {
        sessions.spawn_on(session, &self.all[number].runtime);
    }
}
