//! The threads that serve connections. Each has a runtime of its own, and a connection stays on one
//! thread for its life. So its two sockets never wake a second thread, and their data stays in the
//! caches of one processor.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};
use std::thread;

use tokio::runtime::{Builder, Handle, Runtime};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::rest::Lot;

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
    lot: Arc<Lot>,
}

impl Worker {
    fn new(runtime: Handle, lot: Arc<Lot>) -> Self {
        Self {
            runtime,
            taken: Arc::default(),
            lot,
        }
    }

    fn start(lot: Arc<Lot>) -> io::Result<Self> {
        let runtime = runtime()?;
        let worker = Self::new(runtime.handle().clone(), lot);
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

/// The thread that accepts, which comes first, and the others.
pub struct Workers {
    all: Vec<Worker>,
    /// Everything that the threads run for clients.
    pub sessions: TaskTracker,
    /// Cuts all of it off.
    pub force: CancellationToken,
}

impl Workers {
    /// To be called on the runtime that accepts, and before it listens. All threads start here, so
    /// the descriptors that their runtimes own never look like something that a connection left
    /// behind. Without the means for one more thread, those that run go on alone.
    pub fn new(count: usize) -> Self {
        let (sessions, force) = (TaskTracker::new(), CancellationToken::new());
        let lot = || Lot::new(sessions.clone(), force.clone());
        let mut all = vec![Worker::new(Handle::current(), lot())];
        all.extend((1..count).map_while(|_| Worker::start(lot()).ok()));
        Self {
            all,
            sessions,
            force,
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

    /// Where the tunnels of that thread rest.
    pub fn lot(&self, number: usize) -> Arc<Lot> {
        Arc::clone(&self.all[number].lot)
    }

    pub fn spawn(&self, number: usize, session: impl Future<Output = ()> + Send + 'static) {
        self.sessions.spawn_on(session, &self.all[number].runtime);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn every_thread_is_there_from_the_start_and_connections_spread_over_them() {
        let workers = Workers::new(3);
        assert_eq!(workers.all.len(), 3);
        let mut places = Vec::new();
        let _seats: Vec<Seat> = std::iter::repeat_with(|| {
            let mut cx = Context::from_waker(std::task::Waker::noop());
            let Poll::Ready((number, ())) = workers.poll_accept(&mut cx, |_| Poll::Ready(()))
            else {
                unreachable!("there is always a place")
            };
            places.push(number);
            workers.seat(number)
        })
        .take(6)
        .collect();
        assert_eq!(places, [0, 1, 2, 0, 1, 2]);
    }
}
