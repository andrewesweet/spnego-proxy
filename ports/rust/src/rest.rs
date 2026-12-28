//! Where quiet tunnels rest.
//!
//! Most tunnels are quiet most of the time, and there may be thousands. A running one needs a task,
//! a timer and two registrations with tokio, about 2 KB in all. A resting one is an entry in a
//! table. One poll instance watches the sockets of the whole table, and the first event starts the
//! tunnel again. What happens then, such as an end or an error, is up to the running tunnel.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::io;
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Registry, Token};
use tokio::io::unix::AsyncFd;
use tokio::sync::{Notify, OwnedSemaphorePermit};
use tokio::task::yield_now;
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::server::until_cut;
use crate::session::{Resting, Tunnel};
use crate::workers::Seat;

/// How long a tunnel must be quiet before it rests. To rest and to start again take about ten
/// system calls, so a tunnel in use should seldom do it.
const QUIET: Duration = Duration::from_millis(500);

/// What a connection counts against, for as long as it lives.
pub type Taken = (
    Seat,
    Option<OwnedSemaphorePermit>,
    Option<OwnedSemaphorePermit>,
);

/// Runs the tunnels of one thread, and keeps those that rest.
pub struct Lot {
    sessions: TaskTracker,
    force: CancellationToken,
    /// Opened for the first tunnel. Without the means for it, such as file descriptors, none rests.
    table: OnceLock<Option<Table>>,
}

struct Table {
    registry: Registry,
    entries: Mutex<Entries>,
    /// Notified when a tunnel comes to rest.
    changed: Notify,
}

/// Few and large allocations, so that the memory of tunnels that came to rest can be given back.
#[derive(Default)]
struct Entries {
    all: Vec<Option<Entry>>,
    free: Vec<usize>,
    /// When the idle limit of an entry ends. Some of these belong to tunnels that have left.
    due: BinaryHeap<Reverse<(Instant, usize)>>,
    closed: bool,
    /// How many came to rest since the memory they left was given back.
    fresh: usize,
}

struct Entry {
    tunnel: Resting,
    taken: Taken,
    /// Lets a shutdown wait for this tunnel too.
    _open: TaskTrackerToken,
}

impl Entries {
    /// The next idle limit to end.
    fn due(&mut self) -> Option<(Instant, usize)> {
        while let Some(&Reverse((at, key))) = self.due.peek() {
            let entry = self.all.get(key).and_then(Option::as_ref);
            if entry.is_some_and(|entry| entry.tunnel.due() == Some(at)) {
                return Some((at, key));
            }
            self.due.pop();
        }
        None
    }

    /// Whether enough have come to rest to look for free pages. That takes longer the more there are.
    fn left_much(&self) -> bool {
        self.fresh >= 64.max((self.all.len() - self.free.len()) / 8)
    }

    fn put(&mut self, key: usize, entry: Entry) {
        self.fresh += 1;
        let due = entry.tunnel.due();
        if self.free.pop().is_some() {
            self.all[key] = Some(entry);
        } else {
            self.all.push(Some(entry));
        }
        if self.due.len() > 2 * self.all.len() + 64 {
            let all = self.all.iter().enumerate();
            let due = all.filter_map(|(key, entry)| Some((entry.as_ref()?.tunnel.due()?, key)));
            self.due = due.map(Reverse).collect();
        } else if let Some(at) = due {
            self.due.push(Reverse((at, key)));
        }
    }

    fn take(&mut self, key: usize) -> Option<Entry> {
        let entry = self.all.get_mut(key)?.take()?;
        self.free.push(key);
        if self.free.len() == self.all.len() {
            // Gives the memory of a busy hour back.
            (self.all, self.free, self.due) = Default::default();
        }
        Some(entry)
    }
}

impl Table {
    fn entries(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the tunnel, or gives it back if it cannot be watched.
    fn add(
        &self,
        tunnel: Box<Tunnel>,
        taken: Taken,
        open: TaskTrackerToken,
    ) -> Result<(), (Box<Tunnel>, Taken)> {
        // An event may come at once. It waits for this lock, and so for the entry.
        let mut entries = self.entries();
        let key = entries.free.last().copied().unwrap_or(entries.all.len());
        if entries.closed || !self.watch(&tunnel, key) {
            return Err((tunnel, taken));
        }
        // Without its sockets a tunnel is over, and dropping it has written its last record.
        let Ok(tunnel) = tunnel.rest() else {
            return Ok(());
        };
        let entry = Entry {
            tunnel,
            taken,
            _open: open,
        };
        entries.put(key, entry);
        self.changed.notify_one();
        Ok(())
    }

    fn watch(&self, tunnel: &Tunnel, key: usize) -> bool {
        let Some([client, server]) = tunnel.sockets() else {
            return false;
        };
        let add = |fd| {
            self.registry
                .register(&mut SourceFd(&fd), Token(key), Interest::READABLE)
        };
        if add(client).is_err() {
            return false;
        }
        let both = add(server).is_ok();
        if !both {
            let _ = self.registry.deregister(&mut SourceFd(&client));
        }
        both
    }
}

/// Gives free pages back to the system. By itself glibc only does so at the end of the heap.
fn give_back() {
    #[cfg(target_env = "gnu")]
    // SAFETY: it takes no pointers, and glibc allows it at any time on any thread.
    unsafe {
        libc::malloc_trim(0);
    }
}

impl Lot {
    pub fn new(sessions: TaskTracker, force: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            sessions,
            force,
            table: OnceLock::new(),
        })
    }

    /// Runs a tunnel on this thread until it ends, or for as long as the process may wait for it.
    pub fn run(self: Arc<Self>, tunnel: Box<Tunnel>, taken: Taken) {
        self.spawn(tunnel, taken, false);
    }

    fn spawn(self: Arc<Self>, tunnel: Box<Tunnel>, taken: Taken, rested: bool) {
        let sessions = self.sessions.clone();
        sessions.spawn(async move {
            let mut rest = self.table().map(|_| QUIET);
            let (mut tunnel, mut taken) = (tunnel, taken);
            if rested {
                // tokio looks at the sockets before it goes on here. Otherwise a byte that came
                // just before the idle limit ended would be seen too late to count.
                yield_now().await;
            }
            while let Some(Some(quiet)) = until_cut(&self.force, pin!(tunnel.run(rest))).await {
                let Some(table) = self.table() else { return };
                let Err(back) = table.add(quiet, taken, self.sessions.token()) else {
                    return;
                };
                (tunnel, taken) = back;
                rest = None;
            }
        });
    }

    fn table(self: &Arc<Self>) -> Option<&Table> {
        let open = || -> io::Result<_> {
            let poll = Poll::new()?;
            let registry = poll.registry().try_clone()?;
            // SAFETY: a poll instance keeps its one descriptor until it is dropped, and the only
            // use of the inner value is to poll it.
            let poll = unsafe { AsyncFd::register(poll) }?;
            tokio::spawn(Arc::clone(self).watch(poll));
            Ok(Table {
                registry,
                entries: Mutex::default(),
                changed: Notify::new(),
            })
        };
        self.table.get_or_init(|| open().ok()).as_ref()
    }

    /// Starts tunnels again when something happens on them, or when their idle limit ends.
    async fn watch(self: Arc<Self>, mut poll: AsyncFd<Poll>) {
        let Some(table) = self.table() else { return };
        let mut events = Events::with_capacity(64);
        let mut cut = pin!(self.force.cancelled());
        let mut trim = None;
        loop {
            let (due, much) = {
                let mut entries = table.entries();
                (entries.due().map(|due| due.0), entries.left_much())
            };
            if much && trim.is_none() {
                // Others of the same burst come to rest soon.
                trim = Some(Instant::now() + QUIET / 4);
            }
            let next = due.into_iter().chain(trim).min();
            tokio::select! {
                biased;
                () = cut.as_mut() => break,
                ready = poll.readable_mut() => {
                    let Ok(mut ready) = ready else { return };
                    let polled = ready.get_inner_mut().poll(&mut events, Some(Duration::ZERO));
                    if polled.is_err() || events.is_empty() {
                        ready.clear_ready();
                        continue;
                    }
                    for event in &events {
                        self.start(table, event.token().0);
                    }
                }
                () = table.changed.notified() => {}
                () = sleep_until(next.unwrap_or_else(Instant::now)), if next.is_some() => {
                    let now = Instant::now();
                    if trim.take_if(|at| *at <= now).is_some() {
                        table.entries().fresh = 0;
                        give_back();
                    }
                    loop {
                        let due = table.entries().due();
                        match due {
                            Some((at, key)) if at <= now => self.start(table, key),
                            _ => break,
                        }
                    }
                }
            }
        }
        let rest = {
            let mut entries = table.entries();
            entries.closed = true;
            std::mem::take(&mut entries.all)
        };
        for entry in rest.into_iter().flatten() {
            // A tunnel that ends writes its last record.
            drop(entry.tunnel.wake());
        }
    }

    fn start(self: &Arc<Self>, table: &Table, key: usize) {
        // Both sockets of a tunnel may have had an event. The first one took it.
        let Some(entry) = table.entries().take(key) else {
            return;
        };
        for fd in entry.tunnel.sockets() {
            let _ = table.registry.deregister(&mut SourceFd(&fd));
        }
        if let Ok(tunnel) = entry.tunnel.wake() {
            Arc::clone(self).spawn(tunnel, entry.taken, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use super::*;
    use crate::workers::Workers;

    struct Fixture {
        lot: Arc<Lot>,
        client: TcpStream,
        server: TcpStream,
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let far = TcpStream::connect(listener.local_addr().unwrap()).await;
        (far.unwrap(), listener.accept().await.unwrap().0)
    }

    impl Fixture {
        async fn new(idle: Option<Duration>) -> Self {
            let (sessions, force) = (TaskTracker::new(), CancellationToken::new());
            let workers = Workers::new(1, &sessions, &force);
            let ((client, near), (server, far)) = (pair().await, pair().await);
            let tunnel = Resting::new(near, far, idle).wake().unwrap();
            let lot = Lot::new(sessions, force);
            Arc::clone(&lot).run(tunnel, (workers.seat(0), None, None));
            Self {
                lot,
                client,
                server,
            }
        }

        fn rests(&self) -> bool {
            let entries = self.lot.table().unwrap().entries();
            entries.all.iter().flatten().count() == 1
        }

        async fn comes_to_rest(&self) {
            let rest = async {
                while !self.rests() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            };
            tokio::time::timeout(QUIET * 10, rest).await.expect("rests");
        }

        /// The tunnel is over, and no part of it is left.
        async fn is_over(&self) {
            self.lot.sessions.close();
            let over = tokio::time::timeout(QUIET * 10, self.lot.sessions.wait());
            over.await.expect("the tunnel ends");
            assert!(!self.rests());
        }
    }

    /// Thousands may rest, and each one keeps this much.
    #[test]
    fn a_tunnel_at_rest_needs_little_memory() {
        let size = size_of::<Option<Entry>>();
        assert!(size <= 224, "{size} bytes");
    }

    #[tokio::test]
    async fn a_quiet_tunnel_rests_until_a_byte_comes_from_either_side() {
        let mut f = Fixture::new(None).await;
        for turn in 0..3_u8 {
            f.comes_to_rest().await;
            let mut got = [0; 2];
            let (from, to) = if turn == 1 {
                (&mut f.server, &mut f.client)
            } else {
                (&mut f.client, &mut f.server)
            };
            from.write_all(&[turn, 7]).await.unwrap();
            to.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [turn, 7]);
            assert!(!f.rests());
        }
        f.comes_to_rest().await;
        // One side ends, and the other still has something to say.
        f.client.shutdown().await.unwrap();
        assert_eq!(f.server.read(&mut [0]).await.unwrap(), 0);
        f.server.write_all(b"bye").await.unwrap();
        f.server.shutdown().await.unwrap();
        let mut rest = Vec::new();
        f.client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"bye");
        f.is_over().await;
    }

    /// Both ends arrive while it rests.
    #[tokio::test]
    async fn two_ends_at_rest_finish_the_tunnel() {
        let mut f = Fixture::new(None).await;
        f.comes_to_rest().await;
        f.client.shutdown().await.unwrap();
        // Both have to be there before the proxy looks.
        socket2::SockRef::from(&f.server)
            .shutdown(std::net::Shutdown::Write)
            .unwrap();
        for socket in [&mut f.client, &mut f.server] {
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        }
        f.is_over().await;
    }

    /// TUNNEL-16: an end is not progress, so it sets no clock back.
    #[tokio::test]
    async fn an_end_at_rest_does_not_move_the_idle_limit() {
        let idle = QUIET * 3;
        let begin = Instant::now();
        let mut f = Fixture::new(Some(idle)).await;
        f.comes_to_rest().await;
        tokio::time::sleep_until(begin + QUIET * 2).await;
        f.client.shutdown().await.unwrap();
        assert_eq!(f.server.read(&mut [0]).await.unwrap(), 0);
        assert!(!f.rests());
        let error = f.client.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        let took = begin.elapsed();
        assert!(took >= idle && took < idle + QUIET, "{took:?}");
        f.is_over().await;
    }

    /// The byte is there before the limit ends, but this thread looks only afterwards.
    #[tokio::test]
    async fn a_byte_before_the_idle_limit_counts_although_it_is_seen_late() {
        let idle = QUIET * 2;
        let begin = Instant::now();
        let mut f = Fixture::new(Some(idle)).await;
        f.comes_to_rest().await;
        f.client.write_all(b"x").await.unwrap();
        std::thread::sleep(begin + idle + QUIET / 5 - Instant::now());
        let mut got = [0; 2];
        f.server.read_exact(&mut got[..1]).await.unwrap();
        f.server.write_all(b"y").await.unwrap();
        f.client.read_exact(&mut got[1..]).await.unwrap();
        assert_eq!(&got, b"xy");
    }

    #[tokio::test]
    async fn a_reset_ends_a_tunnel_that_rests() {
        let mut f = Fixture::new(None).await;
        f.comes_to_rest().await;
        f.client.set_zero_linger().unwrap();
        drop(std::mem::replace(&mut f.client, pair().await.0));
        let error = f.server.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        f.is_over().await;
    }

    #[tokio::test]
    async fn the_idle_limit_counts_from_the_last_byte_also_at_rest() {
        let idle = QUIET * 3;
        let begin = Instant::now();
        let mut f = Fixture::new(Some(idle)).await;
        f.comes_to_rest().await;
        for socket in [&mut f.client, &mut f.server] {
            let error = socket.read(&mut [0]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        }
        let took = begin.elapsed();
        assert!(took >= idle && took < idle + QUIET, "{took:?}");
        f.is_over().await;
    }

    #[tokio::test]
    async fn a_cut_resets_tunnels_that_rest() {
        let mut f = Fixture::new(None).await;
        f.comes_to_rest().await;
        f.lot.force.cancel();
        for socket in [&mut f.client, &mut f.server] {
            let error = socket.read(&mut [0]).await.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        }
        f.is_over().await;
        // One that wanted to rest at that moment has to notice the cut itself.
        let ((_client, near), (_server, far)) = (pair().await, pair().await);
        let late = Resting::new(near, far, None).wake().unwrap();
        let seat = Workers::new(1, &f.lot.sessions, &f.lot.force).seat(0);
        let table = f.lot.table().unwrap();
        let back = table.add(late, (seat, None, None), f.lot.sessions.token());
        assert!(back.is_err());
    }
}
