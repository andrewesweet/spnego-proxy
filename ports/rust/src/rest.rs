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
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::server::until_cut;
use crate::session::{Resting, Tunnel};
use crate::tunnel::{Left, Side};

const QUIET: Duration = Duration::from_millis(500);

const BATCH: usize = 64;

const FEWEST_TO_TRIM: usize = 64;

/// Priority is an urgent mark. It ends a read, so a short read doesn't mean that nothing is left.
const INTEREST: Interest = Interest::READABLE.add(Interest::PRIORITY);

pub type Taken = (Option<OwnedSemaphorePermit>, Option<OwnedSemaphorePermit>);

pub struct Lot {
    sessions: TaskTracker,
    force: CancellationToken,
    table: OnceLock<Option<Table>>,
}

struct Table {
    registry: Registry,
    entries: Mutex<Entries>,
    changed: Notify,
}

#[derive(Default)]
struct Entries {
    all: Vec<Option<Entry>>,
    free: Vec<usize>,
    due: BinaryHeap<Reverse<(Instant, usize)>>,
    closed: bool,
    rested_since_trim: usize,
}

struct Entry {
    tunnel: Resting,
    taken: Taken,
    _open: TaskTrackerToken,
}

impl Entries {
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

    fn is_worth_trimming(&self) -> bool {
        self.rested_since_trim >= FEWEST_TO_TRIM.max((self.all.len() - self.free.len()) / 8)
    }

    fn lift(&mut self, key: usize) -> Option<Entry> {
        self.all.get_mut(key)?.take()
    }

    fn settle(&mut self, key: usize, entry: Entry) {
        let due = entry.tunnel.due();
        self.all[key] = Some(entry);
        if self.due.len() > 2 * self.all.len() + 64 {
            let all = self.all.iter().enumerate();
            let due = all.filter_map(|(key, entry)| Some((entry.as_ref()?.tunnel.due()?, key)));
            self.due = due.map(Reverse).collect();
        } else if let Some(at) = due {
            self.due.push(Reverse((at, key)));
        }
    }

    fn take(&mut self, key: usize) -> Option<Entry> {
        let entry = self.lift(key)?;
        self.leave(key);
        Some(entry)
    }

    fn leave(&mut self, key: usize) {
        self.free.push(key);
        if self.free.len() == self.all.len() {
            (self.all, self.free, self.due) = Default::default();
        }
    }
}

/// A free place, and the lock that keeps it free. Events for the place wait until it is filled.
struct Vacancy<'a> {
    entries: MutexGuard<'a, Entries>,
    key: usize,
}

impl Vacancy<'_> {
    fn fill(mut self, entry: Entry) {
        self.entries.rested_since_trim += 1;
        if self.entries.free.pop().is_none() {
            self.entries.all.push(None);
        }
        self.entries.settle(self.key, entry);
    }
}

impl Table {
    fn vacancy(&self) -> Option<Vacancy<'_>> {
        let entries = self.entries();
        let key = entries.free.last().copied().unwrap_or(entries.all.len());
        (!entries.closed).then_some(Vacancy { entries, key })
    }

    fn entries(&self) -> MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn add(
        &self,
        tunnel: Box<Tunnel>,
        taken: Taken,
        open: TaskTrackerToken,
    ) -> Result<(), (Box<Tunnel>, Taken)> {
        let vacancy = self.vacancy().filter(|place| self.watch(&tunnel, place));
        let Some(vacancy) = vacancy else {
            return Err((tunnel, taken));
        };
        let Ok(tunnel) = tunnel.rest() else {
            return Ok(());
        };
        let entry = Entry {
            tunnel,
            taken,
            _open: open,
        };
        vacancy.fill(entry);
        self.changed.notify_one();
        Ok(())
    }

    fn watch(&self, tunnel: &Tunnel, vacancy: &Vacancy<'_>) -> bool {
        let Some([client, server]) = tunnel.sockets() else {
            return false;
        };
        let add = |fd, side| {
            let token = Token(vacancy.key * 2 + side as usize);
            self.registry.register(&mut SourceFd(&fd), token, INTEREST)
        };
        if add(client, Side::Client).is_err() {
            return false;
        }
        let both = add(server, Side::Server).is_ok();
        if !both {
            let _ = self.registry.deregister(&mut SourceFd(&client));
        }
        both
    }
}

/// glibc frees only at the top of the heap on its own.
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

    pub fn run(self: Arc<Self>, tunnel: Box<Tunnel>, taken: Taken) {
        let sessions = self.sessions.clone();
        sessions.spawn(async move {
            let mut rest = self.table().map(|_| QUIET);
            let (mut tunnel, mut taken) = (tunnel, taken);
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
            // SAFETY: a poll instance keeps its descriptor until dropped, and its inner value is only polled.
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

    async fn watch(self: Arc<Self>, poll: AsyncFd<Poll>) {
        let Some(table) = self.table() else { return };
        let lot = &self;
        let mut keeper = Keeper { lot, table, poll };
        let mut events = Events::with_capacity(BATCH);
        let mut cut = pin!(self.force.cancelled());
        let mut trim = None;
        loop {
            // Check both each time: events may never stop coming, and after the cut nothing is passed on.
            if self.force.is_cancelled() {
                break;
            }
            let now = Instant::now();
            keeper.end_idle(now);
            if trim.take_if(|at| *at <= now).is_some() {
                table.entries().rested_since_trim = 0;
                give_back();
            }
            let (due, much) = {
                let mut entries = table.entries();
                (entries.due().map(|due| due.0), entries.is_worth_trimming())
            };
            if much && trim.is_none() {
                trim = Some(now + QUIET / 4);
            }
            let next = due.into_iter().chain(trim).min();
            tokio::select! {
                biased;
                () = cut.as_mut() => break,
                ready = keeper.poll.readable_mut() => {
                    let Ok(mut ready) = ready else { return };
                    let _ = ready.get_inner_mut().poll(&mut events, Some(Duration::ZERO));
                    let full = events.iter().count() == BATCH;
                    if !full {
                        ready.clear_ready();
                    }
                    keeper.attend(&events);
                    if full {
                        tokio::task::yield_now().await;
                    }
                }
                () = table.changed.notified() => {}
                () = sleep_until(next.unwrap_or_else(Instant::now)), if next.is_some() => {}
            }
        }
        let rest = {
            let mut entries = table.entries();
            entries.closed = true;
            std::mem::take(&mut entries.all)
        };
        for entry in rest.into_iter().flatten() {
            drop(entry.tunnel.wake(Left::default()));
        }
    }
}

/// Only the keeper works on tunnels at rest. It has the one poll of the table, so there is no second.
struct Keeper<'a> {
    lot: &'a Arc<Lot>,
    table: &'a Table,
    poll: AsyncFd<Poll>,
}

impl Keeper<'_> {
    fn end_idle(&mut self, now: Instant) {
        loop {
            let key = match self.table.entries().due() {
                Some((at, key)) if at <= now => key,
                _ => return,
            };
            self.start(key);
        }
    }

    fn pass(&mut self, key: usize, side: Side) {
        let Some(mut entry) = self.table.entries().lift(key) else {
            return;
        };
        if let Some(left) = entry.tunnel.pass(side, QUIET) {
            self.table.entries().leave(key);
            self.launch(entry, left);
        } else {
            self.table.entries().settle(key, entry);
        }
    }

    fn attend(&mut self, events: &Events) {
        for event in events {
            let Token(token) = event.token();
            let (key, side) = (token / 2, [Side::Client, Side::Server][token % 2]);
            let end = event.is_read_closed() || event.is_write_closed() || event.is_error();
            if end || event.is_priority() {
                self.start(key);
                continue;
            }
            self.pass(key, side);
        }
    }

    fn start(&mut self, key: usize) {
        let entry = self.table.entries().take(key);
        if let Some(entry) = entry {
            self.launch(entry, Left::default());
        }
    }

    fn launch(&mut self, entry: Entry, left: Left) {
        for fd in entry.tunnel.sockets() {
            let _ = self.table.registry.deregister(&mut SourceFd(&fd));
        }
        if let Ok(tunnel) = entry.tunnel.wake(left) {
            Arc::clone(self.lot).run(tunnel, entry.taken);
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;

    use super::*;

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
            let ((client, near), (server, far)) = (pair().await, pair().await);
            let tunnel = Resting::new(near, far, idle).wake(Left::default()).unwrap();
            let lot = Lot::new(TaskTracker::new(), CancellationToken::new());
            Arc::clone(&lot).run(tunnel, (None, None));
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

        async fn is_over(&self) {
            self.lot.sessions.close();
            let over = tokio::time::timeout(QUIET * 10, self.lot.sessions.wait());
            over.await.expect("the tunnel ends");
            assert!(!self.rests());
        }
    }

    #[test]
    fn a_tunnel_at_rest_needs_little_memory() {
        let size = size_of::<Option<Entry>>();
        assert!(size <= 224, "{size} bytes");
    }

    #[tokio::test]
    async fn a_tunnel_at_rest_passes_messages_on_from_either_side() {
        let mut f = Fixture::new(None).await;
        f.comes_to_rest().await;
        for turn in 0..3_u8 {
            let mut got = [0; 2];
            let (from, to) = if turn == 1 {
                (&mut f.server, &mut f.client)
            } else {
                (&mut f.client, &mut f.server)
            };
            from.write_all(&[turn, 7]).await.unwrap();
            to.read_exact(&mut got).await.unwrap();
            assert_eq!(got, [turn, 7]);
            assert!(f.rests());
        }
        f.client.shutdown().await.unwrap();
        assert_eq!(f.server.read(&mut [0]).await.unwrap(), 0);
        f.server.write_all(b"bye").await.unwrap();
        f.server.shutdown().await.unwrap();
        let mut rest = Vec::new();
        f.client.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, b"bye");
        f.is_over().await;
    }

    #[tokio::test]
    async fn many_messages_without_a_pause_start_the_tunnel() {
        let mut f = Fixture::new(None).await;
        for _ in 0..2 {
            f.comes_to_rest().await;
            for turn in 0..40_u8 {
                f.client.write_u8(turn).await.unwrap();
                assert_eq!(f.server.read_u8().await.unwrap(), turn);
                f.server.write_u8(turn).await.unwrap();
                assert_eq!(f.client.read_u8().await.unwrap(), turn);
            }
            assert!(!f.rests());
        }
    }

    /// TUNNEL-16: a message at rest sets the clock back.
    #[tokio::test]
    async fn the_idle_limit_counts_from_a_message_at_rest() {
        let idle = QUIET * 3;
        let mut f = Fixture::new(Some(idle)).await;
        f.comes_to_rest().await;
        tokio::time::sleep(QUIET).await;
        f.client.write_u8(1).await.unwrap();
        assert_eq!(f.server.read_u8().await.unwrap(), 1);
        let begin = Instant::now();
        assert!(f.rests());
        let error = f.server.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        let took = begin.elapsed();
        assert!(took + QUIET / 5 >= idle && took < idle + QUIET, "{took:?}");
        f.is_over().await;
    }

    /// The system reports a reset only once, and the read at rest already heard it. The tunnel must
    /// still know, on both paths.
    #[tokio::test]
    async fn an_error_at_rest_is_not_forgotten() {
        for by_writing in [false, true] {
            let ((client, near), (server, far)) = (pair().await, pair().await);
            let mut resting = Resting::new(near, far, None);
            let (gone, mut there) = if by_writing {
                (server, client)
            } else {
                (client, server)
            };
            if by_writing {
                there.write_all(b"x").await.unwrap();
            }
            gone.set_zero_linger().unwrap();
            drop(gone);
            tokio::time::sleep(QUIET / 10).await;
            let left = resting.pass(Side::Client, QUIET).expect("it cannot go on");
            let lot = Lot::new(TaskTracker::new(), CancellationToken::new());
            Arc::clone(&lot).run(resting.wake(left).unwrap(), (None, None));
            let mut byte = [0];
            let end = timeout(QUIET * 4, there.read(&mut byte));
            let error = end.await.expect("the other side hears of it").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        }
    }

    /// TUNNEL-12: a read ends at an urgent mark, so a short read does not mean that nothing is left.
    #[tokio::test]
    async fn bytes_behind_an_urgent_mark_do_not_wait() {
        for rests in [true, false] {
            let f = Fixture::new(None).await;
            if rests {
                f.comes_to_rest().await;
            }
            for (from, to) in [(&f.client, &f.server), (&f.server, &f.client)] {
                let from = socket2::SockRef::from(from);
                from.send(b"a").unwrap();
                from.send_out_of_band(b"!").unwrap();
                from.send(b"b").unwrap();
                let mut got = Vec::new();
                while got.len() < 2 {
                    let read = timeout(QUIET / 5, to.readable()).await;
                    assert!(read.is_ok(), "rests: {rests}, got {got:?}");
                    let _ = to.try_read_buf(&mut got);
                }
                assert_eq!(got, b"ab");
            }
        }
    }

    #[tokio::test]
    async fn a_reply_beside_an_end_counts_although_it_is_seen_late() {
        let ((mut client, near), (server, far)) = (pair().await, pair().await);
        let tunnel = Resting::new(near, far, Some(QUIET / 5)).wake(Left::default());
        client.shutdown().await.unwrap();
        server.try_write(b"x").unwrap();
        tokio::time::sleep(QUIET / 2).await;
        let lot = Lot::new(TaskTracker::new(), CancellationToken::new());
        let table = lot.table().unwrap();
        let added = table.add(tunnel.unwrap(), (None, None), lot.sessions.token());
        assert!(added.is_ok());
        assert_eq!(client.read_u8().await.unwrap(), b'x');
    }

    /// TUNNEL-17: at D nothing is passed on any more, also if the table is between two batches.
    #[tokio::test]
    async fn nothing_is_passed_on_after_the_cut() {
        let idle = QUIET * 3;
        let lot = Lot::new(TaskTracker::new(), CancellationToken::new());
        let mut ends = Vec::new();
        for number in 0..=BATCH {
            let ((client, near), (server, far)) = (pair().await, pair().await);
            let idle = (number == BATCH).then_some(idle);
            let tunnel = Resting::new(near, far, idle).wake(Left::default());
            Arc::clone(&lot).run(tunnel.unwrap(), (None, None));
            ends.push((client, server));
        }
        let due = Instant::now() + idle;
        let table = lot.table().unwrap();
        while table.entries().all.iter().flatten().count() <= BATCH {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let (client, mut server) = ends.pop().unwrap();
        for (client, _) in &ends {
            client.try_write(b"x").unwrap();
        }
        let came = |(_, server): &(_, TcpStream)| server.try_read(&mut [0]).is_ok();
        while !ends.iter().any(came) {
            tokio::task::yield_now().await;
        }
        lot.force.cancel();
        client.try_write(b"x").unwrap();
        std::thread::sleep((due + QUIET / 10).saturating_duration_since(Instant::now()));
        let error = server.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    async fn blocked(idle: Option<Duration>) -> (TcpStream, TcpStream, Resting, Left, usize) {
        let ((client, near), (server, far)) = (pair().await, pair().await);
        let (mut filled, mut full) = (0, 0);
        while full < 10 {
            if let Ok(count) = socket2::SockRef::from(&far).send(&[b'-'; 4096]) {
                (filled, full) = (filled + count, 0);
            } else {
                full += 1;
                tokio::time::sleep(QUIET / 100).await;
            }
        }
        let mut resting = Resting::new(near, far, idle);
        client.try_write(b"held").unwrap();
        tokio::time::sleep(QUIET / 10).await;
        let left = resting.pass(Side::Client, QUIET).expect("has to wait");
        (client, server, resting, left, filled)
    }

    #[tokio::test]
    async fn a_message_that_finds_no_room_goes_out_later() {
        let (mut client, mut server, resting, left, filled) = blocked(None).await;
        let lot = Lot::new(TaskTracker::new(), CancellationToken::new());
        lot.run(resting.wake(left).unwrap(), (None, None));
        client.write_all(b" back").await.unwrap();
        let mut got = vec![0; filled + 9];
        let read = timeout(QUIET * 4, server.read_exact(&mut got));
        read.await.expect("all of it arrives").unwrap();
        assert_eq!(&got[filled..], b"held back");
    }

    /// TUNNEL-16: the clock of a blocked write starts when the table has met it, not when a task runs.
    #[tokio::test]
    async fn the_clock_of_a_blocked_write_starts_at_rest() {
        let idle = QUIET * 2;
        let (mut client, server, resting, left, _) = blocked(Some(idle)).await;
        let begin = Instant::now();
        let lot = Lot::new(TaskTracker::new(), CancellationToken::new());
        let tunnel = resting.wake(left).unwrap();
        tokio::time::sleep(QUIET).await;
        lot.run(tunnel, (None, None));
        let error = loop {
            server.try_write(b"x").unwrap();
            let read = timeout(QUIET / 10, client.read(&mut [0; 64])).await;
            if let Ok(Err(error)) = read {
                break error;
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
        let took = begin.elapsed();
        assert!(
            took + QUIET / 5 >= idle && took < idle + QUIET / 2,
            "{took:?}"
        );
    }

    #[tokio::test]
    async fn two_ends_at_rest_finish_the_tunnel() {
        let mut f = Fixture::new(None).await;
        f.comes_to_rest().await;
        f.client.shutdown().await.unwrap();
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

    #[tokio::test]
    async fn an_end_that_the_table_reads_is_no_progress() {
        let ((client, near), (_server, far)) = (pair().await, pair().await);
        let mut resting = Resting::new(near, far, Some(QUIET));
        let due = resting.due();
        drop(client);
        tokio::time::sleep(QUIET / 10).await;
        assert!(resting.pass(Side::Client, QUIET).is_some());
        assert_eq!(resting.due(), due);
        assert!(resting.pass(Side::Server, QUIET).is_none());
        assert_eq!(resting.due(), due);
    }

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
    async fn a_waiting_byte_counts_before_tokio_has_looked() {
        waiting_bytes_count().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a_waiting_byte_counts_on_shared_threads() {
        waiting_bytes_count().await;
    }

    async fn waiting_bytes_count() {
        let lot = Lot::new(TaskTracker::new(), CancellationToken::new());
        let idle = QUIET / 5;
        let mut all = Vec::new();
        for number in 0..64 {
            let ((mut client, near), (server, far)) = (pair().await, pair().await);
            let tunnel = Resting::new(near, far, Some(idle))
                .wake(Left::default())
                .unwrap();
            client.write_all(&[number]).await.unwrap();
            all.push((client, server, tunnel));
        }
        tokio::time::sleep(idle * 2).await;
        let mut ends = Vec::new();
        for (client, server, tunnel) in all {
            let table = lot.table().unwrap();
            let added = table.add(tunnel, (None, None), lot.sessions.token());
            assert!(added.is_ok());
            ends.push((client, server));
        }
        for (number, (_client, mut server)) in (0..).zip(ends) {
            assert_eq!(server.read_u8().await.unwrap(), number);
        }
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
        let ((_client, near), (_server, far)) = (pair().await, pair().await);
        let late = Resting::new(near, far, None).wake(Left::default()).unwrap();
        let table = f.lot.table().unwrap();
        let back = table.add(late, (None, None), f.lot.sessions.token());
        assert!(back.is_err());
    }
}
