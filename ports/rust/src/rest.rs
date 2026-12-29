//! Where quiet tunnels rest.
//!
//! Most tunnels are quiet most of the time, and there may be thousands. A running one needs a task,
//! a timer and two registrations with tokio, about 2 KB in all. A resting one is an entry in a
//! table. One poll instance watches the sockets of the whole table. A message now and then is passed
//! on from there. Anything else, such as an end, an error or a lot of data, starts the tunnel again.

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
use tokio::time::{Instant, sleep_until, timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tokio_util::task::task_tracker::TaskTrackerToken;

use crate::server::until_cut;
use crate::session::{Resting, Tunnel};
use crate::tunnel::{Left, Side};

/// How long a tunnel must be quiet before it rests. To rest and to start again take about ten
/// system calls, so a tunnel in use should seldom do it.
const QUIET: Duration = Duration::from_millis(500);

/// How many events to take at once, before the other tasks of the thread get their turn.
const BATCH: usize = 64;

/// Priority is an urgent mark. A read ends there, so a short read no longer means that no more is left.
const INTEREST: Interest = Interest::READABLE.add(Interest::PRIORITY);

/// What a connection counts against, for as long as it lives.
pub type Taken = (Option<OwnedSemaphorePermit>, Option<OwnedSemaphorePermit>);

/// Runs tunnels, and keeps those that rest.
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
        if self.free.pop().is_none() {
            self.all.push(None);
        }
        self.settle(key, entry);
    }

    /// Takes an entry out for a moment. Its place stays taken.
    fn lift(&mut self, key: usize) -> Option<Entry> {
        self.all.get_mut(key)?.take()
    }

    /// Puts an entry in its place.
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

    /// The place of a lifted entry is free.
    fn leave(&mut self, key: usize) {
        self.free.push(key);
        if self.free.len() == self.all.len() {
            // Gives the memory of a busy hour back.
            (self.all, self.free, self.due) = Default::default();
        }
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
        let add = |fd, side| {
            let token = Token(key * 2 + side as usize);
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

    /// Runs a tunnel until it ends, or for as long as the process may wait for it.
    pub fn run(self: Arc<Self>, tunnel: Box<Tunnel>, taken: Taken) {
        self.spawn(tunnel, taken, false);
    }

    /// `event` says that something happened on the sockets.
    fn spawn(self: Arc<Self>, tunnel: Box<Tunnel>, taken: Taken, event: bool) {
        let sessions = self.sessions.clone();
        sessions.spawn(async move {
            let mut rest = self.table().map(|_| QUIET);
            let (mut tunnel, mut taken) = (tunnel, taken);
            if event {
                tunnel.count_waiting();
                // The tunnel looks at its clock when no socket has news. So tokio must have seen the
                // event by then, or a byte that came just before the idle limit would not count. An
                // event may also be left over from a tunnel that had this place in the table before.
                let seen = timeout(Duration::from_millis(10), tunnel.has_news());
                until_cut(&self.force, pin!(seen)).await;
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
        let mut events = Events::with_capacity(BATCH);
        let mut cut = pin!(self.force.cancelled());
        let mut trim = None;
        loop {
            // Both each time, as events may never stop coming. After the cut nothing is passed on.
            if self.force.is_cancelled() {
                break;
            }
            let now = Instant::now();
            self.end_idle(table, now);
            if trim.take_if(|at| *at <= now).is_some() {
                table.entries().fresh = 0;
                give_back();
            }
            let (due, much) = {
                let mut entries = table.entries();
                (entries.due().map(|due| due.0), entries.left_much())
            };
            if much && trim.is_none() {
                // Others of the same burst come to rest soon.
                trim = Some(now + QUIET / 4);
            }
            let next = due.into_iter().chain(trim).min();
            tokio::select! {
                biased;
                () = cut.as_mut() => break,
                ready = poll.readable_mut() => {
                    let Ok(mut ready) = ready else { return };
                    if self.attend(table, ready.get_inner_mut(), &mut events) {
                        // There may be more. The rest of the proxy goes first.
                        drop(ready);
                        tokio::task::yield_now().await;
                    } else {
                        ready.clear_ready();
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
            // A tunnel that ends writes its last record.
            drop(entry.tunnel.wake(Left::default()));
        }
    }

    /// Starts the tunnels whose idle limit has ended, and that have nothing more to pass on.
    fn end_idle(self: &Arc<Self>, table: &Table, now: Instant) {
        loop {
            let key = match table.entries().due() {
                Some((at, key)) if at <= now => key,
                _ => return,
            };
            // What came before the limit counts, also if this thread was busy at that time and has yet
            // to hear of it.
            let news = [Side::Client, Side::Server].map(|side| self.pass(table, key, side));
            if !news.contains(&true) {
                self.start(table, key, false);
            }
        }
    }

    /// Passes on what a tunnel has from one side. Returns whether anything was there. The tunnel may
    /// then no longer rest.
    fn pass(self: &Arc<Self>, table: &Table, key: usize, side: Side) -> bool {
        // Nobody else takes entries. So it may leave the table while the kernel copies.
        let Some(mut entry) = table.entries().lift(key) else {
            return false;
        };
        let before = entry.tunnel.last();
        let left = entry.tunnel.pass(side, QUIET);
        let news = entry.tunnel.last() != before;
        if let Some(left) = left {
            table.entries().leave(key);
            // If nothing came, there is an end or an error, and the other side may have more.
            self.launch(table, entry, left, !news);
        } else {
            table.entries().settle(key, entry);
        }
        news
    }

    /// Sees to the tunnels that something happened on. Returns whether there may be more of them.
    fn attend(self: &Arc<Self>, table: &Table, poll: &mut Poll, events: &mut Events) -> bool {
        if poll.poll(events, Some(Duration::ZERO)).is_err() {
            return false;
        }
        for event in &*events {
            let Token(token) = event.token();
            let (key, side) = (token / 2, [Side::Client, Side::Server][token % 2]);
            // These are for the running tunnel, also if a message is there as well.
            let end = event.is_read_closed() || event.is_write_closed() || event.is_error();
            if end || event.is_priority() {
                self.start(table, key, true);
                continue;
            }
            self.pass(table, key, side);
        }
        events.iter().count() == BATCH
    }

    fn start(self: &Arc<Self>, table: &Table, key: usize, event: bool) {
        // Both sockets of a tunnel may have had an event. The first one took it.
        let entry = table.entries().take(key);
        if let Some(entry) = entry {
            self.launch(table, entry, Left::default(), event);
        }
    }

    fn launch(self: &Arc<Self>, table: &Table, entry: Entry, left: Left, event: bool) {
        for fd in entry.tunnel.sockets() {
            let _ = table.registry.deregister(&mut SourceFd(&fd));
        }
        if let Ok(tunnel) = entry.tunnel.wake(left) {
            Arc::clone(self).spawn(tunnel, entry.taken, event);
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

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

    /// A busy one gets a task, and rests again after a pause.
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

    /// The system tells of a reset only once, and the read at rest has heard it. The tunnel must still
    /// know, on both paths.
    #[tokio::test]
    async fn an_error_at_rest_is_not_forgotten() {
        for by_writing in [false, true] {
            let ((client, near), (server, far)) = (pair().await, pair().await);
            let mut resting = Resting::new(near, far, None);
            // The write fails if the server has gone, and the read if the client has.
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
        for (rests, idle) in [(true, None), (false, None), (false, Some(QUIET / 2))] {
            let mut f = Fixture::new(idle).await;
            // A running one finds the rest when it goes to its place in the table. If its limit ends
            // before that, it asks with each read.
            if rests {
                f.comes_to_rest().await;
            } else {
                f.client.write_all(b"-").await.unwrap();
                assert_eq!(f.server.read_u8().await.unwrap(), b'-');
            }
            // All of it is there before the proxy looks.
            let client = socket2::SockRef::from(&f.client);
            client.send(b"a").unwrap();
            client.send_out_of_band(b"!").unwrap();
            client.send(b"b").unwrap();
            let mut got = [0; 2];
            let read = timeout(QUIET * 2, f.server.read_exact(&mut got));
            assert!(
                read.await.is_ok(),
                "rests: {rests}, idle: {idle:?}, got {got:?}"
            );
            assert_eq!(&got, b"ab");
        }
    }

    /// A reply that came before the limit counts, also if an end of the other side came with it and
    /// this thread sees both late.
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
        lot.end_idle(table, Instant::now());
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
        // The first batch is done. This thread stays busy until the limit of the last tunnel is over.
        lot.force.cancel();
        client.try_write(b"x").unwrap();
        std::thread::sleep((due + QUIET / 10).saturating_duration_since(Instant::now()));
        let error = server.read(&mut [0]).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
    }

    /// A tunnel at rest whose client sends, and whose server has no room.
    async fn blocked(idle: Option<Duration>) -> (TcpStream, TcpStream, Resting, Left, usize) {
        let ((client, near), (server, far)) = (pair().await, pair().await);
        let (mut filled, mut full) = (0, 0);
        // The window opens a few times before it stays closed.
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
        // The other direction stays busy.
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

    #[tokio::test]
    async fn an_end_that_the_table_reads_is_no_progress() {
        let ((client, near), (_server, far)) = (pair().await, pair().await);
        let mut resting = Resting::new(near, far, Some(QUIET));
        let due = resting.due();
        drop(client);
        tokio::time::sleep(QUIET / 10).await;
        assert!(resting.pass(Side::Client, QUIET).is_some());
        assert_eq!(resting.due(), due);
        // Nothing is there. It can go on resting.
        assert!(resting.pass(Side::Server, QUIET).is_none());
        assert_eq!(resting.due(), due);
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
    async fn a_waiting_byte_counts_before_tokio_has_looked() {
        waiting_bytes_count().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn a_waiting_byte_counts_on_shared_threads() {
        waiting_bytes_count().await;
    }

    /// Each limit is over, and a byte that came before is still there.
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
        // One that wanted to rest at that moment has to notice the cut itself.
        let ((_client, near), (_server, far)) = (pair().await, pair().await);
        let late = Resting::new(near, far, None).wake(Left::default()).unwrap();
        let table = f.lot.table().unwrap();
        let back = table.add(late, (None, None), f.lot.sessions.token());
        assert!(back.is_err());
    }
}
