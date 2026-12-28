//! The byte relay behind a CONNECT, and its idle timeout.

use socket2::SockRef;
use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::os::fd::AsRawFd;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::coop::unconstrained;
use tokio::time::{Instant, Sleep, sleep_until};

use crate::splice::{Socket, Splice, WORTH_SPLICING};

const COPY_BUFFER: usize = 64 * 1024;

thread_local! {
    /// Where every tunnel of this thread reads to. No tunnel owns a buffer while it is idle.
    static SCRATCH: RefCell<Box<[u8]>> = RefCell::new(vec![0; COPY_BUFFER].into());
}

/// Which connection of the tunnel a stream is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client = 0,
    Server = 1,
}

/// When bytes last moved in a tunnel, and which writes are stuck.
///
/// Times are nanoseconds since `origin`. One task polls both directions, so the atomics only
/// serve to share the values between the two streams.
#[derive(Debug)]
pub struct Activity {
    origin: Instant,
    last: AtomicU64,
    /// When the oldest unfinished write to each side began, or [`NOT_STUCK`].
    stuck: [AtomicU64; 2],
}

const NOT_STUCK: u64 = u64::MAX;
/// The time of the last byte, while no tunnel has begun.
const ASLEEP: u64 = u64::MAX;

impl Activity {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            last: AtomicU64::new(ASLEEP),
            stuck: [const { AtomicU64::new(NOT_STUCK) }; 2],
        }
    }

    /// For a tunnel that has rested since its last byte.
    pub(crate) fn resumed(last: Instant) -> Self {
        Self {
            origin: last,
            last: AtomicU64::new(0),
            ..Self::new()
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(NOT_STUCK - 1)
    }

    /// The tunnel begins. An ordinary exchange before that needs no times.
    fn start(&self) {
        if self.last.load(Ordering::Relaxed) == ASLEEP {
            self.last.store(self.now(), Ordering::Relaxed);
        }
    }

    /// When the last byte moved, in a tunnel without a stuck write.
    pub(crate) fn last(&self) -> Instant {
        self.idle_at(Duration::ZERO)
    }

    fn is_stuck(&self) -> bool {
        let mut writes = self.stuck.iter();
        writes.any(|since| since.load(Ordering::Relaxed) != NOT_STUCK)
    }

    pub fn touch(&self) {
        if self.last.load(Ordering::Relaxed) != ASLEEP {
            self.last.store(self.now(), Ordering::Relaxed);
        }
    }

    fn wrote<T>(&self, side: Side, result: &Poll<T>) {
        let stuck = &self.stuck[side as usize];
        if result.is_pending() {
            if stuck.load(Ordering::Relaxed) == NOT_STUCK {
                stuck.store(self.now(), Ordering::Relaxed);
            }
        } else {
            stuck.store(NOT_STUCK, Ordering::Relaxed);
        }
    }

    /// When the tunnel counts as idle if nothing changes: `idle` after the last byte moved, or
    /// after a write got stuck, whatever the other direction does.
    fn idle_at(&self, idle: Duration) -> Instant {
        let since = self
            .stuck
            .iter()
            .chain([&self.last])
            .map(|time| time.load(Ordering::Relaxed))
            .min()
            .unwrap_or_default();
        self.origin + Duration::from_nanos(since) + idle
    }
}

impl<S: Socket> Socket for Tracked<S> {
    fn tcp(&self) -> Option<&TcpStream> {
        self.inner.tcp()
    }
    fn tls12(&self) -> bool {
        self.inner.tls12()
    }
    fn socket(&self) -> Option<&TcpStream> {
        self.inner.socket()
    }
}

impl<S: Socket> Socket for Prefixed<S> {
    fn tcp(&self) -> Option<&TcpStream> {
        self.inner.tcp()
    }
    fn tls12(&self) -> bool {
        self.inner.tls12()
    }
    fn socket(&self) -> Option<&TcpStream> {
        self.inner.socket().filter(|_| self.prefix.is_empty())
    }
}

/// A stream that reports the bytes it moves to an [`Activity`].
#[derive(Debug)]
pub struct Tracked<S> {
    inner: S,
    side: Side,
    activity: Arc<Activity>,
}

impl<S> Tracked<S> {
    pub fn new(inner: S, side: Side, activity: Arc<Activity>) -> Self {
        Self {
            inner,
            side,
            activity,
        }
    }

    pub fn activity(&self) -> &Arc<Activity> {
        &self.activity
    }

    pub(crate) fn into_inner(self) -> S {
        self.inner
    }

    /// The stream itself, for uses that are not part of a tunnel.
    pub fn untracked(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tracked<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
        if buf.filled().len() > before {
            self.activity.touch();
        }
        Poll::Ready(result)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tracked<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        self.activity.wrote(self.side, &result);
        if matches!(result, Poll::Ready(Ok(1..))) {
            self.activity.touch();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A stream with bytes that were read from it before the relay began.
#[derive(Debug)]
pub struct Prefixed<S> {
    prefix: BytesMut,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: BytesMut, inner: S) -> Self {
        // An empty buffer can still own the memory it was filled from.
        let prefix = if prefix.is_empty() {
            BytesMut::new()
        } else {
            prefix
        };
        Self { prefix, inner }
    }
}

impl<S> Prefixed<S> {
    pub(crate) fn get(&self) -> &S {
        &self.inner
    }

    pub(crate) fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.prefix.is_empty() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let count = self.prefix.len().min(buf.remaining());
        buf.put_slice(&self.prefix[..count]);
        self.prefix.advance(count);
        if self.prefix.is_empty() {
            self.prefix = BytesMut::new(); // Gives the memory back for the life of the tunnel.
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Why a tunnel ended.
#[derive(Debug)]
pub enum End {
    /// Both sides finished their streams.
    Finished,
    Idle,
    Failed(io::Error),
    /// Not an end. Nothing has moved for a while, and nothing is held back.
    Quiet,
}

/// One direction of a tunnel.
struct Flow {
    /// The side that the bytes go to.
    to: Side,
    fault: Side,
    sent: u64,
    /// Bytes that were read, but that the other side has not taken yet.
    waiting: BytesMut,
    /// They are the head of the answer to the CONNECT, which belongs to no tunnel.
    answering: bool,
    unflushed: bool,
    stage: Stage,
    /// Set while a lot arrives at once.
    bulk: bool,
    can_splice: bool,
    splice: Splice,
    /// How much was spliced since the reading side last had nothing.
    burst: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Open,
    /// The reading side has finished. The other side has yet to be told.
    Ending,
    Ended,
}

impl Flow {
    fn from(&self) -> Side {
        match self.to {
            Side::Client => Side::Server,
            Side::Server => Side::Client,
        }
    }

    fn new(to: Side) -> Self {
        Self {
            to,
            fault: to,
            sent: 0,
            waiting: BytesMut::new(),
            answering: false,
            unflushed: false,
            stage: Stage::Open,
            bulk: false,
            can_splice: true,
            splice: Splice::default(),
            burst: 0,
        }
    }

    /// Moves what it can. Completes when the reading side has finished and the other has been
    /// told.
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + AsyncWrite + Unpin + Socket),
        to: &mut (impl AsyncRead + AsyncWrite + Unpin + Socket),
        activity: &Activity,
    ) -> Poll<io::Result<()>> {
        while self.stage == Stage::Open {
            self.fault = self.to;
            ready!(self.poll_waiting(cx, to, activity))?;
            if self.bulk
                && let (Some(from), Some(to)) = (from.socket(), to.socket())
            {
                // A socket keeps nothing back. The tunnel would seem to be blocked for ever.
                self.unflushed = false;
                ready!(self.poll_splice(cx, from, to, activity))?;
                continue;
            }
            self.fault = self.from();
            let read = SCRATCH.with_borrow_mut(|scratch| -> Poll<io::Result<()>> {
                let mut buf = ReadBuf::new(scratch);
                ready!(Pin::new(&mut *from).poll_read(cx, &mut buf))?;
                self.fault = self.to;
                let mut data = buf.filled();
                if data.is_empty() {
                    self.stage = Stage::Ending;
                }
                self.bulk = self.can_splice && data.len() >= WORTH_SPLICING;
                while !data.is_empty() {
                    self.unflushed = true;
                    match Pin::new(&mut *to).poll_write(cx, data)? {
                        Poll::Ready(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                        Poll::Ready(count) => {
                            self.sent += count as u64;
                            data = &data[count..];
                        }
                        Poll::Pending => {
                            self.waiting = data.into();
                            break;
                        }
                    }
                }
                Poll::Ready(Ok(()))
            });
            if read?.is_pending() {
                self.fault = self.to;
                if self.unflushed {
                    ready!(Pin::new(&mut *to).poll_flush(cx))?;
                    self.unflushed = false;
                }
                return Poll::Pending;
            }
        }
        if self.stage == Stage::Ending {
            self.fault = self.to;
            if to.tls12() {
                ready!(Pin::new(to).poll_flush(cx))?;
            } else {
                ready!(Pin::new(to).poll_shutdown(cx))?;
            }
            self.stage = Stage::Ended;
        }
        Poll::Ready(Ok(()))
    }

    /// Splices until the reading side has finished, or sends too little for this to pay.
    fn poll_splice(
        &mut self,
        cx: &mut Context<'_>,
        from: &TcpStream,
        to: &TcpStream,
        activity: &Activity,
    ) -> Poll<io::Result<()>> {
        loop {
            while !self.splice.is_empty() {
                self.fault = self.to;
                let put = self.splice.poll_put(cx, to);
                activity.wrote(self.to, &put);
                let n = ready!(put)?;
                self.sent += n as u64;
                if n == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                activity.touch();
            }
            self.fault = self.from();
            match self.splice.poll_take(cx, from, usize::MAX) {
                Poll::Ready(count) => {
                    let Some(count) = count? else {
                        (self.bulk, self.can_splice) = (false, false);
                        return Poll::Ready(Ok(()));
                    };
                    if count == 0 {
                        self.stage = Stage::Ending;
                        return Poll::Ready(Ok(()));
                    }
                    self.burst += count;
                    activity.touch();
                }
                Poll::Pending => {
                    self.bulk = self.burst >= WORTH_SPLICING;
                    self.burst = 0;
                    return Poll::Pending;
                }
            }
        }
    }

    fn poll_waiting<W: AsyncWrite + Unpin>(
        &mut self,
        cx: &mut Context<'_>,
        to: &mut W,
        activity: &Activity,
    ) -> Poll<io::Result<()>> {
        if self.waiting.is_empty() {
            return Poll::Ready(Ok(()));
        }
        while !self.waiting.is_empty() {
            let last = activity.last.load(Ordering::Relaxed);
            let count = ready!(Pin::new(&mut *to).poll_write(cx, &self.waiting))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += count as u64;
            if self.answering {
                // The idle limit counts from the commit, and the head is no progress of the tunnel.
                activity.last.store(last, Ordering::Relaxed);
            }
            self.waiting.advance(count);
        }
        self.waiting = BytesMut::new();
        self.answering = false;
        Poll::Ready(Ok(()))
    }
}

/// The guard owns both counters, including while a cut is draining. Cancellation at
/// the shutdown deadline drops it just like an ordinary return.
pub(crate) struct Relay {
    up: Flow,
    down: Flow,
    header: u64,
    reason: &'static str,
    peer: Option<Names>,
}

pub(crate) struct Paused {
    up: u64,
    down: u64,
    header: u64,
    peer: Option<(std::net::SocketAddr, Short, Option<Arc<str>>)>,
}

/// A name that is stored in place if it is short, as nearly all are. A block for each of them would
/// lie between larger ones that are free, and keep whole pages from going back to the system.
enum Short {
    Inline(u8, [u8; 46]),
    Boxed(Box<str>),
}

impl From<Box<str>> for Short {
    fn from(name: Box<str>) -> Self {
        let mut text = [0; 46];
        match (u8::try_from(name.len()), text.get_mut(..name.len())) {
            (Ok(length), Some(start)) => {
                start.copy_from_slice(name.as_bytes());
                Self::Inline(length, text)
            }
            _ => Self::Boxed(name),
        }
    }
}

impl From<Short> for Box<str> {
    fn from(name: Short) -> Self {
        match name {
            Short::Inline(length, text) => String::from_utf8_lossy(&text[..length.into()]).into(),
            Short::Boxed(name) => name,
        }
    }
}

/// What the logs call a tunnel: the client, the target and the upstream proxy.
pub(crate) type Names = (std::net::SocketAddr, Box<str>, Option<Arc<str>>);

impl Drop for Relay {
    fn drop(&mut self) {
        let Some((client, target, upstream)) = &self.peer else {
            return;
        };
        let mut line = crate::log::Line::new(crate::log::Level::Info, "tunnel closed");
        line.field("client_addr", client);
        line.field("target", target);
        if let Some(addr) = upstream {
            line.field("upstream_addr", &**addr);
        }
        line.field("reason", self.reason);
        line.field("bytes_up", &self.up.sent);
        line.field("bytes_down", &self.down.sent.saturating_sub(self.header));
        if crate::log::enabled(crate::log::Level::Info) {
            line.emit();
        }
    }
}

/// Keep abortive close armed until both ends have been passed on. In particular,
/// dropping the task at D must not turn a truncated stream into a clean EOF.
fn abortive(s: &impl Socket, arm: bool) {
    if let Some(tcp) = s.tcp() {
        let _ = SockRef::from(tcp).set_linger(arm.then_some(Duration::ZERO));
    }
}

/// The tunnel begins. From here on its idle limit counts, and whatever drops it resets both sides,
/// also if no task has run it yet.
pub(crate) fn committed(client: &impl Socket, server: &impl Socket, activity: &Activity) {
    abortive(client, true);
    abortive(server, true);
    activity.start();
}

fn acknowledged(tcp: &TcpStream) -> bool {
    let mut pending: libc::c_int = 0;
    // SAFETY: TIOCOUTQ writes one int, and tcp is borrowed for the call.
    let result = unsafe { libc::ioctl(tcp.as_raw_fd(), libc::TIOCOUTQ, &raw mut pending) };
    result == 0 && pending == 0
}

/// The side whose TCP reports its connection as dead, and why.
fn dead(client: Option<&TcpStream>, server: Option<&TcpStream>) -> Option<(Side, io::Error)> {
    [(Side::Client, client), (Side::Server, server)]
        .into_iter()
        .find_map(|(side, socket)| Some((side, socket?.take_error().ok()??)))
}

trait Peer: AsyncRead + AsyncWrite + Unpin + Socket {}
impl<S: AsyncRead + AsyncWrite + Unpin + Socket> Peer for S {}

/// Each surviving socket has its own F. After an abort its remaining bytes still
/// count. After T the only remaining work is to wait for acknowledgements.
async fn drain(peer: &mut Option<impl Peer>, flow: &mut Flow, deliver: bool) {
    drain_open(peer.as_mut().expect("open"), flow, deliver).await;
    *peer = None;
}

async fn drain_open(peer: &mut impl Peer, flow: &mut Flow, deliver: bool) {
    if peer.tcp().is_none() {
        return;
    }
    // The clocks of the tunnel count no more.
    let over = Activity::new();
    let mut eof = false;
    let mut tick = std::pin::pin!(tokio::time::sleep(Duration::ZERO));
    let finish = poll_fn(|cx| -> Poll<io::Result<()>> {
        if !eof {
            let mut scratch = [0; 8192];
            let mut buf = ReadBuf::new(&mut scratch);
            if let Poll::Ready(()) = Pin::new(&mut *peer).poll_read(cx, &mut buf)? {
                eof = buf.filled().is_empty();
                if !eof {
                    cx.waker().wake_by_ref();
                }
            }
        }
        if eof && peer.tls12() {
            let _ = Pin::new(&mut *peer).poll_shutdown(cx);
            abortive(peer, false);
            return Poll::Ready(Ok(()));
        }
        if deliver {
            ready!(flow.poll_waiting(cx, peer, &over))?;
            while !flow.splice.is_empty() {
                let n = ready!(flow.splice.poll_put(cx, peer.tcp().expect("TCP")))?;
                if n == 0 {
                    return Poll::Ready(Ok(()));
                }
                flow.sent += n as u64;
            }
            ready!(Pin::new(&mut *peer).poll_flush(cx))?;
        }
        if acknowledged(peer.tcp().expect("TCP")) {
            return Poll::Ready(Ok(()));
        }
        if tick.as_mut().poll(cx).is_ready() {
            tick.as_mut()
                .reset(Instant::now() + Duration::from_millis(5));
            let _ = tick.as_mut().poll(cx);
        }
        Poll::Pending
    });
    let _ = tokio::time::timeout(Duration::from_secs(5), finish).await;
}

/// Tells when a tunnel has been silent for too long, or for long enough to rest. It cannot rest while
/// it holds something back. `rest` says since when the tunnel runs, and how long it takes.
fn poll_silence(
    cx: &mut Context<'_>,
    mut timer: Pin<&mut Sleep>,
    activity: &Activity,
    idle: Option<Duration>,
    rest: Option<(Instant, Duration)>,
    held: bool,
) -> Poll<End> {
    loop {
        // Busy directions may have used up the budget of the task, and the clock still counts.
        ready!(pin!(unconstrained(timer.as_mut())).poll(cx));
        let now = Instant::now();
        let end = idle.map(|idle| activity.idle_at(idle));
        if end.is_some_and(|end| end <= now) {
            return Poll::Ready(End::Idle);
        }
        let rests = rest.map(
            |(began, rest)| match activity.idle_at(rest).max(began + rest) {
                at if at > now => Some(at),
                _ if held || activity.is_stuck() => Some(now + rest),
                _ => None,
            },
        );
        if rests == Some(None) {
            return Poll::Ready(End::Quiet);
        }
        let next = end.into_iter().chain(rests.flatten()).min();
        timer.as_mut().reset(next.expect("one of the two is set"));
    }
}

impl Relay {
    pub(crate) fn new(answer: &[u8], peer: Option<Names>) -> Self {
        let mut down = Flow::new(Side::Client);
        down.waiting = BytesMut::from(answer);
        down.answering = !answer.is_empty();
        Self {
            up: Flow::new(Side::Server),
            down,
            header: answer.len() as u64,
            reason: "shutdown",
            peer,
        }
    }

    /// What is left to know of a quiet tunnel. No record is written.
    pub(crate) fn pause(mut self) -> Paused {
        Paused {
            up: self.up.sent,
            down: self.down.sent,
            header: self.header,
            peer: self.peer.take().map(|(a, b, c)| (a, b.into(), c)),
        }
    }

    pub(crate) fn resume(paused: Paused) -> Self {
        let mut relay = Self::new(&[], paused.peer.map(|(a, b, c)| (a, b.into(), c)));
        relay.up.sent = paused.up;
        relay.down.sent = paused.down;
        relay.header = paused.header;
        relay
    }

    pub(crate) fn names(&self) -> Option<&Names> {
        self.peer.as_ref()
    }

    /// Relays until the tunnel ends, and closes both connections. For a tunnel that is [`committed`].
    ///
    /// Thousands of these may wait at a time. So the streams stay with the caller, as a future
    /// has room for each argument twice, and what follows the relay has its own allocations.
    pub(crate) async fn run<A, B>(
        &mut self,
        client: &mut Option<A>,
        server: &mut Option<B>,
        activity: &Activity,
        idle: Option<Duration>,
        rest: Option<Duration>,
    ) -> End
    where
        A: AsyncRead + AsyncWrite + Unpin + Socket,
        B: AsyncRead + AsyncWrite + Unpin + Socket,
    {
        let (up, down) = (&mut self.up, &mut self.down);
        let (Some(a), Some(b)) = (client.as_mut(), server.as_mut()) else {
            return End::Finished;
        };
        let tls12 = b.tls12();
        let mut down_first = false;
        // A tunnel may just have rested, and tokio has not looked at its sockets yet.
        let rest = rest.map(|rest| (Instant::now(), rest));
        let first = idle.map(|idle| activity.idle_at(idle));
        let first = first.into_iter().chain(rest.map(|(now, rest)| now + rest));
        let mut silence = pin!(first.min().map(sleep_until));
        let mut probe: Option<Pin<Box<Sleep>>> = None;
        let copy = poll_fn(|cx| {
            // Alternate which flow has first use of tokio's cooperative budget.
            down_first = !down_first;
            for turn in [down_first, !down_first] {
                if turn {
                    let _ = down.poll(cx, b, a, activity).map_err(|e| (down.fault, e))?;
                } else if !tls12 || down.stage == Stage::Open {
                    let _ = up.poll(cx, a, b, activity).map_err(|e| (up.fault, e))?;
                }
            }
            if tls12 && down.stage != Stage::Open {
                // TLS 1.2 closes both directions. Reply now if the transport
                // accepts it. Buffered upload ciphertext must never delay the
                // client end or turn a received close_notify into an abort.
                let _ = Pin::new(&mut *b).poll_shutdown(cx);
                up.stage = Stage::Ended;
            }
            if down.stage == Stage::Ended && up.stage == Stage::Ended {
                return Poll::Ready(Ok(End::Finished));
            }
            // A blocked destination or an earlier FIN can leave no read pending on
            // the other socket. Check SO_ERROR in that case, even with T disabled.
            if !up.blocked() && !down.blocked() {
                // Busy tunnels are blocked again soon, so it goes only after it has rung.
                if probe.as_ref().is_some_and(|probe| probe.is_elapsed()) {
                    probe = None;
                }
            } else if (a.tcp().is_some() || b.tcp().is_some())
                && probe
                    .as_mut()
                    .is_none_or(|p| p.as_mut().poll(cx).is_ready())
            {
                if let Some(dead) = dead(a.tcp(), b.tcp()) {
                    return Poll::Ready(Err(dead));
                }
                let next = Instant::now() + Duration::from_millis(25);
                let probe = probe.get_or_insert_with(|| Box::pin(sleep_until(next)));
                probe.as_mut().reset(next);
                let _ = probe.as_mut().poll(cx);
            }
            let held = up.blocked() || down.blocked();
            match silence.as_mut().as_pin_mut() {
                Some(timer) => poll_silence(cx, timer, activity, idle, rest, held).map(Ok),
                None => Poll::Pending,
            }
        });
        match copy.await {
            Ok(End::Finished) => {
                self.reason = "completed";
                abortive(a, false);
                abortive(b, false);
                *server = None;
                if tls12 {
                    Box::pin(crate::session::linger(a)).await;
                }
                *client = None;
                End::Finished
            }
            Err((side, error)) => {
                match side {
                    Side::Client => {
                        self.reason = "client_aborted";
                        *client = None;
                        Box::pin(drain(server, up, true)).await;
                    }
                    Side::Server => {
                        self.reason = "remote_aborted";
                        *server = None;
                        Box::pin(drain(client, down, true)).await;
                    }
                }
                End::Failed(error)
            }
            Ok(End::Idle) => {
                self.reason = if activity.is_stuck() {
                    "write_timeout"
                } else {
                    "idle_timeout"
                };
                tokio::join!(
                    Box::pin(drain(server, up, false)),
                    Box::pin(drain(client, down, false))
                );
                End::Idle
            }
            Ok(end) => end,
        }
    }
}

impl Flow {
    fn blocked(&self) -> bool {
        self.stage != Stage::Open
            || !self.waiting.is_empty()
            || !self.splice.is_empty()
            || self.unflushed
    }
}

/// Relays two streams without a CONNECT response or a session log.
pub async fn relay<A, B>(client: A, server: B, activity: &Activity, idle: Option<Duration>) -> End
where
    A: AsyncRead + AsyncWrite + Unpin + Socket,
    B: AsyncRead + AsyncWrite + Unpin + Socket,
{
    committed(&client, &server, activity);
    Relay::new(&[], None)
        .run(&mut Some(client), &mut Some(server), activity, idle, None)
        .await
}

#[cfg(test)]
mod tests {
    use super::Short;

    #[test]
    fn a_name_survives_a_rest_whatever_its_length() {
        for length in [0, 1, 45, 46, 47, 255, 256, 300] {
            let name: Box<str> = "x".repeat(length).into();
            let short = Short::from(name.clone());
            assert_eq!(matches!(short, Short::Inline(..)), length <= 46);
            assert_eq!(Box::<str>::from(short), name);
        }
    }
}
