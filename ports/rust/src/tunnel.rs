use socket2::SockRef;
use std::cell::RefCell;
use std::future::poll_fn;
use std::io::{self, Read as _, Write as _};
use std::os::fd::AsRawFd;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::coop::unconstrained;
use tokio::time::{Instant, Sleep, sleep_until};

use crate::receive::{Receive, count_left};
use crate::splice::{Socket, Splice, WORTH_SPLICING};

const DRAIN_LIMIT: Duration = Duration::from_secs(5);
const ACKNOWLEDGED_EVERY: Duration = Duration::from_millis(5);
const PROBE_EVERY: Duration = Duration::from_millis(25);
const COPY_BUFFER: usize = 64 * 1024;

thread_local! {
    static SCRATCH: RefCell<Box<[u8]>> = RefCell::new(vec![0; COPY_BUFFER].into());
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client = 0,
    Server = 1,
}

#[derive(Debug)]
pub struct Activity {
    origin: Instant,
    last: AtomicU64,
    /// When a partial TLS record began, or 0. It may hold bytes of the tunnel.
    partial: AtomicU64,
    carries: [AtomicBool; 2],
    stuck: [AtomicU64; 2],
}

const NOT_STUCK: u64 = u64::MAX;
const ASLEEP: u64 = u64::MAX;

impl Activity {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            last: AtomicU64::new(ASLEEP),
            partial: AtomicU64::new(0),
            carries: [const { AtomicBool::new(false) }; 2],
            stuck: [const { AtomicU64::new(NOT_STUCK) }; 2],
        }
    }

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

    fn start(&self) {
        if !self.started() {
            self.last.store(self.now(), Ordering::Relaxed);
        }
    }

    pub(crate) fn last(&self) -> Instant {
        self.idle_at(Duration::ZERO)
    }

    fn is_stuck(&self) -> bool {
        let mut writes = self.stuck.iter();
        writes.any(|since| since.load(Ordering::Relaxed) != NOT_STUCK)
    }

    fn started(&self) -> bool {
        self.last.load(Ordering::Relaxed) != ASLEEP
    }

    fn touch(&self) {
        if self.started() {
            self.last.store(self.now(), Ordering::Relaxed);
        }
    }

    /// Records whether the TLS record is whole. End, ticket or key update records carry no bytes of
    /// the tunnel, so they never counted.
    fn received(&self, whole: bool) {
        let partial = if whole { 0 } else { self.now() };
        self.partial.store(partial, Ordering::Relaxed);
    }

    fn carry(&self, side: Side, tunnel: bool) {
        self.carries[side as usize].store(tunnel, Ordering::Relaxed);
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

    fn idle_at(&self, idle: Duration) -> Instant {
        let last = self.last.load(Ordering::Relaxed);
        let since = self
            .stuck
            .iter()
            .map(|time| time.load(Ordering::Relaxed))
            .chain([last.max(self.partial.load(Ordering::Relaxed))])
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

#[derive(Debug)]
pub struct Tracked<S> {
    inner: S,
    side: Side,
    records: Option<Records>,
    receive: Receive,
    activity: Arc<Activity>,
}

#[derive(Debug, Default)]
struct Records {
    header: u8,
    high: u8,
    left: u16,
}

impl Records {
    fn follow(&mut self, mut data: &[u8]) -> bool {
        while let [first, rest @ ..] = data {
            if self.left > 0 {
                let count = data.len().min(self.left.into());
                self.left -= u16::try_from(count).expect("at most what is left");
                data = &data[count..];
                continue;
            }
            // Type, version and length: five bytes.
            self.header += 1;
            match self.header {
                4 => self.high = *first,
                5 => {
                    self.left = u16::from_be_bytes([self.high, *first]);
                    self.header = 0;
                }
                _ => {}
            }
            data = rest;
        }
        self.left == 0 && self.header == 0
    }
}

impl<S> Tracked<S> {
    pub fn new(inner: S, side: Side, activity: Arc<Activity>) -> Self {
        Self {
            inner,
            side,
            records: None,
            receive: Receive::default(),
            activity,
        }
    }

    pub fn below_tls(inner: S, side: Side, activity: Arc<Activity>) -> Self {
        Self {
            records: Some(Records::default()),
            ..Self::new(inner, side, activity)
        }
    }

    pub(crate) fn count(&mut self, untouched: bool)
    where
        S: Socket,
    {
        let Some(tcp) = self.inner.socket() else {
            return;
        };
        count_left(tcp);
        self.receive = if untouched {
            Receive::Drained
        } else {
            Receive::New
        };
    }

    pub fn activity(&self) -> &Arc<Activity> {
        &self.activity
    }

    pub(crate) fn into_inner(self) -> S {
        self.inner
    }

    pub fn untracked(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin + Socket> AsyncRead for Tracked<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let this = &mut *self;
        let result = ready!(match this.inner.socket() {
            Some(tcp) if this.receive != Receive::Off || this.activity.started() => {
                this.receive.poll(cx, tcp, buf)
            }
            _ => Pin::new(&mut this.inner).poll_read(cx, buf),
        });
        if let Some(records) = &mut self.records {
            let whole = records.follow(&buf.filled()[before..]);
            self.activity.received(whole);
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
        let carries = &self.activity.carries[self.side as usize];
        if matches!(result, Poll::Ready(Ok(1..))) && carries.load(Ordering::Relaxed) {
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
            self.prefix = BytesMut::new();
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

#[derive(Debug)]
pub enum End {
    Finished,
    Idle,
    Failed(io::Error),
    Quiet,
}

struct Flow {
    to: Side,
    fault: Side,
    sent: u64,
    waiting: BytesMut,
    unflushed: bool,
    stage: Stage,
    bulk: bool,
    can_splice: bool,
    splice: Splice,
    burst: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Open,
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
            unflushed: false,
            stage: Stage::Open,
            bulk: false,
            can_splice: true,
            splice: Splice::default(),
            burst: 0,
        }
    }

    fn hold(&mut self, activity: &Activity, some: bool) {
        self.unflushed = some;
        activity.carry(self.to, some);
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + AsyncWrite + Unpin + Socket),
        to: &mut (impl AsyncRead + AsyncWrite + Unpin + Socket),
        activity: &Activity,
        other: Stage,
    ) -> Poll<Result<(), (Side, io::Error)>> {
        let result = self.poll_bytes(cx, from, to, activity, other == Stage::Ended);
        result.map_err(|error| (self.fault, error))
    }

    fn poll_bytes(
        &mut self,
        cx: &mut Context<'_>,
        from: &mut (impl AsyncRead + AsyncWrite + Unpin + Socket),
        to: &mut (impl AsyncRead + AsyncWrite + Unpin + Socket),
        activity: &Activity,
        last: bool,
    ) -> Poll<io::Result<()>> {
        while self.stage == Stage::Open {
            self.fault = self.to;
            ready!(self.poll_waiting(cx, to))?;
            if self.bulk
                && let (Some(from), Some(to)) = (from.socket(), to.socket())
            {
                // A socket keeps nothing back. The tunnel would seem to be blocked for ever.
                self.hold(activity, false);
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
                } else {
                    activity.touch();
                    self.hold(activity, true);
                }
                self.bulk = self.can_splice && data.len() >= WORTH_SPLICING;
                while !data.is_empty() {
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
                    self.hold(activity, false);
                }
                return Poll::Pending;
            }
        }
        if self.stage == Stage::Ending {
            self.fault = self.to;
            ready!(Pin::new(&mut *to).poll_flush(cx))?;
            self.hold(activity, false);
            // What follows the last end is `close`, which sends the same end.
            if !(to.tls12() || last && to.socket().is_some()) {
                ready!(Pin::new(to).poll_shutdown(cx))?;
            }
            self.stage = Stage::Ended;
        }
        Poll::Ready(Ok(()))
    }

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
    ) -> Poll<io::Result<()>> {
        if self.waiting.is_empty() {
            return Poll::Ready(Ok(()));
        }
        while !self.waiting.is_empty() {
            let count = ready!(Pin::new(&mut *to).poll_write(cx, &self.waiting))?;
            if count == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.sent += count as u64;
            self.waiting.advance(count);
        }
        self.waiting = BytesMut::new();
        Poll::Ready(Ok(()))
    }
}

pub(crate) struct Relay {
    up: Flow,
    down: Flow,
    header: u64,
    reason: &'static str,
    peer: Option<Names>,
    /// A socket reports its error only once, so a fault at rest is kept until the task sees it.
    fault: Option<(Side, i32)>,
}

pub(crate) struct Paused {
    up: u64,
    down: u64,
    header: u64,
    peer: Option<(std::net::SocketAddr, Short, Option<Arc<str>>)>,
}

#[derive(Default)]
pub(crate) struct Left {
    unsent: Option<(Side, BytesMut)>,
    fault: Option<(Side, i32)>,
}

impl Paused {
    pub(crate) fn pass(
        &mut self,
        side: Side,
        from: &std::net::TcpStream,
        to: &std::net::TcpStream,
    ) -> (usize, Option<Left>) {
        let (other, sent) = match side {
            Side::Client => (Side::Server, &mut self.up),
            Side::Server => (Side::Client, &mut self.down),
        };
        let left = |unsent, fault| Some(Left { unsent, fault });
        let code =
            |side, error: &io::Error| Some((side, error.raw_os_error().unwrap_or(libc::EIO)));
        SCRATCH.with_borrow_mut(|scratch| {
            let count = match retried(|| (&*from).read(scratch)) {
                Ok(0) => return (0, left(None, None)),
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return (0, None),
                Err(error) => return (0, left(None, code(side, &error))),
            };
            let written = match retried(|| (&*to).write(&scratch[..count])) {
                Ok(written) => written,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => 0,
                Err(error) => return (count, left(None, code(other, &error))),
            };
            *sent += written as u64;
            let rest = if written < count {
                left(
                    Some((other, BytesMut::from(&scratch[written..count]))),
                    None,
                )
            } else if count == scratch.len() {
                left(None, None)
            } else {
                None
            };
            (count, rest)
        })
    }
}

fn retried<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// A short name stored inline. A block for each would fragment the heap and keep whole pages from
/// going back to the system.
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

/// Owns a socket of an open tunnel. A stream that ends before both ends were passed on must not look complete, so
/// whatever drops this resets the connection. Only `close` ends it well.
pub(crate) struct Whole<S: Socket>(Option<S>);

impl<S: Socket> Whole<S> {
    pub(crate) fn new(socket: S) -> Self {
        Self(Some(socket))
    }

    /// For a socket from `arm`.
    pub(crate) fn disarm(socket: S) -> Self {
        reset_on_close(&socket, false);
        Self::new(socket)
    }

    /// From here on the kernel resets the connection, whoever closes it.
    pub(crate) fn arm(mut self) -> Option<S> {
        let socket = self.0.take()?;
        reset_on_close(&socket, true);
        Some(socket)
    }

    pub(crate) fn get(&self) -> Option<&S> {
        self.0.as_ref()
    }

    fn close(&mut self) {
        self.0 = None;
    }

    fn reset(&mut self) {
        if let Some(socket) = self.0.take() {
            reset_on_close(&socket, true);
        }
    }
}

impl<S: Socket> Drop for Whole<S> {
    fn drop(&mut self) {
        self.reset();
    }
}

fn reset_on_close(socket: &impl Socket, on: bool) {
    if let Some(tcp) = socket.tcp() {
        let _ = SockRef::from(tcp).set_linger(on.then_some(Duration::ZERO));
    }
}

fn acknowledged(tcp: &TcpStream) -> bool {
    unacknowledged(tcp) == Some(0)
}

/// Bytes in the socket that the other side has not acknowledged, sent or not.
pub(crate) fn unacknowledged(tcp: &TcpStream) -> Option<libc::c_int> {
    let mut pending: libc::c_int = 0;
    // SAFETY: TIOCOUTQ writes one int, and tcp is borrowed for the call.
    let result = unsafe { libc::ioctl(tcp.as_raw_fd(), libc::TIOCOUTQ, &raw mut pending) };
    (result == 0).then_some(pending)
}

fn dead(client: Option<&TcpStream>, server: Option<&TcpStream>) -> Option<(Side, io::Error)> {
    [(Side::Client, client), (Side::Server, server)]
        .into_iter()
        .find_map(|(side, socket)| Some((side, socket?.take_error().ok()??)))
}

trait Peer: AsyncRead + AsyncWrite + Unpin + Socket {}
impl<S: AsyncRead + AsyncWrite + Unpin + Socket> Peer for S {}

// Each surviving socket has its own F. After an abort its remaining bytes still count.
// After T the only remaining work is to wait for acknowledgements.
async fn drain(peer: &mut Whole<impl Peer>, flow: &mut Flow, deliver: bool) {
    if drain_open(peer.0.as_mut().expect("open"), flow, deliver).await {
        peer.close();
    } else {
        peer.reset();
    }
}

/// Whether the peer has finished and got its end.
async fn drain_open(peer: &mut impl Peer, flow: &mut Flow, deliver: bool) -> bool {
    if peer.tcp().is_none() {
        return false;
    }
    let mut eof = false;
    let mut tick = std::pin::pin!(tokio::time::sleep(Duration::ZERO));
    let finish = poll_fn(|cx| -> Poll<io::Result<bool>> {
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
            return Poll::Ready(Ok(true));
        }
        if deliver {
            ready!(flow.poll_waiting(cx, peer))?;
            while !flow.splice.is_empty() {
                let n = ready!(flow.splice.poll_put(cx, peer.tcp().expect("TCP")))?;
                if n == 0 {
                    return Poll::Ready(Ok(false));
                }
                flow.sent += n as u64;
            }
            ready!(Pin::new(&mut *peer).poll_flush(cx))?;
        }
        if acknowledged(peer.tcp().expect("TCP")) {
            return Poll::Ready(Ok(false));
        }
        if tick.as_mut().poll(cx).is_ready() {
            tick.as_mut().reset(Instant::now() + ACKNOWLEDGED_EVERY);
            let _ = tick.as_mut().poll(cx);
        }
        Poll::Pending
    });
    let end = tokio::time::timeout(DRAIN_LIMIT, finish).await;
    matches!(end, Ok(Ok(true)))
}

fn poll_silence(
    cx: &mut Context<'_>,
    mut timer: Pin<&mut Sleep>,
    activity: &Activity,
    idle: Option<Duration>,
    rest: Option<(Instant, Duration)>,
    held: bool,
) -> Poll<End> {
    // The limit moves back when a TLS record turns out to hold no bytes of the tunnel.
    if let Some(end) = idle.map(|idle| activity.idle_at(idle))
        && end < timer.deadline()
    {
        timer.as_mut().reset(end);
    }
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

fn aborted(side: Side) -> &'static str {
    match side {
        Side::Client => "client_aborted",
        Side::Server => "remote_aborted",
    }
}

impl Relay {
    /// From here on the idle limit counts.
    pub(crate) fn commit(activity: &Activity, answer: &[u8], peer: Option<Names>) -> Self {
        activity.start();
        Self::new(answer, peer)
    }

    fn new(answer: &[u8], peer: Option<Names>) -> Self {
        let mut down = Flow::new(Side::Client);
        down.waiting = BytesMut::from(answer);
        Self {
            up: Flow::new(Side::Server),
            down,
            header: answer.len() as u64,
            reason: "shutdown",
            peer,
            fault: None,
        }
    }

    pub(crate) fn pause(mut self) -> Paused {
        Paused {
            up: self.up.sent,
            down: self.down.sent,
            header: self.header,
            peer: self.peer.take().map(|(a, b, c)| (a, b.into(), c)),
        }
    }

    pub(crate) fn resume(paused: Paused, left: Left, activity: &Activity) -> Self {
        let mut relay = Self::new(&[], paused.peer.map(|(a, b, c)| (a, b.into(), c)));
        relay.up.sent = paused.up;
        relay.down.sent = paused.down;
        relay.header = paused.header;
        relay.fault = left.fault;
        if let Some((side, _)) = left.fault {
            relay.reason = aborted(side);
        }
        if let Some((to, bytes)) = left.unsent {
            let flow = match to {
                Side::Client => &mut relay.down,
                Side::Server => &mut relay.up,
            };
            flow.waiting = bytes;
            flow.hold(activity, true);
            activity.wrote(to, &Poll::<()>::Pending);
        }
        relay
    }

    pub(crate) fn names(&self) -> Option<&Names> {
        self.peer.as_ref()
    }

    pub(crate) async fn run<A, B>(
        &mut self,
        client: &mut Whole<A>,
        server: &mut Whole<B>,
        activity: &Activity,
        idle: Option<Duration>,
        rest: Option<Duration>,
    ) -> End
    where
        A: AsyncRead + AsyncWrite + Unpin + Socket,
        B: AsyncRead + AsyncWrite + Unpin + Socket,
    {
        let (up, down) = (&mut self.up, &mut self.down);
        let (Some(a), Some(b)) = (client.0.as_mut(), server.0.as_mut()) else {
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
                    let _ = down.poll(cx, b, a, activity, up.stage)?;
                } else if !tls12 || down.stage == Stage::Open {
                    let _ = up.poll(cx, a, b, activity, down.stage)?;
                }
            }
            if tls12 && down.stage != Stage::Open {
                // TLS 1.2 closes both directions. Reply now if the transport accepts it; buffered upload must
                // not delay the client end or turn close_notify into an abort.
                let _ = Pin::new(&mut *b).poll_shutdown(cx);
                up.stage = Stage::Ended;
            }
            if down.stage == Stage::Ended && up.stage == Stage::Ended {
                return Poll::Ready(Ok(End::Finished));
            }
            // A blocked destination or an earlier FIN can leave no read pending. Check SO_ERROR, even with
            // T disabled.
            if !up.blocked() && !down.blocked() {
                if probe.as_ref().is_some_and(|probe| probe.is_elapsed()) {
                    probe = None;
                }
            } else if (a.tcp().is_some() || b.tcp().is_some())
                && probe
                    .as_mut()
                    .is_none_or(|p| p.as_mut().poll(cx).is_ready())
            {
                if probe.is_some()
                    && let Some(dead) = dead(a.tcp(), b.tcp())
                {
                    return Poll::Ready(Err(dead));
                }
                let next = Instant::now() + PROBE_EVERY;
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
        let end = match self.fault.take() {
            Some((side, code)) => Err((side, io::Error::from_raw_os_error(code))),
            None => copy.await,
        };
        match end {
            Ok(End::Finished) => {
                self.reason = "completed";
                server.close();
                if tls12 {
                    Box::pin(crate::session::linger(a)).await;
                }
                client.close();
                End::Finished
            }
            Err((side, error)) => {
                self.reason = aborted(side);
                match side {
                    Side::Client => {
                        client.reset();
                        Box::pin(drain(server, up, true)).await;
                    }
                    Side::Server => {
                        server.reset();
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

pub async fn relay<A, B>(client: A, server: B, activity: &Activity, idle: Option<Duration>) -> End
where
    A: AsyncRead + AsyncWrite + Unpin + Socket,
    B: AsyncRead + AsyncWrite + Unpin + Socket,
{
    let (mut client, mut server) = (Whole::new(client), Whole::new(server));
    Relay::commit(activity, &[], None)
        .run(&mut client, &mut server, activity, idle, None)
        .await
}

#[cfg(test)]
mod tests {
    use super::{Activity, Left, Records, Relay, Short, Side};

    /// TUNNEL-20: a cut may drop the tunnel before its task has met the error.
    #[test]
    fn an_error_at_rest_is_the_reason_from_then_on() {
        for (side, reason) in [
            (Side::Client, "client_aborted"),
            (Side::Server, "remote_aborted"),
        ] {
            let paused = Relay::new(&[], None).pause();
            let fault = Some((side, libc::ECONNRESET));
            let left = Left {
                unsent: None,
                fault,
            };
            let relay = Relay::resume(paused, left, &Activity::new());
            assert_eq!(relay.reason, reason);
        }
    }

    #[test]
    fn the_end_of_a_tls_record_is_found_wherever_the_parts_end() {
        let mut stream = Vec::new();
        let mut ends = vec![0];
        for length in [19_u16, 0, 1, 300, 16_640] {
            stream.extend([23, 3, 3]);
            stream.extend(length.to_be_bytes());
            stream.resize(stream.len() + usize::from(length), 5);
            ends.push(stream.len());
        }
        for size in [1, 2, 3, 4, 5, 7, 24, 299, 4096, stream.len()] {
            let (mut records, mut at) = (Records::default(), 0);
            for part in stream.chunks(size) {
                at += part.len();
                assert_eq!(records.follow(part), ends.contains(&at), "{at} by {size}");
            }
        }
    }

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
