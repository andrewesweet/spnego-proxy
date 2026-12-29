//! The byte relay behind a CONNECT, and its idle timeout.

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
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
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
    /// When a part of a TLS record came that is not whole yet, or 0. It may hold bytes of the tunnel.
    partial: AtomicU64,
    /// Whether what goes out to each side has bytes of the tunnel in it.
    carries: [AtomicBool; 2],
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
            partial: AtomicU64::new(0),
            carries: [const { AtomicBool::new(false) }; 2],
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

    pub(crate) fn touch(&self) {
        if self.last.load(Ordering::Relaxed) != ASLEEP {
            self.last.store(self.now(), Ordering::Relaxed);
        }
    }

    /// More of a TLS record came. If it turns out to hold no bytes of the tunnel, as an end, a session
    /// ticket or a key update, then it never counted.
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

    /// When the tunnel counts as idle if nothing changes: `idle` after the last byte moved, or
    /// after a write got stuck, whatever the other direction does.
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

/// A stream that reports the bytes it moves to an [`Activity`].
#[derive(Debug)]
pub struct Tracked<S> {
    inner: S,
    side: Side,
    /// Only below TLS, where not every byte belongs to the tunnel.
    records: Option<Records>,
    activity: Arc<Activity>,
}

/// Where the received bytes end within a TLS record.
#[derive(Debug, Default)]
struct Records {
    /// How much of the next header has come.
    header: u8,
    /// The first byte of the length.
    high: u8,
    /// What is missing of the current body.
    left: u16,
}

impl Records {
    /// Returns whether the last record is whole.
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
            activity,
        }
    }

    /// For a transport that TLS runs on, from its first byte.
    pub fn below_tls(inner: S, side: Side, activity: Arc<Activity>) -> Self {
        Self {
            records: Some(Records::default()),
            ..Self::new(inner, side, activity)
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
    unflushed: bool,
    stage: Stage,
    /// Set while a lot arrives at once.
    bulk: bool,
    can_splice: bool,
    /// Whether each read asks how much is left. See [`poll_receive`].
    counts: bool,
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
            unflushed: false,
            stage: Stage::Open,
            bulk: false,
            can_splice: true,
            counts: false,
            splice: Splice::default(),
            burst: 0,
        }
    }

    /// Whether the other side may still hold back bytes of the tunnel. The head of the answer to the
    /// CONNECT is none.
    fn hold(&mut self, activity: &Activity, some: bool) {
        self.unflushed = some;
        activity.carry(self.to, some);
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
                match from.socket() {
                    Some(tcp) if self.counts => ready!(poll_receive(cx, tcp, &mut buf))?,
                    _ => ready!(Pin::new(&mut *from).poll_read(cx, &mut buf))?,
                }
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
            // The end is no progress, so what is before it has to go first.
            ready!(Pin::new(&mut *to).poll_flush(cx))?;
            self.hold(activity, false);
            if !to.tls12() {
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

/// The guard owns both counters, including while a cut is draining. Cancellation at
/// the shutdown deadline drops it just like an ordinary return.
pub(crate) struct Relay {
    up: Flow,
    down: Flow,
    header: u64,
    reason: &'static str,
    peer: Option<Names>,
    /// What broke while the tunnel had no task, as an error of the system. A socket reports that only
    /// once.
    fault: Option<(Side, i32)>,
}

pub(crate) struct Paused {
    up: u64,
    down: u64,
    header: u64,
    peer: Option<(std::net::SocketAddr, Short, Option<Arc<str>>)>,
}

/// What a tunnel at rest could not finish. Its task has to do that.
#[derive(Default)]
pub(crate) struct Left {
    /// Bytes that this side did not take.
    unsent: Option<(Side, BytesMut)>,
    fault: Option<(Side, i32)>,
}

impl Paused {
    /// Passes one message on without a task. Returns how much it read, and what is left to do.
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
                // The end stays there for the task to see.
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
                // There may be more, and nothing would tell of it again.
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

/// Reads what is there. tokio takes a short read for the last byte, and waits for the next event. But
/// a read also ends at an urgent mark, and what is behind the mark would wait with it. A tunnel that
/// comes to rest finds it there. For the others the system tells with each read how much is left.
fn poll_receive(
    cx: &mut Context<'_>,
    tcp: &TcpStream,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    loop {
        ready!(tcp.poll_read_ready(cx))?;
        let mut read = None;
        let result = tcp.try_io(Interest::READABLE, || {
            let (count, left) = receive(tcp, buf.initialize_unfilled())?;
            read = Some(count);
            // With this answer tokio waits for an event that came after the read began.
            if count > 0 && left == Some(0) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            Ok(())
        });
        if let Some(count) = read {
            buf.advance(count);
            return Poll::Ready(Ok(()));
        }
        match result {
            Err(error) if error.kind() != io::ErrorKind::WouldBlock => {
                return Poll::Ready(Err(error));
            }
            _ => {}
        }
    }
}

/// From now on a read says how much is left. Returns whether the system can do that.
fn count_left(tcp: &TcpStream) -> bool {
    let on: libc::c_int = 1;
    let size = libc::socklen_t::try_from(size_of_val(&on)).expect("four");
    // SAFETY: the option takes one int, which outlives the call.
    let result = unsafe {
        let on = (&raw const on).cast();
        libc::setsockopt(tcp.as_raw_fd(), libc::SOL_TCP, libc::TCP_INQ, on, size)
    };
    result == 0
}

/// Returns how much came, and how much is left if the system says so. An end counts as one byte.
fn receive(tcp: &TcpStream, data: &mut [u8]) -> io::Result<(usize, Option<i32>)> {
    const HEAD: usize = size_of::<libc::cmsghdr>();
    let mut control = [0_u8; HEAD + 8];
    let mut part = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // SAFETY: all zeros is a valid value of this C struct.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    (message.msg_iov, message.msg_iovlen) = (&raw mut part, 1);
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len() as _;
    let count = retried(|| {
        // SAFETY: the message points to `data` and `control`, with their lengths, and both outlive
        // the call.
        let count = unsafe { libc::recvmsg(tcp.as_raw_fd(), &raw mut message, 0) };
        usize::try_from(count).map_err(|_| io::Error::last_os_error())
    })?;
    // The option of the count is the only one that is on, so there is no other record.
    let told = message.msg_controllen as usize >= HEAD + 4;
    let left = control[HEAD..].first_chunk().filter(|_| told);
    Ok((count, left.map(|left| i32::from_ne_bytes(*left))))
}

fn acknowledged(tcp: &TcpStream) -> bool {
    // SAFETY: TIOCOUTQ writes one int.
    unsafe { queued(tcp, libc::TIOCOUTQ) == Some(0) }
}

/// Whether bytes have arrived that nobody has read. A look at the bytes themselves would also take an
/// error from the socket, which reports it only once.
pub(crate) fn unread(tcp: &TcpStream) -> bool {
    // SAFETY: FIONREAD writes one int.
    unsafe { queued(tcp, libc::FIONREAD).is_some_and(|count| count > 0) }
}

/// # Safety
///
/// `queue` must be a request that writes one int.
unsafe fn queued(tcp: &TcpStream, queue: libc::Ioctl) -> Option<libc::c_int> {
    let mut count = 0;
    // SAFETY: the caller vouches for the request, and tcp is borrowed for the call.
    let result = unsafe { libc::ioctl(tcp.as_raw_fd(), queue, &raw mut count) };
    (result == 0).then_some(count)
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
            ready!(flow.poll_waiting(cx, peer))?;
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

/// What the record says if this side broke the tunnel off.
fn aborted(side: Side) -> &'static str {
    match side {
        Side::Client => "client_aborted",
        Side::Server => "remote_aborted",
    }
}

impl Relay {
    pub(crate) fn new(answer: &[u8], peer: Option<Names>) -> Self {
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

    /// Takes over what the tunnel could not do at rest. Its times go to `activity`.
    pub(crate) fn finish(&mut self, left: Left, activity: &Activity) {
        self.fault = left.fault;
        if let Some((side, _)) = left.fault {
            // Also for the record of a tunnel that is cut before it runs.
            self.reason = aborted(side);
        }
        if let Some((to, bytes)) = left.unsent {
            let flow = match to {
                Side::Client => &mut self.down,
                Side::Server => &mut self.up,
            };
            flow.waiting = bytes;
            flow.hold(activity, true);
            // It is stuck from now on, and not from the first time that a task tries.
            activity.wrote(to, &Poll::<()>::Pending);
        }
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
        // Such a tunnel never rests, so nothing else finds what a read has left.
        if rest.is_none_or(|rest| idle.is_some_and(|idle| idle <= rest)) {
            // Not `socket`, as one of them may still have bytes that were read ahead. Below TLS nothing
            // looks at the count.
            up.counts = a.tcp().is_some_and(count_left);
            down.counts = b.tcp().is_some_and(count_left);
        }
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
        let end = match self.fault.take() {
            Some((side, code)) => Err((side, io::Error::from_raw_os_error(code))),
            None => copy.await,
        };
        match end {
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
                self.reason = aborted(side);
                match side {
                    Side::Client => {
                        *client = None;
                        Box::pin(drain(server, up, true)).await;
                    }
                    Side::Server => {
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
    use super::{Activity, Left, Records, Relay, Short, Side};

    /// TUNNEL-20: a cut may drop the tunnel before its task has met the error.
    #[test]
    fn an_error_at_rest_is_the_reason_from_then_on() {
        for (side, reason) in [
            (Side::Client, "client_aborted"),
            (Side::Server, "remote_aborted"),
        ] {
            let mut relay = Relay::new(&[], None);
            let fault = Some((side, libc::ECONNRESET));
            let left = Left {
                unsent: None,
                fault,
            };
            relay.finish(left, &Activity::new());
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
