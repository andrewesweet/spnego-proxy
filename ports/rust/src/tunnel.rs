//! The byte relay behind a CONNECT, and its idle timeout.

use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until};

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

impl Activity {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            last: AtomicU64::new(0),
            stuck: [const { AtomicU64::new(NOT_STUCK) }; 2],
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(NOT_STUCK - 1)
    }

    pub fn touch(&self) {
        self.last.store(self.now(), Ordering::Relaxed);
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

    /// Completes when the tunnel has been idle for `idle`.
    async fn wait_until_idle(&self, idle: Duration) {
        loop {
            let deadline = self.idle_at(idle);
            if deadline <= Instant::now() {
                return;
            }
            sleep_until(deadline).await;
        }
    }
}

impl<S: Socket> Socket for Tracked<S> {
    fn socket(&self) -> Option<&TcpStream> {
        self.inner.socket()
    }
}

impl<S: Socket> Socket for Prefixed<S> {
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
}

/// One direction of a tunnel.
struct Flow {
    /// The side that the bytes go to.
    to: Side,
    /// Bytes that were read, but that the other side has not taken yet.
    waiting: BytesMut,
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
    fn new(to: Side) -> Self {
        Self {
            to,
            waiting: BytesMut::new(),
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
            ready!(self.poll_waiting(cx, to))?;
            if self.bulk
                && let (Some(from), Some(to)) = (from.socket(), to.socket())
            {
                ready!(self.poll_splice(cx, from, to, activity))?;
                continue;
            }
            let read = SCRATCH.with_borrow_mut(|scratch| -> Poll<io::Result<()>> {
                let mut buf = ReadBuf::new(scratch);
                ready!(Pin::new(&mut *from).poll_read(cx, &mut buf))?;
                let mut data = buf.filled();
                if data.is_empty() {
                    self.stage = Stage::Ending;
                }
                self.bulk = self.can_splice && data.len() >= WORTH_SPLICING;
                while !data.is_empty() {
                    self.unflushed = true;
                    match Pin::new(&mut *to).poll_write(cx, data)? {
                        Poll::Ready(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                        Poll::Ready(count) => data = &data[count..],
                        Poll::Pending => {
                            self.waiting = data.into();
                            break;
                        }
                    }
                }
                Poll::Ready(Ok(()))
            });
            if read?.is_pending() {
                if self.unflushed {
                    ready!(Pin::new(&mut *to).poll_flush(cx))?;
                    self.unflushed = false;
                }
                return Poll::Pending;
            }
        }
        if self.stage == Stage::Ending {
            ready!(Pin::new(to).poll_shutdown(cx))?;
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
                let put = self.splice.poll_put(cx, to);
                activity.wrote(self.to, &put);
                if ready!(put)? == 0 {
                    return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                }
                activity.touch();
            }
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
            self.waiting.advance(count);
        }
        self.waiting = BytesMut::new();
        Poll::Ready(Ok(()))
    }
}

/// Relays bytes both ways until both sides have finished, one fails, or the tunnel is idle.
///
/// When one side finishes, the other is told and the reverse direction goes on. In every other
/// case the caller must drop both streams, which closes them.
pub async fn relay<A, B>(
    mut client: A,
    mut server: B,
    activity: &Activity,
    idle: Option<Duration>,
) -> End
where
    A: AsyncRead + AsyncWrite + Unpin + Socket,
    B: AsyncRead + AsyncWrite + Unpin + Socket,
{
    let (mut up, mut down) = (Flow::new(Side::Server), Flow::new(Side::Client));
    let mut down_first = false;
    let copy = poll_fn(|cx| {
        // The first direction can use up what tokio lets a task do in one go, so they take turns.
        down_first = !down_first;
        let mut ended = true;
        for turn in [down_first, !down_first] {
            let moved = if turn {
                down.poll(cx, &mut server, &mut client, activity)
            } else {
                up.poll(cx, &mut client, &mut server, activity)
            };
            ended &= moved?.is_ready();
        }
        if ended {
            Poll::Ready(Ok(()))
        } else {
            Poll::Pending
        }
    });
    let result = match idle {
        None => copy.await,
        Some(idle) => {
            activity.touch();
            tokio::select! {
                result = copy => result,
                () = activity.wait_until_idle(idle) => return End::Idle,
            }
        }
    };
    match result {
        Ok(()) => End::Finished,
        Err(error) => End::Failed(error),
    }
}
