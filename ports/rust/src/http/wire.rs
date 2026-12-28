//! Reading messages from a connection and copying bodies between connections.

use std::cell::RefCell;
use std::future::poll_fn;
use std::io::{self, Write};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep_until};

use super::body::{Decoder, Framing, Piece, may_trail};
use super::head::{BareLf, Outline, find_end};
use crate::alarm::Alarm;
use crate::splice::{Socket, Splice, WORTH_SPLICING};

const READ_SIZE: usize = 16 * 1024;
/// A read that got this much of a body probably left more of it behind. The rest of the read may
/// have been a head.
const NEARLY_FULL: usize = READ_SIZE - 2048;
/// The largest message head, with its empty line. Every interim response has this much to itself.
const MAX_HEAD: usize = 1024 * 1024;

/// How long an answer may pause before the server is told that the rest of its request will not come.
const PAUSE: Duration = Duration::from_secs(5);

/// How far the request has got, which decides whether a silent server is late.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// The client or the server is still busy with the request.
    Sending,
    /// The client waits for `100 Continue` since this moment.
    AwaitingContinue(Instant),
    /// The final answer has begun, but the request goes on. This is when a part of it last came.
    Overlapping(Instant),
    /// The whole request went out at this moment.
    Sent(Instant),
    /// The server stopped taking the request at this moment. It may have answered before that.
    Refused(Instant),
}

/// The limit on each wait for response bytes. Time spent sending the request does not count,
/// however early the reading began.
#[derive(Debug)]
pub struct Patience {
    limit: Option<Duration>,
    progress: Mutex<Progress>,
    pub consumed: AtomicBool,
    pub interim: AtomicBool,
    /// The upload waits for the client rather than for the server.
    starved: AtomicBool,
    /// A read of the response is waiting.
    listening: AtomicBool,
    /// Set when the upload has stopped before its end. From then on `heard` is kept.
    stopped: AtomicBool,
    /// Only the end of the connection ends the answer.
    pub until_close: AtomicBool,
    /// When the latest read of the response began.
    heard: Mutex<Option<Instant>>,
    /// The moment at which the limit passed, however much later that was noticed.
    ran_out: OnceLock<Instant>,
}

impl Patience {
    pub fn new(limit: Option<Duration>) -> Self {
        Self {
            limit,
            progress: Mutex::new(Progress::Sending),
            consumed: AtomicBool::new(false),
            interim: AtomicBool::new(false),
            starved: AtomicBool::new(false),
            listening: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            until_close: AtomicBool::new(false),
            heard: Mutex::new(None),
            ran_out: OnceLock::new(),
        }
    }

    /// Whether the limit passed, and did so before `end`.
    pub fn ran_out_before(&self, end: Option<Instant>) -> bool {
        self.ran_out
            .get()
            .is_some_and(|at| end.is_none_or(|end| *at < end))
    }

    pub fn progress(&self) -> Progress {
        *self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set(&self, progress: Progress) {
        *self.progress.lock().unwrap_or_else(PoisonError::into_inner) = progress;
    }

    /// Notes that the client may send its body, unless the final answer has begun.
    pub fn may_send(&self) {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        if let Progress::AwaitingContinue(_) = *progress {
            *progress = Progress::Sending;
        }
    }

    /// Notes that the final answer has begun. From here on silence in both directions counts.
    /// Returns whether the client may go on with its body, rather than still waiting to be asked.
    pub fn answer_begins(&self) -> bool {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        let invited = *progress == Progress::Sending;
        if let Progress::Sending | Progress::AwaitingContinue(_) = *progress {
            *progress = Progress::Overlapping(Instant::now());
        }
        invited
    }

    fn request_moved(&self) {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        if let Progress::Overlapping(at) = &mut *progress {
            *at = Instant::now();
        }
    }

    /// Ends when the server has taken nothing of an upload that outlives its answer for the whole
    /// limit. The client may take its time as before the answer.
    pub async fn upload_stalls(&self) {
        let Some(limit) = self.limit else {
            return std::future::pending().await;
        };
        let start = Instant::now();
        let mut since = start;
        loop {
            sleep_until(since + limit).await;
            let now = Instant::now();
            since = match self.progress() {
                _ if self.starved.load(Ordering::Relaxed) => now,
                Progress::Overlapping(at) => at.max(start),
                _ => now,
            };
            if since + limit <= now {
                return;
            }
        }
    }

    /// Ends when the server has sent nothing for a while, now that its upload has stopped. It may
    /// wait for the end of the request then. Telling it any earlier could cost the client the
    /// answer, since some servers drop what they still have to send at that end.
    ///
    /// Only silence counts: while the client is slow to take the answer nobody listens.
    ///
    /// Never ends for an answer without a length. If the server dropped the rest of that one, the
    /// client would take the cut text for the whole.
    pub async fn answer_pauses(&self) {
        let pause = self.limit.map_or(PAUSE, |limit| PAUSE.min(limit / 2));
        let pause = pause.max(Duration::from_millis(1));
        self.stopped.store(true, Ordering::Relaxed);
        let stop = Instant::now();
        let mut since = stop;
        loop {
            sleep_until(since + pause).await;
            let now = Instant::now();
            since = if self.listening.load(Ordering::Relaxed) {
                let heard = *self.heard.lock().unwrap_or_else(PoisonError::into_inner);
                heard.unwrap_or(stop)
            } else {
                now
            };
            if since + pause <= now {
                break;
            }
        }
        if self.until_close.load(Ordering::Relaxed) {
            std::future::pending::<()>().await;
        }
    }

    /// Runs one read of the request, noting that it is the client's turn.
    async fn hear<T>(&self, read: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        self.starved.store(true, Ordering::Relaxed);
        let result = read.await;
        self.starved.store(false, Ordering::Relaxed);
        self.request_moved();
        result
    }

    /// Runs one read of the response under the limit.
    async fn wait<T>(
        &self,
        alarm: &mut Alarm,
        read: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        tokio::pin!(read);
        self.listening.store(true, Ordering::Relaxed);
        if self.stopped.load(Ordering::Relaxed) {
            *self.heard.lock().unwrap_or_else(PoisonError::into_inner) = Some(Instant::now());
        }
        let result = self.limited(alarm, read).await;
        self.listening.store(false, Ordering::Relaxed);
        result
    }

    async fn limited<T>(
        &self,
        alarm: &mut Alarm,
        mut read: Pin<&mut impl Future<Output = io::Result<T>>>,
    ) -> io::Result<T> {
        let Some(limit) = self.limit else {
            return read.await;
        };
        // What is there already needs no clock.
        let mut wait = None;
        poll_fn(|cx| {
            if let Poll::Ready(result) = read.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            let (start, deadline) = wait.get_or_insert_with(|| {
                let now = Instant::now();
                (now, now + limit)
            });
            loop {
                ready!(alarm.poll_until(cx, *deadline));
                let since = match self.progress() {
                    Progress::Sending => Instant::now(),
                    Progress::AwaitingContinue(at)
                    | Progress::Overlapping(at)
                    | Progress::Sent(at)
                    | Progress::Refused(at) => at.max(*start),
                };
                if since + limit <= Instant::now() {
                    let _ = self.ran_out.set(since + limit);
                    return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                }
                *deadline = since + limit;
            }
        })
        .await
    }
}

/// The reading side of a connection with the bytes read ahead.
pub struct Source<'a, R> {
    io: &'a mut R,
    buf: &'a mut BytesMut,
    /// The limit on each wait, when this is a response.
    patience: Option<(&'a Patience, &'a mut Alarm)>,
    /// Hears of every arrival, when this is the request that an answer waits for.
    listener: Option<&'a Patience>,
    /// What reading the last head has already found out about it.
    outline: Option<Outline>,
}

/// Why no head could be read.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("connection closed")]
    Closed,
    #[error("connection closed in the middle of a message head")]
    CutShort,
    #[error("message head too large")]
    TooLarge { request_line: bool },
    #[error("line ends in a bare LF")]
    BareLf,
    #[error("{0}")]
    Io(#[from] io::Error),
}

impl<'a, R: AsyncRead + Unpin> Source<'a, R> {
    pub fn new(io: &'a mut R, buf: &'a mut BytesMut) -> Self {
        Self {
            io,
            buf,
            patience: None,
            listener: None,
            outline: None,
        }
    }

    /// A request body, whose arrival `listener` takes into account for the answer.
    pub fn heard_by(io: &'a mut R, buf: &'a mut BytesMut, listener: &'a Patience) -> Self {
        Self {
            listener: Some(listener),
            ..Self::new(io, buf)
        }
    }

    pub fn with_patience(
        io: &'a mut R,
        buf: &'a mut BytesMut,
        patience: &'a Patience,
        alarm: &'a mut Alarm,
    ) -> Self {
        Self {
            patience: Some((patience, alarm)),
            ..Self::new(io, buf)
        }
    }

    /// Reads whatever is available, returning how much. Zero means the peer has finished.
    async fn fill(&mut self) -> io::Result<usize> {
        self.buf.reserve(READ_SIZE);
        let mut reader = (&mut *self.io).take(READ_SIZE as u64);
        let read = reader.read_buf(self.buf);
        match (&mut self.patience, self.listener) {
            (Some((patience, alarm)), _) => patience.wait(alarm, read).await,
            (None, Some(listener)) => listener.hear(read).await,
            (None, None) => read.await,
        }
    }

    /// Waits until something has arrived, or the peer has finished.
    pub async fn arrival(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            self.fill().await?;
        }
        Ok(())
    }

    /// Reads a request head, skipping the empty lines some clients send before it.
    pub async fn request_head(&mut self) -> Result<Bytes, ReadError> {
        loop {
            super::head::skip_empty_lines(self.buf);
            // A lone CR may be half of an empty line.
            if !self.buf.is_empty() && self.buf[..] != *b"\r" {
                break;
            }
            self.fill_head().await?;
        }
        if let Some(head) = self.outlined_head() {
            return Ok(head);
        }
        let mut searched = 0;
        loop {
            let end = find_end(self.buf, searched).map_err(|BareLf| ReadError::BareLf)?;
            if end.unwrap_or(self.buf.len()) > MAX_HEAD {
                return Err(ReadError::TooLarge {
                    request_line: !self.buf[..MAX_HEAD].contains(&b'\n'),
                });
            }
            if let Some(end) = end {
                return Ok(self.buf.split_to(end).freeze());
            }
            searched = self.buf.len();
            self.fill_head().await?;
        }
    }

    /// Reads a response head. Each line may end in CRLF or LF. Leave all following bytes untouched.
    ///
    /// The limit counts what has arrived, so a line that never ends cannot get round it.
    pub async fn head(&mut self) -> Result<Bytes, ReadError> {
        if self.buf.is_empty() {
            self.fill_head().await?;
        }
        if let Some(head) = self.outlined_head() {
            return Ok(head);
        }
        let mut searched: usize = 0;
        loop {
            let start = searched.saturating_sub(2);
            for lf in memchr::memchr_iter(b'\n', &self.buf[start..]).map(|n| n + start) {
                if self.buf[..lf].ends_with(b"\n") || self.buf[..lf].ends_with(b"\n\r") {
                    if lf >= MAX_HEAD {
                        return Err(ReadError::TooLarge {
                            request_line: false,
                        });
                    }
                    return Ok(self.buf.split_to(lf + 1).freeze());
                }
            }
            searched = self.buf.len();
            if searched > MAX_HEAD {
                return Err(ReadError::TooLarge {
                    request_line: false,
                });
            }
            self.fill_head().await?;
        }
    }

    /// Takes a head that has arrived whole and in the usual form.
    fn outlined_head(&mut self) -> Option<Bytes> {
        // The limit is for the careful way.
        self.outline = Some(&self.buf[..])
            .filter(|buf| buf.len() <= MAX_HEAD)
            .and_then(Outline::new);
        let end = self.outline.as_ref()?.len;
        Some(self.buf.split_to(end).freeze())
    }

    /// The outline of the head that was read last.
    pub fn outline(&mut self) -> Option<Outline> {
        self.outline.take()
    }

    async fn fill_head(&mut self) -> Result<(), ReadError> {
        match (self.fill().await?, self.buf.is_empty()) {
            (0, true) => Err(ReadError::Closed),
            (0, false) => Err(ReadError::CutShort),
            _ => Ok(()),
        }
    }
}

/// The way to the server, which notes each piece of the request that it takes.
pub struct Noted<'a, W> {
    inner: &'a mut W,
    patience: &'a Patience,
}

impl<'a, W> Noted<'a, W> {
    pub fn new(inner: &'a mut W, patience: &'a Patience) -> Self {
        Self { inner, patience }
    }
}

impl<W: Socket> Socket for Noted<'_, W> {
    fn socket(&self) -> Option<&TcpStream> {
        self.inner.socket()
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Noted<'_, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut *self.inner).poll_write(cx, data);
        if result.is_ready() {
            self.patience.request_moved();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

/// How many bytes to collect before writing them: a head, and all that was read with it.
const GATHER: usize = READ_SIZE + 4096;
/// How many unused buffers a thread keeps.
const SPARE: usize = 16;

thread_local! {
    static BUFFERS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Collects small writes to a connection, so that a head goes out together with the first of its
/// body. The buffer goes back to the thread for the next message.
#[derive(Debug)]
pub struct Gather<W> {
    inner: W,
    buf: Vec<u8>,
    started: bool,
}

impl<W> Gather<W> {
    pub fn new(inner: W) -> Self {
        let buf = BUFFERS.with_borrow_mut(Vec::pop);
        Self {
            inner,
            buf: buf.unwrap_or_else(|| Vec::with_capacity(GATHER)),
            started: false,
        }
    }

    /// Has any part of this message left the buffer for the writer?
    pub(crate) fn started(&self) -> bool {
        self.started
    }

    pub fn get_ref(&self) -> &W {
        &self.inner
    }

    /// Where to append a message head.
    pub fn head(&mut self) -> &mut Vec<u8> {
        &mut self.buf
    }
}

impl<W> Drop for Gather<W> {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.buf);
        // One huge head should not take up memory for ever.
        if buf.capacity() > 2 * GATHER {
            return;
        }
        buf.clear();
        BUFFERS.with_borrow_mut(|buffers| {
            if buffers.len() < SPARE {
                buffers.push(buf);
            }
        });
    }
}

impl<W: AsyncWrite + Unpin> Gather<W> {
    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if self.buf.len() + data.len() <= GATHER {
            self.buf.extend_from_slice(data);
            return Ok(());
        }
        self.write_gathered().await?;
        if data.len() < GATHER {
            self.buf.extend_from_slice(data);
            return Ok(());
        }
        self.inner.write_all(data).await?;
        self.started = true;
        Ok(())
    }

    async fn write_gathered(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            self.inner.write_all(&self.buf).await?;
            self.started = true;
            self.buf.clear();
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> io::Result<()> {
        self.write_gathered().await?;
        self.inner.flush().await
    }

    /// Ends the sending, after everything has been flushed.
    pub async fn shutdown(&mut self) -> io::Result<()> {
        self.inner.shutdown().await
    }
}

/// How a body is written out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    /// The bytes as they are, framed by a Content-Length or by the end of the connection.
    Identity,
    /// In chunks, with the trailers when `trailers` is set.
    Chunked { trailers: bool },
}

/// What stopped a body half way.
#[derive(Debug, thiserror::Error)]
pub enum CopyError {
    #[error("reading the body: {0}")]
    Read(io::Error),
    #[error("malformed chunked body")]
    Malformed,
    #[error("writing the body: {0}")]
    Write(io::Error),
}

/// Copies one body from `source` to `out`, and flushes it.
///
/// `out` may hold a message head: it goes out together with the first of the body, and always
/// before waiting for more.
pub async fn copy_body<R, W>(
    source: &mut Source<'_, R>,
    framing: Framing,
    out: &mut Gather<W>,
    coding: Coding,
) -> Result<(), CopyError>
where
    R: AsyncRead + Unpin + Socket,
    W: AsyncWrite + Unpin + Socket,
{
    let mut decoder = Decoder::new(framing);
    let mut arrived = if source.buf.len() < NEARLY_FULL {
        0
    } else {
        WORTH_SPLICING
    };
    let mut can_splice = true;
    loop {
        let piece = decoder.next(source.buf).map_err(|_| CopyError::Malformed)?;
        if (matches!(piece, Piece::End(_)) || decoder.plain() == Some(0))
            && let Some(listener) = source.listener
        {
            listener.consumed.store(true, Ordering::Relaxed);
        }
        match piece {
            Piece::Data(data) => write_data(out, &data, coding)
                .await
                .map_err(CopyError::Write)?,
            Piece::End(trailers) => {
                if let Coding::Chunked { trailers: keep } = coding {
                    let mut end = b"0\r\n".to_vec();
                    for field in trailers.iter().filter(|f| keep && may_trail(f.name)) {
                        end.extend_from_slice(field.name);
                        end.extend_from_slice(b": ");
                        end.extend_from_slice(field.value);
                        end.extend_from_slice(b"\r\n");
                    }
                    end.extend_from_slice(b"\r\n");
                    out.write_all(&end).await.map_err(CopyError::Write)?;
                }
                return out.flush().await.map_err(CopyError::Write);
            }
            Piece::Starved => {
                out.flush().await.map_err(CopyError::Write)?;
                let spliced = if can_splice
                    && arrived >= WORTH_SPLICING
                    && coding == Coding::Identity
                    && decoder.plain() >= Some(WORTH_SPLICING as u64)
                    && source.io.socket().is_some()
                    && out.get_ref().socket().is_some()
                {
                    let spliced = splice_body(source, &mut decoder, out.get_ref()).await?;
                    can_splice = spliced.is_some();
                    spliced
                } else {
                    None
                };
                arrived = match spliced {
                    Some(count) => count,
                    None => source.fill().await.map_err(CopyError::Read)?,
                };
                if arrived == 0 {
                    return if decoder.close_is_end() {
                        Ok(())
                    } else {
                        Err(CopyError::Read(io::ErrorKind::UnexpectedEof.into()))
                    };
                }
            }
        }
    }
}

/// Splices the rest of a body that needs no decoding, or as much of it as comes in large pieces.
/// Returns the size of the last piece, which is zero when the peer has finished, or `None` when
/// the rest has to be copied.
async fn splice_body<R, W>(
    source: &mut Source<'_, R>,
    decoder: &mut Decoder,
    out: &W,
) -> Result<Option<usize>, CopyError>
where
    R: AsyncRead + Unpin + Socket,
    W: Socket,
{
    let unsupported = || io::Error::from(io::ErrorKind::Unsupported);
    let mut splice = Splice::default();
    loop {
        let from = source.io.socket().ok_or_else(unsupported);
        let from = from.map_err(CopyError::Read)?;
        let left = usize::try_from(decoder.plain().unwrap_or(0)).unwrap_or(usize::MAX);
        let take = poll_fn(|cx| splice.poll_take(cx, from, left));
        let count = match (&mut source.patience, source.listener) {
            (Some((patience, alarm)), _) => patience.wait(alarm, take).await,
            (None, Some(listener)) => listener.hear(take).await,
            (None, None) => take.await,
        };
        let Some(count) = count.map_err(CopyError::Read)? else {
            return Ok(None);
        };
        decoder.passed(count as u64);
        if decoder.plain() == Some(0)
            && let Some(listener) = source.listener
        {
            listener.consumed.store(true, Ordering::Relaxed);
        }
        while !splice.is_empty() {
            let to = out.socket().ok_or_else(unsupported);
            let to = to.map_err(CopyError::Write)?;
            let put = poll_fn(|cx| splice.poll_put(cx, to)).await;
            if put.map_err(CopyError::Write)? == 0 {
                return Err(CopyError::Write(io::ErrorKind::WriteZero.into()));
            }
            if let Some(listener) = source.listener {
                listener.request_moved();
            }
        }
        if count < WORTH_SPLICING || decoder.plain() == Some(0) {
            return Ok(Some(count));
        }
    }
}

async fn write_data<W: AsyncWrite + Unpin>(
    out: &mut Gather<W>,
    data: &[u8],
    coding: Coding,
) -> io::Result<()> {
    if coding == Coding::Identity {
        return out.write_all(data).await;
    }
    let _ = write!(out.head(), "{:x}\r\n", data.len());
    out.write_all(data).await?;
    out.write_all(b"\r\n").await
}
