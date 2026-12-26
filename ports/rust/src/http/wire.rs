//! Reading messages from a connection and copying bodies between connections.

use std::future::poll_fn;
use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter};
use tokio::time::{Instant, timeout_at};

use super::body::{Decoder, Framing, Piece, may_trail};
use super::head::{BareLf, find_end};
use crate::splice::{Socket, Splice, WORTH_SPLICING};

const READ_SIZE: usize = 16 * 1024;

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
}

impl Patience {
    pub fn new(limit: Option<Duration>) -> Self {
        Self {
            limit,
            progress: Mutex::new(Progress::Sending),
        }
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
    pub fn answer_begins(&self) {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        if let Progress::Sending | Progress::AwaitingContinue(_) = *progress {
            *progress = Progress::Overlapping(Instant::now());
        }
    }

    fn request_moved(&self) {
        let mut progress = self.progress.lock().unwrap_or_else(PoisonError::into_inner);
        if let Progress::Overlapping(at) = &mut *progress {
            *at = Instant::now();
        }
    }

    /// Runs one read under the limit.
    async fn wait<T>(&self, read: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let Some(limit) = self.limit else {
            return read.await;
        };
        tokio::pin!(read);
        let start = Instant::now();
        let mut deadline = start + limit;
        loop {
            if let Ok(result) = timeout_at(deadline, &mut read).await {
                return result;
            }
            let since = match self.progress() {
                Progress::Sending => Instant::now(),
                Progress::AwaitingContinue(at)
                | Progress::Overlapping(at)
                | Progress::Sent(at)
                | Progress::Refused(at) => at.max(start),
            };
            if since + limit <= Instant::now() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            deadline = since + limit;
        }
    }
}

/// The reading side of a connection with the bytes read ahead.
pub struct Source<'a, R> {
    io: &'a mut R,
    buf: &'a mut BytesMut,
    patience: Option<&'a Patience>,
    /// Hears of every arrival, when this is the request that an answer waits for.
    listener: Option<&'a Patience>,
}

/// Why no head could be read.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("connection closed")]
    Closed,
    #[error("connection closed in the middle of a message head")]
    CutShort,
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
        }
    }

    /// A request body, whose arrival `listener` takes into account for the answer.
    pub fn heard_by(io: &'a mut R, buf: &'a mut BytesMut, listener: &'a Patience) -> Self {
        Self {
            listener: Some(listener),
            ..Self::new(io, buf)
        }
    }

    pub fn with_patience(io: &'a mut R, buf: &'a mut BytesMut, patience: &'a Patience) -> Self {
        Self {
            patience: Some(patience),
            ..Self::new(io, buf)
        }
    }

    /// Reads whatever is available, returning how much. Zero means the peer has finished.
    async fn fill(&mut self) -> io::Result<usize> {
        self.buf.reserve(READ_SIZE);
        let read = self.io.read_buf(self.buf);
        let count = match self.patience {
            Some(patience) => patience.wait(read).await?,
            None => read.await?,
        };
        if let Some(listener) = self.listener {
            listener.request_moved();
        }
        Ok(count)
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
                return self.head().await;
            }
            self.fill_head().await?;
        }
    }

    /// Reads one message head, up to and including its empty line.
    pub async fn head(&mut self) -> Result<Bytes, ReadError> {
        let mut searched = 0;
        loop {
            match find_end(self.buf, searched) {
                Ok(Some(end)) => return Ok(self.buf.split_to(end).freeze()),
                Err(BareLf) => return Err(ReadError::BareLf),
                Ok(None) => searched = self.buf.len(),
            }
            self.fill_head().await?;
        }
    }

    async fn fill_head(&mut self) -> Result<(), ReadError> {
        match (self.fill().await?, self.buf.is_empty()) {
            (0, true) => Err(ReadError::Closed),
            (0, false) => Err(ReadError::CutShort),
            _ => Ok(()),
        }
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
    out: &mut BufWriter<W>,
    coding: Coding,
) -> Result<(), CopyError>
where
    R: AsyncRead + Unpin + Socket,
    W: AsyncWrite + Unpin + Socket,
{
    let mut decoder = Decoder::new(framing);
    let mut arrived = 0;
    loop {
        match decoder.next(source.buf).map_err(|_| CopyError::Malformed)? {
            Piece::Data(data) => write_data(out, &data, coding)
                .await
                .map_err(CopyError::Write)?,
            Piece::End(trailers) => {
                if let Coding::Chunked { trailers: keep } = coding {
                    let mut end = b"0\r\n".to_vec();
                    for field in trailers.iter().filter(|f| keep && may_trail(&f.name)) {
                        end.extend_from_slice(&field.name);
                        end.extend_from_slice(b": ");
                        end.extend_from_slice(&field.value);
                        end.extend_from_slice(b"\r\n");
                    }
                    end.extend_from_slice(b"\r\n");
                    out.write_all(&end).await.map_err(CopyError::Write)?;
                }
                return out.flush().await.map_err(CopyError::Write);
            }
            Piece::Starved => {
                out.flush().await.map_err(CopyError::Write)?;
                arrived = if arrived >= WORTH_SPLICING
                    && coding == Coding::Identity
                    && decoder.plain() >= Some(WORTH_SPLICING as u64)
                    && source.io.socket().is_some()
                    && out.get_ref().socket().is_some()
                {
                    splice_body(source, &mut decoder, out.get_ref()).await?
                } else {
                    source.fill().await.map_err(CopyError::Read)?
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
/// Returns the size of the last piece, which is zero when the peer has finished.
async fn splice_body<R, W>(
    source: &mut Source<'_, R>,
    decoder: &mut Decoder,
    out: &W,
) -> Result<usize, CopyError>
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
        let count = match source.patience {
            Some(patience) => patience.wait(take).await,
            None => take.await,
        }
        .map_err(CopyError::Read)?;
        if let Some(listener) = source.listener {
            listener.request_moved();
        }
        decoder.passed(count as u64);
        while !splice.is_empty() {
            let to = out.socket().ok_or_else(unsupported);
            let to = to.map_err(CopyError::Write)?;
            let put = poll_fn(|cx| splice.poll_put(cx, to)).await;
            if put.map_err(CopyError::Write)? == 0 {
                return Err(CopyError::Write(io::ErrorKind::WriteZero.into()));
            }
        }
        if count < WORTH_SPLICING || decoder.plain() == Some(0) {
            return Ok(count);
        }
    }
}

async fn write_data<W: AsyncWrite + Unpin>(
    out: &mut BufWriter<W>,
    data: &[u8],
    coding: Coding,
) -> io::Result<()> {
    if coding == Coding::Identity {
        return out.write_all(data).await;
    }
    out.write_all(format!("{:x}\r\n", data.len()).as_bytes())
        .await?;
    out.write_all(data).await?;
    out.write_all(b"\r\n").await
}
