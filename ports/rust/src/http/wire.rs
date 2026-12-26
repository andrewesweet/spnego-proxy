//! Reading messages from a connection and copying bodies between connections.

use std::io;
use std::sync::OnceLock;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter};
use tokio::time::{Instant, timeout_at};

use super::body::{Decoder, Framing, Piece, may_trail};
use super::head::{BareLf, find_end};

const READ_SIZE: usize = 16 * 1024;

/// The limit on each wait for response bytes.
///
/// Time spent sending the request does not count, so the first wait starts when the request has
/// gone out, however early the reading began.
#[derive(Debug, Default)]
pub struct Patience {
    limit: Option<Duration>,
    sent_at: OnceLock<Instant>,
}

impl Patience {
    pub fn new(limit: Option<Duration>) -> Self {
        Self {
            limit,
            sent_at: OnceLock::new(),
        }
    }

    /// Marks the request as sent, which starts the clock.
    pub fn request_sent(&self) {
        let _ = self.sent_at.set(Instant::now());
    }

    pub fn is_request_sent(&self) -> bool {
        self.sent_at.get().is_some()
    }

    /// Runs one read under the limit.
    async fn wait<T>(&self, read: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let Some(limit) = self.limit else {
            return read.await;
        };
        tokio::pin!(read);
        let mut deadline = Instant::now() + limit;
        loop {
            if let Ok(result) = timeout_at(deadline, &mut read).await {
                return result;
            }
            deadline = match self.sent_at.get() {
                None => Instant::now() + limit,
                Some(&sent) if sent + limit > Instant::now() => sent + limit,
                Some(_) => return Err(io::ErrorKind::TimedOut.into()),
            };
        }
    }
}

/// The reading side of a connection with the bytes read ahead.
pub struct Source<'a, R> {
    io: &'a mut R,
    buf: &'a mut BytesMut,
    patience: Option<&'a Patience>,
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
        }
    }

    pub fn with_patience(io: &'a mut R, buf: &'a mut BytesMut, patience: &'a Patience) -> Self {
        Self {
            io,
            buf,
            patience: Some(patience),
        }
    }

    /// Reads whatever is available, returning how much. Zero means the peer has finished.
    async fn fill(&mut self) -> io::Result<usize> {
        self.buf.reserve(READ_SIZE);
        let read = self.io.read_buf(self.buf);
        match self.patience {
            Some(patience) => patience.wait(read).await,
            None => read.await,
        }
    }

    /// Reads one message head, up to and including its empty line.
    pub async fn head(&mut self) -> Result<Bytes, ReadError> {
        let mut searched = 0;
        loop {
            if searched == 0 {
                super::head::skip_empty_lines(self.buf);
            }
            match find_end(self.buf, searched) {
                Ok(Some(end)) => return Ok(self.buf.split_to(end).freeze()),
                Err(BareLf) => return Err(ReadError::BareLf),
                Ok(None) => {}
            }
            // A lone CR may be half of an empty line, so look at it again.
            searched = if self.buf[..] == *b"\r" {
                0
            } else {
                self.buf.len()
            };
            if self.fill().await? == 0 {
                return Err(if self.buf.is_empty() {
                    ReadError::Closed
                } else {
                    ReadError::CutShort
                });
            }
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
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut decoder = Decoder::new(framing);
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
                if source.fill().await.map_err(CopyError::Read)? == 0 {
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
