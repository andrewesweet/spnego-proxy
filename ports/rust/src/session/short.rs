//! The short way for a client that asks for one thing after another.
//!
//! A program or a browser sends requests that differ only in their path, for as long as its connection
//! lives. The general way reads each one as if it had never seen the client. Here the first of them
//! gives a pattern for the rest, see [`Pattern`]. Both messages then pass through memory that all
//! connections of the thread share, so it stays in the cache of the processor however many there are.
//!
//! Nothing is decided here. Whatever is not exactly as usual goes the general way: a request before
//! any of it has been sent, and an answer before any of it has been passed on.

use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::Instant;

use super::{Next, Session};
use crate::dial::{Conn, Stream};
use crate::error::ProxyError;
use crate::exchange::{Failure, broken, http_date};
use crate::http::body::Framing;
use crate::http::head::{RequestHead, parse_request};
use crate::http::plain::{Pattern, answer};
use crate::log;

const READ_SIZE: usize = 16 * 1024;
/// After so many patterns in a row that nothing matched, a client is not of this kind.
const TRIES: u8 = 8;

struct Space {
    read: Box<[u8]>,
    out: Vec<u8>,
}

thread_local! {
    static SPACE: RefCell<Space> = RefCell::new(Space {
        read: vec![0; READ_SIZE].into(),
        out: Vec::with_capacity(READ_SIZE + 1024),
    });
}

/// What a connection keeps for its next request.
#[derive(Debug, Default)]
pub(super) struct Habit {
    pattern: Option<Pattern>,
    /// How many patterns in a row nothing matched.
    unused: u8,
    /// The path of the current request.
    path: Vec<u8>,
}

/// What came of the wait for a request.
enum Asked {
    /// It has gone out, except for this part.
    Sent(Vec<u8>),
    /// It is in the buffer and goes the general way.
    Other,
    /// The client or this proxy ends.
    End,
}

/// What came of the wait for the answer.
enum Answered {
    /// It has gone out, except for this part.
    Passed(Vec<u8>),
    /// What has come of it is in the buffer.
    Other,
    Failed(ProxyError, io::Error),
    ClientGone,
}

impl Session<'_, '_> {
    /// Remembers a request without a body that has just been sent on a connection that was there.
    pub(super) fn learn(&mut self, head: &RequestHead, sent: &[u8]) {
        // The general way tells about each request at this level. A `Forwarded` field is new for each.
        if self.habit.unused < TRIES && !self.config.forwarded && !log::enabled(log::Level::Debug) {
            self.habit.unused += 1;
            self.habit.pattern = Pattern::new(head, sent);
        }
    }

    /// Serves requests of the learnt pattern. Returns how the connection ends, or `None` when the
    /// general way has to go on.
    pub(super) async fn short_way(&mut self) -> Option<Next> {
        loop {
            if self.habit.pattern.is_none() || !self.buf.is_empty() {
                return None;
            }
            let rest = match self.ask().await? {
                Asked::Sent(rest) => rest,
                Asked::Other => return None,
                Asked::End => return Some(Next::Drop),
            };
            self.habit.unused = 0;
            let outcome = if rest.is_empty() {
                self.pass_answer().await
            } else {
                Answered::Other
            };
            let failure = match outcome {
                Answered::Passed(rest) => {
                    if !rest.is_empty() && self.client.write_all(&rest).await.is_err() {
                        return Some(Next::Drop);
                    }
                    continue;
                }
                Answered::ClientGone => return Some(Next::Drop),
                Answered::Other => None,
                Answered::Failed(error, cause) => Some(Failure::Reusable(error, cause.to_string())),
            };
            return match self.go_on(&rest, failure).await {
                Next::Continue => continue,
                Next::ClientOnly => {
                    // As before every request of the general way.
                    self.keep_on_error = false;
                    None
                }
                end => Some(end),
            };
        }
    }

    /// Waits for a request and sends it on. `None` without a plain connection to the upstream.
    async fn ask(&mut self) -> Option<Asked> {
        let conn = self.upstream.as_mut()?;
        let pattern = self.habit.pattern.as_ref()?;
        if !matches!(conn.stream, Stream::Plain(_)) || !conn.buf.is_empty() {
            return None;
        }
        let limit = self.config.read_timeout;
        let mut deadline = None;
        let asked = poll_fn(|cx| {
            let asked = SPACE.with_borrow_mut(|space| {
                let mut read = ReadBuf::new(&mut space.read);
                if ready!(Pin::new(&mut self.client).poll_read(cx, &mut read)).is_err() {
                    return Poll::Ready(Asked::End);
                }
                let request = read.filled();
                if request.is_empty() || self.shutdown.is_cancelled() {
                    return Poll::Ready(Asked::End);
                }
                space.out.clear();
                if let Some(path) = pattern.apply(request, &mut space.out)
                    && conn.is_quiet()
                    && let Some(server) = plain(&mut conn.stream)
                    // If it takes nothing, the general way can still begin afresh.
                    && let Poll::Ready(Ok(sent @ 1..)) =
                        Pin::new(server).poll_write(cx, &space.out)
                {
                    self.habit.path.clear();
                    self.habit.path.extend_from_slice(&request[path]);
                    return Poll::Ready(Asked::Sent(space.out[sent..].to_vec()));
                }
                self.buf.extend_from_slice(request);
                Poll::Ready(Asked::Other)
            });
            if asked.is_ready() {
                return asked;
            }
            if self.stopping.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Asked::End);
            }
            let Some(limit) = limit else {
                return Poll::Pending;
            };
            let deadline = *deadline.get_or_insert_with(|| Instant::now() + limit);
            ready!(self.alarm.poll_until(cx, deadline));
            Poll::Ready(Asked::End)
        })
        .await;
        match asked {
            // The limit is for the wait and the reading together.
            Asked::Other => self.read_until = deadline,
            // A direct connection ends when the client moves on.
            Asked::Sent(_) => self.direct = None,
            Asked::End => {}
        }
        Some(asked)
    }

    /// Waits for the answer and passes it on.
    async fn pass_answer(&mut self) -> Answered {
        let Some(Conn { stream, buf }) = &mut self.upstream else {
            return Answered::Other;
        };
        let limit = self.config.response_timeout;
        let mut deadline = None;
        poll_fn(|cx| {
            let Some(server) = plain(stream) else {
                return Poll::Ready(Answered::Other);
            };
            let answered = SPACE.with_borrow_mut(|space| {
                let mut read = ReadBuf::new(&mut space.read);
                if let Err(error) = ready!(Pin::new(server).poll_read(cx, &mut read)) {
                    let failed = Answered::Failed(broken(&error), error);
                    return Poll::Ready(failed);
                }
                let received = read.filled();
                space.out.clear();
                if self.shutdown.is_cancelled()
                    || !answer(received, &self.config.pseudonym, http_date, &mut space.out)
                {
                    buf.extend_from_slice(received);
                    return Poll::Ready(Answered::Other);
                }
                Poll::Ready(self::send(cx, &mut self.client, &space.out))
            });
            if answered.is_ready() {
                return answered;
            }
            let Some(limit) = limit else {
                return Poll::Pending;
            };
            let deadline = *deadline.get_or_insert_with(|| Instant::now() + limit);
            ready!(self.alarm.poll_until(cx, deadline));
            let error = io::ErrorKind::TimedOut.into();
            Poll::Ready(Answered::Failed(broken(&error), error))
        })
        .await
    }

    /// Finishes an exchange the general way. `rest` is what the upstream has not got of the request.
    async fn go_on(&mut self, rest: &[u8], failure: Option<Failure>) -> Next {
        let habit = &self.habit;
        let head = habit
            .pattern
            .as_ref()
            .and_then(|pattern| parse_request(&Bytes::from(pattern.received(&habit.path))).ok());
        let (Some(head), Some(mut conn)) = (head, self.upstream.take()) else {
            return Next::Reset;
        };
        self.stamp = None;
        if let Some(failure) = failure {
            return self.failed(failure, &head).await;
        }
        let next = self
            .run_exchange(&mut conn, &head, Framing::None, false, true, rest)
            .await;
        if matches!(next, Next::Continue) {
            self.upstream = Some(conn);
        }
        next
    }
}

fn plain(stream: &mut Stream) -> Option<&mut TcpStream> {
    match stream {
        Stream::Plain(tcp) => Some(tcp.untracked()),
        Stream::Tls(_) => None,
    }
}

/// Sends as much of an answer as the client takes at once.
fn send(cx: &mut Context<'_>, client: &mut TcpStream, answer: &[u8]) -> Answered {
    match Pin::new(client).poll_write(cx, answer) {
        Poll::Ready(Ok(sent)) => Answered::Passed(answer[sent..].to_vec()),
        Poll::Ready(Err(_)) => Answered::ClientGone,
        Poll::Pending => Answered::Passed(answer.to_vec()),
    }
}
