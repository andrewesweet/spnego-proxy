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
const MOST_UNUSED_PATTERNS: u8 = 8;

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

#[derive(Debug, Default)]
pub(super) struct Habit {
    pattern: Option<Pattern>,
    unused_patterns: u8,
    parts: Vec<u8>,
}

enum Asked {
    Sent(Vec<u8>),
    Other,
    End,
}

enum Answered {
    Passed(Vec<u8>),
    Other,
    Failed(ProxyError, io::Error),
    ClientGone,
}

impl Session<'_, '_> {
    pub(super) fn learn(&mut self, head: &RequestHead, sent: &[u8]) {
        if self.habit.unused_patterns < MOST_UNUSED_PATTERNS
            && !self.config.forwarded
            && !log::enabled(log::Level::Debug)
        {
            self.habit.unused_patterns += 1;
            self.habit.pattern = Pattern::new(head, sent);
        }
    }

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
            self.habit.unused_patterns = 0;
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
                    self.keep_on_error = false;
                    None
                }
                end => Some(end),
            };
        }
    }

    async fn ask(&mut self) -> Option<Asked> {
        let conn = self.upstream.as_mut()?;
        let Habit { pattern, parts, .. } = &mut self.habit;
        let pattern = pattern.as_mut()?;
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
                if pattern.apply(request, &mut space.out, parts)
                    && conn.is_quiet()
                    && let Some(server) = plain(&mut conn.stream)
                    && let Poll::Ready(Ok(sent @ 1..)) = Pin::new(server).poll_write(cx, &space.out)
                {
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
            Asked::Other => self.request_deadline = deadline,
            Asked::Sent(_) => self.direct = None,
            Asked::End => {}
        }
        Some(asked)
    }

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

    async fn go_on(&mut self, rest: &[u8], failure: Option<Failure>) -> Next {
        let habit = &self.habit;
        let head = habit
            .pattern
            .as_ref()
            .and_then(|pattern| parse_request(&Bytes::from(pattern.received(&habit.parts))).ok());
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

fn send(cx: &mut Context<'_>, client: &mut TcpStream, answer: &[u8]) -> Answered {
    match Pin::new(client).poll_write(cx, answer) {
        Poll::Ready(Ok(sent)) => Answered::Passed(answer[sent..].to_vec()),
        Poll::Ready(Err(_)) => Answered::ClientGone,
        Poll::Pending => Answered::Passed(answer.to_vec()),
    }
}
