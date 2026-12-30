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
use crate::http::plain::{Answers, Pattern};
use crate::log;

const READ_SIZE: usize = 16 * 1024;
const MOST_UNUSED_PATTERNS: u8 = 8;

struct Space {
    read: Box<[u8]>,
    out: Vec<u8>,
    answers: Answers,
}

thread_local! {
    static SPACE: RefCell<Space> = RefCell::new(Space {
        read: vec![0; READ_SIZE].into(),
        out: Vec::with_capacity(READ_SIZE + 1024),
        answers: Answers::default(),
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
    Other(Option<Instant>),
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

    /// Leaves a request that does not fit to the general way, with the end of its time if that runs.
    pub(super) async fn short_way(&mut self) -> Result<Option<Instant>, Next> {
        loop {
            if self.habit.pattern.is_none() || !self.buf.is_empty() {
                return Ok(None);
            }
            let rest = match self.ask().await {
                Asked::Sent(rest) => rest,
                Asked::Other(deadline) => return Ok(deadline),
                Asked::End => return Err(Next::Drop),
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
                        return Err(Next::Drop);
                    }
                    continue;
                }
                Answered::ClientGone => return Err(Next::Drop),
                Answered::Other => None,
                Answered::Failed(error, cause) => Some(Failure::Reusable(error, cause.to_string())),
            };
            return match self.go_on(&rest, failure).await {
                Next::Continue => continue,
                Next::ClientOnly => {
                    self.keep_on_error = false;
                    Ok(None)
                }
                end => Err(end),
            };
        }
    }

    async fn ask(&mut self) -> Asked {
        let Habit { pattern, parts, .. } = &mut self.habit;
        let (Some(conn), Some(pattern)) = (&mut self.upstream, pattern) else {
            return Asked::Other(None);
        };
        if !matches!(conn.stream, Stream::Plain(_)) || !conn.buf.is_empty() {
            return Asked::Other(None);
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
                Poll::Ready(Asked::Other(deadline))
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
        if let Asked::Sent(_) = asked {
            self.direct = None;
        }
        asked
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
                let pseudonym = &self.config.pseudonym;
                let (answers, out) = (&mut space.answers, &mut space.out);
                if self.shutdown.is_cancelled()
                    || !answers.pass(received, pseudonym, http_date, out)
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

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::pin::pin;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use bytes::BytesMut;
    use socket2::SockRef;
    use tokio::io::AsyncReadExt;
    use tokio::net::{TcpListener, TcpSocket};
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::alarm::Alarm;
    use crate::auth::queue;
    use crate::auth::{AuthError, TokenSource};
    use crate::dial::{Dialer, Upstream};
    use crate::net::{AllowList, ConnectPorts, NoProxy};
    use crate::session::Config;
    use crate::tunnel::{Activity, Side, Tracked};

    struct NoTokens;

    impl TokenSource for NoTokens {
        fn token(&mut self) -> Result<String, AuthError> {
            Err(AuthError::Other("a second connection was wanted".into()))
        }
    }

    /// A connection that takes less than 4 KiB while nobody reads from it.
    async fn narrow() -> (TcpStream, TcpStream) {
        let listener = TcpSocket::new_v4().unwrap();
        listener.set_recv_buffer_size(1).unwrap();
        listener.bind(([127, 0, 0, 1], 0).into()).unwrap();
        let listener = listener.listen(1).unwrap();
        let near = TcpStream::connect(listener.local_addr().unwrap()).await;
        let near = near.unwrap();
        SockRef::from(&near).set_send_buffer_size(1).unwrap();
        (near, listener.accept().await.unwrap().0)
    }

    fn config() -> Config {
        Config {
            upstream: Upstream {
                address: "127.0.0.1:9".into(),
                tls: None,
            },
            tokens: queue::start(|| NoTokens).0,
            pseudonym: "test".into(),
            dialer: Dialer {
                timeout: None,
                keepalive: None,
            },
            read_timeout: None,
            response_timeout: None,
            tunnel_setup_timeout: None,
            idle_timeout: None,
            connect_ports: ConnectPorts::parse("*").unwrap(),
            allow_list: AllowList::parse("").unwrap(),
            noproxy: NoProxy::parse(""),
            forwarded: false,
            x_forwarded_for: false,
            waiting: AtomicUsize::new(0),
        }
    }

    #[tokio::test]
    async fn a_request_that_went_out_in_part_is_finished_and_never_repeated() {
        let (probe, _far) = narrow().await;
        let sent = probe.into_std().unwrap().write(&[0; 4096]).unwrap();
        assert!(sent < 4096, "all of it went out at once");

        let (server, mut far_server) = narrow().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (client, accepted) = tokio::join!(TcpStream::connect(address), listener.accept());
        let (mut client, (near, client_addr)) = (client.unwrap(), accepted.unwrap());
        let (config, shutdown) = (config(), CancellationToken::new());
        let activity = Arc::new(Activity::new());
        let mut session = Session {
            config: &config,
            shutdown: &shutdown,
            stopping: pin!(shutdown.cancelled()),
            alarm: Alarm::default(),
            client: near,
            buf: BytesMut::new(),
            client_addr,
            upstream: Some(Conn {
                stream: Stream::Plain(Tracked::new(server, Side::Server, activity)),
                buf: BytesMut::new(),
            }),
            stamp: None,
            direct: None,
            answered_before: false,
            keep_on_error: false,
            bypass: false,
            connect: false,
            unread: false,
            habit: Habit::default(),
        };

        let long = "x".repeat(8000);
        // The first is too long for a pattern, the second makes one, and the third uses it.
        let paths = [&long, "short", &long];
        let talk = async {
            for path in paths {
                let request = format!("GET http://a.test/{path} HTTP/1.1\r\nHost: a.test\r\n\r\n");
                client.write_all(request.as_bytes()).await.unwrap();
                let expected = request.replace("\r\n\r\n", "\r\nVia: 1.1 test\r\n\r\n");
                let mut received = vec![0; expected.len()];
                far_server.read_exact(&mut received).await.unwrap();
                assert_eq!(
                    received.escape_ascii().to_string(),
                    expected.escape_default().to_string()
                );
                let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                far_server.write_all(answer).await.unwrap();
                let mut answer = [0; 512];
                let count = client.read(&mut answer).await.unwrap();
                assert!(answer[..count].starts_with(b"HTTP/1.1 200 OK\r\n"));
            }
            client.shutdown().await.unwrap();
        };
        let both = async { tokio::join!(session.run(), talk) };
        let (end, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), both)
            .await
            .expect("every request arrives whole");
        assert!(matches!(end, Next::Drop));
        assert!(session.habit.pattern.is_some() && session.habit.unused_patterns == 0);
    }
}
