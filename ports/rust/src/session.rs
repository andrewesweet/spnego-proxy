//! One client connection, from accept to close.

use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::AsyncWrite;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, WaitForCancellationFuture};

use crate::alarm::Alarm;
use crate::auth::queue::{Stamp, Tokens};
use crate::dial::{Conn, Dialer, Stream, Upstream, by};
use crate::error::ProxyError;
use crate::exchange::{
    Done, Failure, LINGER, Terms, exchange, final_head, relay_response, response_head,
    version_digits,
};
use crate::http::body::{Framing, FramingError, request_framing};
use crate::http::head::{
    Digits, REQUEST_HOP_BY_HOP, RequestError, RequestHead, Target, parse_outlined_request,
};
use crate::http::name;
use crate::http::wire::{Patience, Progress, ReadError, Source};
use crate::log;
use crate::net::{AllowList, ConnectPorts, Endpoint, NoProxy};
use crate::splice::Socket;
use crate::tunnel::{Activity, End, Left, Paused, Prefixed, Relay, Side, Tracked, committed};

mod short;
use short::Habit;

/// Everything the sessions share.
pub struct Config {
    pub upstream: Upstream,
    pub tokens: Tokens,
    pub pseudonym: String,
    pub dialer: Dialer,
    pub read_timeout: Option<Duration>,
    pub response_timeout: Option<Duration>,
    pub tunnel_setup_timeout: Option<Duration>,
    pub idle_timeout: Option<Duration>,
    pub connect_ports: ConnectPorts,
    pub allow_list: AllowList,
    pub noproxy: NoProxy,
    pub forwarded: bool,
    pub x_forwarded_for: bool,
}

/// Reads what the client still sends, for at most [`LINGER`].
///
/// The limit goes round the whole loop. A new timer for each read would never fire while data is
/// always ready: tokio makes such a task yield without looking at a timer it has just made.
pub(crate) async fn linger(client: &mut (impl AsyncRead + Unpin)) {
    let rest = async {
        let mut sink = [0; 1024];
        while let Ok(1..) = client.read(&mut sink).await {}
    };
    let _ = tokio::time::timeout(LINGER, rest).await;
}

/// Restart F on every successful write. Route refusal bodies through this
/// writer even when both ends are TCP, so a blocked splice cannot escape F.
struct Refusal<W> {
    inner: W,
    blocked: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<W> Refusal<W> {
    fn new(inner: W) -> Self {
        Self {
            inner,
            blocked: None,
        }
    }
}

impl<W> crate::splice::Socket for Refusal<W> {}

impl<W: AsyncWrite + Unpin> AsyncWrite for Refusal<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, data);
        if result.is_ready() {
            self.blocked = None;
        } else if self
            .blocked
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(LINGER)))
            .as_mut()
            .poll(cx)
            .is_ready()
        {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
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

pub(crate) async fn refuse_full(mut client: TcpStream) {
    let response = ProxyError::Full.response(false);
    if Refusal::new(&mut client)
        .write_all(response.as_bytes())
        .await
        .is_ok()
    {
        let _ = client.shutdown().await;
        linger(&mut client).await;
    }
}

/// What happens to the client connection after a request.
enum Next {
    Continue,
    ClientOnly,
    /// The connection now belongs to a tunnel to this server.
    Tunnel(Box<Conn>, Box<str>, Vec<u8>),
    /// The client has its answer, and no more will follow.
    Close,
    /// Close with a reset, as a clean end would make a broken-off response look complete.
    Reset,
    /// There is nothing left to say.
    Drop,
}

struct Session<'a, 's> {
    config: &'a Config,
    shutdown: &'a CancellationToken,
    /// Ends when shutdown begins. All waits for a request share it.
    stopping: Pin<&'a mut WaitForCancellationFuture<'s>>,
    alarm: Alarm,
    client: TcpStream,
    /// Bytes read ahead from the client.
    buf: BytesMut,
    client_addr: SocketAddr,
    /// The authenticated connection to the upstream proxy, once a request has needed it.
    upstream: Option<Conn>,
    stamp: Option<Stamp>,
    /// A connection to a target that bypasses the upstream. It only ever serves that target.
    direct: Option<(Endpoint, Conn)>,
    answered_before: bool,
    keep_on_error: bool,
    bypass: bool,
    connect: bool,
    /// Part of the current request may still be on its way from the client.
    unread: bool,
    /// What makes the next request of the same kind cheaper.
    habit: Habit,
    /// When the wait for the current request ends, if it began on the short way.
    read_until: Option<Instant>,
}

/// A client and a server that talk to each other through this proxy.
pub struct Tunnel {
    client: Option<Prefixed<Tracked<TcpStream>>>,
    server: Option<Prefixed<Stream>>,
    activity: Arc<Activity>,
    idle: Option<Duration>,
    relay: Relay,
}

/// Serves one client connection until it ends or becomes a tunnel, which the caller has to run.
pub async fn serve(
    client: TcpStream,
    client_addr: SocketAddr,
    config: Arc<Config>,
    shutdown: CancellationToken,
) -> Option<Box<Tunnel>> {
    // A dual-stack listener reports IPv4 clients in mapped form.
    let client_addr = SocketAddr::new(client_addr.ip().to_canonical(), client_addr.port());
    let tunnel = Box::pin(converse(client, client_addr, config, shutdown)).await;
    if tunnel.is_none() {
        log!(Debug, "stop processing request", "client_addr" => client_addr);
    }
    tunnel
}

/// Answers requests until the connection ends or becomes a tunnel.
async fn converse(
    client: TcpStream,
    client_addr: SocketAddr,
    config: Arc<Config>,
    shutdown: CancellationToken,
) -> Option<Box<Tunnel>> {
    log!(Debug, "new client", "client_addr" => client_addr);
    let stopping = pin!(shutdown.cancelled());
    let mut session = Session {
        config: &config,
        shutdown: &shutdown,
        stopping,
        alarm: Alarm::default(),
        client,
        buf: BytesMut::new(),
        client_addr,
        upstream: None,
        stamp: None,
        direct: None,
        answered_before: false,
        keep_on_error: false,
        bypass: false,
        connect: false,
        unread: false,
        habit: Habit::default(),
        read_until: None,
    };
    let end = if config.allow_list.allows(client_addr.ip()) {
        session.run().await
    } else {
        log!(Warn, "client IP not in allowlist", "client_addr" => client_addr);
        session.answer(ProxyError::ClientDenied, true).await
    };
    session.finish(end).await
}

impl Session<'_, '_> {
    async fn run(&mut self) -> Next {
        loop {
            self.keep_on_error = false;
            self.bypass = false;
            self.connect = false;
            if let Some(end) = self.short_way().await {
                return end;
            }
            let (head, framing) = match self.next_request().await {
                Ok(request) => request,
                Err(end) => return end,
            };
            // Shutdown may have begun while the request was being read.
            if self.shutdown.is_cancelled() {
                return Next::Drop;
            }
            let next = self.handle(head, framing).await;
            let (Next::Continue | Next::ClientOnly) = next else {
                return next;
            };
            self.answered_before = true;
        }
    }

    async fn finish(self, end: Next) -> Option<Box<Tunnel>> {
        let Self {
            mut client,
            buf,
            upstream,
            direct,
            ..
        } = self;
        drop((upstream, direct));
        match end {
            Next::Close => {
                if client.shutdown().await.is_ok() {
                    if self.connect || self.unread || buf.starts_with(b"CONNECT ") {
                        linger(&mut client).await;
                    } else {
                        // Ordinary HTTP keeps its short close, including at shutdown.
                        let _ =
                            tokio::time::timeout(Duration::from_secs(1), linger(&mut client)).await;
                    }
                }
            }
            Next::Reset => {
                let _ = client.set_zero_linger();
            }
            Next::Tunnel(server, target, answer) => {
                let upstream = (!self.bypass).then(|| Arc::clone(&self.config.upstream.address));
                let activity = server.activity();
                let client = Tracked::new(client, Side::Client, Arc::clone(&activity));
                committed(&client, &server.stream, &activity);
                return Some(Box::new(Tunnel {
                    client: Some(Prefixed::new(buf, client)),
                    server: Some(Prefixed::new(server.buf, server.stream)),
                    activity,
                    idle: self.config.idle_timeout,
                    relay: Relay::new(&answer, Some((self.client_addr, target, upstream))),
                }));
            }
            Next::ClientOnly | Next::Continue | Next::Drop => {}
        }
        None
    }

    /// Reads and checks the next request. The error says how to end the connection.
    async fn next_request(&mut self) -> Result<(RequestHead, Framing), Next> {
        let mut source = Source::new(&mut self.client, &mut self.buf);
        // One limit for the wait and the reading together.
        let limit = match self.read_until.take() {
            Some(end) => Some(end.saturating_duration_since(Instant::now())),
            None => self.config.read_timeout,
        };
        let read = async {
            match limit {
                None => source.request_head().await,
                Some(limit) => self
                    .alarm
                    .within(limit, source.request_head())
                    .await
                    .unwrap_or_else(|| Err(io::Error::from(io::ErrorKind::TimedOut).into())),
            }
        };
        let read = tokio::select! {
            biased;
            () = self.stopping.as_mut() => {
                log!(Debug, "shutdown, closing idle connection", "client_addr" => self.client_addr);
                return Err(Next::Drop);
            }
            read = read => read,
        };
        let raw = match read {
            Ok(raw) => raw,
            Err(error) => {
                let cause = match &error {
                    ReadError::Io(e)
                        if e.kind() == io::ErrorKind::TimedOut && !self.buf.is_empty() =>
                    {
                        ProxyError::RequestTimeout
                    }
                    ReadError::TooLarge { request_line: true } => ProxyError::UriTooLong,
                    ReadError::TooLarge {
                        request_line: false,
                    } => ProxyError::HeadersTooLarge,
                    ReadError::Closed | ReadError::Io(_) => {
                        log!(Debug, "client connection closed before request",
                            "error" => error.to_string(), "client_addr" => self.client_addr);
                        return Err(Next::Drop);
                    }
                    ReadError::CutShort if self.answered_before => return Err(Next::Close),
                    ReadError::CutShort | ReadError::BareLf => {
                        return Err(self
                            .refuse(&error.to_string(), !asks_for_head(&self.buf))
                            .await);
                    }
                };
                log!(Error, "failed to read request", "error" => error.to_string(),
                    "error_type" => cause.token(), "client_addr" => self.client_addr);
                let with_body = !asks_for_head(&self.buf);
                return Err(self.answer(cause, with_body).await);
            }
        };
        let outline = source.outline();
        self.connect = raw.starts_with(b"CONNECT ");
        let with_body = !asks_for_head(&raw);
        let head = match parse_outlined_request(&raw, outline) {
            Ok(head) => head,
            Err(error @ RequestError::PortlessConnect) => {
                log!(Warn, "CONNECT target has no port",
                    "error" => error.to_string(), "client_addr" => self.client_addr);
                return Err(self.answer(ProxyError::BadRequest, true).await);
            }
            Err(error) => return Err(self.refuse(&error.to_string(), with_body).await),
        };
        match request_framing(&head) {
            Ok(framing) => Ok((head, framing)),
            Err(error) => {
                if error == FramingError::Both {
                    let list = |name| {
                        let values: Vec<_> = head
                            .fields
                            .get_all(name)
                            .map(String::from_utf8_lossy)
                            .collect();
                        values.join(", ")
                    };
                    log!(Warn, "TE/CL conflict resolved",
                        "direction" => "request",
                        "action" => "rejected per RFC 9112 §6.1",
                        "transfer_encoding" => list(name::TRANSFER_ENCODING),
                        "content_length" => list(name::CONTENT_LENGTH));
                }
                Err(self.refuse(&error.to_string(), with_body).await)
            }
        }
    }

    /// Answers a request that makes no sense, or a first one that did not arrive.
    async fn refuse(&mut self, error: &str, with_body: bool) -> Next {
        log!(Error, "failed to read request",
            "error" => error,
            "error_type" => ProxyError::BadRequest.token(),
            "client_addr" => self.client_addr);
        self.answer(ProxyError::BadRequest, with_body).await
    }

    /// Only a complete, persistent request can be followed by another after a local error.
    async fn answer(&mut self, error: ProxyError, with_body: bool) -> Next {
        let keep = self.keep_on_error && !self.shutdown.is_cancelled();
        let response = error.render(with_body, keep, self.bypass);
        match Refusal::new(&mut self.client)
            .write_all(response.as_bytes())
            .await
        {
            Ok(()) if keep => Next::Continue,
            Ok(()) => Next::Close,
            _ => Next::Drop,
        }
    }

    async fn handle(&mut self, mut head: RequestHead, framing: Framing) -> Next {
        let with_body = !head.is("HEAD");
        self.unread = !matches!(framing, Framing::None | Framing::Length(0));
        self.keep_on_error = !head.is_connect() && !head.closes() && !self.unread;
        if let Err(error) = self.check(&head) {
            return self.answer(error, with_body).await;
        }
        match max_forwards(&mut head) {
            Hops::Exhausted => {
                log!(Debug, "Max-Forwards: 0, responding locally",
                    "method" => head.method_str(), "client_addr" => self.client_addr);
                let answer = local_answer(&head);
                return match self.client.write_all(&answer).await {
                    Ok(()) => Next::Close,
                    Err(_) => Next::Drop,
                };
            }
            Hops::Forward => {}
        }
        let bypass = self.config.noproxy.matching(&head.authority.host);
        self.bypass = bypass.is_some();
        if let Some(pattern) = bypass {
            log!(Debug, "noproxy bypass",
                "host" => head.authority.as_str(), "pattern" => pattern,
                "method" => head.method_str(), "client_addr" => self.client_addr);
        }
        match (bypass.is_some(), head.is_connect()) {
            (true, true) => self.tunnel_direct(&head).await,
            (true, false) => self.forward_direct(head, framing).await,
            (false, true) => self.tunnel_upstream(head).await,
            (false, false) => self.forward_upstream(head, framing).await,
        }
    }

    /// The checks that need no other server. The loop check looks at the fields as received, so
    /// that `Connection: Via` cannot hide a loop.
    fn check(&self, head: &RequestHead) -> Result<(), ProxyError> {
        let pseudonym = &self.config.pseudonym;
        let seen = head
            .fields
            .get_all(name::VIA)
            .map(String::from_utf8_lossy)
            .find(|via| via.contains(pseudonym.as_str()));
        if let Some(via) = seen {
            log!(Warn, "proxy loop detected",
                "via" => via, "pseudonym" => pseudonym, "client_addr" => self.client_addr,
                "method" => head.method_str(), "host" => head.authority.as_str());
            return Err(ProxyError::LoopDetected);
        }
        if head.is_connect() {
            let port = head.authority.port.unwrap_or_default();
            if !self.config.connect_ports.allows(port) {
                log!(Warn, "CONNECT port not allowed",
                    "host" => head.authority.as_str(), "port" => port.to_string(),
                    "client_addr" => self.client_addr);
                return Err(ProxyError::ForbiddenPort);
            }
        }
        Ok(())
    }

    /// Logs in and connects to the upstream proxy. Returns the token to send, or the answer for
    /// the client.
    async fn dial_upstream(
        &self,
        head: &RequestHead,
        retry: Option<Stamp>,
        deadline: Option<Instant>,
    ) -> Result<(Conn, String, Stamp), ProxyError> {
        let issue = self.config.tokens.issue(retry);
        let (token, stamp) = setup(deadline, "proxy_internal_error", issue)
            .await?
            .map_err(|error| {
                let answer = ProxyError::from(&error);
                log!(Error, "failed to get SPNEGO token",
                "error" => error.to_string(), "error_type" => answer.token(),
                "client_addr" => self.client_addr, "upstream_addr" => &*self.config.upstream.address,
                "method" => head.method_str(), "host" => head.authority.as_str());
                if retry.is_some() {
                    ProxyError::AuthenticationRejected
                } else {
                    answer
                }
            })?;
        let conn = self
            .config
            .dialer
            .upstream(&self.config.upstream, deadline)
            .await
            .map_err(|(answer, error)| {
                log!(Error, "failed to connect to proxy",
                    "error" => error.to_string(), "error_type" => answer.token(),
                    "client_addr" => self.client_addr,
                    "upstream_addr" => &*self.config.upstream.address);
                answer
            })?;
        Ok((conn, token, stamp))
    }

    async fn dial_direct(
        &self,
        target: &Endpoint,
        path: &str,
        deadline: Option<Instant>,
    ) -> Result<Conn, ProxyError> {
        let dial = self.config.dialer.direct(target, deadline);
        dial.await.map_err(|(answer, error)| {
            let message = if answer == ProxyError::ConnectionTimeout {
                "noproxy direct dial timeout"
            } else {
                "noproxy direct dial failed"
            };
            log!(Error, message,
                "error" => error.to_string(), "error_type" => answer.token(),
                "target" => target.to_string(), "client_addr" => self.client_addr, "path" => path);
            answer
        })
    }

    async fn forward_upstream(&mut self, mut head: RequestHead, mut framing: Framing) -> Next {
        // A direct connection is bound to its own target and ends when the client moves on.
        self.direct = None;
        let with_body = !head.is("HEAD");
        let closing = head.closes();
        self.prepare(&mut head, framing);
        self.add_forwarding_fields(&mut head);
        // A retained upstream is already authenticated. If its first write
        // fails before accepting anything, the request (including its body)
        // is still untouched and can start afresh. Never replay a partial write.
        self.stamp = None;
        let reused = if let Some(mut conn) = self.upstream.take().and_then(Conn::if_quiet) {
            let mut request = head.to_bytes(true);
            let len = request.len();
            // What has already come of the body goes out with the head.
            let expects_continue = head.fields.list_has(name::EXPECT, "100-continue");
            if let (Framing::Length(length), false) = (framing, expects_continue) {
                let length = usize::try_from(length).unwrap_or(usize::MAX);
                request.extend_from_slice(&self.buf[..length.min(self.buf.len())]);
            }
            match conn.stream.write(&request).await {
                Ok(sent @ 1..) => {
                    request.truncate(len);
                    if let Framing::Length(left) = &mut framing {
                        let body = sent.saturating_sub(len);
                        self.buf.advance(body);
                        *left -= body as u64;
                    }
                    if framing == Framing::None && !closing {
                        self.learn(&head, &request);
                    }
                    Some((conn, request, sent.min(len)))
                }
                _ => None,
            }
        } else {
            None
        };
        let (mut conn, request, sent) = match reused {
            Some(parts) => parts,
            None => match self.dial_upstream(&head, None, None).await {
                Ok((conn, token, stamp)) => {
                    self.stamp = Some(stamp);
                    head.fields
                        .push(name::PROXY_AUTHORIZATION, format_args!("Negotiate {token}"));
                    (conn, head.to_bytes(true), 0)
                }
                Err(error) => return self.answer(error, with_body).await,
            },
        };
        log!(Debug, "proxy request",
            "method" => head.method_str(), "host" => head.authority.as_str(),
            "proto" => head.version.as_str(), "client_addr" => self.client_addr,
            "upstream_addr" => &*self.config.upstream.address);
        let next = self
            .run_exchange(&mut conn, &head, framing, closing, true, &request[sent..])
            .await;
        if matches!(next, Next::Continue) {
            self.upstream = Some(conn);
        }
        next
    }

    async fn forward_direct(&mut self, mut head: RequestHead, framing: Framing) -> Next {
        let with_body = !head.is("HEAD");
        if !matches!(&head.target, Target::Resource { scheme, .. } if **scheme == *b"http") {
            log!(Warn, "noproxy target needs a scheme other than http",
                "host" => head.authority.as_str(), "client_addr" => self.client_addr);
            self.keep_on_error = false;
            return self.answer(ProxyError::BadRequest, with_body).await;
        }
        let target = head.authority.endpoint(80);
        let closing = head.closes();
        self.prepare(&mut head, framing);
        let kept = self.direct.take().filter(|(bound, _)| *bound == target);
        let mut conn = match kept.and_then(|(_, conn)| conn.if_quiet()) {
            Some(conn) => conn,
            None => match self.dial_direct(&target, "HTTP", None).await {
                Ok(conn) => conn,
                Err(error) => return self.answer(error, with_body).await,
            },
        };
        let next = self
            .run_exchange(
                &mut conn,
                &head,
                framing,
                closing,
                false,
                &head.to_bytes(false),
            )
            .await;
        if matches!(next, Next::Continue) {
            self.direct = Some((target, conn));
        }
        next
    }

    /// Replaces the fields that belong to the client's connection with this proxy's own.
    fn prepare(&self, head: &mut RequestHead, framing: Framing) {
        head.fields.remove_hop_by_hop(REQUEST_HOP_BY_HOP);
        let pseudonym = self.config.pseudonym.as_bytes();
        let version = version_digits(head.version);
        head.fields
            .push_parts(name::VIA, &[version, b" ", pseudonym]);
        match framing {
            Framing::Length(length) => {
                let length = Digits::new(length);
                head.fields
                    .push_parts(name::CONTENT_LENGTH, &[length.as_bytes()]);
            }
            Framing::Chunked => head
                .fields
                .push_parts(name::TRANSFER_ENCODING, &[b"chunked"]),
            Framing::None | Framing::UntilClose => {}
        }
    }

    fn add_forwarding_fields(&self, head: &mut RequestHead) {
        if self.config.forwarded {
            head.fields.push(
                name::FORWARDED,
                format_args!("for=_{};proto=http", crate::random::hex()),
            );
        }
        if self.config.x_forwarded_for {
            head.fields
                .push(name::X_FORWARDED_FOR, self.client_addr.ip());
            for (name, value) in [
                (name::X_FORWARDED_PROTO, "http"),
                (name::X_FORWARDED_HOST, head.authority.as_str()),
            ] {
                head.fields.set(name, value);
            }
        }
    }

    async fn run_exchange(
        &mut self,
        conn: &mut Conn,
        head: &RequestHead,
        framing: Framing,
        closing: bool,
        through_upstream: bool,
        request: &[u8],
    ) -> Next {
        let terms = Terms {
            method: &head.method,
            client: head.version,
            expects_continue: head.fields.list_has(name::EXPECT, "100-continue"),
            closing,
            authenticated: through_upstream,
            pseudonym: &self.config.pseudonym,
            response_timeout: self.config.response_timeout,
            shutdown: self.shutdown,
        };
        let result = exchange(
            (&mut self.client, &mut self.buf),
            (&mut conn.stream, &mut conn.buf),
            request,
            framing,
            &terms,
            &mut self.alarm,
        )
        .await;
        self.unread &= !matches!(
            result,
            Ok(Done::Reusable | Done::Closing) | Err(Failure::Reusable(..))
        );
        match result {
            Ok(Done::Reusable) => Next::Continue,
            Ok(Done::Closing | Done::Unread) => Next::Close,
            Err(failure) => self.failed(failure, head).await,
        }
    }

    /// The same for an exchange on a connection that could have been kept.
    async fn failed(&mut self, failure: Failure, head: &RequestHead) -> Next {
        self.keep_on_error = matches!(failure, Failure::Reusable(..));
        match self.fail(failure, head).await {
            Next::Continue => Next::ClientOnly,
            end => end,
        }
    }

    /// Ends a failed exchange in the way the client can best understand.
    async fn fail(&mut self, failure: Failure, head: &RequestHead) -> Next {
        match failure {
            Failure::Reusable(answer, error) | Failure::Answer(answer, error) => {
                if answer == ProxyError::AuthenticationRejected
                    && !head.is_connect()
                    && let Some(stamp) = self.stamp.take()
                {
                    self.config.tokens.rejected(stamp);
                }
                self.log_failed_answer(answer, &error, head);
                self.answer(answer, !head.is("HEAD")).await
            }
            Failure::CutShort(error) => {
                log!(Error, "forward error", "error" => error, "client_addr" => self.client_addr,
                    "host" => head.authority.as_str());
                Next::Reset
            }
            Failure::ClientGone(error) => {
                log!(Debug, "forward closed", "error" => error, "client_addr" => self.client_addr,
                    "host" => head.authority.as_str());
                Next::Drop
            }
        }
    }

    fn log_failed_answer(&self, answer: ProxyError, error: &str, head: &RequestHead) {
        let server = if self.config.noproxy.matching(&head.authority.host).is_some() {
            head.authority.as_str()
        } else {
            &self.config.upstream.address
        };
        // `log!` takes the level as a name, so each level needs its own call.
        macro_rules! event {
            ($level:ident, $message:literal) => {
                log!($level, $message,
                    "error" => error, "error_type" => answer.token(),
                    "client_addr" => self.client_addr, "upstream_addr" => server,
                    "method" => head.method_str(), "host" => head.authority.as_str())
            };
        }
        match answer {
            ProxyError::InvalidContentLength => {
                event!(Error, "invalid Content-Length in upstream response");
            }
            ProxyError::MalformedResponseHeader => {
                event!(Error, "malformed upstream response header");
            }
            ProxyError::UnparseableResponse => event!(Warn, "unparseable upstream response"),
            ProxyError::AuthenticationRejected => {
                event!(Error, "upstream proxy rejected authentication");
            }
            ProxyError::ResponseTimeout => event!(Error, "timed out waiting for a response"),
            ProxyError::BadRequest => event!(Warn, "malformed request body"),
            _ => event!(Error, "connection lost while relaying the request"),
        }
    }

    async fn tunnel_upstream(&mut self, mut head: RequestHead) -> Next {
        // A tunnel takes over its connection, so it always gets a new one with its own token.
        (self.upstream, self.direct) = (None, None);
        self.prepare(&mut head, Framing::None);
        self.add_forwarding_fields(&mut head);
        let deadline = self
            .config
            .tunnel_setup_timeout
            .map(|limit| Instant::now() + limit);
        let mut retry = None;
        loop {
            let dial = self.dial_upstream(&head, retry, deadline);
            let result = tokio::select! {
                biased;
                _ = self.client.ready(tokio::io::Interest::ERROR) => return Next::Drop,
                result = dial => result,
            };
            let (mut conn, token, stamp) = match result {
                Ok(parts) => parts,
                Err(error) => return self.answer(error, true).await,
            };
            conn.count();
            head.fields
                .set(name::PROXY_AUTHORIZATION, format_args!("Negotiate {token}"));
            match self.connect_upstream(&mut conn, &head, deadline).await {
                Ok(Some(answer)) => return self.open_tunnel(conn, answer, &head),
                Ok(None) => return Next::Close,
                Err(Failure::Answer(ProxyError::AuthenticationRejected, _)) if retry.is_none() => {
                    log!(Info, "upstream challenged CONNECT, retrying", "client_addr" => self.client_addr);
                    retry = Some(stamp);
                }
                Err(failure) => return self.fail(failure, &head).await,
            }
        }
    }

    /// Asks the upstream for a tunnel. A refusal is relayed, and returns `None`.
    async fn connect_upstream(
        &mut self,
        conn: &mut Conn,
        head: &RequestHead,
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>, Failure> {
        let (watch, mut client) = self.client.split();
        let talk = async {
            let setup_failed = |error| Failure::Answer(error, "tunnel setup timed out".into());
            setup(deadline, "connection_write_timeout", async {
                conn.stream.write_all(&head.to_bytes(true)).await?;
                conn.stream.flush().await
            })
            .await
            .map_err(setup_failed)?
            .map_err(|e| {
                Failure::Answer(
                    crate::error::tls_error(&e).unwrap_or(ProxyError::ConnectionTerminated),
                    e.to_string(),
                )
            })?;
            let patience = Patience::new(self.config.response_timeout);
            patience.set(Progress::Sent(Instant::now()));
            let mut source =
                Source::with_patience(&mut conn.stream, &mut conn.buf, &patience, &mut self.alarm);
            let terms = Terms {
                method: &head.method,
                client: head.version,
                expects_continue: head.fields.list_has(name::EXPECT, "100-continue"),
                closing: true,
                authenticated: true,
                pseudonym: &self.config.pseudonym,
                response_timeout: self.config.response_timeout,
                shutdown: self.shutdown,
            };
            let answer = final_head(&mut source, &mut client, &patience, &terms);
            let response = match setup(deadline, "http_response_timeout", answer).await {
                Ok(response) => response?,
                // Both limits may have passed before this task got its turn. The first one counts.
                Err(_) if patience.ran_out_before(deadline) => {
                    return Err(Failure::Answer(
                        ProxyError::ResponseTimeout,
                        "timed out".into(),
                    ));
                }
                Err(error) => return Err(setup_failed(error)),
            };
            if (200..300).contains(&response.status) {
                // Queue the complete head ahead of any tunnel bytes already read.
                let mut answer = Vec::new();
                response_head(response, None, false, &terms, &mut answer);
                return Ok(Some(answer));
            }
            log!(Debug, "upstream rejected CONNECT",
            "status" => response.status, "client_addr" => self.client_addr);
            // An incomplete close-delimited refusal must not look complete at D.
            let socket = socket2::SockRef::from(watch.as_ref());
            let _ = socket.set_linger(Some(Duration::ZERO));
            let result = relay_response(
                response,
                &mut source,
                &mut Refusal::new(&mut client),
                &patience,
                &terms,
            )
            .await;
            if result.is_ok() || matches!(result, Err(Failure::Answer(..))) {
                let _ = socket.set_linger(None);
            }
            result?;
            Ok(None)
        };
        tokio::select! {
            biased;
            _ = watch.as_ref().ready(tokio::io::Interest::ERROR) => Err(Failure::ClientGone("client aborted".into())),
            result = talk => result,
        }
    }

    async fn tunnel_direct(&mut self, head: &RequestHead) -> Next {
        let target = head.authority.endpoint(443);
        (self.upstream, self.direct) = (None, None);
        let deadline = self
            .config
            .tunnel_setup_timeout
            .map(|limit| Instant::now() + limit);
        let result = tokio::select! {
            biased;
            _ = self.client.ready(tokio::io::Interest::ERROR) => return Next::Drop,
            result = self.dial_direct(&target, "CONNECT", deadline) => result,
        };
        match result {
            Ok(mut conn) => {
                conn.count();
                let pseudonym = &self.config.pseudonym;
                let answer = format!("HTTP/1.1 200 OK\r\nVia: 1.1 {pseudonym}\r\n\r\n");
                self.open_tunnel(conn, answer.into_bytes(), head)
            }
            Err(error) => self.answer(error, true).await,
        }
    }

    /// Tells the client the tunnel is there.
    fn open_tunnel(&self, conn: Conn, answer: Vec<u8>, head: &RequestHead) -> Next {
        log!(Debug, "CONNECT tunnel established",
            "client_addr" => self.client_addr, "target" => head.authority.as_str());
        Next::Tunnel(Box::new(conn), head.authority.as_str().into(), answer)
    }
}

impl Tunnel {
    /// Relays until the tunnel ends.
    ///
    /// Thousands of these may be open and idle. So the future has room for little more than its timer.
    /// Returns the tunnel if it can rest and has been quiet for `rest`.
    pub async fn run(mut self: Box<Self>, rest: Option<Duration>) -> Option<Box<Self>> {
        let plain = |server: &Prefixed<Stream>| matches!(server.get(), Stream::Plain(_));
        let rest = rest.filter(|_| self.server.as_ref().is_some_and(plain));
        let end = self
            .relay
            .run(
                &mut self.client,
                &mut self.server,
                &self.activity,
                self.idle,
                rest,
            )
            .await;
        if matches!(end, End::Quiet) {
            return Some(self);
        }
        let (from, to, _) = self.relay.names()?;
        match end {
            End::Finished => log!(Debug, "forward done", "from" => from, "to" => to),
            End::Idle => {
                log!(Debug, "tunnel closed after idle timeout", "from" => from, "to" => to);
            }
            End::Failed(error) => {
                log!(Debug, "forward closed",
                    "error" => error.to_string(), "from" => from, "to" => to);
            }
            End::Quiet => {}
        }
        log!(Debug, "stop processing request", "client_addr" => from);
        None
    }

    /// The sockets, if nothing but the kernel keeps bytes of this tunnel.
    pub(crate) fn sockets(&self) -> Option<[RawFd; 2]> {
        let (client, server) = (self.client.as_ref()?, self.server.as_ref()?);
        Some([client.socket()?.as_raw_fd(), server.socket()?.as_raw_fd()])
    }

    /// Takes a quiet tunnel away from tokio. Only for one that has [`Tunnel::sockets`].
    pub(crate) fn rest(self: Box<Self>) -> io::Result<Resting> {
        let (Some(client), Some(server)) = (self.client, self.server) else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        let Stream::Plain(server) = server.into_inner() else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        Ok(Resting {
            client: client.into_inner().into_inner().into_std()?,
            server: server.into_inner().into_std()?,
            last: self.activity.last(),
            idle: self.idle,
            messages: 0,
            relay: self.relay.pause(),
        })
    }
}

/// A tunnel without a task. The kernel has all of its bytes.
pub(crate) struct Resting {
    client: std::net::TcpStream,
    server: std::net::TcpStream,
    last: Instant,
    idle: Option<Duration>,
    /// How many messages it has passed on without a pause.
    messages: u8,
    relay: Paused,
}

/// A tunnel that passes on more messages than this without a pause does better with a task.
const FEW: u8 = 8;

impl Resting {
    #[cfg(test)]
    pub(crate) fn new(client: TcpStream, server: TcpStream, idle: Option<Duration>) -> Self {
        committed(&client, &server, &Activity::new());
        Self {
            client: client.into_std().unwrap(),
            server: server.into_std().unwrap(),
            last: Instant::now(),
            idle,
            messages: 0,
            relay: Relay::new(&[], None).pause(),
        }
    }

    pub(crate) fn sockets(&self) -> [RawFd; 2] {
        [self.client.as_raw_fd(), self.server.as_raw_fd()]
    }

    /// When the last byte came.
    pub(crate) fn last(&self) -> Instant {
        self.last
    }

    /// When the idle limit ends.
    pub(crate) fn due(&self) -> Option<Instant> {
        self.idle.map(|idle| self.last + idle)
    }

    /// Passes on what came from `side`. Returns what is left to do if the tunnel has to run. After a
    /// pause of `quiet` it may pass on a few messages again.
    pub(crate) fn pass(&mut self, side: Side, quiet: Duration) -> Option<Left> {
        let (from, to) = match side {
            Side::Client => (&self.client, &self.server),
            Side::Server => (&self.server, &self.client),
        };
        let (count, left) = self.relay.pass(side, from, to);
        // An end is no progress, and sets no clock back.
        if count > 0 {
            let before = std::mem::replace(&mut self.last, Instant::now());
            if self.last - before >= quiet {
                self.messages = 0;
            }
            self.messages += 1;
        }
        left.or_else(|| (self.messages > FEW).then(Left::default))
    }

    /// `left` is what it could not do at rest.
    pub(crate) fn wake(self, left: Left) -> io::Result<Box<Tunnel>> {
        // First, so that a tunnel whose sockets fail still writes its last record.
        let mut relay = Relay::resume(self.relay);
        let activity = Arc::new(Activity::resumed(self.last));
        relay.finish(left, &activity);
        let track = |socket, side| {
            let stream = TcpStream::from_std(socket)?;
            io::Result::Ok(Tracked::new(stream, side, Arc::clone(&activity)))
        };
        let client = track(self.client, Side::Client)?;
        let server = Stream::Plain(track(self.server, Side::Server)?);
        Ok(Box::new(Tunnel {
            client: Some(Prefixed::new(BytesMut::new(), client)),
            server: Some(Prefixed::new(BytesMut::new(), server)),
            activity,
            idle: self.idle,
            relay,
        }))
    }
}

/// Whether the answer must have no body (RFC 9110 §9.3.2). Also right for a head that is refused.
fn asks_for_head(request: &[u8]) -> bool {
    request.starts_with(b"HEAD ")
}

async fn setup<T>(
    deadline: Option<Instant>,
    stage: &'static str,
    work: impl Future<Output = T>,
) -> Result<T, ProxyError> {
    let Some(at) = deadline else {
        return Ok(work.await);
    };
    by(at, work).await.ok_or(ProxyError::SetupTimeout(stage))
}

enum Hops {
    Forward,
    Exhausted,
}

/// Applies Max-Forwards to TRACE and OPTIONS (RFC 9110 §7.6.2). Other methods keep it as it is,
/// and so does a value that is not a number.
fn max_forwards(head: &mut RequestHead) -> Hops {
    if !head.is("TRACE") && !head.is("OPTIONS") {
        return Hops::Forward;
    }
    let left = head
        .fields
        .get_all(name::MAX_FORWARDS)
        .next()
        .and_then(|value| std::str::from_utf8(value).ok()?.parse::<i64>().ok());
    match left {
        None => Hops::Forward,
        Some(..=0) => Hops::Exhausted,
        Some(left) => {
            head.fields.set(name::MAX_FORWARDS, left - 1);
            Hops::Forward
        }
    }
}

/// The answer to a request that may go no further.
fn local_answer(head: &RequestHead) -> Vec<u8> {
    if head.is("TRACE") {
        let echo = head.trace_echo();
        let mut out = format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: message/http\r\nContent-Length: {}\r\n\r\n", echo.len()).into_bytes();
        out.extend(echo);
        return out;
    }
    b"HTTP/1.1 200 OK\r\nAllow: GET, HEAD, POST, PUT, DELETE, PATCH, OPTIONS, TRACE, CONNECT\r\n\
      Connection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 0\r\n\r\n"
        .to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size_of_output<A, B, F>(_: fn(A, B) -> F) -> usize {
        size_of::<F>()
    }

    /// Thousands of tunnels may be open and idle, and each one keeps this much for its life.
    #[test]
    fn a_tunnel_needs_little_memory() {
        let size = size_of_output(Tunnel::run);
        assert!(size <= 480, "{size} bytes for the future");
        let size = size_of::<Tunnel>();
        // glibc takes 480 for it, with its own 8.
        assert!(size <= 472, "{size} bytes for the tunnel");
    }

    #[tokio::test]
    async fn a_client_that_never_stops_sending_is_cut_off() {
        tokio::time::timeout(LINGER * 5, linger(&mut tokio::io::repeat(b'x')))
            .await
            .expect("lingering ends");
    }
}
