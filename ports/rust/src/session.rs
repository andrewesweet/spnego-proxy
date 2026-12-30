use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, RawFd};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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
use crate::tunnel::{Activity, End, Left, Paused, Prefixed, Relay, Side, Tracked, Whole};

mod short;
use short::Habit;

const PLAIN_LINGER: Duration = Duration::from_secs(1);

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
    /// Clients that wait for a place.
    pub waiting: AtomicUsize,
}

/// Reads what the client still sends, for at most `LINGER`. One timer wraps the whole loop: tokio
/// yields a ready task without checking a timer it has just made.
pub(crate) async fn linger(client: &mut (impl AsyncRead + Unpin)) {
    let rest = async {
        let mut sink = [0; 1024];
        while let Ok(1..) = client.read(&mut sink).await {}
    };
    let _ = tokio::time::timeout(LINGER, rest).await;
}

/// Restart F on every successful write. Route refusal bodies through this writer even when both
/// ends are TCP, so a blocked splice cannot escape F.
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

enum Next {
    Continue,
    ClientOnly,
    Tunnel(Box<Conn>, Box<str>, Vec<u8>),
    Close,
    Reset,
    Drop,
}

struct Session<'a, 's> {
    config: &'a Config,
    shutdown: &'a CancellationToken,
    stopping: Pin<&'a mut WaitForCancellationFuture<'s>>,
    alarm: Alarm,
    client: TcpStream,
    buf: BytesMut,
    client_addr: SocketAddr,
    upstream: Option<Conn>,
    stamp: Option<Stamp>,
    direct: Option<(Endpoint, Conn)>,
    answered_before: bool,
    keep_on_error: bool,
    bypass: bool,
    connect: bool,
    unread: bool,
    habit: Habit,
}

pub struct Tunnel {
    client: Whole<Prefixed<Tracked<TcpStream>>>,
    server: Whole<Prefixed<Stream>>,
    activity: Arc<Activity>,
    idle: Option<Duration>,
    relay: Relay,
}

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
            let deadline = match self.short_way().await {
                Ok(deadline) => deadline,
                Err(end) => return end,
            };
            let (head, framing) = match self.next_request(deadline).await {
                Ok(request) => request,
                Err(end) => return end,
            };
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
                        let _ = tokio::time::timeout(PLAIN_LINGER, linger(&mut client)).await;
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
                let peer = Some((self.client_addr, target, upstream));
                let relay = Relay::commit(&activity, &answer, peer);
                return Some(Box::new(Tunnel {
                    client: Whole::new(Prefixed::new(buf, client)),
                    server: Whole::new(Prefixed::new(server.buf, server.stream)),
                    activity,
                    idle: self.config.idle_timeout,
                    relay,
                }));
            }
            Next::ClientOnly | Next::Continue | Next::Drop => {}
        }
        None
    }

    async fn next_request(
        &mut self,
        deadline: Option<Instant>,
    ) -> Result<(RequestHead, Framing), Next> {
        let mut source = Source::new(&mut self.client, &mut self.buf);
        let limit = match deadline {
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

    async fn refuse(&mut self, error: &str, with_body: bool) -> Next {
        log!(Error, "failed to read request",
            "error" => error,
            "error_type" => ProxyError::BadRequest.token(),
            "client_addr" => self.client_addr);
        self.answer(ProxyError::BadRequest, with_body).await
    }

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

    /// The loop check looks at the fields as received, so Connection: Via cannot hide a loop.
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
        self.direct = None;
        let with_body = !head.is("HEAD");
        let closing = head.closes();
        self.prepare(&mut head, framing);
        self.add_forwarding_fields(&mut head);
        self.stamp = None;
        let reused = if let Some(mut conn) = self.upstream.take().and_then(Conn::if_quiet) {
            let mut request = head.to_bytes(true);
            let len = request.len();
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
                    head.fields.push_parts(
                        name::PROXY_AUTHORIZATION,
                        &[b"Negotiate ", token.as_bytes()],
                    );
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
            waiting: &self.config.waiting,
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

    async fn failed(&mut self, failure: Failure, head: &RequestHead) -> Next {
        self.keep_on_error = matches!(failure, Failure::Reusable(..));
        match self.fail(failure, head).await {
            Next::Continue => Next::ClientOnly,
            end => end,
        }
    }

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
            head.fields.remove(name::PROXY_AUTHORIZATION);
            head.fields.push_parts(
                name::PROXY_AUTHORIZATION,
                &[b"Negotiate ", token.as_bytes()],
            );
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
                waiting: &self.config.waiting,
            };
            let answer = final_head(&mut source, &mut client, &patience, &terms);
            let response = match setup(deadline, "http_response_timeout", answer).await {
                Ok(response) => response?,
                Err(_) if patience.ran_out_before(deadline) => {
                    return Err(Failure::Answer(
                        ProxyError::ResponseTimeout,
                        "timed out".into(),
                    ));
                }
                Err(error) => return Err(setup_failed(error)),
            };
            if (200..300).contains(&response.status) {
                let mut answer = Vec::with_capacity(512);
                response_head(response, None, false, &terms, &mut answer);
                return Ok(Some(answer));
            }
            log!(Debug, "upstream rejected CONNECT",
            "status" => response.status, "client_addr" => self.client_addr);
            // An incomplete close-delimited refusal must not look complete at D, so a reset ends it.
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

    fn open_tunnel(&self, conn: Conn, answer: Vec<u8>, head: &RequestHead) -> Next {
        log!(Debug, "CONNECT tunnel established",
            "client_addr" => self.client_addr, "target" => head.authority.as_str());
        Next::Tunnel(Box::new(conn), head.authority.as_str().into(), answer)
    }
}

impl Tunnel {
    pub async fn run(mut self: Box<Self>, rest: Option<Duration>) -> Option<Box<Self>> {
        let plain = |server: &Prefixed<Stream>| matches!(server.get(), Stream::Plain(_));
        let rest = rest.filter(|_| self.server.get().is_some_and(plain));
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

    pub(crate) fn sockets(&self) -> Option<[RawFd; 2]> {
        let (client, server) = (self.client.get()?, self.server.get()?);
        Some([client.socket()?.as_raw_fd(), server.socket()?.as_raw_fd()])
    }

    pub(crate) fn rest(self: Box<Self>) -> io::Result<Resting> {
        let (Some(client), Some(server)) = (self.client.arm(), self.server.arm()) else {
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
            messages_without_pause: 0,
            relay: self.relay.pause(),
        })
    }
}

pub(crate) struct Resting {
    client: std::net::TcpStream,
    server: std::net::TcpStream,
    last: Instant,
    idle: Option<Duration>,
    messages_without_pause: u8,
    relay: Paused,
}

const MOST_MESSAGES_AT_REST: u8 = 8;

impl Resting {
    #[cfg(test)]
    pub(crate) fn new(client: TcpStream, server: TcpStream, idle: Option<Duration>) -> Self {
        let relay = Relay::commit(&Activity::new(), &[], None);
        let arm = |socket: TcpStream| Whole::new(socket).arm().unwrap().into_std().unwrap();
        Self {
            client: arm(client),
            server: arm(server),
            last: Instant::now(),
            idle,
            messages_without_pause: 0,
            relay: relay.pause(),
        }
    }

    pub(crate) fn sockets(&self) -> [RawFd; 2] {
        [self.client.as_raw_fd(), self.server.as_raw_fd()]
    }

    pub(crate) fn due(&self) -> Option<Instant> {
        self.idle.map(|idle| self.last + idle)
    }

    pub(crate) fn pass(&mut self, side: Side, quiet: Duration) -> Option<Left> {
        let (from, to) = match side {
            Side::Client => (&self.client, &self.server),
            Side::Server => (&self.server, &self.client),
        };
        let (count, left) = self.relay.pass(side, from, to);
        // TUNNEL-16: an end is not progress, so no clock is set back.
        if count > 0 {
            let before = std::mem::replace(&mut self.last, Instant::now());
            if self.last - before >= quiet {
                self.messages_without_pause = 0;
            }
            self.messages_without_pause += 1;
        }
        left.or_else(|| (self.messages_without_pause > MOST_MESSAGES_AT_REST).then(Left::default))
    }

    pub(crate) fn wake(self, left: Left) -> io::Result<Box<Tunnel>> {
        let activity = Arc::new(Activity::resumed(self.last));
        let relay = Relay::resume(self.relay, left, &activity);
        let track = |socket, side| {
            let stream = TcpStream::from_std(socket)?;
            io::Result::Ok(Tracked::new(stream, side, Arc::clone(&activity)))
        };
        let client = track(self.client, Side::Client)?;
        let server = Stream::Plain(track(self.server, Side::Server)?);
        Ok(Box::new(Tunnel {
            client: Whole::disarm(Prefixed::new(BytesMut::new(), client)),
            server: Whole::disarm(Prefixed::new(BytesMut::new(), server)),
            activity,
            idle: self.idle,
            relay,
        }))
    }
}

/// RFC 9110 §9.3.2: the answer to HEAD has no body. Also right for a refused head.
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

/// RFC 9110 §7.6.2: applies Max-Forwards to TRACE and OPTIONS only.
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

    #[test]
    fn a_tunnel_needs_little_memory() {
        let size = size_of_output(Tunnel::run);
        assert!(size <= 480, "{size} bytes for the future");
        let size = size_of::<Tunnel>();
        assert!(size <= 472, "{size} bytes for the tunnel");
    }

    #[tokio::test]
    async fn a_client_that_never_stops_sending_is_cut_off() {
        tokio::time::timeout(LINGER * 5, linger(&mut tokio::io::repeat(b'x')))
            .await
            .expect("lingering ends");
    }

    /// TUNNEL-20. The record goes to the standard error output, so a process of its own writes it.
    #[test]
    fn the_fault_is_in_the_record_even_if_the_tunnel_cannot_go_on() {
        const INNER: &str = "SPNEGO_PROXY_TEST_FAULT_AT_REST";
        if std::env::var_os(INNER).is_none() {
            let name = "session::tests::the_fault_is_in_the_record_even_if_the_tunnel_cannot_go_on";
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([name, "--exact", "--nocapture"])
                .env(INNER, "1")
                .output()
                .unwrap();
            let log = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{log}");
            assert!(log.contains(r#""reason":"client_aborted""#), "{log}");
            return;
        }
        // A file is no socket, so the read fails, and epoll refuses it.
        let no_socket = || {
            let file = std::fs::File::open("/dev/null").unwrap();
            let socket = std::net::TcpStream::from(std::os::fd::OwnedFd::from(file));
            socket.set_nonblocking(true).unwrap();
            socket
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _guard = runtime.enter();
        let peer = (
            SocketAddr::from(([127, 0, 0, 1], 1)),
            "a.test:443".into(),
            None,
        );
        let relay = Relay::commit(&Activity::new(), &[], Some(peer));
        let mut resting = Resting {
            client: no_socket(),
            server: no_socket(),
            last: Instant::now(),
            idle: None,
            messages_without_pause: 0,
            relay: relay.pause(),
        };
        let left = resting.pass(Side::Client, Duration::ZERO).expect("a fault");
        assert!(resting.wake(left).is_err());
    }
}
