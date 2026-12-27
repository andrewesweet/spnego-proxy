//! One client connection, from accept to close.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::auth::queue::Tokens;
use crate::dial::{Conn, Dialer, Upstream};
use crate::error::ProxyError;
use crate::exchange::{Failure, Terms, exchange, final_head, relay_response, via};
use crate::http::body::{Framing, FramingError, request_framing};
use crate::http::head::{
    REQUEST_HOP_BY_HOP, RequestError, RequestHead, ResponseHead, Target, Version, parse_request,
};
use crate::http::wire::{Patience, Progress, ReadError, Source};
use crate::log;
use crate::net::{AllowList, ConnectPorts, Endpoint, NoProxy};
use crate::tunnel::{End, Prefixed, Side, Tracked, relay};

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

/// How long to keep reading from a client that has been told the connection is over. Closing with
/// unread data would send a reset, which can destroy the response before the client reads it.
const LINGER: Duration = Duration::from_secs(1);

/// Reads what the client still sends, for at most [`LINGER`].
///
/// The limit goes round the whole loop. A new timer for each read would never fire while data is
/// always ready: tokio makes such a task yield without looking at a timer it has just made.
async fn linger(client: &mut (impl AsyncRead + Unpin)) {
    let rest = async {
        let mut sink = [0; 1024];
        while let Ok(1..) = client.read(&mut sink).await {}
    };
    let _ = tokio::time::timeout(LINGER, rest).await;
}

/// What happens to the client connection after a request.
enum Next {
    Continue,
    ClientOnly,
    /// The connection now belongs to a tunnel to this server.
    Tunnel(Conn, String),
    /// The client has its answer, and no more will follow.
    Close,
    /// Close with a reset, as a clean end would make a broken-off response look complete.
    Reset,
    /// There is nothing left to say.
    Drop,
}

struct Session<'a> {
    config: &'a Config,
    shutdown: &'a CancellationToken,
    client: TcpStream,
    /// Bytes read ahead from the client.
    buf: BytesMut,
    client_addr: SocketAddr,
    /// The authenticated connection to the upstream proxy, once a request has needed it.
    upstream: Option<Conn>,
    /// A connection to a target that bypasses the upstream. It only ever serves that target.
    direct: Option<(Endpoint, Conn)>,
    answered_before: bool,
    keep_on_error: bool,
    bypass: bool,
}

/// A client and a server that talk to each other through this proxy.
struct Tunnel {
    client: TcpStream,
    /// Bytes read ahead from the client.
    buf: BytesMut,
    server: Conn,
    /// The server's name in the request.
    target: String,
}

/// Serves one client connection until it ends.
///
/// The part before a tunnel has its own allocation, so that the many idle tunnels do not hold it.
pub fn serve(
    client: TcpStream,
    client_addr: SocketAddr,
    config: Arc<Config>,
    shutdown: CancellationToken,
) -> impl Future<Output = ()> + Send {
    let idle = config.idle_timeout;
    // A dual-stack listener reports IPv4 clients in mapped form.
    let client_addr = SocketAddr::new(client_addr.ip().to_canonical(), client_addr.port());
    let conversation = Box::pin(converse(client, client_addr, config, shutdown));
    async move {
        if let Some(tunnel) = conversation.await {
            tunnel.run(client_addr, idle).await;
        }
        log!(Debug, "stop processing request", "client_addr" => client_addr);
    }
}

/// Answers requests until the connection ends or becomes a tunnel.
async fn converse(
    client: TcpStream,
    client_addr: SocketAddr,
    config: Arc<Config>,
    shutdown: CancellationToken,
) -> Option<Tunnel> {
    config.dialer.tune(&client);
    log!(Debug, "new client", "client_addr" => client_addr);
    let mut session = Session {
        config: &config,
        shutdown: &shutdown,
        client,
        buf: BytesMut::new(),
        client_addr,
        upstream: None,
        direct: None,
        answered_before: false,
        keep_on_error: false,
        bypass: false,
    };
    let end = if config.allow_list.allows(client_addr.ip()) {
        session.run().await
    } else {
        log!(Warn, "client IP not in allowlist", "client_addr" => client_addr);
        session.answer(ProxyError::ClientDenied, true).await
    };
    session.finish(end).await
}

impl Session<'_> {
    async fn run(&mut self) -> Next {
        loop {
            self.keep_on_error = false;
            self.bypass = false;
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

    async fn finish(self, end: Next) -> Option<Tunnel> {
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
                    linger(&mut client).await;
                }
            }
            Next::Reset => {
                let _ = client.set_zero_linger();
            }
            Next::Tunnel(server, target) => {
                return Some(Tunnel {
                    client,
                    buf,
                    server,
                    target,
                });
            }
            Next::ClientOnly | Next::Continue | Next::Drop => {}
        }
        None
    }

    /// Reads and checks the next request. The error says how to end the connection.
    async fn next_request(&mut self) -> Result<(RequestHead, Framing), Next> {
        let mut source = Source::new(&mut self.client, &mut self.buf);
        let read = async {
            // One limit for the wait and the reading together.
            match self.config.read_timeout {
                None => source.request_head().await,
                Some(limit) => tokio::time::timeout(limit, source.request_head())
                    .await
                    .map_err(io::Error::from)?,
            }
        };
        let read = tokio::select! {
            biased;
            () = self.shutdown.cancelled() => {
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
        let with_body = !asks_for_head(&raw);
        let head = match parse_request(&raw) {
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
                        "transfer_encoding" => list("Transfer-Encoding"),
                        "content_length" => list("Content-Length"));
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
        match self.client.write_all(response.as_bytes()).await {
            Ok(()) if keep => Next::Continue,
            Ok(()) => Next::Close,
            Err(_) => Next::Drop,
        }
    }

    async fn handle(&mut self, mut head: RequestHead, framing: Framing) -> Next {
        let with_body = !head.is("HEAD");
        self.keep_on_error = !head.is_connect()
            && !head.closes()
            && matches!(framing, Framing::None | Framing::Length(0));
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
            .get_all("Via")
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
    async fn dial_upstream(&self, head: &RequestHead) -> Result<(Conn, String), ProxyError> {
        let token = self.config.tokens.get().await.map_err(|error| {
            let answer = ProxyError::from(&error);
            log!(Error, "failed to get SPNEGO token",
                "error" => error.to_string(), "error_type" => answer.token(),
                "client_addr" => self.client_addr, "upstream_addr" => self.config.upstream.address,
                "method" => head.method_str(), "host" => head.authority.as_str());
            answer
        })?;
        let conn = self
            .config
            .dialer
            .upstream(&self.config.upstream)
            .await
            .map_err(|(answer, error)| {
                log!(Error, "failed to connect to proxy",
                    "error" => error.to_string(), "error_type" => answer.token(),
                    "client_addr" => self.client_addr,
                    "upstream_addr" => self.config.upstream.address);
                answer
            })?;
        Ok((conn, token))
    }

    async fn dial_direct(&self, target: &Endpoint, path: &str) -> Result<Conn, ProxyError> {
        self.config
            .dialer
            .direct(target)
            .await
            .map_err(|(answer, error)| {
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

    async fn forward_upstream(&mut self, mut head: RequestHead, framing: Framing) -> Next {
        // A direct connection is bound to its own target and ends when the client moves on.
        self.direct = None;
        let with_body = !head.is("HEAD");
        let closing = head.closes();
        self.prepare(&mut head, framing);
        self.add_forwarding_fields(&mut head);
        let mut conn = match self.upstream.take().and_then(Conn::if_quiet) {
            Some(conn) => conn,
            // The token authenticates the connection, so only its first request carries one.
            None => match self.dial_upstream(&head).await {
                Ok((conn, token)) => {
                    head.fields
                        .push("Proxy-Authorization", format_args!("Negotiate {token}"));
                    conn
                }
                Err(error) => return self.answer(error, with_body).await,
            },
        };
        log!(Debug, "proxy request",
            "method" => head.method_str(), "host" => head.authority.as_str(),
            "proto" => head.version.as_str(), "client_addr" => self.client_addr,
            "upstream_addr" => self.config.upstream.address);
        let next = self
            .run_exchange(&mut conn, &head, framing, closing, true)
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
            None => match self.dial_direct(&target, "HTTP").await {
                Ok(conn) => conn,
                Err(error) => return self.answer(error, with_body).await,
            },
        };
        let next = self
            .run_exchange(&mut conn, &head, framing, closing, false)
            .await;
        if matches!(next, Next::Continue) {
            self.direct = Some((target, conn));
        }
        next
    }

    /// Replaces the fields that belong to the client's connection with this proxy's own.
    fn prepare(&self, head: &mut RequestHead, framing: Framing) {
        head.fields.remove_hop_by_hop(REQUEST_HOP_BY_HOP);
        head.fields
            .push("Via", via(head.version, &self.config.pseudonym));
        match framing {
            Framing::Length(length) => head.fields.push("Content-Length", length),
            Framing::Chunked => head.fields.push("Transfer-Encoding", "chunked"),
            Framing::None | Framing::UntilClose => {}
        }
    }

    fn add_forwarding_fields(&self, head: &mut RequestHead) {
        if self.config.forwarded {
            head.fields.push(
                "Forwarded",
                format_args!("for=_{};proto=http", random_hex()),
            );
        }
        if self.config.x_forwarded_for {
            head.fields.push("X-Forwarded-For", self.client_addr.ip());
            for (name, value) in [
                ("X-Forwarded-Proto", "http"),
                ("X-Forwarded-Host", head.authority.as_str()),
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
    ) -> Next {
        let request = head.to_bytes(through_upstream);
        let terms = Terms {
            method: &head.method,
            client: head.version,
            expects_continue: head.fields.list_has("Expect", "100-continue"),
            closing,
            authenticated: through_upstream,
            pseudonym: &self.config.pseudonym,
            response_timeout: self.config.response_timeout,
            shutdown: self.shutdown,
        };
        let result = exchange(
            (&mut self.client, &mut self.buf),
            (&mut conn.stream, &mut conn.buf),
            &request,
            framing,
            &terms,
        )
        .await;
        match result {
            Ok(true) => Next::Continue,
            Ok(false) => Next::Close,
            Err(failure) => {
                self.keep_on_error = matches!(failure, Failure::Reusable(..));
                match self.fail(failure, head).await {
                    Next::Continue => Next::ClientOnly,
                    end => end,
                }
            }
        }
    }

    /// Ends a failed exchange in the way the client can best understand.
    async fn fail(&mut self, failure: Failure, head: &RequestHead) -> Next {
        match failure {
            Failure::Reusable(answer, error) | Failure::Answer(answer, error) => {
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
        let mut conn = match self.dial_upstream(&head).await {
            Ok((conn, token)) => {
                head.fields
                    .push("Proxy-Authorization", format_args!("Negotiate {token}"));
                conn
            }
            Err(error) => return self.answer(error, true).await,
        };
        let result = match self.connect_upstream(&mut conn, &head).await {
            Ok(established) => established,
            Err(failure) => return self.fail(failure, &head).await,
        };
        match result {
            Some(response) => self.open_tunnel(conn, &response, &head).await,
            None => Next::Close,
        }
    }

    /// Asks the upstream for a tunnel. A refusal is relayed, and returns `None`.
    async fn connect_upstream(
        &mut self,
        conn: &mut Conn,
        head: &RequestHead,
    ) -> Result<Option<ResponseHead>, Failure> {
        let lost = |e: io::Error| Failure::Answer(ProxyError::ConnectionTerminated, e.to_string());
        conn.stream
            .write_all(&head.to_bytes(true))
            .await
            .map_err(lost)?;
        conn.stream.flush().await.map_err(lost)?;
        let patience = Patience::new(self.config.response_timeout);
        patience.set(Progress::Sent(Instant::now()));
        let mut source = Source::with_patience(&mut conn.stream, &mut conn.buf, &patience);
        let terms = Terms {
            method: &head.method,
            client: head.version,
            expects_continue: head.fields.list_has("Expect", "100-continue"),
            closing: true,
            authenticated: true,
            pseudonym: &self.config.pseudonym,
            response_timeout: self.config.response_timeout,
            shutdown: self.shutdown,
        };
        let response = final_head(&mut source, &mut self.client, &patience, &terms).await?;
        if (200..300).contains(&response.status) {
            return Ok(Some(response));
        }
        log!(Debug, "upstream rejected CONNECT",
            "status" => response.status, "client_addr" => self.client_addr);
        relay_response(response, &mut source, &mut self.client, &patience, &terms).await?;
        Ok(None)
    }

    async fn tunnel_direct(&mut self, head: &RequestHead) -> Next {
        let target = head.authority.endpoint(443);
        (self.upstream, self.direct) = (None, None);
        match self.dial_direct(&target, "CONNECT").await {
            Ok(conn) => {
                let established = ResponseHead {
                    version: Version::Http11,
                    status: 200,
                    reason: String::new(),
                    fields: crate::http::head::Fields::default(),
                };
                self.open_tunnel(conn, &established, head).await
            }
            Err(error) => self.answer(error, true).await,
        }
    }

    /// Tells the client the tunnel is there.
    async fn open_tunnel(
        &mut self,
        conn: Conn,
        response: &ResponseHead,
        head: &RequestHead,
    ) -> Next {
        // Only Via: a length would make some clients think that the tunnel is over already.
        let mut answer = format!("HTTP/1.1 {} OK\r\n", response.status);
        for via in response.fields.get_all("Via") {
            answer.push_str("Via: ");
            answer.push_str(&String::from_utf8_lossy(via));
            answer.push_str("\r\n");
        }
        answer.push_str("Via: ");
        answer.push_str(&via(response.version, &self.config.pseudonym));
        answer.push_str("\r\n\r\n");
        if self.client.write_all(answer.as_bytes()).await.is_err() {
            return Next::Drop;
        }
        log!(Debug, "CONNECT tunnel established",
            "client_addr" => self.client_addr, "target" => head.authority.as_str());
        Next::Tunnel(conn, head.authority.as_str().to_owned())
    }
}

impl Tunnel {
    /// Relays until the tunnel ends.
    async fn run(self, from: SocketAddr, idle: Option<Duration>) {
        let activity = self.server.activity();
        let client = Prefixed::new(
            self.buf,
            Tracked::new(self.client, Side::Client, Arc::clone(&activity)),
        );
        let server = Prefixed::new(self.server.buf, self.server.stream);
        let end = relay(client, server, &activity, idle).await;
        let to = self.target;
        match end {
            End::Finished => log!(Debug, "forward done", "from" => from, "to" => to),
            End::Idle => {
                log!(Debug, "tunnel closed after idle timeout", "from" => from, "to" => to);
            }
            End::Failed(error) => {
                log!(Debug, "forward closed",
                    "error" => error.to_string(), "from" => from, "to" => to);
            }
        }
    }
}

/// Whether the answer must have no body (RFC 9110 §9.3.2). Also right for a head that is refused.
fn asks_for_head(request: &[u8]) -> bool {
    request.starts_with(b"HEAD ")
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
        .get_all("Max-Forwards")
        .next()
        .and_then(|value| std::str::from_utf8(value).ok()?.parse::<i64>().ok());
    match left {
        None => Hops::Forward,
        Some(..=0) => Hops::Exhausted,
        Some(left) => {
            head.fields.set("Max-Forwards", left - 1);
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

/// Eight random lower-case hexadecimal digits.
pub fn random_hex() -> String {
    let mut bytes = [0; 4];
    SystemRandom::new()
        .fill(&mut bytes)
        .expect("the operating system provides random numbers");
    format!("{:08x}", u32::from_be_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size_of_output<A, B, C, D, F>(_: fn(A, B, C, D) -> F) -> usize {
        size_of::<F>()
    }

    /// Thousands of tunnels may be open and idle, and each one keeps this much for its life.
    #[test]
    fn a_tunnel_needs_little_memory() {
        let size = size_of_output(serve);
        assert!(size <= 1536, "{size} bytes");
    }

    #[tokio::test]
    async fn a_client_that_never_stops_sending_is_cut_off() {
        tokio::time::timeout(LINGER * 5, linger(&mut tokio::io::repeat(b'x')))
            .await
            .expect("lingering ends");
    }
}
