#![allow(dead_code, reason = "each test file uses its own part of this")]

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use spnego_proxy::auth::queue::{self, Tokens};
use spnego_proxy::auth::{AuthError, TokenSource};
use spnego_proxy::dial::{Dialer, Upstream};
use spnego_proxy::net::{AllowList, ConnectPorts, NoProxy};
use spnego_proxy::server;
use spnego_proxy::session::Config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

const IO_TIMEOUT: Duration = Duration::from_secs(10);

struct FakeTokenSource {
    results: Arc<Mutex<VecDeque<Result<String, AuthError>>>>,
    fallback: Result<String, AuthError>,
    calls: Arc<AtomicUsize>,
}

impl TokenSource for FakeTokenSource {
    fn token(&mut self) -> Result<String, AuthError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.results
            .lock()
            .expect("token script lock")
            .pop_front()
            .unwrap_or_else(|| self.fallback.clone())
    }
}

fn tokens_with(
    results: impl IntoIterator<Item = Result<String, AuthError>>,
    fallback: Result<String, AuthError>,
) -> (Tokens, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let source = FakeTokenSource {
        results: Arc::new(Mutex::new(results.into_iter().collect())),
        fallback,
        calls: Arc::clone(&calls),
    };
    let (tokens, worker) = queue::start(move || source);
    drop(worker);
    (tokens, calls)
}

pub fn ok_tokens(token: &str) -> (Tokens, Arc<AtomicUsize>) {
    tokens_with([], Ok(token.to_owned()))
}

pub fn error_tokens(error: AuthError) -> (Tokens, Arc<AtomicUsize>) {
    tokens_with([], Err(error))
}

pub fn config(upstream: SocketAddr, tokens: Tokens) -> Config {
    Config {
        upstream: Upstream {
            address: upstream.to_string().into(),
            tls: None,
        },
        tokens,
        pseudonym: "spnego-proxy-test".to_owned(),
        dialer: Dialer {
            timeout: Some(Duration::from_secs(3)),
            keepalive: None,
        },
        read_timeout: None,
        response_timeout: Some(Duration::from_secs(3)),
        tunnel_setup_timeout: None,
        idle_timeout: None,
        connect_ports: ConnectPorts::parse("*").unwrap(),
        allow_list: AllowList::parse("").expect("empty allow list is valid"),
        noproxy: NoProxy::parse(""),
        forwarded: false,
        x_forwarded_for: false,
        waiting: AtomicUsize::new(0),
    }
}

pub struct RunningProxy {
    pub addr: SocketAddr,
    shutdown: CancellationToken,
    run: JoinHandle<bool>,
}

impl RunningProxy {
    pub async fn start(config: Config) -> Self {
        Self::start_with_drain(config, Some(Duration::from_secs(10))).await
    }

    pub async fn start_with_drain(config: Config, drain: Option<Duration>) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind proxy listener");
        let addr = listener.local_addr().expect("proxy listener address");
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let run = tokio::spawn(async move {
            server::run(listener, Arc::new(config), None, drain, token).await
        });
        Self {
            addr,
            shutdown,
            run,
        }
    }

    pub fn cancel(&self) {
        self.shutdown.cancel();
    }

    pub async fn wait(self) -> bool {
        let Self { run, .. } = self;
        timeout(Duration::from_secs(30), run)
            .await
            .expect("proxy run timed out")
            .expect("proxy task panicked")
    }
}

pub struct Wire {
    stream: TcpStream,
    buf: Vec<u8>,
}

impl Wire {
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
        }
    }

    pub async fn connect(addr: SocketAddr) -> Self {
        let stream = timeout(IO_TIMEOUT, TcpStream::connect(addr))
            .await
            .expect("connect timed out")
            .expect("connect failed");
        Self::new(stream)
    }

    pub fn into_inner(self) -> TcpStream {
        self.stream
    }

    /// Sends an urgent byte.
    pub fn mark(&self) {
        let socket = socket2::SockRef::from(&self.stream);
        socket.send_out_of_band(b"!").expect("an urgent byte");
    }

    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        timeout(IO_TIMEOUT, self.stream.write_all(data))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "write timed out"))?
    }

    async fn fill(&mut self) -> io::Result<usize> {
        let mut chunk = [0_u8; 8192];
        let read = timeout(IO_TIMEOUT, self.stream.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "read timed out"))??;
        self.buf.extend_from_slice(&chunk[..read]);
        Ok(read)
    }

    pub async fn read_head_bytes(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(end) = find_head_end(&self.buf) {
                return Ok(self.buf.drain(..end).collect());
            }
            if self.fill().await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection ended before message head",
                ));
            }
        }
    }

    pub async fn read_exact(&mut self, len: usize) -> io::Result<Vec<u8>> {
        while self.buf.len() < len {
            if self.fill().await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("wanted {len} bytes, got {}", self.buf.len()),
                ));
            }
        }
        Ok(self.buf.drain(..len).collect())
    }

    pub async fn read_to_eof(&mut self) -> (Vec<u8>, Option<io::Error>) {
        let mut out = std::mem::take(&mut self.buf);
        loop {
            let mut chunk = [0_u8; 8192];
            match timeout(IO_TIMEOUT, self.stream.read(&mut chunk)).await {
                Err(_) => {
                    return (
                        out,
                        Some(io::Error::new(io::ErrorKind::TimedOut, "read timed out")),
                    );
                }
                Ok(Err(error)) => return (out, Some(error)),
                Ok(Ok(0)) => return (out, None),
                Ok(Ok(n)) => out.extend_from_slice(&chunk[..n]),
            }
        }
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

#[derive(Clone, Debug)]
pub struct Head {
    pub line: String,
    pub raw_line: Vec<u8>,
    pub headers: Vec<(String, String)>,
}

impl Head {
    pub fn status(&self) -> u16 {
        self.line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .expect("status line must have a numeric code")
    }

    pub fn method(&self) -> &str {
        self.line.split_whitespace().next().unwrap_or("")
    }

    pub fn target(&self) -> &str {
        self.line.split_whitespace().nth(1).unwrap_or("")
    }

    pub fn raw_target(&self) -> &[u8] {
        let line = &self.raw_line[..];
        let first = line.iter().position(|&b| b == b' ').expect("a space");
        let last = line.iter().rposition(|&b| b == b' ').expect("a space");
        line.get(first + 1..last).expect("two spaces")
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

pub fn parse_head(bytes: &[u8]) -> Head {
    let end = bytes.windows(2).position(|pair| pair == b"\r\n");
    let raw_line = bytes[..end.unwrap_or(bytes.len())].to_vec();
    let text = String::from_utf8_lossy(bytes);
    let mut lines = text.split("\r\n");
    let line = lines.next().unwrap_or_default().to_owned();
    let headers = lines
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (name, value) = line
                .split_once(':')
                .unwrap_or_else(|| panic!("malformed header line: {line:?}"));
            (name.trim().to_owned(), value.trim().to_owned())
        })
        .collect();
    Head {
        line,
        raw_line,
        headers,
    }
}

pub struct Response {
    pub head: Head,
    pub body: Vec<u8>,
}

impl Response {
    pub fn status(&self) -> u16 {
        self.head.status()
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.head.header(name)
    }
}

pub async fn read_response(wire: &mut Wire) -> Response {
    let head_bytes = wire.read_head_bytes().await.expect("read response head");
    for (index, byte) in head_bytes.iter().enumerate() {
        assert!(
            *byte != b'\n' || (index > 0 && head_bytes[index - 1] == b'\r'),
            "bare LF in response head: {:?}",
            String::from_utf8_lossy(&head_bytes)
        );
    }
    let head = parse_head(&head_bytes);
    let status = head.status();
    let body = if (100..200).contains(&status) || status == 204 || status == 304 {
        Vec::new()
    } else if let Some(length) = head.header("Content-Length") {
        let length: usize = length
            .parse()
            .expect("response Content-Length must be a number");
        wire.read_exact(length).await.expect("read response body")
    } else {
        let (bytes, error) = wire.read_to_eof().await;
        assert!(error.is_none(), "response cut short: {error:?}");
        bytes
    };
    Response { head, body }
}

pub struct RecordedServer {
    pub addr: SocketAddr,
    requests: Arc<Mutex<Vec<Head>>>,
    connections: Arc<AtomicUsize>,
}

impl RecordedServer {
    pub fn request_count(&self) -> usize {
        self.requests.lock().expect("requests lock").len()
    }

    pub fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    pub fn requests(&self) -> Vec<Head> {
        self.requests.lock().expect("requests lock").clone()
    }
}

pub async fn spawn_server<F>(handler: F) -> RecordedServer
where
    F: Fn(&Head) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind scripted server");
    let addr = listener.local_addr().expect("scripted server address");
    let requests = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let recorded = Arc::clone(&requests);
    let accepted = Arc::clone(&connections);
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            accepted.fetch_add(1, Ordering::SeqCst);
            let recorded = Arc::clone(&recorded);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut wire = Wire::new(stream);
                loop {
                    let Ok(head_bytes) = wire.read_head_bytes().await else {
                        break;
                    };
                    let head = parse_head(&head_bytes);
                    recorded.lock().expect("requests lock").push(head.clone());
                    let response = handler(&head);
                    if wire.write_all(&response).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    RecordedServer {
        addr,
        requests,
        connections,
    }
}

pub async fn scripted<F, Fut>(serve: F) -> SocketAddr
where
    F: Fn(usize, Wire) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let mut number = 0;
        loop {
            number += 1;
            let (stream, _) = listener.accept().await.expect("accept");
            serve(number, Wire::new(stream)).await;
        }
    });
    address
}
