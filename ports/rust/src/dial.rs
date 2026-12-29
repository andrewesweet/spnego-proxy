//! Outgoing connections: plain or TLS to the upstream proxy, and plain to a direct target.

use std::fs;
use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use bytes::BytesMut;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use socket2::{SockRef, TcpKeepalive};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::coop::unconstrained;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::error::{ProxyError, tls_error};
use crate::halves::{self, Halves, Reader, Writer};
use crate::net::{Endpoint, host_of};
use crate::splice::Socket;
use crate::tunnel::{Activity, Side, Tracked};
use tokio::time::Instant;

type Tcp = Tracked<TcpStream>;

/// A connection to the next server. The tracking sits below TLS, so that bytes on the wire count
/// as activity even in the middle of a record.
pub enum Stream {
    Plain(Tcp),
    Tls(Box<TlsStream<Tcp>>),
}

macro_rules! delegate {
    ($self:ident.$method:ident($($arg:expr),*)) => {
        match $self.get_mut() {
            Stream::Plain(stream) => Pin::new(stream).$method($($arg),*),
            Stream::Tls(stream) => Pin::new(stream).$method($($arg),*),
        }
    };
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        delegate!(self.poll_read(cx, buf))
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        delegate!(self.poll_write(cx, data))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        delegate!(self.poll_flush(cx))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        delegate!(self.poll_shutdown(cx))
    }
}

impl Socket for Stream {
    fn tcp(&self) -> Option<&TcpStream> {
        match self {
            Stream::Plain(s) => s.socket(),
            Stream::Tls(s) => s.tcp(),
        }
    }
    fn tls12(&self) -> bool {
        matches!(self, Stream::Tls(s) if s.tls12())
    }
    fn socket(&self) -> Option<&TcpStream> {
        match self {
            Stream::Plain(stream) => stream.socket(),
            Stream::Tls(_) => None,
        }
    }
}

impl Halves for Stream {
    /// Only a tunnel needs to know when bytes move.
    fn halves(&mut self) -> (Reader<'_, Self>, Writer<'_, Self>) {
        match self {
            Stream::Plain(stream) => halves::socket(stream.untracked()),
            Stream::Tls(_) => halves::shared(self),
        }
    }
}

/// A connection with the bytes read ahead from it.
pub struct Conn {
    pub stream: Stream,
    pub buf: BytesMut,
}

impl Conn {
    /// Keeps the connection only if it can take another request: still open, and nothing received
    /// since the last response. Stray bytes would be taken for the answer to the next request.
    pub fn if_quiet(mut self) -> Option<Self> {
        self.is_quiet().then_some(self)
    }

    pub fn is_quiet(&mut self) -> bool {
        let mut byte = [0];
        let mut read = ReadBuf::new(&mut byte);
        let mut cx = Context::from_waker(Waker::noop());
        let probe = poll_fn(|cx| Pin::new(&mut self.stream).poll_read(cx, &mut read));
        // A task that has used up its budget would be told that nothing is there.
        self.buf.is_empty() && pin!(unconstrained(probe)).poll(&mut cx).is_pending()
    }

    /// Prepares the connection for a tunnel, before anything is sent on it.
    pub(crate) fn count(&mut self) {
        match &mut self.stream {
            Stream::Plain(tcp) => tcp.count(true),
            // The handshake has read from it.
            Stream::Tls(tls) => tls.get_mut().0.count(false),
        }
    }

    pub fn activity(&self) -> Arc<Activity> {
        let tcp = match &self.stream {
            Stream::Plain(tcp) => tcp,
            Stream::Tls(tls) => tls.get_ref().0,
        };
        Arc::clone(tcp.activity())
    }
}

/// Connects within the dial timeout.
#[derive(Clone, Copy, Debug)]
pub struct Dialer {
    pub timeout: Option<Duration>,
    pub keepalive: Option<Duration>,
}

type DialError = (ProxyError, io::Error);

impl Dialer {
    /// When an attempt that begins now has to be over: after its own time, and never past `end`.
    fn deadline(&self, end: Option<Instant>) -> Option<Instant> {
        let own = self.timeout.map(|limit| Instant::now() + limit);
        own.into_iter().chain(end).min()
    }

    pub async fn direct(&self, target: &Endpoint, end: Option<Instant>) -> Result<Conn, DialError> {
        self.dial(&target.to_string(), None, Speaker::Unknown, end)
            .await
    }

    pub async fn upstream(
        &self,
        upstream: &Upstream,
        end: Option<Instant>,
    ) -> Result<Conn, DialError> {
        let tls = upstream.tls.as_ref();
        self.dial(&upstream.address, tls, Speaker::Proxy, end).await
    }

    async fn dial(
        &self,
        address: &str,
        tls: Option<&Tls>,
        speaker: Speaker,
        end: Option<Instant>,
    ) -> Result<Conn, DialError> {
        let deadline = self.deadline(end);
        let stream = if let Ok(addr) = address.parse::<SocketAddr>() {
            connect(deadline, &[addr], speaker).await?
        } else {
            let addresses = within(deadline, tokio::net::lookup_host(address))
                .await
                .map_err(|e| {
                    (
                        if e.kind() == io::ErrorKind::TimedOut {
                            ProxyError::DnsTimeout
                        } else {
                            ProxyError::Dns
                        },
                        e,
                    )
                })?
                .collect::<Vec<_>>();
            if addresses.is_empty() {
                return Err((ProxyError::Dns, io::ErrorKind::NotFound.into()));
            }
            connect(deadline, &addresses, speaker).await?
        };
        tune(&SockRef::from(&stream), self.keepalive);
        let activity = Arc::new(Activity::new());
        let stream = match tls {
            None => Stream::Plain(Tracked::new(stream, Side::Server, activity)),
            Some(tls) => {
                let tcp = Tracked::below_tls(stream, Side::Server, activity);
                let connector = TlsConnector::from(Arc::clone(&tls.config));
                let tls = within(deadline, connector.connect(tls.name.clone(), tcp))
                    .await
                    .map_err(|e| {
                        let cause = if e.kind() == io::ErrorKind::TimedOut {
                            ProxyError::ConnectionTimeout
                        } else {
                            tls_error(&e).unwrap_or(ProxyError::TlsProtocol)
                        };
                        (cause, e)
                    })?;
                Stream::Tls(Box::new(tls))
            }
        };
        Ok(Conn {
            stream,
            buf: BytesMut::new(),
        })
    }
}

/// Sets the options every socket of the proxy has. A socket that refuses them still works. Those
/// that a listener accepts have the options of the listener.
pub fn tune(socket: &SockRef<'_>, keepalive: Option<Duration>) {
    let _ = socket.set_tcp_nodelay(true);
    if let Some(period) = keepalive {
        // The kernel counts in whole seconds and refuses zero.
        let period = period.max(Duration::from_secs(1));
        let probes = TcpKeepalive::new().with_time(period).with_interval(period);
        let _ = socket.set_tcp_keepalive(&probes);
    }
}

async fn within<T>(
    deadline: Option<Instant>,
    work: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match deadline {
        None => work.await,
        Some(at) => by(at, work)
            .await
            .unwrap_or_else(|| Err(io::ErrorKind::TimedOut.into())),
    }
}

/// The result of `work`, if it is there before `at`. tokio's `timeout_at` asks the work first, so
/// a task that gets its turn late would take a result that came after the limit.
pub(crate) async fn by<T>(at: Instant, work: impl Future<Output = T>) -> Option<T> {
    if at <= Instant::now() {
        return None;
    }
    let result = tokio::time::timeout_at(at, work).await.ok()?;
    (Instant::now() < at).then_some(result)
}

/// DNS and TLS use the same deadline. A KDC gives us its share of L instead.
pub(crate) async fn connect_tcp(
    deadline: Option<Instant>,
    addresses: &[SocketAddr],
    speaker: Speaker,
) -> io::Result<TcpStream> {
    try_addresses(deadline, addresses, |address| open(address, speaker)).await
}

/// Who sends the first byte on a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Speaker {
    /// This proxy, as soon as there is a connection.
    Proxy,
    /// Perhaps the other side, as in a tunnel to a mail server.
    Unknown,
}

async fn open(address: SocketAddr, speaker: Speaker) -> io::Result<TcpStream> {
    socket(address, speaker)?.connect(address).await
}

fn socket(address: SocketAddr, speaker: Speaker) -> io::Result<TcpSocket> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    if speaker == Speaker::Proxy {
        // The first data completes the handshake, without an ACK of its own before it. That saves a
        // segment. Linux can also reset a connection if both arrive together on two processors.
        // A server that speaks first would have to wait for its ACK, up to 200 ms.
        let _ = SockRef::from(&socket).set_tcp_quickack(false);
    }
    Ok(socket)
}

/// Give the first address a head start, then try the other family if present.
/// Keep at most two sockets pending. Only retry immediately if none remain.
/// No application bytes go to a socket until it wins.
async fn try_addresses<T, F: Future<Output = io::Result<T>>>(
    deadline: Option<Instant>,
    addresses: &[SocketAddr],
    mut dial: impl FnMut(SocketAddr) -> F,
) -> io::Result<T> {
    const MIN_STAGGER: Duration = Duration::from_millis(10);
    let Some((&first, rest)) = addresses.split_first() else {
        return Err(io::ErrorKind::NotFound.into());
    };
    if rest.is_empty() {
        return within(deadline, dial(first)).await;
    }
    let mut order = addresses.to_vec();
    if let Some(i) = rest.iter().position(|a| a.is_ipv4() != first.is_ipv4()) {
        order[1..=i + 1].rotate_right(1);
    }
    within(deadline, async {
        let mut pending = Vec::with_capacity(2);
        let mut remaining = order.into_iter();
        let mut earliest = Instant::now();
        loop {
            let now = Instant::now();
            // The stagger timer and the outer timeout can wake together.
            if deadline.is_some_and(|at| now >= at) {
                return Err(io::ErrorKind::TimedOut.into());
            }
            // RFC 8305 §5. A refusal can shorten the head start, but while
            // another socket is pending the last launch still sets the floor.
            let mut next_at = earliest;
            if (pending.is_empty() || now >= earliest)
                && let Some(address) = remaining.next()
            {
                if pending.len() == 2 {
                    drop(pending.remove(0));
                }
                pending.push(Box::pin(dial(address)));
                earliest = now + MIN_STAGGER;
                let mut delay = Duration::from_millis(250);
                if let Some(at) = deadline {
                    let count = u32::try_from(remaining.len() + 1).unwrap_or(u32::MAX);
                    delay = delay.min(at.saturating_duration_since(now) / count);
                }
                next_at = earliest.max(now + delay);
            }
            let ready = poll_fn(|cx| {
                for (i, socket) in pending.iter_mut().enumerate() {
                    if let Poll::Ready(result) = socket.as_mut().poll(cx) {
                        return Poll::Ready((i, result));
                    }
                }
                Poll::Pending
            });
            let (index, result) = if remaining.len() == 0 {
                ready.await
            } else {
                let Ok(done) = tokio::time::timeout_at(next_at, ready).await else {
                    continue;
                };
                done
            };
            drop(pending.remove(index));
            if result.is_ok() || (pending.is_empty() && remaining.len() == 0) {
                return result;
            }
        }
    })
    .await
}

async fn connect(
    deadline: Option<Instant>,
    addresses: &[SocketAddr],
    speaker: Speaker,
) -> Result<TcpStream, DialError> {
    connect_tcp(deadline, addresses, speaker)
        .await
        .map_err(|e| {
            let cause = match e.kind() {
                io::ErrorKind::TimedOut => ProxyError::ConnectionTimeout,
                io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable => {
                    ProxyError::Unroutable
                }
                _ => ProxyError::ConnectionRefused,
            };
            (cause, e)
        })
}

/// The upstream proxy: its address, and how to speak TLS to it.
pub struct Upstream {
    pub address: Arc<str>,
    pub tls: Option<Tls>,
}

pub struct Tls {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
}

impl Tls {
    /// `ca_file` replaces the system's roots. `insecure` accepts any certificate.
    pub fn new(address: &str, ca_file: &str, insecure: bool) -> Result<Self, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?;
        // A bad CA file is an error even when nothing will be verified with it.
        let roots = roots(ca_file)?;
        let config = if insecure {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(AcceptAnyCertificate(provider)))
                .with_no_client_auth()
        } else {
            builder.with_root_certificates(roots).with_no_client_auth()
        };
        let host = host_of(address);
        let name = ServerName::try_from(host.to_owned())
            .map_err(|_| format!("{host:?} is not a valid TLS server name"))?;
        Ok(Self {
            config: Arc::new(config),
            name,
        })
    }
}

fn roots(ca_file: &str) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    if ca_file.is_empty() {
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        return Ok(roots);
    }
    let pem = fs::read(ca_file).map_err(|e| format!("failed to read upstream CA file: {e}"))?;
    let certificates: Vec<_> = CertificateDer::pem_slice_iter(&pem).flatten().collect();
    let (added, _) = roots.add_parsable_certificates(certificates);
    if added == 0 {
        return Err(format!(
            "failed to parse upstream CA certificate from {ca_file}"
        ));
    }
    Ok(roots)
}

/// Reads `ca_file` for its errors only, as the flag is checked even without TLS.
pub fn check_ca_file(ca_file: &str) -> Result<(), String> {
    if ca_file.is_empty() {
        return Ok(());
    }
    roots(ca_file).map(drop)
}

/// Skips the check of who the server is, but not that it holds the key of its certificate.
#[derive(Debug)]
struct AcceptAnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Once there is a connection, the kernel no longer tells what it was asked for.
    #[tokio::test]
    async fn only_a_server_that_waits_for_the_proxy_gets_no_separate_ack() {
        for address in ["127.0.0.1:1", "[::1]:1"] {
            let address = address.parse().unwrap();
            for (speaker, at_once) in [(Speaker::Proxy, false), (Speaker::Unknown, true)] {
                let socket = socket(address, speaker).unwrap();
                assert_eq!(SockRef::from(&socket).tcp_quickack().unwrap(), at_once);
            }
        }
    }

    #[tokio::test]
    async fn issuing_ca_alone_trusts_a_full_wildcard_but_not_a_partial_one() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use tokio_rustls::TlsAcceptor;

        let ca = |name: &str| {
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, name);
            params
        };
        let root = CertifiedIssuer::self_signed(ca("Root"), KeyPair::generate().unwrap()).unwrap();
        let issuer =
            CertifiedIssuer::signed_by(ca("Issuer"), KeyPair::generate().unwrap(), &root).unwrap();
        let bundle = tempfile::NamedTempFile::new().unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            STANDARD.encode(issuer.der())
        );
        fs::write(bundle.path(), pem).unwrap();
        let tls = Tls::new(
            "foo.example.test:443",
            bundle.path().to_str().unwrap(),
            false,
        )
        .unwrap();
        let connector = TlsConnector::from(tls.config);
        for (san, valid) in [
            ("foo.example.test", true),
            ("*.example.test", true),
            ("f*.example.test", false),
        ] {
            let key = KeyPair::generate().unwrap();
            let leaf = CertificateParams::new(vec![san.to_owned()])
                .unwrap()
                .signed_by(&key, &issuer)
                .unwrap();
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(config));
            let (client, server) = tokio::io::duplex(16384);
            let (result, _) = tokio::join!(
                connector.connect(tls.name.clone(), client),
                acceptor.accept(server)
            );
            assert_eq!(result.is_ok(), valid, "{san}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_address_leaves_time_for_the_other_family() {
        let v4 = SocketAddr::from(([127, 0, 0, 1], 88));
        let v6 = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 88));
        let second = Duration::from_secs(1);
        for (pair, dial_limit, setup_limit) in [
            ([v4, v6], second, None),
            ([v6, v4], Duration::from_secs(30), Some(second)),
        ] {
            let start = Instant::now();
            let dialer = Dialer {
                timeout: Some(dial_limit),
                keepalive: None,
            };
            let deadline = dialer.deadline(setup_limit.map(|limit| start + limit));
            assert_eq!(deadline, Some(start + second));
            // The end of the setup stays where it is, however late the attempt begins.
            assert_eq!(dialer.deadline(Some(start)), Some(start));
            let result = try_addresses(deadline, &pair, |addr| async move {
                if addr == pair[0] {
                    std::future::pending::<()>().await;
                }
                Ok(addr)
            })
            .await
            .unwrap();
            assert_eq!(result, pair[1]);
            assert_eq!(start.elapsed(), Duration::from_millis(250));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn overlapping_attempts_stay_ten_ms_apart_even_after_a_refusal() {
        let first = SocketAddr::from(([127, 0, 0, 1], 1));
        let refused = SocketAddr::from(([127, 0, 0, 1], 2));
        let last = SocketAddr::from(([127, 0, 0, 1], 3));
        let start = Instant::now();
        let mut starts = Vec::new();
        let result = try_addresses(
            Some(start + Duration::from_millis(24)),
            &[first, refused, last],
            |addr| {
                starts.push(start.elapsed());
                async move {
                    if addr == first {
                        std::future::pending().await
                    } else if addr == refused {
                        Err(io::ErrorKind::ConnectionRefused.into())
                    } else {
                        Ok(addr)
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(result, last);
        assert_eq!(starts, [0, 10, 20].map(Duration::from_millis));
    }

    #[tokio::test(start_paused = true)]
    async fn the_deadline_can_expire_before_the_next_address_is_due() {
        let addresses = [SocketAddr::from(([127, 0, 0, 1], 80)); 2];
        let deadline = Instant::now() + Duration::from_millis(9);
        let mut attempts = 0;
        let result = try_addresses(Some(deadline), &addresses, |_| {
            attempts += 1;
            std::future::pending::<io::Result<()>>()
        })
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(attempts, 1);
        assert_eq!(Instant::now(), deadline);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_spends_no_time_and_silent_addresses_share_the_deadline() {
        let first = SocketAddr::from(([127, 0, 0, 1], 1));
        let next = SocketAddr::from(([127, 0, 0, 1], 2));
        let start = Instant::now();
        let mut calls = Vec::new();
        let result = try_addresses(
            Some(start + Duration::from_secs(6)),
            &[first, next, next],
            |addr| {
                calls.push(start.elapsed());
                async move {
                    if addr == first {
                        return Err::<(), _>(io::ErrorKind::ConnectionRefused.into());
                    }
                    std::future::pending().await
                }
            },
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            calls,
            [Duration::ZERO, Duration::ZERO, Duration::from_millis(250)]
        );
        assert_eq!(start.elapsed(), Duration::from_secs(6));
    }

    #[tokio::test(start_paused = true)]
    async fn slow_first_socket_can_win_after_fallback_refuses() {
        let first = SocketAddr::from(([127, 0, 0, 1], 80));
        let other = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, 80));
        let start = Instant::now();
        let mut calls = Vec::new();
        let result = try_addresses(None, &[first, first, other], |addr| {
            calls.push(addr);
            async move {
                if addr == other {
                    return Err(io::ErrorKind::NetworkUnreachable.into());
                }
                tokio::time::sleep(Duration::from_millis(600)).await;
                Ok(addr)
            }
        })
        .await
        .unwrap();
        assert_eq!(calls, [first, other, first]);
        assert_eq!(result, first);
        assert_eq!(start.elapsed(), Duration::from_millis(600));
    }

    #[tokio::test(start_paused = true)]
    async fn many_silent_addresses_leave_a_share_for_the_last() {
        let mut addresses = [SocketAddr::from(([127, 0, 0, 1], 80)); 10];
        addresses[9].set_port(81);
        let end = Instant::now() + Duration::from_secs(1);
        let result = try_addresses(Some(end), &addresses, |addr| async move {
            if addr.port() == 80 {
                std::future::pending().await
            } else {
                Ok(addr)
            }
        })
        .await
        .unwrap();
        assert_eq!(result, addresses[9]);
        assert!(Instant::now() < end);
    }
}
