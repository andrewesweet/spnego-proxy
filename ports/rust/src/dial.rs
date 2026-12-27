//! Outgoing connections: plain or TLS to the upstream proxy, and plain to a direct target.

use std::fs;
use std::future::poll_fn;
use std::io;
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
use tokio::net::TcpStream;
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
        let mut byte = [0];
        let mut read = ReadBuf::new(&mut byte);
        let mut cx = Context::from_waker(Waker::noop());
        let probe = poll_fn(|cx| Pin::new(&mut self.stream).poll_read(cx, &mut read));
        // A task that has used up its budget would be told that nothing is there.
        let quiet = self.buf.is_empty() && pin!(unconstrained(probe)).poll(&mut cx).is_pending();
        quiet.then_some(self)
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
    pub fn cap(&mut self, deadline: Option<Instant>) {
        if let Some(at) = deadline {
            let left = at.saturating_duration_since(Instant::now());
            self.timeout = Some(self.timeout.map_or(left, |limit| limit.min(left)));
        }
    }
    pub async fn direct(&self, target: &Endpoint) -> Result<Conn, DialError> {
        self.dial(&target.to_string(), None).await
    }

    pub async fn upstream(&self, upstream: &Upstream) -> Result<Conn, DialError> {
        self.dial(&upstream.address, upstream.tls.as_ref()).await
    }

    async fn dial(&self, address: &str, tls: Option<&Tls>) -> Result<Conn, DialError> {
        let deadline = self.timeout.map(|limit| Instant::now() + limit);
        let stream = if let Ok(addr) = address.parse::<std::net::SocketAddr>() {
            connect(deadline, &[addr]).await?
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
            connect(deadline, &addresses).await?
        };
        self.tune(&stream);
        let tcp = Tracked::new(stream, Side::Server, Arc::new(Activity::new()));
        let stream = match tls {
            None => Stream::Plain(tcp),
            Some(tls) => {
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

    /// Sets the options every socket of the proxy has. A socket that refuses them still works.
    pub fn tune(&self, stream: &TcpStream) {
        let _ = stream.set_nodelay(true);
        if let Some(period) = self.keepalive {
            // The kernel counts in whole seconds and refuses zero.
            let period = period.max(Duration::from_secs(1));
            let probes = TcpKeepalive::new().with_time(period).with_interval(period);
            let _ = SockRef::from(stream).set_tcp_keepalive(&probes);
        }
    }
}

async fn within<T>(
    deadline: Option<Instant>,
    work: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    match deadline {
        None => work.await,
        Some(at) if at <= Instant::now() => Err(io::ErrorKind::TimedOut.into()),
        Some(at) => tokio::time::timeout_at(at, work).await?,
    }
}

async fn connect(
    deadline: Option<Instant>,
    addresses: &[std::net::SocketAddr],
) -> Result<TcpStream, DialError> {
    within(deadline, TcpStream::connect(addresses))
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
    pub address: String,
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
