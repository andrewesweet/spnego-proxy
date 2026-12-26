// TLS client spike: rustls (pure Rust) vs native-tls (OpenSSL on Linux).
// Modes: custom (CA + matching name), mismatch (CA + wrong name), insecure.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName as RustlsName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

fn usage() -> ! {
    eprintln!("usage: rust-tls <rustls|native-tls> <custom|mismatch|insecure> <ca.pem> <port> [server-name]");
    std::process::exit(2);
}

struct NoVerify;

impl std::fmt::Debug for NoVerify {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NoVerify")
    }
}

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &RustlsName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn run_rustls(mode: &str, ca_path: &str, port: u16, server_name: &str) -> Result<String, String> {
    let pem = std::fs::read(ca_path).map_err(|e| format!("read ca: {e}"))?;
    let mut roots = rustls::RootCertStore::empty();
    let mut reader = std::io::BufReader::new(&pem[..]);
    for cert in rustls_pemfile::certs(&mut reader) {
        let cert = cert.map_err(|e| format!("parse ca: {e}"))?;
        roots.add(cert).map_err(|e| format!("add ca: {e}"))?;
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("protocol versions: {e}"))?;
    let config = if mode == "insecure" {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    let name = if mode == "mismatch" {
        "wrong.example"
    } else if mode == "insecure" {
        server_name
    } else {
        server_name
    };
    let sni = RustlsName::try_from(name.to_string()).map_err(|e| format!("bad name: {e}"))?;
    let mut conn =
        rustls::ClientConnection::new(Arc::new(config), sni).map_err(|e| format!("conn: {e}"))?;
    let mut sock = TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("tcp: {e}"))?;
    sock.set_read_timeout(Some(std::time::Duration::from_secs(5))).ok();
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .map_err(|e| format!("handshake/write: {e}"))?;
    let mut buf = [0u8; 512];
    let n = tls.read(&mut buf).map_err(|e| format!("read: {e}"))?;
    let head = String::from_utf8_lossy(&buf[..n.min(64)]).replace('\n', " ");
    Ok(format!("rustls ok bytes={n} head={head:?}"))
}

fn run_native_tls(mode: &str, ca_path: &str, port: u16, server_name: &str) -> Result<String, String> {
    let pem = std::fs::read(ca_path).map_err(|e| format!("read ca: {e}"))?;
    let mut builder = native_tls::TlsConnector::builder();
    if mode == "insecure" {
        builder.danger_accept_invalid_certs(true);
        builder.danger_accept_invalid_hostnames(true);
    } else {
        let cert = native_tls::Certificate::from_pem(&pem).map_err(|e| format!("ca: {e}"))?;
        builder.add_root_certificate(cert);
    }
    let connector = builder.build().map_err(|e| format!("connector: {e}"))?;
    let name = if mode == "mismatch" {
        "wrong.example"
    } else {
        server_name
    };
    let stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("tcp: {e}"))?;
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .ok();
    let mut tls = connector
        .connect(name, stream)
        .map_err(|e| format!("handshake: {e}"))?;
    tls.write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = [0u8; 512];
    let n = tls.read(&mut buf).map_err(|e| format!("read: {e}"))?;
    let head = String::from_utf8_lossy(&buf[..n.min(64)]).replace('\n', " ");
    Ok(format!("native-tls ok bytes={n} head={head:?}"))
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 5 {
        usage();
    }
    let stack = &args[1];
    let mode = &args[2];
    let ca = &args[3];
    let port: u16 = args[4].parse().unwrap_or_else(|_| usage());
    let server_name = args.get(5).map(String::as_str).unwrap_or("localhost");
    let result = match stack.as_str() {
        "rustls" => run_rustls(mode, ca, port, server_name),
        "native-tls" => run_native_tls(mode, ca, port, server_name),
        _ => usage(),
    };
    match result {
        Ok(s) => println!("{s}"),
        Err(e) => {
            println!("{stack} {mode} FAILED: {e}");
            std::process::exit(1);
        }
    }
}
