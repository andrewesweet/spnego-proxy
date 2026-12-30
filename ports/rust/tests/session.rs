mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use common::{
    RunningProxy, Wire, config, error_tokens, ok_tokens, parse_head, read_response, scripted,
    spawn_server,
};
use jiff::{Timestamp, fmt::rfc2822::DateTimeParser};
use rcgen::{CertifiedKey, generate_simple_self_signed};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ServerConfig, SupportedProtocolVersion};
use spnego_proxy::auth::{AuthError, Lent, Mint, TokenSource, queue};
use spnego_proxy::dial::Tls;
use spnego_proxy::net::NoProxy;
use spnego_proxy::rest::Lot;
use spnego_proxy::server;
use spnego_proxy::session::{Config, Tunnel, serve};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

const CREDENTIAL_BODY: &str = "spnego-proxy error: proxy_configuration_error\n\nKerberos credentials are expired or unavailable.\n\nSuggested action: Run 'kinit' to obtain or refresh Kerberos credentials, then retry. Run 'klist' to check current ticket status.\n";
const NEGOTIATION_BODY: &str = "spnego-proxy error: proxy_configuration_error\n\nSPNEGO negotiation with the KDC failed.\n\nSuggested action: Check the service principal name (-spn flag) and Kerberos realm configuration. Verify the KDC is reachable.\n";
const BREAKER_BODY: &str = "spnego-proxy error: proxy_internal_error\n\nToken acquisition is temporarily disabled after repeated failures (circuit breaker open).\n\nSuggested action: The proxy will automatically retry after a cooldown period. Check Kerberos credentials and the KDC. Run 'klist' to verify ticket status.\n";
const OTHER_BODY: &str = "spnego-proxy error: proxy_internal_error\n\nThe proxy failed to acquire a SPNEGO authentication token.\n\nSuggested action: Check Kerberos credentials. Run 'klist' to verify a valid ticket exists, or 'kinit' to obtain a new one.\n";
const REJECTED_BODY: &str = "spnego-proxy error: proxy_internal_error\n\nThe upstream proxy rejected this proxy's Kerberos authentication.\n\nSuggested action: Check that this account may use the upstream proxy and that -spn names its Kerberos service. The upstream answered 407.\n";

fn empty_ok() -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()
}

async fn assert_auth_error_answers(error: AuthError, expected_body: &str) {
    let upstream = spawn_server(|_| empty_ok()).await;
    let (tokens, calls) = error_tokens(error);
    let proxy = RunningProxy::start(config(upstream.addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .expect("send request");

    let response = read_response(&mut client).await;
    if expected_body.starts_with("spnego-proxy error: proxy_configuration_error") {
        assert_eq!(response.status(), 500);
        assert_eq!(
            response.header("Proxy-Status"),
            Some("spnego-proxy; error=proxy_configuration_error")
        );
        assert_eq!(response.header("Retry-After"), None);
    } else {
        assert_eq!(response.status(), 503);
        assert_eq!(
            response.header("Proxy-Status"),
            Some("spnego-proxy; error=proxy_internal_error")
        );
        let retry = if expected_body == BREAKER_BODY {
            "30"
        } else {
            "1"
        };
        assert_eq!(response.header("Retry-After"), Some(retry));
    }
    assert_eq!(response.header("Via"), None);
    assert_eq!(response.header("Date"), None);
    let expected_length = expected_body.len().to_string();
    assert_eq!(
        response.header("Content-Length"),
        Some(expected_length.as_str())
    );
    assert_eq!(response.header("Connection"), None);
    assert_eq!(
        String::from_utf8(response.body).expect("error body is UTF-8"),
        expected_body
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(upstream.connection_count(), 0);
    assert_eq!(upstream.request_count(), 0);
    drop(client);
}

#[tokio::test]
async fn credential_auth_error_answers_with_fixed_body() {
    assert_auth_error_answers(
        AuthError::Credential("KDC_ERR_PREAUTH_FAILED".into()),
        CREDENTIAL_BODY,
    )
    .await;
}

#[tokio::test]
async fn negotiation_auth_error_answers_with_fixed_body() {
    assert_auth_error_answers(
        AuthError::Negotiation("SPN mismatch".into()),
        NEGOTIATION_BODY,
    )
    .await;
    assert_auth_error_answers(
        AuthError::Temporary {
            message: "KDC unavailable".into(),
            negotiation: true,
            until: Instant::now(),
        },
        &NEGOTIATION_BODY.replace("proxy_configuration_error", "proxy_internal_error"),
    )
    .await;
}

#[tokio::test]
async fn breaker_open_auth_error_answers_with_fixed_body() {
    assert_auth_error_answers(
        AuthError::BreakerOpen {
            threshold: 3,
            until: Instant::now() + Duration::from_secs(30),
        },
        BREAKER_BODY,
    )
    .await;
}

#[tokio::test]
async fn other_auth_error_answers_with_fixed_body() {
    assert_auth_error_answers(
        AuthError::Other("generic GSS-API failure".into()),
        OTHER_BODY,
    )
    .await;
}

#[tokio::test]
async fn second_direct_request_for_another_host_uses_a_new_connection_not_the_first() {
    let first = spawn_server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nA1".to_vec()).await;
    let second = spawn_server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nB2".to_vec()).await;
    let upstream = spawn_server(|_| empty_ok()).await;
    let (tokens, _) = ok_tokens("tok");
    let mut cfg = config(upstream.addr, tokens);
    cfg.noproxy = NoProxy::parse("127.0.0.1");
    let proxy = RunningProxy::start(cfg).await;
    let mut client = Wire::connect(proxy.addr).await;
    let pipeline = format!(
        "GET http://{0}/a HTTP/1.1\r\nHost: {0}\r\n\r\nGET http://{1}/b HTTP/1.1\r\nHost: {1}\r\n\r\n",
        first.addr, second.addr
    );
    client
        .write_all(pipeline.as_bytes())
        .await
        .expect("send pipelined requests");

    let one = read_response(&mut client).await;
    assert_eq!(one.status(), 200);
    assert_eq!(one.body, b"A1");
    let two = read_response(&mut client).await;
    assert_eq!(two.status(), 200);
    assert_eq!(two.body, b"B2");

    assert_eq!(first.connection_count(), 1);
    assert_eq!(first.request_count(), 1);
    assert_eq!(first.requests()[0].target(), "/a");
    assert_eq!(second.connection_count(), 1);
    assert_eq!(second.request_count(), 1);
    assert_eq!(second.requests()[0].target(), "/b");
    assert_eq!(upstream.connection_count(), 0);
    drop(client);
}

#[tokio::test]
async fn second_direct_request_for_same_host_reuses_the_target_connection() {
    let target = spawn_server(|head| {
        let path = head.target().to_owned();
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{path}",
            path.len()
        )
        .into_bytes()
    })
    .await;
    let upstream = spawn_server(|_| empty_ok()).await;
    let (tokens, _) = ok_tokens("tok");
    let mut cfg = config(upstream.addr, tokens);
    cfg.noproxy = NoProxy::parse("127.0.0.1");
    let proxy = RunningProxy::start(cfg).await;
    let mut client = Wire::connect(proxy.addr).await;
    let pipeline = format!(
        "GET http://{0}/one HTTP/1.1\r\nHost: {0}\r\n\r\nGET http://{0}/two HTTP/1.1\r\nHost: {0}\r\n\r\n",
        target.addr
    );
    client
        .write_all(pipeline.as_bytes())
        .await
        .expect("send pipelined requests");

    let one = read_response(&mut client).await;
    assert_eq!(one.status(), 200);
    assert_eq!(one.body, b"/one");
    let two = read_response(&mut client).await;
    assert_eq!(two.status(), 200);
    assert_eq!(two.body, b"/two");
    assert_eq!(target.connection_count(), 1);
    assert_eq!(target.request_count(), 2);
    drop(client);
}

#[tokio::test]
async fn second_request_for_unmatched_host_after_direct_goes_upstream() {
    let direct = spawn_server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nD1".to_vec()).await;
    let upstream =
        spawn_server(|_| b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nU2".to_vec()).await;
    let (tokens, _) = ok_tokens("tok");
    let mut cfg = config(upstream.addr, tokens);
    cfg.noproxy = NoProxy::parse("127.0.0.1");
    let proxy = RunningProxy::start(cfg).await;
    let mut client = Wire::connect(proxy.addr).await;
    let pipeline = format!(
        "GET http://{0}/a HTTP/1.1\r\nHost: {0}\r\n\r\nGET http://unmatched.test/b HTTP/1.1\r\nHost: unmatched.test\r\n\r\n",
        direct.addr
    );
    client
        .write_all(pipeline.as_bytes())
        .await
        .expect("send pipelined requests");

    let one = read_response(&mut client).await;
    assert_eq!(one.status(), 200);
    assert_eq!(one.body, b"D1");
    let two = read_response(&mut client).await;
    assert_eq!(two.status(), 200);
    assert_eq!(two.body, b"U2");
    assert_eq!(direct.request_count(), 1);
    assert_eq!(direct.requests()[0].target(), "/a");
    assert_eq!(upstream.request_count(), 1);
    assert_eq!(upstream.requests()[0].target(), "http://unmatched.test/b");
    drop(client);
}

/// HTTP-8.
#[tokio::test]
async fn connect_after_a_direct_request_opens_a_fresh_connection_for_the_tunnel() {
    let target = spawn_server(|_| empty_ok()).await;
    let upstream = spawn_server(|_| empty_ok()).await;
    let (tokens, _) = ok_tokens("tok");
    let mut cfg = config(upstream.addr, tokens);
    cfg.noproxy = NoProxy::parse("127.0.0.1");
    let proxy = RunningProxy::start(cfg).await;
    let mut client = Wire::connect(proxy.addr).await;
    let authority = target.addr.to_string();
    let pipeline = format!(
        "GET http://{authority}/ HTTP/1.1\r\nHost: {authority}\r\n\r\n\
         CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
    );
    client
        .write_all(pipeline.as_bytes())
        .await
        .expect("send pipelined GET and CONNECT");
    let first = read_response(&mut client).await;
    assert_eq!(first.status(), 200);
    let tunnel_head = client
        .read_head_bytes()
        .await
        .expect("read CONNECT response head");
    let tunnel_head = parse_head(&tunnel_head);
    assert_eq!(tunnel_head.status(), 200);

    let through = format!("GET /through-tunnel HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    client
        .write_all(through.as_bytes())
        .await
        .expect("send request through tunnel");
    let response = read_response(&mut client).await;
    assert_eq!(response.status(), 200);

    assert_eq!(target.connection_count(), 2);
    assert_eq!(target.request_count(), 2);
    assert_eq!(target.requests()[0].target(), "/");
    assert_eq!(target.requests()[1].target(), "/through-tunnel");
    assert_eq!(upstream.connection_count(), 0);
    drop(client);
}

#[tokio::test]
async fn a_lot_of_data_after_a_pause_arrives_whole() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let (tokens, _) = ok_tokens("tok");
    let mut cfg = config(target, tokens);
    cfg.noproxy = NoProxy::parse("127.0.0.1");
    let proxy = RunningProxy::start(cfg).await;
    for size in [64 << 10, 200_000, 16 << 20] {
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        let request = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        while !read_some(&mut client).await.ends_with(b"\r\n\r\n") {}
        tokio::time::sleep(Duration::from_millis(700)).await;
        let data: Vec<u8> = (0..size)
            .map(|i: u32| u8::try_from(i % 251).unwrap())
            .collect();
        let send = async {
            client.write_all(&data).await.unwrap();
            client.shutdown().await.unwrap();
        };
        let take = async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut got = Vec::new();
            server.read_to_end(&mut got).await.unwrap();
            got
        };
        let ((), got) = tokio::join!(send, take);
        assert!(got == data, "{size} bytes");
    }
}

async fn read_some(from: &mut TcpStream) -> Vec<u8> {
    let mut data = vec![0; 4096];
    let count = from.read(&mut data).await.unwrap();
    data.truncate(count);
    data
}

#[tokio::test]
async fn one_upstream_connection_serves_several_requests_and_only_first_has_proxy_authorization() {
    let upstream = spawn_server(|_| empty_ok()).await;
    let (tokens, calls) = ok_tokens("scripted-token");
    let proxy = RunningProxy::start(config(upstream.addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    let pipeline = concat!(
        "GET http://a.example.test/one HTTP/1.1\r\nHost: a.example.test\r\n\r\n",
        "GET http://b.example.test/two HTTP/1.1\r\nHost: b.example.test\r\n",
        "Proxy-Authorization: Negotiate smuggled\r\n\r\n"
    );
    client
        .write_all(pipeline.as_bytes())
        .await
        .expect("send pipelined requests");

    let one = read_response(&mut client).await;
    assert_eq!(one.status(), 200);
    let two = read_response(&mut client).await;
    assert_eq!(two.status(), 200);

    assert_eq!(upstream.connection_count(), 1);
    assert_eq!(upstream.request_count(), 2);
    let requests = upstream.requests();
    assert_eq!(requests[0].target(), "http://a.example.test/one");
    assert_eq!(
        requests[0].header("Proxy-Authorization"),
        Some("Negotiate scripted-token")
    );
    assert_eq!(requests[1].target(), "http://b.example.test/two");
    assert_eq!(requests[1].header("Proxy-Authorization"), None);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    drop(client);
}

#[tokio::test]
async fn upstream_407_becomes_502_and_is_not_retried() {
    let upstream = spawn_server(|_| {
        b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n".to_vec()
    })
    .await;
    let (tokens, calls) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream.addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .expect("send request");
    let response = read_response(&mut client).await;

    assert_eq!(response.status(), 502);
    assert_eq!(
        response.header("Proxy-Status"),
        Some("spnego-proxy; error=proxy_internal_error; received-status=407")
    );
    assert_eq!(
        String::from_utf8(response.body).expect("error body is UTF-8"),
        REJECTED_BODY
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(upstream.connection_count(), 1);
    assert_eq!(upstream.request_count(), 1);
    drop(client);
}

async fn assert_bad_request_not_forwarded(raw: &[u8]) {
    let upstream = spawn_server(|_| empty_ok()).await;
    let (tokens, calls) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream.addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    client.write_all(raw).await.expect("send malformed request");
    let response = read_response(&mut client).await;
    assert_eq!(response.status(), 400);
    assert_eq!(
        response.header("Proxy-Status"),
        Some("spnego-proxy; error=http_request_error")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(upstream.connection_count(), 0);
    assert_eq!(upstream.request_count(), 0);
    drop(client);
}

#[tokio::test]
async fn transfer_encoding_with_content_length_is_rejected_before_upstream() {
    assert_bad_request_not_forwarded(
        b"POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\
          Transfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n",
    )
    .await;
}

#[tokio::test]
async fn differing_content_lengths_are_rejected_before_upstream() {
    assert_bad_request_not_forwarded(
        b"POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\
          Content-Length: 5\r\nContent-Length: 6\r\n\r\n",
    )
    .await;
}

#[tokio::test]
async fn unknown_transfer_encoding_is_rejected_before_upstream() {
    assert_bad_request_not_forwarded(
        b"POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\
          Transfer-Encoding: xchunked\r\n\r\n",
    )
    .await;
}

#[tokio::test]
async fn bare_lf_request_is_rejected_before_upstream() {
    assert_bad_request_not_forwarded(b"GET http://example.test/ HTTP/1.1\nHost: example.test\n\n")
        .await;
}

#[tokio::test]
async fn space_before_header_colon_is_rejected_before_upstream() {
    assert_bad_request_not_forwarded(
        b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nX-Bad : value\r\n\r\n",
    )
    .await;
}

#[tokio::test]
async fn obs_fold_request_is_rejected_before_upstream() {
    assert_bad_request_not_forwarded(
        b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\nX-Fold: one\r\n two\r\n\r\n",
    )
    .await;
}

#[tokio::test]
async fn truncated_content_length_upstream_body_never_looks_complete() {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind truncated upstream");
    let upstream_addr = listener.local_addr().expect("truncated upstream address");
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept proxy connection");
        let mut wire = Wire::new(stream);
        let _ = wire.read_head_bytes().await.expect("read request head");
        wire.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello")
            .await
            .expect("write partial response");
    });
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream_addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .expect("send request");

    let head = parse_head(&client.read_head_bytes().await.expect("read response head"));
    assert_eq!(head.status(), 200);
    assert_eq!(head.header("Content-Length"), Some("10"));
    let (partial, error) = client.read_to_eof().await;
    assert!(
        partial.len() < 10,
        "client received a complete {}-byte body",
        partial.len()
    );
    assert!(
        error.is_some(),
        "proxy closed cleanly after a truncated upstream body"
    );
    timeout(Duration::from_secs(10), upstream_task)
        .await
        .expect("upstream task timed out")
        .expect("upstream task panicked");
}

#[tokio::test]
async fn broken_chunks_after_the_first_final_write_cut_the_response() {
    for direct in [false, true] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tokens, _) = ok_tokens("tok");
        let mut cfg = config(addr, tokens);
        if direct {
            cfg.noproxy = NoProxy::parse("127.0.0.1");
        }
        let proxy = RunningProxy::start(cfg).await;
        for version in ["1.1", "1.0"] {
            for (prefix, fault) in [
                ("", "1\nx\r\n"),
                ("", "z\r\n"),
                ("", "1\r\nx!"),
                ("", "0\n\r\n"),
                ("", ""),
                ("", "2\r\nx"),
                ("1\r\na\r\n", ""),
                ("1\r\na\r\n", "0\n\r\n"),
            ] {
                let mut client = Wire::connect(proxy.addr).await;
                let request = format!("GET http://{addr}/ HTTP/{version}\r\nHost: {addr}\r\n\r\n");
                client.write_all(request.as_bytes()).await.unwrap();
                let (stream, _) = timeout(Duration::from_secs(10), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
                let mut server = Wire::new(stream);
                let request = parse_head(&server.read_head_bytes().await.unwrap());
                assert_eq!(request.target() == "/", direct);
                let reply =
                    format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{prefix}");
                server.write_all(reply.as_bytes()).await.unwrap();
                let head = parse_head(&client.read_head_bytes().await.unwrap());
                assert_eq!(head.status(), 200);
                let chunked = version == "1.1";
                assert_eq!(
                    head.header("Transfer-Encoding"),
                    chunked.then_some("chunked")
                );
                if !prefix.is_empty() {
                    let first = if chunked { prefix } else { "a" };
                    assert_eq!(
                        client.read_exact(first.len()).await.unwrap(),
                        first.as_bytes()
                    );
                }

                server.write_all(fault.as_bytes()).await.unwrap();
                drop(server);
                let (rest, error) = client.read_to_eof().await;
                let context = format!("HTTP/{version} direct={direct} {prefix:?} then {fault:?}");
                assert!(!rest.windows(5).any(|w| w == b"0\r\n\r\n"), "{context}");
                assert!(!rest.windows(5).any(|w| w == b"HTTP/"), "{context}");
                assert_eq!(
                    error.map(|e| e.kind()),
                    Some(std::io::ErrorKind::ConnectionReset),
                    "{context}"
                );
            }
        }
    }
}

#[tokio::test]
async fn connect_forwards_client_bytes_sent_with_the_head_to_the_target() {
    let target_listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind tunnel target");
    let target_addr = target_listener.local_addr().expect("target address");
    let (early_tx, early_rx) = oneshot::channel();
    let target_task = tokio::spawn(async move {
        let (stream, _) = target_listener
            .accept()
            .await
            .expect("accept target connection");
        let mut wire = Wire::new(stream);
        let bytes = wire
            .read_exact(b"early!".len())
            .await
            .expect("read early tunnel bytes");
        early_tx.send(bytes).expect("signal early bytes");
    });
    let upstream = spawn_server(|_| empty_ok()).await;
    let (tokens, _) = ok_tokens("tok");
    let mut cfg = config(upstream.addr, tokens);
    cfg.noproxy = NoProxy::parse("127.0.0.1");
    let proxy = RunningProxy::start(cfg).await;
    let mut client = Wire::connect(proxy.addr).await;
    let request = format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n\r\nearly!");
    client
        .write_all(request.as_bytes())
        .await
        .expect("send CONNECT with early bytes");
    assert_eq!(
        client
            .read_head_bytes()
            .await
            .expect("read direct agreement"),
        b"HTTP/1.1 200 OK\r\nVia: 1.1 spnego-proxy-test\r\n\r\n"
    );
    let early = timeout(Duration::from_secs(10), early_rx)
        .await
        .expect("target early bytes timed out")
        .expect("target dropped before reading early bytes");
    assert_eq!(early, b"early!");
    timeout(Duration::from_secs(10), target_task)
        .await
        .expect("target task timed out")
        .expect("target task panicked");
    assert_eq!(upstream.connection_count(), 0);
    drop(client);
}

#[tokio::test]
async fn connect_passes_end_to_end_fields_in_order_before_the_first_tunnel_byte() {
    let upstream = spawn_server(|_| {
        b"HTTP/1.1 201 OK\r\n\
          Set-Cookie: a=1\r\n\
          Date: Tue, 15 Nov 1994 08:12:31 GMT\r\n\
          Via: 1.0 first (\xff)\r\n\
          X-Private: remove\r\n\
          Connection: keep-alive, x-private\r\n\
          Keep-Alive: timeout=5\r\n\
          Proxy-Connection: close\r\n\
          Proxy-Authenticate: Negotiate\r\n\
          Proxy-Authentication-Info: remove\r\n\
          TE: trailers\r\n\
          Trailer: X-End\r\n\
          Upgrade: test\r\n\
          Content-Length: invalid\r\n\
          Transfer-Encoding: chunked\r\n\
          X-Bytes: a\x80\tb\r\n\
          Set-Cookie: b=2\r\n\
          Connection: X-Other\r\n\
          X-Other: remove\r\n\
          Via: 1.1 second\r\n\
          \r\n\x00\xff"
            .to_vec()
    })
    .await;
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream.addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        client.read_head_bytes().await.unwrap(),
        b"HTTP/1.1 201 OK\r\n\
          Set-Cookie: a=1\r\n\
          Date: Tue, 15 Nov 1994 08:12:31 GMT\r\n\
          Via: 1.0 first (\xff)\r\n\
          X-Bytes: a\x80\tb\r\n\
          Set-Cookie: b=2\r\n\
          Via: 1.1 second\r\n\
          Via: 1.1 spnego-proxy-test\r\n\r\n"
    );
    assert_eq!(client.read_exact(2).await.unwrap(), b"\x00\xff");
}

#[tokio::test]
async fn connect_removes_connection_named_via_before_adding_its_own() {
    let upstream = spawn_server(|_| {
        b"HTTP/1.0 200 OK\r\nVia: 1.0 private\r\nConnection: vIa\r\nX-Relay: ok\r\n\r\n".to_vec()
    })
    .await;
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream.addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    let before = Timestamp::now().as_second();
    client
        .write_all(b"CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\n\r\n")
        .await
        .unwrap();
    let head = parse_head(&client.read_head_bytes().await.unwrap());
    let after = Timestamp::now().as_second();
    assert_eq!(head.status(), 200);
    assert_eq!(head.headers.len(), 3);
    assert_eq!(head.header("X-Relay"), Some("ok"));
    assert_eq!(head.header("Via"), Some("1.0 spnego-proxy-test"));
    let date = head.header("Date").expect("date of receipt");
    assert!(date.ends_with(" GMT"));
    let received = DateTimeParser::new().parse_timestamp(date).unwrap();
    assert!((before..=after).contains(&received.as_second()));
}

#[tokio::test]
async fn connect_forwards_server_bytes_sent_with_its_200_to_the_client() {
    let upstream_listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind fake upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream address");
    let (head_tx, head_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = upstream_listener
            .accept()
            .await
            .expect("accept proxy connection");
        let mut wire = Wire::new(stream);
        let head = parse_head(
            &wire
                .read_head_bytes()
                .await
                .expect("read CONNECT request head"),
        );
        head_tx.send(head).expect("signal CONNECT head");
        wire.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nserver-early")
            .await
            .expect("write 200 with early bytes");
        let _ = release_rx.await;
    });
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream_addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\n\r\n")
        .await
        .expect("send CONNECT");
    let head = parse_head(
        &client
            .read_head_bytes()
            .await
            .expect("read CONNECT response"),
    );
    assert_eq!(head.status(), 200);
    let early = client
        .read_exact(b"server-early".len())
        .await
        .expect("read server early bytes");
    assert_eq!(early, b"server-early");

    let upstream_head = timeout(Duration::from_secs(10), head_rx)
        .await
        .expect("upstream head timed out")
        .expect("upstream dropped before sending head");
    assert_eq!(upstream_head.method(), "CONNECT");
    assert_eq!(
        upstream_head.header("Proxy-Authorization"),
        Some("Negotiate tok")
    );
    release_tx.send(()).expect("release upstream");
    drop(client);
    timeout(Duration::from_secs(10), upstream_task)
        .await
        .expect("upstream task timed out")
        .expect("upstream task panicked");
}

#[tokio::test]
async fn shutdown_lets_an_in_flight_response_complete_and_run_returns_true() {
    let upstream_listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind in-flight upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream address");
    let (seen_tx, seen_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel::<()>();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = upstream_listener
            .accept()
            .await
            .expect("accept proxy connection");
        let mut wire = Wire::new(stream);
        let _ = wire.read_head_bytes().await.expect("read request head");
        seen_tx.send(()).expect("signal request seen");
        release_rx.await.expect("wait for release");
        wire.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
            .await
            .expect("write in-flight response");
    });
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream_addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .expect("send request");
    timeout(Duration::from_secs(10), seen_rx)
        .await
        .expect("upstream did not see the request")
        .expect("seen sender dropped");

    proxy.cancel();
    release_tx.send(()).expect("release upstream response");
    let response = read_response(&mut client).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.body, b"hello");
    assert_eq!(response.header("Connection"), Some("close"));
    drop(client);

    let drained = proxy.wait().await;
    assert!(
        drained,
        "run returned false while the in-flight response finished"
    );
    timeout(Duration::from_secs(10), upstream_task)
        .await
        .expect("upstream task timed out")
        .expect("upstream task panicked");
}

#[tokio::test]
async fn shutdown_closes_idle_connections_and_run_returns_true() {
    let upstream = spawn_server(|_| empty_ok()).await;
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream.addr, tokens)).await;
    let mut active = Wire::connect(proxy.addr).await;
    active
        .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .expect("send request");
    let response = read_response(&mut active).await;
    assert_eq!(response.status(), 200);
    let mut newly_connected = Wire::connect(proxy.addr).await;

    proxy.cancel();
    let (idle_bytes, idle_error) = active.read_to_eof().await;
    assert!(idle_bytes.is_empty(), "idle connection received bytes");
    assert!(
        idle_error.is_none(),
        "idle keep-alive connection closed with error: {idle_error:?}"
    );
    // It may still be in the listen queue, and Linux does not always reset such a connection when
    // the listener closes. A request makes the end visible, and must not be served either.
    let _ = newly_connected
        .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await;
    let (new_bytes, _new_error) = newly_connected.read_to_eof().await;
    assert!(new_bytes.is_empty(), "new idle connection received bytes");
    let drained = proxy.wait().await;
    assert!(
        drained,
        "run returned false when only idle connections remained"
    );
    assert_eq!(upstream.request_count(), 1);
    drop(active);
    drop(newly_connected);
}

#[tokio::test]
async fn a_stuck_session_makes_run_return_false_after_the_drain_time() {
    let drain = Duration::from_millis(200);
    let upstream_listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind stuck upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream address");
    let (seen_tx, seen_rx) = oneshot::channel();
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = upstream_listener
            .accept()
            .await
            .expect("accept proxy connection");
        let mut wire = Wire::new(stream);
        let _ = wire.read_head_bytes().await.expect("read request head");
        seen_tx.send(()).expect("signal request seen");
        let (_keep_tx, keep_rx) = oneshot::channel::<()>();
        let _ = keep_rx.await;
        drop(wire);
    });
    let (tokens, _) = ok_tokens("tok");
    let mut cfg = config(upstream_addr, tokens);
    cfg.response_timeout = None;
    let proxy = RunningProxy::start_with_drain(cfg, Some(drain)).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .expect("send request");
    timeout(Duration::from_secs(10), seen_rx)
        .await
        .expect("upstream did not see the request")
        .expect("seen sender dropped");

    let started = Instant::now();
    proxy.cancel();
    let drained = proxy.wait().await;
    let elapsed = started.elapsed();
    assert!(!drained, "run returned true while a session was stuck");
    assert!(
        elapsed >= drain,
        "run returned after {elapsed:?}, before the {drain:?} drain time"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "run took too long after drain timeout: {elapsed:?}"
    );
    drop(client);
    upstream_task.abort();
    let _ = upstream_task.await;
}

#[tokio::test]
async fn an_answer_before_the_whole_body_ends_the_client_connection() {
    let upstream = scripted(|_, mut wire| async move {
        let _ = wire.read_head_bytes().await;
        let _ = wire
            .write_all(b"HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n")
            .await;
    })
    .await;
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    let head = "POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: 9000000\r\n\r\n";
    client.write_all(head.as_bytes()).await.expect("send head");
    let part = "GET http://smuggled.test/ HTTP/1.1\r\nHost: smuggled.test\r\n\r\n".repeat(1000);
    // Once only: to write until it fails would invite a reset, which can destroy the answer.
    client.write_all(part.as_bytes()).await.expect("send part");
    let (answer, _) = client.read_to_eof().await;
    let answer = String::from_utf8_lossy(&answer);
    let answers: Vec<_> = answer
        .lines()
        .filter(|line| line.starts_with("HTTP/1.1 "))
        .collect();
    assert_eq!(answers, ["HTTP/1.1 413 Too Large"], "{answer}");
}

#[tokio::test]
async fn a_server_that_never_says_continue_is_given_up_on() {
    let upstream = scripted(|_, mut wire| async move {
        let _ = wire.read_head_bytes().await;
        let _ = wire.read_to_eof().await;
    })
    .await;
    let (tokens, _) = ok_tokens("tok");
    let mut config = config(upstream, tokens);
    config.response_timeout = Some(Duration::from_millis(100));
    let proxy = RunningProxy::start(config).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"PUT http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n")
        .await
        .expect("send head");
    assert_eq!(read_response(&mut client).await.status(), 504);
}

#[tokio::test]
async fn bytes_after_a_response_never_answer_the_next_request() {
    let upstream = scripted(|number, mut wire| async move {
        let _ = wire.read_head_bytes().await;
        let answer = if number == 1 {
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\noneHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil"
        } else {
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo"
        };
        let _ = wire.write_all(answer.as_bytes()).await;
        let _ = wire.read_to_eof().await;
    })
    .await;
    let (tokens, calls) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    for expected in ["one", "two"] {
        client
            .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .await
            .expect("send request");
        assert_eq!(read_response(&mut client).await.body, expected.as_bytes());
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "each connection has its own token"
    );
}

/// Moving a large body uses up what tokio lets a task do in one go. The check for stray bytes must
/// still see them.
#[tokio::test]
async fn bytes_after_a_large_response_never_answer_the_next_request() {
    const LARGE: usize = 8 << 20;
    let upstream = scripted(|number, mut wire| async move {
        let _ = wire.read_head_bytes().await;
        if number == 1 {
            let mut answer =
                format!("HTTP/1.1 200 OK\r\nContent-Length: {LARGE}\r\n\r\n").into_bytes();
            answer.resize(answer.len() + LARGE, b'x');
            answer.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil");
            let _ = wire.write_all(&answer).await;
        } else {
            let _ = wire
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
                .await;
        }
        let _ = wire.read_to_eof().await;
    })
    .await;
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    for expected in [LARGE, 3] {
        client
            .write_all(b"GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n\r\n")
            .await
            .expect("send request");
        assert_eq!(read_response(&mut client).await.body.len(), expected);
    }
}

/// HTTP-14.
#[tokio::test]
async fn a_pipelined_request_after_a_loop_error_gets_its_own_answer() {
    let upstream = spawn_server(|_| empty_ok()).await;
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream.addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    let pipeline = concat!(
        "GET http://a.example.test/one HTTP/1.1\r\nHost: a.example.test\r\n\
         Via: 1.1 spnego-proxy-test\r\n\r\n",
        "GET http://b.example.test/two HTTP/1.1\r\nHost: b.example.test\r\n\r\n",
    );
    client
        .write_all(pipeline.as_bytes())
        .await
        .expect("send pipelined requests");
    let first = read_response(&mut client).await;
    assert_eq!(first.status(), 502);
    assert_eq!(
        first.header("Proxy-Status"),
        Some("spnego-proxy; error=proxy_loop_detected")
    );
    assert_eq!(first.header("Connection"), None);
    let second = read_response(&mut client).await;
    assert_eq!(second.status(), 200);
    assert_eq!(upstream.request_count(), 1);
    assert_eq!(upstream.requests()[0].target(), "http://b.example.test/two");
    drop(client);
}

/// HTTP-14.
#[tokio::test]
async fn a_pipelined_request_after_a_complete_upload_error_is_answered_in_order() {
    const FIXED: &str = "Content-Length: 8\r\n\r\nbody-one";
    const CHUNKED: &str = "Transfer-Encoding: chunked\r\n\r\n8\r\nbody-one\r\n0\r\n\r\n";
    const BAD_HEAD: &[u8] = b"NOT HTTP\r\n\r\n";
    const BAD_CHUNK: &[u8] =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\nx\r\n0\r\n\r\n";
    for (body, reply) in [
        (FIXED, BAD_HEAD),
        (CHUNKED, BAD_HEAD),
        (FIXED, BAD_CHUNK),
        (CHUNKED, BAD_CHUNK),
    ] {
        let seen = Arc::new(Mutex::new(Vec::<(String, Vec<u8>)>::new()));
        let record = Arc::clone(&seen);
        let upstream = scripted(move |number, mut wire| {
            let record = Arc::clone(&record);
            async move {
                let head_bytes = wire.read_head_bytes().await.expect("upstream head");
                let head = parse_head(&head_bytes);
                let mut forwarded = Vec::new();
                if let Some(length) = head.header("Content-Length") {
                    let length: usize = length.parse().expect("numeric length");
                    forwarded = wire.read_exact(length).await.expect("fixed body");
                } else if head.header("Transfer-Encoding").is_some() {
                    loop {
                        let byte = wire.read_exact(1).await.expect("chunk byte");
                        forwarded.push(byte[0]);
                        if forwarded.ends_with(b"0\r\n\r\n") {
                            break;
                        }
                    }
                }
                record
                    .lock()
                    .expect("record lock")
                    .push((head.target().to_owned(), forwarded));
                if number == 1 {
                    let _ = wire.write_all(reply).await;
                } else {
                    let _ = wire
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecond",
                        )
                        .await;
                }
            }
        })
        .await;
        let (tokens, _) = ok_tokens("tok");
        let proxy = RunningProxy::start(config(upstream, tokens)).await;
        let mut client = Wire::connect(proxy.addr).await;
        let pipeline = format!(
            "POST http://example.test/first HTTP/1.1\r\nHost: example.test\r\n{body}\
             GET http://example.test/second HTTP/1.1\r\nHost: example.test\r\n\r\n"
        );
        client
            .write_all(pipeline.as_bytes())
            .await
            .expect("send pipeline");
        let first = read_response(&mut client).await;
        assert_eq!(first.status(), 502, "{body}");
        assert_eq!(
            first.header("Proxy-Status"),
            Some("spnego-proxy; error=http_protocol_error"),
            "{body}"
        );
        assert_eq!(first.header("Connection"), None, "{body}");
        let second = read_response(&mut client).await;
        assert_eq!(second.status(), 200, "{body}");
        assert_eq!(second.body, b"second", "{body}");

        let recorded = seen.lock().expect("record lock").clone();
        assert_eq!(recorded.len(), 2, "{body}");
        assert_eq!(recorded[0].0, "http://example.test/first", "{body}");
        assert!(
            recorded[0]
                .1
                .windows(b"body-one".len())
                .any(|window| window == b"body-one"),
            "{body}: {:?}",
            String::from_utf8_lossy(&recorded[0].1)
        );
        assert!(
            !recorded[0].1.windows(4).any(|window| window == b"GET "),
            "{body}"
        );
        assert_eq!(recorded[1].0, "http://example.test/second", "{body}");
        assert!(recorded[1].1.is_empty(), "{body}");
        drop(client);
    }
}

#[tokio::test]
async fn the_second_connect_uses_the_same_ticket_but_a_new_authenticator() {
    struct Ticket(u32);
    impl Mint for Ticket {
        fn mint(&mut self) -> Option<String> {
            self.0 += 1;
            Some(self.0.to_string())
        }
    }
    struct Source(Lent);
    impl TokenSource for Source {
        fn token(&mut self) -> Result<String, AuthError> {
            Ok(self.0.lock().unwrap().mint().unwrap())
        }
        fn lend(&self) -> Option<Lent> {
            Some(Arc::clone(&self.0))
        }
        fn refresh(&mut self, _: bool, _: Instant) -> Option<Result<String, AuthError>> {
            panic!("a request that already waited must not cause a refresh")
        }
    }
    let upstream = spawn_server(|_| {
        b"HTTP/1.1 407 Proxy Authentication Required\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".to_vec()
    }).await;
    let (tokens, worker) = queue::start(|| Source(Arc::new(Mutex::new(Ticket(0)))));
    let proxy = RunningProxy::start(config(upstream.addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"CONNECT x.test:443 HTTP/1.1\r\nHost: x.test:443\r\n\r\n")
        .await
        .unwrap();
    let response = read_response(&mut client).await;
    assert_eq!(response.status(), 502);
    assert_eq!(
        response.header("Proxy-Status"),
        Some("spnego-proxy; error=proxy_internal_error; received-status=407")
    );
    assert_eq!(response.header("Connection"), Some("close"));
    assert_eq!(upstream.connection_count(), 2);
    let requests = upstream.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].header("Proxy-Authorization"),
        Some("Negotiate 1")
    );
    assert_eq!(
        requests[1].header("Proxy-Authorization"),
        Some("Negotiate 2")
    );
    drop(client);
    proxy.cancel();
    assert!(proxy.wait().await);
    worker.join().unwrap();
}

#[tokio::test]
async fn an_idle_client_occupies_a_place_and_an_excess_client_gets_an_empty_503() {
    let upstream = spawn_server(|_| panic!("no request should reach the upstream")).await;
    let (tokens, calls) = ok_tokens("unused");
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = tokio_util::sync::CancellationToken::new();
    let config = Arc::new(config(upstream.addr, tokens));
    let run = tokio::spawn(spnego_proxy::server::run(
        listener,
        config,
        Some(1),
        Some(Duration::from_secs(2)),
        shutdown.clone(),
    ));
    let idle = Wire::connect(addr).await;
    let mut waiting = Wire::connect(addr).await;
    let start = Instant::now();
    waiting
        .write_all(b"HEAD / HTTP/1.1\r\nHost: x.test\r\n\r\n")
        .await
        .unwrap();
    let response = read_response(&mut waiting).await;
    assert!(start.elapsed() >= Duration::from_millis(2900));
    assert_eq!(response.status(), 503);
    assert_eq!(response.header("Connection"), Some("close"));
    assert_eq!(response.header("Content-Length"), Some("0"));
    assert_eq!(response.header("Retry-After"), None);
    assert_eq!(
        response.header("Proxy-Status"),
        Some("spnego-proxy; error=proxy_internal_response")
    );
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    drop((waiting, idle));
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut next = Wire::connect(addr).await;
    next.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let response = timeout(Duration::from_secs(2), read_response(&mut next))
        .await
        .unwrap();
    assert_eq!(response.status(), 400);
    drop(next);
    shutdown.cancel();
    assert!(run.await.unwrap());
}

#[tokio::test]
async fn authenticated_keep_alive_skips_due_refresh_and_an_open_breaker() {
    use spnego_proxy::auth::breaker::Breaker;
    use std::sync::atomic::{AtomicBool, AtomicUsize};

    struct Ticket(Arc<AtomicBool>);
    impl Mint for Ticket {
        fn mint(&mut self) -> Option<String> {
            panic!("must reuse the connection")
        }
        fn usable(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }
    struct Source {
        ticket: Lent,
        calls: Arc<AtomicUsize>,
    }
    impl TokenSource for Source {
        fn token(&mut self) -> Result<String, AuthError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok("first-token".into())
            } else {
                Err(AuthError::Credential("login refused".into()))
            }
        }
        fn lend(&self) -> Option<Lent> {
            Some(Arc::clone(&self.ticket))
        }
        fn due(&self) -> Option<SystemTime> {
            Some(SystemTime::UNIX_EPOCH)
        }
        fn refresh(&mut self, _: bool, _: Instant) -> Option<Result<String, AuthError>> {
            panic!("reuse must not trigger a refresh")
        }
    }
    let valid = Arc::new(AtomicBool::new(true));
    let calls = Arc::new(AtomicUsize::new(0));
    let source = Source {
        ticket: Arc::new(Mutex::new(Ticket(Arc::clone(&valid)))),
        calls: Arc::clone(&calls),
    };
    let (tokens, worker) = queue::start(move || Breaker::new(source, 1, Duration::from_secs(60)));
    let upstream = spawn_server(|_| empty_ok()).await;
    let proxy = RunningProxy::start(config(upstream.addr, tokens.clone())).await;
    let mut client = Wire::connect(proxy.addr).await;
    for path in ["first", "due", "open"] {
        if path == "open" {
            valid.store(false, Ordering::SeqCst);
            assert!(matches!(tokens.get().await, Err(AuthError::Credential(_))));
            assert!(matches!(
                tokens.get().await,
                Err(AuthError::BreakerOpen { .. })
            ));
        }
        client
            .write_all(
                format!("GET http://example.test/{path} HTTP/1.1\r\nHost: example.test\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        assert_eq!(read_response(&mut client).await.status(), 200);
    }
    drop((client, tokens));
    proxy.cancel();
    assert!(proxy.wait().await);
    worker.join().unwrap();
    assert_eq!(upstream.connection_count(), 1);
    let requests = upstream.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(
        requests[0].header("Proxy-Authorization"),
        Some("Negotiate first-token")
    );
    assert!(
        requests[1..]
            .iter()
            .all(|r| r.header("Proxy-Authorization").is_none())
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[derive(Clone, Copy, Debug)]
enum Upload {
    Stalls,
    Floods,
}

#[derive(Clone, Copy, Debug)]
enum Refusal {
    WaitsForTheEnd(Duration),
    InParts(Duration),
    WithoutLength(Duration),
}

async fn drain(stream: &mut (impl AsyncRead + Unpin)) -> bool {
    let mut rest = vec![0; 65536];
    loop {
        match stream.read(&mut rest).await {
            Ok(0) => return true,
            Ok(_) => {}
            Err(_) => return false,
        }
    }
}

async fn refuse<S: AsyncRead + AsyncWrite + Unpin>(stream: S, upload: Upload, refusal: Refusal) {
    let (mut read, mut write) = tokio::io::split(stream);
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(read.read_u8().await.expect("read the head"));
    }
    if let Upload::Floods = upload {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let head = match refusal {
        Refusal::WithoutLength(_) => &b"HTTP/1.1 413 Content Too Large\r\n\r\n"[..],
        _ => b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 7\r\n\r\n",
    };
    write.write_all(head).await.expect("send the head");
    let (parts, gap) = match refusal {
        Refusal::WaitsForTheEnd(idle) => {
            write.write_all(b"ref").await.expect("start the body");
            write.flush().await.expect("start the body");
            tokio::time::sleep(idle).await;
            let clean = drain(&mut read).await;
            assert!(clean, "no clean end");
            write.write_all(b"used").await.expect("finish the body");
            write.flush().await.expect("finish the body");
            return;
        }
        Refusal::InParts(gap) => (&["re", "fu", "se", "d"][..], gap),
        Refusal::WithoutLength(gap) => (&["ref", "used"][..], gap),
    };
    let send = async {
        for (number, part) in parts.iter().enumerate() {
            if number > 0 {
                tokio::time::sleep(gap).await;
            }
            write.write_all(part.as_bytes()).await.expect("send a part");
            write.flush().await.expect("send a part");
        }
        let _ = write.shutdown().await;
    };
    tokio::select! {
        () = send => {}
        _ = drain(&mut read) => {}
    }
}

async fn refused_upload(
    upload: Upload,
    refusal: Refusal,
    limit: Option<Duration>,
    direct: bool,
    tls: Option<&'static SupportedProtocolVersion>,
) -> Duration {
    const BODY: usize = 16 << 20;
    let acceptor = tls.map(|version| {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(["proxy.test".to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], key)
            .unwrap();
        TlsAcceptor::from(Arc::new(config))
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let server = listener.local_addr().expect("address");
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        match acceptor {
            None => refuse(stream, upload, refusal).await,
            Some(tls) => {
                let stream = tls.accept(stream).await.expect("handshake");
                refuse(stream, upload, refusal).await;
            }
        }
    });

    let (tokens, _) = ok_tokens("tok");
    let mut config = config(server, tokens);
    config.response_timeout = limit;
    if direct {
        config.noproxy = NoProxy::parse("127.0.0.1");
    }
    if tls.is_some() {
        config.upstream.tls = Some(Tls::new(&server.to_string(), "", true).unwrap());
    }
    let proxy = RunningProxy::start(config).await;
    let mut client = TcpStream::connect(proxy.addr).await.expect("connect");
    let begin = Instant::now();
    let head = format!(
        "POST http://{server}/ HTTP/1.1\r\nHost: {server}\r\nContent-Length: {BODY}\r\n\r\n"
    );
    client.write_all(head.as_bytes()).await.expect("send head");
    let (mut read, mut write) = client.split();
    let send = async {
        let size = match upload {
            Upload::Stalls => 8 << 10,
            Upload::Floods => BODY,
        };
        let _ = write.write_all(&vec![b'x'; size]).await;
        std::future::pending::<()>().await;
    };
    let case = format!("{upload:?}, {refusal:?}, {limit:?}, direct: {direct}, TLS: {tls:?}");
    let mut answer = Vec::new();
    let receive = async {
        while !answer.ends_with(b"\r\n\r\nrefused") {
            let n = read.read_buf(&mut answer).await.expect(&case);
            assert!(n > 0, "{case}: cut: {}", String::from_utf8_lossy(&answer));
        }
    };
    tokio::select! {
        done = timeout(Duration::from_secs(8), receive) => done.expect(&case),
        () = send => unreachable!(),
    }
    assert!(answer.starts_with(b"HTTP/1.1 413 "), "{case}");
    begin.elapsed()
}

async fn refused_uploads(refusal: Refusal, limit: Option<Duration>) -> Duration {
    let mut runs = tokio::task::JoinSet::new();
    for upload in [Upload::Stalls, Upload::Floods] {
        for (direct, tls) in [
            (true, None),
            (false, None),
            (false, Some(&rustls::version::TLS12)),
            (false, Some(&rustls::version::TLS13)),
        ] {
            runs.spawn(refused_upload(upload, refusal, limit, direct, tls));
        }
    }
    runs.join_all().await.into_iter().min().expect("some runs")
}

/// HTTP-18.
#[tokio::test]
async fn a_server_that_waits_for_the_end_of_a_refused_upload_gets_it() {
    let seconds = Duration::from_secs;
    let late = Refusal::WaitsForTheEnd(Duration::from_millis(5500));
    let ready = Refusal::WaitsForTheEnd(Duration::ZERO);
    let (default, unlimited, short, prompt) = tokio::join!(
        refused_uploads(late, Some(seconds(300))),
        refused_uploads(late, None),
        refused_uploads(ready, Some(seconds(2))),
        refused_uploads(ready, Some(seconds(300))),
    );
    for (waited, pause) in [(default, 5), (unlimited, 5), (short, 1), (prompt, 5)] {
        assert!(waited >= seconds(pause), "{waited:?} for {pause} s");
    }
}

/// HTTP-18.
#[tokio::test]
async fn a_server_that_still_answers_a_refused_upload_sees_no_end() {
    tokio::join!(
        refused_uploads(
            Refusal::InParts(Duration::from_secs(2)),
            Some(Duration::from_secs(300)),
        ),
        refused_uploads(Refusal::InParts(Duration::from_secs(2)), None),
        refused_uploads(
            Refusal::InParts(Duration::from_millis(400)),
            Some(Duration::from_secs(2)),
        ),
    );
}

/// HTTP-18.
#[tokio::test]
async fn a_refused_upload_does_not_end_before_an_answer_without_a_length() {
    let seconds = Duration::from_secs;
    tokio::join!(
        refused_uploads(Refusal::WithoutLength(seconds(6)), Some(seconds(300))),
        refused_uploads(Refusal::WithoutLength(seconds(6)), None),
        refused_uploads(Refusal::WithoutLength(seconds(2)), Some(seconds(3))),
    );
}

/// HTTP-18.
#[tokio::test]
async fn an_early_error_survives_a_client_that_keeps_sending() {
    let (report, mut uploaded) = tokio::sync::mpsc::unbounded_channel();
    let upstream = scripted(move |_, mut wire| {
        let report = report.clone();
        async move {
            let _ = wire.read_head_bytes().await;
            let _ = wire
                .write_all(b"HTTP/1.1 413 Too Large\r\nContent-Length: 4\r\n\r\nstop")
                .await;
            let _ = report.send(wire.read_to_eof().await.0.len());
        }
    })
    .await;
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    let head = "POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: 9000000\r\n\r\n";
    client.write_all(head.as_bytes()).await.expect("send head");
    let answer = read_response(&mut client).await;
    assert_eq!((answer.status(), &answer.body[..]), (413, &b"stop"[..]));
    assert_eq!(answer.header("Connection"), Some("close"));
    for _ in 0..20 {
        client.write_all(&[b'x'; 1000]).await.expect("send on");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let (rest, error) = client.read_to_eof().await;
    assert!(rest.is_empty() && error.is_none(), "{error:?}");
    assert_eq!(uploaded.recv().await, Some(0), "the upload went on");
}

/// TUNNEL-6.
#[tokio::test]
async fn an_agreement_that_is_seen_after_the_setup_limit_opens_no_tunnel() {
    use std::io::{Read, Write};
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = upstream.local_addr().unwrap();
    let agreed = std::thread::spawn(move || {
        let (mut stream, _) = upstream.accept().unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            head.extend(byte);
        }
        std::thread::sleep(Duration::from_millis(100));
        stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        let _ = stream.read(&mut [0]);
    });
    let (tokens, _) = ok_tokens("tok");
    let mut config = config(address, tokens);
    config.tunnel_setup_timeout = Some(Duration::from_millis(300));
    let proxy = RunningProxy::start(config).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"CONNECT x.test:443 HTTP/1.1\r\nHost: x.test:443\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    std::thread::sleep(Duration::from_millis(500));
    let response = read_response(&mut client).await;
    assert_eq!(response.status(), 504);
    assert_eq!(
        response.header("Proxy-Status"),
        Some("spnego-proxy; error=http_response_timeout")
    );
    drop(client);
    agreed.join().unwrap();
}

/// TUNNEL-6.
#[tokio::test(start_paused = true)]
async fn no_setup_gets_a_tunnel_at_its_limit_even_if_a_later_one_ends_earlier() {
    // The clock would jump to the next timer if nothing but the sockets were busy.
    let (release, released) = std::sync::mpsc::channel::<()>();
    let busy = tokio::task::spawn_blocking(move || released.recv());
    let ms = Duration::from_millis;
    for (early, status) in [(1, 200), (0, 504)] {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut setups = Vec::new();
        for limit in [ms(5000), ms(2000)] {
            let (tokens, _) = ok_tokens("tok");
            let mut config = config(listener.local_addr().unwrap(), tokens);
            config.response_timeout = None;
            config.dialer.timeout = None;
            config.tunnel_setup_timeout = Some(limit);
            let proxy = RunningProxy::start(config).await;
            let mut client = Wire::connect(proxy.addr).await;
            client
                .write_all(b"CONNECT x.test:443 HTTP/1.1\r\nHost: x.test:443\r\n\r\n")
                .await
                .unwrap();
            let mut upstream = Wire::new(listener.accept().await.unwrap().0);
            upstream.read_head_bytes().await.unwrap();
            setups.push((proxy, client, upstream));
            if setups.len() == 1 {
                tokio::time::advance(ms(1000)).await;
            }
        }
        for _ in 0..2 {
            let (_proxy, mut client, mut upstream) = setups.pop().unwrap();
            let agreement = upstream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            if early == 0 {
                agreement.await.unwrap();
                tokio::time::advance(ms(2000)).await;
            } else {
                tokio::time::advance(ms(2000 - early)).await;
                agreement.await.unwrap();
            }
            let answer = parse_head(&client.read_head_bytes().await.unwrap());
            assert_eq!(answer.status(), status);
            tokio::time::advance(ms(early)).await;
        }
    }
    release.send(()).unwrap();
    busy.await.unwrap().unwrap();
}

/// TUNNEL-6.
#[tokio::test]
async fn the_first_of_two_limits_names_the_failure_even_when_both_are_seen_late() {
    for (response, setup, expected) in [
        (200, 500, "connection_read_timeout"),
        (500, 200, "http_response_timeout"),
    ] {
        let upstream = scripted(|_, mut wire| async move {
            let _ = wire.read_head_bytes().await;
            let _ = wire.read_to_eof().await;
        })
        .await;
        let (tokens, _) = ok_tokens("tok");
        let mut config = config(upstream, tokens);
        config.response_timeout = Some(Duration::from_millis(response));
        config.tunnel_setup_timeout = Some(Duration::from_millis(setup));
        let proxy = RunningProxy::start(config).await;
        let mut client = Wire::connect(proxy.addr).await;
        client
            .write_all(b"CONNECT x.test:443 HTTP/1.1\r\nHost: x.test:443\r\n\r\n")
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        std::thread::sleep(Duration::from_millis(700));
        let answer = read_response(&mut client).await;
        assert_eq!(answer.status(), 504);
        let status = format!("spnego-proxy; error={expected}");
        assert_eq!(answer.header("Proxy-Status"), Some(status.as_str()));
    }
}

/// TUNNEL-17.
#[tokio::test]
async fn busy_tunnels_do_not_delay_the_end_of_the_drain() {
    use std::io::{Read, Write};
    const DRAIN: Duration = Duration::from_millis(400);
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = upstream.local_addr().unwrap();
    std::thread::spawn(move || {
        while let Ok((mut stream, _)) = upstream.accept() {
            std::thread::spawn(move || {
                let _ = stream.read(&mut [0; 4096]);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                while stream.write_all(&vec![1; 1 << 18]).is_ok() {}
            });
        }
    });
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start_with_drain(config(address, tokens), Some(DRAIN)).await;
    let clients: Vec<_> = (0..3)
        .map(|_| {
            let address = proxy.addr;
            std::thread::spawn(move || {
                let mut stream = std::net::TcpStream::connect(address).unwrap();
                stream
                    .write_all(b"CONNECT x.test:443 HTTP/1.1\r\nHost: x.test:443\r\n\r\n")
                    .unwrap();
                let (mut buffer, mut total) = (vec![0; 1 << 18], 0);
                loop {
                    match stream.read(&mut buffer) {
                        Ok(count @ 1..) => total += count,
                        end => return (total, end),
                    }
                }
            })
        })
        .collect();
    tokio::time::sleep(DRAIN).await;
    let start = Instant::now();
    proxy.cancel();
    assert!(!proxy.wait().await);
    let taken = start.elapsed();
    assert!(taken >= DRAIN && taken < DRAIN * 2, "{taken:?}");
    for client in clients {
        let (total, end) = client.join().unwrap();
        assert!(total > 10 << 20, "{total} bytes");
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::ConnectionReset);
    }
}

/// TUNNEL-17.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn tunnels_on_many_threads_are_served_and_cut() {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let upstream = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let mut wire = Wire::new(listener.accept().await.unwrap().0);
            tokio::spawn(async move {
                wire.read_head_bytes().await.unwrap();
                wire.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                while let Ok(data) = wire.read_exact(4).await {
                    wire.write_all(&data).await.unwrap();
                }
            });
        }
    });
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shutdown = tokio_util::sync::CancellationToken::new();
    let (tokens, _) = ok_tokens("tok");
    let run = tokio::spawn(spnego_proxy::server::run(
        listener,
        Arc::new(config(upstream, tokens)),
        None,
        Some(Duration::from_millis(100)),
        shutdown.clone(),
    ));
    let mut clients = Vec::new();
    for _ in 0..6 {
        let mut client = Wire::connect(addr).await;
        client
            .write_all(b"CONNECT x.test:443 HTTP/1.1\r\nHost: x.test:443\r\n\r\n")
            .await
            .unwrap();
        let head = parse_head(&client.read_head_bytes().await.unwrap());
        assert_eq!(head.status(), 200);
        clients.push(client);
    }
    for (number, client) in clients.iter_mut().enumerate() {
        let data = format!("{number:04}");
        client.write_all(data.as_bytes()).await.unwrap();
        assert_eq!(client.read_exact(4).await.unwrap(), data.as_bytes());
    }
    shutdown.cancel();
    assert!(!run.await.unwrap(), "nothing was cut");
    for client in &mut clients {
        let (rest, error) = client.read_to_eof().await;
        assert_eq!(rest, b"");
        assert_eq!(error.unwrap().kind(), std::io::ErrorKind::ConnectionReset);
    }
}

#[tokio::test]
async fn bodies_arrive_whole_on_kept_and_on_new_connections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let echo = tokio::spawn(async move {
        loop {
            let mut wire = Wire::new(listener.accept().await.unwrap().0);
            for _ in 0..3 {
                let Ok(head) = wire.read_head_bytes().await else {
                    break;
                };
                let head = parse_head(&head);
                let length = head
                    .header("Content-Length")
                    .map_or(0, |n| n.parse().unwrap());
                let body = wire.read_exact(length).await.unwrap();
                let answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n");
                wire.write_all(&[answer.into_bytes(), body].concat())
                    .await
                    .unwrap();
            }
        }
    });
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(addr, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    for (turn, size) in [
        0,
        5,
        14_000,
        20_000,
        300_000,
        16_384,
        1 << 20,
        100,
        0,
        70_000,
    ]
    .into_iter()
    .enumerate()
    {
        let body: Vec<u8> = (0..size)
            .map(|i| u8::try_from((i * 7 + turn) % 251).unwrap())
            .collect();
        let head = format!(
            "POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\nContent-Length: {size}\r\n\r\n"
        );
        let next = "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";
        client
            .write_all(&[head.as_bytes(), &body, next.as_bytes()].concat())
            .await
            .unwrap();
        let answer = timeout(Duration::from_secs(10), read_response(&mut client));
        assert!(answer.await.unwrap().body == body, "{size} bytes");
        let answer = timeout(Duration::from_secs(10), read_response(&mut client));
        assert_eq!(answer.await.unwrap().body, b"");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    echo.abort();
}

async fn agreed(idle: Option<Duration>) -> (Box<Tunnel>, TcpStream, Wire) {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(local.local_addr().unwrap())
        .await
        .unwrap();
    let (near, address) = local.accept().await.unwrap();
    let mut config = config(upstream.local_addr().unwrap(), ok_tokens("tok").0);
    config.idle_timeout = idle;
    client
        .write_all(b"CONNECT x.test:443 HTTP/1.1\r\nHost: x.test:443\r\n\r\n")
        .await
        .unwrap();
    let agree = async {
        let mut far = Wire::new(upstream.accept().await.unwrap().0);
        far.read_head_bytes().await.unwrap();
        far.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        far
    };
    let serve = serve(near, address, Arc::new(config), CancellationToken::new());
    let (tunnel, far) = tokio::join!(serve, agree);
    (tunnel.expect("a tunnel"), client, far)
}

/// TUNNEL-17.
#[tokio::test]
async fn a_cut_before_the_first_step_of_a_tunnel_resets_both_sides() {
    let (tunnel, client, mut far) = agreed(None).await;
    let (sessions, force) = (TaskTracker::new(), CancellationToken::new());
    Lot::new(sessions.clone(), force.clone()).run(tunnel, (None, None));
    force.cancel();
    sessions.close();
    sessions.wait().await;
    for wire in [&mut Wire::new(client), &mut far] {
        let (rest, error) = wire.read_to_eof().await;
        assert_eq!(rest, b"");
        assert_eq!(error.unwrap().kind(), std::io::ErrorKind::ConnectionReset);
    }
}

/// TUNNEL-16.
#[tokio::test]
async fn the_idle_limit_counts_from_the_agreement_and_not_from_the_head() {
    let idle = Duration::from_millis(800);
    let (tunnel, client, mut far) = agreed(Some(idle)).await;
    let begin = Instant::now();
    Lot::new(TaskTracker::new(), CancellationToken::new()).run(tunnel, (None, None));
    std::thread::sleep(idle * 3 / 4);
    let mut client = Wire::new(client);
    client.read_head_bytes().await.unwrap();
    let (rest, error) = far.read_to_eof().await;
    assert_eq!(rest, b"");
    assert_eq!(error.unwrap().kind(), std::io::ErrorKind::ConnectionReset);
    let took = begin.elapsed();
    assert!(took < idle * 3 / 2, "{took:?}");
}

/// TUNNEL-18.
#[cfg(target_os = "linux")]
#[test]
fn a_clean_drain_leaves_no_poll_instance() {
    let program = std::env::current_exe().unwrap();
    let only = "a_clean_drain_leaves_no_poll_instance_alone";
    let run = std::process::Command::new(program)
        .args(["--ignored", "--exact", only])
        .output()
        .unwrap();
    assert!(run.status.success(), "{run:?}");
}

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "counts the descriptors of the process, so the test above runs it alone"]
async fn a_clean_drain_leaves_no_poll_instance_alone() {
    let polls = || {
        let all = std::fs::read_dir("/proc/self/fd").unwrap();
        all.filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
            .filter(|target| target.to_string_lossy().contains("eventpoll"))
            .count()
    };
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let before = polls();
    let config = config(upstream.local_addr().unwrap(), ok_tokens("tok").0);
    let proxy = RunningProxy::start(config).await;
    let mut client = Wire::connect(proxy.addr).await;
    client
        .write_all(b"CONNECT x.test:443 HTTP/1.1\r\nHost: x.test:443\r\n\r\n")
        .await
        .unwrap();
    let mut far = Wire::new(upstream.accept().await.unwrap().0);
    far.read_head_bytes().await.unwrap();
    far.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
    client.read_head_bytes().await.unwrap();
    assert!(polls() > before);
    drop((client, far));
    proxy.cancel();
    assert!(proxy.wait().await);
    let gone = async {
        while polls() > before {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(Duration::from_secs(5), gone).await.expect("closed");
}

/// Without a response timeout only what a test is about ends the bound within its time.
#[cfg(target_os = "linux")]
fn patient(upstream: std::net::SocketAddr) -> Config {
    let mut config = config(upstream, ok_tokens("tok").0);
    config.response_timeout = None;
    config
}

/// Looks at the proxy's own socket that is connected to `peer`. A quick reader leaves a size that is no bound.
#[cfg(target_os = "linux")]
fn bounded(peer: std::net::SocketAddr) -> Option<bool> {
    use std::os::fd::BorrowedFd;
    let found = (3..4096).find_map(|fd| {
        // SAFETY: a number that is no open socket only makes the calls below fail.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let socket = socket2::SockRef::from(&fd);
        let other = socket.peer_addr().ok()?.as_socket()?;
        (other == peer).then(|| socket.tcp_notsent_lowat().unwrap())
    });
    found.map(|size| (1..1 << 30).contains(&size))
}

#[cfg(target_os = "linux")]
async fn wait_for_the_bound(peer: std::net::SocketAddr) {
    let seen = async {
        while bounded(peer) != Some(true) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    timeout(Duration::from_secs(5), seen)
        .await
        .expect("a bound");
}

/// A bound wakes the writer less often, so a slow server would seem to have stopped reading.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn only_a_download_has_a_bound() {
    const SIZE: usize = 8 << 20;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let proxy = RunningProxy::start(config(address, ok_tokens("tok").0)).await;
    let client = TcpStream::connect(proxy.addr).await.unwrap();
    let here = client.local_addr().unwrap();
    let mut client = Wire::new(client);

    let head = "POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\nContent-Length: 600000\r\n\r\n";
    client.write_all(head.as_bytes()).await.unwrap();
    client.write_all(&vec![b'x'; 100_000]).await.unwrap();
    let mut server = Wire::new(listener.accept().await.unwrap().0);
    server.read_head_bytes().await.unwrap();
    server.read_exact(100_000).await.unwrap();
    assert_eq!(bounded(address), Some(false), "an upload");
    client.write_all(&vec![b'x'; 500_000]).await.unwrap();
    server.read_exact(500_000).await.unwrap();
    server.write_all(&empty_ok()).await.unwrap();
    assert_eq!(read_response(&mut client).await.status(), 200);

    let head = "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";
    client.write_all(head.as_bytes()).await.unwrap();
    server.read_head_bytes().await.unwrap();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n");
    let answer = [head.as_bytes(), &vec![b'x'; SIZE]].concat();
    let sending = tokio::spawn(async move { server.write_all(&answer).await.map(|()| server) });
    client.read_head_bytes().await.unwrap();
    wait_for_the_bound(here).await;
    client.read_exact(SIZE).await.unwrap();
    let _server = sending.await.unwrap().unwrap();

    let head = "CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n";
    client.write_all(head.as_bytes()).await.unwrap();
    let mut server = Wire::new(listener.accept().await.unwrap().0);
    server.read_head_bytes().await.unwrap();
    let agreement = b"HTTP/1.1 200 OK\r\n\r\nhello";
    server.write_all(agreement).await.unwrap();
    client.read_head_bytes().await.unwrap();
    client.read_exact(5).await.unwrap();
    assert_eq!(bounded(here), Some(false), "a tunnel");
}

/// The server answers before it reads, and the client reads nothing until it has sent its body.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_answer_that_comes_during_the_upload_has_no_bound() {
    const LARGE: usize = 6 << 20;
    let upstream = scripted(|_, mut wire| async move {
        wire.read_head_bytes().await.unwrap();
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {LARGE}\r\n\r\n");
        wire.write_all(head.as_bytes()).await.unwrap();
        wire.write_all(&vec![b'y'; LARGE]).await.unwrap();
        wire.read_exact(4 * LARGE).await.unwrap();
    })
    .await;
    let proxy = RunningProxy::start(config(upstream, ok_tokens("tok").0)).await;
    let client = TcpStream::connect(proxy.addr).await.unwrap();
    let here = client.local_addr().unwrap();
    let mut client = Wire::new(client);
    let head = "POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\n";
    let head = format!("{head}Content-Length: {}\r\n\r\n", 4 * LARGE);
    client.write_all(head.as_bytes()).await.unwrap();
    let sent = client.write_all(&vec![b'x'; 4 * LARGE]).await;
    sent.expect("the upload goes on");
    assert_eq!(bounded(here), Some(false));
    client.read_head_bytes().await.unwrap();
    client.read_exact(LARGE).await.unwrap();
}

/// The upload is complete before most of the answer comes, and none of it waits in the socket.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_answer_that_began_during_the_upload_never_gets_a_bound() {
    const SIZE: usize = 1 << 20;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let proxy = RunningProxy::start(config(address, ok_tokens("tok").0)).await;
    let client = TcpStream::connect(proxy.addr).await.unwrap();
    let here = client.local_addr().unwrap();
    let mut client = Wire::new(client);
    let head = b"POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\na";
    client.write_all(head).await.unwrap();
    let mut server = Wire::new(listener.accept().await.unwrap().0);
    server.read_head_bytes().await.unwrap();
    server.read_exact(1).await.unwrap();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n");
    server.write_all(head.as_bytes()).await.unwrap();
    client.read_head_bytes().await.unwrap();
    server.write_all(b"y").await.unwrap();
    client.read_exact(1).await.unwrap();
    client.write_all(b"b").await.unwrap();
    server.read_exact(1).await.unwrap();
    server.write_all(&vec![b'y'; SIZE - 1]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(bounded(here), Some(false));
    client.read_exact(SIZE - 1).await.unwrap();
}

/// The first look comes before the bound, so nothing has to wait for the timer.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_client_whose_next_request_waits_gets_no_bound() {
    const SIZE: usize = 1 << 20;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let proxy = RunningProxy::start(config(address, ok_tokens("tok").0)).await;
    let client = TcpStream::connect(proxy.addr).await.unwrap();
    let here = client.local_addr().unwrap();
    let mut client = Wire::new(client);
    let get = b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";
    client.write_all(get).await.unwrap();
    let mut server = Wire::new(listener.accept().await.unwrap().0);
    server.read_head_bytes().await.unwrap();
    let head = "POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\nContent-Length: 100000\r\n\r\n";
    client.write_all(head.as_bytes()).await.unwrap();
    client.write_all(&vec![b'x'; 100_000]).await.unwrap();

    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n");
    let answer = [head.as_bytes(), &vec![b'y'; SIZE]].concat();
    let sending = tokio::spawn(async move { server.write_all(&answer).await.map(|()| server) });
    client.read_head_bytes().await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(bounded(here), Some(false));
    client.read_exact(SIZE).await.unwrap();
    sending.await.unwrap().unwrap();
}

/// The server finishes one answer before it begins the other, and the client reads them the other way round.
#[cfg(target_os = "linux")]
async fn reads_the_other_answer_first(limit: Option<Duration>) {
    const SIZE: usize = 2 << 20;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut config = config(listener.local_addr().unwrap(), ok_tokens("tok").0);
    config.response_timeout = limit;
    let proxy = RunningProxy::start(config).await;
    let mut ends = Vec::new();
    for _ in 0..2 {
        let mut client = TcpStream::connect(proxy.addr).await.unwrap();
        let get = b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";
        client.write_all(get).await.unwrap();
        let mut server = Wire::new(listener.accept().await.unwrap().0);
        server.read_head_bytes().await.unwrap();
        ends.push((client, server.into_inner()));
    }
    let [(mut client, mut server), (mut other, mut last)] = ends.try_into().ok().unwrap();
    socket2::SockRef::from(&server)
        .set_send_buffer_size(64 << 10)
        .unwrap();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n");
    let answer = [head.as_bytes(), &vec![b'y'; SIZE]].concat();
    let sending = tokio::spawn(async move {
        server.write_all(&answer).await.unwrap();
        last.write_all(&empty_ok()).await.unwrap();
        (server, last)
    });
    let mut status = [0; 12];
    let first = timeout(Duration::from_secs(60), other.read_exact(&mut status)).await;
    assert!(first.is_ok(), "a response timeout of {limit:?}");
    assert_eq!(&status, b"HTTP/1.1 200", "a response timeout of {limit:?}");
    let mut answer = vec![0; head.len() + SIZE];
    client.read_exact(&mut answer).await.unwrap();
    sending.await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn an_answer_that_waits_for_another_connection_does_not_wait_for_ever() {
    reads_the_other_answer_first(None).await;
}

/// The paused clock would jump to the timeout whenever the sockets are quiet.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn an_answer_that_waits_for_another_connection_does_not_time_out() {
    let short = reads_the_other_answer_first(Some(Duration::from_secs(1)));
    tokio::join!(
        short,
        reads_the_other_answer_first(Some(Duration::from_secs(5)))
    );
}

#[cfg(target_os = "linux")]
const FITS: usize = 1 << 20;

#[cfg(target_os = "linux")]
async fn fitting_answers() -> std::net::SocketAddr {
    scripted(|_, mut wire| async move {
        wire.read_head_bytes().await.unwrap();
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {FITS}\r\n\r\n");
        wire.write_all(head.as_bytes()).await.unwrap();
        wire.write_all(&vec![b'y'; FITS]).await.unwrap();
    })
    .await
}

/// The answer fits into the sockets, so the proxy could be done with a client that reads later.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_bound_does_not_keep_a_place_that_somebody_waits_for() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let config = Arc::new(patient(fitting_answers().await));
    let run = server::run(listener, config, Some(1), None, CancellationToken::new());
    tokio::spawn(run);
    let get = b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n";
    let client = TcpStream::connect(address).await.unwrap();
    let here = client.local_addr().unwrap();
    let mut client = Wire::new(client);
    client.write_all(get).await.unwrap();
    wait_for_the_bound(here).await;

    let mut next = Wire::connect(address).await;
    next.write_all(get).await.unwrap();
    let head = next.read_head_bytes().await.unwrap();
    assert!(head.starts_with(b"HTTP/1.1 200"), "{}", head.escape_ascii());
    client.read_head_bytes().await.unwrap();
    client.read_exact(FITS).await.unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_bound_does_not_hold_up_a_proxy_that_stops() {
    let config = patient(fitting_answers().await);
    let proxy = RunningProxy::start_with_drain(config, Some(Duration::from_secs(3))).await;
    let client = TcpStream::connect(proxy.addr).await.unwrap();
    let here = client.local_addr().unwrap();
    let mut client = Wire::new(client);
    let get = b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";
    client.write_all(get).await.unwrap();
    wait_for_the_bound(here).await;
    proxy.cancel();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_ne!(bounded(here), Some(true), "no time is lost");
    assert!(proxy.wait().await, "the answer was cut");
    client.read_head_bytes().await.unwrap();
    client.read_exact(FITS).await.unwrap();
}

/// The client reads the first answer only when its second request is on the way. A later request finds the bound in force.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_client_that_sends_all_before_it_reads_does_not_wait_for_ever() {
    const UPLOAD: usize = 16 << 20;
    let cases = [512, 1024, 2048].into_iter();
    let cases = cases.flat_map(|size| [(size, "at once"), (size, "later"), (size, "urgent")]);
    let cases = cases.map(|(size, when)| async move {
        let size = size << 10;
        let upstream = scripted(move |_, mut wire| async move {
            wire.read_head_bytes().await.unwrap();
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n");
            wire.write_all(head.as_bytes()).await.unwrap();
            wire.write_all(&vec![b'y'; size]).await.unwrap();
            wire.read_head_bytes().await.unwrap();
            wire.read_exact(UPLOAD).await.unwrap();
            wire.write_all(&empty_ok()).await.unwrap();
        });
        let proxy = RunningProxy::start(patient(upstream.await)).await;
        let client = TcpStream::connect(proxy.addr).await.unwrap();
        let here = client.local_addr().unwrap();
        let mut client = Wire::new(client);
        let get = b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";
        client.write_all(get).await.unwrap();
        if when != "at once" {
            wait_for_the_bound(here).await;
        }
        if when == "urgent" {
            client.mark();
        }
        let head = "POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\n";
        let head = format!("{head}Content-Length: {UPLOAD}\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        let upload = vec![b'x'; UPLOAD];
        let sent = client.write_all(&upload);
        let sent = tokio::time::timeout(Duration::from_secs(5), sent).await;
        assert!(matches!(sent, Ok(Ok(()))), "{size} bytes, {when}");
        client.read_head_bytes().await.unwrap();
        client.read_exact(size).await.unwrap();
        assert_eq!(read_response(&mut client).await.status(), 200);
    });
    cases.collect::<tokio::task::JoinSet<_>>().join_all().await;
}

/// What is left of the bound could stop an answer that never looks for it.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_bound_ends_with_the_answer() {
    const SIZE: usize = 300_000;
    let upstream = scripted(|_, mut wire| async move {
        wire.read_head_bytes().await.unwrap();
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {SIZE}\r\n\r\n");
        wire.write_all(head.as_bytes()).await.unwrap();
        wire.write_all(&vec![b'y'; SIZE]).await.unwrap();
        wire.read_head_bytes().await.unwrap();
        wire.write_all(&empty_ok()).await.unwrap();
    });
    let proxy = RunningProxy::start(patient(upstream.await)).await;
    let client = TcpSocket::new_v4().unwrap();
    // Otherwise the whole answer may go in before the first look at the bound.
    client.set_recv_buffer_size(16 << 10).unwrap();
    let client = client.connect(proxy.addr).await.unwrap();
    let here = client.local_addr().unwrap();
    let mut client = Wire::new(client);
    let get = b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";
    client.write_all(get).await.unwrap();
    wait_for_the_bound(here).await;
    client.read_head_bytes().await.unwrap();
    client.read_exact(SIZE).await.unwrap();
    client.write_all(get).await.unwrap();
    assert_eq!(read_response(&mut client).await.status(), 200);
    assert_eq!(bounded(here), Some(false));
}

/// TUNNEL-20. A program that ends right after the server has to have written every record.
#[test]
fn a_forced_end_leaves_a_record_of_every_tunnel() {
    let name = "every_tunnel_is_over_when_the_server_returns_from_a_forced_end";
    // After 700 ms the tunnels are at rest.
    let runs = ["0", "700"].map(|wait| {
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name])
            .env("PROXY_TEST_FORCED_END", wait)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn();
        (wait, run.unwrap())
    });
    for (wait, run) in runs {
        let output = run.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        let records = String::from_utf8(output.stderr).unwrap();
        let closed = records.matches(r#""tunnel closed""#).count();
        assert_eq!(closed, 3, "after {wait} ms: {records}");
    }
}

#[tokio::test]
async fn every_tunnel_is_over_when_the_server_returns_from_a_forced_end() {
    let wait = std::env::var("PROXY_TEST_FORCED_END").ok();
    let upstream = scripted(|_, mut wire| async move {
        tokio::spawn(async move {
            wire.read_head_bytes().await.expect("CONNECT");
            wire.write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .await
                .expect("accept");
            wire.read_to_eof().await;
        });
    })
    .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("address");
    let config = Arc::new(config(upstream, ok_tokens("tok").0));
    let shutdown = CancellationToken::new();
    let drain = Some(Duration::from_millis(10));
    let run = server::run(listener, config, None, drain, shutdown.clone());
    let open = async {
        let mut clients = Vec::new();
        for _ in 0..3 {
            let mut client = tokio::net::TcpStream::connect(addr).await.expect("connect");
            client
                .write_all(b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n")
                .await
                .expect("send");
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(client.read_u8().await.expect("answer"));
            }
            assert!(head.starts_with(b"HTTP/1.1 200 "));
            clients.push(client.into_std().expect("socket"));
        }
        if let Some(wait) = &wait {
            tokio::time::sleep(Duration::from_millis(wait.parse().unwrap())).await;
        }
        shutdown.cancel();
        clients
    };
    // Both run in this task, so no other task gets a turn between the end of the server and the check.
    let (drained, clients) = tokio::join!(run, open);
    assert!(!drained);
    for client in clients {
        let error = client.peek(&mut [0]).expect_err("the tunnel is cut");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }
    if wait.is_some() {
        std::process::exit(0);
    }
}
