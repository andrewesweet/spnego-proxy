mod common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use common::{
    RunningProxy, Wire, config, error_tokens, ok_tokens, parse_head, read_response, spawn_server,
};
use spnego_proxy::auth::{AuthError, Lent, Mint, TokenSource, queue};
use spnego_proxy::net::NoProxy;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::time::timeout;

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

/// HTTP-8. A CONNECT after a direct exchange chooses its route afresh and opens a new connection,
/// even when it names the same destination.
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
async fn truncated_chunked_upstream_body_never_looks_complete() {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind truncated upstream");
    let upstream_addr = listener.local_addr().expect("truncated upstream address");
    let upstream_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept proxy connection");
        let mut wire = Wire::new(stream);
        let _ = wire.read_head_bytes().await.expect("read request head");
        wire.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
            .await
            .expect("write partial chunked response");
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
    assert_eq!(head.header("Transfer-Encoding"), Some("chunked"));
    let (partial, error) = client.read_to_eof().await;
    assert!(
        !partial.windows(5).any(|window| window == b"0\r\n\r\n"),
        "client received a complete chunked body: {:?}",
        String::from_utf8_lossy(&partial)
    );
    assert!(
        error.is_some(),
        "proxy closed cleanly after a truncated chunked body"
    );
    timeout(Duration::from_secs(10), upstream_task)
        .await
        .expect("upstream task timed out")
        .expect("upstream task panicked");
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
    let head = parse_head(
        &client
            .read_head_bytes()
            .await
            .expect("read CONNECT response"),
    );
    assert_eq!(head.status(), 200);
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

/// Accepts one connection after another and hands each to `serve`.
async fn scripted<F, Fut>(serve: F) -> std::net::SocketAddr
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

#[tokio::test]
async fn an_answer_before_the_whole_body_ends_the_client_connection() {
    let upstream = scripted(|_, mut wire| async move {
        let _ = wire.read_head_bytes().await;
        let _ = wire
            .write_all(b"HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n")
            .await;
        // Dropped with the body unread, so the upload fails part of the way.
    })
    .await;
    let (tokens, _) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    let head = "POST http://example.test/ HTTP/1.1\r\nHost: example.test\r\nContent-Length: 9000000\r\n\r\n";
    client.write_all(head.as_bytes()).await.expect("send head");
    // The body looks like requests, in case the proxy takes its rest for some.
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

/// HTTP-14. A loop error does not spoil the pipelined request behind it.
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

/// HTTP-14. A complete upload followed by a local error keeps the next pipelined request clean.
#[tokio::test]
async fn a_pipelined_request_after_a_complete_upload_error_is_answered_in_order() {
    for body in [
        "Content-Length: 8\r\n\r\nbody-one",
        "Transfer-Encoding: chunked\r\n\r\n8\r\nbody-one\r\n0\r\n\r\n",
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
                    let _ = wire.write_all(b"NOT HTTP\r\n\r\n").await;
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
        fn refresh(&mut self, _: bool) -> Option<Result<String, AuthError>> {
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
    shutdown.cancel();
    assert!(run.await.unwrap());
}

/// BREAKER-6(e): a reused upstream connection still causes one background refresh when the TGT is
/// due, while the request is served from the held ticket without waiting for the refresh.
#[tokio::test]
async fn reused_upstream_connection_causes_one_background_refresh_when_tgt_is_due() {
    struct Ticket;
    impl Mint for Ticket {
        fn mint(&mut self) -> Option<String> {
            Some("lent-token".to_owned())
        }
        fn usable(&self) -> bool {
            true
        }
    }
    struct Source {
        ticket: Lent,
        tokens: Arc<std::sync::atomic::AtomicUsize>,
        refreshes: Arc<std::sync::atomic::AtomicUsize>,
        started: tokio::sync::mpsc::UnboundedSender<()>,
        release: std::sync::mpsc::Receiver<()>,
    }
    impl TokenSource for Source {
        fn token(&mut self) -> Result<String, AuthError> {
            self.tokens.fetch_add(1, Ordering::SeqCst);
            Ok("first-token".to_owned())
        }
        fn lend(&self) -> Option<Lent> {
            Some(Arc::clone(&self.ticket))
        }
        fn due(&self) -> Option<SystemTime> {
            Some(SystemTime::now() - Duration::from_secs(60))
        }
        fn refresh(&mut self, _challenge: bool) -> Option<Result<String, AuthError>> {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            self.started.send(()).expect("signal refresh");
            self.release
                .recv_timeout(Duration::from_secs(5))
                .expect("refresh is released by the test");
            Some(Ok("refreshed-token".to_owned()))
        }
    }

    let ticket: Lent = Arc::new(Mutex::new(Ticket));
    let tokens = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let refreshes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let source = Source {
        ticket,
        tokens: Arc::clone(&tokens),
        refreshes: Arc::clone(&refreshes),
        started: started_tx,
        release: release_rx,
    };
    let (queue, worker) = queue::start(move || source);
    let upstream = spawn_server(|_| empty_ok()).await;
    let proxy = RunningProxy::start(config(upstream.addr, queue)).await;
    let mut client = Wire::connect(proxy.addr).await;

    client
        .write_all(b"GET http://example.test/one HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .expect("send first request");
    let first = read_response(&mut client).await;
    assert_eq!(first.status(), 200);
    assert!(
        started_rx.try_recv().is_err(),
        "first request caused a refresh"
    );
    assert_eq!(tokens.load(Ordering::SeqCst), 1);
    assert_eq!(refreshes.load(Ordering::SeqCst), 0);

    client
        .write_all(b"GET http://example.test/two HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .expect("send second request");
    timeout(Duration::from_secs(2), started_rx.recv())
        .await
        .expect("second request triggers a refresh")
        .expect("refresh sender stays open");
    let second = timeout(Duration::from_secs(2), read_response(&mut client))
        .await
        .expect("second response does not wait for the refresh");
    assert_eq!(second.status(), 200);
    assert_eq!(second.body, b"");

    release_tx.send(()).expect("release refresh");
    drop(client);
    proxy.cancel();
    assert!(proxy.wait().await);
    worker.join().unwrap();

    assert_eq!(upstream.connection_count(), 1);
    assert_eq!(upstream.request_count(), 2);
    let requests = upstream.requests();
    assert_eq!(
        requests[0].header("Proxy-Authorization"),
        Some("Negotiate first-token")
    );
    assert_eq!(requests[1].header("Proxy-Authorization"), None);
    assert_eq!(tokens.load(Ordering::SeqCst), 1);
    assert_eq!(refreshes.load(Ordering::SeqCst), 1);
}
