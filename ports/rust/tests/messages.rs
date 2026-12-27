//! What the client and the server each get to see of a message, on both routes.

mod common;

use std::fmt::Write;
use std::time::{Duration, Instant};

use common::{RecordedServer, RunningProxy, Wire, config, ok_tokens, read_response, spawn_server};
use spnego_proxy::error::ProxyError;
use spnego_proxy::net::NoProxy;
use tokio::time::sleep;

/// A proxy with its one server, which is the upstream proxy or, on the direct route, the target.
struct Route {
    server: RecordedServer,
    /// The authority to ask for.
    host: String,
    proxy: RunningProxy,
}

async fn route(
    direct: bool,
    answer: impl Fn(&common::Head) -> Vec<u8> + Send + Sync + 'static,
) -> Route {
    let server = spawn_server(answer).await;
    let (tokens, _) = ok_tokens("tok");
    let mut config = config(server.addr, tokens);
    let host = if direct {
        config.noproxy = NoProxy::parse("127.0.0.1");
        server.addr.to_string()
    } else {
        "a.test".to_owned()
    };
    let proxy = RunningProxy::start(config).await;
    Route {
        server,
        host,
        proxy,
    }
}

fn ok(_: &common::Head) -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
}

/// STD-C8.
#[tokio::test]
async fn a_request_without_one_valid_host_gets_400_and_goes_nowhere() {
    for direct in [false, true] {
        let route = route(direct, ok).await;
        let host = &route.host;
        for line in [format!("GET http://{host}/"), "CONNECT a.test:443".into()] {
            for fields in [
                String::new(),
                format!("Host: {host}\r\nHost: {host}\r\n"),
                "Host: exa mple.com\r\n".into(),
            ] {
                let mut client = Wire::connect(route.proxy.addr).await;
                let request = format!("{line} HTTP/1.1\r\n{fields}\r\n");
                client.write_all(request.as_bytes()).await.expect("send");
                let answer = read_response(&mut client).await;
                assert_eq!(answer.status(), 400, "{request}");
                assert_eq!(
                    answer.header("Proxy-Status"),
                    Some("spnego-proxy; error=http_request_error")
                );
                let (rest, error) = client.read_to_eof().await;
                assert!(rest.is_empty() && error.is_none(), "{error:?}");
            }
        }
        assert_eq!(route.server.connection_count(), 0);

        // HTTP/1.0 has no such rule, but then the target must name the server.
        for (target, status) in [(format!("http://{host}/"), 200), ("/".into(), 400)] {
            let mut client = Wire::connect(route.proxy.addr).await;
            let old = format!("GET {target} HTTP/1.0\r\n\r\n");
            client.write_all(old.as_bytes()).await.expect("send");
            assert_eq!(read_response(&mut client).await.status(), status);
        }
        assert_eq!(route.server.request_count(), 1);
    }
}

/// HTTP-1. The head budget includes every octet through the final CRLF.
#[tokio::test]
async fn a_request_head_is_served_at_one_mebibyte_and_refused_above_the_tolerance() {
    const LIMIT: usize = 1024 * 1024;
    const TOLERANCE: usize = 8 * 1024;
    let route = route(false, ok).await;
    let prefix = "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nX-Pad: ";
    let suffix = "\r\n\r\n";
    let head = format!(
        "{prefix}{}{suffix}",
        "a".repeat(LIMIT - prefix.len() - suffix.len())
    );
    assert_eq!(head.len(), LIMIT);
    let mut client = Wire::connect(route.proxy.addr).await;
    client
        .write_all(head.as_bytes())
        .await
        .expect("send limit head");
    let answer = read_response(&mut client).await;
    assert_eq!(answer.status(), 200);
    assert_eq!(answer.body, b"ok");
    assert_eq!(route.server.request_count(), 1);
    drop(client);

    let before = route.server.connection_count();
    let line = "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nX-Pad: ";
    let over = format!("{line}{}", "a".repeat(LIMIT + TOLERANCE + 1 - line.len()));
    assert_eq!(over.len(), LIMIT + TOLERANCE + 1);
    let mut client = Wire::connect(route.proxy.addr).await;
    let _ = client.write_all(over.as_bytes()).await;
    let answer = read_response(&mut client).await;
    assert_eq!(answer.status(), 431);
    assert_eq!(
        answer.header("Proxy-Status"),
        Some("spnego-proxy; error=http_request_error")
    );
    assert_eq!(answer.header("Connection"), Some("close"));
    assert_eq!(route.server.connection_count(), before);
    drop(client);

    let line = "GET http://a.test/";
    let unfinished = format!("{line}{}", "a".repeat(LIMIT + TOLERANCE + 1 - line.len()));
    assert_eq!(unfinished.len(), LIMIT + TOLERANCE + 1);
    let mut client = Wire::connect(route.proxy.addr).await;
    let _ = client.write_all(unfinished.as_bytes()).await;
    let answer = read_response(&mut client).await;
    assert_eq!(answer.status(), 414);
    assert_eq!(
        answer.header("Proxy-Status"),
        Some("spnego-proxy; error=http_request_error")
    );
    assert_eq!(answer.header("Connection"), Some("close"));
    assert_eq!(route.server.connection_count(), before);
    drop(client);
}

/// HTTP-4 and HTTP-9. Bare LF is accepted on every response line and CRLF is sent to the client.
#[tokio::test]
async fn responses_with_bare_lf_line_ends_are_relayed_with_crlf() {
    for direct in [false, true] {
        let route = route(direct, |head| {
            if head.target().ends_with("/mixed") {
                b"HTTP/1.1 200 OK\nContent-Length: 0\r\nX-Mixed: yes\n\n".to_vec()
            } else {
                b"HTTP/1.1 103 Early Hints\nX-Hint: yes\n\nHTTP/1.1 200 OK\nContent-Length: 2\nX-Final: yes\n\nok".to_vec()
            }
        })
        .await;
        let host = &route.host;
        let mut client = Wire::connect(route.proxy.addr).await;
        for path in ["lf", "lf", "mixed"] {
            let request = format!("GET http://{host}/{path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            client.write_all(request.as_bytes()).await.expect("send");
            if path == "lf" {
                let answer = read_response(&mut client).await;
                assert_eq!(answer.status(), 103, "{path}");
                assert_eq!(answer.header("X-Hint"), Some("yes"));
                let answer = read_response(&mut client).await;
                assert_eq!(answer.status(), 200, "{path}");
                assert_eq!(answer.header("X-Final"), Some("yes"));
                assert_eq!(answer.body, b"ok");
            } else {
                let answer = read_response(&mut client).await;
                assert_eq!(answer.status(), 200, "{path}");
                assert_eq!(answer.header("X-Mixed"), Some("yes"));
            }
        }
        assert_eq!(route.server.request_count(), 3);
    }
}

/// FEAT-KEEPALIVE-3, HTTP-5.
#[tokio::test]
async fn a_later_request_gets_400_or_408_and_silence_if_it_never_arrives() {
    let server = spawn_server(ok).await;
    let (tokens, _) = ok_tokens("tok");
    let mut config = config(server.addr, tokens);
    config.read_timeout = Some(Duration::from_millis(200));
    let proxy = RunningProxy::start(config).await;
    for (later, status) in [
        ("NONSENSE\r\n\r\n", Some(400)),
        ("GET http://a.test/ HTTP/1.1\r\n\r\n", Some(400)),
        ("GET http://a.test/ HTTP/1.1\nHost: a.test\n\n", Some(400)),
        (
            "POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
            Some(400),
        ),
        (
            "POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: gzip\r\n\r\nab",
            Some(400),
        ),
        ("GET http://a.test/ HTTP/1.1\r\nHo", Some(408)),
        ("", None),
    ] {
        let mut client = Wire::connect(proxy.addr).await;
        let requests = format!("GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n{later}");
        client.write_all(requests.as_bytes()).await.expect("send");
        assert_eq!(read_response(&mut client).await.status(), 200);
        if let Some(status) = status {
            let answer = read_response(&mut client).await;
            assert_eq!(answer.status(), status, "{later:?}");
            assert_eq!(
                answer.header("Proxy-Status"),
                Some("spnego-proxy; error=http_request_error"),
                "{later:?}"
            );
            assert_eq!(answer.header("Connection"), Some("close"), "{later:?}");
        }
        let (rest, error) = client.read_to_eof().await;
        assert!(rest.is_empty() && error.is_none(), "{later:?}: {error:?}");
    }
    assert_eq!(server.request_count(), 7, "only the first of each pair");
}

/// STD-C9.
#[tokio::test]
async fn what_the_origin_and_the_client_say_to_each_other_is_left_alone() {
    let conditions = [
        ("If-None-Match", "\"a\", W/\"b\""),
        ("If-Modified-Since", "Sat, 29 Oct 1994 19:43:31 GMT"),
        ("If-Match", "*"),
        ("If-Unmodified-Since", "Sat, 29 Oct 1994 19:43:31 GMT"),
    ];
    for direct in [false, true] {
        let route = route(direct, |head| match head.target().rsplit('/').next() {
            Some("401") => {
                b"HTTP/1.1 401 No\r\nWWW-Authenticate: Basic realm=\"a, b\", Digest nonce=\"x\"\r\n\
                WWW-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n"
                    .to_vec()
            }
            Some("405") => {
                b"HTTP/1.1 405 No\r\nAllow: GET,  PURGE\r\nContent-Length: 0\r\n\r\n".to_vec()
            }
            _ => ok(head),
        })
        .await;
        let host = &route.host;
        let mut client = Wire::connect(route.proxy.addr).await;
        let mut answers = Vec::new();
        for path in ["401", "405", "200"] {
            let mut request = format!("GET http://{host}/{path} HTTP/1.1\r\nHost: {host}\r\n");
            for (name, value) in conditions {
                write!(request, "{name}: {value}\r\n").expect("a String takes it");
            }
            request.push_str("\r\n");
            client.write_all(request.as_bytes()).await.expect("send");
            answers.push(read_response(&mut client).await);
        }
        let statuses: Vec<_> = answers.iter().map(common::Response::status).collect();
        assert_eq!(statuses, [401, 405, 200]);
        let challenges: Vec<_> = answers[0]
            .head
            .headers
            .iter()
            .filter(|(name, _)| name == "WWW-Authenticate")
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(
            challenges,
            ["Basic realm=\"a, b\", Digest nonce=\"x\"", "Negotiate"]
        );
        assert_eq!(answers[1].header("Allow"), Some("GET,  PURGE"));
        for request in route.server.requests() {
            for (name, value) in conditions {
                assert_eq!(request.header(name), Some(value));
            }
        }
    }
}

/// STD-C4.2.
#[tokio::test]
async fn an_empty_path_becomes_what_the_next_server_can_read() {
    let cases = [
        ("GET", "", "/", "/"),
        ("GET", "?id=1", "/?id=1", "/?id=1"),
        ("OPTIONS", "", "*", ""),
        ("OPTIONS", "?id=1", "/?id=1", "/?id=1"),
    ];
    for direct in [false, true] {
        let route = route(direct, ok).await;
        let host = &route.host;
        let mut client = Wire::connect(route.proxy.addr).await;
        for (method, rest, _, _) in cases {
            let request = format!("{method} http://{host}{rest} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            client.write_all(request.as_bytes()).await.expect("send");
            assert_eq!(read_response(&mut client).await.status(), 200);
        }
        let requests = route.server.requests();
        assert_eq!(requests.len(), cases.len());
        for (request, (method, _, origin, upstream)) in requests.iter().zip(cases) {
            assert_eq!(request.method(), method);
            let expected = if direct {
                origin.to_owned()
            } else {
                format!("http://{host}{upstream}")
            };
            assert_eq!(request.target(), expected);
        }
    }
}

/// STD-E9. The next answer on the connection shows that no body was waited for or made up.
#[tokio::test]
async fn a_response_without_a_body_ends_at_its_head() {
    for direct in [false, true] {
        let route = route(direct, |head| {
            let fields = match head.target().rsplit('/').next() {
                Some("length") => "200 OK\r\nContent-Length: 5",
                Some("chunked") => "200 OK\r\nTransfer-Encoding: chunked",
                Some("gzip") => "200 OK\r\nTransfer-Encoding: gzip, chunked",
                Some("204") => "204 No Content",
                Some("304") => "304 Not Modified\r\nContent-Length: 5",
                Some("304-gzip") => "304 Not Modified\r\nTransfer-Encoding: gzip, chunked",
                _ => return ok(head),
            };
            format!("HTTP/1.1 {fields}\r\n\r\n").into_bytes()
        })
        .await;
        let host = &route.host;
        let mut client = Wire::connect(route.proxy.addr).await;
        // A coding this proxy does not know is dropped, as RFC 9112 §6.1 lets any recipient do.
        for (method, path, status, length, coding) in [
            ("HEAD", "length", 200, Some("5"), None),
            ("HEAD", "chunked", 200, None, Some("chunked")),
            ("HEAD", "gzip", 200, None, None),
            ("GET", "204", 204, None, None),
            ("GET", "304", 304, Some("5"), None),
            ("GET", "304-gzip", 304, None, None),
        ] {
            let request = format!("{method} http://{host}/{path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            client.write_all(request.as_bytes()).await.expect("send");
            let head = client
                .read_head_bytes()
                .await
                .expect("the head comes alone");
            let head = common::parse_head(&head);
            assert_eq!(head.status(), status, "{path}");
            assert_eq!(head.header("Content-Length"), length, "{path}");
            assert_eq!(head.header("Transfer-Encoding"), coding, "{path}");

            let next = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
            client.write_all(next.as_bytes()).await.expect("send");
            assert_eq!(read_response(&mut client).await.body, b"ok", "after {path}");
        }
        assert_eq!(route.server.connection_count(), 1);
    }
}

/// STD-I4.
#[tokio::test]
async fn an_http_10_client_gets_a_chunked_body_decoded() {
    for direct in [false, true] {
        let route = route(direct, |_| {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Sum\r\n\r\n\
              5\r\nhello\r\n1;x=y\r\n!\r\n0\r\nX-Sum: 1\r\n\r\n"
                .to_vec()
        })
        .await;
        let mut client = Wire::connect(route.proxy.addr).await;
        let request = format!("GET http://{}/ HTTP/1.0\r\n\r\n", route.host);
        client.write_all(request.as_bytes()).await.expect("send");
        let answer = read_response(&mut client).await;
        assert_eq!(answer.body, b"hello!");
        assert_eq!(answer.header("Transfer-Encoding"), None);
        assert_eq!(answer.header("Trailer"), None);
    }
}

/// A bad chunk in the same read as the head can still be replaced by a 502.
#[tokio::test]
async fn malformed_chunks_before_the_first_final_write_get_a_protocol_error() {
    const CASES: &[(&str, &str)] = &[
        ("lf", "1\na\r\n0\r\n\r\n"),
        ("lf-extension", "1;x=y\na\r\n0\r\n\r\n"),
        ("lf-last", "1\r\na\r\n0\n\r\n"),
        ("lf-last-extension", "1\r\na\r\n0;x=y\n\r\n"),
        ("lf-data", "1\r\na\n0\r\n\r\n"),
        ("size", "z\r\n"),
        ("end", "1\r\naX\r\n"),
        ("trailer", "0\r\nbad trailer\r\n\r\n"),
        ("hints", "z\r\n"),
    ];
    for direct in [false, true] {
        let route = route(direct, |head| {
            let path = head.target().rsplit('/').next().unwrap();
            let Some((_, body)) = CASES.iter().find(|(name, _)| *name == path) else {
                return ok(head);
            };
            let interim = if path == "hints" {
                "HTTP/1.1 103 Early Hints\r\n\r\n"
            } else {
                ""
            };
            format!("{interim}HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{body}")
                .into_bytes()
        })
        .await;
        let host = &route.host;
        for version in ["1.1", "1.0"] {
            for &(path, _) in CASES {
                let mut client = Wire::connect(route.proxy.addr).await;
                let request =
                    format!("GET http://{host}/{path} HTTP/{version}\r\nHost: {host}\r\n\r\n");
                client.write_all(request.as_bytes()).await.unwrap();
                if path == "hints" && version == "1.1" {
                    assert_eq!(read_response(&mut client).await.status(), 103);
                }
                let error = read_response(&mut client).await;
                assert_eq!(error.status(), 502, "{request}");
                assert_eq!(
                    error.header("Proxy-Status"),
                    Some("spnego-proxy; error=http_protocol_error")
                );
                let peer = if direct { "target" } else { "upstream proxy" };
                assert!(std::str::from_utf8(&error.body).unwrap().contains(peer));
                if version == "1.1" && path != "hints" {
                    assert_eq!(error.header("Connection"), None);
                    let before = route.server.connection_count();
                    let next = format!("GET http://{host}/ok HTTP/1.1\r\nHost: {host}\r\n\r\n");
                    client.write_all(next.as_bytes()).await.unwrap();
                    assert_eq!(read_response(&mut client).await.body, b"ok");
                    assert_eq!(route.server.connection_count(), before + 1, "{request}");
                } else {
                    assert_eq!(error.header("Connection"), Some("close"));
                    let (rest, end) = client.read_to_eof().await;
                    assert!(rest.is_empty() && end.is_none(), "{request}: {end:?}");
                }
            }
        }
    }
}

/// STD-E4.
#[tokio::test]
async fn a_coding_that_cannot_be_decoded_is_refused_with_its_body() {
    let route = route(false, ok).await;
    for coding in ["gzip", "chunked, gzip", "gzip, chunked"] {
        let mut client = Wire::connect(route.proxy.addr).await;
        let request = format!(
            "POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: {coding}\r\n\r\n\
             5\r\nhello\r\n0\r\n\r\n"
        );
        client.write_all(request.as_bytes()).await.expect("send");
        assert_eq!(read_response(&mut client).await.status(), 400, "{coding}");
        let (rest, error) = client.read_to_eof().await;
        assert!(rest.is_empty() && error.is_none(), "{coding}: {error:?}");
    }
    assert_eq!(route.server.connection_count(), 0);
}

/// STD-E2 and STD-E6, where the direct route must be as strict as the other.
#[tokio::test]
async fn a_malformed_response_becomes_a_502_on_both_routes() {
    for direct in [false, true] {
        for field in [
            "Content-Length: not-a-number",
            "Content-Length: 5\r\nContent-Length: 10",
            "Content-Length: 5, 6",
            "X-Evil: a\rInjected: 1",
            "X-Evil: a\0b",
            "X-Evil: a\x07b",
            "X-Evil: a\x7fb",
            "X Evil: a",
        ] {
            let route = route(direct, move |_| {
                format!("HTTP/1.1 200 OK\r\n{field}\r\n\r\nhello").into_bytes()
            })
            .await;
            let host = &route.host;
            let mut client = Wire::connect(route.proxy.addr).await;
            let request = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
            client.write_all(request.as_bytes()).await.expect("send");
            let answer = read_response(&mut client).await;
            assert_eq!(answer.status(), 502, "{field:?}");
            assert_eq!(
                answer.header("Proxy-Status"),
                Some("spnego-proxy; error=http_protocol_error"),
                "{field:?}"
            );
            assert_eq!(answer.header("Injected"), None);
            // HTTP-14: the request was consumed and no response bytes were sent before the error.
            assert_eq!(answer.header("Connection"), None, "{field:?}");
        }
    }
}

/// HTTP-7. Direct failures name the target; the upstream route keeps its words.
#[tokio::test]
async fn direct_errors_name_the_target_and_upstream_errors_keep_their_wording() {
    // A host can silently drop a connection to an unused port. Exercise the
    // refusal itself here, then drive a real target through both paths below.
    let direct = ProxyError::ConnectionRefused.render(true, true, true);
    assert!(direct.starts_with("HTTP/1.1 502 "));
    assert!(direct.contains("Proxy-Status: spnego-proxy; error=connection_refused\r\n"));
    assert!(!direct.contains("Connection: close"));
    assert!(direct.contains("The target refused the connection."));
    assert!(direct.contains("Verify the target is running"));
    assert!(!direct.contains("upstream proxy"));
    let upstream = ProxyError::ConnectionRefused.render(true, true, false);
    assert!(upstream.starts_with("HTTP/1.1 502 "));
    assert!(!upstream.contains("Connection: close"));
    assert!(upstream.contains("The upstream proxy refused the connection."));

    let first = route(true, |_| b"NOT HTTP\r\n\r\n".to_vec()).await;
    let mut client = Wire::connect(first.proxy.addr).await;
    let request = format!(
        "GET http://{}/ HTTP/1.1\r\nHost: {}\r\n\r\n",
        first.host, first.host
    );
    client.write_all(request.as_bytes()).await.expect("send");
    let answer = read_response(&mut client).await;
    assert_eq!(answer.status(), 502);
    assert_eq!(
        answer.header("Proxy-Status"),
        Some("spnego-proxy; error=http_protocol_error")
    );
    assert_eq!(answer.header("Connection"), None);
    let body = String::from_utf8(answer.body).expect("body is UTF-8");
    assert!(
        body.contains("The target sent a response that could not be parsed as valid HTTP."),
        "{body}"
    );
    assert!(body.contains("misconfigured target"), "{body}");
    assert!(body.contains("Contact the target administrator."), "{body}");
    assert!(!body.contains("upstream proxy"), "{body}");

    let route = route(true, |_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: nope\r\n\r\n".to_vec()
    })
    .await;
    let mut client = Wire::connect(route.proxy.addr).await;
    let request = format!(
        "GET http://{}/ HTTP/1.1\r\nHost: {}\r\n\r\n",
        route.host, route.host
    );
    client.write_all(request.as_bytes()).await.expect("send");
    let answer = read_response(&mut client).await;
    assert_eq!(answer.status(), 502);
    assert_eq!(answer.header("Connection"), None);
    let body = String::from_utf8(answer.body).expect("body is UTF-8");
    assert!(
        body.contains("The upstream proxy sent a response with an invalid Content-Length header."),
        "{body}"
    );
}

/// HTTP-13. A terminal TRACE echoes the received head without fields likely to carry secrets.
#[tokio::test]
async fn a_terminal_trace_reflects_the_head_without_sensitive_fields() {
    let route = route(false, ok).await;
    let request_line = "TRACE http://a.test/trace?token=shared HTTP/1.1\r\n";
    let fields = [
        ("Host: a.test", true),
        ("Authorization: Bearer shared", false),
        ("X-Keep: shared", true),
        ("Proxy-Authorization: Negotiate x", false),
        ("Cookie: a=b", false),
        ("X-Token: t", false),
        ("X-Spaced:   two  spaces ", true),
        ("Client-Secret: s", false),
        ("X-Password: p", false),
        ("X-Session-Id: sid", false),
        ("X-Key: k", false),
        ("Cf-Access-Jwt-Assertion: j", false),
        ("X-Hub-Signature-256: sig", false),
        ("Via: 1.1 earlier", true),
        ("Max-Forwards: 0", true),
    ];
    let mut request = String::from(request_line);
    let mut echo = String::from(request_line);
    for (line, kept) in fields {
        request.push_str(line);
        request.push_str("\r\n");
        if kept {
            echo.push_str(line);
            echo.push_str("\r\n");
        }
    }
    request.push_str("\r\n");
    echo.push_str("\r\n");

    let mut client = Wire::connect(route.proxy.addr).await;
    client.write_all(request.as_bytes()).await.expect("send");
    let answer = read_response(&mut client).await;
    assert_eq!(answer.status(), 200);
    assert_eq!(answer.header("Content-Type"), Some("message/http"));
    assert_eq!(answer.header("Connection"), Some("close"));
    let expected_length = echo.len().to_string();
    assert_eq!(
        answer.header("Content-Length"),
        Some(expected_length.as_str())
    );
    assert_eq!(answer.header("Allow"), None);
    assert_eq!(answer.header("Via"), None);
    assert_eq!(answer.header("Proxy-Status"), None);
    assert_eq!(String::from_utf8(answer.body).expect("echo is UTF-8"), echo);
    let (rest, error) = client.read_to_eof().await;
    assert!(rest.is_empty() && error.is_none(), "{error:?}");
    assert_eq!(route.server.connection_count(), 0);
}

/// FEAT-KEEPALIVE-4, HTTP-5, with the times of the rule.
#[tokio::test]
async fn each_request_has_a_read_timeout_of_its_own() {
    let server = spawn_server(ok).await;
    let (tokens, _) = ok_tokens("tok");
    let mut config = config(server.addr, tokens);
    config.read_timeout = Some(Duration::from_millis(500));
    let proxy = RunningProxy::start(config).await;
    let request = b"GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n";

    let silent = async {
        let opened = Instant::now();
        let mut client = Wire::connect(proxy.addr).await;
        let (rest, error) = client.read_to_eof().await;
        assert!(rest.is_empty() && error.is_none(), "{error:?}");
        let waited = opened.elapsed();
        assert!(waited >= Duration::from_millis(400), "{waited:?}");
        assert!(waited < Duration::from_secs(3), "{waited:?}");
    };
    let partial_first = async {
        let opened = Instant::now();
        let mut client = Wire::connect(proxy.addr).await;
        client.write_all(&request[..20]).await.expect("send");
        let answer = read_response(&mut client).await;
        assert_eq!(answer.status(), 408);
        let (rest, error) = client.read_to_eof().await;
        assert!(rest.is_empty() && error.is_none(), "{error:?}");
        let waited = opened.elapsed();
        assert!(waited >= Duration::from_millis(400), "{waited:?}");
        assert!(waited < Duration::from_secs(3), "{waited:?}");
    };
    let later = async {
        let mut client = Wire::connect(proxy.addr).await;
        for _ in 0..2 {
            sleep(Duration::from_millis(300)).await;
            client.write_all(request).await.expect("send");
            assert_eq!(read_response(&mut client).await.status(), 200);
        }
    };
    let stalled = async {
        let mut client = Wire::connect(proxy.addr).await;
        client.write_all(request).await.expect("send");
        assert_eq!(read_response(&mut client).await.status(), 200);
        let answered = Instant::now();
        sleep(Duration::from_millis(300)).await;
        client.write_all(&request[..20]).await.expect("send");
        let answer = read_response(&mut client).await;
        assert_eq!(answer.status(), 408);
        assert_eq!(
            answer.header("Proxy-Status"),
            Some("spnego-proxy; error=http_request_error")
        );
        let (rest, error) = client.read_to_eof().await;
        assert!(rest.is_empty() && error.is_none(), "{error:?}");
        // A second full limit, from the first byte, would end after 800 ms.
        let waited = answered.elapsed();
        assert!(waited < Duration::from_millis(750), "{waited:?}");
    };
    tokio::join!(silent, partial_first, later, stalled);
}

/// STD-C10.
#[tokio::test]
async fn a_response_without_a_date_gets_one_and_an_interim_one_too() {
    const GIVEN: &str = "Tue, 15 Nov 1994 08:12:31 GMT";
    for direct in [false, true] {
        let route = route(direct, |head| {
            let date = if head.target().ends_with("/dated") {
                format!("date: {GIVEN}\r\n")
            } else {
                String::new()
            };
            format!(
                "HTTP/1.1 103 Early Hints\r\n{date}\r\n\
                 HTTP/1.1 200 OK\r\n{date}Content-Length: 0\r\n\r\n"
            )
            .into_bytes()
        })
        .await;
        let host = &route.host;
        let mut client = Wire::connect(route.proxy.addr).await;
        for path in ["dated", "bare"] {
            let request = format!("GET http://{host}/{path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            client.write_all(request.as_bytes()).await.expect("send");
            for status in [103, 200] {
                let answer = read_response(&mut client).await;
                assert_eq!(answer.status(), status);
                let dates: Vec<_> = answer
                    .head
                    .headers
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case("Date"))
                    .map(|(_, value)| value.as_str())
                    .collect();
                let [date] = dates[..] else {
                    panic!("{path} {status}: {dates:?}");
                };
                if path == "dated" {
                    assert_eq!(date, GIVEN);
                } else {
                    assert_is_now(date);
                }
            }
        }
    }
}

/// Checks that `date` is an IMF-fixdate of the last few seconds.
fn assert_is_now(date: &str) {
    let time = jiff::fmt::strtime::parse("%a, %d %b %Y %H:%M:%S GMT", date)
        .and_then(|time| time.to_datetime())
        .and_then(|time| time.to_zoned(jiff::tz::TimeZone::UTC))
        .expect("an IMF-fixdate");
    let age = jiff::Timestamp::now().as_second() - time.timestamp().as_second();
    assert!((0..5).contains(&age), "{age}");
    assert_eq!(date.len(), "Tue, 15 Nov 1994 08:12:31 GMT".len());
}

/// STD-F2, STD-I5 and HTTP-14: what a server may not do gets a local error, and only a CONNECT
/// refusal closes the client connection.
#[tokio::test]
async fn a_server_that_breaks_the_rules_gets_a_local_error() {
    for direct in [false, true] {
        for (method, answer) in [
            (
                "GET",
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: upgrade\r\n\r\nmore",
            ),
            ("HEAD", "HTTP/1.1 101 Switching Protocols\r\n\r\n"),
            ("CONNECT", "HTTP/1.1 101 Switching Protocols\r\n\r\n"),
            (
                "GET",
                "HTTP/1.0 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "GET",
                "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            ),
        ] {
            if direct && method == "CONNECT" {
                continue; // The proxy answers this itself.
            }
            let route = route(direct, move |_| answer.into()).await;
            let host = &route.host;
            let target = if method == "CONNECT" {
                "a.test:443".to_owned()
            } else {
                format!("http://{host}/")
            };
            let mut client = Wire::connect(route.proxy.addr).await;
            let request = format!(
                "{method} {target} HTTP/1.1\r\nHost: {host}\r\nConnection: Upgrade\r\nUpgrade: x\r\n\r\n"
            );
            client.write_all(request.as_bytes()).await.expect("send");
            let head = client.read_head_bytes().await.expect("a response head");
            let head = common::parse_head(&head);
            assert_eq!(head.status(), 502, "{method} {answer}");
            assert_eq!(
                head.header("Proxy-Status"),
                Some("spnego-proxy; error=http_protocol_error")
            );
            // FEAT-ERRORS-1: HEAD learns the length of the body and does not get it.
            let length: usize = head.header("Content-Length").unwrap().parse().unwrap();
            if method == "CONNECT" {
                assert_eq!(
                    head.header("Connection"),
                    Some("close"),
                    "{method} {answer}"
                );
                let (rest, error) = client.read_to_eof().await;
                assert!(error.is_none(), "{error:?}");
                assert_eq!(rest.len(), length);
            } else {
                assert_eq!(head.header("Connection"), None, "{method} {answer}");
                let body = client
                    .read_exact(if method == "HEAD" { 0 } else { length })
                    .await
                    .expect("read local error body");
                assert_eq!(body.len(), if method == "HEAD" { 0 } else { length });
            }
        }
    }
}

/// STD-I5 where no body follows, so that the response itself can be passed on.
#[tokio::test]
async fn a_transfer_encoding_in_http_10_ends_the_server_connection_even_without_a_body() {
    for (method, status) in [("HEAD", "200 OK"), ("GET", "204 No"), ("GET", "304 No")] {
        let route = route(false, move |_| {
            format!(
                "HTTP/1.0 {status}\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n"
            )
            .into_bytes()
        })
        .await;
        let mut client = Wire::connect(route.proxy.addr).await;
        let request = format!("{method} http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n");
        client
            .write_all(request.repeat(2).as_bytes())
            .await
            .expect("send");
        let (all, error) = client.read_to_eof().await;
        assert!(error.is_none(), "{error:?}");
        let all = String::from_utf8_lossy(&all);
        assert!(all.starts_with(&format!("HTTP/1.1 {status}\r\n")), "{all}");
        assert!(all.contains("Connection: close\r\n"), "{all}");
        assert_eq!(route.server.request_count(), 1, "{method} {status}");
    }
}

/// STD-E10.
#[tokio::test]
async fn an_empty_line_before_a_request_is_ignored() {
    let route = route(false, ok).await;
    let mut client = Wire::connect(route.proxy.addr).await;
    for _ in 0..2 {
        client
            .write_all(b"\r\nGET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .await
            .expect("send");
        assert_eq!(read_response(&mut client).await.status(), 200);
    }
}

/// FEAT-ERRORS-1: no body for HEAD, also when the request is refused.
#[tokio::test]
async fn a_refused_head_request_gets_no_body() {
    let route = route(false, ok).await;
    for fields in [
        "",
        "Host: a.test\r\nContent-Length: 1\r\nContent-Length: 2\r\n",
        "Host: a.test\r\nBad Name: x\r\n",
    ] {
        for (method, has_body) in [("HEAD", false), ("GET", true)] {
            let mut client = Wire::connect(route.proxy.addr).await;
            let request = format!("{method} http://a.test/ HTTP/1.1\r\n{fields}\r\n");
            client.write_all(request.as_bytes()).await.expect("send");
            let head = client.read_head_bytes().await.expect("a response head");
            let head = common::parse_head(&head);
            assert_eq!(head.status(), 400, "{request}");
            let length: usize = head.header("Content-Length").unwrap().parse().unwrap();
            let (rest, error) = client.read_to_eof().await;
            assert!(error.is_none(), "{error:?}");
            assert_eq!(rest.len(), if has_body { length } else { 0 }, "{request}");
        }
    }
}

/// STD-J1 and HTTP-9.
#[tokio::test]
async fn every_start_line_sent_on_has_the_version_of_this_proxy() {
    for (direct, connect) in [(false, false), (true, false), (false, true)] {
        let route = route(direct, |_| {
            b"HTTP/1.0 200 Fine\r\nContent-Length: 0\r\n\r\n".to_vec()
        })
        .await;
        let line = if connect {
            "CONNECT a.test:443".to_owned()
        } else {
            format!("GET http://{}/", route.host)
        };
        let mut client = Wire::connect(route.proxy.addr).await;
        let request = format!("{line} HTTP/1.0\r\n\r\n");
        client.write_all(request.as_bytes()).await.expect("send");
        let head = client.read_head_bytes().await.expect("a response head");
        let head = common::parse_head(&head);
        assert!(head.line.starts_with("HTTP/1.1 200 "), "{}", head.line);
        assert!(head.header("Via").unwrap().starts_with("1.0 "));
        let received = &route.server.requests()[0];
        assert!(received.line.ends_with(" HTTP/1.1"), "{}", received.line);
        assert!(received.header("Via").unwrap().starts_with("1.0 "));
    }
}

/// HTTP-9. Each direction records the version received in that direction.
#[tokio::test]
async fn via_records_the_version_received_in_each_direction() {
    for direct in [false, true] {
        for (client_version, response_version) in [("1.1", "1.0"), ("1.0", "1.1")] {
            let route = route(direct, move |_| {
                format!("HTTP/{response_version} 200 OK\r\nContent-Length: 0\r\n\r\n").into_bytes()
            })
            .await;
            let host = &route.host;
            let mut client = Wire::connect(route.proxy.addr).await;
            let request = if client_version == "1.0" {
                format!("GET http://{host}/ HTTP/1.0\r\n\r\n")
            } else {
                format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n")
            };
            client.write_all(request.as_bytes()).await.expect("send");
            let answer = read_response(&mut client).await;
            assert_eq!(answer.status(), 200);
            let expected_response_via = format!("{response_version} spnego-proxy-test");
            assert_eq!(
                answer.header("Via"),
                Some(expected_response_via.as_str()),
                "{direct} {client_version} {response_version}"
            );
            let expected_request_via = format!("{client_version} spnego-proxy-test");
            assert_eq!(
                route.server.requests()[0].header("Via"),
                Some(expected_request_via.as_str()),
                "{direct} {client_version} {response_version}"
            );
        }
    }
}

/// HTTP-15. The server gets the request as if the user information had been absent.
#[tokio::test]
async fn user_information_in_the_target_goes_nowhere() {
    for direct in [false, true] {
        let route = route(direct, ok).await;
        let host = &route.host;
        for field in ["", "Authorization: Basic  dTpw\r\n"] {
            let mut client = Wire::connect(route.proxy.addr).await;
            let request = format!(
                "GET http://us%20er:hunter2@{host}/p@q HTTP/1.1\r\nHost: {host}\r\n{field}\r\n"
            );
            client.write_all(request.as_bytes()).await.expect("send");
            assert_eq!(read_response(&mut client).await.status(), 200);
        }
        let requests = route.server.requests();
        for (request, authorization) in requests.iter().zip([None, Some("Basic  dTpw")]) {
            let target = if direct {
                "/p@q".to_owned()
            } else {
                format!("http://{host}/p@q")
            };
            assert_eq!(request.target(), target);
            assert_eq!(request.header("Host"), Some(host.as_str()));
            let fields = request.headers.iter();
            let sent: Vec<_> = fields
                .filter(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
                .map(|(_, value)| value.as_str())
                .collect();
            assert_eq!(sent, Vec::from_iter(authorization));
            assert!(!format!("{request:?}").contains("hunter2"));
        }
        assert_eq!(requests.len(), 2);
    }
}

/// HTTP-19. The octets arrive as sent, whether or not they are text. A terminal TRACE echoes them.
#[tokio::test]
async fn path_and_query_arrive_octet_for_octet() {
    let printable = b"/a%?%zz\"<>[\\]^`{|}&/../x//y%2f%2F?".to_vec();
    let high: Vec<u8> = b"/?".iter().copied().chain(0x80..=0xFF).collect();
    let spaces = "/\u{85}\u{a0}\u{2028}?\u{3000}".as_bytes().to_vec();
    for direct in [false, true] {
        let route = route(direct, ok).await;
        let host = &route.host;
        let absolute = format!("http://{host}").into_bytes();
        let mut client = Wire::connect(route.proxy.addr).await;
        let mut expected = Vec::new();
        let end = format!(" HTTP/1.1\r\nHost: {host}\r\n");
        for rest in [&printable, &high, &spaces] {
            for start in [&b""[..], &absolute] {
                let target = [start, rest].concat();
                for method in ["GET", "OPTIONS", "PROPFIND"] {
                    let request = [method.as_bytes(), b" ", &target, end.as_bytes(), b"\r\n"];
                    client.write_all(&request.concat()).await.expect("send");
                    assert_eq!(read_response(&mut client).await.status(), 200);
                    expected.push(if direct {
                        rest.clone()
                    } else {
                        [&absolute[..], rest].concat()
                    });
                }
                let head = [
                    b"TRACE ",
                    &target[..],
                    end.as_bytes(),
                    b"Max-Forwards: 0\r\n\r\n",
                ];
                let mut client = Wire::connect(route.proxy.addr).await;
                client.write_all(&head.concat()).await.expect("send");
                assert_eq!(read_response(&mut client).await.body, head.concat());
            }
        }
        let requests = route.server.requests();
        let targets: Vec<_> = requests.iter().map(common::Head::raw_target).collect();
        assert_eq!(targets, expected);
    }
}

/// HTTP-17 with HTTP-14: an endless response line costs the server connection only.
#[tokio::test]
async fn a_response_head_over_the_limit_gets_502() {
    for direct in [false, true] {
        let route = route(direct, |head| match head.target() {
            target if target.ends_with("/next") => ok(head),
            _ => [
                b"HTTP/1.1 200 OK\r\nX: ",
                &vec![b'p'; (1 << 20) + (8 << 10)][..],
            ]
            .concat(),
        })
        .await;
        let host = &route.host;
        let mut client = Wire::connect(route.proxy.addr).await;
        for (path, status) in [("long", 502), ("next", 200)] {
            let request = format!("GET http://{host}/{path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            client.write_all(request.as_bytes()).await.expect("send");
            let answer = read_response(&mut client).await;
            assert_eq!(answer.status(), status);
            if status == 502 {
                assert_eq!(
                    answer.header("Proxy-Status"),
                    Some("spnego-proxy; error=http_protocol_error")
                );
                assert_eq!(answer.header("Connection"), None);
            }
        }
        assert_eq!(route.server.connection_count(), 2);

        if !direct {
            let mut client = Wire::connect(route.proxy.addr).await;
            let request = b"CONNECT a.test:443 HTTP/1.1\r\nHost: a.test:443\r\n\r\n";
            client.write_all(request).await.expect("send");
            let answer = read_response(&mut client).await;
            assert_eq!(answer.status(), 502);
            assert_eq!(answer.header("Connection"), Some("close"));
        }
    }
}
