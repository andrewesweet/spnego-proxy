//! Requests that follow each other on one connection and differ only in the path or in some values. The proxy has a
//! short way for them, and nobody may be able to tell.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{RunningProxy, Wire, config, ok_tokens, parse_head, read_response, scripted};
use spnego_proxy::net::NoProxy;
use spnego_proxy::session::Config;
use tokio::sync::mpsc;

fn get(path: &str) -> String {
    format!("GET http://a.test{path} HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n")
}

fn ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nX: 1\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// A proxy whose upstream answers each request with its path, or with the matching answer of
/// `odd`. Returns what the upstream receives.
async fn proxy(
    odd: &'static [(&'static str, &'static str)],
    change: impl FnOnce(&mut Config),
) -> (RunningProxy, Wire, mpsc::UnboundedReceiver<(usize, String)>) {
    let (sender, receiver) = mpsc::unbounded_channel();
    let upstream = scripted(move |number, mut wire| {
        let sender = sender.clone();
        async move {
            while let Ok(raw) = wire.read_head_bytes().await {
                let target = parse_head(&raw).target().to_owned();
                let _ = sender.send((number, String::from_utf8(raw).unwrap()));
                let path = target.strip_prefix("http://a.test").expect("the target");
                let found = odd.iter().find(|(odd, _)| *odd == path);
                let answer = found.map_or_else(|| ok(path), |(_, answer)| (*answer).to_owned());
                for part in answer.split('|') {
                    match part {
                        "END" => return,
                        "WAIT" => tokio::time::sleep(Duration::from_millis(30)).await,
                        part => wire.write_all(part.as_bytes()).await.expect("send answer"),
                    }
                }
            }
        }
    })
    .await;
    let mut config = config(upstream, ok_tokens("tok").0);
    change(&mut config);
    let proxy = RunningProxy::start(config).await;
    let client = Wire::connect(proxy.addr).await;
    (proxy, client, receiver)
}

/// Asks for each path and expects it as the body.
async fn walk(client: &mut Wire, paths: impl IntoIterator<Item = &str>) {
    for path in paths {
        client.write_all(get(path).as_bytes()).await.expect("send");
        let answer = read_response(client).await;
        assert_eq!((answer.status(), &*answer.body), (200, path.as_bytes()));
        assert_eq!(answer.header("Via"), Some("1.1 spnego-proxy-test"));
        assert_eq!(answer.header("X"), Some("1"));
        assert!(answer.header("Date").is_some());
        assert_eq!(answer.header("Connection"), None);
    }
}

const USUAL: [&str; 4] = ["/1", "/2", "/3", "/four?4"];

#[tokio::test]
async fn each_request_arrives_as_the_first_did() {
    let (_proxy, mut client, mut received) = proxy(&[], |c| c.x_forwarded_for = true).await;
    walk(&mut client, USUAL).await;
    let (_, first) = received.recv().await.unwrap();
    assert!(first.contains("X-Forwarded-For: 127.0.0.1\r\n"), "{first}");
    assert!(first.contains("Via: 1.1 spnego-proxy-test\r\n"), "{first}");
    let first = first.replace("Proxy-Authorization: Negotiate tok\r\n", "");
    for path in &USUAL[1..] {
        let (connection, request) = received.recv().await.unwrap();
        assert_eq!(connection, 1);
        assert_eq!(request, first.replace("/1 ", &format!("{path} ")));
    }
}

#[tokio::test]
async fn a_value_that_is_new_for_each_request_arrives() {
    // The third answer goes the general way, which needs the request once more.
    const ODD: &[(&str, &str)] = &[("/2", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n|WAIT|/2")];
    let (_proxy, mut client, mut received) = proxy(ODD, |_| {}).await;
    for n in 0..12 {
        let path = format!("/{n}");
        // The second value changes too, but later.
        let lines = format!("X-Trace-Id: {n}{n}\r\nCookie: a={}\r\n\r\n", n / 5);
        let request = get(&path).replace("\r\n\r\n", &format!("\r\n{lines}"));
        client.write_all(request.as_bytes()).await.expect("send");
        let answer = read_response(&mut client).await;
        assert_eq!((answer.status(), &*answer.body), (200, path.as_bytes()));
        let (connection, request) = received.recv().await.unwrap();
        assert_eq!(connection, 1);
        assert!(request.contains(&format!("a.test{path} HTTP/1.1\r\nHost: a.test\r\n")));
        assert!(request.contains(&format!("\r\nAccept: */*\r\n{}", &lines[..lines.len() - 2])));
    }
}

#[tokio::test]
async fn a_forwarded_field_stays_new_for_each_request() {
    let (_proxy, mut client, mut received) = proxy(&[], |c| c.forwarded = true).await;
    walk(&mut client, USUAL).await;
    let mut seen = Vec::new();
    for _ in USUAL {
        let (_, request) = received.recv().await.unwrap();
        let line = request.lines().find(|line| line.starts_with("Forwarded: "));
        let line = line.expect("a Forwarded field").to_owned();
        assert!(!seen.contains(&line));
        seen.push(line);
    }
}

#[tokio::test]
async fn a_request_of_another_kind_is_served_as_ever() {
    let (_proxy, mut client, mut received) = proxy(&[], |_| {}).await;
    walk(&mut client, USUAL).await;
    let others = [
        "GET http://a.test/x HTTP/1.1\r\nHost: a.test\r\nAccept: text/html\r\n\r\n",
        "GET /y HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive, Z\r\nZ: 1\r\n\r\n",
        "POST http://a.test/z HTTP/1.1\r\nHost: a.test\r\nContent-Length: 2\r\n\r\nhi",
    ];
    for (other, seen) in
        others
            .iter()
            .zip([Some("Accept: text/html"), None, Some("Content-Length: 2")])
    {
        client.write_all(other.as_bytes()).await.expect("send");
        assert_eq!(read_response(&mut client).await.status(), 200);
        let request = loop {
            let (_, request) = received.recv().await.unwrap();
            if ["/x ", "/y ", "/z "]
                .iter()
                .any(|path| request.contains(path))
            {
                break request;
            }
        };
        assert!(
            !request.contains("Z: 1") && !request.contains("Connection"),
            "{request}"
        );
        assert!(seen.is_none_or(|seen| request.contains(seen)), "{request}");
        // The upstream takes the body for the start of a head, so that connection is over.
        if !other.starts_with("POST") {
            walk(&mut client, USUAL).await;
        }
    }
}

#[tokio::test]
async fn a_request_that_is_wrong_is_refused_as_ever() {
    for wrong in [
        "GET http://a.test/# HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n",
        "GET http://a.test/a b HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n",
        "GET http://a.test/a\r\nHost: a.test\r\nAccept: */*\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nHost: b.test\r\nHost: a.test\r\n\r\n",
    ] {
        let (_proxy, mut client, _received) = proxy(&[], |_| {}).await;
        walk(&mut client, USUAL).await;
        client.write_all(wrong.as_bytes()).await.expect("send");
        assert_eq!(read_response(&mut client).await.status(), 400, "{wrong}");
    }
}

#[tokio::test]
async fn requests_may_come_together_or_in_pieces() {
    let (_proxy, mut client, _received) = proxy(&[], |_| {}).await;
    walk(&mut client, USUAL).await;
    let two = [get("/a"), get("/b"), get("/c")].concat();
    for cut in [two.len(), two.len() - 3, get("/a").len() + 5, 12] {
        let (start, end) = two.split_at(cut);
        client.write_all(start.as_bytes()).await.expect("send");
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.write_all(end.as_bytes()).await.expect("send");
        for body in ["/a", "/b", "/c"] {
            assert_eq!(read_response(&mut client).await.body, body.as_bytes());
        }
        walk(&mut client, USUAL).await;
    }
}

#[tokio::test]
async fn an_answer_of_another_kind_is_passed_on_as_ever() {
    const ODD: &[(&str, &str)] = &[
        (
            "/split",
            "HTTP/1.1 200 OK\r\nContent-|WAIT|Length: 5\r\n\r\nsp|WAIT|lit",
        ),
        (
            "/late",
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n|WAIT|late",
        ),
        (
            "/chunked",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n0\r\n\r\n",
        ),
        (
            "/early",
            "HTTP/1.1 103 Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        ),
        (
            "/304",
            "HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n",
        ),
    ];
    let (_proxy, mut client, mut received) = proxy(ODD, |_| {}).await;
    walk(&mut client, USUAL).await;
    for (path, status, body) in [
        ("/split", 200, "split"),
        ("/late", 200, "late"),
        ("/chunked", 200, "3\r\none\r\n0\r\n\r\n"),
        ("/early", 200, "hi"),
        ("/304", 304, ""),
    ] {
        client.write_all(get(path).as_bytes()).await.expect("send");
        let mut head = parse_head(&client.read_head_bytes().await.expect("a head"));
        if path == "/early" {
            assert_eq!(head.status(), 103);
            head = parse_head(&client.read_head_bytes().await.expect("a head"));
        }
        assert_eq!(head.status(), status, "{path}");
        assert_eq!(
            client.read_exact(body.len()).await.unwrap(),
            body.as_bytes()
        );
        walk(&mut client, USUAL).await;
    }
    while let Ok((connection, _)) = received.try_recv() {
        assert_eq!(connection, 1);
    }
}

#[tokio::test]
async fn an_answer_that_ends_the_connection_ends_it() {
    const ODD: &[(&str, &str)] = &[
        (
            "/close",
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nhi",
        ),
        ("/until", "HTTP/1.1 200 OK\r\n\r\nhi|END"),
        ("/cut", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhi|END"),
    ];
    for (path, _) in ODD {
        let (_proxy, mut client, _received) = proxy(ODD, |_| {}).await;
        walk(&mut client, USUAL).await;
        client.write_all(get(path).as_bytes()).await.expect("send");
        let (answer, error) = client.read_to_eof().await;
        assert!(answer.ends_with(b"\r\n\r\nhi"), "{path}");
        assert_eq!(error.is_some(), *path == "/cut", "{path}: {error:?}");
    }
}

/// Bytes after an answer are no answer to the next request.
#[tokio::test]
async fn stray_bytes_never_answer_a_request() {
    const EVIL: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhiHTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil";
    const LATER: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi|WAIT|HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nevil";
    let (_proxy, mut client, mut received) =
        proxy(&[("/evil", EVIL), ("/later", LATER)], |_| {}).await;
    for path in ["/evil", "/later"] {
        walk(&mut client, USUAL).await;
        client.write_all(get(path).as_bytes()).await.expect("send");
        assert_eq!(read_response(&mut client).await.body, b"hi");
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    walk(&mut client, USUAL).await;
    let mut last = 0;
    while let Ok((connection, _)) = received.try_recv() {
        last = connection;
    }
    assert_eq!(last, 3, "each time a new connection to the upstream");
}

#[tokio::test]
async fn an_upstream_that_fails_is_reported_and_the_client_goes_on() {
    const ODD: &[(&str, &str)] = &[
        ("/gone", "END"),
        ("/407", "HTTP/1.1 407 Login\r\nContent-Length: 2\r\n\r\nhi"),
        ("/odd", "HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\nhi"),
        ("/silent", "WAIT|WAIT|WAIT|WAIT|END"),
    ];
    let limit = Some(Duration::from_millis(100));
    let (_proxy, mut client, _received) = proxy(ODD, |c| c.response_timeout = limit).await;
    for (path, status) in [
        ("/gone", 502),
        ("/407", 502),
        ("/odd", 502),
        ("/silent", 504),
    ] {
        walk(&mut client, USUAL).await;
        client.write_all(get(path).as_bytes()).await.expect("send");
        let answer = read_response(&mut client).await;
        assert_eq!(answer.status(), status, "{path}");
        assert!(answer.header("Proxy-Status").is_some(), "{path}");
    }
    walk(&mut client, USUAL).await;
}

#[tokio::test]
async fn an_upstream_that_closed_meanwhile_is_dialled_again() {
    const ODD: &[(&str, &str)] = &[(
        "/last",
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi|END",
    )];
    let (_proxy, mut client, mut received) = proxy(ODD, |_| {}).await;
    walk(&mut client, USUAL).await;
    client
        .write_all(get("/last").as_bytes())
        .await
        .expect("send");
    assert_eq!(read_response(&mut client).await.body, b"hi");
    tokio::time::sleep(Duration::from_millis(30)).await;
    walk(&mut client, USUAL).await;
    let mut last = (0, String::new());
    while let Ok(request) = received.try_recv() {
        last = request;
    }
    assert_eq!(last.0, 2);
}

#[tokio::test]
async fn the_read_limit_covers_the_wait_and_the_request_together() {
    let limit = Duration::from_millis(400);
    let (_proxy, mut client, _received) = proxy(&[], |c| c.read_timeout = Some(limit)).await;
    walk(&mut client, USUAL).await;
    let start = tokio::time::Instant::now();
    tokio::time::sleep(limit / 2).await;
    client.write_all(b"GET http://a.test/").await.expect("send");
    assert_eq!(read_response(&mut client).await.status(), 408);
    let took = start.elapsed();
    assert!(took >= limit * 9 / 10 && took < limit * 5 / 4, "{took:?}");

    // Without any byte there is nobody to answer.
    let (_proxy, mut client, _received) = proxy(&[], |c| c.read_timeout = Some(limit)).await;
    walk(&mut client, USUAL).await;
    let (answer, error) = client.read_to_eof().await;
    assert!(answer.is_empty() && error.is_none(), "{error:?}");
}

#[tokio::test]
async fn a_large_answer_and_a_slow_client_get_everything() {
    let body: &'static str = "0123456789abcdef".repeat(1 << 16).leak();
    let odd = [("/large", &*ok(body).leak())];
    let (_proxy, mut client, _received) = proxy(Vec::from(odd).leak(), |_| {}).await;
    for _ in 0..3 {
        walk(&mut client, USUAL).await;
        client
            .write_all(get("/large").as_bytes())
            .await
            .expect("send");
        tokio::time::sleep(Duration::from_millis(50)).await;
        let answer = read_response(&mut client).await;
        assert!(answer.body == body.as_bytes());
    }

    // Many answers that the client doesn't read until all of its socket is full.
    let body: &'static str = "0123456789abcde\n".repeat(900).leak();
    let odd = [("/more", &*ok(body).leak())];
    let (_proxy, mut client, _received) = proxy(Vec::from(odd).leak(), |_| {}).await;
    walk(&mut client, USUAL).await;
    for _ in 0..1500 {
        client
            .write_all(get("/more").as_bytes())
            .await
            .expect("send");
        // Each comes alone, which is what the short way takes.
        tokio::time::sleep(Duration::from_micros(200)).await;
    }
    for _ in 0..1500 {
        assert!(read_response(&mut client).await.body == body.as_bytes());
    }
}

#[tokio::test]
async fn shutdown_ends_a_connection_that_waits_and_lets_an_answer_finish() {
    const ODD: &[(&str, &str)] = &[(
        "/slow",
        "WAIT|WAIT|WAIT|HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nslow",
    )];
    let (idle, mut client, _received) = proxy(ODD, |_| {}).await;
    walk(&mut client, USUAL).await;
    idle.cancel();
    let (answer, _) = client.read_to_eof().await;
    assert!(answer.is_empty());
    assert!(idle.wait().await);

    let (busy, mut client, _received) = proxy(ODD, |_| {}).await;
    walk(&mut client, USUAL).await;
    client
        .write_all(get("/slow").as_bytes())
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(30)).await;
    busy.cancel();
    let answer = read_response(&mut client).await;
    assert_eq!((answer.status(), &*answer.body), (200, &b"slow"[..]));
    assert_eq!(answer.header("Connection"), Some("close"));
    assert!(client.read_to_eof().await.0.is_empty());
    assert!(busy.wait().await);
}

#[tokio::test]
async fn a_token_is_fetched_once_for_each_connection() {
    let upstream = scripted(|_, mut wire| async move {
        while wire.read_head_bytes().await.is_ok() {
            let _ = wire.write_all(ok("x").as_bytes()).await;
        }
    })
    .await;
    let (tokens, calls) = ok_tokens("tok");
    let proxy = RunningProxy::start(config(upstream, tokens)).await;
    let mut client = Wire::connect(proxy.addr).await;
    for _ in 0..20 {
        client.write_all(get("/").as_bytes()).await.expect("send");
        assert_eq!(read_response(&mut client).await.body, b"x");
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// HTTP-5, HTTP-14. What a request leaves behind when it fails must not reach the next one.
#[tokio::test]
async fn a_failed_request_leaves_nothing_to_the_next() {
    const ODD: &[(&str, &str)] = &[("/silent", "WAIT|WAIT|WAIT|WAIT|WAIT|WAIT|WAIT|END")];
    let limits = |config: &mut Config| {
        config.read_timeout = Some(Duration::from_millis(100));
        config.response_timeout = Some(Duration::from_millis(150));
    };
    let (_proxy, mut client, _received) = proxy(ODD, limits).await;
    walk(&mut client, USUAL).await;
    client
        .write_all(get("/silent").as_bytes())
        .await
        .expect("send");
    assert_eq!(read_response(&mut client).await.status(), 504);
    // The limit of the failed request is over, and this one has its own.
    tokio::time::sleep(Duration::from_millis(50)).await;
    client
        .write_all(b"GET / nonsense\r\n\r\n")
        .await
        .expect("send");
    let answer = read_response(&mut client).await;
    assert_eq!(answer.status(), 400);
    assert_eq!(answer.header("Connection"), Some("close"));
    assert!(client.read_to_eof().await.0.is_empty());
}

/// A direct connection ends when the client moves on to another target, on either way.
#[tokio::test]
async fn a_direct_connection_ends_with_the_next_request_to_the_upstream() {
    let direct = scripted(|number, mut wire| async move {
        while wire.read_head_bytes().await.is_ok() {
            let answer = ok(&number.to_string());
            let _ = wire.write_all(answer.as_bytes()).await;
        }
    })
    .await;
    let noproxy = |config: &mut Config| config.noproxy = NoProxy::parse("127.0.0.1");
    let (_proxy, mut client, _received) = proxy(&[], noproxy).await;
    let to_direct = format!("GET http://{direct}/ HTTP/1.1\r\nHost: {direct}\r\n\r\n");
    walk(&mut client, USUAL).await;
    for number in ["1", "2", "3"] {
        for _ in 0..2 {
            client.write_all(to_direct.as_bytes()).await.expect("send");
            assert_eq!(read_response(&mut client).await.body, number.as_bytes());
        }
        walk(&mut client, ["/one"]).await;
    }
}
