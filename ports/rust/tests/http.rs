use std::io;
use std::pin::Pin;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use proptest::prelude::*;
use socket2::SockRef;
use spnego_proxy::alarm::Alarm;
use spnego_proxy::http::body::{Framing, FramingError, request_framing, response_body};
use spnego_proxy::http::head::{
    REQUEST_HOP_BY_HOP, RequestError, ResponseError, Target, parse_request, parse_response,
};
use spnego_proxy::http::wire::{
    Coding, CopyError, Gather, Patience, Progress, ReadError, Source, copy_body,
};
use spnego_proxy::room::Relief;
use spnego_proxy::splice::Socket;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf, duplex};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::{Instant, sleep, timeout};
use tokio_util::sync::CancellationToken;

fn request(fields: &str) -> Bytes {
    format!("POST http://a.test/ HTTP/1.1\r\nHost: a.test\r\n{fields}\r\n").into()
}

fn framing_of(fields: &str) -> Result<Framing, FramingError> {
    request_framing(&parse_request(&request(fields)).expect("a valid head"))
}

#[test]
fn a_request_body_has_exactly_one_possible_end() {
    let cases = [
        ("", Ok(Framing::None)),
        ("Content-Length: 5\r\n", Ok(Framing::Length(5))),
        (
            "Content-Length: 5\r\nContent-Length: 5\r\n",
            Ok(Framing::Length(5)),
        ),
        ("Content-Length: 5, 5\r\n", Ok(Framing::Length(5))),
        ("Transfer-Encoding: Chunked\r\n", Ok(Framing::Chunked)),
        (
            "Content-Length: 5\r\nContent-Length: 6\r\n",
            Err(FramingError::ContentLength),
        ),
        ("Content-Length: +5\r\n", Err(FramingError::ContentLength)),
        ("Content-Length: -1\r\n", Err(FramingError::ContentLength)),
        ("Content-Length: 0x5\r\n", Err(FramingError::ContentLength)),
        ("Content-Length:\r\n", Err(FramingError::ContentLength)),
        ("Content-Length: 5,\r\n", Err(FramingError::ContentLength)),
        (
            "Content-Length: 18446744073709551616\r\n",
            Err(FramingError::ContentLength),
        ),
        (
            "Transfer-Encoding: gzip, chunked\r\n",
            Err(FramingError::TransferEncoding),
        ),
        (
            "Transfer-Encoding: chunked, chunked\r\n",
            Err(FramingError::TransferEncoding),
        ),
        (
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: x\r\n",
            Err(FramingError::TransferEncoding),
        ),
        (
            "Transfer-Encoding: xchunked\r\n",
            Err(FramingError::TransferEncoding),
        ),
        (
            "Transfer-Encoding:\r\n",
            Err(FramingError::TransferEncoding),
        ),
        (
            "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
            Err(FramingError::Both),
        ),
    ];
    for (fields, expected) in cases {
        assert_eq!(framing_of(fields), expected, "{fields:?}");
    }
}

#[test]
fn heads_that_two_parsers_could_read_differently_are_refused() {
    let heads = [
        "GET http://a.test/ HTTP/1.1\r\nHost : a.test\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n folded\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nX\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\n: x\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nX: a\rb\r\n\r\n",
        "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nX: a\0b\r\n\r\n",
        "GET http://a.test/ HTTP/2.0\r\nHost: a.test\r\n\r\n",
        "GET  http://a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET http://a.test/a b HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET http://user@/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET http://a@b@a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET http://us%er@a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET http://us[er@a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET http://user@a.test:0/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET http:user@a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "CONNECT user@a.test:443 HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET http://a.test/#top HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET * HTTP/1.1\r\nHost: a.test\r\n\r\n",
        "GET a.test HTTP/1.1\r\nHost: a.test\r\n\r\n",
    ];
    for head in heads {
        assert!(parse_request(&Bytes::from(head)).is_err(), "{head:?}");
    }
}

/// HTTP-15.
#[test]
fn user_information_is_removed_from_an_absolute_target_only() {
    for (target, clean, shown) in [
        (
            "http://user:pw@a.test/x@y",
            "http://a.test/x@y",
            "http://a.test/x@y",
        ),
        (
            "http://user@a.test:8080",
            "http://a.test:8080/",
            "http://a.test:8080",
        ),
        (
            "http://:@a.test/?q=a@b",
            "http://a.test/?q=a@b",
            "http://a.test/?q=a@b",
        ),
        ("http://@a.test/", "http://a.test/", "http://a.test/"),
        (
            "http://%40:!$&'()*+,;=@[::1]:80/",
            "http://[::1]:80/",
            "http://[::1]:80/",
        ),
        (
            "/http://u:p@b.test/",
            "http://a.test/http://u:p@b.test/",
            "/http://u:p@b.test/",
        ),
        (
            "//u:p@b.test/",
            "http://a.test//u:p@b.test/",
            "//u:p@b.test/",
        ),
    ] {
        let head = format!("GET {target} HTTP/1.1\r\nHost: a.test\r\nX: user:pw@\r\n\r\n");
        let head = parse_request(&head.into()).unwrap_or_else(|e| panic!("{target}: {e}"));
        let sent = String::from_utf8(head.to_bytes(true)).unwrap();
        assert!(
            sent.starts_with(&format!("GET {clean} HTTP/1.1\r\n")),
            "{sent}"
        );
        let echo = String::from_utf8(head.trace_echo()).unwrap();
        assert!(
            echo.starts_with(&format!("GET {shown} HTTP/1.1\r\n")),
            "{echo}"
        );
        assert!(echo.ends_with("\r\nX: user:pw@\r\n\r\n"));
    }
}

/// HTTP-19.
fn target_octets() -> Vec<u8> {
    let allowed = |b: &u8| matches!(b, 0x21..=0x7E | 0x80..=0xFF) && *b != b'#';
    (0..=0xFF).filter(allowed).collect()
}

fn head_with(method: &str, target: &[u8]) -> Bytes {
    let end = b" HTTP/1.1\r\nHost: a.test\r\n\r\n";
    [method.as_bytes(), b" ", target, end].concat().into()
}

fn target_of(head: &[u8]) -> &[u8] {
    let line = &head[..head.iter().position(|&b| b == b'\r').expect("a line")];
    let mut spaces = (0..line.len()).filter(|&at| line[at] == b' ');
    let (first, last) = (spaces.next().unwrap(), spaces.next().unwrap());
    assert_eq!(spaces.next(), None);
    &line[first + 1..last]
}

/// HTTP-19.
#[test]
fn path_and_query_keep_their_octets() {
    let all = target_octets();
    let mut rests: Vec<Vec<u8>> = all.iter().map(|&b| vec![b'/', b]).collect();
    rests.extend(all.iter().map(|&b| vec![b'/', b'?', b]));
    rests.push([b"/", &all[..], b"?", &all[..]].concat());
    for rest in [
        "/%",
        "/a%?b%",
        "/%zz%2f%2F%4a%4A%00%0d%0a%20",
        "/a/./b/../../c/.",
        "//a///b//?//",
        "/?",
        "/??",
        "/x@y://u:p@b.test/",
        "/\u{85}\u{a0}\u{2028}\u{3000}",
    ] {
        rests.push(rest.into());
    }
    for rest in &rests {
        for start in ["", "http://a.test", "http://us%20er:pw@a.test"] {
            for method in ["GET", "OPTIONS", "TRACE", "PROPFIND"] {
                let sent = [start.as_bytes(), rest].concat();
                let head = parse_request(&head_with(method, &sent))
                    .unwrap_or_else(|e| panic!("{}: {e}", sent.escape_ascii()));
                assert_eq!(target_of(&head.to_bytes(false)), rest);
                let absolute = [b"http://a.test", &rest[..]].concat();
                assert_eq!(target_of(&head.to_bytes(true)), absolute);
                let clean = if start.is_empty() { rest } else { &absolute };
                assert_eq!(target_of(&head.trace_echo()), clean);
                assert_eq!(head.authority.as_str(), "a.test");
            }
        }
    }
    let query = [b"?", &all[..]].concat();
    let sent = [b"http://a.test", &query[..]].concat();
    let head = parse_request(&head_with("GET", &sent)).unwrap();
    assert_eq!(
        target_of(&head.to_bytes(false)),
        [b"/", &query[..]].concat()
    );
}

/// HTTP-19.
#[test]
fn octets_that_do_not_belong_in_a_request_line_are_refused() {
    let refused = |head: &[u8]| {
        let head = Bytes::copy_from_slice(head);
        assert!(parse_request(&head).is_err(), "{}", head.escape_ascii());
    };
    let starts: [&[u8]; 6] = [
        b"/",
        b"/?",
        b"/\xC3\xA9",
        b"http://a.test/",
        b"http://a.test",
        b"",
    ];
    for octet in (0..=0x20).chain([0x7F, b'#']) {
        for start in starts {
            for end in [&b""[..], b"b", b"\xFF", b" HTTP/1.1"] {
                refused(&head_with("GET", &[start, &[octet], end].concat()));
            }
        }
    }
    for octet in 0x80..=0xFF {
        for (start, end) in [
            ("", "/"),
            ("", "*"),
            ("*", ""),
            ("h", "ttp://a.test/"),
            ("http:", "//a.test/"),
            ("http://", "/"),
            ("http://a", ".test/"),
            ("http://a.test", "/"),
            ("http://a.test:80", "/"),
            ("http://us", "er@a.test/"),
        ] {
            let target = [start.as_bytes(), &[octet], end.as_bytes()].concat();
            refused(&head_with("GET", &target));
            refused(&head_with("OPTIONS", &target));
        }
        refused(&head_with(
            "CONNECT",
            &[b"a.test", &[octet][..], b":443"].concat(),
        ));
        refused(&[b"GE", &[octet][..], b"T / HTTP/1.1\r\nHost: a.test\r\n\r\n"].concat());
        refused(&[b"GET / HTTP/1.1", &[octet][..], b"\r\nHost: a.test\r\n\r\n"].concat());
    }
    for line in [
        "",
        " ",
        "GET",
        "GET ",
        "GET /",
        "GET / ",
        " / HTTP/1.1",
        "GET  HTTP/1.1",
        "GET\t/ HTTP/1.1",
        "GET / HTTP/1.1 ",
        "GET / HTTP/1.10",
        "GET / HTTP/1.2",
        "GET / HTTP/1.",
        "GET / http/1.1",
        "GET /  HTTP/1.1",
        "GET /\tHTTP/1.1",
        "G(T / HTTP/1.1",
        "GET / HTTP/1.1\rX",
        "GET / HTTP/1.1\r",
    ] {
        refused(format!("{line}\r\nHost: a.test\r\n\r\n").as_bytes());
    }
    refused(b"GET / HTTP/1.1XYHost: a.test\r\n\r\n");
}

/// HTTP-17.
#[tokio::test]
async fn a_response_head_may_have_a_mebibyte() {
    const LIMIT: usize = 1 << 20;
    let sized = |status: &str, line_end: &str, size: usize| {
        let start = format!("HTTP/1.1 {status}{line_end}X: ");
        let pad = size - start.len() - 2 * line_end.len();
        format!("{start}{}{line_end}{line_end}", "p".repeat(pad))
    };
    for end in ["\r\n", "\n"] {
        let interim = sized("103 Early Hints", end, LIMIT);
        let last = sized("200 OK", end, LIMIT);
        let wire = format!("{interim}{last}{}", "b".repeat(100_000));
        let (mut wire, mut buf) = (wire.as_bytes(), BytesMut::new());
        let mut source = Source::new(&mut wire, &mut buf);
        assert_eq!(source.head().await.unwrap(), interim);
        assert_eq!(source.head().await.unwrap(), last);

        let long = sized("200 OK", end, LIMIT + 1);
        for wire in [long.clone() + "body", long.replace('\n', "") + "pppp"] {
            let (mut wire, mut buf) = (wire.as_bytes(), BytesMut::new());
            let result = Source::new(&mut wire, &mut buf).head().await;
            assert!(
                matches!(result, Err(ReadError::TooLarge { .. })),
                "{result:?}"
            );
        }
    }
}

#[test]
fn an_http_11_request_needs_exactly_one_host() {
    let parse = |hosts: &str| parse_request(&format!("GET / HTTP/1.1\r\n{hosts}\r\n").into());
    assert_eq!(parse("").unwrap_err(), RequestError::Host);
    assert_eq!(
        parse("Host: a\r\nHost: a\r\n").unwrap_err(),
        RequestError::Host
    );
    assert_eq!(parse("Host: a\r\n").unwrap().authority.as_str(), "a");
}

/// STD-C8.
#[test]
fn an_invalid_host_is_refused_whatever_the_target_says() {
    for line in ["GET http://a.test/", "CONNECT a.test:443", "GET /"] {
        let parse = |version: &str, hosts: &str| {
            let head = format!("{line} HTTP/{version}\r\n{hosts}\r\n");
            parse_request(&head.into()).map(|_| ())
        };
        for value in [
            "exa mple.com",
            "u@a.test",
            "http://a.test",
            "a.test/x",
            "a:b",
            "a:1:2",
            "::1",
            "[::1",
            "[x]",
            "%zz",
            "\u{e9}.test",
        ] {
            for version in ["1.1", "1.0"] {
                let refused = parse(version, &format!("Host: {value}\r\n"));
                assert_eq!(refused, Err(RequestError::Host), "{line} {version} {value}");
            }
        }
        for value in ["a.test", "a.test:", "A.test:8080", "[::1]:80", "10.0.0.1"] {
            let accepted = parse("1.1", &format!("Host: {value}\r\n"));
            assert_eq!(accepted, Ok(()), "{line} {value}");
        }
    }
    let unused = "GET http://a.test/ HTTP/1.1\r\nHost: a.test:0\r\n\r\n";
    assert!(parse_request(&unused.into()).is_ok());
    let old = "GET http://a.test/ HTTP/1.0\r\n\r\n";
    assert!(parse_request(&old.into()).is_ok());
    let tunnel = "CONNECT a.test:443 HTTP/1.0\r\n\r\n";
    assert!(parse_request(&tunnel.into()).is_ok());
}

#[test]
fn the_target_names_the_server_and_the_path() {
    let cases = [
        ("GET http://b.test:81/x?y", "b.test:81", "/x?y"),
        ("GET http://b.test", "b.test", "/"),
        ("GET http://b.test?q", "b.test", "/?q"),
        ("GET /x", "a.test", "/x"),
        ("OPTIONS *", "a.test", ""),
        ("OPTIONS http://b.test", "b.test", ""),
    ];
    for (line, authority, expected) in cases {
        let head = parse_request(&format!("{line} HTTP/1.1\r\nHost: a.test\r\n\r\n").into());
        let head = head.expect(line);
        assert_eq!(head.authority.as_str(), authority, "{line}");
        let Target::Resource { path, .. } = head.target else {
            panic!("{line} is not a tunnel");
        };
        assert_eq!(path, expected, "{line}");
    }
    let portless = "CONNECT a.test HTTP/1.1\r\nHost: a.test\r\n\r\n".into();
    assert_eq!(
        parse_request(&portless).unwrap_err(),
        RequestError::PortlessConnect
    );
}

#[test]
fn a_connection_field_removes_what_it_names() {
    let mut head = parse_request(&request(
        "Connection: close, X-Secret\r\nX-Secret: 1\r\nx-secret: 2\r\nTE: trailers\r\nX-Kept: 3\r\n",
    ))
    .unwrap();
    head.fields.remove_hop_by_hop(REQUEST_HOP_BY_HOP);
    let mut out = Vec::new();
    head.fields.write_to(&mut out);
    assert_eq!(out, b"X-Kept: 3\r\n");
}

#[test]
fn a_response_is_repaired_where_rfc_9112_asks_for_it() {
    let head = "HTTP/1.1 200 OK\r\nX : a\r\nY: b\r\n  c\r\n\td\r\n\r\n".into();
    let mut out = Vec::new();
    parse_response(&head).unwrap().fields.write_to(&mut out);
    assert_eq!(out, b"X: a\r\nY: b c d\r\n");
    let broken = "HTTP/1.1 200 OK\r\nno colon\r\n\r\n".into();
    assert!(matches!(
        parse_response(&broken),
        Err(ResponseError::Field(_))
    ));
}

#[test]
fn response_heads_accept_bare_lf_line_ends_but_not_bare_cr() {
    for head in [
        "HTTP/1.1 200 OK\nX-Test: yes\n\n",
        "HTTP/1.1 200 OK\r\nX-Test: yes\n\n",
        "HTTP/1.1 200 OK\nX-Test: yes\r\n\n",
    ] {
        let parsed = parse_response(&head.into()).expect(head);
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.fields.get_all("X-Test").next(), Some(&b"yes"[..]));
    }
    let bare_cr: Bytes = "HTTP/1.1 200 OK\r\nX-Test: a\rb\r\n\r\n".into();
    assert!(parse_response(&bare_cr).is_err());
}

#[test]
fn the_method_and_status_decide_whether_a_response_has_a_body() {
    let framing = |status: u16, fields: &str, method: &str| {
        let head = format!("HTTP/1.1 {status} X\r\n{fields}\r\n").into();
        response_body(&parse_response(&head).unwrap(), method.as_bytes()).map(|b| b.framing)
    };
    let (length, chunked) = ("Content-Length: 3\r\n", "Transfer-Encoding: chunked\r\n");
    assert_eq!(framing(200, length, "GET"), Ok(Framing::Length(3)));
    assert_eq!(framing(200, chunked, "GET"), Ok(Framing::Chunked));
    assert_eq!(framing(200, "", "GET"), Ok(Framing::UntilClose));
    for (status, method) in [(200, "HEAD"), (204, "GET"), (304, "GET"), (103, "GET")] {
        assert_eq!(
            framing(status, length, method),
            Ok(Framing::None),
            "{status} {method}"
        );
        assert_eq!(
            framing(status, chunked, method),
            Ok(Framing::None),
            "{status} {method}"
        );
    }
    assert_eq!(
        framing(200, "Content-Length: x\r\n", "GET"),
        Err(FramingError::ContentLength)
    );
    let gzip = "Transfer-Encoding: gzip, chunked\r\nContent-Length: 3\r\n";
    assert_eq!(framing(200, gzip, "HEAD"), Ok(Framing::None));
    assert_eq!(framing(304, gzip, "GET"), Ok(Framing::None));
    assert_eq!(
        framing(200, gzip, "GET"),
        Err(FramingError::TransferEncoding)
    );
}

async fn copy(
    input: &[u8],
    step: usize,
    framing: Framing,
    coding: Coding,
) -> (Vec<u8>, Vec<u8>, Result<(), CopyError>) {
    let (mut far, mut near) = duplex(step.max(1));
    let input = input.to_vec();
    let sender = tokio::spawn(async move {
        let _ = far.write_all(&input).await;
    });
    let mut buf = BytesMut::new();
    let mut written = Vec::new();
    let mut out = Gather::new(&mut written);
    let result = copy_body(
        &mut Source::new(&mut near, &mut buf),
        framing,
        &mut out,
        coding,
        None,
    )
    .await;
    let mut left = buf.to_vec();
    if result.is_ok() {
        near.read_to_end(&mut left).await.unwrap();
    }
    drop(near);
    sender.await.unwrap();
    drop(out);
    (written, left, result)
}

const TRAILERS: Coding = Coding::Chunked { trailers: true };

async fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let far = TcpStream::connect(listener.local_addr().unwrap()).await;
    (far.unwrap(), listener.accept().await.unwrap().0)
}

struct Copied(TcpStream, usize);

impl AsyncRead for Copied {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.0).poll_read(cx, buf);
        self.1 += buf.filled().len() - before;
        result
    }
}

impl Socket for Copied {
    fn socket(&self) -> Option<&TcpStream> {
        Some(&self.0)
    }
}

#[tokio::test]
async fn the_rest_of_a_large_body_is_spliced_at_once() {
    const SIZE: usize = 1 << 20;
    const START: usize = 1000;
    let body: Vec<u8> = (0..SIZE).map(|i| u8::try_from(i % 251).unwrap()).collect();
    for (piece, at_once) in [(SIZE, true), (1000, false)] {
        let ((mut client, near), (mut server, far)) = (pair().await, pair().await);
        let mut near = Copied(near, 0);
        let (sent, expected) = (body[START..].to_vec(), body.clone());
        let sender = tokio::spawn(async move {
            for piece in sent.chunks(piece) {
                client.write_all(piece).await.unwrap();
                tokio::task::yield_now().await;
            }
            client.write_all(b"next").await.unwrap();
            client
        });
        let receiver = tokio::spawn(async move {
            let mut got = vec![0; SIZE];
            server.read_exact(&mut got).await.unwrap();
            assert!(got == expected);
        });
        let mut buf = BytesMut::from(&body[..START]);
        let mut out = Gather::new(far);
        let mut source = Source::new(&mut near, &mut buf);
        let framing = Framing::Length(SIZE as u64);
        copy_body(&mut source, framing, &mut out, Coding::Identity, None)
            .await
            .unwrap();
        receiver.await.unwrap();
        let _client = sender.await.unwrap();
        if at_once {
            assert!(near.1 < SIZE / 16, "{} bytes were copied", near.1);
        }
        let mut next = [0; 4];
        let read = buf.len().min(4);
        next[..read].copy_from_slice(&buf[..read]);
        near.read_exact(&mut next[read..]).await.unwrap();
        assert_eq!(&next, b"next");
    }
}

#[tokio::test]
async fn a_client_that_reads_nothing_leaves_most_of_a_body_with_the_server() {
    const SIZE: usize = 8 << 20;
    let (mut server, mut near) = pair().await;
    let small = SockRef::from(&server).set_send_buffer_size(1 << 16);
    small.unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpSocket::new_v4().unwrap();
    client.set_recv_buffer_size(1 << 14).unwrap();
    let client = client.connect(listener.local_addr().unwrap()).await;
    let (mut client, far) = (client.unwrap(), listener.accept().await.unwrap().0);
    let body: Vec<u8> = (0..SIZE).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let expected = body.clone();
    let copying = tokio::spawn(async move {
        let mut buf = BytesMut::new();
        let mut out = Gather::new(far);
        let mut source = Source::new(&mut near, &mut buf);
        let framing = Framing::Length(SIZE as u64);
        let relief = Relief {
            shutdown: &CancellationToken::new(),
            waiting: &AtomicUsize::new(0),
            response_timeout: None,
        };
        copy_body(
            &mut source,
            framing,
            &mut out,
            Coding::Identity,
            Some(relief),
        )
        .await
    });

    let mut sent = 0;
    while let Ok(count) = timeout(Duration::from_millis(300), server.write(&body[sent..])).await {
        sent += count.unwrap();
        assert!(sent < SIZE, "all of it left the server");
    }
    assert!(sent < 1 << 20, "{sent} bytes left the server");
    let rest = tokio::spawn(async move { server.write_all(&body[sent..]).await });
    let mut got = vec![0; SIZE];
    client.read_exact(&mut got).await.unwrap();
    assert!(got == expected);
    copying.await.unwrap().unwrap();
    rest.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_malformed_chunk_is_an_error_and_never_an_end() {
    for body in [
        "5\r\nhelloX\r\n0\r\n\r\n",
        "5\nhello\r\n0\r\n\r\n",
        "\r\nhello",
        "0x5\r\nhello\r\n0\r\n\r\n",
        "5 5\r\nhello\r\n0\r\n\r\n",
        "-1\r\n",
        "10000000000000000\r\n",
        "0\r\nbad trailer\r\n\r\n",
    ] {
        let (_, _, result) = copy(body.as_bytes(), 3, Framing::Chunked, TRAILERS).await;
        assert!(
            matches!(result, Err(CopyError::Malformed)),
            "{body:?}: {result:?}"
        );
    }
}

#[tokio::test]
async fn a_body_that_stops_early_is_an_error() {
    for (body, framing) in [
        ("hell", Framing::Length(5)),
        ("5\r\nhell", Framing::Chunked),
        ("5\r\nhello\r\n", Framing::Chunked),
        ("5\r\nhello\r\n0\r\n", Framing::Chunked),
    ] {
        let (_, _, result) = copy(body.as_bytes(), 64, framing, TRAILERS).await;
        assert!(
            matches!(result, Err(CopyError::Read(_))),
            "{body:?}: {result:?}"
        );
    }
    let (out, _, result) = copy(b"all", 64, Framing::UntilClose, Coding::Identity).await;
    assert!(result.is_ok());
    assert_eq!(out, b"all");
}

#[tokio::test]
async fn trailers_are_passed_on_without_those_that_matter_to_framing() {
    let body = b"0\r\nX-Sum: 1\r\nContent-Length: 9\r\nHost: evil\r\n\r\n";
    let (out, _, _) = copy(body, 64, Framing::Chunked, TRAILERS).await;
    assert_eq!(out, b"0\r\nX-Sum: 1\r\n\r\n");
    let without = Coding::Chunked { trailers: false };
    let (out, _, _) = copy(body, 64, Framing::Chunked, without).await;
    assert_eq!(out, b"0\r\n\r\n");
}

#[tokio::test]
async fn a_trailer_section_has_a_limit_however_it_arrives() {
    let body = format!("0\r\nX: {}\r\n\r\n", "a".repeat(70_000));
    for step in [1000, body.len()] {
        let (_, _, result) = copy(body.as_bytes(), step, Framing::Chunked, TRAILERS).await;
        assert!(
            matches!(result, Err(CopyError::Malformed)),
            "{step}: {result:?}"
        );
    }
}

#[tokio::test]
async fn empty_lines_are_skipped_before_a_request_only() {
    let text = b"\r\n\r\nGET / HTTP/1.1\r\n\r\n";
    for step in [1, 64] {
        let (mut far, mut near) = duplex(step);
        let sender = tokio::spawn(async move { far.write_all(text).await });
        let mut buf = BytesMut::new();
        let head = Source::new(&mut near, &mut buf).request_head().await;
        assert_eq!(head.unwrap(), "GET / HTTP/1.1\r\n\r\n");
        sender.await.unwrap().unwrap();
    }
    for lines in ["\r\n", "\r\n\r\n"] {
        let mut buf = BytesMut::from(format!("{lines}HTTP/1.1 200 OK\r\n\r\n").as_bytes());
        let mut none = tokio::io::empty();
        let head = Source::new(&mut none, &mut buf).head().await.unwrap();
        assert!(parse_response(&head).is_err(), "{lines:?}");
    }
}

proptest! {
    #[test]
    fn a_body_survives_any_chunks_and_any_network_pieces(
        chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 1..50), 0..8),
        next in prop::collection::vec(any::<u8>(), 0..20),
        step in 1_usize..40,
    ) {
        let mut wire = Vec::new();
        for chunk in &chunks {
            wire.extend_from_slice(format!("{:X};ext=1\r\n", chunk.len()).as_bytes());
            wire.extend_from_slice(chunk);
            wire.extend_from_slice(b"\r\n");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        wire.extend_from_slice(&next);
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let (out, left, result) = runtime.block_on(copy(&wire, step, Framing::Chunked, Coding::Identity));
        prop_assert!(result.is_ok());
        prop_assert_eq!(out, chunks.concat());
        prop_assert_eq!(&left, &next);

        let (rechunked, _, _) = runtime.block_on(copy(&wire, step, Framing::Chunked, TRAILERS));
        let (out, _, result) = runtime.block_on(copy(&rechunked, step, Framing::Chunked, Coding::Identity));
        prop_assert!(result.is_ok());
        prop_assert_eq!(out, chunks.concat());
    }
}

#[tokio::test(start_paused = true)]
async fn the_wait_for_a_response_starts_when_the_request_has_gone() {
    const LIMIT: Duration = Duration::from_millis(100);
    let (_far, mut near) = duplex(64);
    let mut buf = BytesMut::new();
    let patience = Patience::new(Some(LIMIT));
    let start = Instant::now();
    let mut alarm = Alarm::default();
    let mut source = Source::with_patience(&mut near, &mut buf, &patience, &mut alarm);
    let send = async {
        sleep(LIMIT * 10).await;
        patience.set(Progress::Sent(Instant::now()));
    };
    let (result, ()) = tokio::join!(source.head(), send);
    assert!(matches!(result, Err(ReadError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut));
    let waited = start.elapsed();
    assert!(waited >= LIMIT * 11 && waited < LIMIT * 12, "{waited:?}");
}

#[tokio::test(start_paused = true)]
async fn every_byte_of_a_response_restarts_the_wait() {
    const LIMIT: Duration = Duration::from_millis(100);
    let (mut far, mut near) = duplex(64);
    let mut buf = BytesMut::new();
    let patience = Patience::new(Some(LIMIT));
    patience.set(Progress::Sent(Instant::now()));
    let slow = tokio::spawn(async move {
        for byte in b"HTTP/1.1 200 OK\r\n\r\n" {
            sleep(LIMIT * 9 / 10).await;
            far.write_all(&[*byte]).await.unwrap();
        }
    });
    let head = Source::with_patience(&mut near, &mut buf, &patience, &mut Alarm::default())
        .head()
        .await;
    assert_eq!(head.unwrap(), "HTTP/1.1 200 OK\r\n\r\n");
    slow.await.unwrap();
}
