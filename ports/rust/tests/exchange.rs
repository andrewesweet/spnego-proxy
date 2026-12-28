//! One exchange, against a server whose timing the test decides.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use bytes::BytesMut;
use spnego_proxy::alarm::Alarm;
use spnego_proxy::error::ProxyError;
use spnego_proxy::exchange::{Done, Failure, Terms, exchange};
use spnego_proxy::halves::Halves;
use spnego_proxy::http::body::Framing;
use spnego_proxy::http::head::Version;
use spnego_proxy::splice::Socket;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, duplex,
};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;

/// Takes `room` bytes, refuses the rest, and only then answers.
struct Refusing {
    room: usize,
    refused: bool,
    answer: &'static [u8],
    reader: Option<Waker>,
}

impl Socket for Refusing {}
impl Halves for Refusing {}

impl AsyncRead for Refusing {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.refused {
            self.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        buf.put_slice(self.answer);
        self.answer = b"";
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Refusing {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.room == 0 {
            self.refused = true;
            if let Some(reader) = self.reader.take() {
                reader.wake();
            }
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let taken = data.len().min(self.room);
        self.room -= taken;
        Poll::Ready(Ok(taken))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The rest of a refused body is still on its way from the client. If the connection were kept,
/// it would be read as the next request.
#[tokio::test]
async fn a_refused_upload_ends_the_connection_even_if_the_answer_would_keep_it() {
    let (mut client, mut near) = duplex(1 << 16);
    client.write_all(&vec![b'x'; 40_000]).await.unwrap();
    let mut server = Refusing {
        room: 20_000,
        refused: false,
        answer: b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        reader: None,
    };
    let terms = Terms {
        method: b"POST",
        client: Version::Http11,
        expects_continue: false,
        closing: false,
        authenticated: true,
        pseudonym: "p",
        response_timeout: None,
        shutdown: &CancellationToken::new(),
    };
    let done = exchange(
        (&mut near, &mut BytesMut::new()),
        (&mut server, &mut BytesMut::new()),
        b"POST http://a.test/ HTTP/1.1\r\n\r\n",
        Framing::Length(1_000_000),
        &terms,
        &mut Alarm::default(),
    )
    .await
    .expect("the answer is relayed");
    assert_eq!(done, Done::Unread);
    drop(near);
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.unwrap();
    assert!(answer.contains("Connection: close\r\n"), "{answer}");
}

const LIMIT: Duration = Duration::from_secs(1);

/// Runs a POST with a body of `length` bytes between two in-memory connections.
async fn post(
    length: u64,
    expects_continue: bool,
    client: DuplexStream,
    server: DuplexStream,
) -> Result<Done, Failure> {
    let (mut client, mut server) = (client, server);
    let terms = Terms {
        method: b"POST",
        client: Version::Http11,
        expects_continue,
        closing: false,
        authenticated: true,
        pseudonym: "p",
        response_timeout: Some(LIMIT),
        shutdown: &CancellationToken::new(),
    };
    exchange(
        (&mut client, &mut BytesMut::new()),
        (&mut server, &mut BytesMut::new()),
        b"POST http://a.test/ HTTP/1.1\r\n\r\n",
        Framing::Length(length),
        &terms,
        &mut Alarm::default(),
    )
    .await
}

#[tokio::test(start_paused = true)]
async fn hints_do_not_stand_in_for_the_continue_a_client_waits_for() {
    let ((_client, near), (mut far, server)) = (duplex(4096), duplex(4096));
    far.write_all(b"HTTP/1.1 103 Early Hints\r\n\r\n")
        .await
        .unwrap();
    let result = tokio::time::timeout(LIMIT * 3, post(1, true, near, server)).await;
    let result = result.expect("the limit applies");
    assert!(
        matches!(result, Err(Failure::Answer(ProxyError::ResponseTimeout, _))),
        "{result:?}"
    );
}

/// There is no body to wait for, so the connections are as good as after any other request.
#[tokio::test(start_paused = true)]
async fn an_empty_body_is_not_waited_for() {
    let ((_client, near), (mut far, server)) = (duplex(4096), duplex(4096));
    far.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        .await
        .unwrap();
    let result = post(0, true, near, server).await;
    assert!(matches!(result, Ok(Done::Reusable)), "{result:?}");
}

#[tokio::test(start_paused = true)]
async fn a_client_that_breaks_off_its_upload_still_gets_the_whole_answer() {
    let ((mut client, near), (mut far, server)) = (duplex(4096), duplex(4096));
    let peers = async {
        far.write_all(b"HTTP/1.1 413 No\r\nContent-Length: 4\r\n\r\n")
            .await
            .unwrap();
        let mut start = [0; 12];
        client.read_exact(&mut start).await.unwrap();
        client.shutdown().await.unwrap();
        sleep(LIMIT / 10).await;
        far.write_all(b"oops").await.unwrap();
        let mut rest = String::new();
        client.read_to_string(&mut rest).await.unwrap();
        assert!(rest.ends_with("oops"), "{rest}");
    };
    let (result, ()) = tokio::join!(post(1, true, near, server), peers);
    assert!(matches!(result, Ok(Done::Unread)), "{result:?}");
}

/// The server may wait for the end of the request with any answer, not only with an error.
#[tokio::test(start_paused = true)]
async fn a_server_that_has_answered_learns_that_the_client_broke_off() {
    let ((mut client, near), (mut far, server)) = (duplex(4096), duplex(4096));
    let peers = async {
        far.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
            .await
            .unwrap();
        client.read_exact(&mut [0; 12]).await.unwrap();
        client.write_all(b"x").await.unwrap();
        client.shutdown().await.unwrap();
        far.read_to_end(&mut Vec::new()).await.unwrap();
        far.write_all(b"done").await.unwrap();
        let mut rest = String::new();
        client.read_to_string(&mut rest).await.unwrap();
        assert!(rest.ends_with("done"), "{rest}");
    };
    // The connections close when the exchange is over, as in a session.
    let post = async { post(4, false, near, server).await };
    let (result, ()) = tokio::join!(post, peers);
    assert!(matches!(result, Ok(Done::Unread)), "{result:?}");
}

#[tokio::test(start_paused = true)]
async fn a_full_output_buffer_commits_the_head_before_a_bad_chunk_end() {
    let ((mut client, near), (mut far, server)) = (duplex(64 * 1024), duplex(64 * 1024));
    // The first data byte forces out the oversized head, even though
    // the invalid chunk terminator is already in the same input buffer.
    let reply = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Pad: {}\r\n\r\n1\r\na!",
        "x".repeat(20 * 1024)
    );
    far.write_all(reply.as_bytes()).await.unwrap();
    let result = post(0, false, near, server).await;
    assert!(matches!(result, Err(Failure::CutShort(_))), "{result:?}");
    let mut sent = String::new();
    client.read_to_string(&mut sent).await.unwrap();
    assert!(sent.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(!sent.contains("0\r\n\r\n"));
}

#[tokio::test(start_paused = true)]
async fn an_early_answer_that_stalls_is_given_up_on() {
    let ((_client, near), (mut far, server)) = (duplex(4096), duplex(4096));
    far.write_all(b"HTTP/1.1 413 No\r\nContent-Length: 4\r\n\r\n")
        .await
        .unwrap();
    let result = tokio::time::timeout(LIMIT * 3, post(2, false, near, server)).await;
    let result = result.expect("the limit applies");
    assert!(matches!(result, Err(Failure::CutShort(_))), "{result:?}");
}

/// Some servers begin their answer and go on reading, as an echo does.
#[tokio::test(start_paused = true)]
async fn an_upload_goes_on_under_an_early_answer_for_longer_than_the_limit() {
    let ((mut client, near), (mut far, server)) = (duplex(4096), duplex(4096));
    let peers = async {
        far.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
            .await
            .unwrap();
        for _ in 0..10 {
            sleep(LIMIT * 9 / 10).await;
            client.write_all(b"x").await.unwrap();
        }
        let mut request = vec![0; b"POST http://a.test/ HTTP/1.1\r\n\r\n".len() + 10];
        far.read_exact(&mut request).await.unwrap();
        assert!(request.ends_with(b"xxxxxxxxxx"));
        far.write_all(b"done").await.unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert!(answer.ends_with("done"), "{answer}");
    };
    let (result, ()) = tokio::join!(post(10, false, near, server), peers);
    assert!(matches!(result, Ok(Done::Closing)), "{result:?}");
}

const REQUEST: usize = b"POST http://a.test/ HTTP/1.1\r\n\r\n".len();

/// HTTP-18. The answer is complete long before the upload, and the server still reads.
#[tokio::test(start_paused = true)]
async fn an_upload_outlives_a_complete_answer_that_is_no_error() {
    for answer in [
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone",
        "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n",
        "HTTP/1.1 204 No Content\r\n\r\n",
    ] {
        let ((mut client, near), (mut far, server)) = (duplex(4096), duplex(4096));
        let peers = async {
            far.write_all(answer.as_bytes()).await.unwrap();
            // A client may pause for longer than the server may.
            for _ in 0..3 {
                sleep(LIMIT * 5).await;
                client.write_all(b"xx").await.unwrap();
            }
            let mut request = vec![0; REQUEST + 6];
            far.read_exact(&mut request).await.unwrap();
            assert!(request.ends_with(b"xxxxxx"));
            let mut received = String::new();
            client.read_to_string(&mut received).await.unwrap();
            let body = answer.split_once("\r\n\r\n").unwrap().1;
            assert_eq!(received.split_once("\r\n\r\n").unwrap().1, body);
        };
        let post = async { post(6, false, near, server).await };
        let (result, ()) = tokio::join!(post, peers);
        assert!(matches!(result, Ok(Done::Closing)), "{answer}: {result:?}");
    }
}

/// The end of the sending is the only sign that this answer is complete.
#[tokio::test(start_paused = true)]
async fn a_client_can_wait_for_the_end_of_an_early_answer_before_it_goes_on() {
    let ((mut client, near), (mut far, server)) = (duplex(4096), duplex(4096));
    let peers = async {
        far.write_all(b"HTTP/1.1 200 OK\r\n\r\nall").await.unwrap();
        far.shutdown().await.unwrap();
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert!(answer.ends_with("\r\n\r\nall"), "{answer}");
        client.write_all(b"xx").await.unwrap();
        let mut request = Vec::new();
        far.read_to_end(&mut request).await.unwrap();
        assert!(request.ends_with(b"xx"));
    };
    let post = async { post(2, false, near, server).await };
    let (result, ()) = tokio::join!(post, peers);
    assert!(matches!(result, Ok(Done::Closing)), "{result:?}");
}

/// Nobody waits for ever for a server that took its answer for the end.
#[tokio::test(start_paused = true)]
async fn an_upload_ends_with_a_server_that_has_answered_and_stopped() {
    const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    // It reads no more, with bytes on their way to it.
    let ((mut client, near), (mut far, server)) = (duplex(4096), duplex(64));
    far.write_all(ANSWER).await.unwrap();
    client.write_all(&[b'x'; 1000]).await.unwrap();
    let start = tokio::time::Instant::now();
    let result = post(2000, false, near, server).await;
    assert!(matches!(result, Ok(Done::Unread)), "{result:?}");
    assert_eq!(start.elapsed().as_secs(), LIMIT.as_secs());

    // It closed its side, which may be only its sending. The client leaves after a long time.
    let ((client, near), (mut far, server)) = (duplex(4096), duplex(4096));
    far.write_all(ANSWER).await.unwrap();
    far.shutdown().await.unwrap();
    let start = tokio::time::Instant::now();
    let leave = async {
        sleep(LIMIT * 100).await;
        drop(client);
    };
    let (result, ()) = tokio::join!(post(2000, false, near, server), leave);
    assert!(matches!(result, Ok(Done::Unread)), "{result:?}");
    assert_eq!(start.elapsed().as_secs(), 100);
}

/// It takes a little at a time, always within the limit, and the whole takes far longer.
#[tokio::test(start_paused = true)]
async fn an_upload_after_an_answer_goes_on_for_a_slow_server() {
    let ((mut client, near), (mut far, server)) = (duplex(8192), duplex(64));
    let peers = async {
        far.write_all(b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        client.write_all(&[b'x'; 4000]).await.unwrap();
        let mut request = Vec::new();
        while request.len() < REQUEST + 4000 {
            sleep(LIMIT * 4 / 10).await;
            let mut piece = [0; 64];
            let count = far.read(&mut piece).await.unwrap();
            assert_ne!(count, 0, "cut after {}", request.len());
            request.extend_from_slice(&piece[..count]);
        }
    };
    let (result, ()) = tokio::join!(post(4000, false, near, server), peers);
    assert!(matches!(result, Ok(Done::Closing)), "{result:?}");
}

/// The limit starts only once the server has the whole request, however long it took over that.
#[tokio::test(start_paused = true)]
async fn a_server_that_takes_the_request_slowly_has_the_whole_limit_for_its_answer() {
    let ((mut client, near), (mut far, server)) = (duplex(8192), duplex(64));
    let peers = async {
        client.write_all(&[b'x'; 1000]).await.unwrap();
        let mut left = REQUEST + 1000;
        while left > 0 {
            sleep(LIMIT * 5 / 10).await;
            left -= far.read(&mut [0; 64]).await.unwrap();
        }
        // The last piece was sent when it had left the proxy, not when it was read.
        sleep(LIMIT * 4 / 10).await;
        far.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    };
    let (result, ()) = tokio::join!(post(1000, false, near, server), peers);
    assert!(matches!(result, Ok(Done::Reusable)), "{result:?}");
}

/// Always ready, so that only tokio's budget for a task interrupts it. Reads give `answer` first.
struct Busy {
    answer: &'static [u8],
    taken: usize,
}

impl Socket for Busy {}
impl Halves for Busy {}

impl AsyncRead for Busy {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(tokio::task::coop::poll_proceed(cx)).made_progress();
        if self.answer.is_empty() {
            let free = buf.initialize_unfilled().len();
            buf.advance(free);
        } else {
            buf.put_slice(self.answer);
            self.answer = b"";
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Busy {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(tokio::task::coop::poll_proceed(cx)).made_progress();
        self.taken += data.len();
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn a_fast_upload_does_not_hide_the_error_that_ends_it() {
    let busy = |answer| Busy { answer, taken: 0 };
    let mut client = busy(b"");
    let mut server = busy(b"HTTP/1.1 413 No\r\nContent-Length: 0\r\n\r\n");
    let terms = Terms {
        method: b"POST",
        client: Version::Http11,
        expects_continue: false,
        closing: false,
        authenticated: true,
        pseudonym: "p",
        response_timeout: None,
        shutdown: &CancellationToken::new(),
    };
    let result = exchange(
        (&mut client, &mut BytesMut::new()),
        (&mut server, &mut BytesMut::new()),
        b"POST http://a.test/ HTTP/1.1\r\n\r\n",
        Framing::Length(1 << 28),
        &terms,
        &mut Alarm::default(),
    )
    .await;
    assert!(matches!(result, Ok(Done::Unread)), "{result:?}");
    assert!(server.taken < 8 << 20, "{} bytes", server.taken);
}

/// The server gets nothing after its error, although it would take more.
#[tokio::test(start_paused = true)]
async fn an_error_ends_the_upload_before_its_own_body_is_complete() {
    let ((mut client, near), (mut far, server)) = (duplex(4096), duplex(4096));
    let peers = async {
        far.write_all(b"HTTP/1.1 500 No\r\nContent-Length: 4\r\n\r\n")
            .await
            .unwrap();
        client.read_exact(&mut [0; 12]).await.unwrap();
        client.write_all(b"xx").await.unwrap();
        sleep(LIMIT / 2).await;
        far.write_all(b"oops").await.unwrap();
        let mut request = Vec::new();
        far.read_to_end(&mut request).await.unwrap();
        assert_eq!(request.len(), REQUEST);
        let mut answer = String::new();
        client.read_to_string(&mut answer).await.unwrap();
        assert!(answer.ends_with("oops"), "{answer}");
    };
    let post = async { post(4, false, near, server).await };
    let both = async { tokio::join!(post, peers) };
    let (result, ()) = tokio::time::timeout(LIMIT * 60, both).await.unwrap();
    assert!(matches!(result, Ok(Done::Unread)), "{result:?}");
}

/// Runs a GET towards a server that takes `room` bytes of it at a time.
async fn get(room: usize, answer: &'static [u8]) -> (Result<Done, Failure>, String, String) {
    let ((mut client, mut near), (mut far, mut server)) = (duplex(4096), duplex(room));
    let terms = Terms {
        method: b"GET",
        client: Version::Http11,
        expects_continue: false,
        closing: false,
        authenticated: true,
        pseudonym: "p",
        response_timeout: Some(LIMIT),
        shutdown: &CancellationToken::new(),
    };
    let request = b"GET http://a.test/ HTTP/1.1\r\n\r\n";
    let serve = async {
        let mut seen = vec![0; request.len()];
        far.read_exact(&mut seen).await.unwrap();
        far.write_all(answer).await.unwrap();
        (far, String::from_utf8(seen).unwrap())
    };
    let (mut client_buf, mut server_buf, mut alarm) = Default::default();
    let (result, (_far, seen)) = tokio::join!(
        exchange(
            (&mut near, &mut client_buf),
            (&mut server, &mut server_buf),
            request,
            Framing::None,
            &terms,
            &mut alarm,
        ),
        serve
    );
    drop(near);
    let mut relayed = String::new();
    client.read_to_string(&mut relayed).await.unwrap();
    (result, seen, relayed)
}

#[tokio::test(start_paused = true)]
async fn a_request_without_a_body_goes_out_at_once_or_in_parts() {
    for room in [1, 16, 4096] {
        let (result, seen, relayed) =
            get(room, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").await;
        assert!(matches!(result, Ok(Done::Reusable)), "{room}: {result:?}");
        assert_eq!(seen, "GET http://a.test/ HTTP/1.1\r\n\r\n");
        assert!(relayed.ends_with("\r\n\r\nhi"), "{room}: {relayed}");

        // The client is told of these, and can go on.
        let (result, ..) = get(room, b"").await;
        let late = matches!(
            result,
            Err(Failure::Reusable(ProxyError::ResponseTimeout, _))
        );
        assert!(late, "{room}: {result:?}");
        let (result, ..) = get(room, b"nonsense\r\n\r\n").await;
        let bad = matches!(
            result,
            Err(Failure::Reusable(ProxyError::UnparseableResponse, _))
        );
        assert!(bad, "{room}: {result:?}");

        // The answer has begun, so nothing else can be said.
        let (result, ..) = get(room, b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhi").await;
        assert!(
            matches!(result, Err(Failure::CutShort(_))),
            "{room}: {result:?}"
        );
    }
}
