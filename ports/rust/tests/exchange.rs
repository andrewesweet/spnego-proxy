//! One exchange, against a server whose timing the test decides.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use bytes::BytesMut;
use spnego_proxy::exchange::{Terms, exchange};
use spnego_proxy::http::body::Framing;
use spnego_proxy::http::head::Version;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, duplex};
use tokio_util::sync::CancellationToken;

/// Takes `room` bytes, refuses the rest, and only then answers.
struct Refusing {
    room: usize,
    refused: bool,
    answer: &'static [u8],
    reader: Option<Waker>,
}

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
    let reusable = exchange(
        (&mut near, &mut BytesMut::new()),
        (&mut server, &mut BytesMut::new()),
        b"POST http://a.test/ HTTP/1.1\r\n\r\n",
        Framing::Length(1_000_000),
        &terms,
    )
    .await
    .expect("the answer is relayed");
    assert!(!reusable);
    drop(near);
    let mut answer = String::new();
    client.read_to_string(&mut answer).await.unwrap();
    assert!(answer.contains("Connection: close\r\n"), "{answer}");
}
