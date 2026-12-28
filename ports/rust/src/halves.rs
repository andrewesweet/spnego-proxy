//! Reading from and writing to one connection at the same time.
//!
//! A socket can be used from both sides as it is. Anything else, such as TLS, is one state that
//! the two halves take turns with, under a lock.

use std::io;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::{TcpStream, tcp};
use tokio::task::coop::unconstrained;

use crate::splice::Socket;

pub enum Reader<'a, S> {
    Socket(tcp::ReadHalf<'a>),
    Shared(Shared<'a, S>),
}

pub enum Writer<'a, S> {
    Socket(tcp::WriteHalf<'a>),
    Shared(Shared<'a, S>),
}

type Shared<'a, S> = Arc<Mutex<&'a mut S>>;

fn lock<'l, 'a, S>(shared: &'l Shared<'a, S>) -> MutexGuard<'l, &'a mut S> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A connection that can be split for the length of one exchange.
pub trait Halves: AsyncRead + AsyncWrite + Unpin + Sized {
    fn halves(&mut self) -> (Reader<'_, Self>, Writer<'_, Self>) {
        shared(self)
    }

    /// Ends the sending side without waiting, even if something is still on its way out.
    fn end_sending(&mut self) {
        let _ = shut_down_now(self);
    }
}

/// Shuts `stream` down if that takes no waiting. Returns whether it is done.
pub fn shut_down_now(stream: &mut (impl AsyncWrite + Unpin)) -> bool {
    let shutdown = std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_shutdown(cx));
    // A task that has used up its budget would be told to wait.
    let done = pin!(unconstrained(shutdown)).poll(&mut Context::from_waker(Waker::noop()));
    matches!(done, Poll::Ready(Ok(())))
}

pub fn shared<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> (Reader<'_, S>, Writer<'_, S>) {
    let stream = Arc::new(Mutex::new(stream));
    (Reader::Shared(Arc::clone(&stream)), Writer::Shared(stream))
}

pub fn socket<S>(stream: &mut TcpStream) -> (Reader<'_, S>, Writer<'_, S>) {
    let (read, write) = stream.split();
    (Reader::Socket(read), Writer::Socket(write))
}

impl Halves for TcpStream {
    fn halves(&mut self) -> (Reader<'_, Self>, Writer<'_, Self>) {
        socket(self)
    }
}

impl Halves for DuplexStream {}

impl<S> Socket for Reader<'_, S> {
    fn socket(&self) -> Option<&TcpStream> {
        match self {
            Reader::Socket(half) => half.socket(),
            Reader::Shared(_) => None,
        }
    }
}

impl<S> Socket for Writer<'_, S> {
    fn socket(&self) -> Option<&TcpStream> {
        match self {
            Writer::Socket(half) => half.socket(),
            Writer::Shared(_) => None,
        }
    }
}

impl<S: Halves> Writer<'_, S> {
    /// See [`Halves::end_sending`].
    pub fn end_sending(&mut self) {
        match self {
            Writer::Socket(half) => {
                let _ = shut_down_now(half);
            }
            Writer::Shared(stream) => lock(stream).end_sending(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Reader<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Reader::Socket(half) => Pin::new(half).poll_read(cx, buf),
            Reader::Shared(stream) => Pin::new(&mut **lock(stream)).poll_read(cx, buf),
        }
    }
}

macro_rules! delegate {
    ($self:ident.$method:ident($($arg:expr),*)) => {
        match $self.get_mut() {
            Writer::Socket(half) => Pin::new(half).$method($($arg),*),
            Writer::Shared(stream) => Pin::new(&mut **lock(stream)).$method($($arg),*),
        }
    };
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Writer<'_, S> {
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
