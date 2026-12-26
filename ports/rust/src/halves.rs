//! Reading from and writing to one connection at the same time.
//!
//! A socket can be used from both sides as it is. Anything else, such as TLS, is one state that
//! the two halves take turns with, under a lock.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::net::{TcpStream, tcp};

use crate::splice::Socket;

pub enum Reader<'a, S> {
    Socket(tcp::ReadHalf<'a>),
    Shared(tokio::io::ReadHalf<&'a mut S>),
}

pub enum Writer<'a, S> {
    Socket(tcp::WriteHalf<'a>),
    Shared(tokio::io::WriteHalf<&'a mut S>),
}

/// A connection that can be split for the length of one exchange.
pub trait Halves: AsyncRead + AsyncWrite + Unpin + Sized {
    fn halves(&mut self) -> (Reader<'_, Self>, Writer<'_, Self>) {
        shared(self)
    }
}

pub fn shared<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> (Reader<'_, S>, Writer<'_, S>) {
    let (read, write) = tokio::io::split(stream);
    (Reader::Shared(read), Writer::Shared(write))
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

impl<S: AsyncRead + Unpin> AsyncRead for Reader<'_, S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Reader::Socket(half) => Pin::new(half).poll_read(cx, buf),
            Reader::Shared(half) => Pin::new(half).poll_read(cx, buf),
        }
    }
}

macro_rules! delegate {
    ($self:ident.$method:ident($($arg:expr),*)) => {
        match $self.get_mut() {
            Writer::Socket(half) => Pin::new(half).$method($($arg),*),
            Writer::Shared(half) => Pin::new(half).$method($($arg),*),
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
