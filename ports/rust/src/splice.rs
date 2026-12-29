//! Moving bytes from one socket to another inside the kernel, without copying them.

use std::cell::RefCell;
use std::io;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};

use tokio::io::{DuplexStream, Interest};
use tokio::net::{TcpStream, tcp};
use tokio_rustls::client::TlsStream;

use crate::receive::at_mark;

/// A flow that brings less than this each time is cheaper to copy than to splice.
pub const WORTH_SPLICING: usize = 16 * 1024;
/// How much to ask for at once, and the size of a pipe, which is the most that Linux allows a user
/// by default. A new pipe holds a sixteenth of it.
const MOST: libc::c_int = 1024 * 1024;
/// How many unused pipes a thread keeps.
const SPARE: usize = 16;
/// How many pipes of the process may be larger than a new one. Linux lets the pipes of a user have
/// 64 MiB together. Above that it makes each new one tiny, so half of it stays for the others.
const LARGE: usize = 32;
/// How much one flow may take before the other tasks of its thread get their turn.
const TURN: usize = 4 << 20;

/// Part of a stream that may be a plain socket.
pub trait Socket {
    /// The transport, even when TLS or read-ahead prevents splicing.
    fn tcp(&self) -> Option<&TcpStream> {
        self.socket()
    }
    fn tls12(&self) -> bool {
        false
    }

    /// The socket, if the bytes of the stream are the bytes on the socket and none were read
    /// ahead.
    fn socket(&self) -> Option<&TcpStream> {
        None
    }
}

impl Socket for TcpStream {
    fn socket(&self) -> Option<&TcpStream> {
        Some(self)
    }
}

impl Socket for tcp::ReadHalf<'_> {
    fn socket(&self) -> Option<&TcpStream> {
        Some(self.as_ref())
    }
}

impl Socket for tcp::WriteHalf<'_> {
    fn socket(&self) -> Option<&TcpStream> {
        Some(self.as_ref())
    }
}

impl<S: Socket> Socket for &mut S {
    fn tcp(&self) -> Option<&TcpStream> {
        (**self).tcp()
    }
    fn tls12(&self) -> bool {
        (**self).tls12()
    }

    fn socket(&self) -> Option<&TcpStream> {
        (**self).socket()
    }
}

impl<S: Socket> Socket for TlsStream<S> {
    fn tcp(&self) -> Option<&TcpStream> {
        self.get_ref().0.tcp()
    }
    fn tls12(&self) -> bool {
        self.get_ref().1.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_2)
    }
}
impl Socket for DuplexStream {}
impl Socket for Vec<u8> {}

/// `splice` moves bytes only into and out of pipes.
#[derive(Debug)]
struct Pipe {
    exit: OwnedFd,
    entry: OwnedFd,
    _large: Option<Large>,
}

/// The right to make one pipe larger.
#[derive(Debug)]
struct Large;

static LARGE_PIPES: AtomicUsize = AtomicUsize::new(0);

impl Large {
    fn take() -> Option<Self> {
        LARGE_PIPES
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < LARGE).then_some(count + 1)
            })
            .ok()
            .map(|_| Self)
    }
}

impl Drop for Large {
    fn drop(&mut self) {
        LARGE_PIPES.fetch_sub(1, Ordering::Relaxed);
    }
}

thread_local! {
    static PIPES: RefCell<Vec<Pipe>> = const { RefCell::new(Vec::new()) };
}

impl Pipe {
    fn take() -> io::Result<Self> {
        if let Some(pipe) = PIPES.with_borrow_mut(Vec::pop) {
            return Ok(pipe);
        }
        let mut ends = [0; 2];
        // SAFETY: `ends` has room for the two descriptors.
        if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call succeeded, so both descriptors are open, and nothing else owns them.
        let [exit, entry] = ends.map(|end| unsafe { OwnedFd::from_raw_fd(end) });
        // One that stays small still works, with more calls. `Large` goes back if this fails.
        let large = Large::take().filter(|_| {
            // SAFETY: the descriptor is open, and this command takes an integer.
            unsafe { libc::fcntl(entry.as_raw_fd(), libc::F_SETPIPE_SZ, MOST) >= 0 }
        });
        Ok(Self {
            exit,
            entry,
            _large: large,
        })
    }

    /// Keeps an empty pipe for the next flow that needs one.
    fn give_back(self) {
        PIPES.with_borrow_mut(|pipes| {
            if pipes.len() < SPARE {
                pipes.push(self);
            }
        });
    }
}

fn splice(from: &impl AsFd, to: &impl AsFd, most: usize) -> io::Result<usize> {
    // SAFETY: both descriptors are open for the call, and null offsets are right for descriptors
    // that have no position. No memory of this process is involved.
    let moved = unsafe {
        libc::splice(
            from.as_fd().as_raw_fd(),
            ptr::null_mut(),
            to.as_fd().as_raw_fd(),
            ptr::null_mut(),
            most,
            libc::SPLICE_F_NONBLOCK | libc::SPLICE_F_MOVE,
        )
    };
    usize::try_from(moved).map_err(|_| io::Error::last_os_error())
}

/// Bytes on their way from one socket to another. It has a pipe only while it holds some, or
/// expects more at once.
#[derive(Debug, Default)]
pub struct Splice {
    pipe: Option<Pipe>,
    held: usize,
    /// How much came in this turn of the task.
    turn: usize,
}

impl Splice {
    pub fn is_empty(&self) -> bool {
        self.held == 0
    }

    /// Takes up to `most` bytes from a socket. Zero means that the peer has finished, and `None`
    /// that the system has no pipe to spare or cannot splice, so that the caller has to copy. The
    /// caller must have put out everything first, as a full pipe would look like a silent peer.
    pub fn poll_take(
        &mut self,
        cx: &mut Context<'_>,
        from: &TcpStream,
        most: usize,
    ) -> Poll<io::Result<Option<usize>>> {
        debug_assert!(self.is_empty());
        if self.turn >= TURN {
            self.turn = 0;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        loop {
            let Poll::Ready(ready) = from.poll_read_ready(cx) else {
                self.turn = 0;
                return Poll::Pending;
            };
            ready?;
            let pipe = match self.pipe.take() {
                Some(pipe) => pipe,
                None => match Pipe::take() {
                    Ok(pipe) => pipe,
                    Err(_) => return Poll::Ready(Ok(None)),
                },
            };
            match from.try_io(Interest::READABLE, || {
                let result = splice(from, &pipe.entry, most.min(MOST as usize));
                match result {
                    // This error keeps tokio from waiting for an event, and the caller copies on.
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock && at_mark(from) => {
                        Err(io::Error::from_raw_os_error(libc::EINVAL))
                    }
                    result => result,
                }
            }) {
                Ok(0) => {
                    pipe.give_back();
                    return Poll::Ready(Ok(Some(0)));
                }
                Ok(count) => {
                    self.pipe = Some(pipe);
                    self.held = count;
                    self.turn += count;
                    return Poll::Ready(Ok(Some(count)));
                }
                Err(error) => {
                    pipe.give_back();
                    // Tokio makes its own error for this one, which has no code.
                    if error.kind() == io::ErrorKind::WouldBlock {
                        continue;
                    }
                    return Poll::Ready(match error.raw_os_error() {
                        // Nothing was taken, and the socket is not at fault.
                        Some(libc::EINVAL | libc::ENOSYS | libc::EPERM | libc::ENOMEM) => Ok(None),
                        _ => Err(error),
                    });
                }
            }
        }
    }

    /// Puts some of the bytes into a socket.
    pub fn poll_put(&mut self, cx: &mut Context<'_>, to: &TcpStream) -> Poll<io::Result<usize>> {
        let Some(pipe) = self.pipe.as_ref().filter(|_| self.held > 0) else {
            return Poll::Ready(Ok(0));
        };
        loop {
            ready!(to.poll_write_ready(cx))?;
            match to.try_io(Interest::WRITABLE, || splice(&pipe.exit, to, self.held)) {
                Ok(count) => {
                    self.held -= count;
                    return Poll::Ready(Ok(count));
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}

impl Drop for Splice {
    fn drop(&mut self) {
        // A pipe with bytes left in it would mix them into another flow, so that one is closed.
        if self.held == 0
            && let Some(pipe) = self.pipe.take()
        {
            pipe.give_back();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    fn size(pipe: &Pipe) -> i32 {
        // SAFETY: the descriptor is open, and this command takes nothing.
        unsafe { libc::fcntl(pipe.entry.as_raw_fd(), libc::F_GETPIPE_SZ) }
    }

    /// One test, because the count belongs to the process.
    #[tokio::test]
    async fn only_some_pipes_are_large_and_long_flows_take_turns() {
        PIPES.with_borrow_mut(Vec::clear);
        let mut pipes: Vec<_> = (0..=LARGE).map(|_| Pipe::take().unwrap()).collect();
        // An unprivileged user with many pipes elsewhere may get fewer, never more.
        assert!(size(pipes.last().unwrap()) <= 64 * 1024);
        pipes.drain(..LARGE - 1);
        let pipe = Pipe::take().unwrap();
        assert_eq!(size(&pipe), MOST);
        drop((pipe, pipes));
        assert_eq!(LARGE_PIPES.load(Ordering::Relaxed), 0);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut sender = TcpStream::connect(address).await.unwrap();
        let (from, _) = listener.accept().await.unwrap();
        let to = TcpStream::connect(address).await.unwrap();
        let (mut receiver, _) = listener.accept().await.unwrap();
        let total = 3 * TURN + 1;
        let data = tokio::spawn(async move { sender.write_all(&vec![7; total]).await });
        let sink = tokio::spawn(async move {
            let mut all = Vec::new();
            receiver.read_to_end(&mut all).await.unwrap();
            all
        });
        let mut splice = Splice::default();
        let mut most = 0;
        loop {
            let took = poll_fn(|cx| splice.poll_take(cx, &from, usize::MAX));
            if took.await.unwrap() == Some(0) {
                break;
            }
            most = most.max(splice.turn);
            while !splice.is_empty() {
                poll_fn(|cx| splice.poll_put(cx, &to)).await.unwrap();
            }
        }
        assert!(most < TURN + usize::try_from(MOST).unwrap());
        drop(to);
        data.await.unwrap().unwrap();
        assert!(sink.await.unwrap() == vec![7; total]);
    }
}
