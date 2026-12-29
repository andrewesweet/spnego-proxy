//! Reads from a socket that miss nothing behind a TCP urgent mark.
//!
//! A read ends at an urgent mark, although more bytes may have arrived behind it. tokio takes a short
//! read for the last byte and waits for the next event, which may never come. So here the system tells
//! with each read how much is left, once `count_left` has asked for it. That needs no further system call
//! for a message.

use std::io;
use std::os::fd::AsRawFd;
use std::task::{Context, Poll};

use tokio::io::{Interest, ReadBuf};
use tokio::net::TcpStream;
use tokio::task::coop::has_budget_remaining;

use crate::splice::WORTH_SPLICING;

/// What is known about the bytes in a socket, beside what tokio knows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Receive {
    /// Nothing, and before a tunnel tokio may read as it likes.
    #[default]
    Off,
    /// Nothing yet. An earlier read may have left some, or tokio may not have looked at it.
    New,
    /// The last read left some, and tokio does not know it.
    More,
    /// Nothing that tokio does not know.
    Drained,
}

impl Receive {
    pub(crate) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        tcp: &TcpStream,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let event = tcp.poll_read_ready(cx)?.is_ready();
            // A task that has used up its turn gets another one, whatever is left here.
            if !event && (*self == Self::Drained || !has_budget_remaining()) {
                return Poll::Pending;
            }
            // Splicing waits for an event. So without one, no read may be large enough to begin with it.
            let most = if event {
                usize::MAX
            } else {
                WORTH_SPLICING - 1
            };
            let most = most.min(buf.remaining());
            let mut read = None;
            let mut take = || {
                let mut result = receive(tcp, buf.initialize_unfilled_to(most));
                // At a mark Linux also has nothing to give while a signal is pending. The signal is
                // over after that call. If no bytes were expected, it is most likely just empty.
                if (event || *self == Self::More) && would_block(&result) {
                    result = receive(tcp, buf.initialize_unfilled_to(most));
                }
                *self = Self::Drained;
                let (count, left) = result?;
                read = Some(count);
                if count > 0 && left == Some(0) {
                    // tokio then waits for an event that comes after the start of this read.
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                // tokio remembers it if there was an event.
                if !event {
                    *self = Self::More;
                }
                Ok(())
            };
            let result = if event {
                tcp.try_io(Interest::READABLE, take)
            } else {
                take()
            };
            if let Some(count) = read {
                buf.advance(count);
                return Poll::Ready(Ok(()));
            }
            if !would_block(&result) {
                return Poll::Ready(result);
            }
        }
    }
}

fn would_block<T>(result: &io::Result<T>) -> bool {
    matches!(result, Err(error) if error.kind() == io::ErrorKind::WouldBlock)
}

/// From now on a read says how much is left. Without that each read has to be followed by another.
/// Sockets that a listener accepts have this from it.
pub(crate) fn count_left(socket: &impl AsRawFd) {
    let on: libc::c_int = 1;
    let size = libc::socklen_t::try_from(size_of_val(&on)).expect("four");
    // SAFETY: the option takes one int, which outlives the call.
    unsafe {
        let on = (&raw const on).cast();
        libc::setsockopt(socket.as_raw_fd(), libc::SOL_TCP, libc::TCP_INQ, on, size);
    }
}

/// Returns how much came, and how much is left if the system says so. An end counts as one byte.
fn receive(tcp: &TcpStream, data: &mut [u8]) -> io::Result<(usize, Option<i32>)> {
    const HEAD: usize = size_of::<libc::cmsghdr>();
    let mut control = [0_u8; HEAD + 8];
    let mut part = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // SAFETY: all zeros is a valid value of this C struct.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    (message.msg_iov, message.msg_iovlen) = (&raw mut part, 1);
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = control.len() as _;
    let count = loop {
        // SAFETY: the message points to `data` and `control`, with their lengths, and both outlive
        // the call.
        let count = unsafe { libc::recvmsg(tcp.as_raw_fd(), &raw mut message, 0) };
        if let Ok(count) = usize::try_from(count) {
            break count;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    // The option of the count is the only one that is on, so there is no other record.
    let told = message.msg_controllen as usize >= HEAD + 4;
    let left = control[HEAD..].first_chunk().filter(|_| told);
    Ok((count, left.map(|left| i32::from_ne_bytes(*left))))
}

/// Whether the next byte is an urgent one. Splicing never gets past it.
pub(crate) fn at_mark(tcp: &TcpStream) -> bool {
    /// From `asm-generic/sockios.h`. The libc crate does not have it.
    const SIOCATMARK: libc::Ioctl = 0x8905;
    let mut at: libc::c_int = 0;
    // SAFETY: SIOCATMARK writes one int, and tcp is borrowed for the call.
    let result = unsafe { libc::ioctl(tcp.as_raw_fd(), SIOCATMARK, &raw mut at) };
    result == 0 && at != 0
}
