//! How much Linux may hold for a slow reader: without a bound it is a megabyte on each side.

use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use socket2::SockRef;
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep};
use tokio_util::sync::CancellationToken;

use crate::receive::at_mark;
use crate::tunnel::unacknowledged;

const LEAST: u32 = 128 * 1024;
const MOST: u32 = 256 * 1024;
const OPEN: u32 = 1 << 30;
const QUICK: Duration = Duration::from_millis(100);
const SLOW: Duration = Duration::from_millis(400);
const AWAY: Duration = Duration::from_millis(5);
const LOOK: Duration = Duration::from_millis(500);
/// Linux tells the sender of free room only in large steps. A client that reads 16 KiB/s acknowledges nothing for 7 s
/// at a time.
const STUCK: Duration = Duration::from_secs(10);

/// What must not wait for a slow client.
#[derive(Clone, Copy, Debug)]
pub struct Relief<'a> {
    pub shutdown: &'a CancellationToken,
    /// Clients that wait for a place.
    pub waiting: &'a AtomicUsize,
    pub response_timeout: Option<Duration>,
}

impl Relief<'_> {
    /// An answer that waits for this one has to come before its own timeout.
    fn stuck(&self) -> Duration {
        self.response_timeout
            .map_or(STUCK, |limit| STUCK.min(limit / 3))
    }
}

/// It ends with the body, so nothing else is bounded. Only a quick reader's socket remembers that it needs none.
#[derive(Debug)]
pub(crate) struct Room<'a> {
    reader: &'a TcpStream,
    writer: &'a TcpStream,
    size: u32,
    held: bool,
    passed: usize,
    waited: Duration,
}

impl<'a> Room<'a> {
    pub(crate) const WORTH: u64 = 2 * LEAST as u64;

    pub(crate) fn new(reader: &'a TcpStream, writer: &'a TcpStream) -> Self {
        let mut room = Self {
            reader,
            writer,
            size: OPEN,
            held: false,
            passed: 0,
            waited: Duration::ZERO,
        };
        if SockRef::from(reader).tcp_notsent_lowat().ok() != Some(OPEN) {
            room.resize(LEAST);
            room.hold(true);
        }
        room
    }

    pub(crate) fn is_open(&self) -> bool {
        self.size == OPEN
    }

    /// A reader whose own bytes wait may be one that reads nothing until it has sent them all. A bound could then
    /// stop both sides for good.
    pub(crate) fn may_block(reader: &TcpStream) -> bool {
        let mut waiting: libc::c_int = 0;
        // SAFETY: the call writes one int, which outlives it.
        let result = unsafe { libc::ioctl(reader.as_raw_fd(), libc::FIONREAD, &raw mut waiting) };
        // At an urgent mark the count is zero, whatever comes behind it.
        result == 0 && waiting > 0 || at_mark(reader)
    }

    /// Ends when the bound may be what holds up the reader. It may wait for something that this proxy cannot see, such
    /// as an answer on another connection.
    pub(crate) async fn blocks(&self, relief: &Relief<'_>) {
        if self.is_open() {
            return std::future::pending().await;
        }
        let stuck = relief.stuck();
        let (mut left, mut since) = (unacknowledged(self.reader), Instant::now());
        loop {
            tokio::select! {
                () = relief.shutdown.cancelled() => return,
                () = sleep(LOOK.min(stuck)) => {}
            }
            let now = unacknowledged(self.reader);
            if now != left {
                (left, since) = (now, Instant::now());
            }
            let wanted = relief.waiting.load(Ordering::Relaxed) > 0;
            if wanted || Self::may_block(self.reader) || since.elapsed() >= stuck {
                return;
            }
        }
    }

    /// As much as may be read for it at once.
    pub(crate) fn size(&self) -> usize {
        self.size as usize
    }

    /// A proxy that has to wait for the writer has no slow reader, and a writer far away needs a large buffer.
    pub(crate) fn fetched(&mut self, waited: Duration) {
        if waited >= AWAY {
            self.hold(false);
        }
    }

    pub(crate) fn passed(&mut self, count: usize, waited: Duration) {
        self.passed += count;
        self.waited += waited;
        // The room was empty at first. So only what comes after it shows that the reader takes something.
        let enough = self.passed >= 2 * self.size.min(MOST) as usize;
        let size = match self.size {
            OPEN if self.waited >= SLOW => MOST,
            size if self.waited >= SLOW => LEAST.max(size / 2),
            _ if !enough => return,
            MOST if self.waited <= QUICK => OPEN,
            size if self.waited <= QUICK && size < MOST => 2 * size,
            size => size,
        };
        self.passed = 0;
        self.waited = Duration::ZERO;
        if size != self.size {
            self.resize(size);
            self.hold(size == LEAST);
        }
    }

    fn hold(&mut self, hold: bool) {
        if hold != self.held {
            hold_receive_buffer(self.writer, hold);
            self.held = hold;
        }
    }

    fn resize(&mut self, size: u32) {
        let _ = SockRef::from(self.reader).set_tcp_notsent_lowat(size);
        self.size = size;
    }
}

impl Drop for Room<'_> {
    fn drop(&mut self) {
        self.hold(false);
        if !self.is_open() {
            self.resize(0);
        }
    }
}

/// Linux enlarges the receive buffer when much is read at once, and the first bytes always go fast.
/// Before Linux 5.14 it cannot be told not to.
fn hold_receive_buffer(socket: &TcpStream, hold: bool) {
    const SOCK_RCVBUF_LOCK: libc::c_int = 2;
    let value = if hold { SOCK_RCVBUF_LOCK } else { 0 };
    let size = libc::socklen_t::try_from(size_of_val(&value)).expect("four");
    // SAFETY: the option takes one int, which outlives the call.
    unsafe {
        let value = (&raw const value).cast();
        let (level, option) = (libc::SOL_SOCKET, libc::SO_BUF_LOCK);
        libc::setsockopt(socket.as_raw_fd(), level, option, value, size);
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    fn is_held(socket: &TcpStream) -> bool {
        let (mut value, mut size) = (0, 4);
        // SAFETY: `value` has the four bytes that `size` promises, and both outlive the call.
        let result = unsafe {
            let (value, size) = ((&raw mut value).cast(), &raw mut size);
            let (level, option) = (libc::SOL_SOCKET, libc::SO_BUF_LOCK);
            libc::getsockopt(socket.as_raw_fd(), level, option, value, size)
        };
        assert_eq!(result, 0);
        value != 0
    }

    #[tokio::test]
    async fn the_room_grows_for_a_quick_reader_and_shrinks_for_a_slow_one() {
        const K: usize = 1024;
        const ALL: usize = OPEN as usize;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let writer = TcpStream::connect(listener.local_addr().unwrap()).await;
        let (writer, (reader, _)) = (writer.unwrap(), listener.accept().await.unwrap());
        let ms = Duration::from_millis;
        let mut room = Room::new(&reader, &writer);
        for (count, waited, size) in [
            (0, 0, 128 * K),
            (128 * K, 0, 128 * K),
            (128 * K, 100, 256 * K),
            (512 * K, 101, 256 * K),
            (512 * K, 399, 256 * K),
            (512 * K, 0, ALL),
            (512 * K, 399, ALL),
            (512 * K, 399, ALL),
            (K, 400, 256 * K),
            (K, 400, 128 * K),
            (K, 200, 128 * K),
            (K, 200, 128 * K),
            (256 * K, 0, 256 * K),
            (512 * K, 0, ALL),
        ] {
            room.passed(count, ms(waited));
            assert_eq!(room.size(), size, "after {count} bytes in {waited} ms");
            let known = SockRef::from(&reader).tcp_notsent_lowat().unwrap();
            assert_eq!(known, room.size);
            assert_eq!(is_held(&writer), room.size == LEAST);
        }

        let mut next = Room::new(&reader, &writer);
        assert_eq!(next.size(), ALL);
        next.passed(K, SLOW);
        assert_eq!(next.size(), 256 * K);
        drop(next);

        assert_eq!(SockRef::from(&reader).tcp_notsent_lowat().unwrap(), 0);

        let last = Room::new(&reader, &writer);
        assert_eq!(last.size(), LEAST as usize);
        assert!(is_held(&writer));
        drop(last);
        assert!(!is_held(&writer));
        assert_eq!(SockRef::from(&reader).tcp_notsent_lowat().unwrap(), 0);

        let mut far = Room::new(&reader, &writer);
        far.fetched(AWAY / 2);
        assert!(is_held(&writer));
        far.fetched(AWAY);
        assert!(!is_held(&writer));
    }

    #[tokio::test(start_paused = true)]
    async fn only_a_reader_that_acknowledges_nothing_loses_its_bound() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let writer = TcpStream::connect(listener.local_addr().unwrap()).await;
        let (writer, (reader, _)) = (writer.unwrap(), listener.accept().await.unwrap());
        while writer.try_write(&[0; 4096]).is_ok() {}
        let room = Room::new(&writer, &reader);
        let (shutdown, waiting) = (CancellationToken::new(), AtomicUsize::new(0));
        let relief = Relief {
            shutdown: &shutdown,
            waiting: &waiting,
            response_timeout: None,
        };
        let mut blocks = std::pin::pin!(room.blocks(&relief));
        for _ in 0..10 {
            let early = tokio::time::timeout(STUCK * 9 / 10, &mut blocks).await;
            assert!(early.is_err(), "the reader is only slow");
            let left = unacknowledged(&writer);
            while unacknowledged(&writer) == left {
                if reader.try_read(&mut [0; 4096]).is_err() {
                    std::thread::yield_now();
                }
            }
        }
        let late = tokio::time::timeout(STUCK + LOOK, &mut blocks).await;
        assert!(late.is_ok(), "the reader has stopped");
    }
}
