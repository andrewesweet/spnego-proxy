//! How much Linux may hold for a slow reader: without a bound it is a megabyte on each side.

use std::time::Duration;

use socket2::SockRef;
use tokio::net::TcpStream;

/// Linux enlarges the receive buffer of the writer for good when it sees 64 KiB read at once.
const LEAST: u32 = 32 * 1024;
const MOST: u32 = 256 * 1024;
const OPEN: u32 = 1 << 30;
const QUICK: Duration = Duration::from_millis(100);
const SLOW: Duration = Duration::from_millis(400);

/// The socket of the reader remembers its size, so a quick one starts its next body without a bound.
#[derive(Debug)]
pub(crate) struct Room<'a> {
    reader: &'a TcpStream,
    size: u32,
    passed: usize,
    waited: Duration,
}

impl<'a> Room<'a> {
    pub(crate) const WORTH: u64 = 2 * LEAST as u64;

    pub(crate) fn new(reader: &'a TcpStream) -> Self {
        let known = SockRef::from(reader).tcp_notsent_lowat().unwrap_or(0);
        let mut room = Self {
            reader,
            size: known,
            passed: 0,
            waited: Duration::ZERO,
        };
        if known == 0 {
            room.resize(LEAST);
        }
        room
    }

    pub(crate) fn is_open(&self) -> bool {
        self.size == OPEN
    }

    /// A tunnel has no bound, whatever the requests before it left behind.
    pub(crate) fn forget(reader: &TcpStream) {
        let _ = SockRef::from(reader).set_tcp_notsent_lowat(0);
    }

    /// As much as may be read for it at once.
    pub(crate) fn size(&self) -> usize {
        self.size as usize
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
        }
    }

    fn resize(&mut self, size: u32) {
        let _ = SockRef::from(self.reader).set_tcp_notsent_lowat(size);
        self.size = size;
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn the_room_grows_for_a_quick_reader_and_shrinks_for_a_slow_one() {
        const K: usize = 1024;
        const ALL: usize = OPEN as usize;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reader = TcpStream::connect(listener.local_addr().unwrap());
        let reader = reader.await.unwrap();
        let ms = Duration::from_millis;
        let mut room = Room::new(&reader);
        for (count, waited, size) in [
            (0, 0, 32 * K),
            (32 * K, 0, 32 * K),
            (32 * K, 100, 64 * K),
            (128 * K, 101, 64 * K),
            (128 * K, 399, 64 * K),
            (128 * K, 0, 128 * K),
            (256 * K, 0, 256 * K),
            (K, 200, 256 * K),
            (K, 200, 128 * K),
            (K, 400, 64 * K),
            (K, 400, 32 * K),
            (K, 400, 32 * K),
            (64 * K, 0, 64 * K),
            (128 * K, 0, 128 * K),
            (256 * K, 0, 256 * K),
            (512 * K, 0, ALL),
            (512 * K, 399, ALL),
            (512 * K, 399, ALL),
        ] {
            room.passed(count, ms(waited));
            assert_eq!(room.size(), size, "after {count} bytes in {waited} ms");
            let known = SockRef::from(&reader).tcp_notsent_lowat().unwrap();
            assert_eq!(known, room.size);
        }

        let mut next = Room::new(&reader);
        assert_eq!(next.size(), ALL);
        next.passed(K, SLOW);
        assert_eq!(next.size(), 256 * K);
        assert_eq!(Room::new(&reader).size(), 256 * K);
    }
}
