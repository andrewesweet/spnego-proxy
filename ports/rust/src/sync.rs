//! The channels and threads the authentication queue is built on. A model checker's versions take
//! their place in the tests that explore schedules.

#[cfg(feature = "loom")]
pub use loom::thread;
#[cfg(all(feature = "shuttle", not(feature = "loom")))]
pub use shuttle::{sync::mpsc, thread};
#[cfg(not(any(feature = "loom", feature = "shuttle")))]
pub use std::{sync::mpsc, thread};

/// The part of `std::sync::mpsc` that the queue uses. loom has its own, but that one does not
/// model a channel whose senders are gone, and the queue depends on it.
#[cfg(feature = "loom")]
pub mod mpsc {
    use std::collections::VecDeque;
    pub use std::sync::mpsc::{RecvError, SendError};

    use loom::sync::{Arc, Condvar, Mutex};

    struct Queue<T> {
        items: VecDeque<T>,
        senders: usize,
        receiver_alive: bool,
    }

    struct Channel<T>(Mutex<Queue<T>>, Condvar);

    pub struct Sender<T>(Arc<Channel<T>>);
    pub struct Receiver<T>(Arc<Channel<T>>);

    pub fn channel<T>() -> (Sender<T>, Receiver<T>) {
        let queue = Queue {
            items: VecDeque::new(),
            senders: 1,
            receiver_alive: true,
        };
        let channel = Arc::new(Channel(Mutex::new(queue), Condvar::new()));
        (Sender(Arc::clone(&channel)), Receiver(channel))
    }

    impl<T> Sender<T> {
        pub fn send(&self, item: T) -> Result<(), SendError<T>> {
            let mut queue = self.0.0.lock().unwrap();
            if !queue.receiver_alive {
                return Err(SendError(item));
            }
            queue.items.push_back(item);
            self.0.1.notify_one();
            Ok(())
        }
    }

    impl<T> Clone for Sender<T> {
        fn clone(&self) -> Self {
            self.0.0.lock().unwrap().senders += 1;
            Self(Arc::clone(&self.0))
        }
    }

    impl<T> Drop for Sender<T> {
        fn drop(&mut self) {
            self.0.0.lock().unwrap().senders -= 1;
            self.0.1.notify_one();
        }
    }

    impl<T> Receiver<T> {
        pub fn recv(&self) -> Result<T, RecvError> {
            let mut queue = self.0.0.lock().unwrap();
            loop {
                if let Some(item) = queue.items.pop_front() {
                    return Ok(item);
                }
                if queue.senders == 0 {
                    return Err(RecvError);
                }
                queue = self.0.1.wait(queue).unwrap();
            }
        }
    }

    impl<T> Drop for Receiver<T> {
        fn drop(&mut self) {
            let mut queue = self.0.0.lock().unwrap();
            queue.receiver_alive = false;
            let unread = std::mem::take(&mut queue.items);
            drop(queue);
            drop(unread);
        }
    }
}
