//! The thread that owns the credentials, and the queue in front of it.
//!
//! Kerberos calls block, and logins must be made one at a time. Giving the token source to one
//! thread answers both: requests queue, and no lock is needed. A request that the current tickets
//! can answer does not go there at all.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::sync::oneshot;

use super::{AuthError, Lent, TokenSource};
use crate::sync::{mpsc, thread};

type Reply = Box<dyn FnOnce(Result<String, AuthError>) + Send>;

/// Asks for tokens. Clones share one queue.
#[derive(Clone)]
pub struct Tokens {
    queue: mpsc::Sender<Reply>,
    lent: Arc<Mutex<Option<Lent>>>,
}

/// The thread behind the queue. It ends when every [`Tokens`] is gone.
pub struct Worker(thread::JoinHandle<Result<(), AuthError>>);

fn stopped() -> AuthError {
    AuthError::Other("the authentication thread has stopped".into())
}

impl Tokens {
    pub async fn get(&self) -> Result<String, AuthError> {
        if let Some(token) = self.mint() {
            return Ok(token);
        }
        let (reply, answer) = oneshot::channel();
        self.request(move |result| {
            // The client may have left while its request was queued.
            let _ = reply.send(result);
        });
        answer.await.unwrap_or_else(|_| Err(stopped()))
    }

    /// Makes a token on this thread, if that needs no waiting.
    fn mint(&self) -> Option<String> {
        let lent = self.lent.lock().unwrap_or_else(PoisonError::into_inner);
        let mint = lent.as_ref()?.upgrade()?;
        drop(lent);
        // The owner holds the lock for as long as it talks to the KDC.
        mint.try_lock().ok()?.mint()
    }

    /// Queues a request, whose answer `reply` receives on the authentication thread.
    pub fn request(&self, reply: impl FnOnce(Result<String, AuthError>) + Send + 'static) {
        if let Err(mpsc::SendError(reply)) = self.queue.send(Box::new(reply)) {
            reply(Err(stopped()));
        }
    }
}

impl Worker {
    /// Waits for the thread and returns what closing the credentials returned.
    pub fn join(self) -> Result<(), AuthError> {
        self.0.join().unwrap_or_else(|_| Err(stopped()))
    }
}

/// Starts the thread. `make` runs on it, so the source never has to move between threads.
pub fn start<S, F>(make: F) -> (Tokens, Worker)
where
    S: TokenSource,
    F: FnOnce() -> S + Send + 'static,
{
    let (sender, requests) = mpsc::channel::<Reply>();
    let lent = Arc::new(Mutex::new(None));
    let on_loan = Arc::clone(&lent);
    let worker = thread::spawn(move || {
        let mut source = make();
        while let Some(event) = next(&requests, source.next_check()) {
            match event {
                Event::Request(reply) => {
                    // Only a success closes the breaker, so nothing is on loan before the next.
                    let set = |loan| *on_loan.lock().unwrap_or_else(PoisonError::into_inner) = loan;
                    set(None);
                    let result = source.token();
                    if result.is_ok() {
                        set(source.lend());
                    }
                    reply(result);
                }
                Event::CheckDue => source.check(),
            }
        }
        source.close()
    });
    let tokens = Tokens {
        queue: sender,
        lent,
    };
    (tokens, Worker(worker))
}

enum Event {
    Request(Reply),
    CheckDue,
}

/// Waits for a request, or for a check to fall due. `None` means nobody can ask any more.
#[cfg(not(any(feature = "loom", feature = "shuttle")))]
fn next(requests: &mpsc::Receiver<Reply>, check: Option<Instant>) -> Option<Event> {
    let Some(due) = check else {
        return requests.recv().ok().map(Event::Request);
    };
    let wait = due.saturating_duration_since(Instant::now());
    // A busy queue must not put the check off for ever.
    if wait.is_zero() {
        return Some(Event::CheckDue);
    }
    match requests.recv_timeout(wait) {
        Ok(reply) => Some(Event::Request(reply)),
        Err(mpsc::RecvTimeoutError::Timeout) => Some(Event::CheckDue),
        Err(mpsc::RecvTimeoutError::Disconnected) => None,
    }
}

/// Model checkers have no clock, so no check ever falls due.
#[cfg(any(feature = "loom", feature = "shuttle"))]
fn next(requests: &mpsc::Receiver<Reply>, _check: Option<Instant>) -> Option<Event> {
    requests.recv().ok().map(Event::Request)
}
