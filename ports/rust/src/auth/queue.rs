//! The thread that owns the credentials, and the queue in front of it.
//!
//! Kerberos calls block, and logins must be made one at a time. Giving the token source to one
//! thread answers both: requests join the same attempt. A request that the current tickets
//! can answer does not go there at all.

use std::sync::{Arc, PoisonError};
use std::time::{Instant, SystemTime};

#[cfg(feature = "loom")]
use loom::sync::Mutex;
#[cfg(not(feature = "loom"))]
use std::sync::Mutex;
use tokio::sync::oneshot;

use super::{AuthError, Lent, TokenSource};
use crate::sync::{mpsc, thread};

/// Which ticket authenticated a connection and whether that request already waited.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stamp {
    generation: u64,
    waited: bool,
}

impl Stamp {
    pub fn reused(&mut self) {
        self.waited = false;
    }
}

type Answer = Result<(String, Stamp), AuthError>;
type Reply = Box<dyn FnOnce(Answer) + Send>;

#[derive(Default)]
struct State {
    stopped: bool,
    ticket: Option<Lent>,
    due: Option<SystemTime>,
    generation: u64,
    /// Some, even when empty, from admission through publication of the result.
    waiters: Option<Vec<Reply>>,
}

impl State {
    fn usable(&self) -> bool {
        self.ticket
            .as_ref()
            .is_some_and(|t| t.lock().unwrap_or_else(PoisonError::into_inner).usable())
    }

    fn mint(&self) -> Result<String, AuthError> {
        self.ticket
            .as_ref()
            .and_then(|t| t.lock().unwrap_or_else(PoisonError::into_inner).mint())
            .ok_or_else(|| AuthError::Other("cannot make a token from the current ticket".into()))
    }
}

#[derive(Clone, Copy)]
enum Job {
    Acquire,
    Refresh { challenge: bool },
}

#[derive(Clone)]
pub struct Tokens {
    queue: mpsc::Sender<Job>,
    state: Arc<Mutex<State>>,
}

pub struct Worker(thread::JoinHandle<Result<(), AuthError>>);

fn stopped() -> AuthError {
    AuthError::Other("the authentication thread has stopped".into())
}

impl Tokens {
    pub async fn get(&self) -> Result<String, AuthError> {
        self.issue(None).await.map(|t| t.0)
    }

    pub async fn issue(&self, retry: Option<Stamp>) -> Answer {
        let (reply, answer) = oneshot::channel();
        self.submit(
            retry,
            Some(Box::new(move |result| {
                let _ = reply.send(result);
            })),
        );
        answer.await.unwrap_or_else(|_| Err(stopped()))
    }

    /// A reused HTTP connection needs no new token, but still triggers a due refresh.
    pub fn arrived(&self) {
        self.submit(None, None);
    }

    /// A plain request never waits after a challenge.
    pub fn rejected(&self, stamp: Stamp) {
        self.submit(Some(stamp), None);
    }

    pub fn request(&self, reply: impl FnOnce(Result<String, AuthError>) + Send + 'static) {
        self.submit(
            None,
            Some(Box::new(move |result| reply(result.map(|t| t.0)))),
        );
    }

    fn submit(&self, retry: Option<Stamp>, mut reply: Option<Reply>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.stopped {
            drop(state);
            if let Some(done) = reply {
                done(Err(stopped()));
            }
            return;
        }
        let usable = state.usable();
        let fresh = retry.is_some_and(|s| s.waited || s.generation != state.generation);
        let must_wait = if usable {
            retry.is_some() && !fresh
        } else {
            !retry.is_some_and(|s| s.waited)
        };
        let refresh = usable
            && !fresh
            && (retry.is_some() || state.due.is_some_and(|at| SystemTime::now() >= at));
        if state.waiters.is_none() && (refresh || (!usable && must_wait && reply.is_some())) {
            let job = if refresh {
                Job::Refresh {
                    challenge: retry.is_some(),
                }
            } else {
                Job::Acquire
            };
            if self.queue.send(job).is_err() {
                drop(state);
                if let Some(reply) = reply {
                    reply(Err(stopped()));
                }
                return;
            }
            state.waiters = Some(Vec::new());
        }
        if must_wait
            && let Some(waiters) = &mut state.waiters
            && let Some(done) = reply.take()
        {
            waiters.push(done);
        }
        if let Some(done) = reply {
            let answer = state.mint().map(|token| {
                (
                    token,
                    Stamp {
                        generation: state.generation,
                        waited: false,
                    },
                )
            });
            drop(state);
            done(answer);
        }
    }
}

impl Worker {
    /// Waits for the thread and returns what closing the credentials returned.
    pub fn join(self) -> Result<(), AuthError> {
        self.0.join().unwrap_or_else(|_| Err(stopped()))
    }
}

/// Resolve pending requests even if the credential provider unwinds.
struct OnStop(Arc<Mutex<State>>);
impl Drop for OnStop {
    fn drop(&mut self) {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        state.stopped = true;
        let waiters = state.waiters.take().unwrap_or_default();
        drop(state);
        for reply in waiters {
            reply(Err(stopped()));
        }
    }
}

/// Starts the thread. `make` runs on it, so the source never has to move between threads.
pub fn start<S, F>(make: F) -> (Tokens, Worker)
where
    S: TokenSource,
    F: FnOnce() -> S + Send + 'static,
{
    let (sender, requests) = mpsc::channel::<Job>();
    let state = Arc::new(Mutex::new(State::default()));
    let shared = Arc::clone(&state);
    let runtime = tokio::runtime::Handle::try_current().ok();
    let worker = thread::spawn(move || {
        let _guard = runtime.as_ref().map(tokio::runtime::Handle::enter);
        let _on_stop = OnStop(Arc::clone(&shared));
        let mut source = make();
        while let Some(event) = next(&requests, source.next_check()) {
            let Event::Request(job) = event else {
                source.check();
                continue;
            };
            let result = match job {
                Job::Acquire => Some(source.token()),
                Job::Refresh { challenge } => source.refresh(challenge),
            };
            let mut state = shared.lock().unwrap_or_else(PoisonError::into_inner);
            state.due = source.due();
            state.ticket = source.lend();
            if matches!(result, Some(Ok(_))) {
                state.generation += 1;
            }
            let stamp = Stamp {
                generation: state.generation,
                waited: true,
            };
            let mut first = result.as_ref().and_then(|r| r.as_ref().ok()).cloned();
            let waiters = state.waiters.take().unwrap_or_default();
            drop(state);
            for reply in waiters {
                let state = shared.lock().unwrap_or_else(PoisonError::into_inner);
                let answer = if let Some(token) = first.take() {
                    Ok(token)
                } else if state.usable() {
                    state.mint()
                } else {
                    match &result {
                        Some(Err(error)) => Err(error.clone()),
                        // A source without a ticket makes its tokens individually.
                        Some(Ok(_)) if state.ticket.is_none() => source.token(),
                        Some(Ok(_)) => state.mint(),
                        None => Err(stopped()),
                    }
                };
                drop(state);
                reply(answer.map(|token| (token, stamp)));
            }
        }
        source.close()
    });
    (
        Tokens {
            queue: sender,
            state,
        },
        Worker(worker),
    )
}

enum Event {
    Request(Job),
    CheckDue,
}

/// Waits for a request, or for a check to fall due. `None` means nobody can ask any more.
#[cfg(not(any(feature = "loom", feature = "shuttle")))]
fn next(requests: &mpsc::Receiver<Job>, check: Option<Instant>) -> Option<Event> {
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
fn next(requests: &mpsc::Receiver<Job>, _check: Option<Instant>) -> Option<Event> {
    requests.recv().ok().map(Event::Request)
}
