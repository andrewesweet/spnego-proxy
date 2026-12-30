pub mod breaker;
pub mod krb5;
pub mod password;
pub mod queue;

use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime};

/// Why there is no token. The text goes to the log, never to the client.
#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthError {
    #[error("{0}")]
    Credential(String),
    #[error("{0}")]
    Negotiation(String),
    #[error(
        "circuit breaker open: token acquisition disabled after {threshold} consecutive failures"
    )]
    BreakerOpen { threshold: u32, until: Instant },
    #[error("{message}")]
    Temporary {
        message: String,
        negotiation: bool,
        until: Instant,
    },
    #[error("{0}")]
    Other(String),
}

/// Why no attempt was made. It is no failure, so the breaker must not count it.
#[derive(Debug)]
pub struct Refusal(pub AuthError);

/// Does no I/O.
pub trait Mint: Send {
    /// `None` means the ticket owner must look: due for renewal, or something went wrong.
    fn mint(&mut self) -> Option<String>;
    fn usable(&self) -> bool {
        true
    }
}

/// A ticket stays alive for the duration of a refresh, even if its TGT is replaced.
pub type Lent = Arc<Mutex<dyn Mint>>;

pub trait TokenSource {
    fn token(&mut self) -> Result<String, AuthError>;

    /// For a caller that has asked `barred`: whatever goes wrong from here on is a failure.
    /// The budget starts at admission, before local checks and any KDC traffic.
    fn token_at(&mut self, _start: Instant) -> Result<String, AuthError> {
        self.token()
    }

    /// Tickets that others may use until this source replaces them.
    fn lend(&self) -> Option<Lent> {
        None
    }

    /// A due refresh needs a replacement even if the TGT is still usable.
    fn barred(&mut self, _now: Instant, _due_refresh: bool) -> Option<Refusal> {
        None
    }

    fn due(&self) -> Option<SystemTime> {
        None
    }

    /// None when a refresh cannot replace anything.
    fn refresh(&mut self, _challenge: bool, start: Instant) -> Option<Result<String, AuthError>> {
        Some(self.token_at(start))
    }

    fn next_check(&self) -> Option<Instant> {
        None
    }

    fn check(&mut self) {}

    fn close(&mut self) -> Result<(), AuthError> {
        Ok(())
    }
}
