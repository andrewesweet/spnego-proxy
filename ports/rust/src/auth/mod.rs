//! SPNEGO tokens for the upstream proxy, and the safeguards against locking the account out.
//!
//! Three layers, from the inside out: a Kerberos login ([`krb5`]), the rule that a rejected
//! password is never sent twice ([`password`]), and a circuit breaker ([`breaker`]). All of them
//! belong to one thread ([`queue`]), so two logins can never run at the same time.
//!
//! That thread lends out its current tickets ([`Mint`]). While they are good, any thread can make
//! a token from them, which involves neither the KDC nor the password.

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

/// Makes base64 SPNEGO tokens from tickets that are at hand, without I/O.
pub trait Mint: Send {
    /// `None` means that the owner of the tickets has to look at this: they are due for renewal,
    /// or something went wrong.
    fn mint(&mut self) -> Option<String>;
    fn usable(&self) -> bool {
        true
    }
}

/// A ticket stays alive for the duration of a refresh, even if its TGT is replaced.
pub type Lent = Arc<Mutex<dyn Mint>>;

/// Something that makes base64 SPNEGO tokens.
///
/// Every method takes the source exclusively, so the compiler rules out concurrent logins.
pub trait TokenSource {
    fn token(&mut self) -> Result<String, AuthError>;

    /// The budget starts at admission, before local checks and any KDC traffic.
    fn token_at(&mut self, _start: Instant) -> Result<String, AuthError> {
        self.token()
    }

    /// Tickets that others may use until this source replaces them.
    fn lend(&self) -> Option<Lent> {
        None
    }

    /// A local refusal does not count as an attempt.
    /// A due refresh needs a replacement even if the TGT is still usable.
    fn barred(&mut self, _now: Instant, _due_refresh: bool) -> Option<AuthError> {
        None
    }

    fn due(&self) -> Option<SystemTime> {
        None
    }

    /// None when a refresh cannot replace anything.
    fn refresh(&mut self, _challenge: bool, start: Instant) -> Option<Result<String, AuthError>> {
        Some(self.token_at(start))
    }

    /// When [`TokenSource::check`] next wants to run without a request asking for a token.
    fn next_check(&self) -> Option<Instant> {
        None
    }

    fn check(&mut self) {}

    /// Releases the credentials. Called once, when the proxy shuts down.
    fn close(&mut self) -> Result<(), AuthError> {
        Ok(())
    }
}
