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

use std::sync::{Mutex, Weak};
use std::time::Instant;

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
    BreakerOpen { threshold: u32 },
    #[error("{0}")]
    Other(String),
}

/// Makes base64 SPNEGO tokens from tickets that are at hand, without I/O.
pub trait Mint: Send {
    /// `None` means that the owner of the tickets has to look at this: they are due for renewal,
    /// or something went wrong.
    fn mint(&mut self) -> Option<String>;
}

/// Tickets on loan. They are gone when their owner replaces or destroys them.
pub type Lent = Weak<Mutex<dyn Mint>>;

/// Something that makes base64 SPNEGO tokens.
///
/// Every method takes the source exclusively, so the compiler rules out concurrent logins.
pub trait TokenSource {
    fn token(&mut self) -> Result<String, AuthError>;

    /// Tickets that others may use until this source replaces them.
    fn lend(&self) -> Option<Lent> {
        None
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
