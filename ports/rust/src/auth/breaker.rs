//! The circuit breaker around token acquisition.
//!
//! Active Directory counts failed logins and locks accounts. After `threshold` failures in a row
//! the breaker refuses for `cooldown`, then lets one attempt through to see whether to close.

use std::time::{Duration, Instant};

use super::{AuthError, Lent, TokenSource};
use crate::log;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Closed { failures: u32 },
    Open { until: Instant },
    HalfOpen,
}

impl State {
    fn name(self) -> &'static str {
        match self {
            State::Closed { .. } => "closed",
            State::Open { .. } => "open",
            State::HalfOpen => "half-open",
        }
    }
}

pub struct Breaker<S> {
    source: S,
    state: State,
    threshold: u32,
    cooldown: Duration,
}

impl<S: TokenSource> Breaker<S> {
    pub fn new(source: S, threshold: u32, cooldown: Duration) -> Self {
        Self {
            source,
            state: State::Closed { failures: 0 },
            threshold,
            cooldown,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    fn enter(&mut self, next: State) {
        if self.state.name() != next.name() {
            log!(Warn, "circuit breaker state change",
                "name" => "spnego-token", "from" => self.state.name(), "to" => next.name());
        }
        self.state = next;
    }

    /// Asks the source for a token if the breaker allows it at `now`.
    pub fn token_at(&mut self, now: Instant) -> Result<String, AuthError> {
        if let State::Open { until } = self.state {
            if now < until {
                return Err(AuthError::BreakerOpen {
                    threshold: self.threshold,
                });
            }
            self.enter(State::HalfOpen);
        }
        let result = self.source.token();
        let next = match (&result, self.state) {
            (Ok(_), _) => State::Closed { failures: 0 },
            (Err(_), State::Closed { failures }) if failures + 1 < self.threshold => {
                State::Closed {
                    failures: failures + 1,
                }
            }
            // The cooldown starts when the failure is known, not when the attempt began.
            (Err(_), _) => State::Open {
                until: now.max(Instant::now()) + self.cooldown,
            },
        };
        self.enter(next);
        result
    }
}

impl<S: TokenSource> TokenSource for Breaker<S> {
    fn token(&mut self) -> Result<String, AuthError> {
        self.token_at(Instant::now())
    }

    /// Lent tickets get past the breaker, so there are none while it counts failures.
    fn lend(&self) -> Option<Lent> {
        match self.state {
            State::Closed { failures: 0 } => self.source.lend(),
            _ => None,
        }
    }

    fn next_check(&self) -> Option<Instant> {
        self.source.next_check()
    }

    fn check(&mut self) {
        self.source.check();
    }

    fn close(&mut self) -> Result<(), AuthError> {
        self.source.close()
    }
}
