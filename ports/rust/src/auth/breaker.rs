//! The circuit breaker around token acquisition.
//!
//! Active Directory counts failed logins and locks accounts. After `threshold` failures in a row
//! the breaker refuses for `cooldown`, then lets one attempt through to see whether to close.

use std::time::{Duration, Instant};

use super::{AuthError, Lent, TokenSource};
use crate::log::{Level, Line};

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
    refresh_after: Option<Instant>,
}

impl<S: TokenSource> Breaker<S> {
    pub fn new(source: S, threshold: u32, cooldown: Duration) -> Self {
        Self {
            source,
            state: State::Closed { failures: 0 },
            threshold,
            cooldown,
            refresh_after: None,
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    fn enter(&mut self, next: State, cause: Option<&AuthError>) {
        if self.state.name() != next.name() {
            let mut line = Line::new(Level::Warn, "circuit breaker state change");
            line.field("name", "spnego-token");
            line.field("from", self.state.name());
            line.field("to", next.name());
            if let Some(error) = cause {
                line.field("error", &error.to_string());
            }
            line.emit();
        }
        self.state = next;
    }

    /// Asks the source for a token if the breaker allows it at `now`.
    pub fn token_at(&mut self, now: Instant) -> Result<String, AuthError> {
        let barred = self.source.barred(now, false);
        if let State::Open { until } = self.state {
            if now < until {
                if let Some(error @ AuthError::Credential(_)) = barred {
                    return Err(error);
                }
                return Err(self.open_error(barred.as_ref(), until));
            }
            self.enter(State::HalfOpen, None);
        }
        if let Some(error) = barred {
            return Err(error);
        }
        let result = self.source.token_at(now);
        self.finish(now, result)
    }

    fn finish(
        &mut self,
        now: Instant,
        result: Result<String, AuthError>,
    ) -> Result<String, AuthError> {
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
        // Keep the original cause before replacing a temporary error for the client.
        self.enter(next, result.as_ref().err());
        if let (State::Open { until }, Err(error @ AuthError::Temporary { .. })) = (next, &result) {
            return Err(self.open_error(Some(error), until));
        }
        result
    }

    fn open_error(&self, other: Option<&AuthError>, until: Instant) -> AuthError {
        let until = match other {
            Some(AuthError::Temporary { until: pause, .. }) => until.max(*pause),
            _ => until,
        };
        AuthError::BreakerOpen {
            threshold: self.threshold,
            until,
        }
    }
}

impl<S: TokenSource> TokenSource for Breaker<S> {
    fn token(&mut self) -> Result<String, AuthError> {
        self.token_at(Instant::now())
    }

    fn token_at(&mut self, now: Instant) -> Result<String, AuthError> {
        Self::token_at(self, now)
    }

    fn lend(&self) -> Option<Lent> {
        self.source.lend()
    }

    fn due(&self) -> Option<std::time::SystemTime> {
        self.source.due()
    }

    fn refresh(&mut self, challenge: bool, now: Instant) -> Option<Result<String, AuthError>> {
        if self.refresh_after.is_some_and(|at| now < at)
            || matches!(self.state, State::Open{until} if now < until)
        {
            return None;
        }
        // A request can join a refresh if the ticket expires during the
        // file read. Give it the local refusal without charging the breaker.
        if let Some(error) = self.source.barred(now, !challenge) {
            return Some(Err(error));
        }
        let result = self.source.refresh(challenge, now)?;
        if matches!(self.state, State::Open { .. }) {
            self.enter(State::HalfOpen, None);
        }
        self.refresh_after = Some(Instant::now() + self.cooldown);
        Some(self.finish(now, result))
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
