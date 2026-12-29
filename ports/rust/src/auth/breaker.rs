use std::time::{Duration, Instant};

use super::{AuthError, Lent, Refusal, TokenSource};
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

    pub fn token_at(&mut self, now: Instant) -> Result<String, AuthError> {
        let barred = self.source.barred(now, false);
        if let State::Open { until } = self.state {
            if now < until {
                return Err(match barred {
                    Some(Refusal(error @ AuthError::Credential(_))) => error,
                    Some(Refusal(error)) => self.open_error(Some(&error), until),
                    None => self.open_error(None, until),
                });
            }
            self.enter(State::HalfOpen, None);
        }
        if let Some(Refusal(error)) = barred {
            return Err(error);
        }
        let result = self.source.token_at(now);
        self.finish(result)
    }

    /// The cooldown begins here, at the end of the attempt.
    fn finish(&mut self, result: Result<String, AuthError>) -> Result<String, AuthError> {
        let next = match (&result, self.state) {
            (Ok(_), _) => State::Closed { failures: 0 },
            (Err(_), State::Closed { failures }) if failures + 1 < self.threshold => {
                State::Closed {
                    failures: failures + 1,
                }
            }
            (Err(_), _) => State::Open {
                until: Instant::now() + self.cooldown,
            },
        };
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
        if let Some(Refusal(error)) = self.source.barred(now, !challenge) {
            return Some(Err(error));
        }
        let result = self.source.refresh(challenge, now)?;
        if matches!(self.state, State::Open { .. }) {
            self.enter(State::HalfOpen, None);
        }
        self.refresh_after = Some(Instant::now() + self.cooldown);
        Some(self.finish(result))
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
