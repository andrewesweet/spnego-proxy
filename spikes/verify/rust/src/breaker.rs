//! P2: circuit breaker around token acquisition, with concurrent callers.

use crate::sync::{Arc, Mutex, thread};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bug {
    None,
    Unserialised,
    Max2,
}

impl Bug {
    pub fn from_env() -> Bug {
        match std::env::var("SPIKE_BUG").as_deref() {
            Ok("unserialised") => Bug::Unserialised,
            Ok("max2") => Bug::Max2,
            _ => Bug::None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct BreakerConfig {
    pub threshold: u32,
    pub timeout_ms: u64,
    pub max_requests: u32,
    pub serialize: bool,
    pub bug: Bug,
}

impl BreakerConfig {
    pub fn good() -> Self {
        BreakerConfig {
            threshold: 3,
            timeout_ms: 30_000,
            max_requests: 1,
            serialize: true,
            bug: Bug::None,
        }
    }
    pub fn with_bug(bug: Bug) -> Self {
        let mut c = Self::good();
        c.bug = bug;
        if bug == Bug::Unserialised {
            c.serialize = false;
        }
        if bug == Bug::Max2 {
            c.serialize = false;
            c.max_requests = 2;
        }
        c
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerError {
    Auth,
    Open,
    TooMany,
}

#[derive(Debug)]
struct Inner {
    state: State,
    generation: u64,
    requests: u32,
    consec: u32,
    opened_at: u64,
    bad_logins: u64,
    probes: u64,
    peak_half: u32,
    started_open: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct BreakerStats {
    pub bad_logins: u64,
    pub probes: u64,
    pub peak_half: u32,
    pub started_open: bool,
    pub state: State,
}

pub struct Breaker {
    cfg: BreakerConfig,
    inner: Mutex<Inner>,
    exec: Mutex<()>,
}

impl Breaker {
    pub fn new(cfg: BreakerConfig) -> Arc<Self> {
        Arc::new(Breaker {
            cfg,
            inner: Mutex::new(Inner {
                state: State::Closed,
                generation: 0,
                requests: 0,
                consec: 0,
                opened_at: 0,
                bad_logins: 0,
                probes: 0,
                peak_half: 0,
                started_open: false,
            }),
            exec: Mutex::new(()),
        })
    }

    fn new_generation(&self, inner: &mut Inner, s: State, now_ms: u64) {
        inner.state = s;
        inner.generation += 1;
        inner.requests = 0;
        inner.consec = 0;
        if s == State::Open {
            inner.opened_at = now_ms;
        }
    }

    fn call(&self, now_ms: u64) -> Result<(), BreakerError> {
        let generation: u64;
        {
            let mut inner = self.inner.lock().unwrap();
            if inner.state == State::Open {
                if now_ms.saturating_sub(inner.opened_at) >= self.cfg.timeout_ms {
                    self.new_generation(&mut inner, State::HalfOpen, now_ms);
                } else {
                    return Err(BreakerError::Open);
                }
            }
            if inner.state == State::HalfOpen {
                if inner.requests >= self.cfg.max_requests {
                    return Err(BreakerError::TooMany);
                }
                inner.requests += 1;
                inner.probes += 1;
                if inner.requests > inner.peak_half {
                    inner.peak_half = inner.requests;
                }
            } else {
                inner.requests += 1;
            }
            generation = inner.generation;
        }
        {
            let mut inner = self.inner.lock().unwrap();
            inner.bad_logins += 1;
            if inner.state == State::Open {
                inner.started_open = true;
            }
        }
        // Yield so an unserialised caller can enter the backend while this
        // login is still in flight (the model's Interleaving is explicit).
        thread::yield_now();
        {
            let mut inner = self.inner.lock().unwrap();
            if generation == inner.generation {
                match inner.state {
                    State::HalfOpen => self.new_generation(&mut inner, State::Open, now_ms),
                    State::Closed => {
                        inner.consec += 1;
                        if inner.consec >= self.cfg.threshold {
                            self.new_generation(&mut inner, State::Open, now_ms);
                        }
                    }
                    State::Open => {}
                }
            }
        }
        Err(BreakerError::Auth)
    }

    pub fn get_token(&self, now_ms: u64) -> Result<(), BreakerError> {
        if self.cfg.serialize {
            let _guard = self.exec.lock().unwrap();
            self.call(now_ms)
        } else {
            self.call(now_ms)
        }
    }

    pub fn stats(&self) -> BreakerStats {
        let inner = self.inner.lock().unwrap();
        BreakerStats {
            bad_logins: inner.bad_logins,
            probes: inner.probes,
            peak_half: inner.peak_half,
            started_open: inner.started_open,
            state: inner.state,
        }
    }

    pub fn threshold(&self) -> u32 {
        self.cfg.threshold
    }
}

pub fn broken_invariants(st: &BreakerStats, threshold: u32) -> Vec<&'static str> {
    let mut out = Vec::new();
    if st.bad_logins > threshold as u64 + st.probes {
        out.push("KDCFailuresBounded");
    }
    if st.started_open {
        out.push("NoLoginWhileOpen");
    }
    if st.peak_half > 1 {
        out.push("SingleProbe");
    }
    out
}
