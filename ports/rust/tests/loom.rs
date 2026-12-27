//! A few clients ask for tokens while the logins fail, in every schedule that switches threads
//! against their will at most three times.
//!
//! Run with `cargo test --release --features loom --test loom`.
#![cfg(feature = "loom")]

use std::time::Duration;

use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use spnego_proxy::auth::breaker::Breaker;
use spnego_proxy::auth::{AuthError, TokenSource, queue};

const CLIENTS: usize = 3;
const THRESHOLD: u32 = 2;

#[derive(Default)]
struct Counts {
    attempts: AtomicUsize,
    in_flight: AtomicUsize,
    closed: AtomicUsize,
    failed: AtomicUsize,
    refused: AtomicUsize,
}

struct Failing(Arc<Counts>);

impl TokenSource for Failing {
    fn token(&mut self) -> Result<String, AuthError> {
        assert_eq!(
            self.0.in_flight.fetch_add(1, SeqCst),
            0,
            "two logins at once"
        );
        self.0.attempts.fetch_add(1, SeqCst);
        loom::thread::yield_now();
        self.0.in_flight.fetch_sub(1, SeqCst);
        Err(AuthError::Credential("refused".into()))
    }

    fn next_check(&self) -> Option<std::time::Instant> {
        None
    }

    fn check(&mut self) {}

    fn close(&mut self) -> Result<(), AuthError> {
        self.0.closed.fetch_add(1, SeqCst);
        Ok(())
    }
}

#[test]
fn a_burst_stops_at_the_threshold_and_everyone_gets_an_answer() {
    let mut model = loom::model::Builder::new();
    model.preemption_bound = Some(3);
    model.check(|| {
        let counts = Arc::new(Counts::default());
        let source = Failing(Arc::clone(&counts));
        let (tokens, worker) =
            queue::start(move || Breaker::new(source, THRESHOLD, Duration::from_hours(1)));
        let clients: Vec<_> = (1..CLIENTS)
            .map(|_| {
                let (tokens, counts) = (tokens.clone(), Arc::clone(&counts));
                loom::thread::spawn(move || ask(&tokens, &counts))
            })
            .collect();
        ask(&tokens, &counts);
        drop(tokens);
        for client in clients {
            client.join().unwrap();
        }
        assert!(worker.join().is_ok());

        let attempts = counts.attempts.load(SeqCst);
        assert!(
            (1..=usize::try_from(THRESHOLD).expect("threshold fits usize")).contains(&attempts),
            "expected one or two attempts, got {attempts}"
        );
        assert_eq!(
            counts.failed.load(SeqCst) + counts.refused.load(SeqCst),
            CLIENTS,
            "a caller was not answered"
        );
        assert_eq!(counts.closed.load(SeqCst), 1);
    });
}

fn ask(tokens: &queue::Tokens, counts: &Arc<Counts>) {
    let counts = Arc::clone(counts);
    tokens.request(move |answer| {
        let count = match answer {
            Err(AuthError::BreakerOpen { .. }) => &counts.refused,
            Err(AuthError::Credential(_)) => &counts.failed,
            other => panic!("unexpected answer {other:?}"),
        };
        count.fetch_add(1, SeqCst);
    });
}
