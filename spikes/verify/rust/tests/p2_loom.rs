#![cfg(feature = "loom")]

use verify_spike::breaker::*;
use verify_spike::sync::thread;

fn scenario(cfg: BreakerConfig) {
    let b = Breaker::new(cfg);
    let k = 2usize;

    // Phase 1: concurrent callers while closed.
    let mut handles = Vec::new();
    for _ in 0..k {
        let b = b.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..1 {
                let _ = b.get_token(0);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Phase 2: timeout elapsed; concurrent half-open callers.
    let mut handles = Vec::new();
    for _ in 0..k {
        let b = b.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..1 {
                let _ = b.get_token(cfg.timeout_ms);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let st = b.stats();
    let broken = broken_invariants(&st, cfg.threshold);
    if !broken.is_empty() {
        panic!("loom found broken invariants {broken:?} stats={st:?}");
    }
}

#[test]
fn p2_loom_breaker() {
    let mut cfg = match Bug::from_env() {
        Bug::None => BreakerConfig::good(),
        bug => BreakerConfig::with_bug(bug),
    };
    cfg.threshold = 1;
    let mut builder = loom::model::Builder::new();
    builder.max_threads = 8;
    builder.check(move || scenario(cfg));
}
