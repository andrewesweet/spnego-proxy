#![cfg(feature = "shuttle")]

use verify_spike::breaker::*;
use verify_spike::sync::thread;

fn scenario(cfg: BreakerConfig) {
    let b = Breaker::new(cfg);
    let k = 4usize;

    // Phase 1: four concurrent callers, two calls each, while closed.
    let mut handles = Vec::new();
    for _ in 0..k {
        let b = b.clone();
        handles.push(thread::spawn(move || {
            for _ in 0..2 {
                let _ = b.get_token(0);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // Phase 2: timeout elapsed; four concurrent half-open probes.
    let mut handles = Vec::new();
    for _ in 0..k {
        let b = b.clone();
        handles.push(thread::spawn(move || {
            let _ = b.get_token(cfg.timeout_ms);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let st = b.stats();
    let broken = broken_invariants(&st, cfg.threshold);
    if !broken.is_empty() {
        panic!("shuttle found broken invariants {broken:?} stats={st:?}");
    }
}

#[test]
fn p2_shuttle_breaker() {
    let cfg = match Bug::from_env() {
        Bug::None => BreakerConfig::good(),
        bug => BreakerConfig::with_bug(bug),
    };
    let iters: usize = std::env::var("SHUTTLE_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000);
    let seed: Option<u64> = std::env::var("SHUTTLE_SEED")
        .ok()
        .and_then(|v| v.parse().ok());
    match seed {
        Some(s) => shuttle::check_random_with_seed(move || scenario(cfg), s, iters),
        None => shuttle::check_random(move || scenario(cfg), iters),
    }
}
