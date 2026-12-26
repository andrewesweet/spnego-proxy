#![no_main]

use libfuzzer_sys::fuzz_target;
use verify_spike::framing::{check_invariants, decide_encoded};

fuzz_target!(|data: &[u8]| {
    let (cl_b, te_b) = match data.iter().position(|&b| b == 0) {
        Some(i) => (&data[..i], &data[i + 1..]),
        None => (data, &[][..]),
    };
    let cl = String::from_utf8_lossy(cl_b);
    let te = String::from_utf8_lossy(te_b);
    let bug = std::env::var("SPIKE_BUG").as_deref() == Ok("1");
    let r = decide_encoded(&cl, &te, bug);
    if let Err(e) = check_invariants(&cl, &te, r) {
        panic!("cl={cl:?} te={te:?}: {e}");
    }
});
