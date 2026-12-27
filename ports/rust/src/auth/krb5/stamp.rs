//! The times inside authenticators.
//!
//! A server takes two authenticators with the same second and microsecond for a replay, and one
//! with a time far from its own clock for an error. So each time is the current second, whatever
//! the clock said before, with a microsecond that this process has not used in that second.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

const SECOND: u32 = 1_000_000;
/// How many seconds share an entry in the record of the past. A year of use takes some 120,000.
const BLOCK: u32 = 256;

#[derive(Default)]
pub(super) struct Clock(Mutex<Used>);

impl Clock {
    /// A second and a microsecond that no earlier call returned.
    pub(super) fn stamp(&self) -> (u32, u32) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let second = u32::try_from(now.as_secs()).unwrap_or(u32::MAX);
        let mut used = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        used.take(second)
    }
}

/// What has been handed out. Each second gives its microseconds in a fixed order, so a count tells
/// which are gone.
struct Used {
    block: u32,
    /// For each second of the block.
    counts: [u32; BLOCK as usize],
    /// The highest count in each block that the clock has left. If it comes back, every second
    /// there starts at that.
    past: HashMap<u32, u32>,
    /// The order starts anywhere in the second. Otherwise two processes with one account would
    /// begin each second with the same time, and some servers compare no more than that.
    order: RandomState,
}

impl Default for Used {
    fn default() -> Self {
        Self {
            block: 0,
            counts: [0; BLOCK as usize],
            past: HashMap::new(),
            order: RandomState::new(),
        }
    }
}

impl Used {
    fn take(&mut self, mut second: u32) -> (u32, u32) {
        loop {
            self.enter(second / BLOCK);
            let count = &mut self.counts[(second % BLOCK) as usize];
            if *count < SECOND {
                let start = self.order.hash_one(second) % u64::from(SECOND);
                let micros = (start + u64::from(*count)) % u64::from(SECOND);
                *count += 1;
                return (second, u32::try_from(micros).expect("less than a second"));
            }
            second = second.wrapping_add(1);
        }
    }

    fn enter(&mut self, block: u32) {
        if block != self.block {
            let most = self.counts.iter().copied().max().unwrap_or(0);
            self.past.insert(self.block, most);
            self.counts
                .fill(self.past.get(&block).copied().unwrap_or(0));
            self.block = block;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::HashSet;

    proptest! {
        #[test]
        fn no_time_is_used_twice_and_each_has_the_second_of_the_clock(
            steps in proptest::collection::vec((prop_oneof![0..4_u32, 250..260_u32, 0..1000_u32], 1..5_usize), 1..60)
        ) {
            let (mut used, mut seen) = (Used::default(), HashSet::new());
            for (second, count) in steps {
                for _ in 0..count {
                    let stamp = used.take(second);
                    prop_assert_eq!(stamp.0, second);
                    prop_assert!(stamp.1 < SECOND);
                    prop_assert!(seen.insert(stamp));
                }
            }
        }
    }

    #[test]
    fn a_second_without_free_microseconds_gives_way_to_the_next() {
        let (mut used, mut seen) = (Used::default(), HashSet::new());
        for _ in 0..SECOND {
            assert_eq!(used.take(7).0, 7);
        }
        for _ in 0..3 {
            let stamp = used.take(7);
            assert_eq!(stamp.0, 8);
            assert!(seen.insert(stamp));
        }
        assert_eq!(used.take(6).0, 6);
    }
}
