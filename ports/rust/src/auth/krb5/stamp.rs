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
/// How many seconds share an entry in the record of the past. The clock steps are rare, and a year
/// of use takes some 120,000 entries.
const BLOCK: u32 = 256;

pub(super) struct Clock {
    now: fn() -> SystemTime,
    used: Mutex<Used>,
}

impl Clock {
    pub(super) fn new(now: fn() -> SystemTime) -> Self {
        Self {
            now,
            used: Mutex::default(),
        }
    }

    /// A second and a microsecond that no earlier call returned.
    pub(super) fn stamp(&self) -> (u32, u32) {
        let now = (self.now)().duration_since(UNIX_EPOCH).unwrap_or_default();
        let second = u32::try_from(now.as_secs()).unwrap_or(u32::MAX);
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        used.take(second)
    }
}

/// What has been handed out. Each second gives its microseconds in a fixed order, so a count tells
/// which are gone.
#[derive(Default)]
struct Used {
    second: u32,
    /// How many of this second are gone.
    count: u32,
    /// Where a second starts, because an earlier pass over the block may have been to it.
    floor: u32,
    /// The highest count of any second in this block.
    top: u32,
    /// The highest count in each block that the clock has left.
    past: HashMap<u32, u32>,
    /// The order starts anywhere in the second. Otherwise two processes with one account would
    /// begin each second with the same time, and some servers compare no more than that.
    order: RandomState,
}

impl Used {
    fn take(&mut self, mut second: u32) -> (u32, u32) {
        if second != self.second {
            self.enter(second);
        }
        while self.count == SECOND {
            second = second.wrapping_add(1);
            self.enter(second);
        }
        let start = self.order.hash_one(second) % u64::from(SECOND);
        let micros = (start + u64::from(self.count)) % u64::from(SECOND);
        self.count += 1;
        self.top = self.top.max(self.count);
        (second, u32::try_from(micros).expect("less than a second"))
    }

    fn enter(&mut self, second: u32) {
        let (old, new) = (self.second / BLOCK, second / BLOCK);
        if old != new {
            self.past.insert(old, self.top);
            self.top = self.past.get(&new).copied().unwrap_or(0);
        }
        // While the seconds only grow, each is new since the floor was set.
        if old != new || second < self.second {
            self.floor = self.top;
        }
        self.second = second;
        self.count = self.floor;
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
            assert!((8..=BLOCK).contains(&stamp.0));
            assert!(seen.insert(stamp));
        }
    }
}
