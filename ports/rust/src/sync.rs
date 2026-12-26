//! The channels and threads the authentication queue is built on. A model checker's versions take
//! their place in the tests that explore schedules.

#[cfg(feature = "loom")]
pub use loom::{sync::mpsc, thread};
#[cfg(all(feature = "shuttle", not(feature = "loom")))]
pub use shuttle::{sync::mpsc, thread};
#[cfg(not(any(feature = "loom", feature = "shuttle")))]
pub use std::{sync::mpsc, thread};
