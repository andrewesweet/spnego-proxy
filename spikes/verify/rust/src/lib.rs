pub mod breaker;
pub mod framing;

#[cfg(feature = "loom")]
pub mod sync {
    pub use loom::sync::{Arc, Mutex};
    pub use loom::thread;
}

#[cfg(all(feature = "shuttle", not(feature = "loom")))]
pub mod sync {
    pub use shuttle::sync::{Arc, Mutex};
    pub use shuttle::thread;
}

#[cfg(not(any(feature = "loom", feature = "shuttle")))]
pub mod sync {
    pub use std::sync::{Arc, Mutex};
    pub use std::thread;
}
