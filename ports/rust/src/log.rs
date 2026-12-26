//! Structured logs: one JSON object per line on stderr, with `time`, `level`, `msg` and fields.

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        }
    }
}

static DEBUG: AtomicBool = AtomicBool::new(false);

pub fn enable_debug() {
    DEBUG.store(true, Ordering::Relaxed);
}

pub fn enabled(level: Level) -> bool {
    level != Level::Debug || DEBUG.load(Ordering::Relaxed)
}

/// One log line being built. Use the [`log!`](crate::log!) macro.
pub struct Line(Vec<u8>);

impl Line {
    pub fn new(level: Level, message: &str) -> Self {
        let mut line = Line(Vec::with_capacity(256));
        line.0.extend_from_slice(b"{\"time\":");
        line.value(&jiff::Timestamp::now().to_string());
        line.field("level", level.name());
        line.field("msg", message);
        line
    }

    pub fn field<T: Serialize + ?Sized>(&mut self, name: &str, value: &T) {
        self.0.push(b',');
        self.value(name);
        self.0.push(b':');
        self.value(value);
    }

    fn value<T: Serialize + ?Sized>(&mut self, value: &T) {
        let start = self.0.len();
        if serde_json::to_writer(&mut self.0, value).is_err() {
            self.0.truncate(start);
            self.0.extend_from_slice(b"null");
        }
    }

    fn finish(mut self) -> Vec<u8> {
        self.0.extend_from_slice(b"}\n");
        self.0
    }

    /// Writes the line with a single call, so lines from different threads never mix.
    pub fn emit(self) {
        // There is nowhere to report a failure to log.
        let _ = std::io::stderr().lock().write_all(&self.finish());
    }
}

/// `log!(Warn, "message", "field" => value, ...)`. Fields are not evaluated when the level is off.
#[macro_export]
macro_rules! log {
    ($level:ident, $message:expr $(, $name:literal => $value:expr)* $(,)?) => {
        if $crate::log::enabled($crate::log::Level::$level) {
            #[allow(unused_mut)]
            let mut line = $crate::log::Line::new($crate::log::Level::$level, $message);
            $(line.field($name, &$value);)*
            line.emit();
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_is_one_json_object_whatever_the_values_hold() {
        let mut line = Line::new(Level::Warn, "quote \" and\nnewline");
        line.field("host", "a\u{0}b\r\n{\"level\":\"INFO\"}");
        line.field("count", &7);
        let bytes = line.finish();
        assert_eq!(bytes.iter().filter(|&&b| b == b'\n').count(), 1);
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed["level"], "WARN");
        assert_eq!(parsed["msg"], "quote \" and\nnewline");
        assert_eq!(parsed["host"], "a\u{0}b\r\n{\"level\":\"INFO\"}");
        assert_eq!(parsed["count"], 7);
        assert_ne!(parsed["time"].as_str().unwrap(), "");
    }
}
