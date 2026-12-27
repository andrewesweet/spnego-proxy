//! Durations as the Go `flag` package reads and prints them: `1h15m`, `300ms`, `-1s`, `0`.

use std::fmt;
use std::time::Duration;

/// A signed duration in nanoseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Span(i64);

impl Span {
    pub const fn from_secs(secs: i64) -> Self {
        Self(secs * 1_000_000_000)
    }

    pub const fn from_nanos(nanos: i64) -> Self {
        Self(nanos)
    }

    /// The span as a time limit. Zero and negative spans mean "no limit".
    pub fn limit(self) -> Option<Duration> {
        u64::try_from(self.0)
            .ok()
            .filter(|&n| n > 0)
            .map(Duration::from_nanos)
    }

    /// Whether the span lies below zero.
    pub const fn is_negative(self) -> bool {
        self.0 < 0
    }

    /// Reads Go's syntax: an optional sign, then decimal numbers each with a unit.
    pub fn parse(text: &str) -> Option<Self> {
        let (negative, mut rest) = match text.as_bytes().first()? {
            b'-' => (true, &text[1..]),
            b'+' => (false, &text[1..]),
            _ => (false, text),
        };
        if rest == "0" {
            return Some(Self(0));
        }
        if rest.is_empty() {
            return None;
        }
        let mut total: i128 = 0;
        while !rest.is_empty() {
            let (nanos, tail) = parse_term(rest)?;
            total = total.checked_add(nanos)?;
            rest = tail;
        }
        i64::try_from(if negative { -total } else { total })
            .ok()
            .map(Self)
    }
}

/// Parses one `<number><unit>` term, returning its nanoseconds and the remaining text.
fn parse_term(text: &str) -> Option<(i128, &str)> {
    let digits = |s: &str| {
        s.bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(s.len())
    };
    let (whole, mut rest) = text.split_at(digits(text));
    let mut fraction = "";
    if let Some(tail) = rest.strip_prefix('.') {
        (fraction, rest) = tail.split_at(digits(tail));
    }
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let unit_len = rest
        .find(|c: char| c == '.' || c.is_ascii_digit())
        .unwrap_or(rest.len());
    let (unit, rest) = rest.split_at(unit_len);
    let scale: i128 = match unit {
        "ns" => 1,
        "us" | "µs" | "μs" => 1_000,
        "ms" => 1_000_000,
        "s" => 1_000_000_000,
        "m" => 60 * 1_000_000_000,
        "h" => 3_600 * 1_000_000_000,
        _ => return None,
    };
    let whole: i128 = if whole.is_empty() {
        0
    } else {
        i128::from(whole.parse::<u64>().ok()?)
    };
    // 18 decimal places are beyond a nanosecond in every unit up to an hour.
    let fraction = &fraction[..fraction.len().min(18)];
    let mut nanos = whole.checked_mul(scale)?;
    if !fraction.is_empty() {
        let places = u32::try_from(fraction.len()).ok()?;
        nanos += fraction.parse::<i128>().ok()? * scale / 10_i128.pow(places);
    }
    Some((nanos, rest))
}

impl fmt::Display for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let total = self.0.unsigned_abs();
        if total == 0 {
            return f.write_str("0s");
        }
        if self.0 < 0 {
            f.write_str("-")?;
        }
        if total < 1_000_000_000 {
            let (scale, unit) = match total {
                0..1_000 => (1, "ns"),
                1_000..1_000_000 => (1_000, "µs"),
                _ => (1_000_000, "ms"),
            };
            return write_decimal(f, total, scale, unit);
        }
        let minutes = total / 60_000_000_000;
        if minutes >= 60 {
            write!(f, "{}h", minutes / 60)?;
        }
        if minutes > 0 {
            write!(f, "{}m", minutes % 60)?;
        }
        write_decimal(f, total % 60_000_000_000, 1_000_000_000, "s")
    }
}

fn write_decimal(f: &mut fmt::Formatter<'_>, value: u64, scale: u64, unit: &str) -> fmt::Result {
    write!(f, "{}", value / scale)?;
    let fraction = value % scale;
    if fraction != 0 {
        let width = scale.ilog10() as usize;
        let text = format!("{fraction:0width$}");
        write!(f, ".{}", text.trim_end_matches('0'))?;
    }
    f.write_str(unit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn reads_go_durations() {
        for (text, nanos) in [
            ("0", 0),
            ("0s", 0),
            ("30s", 30_000_000_000),
            ("-1s", -1_000_000_000),
            ("+5ms", 5_000_000),
            ("1h15m30.5s", 4_530_500_000_000),
            (".5s", 500_000_000),
            ("1.s", 1_000_000_000),
            ("3us", 3_000),
            ("3µs", 3_000),
        ] {
            assert_eq!(Span::parse(text), Some(Span(nanos)), "{text}");
        }
        for text in [
            "",
            "-",
            "5",
            "s",
            ".s",
            "1x",
            "notaduration",
            "1s 2s",
            "9999999h",
        ] {
            assert_eq!(Span::parse(text), None, "{text}");
        }
    }

    #[test]
    fn prints_go_durations() {
        for (nanos, text) in [
            (0, "0s"),
            (300_000_000_000, "5m0s"),
            (30_000_000_000, "30s"),
            (-1_000_000_000, "-1s"),
            (3_600_000_000_000, "1h0m0s"),
            (1_500_000, "1.5ms"),
            (1_100, "1.1µs"),
            (12, "12ns"),
        ] {
            assert_eq!(Span(nanos).to_string(), text);
        }
    }

    #[test]
    fn only_positive_spans_are_limits() {
        assert_eq!(Span(0).limit(), None);
        assert_eq!(Span(-1).limit(), None);
        assert_eq!(Span(5).limit(), Some(Duration::from_nanos(5)));
    }

    #[test]
    fn recognises_spans_below_zero() {
        assert!(Span::from_nanos(-1).is_negative());
        assert!(Span::from_secs(-1).is_negative());
        assert!(!Span::from_nanos(0).is_negative());
        assert!(!Span::from_secs(1).is_negative());
    }

    proptest! {
        #[test]
        fn printing_then_reading_is_lossless(nanos in any::<i64>()) {
            prop_assume!(nanos != i64::MIN);
            prop_assert_eq!(Span::parse(&Span(nanos).to_string()), Some(Span(nanos)));
        }

        #[test]
        fn never_panics(text in "\\PC*") {
            let _ = Span::parse(&text);
        }
    }
}
