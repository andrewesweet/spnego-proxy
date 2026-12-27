//! The command line: the same flags, defaults, messages and exit codes as the Go binary, whose
//! `flag` package takes `-name value`, `-name=value` and `--name`.

use std::fmt::Write as _;

use crate::duration::Span;
use crate::net::ConnectPorts;

#[derive(Clone, Debug, PartialEq)]
pub struct Options {
    pub addr: String,
    pub proxy: String,
    pub spn: String,
    pub debug: bool,
    pub dial_timeout: Span,
    pub read_timeout: Span,
    pub response_timeout: Span,
    pub drain_timeout: Span,
    pub keepalive: Span,
    pub idle_timeout: Span,
    pub tunnel_setup_timeout: Span,
    pub max_conns: i64,
    pub connect_ports: String,
    pub allowed_ips: String,
    pub noproxy: String,
    pub cb_threshold: i64,
    pub cb_timeout: Span,
    pub forwarded: bool,
    pub x_forwarded_for: bool,
    pub upstream_tls: bool,
    pub upstream_ca: String,
    pub upstream_tls_insecure: bool,
    pub config: String,
    pub user: String,
    pub realm: String,
    pub password_file: String,
    pub password_tries: i64,
    pub password_pause: Span,
    pub version: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            addr: "127.0.0.1:8080".into(),
            proxy: String::new(),
            spn: String::new(),
            debug: false,
            dial_timeout: Span::from_secs(30),
            read_timeout: Span::from_secs(30),
            response_timeout: Span::from_secs(300),
            drain_timeout: Span::from_secs(30),
            keepalive: Span::from_secs(30),
            idle_timeout: Span::from_secs(300),
            tunnel_setup_timeout: Span::from_secs(600),
            max_conns: 512,
            connect_ports: "443".into(),
            allowed_ips: String::new(),
            noproxy: String::new(),
            cb_threshold: 3,
            cb_timeout: Span::from_secs(30),
            forwarded: false,
            x_forwarded_for: false,
            upstream_tls: false,
            upstream_ca: String::new(),
            upstream_tls_insecure: false,
            config: String::new(),
            user: String::new(),
            realm: String::new(),
            password_file: String::new(),
            password_tries: 4,
            password_pause: Span::from_secs(17 * 60),
            version: false,
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum ParseError {
    /// `-h` or `-help`.
    Help,
    /// Anything the flag syntax rejects, with the message to print.
    Usage(String),
}

/// The place a flag's value is stored, which also decides how the value is read.
enum Slot<'a> {
    Text(&'a mut String),
    Switch(&'a mut bool),
    Integer(&'a mut i64),
    Time(&'a mut Span),
}

impl Slot<'_> {
    fn type_name(&self) -> &'static str {
        match self {
            Slot::Text(_) => "string",
            Slot::Switch(_) => "",
            Slot::Integer(_) => "int",
            Slot::Time(_) => "duration",
        }
    }

    /// The default to show in the usage text. Go leaves out empty and false values.
    fn default_text(&self) -> Option<String> {
        match self {
            Slot::Text(text) => (!text.is_empty()).then(|| format!("{text:?}")),
            Slot::Switch(on) => on.then(|| "true".into()),
            Slot::Integer(number) => (**number != 0).then(|| number.to_string()),
            Slot::Time(span) => (**span != Span::from_nanos(0)).then(|| span.to_string()),
        }
    }

    fn set(&mut self, name: &str, value: &str) -> Result<(), ParseError> {
        let stored = match self {
            Slot::Text(text) => {
                value.clone_into(text);
                true
            }
            Slot::Switch(on) => parse_bool(value).map(|v| **on = v).is_some(),
            Slot::Integer(number) => parse_int(value).map(|v| **number = v).is_some(),
            Slot::Time(span) => Span::parse(value).map(|v| **span = v).is_some(),
        };
        if stored {
            return Ok(());
        }
        Err(ParseError::Usage(if matches!(self, Slot::Switch(_)) {
            format!("invalid boolean value {value:?} for -{name}: parse error")
        } else {
            format!("invalid value {value:?} for flag -{name}: parse error")
        }))
    }
}

/// Every flag in alphabetical order, with the text for the usage message.
#[expect(clippy::too_many_lines, reason = "one entry per flag")]
fn flags(o: &mut Options) -> Vec<(&'static str, Slot<'_>, &'static str)> {
    use Slot::{Integer, Switch, Text, Time};
    vec![
        ("addr", Text(&mut o.addr), "bind address"),
        (
            "allowed-ips",
            Text(&mut o.allowed_ips),
            "comma-separated list of allowed client IPs or CIDR ranges (empty = allow all; recommended when binding to non-loopback)",
        ),
        (
            "cb-threshold",
            Integer(&mut o.cb_threshold),
            "consecutive failures before circuit breaker opens (token acquisitions are serialised, so a burst of requests cannot exceed this count)",
        ),
        (
            "cb-timeout",
            Time(&mut o.cb_timeout),
            "circuit breaker cooldown duration",
        ),
        ("config", Text(&mut o.config), "kerberos config file"),
        (
            "connect-ports",
            Text(&mut o.connect_ports),
            "comma-separated list of ports allowed for CONNECT tunneling (default: 443; use * for all)",
        ),
        ("debug", Switch(&mut o.debug), "turn on debugging"),
        (
            "dial-timeout",
            Time(&mut o.dial_timeout),
            "timeout for connecting to upstream proxy (0 to disable)",
        ),
        (
            "drain-timeout",
            Time(&mut o.drain_timeout),
            "timeout for draining in-flight connections on shutdown",
        ),
        (
            "forwarded",
            Switch(&mut o.forwarded),
            "inject RFC 7239 Forwarded header with obfuscated client identifier",
        ),
        (
            "idle-timeout",
            Time(&mut o.idle_timeout),
            "idle timeout for CONNECT tunnels; connections with no data flow are closed after this duration (0 to disable)",
        ),
        (
            "keepalive",
            Time(&mut o.keepalive),
            "TCP keepalive period for idle connection detection (0 to disable)",
        ),
        (
            "max-conns",
            Integer(&mut o.max_conns),
            "maximum number of concurrent connections (0 for unlimited)",
        ),
        (
            "noproxy",
            Text(&mut o.noproxy),
            "comma-separated list of hosts/domains/IPs/CIDRs to bypass upstream proxy (supports *.domain, .domain, CIDR, * for all; also reads NO_PROXY/no_proxy env vars)",
        ),
        (
            "password-file",
            Text(&mut o.password_file),
            "password file path (re-read for each login; logins stop after a KDC password rejection until the password value changes; trailing CR/LF ignored)",
        ),
        (
            "password-pause",
            Time(&mut o.password_pause),
            "wait after the password proof limit is reached",
        ),
        (
            "password-tries",
            Integer(&mut o.password_tries),
            "password proof sendings before a pause (0 to disable)",
        ),
        ("proxy", Text(&mut o.proxy), "proxy address"),
        (
            "read-timeout",
            Time(&mut o.read_timeout),
            "timeout for reading client HTTP request (0 to disable)",
        ),
        ("realm", Text(&mut o.realm), "kerberos realm"),
        (
            "response-timeout",
            Time(&mut o.response_timeout),
            "longest wait for the next bytes of a response (0 to disable)",
        ),
        (
            "spn",
            Text(&mut o.spn),
            "service principal name; accepts service@host or service/host (default: derived from -proxy)",
        ),
        (
            "tunnel-setup-timeout",
            Time(&mut o.tunnel_setup_timeout),
            "timeout for setting up a CONNECT tunnel (0 to disable)",
        ),
        (
            "upstream-ca",
            Text(&mut o.upstream_ca),
            "path to CA certificate for upstream TLS verification",
        ),
        (
            "upstream-tls",
            Switch(&mut o.upstream_tls),
            "use TLS for upstream proxy connection",
        ),
        (
            "upstream-tls-insecure",
            Switch(&mut o.upstream_tls_insecure),
            "skip TLS certificate verification for upstream (not recommended)",
        ),
        ("user", Text(&mut o.user), "kerberos user name"),
        (
            "version",
            Switch(&mut o.version),
            "print version information and exit",
        ),
        (
            "x-forwarded-for",
            Switch(&mut o.x_forwarded_for),
            "inject X-Forwarded-For, X-Forwarded-Proto, and X-Forwarded-Host headers",
        ),
    ]
}

/// Parses the arguments after the program name. Like Go, it stops at the first non-flag argument.
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Options, ParseError> {
    let mut options = Options::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let Some(flag) = arg.strip_prefix('-').filter(|rest| !rest.is_empty()) else {
            break;
        };
        let flag = flag.strip_prefix('-').unwrap_or(flag);
        if flag.is_empty() {
            break; // "--" ends the flags.
        }
        if flag.starts_with(['-', '=']) {
            return Err(ParseError::Usage(format!("bad flag syntax: {arg}")));
        }
        let (name, value) = match flag.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (flag, None),
        };
        let mut known = flags(&mut options);
        let Some((_, slot, _)) = known.iter_mut().find(|(known, _, _)| *known == name) else {
            return Err(if matches!(name, "h" | "help") {
                ParseError::Help
            } else {
                ParseError::Usage(format!("flag provided but not defined: -{name}"))
            });
        };
        let value = match value {
            Some(value) => value,
            None if matches!(slot, Slot::Switch(_)) => "true".into(),
            None => args
                .next()
                .ok_or_else(|| ParseError::Usage(format!("flag needs an argument: -{name}")))?,
        };
        slot.set(name, &value)?;
    }
    Ok(options)
}

fn parse_bool(text: &str) -> Option<bool> {
    match text {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Reads an integer with Go's base prefixes (`0x`, `0o`, `0b`, and a leading `0` for octal).
fn parse_int(text: &str) -> Option<i64> {
    let (sign, digits) = match text.as_bytes().first()? {
        b'-' => ("-", &text[1..]),
        b'+' => ("", &text[1..]),
        _ => ("", text),
    };
    let lower = digits.to_ascii_lowercase();
    let (radix, digits) = if let Some(rest) = lower.strip_prefix("0x") {
        (16, rest)
    } else if let Some(rest) = lower.strip_prefix("0o") {
        (8, rest)
    } else if let Some(rest) = lower.strip_prefix("0b") {
        (2, rest)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, &lower[1..])
    } else {
        (10, lower.as_str())
    };
    // Go allows single underscores between digits and after a prefix.
    let stray =
        digits.ends_with('_') || digits.contains("__") || (radix == 10 && digits.starts_with('_'));
    if stray || digits.starts_with(['+', '-']) {
        return None;
    }
    let digits = digits.replace('_', "");
    i64::from_str_radix(&format!("{sign}{digits}"), radix).ok()
}

const THRESHOLD_MAX: i64 = u32::MAX as i64;

/// Rejects values that would silently change what the circuit breaker does.
pub fn validate(options: &Options) -> Result<u32, String> {
    let threshold = u32::try_from(options.cb_threshold)
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| {
            format!(
                "-cb-threshold must be between 1 and {THRESHOLD_MAX}, got {}",
                options.cb_threshold
            )
        })?;
    if options.cb_timeout.limit().is_none() {
        return Err(format!(
            "-cb-timeout must be greater than 0, got {}",
            options.cb_timeout
        ));
    }
    if options.password_pause.limit().is_none() {
        return Err(format!(
            "-password-pause must be greater than 0, got {}",
            options.password_pause
        ));
    }
    if !(0..=THRESHOLD_MAX).contains(&options.password_tries) {
        return Err(format!(
            "-password-tries must be between 0 and {THRESHOLD_MAX}, got {}",
            options.password_tries
        ));
    }
    for (name, span) in [
        ("dial-timeout", options.dial_timeout),
        ("read-timeout", options.read_timeout),
        ("drain-timeout", options.drain_timeout),
        ("keepalive", options.keepalive),
        ("idle-timeout", options.idle_timeout),
        ("response-timeout", options.response_timeout),
        ("tunnel-setup-timeout", options.tunnel_setup_timeout),
    ] {
        if span.is_negative() {
            return Err(format!("-{name} must not be negative, got {span}"));
        }
    }
    ConnectPorts::parse(&options.connect_ports)
        .map_err(|error| format!("invalid -connect-ports: {error}"))?;
    Ok(threshold)
}

/// The version line, from what the build environment provided.
pub fn version_string() -> String {
    format_version(
        option_env!("SPNEGO_PROXY_VERSION").unwrap_or(""),
        option_env!("SPNEGO_PROXY_COMMIT").unwrap_or(""),
    )
}

fn format_version(version: &str, commit: &str) -> String {
    match (version, commit) {
        ("", _) => "spnego-proxy version (devel)".into(),
        (version, "") => format!("spnego-proxy version {version}"),
        (version, commit) => format!(
            "spnego-proxy version {version} (commit {})",
            commit.get(..7).unwrap_or(commit)
        ),
    }
}

pub fn usage() -> String {
    let mut text = format!("{}\n\nUsage of spnego-proxy:\n", version_string());
    for (name, slot, description) in flags(&mut Options::default()) {
        let kind = slot.type_name();
        let space = if kind.is_empty() { "" } else { " " };
        let default = slot
            .default_text()
            .map_or_else(String::new, |value| format!(" (default {value})"));
        // Writing to a String cannot fail.
        let _ = writeln!(text, "  -{name}{space}{kind}\n    \t{description}{default}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(args: &[&str]) -> Result<Options, ParseError> {
        parse(args.iter().map(ToString::to_string))
    }

    fn usage_error(args: &[&str]) -> String {
        match parse_args(args) {
            Err(ParseError::Usage(message)) => message,
            other => panic!("{args:?}: want a usage error, got {other:?}"),
        }
    }

    #[test]
    fn accepts_every_go_spelling_of_a_flag() {
        let options = parse_args(&[
            "-proxy",
            "p:1",
            "--addr=:0",
            "-debug",
            "-forwarded=false",
            "-dial-timeout=1m",
            "-max-conns",
            "-1",
            "-cb-threshold",
            "0x10",
        ])
        .unwrap();
        assert_eq!(options.proxy, "p:1");
        assert_eq!(options.addr, ":0");
        assert!(options.debug);
        assert!(!options.forwarded);
        assert_eq!(options.dial_timeout, Span::from_secs(60));
        assert_eq!(options.max_conns, -1);
        assert_eq!(options.cb_threshold, 16);
    }

    #[test]
    fn a_switch_does_not_take_the_next_argument() {
        let options = parse_args(&["-debug", "false", "-forwarded"]).unwrap();
        assert!(options.debug);
        assert!(!options.forwarded, "parsing stops at the first non-flag");
    }

    #[test]
    fn stops_at_a_double_dash() {
        assert_eq!(parse_args(&["--", "-debug"]).unwrap(), Options::default());
    }

    #[test]
    fn reports_errors_in_go_words() {
        assert_eq!(
            usage_error(&["-nope"]),
            "flag provided but not defined: -nope"
        );
        assert_eq!(usage_error(&["-addr"]), "flag needs an argument: -addr");
        assert_eq!(usage_error(&["---x"]), "bad flag syntax: ---x");
        assert_eq!(
            usage_error(&["-dial-timeout", "soon"]),
            "invalid value \"soon\" for flag -dial-timeout: parse error"
        );
        assert_eq!(
            usage_error(&["-forwarded=maybe"]),
            "invalid boolean value \"maybe\" for -forwarded: parse error"
        );
        for value in ["1.5", "", "--1", "99999999999999999999"] {
            usage_error(&["-max-conns", value]);
        }
        assert_eq!(parse_args(&["-h"]), Err(ParseError::Help));
        assert_eq!(parse_args(&["--help"]), Err(ParseError::Help));
    }

    #[test]
    fn validates_the_breaker_settings() {
        for (threshold, ok) in [
            (-1, false),
            (0, false),
            (1, true),
            (4_294_967_295, true),
            (4_294_967_296, false),
        ] {
            let options = Options {
                cb_threshold: threshold,
                ..Options::default()
            };
            assert_eq!(validate(&options).is_ok(), ok, "{threshold}");
        }
        for (span, message) in [(0, "got 0s"), (-1, "got -1s")] {
            let options = Options {
                cb_timeout: Span::from_secs(span),
                ..Options::default()
            };
            assert!(validate(&options).unwrap_err().ends_with(message));
        }
    }

    #[test]
    fn parses_the_new_flags_with_their_defaults() {
        let defaults = Options::default();
        assert_eq!(defaults.password_tries, 4);
        assert_eq!(defaults.password_pause, Span::from_secs(17 * 60));
        assert_eq!(defaults.tunnel_setup_timeout, Span::from_secs(600));
        let options = parse_args(&[
            "-password-tries",
            "0",
            "-password-pause=8s",
            "--tunnel-setup-timeout",
            "2m",
        ])
        .unwrap();
        assert_eq!(options.password_tries, 0);
        assert_eq!(options.password_pause, Span::from_secs(8));
        assert_eq!(options.tunnel_setup_timeout, Span::from_secs(120));
    }

    #[test]
    fn validates_password_limits_and_tunnel_setup_timeout() {
        for (tries, ok) in [
            (-1, false),
            (0, true),
            (4, true),
            (4_294_967_295, true),
            (4_294_967_296, false),
        ] {
            let options = Options {
                password_tries: tries,
                ..Options::default()
            };
            assert_eq!(validate(&options).is_ok(), ok, "{tries}");
        }
        for (span, ok) in [(0, false), (1, true), (17 * 60, true), (-1, false)] {
            let options = Options {
                password_pause: Span::from_secs(span),
                ..Options::default()
            };
            assert_eq!(validate(&options).is_ok(), ok, "{span}");
        }
        for (span, ok) in [(-1, false), (0, true), (600, true)] {
            let options = Options {
                tunnel_setup_timeout: Span::from_secs(span),
                ..Options::default()
            };
            assert_eq!(validate(&options).is_ok(), ok, "{span}");
        }
    }

    #[test]
    fn rejects_every_negative_duration_flag() {
        for name in [
            "dial-timeout",
            "read-timeout",
            "drain-timeout",
            "keepalive",
            "idle-timeout",
            "response-timeout",
            "cb-timeout",
            "password-pause",
            "tunnel-setup-timeout",
        ] {
            let options = parse_args(&[&format!("-{name}"), "-1s"]).unwrap();
            let error = validate(&options).expect_err(name);
            assert!(error.contains(name), "{name}: {error}");
        }
    }

    #[test]
    fn rejects_empty_or_malformed_connect_port_lists() {
        for text in ["", ",", " , \t, "] {
            let options = Options {
                connect_ports: text.into(),
                ..Options::default()
            };
            assert!(validate(&options).is_err(), "{text:?}");
        }
        for text in ["443", "0443,8443", "*", "443,*"] {
            let options = Options {
                connect_ports: text.into(),
                ..Options::default()
            };
            assert!(validate(&options).is_ok(), "{text:?}");
        }
    }

    #[test]
    fn formats_versions() {
        assert_eq!(format_version("", "abc"), "spnego-proxy version (devel)");
        assert_eq!(format_version("v0.1.0", ""), "spnego-proxy version v0.1.0");
        assert_eq!(
            format_version("v0.1.0", "abc1234def5678"),
            "spnego-proxy version v0.1.0 (commit abc1234)"
        );
        assert_eq!(
            format_version("v0.1.0", "abc"),
            "spnego-proxy version v0.1.0 (commit abc)"
        );
    }

    #[test]
    fn usage_lists_flags_in_order_with_defaults() {
        let text = usage();
        let mut options = Options::default();
        let names: Vec<_> = flags(&mut options)
            .iter()
            .map(|(name, _, _)| *name)
            .collect();
        assert!(names.is_sorted());
        assert!(text.starts_with("spnego-proxy version "));
        assert!(text.contains("  -addr string\n    \tbind address (default \"127.0.0.1:8080\")\n"));
        assert!(text.contains("  -debug\n    \tturn on debugging\n"));
        assert!(text.contains("(default 5m0s)"));
        assert!(text.contains("(default 512)"));
        assert!(text.contains("  -password-pause duration\n"));
        assert!(text.contains("(default 17m0s)"));
        assert!(text.contains("  -password-tries int\n"));
        assert!(text.contains("(default 4)"));
        assert!(text.contains("  -tunnel-setup-timeout duration\n"));
        assert!(text.contains("(default 10m0s)"));
    }

    #[test]
    fn integers_may_have_underscores_where_go_allows_them() {
        for (text, value) in [("1_024", 1024), ("0x_10", 16), ("0_17", 15), ("-1_0", -10)] {
            assert_eq!(parse_int(text), Some(value), "{text}");
        }
        for text in ["_1", "1_", "1__0", "0x", "+-1", "", "1_a"] {
            assert_eq!(parse_int(text), None, "{text}");
        }
    }
}
