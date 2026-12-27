//! Request and response heads.
//!
//! Requests are held to a strict grammar, because a request two parsers read differently can be
//! smuggled past this one. Responses get the two repairs RFC 9112 asks a proxy for: whitespace
//! before a colon is removed and folded lines are joined.

use std::fmt::Display;
use std::io::Write;
use std::ops::Range;

use bytes::{Bytes, BytesMut};

use crate::net::Authority;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Version {
    Http10,
    Http11,
}

impl Version {
    pub fn as_str(self) -> &'static str {
        match self {
            Version::Http10 => "HTTP/1.0",
            Version::Http11 => "HTTP/1.1",
        }
    }

    fn from_minor(minor: Option<u8>) -> Self {
        if minor == Some(0) {
            Version::Http10
        } else {
            Version::Http11
        }
    }
}

/// One field line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field<'a> {
    pub name: &'a [u8],
    pub value: &'a [u8],
}

/// Where a piece of text is. Positions count through the received head and then on through the
/// text that this proxy added.
#[derive(Clone, Copy, Debug)]
struct Span {
    start: usize,
    end: usize,
}

#[derive(Clone, Copy, Debug)]
struct Line {
    name: Span,
    value: Span,
}

/// The header fields of a message, in the order and spelling they arrived in.
///
/// The text of a field stays where it arrived, and a message has two allocations for all of its
/// fields together.
#[derive(Clone, Debug, Default)]
pub struct Fields {
    received: Bytes,
    added: Vec<u8>,
    lines: Vec<Line>,
}

impl PartialEq for Fields {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for Fields {}

impl Fields {
    /// Parses a trailer section: field lines and the empty line that ends them.
    pub fn parse(section: &Bytes) -> Option<Self> {
        Self::parse_after(section, 0).ok()
    }

    /// Parses the field lines and the empty line that follow the first `start` bytes of a head.
    fn parse_after(head: &Bytes, start: usize) -> Result<Self, httparse::Error> {
        let section = &head[start..];
        with_slots(section, |slots| {
            match httparse::parse_headers(section, slots)? {
                httparse::Status::Complete((n, parsed)) if n == section.len() => {
                    Ok(fields(head, parsed))
                }
                _ => Err(httparse::Error::NewLine),
            }
        })
    }

    fn text(&self, span: Span) -> &[u8] {
        match span.start.checked_sub(self.received.len()) {
            None => &self.received[span.start..span.end],
            Some(start) => &self.added[start..start + (span.end - span.start)],
        }
    }

    fn field(&self, line: Line) -> Field<'_> {
        Field {
            name: self.text(line.name),
            value: self.text(line.value),
        }
    }

    /// Adds text, and returns where it is.
    fn add(&mut self, write: impl FnOnce(&mut Vec<u8>)) -> Span {
        let start = self.received.len() + self.added.len();
        write(&mut self.added);
        let end = self.received.len() + self.added.len();
        Span { start, end }
    }

    pub fn iter(&self) -> impl Iterator<Item = Field<'_>> {
        self.lines.iter().map(|&line| self.field(line))
    }

    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
        self.iter()
            .filter(move |field| field.name.eq_ignore_ascii_case(name.as_bytes()))
            .map(|field| field.value)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.get_all(name).next().is_some()
    }

    /// The members of a comma-separated list field, across all of its lines.
    pub fn list<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
        self.get_all(name)
            .flat_map(|value| value.split(|&b| b == b','))
            .map(<[u8]>::trim_ascii)
            .filter(|member| !member.is_empty())
    }

    pub fn list_has(&self, name: &str, member: &str) -> bool {
        self.list(name)
            .any(|m| m.eq_ignore_ascii_case(member.as_bytes()))
    }

    pub fn push(&mut self, name: &str, value: impl Display) {
        let name = self.add(|out| out.extend_from_slice(name.as_bytes()));
        let value = self.add(|out| {
            // Writing to a vector cannot fail.
            let _ = write!(out, "{value}");
        });
        self.lines.push(Line { name, value });
    }

    /// Replaces every line of a field with one.
    pub fn set(&mut self, name: &str, value: impl Display) {
        self.remove(name);
        self.push(name, value);
    }

    fn retain(&mut self, keep: impl Fn(&[u8]) -> bool) {
        let mut lines = std::mem::take(&mut self.lines);
        lines.retain(|line| keep(self.text(line.name)));
        self.lines = lines;
    }

    pub fn remove(&mut self, name: &str) {
        self.retain(|field| !field.eq_ignore_ascii_case(name.as_bytes()));
    }

    /// Removes what is meant for this connection only: `Connection`, every field it names, and
    /// the fields in `also`.
    pub fn remove_hop_by_hop(&mut self, also: &[&str]) {
        let named: Vec<Vec<u8>> = self.list("Connection").map(<[u8]>::to_vec).collect();
        self.retain(|field| {
            let is = |name: &[u8]| field.eq_ignore_ascii_case(name);
            !is(b"Connection")
                && !named.iter().any(|name| is(name))
                && !also.iter().any(|name| is(name.as_bytes()))
        });
    }

    /// Writes every field as a header line.
    pub fn write_to(&self, out: &mut Vec<u8>) {
        for field in self.iter() {
            out.extend_from_slice(field.name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(field.value);
            out.extend_from_slice(b"\r\n");
        }
    }

    /// Room for the lines that `write_to` writes.
    fn written_len(&self) -> usize {
        self.received.len() + self.added.len() + 4 * self.lines.len()
    }
}

/// Request fields that end at this proxy (RFC 9110 §7.6.1 and §11.7.1). The framing fields are
/// written again from what the framing was understood to be.
pub const REQUEST_HOP_BY_HOP: &[&str] = &[
    "Keep-Alive",
    "Proxy-Connection",
    "TE",
    "Trailer",
    "Upgrade",
    "Proxy-Authorization",
    "Transfer-Encoding",
    "Content-Length",
    "Host",
];

/// Response fields that end at this proxy (RFC 9110 §7.6.1 and §11.7.2).
pub const RESPONSE_HOP_BY_HOP: &[&str] = &[
    "Keep-Alive",
    "Proxy-Connection",
    "TE",
    "Upgrade",
    "Proxy-Authenticate",
    "Proxy-Authentication-Info",
    "Transfer-Encoding",
    "Content-Length",
];

/// What a request asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// `CONNECT host:port`.
    Tunnel,
    /// Everything else, with the origin-form of the target. The path is empty only for an OPTIONS
    /// request about the whole server.
    Resource { scheme: Bytes, path: Bytes },
}

#[derive(Clone, Debug)]
pub struct RequestHead {
    pub method: Bytes,
    pub target: Target,
    /// The server named by the request target, or by Host when the target names none.
    pub authority: Authority,
    pub version: Version,
    pub fields: Fields,
    /// Where the received head has user information, with the `@` after it. Nothing else keeps it.
    user_info: Option<Range<usize>>,
}

impl RequestHead {
    pub fn is(&self, method: &str) -> bool {
        *self.method == *method.as_bytes()
    }

    pub fn is_connect(&self) -> bool {
        matches!(self.target, Target::Tunnel)
    }

    /// The client will not send another request, or must not be allowed to.
    pub fn closes(&self) -> bool {
        self.version == Version::Http10 || self.fields.list_has("Connection", "close")
    }

    /// The head to send on: absolute-form for a proxy, origin-form for the target itself. The
    /// Host field is written from the target, so `fields` should not have one.
    pub fn to_bytes(&self, for_proxy: bool) -> Vec<u8> {
        let authority = self.authority.as_str().as_bytes();
        let mut out = Vec::with_capacity(self.fields.written_len() + 2 * authority.len() + 64);
        out.extend_from_slice(&self.method);
        out.push(b' ');
        match &self.target {
            Target::Tunnel => out.extend_from_slice(authority),
            Target::Resource { scheme, path } if for_proxy => {
                for part in [&**scheme, b"://", authority, path] {
                    out.extend_from_slice(part);
                }
            }
            // RFC 9112 §3.2.4: a question about the whole server is a `*` to that server.
            Target::Resource { path, .. } if path.is_empty() => out.push(b'*'),
            Target::Resource { path, .. } => out.extend_from_slice(path),
        }
        out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        out.extend_from_slice(authority);
        out.extend_from_slice(b"\r\n");
        self.fields.write_to(&mut out);
        out.extend_from_slice(b"\r\n");
        out
    }

    /// The received head, without user information and the fields that may hold a secret. The
    /// parser rejects folded requests, so every field occupies exactly one line.
    pub fn trace_echo(&self) -> Vec<u8> {
        let mut echo = Vec::new();
        for (i, line) in self
            .fields
            .received
            .split_inclusive(|&b| b == b'\n')
            .enumerate()
        {
            if i > 0
                && let Some(colon) = line.iter().position(|&b| b == b':')
            {
                let name = line[..colon].to_ascii_lowercase();
                if [
                    "auth",
                    "cookie",
                    "token",
                    "secret",
                    "password",
                    "session",
                    "key",
                    "jwt",
                    "signature",
                ]
                .iter()
                .any(|word| memchr::memmem::find(&name, word.as_bytes()).is_some())
                {
                    continue;
                }
            }
            match &self.user_info {
                // Its line is the first, so positions in the head are positions in the line.
                Some(secret) if i == 0 => {
                    echo.extend_from_slice(&line[..secret.start]);
                    echo.extend_from_slice(&line[secret.end..]);
                }
                _ => echo.extend_from_slice(line),
            }
        }
        echo
    }

    pub fn method_str(&self) -> &str {
        std::str::from_utf8(&self.method).unwrap_or("?")
    }
}

#[derive(Clone, Debug)]
pub struct ResponseHead {
    pub version: Version,
    pub status: u16,
    pub reason: String,
    pub fields: Fields,
}

impl ResponseHead {
    /// An interim response is followed by another.
    pub fn is_interim(&self) -> bool {
        (100..200).contains(&self.status)
    }

    pub fn closes(&self) -> bool {
        self.fields.list_has("Connection", "close")
            || (self.version == Version::Http10
                && !self.fields.list_has("Connection", "keep-alive"))
    }
}

/// Why a request head was refused. The text goes to the log only.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RequestError {
    #[error("malformed request head: {0}")]
    Syntax(httparse::Error),
    #[error("line ends in a bare LF")]
    BareLf,
    #[error("invalid request target")]
    Target,
    #[error("missing, repeated or invalid Host")]
    Host,
    #[error("CONNECT target without a port")]
    PortlessConnect,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ResponseError {
    #[error("malformed response head: {0}")]
    Syntax(httparse::Error),
    #[error("line ends in a bare LF")]
    BareLf,
    #[error("malformed header field: {0}")]
    Field(httparse::Error),
}

/// Finds the end of a head, `from` bytes of which are known to hold no end.
///
/// Returns the length of the head with its empty line, or `None` when more bytes are needed.
pub fn find_end(buf: &[u8], from: usize) -> Result<Option<usize>, BareLf> {
    // Step back over a line end that may have been cut in two.
    let mut at = from.saturating_sub(3);
    while let Some(lf) = memchr::memchr(b'\n', &buf[at..]).map(|n| at + n) {
        if lf == 0 || buf[lf - 1] != b'\r' {
            return Err(BareLf);
        }
        if buf[..lf - 1].ends_with(b"\r\n") {
            return Ok(Some(lf + 1));
        }
        at = lf + 1;
    }
    Ok(None)
}

#[derive(Debug, PartialEq, Eq)]
pub struct BareLf;

/// Removes empty lines a client sent before its request line (RFC 9112 §2.2).
pub fn skip_empty_lines(buf: &mut BytesMut) {
    while buf.starts_with(b"\r\n") {
        let _ = buf.split_to(2);
    }
}

/// Lends a slot for every line of `head`. Most heads need no allocation for it.
fn with_slots<'h, T>(head: &'h [u8], parse: impl FnOnce(&mut [httparse::Header<'h>]) -> T) -> T {
    let lines = memchr::memchr_iter(b'\n', head).count();
    let mut few = [httparse::EMPTY_HEADER; 24];
    match few.get_mut(..lines) {
        Some(slots) => parse(slots),
        None => parse(&mut vec![httparse::EMPTY_HEADER; lines]),
    }
}

/// Notes where the parsed fields are in `head`, joining folded lines.
fn fields(head: &Bytes, parsed: &[httparse::Header<'_>]) -> Fields {
    let mut fields = Fields {
        received: head.clone(),
        added: Vec::with_capacity(256),
        // Room for what a proxy adds.
        lines: Vec::with_capacity(parsed.len() + 4),
    };
    // Every parsed slice lies in `head`, except perhaps an empty one.
    let span = |text: &[u8]| {
        if text.is_empty() {
            return Span { start: 0, end: 0 };
        }
        let start = text.as_ptr().addr() - head.as_ptr().addr();
        Span {
            start,
            end: start + text.len(),
        }
    };
    for field in parsed {
        let value = field.value.trim_ascii();
        let value = if value.contains(&b'\n') {
            fields.add(|out| unfold(value, out))
        } else {
            span(value)
        };
        fields.lines.push(Line {
            name: span(field.name.as_bytes()),
            value,
        });
    }
    fields
}

fn unfold(value: &[u8], out: &mut Vec<u8>) {
    let lines = value
        .split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty());
    for (i, line) in lines.enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(line);
    }
}

/// `method SP target SP version CRLF`. No part can hold a control character, a space or DEL.
struct RequestLine<'h> {
    method: &'h [u8],
    /// Octets and not text, because path and query may hold any above 0x7F, in UTF-8 or not.
    target: &'h [u8],
    version: Version,
    /// The length of the line with its end.
    len: usize,
}

/// Takes the first line of a head apart. SP alone separates, because octets of the target may count
/// as white space elsewhere.
fn request_line(head: &[u8]) -> Result<RequestLine<'_>, httparse::Error> {
    use httparse::Error;

    let to_space = |from: usize| memchr::memchr(b' ', &head[from..]).map(|n| from + n);
    let method_end = to_space(0).ok_or(Error::Token)?;
    let target_end = to_space(method_end + 1).ok_or(Error::Token)?;
    let method = &head[..method_end];
    let target = &head[method_end + 1..target_end];
    let is_token = |b: &u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b);
    if method.is_empty()
        || !method.iter().all(is_token)
        || target.is_empty()
        || !target.iter().all(|&b| b > b' ' && b != 0x7F)
    {
        return Err(Error::Token);
    }
    let rest = &head[target_end + 1..];
    let version = match rest.get(..8) {
        Some(b"HTTP/1.0") => Version::Http10,
        Some(b"HTTP/1.1") => Version::Http11,
        _ => return Err(Error::Version),
    };
    if !rest[8..].starts_with(b"\r\n") {
        return Err(Error::NewLine);
    }
    Ok(RequestLine {
        method,
        target,
        version,
        len: target_end + 1 + 8 + 2,
    })
}

pub fn parse_request(head: &Bytes) -> Result<RequestHead, RequestError> {
    let line = request_line(head).map_err(RequestError::Syntax)?;
    let version = line.version;
    let fields = Fields::parse_after(head, line.len).map_err(RequestError::Syntax)?;

    let host = {
        let mut hosts = fields.get_all("Host");
        let first = hosts.next();
        if hosts.next().is_some() || (first.is_none() && version == Version::Http11) {
            return Err(RequestError::Host);
        }
        first
            .map(|value| std::str::from_utf8(value).map_err(|_| RequestError::Host))
            .transpose()?
    };
    // RFC 9112 §3.2 asks for this even when the target names the server and Host is not used. An
    // empty value is what a client sends when its target has no authority.
    if host.is_some_and(|value| !value.is_empty() && !Authority::is_well_formed(value)) {
        return Err(RequestError::Host);
    }

    let (target, authority, user_info) = parse_target(head, line.method, line.target, host)?;
    Ok(RequestHead {
        method: head.slice_ref(line.method),
        target,
        authority,
        version,
        fields,
        user_info,
    })
}

fn parse_target(
    head: &Bytes,
    method: &[u8],
    raw: &[u8],
    host: Option<&str>,
) -> Result<(Target, Authority, Option<Range<usize>>), RequestError> {
    // An authority is ASCII, so nothing is lost where it has to be text.
    let parse_authority = |octets| {
        let text = std::str::from_utf8(octets).ok();
        text.and_then(Authority::parse).ok_or(RequestError::Target)
    };
    if method == b"CONNECT" {
        let authority = parse_authority(raw)?;
        return match authority.port {
            Some(_) => Ok((Target::Tunnel, authority, None)),
            None => Err(RequestError::PortlessConnect),
        };
    }
    // HTTP-19 leaves a choice here. No client means to send a fragment.
    if memchr::memchr(b'#', raw).is_some() {
        return Err(RequestError::Target);
    }
    if raw == b"*" || raw.starts_with(b"/") {
        let path = match (raw, method) {
            (b"*", b"OPTIONS") => Bytes::new(),
            (b"*", _) => return Err(RequestError::Target),
            _ => head.slice_ref(raw),
        };
        let authority = host.and_then(Authority::parse).ok_or(RequestError::Host)?;
        let scheme = Bytes::from_static(b"http");
        return Ok((Target::Resource { scheme, path }, authority, None));
    }

    // A scheme has no colon, so the first one ends it.
    let colon = memchr::memchr(b':', raw).ok_or(RequestError::Target)?;
    let (scheme, rest) = raw.split_at(colon);
    let rest = rest.strip_prefix(b"://").ok_or(RequestError::Target)?;
    let scheme_ok = scheme.first().is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(b));
    if !scheme_ok {
        return Err(RequestError::Target);
    }
    let (authority, path) = rest.split_at(memchr::memchr2(b'/', b'?', rest).unwrap_or(rest.len()));
    let path = if path.starts_with(b"/") || (path.is_empty() && method == b"OPTIONS") {
        head.slice_ref(path)
    } else {
        Bytes::from([b"/", path].concat())
    };
    let scheme = if scheme.eq_ignore_ascii_case(b"http") {
        Bytes::from_static(b"http")
    } else {
        scheme.to_ascii_lowercase().into()
    };
    // RFC 9110 §4.2.4 would have this refused. Some clients send it beside an Authorization field,
    // so the request is served as if it were absent.
    let (user_info, authority) = match memchr::memchr(b'@', authority) {
        Some(at) if is_user_info(&authority[..at]) => {
            let start = rest.as_ptr().addr() - head.as_ptr().addr();
            (Some(start..start + at + 1), &authority[at + 1..])
        }
        Some(_) => return Err(RequestError::Target),
        None => (None, authority),
    };
    let authority = parse_authority(authority)?;
    Ok((Target::Resource { scheme, path }, authority, user_info))
}

/// RFC 3986 §3.2.1.
fn is_user_info(octets: &[u8]) -> bool {
    let escaped = octets
        .split(|&b| b == b'%')
        .skip(1)
        .all(|rest| matches!(rest, [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()));
    escaped
        && octets
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~%!$&'()*+,;=:".contains(b))
}

pub fn parse_response(head: &Bytes) -> Result<ResponseHead, ResponseError> {
    // httparse skips empty lines, which only a client may send first.
    if !head.starts_with(b"HTTP/") {
        return Err(ResponseError::Syntax(httparse::Error::Version));
    }
    with_slots(head, |slots| {
        parse_response_with(head, httparse::Response::new(slots))
    })
}

fn parse_response_with<'h>(
    head: &'h Bytes,
    mut parsed: httparse::Response<'_, 'h>,
) -> Result<ResponseHead, ResponseError> {
    let outcome = httparse::ParserConfig::default()
        .allow_spaces_after_header_name_in_responses(true)
        .allow_obsolete_multiline_headers_in_responses(true)
        .parse_response(&mut parsed, head);
    match outcome {
        Ok(httparse::Status::Complete(n)) if n == head.len() => {}
        Ok(_) => return Err(ResponseError::Syntax(httparse::Error::NewLine)),
        Err(error @ (httparse::Error::HeaderName | httparse::Error::HeaderValue)) => {
            return Err(ResponseError::Field(error));
        }
        Err(error) => return Err(ResponseError::Syntax(error)),
    }
    let status = parsed.code.unwrap_or_default();
    if !(100..=999).contains(&status) {
        return Err(ResponseError::Syntax(httparse::Error::Status));
    }
    Ok(ResponseHead {
        version: Version::from_minor(parsed.version),
        status,
        reason: parsed.reason.unwrap_or_default().to_owned(),
        fields: fields(head, parsed.headers),
    })
}
