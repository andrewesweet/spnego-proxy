//! Request and response heads.
//!
//! Requests are held to a strict grammar, because a request two parsers read differently can be
//! smuggled past this one. Responses get the two repairs RFC 9112 asks a proxy for: whitespace
//! before a colon is removed and folded lines are joined.

use std::fmt::Display;
use std::io::Write;
use std::ops::Range;

use bytes::{Bytes, BytesMut};

use super::name::{self, Name};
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
    /// Which known name it has, as a bit, or zero.
    known: u32,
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
    /// The bits of the known names among the lines. Some may be gone.
    known: u32,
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

    /// The lines of `head` that `outline` found.
    fn outlined(head: &Bytes, outline: Outline) -> Self {
        Fields {
            received: head.clone(),
            added: Vec::with_capacity(256),
            lines: outline.lines,
            known: outline.known,
        }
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

    fn is(&self, line: &Line, name: Name<'_>) -> bool {
        line.known == name.bit
            && (name.bit != 0
                || self
                    .text(line.name)
                    .eq_ignore_ascii_case(name.text.as_bytes()))
    }

    pub fn get_all<'a>(&'a self, name: impl Into<Name<'a>>) -> impl Iterator<Item = &'a [u8]> {
        let name = name.into();
        let lines = if name.bit == 0 || self.known & name.bit != 0 {
            &self.lines[..]
        } else {
            &[]
        };
        lines
            .iter()
            .filter(move |line| self.is(line, name))
            .map(|line| self.text(line.value))
    }

    pub fn contains<'a>(&'a self, name: impl Into<Name<'a>>) -> bool {
        self.get_all(name).next().is_some()
    }

    /// The members of a comma-separated list field, across all of its lines.
    pub fn list<'a>(&'a self, name: impl Into<Name<'a>>) -> impl Iterator<Item = &'a [u8]> {
        self.get_all(name)
            .flat_map(|value| value.split(|&b| b == b','))
            .map(<[u8]>::trim_ascii)
            .filter(|member| !member.is_empty())
    }

    pub fn list_has<'a>(&'a self, name: impl Into<Name<'a>>, member: &str) -> bool {
        self.list(name)
            .any(|m| m.eq_ignore_ascii_case(member.as_bytes()))
    }

    pub fn push<'a>(&mut self, name: impl Into<Name<'a>>, value: impl Display) {
        let Name { text, bit: known } = name.into();
        let name = self.add(|out| out.extend_from_slice(text.as_bytes()));
        let value = self.add(|out| {
            // Writing to a vector cannot fail.
            let _ = write!(out, "{value}");
        });
        self.known |= known;
        self.lines.push(Line { name, value, known });
    }

    /// The same as [`Self::push`] for a value in pieces, without the formatter.
    pub fn push_parts<'a>(&mut self, name: impl Into<Name<'a>>, value: &[&[u8]]) {
        let Name { text, bit: known } = name.into();
        let name = self.add(|out| out.extend_from_slice(text.as_bytes()));
        let value = self.add(|out| {
            for part in value {
                out.extend_from_slice(part);
            }
        });
        self.known |= known;
        self.lines.push(Line { name, value, known });
    }

    /// Replaces every line of a field with one.
    pub fn set<'a>(&mut self, name: impl Into<Name<'a>>, value: impl Display) {
        let name = name.into();
        self.remove(name);
        self.push(name, value);
    }

    fn retain(&mut self, keep: impl Fn(&Self, &Line) -> bool) {
        let mut lines = std::mem::take(&mut self.lines);
        lines.retain(|line| keep(self, line));
        self.lines = lines;
    }

    pub fn remove<'a>(&mut self, name: impl Into<Name<'a>>) {
        let name = name.into();
        if name.bit == 0 || self.known & name.bit != 0 {
            self.retain(|fields, line| !fields.is(line, name));
        }
    }

    /// Removes what is meant for this connection only: `Connection`, every field it names, and
    /// the fields in `also`.
    pub fn remove_hop_by_hop(&mut self, also: &[Name<'_>]) {
        let mut known = name::CONNECTION.bit | also.iter().fold(0, |bits, name| bits | name.bit);
        let mut named: Vec<Vec<u8>> = Vec::new();
        for member in self.list(name::CONNECTION) {
            match name::bit(member) {
                0 => named.push(member.to_vec()),
                bit => known |= bit,
            }
        }
        if self.known & known == 0 && named.is_empty() {
            return;
        }
        self.retain(|fields, line| {
            line.known & known == 0
                && (named.is_empty() || {
                    let name = fields.text(line.name);
                    !named.iter().any(|other| name.eq_ignore_ascii_case(other))
                })
        });
        self.known &= !known;
    }

    /// Writes every field as a header line.
    pub fn write_to(&self, out: &mut Vec<u8>) {
        let mut lines = self.lines.iter().peekable();
        while let Some(line) = lines.next() {
            if let Some(mut end) = self.as_written(line) {
                // Lines that follow each other in the received head go out together.
                while let Some(next) =
                    lines.next_if(|next| next.name.start == end && self.as_written(next).is_some())
                {
                    end = next.value.end + 2;
                }
                out.extend_from_slice(&self.received[line.name.start..end]);
                continue;
            }
            out.extend_from_slice(self.text(line.name));
            out.extend_from_slice(b": ");
            out.extend_from_slice(self.text(line.value));
            out.extend_from_slice(b"\r\n");
        }
    }

    /// Where a line ends in the received head, if it has the form there that this proxy writes.
    fn as_written(&self, line: &Line) -> Option<usize> {
        let end = line.value.end + 2;
        (line.value.start == line.name.end + 2
            && self.received.get(line.name.end..line.value.start) == Some(b": ")
            && self.received.get(line.value.end..end) == Some(b"\r\n"))
        .then_some(end)
    }

    /// Room for the lines that `write_to` writes.
    fn written_len(&self) -> usize {
        self.received.len() + self.added.len() + 4 * self.lines.len()
    }
}

/// A number in decimal digits.
pub struct Digits([u8; 20], usize);

impl Digits {
    pub fn new(mut number: u64) -> Self {
        let mut out = Self([0; 20], 20);
        loop {
            out.1 -= 1;
            out.0[out.1] = b'0' + (number % 10) as u8;
            number /= 10;
            if number == 0 {
                return out;
            }
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0[self.1..]
    }
}

/// Request fields that end at this proxy (RFC 9110 §7.6.1 and §11.7.1). The framing fields are
/// written again from what the framing was understood to be.
pub const REQUEST_HOP_BY_HOP: &[Name<'static>] = &[
    name::KEEP_ALIVE,
    name::PROXY_CONNECTION,
    name::TE,
    name::TRAILER,
    name::UPGRADE,
    name::PROXY_AUTHORIZATION,
    name::TRANSFER_ENCODING,
    name::CONTENT_LENGTH,
    name::HOST,
];

/// Response fields that end at this proxy (RFC 9110 §7.6.1 and §11.7.2).
pub const RESPONSE_HOP_BY_HOP: &[Name<'static>] = &[
    name::KEEP_ALIVE,
    name::PROXY_CONNECTION,
    name::TE,
    name::UPGRADE,
    name::PROXY_AUTHENTICATE,
    name::PROXY_AUTHENTICATION_INFO,
    name::TRANSFER_ENCODING,
    name::CONTENT_LENGTH,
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
        self.version == Version::Http10 || self.fields.list_has(name::CONNECTION, "close")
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

    /// The received head around its path, and the path. `None` if it had none or named a user.
    pub(super) fn around_path(&self) -> Option<(&[u8], &[u8], &[u8])> {
        let Target::Resource { path, .. } = &self.target else {
            return None;
        };
        let head = &self.fields.received;
        let start = path.as_ptr().addr().checked_sub(head.as_ptr().addr())?;
        let end = start + path.len();
        // A path that the client did not send is somewhere else in memory.
        let found = head.get(start..end) == Some(path) && path.starts_with(b"/");
        (found && self.user_info.is_none())
            .then(|| (&head[..start], &head[start..end], &head[end..]))
    }

    /// Where `to_bytes` writes the path for a proxy.
    pub(super) fn path_when_sent(&self) -> usize {
        let scheme = match &self.target {
            Target::Tunnel => 0,
            Target::Resource { scheme, .. } => scheme.len() + "://".len(),
        };
        self.method.len() + 1 + scheme + self.authority.as_str().len()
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
    pub reason: Bytes,
    pub fields: Fields,
}

impl ResponseHead {
    /// An interim response is followed by another.
    pub fn is_interim(&self) -> bool {
        (100..200).contains(&self.status)
    }

    pub fn closes(&self) -> bool {
        self.fields.list_has(name::CONNECTION, "close")
            || (self.version == Version::Http10
                && !self.fields.list_has(name::CONNECTION, "keep-alive"))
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

/// Where the parts of a head in the usual form are, found in one pass.
///
/// This is for speed only. Whatever is unusual has none, right or wrong, and goes to the functions
/// that know all the rules. A head with an outline is one that they would read in the same way.
#[derive(Debug)]
pub struct Outline {
    /// The length of the whole head.
    pub len: usize,
    /// The length of the first line, which has been checked for control characters only.
    first: usize,
    lines: Vec<Line>,
    known: u32,
}

impl Outline {
    /// Reads the head at the start of `buf`. There may be more after it.
    pub fn new(buf: &[u8]) -> Option<Self> {
        let first = plain_line(buf, 0)? + 2;
        // Room for what a proxy adds.
        let mut lines = Vec::with_capacity(16);
        let mut known = 0;
        let mut at = first;
        loop {
            if buf[at..].starts_with(b"\r\n") {
                return Some(Self {
                    len: at + 2,
                    first,
                    lines,
                    known,
                });
            }
            let mut colon = at;
            while TOKEN[usize::from(*buf.get(colon)?)] {
                colon += 1;
            }
            if colon == at || buf[colon] != b':' {
                return None;
            }
            let end = plain_line(buf, colon + 1)?;
            let (mut from, mut to) = (colon + 1, end);
            while from < to && buf[from] == b' ' {
                from += 1;
            }
            while from < to && buf[to - 1] == b' ' {
                to -= 1;
            }
            if from == to {
                (from, to) = (0, 0);
            }
            let bit = name::bit(&buf[at..colon]);
            known |= bit;
            lines.push(Line {
                name: Span {
                    start: at,
                    end: colon,
                },
                value: Span {
                    start: from,
                    end: to,
                },
                known: bit,
            });
            at = end + 2;
        }
    }
}

/// Where the line ends that holds `buf[at]`, if CRLF ends it and no other control character is in
/// it, not even a tab.
pub(super) fn plain_line(buf: &[u8], mut at: usize) -> Option<usize> {
    const ONES: u64 = u64::from_ne_bytes([1; 8]);
    const TOPS: u64 = ONES << 7;
    // Eight octets at a time. The top bit marks an octet below 0x20 or DEL. A borrow can mark a
    // later one by mistake, but never the first.
    while let Some(eight) = buf.get(at..).and_then(<[u8]>::first_chunk) {
        let eight = u64::from_le_bytes(*eight);
        let deleted = eight ^ (ONES * 0x7F);
        let marks = (eight.wrapping_sub(ONES * 0x20) & !eight
            | deleted.wrapping_sub(ONES) & !deleted)
            & TOPS;
        if marks != 0 {
            at += marks.trailing_zeros() as usize / 8;
            return buf[at..].starts_with(b"\r\n").then_some(at);
        }
        at += 8;
    }
    let rest = buf.get(at..)?;
    at += rest.iter().position(u8::is_ascii_control)?;
    buf[at..].starts_with(b"\r\n").then_some(at)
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
        known: 0,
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
        let known = name::bit(field.name.as_bytes());
        fields.known |= known;
        fields.lines.push(Line {
            name: span(field.name.as_bytes()),
            value,
            known,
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

/// The octets that a method may have (RFC 9110 §5.6.2).
pub(super) static TOKEN: [bool; 256] = {
    let mut table = [false; 256];
    let marks = b"!#$%&'*+-.^_`|~";
    let mut at = 0;
    while at < marks.len() {
        table[marks[at] as usize] = true;
        at += 1;
    }
    let mut octet = 0_u8;
    while octet < 128 {
        table[octet as usize] |= octet.is_ascii_alphanumeric();
        octet += 1;
    }
    table
};

/// Takes the first line of a head apart. SP alone separates, because octets of the target may count
/// as white space elsewhere.
fn request_line(head: &[u8]) -> Result<RequestLine<'_>, httparse::Error> {
    use httparse::Error;

    let to_space = |from: usize| memchr::memchr(b' ', &head[from..]).map(|n| from + n);
    let method_end = to_space(0).ok_or(Error::Token)?;
    let target_end = to_space(method_end + 1).ok_or(Error::Token)?;
    let method = &head[..method_end];
    let target = &head[method_end + 1..target_end];
    if method.is_empty()
        || !method.iter().all(|&b| TOKEN[usize::from(b)])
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
    parse_outlined_request(head, Outline::new(head))
}

/// The same with the outline of `head`, if it has one.
pub fn parse_outlined_request(
    head: &Bytes,
    outline: Option<Outline>,
) -> Result<RequestHead, RequestError> {
    let line = request_line(head).map_err(RequestError::Syntax)?;
    let version = line.version;
    let fields = match outline {
        Some(outline) if (outline.first, outline.len) == (line.len, head.len()) => {
            Fields::outlined(head, outline)
        }
        _ => Fields::parse_after(head, line.len).map_err(RequestError::Syntax)?,
    };

    let host = {
        let mut hosts = fields.get_all(name::HOST);
        let first = hosts.next();
        if hosts.next().is_some() || (first.is_none() && version == Version::Http11) {
            return Err(RequestError::Host);
        }
        first
            .map(|value| std::str::from_utf8(value).map_err(|_| RequestError::Host))
            .transpose()?
    };
    let parsed = parse_target(head, line.method, line.target, host);
    // RFC 9112 §3.2 asks for this even when the target names the server and Host is not used. An
    // empty value is what a client sends when its target has no authority. Most send the same
    // twice, which has just been parsed.
    let same = |value| matches!(&parsed, Ok((_, authority, _)) if authority.as_str() == value);
    if host.is_some_and(|host| !host.is_empty() && !same(host) && !Authority::is_well_formed(host))
    {
        return Err(RequestError::Host);
    }
    let (target, authority, user_info) = parsed?;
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
    parse_outlined_response(head, Outline::new(head))
}

/// The same with the outline of `head`, if it has one.
pub fn parse_outlined_response(
    head: &Bytes,
    outline: Option<Outline>,
) -> Result<ResponseHead, ResponseError> {
    if let Some(outline) = outline.filter(|outline| outline.len == head.len())
        && let Some((version, status)) = plain_status(&head[..outline.first - 2])
    {
        let reason = PLAIN_STATUS + 1..outline.first - 2;
        return Ok(ResponseHead {
            version,
            status,
            reason: if reason.is_empty() {
                Bytes::new()
            } else {
                head.slice(reason)
            },
            fields: Fields::outlined(head, outline),
        });
    }
    // httparse skips empty lines, which only a client may send first.
    if !head.starts_with(b"HTTP/") {
        return Err(ResponseError::Syntax(httparse::Error::Version));
    }
    with_slots(head, |slots| {
        parse_response_with(head, httparse::Response::new(slots))
    })
}

/// The length of `HTTP/1.1 200`.
const PLAIN_STATUS: usize = 12;

/// Reads a status line in the usual form, with a reason in ASCII or an empty one.
pub(super) fn plain_status(line: &[u8]) -> Option<(Version, u16)> {
    let (start, reason) = line.split_first_chunk::<PLAIN_STATUS>()?;
    let version = match &start[..9] {
        b"HTTP/1.1 " => Version::Http11,
        b"HTTP/1.0 " => Version::Http10,
        _ => return None,
    };
    let [a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9'] = start[9..] else {
        return None;
    };
    let digit = |octet: u8| u16::from(octet - b'0');
    (reason.starts_with(b" ") && reason.is_ascii())
        .then(|| (version, digit(a) * 100 + digit(b) * 10 + digit(c)))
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
        reason: match parsed.reason {
            Some(reason) if !reason.is_empty() => head.slice_ref(reason.as_bytes()),
            _ => Bytes::new(),
        },
        fields: fields(head, parsed.headers),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The quick way and the careful way must agree about where a head ends and what it says.
    fn agree(buf: &[u8]) -> bool {
        let Some(outline) = Outline::new(buf) else {
            return false;
        };
        let text = buf.escape_ascii();
        assert_eq!(find_end(buf, 0), Ok(Some(outline.len)), "{text}");
        let head = Bytes::copy_from_slice(&buf[..outline.len]);
        // This shows all positions too.
        assert_eq!(
            format!("{:?}", parse_request(&head)),
            format!("{:?}", parse_outlined_request(&head, None)),
            "{text}"
        );
        assert_eq!(
            format!("{:?}", parse_response(&head)),
            format!("{:?}", parse_outlined_response(&head, None)),
            "{text}"
        );
        true
    }

    #[test]
    fn a_usual_head_has_an_outline() {
        for head in [
            "GET http://a.test/ HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX:\r\nY:   z  \r\n\r\nhi",
            "HTTP/1.0 404 \r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
        ] {
            assert!(agree(head.as_bytes()), "{head}");
            // Any one octet may be wrong, and the head may be cut anywhere.
            for at in 0..head.len() {
                agree(&head.as_bytes()[..at]);
                for octet in 0..=255 {
                    let mut head = head.as_bytes().to_vec();
                    head[at] = octet;
                    agree(&head);
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]
        #[test]
        fn an_outline_never_changes_what_a_head_says(
            start in proptest::sample::select(vec![
                "GET / HTTP/1.1", "GET http://a/ HTTP/1.0", "OPTIONS * HTTP/1.1", "HTTP/1.1 200 OK",
                "HTTP/1.0 99 ", "HTTP/1.1 1000 X", "HTTP/1.1 204", "HTTP/1.1 200  \u{e9}", "",
            ]),
            parts in proptest::collection::vec(proptest::sample::select(vec![
                "\r\n", "\r\n", "\r\n", "\n", "\r", ":", ": ", " ", "\t", "Host: a", "Host:a", "host: b:0",
                "Connection: close", "X-Long-Name", "12345678", "a", "\u{7f}", "\0", "\u{1f}", "\u{e9}",
                "\r\nContent-Length: 1", "\r\n\r\n",
            ]), 0..12),
        ) {
            let head = format!("{start}\r\n{}\r\n\r\n", parts.concat());
            agree(head.as_bytes());
        }
    }

    /// Lines that go out as they came share a copy, and all others are written anew.
    #[test]
    fn fields_are_written_the_same_way_whatever_their_form() {
        let head =
            b"A: 1\r\nB:2\r\nC: 3 \r\nD:\r\nE: \r\nF: 6\r\nG: 7\r\nH: 8\nI: 9\r\nJ : 10\r\n \
                     more\r\nK: 11\r\nK: 12\r\nL: \t13\r\n\r\n";
        let head = Bytes::from([&b"HTTP/1.1 200 \r\n"[..], head].concat());
        let names = ["A", "B", "F", "G", "I", "K", "L"];
        for gone in 0..1 << names.len() {
            let mut fields = parse_response(&head).unwrap().fields;
            for (bit, name) in names.into_iter().enumerate() {
                if gone >> bit & 1 == 1 {
                    fields.remove(name);
                }
            }
            fields.push("M", 14);
            fields.push_parts("N", &[b"1", b"5"]);
            let mut expected = Vec::new();
            for field in fields.iter() {
                for part in [field.name, b": ", field.value, b"\r\n"] {
                    expected.extend_from_slice(part);
                }
            }
            let mut written = Vec::new();
            fields.write_to(&mut written);
            assert_eq!(written, expected);
        }
    }

    #[test]
    fn digits_are_those_of_the_formatter() {
        for number in [0, 9, 10, 200, 65_536, u64::MAX] {
            assert_eq!(
                Digits::new(number).as_bytes(),
                number.to_string().as_bytes()
            );
        }
    }
}
