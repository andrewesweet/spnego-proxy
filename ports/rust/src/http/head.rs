//! Request and response heads.
//!
//! Requests are held to a strict grammar, because a request two parsers read differently can be
//! smuggled past this one. Responses get the two repairs RFC 9112 asks a proxy for: whitespace
//! before a colon is removed and folded lines are joined.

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Field {
    pub name: Bytes,
    pub value: Bytes,
}

/// The header fields of a message, in the order and spelling they arrived in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fields(Vec<Field>);

impl Fields {
    /// Parses a trailer section: field lines and the empty line that ends them.
    pub fn parse(section: &Bytes) -> Option<Self> {
        let mut slots = header_slots(section);
        match httparse::parse_headers(section, &mut slots) {
            Ok(httparse::Status::Complete((n, parsed))) if n == section.len() => {
                Some(fields(section, parsed))
            }
            _ => None,
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = &Field> {
        self.0.iter()
    }

    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> {
        self.0
            .iter()
            .filter(move |field| field.name.eq_ignore_ascii_case(name.as_bytes()))
            .map(|field| &*field.value)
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

    pub fn push(&mut self, name: &'static str, value: impl Into<Bytes>) {
        self.0.push(Field {
            name: Bytes::from_static(name.as_bytes()),
            value: value.into(),
        });
    }

    /// Replaces every line of a field with one.
    pub fn set(&mut self, name: &'static str, value: impl Into<Bytes>) {
        self.remove(name);
        self.push(name, value);
    }

    pub fn remove(&mut self, name: &str) {
        self.0
            .retain(|field| !field.name.eq_ignore_ascii_case(name.as_bytes()));
    }

    /// Removes what is meant for this connection only: `Connection`, every field it names, and
    /// the fields in `also`.
    pub fn remove_hop_by_hop(&mut self, also: &[&str]) {
        let named: Vec<Bytes> = self
            .list("Connection")
            .map(Bytes::copy_from_slice)
            .collect();
        self.0.retain(|field| {
            let is = |name: &[u8]| field.name.eq_ignore_ascii_case(name);
            !is(b"Connection")
                && !named.iter().any(|name| is(name))
                && !also.iter().any(|name| is(name.as_bytes()))
        });
    }

    /// Writes every field as a header line.
    pub fn write_to(&self, out: &mut Vec<u8>) {
        for field in &self.0 {
            out.extend_from_slice(&field.name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(&field.value);
            out.extend_from_slice(b"\r\n");
        }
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
    Resource { scheme: String, path: Bytes },
}

#[derive(Clone, Debug)]
pub struct RequestHead {
    pub method: Bytes,
    pub target: Target,
    /// The server named by the request target, or by Host when the target names none.
    pub authority: Authority,
    pub version: Version,
    pub fields: Fields,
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
        let mut out = Vec::with_capacity(512);
        out.extend_from_slice(&self.method);
        out.push(b' ');
        match &self.target {
            Target::Tunnel => out.extend_from_slice(authority),
            Target::Resource { scheme, path } if for_proxy => {
                for part in [scheme.as_bytes(), b"://", authority, path] {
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
    /// An interim response is followed by another. 101 is not: it ends the HTTP exchange.
    pub fn is_interim(&self) -> bool {
        (100..200).contains(&self.status) && self.status != 101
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
    while let Some(lf) = buf[at..].iter().position(|&b| b == b'\n').map(|n| at + n) {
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

fn header_slots(head: &[u8]) -> Vec<httparse::Header<'_>> {
    let lines = head.iter().filter(|&&b| b == b'\n').count();
    vec![httparse::EMPTY_HEADER; lines]
}

/// Copies parsed fields out as views into `head`, joining folded lines.
fn fields(head: &Bytes, parsed: &[httparse::Header<'_>]) -> Fields {
    Fields(
        parsed
            .iter()
            .map(|field| {
                let value = field.value.trim_ascii();
                Field {
                    name: head.slice_ref(field.name.as_bytes()),
                    value: if value.contains(&b'\n') {
                        unfold(value)
                    } else {
                        head.slice_ref(value)
                    },
                }
            })
            .collect(),
    )
}

fn unfold(value: &[u8]) -> Bytes {
    value
        .split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(&b' ')
        .into()
}

pub fn parse_request(head: &Bytes) -> Result<RequestHead, RequestError> {
    let mut slots = header_slots(head);
    let mut parsed = httparse::Request::new(&mut slots);
    match parsed.parse(head) {
        Ok(httparse::Status::Complete(n)) if n == head.len() => {}
        Ok(_) => return Err(RequestError::Syntax(httparse::Error::NewLine)),
        Err(error) => return Err(RequestError::Syntax(error)),
    }
    let method = parsed.method.unwrap_or_default();
    let version = Version::from_minor(parsed.version);
    let raw_target = parsed.path.unwrap_or_default();
    let fields = fields(head, parsed.headers);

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

    let (target, authority) = parse_target(head, method, raw_target, host)?;
    Ok(RequestHead {
        method: head.slice_ref(method.as_bytes()),
        target,
        authority,
        version,
        fields,
    })
}

fn parse_target(
    head: &Bytes,
    method: &str,
    raw: &str,
    host: Option<&str>,
) -> Result<(Target, Authority), RequestError> {
    if method == "CONNECT" {
        let authority = Authority::parse(raw).ok_or(RequestError::Target)?;
        return match authority.port {
            Some(_) => Ok((Target::Tunnel, authority)),
            None => Err(RequestError::PortlessConnect),
        };
    }
    // Visible ASCII only, and no fragment: neither may appear in a request target.
    if !raw.bytes().all(|b| b.is_ascii_graphic() && b != b'#') {
        return Err(RequestError::Target);
    }
    if raw == "*" || raw.starts_with('/') {
        let path = match (raw, method) {
            ("*", "OPTIONS") => Bytes::new(),
            ("*", _) => return Err(RequestError::Target),
            _ => head.slice_ref(raw.as_bytes()),
        };
        let authority = host.and_then(Authority::parse).ok_or(RequestError::Host)?;
        let scheme = "http".to_owned();
        return Ok((Target::Resource { scheme, path }, authority));
    }

    let (scheme, rest) = raw.split_once("://").ok_or(RequestError::Target)?;
    let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b));
    if !scheme_ok {
        return Err(RequestError::Target);
    }
    let (authority, path) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
    let path = if path.starts_with('/') || (path.is_empty() && method == "OPTIONS") {
        head.slice_ref(path.as_bytes())
    } else {
        Bytes::from(format!("/{path}"))
    };
    let scheme = scheme.to_ascii_lowercase();
    let authority = Authority::parse(authority).ok_or(RequestError::Target)?;
    Ok((Target::Resource { scheme, path }, authority))
}

pub fn parse_response(head: &Bytes) -> Result<ResponseHead, ResponseError> {
    // httparse skips empty lines, which only a client may send first.
    if !head.starts_with(b"HTTP/") {
        return Err(ResponseError::Syntax(httparse::Error::Version));
    }
    let mut slots = header_slots(head);
    let mut parsed = httparse::Response::new(&mut slots);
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
