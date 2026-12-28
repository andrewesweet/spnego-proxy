//! Where a message body ends, and the decoding of chunked bodies.

use bytes::{Buf, Bytes, BytesMut};

use super::head::{Fields, RequestHead, ResponseHead, Version, find_end};
use super::name;

/// How the end of a body is found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    None,
    Length(u64),
    Chunked,
    /// The body ends when the sender closes the connection. Only responses can use this.
    UntilClose,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FramingError {
    #[error("invalid Content-Length")]
    ContentLength,
    #[error("unsupported Transfer-Encoding")]
    TransferEncoding,
    #[error("both Transfer-Encoding and Content-Length")]
    Both,
}

/// The one length that all `Content-Length` values agree on.
pub(crate) fn content_length(fields: &Fields) -> Result<Option<u64>, FramingError> {
    let mut length = None;
    for value in fields.get_all(name::CONTENT_LENGTH) {
        for member in value.split(|&b| b == b',').map(<[u8]>::trim_ascii) {
            if member.is_empty() || !member.iter().all(u8::is_ascii_digit) {
                return Err(FramingError::ContentLength);
            }
            let parsed = std::str::from_utf8(member)
                .ok()
                .and_then(|digits| digits.parse::<u64>().ok())
                .ok_or(FramingError::ContentLength)?;
            if length.is_some_and(|known| known != parsed) {
                return Err(FramingError::ContentLength);
            }
            length = Some(parsed);
        }
    }
    Ok(length)
}

/// Whether the body is chunked. `chunked` alone is the only coding understood here.
fn is_chunked(fields: &Fields, version: Version) -> Result<bool, FramingError> {
    if !fields.contains(name::TRANSFER_ENCODING) {
        return Ok(false);
    }
    let mut codings = fields.list(name::TRANSFER_ENCODING);
    let only_chunked = codings
        .next()
        .is_some_and(|coding| coding.eq_ignore_ascii_case(b"chunked"))
        && codings.next().is_none();
    // HTTP/1.0 has no transfer codings, so a message that has one cannot be trusted.
    if only_chunked && version == Version::Http11 {
        Ok(true)
    } else {
        Err(FramingError::TransferEncoding)
    }
}

pub fn request_framing(head: &RequestHead) -> Result<Framing, FramingError> {
    let chunked = is_chunked(&head.fields, head.version)?;
    let length = content_length(&head.fields)?;
    if head.is_connect() {
        let mut values = head.fields.get_all(name::CONTENT_LENGTH);
        if chunked
            || length.is_some_and(|n| n != 0)
            || values.next().is_some_and(|v| v.contains(&b','))
            || values.next().is_some()
        {
            return Err(FramingError::ContentLength);
        }
    }
    match (chunked, length) {
        // RFC 9112 §6.1 allows a proxy to refuse this, which leaves no room for a disagreement
        // with the next server about where the request ends.
        (true, Some(_)) => Err(FramingError::Both),
        (true, None) => Ok(Framing::Chunked),
        (false, Some(length)) => Ok(Framing::Length(length)),
        (false, None) => Ok(Framing::None),
    }
}

/// What the fields of a final response say about its body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseBody {
    pub framing: Framing,
    /// The declared length, which an answer to HEAD has without a body.
    pub length: Option<u64>,
    pub chunked: bool,
    /// The sender gave two framings, or one that its version does not have (RFC 9112 §6.1), so
    /// nothing after this message can be trusted.
    pub suspect: bool,
}

pub fn response_body(head: &ResponseHead, method: &[u8]) -> Result<ResponseBody, FramingError> {
    let suspect = head.fields.contains(name::TRANSFER_ENCODING)
        && (head.fields.contains(name::CONTENT_LENGTH) || head.version == Version::Http10);
    if matches!(head.status, 100..200 | 204) {
        // These have no body, whatever their fields say.
        return Ok(ResponseBody {
            framing: Framing::None,
            length: None,
            chunked: false,
            suspect,
        });
    }
    let bodiless = method == b"HEAD" || head.status == 304;
    let chunked = match is_chunked(&head.fields, head.version) {
        // No body follows, so a coding that is not understood does no harm. It is not passed on.
        Err(_) if bodiless => false,
        chunked => chunked?,
    };
    // Transfer-Encoding overrides Content-Length, so then its value does not matter.
    let length = if head.fields.contains(name::TRANSFER_ENCODING) {
        None
    } else {
        content_length(&head.fields)?
    };
    let framing = match length {
        _ if bodiless => Framing::None,
        _ if chunked => Framing::Chunked,
        Some(length) => Framing::Length(length),
        None => Framing::UntilClose,
    };
    Ok(ResponseBody {
        framing,
        length,
        chunked,
        suspect,
    })
}

/// The longest chunk-size line, extensions included.
const MAX_SIZE_LINE: usize = 4096;
/// The largest trailer section.
const MAX_TRAILERS: usize = 64 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("malformed chunked body")]
pub struct Malformed;

/// One step of decoding a body.
#[derive(Debug, PartialEq, Eq)]
pub enum Piece {
    Data(BytesMut),
    /// The end of the body, with the trailer fields of a chunked one.
    End(Fields),
    /// The buffer holds nothing complete: read more.
    Starved,
}

/// Takes a body apart as its bytes arrive.
#[derive(Debug)]
pub struct Decoder(State);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// This many bytes of a body with a known length are left.
    Length(u64),
    UntilClose,
    ChunkSize,
    ChunkData(u64),
    ChunkEnd,
    Trailers,
    Done,
}

impl Decoder {
    /// How many bytes are left of a body that needs no decoding.
    pub fn plain(&self) -> Option<u64> {
        match self.0 {
            State::Length(left) => Some(left),
            State::UntilClose => Some(u64::MAX),
            _ => None,
        }
    }

    /// Takes note of plain bytes that did not come through the buffer.
    pub fn passed(&mut self, count: u64) {
        if let State::Length(left) = &mut self.0 {
            *left = left.saturating_sub(count);
        }
    }

    pub fn new(framing: Framing) -> Self {
        Self(match framing {
            Framing::None => State::Length(0),
            Framing::Length(length) => State::Length(length),
            Framing::Chunked => State::ChunkSize,
            Framing::UntilClose => State::UntilClose,
        })
    }

    /// Whether the sender closing now ends the body rather than cutting it short.
    pub fn close_is_end(&self) -> bool {
        self.0 == State::UntilClose
    }

    pub fn next(&mut self, buf: &mut BytesMut) -> Result<Piece, Malformed> {
        loop {
            match self.0 {
                State::Length(0) => {
                    self.0 = State::Done;
                    return Ok(Piece::End(Fields::default()));
                }
                State::Done => return Ok(Piece::End(Fields::default())),
                _ if buf.is_empty() => return Ok(Piece::Starved),
                State::UntilClose => return Ok(Piece::Data(buf.split())),
                State::Length(left) => {
                    let data = take(buf, left);
                    self.0 = State::Length(left - data.len() as u64);
                    return Ok(Piece::Data(data));
                }
                State::ChunkSize => {
                    let Some(size) = take_size_line(buf)? else {
                        return Ok(Piece::Starved);
                    };
                    self.0 = if size == 0 {
                        State::Trailers
                    } else {
                        State::ChunkData(size)
                    };
                }
                State::ChunkData(left) => {
                    let data = take(buf, left);
                    let left = left - data.len() as u64;
                    self.0 = if left == 0 {
                        State::ChunkEnd
                    } else {
                        State::ChunkData(left)
                    };
                    return Ok(Piece::Data(data));
                }
                State::ChunkEnd => {
                    let seen = buf.len().min(2);
                    if buf[..seen] != b"\r\n"[..seen] {
                        return Err(Malformed);
                    }
                    if seen < 2 {
                        return Ok(Piece::Starved);
                    }
                    buf.advance(2);
                    self.0 = State::ChunkSize;
                }
                State::Trailers => {
                    let Some(fields) = take_trailers(buf)? else {
                        return Ok(Piece::Starved);
                    };
                    self.0 = State::Done;
                    return Ok(Piece::End(fields));
                }
            }
        }
    }
}

/// Takes up to `limit` bytes off the front of `buf`.
fn take(buf: &mut BytesMut, limit: u64) -> BytesMut {
    let available = usize::try_from(limit).map_or(buf.len(), |limit| limit.min(buf.len()));
    buf.split_to(available)
}

/// Takes one `<hex>[;extension]CRLF` line. Extensions are dropped.
fn take_size_line(buf: &mut BytesMut) -> Result<Option<u64>, Malformed> {
    let window = &buf[..buf.len().min(MAX_SIZE_LINE)];
    let Some(lf) = window.iter().position(|&b| b == b'\n') else {
        return if window.len() == MAX_SIZE_LINE {
            Err(Malformed)
        } else {
            Ok(None)
        };
    };
    let line = window[..lf].strip_suffix(b"\r").ok_or(Malformed)?;
    if line.iter().any(|&b| b.is_ascii_control() && b != b'\t') {
        return Err(Malformed);
    }
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    let extension = line[digits..].trim_ascii_start();
    if digits == 0 || digits > 16 || !(line.len() == digits || extension.starts_with(b";")) {
        return Err(Malformed);
    }
    let size = std::str::from_utf8(&line[..digits])
        .ok()
        .and_then(|digits| u64::from_str_radix(digits, 16).ok())
        .ok_or(Malformed)?;
    buf.advance(lf + 1);
    Ok(Some(size))
}

/// Takes the trailer section with its closing empty line.
fn take_trailers(buf: &mut BytesMut) -> Result<Option<Fields>, Malformed> {
    if buf.starts_with(b"\r\n") {
        buf.advance(2);
        return Ok(Some(Fields::default()));
    }
    let end = find_end(buf, 0).map_err(|_| Malformed)?;
    if end.unwrap_or(buf.len()) > MAX_TRAILERS {
        return Err(Malformed);
    }
    let Some(end) = end else {
        return Ok(None);
    };
    let section: Bytes = buf.split_to(end).freeze();
    Fields::parse(&section).map(Some).ok_or(Malformed)
}

/// Whether a trailer field may be passed on. Fields that control framing, routing or
/// authentication may not arrive after the body (RFC 9110 §6.5.1).
pub fn may_trail(name: &[u8]) -> bool {
    const FORBIDDEN: &[&str] = &[
        "Transfer-Encoding",
        "Content-Length",
        "Content-Encoding",
        "Content-Type",
        "Content-Range",
        "Trailer",
        "Host",
        "Connection",
        "Keep-Alive",
        "Proxy-Connection",
        "TE",
        "Upgrade",
        "Via",
        "Authorization",
        "Proxy-Authorization",
        "Proxy-Authenticate",
        "Proxy-Authentication-Info",
        "WWW-Authenticate",
        "Set-Cookie",
        "Cache-Control",
    ];
    !FORBIDDEN
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden.as_bytes()))
}
