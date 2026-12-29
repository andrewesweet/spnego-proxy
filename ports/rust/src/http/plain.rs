//! The usual request and the usual answer, for connections that carry many of them.
//!
//! This is for speed only, like [`super::head::Outline`]. The general way decides what to make of a
//! request. [`Pattern`] repeats the result for a request that differs from it only in the path.
//! [`answer`] writes what the general way would write, and leaves everything unusual to it.

use std::ops::Range;

use super::head::{Digits, RequestHead, TOKEN, Version, plain_line, plain_status};
use super::name;

/// Longer heads are rare, and each connection keeps one.
const LONGEST: usize = 4096;

/// A request without a body, as it came and as it was sent on.
#[derive(Debug)]
pub struct Pattern {
    /// The received head without its path, and then the same of the sent one.
    text: Box<[u8]>,
    /// Where the path of the received head was, where the sent head begins, and where its path was.
    cuts: [usize; 3],
}

impl Pattern {
    /// `sent` is what `head` became for the upstream proxy.
    pub fn new(head: &RequestHead, sent: &[u8]) -> Option<Self> {
        let (before, path, after) = head.around_path()?;
        // Both have the path after the first authority.
        let at = head.path_when_sent();
        let (start, rest) = sent.split_at_checked(at)?;
        let end = rest.strip_prefix(path)?;
        let cuts = [
            before.len(),
            before.len() + after.len(),
            before.len() + after.len() + start.len(),
        ];
        (head.is("GET") && before.len() + after.len() + sent.len() <= LONGEST).then(|| Self {
            text: [before, after, start, end].concat().into(),
            cuts,
        })
    }

    /// Writes what to send for `request`, and returns where its path is. `None` if the request
    /// differs in anything but the path, or is not the only thing in there.
    pub fn apply(&self, request: &[u8], out: &mut Vec<u8>) -> Option<Range<usize>> {
        let [cut, middle, sent_cut] = self.cuts;
        let rest = request.strip_prefix(&self.text[..cut])?;
        if rest.first() != Some(&b'/') {
            return None;
        }
        // The rules of the general way: no control character, no space and no fragment.
        let end = rest
            .iter()
            .position(|&b| b <= b' ' || b == b'#' || b == 0x7F)?;
        let (path, after) = rest.split_at(end);
        if *after != self.text[cut..middle] {
            return None;
        }
        for part in [&self.text[middle..sent_cut], path, &self.text[sent_cut..]] {
            out.extend_from_slice(part);
        }
        Some(cut..cut + end)
    }

    /// The request with this path, as it came.
    pub fn received(&self, path: &[u8]) -> Vec<u8> {
        let [cut, middle, _] = self.cuts;
        [&self.text[..cut], path, &self.text[cut..middle]].concat()
    }
}

/// Writes the answer to a `GET` for the client, if `received` holds all of it, nothing else, and
/// both connections go on. `date` tells the time for an answer without one.
///
/// Returns whether it did. If not, `out` may hold a part of it.
pub fn answer(
    received: &[u8],
    pseudonym: &str,
    date: impl FnOnce() -> [u8; 29],
    out: &mut Vec<u8>,
) -> bool {
    write_answer(received, pseudonym, date, out).is_some()
}

fn write_answer(
    received: &[u8],
    pseudonym: &str,
    date: impl FnOnce() -> [u8; 29],
    out: &mut Vec<u8>,
) -> Option<()> {
    /// They end here, whatever they say.
    const DROPPED: u32 = name::KEEP_ALIVE.bit
        | name::PROXY_CONNECTION.bit
        | name::TE.bit
        | name::TRAILER.bit
        | name::UPGRADE.bit
        | name::PROXY_AUTHENTICATE.bit
        | name::PROXY_AUTHENTICATION_INFO.bit;
    const RULED: u32 = DROPPED
        | name::CONNECTION.bit
        | name::CONTENT_LENGTH.bit
        | name::DATE.bit
        | name::TRANSFER_ENCODING.bit;

    let first = plain_line(received, 0)?;
    let (Version::Http11, status) = plain_status(&received[..first])? else {
        return None;
    };
    // Interim answers, those without a body, and a refusal of this proxy's own login.
    if !(200..600).contains(&status) || matches!(status, 204 | 304 | 407) {
        return None;
    }
    let mut length = None;
    let mut dated = false;
    // Lines that follow each other go out together. This is where the next group begins.
    let mut group = 0;
    let mut at = first + 2;
    while !received.get(at..)?.starts_with(b"\r\n") {
        let mut colon = at;
        while TOKEN[usize::from(*received.get(colon)?)] {
            colon += 1;
        }
        let start = colon + 2;
        let usual = colon > at
            && received[colon..].starts_with(b": ")
            && received.get(start).is_some_and(|&b| b > b' ');
        let end = if usual {
            plain_line(received, start)?
        } else {
            return None;
        };
        let value = &received[start..end];
        if value.ends_with(b" ") {
            return None;
        }
        let bit = name::bit(&received[at..colon]);
        if bit & RULED != 0 {
            if bit == name::DATE.bit {
                dated = true;
            } else {
                if bit == name::CONTENT_LENGTH.bit {
                    if length.is_some() || value.len() > 9 {
                        return None;
                    }
                    length = Some(value.iter().try_fold(0, |n, &b| {
                        b.is_ascii_digit().then(|| 10 * n + usize::from(b - b'0'))
                    })?);
                } else if bit & DROPPED == 0
                    && !(bit == name::CONNECTION.bit && value.eq_ignore_ascii_case(b"keep-alive"))
                {
                    return None;
                }
                out.extend_from_slice(&received[group..at]);
                group = end + 2;
            }
        }
        at = end + 2;
    }
    let body = &received[at + 2..];
    if length? != body.len() {
        return None;
    }
    out.extend_from_slice(&received[group..at]);
    for part in [b"Via: 1.1 ", pseudonym.as_bytes(), b"\r\n"] {
        out.extend_from_slice(part);
    }
    if !dated {
        for part in [&b"Date: "[..], &date(), b"\r\n"] {
            out.extend_from_slice(part);
        }
    }
    let length = Digits::new(body.len() as u64);
    for part in [b"Content-Length: ", length.as_bytes(), b"\r\n\r\n", body] {
        out.extend_from_slice(part);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use proptest::prelude::*;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::exchange::{Terms, response_head};
    use crate::http::body::{Framing, response_body};
    use crate::http::head::{REQUEST_HOP_BY_HOP, parse_request, parse_response};

    const DATE: [u8; 29] = *b"Sun, 06 Nov 1994 08:49:37 GMT";

    /// What the general way sends for a request that brings no body, or `None` if it refuses it or
    /// ends the connection.
    fn sent(request: &[u8]) -> Option<Vec<u8>> {
        let mut head = parse_request(&Bytes::copy_from_slice(request)).ok()?;
        if head.closes() {
            return None;
        }
        head.fields.remove_hop_by_hop(REQUEST_HOP_BY_HOP);
        head.fields.push(name::VIA, "1.1 me");
        Some(head.to_bytes(true))
    }

    /// Checks `request` against the pattern of `first`. Returns whether the pattern took it.
    fn agrees(first: &[u8], request: &[u8]) -> bool {
        let head = parse_request(&Bytes::copy_from_slice(first)).unwrap();
        let Some(pattern) = Pattern::new(&head, &sent(first).unwrap()) else {
            return false;
        };
        let mut out = Vec::new();
        let Some(path) = pattern.apply(request, &mut out) else {
            return false;
        };
        let text = request.escape_ascii();
        assert_eq!(sent(request).as_ref(), Some(&out), "{text}");
        assert_eq!(pattern.received(&request[path]), request, "{text}");
        true
    }

    #[test]
    fn a_pattern_takes_only_what_differs_in_the_path() {
        for first in [
            "GET http://a.test/one HTTP/1.1\r\nHost: a.test\r\nAccept: */*\r\n\r\n",
            "GET /one?q HTTP/1.1\r\nX: /one?q\r\nHost: a.test:80\r\nTE: x\r\n\r\n",
            "GET HTTP://A.test:080/ HTTP/1.1\r\nHost:\r\nConnection: a, X\r\nA: 1\r\nX: 2\r\n\r\n",
        ] {
            let first = first.as_bytes();
            assert!(agrees(first, first));
            let mut taken = 0;
            for at in 0..first.len() {
                assert!(!agrees(first, &first[..at]));
                for octet in 0..=255 {
                    let mut request = first.to_vec();
                    request[at] = octet;
                    taken += usize::from(agrees(first, &request));
                    request = first.to_vec();
                    request.insert(at, octet);
                    taken += usize::from(agrees(first, &request));
                }
            }
            assert!(taken > 256, "{taken}");
            assert!(!agrees(first, &[first, first].concat()));
        }
        for first in [
            "HEAD /one HTTP/1.1\r\nHost: a.test\r\n\r\n",
            "OPTIONS * HTTP/1.1\r\nHost: a.test\r\n\r\n",
            "GET http://a.test HTTP/1.1\r\nHost: a.test\r\n\r\n",
            "GET http://a.test?q HTTP/1.1\r\nHost: a.test\r\n\r\n",
            "GET http://me@a.test/ HTTP/1.1\r\nHost: a.test\r\n\r\n",
        ] {
            assert!(!agrees(first.as_bytes(), first.as_bytes()), "{first}");
        }
    }

    /// Checks an answer against the general way. Returns whether the short way took it.
    fn same_answer(received: &[u8]) -> bool {
        let mut out = b"before".to_vec();
        if !answer(received, "me", || DATE, &mut out) {
            return false;
        }
        let text = received.escape_ascii();
        let end = memchr::memmem::find(received, b"\r\n\r\n").unwrap() + 4;
        let (head, rest) = received.split_at(end);
        let mut head = parse_response(&Bytes::copy_from_slice(head)).expect("a good head");
        let body = response_body(&head, b"GET").expect("a good body");
        assert_eq!(body.framing, Framing::Length(rest.len() as u64), "{text}");
        assert!(!body.suspect && !head.closes(), "{text}");
        assert!(!head.is_interim() && head.status != 407, "{text}");
        if !head.fields.contains(name::DATE) {
            // The general way adds it in the same place, but with the time of now.
            assert!(out.windows(DATE.len()).any(|part| part == DATE), "{text}");
            head.fields.push_parts(name::VIA, &[b"1.1 me"]);
            head.fields.push_parts(name::DATE, &[&DATE]);
            let via = b"Via: 1.1 me\r\n";
            let at = memchr::memmem::rfind(&out, via).unwrap();
            out.drain(at..at + via.len());
            let date = memchr::memmem::rfind(&out, b"Date: ").unwrap();
            let line = [&b"Via: 1.1 me\r\nDate: "[..], &DATE, b"\r\nVia: 1.1 me\r\n"].concat();
            out.splice(date..date + 6 + DATE.len() + 2, line);
        }
        let mut expected = b"before".to_vec();
        let terms = Terms {
            method: b"GET",
            client: Version::Http11,
            expects_continue: false,
            closing: false,
            authenticated: true,
            pseudonym: "me",
            response_timeout: None,
            shutdown: &CancellationToken::new(),
        };
        response_head(head, Some(&body), false, &terms, &mut expected);
        expected.extend_from_slice(rest);
        assert_eq!(
            out.escape_ascii().to_string(),
            expected.escape_ascii().to_string()
        );
        true
    }

    #[test]
    fn an_answer_is_the_same_as_the_general_way_writes_it() {
        for received in [
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nDate: x\r\nVia: 1.0 a\r\n\r\nhi",
            "HTTP/1.1 404 \r\nX: 1\r\nContent-Length: 0\r\nY: 2\r\nConnection: Keep-Alive\r\n\r\n",
            "HTTP/1.1 200 OK\r\nKeep-Alive: timeout=5\r\nX: 1\r\nContent-Length: 002\r\n\r\nhi",
        ] {
            let received = received.as_bytes();
            assert!(same_answer(received));
            let mut taken = 0;
            for at in 0..received.len() {
                assert!(!same_answer(&received[..at]));
                for octet in 0..=255 {
                    let mut other = received.to_vec();
                    other[at] = octet;
                    taken += usize::from(same_answer(&other));
                    other = received.to_vec();
                    other.insert(at, octet);
                    taken += usize::from(same_answer(&other));
                }
            }
            assert!(taken > 256, "{taken}");
        }
    }

    #[test]
    fn an_unusual_answer_goes_the_general_way() {
        for received in [
            "HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 204 No\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 304 Not\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 407 Login\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.0 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: x\r\nX: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nhi",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\n\r\n",
            "",
        ] {
            assert!(!same_answer(received.as_bytes()), "{received}");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(4096))]
        #[test]
        fn random_answers_are_the_same_as_the_general_way_writes_them(
            status in proptest::sample::select(vec!["200 OK", "200 ", "200", "500 a b", "407 x", "099 x"]),
            lines in proptest::collection::vec(proptest::sample::select(vec![
                "Content-Length: 2", "Content-Length: 2", "Content-Length: 2", "content-length: 02",
                "Content-Length: +2", "Content-Length: 2, 2", "Date: now", "DATE: now", "X: 1", "Y: a b",
                "Via: 1.1 a", "Trailer: x", "TE: x", "Upgrade: h2c", "Proxy-Authenticate: Basic",
                "Proxy-Connection: keep-alive", "Proxy-Authentication-Info: x", "Keep-Alive: 5",
                "Connection: keep-alive", "Connection: X", "Connection: close", "X:", "X:1", "X: 1 ", "X : 1",
                "Transfer-Encoding: chunked", " folded", "Proxy-Status: a", "Set-Cookie: a=b",
            ]), 0..9),
        ) {
            same_answer(format!("HTTP/1.1 {status}\r\n{}\r\n\r\nhi", lines.join("\r\n")).as_bytes());
        }
    }
}
