use std::ops::Range;

use memchr::memmem;

use super::head::{Digits, RequestHead, TOKEN, Version, plain_line, plain_status};
use super::name;

const LONGEST: usize = 4096;

const MOST_GAPS: usize = 5;

const PART_END: u8 = b'\r';

#[derive(Debug)]
pub struct Pattern {
    text: Box<[u8]>,
    split: usize,
    gaps: Vec<Gap>,
}

#[derive(Debug)]
struct Gap {
    received: Range<usize>,
    sent: Range<usize>,
}

impl Pattern {
    pub fn new(head: &RequestHead, sent: &[u8]) -> Option<Self> {
        let (received, path) = head.received_path()?;
        let at = head.path_when_sent();
        let path = Gap {
            sent: at..at + path.len(),
            received: path,
        };
        let same = sent.get(path.sent.clone()) == Some(&received[path.received.clone()]);
        (same && head.is("GET") && received.len() + sent.len() <= LONGEST).then(|| Self {
            text: [received, sent].concat().into(),
            split: received.len(),
            gaps: vec![path],
        })
    }

    pub fn apply(&mut self, request: &[u8], out: &mut Vec<u8>, parts: &mut Vec<u8>) -> bool {
        loop {
            out.clear();
            parts.clear();
            match self.fill(request, out, parts) {
                Ok(()) => return true,
                Err(Some(at)) if self.open(at) => {}
                Err(_) => return false,
            }
        }
    }

    fn fill(
        &self,
        request: &[u8],
        out: &mut Vec<u8>,
        parts: &mut Vec<u8>,
    ) -> Result<(), Option<usize>> {
        let (received, sent) = self.text.split_at(self.split);
        let (mut rest, mut from, mut sent_from) = (request, 0, 0);
        let difference = |from: usize, rest: &[u8]| {
            let pairs = received[from..].iter().zip(rest);
            Some(from + pairs.take_while(|(a, b)| a == b).count())
        };
        for gap in &self.gaps {
            rest = rest
                .strip_prefix(&received[from..gap.received.start])
                .ok_or_else(|| difference(from, rest))?;
            let end = if from == 0 {
                path_end(rest)
            } else {
                value_end(rest)
            };
            let (part, after) = rest.split_at(end.ok_or(None)?);
            out.extend_from_slice(&sent[sent_from..gap.sent.start]);
            out.extend_from_slice(part);
            parts.extend_from_slice(part);
            parts.push(PART_END);
            (rest, from, sent_from) = (after, gap.received.end, gap.sent.end);
        }
        if *rest != received[from..] {
            return Err(difference(from, rest));
        }
        out.extend_from_slice(&sent[sent_from..]);
        Ok(())
    }

    fn open(&mut self, at: usize) -> bool {
        let gap = self.gap(at);
        let new = gap.is_some() && self.gaps.len() < MOST_GAPS;
        if let Some(gap) = gap.filter(|_| new) {
            let after = |other: &Gap| other.received.start > gap.received.start;
            let place = self.gaps.iter().position(after);
            self.gaps.insert(place.unwrap_or(self.gaps.len()), gap);
        }
        new
    }

    fn gap(&self, at: usize) -> Option<Gap> {
        let (received, sent) = self.text.split_at(self.split);
        let start = memmem::rfind(received.get(..at)?, b"\r\n")? + 2;
        let end = start + memmem::find(&received[start..], b"\r\n")?;
        let colon = start + memchr::memchr(b':', &received[start..end])?;
        let value = colon + 2..end;
        let line = &received[start - 2..end + 2];
        let found = memmem::find(sent, line)?;
        let usual = value.contains(&at) || at == end && value.start < end;
        let alone = memmem::rfind(sent, line) == Some(found);
        (usual && alone && name::bit(&received[start..colon]) == 0).then(|| {
            let sent = found + 2 + (value.start - start);
            Gap {
                sent: sent..sent + value.len(),
                received: value,
            }
        })
    }

    pub fn received(&self, parts: &[u8]) -> Vec<u8> {
        let received = &self.text[..self.split];
        let mut request = Vec::with_capacity(received.len() + parts.len());
        let mut from = 0;
        for (gap, part) in self.gaps.iter().zip(parts.split(|&b| b == PART_END)) {
            request.extend_from_slice(&received[from..gap.received.start]);
            request.extend_from_slice(part);
            from = gap.received.end;
        }
        request.extend_from_slice(&received[from..]);
        request
    }
}

fn path_end(rest: &[u8]) -> Option<usize> {
    let ends = |&b: &u8| b <= b' ' || b == b'#' || b == 0x7F;
    rest.starts_with(b"/").then(|| rest.iter().position(ends))?
}

fn value_end(rest: &[u8]) -> Option<usize> {
    let end = plain_line(rest, 0)?;
    (end > 0 && rest[0] != b' ' && rest[end - 1] != b' ').then_some(end)
}

/// The head of the last plain answer, as it came and as it went on. Servers repeat it, so an equal one is not parsed
/// again.
#[derive(Debug, Default)]
pub struct Answers {
    received: Vec<u8>,
    sent: Vec<u8>,
    body: usize,
    /// Where this proxy wrote the date.
    date: Option<usize>,
    pseudonym: String,
}

impl Answers {
    pub fn pass(
        &mut self,
        received: &[u8],
        pseudonym: &str,
        date: impl FnOnce() -> [u8; 29],
        out: &mut Vec<u8>,
    ) -> bool {
        let start = out.len();
        if self.repeats(received, pseudonym) {
            out.extend_from_slice(&self.sent);
            if let Some(at) = self.date {
                out[start + at..][..29].copy_from_slice(&date());
            }
            out.extend_from_slice(&received[self.received.len()..]);
            return true;
        }
        let mut written = None;
        let date = || {
            let date = date();
            written = Some(date);
            date
        };
        let Some(body) = write_answer(received, pseudonym, date, out) else {
            return false;
        };
        let (head, sent) = (received.len() - body, &out[start..out.len() - body]);
        if head + sent.len() <= LONGEST {
            self.received.clear();
            self.received.extend_from_slice(&received[..head]);
            self.sent.clear();
            self.sent.extend_from_slice(sent);
            self.body = body;
            self.date = written.and_then(|date| memmem::rfind(sent, &date));
            pseudonym.clone_into(&mut self.pseudonym);
        }
        true
    }

    fn repeats(&self, received: &[u8], pseudonym: &str) -> bool {
        received.len() == self.received.len() + self.body
            && !self.received.is_empty()
            && received.starts_with(&self.received)
            && pseudonym == self.pseudonym
    }
}

fn write_answer(
    received: &[u8],
    pseudonym: &str,
    date: impl FnOnce() -> [u8; 29],
    out: &mut Vec<u8>,
) -> Option<usize> {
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
    if !(200..600).contains(&status) || matches!(status, 204 | 304 | 407) {
        return None;
    }
    let mut length = None;
    let mut dated = false;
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
    Some(body.len())
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use proptest::prelude::*;
    use tokio_util::sync::CancellationToken;

    use std::cell::RefCell;
    use std::sync::atomic::AtomicUsize;

    use super::*;
    use crate::exchange::{Terms, response_head};
    use crate::http::body::{Framing, response_body};
    use crate::http::head::{REQUEST_HOP_BY_HOP, parse_request, parse_response};

    const DATE: [u8; 29] = *b"Sun, 06 Nov 1994 08:49:37 GMT";
    const LATER: [u8; 29] = *b"Sun, 06 Nov 1994 08:49:38 GMT";

    fn sent(request: &[u8]) -> Option<Vec<u8>> {
        let mut head = parse_request(&Bytes::copy_from_slice(request)).ok()?;
        if head.closes() {
            return None;
        }
        head.fields.remove_hop_by_hop(REQUEST_HOP_BY_HOP);
        head.fields.push(name::VIA, "1.1 me");
        Some(head.to_bytes(true))
    }

    fn repeats(pattern: &mut Pattern, request: &[u8]) -> bool {
        let (mut out, mut parts) = (Vec::new(), Vec::new());
        if !pattern.apply(request, &mut out, &mut parts) {
            return false;
        }
        let expected = sent(request).map(|sent| sent.escape_ascii().to_string());
        assert_eq!(Some(out.escape_ascii().to_string()), expected);
        assert_eq!(pattern.received(&parts), request);
        true
    }

    fn agrees(first: &[u8], request: &[u8]) -> bool {
        let head = parse_request(&Bytes::copy_from_slice(first)).unwrap();
        Pattern::new(&head, &sent(first).unwrap())
            .is_some_and(|mut pattern| repeats(&mut pattern, request))
    }

    #[test]
    fn a_pattern_takes_only_what_the_general_way_would_send() {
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

    #[test]
    fn values_without_a_rule_may_differ() {
        let request = |path: &str, lines: &str| {
            format!("GET http://a.test{path} HTTP/1.1\r\nHost: a.test\r\n{lines}\r\n")
        };
        for (first, second, taken) in [
            ("X: 1\r\n", "X: 22\r\n", true),
            ("X: 12\r\n", "X: 1\r\n", true),
            ("X: 1\r\nY: 1\r\n", "X: 2\r\nY: 2\r\n", true),
            (
                "A: 1\r\nB: 1\r\nC: 1\r\nD: 1\r\n",
                "A: 2\r\nB: 2\r\nC: 2\r\nD: 2\r\n",
                true,
            ),
            (
                "A: 1\r\nB: 1\r\nC: 1\r\nD: 1\r\nE: 1\r\n",
                "A: 2\r\nB: 2\r\nC: 2\r\nD: 2\r\nE: 2\r\n",
                false,
            ),
            ("X: 1\r\n", "X: 1\r\nY: 1\r\n", false),
            ("X: 1\r\nY: 1\r\n", "X: 1\r\n", false),
            ("X: 1\r\n", "X: \r\n", false),
            ("X: 1\r\n", "X:  1\r\n", false),
            ("X: 1\r\n", "X: 1 \r\n", false),
            ("X: 1\r\n", "X: 1\t\r\n", false),
            ("X: 1\r\n", "X: 1\r\n 2\r\n", false),
            ("X:1\r\n", "X:2\r\n", false),
            ("X: 1\r\n", "Y: 1\r\n", false),
            ("X: 1\r\nX: 1\r\n", "X: 1\r\nX: 2\r\n", false),
            ("Via: 1.1 a\r\n", "Via: 1.1 b\r\n", false),
            ("Connection: a\r\n", "Connection: b\r\n", false),
            ("Upgrade: a\r\n", "Upgrade: b\r\n", false),
            (
                "Proxy-Authorization: a\r\n",
                "Proxy-Authorization: b\r\n",
                false,
            ),
            ("X-Forwarded-For: a\r\n", "X-Forwarded-For: b\r\n", false),
            (
                "Connection: X\r\nX: 1\r\n",
                "Connection: X\r\nX: 2\r\n",
                false,
            ),
        ] {
            let (first, second) = (request("/1", first), request("/two", second));
            assert_eq!(
                agrees(first.as_bytes(), second.as_bytes()),
                taken,
                "{second}"
            );
        }
        assert!(!agrees(
            request("/", "").as_bytes(),
            b"GET http://a.test/ HTTP/1.1\r\nHost: b.test\r\n\r\n"
        ));
    }

    thread_local! {
        static KNOWN: RefCell<Answers> = RefCell::default();
    }

    fn same_answer(received: &[u8]) -> bool {
        let pass = |answers: &mut Answers, name: &str, date| {
            let mut out = b"before".to_vec();
            answers
                .pass(received, name, || date, &mut out)
                .then_some(out)
        };
        let mut answers = Answers::default();
        let first = pass(&mut answers, "me", DATE);
        // One that knows the answers before this one writes the same.
        assert_eq!(
            first,
            KNOWN.with_borrow_mut(|known| pass(known, "me", DATE))
        );
        let Some(mut out) = first else {
            return false;
        };
        assert!(answers.repeats(received, "me"));
        for (name, date) in [("me", DATE), ("me", LATER), ("you", LATER)] {
            let new = pass(&mut Answers::default(), name, date);
            assert_eq!(pass(&mut answers, name, date), new);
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
            waiting: &AtomicUsize::new(0),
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
            "HTTP/1.1 200 OK\r\nExpires: Sun, 06 Nov 1994 08:49:37 GMT\r\nContent-Length: 2\r\n\r\nhi",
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
        fn random_requests_are_sent_as_the_general_way_does(
            names in proptest::collection::vec(proptest::sample::select(vec![
                "X", "x", "Y", "Cookie", "X-Trace-Id", "Via", "Connection", "TE", "Host", "Keep-Alive",
            ]), 0..7),
            values in proptest::collection::vec(proptest::collection::vec(proptest::sample::select(vec![
                "1", "1", "1", "2", "12", "X", "Y: 1", "\u{e9}", "a b", " ", "", "close", "1\r\nX: 1",
            ]), 7), 1..6),
        ) {
            let mut pattern = None;
            for (n, values) in values.iter().enumerate() {
                let lines = names.iter().zip(values).map(|(name, value)| format!("{name}: {value}\r\n"));
                let request = format!("GET http://a.test/{n} HTTP/1.1\r\n{}\r\n", lines.collect::<String>());
                let request = request.as_bytes();
                if !pattern.as_mut().is_some_and(|pattern| repeats(pattern, request))
                    && let Some(sent) = sent(request)
                {
                    let head = parse_request(&Bytes::copy_from_slice(request)).unwrap();
                    pattern = Pattern::new(&head, &sent);
                }
            }
        }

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
