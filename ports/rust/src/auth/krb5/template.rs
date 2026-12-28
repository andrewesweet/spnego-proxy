//! A token made from the parts that all tokens of a ticket share.
//!
//! `libkrb5` encodes the ticket and the authenticator anew for every token, and derives the same
//! keys from the session key each time. Here it makes the first token. The others repeat its
//! fixed parts and get their own time, subkey, sequence number and encryption. The library still
//! does the encryption, so every encryption type works.
//!
//! The structures are those of RFC 4120 §5.5.1.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use super::{der, first_token};

const INTEGER: u8 = 0x02;
const OCTETS: u8 = 0x04;
const TIME: u8 = 0x18;
const SEQUENCE: u8 = 0x30;
const AP_REQ: u8 = 0x6e;
const AUTHENTICATOR: u8 = 0x62;

/// What is new in each authenticator.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Fresh<'a> {
    pub second: u32,
    pub micros: u32,
    pub subkey_type: u32,
    pub subkey: &'a [u8],
    pub sequence: u32,
}

/// The parts of a ticket's tokens that stay the same.
pub(super) struct Template {
    /// The fields of the AP-REQ before the encrypted authenticator, which includes the ticket.
    request: Vec<u8>,
    encryption_type: Vec<u8>,
    /// The fields of the authenticator before the time: version, client and flags.
    authenticator: Vec<u8>,
    pub subkey_type: u32,
    /// The start of the last token. The next has the same one if it is as long.
    start: Option<Start>,
}

struct Start {
    encrypted_length: usize,
    /// All whole groups of three octets before the encrypted part.
    text: String,
    /// Up to two octets that remain.
    rest: Vec<u8>,
}

impl Template {
    /// Learns from an AP-REQ. `None` if it holds anything that this module would not write in
    /// exactly the same way.
    pub fn learn(
        request: &[u8],
        decrypt: impl FnOnce(&[u8]) -> Option<Zeroizing<Vec<u8>>>,
    ) -> Option<Self> {
        let [version, kind, options, ticket, encrypted] =
            fields(whole(whole(request, AP_REQ)?, SEQUENCE)?)?;
        let [encryption_type, cipher] = fields(whole(whole(encrypted, 0xa4)?, SEQUENCE)?)?;
        let cipher = whole(whole(cipher, 0xa2)?, OCTETS)?;
        let plain = decrypt(cipher)?;
        let [
            number,
            realm,
            client,
            flags,
            micros,
            second,
            subkey,
            sequence,
        ] = fields(whole(whole(&plain, AUTHENTICATOR)?, SEQUENCE)?)?;
        let [subkey_type, subkey] = fields(whole(whole(subkey, 0xa6)?, SEQUENCE)?)?;
        let fresh = Fresh {
            second: seconds(whole(whole(second, 0xa5)?, TIME)?)?,
            micros: number_in(micros, 0xa4)?,
            subkey_type: number_in(subkey_type, 0xa0)?,
            subkey: whole(whole(subkey, 0xa1)?, OCTETS)?,
            sequence: number_in(sequence, 0xa7)?,
        };
        let template = Self {
            request: [version, kind, options, ticket].concat(),
            encryption_type: encryption_type.to_vec(),
            authenticator: [number, realm, client, flags].concat(),
            subkey_type: fresh.subkey_type,
            start: None,
        };
        (*template.authenticator(&fresh) == *plain && template.request(cipher) == request)
            .then_some(template)
    }

    /// The authenticator, still to be encrypted.
    pub fn authenticator(&self, fresh: &Fresh) -> Zeroizing<Vec<u8>> {
        let subkey = Zeroizing::new(der(
            SEQUENCE,
            &[
                &der(0xa0, &[&integer(fresh.subkey_type)]),
                &Zeroizing::new(der(0xa1, &[&Zeroizing::new(der(OCTETS, &[fresh.subkey]))])),
            ],
        ));
        let content = Zeroizing::new(der(
            SEQUENCE,
            &[
                &self.authenticator,
                &der(0xa4, &[&integer(fresh.micros)]),
                &der(0xa5, &[&der(TIME, &[&calendar(fresh.second)])]),
                &Zeroizing::new(der(0xa6, &[&subkey])),
                &der(0xa7, &[&integer(fresh.sequence)]),
            ],
        ));
        Zeroizing::new(der(AUTHENTICATOR, &[&content]))
    }

    /// The AP-REQ around an encrypted authenticator.
    fn request(&self, cipher: &[u8]) -> Vec<u8> {
        let cipher = der(0xa2, &[&der(OCTETS, &[cipher])]);
        let encrypted = der(SEQUENCE, &[&self.encryption_type, &cipher]);
        let content = der(SEQUENCE, &[&self.request, &der(0xa4, &[&encrypted])]);
        der(AP_REQ, &[&content])
    }

    /// The whole token in base64.
    pub fn token(&mut self, cipher: &[u8]) -> String {
        let start = match self.start.take() {
            Some(start) if start.encrypted_length == cipher.len() => start,
            _ => {
                let token = first_token(&self.request(cipher));
                // Each length in it depends only on the length of the encrypted part, which
                // comes last.
                let fixed = &token[..token.len() - cipher.len()];
                let (groups, rest) = fixed.split_at(fixed.len() - fixed.len() % 3);
                Start {
                    encrypted_length: cipher.len(),
                    text: STANDARD.encode(groups),
                    rest: rest.to_vec(),
                }
            }
        };
        let end = [&start.rest, cipher].concat();
        let mut token = String::with_capacity(start.text.len() + end.len().div_ceil(3) * 4);
        token.push_str(&start.text);
        STANDARD.encode_string(end, &mut token);
        self.start = Some(start);
        token
    }
}

/// Splits one DER element off: its tag, its content and what follows it.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&[tag, length], mut rest) = input.split_first_chunk()?;
    let mut length = usize::from(length);
    if length >= 0x80 {
        let digits;
        (digits, rest) = rest.split_at_checked(length - 0x80)?;
        if digits.len() > 4 {
            return None;
        }
        length = digits.iter().fold(0, |n, &d| n << 8 | usize::from(d));
    }
    let (content, rest) = rest.split_at_checked(length)?;
    Some((tag, content, rest))
}

/// The content of the only element in the input.
fn whole(input: &[u8], tag: u8) -> Option<&[u8]> {
    match element(input)? {
        (found, content, []) if found == tag => Some(content),
        _ => None,
    }
}

/// Exactly `N` elements, each with its tag and length.
fn fields<const N: usize>(mut input: &[u8]) -> Option<[&[u8]; N]> {
    let mut out = [&[][..]; N];
    for field in &mut out {
        let (_, _, rest) = element(input)?;
        (*field, input) = input.split_at(input.len() - rest.len());
    }
    input.is_empty().then_some(out)
}

fn number_in(field: &[u8], tag: u8) -> Option<u32> {
    let digits = whole(whole(field, tag)?, INTEGER)?;
    let digits = digits.strip_prefix(&[0]).unwrap_or(digits);
    (digits.len() <= 4).then(|| digits.iter().fold(0, |n, &d| n << 8 | u32::from(d)))
}

fn integer(number: u32) -> Vec<u8> {
    // The first bit is the sign, so a number may need a fifth octet.
    let digits = u64::from(number).to_be_bytes();
    let unused = (number.leading_zeros() as usize + 31) / 8;
    der(INTEGER, &[&digits[unused..]])
}

/// The seconds since 1970 as `YYYYMMDDHHMMSSZ`.
fn calendar(second: u32) -> [u8; 15] {
    let time = jiff::Timestamp::from_second(second.into())
        .expect("a year before 2107")
        .to_zoned(jiff::tz::TimeZone::UTC)
        .datetime();
    let year = time.year().unsigned_abs();
    let pairs = [
        year / 100,
        year % 100,
        time.month().unsigned_abs().into(),
        time.day().unsigned_abs().into(),
        time.hour().unsigned_abs().into(),
        time.minute().unsigned_abs().into(),
        time.second().unsigned_abs().into(),
    ];
    let mut out = [b'Z'; 15];
    for (place, value) in out.as_chunks_mut().0.iter_mut().zip(pairs) {
        *place = [value / 10, value % 10].map(|d| b'0' + u8::try_from(d).expect("one digit"));
    }
    out
}

fn seconds(text: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(text).ok()?;
    let time = jiff::civil::DateTime::strptime("%Y%m%d%H%M%SZ", text).ok()?;
    let time = time.to_zoned(jiff::tz::TimeZone::UTC).ok()?;
    u32::try_from(time.timestamp().as_second()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_as_short_as_der_wants() {
        for (number, expected) in [
            (0, &[2, 1, 0][..]),
            (127, &[2, 1, 127]),
            (128, &[2, 2, 0, 128]),
            (999_999, &[2, 3, 0x0f, 0x42, 0x3f]),
            (0x3fff_ffff, &[2, 4, 0x3f, 0xff, 0xff, 0xff]),
            (u32::MAX, &[2, 5, 0, 0xff, 0xff, 0xff, 0xff]),
        ] {
            assert_eq!(integer(number), expected, "{number}");
            assert_eq!(number_in(&der(0xa4, &[expected]), 0xa4), Some(number));
        }
        assert_eq!(number_in(&der(0xa4, &[&[2, 5, 1, 0, 0, 0, 0]]), 0xa4), None);
    }

    #[test]
    fn times_are_in_the_calendar_of_utc() {
        for (second, text) in [
            (0, b"19700101000000Z"),
            (951_782_400, b"20000229000000Z"),
            (1_798_391_409, b"20261227171009Z"),
            (u32::MAX, b"21060207062815Z"),
        ] {
            assert_eq!(calendar(second), *text);
            assert_eq!(seconds(text), Some(second));
        }
    }

    #[test]
    fn broken_der_is_no_template() {
        for input in [
            &[][..],
            &[0x6e],
            &[0x6e, 5, 0],
            &[0x6e, 0x85, 0, 0, 0, 0, 1, 0],
            &[0x6e, 0x84, 0xff, 0xff, 0xff, 0xff],
            &[0x6e, 2, 0x30, 0],
        ] {
            assert!(Template::learn(input, |_| panic!("nothing to decrypt")).is_none());
        }
    }
}
