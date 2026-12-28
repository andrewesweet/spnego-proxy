//! The field names that this proxy has rules for.

/// A field name to look for. A known one has a bit of its own, which is found once for each
/// received field, so that rules compare bits and not text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name<'a> {
    pub text: &'a str,
    pub(super) bit: u32,
}

macro_rules! names {
    ($($constant:ident = $text:literal,)*) => {
        #[allow(non_camel_case_types, clippy::upper_case_acronyms)]
        enum Place { $($constant,)* }

        $(pub const $constant: Name<'static> = Name {
            text: $text,
            bit: 1 << Place::$constant as u32,
        };)*

        #[cfg(test)]
        const ALL: &[Name<'static>] = &[$($constant,)*];
    };
}

names! {
    CONNECTION = "Connection",
    CONTENT_LENGTH = "Content-Length",
    DATE = "Date",
    EXPECT = "Expect",
    FORWARDED = "Forwarded",
    HOST = "Host",
    KEEP_ALIVE = "Keep-Alive",
    MAX_FORWARDS = "Max-Forwards",
    PROXY_AUTHENTICATE = "Proxy-Authenticate",
    PROXY_AUTHENTICATION_INFO = "Proxy-Authentication-Info",
    PROXY_AUTHORIZATION = "Proxy-Authorization",
    PROXY_CONNECTION = "Proxy-Connection",
    PROXY_STATUS = "Proxy-Status",
    TE = "TE",
    TRAILER = "Trailer",
    TRANSFER_ENCODING = "Transfer-Encoding",
    UPGRADE = "Upgrade",
    VIA = "Via",
    X_FORWARDED_FOR = "X-Forwarded-For",
    X_FORWARDED_HOST = "X-Forwarded-Host",
    X_FORWARDED_PROTO = "X-Forwarded-Proto",
}

/// The bit of a name in any mixture of cases, or zero.
pub(super) fn bit(name: &[u8]) -> u32 {
    // At most three names have the same length.
    let candidates: &[Name] = match name.len() {
        2 => &[TE],
        3 => &[VIA],
        4 => &[HOST, DATE],
        6 => &[EXPECT],
        7 => &[UPGRADE, TRAILER],
        9 => &[FORWARDED],
        10 => &[CONNECTION, KEEP_ALIVE],
        12 => &[MAX_FORWARDS, PROXY_STATUS],
        14 => &[CONTENT_LENGTH],
        15 => &[X_FORWARDED_FOR],
        16 => &[PROXY_CONNECTION, X_FORWARDED_HOST],
        17 => &[TRANSFER_ENCODING, X_FORWARDED_PROTO],
        18 => &[PROXY_AUTHENTICATE],
        19 => &[PROXY_AUTHORIZATION],
        25 => &[PROXY_AUTHENTICATION_INFO],
        _ => &[],
    };
    // The first letter rules out almost all others.
    let begins = |known: &&Name| (known.text.as_bytes()[0] ^ name[0]) & !0x20 == 0;
    candidates
        .iter()
        .filter(begins)
        .find(|known| known.text.as_bytes().eq_ignore_ascii_case(name))
        .map_or(0, |known| known.bit)
}

impl<'a> From<&'a str> for Name<'a> {
    fn from(text: &'a str) -> Self {
        let bit = bit(text.as_bytes());
        Self { text, bit }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_name_is_found_in_any_case_and_only_then() {
        let mut seen = 0;
        for &name in ALL {
            assert_eq!(Name::from(name.text), name);
            assert_eq!(bit(name.text.to_ascii_uppercase().as_bytes()), name.bit);
            assert_eq!(bit(name.text.to_ascii_lowercase().as_bytes()), name.bit);
            assert_eq!(seen & name.bit, 0, "{} shares its bit", name.text);
            seen |= name.bit;
            // Letters differ from their other case in one bit. Other octets must not get the
            // same treatment.
            for at in 0..name.text.len() {
                let mut other = name.text.as_bytes().to_vec();
                other[at] ^= 0x20;
                assert_eq!(
                    bit(&other) == name.bit,
                    other[at].is_ascii_alphabetic(),
                    "{other:?}"
                );
            }
        }
    }
}
