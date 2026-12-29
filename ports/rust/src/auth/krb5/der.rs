//! What Kerberos needs of DER.

pub const INTEGER: u8 = 0x02;
pub const OCTETS: u8 = 0x04;
pub const SEQUENCE: u8 = 0x30;

/// One DER element, whose content is the concatenation of `parts`.
pub fn encode(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let length: usize = parts.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(length + 6);
    out.push(tag);
    let bytes = length.to_be_bytes();
    let digits = &bytes[bytes.iter().take_while(|&&b| b == 0).count()..];
    if length >= 0x80 {
        out.push(0x80 | u8::try_from(digits.len()).unwrap_or_default());
        out.extend_from_slice(digits);
    } else {
        out.push(bytes[bytes.len() - 1]);
    }
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

/// Splits one DER element off: its tag, its content and what follows it.
pub fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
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
pub fn whole(input: &[u8], tag: u8) -> Option<&[u8]> {
    match element(input)? {
        (found, content, []) if found == tag => Some(content),
        _ => None,
    }
}
