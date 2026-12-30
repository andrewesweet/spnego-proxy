use zeroize::Zeroizing;
pub const INTEGER: u8 = 0x02;
pub const OCTETS: u8 = 0x04;
pub const SEQUENCE: u8 = 0x30;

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

/// Writes from the end to the start, so each length is known when its turn comes and nothing is copied twice.
pub struct Backwards {
    data: Zeroizing<Vec<u8>>,
    start: usize,
}

impl Backwards {
    pub fn new(most: usize) -> Self {
        Self {
            data: Zeroizing::new(vec![0; most]),
            start: most,
        }
    }

    pub fn put(&mut self, bytes: &[u8]) {
        let end = self.start;
        self.start -= bytes.len();
        self.data[self.start..end].copy_from_slice(bytes);
    }

    /// Makes one element of all that was written since `end` was the start.
    pub fn wrap(&mut self, tag: u8, end: usize) {
        let length = end - self.start;
        if length >= 0x80 {
            let bytes = length.to_be_bytes();
            let digits = &bytes[length.leading_zeros() as usize / 8..];
            self.put(digits);
            self.put(&[0x80 | u8::try_from(digits.len()).unwrap_or_default()]);
        } else {
            self.put(&[u8::try_from(length).unwrap_or_default()]);
        }
        self.put(&[tag]);
    }

    pub fn start(&self) -> usize {
        self.start
    }

    pub fn bytes(&self) -> &[u8] {
        &self.data[self.start..]
    }
}

/// Returns the tag, the content and what follows the element.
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

pub fn whole(input: &[u8], tag: u8) -> Option<&[u8]> {
    match element(input)? {
        (found, content, []) if found == tag => Some(content),
        _ => None,
    }
}
