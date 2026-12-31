use std::num::NonZeroU32;

use aws_lc_rs::cipher::{AES_128, AES_256, Algorithm, EncryptingKey, UnboundCipherKey};
use aws_lc_rs::{hmac, pbkdf2};
use zeroize::Zeroizing;

use super::der::{INTEGER, OCTETS, SEQUENCE, element, whole};

#[derive(Debug, PartialEq, Eq)]
pub struct Wanted<'a> {
    pub kind: Kind,
    /// Without one the salt is made from the name.
    pub salt: Option<&'a [u8]>,
    rounds: NonZeroU32,
}

/// The encryption types whose keys are made in this way (RFC 3962, RFC 8009).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum Kind {
    Aes128Sha1 = 17,
    Aes256Sha1 = 18,
    Aes128Sha256 = 19,
    Aes256Sha384 = 20,
}

impl Kind {
    const fn length(self) -> usize {
        match self {
            Self::Aes128Sha1 | Self::Aes128Sha256 => 16,
            Self::Aes256Sha1 | Self::Aes256Sha384 => 32,
        }
    }

    pub fn of(number: i32) -> Option<Self> {
        [
            Self::Aes128Sha1,
            Self::Aes256Sha1,
            Self::Aes128Sha256,
            Self::Aes256Sha384,
        ]
        .into_iter()
        .find(|&kind| kind as i32 == number)
    }

    pub fn cipher(self) -> &'static Algorithm {
        if self.length() == 16 {
            &AES_128
        } else {
            &AES_256
        }
    }

    pub fn hash(self) -> hmac::Algorithm {
        if self.length() == 16 {
            hmac::HMAC_SHA256
        } else {
            hmac::HMAC_SHA384
        }
    }

    pub const fn checksum(self) -> usize {
        match self {
            Self::Aes128Sha1 | Self::Aes256Sha1 => 12,
            Self::Aes128Sha256 => 16,
            Self::Aes256Sha384 => 24,
        }
    }
}

/// A key for one purpose, for the SHA-1 types (RFC 3961 §5.1).
pub fn stretch(key: &[u8], mut block: [u8; 16]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(vec![0; key.len()]);
    let cipher = if key.len() == 16 { &AES_128 } else { &AES_256 };
    let cipher = EncryptingKey::ecb(UnboundCipherKey::new(cipher, key).ok()?).ok()?;
    for part in out.as_chunks_mut().0 {
        cipher.encrypt(&mut block).ok()?;
        *part = block;
    }
    zeroize::Zeroize::zeroize(&mut block);
    Some(out)
}

/// The same for the SHA-2 types (RFC 8009 §3).
pub fn expand(kind: Kind, key: &[u8], label: &[u8], length: usize) -> Zeroizing<Vec<u8>> {
    let bits = 8 * u32::try_from(length).expect("at most 32 octets");
    let input = [&[0, 0, 0, 1], label, &[0], &bits.to_be_bytes()].concat();
    // `sign` would leave a copy of the new key on the stack.
    let mut made = Zeroizing::new(vec![0; kind.hash().tag_len()]);
    hmac::sign_to_buffer(&hmac::Key::new(kind.hash(), key), &input, &mut made)
        .expect("room for it");
    made.truncate(length);
    made
}

/// Reads the type, salt and rounds from the error that asks for a proof. Returns
/// `None` for anything unusual or a type the request did not name first, so MIT makes the key.
pub fn wanted<'a>(request: &[u8], error: &'a [u8]) -> Option<Wanted<'a>> {
    const AS_REQ: u8 = 0x6a;
    const KRB_ERROR: u8 = 0x7e;
    const ETYPE_INFO2: &[u8] = &[19];
    let body = field(whole(whole(request, AS_REQ)?, SEQUENCE)?, 0xa4)?;
    let kinds = whole(field(whole(body, SEQUENCE)?, 0xa8)?, SEQUENCE)?;
    let (INTEGER, first, _) = element(kinds)? else {
        return None;
    };
    let data = field(whole(whole(error, KRB_ERROR)?, SEQUENCE)?, 0xac)?;
    let methods = whole(whole(data, OCTETS)?, SEQUENCE)?;
    let entries = find(methods, 0xa1, ETYPE_INFO2)?;
    let entries = whole(whole(field(entries, 0xa2)?, OCTETS)?, SEQUENCE)?;
    let (SEQUENCE, entry, _) = element(entries)? else {
        return None;
    };
    if whole(field(entry, 0xa0)?, INTEGER)? != first {
        return None;
    }
    let (kind, usual) = match first {
        [17] => (Kind::Aes128Sha1, 4096),
        [18] => (Kind::Aes256Sha1, 4096),
        [19] => (Kind::Aes128Sha256, 32768),
        [20] => (Kind::Aes256Sha384, 32768),
        _ => return None,
    };
    let salt = match field(entry, 0xa1) {
        Some(salt) => Some(whole(salt, 0x1b)?),
        None => None,
    };
    let rounds = match field(entry, 0xa2) {
        Some(rounds) => u32::from_be_bytes(whole(rounds, OCTETS)?.try_into().ok()?),
        None => usual,
    };
    // MIT's limits; fewer rounds would be a weaker proof.
    (usual..0x0100_0000).contains(&rounds).then_some(Wanted {
        kind,
        salt,
        rounds: NonZeroU32::new(rounds)?,
    })
}

pub const AS_REP: u8 = 0x6b;

pub fn answers(reply: &[u8], kind: Kind) -> bool {
    let found = || {
        let part = field(whole(whole(reply, AS_REP)?, SEQUENCE)?, 0xa6)?;
        whole(field(whole(part, SEQUENCE)?, 0xa0)?, INTEGER)
    };
    found() == Some(&[kind as u8])
}

fn field(mut input: &[u8], tag: u8) -> Option<&[u8]> {
    loop {
        let (found, content, rest) = element(input)?;
        if found == tag {
            return Some(content);
        }
        input = rest;
    }
}

fn find<'a>(mut list: &'a [u8], tag: u8, number: &[u8]) -> Option<&'a [u8]> {
    loop {
        let (SEQUENCE, content, rest) = element(list)? else {
            return None;
        };
        if whole(field(content, tag)?, INTEGER)? == number {
            return Some(content);
        }
        list = rest;
    }
}

pub fn derive(wanted: &Wanted<'_>, password: &[u8], salt: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let kind = wanted.kind;
    let mut key = Zeroizing::new(vec![0; kind.length()]);
    let (algorithm, name) = match kind {
        Kind::Aes128Sha1 | Kind::Aes256Sha1 => (pbkdf2::PBKDF2_HMAC_SHA1, ""),
        Kind::Aes128Sha256 => (pbkdf2::PBKDF2_HMAC_SHA256, "aes128-cts-hmac-sha256-128\0"),
        Kind::Aes256Sha384 => (pbkdf2::PBKDF2_HMAC_SHA384, "aes256-cts-hmac-sha384-192\0"),
    };
    let salt = [name.as_bytes(), salt].concat();
    pbkdf2::derive(algorithm, wanted.rounds, &salt, password, &mut key);
    match kind {
        // "kerberos", folded to one block.
        Kind::Aes128Sha1 | Kind::Aes256Sha1 => {
            stretch(&key, *b"kerberos\x7b\x9b\x5b\x2b\x93\x13\x2b\x93")
        }
        Kind::Aes128Sha256 | Kind::Aes256Sha384 => Some(expand(kind, &key, b"kerberos", key.len())),
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{CString, c_char, c_void};

    use super::super::der::encode;
    use super::super::{Context, ffi};
    use super::*;

    unsafe extern "C" {
        fn krb5_c_string_to_key_with_params(
            context: ffi::Context,
            kind: i32,
            string: *const ffi::Data,
            salt: *const ffi::Data,
            params: *const ffi::Data,
            key: *mut ffi::KeyBlock,
        ) -> i32;
        fn krb5_string_to_enctype(name: *mut c_char, kind: *mut i32) -> i32;
        fn krb5_free_keyblock_contents(context: *mut c_void, key: *mut ffi::KeyBlock);
    }

    const KINDS: [Kind; 4] = [
        Kind::Aes128Sha1,
        Kind::Aes256Sha1,
        Kind::Aes128Sha256,
        Kind::Aes256Sha384,
    ];

    fn reference(wanted: &Wanted<'_>, password: &[u8], salt: &[u8]) -> Vec<u8> {
        let context = Context::new().unwrap();
        let data = |bytes: &[u8]| ffi::Data {
            magic: 0,
            length: bytes.len().try_into().unwrap(),
            data: bytes.as_ptr().cast_mut().cast(),
        };
        let mut key = ffi::KeyBlock {
            magic: 0,
            kind: 0,
            length: 0,
            contents: std::ptr::null_mut(),
        };
        // SAFETY: everything passed here lives until the end, and the key is freed after its copy.
        unsafe {
            let code = krb5_c_string_to_key_with_params(
                context.0,
                wanted.kind as i32,
                &data(password),
                &data(salt),
                &data(&wanted.rounds.get().to_be_bytes()),
                &raw mut key,
            );
            assert_eq!(code, 0, "{wanted:?}");
            let copy = std::slice::from_raw_parts(key.contents, key.length as usize).to_vec();
            krb5_free_keyblock_contents(context.0, &raw mut key);
            copy
        }
    }

    #[test]
    fn a_key_is_the_one_that_the_library_makes() {
        let long = "p".repeat(300);
        for kind in KINDS {
            for (password, salt, rounds) in [
                ("password", "ATHENA.MIT.EDUraeburn", 4096),
                ("", "", 5000),
                ("p\u{e4}ss \u{1d11e}", "\u{e9}", 32768),
                (&long, &long, 4097),
            ] {
                // The library takes no fewer than the usual number.
                let least = if kind as i32 > 18 { 32768 } else { 0 };
                let wanted = Wanted {
                    kind,
                    salt: None,
                    rounds: NonZeroU32::new(rounds.max(least)).unwrap(),
                };
                let key = derive(&wanted, password.as_bytes(), salt.as_bytes()).unwrap();
                let expected = reference(&wanted, password.as_bytes(), salt.as_bytes());
                assert_eq!(*key, expected, "{kind:?} {rounds}");
            }
        }
    }

    #[test]
    fn the_types_have_the_numbers_of_the_library() {
        for (kind, name) in KINDS.into_iter().zip([
            "aes128-cts-hmac-sha1-96",
            "aes256-cts-hmac-sha1-96",
            "aes128-cts-hmac-sha256-128",
            "aes256-cts-hmac-sha384-192",
        ]) {
            let name = CString::new(name).unwrap();
            let mut number = 0;
            // SAFETY: the name is terminated and only read, and the number can hold the result.
            let code = unsafe { krb5_string_to_enctype(name.as_ptr().cast_mut(), &raw mut number) };
            assert_eq!((code, number), (0, kind as i32));
        }
    }

    fn int(number: u8) -> Vec<u8> {
        encode(INTEGER, &[&[number]])
    }

    fn request(kinds: &[u8]) -> Vec<u8> {
        let kinds = kinds
            .iter()
            .map(|&kind| int(kind))
            .collect::<Vec<_>>()
            .concat();
        let kinds = encode(0xa8, &[&encode(SEQUENCE, &[&kinds])]);
        let body = encode(
            0xa4,
            &[&encode(SEQUENCE, &[&encode(0xa0, &[b"x"]), &kinds])],
        );
        encode(
            0x6a,
            &[&encode(SEQUENCE, &[&encode(0xa1, &[&int(5)]), &body])],
        )
    }

    type Entry<'a> = (u8, Option<&'a [u8]>, Option<u32>);

    fn error(entries: &[Entry<'_>]) -> Vec<u8> {
        let entry = |&(kind, salt, rounds): &Entry<'_>| {
            let salt = salt.map(|salt| encode(0xa1, &[&encode(0x1b, &[salt])]));
            let rounds = rounds.map(|n| encode(0xa2, &[&encode(OCTETS, &[&n.to_be_bytes()])]));
            let kind = encode(0xa0, &[&int(kind)]);
            encode(
                SEQUENCE,
                &[
                    &kind,
                    &salt.unwrap_or_default(),
                    &rounds.unwrap_or_default(),
                ],
            )
        };
        let entries = entries.iter().map(entry).collect::<Vec<_>>().concat();
        let method = |kind, value: &[u8]| {
            let value = encode(0xa2, &[&encode(OCTETS, &[value])]);
            encode(SEQUENCE, &[&encode(0xa1, &[&int(kind)]), &value])
        };
        let info = encode(SEQUENCE, &[&entries]);
        let methods = [method(2, b""), method(19, &info), method(11, b"old")].concat();
        let data = encode(0xac, &[&encode(OCTETS, &[&encode(SEQUENCE, &[&methods])])]);
        encode(
            0x7e,
            &[&encode(SEQUENCE, &[&encode(0xa0, &[&int(5)]), &data])],
        )
    }

    #[test]
    fn the_error_tells_which_key_is_wanted() {
        let of = |kinds: &[u8], entries: &[Entry<'_>]| {
            let error = error(entries);
            let found = wanted(&request(kinds), &error);
            found.map(|w| (w.kind as u8, w.salt.map(<[u8]>::to_vec), w.rounds.get()))
        };
        let salt = Some(&b"SALT"[..]);
        let owned = salt.map(<[u8]>::to_vec);
        assert_eq!(
            of(&[18, 17], &[(18, salt, Some(5000)), (17, None, None)]),
            Some((18, owned.clone(), 5000))
        );
        assert_eq!(of(&[17], &[(17, None, None)]), Some((17, None, 4096)));
        assert_eq!(of(&[20, 18], &[(20, salt, None)]), Some((20, owned, 32768)));
        assert_eq!(of(&[17, 18], &[(18, salt, None), (17, salt, None)]), None);
        assert_eq!(of(&[23], &[(23, None, None)]), None);
        assert_eq!(of(&[18], &[(18, salt, Some(4095))]), None);
        assert_eq!(of(&[18], &[(18, salt, Some(0x0100_0000))]), None);
        assert_eq!(of(&[18], &[]), None);
        assert_eq!(of(&[], &[(18, salt, None)]), None);
    }

    #[test]
    fn a_broken_message_wants_no_key() {
        let (request, error) = (request(&[18]), error(&[(18, Some(b"SALT"), Some(4096))]));
        assert!(wanted(&request, &error).is_some());
        for at in 0..request.len() {
            assert!(wanted(&request[..at], &error).is_none());
        }
        for at in 0..error.len() {
            assert!(wanted(&request, &error[..at]).is_none());
            for octet in [0, 1, 0x7f, 0x80, 0x84, 0xff] {
                let mut error = error.clone();
                error[at] = octet;
                let _ = wanted(&request, &error);
            }
        }
    }
}
