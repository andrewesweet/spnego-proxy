//! What `krb5_k_encrypt` does for the four AES types (RFC 3961 §5.3, RFC 3962, RFC 8009), with the library that is
//! here for TLS. The one behind libkrb5 has AES and SHA-1 in plain C.

use aws_lc_rs::cipher::{EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::hmac;
use aws_lc_rs::iv::FixedLength;

use super::key::{Kind, expand, stretch};

const BLOCK: usize = 16;
/// Key usage 11, the authenticator of an AP-REQ, followed by 0xaa for encryption and 0x55 for the checksum. The SHA-1
/// types need them folded to one block (RFC 3961 §5.1).
const USAGES: [[u8; 5]; 2] = [[0, 0, 0, 11, 0xaa], [0, 0, 0, 11, 0x55]];
const FOLDED: [u128; 2] = [
    0xfe54_aa55_a502_522f_bf5f_afd7_ea81_75fa,
    0xab80_c060_aaaf_aa2e_6ab5_5aad_5541_6b55,
];

pub struct Seal {
    kind: Kind,
    cipher: EncryptingKey,
    checksum: hmac::Key,
}

impl Seal {
    pub fn new(kind: Kind, key: &[u8]) -> Option<Self> {
        let (hash, [encryption, checksum]) = match kind {
            Kind::Aes128Sha1 | Kind::Aes256Sha1 => (
                hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
                FOLDED.map(|usage| stretch(key, usage.to_be_bytes())),
            ),
            Kind::Aes128Sha256 | Kind::Aes256Sha384 => (
                kind.hash(),
                [(USAGES[0], key.len()), (USAGES[1], kind.checksum())]
                    .map(|(usage, length)| Some(expand(kind, key, &usage, length))),
            ),
        };
        let encryption = UnboundCipherKey::new(kind.cipher(), &encryption?).ok()?;
        Some(Self {
            kind,
            cipher: EncryptingKey::cbc(encryption).ok()?,
            checksum: hmac::Key::new(hash, &checksum?),
        })
    }

    /// `random` hides what equal texts have in common, so it must be new each time.
    pub fn encrypt(&self, random: &[u8; BLOCK], plain: &[u8]) -> Option<Vec<u8>> {
        let length = BLOCK + plain.len();
        let mut out = Vec::with_capacity(length.next_multiple_of(BLOCK) + 24);
        out.extend_from_slice(random);
        out.extend_from_slice(plain);
        let sha1 = matches!(self.kind, Kind::Aes128Sha1 | Kind::Aes256Sha1);
        let before = sha1.then(|| hmac::sign(&self.checksum, &out));

        // CBC with ciphertext stealing: the last two blocks change places, and what the padding added goes.
        out.resize(length.next_multiple_of(BLOCK), 0);
        let start = EncryptionContext::Iv128(FixedLength::from([0; BLOCK]));
        self.cipher.less_safe_encrypt(&mut out, start).ok()?;
        if let Some((_, [last_but_one, last])) =
            out.as_chunks_mut::<BLOCK>().0.split_last_chunk_mut()
        {
            std::mem::swap(last_but_one, last);
        }
        out.truncate(length);

        let made = before.unwrap_or_else(|| {
            let mut context = hmac::Context::with_key(&self.checksum);
            context.update(&[0; BLOCK]);
            context.update(&out);
            context.sign()
        });
        out.extend_from_slice(&made.as_ref()[..self.kind.checksum()]);
        Some(out)
    }
}
