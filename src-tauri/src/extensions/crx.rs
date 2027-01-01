//! CRX3 packages checked as Chrome's `crx_verifier.cc` checks them: every proof
//! must verify, one must be the developer's key for the signed id, and a Web
//! Store package must also carry the store's own proof.
//!
//! Ported from ProxyShard/ShardBrowser v2.1.9 `space/local/extensions/crx.rs` (MIT).

use crate::errcode;
use anyhow::{anyhow, Result};
use ring::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use sha2::{Digest, Sha256};

/// SHA-256 of the store's "ecdsa_2017_public" key (`kPublisherKeyHash`).
pub const WEB_STORE: [u8; 32] = [
    0x61, 0xf7, 0xf2, 0xa6, 0xbf, 0xcf, 0x74, 0xcd, 0x0b, 0xc1, 0xfe, 0x24, 0x97, 0xcc, 0x9b, 0x04,
    0x25, 0x4c, 0x65, 0x8f, 0x79, 0xf2, 0x14, 0x53, 0x92, 0x86, 0x7e, 0xa8, 0x36, 0x63, 0x67, 0xcf,
];

const MAX_HEADER: usize = 1 << 20;
const SIGNATURE_CONTEXT: &[u8] = b"CRX3 SignedData\x00";
/// Zip end-of-directory tokens: in a header they could make unzip see another archive.
const ZIP_TOKENS: [&[u8]; 3] = [b"PK\x05\x06", b"PK\x06\x07", b"PK\x06\x06"];

/// What a checked package is signed for.
#[derive(Debug)]
pub struct Signed {
    /// The id the Web Store knows it by, 32 letters a..p.
    pub id: String,
    /// The developer's public key (SPKI DER): manifest.json's `key`.
    pub key: Vec<u8>,
}

/// 32 letters a..p, Chrome's spelling of an id.
pub fn is_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// The first 16 bytes of a hash, one letter a..p per nibble.
fn id_of_hash(hash: &[u8]) -> String {
    hash.iter()
        .take(16)
        .flat_map(|b| [b >> 4, b & 0x0f])
        .map(|n| char::from(b'a' + n))
        .collect()
}

/// Check a package against `publisher`, the SHA-256 of a key that must have signed it.
pub fn verify(bytes: &[u8], publisher: [u8; 32]) -> Result<Signed> {
    check(bytes, publisher).ok_or_else(|| anyhow!(errcode::code("extensions.badSignature")))
}

fn check(bytes: &[u8], publisher: [u8; 32]) -> Option<Signed> {
    if bytes.get(..4)? != b"Cr24" || bytes.get(4..8)? != 3u32.to_le_bytes() {
        return None;
    }
    let size = u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?) as usize;
    if size > MAX_HEADER {
        return None;
    }
    let header = bytes.get(12..12 + size)?;
    let archive = &bytes[12 + size..];
    if ZIP_TOKENS
        .iter()
        .any(|t| header.windows(4).any(|w| w == *t))
    {
        return None;
    }

    // CrxFileHeader: proofs 2 (RSA) and 3 (ECDSA), signed_header_data 10000.
    let (mut proofs, mut signed) = (Vec::new(), &[][..]);
    for (field, data) in fields(header)? {
        match field {
            2 | 3 => {
                let (mut key, mut sig) = (&[][..], &[][..]);
                for (f, d) in fields(data)? {
                    match f {
                        1 => key = d,
                        2 => sig = d,
                        _ => {}
                    }
                }
                proofs.push((field == 2, key, sig));
            }
            10000 => signed = data,
            _ => {}
        }
    }
    let id = fields(signed)?
        .into_iter()
        .rfind(|(f, _)| *f == 1)
        .map(|(_, d)| d)
        .filter(|d| d.len() == 16)
        .map(id_of_hash)?;

    // Every proof covers context, le32(len), signed_header_data and the archive.
    let mut msg = Vec::with_capacity(SIGNATURE_CONTEXT.len() + 4 + signed.len() + archive.len());
    msg.extend_from_slice(SIGNATURE_CONTEXT);
    msg.extend_from_slice(&u32::try_from(signed.len()).ok()?.to_le_bytes());
    msg.extend_from_slice(signed);
    msg.extend_from_slice(archive);

    let (mut developer, mut by_publisher) = (None, false);
    for (rsa, key, sig) in proofs {
        let hash: [u8; 32] = Sha256::digest(key).into();
        let (alg, raw) = spki(key, rsa)?;
        UnparsedPublicKey::new(alg, raw).verify(&msg, sig).ok()?;
        by_publisher |= hash == publisher;
        if id_of_hash(&hash) == id {
            developer = Some(key.to_vec());
        }
    }
    if !by_publisher {
        return None;
    }
    Some(Signed {
        id,
        key: developer?,
    })
}

/// The length-delimited fields of a protobuf message, in order; others are
/// skipped as Chrome's parser skips unknown fields. None if malformed.
fn fields(mut b: &[u8]) -> Option<Vec<(u64, &[u8])>> {
    fn varint(b: &mut &[u8]) -> Option<u64> {
        let mut v = 0u64;
        for shift in (0..64).step_by(7) {
            let (&byte, rest) = b.split_first()?;
            *b = rest;
            v |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(v);
            }
        }
        None
    }
    let mut out = Vec::new();
    while !b.is_empty() {
        let tag = varint(&mut b)?;
        if tag >> 3 == 0 {
            return None;
        }
        let skip = match tag & 7 {
            0 => {
                varint(&mut b)?;
                0
            }
            1 => 8,
            2 => {
                let len = usize::try_from(varint(&mut b)?).ok()?;
                out.push((tag >> 3, b.get(..len)?));
                len
            }
            5 => 4,
            _ => return None,
        };
        b = b.get(skip..)?;
    }
    Some(out)
}

/// One DER element: tag, contents, what follows. Strict lengths, as BoringSSL reads them.
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&first, mut b) = b.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || *b.first()? == 0 {
            return None;
        }
        let mut len = 0usize;
        for &x in b.get(..n)? {
            len = len << 8 | usize::from(x);
        }
        b = &b[n..];
        if len < 0x80 {
            return None;
        }
        len
    };
    Some((tag, b.get(..len)?, &b[len..]))
}

const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const OID_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// A SubjectPublicKeyInfo as what ring verifies with: the algorithm for its
/// kind of key and the key's raw form. None if unreadable or of the other kind.
fn spki(key: &[u8], rsa: bool) -> Option<(&'static dyn VerificationAlgorithm, &[u8])> {
    let (0x30, body, []) = der(key)? else {
        return None;
    };
    let (0x30, alg, rest) = der(body)? else {
        return None;
    };
    let (0x03, bits, []) = der(rest)? else {
        return None;
    };
    let (0x06, oid, params) = der(alg)? else {
        return None;
    };
    let ([0], raw) = bits.split_at_checked(1)? else {
        return None;
    };
    match (rsa, oid) {
        (true, OID_RSA) if params == [0x05, 0x00] => Some((
            &signature::RSA_PKCS1_1024_8192_SHA256_FOR_LEGACY_USE_ONLY,
            raw,
        )),
        (false, OID_EC) => match der(params)? {
            (0x06, OID_P256, []) => Some((&signature::ECDSA_P256_SHA256_ASN1, raw)),
            (0x06, OID_P384, []) => Some((&signature::ECDSA_P384_SHA256_ASN1, raw)),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
pub mod testkit {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    /// A P-256 key and its SPKI DER.
    pub struct Key(EcdsaKeyPair, pub Vec<u8>);

    impl Key {
        pub fn new() -> Key {
            let rng = SystemRandom::new();
            let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
            let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8.as_ref(), &rng).unwrap();
            let mut der = vec![0x30, 0x59, 0x30, 0x13, 0x06, 0x07];
            der.extend_from_slice(OID_EC);
            der.extend_from_slice(&[0x06, 0x08]);
            der.extend_from_slice(OID_P256);
            der.extend_from_slice(&[0x03, 0x42, 0x00]);
            der.extend_from_slice(pair.public_key().as_ref());
            Key(pair, der)
        }

        pub fn hash(&self) -> [u8; 32] {
            Sha256::digest(&self.1).into()
        }

        pub fn id(&self) -> String {
            id_of_hash(&self.hash())
        }
    }

    fn field(n: u64, data: &[u8]) -> Vec<u8> {
        let varint = |mut v: u64| {
            let mut out = Vec::new();
            while v >= 0x80 {
                out.push(v as u8 | 0x80);
                v >>= 7;
            }
            out.push(v as u8);
            out
        };
        [varint(n << 3 | 2), varint(data.len() as u64), data.to_vec()].concat()
    }

    /// `archive` signed for `developer`'s id by every key of `signers`.
    pub fn crx(developer: &Key, signers: &[&Key], archive: &[u8]) -> Vec<u8> {
        let signed = field(1, &developer.hash()[..16]);
        let msg = [
            SIGNATURE_CONTEXT,
            &(signed.len() as u32).to_le_bytes(),
            &signed,
            archive,
        ]
        .concat();
        let mut header = Vec::new();
        for key in signers {
            let sig = key.0.sign(&SystemRandom::new(), &msg).unwrap();
            header.extend(field(
                3,
                &[field(1, &key.1), field(2, sig.as_ref())].concat(),
            ));
        }
        header.extend(field(10000, &signed));
        [
            &b"Cr24"[..],
            &3u32.to_le_bytes(),
            &(header.len() as u32).to_le_bytes(),
            &header,
            archive,
        ]
        .concat()
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::{crx, Key};
    use super::verify;

    #[test]
    fn a_package_passes_only_whole_and_signed_by_its_developer_and_the_store() {
        let (dev, store, other) = (Key::new(), Key::new(), Key::new());
        let good = crx(&dev, &[&dev, &store], b"PK archive");
        let signed = verify(&good, store.hash()).unwrap();
        assert_eq!(signed.id, dev.id());
        assert_eq!(signed.key, dev.1);

        let mut touched = good.clone();
        *touched.last_mut().unwrap() ^= 1;
        assert!(verify(&touched, store.hash()).is_err());
        // Signed, but not by the store; by the store, but not by the id's owner.
        assert!(verify(&crx(&dev, &[&dev, &other], b"PK"), store.hash()).is_err());
        assert!(verify(&crx(&dev, &[&store], b"PK"), store.hash()).is_err());
        for cut in [0, 4, 11, 12, 40, good.len() / 2] {
            assert!(verify(&good[..cut], store.hash()).is_err(), "cut at {cut}");
        }
    }
}
