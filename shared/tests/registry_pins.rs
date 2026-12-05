//! G2-63: the numeric registry and the hash labels, checked together.
//!
//! Each module's golden vectors already pin its own bytes. What they cannot
//! see is a collision across modules: one label reused for two preimages would
//! let a record made for one purpose verify as the other. This test holds every
//! label `shared` declares in one place and requires them to be distinct and
//! well formed (ADR 0002 D-8).
//! The reviewed values are recorded in docs/security-review-g2.md.

use shardx_core::{canonical as c, envelope as ev, keys as k, signing as sg};

const LABELS: &[&str] = &[
    c::L_SIGNED_RECORD,
    c::L_SIGNED_CONTAINER,
    c::L_DEK_SLOT_CONTEXT,
    c::L_DEK_SLOT,
    c::L_ENVELOPE_INTENT,
    c::L_COMMIT_REQUEST,
    c::L_RESTORE_EPOCH_LEAF,
    c::L_RESTORE_EPOCH_NODE2,
    c::L_RESTORE_EPOCH_NODE1,
    c::L_RESTORE_EPOCH_PROOF,
    c::L_RESTORE_EPOCH_TRANSITION_TBS,
    c::L_RESTORE_EPOCH_TRANSITION_CONTAINER,
    ev::L_ENVELOPE_FRAME,
    k::L_SIGNING_KEY_ID,
    k::L_HPKE_KEY_ID,
    k::L_TENANT_ROOT_KEY_ID,
    k::L_PROFILE_LABEL,
    k::L_PROFILE_LABEL_KEY,
];

/// Labels held as bytes: hash prefixes, HPKE AAD and info strings, KDF salt
/// contexts. The local backup context predates v2 and keeps its `-V1`.
const BYTE_LABELS: &[&[u8]] = &[shardx_core::passphrase::BACKUP_KDF_CONTEXT];

fn assert_distinct(what: &str, values: &[&str]) {
    for (i, a) in values.iter().enumerate() {
        for b in &values[i + 1..] {
            assert_ne!(a, b, "two {what} share one value");
        }
    }
}

#[test]
fn every_hash_label_is_distinct_and_nul_terminated() {
    assert_distinct("labels", LABELS);
    for l in LABELS {
        let body = l
            .strip_suffix("-V2\0")
            .unwrap_or_else(|| panic!("{l:?} lacks -V2\\0"));
        assert!(body.starts_with("SHARDX-"), "{l:?}");
        // One NUL, at the end: a label can never be a prefix of another
        // label's preimage.
        assert!(!body.contains('\0'), "{l:?}");
    }
    for l in BYTE_LABELS {
        let body = l
            .strip_suffix(b"-V2\0")
            .or_else(|| l.strip_suffix(b"-V1\0"))
            .unwrap_or_else(|| panic!("{l:?} lacks -V1\\0 or -V2\\0"));
        assert!(body.starts_with(b"SHARDX-") && !body.contains(&0), "{l:?}");
    }
    // Every label, string or bytes, is distinct from every other.
    let all: Vec<&[u8]> = LABELS
        .iter()
        .map(|l| l.as_bytes())
        .chain(BYTE_LABELS.iter().copied())
        .collect();
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b, "two labels share one value");
        }
    }
}

#[test]
fn the_numeric_registry_holds_the_reviewed_values() {
    // RFC 9180 base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
    // ChaCha20-Poly1305: the one HPKE suite the grants accept.
    assert_eq!(
        (
            k::HPKE_MODE_BASE,
            k::HPKE_KEM_X25519_HKDF_SHA256,
            k::HPKE_KDF_HKDF_SHA256,
            k::HPKE_AEAD_CHACHA20POLY1305
        ),
        (0, 0x0020, 0x0001, 0x0003)
    );
    // Local suite IDs: 1 is the only assigned value in each registry.
    assert_eq!(
        [
            k::ENVELOPE_SUITE_ID_CHACHA20POLY1305_STREAM,
            k::WRAP_SUITE_ID_CHACHA20POLY1305,
            k::ARCHIVE_FORMAT_ID_TAR,
            k::ARCHIVE_POLICY_ID_PROFILE_SNAPSHOT,
            k::COMPRESSION_ID_GZIP,
            sg::SIGNATURE_SUITE_ID_ED25519,
        ],
        [1; 6]
    );
    // ChaCha20-Poly1305 fixes the key, nonce and tag; the STREAM prefix leaves
    // 5 bytes of the 12-byte nonce for the counter and the final flag.
    assert_eq!(
        (
            k::DEK_LEN,
            k::WRAP_NONCE_LEN,
            ev::STREAM_NONCE_LEN,
            k::AEAD_TAG_LEN
        ),
        (32, 12, 12, 16)
    );
    assert_eq!(k::STREAM_NONCE_PREFIX_LEN, 7);
    // Envelope v2 (ADR 0003): suite 2 is XChaCha20-Poly1305 under STREAM LE31,
    // whose 24-byte nonce leaves 20 bytes of prefix before the u32 counter word.
    assert_eq!(k::ENVELOPE_SUITE_ID_XCHACHA20POLY1305_STREAM_LE31, 2);
    assert_eq!(sg::ED25519_SIG_LEN, 64);
}
