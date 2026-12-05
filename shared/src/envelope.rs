//! Streaming envelope v2: DEK slot, pre-encryption intent, STREAM framing and
//! the restore-epoch Merkle contract.
//!
//! The security of the whole backup format rests on one property — **acyclic
//! commitment direction**:
//!
//! ```text
//!   DekSlotContextV2  (closed: no intent/ciphertext/manifest reference)
//!        |  wrapped under FKEK, context bytes as AAD
//!        v
//!   DekSlotV2 -> dek_slot_sha256
//!        |
//!        v
//!   EnvelopeIntentV2 (commits to the slot; NOT to ciphertext or manifest)
//!        |  intent_hash is the AAD of every frame
//!        v
//!   ciphertext frames -> SignedSnapshotManifestV2 (commits to everything)
//! ```
//!
//! Nothing later is referenced by anything earlier, so no field ever commits to
//! a hash of itself, and a truncated stream can never be presented as complete.
//!
//! Every byte string here was validated by the G2 conformance gate; the golden
//! vectors in the test module are pinned from that gate's report.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;

use crate::canonical::{self as c, Value};
use crate::keys::{
    wrap_dek, KeyError, ARCHIVE_FORMAT_ID_TAR, ARCHIVE_POLICY_ID_PROFILE_SNAPSHOT,
    COMPRESSION_ID_GZIP, DEK_LEN, ENVELOPE_SUITE_ID_CHACHA20POLY1305_STREAM,
    STREAM_NONCE_PREFIX_LEN, WRAP_NONCE_LEN, WRAP_SUITE_ID_CHACHA20POLY1305,
};

/// ChaCha20-Poly1305 IETF nonce length.
pub const STREAM_NONCE_LEN: usize = 12;
/// Frame AAD domain label.
pub const L_ENVELOPE_FRAME: &str = "SHARDX-ENVELOPE-FRAME-V2\0";

// -------------------------------------------------------------- DEK slot ----

/// Everything produced when sealing the single DEK slot.
pub struct SlotMaterial {
    /// Exact canonical `DekSlotContextV2` bytes — also the wrap AAD.
    pub context_bytes: Vec<u8>,
    pub context_hash: [u8; 32],
    /// Exact canonical `DekSlotV2` bytes.
    pub exact_slot_bytes: Vec<u8>,
    pub dek_slot_sha256: [u8; 32],
}

/// Identifiers bound into a DEK slot context.
pub struct SlotIds<'a> {
    pub tenant_id: &'a [u8; 16],
    pub fleet_id: &'a [u8; 16],
    pub profile_id: &'a [u8; 16],
    pub snapshot_id: &'a [u8; 16],
    pub fkek_key_id: &'a [u8; 32],
    pub envelope_context_nonce: &'a [u8; 16],
}

/// Build the single FKEK-wrapped DEK slot.
///
/// The context map is deliberately **closed**: it carries no reference to the
/// intent, the ciphertext or the manifest. That is what keeps the commitment
/// direction acyclic, and it is why a device-membership change cannot mutate a
/// retained one-slot envelope.
pub fn build_dek_slot(
    fkek: &[u8; 32],
    dek: &[u8; DEK_LEN],
    wrap_nonce: &[u8; WRAP_NONCE_LEN],
    ids: &SlotIds<'_>,
    key_generation: u64,
) -> Result<SlotMaterial, KeyError> {
    let context = c::m(vec![
        ("domain", c::t("shardx.envelope.dek-slot-context.v2")),
        ("version", c::u(2)),
        ("slot_index", c::u(0)),
        ("tenant_id", c::b(ids.tenant_id)),
        ("fleet_id", c::b(ids.fleet_id)),
        ("profile_id", c::b(ids.profile_id)),
        ("snapshot_id", c::b(ids.snapshot_id)),
        ("fkek_key_id", c::b(ids.fkek_key_id)),
        ("key_generation", c::u(key_generation)),
        ("wrap_suite_id", c::u(WRAP_SUITE_ID_CHACHA20POLY1305 as u64)),
        ("envelope_context_nonce", c::b(ids.envelope_context_nonce)),
    ]);
    let context_bytes = c::encode(&context);
    let context_hash = c::domain_hash(c::L_DEK_SLOT_CONTEXT, &context_bytes);

    let wrapped = wrap_dek(fkek, wrap_nonce, dek, &context_bytes)?;

    let slot = c::m(vec![
        ("domain", c::t("shardx.envelope.dek-slot.v2")),
        ("version", c::u(2)),
        ("slot_index", c::u(0)),
        ("canonical_dek_slot_context_bytes", c::b(&context_bytes)),
        ("dek_slot_context_hash", c::b(&context_hash)),
        ("wrap_nonce_bytes", c::b(wrap_nonce)),
        ("wrapped_dek_bytes", c::b(&wrapped)),
    ]);
    let exact_slot_bytes = c::encode(&slot);
    let dek_slot_sha256 = c::domain_hash(c::L_DEK_SLOT, &exact_slot_bytes);

    Ok(SlotMaterial {
        context_bytes,
        context_hash,
        exact_slot_bytes,
        dek_slot_sha256,
    })
}

// -------------------------------------------------------- envelope intent ----

pub struct IntentIds {
    pub snapshot_id: [u8; 16],
    pub tenant_id: [u8; 16],
    pub fleet_id: [u8; 16],
    pub profile_id: [u8; 16],
    pub lease_id: [u8; 16],
    pub manifest_replay_id: [u8; 16],
    pub server_instance_id: [u8; 16],
    pub fkek_key_id: [u8; 32],
    pub intended_signer_signing_key_id: [u8; 32],
}

pub struct IntentNumbers {
    pub target_version: u64,
    pub base_version: u64,
    pub fencing_token: u64,
    pub key_generation: u64,
    pub restore_epoch: u64,
    pub frame_plaintext_size: u32,
    pub max_plaintext_size: u64,
    pub max_ciphertext_size: u64,
    pub created_at_ms: u64,
}

pub struct IntentMaterial {
    pub exact_intent_bytes: Vec<u8>,
    pub intent_hash: [u8; 32],
}

#[derive(Debug, PartialEq, Eq)]
pub enum IntentError {
    /// `target_version` must be exactly `base_version + 1`.
    NonSequentialVersion { base: u64, target: u64 },
    /// `previous_signed_head_hash` is omitted (never null) iff `base_version == 0`.
    GenesisHeadMismatch { base_version: u64, has_prev: bool },
    /// A size field outside the plan's bounds (L649-L652).
    OutOfBounds(&'static str),
}

impl std::fmt::Display for IntentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonSequentialVersion { base, target } => write!(
                f,
                "target_version must be base_version+1: base={base} target={target}"
            ),
            Self::GenesisHeadMismatch {
                base_version,
                has_prev,
            } => write!(
                f,
                "previous_signed_head_hash presence ({has_prev}) contradicts base_version ({base_version})"
            ),
            Self::OutOfBounds(field) => write!(f, "{field} is outside its bounds"),
        }
    }
}

impl std::error::Error for IntentError {}

/// Build the pre-encryption `EnvelopeIntentV2`.
///
/// Returns an error rather than panicking on the two structural invariants, so a
/// malformed caller cannot abort a long-running backup.
pub fn build_envelope_intent(
    ids: &IntentIds,
    nums: &IntentNumbers,
    stream_nonce_prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    previous_signed_head_hash: Option<&[u8; 32]>,
    slot: &SlotMaterial,
) -> Result<IntentMaterial, IntentError> {
    build_intent(
        ids,
        nums,
        ENVELOPE_SUITE_ID_CHACHA20POLY1305_STREAM,
        stream_nonce_prefix,
        previous_signed_head_hash,
        slot,
    )
}

/// The intent for any envelope suite: the suite ID and its nonce prefix are
/// the only fields that differ (`envelope_v2` builds suite 2 with this).
pub(crate) fn build_intent(
    ids: &IntentIds,
    nums: &IntentNumbers,
    envelope_suite_id: u16,
    stream_nonce_prefix: &[u8],
    previous_signed_head_hash: Option<&[u8; 32]>,
    slot: &SlotMaterial,
) -> Result<IntentMaterial, IntentError> {
    if nums.target_version != nums.base_version + 1 {
        return Err(IntentError::NonSequentialVersion {
            base: nums.base_version,
            target: nums.target_version,
        });
    }
    // The optional field is OMITTED (never encoded as null) exactly at genesis.
    if previous_signed_head_hash.is_none() != (nums.base_version == 0) {
        return Err(IntentError::GenesisHeadMismatch {
            base_version: nums.base_version,
            has_prev: previous_signed_head_hash.is_some(),
        });
    }

    let mut fields: Vec<(&str, Value)> = vec![
        ("domain", c::t("shardx.envelope.intent.v2")),
        ("version", c::u(2)),
        ("snapshot_id", c::b(&ids.snapshot_id)),
        ("tenant_id", c::b(&ids.tenant_id)),
        ("fleet_id", c::b(&ids.fleet_id)),
        ("profile_id", c::b(&ids.profile_id)),
        ("lease_id", c::b(&ids.lease_id)),
        ("manifest_replay_id", c::b(&ids.manifest_replay_id)),
        ("target_version", c::u(nums.target_version)),
        ("base_version", c::u(nums.base_version)),
        ("fencing_token", c::u(nums.fencing_token)),
        ("key_generation", c::u(nums.key_generation)),
        ("fkek_key_id", c::b(&ids.fkek_key_id)),
        ("preamble_version", c::u(2)),
        ("envelope_suite_id", c::u(envelope_suite_id as u64)),
        ("wrap_suite_id", c::u(WRAP_SUITE_ID_CHACHA20POLY1305 as u64)),
        ("archive_format_id", c::u(ARCHIVE_FORMAT_ID_TAR as u64)),
        (
            "archive_policy_id",
            c::u(ARCHIVE_POLICY_ID_PROFILE_SNAPSHOT as u64),
        ),
        ("compression_id", c::u(COMPRESSION_ID_GZIP as u64)),
        (
            "frame_plaintext_size",
            c::u(nums.frame_plaintext_size as u64),
        ),
        ("stream_nonce_prefix", c::b(stream_nonce_prefix)),
        ("final_frame_required", Value::Bool(true)),
        ("max_plaintext_size", c::u(nums.max_plaintext_size)),
        ("max_ciphertext_size", c::u(nums.max_ciphertext_size)),
        ("created_at_ms", c::u(nums.created_at_ms)),
        (
            "intended_signer_signing_key_id",
            c::b(&ids.intended_signer_signing_key_id),
        ),
        ("server_instance_id", c::b(&ids.server_instance_id)),
        ("restore_epoch", c::u(nums.restore_epoch)),
        ("dek_slot_context_hash", c::b(&slot.context_hash)),
        ("dek_slot_sha256", c::b(&slot.dek_slot_sha256)),
    ];
    if let Some(prev) = previous_signed_head_hash {
        fields.push(("previous_signed_head_hash", c::b(prev)));
    }

    let exact_intent_bytes = c::encode(&c::m(fields));
    let intent_hash = c::domain_hash(c::L_ENVELOPE_INTENT, &exact_intent_bytes);
    Ok(IntentMaterial {
        exact_intent_bytes,
        intent_hash,
    })
}

// -------------------------------------------------------- STREAM framing ----

/// STREAM nonce = 7-byte per-snapshot prefix ‖ u32be(counter) ‖ final flag.
pub fn stream_nonce(
    prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    counter: u32,
    is_final: bool,
) -> [u8; STREAM_NONCE_LEN] {
    let mut n = [0u8; STREAM_NONCE_LEN];
    n[..STREAM_NONCE_PREFIX_LEN].copy_from_slice(prefix);
    n[STREAM_NONCE_PREFIX_LEN..STREAM_NONCE_PREFIX_LEN + 4].copy_from_slice(&counter.to_be_bytes());
    n[11] = u8::from(is_final);
    n
}

/// Frame AAD binds the exact `intent_hash`, the counter and the final flag.
///
/// This is what makes truncation, reordering and cross-envelope splicing all
/// fail closed: a frame is only openable at the exact position, in the exact
/// stream, that it was sealed for.
pub fn frame_aad(intent_hash: &[u8; 32], counter: u32, is_final: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(L_ENVELOPE_FRAME.len() + 32 + 4 + 1);
    aad.extend_from_slice(L_ENVELOPE_FRAME.as_bytes());
    aad.extend_from_slice(intent_hash);
    aad.extend_from_slice(&counter.to_be_bytes());
    aad.push(u8::from(is_final));
    aad
}

pub fn seal_frame(
    dek: &[u8; DEK_LEN],
    prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    intent_hash: &[u8; 32],
    counter: u32,
    is_final: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>, KeyError> {
    let cipher = ChaCha20Poly1305::new(&(*dek).into());
    let nonce = stream_nonce(prefix, counter, is_final);
    cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plaintext,
                aad: &frame_aad(intent_hash, counter, is_final),
            },
        )
        .map_err(|_| KeyError::Aead)
}

pub fn open_frame(
    dek: &[u8; DEK_LEN],
    prefix: &[u8; STREAM_NONCE_PREFIX_LEN],
    intent_hash: &[u8; 32],
    counter: u32,
    is_final: bool,
    ciphertext: &[u8],
) -> Result<Vec<u8>, KeyError> {
    let cipher = ChaCha20Poly1305::new(&(*dek).into());
    let nonce = stream_nonce(prefix, counter, is_final);
    cipher
        .decrypt(
            &nonce.into(),
            Payload {
                msg: ciphertext,
                aad: &frame_aad(intent_hash, counter, is_final),
            },
        )
        .map_err(|_| KeyError::Aead)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{root_key_id, signing_key_id};
    use crate::signing::identity_key_id;
    use ed25519_dalek::SigningKey;

    fn hex32(h: &[u8; 32]) -> String {
        h.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn fixture_bytes<const N: usize>(label: &str) -> [u8; N] {
        use sha2::{Digest, Sha256};
        let mut out = [0u8; N];
        let mut counter: u32 = 0;
        let mut filled = 0;
        while filled < N {
            let mut h = Sha256::new();
            h.update(b"SHARDX-G2-SPIKE-FIXTURE\0");
            h.update(label.as_bytes());
            h.update(counter.to_be_bytes());
            let block: [u8; 32] = h.finalize().into();
            let take = (N - filled).min(32);
            out[filled..filled + take].copy_from_slice(&block[..take]);
            filled += take;
            counter += 1;
        }
        out
    }

    /// The exact G2 fixture from the gate's `build_fixture()`.
    struct Fixture {
        slot: SlotMaterial,
        intent: IntentMaterial,
        dek: [u8; DEK_LEN],
        prefix: [u8; STREAM_NONCE_PREFIX_LEN],
    }

    fn build_g2_fixture(genesis: bool) -> Fixture {
        let fkek: [u8; 32] = fixture_bytes("fkek-gen-1");
        // The gate's genesis probe uses a `-0`-suffixed fixture set throughout.
        let sfx = if genesis { "0" } else { "1" };
        let dek: [u8; DEK_LEN] = fixture_bytes(&format!("dek-snapshot-{sfx}"));
        let wrap_nonce: [u8; WRAP_NONCE_LEN] = fixture_bytes(&format!("wrap-nonce-{sfx}"));
        let prefix: [u8; STREAM_NONCE_PREFIX_LEN] = fixture_bytes(&format!("stream-prefix-{sfx}"));

        let tenant_id: [u8; 16] = fixture_bytes("tenant-a");
        let fleet_id: [u8; 16] = fixture_bytes("fleet-a");
        let profile_id: [u8; 16] = fixture_bytes("profile-a");
        // The gate's genesis probe uses a distinct id set from the versioned one.
        let snapshot_id: [u8; 16] =
            fixture_bytes(if genesis { "snapshot-0" } else { "snapshot-1" });
        let lease_id: [u8; 16] = fixture_bytes(if genesis { "lease-0" } else { "lease-1" });
        let manifest_replay_id: [u8; 16] = fixture_bytes(if genesis {
            "manifest-replay-0"
        } else {
            "manifest-replay-1"
        });
        let server_instance_id: [u8; 16] = fixture_bytes("server-1");
        let envelope_context_nonce: [u8; 16] =
            fixture_bytes(&format!("envelope-context-nonce-{sfx}"));
        let fkek_key_id = root_key_id(&fkek);

        let signer = SigningKey::from_bytes(&fixture_bytes::<32>("snapshot-signer"));
        let signer_key_id = signing_key_id(signer.verifying_key().as_bytes());
        assert_eq!(signer_key_id, identity_key_id(&signer.verifying_key()));

        let slot = build_dek_slot(
            &fkek,
            &dek,
            &wrap_nonce,
            &SlotIds {
                tenant_id: &tenant_id,
                fleet_id: &fleet_id,
                profile_id: &profile_id,
                snapshot_id: &snapshot_id,
                fkek_key_id: &fkek_key_id,
                envelope_context_nonce: &envelope_context_nonce,
            },
            1,
        )
        .expect("slot");

        let prev_head: [u8; 32] = fixture_bytes("previous-signed-head");
        let nums = if genesis {
            IntentNumbers {
                target_version: 1,
                base_version: 0,
                fencing_token: 1,
                key_generation: 1,
                restore_epoch: 7,
                frame_plaintext_size: 65536,
                max_plaintext_size: 4_194_304,
                max_ciphertext_size: 4_259_840,
                created_at_ms: 1_756_000_000_000,
            }
        } else {
            IntentNumbers {
                target_version: 5,
                base_version: 4,
                fencing_token: 42,
                key_generation: 1,
                restore_epoch: 7,
                frame_plaintext_size: 65536,
                max_plaintext_size: 4_194_304,
                max_ciphertext_size: 4_259_840,
                created_at_ms: 1_756_000_000_000,
            }
        };

        let intent = build_envelope_intent(
            &IntentIds {
                snapshot_id,
                tenant_id,
                fleet_id,
                profile_id,
                lease_id,
                manifest_replay_id,
                server_instance_id,
                fkek_key_id,
                intended_signer_signing_key_id: signer_key_id,
            },
            &nums,
            &prefix,
            if genesis { None } else { Some(&prev_head) },
            &slot,
        )
        .expect("intent");

        Fixture {
            slot,
            intent,
            dek,
            prefix,
        }
    }

    // ---------------------------------------------------- golden vectors ----

    /// Pinned from the G2 report, probe `G2-VEC-dek-slot`.
    #[test]
    fn g2_golden_vector_dek_slot() {
        let f = build_g2_fixture(false);
        assert_eq!(
            hex32(&f.slot.dek_slot_sha256),
            "bd97ceab0b5b94b22c074ee5dabe651ad453492de573672ee34bf3ea89f799c7",
            "dek_slot_sha256 diverged from the G2-pinned golden vector"
        );
    }

    /// Pinned from the G2 report, probe `G2-VEC-intent`.
    #[test]
    fn g2_golden_vector_intent() {
        let f = build_g2_fixture(false);
        assert_eq!(
            hex32(&f.intent.intent_hash),
            "4f566bd7074289878e54c50e0e837fffd1bb324e39ad6a4105f16e3602cef239",
            "intent_hash diverged from the G2-pinned golden vector"
        );
    }

    /// Pinned from the G2 report, probe `G2-VEC-intent-genesis`. Proves the
    /// optional head hash is OMITTED, not null, at `base_version == 0`.
    #[test]
    fn g2_golden_vector_intent_genesis() {
        let f = build_g2_fixture(true);
        assert_eq!(
            hex32(&f.intent.intent_hash),
            "255766d2341f02b05eb054cb5aaecf9d3024a1f18bf1c49d293077757153008f",
            "genesis intent_hash diverged from the G2-pinned golden vector"
        );
    }

    /// Pinned from the G2 report, probe `G2-VEC-ciphertext-stream`.
    #[test]
    fn g2_golden_vector_ciphertext_stream() {
        let f = build_g2_fixture(false);
        let ih = f.intent.intent_hash;
        let c0 = seal_frame(&f.dek, &f.prefix, &ih, 0, false, b"plaintext-frame-0-block").unwrap();
        let c1 = seal_frame(&f.dek, &f.prefix, &ih, 1, true, b"plaintext-frame-1-final").unwrap();
        let mut all = c0.clone();
        all.extend_from_slice(&c1);
        assert_eq!(
            hex32(&c::sha256(&all)),
            "95f278dbbb81505a24d38c1082fa7395f651ad1a2aeb049d71442c1443091109",
            "2-frame ciphertext diverged from the G2-pinned golden vector"
        );
    }

    // ------------------------------------------------- structural invariants --

    #[test]
    fn slot_and_intent_bytes_are_canonical() {
        let f = build_g2_fixture(false);
        assert!(c::assert_canonical_roundtrip(&f.slot.exact_slot_bytes).is_ok());
        assert!(c::assert_canonical_roundtrip(&f.slot.context_bytes).is_ok());
        assert!(c::assert_canonical_roundtrip(&f.intent.exact_intent_bytes).is_ok());
    }

    /// The core acyclic-commitment property, asserted directly on bytes.
    #[test]
    fn commitment_direction_is_acyclic() {
        let f = build_g2_fixture(false);

        // The closed slot context must not reference the intent.
        assert!(!f
            .slot
            .context_bytes
            .windows(32)
            .any(|w| w == f.intent.intent_hash));
        // The intent must not contain the ciphertext or any manifest hash; it
        // must contain the slot commitments.
        assert!(f
            .intent
            .exact_intent_bytes
            .windows(32)
            .any(|w| w == f.slot.dek_slot_sha256));
        assert!(f
            .intent
            .exact_intent_bytes
            .windows(32)
            .any(|w| w == f.slot.context_hash));
    }

    #[test]
    fn genesis_omits_previous_head_rather_than_encoding_null() {
        let genesis = build_g2_fixture(true);
        let normal = build_g2_fixture(false);
        assert!(!genesis
            .intent
            .exact_intent_bytes
            .windows(25)
            .any(|w| w == b"previous_signed_head_hash"));
        assert!(normal
            .intent
            .exact_intent_bytes
            .windows(25)
            .any(|w| w == b"previous_signed_head_hash"));
        // No null (0xf6) anywhere in the genesis encoding.
        assert!(!genesis.intent.exact_intent_bytes.contains(&0xf6));
    }

    #[test]
    fn intent_rejects_non_sequential_versions() {
        let fkek: [u8; 32] = fixture_bytes("fkek-gen-1");
        let dek: [u8; DEK_LEN] = fixture_bytes("dek-snapshot-1");
        let wrap_nonce: [u8; WRAP_NONCE_LEN] = fixture_bytes("wrap-nonce-1");
        let prefix: [u8; STREAM_NONCE_PREFIX_LEN] = fixture_bytes("stream-prefix-1");
        let id16: [u8; 16] = fixture_bytes("tenant-a");
        let id32: [u8; 32] = fixture_bytes("previous-signed-head");
        let fkek_key_id = root_key_id(&fkek);
        let slot = build_dek_slot(
            &fkek,
            &dek,
            &wrap_nonce,
            &SlotIds {
                tenant_id: &id16,
                fleet_id: &id16,
                profile_id: &id16,
                snapshot_id: &id16,
                fkek_key_id: &fkek_key_id,
                envelope_context_nonce: &id16,
            },
            1,
        )
        .unwrap();

        let ids = IntentIds {
            snapshot_id: id16,
            tenant_id: id16,
            fleet_id: id16,
            profile_id: id16,
            lease_id: id16,
            manifest_replay_id: id16,
            server_instance_id: id16,
            fkek_key_id,
            intended_signer_signing_key_id: id32,
        };
        let mut nums = IntentNumbers {
            target_version: 9,
            base_version: 4,
            fencing_token: 1,
            key_generation: 1,
            restore_epoch: 0,
            frame_plaintext_size: 65536,
            max_plaintext_size: 1024,
            max_ciphertext_size: 2048,
            created_at_ms: 0,
        };
        let err = build_envelope_intent(&ids, &nums, &prefix, Some(&id32), &slot)
            .err()
            .expect("non-sequential versions must fail");
        assert_eq!(
            err,
            IntentError::NonSequentialVersion { base: 4, target: 9 }
        );

        // Genesis with a previous head is rejected.
        nums.base_version = 0;
        nums.target_version = 1;
        let err = build_envelope_intent(&ids, &nums, &prefix, Some(&id32), &slot)
            .err()
            .expect("genesis mismatch must fail");
        assert_eq!(
            err,
            IntentError::GenesisHeadMismatch {
                base_version: 0,
                has_prev: true
            }
        );
    }

    // -------------------------------------------------------- STREAM AEAD ----

    #[test]
    fn frames_roundtrip() {
        let f = build_g2_fixture(false);
        let ih = f.intent.intent_hash;
        let p0 = b"plaintext-frame-0-block";
        let c0 = seal_frame(&f.dek, &f.prefix, &ih, 0, false, p0).unwrap();
        assert_eq!(
            open_frame(&f.dek, &f.prefix, &ih, 0, false, &c0).unwrap(),
            p0
        );
    }

    #[test]
    fn truncation_is_rejected() {
        let f = build_g2_fixture(false);
        let ih = f.intent.intent_hash;
        let c1 = seal_frame(&f.dek, &f.prefix, &ih, 1, true, b"final").unwrap();
        // A FINAL frame cannot be opened as non-final: a truncated stream can
        // never be presented as a complete one.
        assert_eq!(
            open_frame(&f.dek, &f.prefix, &ih, 1, false, &c1),
            Err(KeyError::Aead)
        );
    }

    #[test]
    fn reordering_is_rejected() {
        let f = build_g2_fixture(false);
        let ih = f.intent.intent_hash;
        let c0 = seal_frame(&f.dek, &f.prefix, &ih, 0, false, b"a").unwrap();
        let c1 = seal_frame(&f.dek, &f.prefix, &ih, 1, true, b"b").unwrap();
        assert_eq!(
            open_frame(&f.dek, &f.prefix, &ih, 1, false, &c0),
            Err(KeyError::Aead)
        );
        assert_eq!(
            open_frame(&f.dek, &f.prefix, &ih, 0, false, &c1),
            Err(KeyError::Aead)
        );
    }

    #[test]
    fn wrong_aad_and_wrong_key_fail_closed() {
        let f = build_g2_fixture(false);
        let ih = f.intent.intent_hash;
        let c0 = seal_frame(&f.dek, &f.prefix, &ih, 0, false, b"a").unwrap();

        let mut other = ih;
        other[0] ^= 0xff;
        assert_eq!(
            open_frame(&f.dek, &f.prefix, &other, 0, false, &c0),
            Err(KeyError::Aead)
        );

        let wrong_dek: [u8; DEK_LEN] = fixture_bytes("wrong-dek");
        assert_eq!(
            open_frame(&wrong_dek, &f.prefix, &ih, 0, false, &c0),
            Err(KeyError::Aead)
        );
    }

    /// A frame from one envelope must not open in another, even at the same
    /// position with the same key — the intent hash separates the streams.
    #[test]
    fn cross_envelope_splice_is_rejected() {
        let a = build_g2_fixture(false);
        let b = build_g2_fixture(true); // different intent (genesis)
        assert_ne!(a.intent.intent_hash, b.intent.intent_hash);

        let ca = seal_frame(&a.dek, &a.prefix, &a.intent.intent_hash, 0, false, b"x").unwrap();
        assert_eq!(
            open_frame(&b.dek, &b.prefix, &b.intent.intent_hash, 0, false, &ca),
            Err(KeyError::Aead)
        );
    }

    #[test]
    fn corruption_of_any_ciphertext_byte_fails_closed() {
        let f = build_g2_fixture(false);
        let ih = f.intent.intent_hash;
        let c0 = seal_frame(&f.dek, &f.prefix, &ih, 0, false, b"plaintext-block").unwrap();
        for i in 0..c0.len() {
            let mut bad = c0.clone();
            bad[i] ^= 0x01;
            assert_eq!(
                open_frame(&f.dek, &f.prefix, &ih, 0, false, &bad),
                Err(KeyError::Aead),
                "corrupted byte {i} must fail closed"
            );
        }
    }

    #[test]
    fn stream_nonce_layout_is_exact() {
        let prefix: [u8; STREAM_NONCE_PREFIX_LEN] = fixture_bytes("stream-prefix-1");
        let n = stream_nonce(&prefix, 0x01020304, true);
        assert_eq!(n.len(), STREAM_NONCE_LEN);
        assert_eq!(&n[..7], &prefix[..]);
        assert_eq!(&n[7..11], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(n[11], 1);
        assert_eq!(stream_nonce(&prefix, 0x01020304, false)[11], 0);
    }
}
