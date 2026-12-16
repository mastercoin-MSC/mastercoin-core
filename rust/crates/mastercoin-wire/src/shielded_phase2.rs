//! Phase 2 (job 2-e) minimal prototype: note commitments, nullifiers, and the
//! on-chain nullifier-batch envelope.
//!
//! Wire/reference only: no proof system, no consensus code, no activation.
//! This module pins the Phase 2-a design (`doc/mastercoin/design/SHIELDED-PHASE2-PCD.md`)
//! hashing choices against the shipped `#271` PR-1 primitives and sketches the
//! batch envelope the G1 carrier study (`doc/mastercoin/design/SHIELDED-PHASE2-CARRIER.md`)
//! costed. Nothing here is consensus: the on-chain unit (32-byte nullifier vs
//! 64-byte envelope), payload numbers, and carrier encoding class are PR-3 scope
//! (design OQ-1/OQ-3), and any gate stays at `NEVER_ACTIVATED_BLOCK`.
//!
//! - Note commitment: [`phase2_commitment`] calls the shipped [`hash_commit_256`]
//!   (`SHA256("Mastercoin:NoteCommit:v3" || asset_id_u32_be || amount_u64_be ||
//!   blinding_32)`), i.e. the §3 formula. Layout note from §3: the shielded-v3
//!   note opening ([`NoteOpeningV3::commitment`]) uses the same hash with a
//!   trailing-NUL domain (`"Mastercoin:NoteCommit:v3\0"`) and additionally binds
//!   `owner_pq_root_32`; the two commitments are domain-separated and MUST differ
//!   for the same `(asset_id, amount, blinding)` (pinned by
//!   `shielded_phase2_commitment_domain_differs_from_v3_opening`). Which preimage
//!   is canonical for Phase 2 is a PR-3 decision; this prototype pins the
//!   [`hash_commit_256`] preimage by known-answer test.
//! - Nullifier: [`phase2_derive_nullifier`] reuses the shipped [`derive_nullifier_v3`]
//!   unchanged, per §2.1 (`HMAC-SHA256(key = "Mastercoin:Nullifier:v3",
//!   msg = nullifier_prf_seed_32 || note_commitment_32 || leaf_position_u32_be)`).
//!   There is deliberately NO new nullifier domain: the design reuses v3, so the
//!   prototype asserts equality with [`derive_nullifier_v3`], not difference.
//! - Envelope: [`encode_nullifier_batch`] / [`decode_nullifier_batch`] carry a batch
//!   of 32-byte nullifiers as `version_u16_be || pool_tag_u16_be || count_u32_be ||
//!   nullifier_32 * count`. The 8-byte header matches the G1 model's `H = 8`
//!   assumption (4 bytes version+type framing + 4 bytes pool/batch context).
//!
//! [`hash_commit_256`]: crate::pq_hash::hash_commit_256
//! [`derive_nullifier_v3`]: crate::shielded_v3::derive_nullifier_v3
//! [`NoteOpeningV3::commitment`]: crate::shielded_v3::NoteOpeningV3::commitment

use std::collections::BTreeSet;

use crate::error::WireError;
use crate::pq_hash::{ct_eq_32, hash_commit_256, ZeroizingSeed};
use crate::shielded_v3::{derive_nullifier_v3, MAX_SHIELDED_V3_AMOUNT};

/// Envelope format version for this Phase 2 prototype batch codec.
///
/// Standalone `u16` codec version, unrelated to the `u8` [`SHIELDED_V3_VERSION`]
/// bundle version: the two codecs never share a framing context.
///
/// [`SHIELDED_V3_VERSION`]: crate::shielded_v3::SHIELDED_V3_VERSION
pub const SHIELDED_PHASE2_BATCH_VERSION: u16 = 2;

/// Recommended (not consensus) pool tag for Phase 2 prototype batches: `0x5032`
/// (`"P2"` in ASCII, recognizable in hex dumps). The tag is carried opaquely;
/// decode preserves any value and PR-3 owns the registry.
pub const SHIELDED_PHASE2_POOL_TAG: u16 = 0x5032;

/// On-chain nullifier unit size: the 32-byte v3 nullifier (§2 default).
pub const SHIELDED_PHASE2_NULLIFIER_LEN: usize = 32;

/// Envelope header length: `version_u16_be || pool_tag_u16_be || count_u32_be`.
pub const SHIELDED_PHASE2_HEADER_LEN: usize = 8;

/// Maximum nullifiers per prototype batch (G1's largest modelled batch, `N = 1000`).
pub const MAX_SHIELDED_PHASE2_BATCH_NULLS: usize = 1000;

/// Maximum encoded batch length (`8 + 1000 * 32 = 32,008` bytes).
pub const MAX_SHIELDED_PHASE2_BATCH_BYTES: usize =
    SHIELDED_PHASE2_HEADER_LEN + MAX_SHIELDED_PHASE2_BATCH_NULLS * SHIELDED_PHASE2_NULLIFIER_LEN;

/// Phase 2 note commitment via the shipped [`hash_commit_256`]:
/// `SHA256("Mastercoin:NoteCommit:v3" || asset_id_u32_be || amount_u64_be || blinding_32)`.
///
/// Validation mirrors [`NoteOpeningV3`]: `asset_id` non-zero, `amount <= i64::MAX`
/// ([`MAX_SHIELDED_V3_AMOUNT`]), 256-bit `blinding` non-zero.
///
/// [`NoteOpeningV3`]: crate::shielded_v3::NoteOpeningV3
/// [`hash_commit_256`]: crate::pq_hash::hash_commit_256
pub fn phase2_commitment(
    asset_id: u32,
    amount: u64,
    blinding: &[u8; 32],
) -> Result<[u8; 32], WireError> {
    if asset_id == 0 {
        return Err(WireError::InvalidPayload(
            "phase2_commitment: asset_id must be non-zero".into(),
        ));
    }
    if amount > MAX_SHIELDED_V3_AMOUNT {
        return Err(WireError::InvalidPayload(format!(
            "phase2_commitment: amount {} exceeds MAX_INT_8_BYTES ({})",
            amount, MAX_SHIELDED_V3_AMOUNT
        )));
    }
    if ct_eq_32(blinding, &[0u8; 32]) {
        return Err(WireError::InvalidPayload(
            "phase2_commitment: 256-bit blinding randomness must not be all-zero".into(),
        ));
    }
    Ok(hash_commit_256(asset_id, amount, blinding))
}

/// Phase 2 nullifier derivation: thin reuse of the shipped [`derive_nullifier_v3`]
/// (design §2.1), unchanged domain and layout.
///
/// [`derive_nullifier_v3`]: crate::shielded_v3::derive_nullifier_v3
pub fn phase2_derive_nullifier(
    nullifier_prf_seed: &ZeroizingSeed,
    note_commitment: &[u8; 32],
    leaf_position: u32,
) -> Result<[u8; 32], WireError> {
    derive_nullifier_v3(nullifier_prf_seed, note_commitment, leaf_position)
}

/// Decoded Phase 2 nullifier batch: opaque `pool_tag` plus the nullifier units.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedPhase2Batch {
    pub pool_tag: u16,
    pub nullifiers: Vec<[u8; 32]>,
}

impl ShieldedPhase2Batch {
    /// Exact encoded length (`8 + 32 * nullifiers.len()`).
    pub fn encoded_len(&self) -> usize {
        SHIELDED_PHASE2_HEADER_LEN + self.nullifiers.len() * SHIELDED_PHASE2_NULLIFIER_LEN
    }

    /// Encode via [`encode_nullifier_batch`].
    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        encode_nullifier_batch(self.pool_tag, &self.nullifiers)
    }

    /// Decode via [`decode_nullifier_batch`].
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        decode_nullifier_batch(bytes)
    }
}

fn check_batch_nullifiers(nullifiers: &[[u8; 32]], ctx: &str) -> Result<(), WireError> {
    let mut seen: BTreeSet<[u8; 32]> = BTreeSet::new();
    for (idx, nf) in nullifiers.iter().enumerate() {
        if ct_eq_32(nf, &[0u8; 32]) {
            return Err(WireError::InvalidPayload(format!(
                "{} nullifier[{}] must not be all-zero",
                ctx, idx
            )));
        }
        if !seen.insert(*nf) {
            return Err(WireError::InvalidPayload(format!(
                "{} duplicate nullifier at index {}",
                ctx, idx
            )));
        }
    }
    Ok(())
}

/// Encode a batch of 32-byte nullifiers as
/// `version_u16_be || pool_tag_u16_be || count_u32_be || nullifier_32 * count`.
///
/// Rejects empty batches, batches over [`MAX_SHIELDED_PHASE2_BATCH_NULLS`],
/// all-zero nullifiers, and duplicate nullifiers within the batch.
pub fn encode_nullifier_batch(
    pool_tag: u16,
    nullifiers: &[[u8; 32]],
) -> Result<Vec<u8>, WireError> {
    if nullifiers.is_empty() {
        return Err(WireError::InvalidPayload(
            "encode_nullifier_batch: batch must contain at least one nullifier".into(),
        ));
    }
    if nullifiers.len() > MAX_SHIELDED_PHASE2_BATCH_NULLS {
        return Err(WireError::InvalidPayload(format!(
            "encode_nullifier_batch: count {} exceeds max {}",
            nullifiers.len(),
            MAX_SHIELDED_PHASE2_BATCH_NULLS
        )));
    }
    check_batch_nullifiers(nullifiers, "encode_nullifier_batch:")?;
    let mut out = Vec::with_capacity(
        SHIELDED_PHASE2_HEADER_LEN + nullifiers.len() * SHIELDED_PHASE2_NULLIFIER_LEN,
    );
    out.extend_from_slice(&SHIELDED_PHASE2_BATCH_VERSION.to_be_bytes());
    out.extend_from_slice(&pool_tag.to_be_bytes());
    out.extend_from_slice(&(nullifiers.len() as u32).to_be_bytes());
    for nf in nullifiers {
        out.extend_from_slice(nf);
    }
    Ok(out)
}

/// Decode a Phase 2 nullifier batch with strict length checks: the input must be
/// exactly `8 + 32 * count` bytes (truncated and oversized/trailing-byte inputs
/// are rejected), `version` must match [`SHIELDED_PHASE2_BATCH_VERSION`], `count`
/// must be within `1..=[`MAX_SHIELDED_PHASE2_BATCH_NULLS`]`, and every nullifier
/// must be non-zero and unique within the batch.
pub fn decode_nullifier_batch(bytes: &[u8]) -> Result<ShieldedPhase2Batch, WireError> {
    if bytes.len() < SHIELDED_PHASE2_HEADER_LEN {
        return Err(WireError::UnexpectedEof);
    }
    let version = u16::from_be_bytes([bytes[0], bytes[1]]);
    if version != SHIELDED_PHASE2_BATCH_VERSION {
        return Err(WireError::InvalidPayload(format!(
            "decode_nullifier_batch: unsupported version {} (expected {})",
            version, SHIELDED_PHASE2_BATCH_VERSION
        )));
    }
    let pool_tag = u16::from_be_bytes([bytes[2], bytes[3]]);
    let count = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if count == 0 {
        return Err(WireError::InvalidPayload(
            "decode_nullifier_batch: count must be at least 1".into(),
        ));
    }
    if (count as usize) > MAX_SHIELDED_PHASE2_BATCH_NULLS {
        return Err(WireError::InvalidPayload(format!(
            "decode_nullifier_batch: count {} exceeds max {}",
            count, MAX_SHIELDED_PHASE2_BATCH_NULLS
        )));
    }
    // `count <= 1000` here, so `8 + 32 * count` cannot overflow.
    let want = SHIELDED_PHASE2_HEADER_LEN + (count as usize) * SHIELDED_PHASE2_NULLIFIER_LEN;
    if bytes.len() != want {
        return Err(WireError::InvalidPayload(format!(
            "decode_nullifier_batch: expected {} bytes for count {}, got {}",
            want,
            count,
            bytes.len()
        )));
    }
    let mut nullifiers = Vec::with_capacity(count as usize);
    for idx in 0..(count as usize) {
        let off = SHIELDED_PHASE2_HEADER_LEN + idx * SHIELDED_PHASE2_NULLIFIER_LEN;
        let mut nf = [0u8; 32];
        nf.copy_from_slice(&bytes[off..off + SHIELDED_PHASE2_NULLIFIER_LEN]);
        nullifiers.push(nf);
    }
    check_batch_nullifiers(&nullifiers, "decode_nullifier_batch:")?;
    Ok(ShieldedPhase2Batch {
        pool_tag,
        nullifiers,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;
    use crate::hex;
    use crate::pq_hash::verify_hash_commit_256;
    use crate::shielded_v3::{derive_nullifier_prf_seed, NoteOpeningV3};

    /// `phase2_commitment(asset_id = 3, amount = 6_000_000_000, blinding = 0x11 * 32)`.
    const KAT_COMMITMENT_HEX: &str =
        "cc1726392f04d9288d7b860e72fe9b41b9f75665fd314c3a617b6c6dd5b578f1";
    /// `derive_nullifier_prf_seed(master_seed = 0x51 * 32)` intermediate.
    const KAT_PRF_SEED_HEX: &str =
        "602603856c3c3bb8da7a624883981ed176728f4cbbe11ac7163875405e649438";
    /// `phase2_derive_nullifier(prf, KAT_COMMITMENT, leaf_position = 0)`.
    const KAT_NULLIFIER_0_HEX: &str =
        "b05fefa9a0d662231345c62fe60b3b35c95cf46f37268a0794ce2ebeb0871359";
    /// `phase2_derive_nullifier(prf, KAT_COMMITMENT, leaf_position = 1)`.
    const KAT_NULLIFIER_1_HEX: &str =
        "e2bcd74887a1f629a55e35fe27a9b7b73b3b96cedf287214921d5f1507d98f8a";

    fn b32(hex_str: &str) -> [u8; 32] {
        let v = hex::decode(hex_str).unwrap();
        assert_eq!(v.len(), 32, "KAT vector must decode to 32 bytes");
        let mut out = [0u8; 32];
        out.copy_from_slice(&v);
        out
    }

    fn kat_prf_seed() -> ZeroizingSeed {
        let master = ZeroizingSeed::from_mut_array(&mut [0x51; 32]).unwrap();
        derive_nullifier_prf_seed(&master).unwrap()
    }

    #[test]
    fn shielded_phase2_commitment_known_answer() {
        let got = phase2_commitment(3, 6_000_000_000, &[0x11; 32]).unwrap();
        // Pin against the shipped function AND the hardcoded vector: either
        // changing without the other fails loudly.
        assert_eq!(got, hash_commit_256(3, 6_000_000_000, &[0x11; 32]));
        assert_eq!(got, b32(KAT_COMMITMENT_HEX));
        assert!(verify_hash_commit_256(&got, 3, 6_000_000_000, &[0x11; 32]));
        assert!(!verify_hash_commit_256(&got, 3, 6_000_000_001, &[0x11; 32]));

        // Validation mirrors NoteOpeningV3: zero asset, overflow amount, zero blinding.
        assert!(phase2_commitment(0, 6_000_000_000, &[0x11; 32]).is_err());
        assert!(phase2_commitment(3, MAX_SHIELDED_V3_AMOUNT + 1, &[0x11; 32]).is_err());
        assert!(phase2_commitment(3, 6_000_000_000, &[0u8; 32]).is_err());
        // Boundary amount i64::MAX is accepted.
        assert!(phase2_commitment(1, MAX_SHIELDED_V3_AMOUNT, &[0x11; 32]).is_ok());
    }

    #[test]
    fn shielded_phase2_nullifier_known_answer_reuses_v3() {
        let prf = kat_prf_seed();
        assert_eq!(*prf.as_bytes(), b32(KAT_PRF_SEED_HEX));
        let commitment = b32(KAT_COMMITMENT_HEX);
        let nf0 = phase2_derive_nullifier(&prf, &commitment, 0).unwrap();
        let nf1 = phase2_derive_nullifier(&prf, &commitment, 1).unwrap();
        assert_eq!(nf0, b32(KAT_NULLIFIER_0_HEX));
        assert_eq!(nf1, b32(KAT_NULLIFIER_1_HEX));
        assert_ne!(nf0, nf1);
        // Reuse, not a new domain: identical to the shipped v3 derivation.
        assert_eq!(
            nf0,
            derive_nullifier_v3(&prf, &commitment, 0).unwrap()
        );
        assert_eq!(
            nf1,
            derive_nullifier_v3(&prf, &commitment, 1).unwrap()
        );

        // Shipped validation passes through: zero commitment, out-of-tree leaf.
        assert!(phase2_derive_nullifier(&prf, &[0u8; 32], 0).is_err());
        assert!(phase2_derive_nullifier(&prf, &commitment, 1u32 << 20).is_err());
    }

    #[test]
    fn shielded_phase2_commitment_domain_differs_from_v3_opening() {
        // hash_commit_256 (domain "Mastercoin:NoteCommit:v3", no owner) vs
        // NoteOpeningV3::commitment (domain "...v3\0" + owner_pq_root binding):
        // the design's §3 layout note requires these to differ.
        let owner = [0x42; 32];
        let blinding = [0x11; 32];
        let phase2 = phase2_commitment(3, 6_000_000_000, &blinding).unwrap();
        let v3_opening = NoteOpeningV3::new(3, 6_000_000_000, owner, blinding).unwrap();
        let v3 = v3_opening.commitment().unwrap();
        assert_ne!(phase2, v3);
        // And neither verifies as the other.
        assert!(!v3_opening.verify_commitment(&phase2).unwrap());
        assert!(!verify_hash_commit_256(&v3, 3, 6_000_000_000, &blinding));
        // Sanity: distinct blindings still separate within the phase-2 domain.
        assert_ne!(
            phase2,
            phase2_commitment(3, 6_000_000_000, &[0x12; 32]).unwrap()
        );
    }

    #[test]
    fn shielded_phase2_batch_round_trip() {
        let nf0 = b32(KAT_NULLIFIER_0_HEX);
        let nf1 = b32(KAT_NULLIFIER_1_HEX);
        let nf2 = sha256(b"phase2-batch-third-nullifier");

        // Singleton round trip.
        let enc1 = encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &[nf0]).unwrap();
        assert_eq!(enc1.len(), SHIELDED_PHASE2_HEADER_LEN + 32);
        let dec1 = decode_nullifier_batch(&enc1).unwrap();
        assert_eq!(dec1.pool_tag, SHIELDED_PHASE2_POOL_TAG);
        assert_eq!(dec1.nullifiers, vec![nf0]);
        assert_eq!(dec1.encoded_len(), enc1.len());

        // Two-nullifier batch pins the exact wire bytes:
        // version 0002 || pool 5032 || count 00000002 || nf0 || nf1.
        let enc2 = encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &[nf0, nf1]).unwrap();
        assert_eq!(enc2.len(), SHIELDED_PHASE2_HEADER_LEN + 64);
        let mut want_hex = String::from("0002503200000002");
        want_hex.push_str(KAT_NULLIFIER_0_HEX);
        want_hex.push_str(KAT_NULLIFIER_1_HEX);
        assert_eq!(hex::encode(&enc2), want_hex);
        let dec2 = ShieldedPhase2Batch::decode(&enc2).unwrap();
        assert_eq!(dec2.pool_tag, SHIELDED_PHASE2_POOL_TAG);
        assert_eq!(dec2.nullifiers, vec![nf0, nf1]);
        assert_eq!(dec2.encode().unwrap(), enc2);

        // Non-default pool tag is carried opaquely.
        let enc3 = encode_nullifier_batch(0xbeef, &[nf0, nf1, nf2]).unwrap();
        let dec3 = decode_nullifier_batch(&enc3).unwrap();
        assert_eq!(dec3.pool_tag, 0xbeef);
        assert_eq!(dec3.nullifiers, vec![nf0, nf1, nf2]);
    }

    #[test]
    fn shielded_phase2_batch_rejects_truncated() {
        let nf0 = b32(KAT_NULLIFIER_0_HEX);
        let nf1 = b32(KAT_NULLIFIER_1_HEX);
        let enc = encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &[nf0, nf1]).unwrap();

        // Empty and short-header inputs: not even a header.
        assert_eq!(
            decode_nullifier_batch(&[]),
            Err(WireError::UnexpectedEof)
        );
        assert_eq!(
            decode_nullifier_batch(&enc[..7]),
            Err(WireError::UnexpectedEof)
        );
        // Header-only with count = 2: body missing.
        assert!(decode_nullifier_batch(&enc[..SHIELDED_PHASE2_HEADER_LEN]).is_err());
        // One body byte missing.
        assert!(decode_nullifier_batch(&enc[..enc.len() - 1]).is_err());
        // Exactly one nullifier body with count = 2: still truncated.
        assert!(decode_nullifier_batch(&enc[..SHIELDED_PHASE2_HEADER_LEN + 32]).is_err());
    }

    #[test]
    fn shielded_phase2_batch_rejects_oversized() {
        let nf0 = b32(KAT_NULLIFIER_0_HEX);
        let nf1 = b32(KAT_NULLIFIER_1_HEX);
        let enc = encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &[nf0, nf1]).unwrap();

        // Any trailing bytes, even one, are rejected.
        let mut trailing = enc.clone();
        trailing.push(0x00);
        assert!(decode_nullifier_batch(&trailing).is_err());
        let mut trailing32 = enc.clone();
        trailing32.extend_from_slice(&[0x77; 32]);
        assert!(decode_nullifier_batch(&trailing32).is_err());

        // Hand-inflated count (3 bodies claimed, 2 present) is rejected.
        let mut bad_count = enc.clone();
        bad_count[4..8].copy_from_slice(&3u32.to_be_bytes());
        assert!(decode_nullifier_batch(&bad_count).is_err());

        // Count over the 1000-batch cap is rejected even before length checks.
        let mut huge = Vec::from([0x00, 0x02, 0x50, 0x32]);
        huge.extend_from_slice(&((MAX_SHIELDED_PHASE2_BATCH_NULLS as u32) + 1).to_be_bytes());
        assert!(decode_nullifier_batch(&huge).is_err());

        // Encode side enforces the same cap.
        let many = vec![nf0; MAX_SHIELDED_PHASE2_BATCH_NULLS + 1];
        assert!(encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &many).is_err());
        // ... but distinct-nullifier cap-sized batches are buildable in principle;
        // spot-check the length ceiling constant instead of hashing 1000 nullifiers.
        assert_eq!(
            MAX_SHIELDED_PHASE2_BATCH_BYTES,
            SHIELDED_PHASE2_HEADER_LEN
                + MAX_SHIELDED_PHASE2_BATCH_NULLS * SHIELDED_PHASE2_NULLIFIER_LEN
        );
        assert_eq!(MAX_SHIELDED_PHASE2_BATCH_BYTES, 32_008);
    }

    #[test]
    fn shielded_phase2_batch_rejects_duplicates() {
        let nf0 = b32(KAT_NULLIFIER_0_HEX);
        let nf1 = b32(KAT_NULLIFIER_1_HEX);

        // Encode refuses to build a batch with a repeated nullifier.
        assert!(encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &[nf0, nf1, nf0]).is_err());
        assert!(encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &[nf0, nf0]).is_err());

        // Decode rejects a hand-built batch carrying a duplicate.
        let mut dup = Vec::from([0x00, 0x02, 0x50, 0x32]);
        dup.extend_from_slice(&2u32.to_be_bytes());
        dup.extend_from_slice(&nf1);
        dup.extend_from_slice(&nf1);
        assert!(decode_nullifier_batch(&dup).is_err());

        // All-zero nullifiers are rejected on both paths.
        assert!(encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &[nf0, [0u8; 32]]).is_err());
        let mut zeroed = encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &[nf0]).unwrap();
        for b in zeroed.iter_mut().skip(SHIELDED_PHASE2_HEADER_LEN) {
            *b = 0;
        }
        assert!(decode_nullifier_batch(&zeroed).is_err());
    }

    #[test]
    fn shielded_phase2_batch_rejects_bad_version_and_empty() {
        let nf0 = b32(KAT_NULLIFIER_0_HEX);
        let enc = encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &[nf0]).unwrap();

        // Unknown versions are rejected (neighboring values both sides).
        for bad in [0u16, 1, 3, 0x0200, u16::MAX] {
            let mut v = enc.clone();
            v[0..2].copy_from_slice(&bad.to_be_bytes());
            assert!(
                decode_nullifier_batch(&v).is_err(),
                "version {} must be rejected",
                bad
            );
        }

        // Empty batch: count = 0 header decodes to an error, and encode refuses
        // to build one.
        let mut empty = Vec::from([0x00, 0x02, 0x50, 0x32]);
        empty.extend_from_slice(&0u32.to_be_bytes());
        assert!(decode_nullifier_batch(&empty).is_err());
        let none: &[[u8; 32]] = &[];
        assert!(encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, none).is_err());
    }
}
