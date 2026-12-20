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
//! - Note commitment: [`phase2_commitment`] delegates to the shipped 5-field
//!   [`NoteOpeningV3::commitment`]
//!   (`SHA256("Mastercoin:NoteCommit:v3\0" || asset_id_u32_be || amount_u64_be ||
//!   owner_pq_root_32 || prf_seed_hash_32 || blinding_32)`). Binding
//!   `owner_pq_root` stops a sender re-opening a recipient's note under the
//!   sender's own root, and binding `prf_seed_hash` (CP-07) stops a spender
//!   re-spending one note under fresh PRF seeds for fresh, unspent nullifiers.
//!   The legacy 3-field [`hash_commit_256`] preimage binds neither field and
//!   MUST differ from this commitment for the same `(asset_id, amount,
//!   blinding)` (pinned by `shielded_phase2_commitment_known_answer`).
//! - Nullifier: [`phase2_derive_nullifier`] reuses the shipped [`derive_nullifier_v3`]
//!   unchanged, per §2.1 (`HMAC-SHA256(key = "Mastercoin:Nullifier:v3",
//!   msg = nullifier_prf_seed_32 || note_commitment_32 || leaf_position_u32_be)`).
//!   There is deliberately NO new nullifier domain: the design reuses v3, so the
//!   prototype asserts equality with [`derive_nullifier_v3`], not difference.
//!   Spend paths use [`phase2_derive_nullifier_bound`], which first checks the
//!   presented seed against the `prf_seed_hash` committed in the opening (the
//!   same check `ShieldedV3Bundle::verify_with_openings` performs on `main`);
//!   the raw derivation is a KAT/reuse pin only, like [`derive_nullifier_v3`]
//!   itself.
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
use crate::pq_hash::{ct_eq_32, ZeroizingSeed};
use crate::shielded_v3::{derive_nullifier_v3, prf_seed_hash_v3, NoteOpeningV3};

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

/// Phase 2 note commitment: the shipped 5-field [`NoteOpeningV3::commitment`],
/// `SHA256("Mastercoin:NoteCommit:v3\0" || asset_id_u32_be || amount_u64_be ||
/// owner_pq_root_32 || prf_seed_hash_32 || blinding_32)`.
///
/// Delegating to [`NoteOpeningV3`] binds all five fields and inherits its
/// validation exactly: `asset_id` non-zero, `amount <= i64::MAX`, and
/// `owner_pq_root`, `prf_seed_hash`, and `blinding` all non-zero (the opening
/// scrubs its copy of `blinding` on any error). `prf_seed_hash` must be
/// [`prf_seed_hash_v3`] of the owner's nullifier PRF seed.
///
/// [`NoteOpeningV3`]: crate::shielded_v3::NoteOpeningV3
/// [`NoteOpeningV3::commitment`]: crate::shielded_v3::NoteOpeningV3::commitment
/// [`prf_seed_hash_v3`]: crate::shielded_v3::prf_seed_hash_v3
pub fn phase2_commitment(
    asset_id: u32,
    amount: u64,
    owner_pq_root: [u8; 32],
    prf_seed_hash: [u8; 32],
    blinding: &[u8; 32],
) -> Result<[u8; 32], WireError> {
    NoteOpeningV3::new(asset_id, amount, owner_pq_root, prf_seed_hash, *blinding)?.commitment()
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

/// Seed-bound Phase 2 nullifier derivation for spend paths: refuse unless the
/// presented seed hashes to the `prf_seed_hash` committed in `opening`, then
/// derive the nullifier from the opening's own 5-field commitment.
///
/// This is the CP-07 enforcement point. Without it, a spender who knows a
/// note's opening could pick a fresh seed per spend and derive a fresh,
/// never-seen nullifier each time, so a spent-nullifier set would never fire.
/// With the seed bound, the same opening at the same leaf always derives the
/// same nullifier, and any other seed is refused before derivation — the same
/// constant-time check `ShieldedV3Bundle::verify_with_openings` performs.
pub fn phase2_derive_nullifier_bound(
    opening: &NoteOpeningV3,
    nullifier_prf_seed: &ZeroizingSeed,
    leaf_position: u32,
) -> Result<[u8; 32], WireError> {
    if !ct_eq_32(&prf_seed_hash_v3(nullifier_prf_seed), &opening.prf_seed_hash) {
        return Err(WireError::InvalidPayload(
            "phase2_derive_nullifier_bound: nullifier PRF seed does not match the \
             prf_seed_hash committed in the note opening"
                .into(),
        ));
    }
    let note_commitment = opening.commitment()?;
    derive_nullifier_v3(nullifier_prf_seed, &note_commitment, leaf_position)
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
    use crate::pq_hash::{hash_commit_256, verify_hash_commit_256};
    use crate::shielded_v3::{
        derive_nullifier_prf_seed, NoteOpeningV3, MAX_SHIELDED_V3_AMOUNT,
        MAX_SHIELDED_V3_TREE_LEAVES,
    };

    const KAT_ASSET_ID: u32 = 3;
    const KAT_AMOUNT: u64 = 6_000_000_000;
    const KAT_OWNER: [u8; 32] = [0x42; 32];
    const KAT_BLINDING: [u8; 32] = [0x11; 32];
    /// `prf_seed_hash_v3(kat_prf_seed())`.
    const KAT_PRF_SEED_HASH_HEX: &str =
        "ffbccf75f04b8c8c16f601adc6c996396631340c0578949b511fac1102f689db";
    /// `phase2_commitment(3, 6e9, KAT_OWNER, KAT_PRF_SEED_HASH, KAT_BLINDING)`:
    /// the 5-field `NoteOpeningV3::commitment`, recomputed independently as
    /// `SHA256("Mastercoin:NoteCommit:v3\0" || ...)` over the five fields.
    const KAT_COMMITMENT_HEX: &str =
        "734af30b446020d2db538d2b01b7b241070c987565e8da6669ed2f59f97ced0c";
    /// `derive_nullifier_prf_seed(master_seed = 0x51 * 32)` intermediate.
    const KAT_PRF_SEED_HEX: &str =
        "602603856c3c3bb8da7a624883981ed176728f4cbbe11ac7163875405e649438";
    /// `phase2_derive_nullifier(prf, KAT_COMMITMENT, leaf_position = 0)`.
    const KAT_NULLIFIER_0_HEX: &str =
        "dad86d7b64117f27e73428b8bcac22816b334bf3a34e367e928b226b59d2320e";
    /// `phase2_derive_nullifier(prf, KAT_COMMITMENT, leaf_position = 1)`.
    const KAT_NULLIFIER_1_HEX: &str =
        "9ca5426421fd1f64bb1caf0f7981b655ee93faca0549e7d5c83dff414a914544";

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

    fn kat_opening(owner: [u8; 32], prf_seed_hash: [u8; 32]) -> NoteOpeningV3 {
        NoteOpeningV3::new(KAT_ASSET_ID, KAT_AMOUNT, owner, prf_seed_hash, KAT_BLINDING).unwrap()
    }

    /// `n` distinct, non-zero nullifiers: only the batch cap can reject a
    /// batch built from these (B10/B12 mutation kill for the cap checks).
    fn distinct_nullifiers(n: usize) -> Vec<[u8; 32]> {
        (1..=n as u32)
            .map(|i| {
                let mut nf = [0u8; 32];
                nf[..4].copy_from_slice(&i.to_be_bytes());
                nf[31] = 0xab;
                nf
            })
            .collect()
    }

    #[test]
    fn shielded_phase2_commitment_known_answer() {
        let prf_seed_hash = b32(KAT_PRF_SEED_HASH_HEX);
        assert_eq!(prf_seed_hash, prf_seed_hash_v3(&kat_prf_seed()));
        let got = phase2_commitment(
            KAT_ASSET_ID,
            KAT_AMOUNT,
            KAT_OWNER,
            prf_seed_hash,
            &KAT_BLINDING,
        )
        .unwrap();
        // Pin against the shipped 5-field opening AND the hardcoded vector:
        // either changing without the other fails loudly.
        let opening = kat_opening(KAT_OWNER, prf_seed_hash);
        assert_eq!(got, opening.commitment().unwrap());
        assert_eq!(got, b32(KAT_COMMITMENT_HEX));
        assert!(opening.verify_commitment(&got).unwrap());
        // The legacy 3-field preimage binds neither owner nor seed hash and
        // must not collide with or verify as the 5-field commitment.
        let legacy = hash_commit_256(KAT_ASSET_ID, KAT_AMOUNT, &KAT_BLINDING);
        assert_ne!(got, legacy);
        assert!(!verify_hash_commit_256(&got, KAT_ASSET_ID, KAT_AMOUNT, &KAT_BLINDING));
        assert!(!opening.verify_commitment(&legacy).unwrap());

        // Boundaries (B12), inherited from NoteOpeningV3 by delegation:
        // asset_id 0 refused, u32::MAX accepted; amount 0 and i64::MAX
        // accepted, i64::MAX + 1 and u64::MAX refused; every 32-byte field
        // refused when all-zero.
        let ok = |asset_id, amount, owner, seed_hash, blinding: &[u8; 32]| {
            phase2_commitment(asset_id, amount, owner, seed_hash, blinding)
        };
        assert!(ok(0, KAT_AMOUNT, KAT_OWNER, prf_seed_hash, &KAT_BLINDING).is_err());
        assert!(ok(u32::MAX, KAT_AMOUNT, KAT_OWNER, prf_seed_hash, &KAT_BLINDING).is_ok());
        assert!(ok(KAT_ASSET_ID, 0, KAT_OWNER, prf_seed_hash, &KAT_BLINDING).is_ok());
        assert!(ok(
            KAT_ASSET_ID,
            MAX_SHIELDED_V3_AMOUNT,
            KAT_OWNER,
            prf_seed_hash,
            &KAT_BLINDING
        )
        .is_ok());
        assert_eq!(MAX_SHIELDED_V3_AMOUNT, i64::MAX as u64);
        assert!(ok(
            KAT_ASSET_ID,
            MAX_SHIELDED_V3_AMOUNT + 1,
            KAT_OWNER,
            prf_seed_hash,
            &KAT_BLINDING
        )
        .is_err());
        assert!(ok(KAT_ASSET_ID, u64::MAX, KAT_OWNER, prf_seed_hash, &KAT_BLINDING).is_err());
        assert!(ok(KAT_ASSET_ID, KAT_AMOUNT, [0u8; 32], prf_seed_hash, &KAT_BLINDING).is_err());
        assert!(ok(KAT_ASSET_ID, KAT_AMOUNT, KAT_OWNER, [0u8; 32], &KAT_BLINDING).is_err());
        assert!(ok(KAT_ASSET_ID, KAT_AMOUNT, KAT_OWNER, prf_seed_hash, &[0u8; 32]).is_err());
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
        // Leaf boundaries (B12): 0 and capacity - 1 accepted, capacity and
        // u32::MAX refused.
        assert_eq!(MAX_SHIELDED_V3_TREE_LEAVES, 1u32 << 20);
        assert!(phase2_derive_nullifier(&prf, &commitment, 0).is_ok());
        assert!(
            phase2_derive_nullifier(&prf, &commitment, MAX_SHIELDED_V3_TREE_LEAVES - 1).is_ok()
        );
        assert!(phase2_derive_nullifier(&prf, &commitment, MAX_SHIELDED_V3_TREE_LEAVES).is_err());
        assert!(phase2_derive_nullifier(&prf, &commitment, u32::MAX).is_err());
    }

    #[test]
    fn shielded_phase2_attack_owner_substitution_refused() {
        // Attack: a sender who knows (asset, amount, blinding, seed hash) of
        // a note created for a recipient re-opens it under the sender's own
        // owner_pq_root, so the sender — not the recipient — can spend it.
        // With owner_pq_root bound in the 5-field commitment, the substituted
        // opening produces a different commitment and does not verify
        // against the recipient's. (The old 3-field preimage collided here.)
        let prf_seed_hash = prf_seed_hash_v3(&kat_prf_seed());
        let recipient = [0x42; 32];
        let attacker = [0x99; 32];
        let recipient_opening = kat_opening(recipient, prf_seed_hash);
        let recipient_commitment = recipient_opening.commitment().unwrap();
        assert_eq!(
            recipient_commitment,
            phase2_commitment(
                KAT_ASSET_ID,
                KAT_AMOUNT,
                recipient,
                prf_seed_hash,
                &KAT_BLINDING
            )
            .unwrap()
        );

        let attacker_opening = kat_opening(attacker, prf_seed_hash);
        let attacker_commitment = phase2_commitment(
            KAT_ASSET_ID,
            KAT_AMOUNT,
            attacker,
            prf_seed_hash,
            &KAT_BLINDING,
        )
        .unwrap();
        assert_ne!(attacker_commitment, recipient_commitment);
        assert!(!attacker_opening
            .verify_commitment(&recipient_commitment)
            .unwrap());
        // Sanity: each opening still verifies against its own commitment,
        // and distinct blindings still separate.
        assert!(attacker_opening
            .verify_commitment(&attacker_commitment)
            .unwrap());
        assert_ne!(
            recipient_commitment,
            phase2_commitment(
                KAT_ASSET_ID,
                KAT_AMOUNT,
                recipient,
                prf_seed_hash,
                &[0x12; 32]
            )
            .unwrap()
        );
    }

    #[test]
    fn shielded_phase2_attack_fresh_seed_double_spend_refused() {
        // CP-07 attack: spend a note once, then spend it again presenting a
        // fresh nullifier PRF seed so the second spend derives a brand-new
        // nullifier that no spent-nullifier set has seen. The bound
        // derivation refuses any seed but the one whose hash the note
        // committed to, and the one bound seed derives deterministically,
        // so a second spend re-derives the already-spent nullifier.
        let real_seed = kat_prf_seed();
        let opening = kat_opening(KAT_OWNER, prf_seed_hash_v3(&real_seed));
        let commitment = opening.commitment().unwrap();

        // First (honest) spend at leaf 7 succeeds and matches raw v3.
        let nf_first = phase2_derive_nullifier_bound(&opening, &real_seed, 7).unwrap();
        assert_eq!(
            nf_first,
            phase2_derive_nullifier(&real_seed, &commitment, 7).unwrap()
        );
        // A replay with the bound seed re-derives the same nullifier, so a
        // spent set containing nf_first catches it.
        let nf_replay = phase2_derive_nullifier_bound(&opening, &real_seed, 7).unwrap();
        assert_eq!(nf_replay, nf_first);

        // Fresh-seed double-spend: raw derivation under a new seed really
        // would yield a different, never-spent nullifier — which is why the
        // binding matters — but the bound spend path refuses the seed.
        let fresh_master = ZeroizingSeed::from_mut_array(&mut [0x52; 32]).unwrap();
        let fresh_seed = derive_nullifier_prf_seed(&fresh_master).unwrap();
        let nf_fresh_raw = phase2_derive_nullifier(&fresh_seed, &commitment, 7).unwrap();
        assert_ne!(nf_fresh_raw, nf_first);
        assert!(phase2_derive_nullifier_bound(&opening, &fresh_seed, 7).is_err());

        // Nor can the attacker re-commit the note to the fresh seed: an
        // opening carrying the fresh seed hash does not verify against the
        // original commitment.
        let fresh_opening = kat_opening(KAT_OWNER, prf_seed_hash_v3(&fresh_seed));
        assert!(!fresh_opening.verify_commitment(&commitment).unwrap());
        assert_ne!(fresh_opening.commitment().unwrap(), commitment);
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
        // Header count u32::MAX (B12): refused by the cap before any length
        // arithmetic or allocation, and without panicking.
        let mut max_count = Vec::from([0x00, 0x02, 0x50, 0x32]);
        max_count.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode_nullifier_batch(&max_count).is_err());

        // Cap boundaries with DISTINCT non-zero nullifiers (B10/B12 mutation
        // kill: the previous encode test used 1001 copies of one nullifier,
        // which the duplicate check rejects even with the cap deleted, and
        // the decode test used a header-only body, which the length check
        // rejects on its own). Exactly 1000 encodes and round-trips; 1001
        // is refused on both paths by the cap alone.
        assert_eq!(
            MAX_SHIELDED_PHASE2_BATCH_BYTES,
            SHIELDED_PHASE2_HEADER_LEN
                + MAX_SHIELDED_PHASE2_BATCH_NULLS * SHIELDED_PHASE2_NULLIFIER_LEN
        );
        assert_eq!(MAX_SHIELDED_PHASE2_BATCH_BYTES, 32_008);
        let at_cap = distinct_nullifiers(MAX_SHIELDED_PHASE2_BATCH_NULLS);
        let enc_cap = encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &at_cap).unwrap();
        assert_eq!(enc_cap.len(), MAX_SHIELDED_PHASE2_BATCH_BYTES);
        let dec_cap = decode_nullifier_batch(&enc_cap).unwrap();
        assert_eq!(dec_cap.nullifiers, at_cap);

        let over_cap = distinct_nullifiers(MAX_SHIELDED_PHASE2_BATCH_NULLS + 1);
        assert!(encode_nullifier_batch(SHIELDED_PHASE2_POOL_TAG, &over_cap).is_err());
        // Hand-built exact-length 1001-body: length, uniqueness, and
        // non-zero checks all pass, so only the count cap can refuse it.
        let mut over_wire = Vec::from([0x00, 0x02, 0x50, 0x32]);
        over_wire.extend_from_slice(&((MAX_SHIELDED_PHASE2_BATCH_NULLS as u32) + 1).to_be_bytes());
        for nf in &over_cap {
            over_wire.extend_from_slice(nf);
        }
        assert_eq!(
            over_wire.len(),
            SHIELDED_PHASE2_HEADER_LEN
                + (MAX_SHIELDED_PHASE2_BATCH_NULLS + 1) * SHIELDED_PHASE2_NULLIFIER_LEN
        );
        assert!(decode_nullifier_batch(&over_wire).is_err());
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
