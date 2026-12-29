//! Confidential Asset Blinding & 1-of-K Asset Surjection Proofs (Milestone 2).
//!
//! Hides *which* Omni property an output carries while preserving strict per-asset
//! value conservation across multi-asset transfers and Atomic Shielded DEX Swaps:
//!
//!   - Blinded asset tag:     A_out = H_{asset_id} + r_a * G
//!   - Output commitment:     C_out = v * A_out + r_v * G
//!                                  = v * H_{asset_id} + (v * r_a + r_v) * G
//!   - Bulletproof range:     proves 0 <= v < 2^64 with value base A_out
//!   - Asset surjection:      1-of-K ring signature proving A_out - H_{a_j} = r_a * G
//!                            for some allowed pool asset a_j without revealing j.

use crate::secp256k1::{
    asset_generator, ct_select_scalar, ct_select_u32, hash_scalar, mul_g, mul_g_ct, point_add,
    point_add_ct, point_sub, point_sub_ct, random_scalar_from_urandom, scalar_mul, scalar_mul_ct,
    zeroize_u64s, AffinePoint, Scalar,
};

/// Branchless `1` iff `a == b`, else `0` (for CT scatter of ring arrays).
#[inline(always)]
fn ct_eq_usize(a: usize, b: usize) -> u64 {
    let d = (a ^ b) as u64;
    let nz = (d | d.wrapping_neg()) >> 63;
    core::hint::black_box(1u64 ^ nz)
}
use crate::sha256::Sha256;

/// Domain tag for Asset Surjection AOS ring challenges (v3 binds the ordered
/// `allowed_asset_ids` set digest and the step index `i`, preventing cyclic-shift
/// and duplicate-asset Frozen Heart forgeries).
pub const SURJECTION_CHALLENGE_DOMAIN: &[u8] = b"Mastercoin:AssetSurjection:v3";

/// Domain-separated commitment to the full `allowed_asset_ids` vector.
pub fn surjection_assets_digest(allowed_asset_ids: &[u32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"Mastercoin:AssetSurjection:Assets:v3");
    h.update(&(allowed_asset_ids.len() as u16).to_be_bytes());
    for &aid in allowed_asset_ids {
        h.update(&aid.to_be_bytes());
    }
    h.finalize()
}

fn has_duplicate_asset_ids(allowed_asset_ids: &[u32]) -> bool {
    for i in 0..allowed_asset_ids.len() {
        for j in (i + 1)..allowed_asset_ids.len() {
            if allowed_asset_ids[i] == allowed_asset_ids[j] {
                return true;
            }
        }
    }
    false
}

/// Division-free, branchless `(idx + 1) % len` for `0 <= idx < len`.
#[inline(always)]
fn wrap_inc_ct(idx: usize, len: usize) -> usize {
    let next = idx + 1;
    let diff = next ^ len;
    let nz = (diff | diff.wrapping_neg()) >> (usize::BITS - 1);
    let mask = core::hint::black_box(0usize.wrapping_sub(nz));
    next & mask
}

#[derive(Clone, Debug)]
pub struct AssetSurjectionProof {
    pub c0: Scalar,
    pub responses: Vec<Scalar>,
}

impl AssetSurjectionProof {
    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + 32 + self.responses.len() * 32);
        out.extend_from_slice(&(self.responses.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.c0.to_be_bytes());
        for s in &self.responses {
            out.extend_from_slice(&s.to_be_bytes());
        }
        out
    }

    pub fn deserialize(data: &[u8]) -> Result<Self, String> {
        if data.len() < 34 {
            return Err("surjection proof too short".to_string());
        }
        let k = u16::from_be_bytes(data[0..2].try_into().unwrap()) as usize;
        if data.len() != 34 + k * 32 {
            return Err(format!(
                "surjection proof length mismatch: expected {}, got {}",
                34 + k * 32,
                data.len()
            ));
        }
        let c0 = Scalar::from_be_bytes_exact(&data[2..34].try_into().unwrap())
            .ok_or_else(|| "surjection c0 >= N".to_string())?;
        let mut responses = Vec::with_capacity(k);
        let mut pos = 34;
        for _ in 0..k {
            let s = Scalar::from_be_bytes_exact(&data[pos..pos + 32].try_into().unwrap())
                .ok_or_else(|| "surjection response >= N".to_string())?;
            responses.push(s);
            pos += 32;
        }
        Ok(AssetSurjectionProof { c0, responses })
    }
}

/// Create a blinded asset tag A_out = H_{asset_id} + r_a * G.
pub fn blind_asset_tag(asset_id: u32) -> (AffinePoint, Scalar) {
    let r_a = random_scalar_from_urandom();
    let tag = point_add_ct(asset_generator(asset_id), mul_g_ct(r_a));
    (tag, r_a)
}

/// Prove that `blinded_tag` is a blinding of `allowed_asset_ids[secret_pos]` (without revealing `secret_pos`).
///
/// PRIV-M8: the AOS chain is computed in sequential traversal-order
/// buffers, then scattered into index order with branchless
/// `ct_select_scalar` over every (index, step) pair. At each step the
/// visited asset id is fetched with a CT gather that reads every
/// `allowed_asset_ids` entry in fixed order, and all curve arithmetic
/// in the loop uses the `*_ct` fixed-sequence ops — because every
/// response/challenge is public once the proof is published,
/// variable-time ops on them would leak `secret_pos` through a
/// Hamming-weight timing trace.
pub fn prove_asset_surjection(
    allowed_asset_ids: &[u32],
    secret_pos: usize,
    mut r_a: Scalar,
    blinded_tag: AffinePoint,
    context: &[u8],
) -> Result<AssetSurjectionProof, String> {
    let k = allowed_asset_ids.len();
    if k == 0 || k > u16::MAX as usize || secret_pos >= k {
        zeroize_u64s(&mut r_a.0);
        return Err("invalid allowed_asset_ids or secret_pos".to_string());
    }
    if has_duplicate_asset_ids(allowed_asset_ids) {
        zeroize_u64s(&mut r_a.0);
        return Err("duplicate asset_id in allowed_asset_ids".to_string());
    }
    let assets_digest = surjection_assets_digest(allowed_asset_ids);
    let tag_bytes = blinded_tag.to_bytes();
    // Sequential traversal buffers: step t maps to ring index
    // `(secret_pos + 1 + t) % k` for challenges and to the visited index for
    // responses. Pushes are append-only, so access order is secret-independent.
    let mut seq_challenges: Vec<Scalar> = Vec::with_capacity(k);
    let mut seq_responses: Vec<Scalar> = Vec::with_capacity(k);
    let mut alpha = random_scalar_from_urandom();
    let l_k = mul_g_ct(alpha);
    seq_challenges.push(hash_scalar(
        SURJECTION_CHALLENGE_DOMAIN,
        &[
            context,
            &assets_digest,
            &(secret_pos as u16).to_be_bytes(),
            &tag_bytes,
            &l_k.to_bytes(),
        ],
    ));
    let mut idx = wrap_inc_ct(secret_pos, k);
    let mut cur_challenge = seq_challenges[0];
    while idx != secret_pos {
        let s_i = random_scalar_from_urandom();
        seq_responses.push(s_i);
        // CT gather: read every allowed id in fixed order each step so
        // the cache-line trace does not start at `secret_pos + 1` or
        // skip `secret_pos`.
        let mut asset_i = 0u32;
        for (j, &aid) in allowed_asset_ids.iter().enumerate() {
            asset_i = ct_select_u32(ct_eq_usize(j, idx), aid, asset_i);
        }
        let diff_i = point_sub_ct(blinded_tag, asset_generator(asset_i));
        let l_i = point_add_ct(mul_g_ct(s_i), scalar_mul_ct(cur_challenge, diff_i));
        cur_challenge = hash_scalar(
            SURJECTION_CHALLENGE_DOMAIN,
            &[
                context,
                &assets_digest,
                &(idx as u16).to_be_bytes(),
                &tag_bytes,
                &l_i.to_bytes(),
            ],
        );
        seq_challenges.push(cur_challenge);
        idx = wrap_inc_ct(idx, k);
    }
    // Challenge at secret_pos is the last sequential challenge; close the ring.
    let secret_response = alpha.sub(cur_challenge.mul(r_a));
    seq_responses.push(secret_response);
    zeroize_u64s(&mut alpha.0);
    zeroize_u64s(&mut r_a.0);
    // CT scatter into index order: fixed double loop over all (i, step) pairs.
    // The ring target for step t is advanced with division-free `wrap_inc_ct`
    // (never `% k`, which lowers to a variable-time hardware `div` — the CT
    // disassembly audit rejects any `div` in crypto symbols). Both sequential
    // buffers share that target: for t<k-1 it is the visited index, and at
    // t=k-1 it wraps to `secret_pos`, which is exactly where the final
    // sequential challenge and the secret response belong.
    let mut challenges = vec![Scalar::ZERO; k];
    let mut responses = vec![Scalar::ZERO; k];
    for i in 0..k {
        let mut c_acc = Scalar::ZERO;
        let mut r_acc = Scalar::ZERO;
        let mut target = wrap_inc_ct(secret_pos, k);
        for t in 0..k {
            let sel = ct_eq_usize(i, target);
            c_acc = ct_select_scalar(sel, seq_challenges[t], c_acc);
            r_acc = ct_select_scalar(sel, seq_responses[t], r_acc);
            target = wrap_inc_ct(target, k);
        }
        challenges[i] = c_acc;
        responses[i] = r_acc;
    }
    for s in seq_challenges.iter_mut().chain(seq_responses.iter_mut()) {
        zeroize_u64s(&mut s.0);
    }
    Ok(AssetSurjectionProof {
        c0: challenges[0],
        responses,
    })
}

/// Verify a 1-of-K Asset Surjection Proof over `allowed_asset_ids`.
pub fn verify_asset_surjection(
    allowed_asset_ids: &[u32],
    blinded_tag: AffinePoint,
    context: &[u8],
    proof: &AssetSurjectionProof,
) -> bool {
    let k = allowed_asset_ids.len();
    if k == 0
        || k > u16::MAX as usize
        || proof.responses.len() != k
        || !blinded_tag.is_on_curve()
        || proof.c0.is_zero()
    {
        return false;
    }
    if has_duplicate_asset_ids(allowed_asset_ids) {
        return false;
    }
    if !proof.c0.is_canonical() || proof.responses.iter().any(|s| !s.is_canonical()) {
        return false;
    }
    let assets_digest = surjection_assets_digest(allowed_asset_ids);
    let tag_bytes = blinded_tag.to_bytes();
    let mut c = proof.c0;
    for (i, &aid) in allowed_asset_ids.iter().enumerate() {
        let diff_i = point_sub(blinded_tag, asset_generator(aid));
        let l_i = point_add(mul_g(proof.responses[i]), scalar_mul(c, diff_i));
        c = hash_scalar(
            SURJECTION_CHALLENGE_DOMAIN,
            &[
                context,
                &assets_digest,
                &(i as u16).to_be_bytes(),
                &tag_bytes,
                &l_i.to_bytes(),
            ],
        );
    }
    c == proof.c0
}

#[cfg(test)]
mod priv_m8_tests {
    use super::*;
    use crate::secp256k1::{hash_scalar, mul_g_ct};

    #[test]
    fn wrap_inc_ct_and_ct_eq_usize_edges() {
        for len in 1..=16usize {
            for idx in 0..len {
                let expected = if idx + 1 == len { 0 } else { idx + 1 };
                assert_eq!(wrap_inc_ct(idx, len), expected, "idx={idx} len={len}");
                for other in 0..len {
                    assert_eq!(
                        ct_eq_usize(idx, other),
                        u64::from(idx == other),
                        "idx={idx} other={other}"
                    );
                }
            }
        }
        assert_eq!(wrap_inc_ct(0, 1), 0, "k=1 must stay at 0");
    }

    #[test]
    fn prove_verify_every_secret_pos_including_edges() {
        // [B-4] Every secret position (0, middle, len-1) and k=1 must
        // prove + verify after the CT-gather/CT-scatter rewrite; a
        // rotation bug in either breaks all but one position.
        let ctx = b"priv-m8:every-pos";
        for allowed in [&[7u32][..], &[7, 8][..], &[1, 2, 3, 4, 5][..]] {
            for secret_pos in 0..allowed.len() {
                let r_a = hash_scalar(b"priv-m8-r", &[&[secret_pos as u8, allowed.len() as u8]]);
                let tag = point_add_ct(asset_generator(allowed[secret_pos]), mul_g_ct(r_a));
                let proof = prove_asset_surjection(allowed, secret_pos, r_a, tag, ctx)
                    .expect("prove");
                assert!(
                    verify_asset_surjection(allowed, tag, ctx, &proof),
                    "k={} secret_pos={secret_pos}",
                    allowed.len()
                );
                assert!(
                    !verify_asset_surjection(allowed, tag, b"wrong-ctx", &proof),
                    "context must bind at k={} pos={secret_pos}",
                    allowed.len()
                );
            }
        }
    }
}
