//! Phase 2B-2 recursive STARK primitive: in-circuit verification of
//! `TruncatedPermutation<Poseidon2BabyBear<24>, 2, 8, 24>` Merkle
//! authentication paths (the exact Merkle tree hash used by Phase 2B-1's
//! `InnerValMmcs` / `P3I3` proofs) inside ONE outer SHA-256-FRI Plonky3
//! STARK proof (`PROTO_V3_AGG_0/1`).
//!
//! Geometry: `WIDTH = 138` (120 5-row Poseidon2 columns + 18 Merkle path
//! register columns). Max constraint degree <= 4 => **8 hiding quotient
//! chunks** under `HidingFriPcs`, matching `BatchTransferAir`'s budget.

use std::borrow::Cow;

use crate::air::{round_constants, LinearLayers, HALF_FULL, PARTIAL, W};
use crate::batch_air::{
    generate_perm_rows, partial_post_col, partial_x3_col, C_AP, C_AX3, C_BX3, C_BX6, C_ST, P_COLS,
};
use crate::config::{batch_prover_config, batch_verifier_config, StarkProof, Val};
use crate::params::{
    private_transfers_activated, PROTO_V3_AGG_0, PROTO_V3_AGG_1, ZK_DEGREE_BITS_OFFSET,
};
use crate::poseidon2::{permute, Poseidon2State};
use crate::sha256::sha256;
use bincode::Options;
use mastercoin_ledger_core::{LedgerError, LedgerNetwork, MAX_STARK_BATCH_PROOF_BYTES};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::BabyBear;
use p3_field::{Dup, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::RoundConstants;

// Side columns after the 120 5-row Poseidon2 columns:
pub const M_CUR: usize = P_COLS; // [8] running digest
pub const M_SIB: usize = M_CUR + 8; // [8] sibling digest at this level
pub const M_IS_RIGHT: usize = M_SIB + 8; // [1] 1 if cur is right child, 0 if left
pub const M_UNUSED: usize = M_IS_RIGHT + 1; // [1] reserved
pub const MERKLE_AIR_WIDTH: usize = M_UNUSED + 1;

const _: () = assert!(MERKLE_AIR_WIDTH == 138);

// Periodic columns (18):
pub const MP_PH0: usize = 0;
pub const MP_PH1: usize = 1;
pub const MP_PH2: usize = 2;
pub const MP_PH3: usize = 3;
pub const MP_PH4: usize = 4;
pub const MP_IS_STEP0: usize = 5; // 1 on phase 0 of every compression step
pub const MP_CHAIN_CUR: usize = 6; // 1 on phase 4 of non-final step of a path (loads out -> next.M_CUR)
pub const MP_CHECK_LEAF: usize = 7; // 1 on phase 0 of first step of a path (M_CUR == MP_DIGEST)
pub const MP_CHECK_ROOT: usize = 8; // 1 on phase 4 of final step of a path (full_out == MP_DIGEST)
pub const MP_DIGEST: usize = 9; // [8] contextual leaf (on CHECK_LEAF) or root (on CHECK_ROOT)
pub const MP_IS_RIGHT: usize = 17; // [1] pinned path direction bit `(leaf_index >> step_idx) & 1` on phase 0
pub const MERKLE_NUM_PERIODIC: usize = 18;

/// Public inputs length: PROTO_V3_AGG_0/1 (2) + net (1) + num_paths (1) +
/// total_steps (1) + 16 u16 limbs of SHA256 commitment over all (leaf, root) pairs = 21.
pub const MERKLE_PUBLIC_INPUTS_LEN: usize = 21;

/// One `TruncatedPermutation<Poseidon2BabyBear<24>, 2, 8, 24>` Merkle path opening
/// (matching `InnerValMmcs` in `inner_config.rs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Poseidon2MerkleOpening {
    pub leaf: [Val; 8],
    pub root: [Val; 8],
    /// `(sibling_digest, is_right_child)` from leaf level up to root.
    /// `is_right_child == true` means `hash(sibling, cur)`; `false` means `hash(cur, sibling)`.
    pub steps: Vec<([Val; 8], bool)>,
}

impl Poseidon2MerkleOpening {
    /// Positional leaf index implied by the path's `is_right_child` bits
    /// (`sum_{lvl=0..depth-1} ((is_right as u32) << lvl)`).
    pub fn leaf_index(&self) -> Option<u32> {
        if self.steps.is_empty() || self.steps.len() > MAX_MERKLE_PATH_DEPTH {
            return None;
        }
        let mut idx = 0u32;
        for (lvl, (_, is_right)) in self.steps.iter().enumerate() {
            if *is_right {
                idx |= 1u32 << lvl;
            }
        }
        Some(idx)
    }
}

/// Native reference 2-to-1 `TruncatedPermutation<Poseidon2BabyBear<24>, 2, 8, 24>` compression.
pub fn truncated_poseidon2_compress(left: &[Val; 8], right: &[Val; 8]) -> [Val; 8] {
    let mut state: Poseidon2State = [Val::ZERO; 24];
    state[0..8].copy_from_slice(left);
    state[8..16].copy_from_slice(right);
    let out = permute(&state);
    core::array::from_fn(|i| out[i])
}

/// Fold a [`Poseidon2MerkleOpening`] natively and return the computed root.
pub fn fold_truncated_merkle_path(leaf: &[Val; 8], steps: &[([Val; 8], bool)]) -> [Val; 8] {
    let mut cur = *leaf;
    for (sib, is_right) in steps {
        cur = if *is_right {
            truncated_poseidon2_compress(sib, &cur)
        } else {
            truncated_poseidon2_compress(&cur, sib)
        };
    }
    cur
}

/// Public statement for one verified positional Merkle path inside
/// [`Poseidon2MerkleAir`]: `(leaf, root, depth, leaf_index)`.
///
/// `leaf_index` pins every `M_IS_RIGHT` direction bit in-circuit via
/// `MP_IS_RIGHT`, proving a positional MMCS query opening rather than
/// existential set membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Poseidon2MerkleClaim {
    pub leaf: [Val; 8],
    pub root: [Val; 8],
    pub depth: usize,
    pub leaf_index: u32,
}

/// Maximum Merkle path depth accepted by [`Poseidon2MerkleAir`].
pub const MAX_MERKLE_PATH_DEPTH: usize = 32;

/// Maximum total compression steps across all claims in one [`Poseidon2MerkleAir`]
/// proof (caps base trace height at `32,768` rows to bound verifier work/memory).
pub const MAX_MERKLE_AIR_STEPS: usize = 4_096;

pub fn merkle_air_trace_height(claims: &[Poseidon2MerkleClaim]) -> Option<usize> {
    if claims.is_empty() {
        return None;
    }
    let mut total_steps: usize = 0;
    for c in claims {
        if c.depth == 0
            || c.depth > MAX_MERKLE_PATH_DEPTH
            || (c.depth < 32 && (c.leaf_index >> c.depth) != 0)
        {
            return None;
        }
        total_steps = total_steps.checked_add(c.depth)?;
        if total_steps > MAX_MERKLE_AIR_STEPS {
            return None;
        }
    }
    let used_rows = total_steps.checked_mul(5)?;
    let height = used_rows.max(512).next_power_of_two();
    // 5 * total_steps is divisible by 5 so it can never equal a power of 2;
    // therefore `used_rows < height` always holds and `when_transition()` on the
    // final used row never wraps from row `height - 1` back to row `0`.
    debug_assert!(used_rows < height);
    Some(height)
}

pub fn build_merkle_public_inputs(
    network: LedgerNetwork,
    claims: &[Poseidon2MerkleClaim],
) -> Result<[u32; MERKLE_PUBLIC_INPUTS_LEN], LedgerError> {
    if claims.is_empty() {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let mut total_steps: usize = 0;
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MCL1-STARK-v3-AGG-MERKLE");
    pre.push(network.tag_byte());
    pre.extend_from_slice(&(claims.len() as u32).to_be_bytes());
    for c in claims {
        if c.depth == 0
            || c.depth > MAX_MERKLE_PATH_DEPTH
            || (c.depth < 32 && (c.leaf_index >> c.depth) != 0)
        {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        total_steps = total_steps
            .checked_add(c.depth)
            .ok_or(LedgerError::InvalidPrivateStatement)?;
        if total_steps > MAX_MERKLE_AIR_STEPS {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        pre.extend_from_slice(&(c.depth as u32).to_be_bytes());
        pre.extend_from_slice(&c.leaf_index.to_be_bytes());
        for w in &c.leaf {
            pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
        }
        for w in &c.root {
            pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
        }
    }
    let digest = sha256(&pre);
    let mut pi = [0u32; MERKLE_PUBLIC_INPUTS_LEN];
    pi[0] = PROTO_V3_AGG_0;
    pi[1] = PROTO_V3_AGG_1;
    pi[2] = u32::from(network.tag_byte());
    pi[3] = claims.len() as u32;
    pi[4] = total_steps as u32;
    for i in 0..16 {
        pi[5 + i] = (u32::from(digest[2 * i]) << 8) | u32::from(digest[2 * i + 1]);
    }
    Ok(pi)
}

pub fn build_merkle_periodic_columns(
    claims: &[Poseidon2MerkleClaim],
) -> Result<Vec<Vec<Val>>, LedgerError> {
    let height = merkle_air_trace_height(claims).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut cols = vec![vec![Val::ZERO; height]; MERKLE_NUM_PERIODIC];
    let mut r = 0usize;
    for c in claims {
        for step_idx in 0..c.depth {
            for ph in 0..5usize {
                let row = r + ph;
                cols[MP_PH0 + ph][row] = Val::ONE;
            }
            cols[MP_IS_STEP0][r] = Val::ONE;
            cols[MP_IS_RIGHT][r] = Val::new((c.leaf_index >> step_idx) & 1);
            if step_idx == 0 {
                cols[MP_CHECK_LEAF][r] = Val::ONE;
                for j in 0..8 {
                    cols[MP_DIGEST + j][r] = c.leaf[j];
                }
            }
            if step_idx + 1 < c.depth {
                cols[MP_CHAIN_CUR][r + 4] = Val::ONE;
            } else {
                cols[MP_CHECK_ROOT][r + 4] = Val::ONE;
                for j in 0..8 {
                    cols[MP_DIGEST + j][r + 4] = c.root[j];
                }
            }
            r += 5;
        }
    }
    Ok(cols)
}

/// Outer SHA-256-FRI Plonky3 AIR proving a batch of `TruncatedPermutation`
/// Poseidon2 Merkle paths (8 hiding quotient chunks under `HidingFriPcs`).
pub struct Poseidon2MerkleAir {
    pub constants: RoundConstants<BabyBear, W, HALF_FULL, PARTIAL>,
    pub periodic: Vec<Vec<Val>>,
}

impl Poseidon2MerkleAir {
    pub fn new(claims: &[Poseidon2MerkleClaim]) -> Result<Self, LedgerError> {
        Ok(Self {
            constants: round_constants(),
            periodic: build_merkle_periodic_columns(claims)?,
        })
    }
}

impl BaseAir<Val> for Poseidon2MerkleAir {
    fn width(&self) -> usize {
        MERKLE_AIR_WIDTH
    }

    fn num_public_values(&self) -> usize {
        MERKLE_PUBLIC_INPUTS_LEN
    }

    fn num_periodic_columns(&self) -> usize {
        MERKLE_NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
}

type E<AB> = <AB as AirBuilder>::Expr;

impl<AB: AirBuilder<F = Val>> Air<AB> for Poseidon2MerkleAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: [AB::Var; MERKLE_AIR_WIDTH] = {
            let s = main.current_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let next: [AB::Var; MERKLE_AIR_WIDTH] = {
            let s = main.next_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let pv: [E<AB>; MERKLE_NUM_PERIODIC] = {
            let s = builder.periodic_values();
            core::array::from_fn(|i| s[i].dup().into())
        };

        let v = |col: usize| -> E<AB> { local[col].dup().into() };
        let vn = |col: usize| -> E<AB> { next[col].dup().into() };
        let per = |col: usize| -> E<AB> { pv[col].clone() };

        let ph0 = per(MP_PH0);
        let ph1 = per(MP_PH1);
        let ph2 = per(MP_PH2);
        let ph3 = per(MP_PH3);
        let ph4 = per(MP_PH4);

        // 1. Full-round Poseidon2 segments (phases 0, 1, 3, 4) — strictly <= degree 4.
        let is_full = ph0.clone() + ph1.clone() + ph3.clone() + ph4.clone();
        let is_full_chain = ph0.clone() + ph1.clone() + ph3.clone();
        let begin = self.constants.beginning_full_round_constants();
        let end = self.constants.ending_full_round_constants();

        let mut mid: [E<AB>; W] = core::array::from_fn(|j| v(C_AP + j));
        for j in 0..W {
            let rc_a = ph0.clone() * E::<AB>::from(begin[0][j])
                + ph1.clone() * E::<AB>::from(begin[2][j])
                + ph3.clone() * E::<AB>::from(end[0][j])
                + ph4.clone() * E::<AB>::from(end[2][j]);
            let x = v(C_ST + j) + rc_a;
            let x3 = v(C_AX3 + j);
            let ap = v(C_AP + j);
            builder.assert_zero(is_full.clone() * (x3.clone() - x.cube()));
            builder.assert_zero(is_full.clone() * (ap - x3.square() * x));
        }
        LinearLayers::external_linear_layer(&mut mid);

        let mut full_out: [E<AB>; W] = core::array::from_fn(|_| E::<AB>::ZERO);
        for j in 0..W {
            let rc_b = ph0.clone() * E::<AB>::from(begin[1][j])
                + ph1.clone() * E::<AB>::from(begin[3][j])
                + ph3.clone() * E::<AB>::from(end[1][j])
                + ph4.clone() * E::<AB>::from(end[3][j]);
            let y = mid[j].clone() + rc_b;
            let y3 = v(C_BX3 + j);
            let y6 = v(C_BX6 + j);
            builder.assert_zero(is_full.clone() * (y3.clone() - y.cube()));
            builder.assert_zero(is_full.clone() * (y6.clone() - y3.square()));
            full_out[j] = y6 * y;
        }
        LinearLayers::external_linear_layer(&mut full_out);

        for j in 0..W {
            let diff = vn(C_ST + j) - full_out[j].clone();
            builder
                .when_transition()
                .assert_zero(is_full_chain.clone() * diff);
        }

        // 2. Partial-round Poseidon2 segment (phase 2, 21 internal rounds).
        let mut p_cur: [E<AB>; W] = core::array::from_fn(|j| v(C_ST + j));
        let partial_rc = self.constants.partial_round_constants();
        for r in 0..PARTIAL {
            let inp = p_cur[0].clone() + E::<AB>::from(partial_rc[r]);
            let x3 = v(partial_x3_col(r));
            let post = v(partial_post_col(r));
            builder.assert_zero(ph2.clone() * (x3.clone() - inp.cube()));
            builder.assert_zero(ph2.clone() * (post.clone() - x3.square() * inp));
            p_cur[0] = post;
            LinearLayers::internal_linear_layer(&mut p_cur);
        }
        for j in 0..W {
            let diff = vn(C_ST + j) - p_cur[j].clone();
            builder.when_transition().assert_zero(ph2.clone() * diff);
        }

        // 3. Merkle input binding on phase 0 of every compression step (NO when_transition -> deg 3!).
        let is_right = v(M_IS_RIGHT);
        builder.assert_zero(is_right.clone() * (E::<AB>::ONE - is_right.clone()));
        let one_minus_r = E::<AB>::ONE - is_right.clone();

        let is_step0 = per(MP_IS_STEP0);
        // Pin positional path direction bit against `leaf_index` (degree 2).
        builder.assert_zero(is_step0.clone() * (is_right.clone() - per(MP_IS_RIGHT)));
        let mut step_in: [E<AB>; W] = core::array::from_fn(|j| {
            if j < 8 {
                is_right.clone() * v(M_SIB + j) + one_minus_r.clone() * v(M_CUR + j)
            } else if j < 16 {
                let jj = j - 8;
                is_right.clone() * v(M_CUR + jj) + one_minus_r.clone() * v(M_SIB + jj)
            } else {
                E::<AB>::ZERO
            }
        });
        LinearLayers::external_linear_layer(&mut step_in);
        for j in 0..W {
            // Degree: 1 + 2 = 3.
            builder.assert_zero(is_step0.clone() * (v(C_ST + j) - step_in[j].clone()));
        }

        // 4. Leaf binding (deg 2), step-to-step cur chaining (deg 4), and root binding (deg 3).
        let check_leaf = per(MP_CHECK_LEAF);
        let chain_cur = per(MP_CHAIN_CUR);
        let check_root = per(MP_CHECK_ROOT);
        for j in 0..8 {
            let d = per(MP_DIGEST + j);
            builder.assert_zero(check_leaf.clone() * (v(M_CUR + j) - d.clone()));
            builder
                .when_transition()
                .assert_zero(chain_cur.clone() * (vn(M_CUR + j) - full_out[j].clone()));
            builder.assert_zero(check_root.clone() * (full_out[j].clone() - d));
        }
    }
}

pub fn build_merkle_air_trace(
    openings: &[Poseidon2MerkleOpening],
) -> Result<(Vec<Poseidon2MerkleClaim>, RowMajorMatrix<Val>), LedgerError> {
    if openings.is_empty() {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let claims: Vec<Poseidon2MerkleClaim> = openings
        .iter()
        .map(|o| {
            let leaf_index = o.leaf_index().ok_or(LedgerError::InvalidPrivateStatement)?;
            Ok(Poseidon2MerkleClaim {
                leaf: o.leaf,
                root: o.root,
                depth: o.steps.len(),
                leaf_index,
            })
        })
        .collect::<Result<Vec<_>, LedgerError>>()?;
    let height = merkle_air_trace_height(&claims).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut values = vec![Val::ZERO; height * MERKLE_AIR_WIDTH];

    let mut r = 0usize;
    for op in openings {
        if op.steps.is_empty() {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        let mut cur = op.leaf;
        for (sib, is_right) in &op.steps {
            let mut st: Poseidon2State = [Val::ZERO; 24];
            if *is_right {
                st[0..8].copy_from_slice(sib);
                st[8..16].copy_from_slice(&cur);
            } else {
                st[0..8].copy_from_slice(&cur);
                st[8..16].copy_from_slice(sib);
            }
            let (perm_rows, out) = generate_perm_rows(&st);
            for ph in 0..5 {
                let off = (r + ph) * MERKLE_AIR_WIDTH;
                values[off..off + P_COLS].copy_from_slice(&perm_rows[ph]);
            }
            let row0 = r * MERKLE_AIR_WIDTH;
            values[row0 + M_CUR..row0 + M_CUR + 8].copy_from_slice(&cur);
            values[row0 + M_SIB..row0 + M_SIB + 8].copy_from_slice(sib);
            values[row0 + M_IS_RIGHT] = Val::new(u32::from(*is_right));
            cur = core::array::from_fn(|i| out[i]);
            r += 5;
        }
        if cur != op.root {
            return Err(LedgerError::InvalidStarkProof);
        }
    }

    Ok((claims, RowMajorMatrix::new(values, MERKLE_AIR_WIDTH)))
}

/// Prove a batch of `TruncatedPermutation<Poseidon2BabyBear<24>, 2, 8, 24>` Merkle
/// openings inside ONE outer SHA-256-FRI Plonky3 STARK proof (`PROTO_V3_AGG_0/1`).
pub fn prove_poseidon2_merkle_batch(
    network: LedgerNetwork,
    openings: &[Poseidon2MerkleOpening],
) -> Result<(Vec<Poseidon2MerkleClaim>, Vec<u8>), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let (claims, trace) = build_merkle_air_trace(openings)?;
    let pi_u32 = build_merkle_public_inputs(network, &claims)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let air = Poseidon2MerkleAir::new(&claims)?;
    let config = batch_prover_config();
    let proof = p3_uni_stark::prove(&config, &air, trace, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let bytes = bincode::options()
        .with_fixint_encoding()
        .serialize(&proof)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    if bytes.len() > MAX_STARK_BATCH_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    Ok((claims, bytes))
}

/// Fail-closed verifier for [`prove_poseidon2_merkle_batch`].
pub fn verify_poseidon2_merkle_batch(
    network: LedgerNetwork,
    claims: &[Poseidon2MerkleClaim],
    proof_bytes: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof_bytes.len() > MAX_STARK_BATCH_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let height = merkle_air_trace_height(claims).ok_or(LedgerError::InvalidPrivateStatement)?;
    let expected_degree_bits = (height.trailing_zeros() as usize) + ZK_DEGREE_BITS_OFFSET;
    let pi_u32 = build_merkle_public_inputs(network, claims)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let proof: StarkProof = bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_STARK_BATCH_PROOF_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(proof_bytes)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    if proof.degree_bits != expected_degree_bits {
        return Err(LedgerError::InvalidStarkProof);
    }
    let air = Poseidon2MerkleAir::new(claims)?;
    let config = batch_verifier_config();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &proof, &pi)
    })) {
        Ok(Ok(())) => Ok(()),
        _ => Err(LedgerError::InvalidStarkProof),
    }
}

#[cfg(test)]
mod wave8a_mutation_tests {
    use super::*;

    #[test]
    fn wave8a_merkle_air_exhaustive_trace_mutation_audit() {
        let leaf = [Val::new(11); 8];
        let sib0 = [Val::new(22); 8];
        let sib1 = [Val::new(33); 8];
        let steps = vec![(sib0, false), (sib1, true)];
        let root = fold_truncated_merkle_path(&leaf, &steps);
        let openings = [Poseidon2MerkleOpening { leaf, root, steps }];
        let (claims, trace) = build_merkle_air_trace(&openings).unwrap();
        let air = Poseidon2MerkleAir::new(&claims).unwrap();
        let pi_u32 = build_merkle_public_inputs(LedgerNetwork::Regtest, &claims).unwrap();
        let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
        p3_air::check_constraints(&air, &trace, &pi);

        let check_reject = |label: &str, f: &dyn Fn(&mut RowMajorMatrix<Val>)| {
            let mut bad = trace.clone();
            f(&mut bad);
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p3_air::check_constraints(&air, &bad, &pi);
            }));
            assert!(res.is_err(), "UNDER-CONSTRAINED MERKLE AIR CELL: {label}");
        };

        check_reject("M_IS_RIGHT = 2 (non-bool)", &|m| m.values[0 * MERKLE_AIR_WIDTH + M_IS_RIGHT] = Val::new(2));
        check_reject("M_IS_RIGHT flipped at step 0", &|m| m.values[0 * MERKLE_AIR_WIDTH + M_IS_RIGHT] = Val::ONE);
        check_reject("M_CUR tampered at step 0 (MP_CHECK_LEAF)", &|m| m.values[0 * MERKLE_AIR_WIDTH + M_CUR] += Val::ONE);
        check_reject("M_CUR tampered at step 1 (MP_CHAIN_CUR)", &|m| m.values[5 * MERKLE_AIR_WIDTH + M_CUR] += Val::ONE);
        check_reject("M_SIB tampered at step 0", &|m| m.values[0 * MERKLE_AIR_WIDTH + M_SIB] += Val::ONE);
        check_reject("Non-zero capacity injection C_ST[16] on phase 0", &|m| m.values[0 * MERKLE_AIR_WIDTH + C_ST + 16] = Val::ONE);
        check_reject("Poseidon2 full-round S-box tamper C_AX3", &|m| m.values[0 * MERKLE_AIR_WIDTH + C_AX3] += Val::ONE);
        check_reject("Poseidon2 phase 4 C_ST root tamper", &|m| m.values[9 * MERKLE_AIR_WIDTH + C_ST] += Val::ONE);
    }
}

