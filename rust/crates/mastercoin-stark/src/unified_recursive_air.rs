//! Phase 2B-5 unified recursive STARK: all four Phase 2B-3/2B-4
//! outer computations (`DuplexSpongeAir`, `Poseidon2MerkleAir`,
//! `RecursiveOodAir`, `FriFoldAir`) collapsed into ONE single
//! outer SHA-256-FRI Plonky3 STARK proof (`P3U3`).
//!
//! # Column sharing
//!
//! `DuplexSpongeAir` (width 144) and `Poseidon2MerkleAir`
//! (width 138) share the exact same 120-column 5-row Poseidon2
//! engine (`P_COLS = 120`). `RecursiveOodAir` (width 15) and
//! `FriFoldAir` (width 156) share `F_{p^5}` algebra. This AIR
//! therefore lays the four computations out as sequential,
//! mutually-exclusive row blocks inside one trace of width
//! [`UNIFIED_AIR_WIDTH`] = 156 (zero width blowup over
//! `FriFoldAir` alone):
//!
//! - Block 1 (sponge rows): 5 rows/step, `P_COLS` + `120..144`.
//! - Block 2 (Merkle rows): 5 rows/step, `P_COLS` + `120..137`.
//! - Block 3 (OOD rows): 1 row/step, columns `0..15`.
//! - Block 4 (FRI rows): 1 row/step, columns `0..156`.
//!
//! Every block is gated by periodic mode/phase selectors that
//! are zero outside the block, so a constraint belonging to one
//! block is identically zero on rows of the other blocks. The
//! only originally-ungated constraints (Merkle `is_right`
//! boolean, FRI one-hot boolean/sum) are gated here by the
//! block mode selector, adding one periodic factor to a
//! degree-2 expression (degree 3 total). Every other constraint
//! is copied with its original periodic gating, so the maximum
//! constraint degree stays `<= 4` and
//! `get_log_num_quotient_chunks_for_domain` stays pinned at
//! `log_q <= 2` (8 hiding quotient chunks under `HidingFriPcs`).
//!
//! The five cross-component binding checks of
//! `recursive_aggregator.rs` are kept verbatim (re-implemented
//! here against the same extracted claim type, since that
//! module's helpers are private), bound additionally under
//! `SHA256("MCL1-STARK-v3-AGG-UNIFIED")`.
//!
//! The single outer `StarkProof` is serialized with a compact
//! `P3B2`-style zero-overhead serializer (see `batch_codec.rs`)
//! instead of `bincode`, saving the 8-byte length prefixes of
//! the nested openings, and carried inside magic `P3U3`
//! together with the cross-bound claim set.

use std::borrow::Cow;
use std::collections::HashSet;

use crate::air::{round_constants, LinearLayers, HALF_FULL, PARTIAL, W};
use crate::batch_air::{
    generate_perm_rows, partial_post_col, partial_x3_col, C_AP, C_AX3, C_BX3, C_BX6, C_ST, P_COLS,
};
use crate::config::{
    batch_prover_config, batch_verifier_config, Challenge, ChallengeMmcs, StarkProof, Val, ValMmcs,
};
use crate::digest::StarkDigest;
use crate::ext5_air::{
    basis_to_challenge, challenge_to_basis, ext5_add, ext5_assert_eq_gated, ext5_mul,
    ext5_scale_base, ext5_sub,
};
use crate::inner_config::{inner_verifier_config, InnerChallenger, InnerPcs};
use crate::inner_stark::build_inner_public_inputs;
use crate::params::{
    private_transfers_activated, EXPECTED_INNER_PROOF_DEGREE_BITS, MAX_INNER_STARK_PROOF_BYTES,
    NUM_RANDOM_CODEWORDS, PROTO_V3_AGG_0, PROTO_V3_AGG_1, ZK_DEGREE_BITS_OFFSET,
};
use crate::poseidon2::Poseidon2State;
use crate::poseidon2_merkle_air::{fold_truncated_merkle_path, Poseidon2MerkleOpening, MAX_MERKLE_PATH_DEPTH};
use crate::public_inputs::validate_statement_shape;
use crate::recursive_aggregator::{extract_real_inner_merkle_openings, RecursiveAggregateInnerClaim};
use crate::recursive_fri_air::{
    extract_real_inner_fri_fold_chains, fold_binary_native, verify_fri_fold_opening_native,
    verify_fri_quotient_opening_native, FriFoldBatchClaim, FriFoldChainClaim, FriFoldOpening,
    FriQuotientOpening, F_BETA, F_BETA2, F_BETA4, F_CUR, F_INV_FIN, F_INV_L1, F_INV_L2, F_LEAF,
    F_L1, F_L2, F_MID_FIN, F_MID_L1, F_MID_L2, F_ONEHOT, F_X2, F_X3, F_XS, F_YNEXT,
    FRI_FOLD_AIR_WIDTH,
};
use crate::recursive_ood_air::{
    extract_inner_ood_claim, verify_ood_claim_native, RecursiveOodClaim, O_ALPHA, O_C_ACC,
    O_Q_ACC,
};
use crate::recursive_sponge_air::{
    execute_duplex_sponge_native, record_inner_proof_sponge_transcript, DuplexSpongeStep,
    MAX_SPONGE_AIR_STEPS, SPONGE_RATE,
};
use crate::sha256::sha256;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateTransferStatement, BABY_BEAR_P, EMPTY_LEAF,
    MAX_STARK_BATCH_PROOF_BYTES,
};
use p3_air::symbolic::AirLayout;
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::BabyBear;
use p3_commit::{Pcs, PolynomialSpace};
use p3_field::{BasedVectorSpace, Dup, Field, PrimeCharacteristicRing, PrimeField32};
use p3_fri::{BatchMultiOpening, CommitPhaseMultiStep, FriProof};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::PrunedMerklePaths;
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_poseidon2_air::RoundConstants;
use p3_symmetric::MerkleCap;
use p3_uni_stark::{
    get_log_num_quotient_chunks_for_domain, Commitments, OpenedValues, StarkGenericConfig,
};

/// Trace width of the unified AIR: exactly `FriFoldAir`'s width.
pub const UNIFIED_AIR_WIDTH: usize = FRI_FOLD_AIR_WIDTH;
const _: () = assert!(UNIFIED_AIR_WIDTH == 156);

/// Sponge pre-step state columns (shared with Merkle/FRI rows).
pub const U_S_PREV: usize = P_COLS; // [24] 120..144
/// Merkle running digest columns (alias `U_S_PREV`).
pub const U_M_CUR: usize = P_COLS; // [8] 120..128
/// Merkle sibling digest columns.
pub const U_M_SIB: usize = U_M_CUR + 8; // [8] 128..136
/// Merkle right-child flag column.
pub const U_M_IS_RIGHT: usize = U_M_SIB + 8; // 136

// Unified periodic columns (77).
pub const UP_MODE_SPONGE: usize = 0;
pub const UP_MODE_MERKLE: usize = 1;
pub const UP_MODE_OOD: usize = 2;
pub const UP_MODE_FRI: usize = 3;
pub const UP_PH0: usize = 4;
pub const UP_PH1: usize = 5;
pub const UP_PH2: usize = 6;
pub const UP_PH3: usize = 7;
pub const UP_PH4: usize = 8;
pub const UP_SP_IS_STEP0: usize = 9;
pub const UP_SP_IS_INIT: usize = 10;
pub const UP_SP_CHAIN_STATE: usize = 11;
pub const UP_SP_IS_ABSORB: usize = 12;
pub const UP_SP_LEN_TAG: usize = 13;
pub const UP_SP_CHECK_OUT: usize = 14;
pub const UP_SP_RATE: usize = 15; // [16] 15..31
pub const UP_MK_IS_STEP0: usize = 31;
pub const UP_MK_CHAIN_CUR: usize = 32;
pub const UP_MK_CHECK_LEAF: usize = 33;
pub const UP_MK_CHECK_ROOT: usize = 34;
pub const UP_MK_DIGEST: usize = 35; // [8] 35..43
pub const UP_OOD_Q_ZERO: usize = 43;
pub const UP_OOD_Q_STEP: usize = 44;
pub const UP_OOD_HOLD_Q: usize = 45;
pub const UP_OOD_C_ZERO: usize = 46;
pub const UP_OOD_C_STEP: usize = 47;
pub const UP_OOD_PIN_ALPHA: usize = 48;
pub const UP_OOD_HOLD_ALPHA: usize = 49;
pub const UP_OOD_IS_FINAL: usize = 50;
pub const UP_OOD_A: usize = 51; // [5] 51..56
pub const UP_OOD_B: usize = 56; // [5] 56..61
pub const UP_FRI_FOLD2: usize = 61;
pub const UP_FRI_FOLD8: usize = 62;
pub const UP_FRI_QUOT: usize = 63;
pub const UP_FRI_CHAIN: usize = 64;
pub const UP_FRI_CHECK_INIT: usize = 65;
pub const UP_FRI_CHECK_FINAL: usize = 66;
pub const UP_FRI_INIT: usize = 67; // [5] 67..72
pub const UP_FRI_FINAL: usize = 72; // [5] 72..77
pub const UNIFIED_NUM_PERIODIC: usize = 77;
const _: () = assert!(UNIFIED_NUM_PERIODIC == UP_FRI_FINAL + 5);

/// Public inputs: `PROTO_V3_AGG_0/1` (2) + net (1) + num_inners
/// (1) + total_used_rows (1) + 16 `u16` limbs of the unified
/// claim digest = 21.
pub const UNIFIED_PUBLIC_INPUTS_LEN: usize = 21;

/// 4-byte magic prefix for compact canonical unified proofs.
pub const UNIFIED_PROOF_MAGIC: [u8; 4] = *b"P3U3";
/// Alias matching the magic bytes.
pub const P3U3_MAGIC: [u8; 4] = UNIFIED_PROOF_MAGIC;
/// Codec version byte stored after [`UNIFIED_PROOF_MAGIC`].
pub const UNIFIED_PROOF_VERSION: u8 = 1;

/// Maximum independent inner proofs in one unified batch.
pub const MAX_UNIFIED_BATCH: usize = 16;
/// Alias for [`MAX_UNIFIED_BATCH`].
pub const MAX_UNIFIED_RECURSIVE_BATCH: usize = MAX_UNIFIED_BATCH;

/// Maximum serialized `P3U3` byte length (claims + one proof).
pub const MAX_UNIFIED_PROOF_BYTES: usize = 8_388_608;
/// Bitcoin Taproot standardness cap for a reveal transaction
/// (`400_000` weight units), for size reporting in tests.
pub const BITCOIN_TAPROOT_STANDARDNESS_CAP_BYTES: usize = 397_235;

/// Maximum used (non-padding) rows in one unified trace.
pub const MAX_UNIFIED_USED_ROWS: usize = 32_768;

const MAX_OOD_CONSTRAINTS_PER_CLAIM: usize = 8_192;
const MAX_QUOTIENT_CHUNKS_PER_CLAIM: usize = 64;
const MAX_FOLD_CHAINS_PER_INNER: usize = 256;
const MAX_FOLD_ROUNDS_PER_CHAIN: usize = 16;
const MAX_FRI_BETAS_PER_INNER: usize = 16;
const MAX_FRI_COMMIT_CAPS_PER_INNER: usize = 16;
const MAX_MERKLE_OPENINGS_PER_INNER: usize = 8;
const EXT_DEG: usize = 5;
const HIDING_SALT_LEN: usize = 4;

/// One unified recursive proof: a single binding digest, the
/// cross-checked claim set for every inner proof, and ONE
/// single outer SHA-256-FRI proof over exactly those claims.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedRecursiveProof {
    pub network: LedgerNetwork,
    pub binding_digest: [u8; 32],
    pub inners: Vec<RecursiveAggregateInnerClaim>,
    /// Compact (`P3B2`-style) encoding of the single outer proof.
    pub outer_proof: Vec<u8>,
}

/// Alias for [`UnifiedRecursiveProof`].
pub type UnifiedAggregateProof = UnifiedRecursiveProof;

fn fri_aggregate_parts(
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<
    (
        Vec<FriFoldOpening>,
        FriQuotientOpening,
        FriFoldBatchClaim,
    ),
    LedgerError,
> {
    let mut all_openings: Vec<FriFoldOpening> = Vec::new();
    let mut agg_steps = Vec::new();
    let mut agg_recomposed = Challenge::ZERO;
    let mut chains = Vec::new();
    for inner in inners {
        all_openings.extend(inner.fri.fold_openings.iter().cloned());
        agg_steps.extend(inner.fri.quotient_opening.steps.iter().cloned());
        agg_recomposed += inner.fri.quotient_opening.recomposed;
        for opening in &inner.fri.fold_openings {
            let mut log_arities = Vec::with_capacity(opening.rounds.len());
            for round in &opening.rounds {
                log_arities.push(match round.evals.len() {
                    2 => 1usize,
                    8 => 3usize,
                    _ => return Err(LedgerError::InvalidStarkProof),
                });
            }
            chains.push(FriFoldChainClaim {
                initial: opening.initial,
                final_value: opening.final_value,
                log_arities,
            });
        }
    }
    if chains.is_empty() || agg_steps.is_empty() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let quotient_chunks = agg_steps.len();
    Ok((
        all_openings,
        FriQuotientOpening {
            steps: agg_steps,
            recomposed: agg_recomposed,
        },
        FriFoldBatchClaim {
            chains,
            quotient_chunks,
            recomposed: agg_recomposed,
        },
    ))
}

/// Total used (non-padding) rows of the unified trace.
pub fn unified_used_rows(
    inners: &[RecursiveAggregateInnerClaim],
) -> Option<usize> {
    if inners.is_empty() {
        return None;
    }
    let mut total: usize = 0;
    let mut add = |n: usize| -> Option<()> {
        total = total.checked_add(n)?;
        if total > MAX_UNIFIED_USED_ROWS {
            return None;
        }
        Some(())
    };
    let mut sponge_steps: usize = 0;
    let mut merkle_steps: usize = 0;
    for inner in inners {
        if inner.sponge.steps.is_empty()
            || inner.merkle_openings.is_empty()
            || inner.ood.quotient_chunks.is_empty()
            || inner.ood.quotient_zps.len() != inner.ood.quotient_chunks.len()
            || inner.ood.constraints.is_empty()
            || inner.fri.fold_openings.is_empty()
            || inner.fri.quotient_opening.steps.is_empty()
        {
            return None;
        }
        sponge_steps = sponge_steps.checked_add(inner.sponge.steps.len())?;
        for op in &inner.merkle_openings {
            if op.steps.is_empty() || op.steps.len() > MAX_MERKLE_PATH_DEPTH {
                return None;
            }
            merkle_steps = merkle_steps.checked_add(op.steps.len())?;
        }
        add(
            inner
                .ood
                .quotient_chunks
                .len()
                .checked_add(inner.ood.constraints.len())?
                .checked_add(1)?,
        )?;
        add(inner.fri.quotient_opening.steps.len())?;
        for opening in &inner.fri.fold_openings {
            add(opening.rounds.len())?;
        }
    }
    if sponge_steps > MAX_SPONGE_AIR_STEPS {
        return None;
    }
    add(sponge_steps.checked_mul(5)?)?;
    add(merkle_steps.checked_mul(5)?)?;
    Some(total)
}

/// Trace height for the unified trace: smallest power of two
/// strictly above the used rows (so `when_transition` never
/// wraps from the last used row), at least 512.
pub fn unified_trace_height(
    inners: &[RecursiveAggregateInnerClaim],
) -> Option<usize> {
    let used = unified_used_rows(inners)?;
    let mut height = (used + 1).max(512).next_power_of_two();
    if height <= used {
        height = height.checked_mul(2)?;
    }
    Some(height)
}

/// Expected `degree_bits` of the single outer proof.
pub fn unified_expected_degree_bits(
    inners: &[RecursiveAggregateInnerClaim],
) -> Option<usize> {
    let height = unified_trace_height(inners)?;
    Some((height.trailing_zeros() as usize) + ZK_DEGREE_BITS_OFFSET)
}

fn push_challenge_bytes(dst: &mut Vec<u8>, c: &Challenge) {
    for v in challenge_to_basis(c) {
        dst.extend_from_slice(&v.as_canonical_u32().to_be_bytes());
    }
}

fn push_digest_bytes(dst: &mut Vec<u8>, d: &[Val; 8]) {
    for v in d {
        dst.extend_from_slice(&v.as_canonical_u32().to_be_bytes());
    }
}

/// Public inputs for the unified AIR. The digest preimage is
/// domain-separated by `MCL1-STARK-v3-AGG-UNIFIED` and covers
/// every claim field of every block, so the outer proof is
/// bound to the exact claim set the verifier recomputes the
/// periodic columns from.
pub fn build_unified_public_inputs(
    network: LedgerNetwork,
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<[u32; UNIFIED_PUBLIC_INPUTS_LEN], LedgerError> {
    let total = unified_used_rows(inners).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MCL1-STARK-v3-AGG-UNIFIED-PI");
    pre.push(network.tag_byte());
    pre.extend_from_slice(&(inners.len() as u32).to_be_bytes());
    pre.extend_from_slice(&(total as u32).to_be_bytes());
    for inner in inners {
        pre.extend_from_slice(&(inner.sponge.steps.len() as u32).to_be_bytes());
        for step in &inner.sponge.steps {
            pre.push(step.num_absorbed);
            for v in &step.absorb_rate {
                pre.extend_from_slice(&v.as_canonical_u32().to_be_bytes());
            }
            match &step.check_output_rate {
                Some(rate) => {
                    pre.push(1);
                    for v in rate {
                        pre.extend_from_slice(&v.as_canonical_u32().to_be_bytes());
                    }
                }
                None => pre.push(0),
            }
        }
        push_challenge_bytes(&mut pre, &inner.sponge.alpha);
        push_challenge_bytes(&mut pre, &inner.sponge.zeta);
        push_challenge_bytes(&mut pre, &inner.ood.alpha);
        push_challenge_bytes(&mut pre, &inner.ood.z_h);
        pre.extend_from_slice(&(inner.ood.quotient_chunks.len() as u32).to_be_bytes());
        for (zp, q) in inner
            .ood
            .quotient_zps
            .iter()
            .zip(inner.ood.quotient_chunks.iter())
        {
            push_challenge_bytes(&mut pre, zp);
            push_challenge_bytes(&mut pre, q);
        }
        pre.extend_from_slice(&(inner.ood.constraints.len() as u32).to_be_bytes());
        for c in &inner.ood.constraints {
            push_challenge_bytes(&mut pre, c);
        }
        let wit = &inner.fri.witness;
        push_digest_bytes(&mut pre, &wit.trace_cap);
        push_digest_bytes(&mut pre, &wit.quotient_cap);
        push_digest_bytes(&mut pre, &wit.random_cap);
        pre.extend_from_slice(&(wit.fri_commit_caps.len() as u32).to_be_bytes());
        for cap in &wit.fri_commit_caps {
            push_digest_bytes(&mut pre, cap);
        }
        push_challenge_bytes(&mut pre, &wit.alpha);
        push_challenge_bytes(&mut pre, &wit.zeta);
        push_challenge_bytes(&mut pre, &wit.recomposed_quotient);
        pre.extend_from_slice(&(wit.num_fri_queries as u32).to_be_bytes());
        push_challenge_bytes(&mut pre, &inner.fri.pcs_alpha);
        pre.extend_from_slice(&(inner.fri.fri_betas.len() as u32).to_be_bytes());
        for b in &inner.fri.fri_betas {
            push_challenge_bytes(&mut pre, b);
        }
        pre.extend_from_slice(&(inner.fri.query_indices.len() as u32).to_be_bytes());
        for idx in &inner.fri.query_indices {
            pre.extend_from_slice(&(*idx as u32).to_be_bytes());
        }
        pre.extend_from_slice(&(inner.fri.log_arities.len() as u32).to_be_bytes());
        for a in &inner.fri.log_arities {
            pre.extend_from_slice(&(*a as u32).to_be_bytes());
        }
        pre.extend_from_slice(&(inner.fri.fold_openings.len() as u32).to_be_bytes());
        for op in &inner.fri.fold_openings {
            push_challenge_bytes(&mut pre, &op.initial);
            pre.extend_from_slice(&(op.rounds.len() as u32).to_be_bytes());
            for round in &op.rounds {
                pre.extend_from_slice(&(round.evals.len() as u32).to_be_bytes());
                for x in &round.evals {
                    push_challenge_bytes(&mut pre, x);
                }
                push_challenge_bytes(&mut pre, &round.beta);
                for p in &round.points {
                    pre.extend_from_slice(&p.as_canonical_u32().to_be_bytes());
                }
                pre.extend_from_slice(&(round.position as u32).to_be_bytes());
                push_challenge_bytes(&mut pre, &round.folded);
            }
            push_challenge_bytes(&mut pre, &op.final_value);
        }
        pre.extend_from_slice(&(inner.fri.quotient_opening.steps.len() as u32).to_be_bytes());
        for s in &inner.fri.quotient_opening.steps {
            push_challenge_bytes(&mut pre, &s.chunk);
            push_challenge_bytes(&mut pre, &s.coeff);
        }
        push_challenge_bytes(&mut pre, &inner.fri.quotient_opening.recomposed);
        pre.extend_from_slice(&(inner.fri.final_poly.len() as u32).to_be_bytes());
        for x in &inner.fri.final_poly {
            push_challenge_bytes(&mut pre, x);
        }
        pre.extend_from_slice(&(inner.merkle_openings.len() as u32).to_be_bytes());
        for op in &inner.merkle_openings {
            push_digest_bytes(&mut pre, &op.leaf);
            push_digest_bytes(&mut pre, &op.root);
            pre.extend_from_slice(&(op.steps.len() as u32).to_be_bytes());
            for (sib, is_right) in &op.steps {
                push_digest_bytes(&mut pre, sib);
                pre.push(u8::from(*is_right));
            }
        }
    }
    let digest = sha256(&pre);
    let mut pi = [0u32; UNIFIED_PUBLIC_INPUTS_LEN];
    pi[0] = PROTO_V3_AGG_0;
    pi[1] = PROTO_V3_AGG_1;
    pi[2] = u32::from(network.tag_byte());
    pi[3] = inners.len() as u32;
    pi[4] = total as u32;
    for i in 0..16 {
        pi[5 + i] = (u32::from(digest[2 * i]) << 8) | u32::from(digest[2 * i + 1]);
    }
    Ok(pi)
}

/// Build the unified periodic columns from the claim set.
pub fn build_unified_periodic_columns(
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<Vec<Vec<Val>>, LedgerError> {
    let height = unified_trace_height(inners).ok_or(LedgerError::InvalidPrivateStatement)?;
    let (_openings, agg_quotient, fri_claim) = fri_aggregate_parts(inners)?;
    let mut cols = vec![vec![Val::ZERO; height]; UNIFIED_NUM_PERIODIC];
    let mut r = 0usize;
    // Block 1: sponge.
    for inner in inners {
        let t = &inner.sponge.steps;
        for (step_idx, step) in t.iter().enumerate() {
            for ph in 0..5usize {
                cols[UP_PH0 + ph][r + ph] = Val::ONE;
                cols[UP_MODE_SPONGE][r + ph] = Val::ONE;
            }
            cols[UP_SP_IS_STEP0][r] = Val::ONE;
            if step_idx == 0 {
                cols[UP_SP_IS_INIT][r] = Val::ONE;
            }
            if step.num_absorbed > 0 {
                cols[UP_SP_IS_ABSORB][r] = Val::ONE;
                cols[UP_SP_LEN_TAG][r] = Val::from_u8(step.num_absorbed);
                for j in 0..SPONGE_RATE {
                    cols[UP_SP_RATE + j][r] = step.absorb_rate[j];
                }
            }
            if step_idx + 1 < t.len() {
                cols[UP_SP_CHAIN_STATE][r + 4] = Val::ONE;
            }
            if let Some(expected_out) = &step.check_output_rate {
                cols[UP_SP_CHECK_OUT][r + 4] = Val::ONE;
                for j in 0..SPONGE_RATE {
                    cols[UP_SP_RATE + j][r + 4] = expected_out[j];
                }
            }
            r += 5;
        }
    }
    // Block 2: Merkle.
    for inner in inners {
        for op in &inner.merkle_openings {
            for (step_idx, _step) in op.steps.iter().enumerate() {
                for ph in 0..5usize {
                    cols[UP_PH0 + ph][r + ph] = Val::ONE;
                    cols[UP_MODE_MERKLE][r + ph] = Val::ONE;
                }
                cols[UP_MK_IS_STEP0][r] = Val::ONE;
                if step_idx == 0 {
                    cols[UP_MK_CHECK_LEAF][r] = Val::ONE;
                    for j in 0..8 {
                        cols[UP_MK_DIGEST + j][r] = op.leaf[j];
                    }
                }
                if step_idx + 1 < op.steps.len() {
                    cols[UP_MK_CHAIN_CUR][r + 4] = Val::ONE;
                } else {
                    cols[UP_MK_CHECK_ROOT][r + 4] = Val::ONE;
                    for j in 0..8 {
                        cols[UP_MK_DIGEST + j][r + 4] = op.root[j];
                    }
                }
                r += 5;
            }
        }
    }
    // Block 3: OOD.
    for inner in inners {
        let c = &inner.ood;
        let q_len = c.quotient_chunks.len();
        let m_len = c.constraints.len();
        for row in r..r + q_len + m_len + 1 {
            cols[UP_MODE_OOD][row] = Val::ONE;
        }
        cols[UP_OOD_Q_ZERO][r] = Val::ONE;
        for j in 0..q_len {
            cols[UP_OOD_Q_STEP][r + j] = Val::ONE;
            let zp = challenge_to_basis(&c.quotient_zps[j]);
            let q = challenge_to_basis(&c.quotient_chunks[j]);
            for k in 0..5 {
                cols[UP_OOD_A + k][r + j] = zp[k];
                cols[UP_OOD_B + k][r + j] = q[k];
            }
        }
        let c_start = r + q_len;
        cols[UP_OOD_C_ZERO][c_start] = Val::ONE;
        cols[UP_OOD_PIN_ALPHA][c_start] = Val::ONE;
        let alpha_b = challenge_to_basis(&c.alpha);
        for k in 0..5 {
            cols[UP_OOD_B + k][c_start] = alpha_b[k];
        }
        for i in 0..m_len {
            let row = c_start + i;
            cols[UP_OOD_HOLD_Q][row] = Val::ONE;
            cols[UP_OOD_HOLD_ALPHA][row] = Val::ONE;
            cols[UP_OOD_C_STEP][row] = Val::ONE;
            let ci = challenge_to_basis(&c.constraints[i]);
            for k in 0..5 {
                cols[UP_OOD_A + k][row] = ci[k];
            }
        }
        let final_row = c_start + m_len;
        cols[UP_OOD_IS_FINAL][final_row] = Val::ONE;
        let zh_b = challenge_to_basis(&c.z_h);
        for k in 0..5 {
            cols[UP_OOD_A + k][final_row] = zh_b[k];
        }
        r = final_row + 1;
    }
    // Block 4: FRI (quotient segment first, then fold chains).
    let q_len = agg_quotient.steps.len();
    for i in 0..q_len {
        cols[UP_MODE_FRI][r + i] = Val::ONE;
        cols[UP_FRI_QUOT][r + i] = Val::ONE;
        if i + 1 < q_len {
            cols[UP_FRI_CHAIN][r + i] = Val::ONE;
        }
        if i == 0 {
            cols[UP_FRI_CHECK_INIT][r + i] = Val::ONE;
        }
        if i + 1 == q_len {
            cols[UP_FRI_CHECK_FINAL][r + i] = Val::ONE;
            let fb = challenge_to_basis(&agg_quotient.recomposed);
            for j in 0..5 {
                cols[UP_FRI_FINAL + j][r + i] = fb[j];
            }
        }
    }
    r += q_len;
    for chain in &fri_claim.chains {
        for (idx, &log_arity) in chain.log_arities.iter().enumerate() {
            cols[UP_MODE_FRI][r] = Val::ONE;
            if log_arity == 1 {
                cols[UP_FRI_FOLD2][r] = Val::ONE;
            } else {
                cols[UP_FRI_FOLD8][r] = Val::ONE;
            }
            if idx + 1 < chain.log_arities.len() {
                cols[UP_FRI_CHAIN][r] = Val::ONE;
            }
            if idx == 0 {
                cols[UP_FRI_CHECK_INIT][r] = Val::ONE;
                let ib = challenge_to_basis(&chain.initial);
                for j in 0..5 {
                    cols[UP_FRI_INIT + j][r] = ib[j];
                }
            }
            if idx + 1 == chain.log_arities.len() {
                cols[UP_FRI_CHECK_FINAL][r] = Val::ONE;
                let fb = challenge_to_basis(&chain.final_value);
                for j in 0..5 {
                    cols[UP_FRI_FINAL + j][r] = fb[j];
                }
            }
            r += 1;
        }
    }
    debug_assert_eq!(
        r,
        unified_used_rows(inners).expect("checked above")
    );
    Ok(cols)
}

/// Build the unified trace from the claim set.
pub fn build_unified_trace(
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<RowMajorMatrix<Val>, LedgerError> {
    let height = unified_trace_height(inners).ok_or(LedgerError::InvalidPrivateStatement)?;
    let (all_openings, agg_quotient, _fri_claim) = fri_aggregate_parts(inners)?;
    let mut values = vec![Val::ZERO; height * UNIFIED_AIR_WIDTH];
    let mut r = 0usize;
    // Block 1: sponge.
    for inner in inners {
        let mut prev_state: Poseidon2State = [Val::ZERO; W];
        for step in &inner.sponge.steps {
            let k = usize::from(step.num_absorbed);
            if k > SPONGE_RATE
                || (k > 0
                    && step.absorb_rate[k..SPONGE_RATE]
                        .iter()
                        .any(|&v| v != Val::ZERO))
            {
                return Err(LedgerError::InvalidPrivateStatement);
            }
            let mut in_state = prev_state;
            if k > 0 {
                in_state[..SPONGE_RATE].copy_from_slice(&step.absorb_rate);
                in_state[SPONGE_RATE] += Val::from_u8(step.num_absorbed);
            }
            let (perm_rows, out) = generate_perm_rows(&in_state);
            if let Some(expected_rate) = &step.check_output_rate {
                if out[..SPONGE_RATE] != expected_rate[..] {
                    return Err(LedgerError::InvalidStarkProof);
                }
            }
            for ph in 0..5 {
                let off = (r + ph) * UNIFIED_AIR_WIDTH;
                values[off..off + P_COLS].copy_from_slice(&perm_rows[ph]);
            }
            let row0 = r * UNIFIED_AIR_WIDTH;
            values[row0 + U_S_PREV..row0 + U_S_PREV + W].copy_from_slice(&prev_state);
            prev_state = out;
            r += 5;
        }
    }
    // Block 2: Merkle.
    for inner in inners {
        for op in &inner.merkle_openings {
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
                    let off = (r + ph) * UNIFIED_AIR_WIDTH;
                    values[off..off + P_COLS].copy_from_slice(&perm_rows[ph]);
                }
                let row0 = r * UNIFIED_AIR_WIDTH;
                values[row0 + U_M_CUR..row0 + U_M_CUR + 8].copy_from_slice(&cur);
                values[row0 + U_M_SIB..row0 + U_M_SIB + 8].copy_from_slice(sib);
                values[row0 + U_M_IS_RIGHT] = Val::new(u32::from(*is_right));
                cur = core::array::from_fn(|i| out[i]);
                r += 5;
            }
            if cur != op.root {
                return Err(LedgerError::InvalidStarkProof);
            }
        }
    }
    // Block 3: OOD.
    for inner in inners {
        let c = &inner.ood;
        verify_ood_claim_native(c)?;
        let mut q_acc = Challenge::ZERO;
        for j in 0..c.quotient_chunks.len() {
            let off = (r + j) * UNIFIED_AIR_WIDTH;
            values[off + O_Q_ACC..off + O_Q_ACC + 5]
                .copy_from_slice(&challenge_to_basis(&q_acc));
            q_acc += c.quotient_zps[j] * c.quotient_chunks[j];
        }
        let c_start = r + c.quotient_chunks.len();
        let alpha_b = challenge_to_basis(&c.alpha);
        let mut c_acc = Challenge::ZERO;
        for i in 0..c.constraints.len() {
            let off = (c_start + i) * UNIFIED_AIR_WIDTH;
            values[off + O_Q_ACC..off + O_Q_ACC + 5]
                .copy_from_slice(&challenge_to_basis(&q_acc));
            values[off + O_C_ACC..off + O_C_ACC + 5]
                .copy_from_slice(&challenge_to_basis(&c_acc));
            values[off + O_ALPHA..off + O_ALPHA + 5].copy_from_slice(&alpha_b);
            c_acc = c_acc * c.alpha + c.constraints[i];
        }
        let final_off = (c_start + c.constraints.len()) * UNIFIED_AIR_WIDTH;
        values[final_off + O_Q_ACC..final_off + O_Q_ACC + 5]
            .copy_from_slice(&challenge_to_basis(&q_acc));
        values[final_off + O_C_ACC..final_off + O_C_ACC + 5]
            .copy_from_slice(&challenge_to_basis(&c_acc));
        values[final_off + O_ALPHA..final_off + O_ALPHA + 5].copy_from_slice(&alpha_b);
        r = c_start + c.constraints.len() + 1;
    }
    // Block 4: FRI.
    verify_fri_quotient_opening_native(&agg_quotient)?;
    let put_ext = |values: &mut Vec<Val>, row: usize, base: usize, x: &Challenge| {
        let coeffs = challenge_to_basis(x);
        for j in 0..5 {
            values[row * UNIFIED_AIR_WIDTH + base + j] = coeffs[j];
        }
    };
    let mut acc = Challenge::ZERO;
    for step in &agg_quotient.steps {
        let prod = step.coeff * step.chunk;
        let acc_next = acc + prod;
        put_ext(&mut values, r, F_LEAF, &step.chunk);
        put_ext(&mut values, r, F_BETA, &step.coeff);
        put_ext(&mut values, r, F_CUR, &acc);
        put_ext(&mut values, r, F_YNEXT, &acc_next);
        put_ext(&mut values, r, F_MID_L1, &prod);
        acc = acc_next;
        r += 1;
    }
    for op in &all_openings {
        verify_fri_fold_opening_native(op)?;
        let mut cur = op.initial;
        for round in &op.rounds {
            let arity = round.evals.len();
            for k in 0..arity {
                put_ext(&mut values, r, F_LEAF + k * 5, &round.evals[k]);
                values[r * UNIFIED_AIR_WIDTH + F_XS + k] = round.points[k];
            }
            put_ext(&mut values, r, F_BETA, &round.beta);
            put_ext(&mut values, r, F_CUR, &cur);
            values[r * UNIFIED_AIR_WIDTH + F_ONEHOT + round.position] = Val::ONE;
            let beta2 = round.beta * round.beta;
            let beta4 = beta2 * beta2;
            let mut l1_out: Vec<Challenge> = Vec::new();
            for k in (0..arity).step_by(2) {
                let lo = round.evals[k];
                let hi = round.evals[k + 1];
                let x_lo = round.points[k];
                let inv = (x_lo + x_lo).inverse();
                let mid = round.beta * (lo - hi);
                let out = fold_binary_native(&lo, &hi, &round.beta, x_lo);
                let pair = k / 2;
                put_ext(&mut values, r, F_L1 + pair * 5, &out);
                put_ext(&mut values, r, F_MID_L1 + pair * 5, &mid);
                values[r * UNIFIED_AIR_WIDTH + F_INV_L1 + pair] = inv;
                l1_out.push(out);
            }
            if arity == 2 {
                put_ext(&mut values, r, F_YNEXT, &round.folded);
            } else {
                put_ext(&mut values, r, F_BETA2, &beta2);
                put_ext(&mut values, r, F_BETA4, &beta4);
                let x2_0 = round.points[0] * round.points[0];
                let x2_1 = round.points[4] * round.points[4];
                let x3 = x2_0 * x2_0;
                values[r * UNIFIED_AIR_WIDTH + F_X2] = x2_0;
                values[r * UNIFIED_AIR_WIDTH + F_X2 + 1] = x2_1;
                values[r * UNIFIED_AIR_WIDTH + F_X3] = x3;
                let mut l2_out: Vec<Challenge> = Vec::new();
                for k in (0..l1_out.len()).step_by(2) {
                    let lo = l1_out[k];
                    let hi = l1_out[k + 1];
                    let x_lo = if k == 0 { x2_0 } else { x2_1 };
                    let inv = (x_lo + x_lo).inverse();
                    let mid = beta2 * (lo - hi);
                    let out = fold_binary_native(&lo, &hi, &beta2, x_lo);
                    let pair = k / 2;
                    put_ext(&mut values, r, F_L2 + pair * 5, &out);
                    put_ext(&mut values, r, F_MID_L2 + pair * 5, &mid);
                    values[r * UNIFIED_AIR_WIDTH + F_INV_L2 + pair] = inv;
                    l2_out.push(out);
                }
                let inv_fin = (x3 + x3).inverse();
                let mid_fin = beta4 * (l2_out[0] - l2_out[1]);
                put_ext(&mut values, r, F_MID_FIN, &mid_fin);
                values[r * UNIFIED_AIR_WIDTH + F_INV_FIN] = inv_fin;
                put_ext(&mut values, r, F_YNEXT, &round.folded);
            }
            cur = round.folded;
            r += 1;
        }
    }
    Ok(RowMajorMatrix::new(values, UNIFIED_AIR_WIDTH))
}

/// The single monolithic outer SHA-256-FRI AIR collapsing all
/// four recursive verifier computations into one trace.
pub struct UnifiedRecursiveAir {
    pub constants: RoundConstants<BabyBear, W, HALF_FULL, PARTIAL>,
    pub periodic: Vec<Vec<Val>>,
}

impl UnifiedRecursiveAir {
    pub fn new(
        inners: &[RecursiveAggregateInnerClaim],
    ) -> Result<Self, LedgerError> {
        Ok(Self {
            constants: round_constants(),
            periodic: build_unified_periodic_columns(inners)?,
        })
    }

    /// Construct directly from periodic columns (for degree
    /// measurement with an empty claim-shaped layout).
    pub fn from_periodic(periodic: Vec<Vec<Val>>) -> Self {
        Self {
            constants: round_constants(),
            periodic,
        }
    }
}

impl BaseAir<Val> for UnifiedRecursiveAir {
    fn width(&self) -> usize {
        UNIFIED_AIR_WIDTH
    }
    fn num_public_values(&self) -> usize {
        UNIFIED_PUBLIC_INPUTS_LEN
    }
    fn num_periodic_columns(&self) -> usize {
        UNIFIED_NUM_PERIODIC
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
}

type E<AB> = <AB as AirBuilder>::Expr;

impl<AB: AirBuilder<F = Val>> Air<AB> for UnifiedRecursiveAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: [AB::Var; UNIFIED_AIR_WIDTH] = {
            let s = main.current_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let next: [AB::Var; UNIFIED_AIR_WIDTH] = {
            let s = main.next_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let pv: [E<AB>; UNIFIED_NUM_PERIODIC] = {
            let s = builder.periodic_values();
            core::array::from_fn(|i| s[i].dup().into())
        };
        let v = |col: usize| -> E<AB> { local[col].dup().into() };
        let vn = |col: usize| -> E<AB> { next[col].dup().into() };
        let per = |col: usize| -> E<AB> { pv[col].clone() };

        let mode_merkle = per(UP_MODE_MERKLE);
        let mode_fri = per(UP_MODE_FRI);
        let ph0 = per(UP_PH0);
        let ph1 = per(UP_PH1);
        let ph2 = per(UP_PH2);
        let ph3 = per(UP_PH3);
        let ph4 = per(UP_PH4);

        // ---- Shared Poseidon2 engine (sponge + Merkle blocks) ----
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

        // ---- Block 1: DuplexSpongeAir constraints ----
        let is_init = per(UP_SP_IS_INIT);
        for j in 0..W {
            builder.assert_zero(is_init.clone() * v(U_S_PREV + j));
        }
        let sp_is_step0 = per(UP_SP_IS_STEP0);
        let is_abs = per(UP_SP_IS_ABSORB);
        let one_minus_abs = E::<AB>::ONE - is_abs.clone();
        let len_tag = per(UP_SP_LEN_TAG);
        let mut sp_in: [E<AB>; W] = core::array::from_fn(|j| {
            if j < SPONGE_RATE {
                is_abs.clone() * per(UP_SP_RATE + j)
                    + one_minus_abs.clone() * v(U_S_PREV + j)
            } else if j == SPONGE_RATE {
                v(U_S_PREV + j) + len_tag.clone()
            } else {
                v(U_S_PREV + j)
            }
        });
        LinearLayers::external_linear_layer(&mut sp_in);
        for j in 0..W {
            builder.assert_zero(sp_is_step0.clone() * (v(C_ST + j) - sp_in[j].clone()));
        }
        let chain_state = per(UP_SP_CHAIN_STATE);
        for j in 0..W {
            builder.when_transition().assert_zero(
                chain_state.clone() * (vn(U_S_PREV + j) - full_out[j].clone()),
            );
        }
        let check_out = per(UP_SP_CHECK_OUT);
        for j in 0..SPONGE_RATE {
            builder.assert_zero(
                check_out.clone() * (full_out[j].clone() - per(UP_SP_RATE + j)),
            );
        }

        // ---- Block 2: Poseidon2MerkleAir constraints ----
        let is_right = v(U_M_IS_RIGHT);
        builder.assert_zero(
            mode_merkle.clone() * is_right.clone() * (E::<AB>::ONE - is_right.clone()),
        );
        let one_minus_r = E::<AB>::ONE - is_right.clone();
        let mk_is_step0 = per(UP_MK_IS_STEP0);
        let mut mk_in: [E<AB>; W] = core::array::from_fn(|j| {
            if j < 8 {
                is_right.clone() * v(U_M_SIB + j) + one_minus_r.clone() * v(U_M_CUR + j)
            } else if j < 16 {
                let jj = j - 8;
                is_right.clone() * v(U_M_CUR + jj)
                    + one_minus_r.clone() * v(U_M_SIB + jj)
            } else {
                E::<AB>::ZERO
            }
        });
        LinearLayers::external_linear_layer(&mut mk_in);
        for j in 0..W {
            builder.assert_zero(mk_is_step0.clone() * (v(C_ST + j) - mk_in[j].clone()));
        }
        let check_leaf = per(UP_MK_CHECK_LEAF);
        let chain_cur = per(UP_MK_CHAIN_CUR);
        let check_root = per(UP_MK_CHECK_ROOT);
        for j in 0..8 {
            let d = per(UP_MK_DIGEST + j);
            builder.assert_zero(check_leaf.clone() * (v(U_M_CUR + j) - d.clone()));
            builder.when_transition().assert_zero(
                chain_cur.clone() * (vn(U_M_CUR + j) - full_out[j].clone()),
            );
            builder.assert_zero(check_root.clone() * (full_out[j].clone() - d));
        }

        // ---- Block 3: RecursiveOodAir constraints ----
        {
            let v5 = |base: usize| -> [E<AB>; 5] {
                core::array::from_fn(|k| local[base + k].dup().into())
            };
            let vn5 = |base: usize| -> [E<AB>; 5] {
                core::array::from_fn(|k| next[base + k].dup().into())
            };
            let per5 = |base: usize| -> [E<AB>; 5] {
                core::array::from_fn(|k| pv[base + k].clone())
            };
            let zero5: [E<AB>; 5] = core::array::from_fn(|_| E::<AB>::ZERO);
            let q_acc = v5(O_Q_ACC);
            let q_acc_n = vn5(O_Q_ACC);
            let c_acc = v5(O_C_ACC);
            let c_acc_n = vn5(O_C_ACC);
            let alpha = v5(O_ALPHA);
            let alpha_n = vn5(O_ALPHA);
            let op_a = per5(UP_OOD_A);
            let op_b = per5(UP_OOD_B);
            ext5_assert_eq_gated(builder, pv[UP_OOD_Q_ZERO].clone(), &q_acc, &zero5);
            let q_term = ext5_mul(&op_a, &op_b);
            let q_expected_next = ext5_add(&q_acc, &q_term);
            let mut tr = builder.when_transition();
            ext5_assert_eq_gated(
                &mut tr,
                pv[UP_OOD_Q_STEP].clone(),
                &q_acc_n,
                &q_expected_next,
            );
            ext5_assert_eq_gated(&mut tr, pv[UP_OOD_HOLD_Q].clone(), &q_acc_n, &q_acc);
            ext5_assert_eq_gated(
                &mut tr,
                pv[UP_OOD_HOLD_ALPHA].clone(),
                &alpha_n,
                &alpha,
            );
            let c_mul = ext5_mul(&c_acc, &alpha);
            let c_expected_next = ext5_add(&c_mul, &op_a);
            ext5_assert_eq_gated(
                &mut tr,
                pv[UP_OOD_C_STEP].clone(),
                &c_acc_n,
                &c_expected_next,
            );
            ext5_assert_eq_gated(builder, pv[UP_OOD_C_ZERO].clone(), &c_acc, &zero5);
            ext5_assert_eq_gated(builder, pv[UP_OOD_PIN_ALPHA].clone(), &alpha, &op_b);
            let rhs = ext5_mul(&op_a, &q_acc);
            ext5_assert_eq_gated(builder, pv[UP_OOD_IS_FINAL].clone(), &c_acc, &rhs);
        }

        // ---- Block 4: FriFoldAir constraints ----
        {
            let pf_fold2 = per(UP_FRI_FOLD2);
            let pf_fold8 = per(UP_FRI_FOLD8);
            let is_fold = pf_fold2.clone() + pf_fold8.clone();
            let is_fold8 = pf_fold8.clone();
            let is_fold2 = pf_fold2.clone();
            let is_quot = per(UP_FRI_QUOT);
            let chain = per(UP_FRI_CHAIN);
            let check_init = per(UP_FRI_CHECK_INIT);
            let check_final = per(UP_FRI_CHECK_FINAL);
            let leaf = |k: usize| -> [E<AB>; 5] {
                core::array::from_fn(|j| v(F_LEAF + k * 5 + j))
            };
            let l1 = |k: usize| -> [E<AB>; 5] {
                core::array::from_fn(|j| v(F_L1 + k * 5 + j))
            };
            let l2 = |k: usize| -> [E<AB>; 5] {
                core::array::from_fn(|j| v(F_L2 + k * 5 + j))
            };
            let mid_l1 = |k: usize| -> [E<AB>; 5] {
                core::array::from_fn(|j| v(F_MID_L1 + k * 5 + j))
            };
            let mid_l2 = |k: usize| -> [E<AB>; 5] {
                core::array::from_fn(|j| v(F_MID_L2 + k * 5 + j))
            };
            let beta: [E<AB>; 5] = core::array::from_fn(|j| v(F_BETA + j));
            let beta2: [E<AB>; 5] = core::array::from_fn(|j| v(F_BETA2 + j));
            let beta4: [E<AB>; 5] = core::array::from_fn(|j| v(F_BETA4 + j));
            let cur: [E<AB>; 5] = core::array::from_fn(|j| v(F_CUR + j));
            let ynext: [E<AB>; 5] = core::array::from_fn(|j| v(F_YNEXT + j));
            let mid_fin: [E<AB>; 5] = core::array::from_fn(|j| v(F_MID_FIN + j));
            let inv_two = E::<AB>::from(Val::new(1_006_632_961));
            // One-hot position (mode-gated; degree 3).
            for k in 0..8 {
                let o = v(F_ONEHOT + k);
                builder.assert_zero(
                    mode_fri.clone() * o.clone() * (E::<AB>::ONE - o.clone()),
                );
            }
            let mut sum_o = E::<AB>::ZERO;
            for k in 0..8 {
                sum_o = sum_o + v(F_ONEHOT + k);
            }
            builder.assert_zero(mode_fri.clone() * (sum_o - is_fold.clone()));
            for k in 0..8 {
                let o = v(F_ONEHOT + k);
                let lf = leaf(k);
                for j in 0..5 {
                    builder.assert_zero(
                        is_fold.clone() * o.clone() * (lf[j].clone() - cur[j].clone()),
                    );
                }
            }
            let prod_b2 = ext5_mul(&beta, &beta);
            ext5_assert_eq_gated(builder, is_fold8.clone(), &prod_b2, &beta2);
            let prod_b4 = ext5_mul(&beta2, &beta2);
            ext5_assert_eq_gated(builder, is_fold8.clone(), &prod_b4, &beta4);
            for k in 0..4 {
                let enable = if k == 0 {
                    is_fold.clone()
                } else {
                    is_fold8.clone()
                };
                let lo = leaf(2 * k);
                let hi = leaf(2 * k + 1);
                let diff = ext5_sub(&lo, &hi);
                let prod = ext5_mul(&beta, &diff);
                let mid = mid_l1(k);
                ext5_assert_eq_gated(builder, enable.clone(), &prod, &mid);
                let inv = v(F_INV_L1 + k);
                let sum = ext5_add(&lo, &hi);
                let half_sum = ext5_scale_base(&sum, &inv_two);
                let mid_scaled = ext5_scale_base(&mid, &inv);
                let expected = ext5_add(&half_sum, &mid_scaled);
                let out = l1(k);
                ext5_assert_eq_gated(builder, enable.clone(), &expected, &out);
                builder.assert_zero(
                    enable.clone() * (v(F_XS + 2 * k + 1) + v(F_XS + 2 * k)),
                );
                builder.assert_zero(
                    enable.clone()
                        * (inv * (v(F_XS + 2 * k) + v(F_XS + 2 * k)) - E::<AB>::ONE),
                );
            }
            builder.assert_zero(is_fold8.clone() * (v(F_X2) - v(F_XS) * v(F_XS)));
            builder.assert_zero(
                is_fold8.clone() * (v(F_X2 + 1) - v(F_XS + 4) * v(F_XS + 4)),
            );
            builder.assert_zero(
                is_fold8.clone() * (v(F_XS + 2) * v(F_XS + 2) + v(F_X2)),
            );
            builder.assert_zero(
                is_fold8.clone() * (v(F_XS + 6) * v(F_XS + 6) + v(F_X2 + 1)),
            );
            builder.assert_zero(is_fold8.clone() * (v(F_X3) - v(F_X2) * v(F_X2)));
            builder.assert_zero(
                is_fold8.clone() * (v(F_X2 + 1) * v(F_X2 + 1) + v(F_X3)),
            );
            for k in 0..2 {
                let lo = l1(2 * k);
                let hi = l1(2 * k + 1);
                let diff = ext5_sub(&lo, &hi);
                let prod = ext5_mul(&beta2, &diff);
                let mid = mid_l2(k);
                ext5_assert_eq_gated(builder, is_fold8.clone(), &prod, &mid);
                let inv = v(F_INV_L2 + k);
                let sum = ext5_add(&lo, &hi);
                let half_sum = ext5_scale_base(&sum, &inv_two);
                let mid_scaled = ext5_scale_base(&mid, &inv);
                let expected = ext5_add(&half_sum, &mid_scaled);
                let out = l2(k);
                ext5_assert_eq_gated(builder, is_fold8.clone(), &expected, &out);
                builder.assert_zero(
                    is_fold8.clone()
                        * (inv * (v(F_X2 + k) + v(F_X2 + k)) - E::<AB>::ONE),
                );
            }
            {
                let lo = l2(0);
                let hi = l2(1);
                let diff = ext5_sub(&lo, &hi);
                let prod = ext5_mul(&beta4, &diff);
                ext5_assert_eq_gated(builder, is_fold8.clone(), &prod, &mid_fin);
                let inv = v(F_INV_FIN);
                let sum = ext5_add(&lo, &hi);
                let half_sum = ext5_scale_base(&sum, &inv_two);
                let mid_scaled = ext5_scale_base(&mid_fin, &inv);
                let expected = ext5_add(&half_sum, &mid_scaled);
                ext5_assert_eq_gated(builder, is_fold8.clone(), &expected, &ynext);
                builder.assert_zero(
                    is_fold8.clone() * (inv * (v(F_X3) + v(F_X3)) - E::<AB>::ONE),
                );
            }
            ext5_assert_eq_gated(builder, is_fold2.clone(), &l1(0), &ynext);
            {
                let chunk = leaf(0);
                let prod = ext5_mul(&beta, &chunk);
                let mid = mid_l1(0);
                ext5_assert_eq_gated(builder, is_quot.clone(), &prod, &mid);
                let expected = ext5_add(&cur, &mid);
                ext5_assert_eq_gated(builder, is_quot.clone(), &expected, &ynext);
            }
            for j in 0..5 {
                builder.assert_zero(
                    check_init.clone() * (cur[j].clone() - per(UP_FRI_INIT + j)),
                );
                builder.assert_zero(
                    check_final.clone() * (ynext[j].clone() - per(UP_FRI_FINAL + j)),
                );
            }
            for j in 0..5 {
                builder.when_transition().assert_zero(
                    chain.clone() * (vn(F_CUR + j) - v(F_YNEXT + j)),
                );
            }
        }
    }
}

/// Domain-aware `log_q` for the unified AIR at `height`
/// (must stay `<= 2`, i.e. 8 hiding quotient chunks).
pub fn unified_log_num_quotient_chunks(
    air: &UnifiedRecursiveAir,
    height: usize,
) -> Result<usize, LedgerError> {
    if height == 0 || !height.is_power_of_two() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let config = batch_verifier_config();
    let pcs = config.pcs();
    let domain = <crate::config::Pcs as Pcs<Challenge, crate::config::Challenger>>::natural_domain_for_degree(
        pcs, height,
    );
    let layout = AirLayout {
        main_width: <UnifiedRecursiveAir as BaseAir<Val>>::width(air),
        num_public_values: <UnifiedRecursiveAir as BaseAir<Val>>::num_public_values(air),
        num_periodic_columns: <UnifiedRecursiveAir as BaseAir<Val>>::num_periodic_columns(air),
        ..Default::default()
    };
    Ok(get_log_num_quotient_chunks_for_domain::<Val, _>(
        air,
        layout,
        domain,
        config.is_zk(),
    ))
}

/// Number of hiding quotient chunks implied by `log_q`.
pub fn unified_num_quotient_chunks(log_q: usize) -> usize {
    let config = batch_verifier_config();
    1usize << (log_q + config.is_zk())
}

fn statement_binding_bytes(dst: &mut Vec<u8>, s: &PrivateTransferStatement) {
    dst.extend_from_slice(&s.asset.to_be_bytes());
    dst.push(s.mode.tag_byte());
    dst.extend_from_slice(&s.delta_amount.to_be_bytes());
    match &s.bound_account {
        Some(acct) => {
            dst.push(1);
            dst.extend_from_slice(acct);
        }
        None => {
            dst.push(0);
            dst.extend_from_slice(&[0u8; 33]);
        }
    }
    dst.extend_from_slice(&s.merkle_root);
    for d in &s.nullifiers {
        dst.extend_from_slice(d);
    }
    for d in &s.new_commitments {
        dst.extend_from_slice(d);
    }
}

/// Canonical unified binding digest:
/// `SHA256("MCL1-STARK-v3-AGG-UNIFIED" || network || N ||
/// statements || commitment_caps || alphas || zetas ||
/// fri_betas || recomposed_quotients)`.
pub fn compute_unified_binding_digest(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<[u8; 32], LedgerError> {
    if statements.len() != inners.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MCL1-STARK-v3-AGG-UNIFIED");
    pre.push(network.tag_byte());
    pre.extend_from_slice(&(statements.len() as u32).to_be_bytes());
    for s in statements {
        statement_binding_bytes(&mut pre, s);
    }
    for inner in inners {
        let wit = &inner.fri.witness;
        push_digest_bytes(&mut pre, &wit.trace_cap);
        push_digest_bytes(&mut pre, &wit.quotient_cap);
        push_digest_bytes(&mut pre, &wit.random_cap);
        pre.extend_from_slice(&(wit.fri_commit_caps.len() as u32).to_be_bytes());
        for cap in &wit.fri_commit_caps {
            push_digest_bytes(&mut pre, cap);
        }
        push_challenge_bytes(&mut pre, &wit.alpha);
        push_challenge_bytes(&mut pre, &wit.zeta);
        pre.extend_from_slice(&(inner.fri.fri_betas.len() as u32).to_be_bytes());
        for beta in &inner.fri.fri_betas {
            push_challenge_bytes(&mut pre, beta);
        }
        push_challenge_bytes(&mut pre, &wit.recomposed_quotient);
    }
    Ok(sha256(&pre))
}

/// Canonical `P3U4` unified binding digest:
/// `SHA256("MCL1-STARK-v3-AGG-UNIFIED-V4" || network || N ||
/// statements || commitment_caps || alphas || zetas ||
/// fri_betas || recomposed_quotients)`. Identical preimage
/// layout to [`compute_unified_binding_digest`] under the
/// V4 domain separator, so a `P3U4` payload can never be
/// replayed as `P3U3` (or vice versa).
pub fn compute_unified_binding_digest_v4(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<[u8; 32], LedgerError> {
    if statements.len() != inners.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MCL1-STARK-v3-AGG-UNIFIED-V4");
    pre.push(network.tag_byte());
    pre.extend_from_slice(&(statements.len() as u32).to_be_bytes());
    for s in statements {
        statement_binding_bytes(&mut pre, s);
    }
    for inner in inners {
        let wit = &inner.fri.witness;
        push_digest_bytes(&mut pre, &wit.trace_cap);
        push_digest_bytes(&mut pre, &wit.quotient_cap);
        push_digest_bytes(&mut pre, &wit.random_cap);
        pre.extend_from_slice(&(wit.fri_commit_caps.len() as u32).to_be_bytes());
        for cap in &wit.fri_commit_caps {
            push_digest_bytes(&mut pre, cap);
        }
        push_challenge_bytes(&mut pre, &wit.alpha);
        push_challenge_bytes(&mut pre, &wit.zeta);
        pre.extend_from_slice(&(inner.fri.fri_betas.len() as u32).to_be_bytes());
        for beta in &inner.fri.fri_betas {
            push_challenge_bytes(&mut pre, beta);
        }
        push_challenge_bytes(&mut pre, &wit.recomposed_quotient);
    }
    Ok(sha256(&pre))
}

/// Alias for [`compute_unified_binding_digest`].
pub fn compute_aggregate_unified_binding_digest(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    inners: &[RecursiveAggregateInnerClaim],
) -> Result<[u8; 32], LedgerError> {
    compute_unified_binding_digest(network, statements, inners)
}

fn check_statement_batch(
    statements: &[PrivateTransferStatement],
) -> Result<(), LedgerError> {
    if statements.is_empty() || statements.len() > MAX_UNIFIED_BATCH {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let mut seen_nfs: HashSet<[u8; 32]> = HashSet::with_capacity(statements.len() * 2);
    let mut seen_cms: HashSet<[u8; 32]> = HashSet::with_capacity(statements.len() * 2);
    for stmt in statements {
        validate_statement_shape(stmt)?;
        StarkDigest::from_bytes(&stmt.merkle_root)?;
        for nf in &stmt.nullifiers {
            StarkDigest::from_bytes(nf)?;
            if !seen_nfs.insert(*nf) {
                return Err(LedgerError::DuplicateNullifierInTx);
            }
        }
        for cm in &stmt.new_commitments {
            StarkDigest::from_bytes(cm)?;
            if *cm == EMPTY_LEAF {
                return Err(LedgerError::InvalidNoteCommitment);
            }
            if !seen_cms.insert(*cm) {
                return Err(LedgerError::DuplicateNoteCommitment);
            }
        }
    }
    Ok(())
}

fn flattened_absorb_stream(inner: &RecursiveAggregateInnerClaim) -> Vec<Val> {
    let mut flat = Vec::new();
    for step in &inner.sponge.steps {
        flat.extend_from_slice(&step.absorb_rate[..usize::from(step.num_absorbed)]);
    }
    flat
}

fn contains_window(flat: &[Val], needle: &[Val]) -> bool {
    !needle.is_empty()
        && needle.len() <= flat.len()
        && flat.windows(needle.len()).any(|w| w == needle)
}

fn vanishing_at(zeta: Challenge) -> Result<Challenge, LedgerError> {
    let config = inner_verifier_config();
    let pcs = config.pcs();
    let base_degree = 1usize << (EXPECTED_INNER_PROOF_DEGREE_BITS - ZK_DEGREE_BITS_OFFSET);
    let domain = <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(
        pcs, base_degree,
    );
    Ok(domain.vanishing_poly_at_point(zeta))
}

/// The five cross-component invariants of Phase 2B-4, checked
/// identically at prove and verify time (see
/// `recursive_aggregator.rs` for the invariant list).
pub(crate) fn verify_inner_cross_binding(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner: &RecursiveAggregateInnerClaim,
) -> Result<(), LedgerError> {
    let sponge = &inner.sponge;
    let ood = &inner.ood;
    let fri = &inner.fri;
    let wit = &fri.witness;
    if wit.network != network || wit.degree_bits != EXPECTED_INNER_PROOF_DEGREE_BITS {
        return Err(LedgerError::InvalidStarkProof);
    }
    let _ = execute_duplex_sponge_native(&sponge.steps)?;
    if sponge.alpha != ood.alpha || sponge.alpha != wit.alpha {
        return Err(LedgerError::InvalidStarkProof);
    }
    let checked: Vec<&[Val; SPONGE_RATE]> = sponge
        .steps
        .iter()
        .filter_map(|s| s.check_output_rate.as_ref())
        .collect();
    if checked.len() < 2 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let alpha_from_rate = basis_to_challenge([
        checked[0][15],
        checked[0][14],
        checked[0][13],
        checked[0][12],
        checked[0][11],
    ]);
    let zeta_from_rate = basis_to_challenge([
        checked[1][15],
        checked[1][14],
        checked[1][13],
        checked[1][12],
        checked[1][11],
    ]);
    if alpha_from_rate != sponge.alpha || zeta_from_rate != sponge.zeta {
        return Err(LedgerError::InvalidStarkProof);
    }
    if sponge.zeta != wit.zeta {
        return Err(LedgerError::InvalidStarkProof);
    }
    if ood.z_h != vanishing_at(sponge.zeta)? {
        return Err(LedgerError::InvalidStarkProof);
    }
    verify_ood_claim_native(ood)?;
    verify_fri_quotient_opening_native(&fri.quotient_opening)?;
    let fri_chunks: Vec<Challenge> =
        fri.quotient_opening.steps.iter().map(|s| s.chunk).collect();
    let fri_coeffs: Vec<Challenge> =
        fri.quotient_opening.steps.iter().map(|s| s.coeff).collect();
    if ood.quotient_chunks != fri_chunks || ood.quotient_zps != fri_coeffs {
        return Err(LedgerError::InvalidStarkProof);
    }
    if fri.quotient_opening.recomposed != wit.recomposed_quotient {
        return Err(LedgerError::InvalidStarkProof);
    }
    let flat = flattened_absorb_stream(inner);
    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    if !contains_window(&flat, &pi) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut all_caps: Vec<[Val; 8]> = vec![wit.trace_cap, wit.quotient_cap, wit.random_cap];
    all_caps.extend(wit.fri_commit_caps.iter().copied());
    for cap in &all_caps {
        if !contains_window(&flat, cap) {
            return Err(LedgerError::InvalidStarkProof);
        }
    }
    let cap_set: HashSet<[Val; 8]> = all_caps.iter().copied().collect();
    let mut covered: HashSet<[Val; 8]> = HashSet::new();
    if inner.merkle_openings.is_empty() {
        return Err(LedgerError::InvalidStarkProof);
    }
    for opening in &inner.merkle_openings {
        if opening.steps.is_empty() || opening.steps.len() > MAX_MERKLE_PATH_DEPTH {
            return Err(LedgerError::InvalidStarkProof);
        }
        if fold_truncated_merkle_path(&opening.leaf, &opening.steps) != opening.root {
            return Err(LedgerError::InvalidStarkProof);
        }
        if !cap_set.contains(&opening.root) {
            return Err(LedgerError::InvalidStarkProof);
        }
        covered.insert(opening.root);
    }
    for required in [wit.trace_cap, wit.quotient_cap, wit.random_cap] {
        if !covered.contains(&required) {
            return Err(LedgerError::InvalidStarkProof);
        }
    }
    if fri.query_indices.len() != wit.num_fri_queries
        || fri.fold_openings.len() != wit.num_fri_queries
        || fri.fri_betas.len() != fri.log_arities.len()
        || fri.final_poly.len() != 1
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    for opening in &fri.fold_openings {
        verify_fri_fold_opening_native(opening)?;
        if opening.rounds.len() != fri.log_arities.len() {
            return Err(LedgerError::InvalidStarkProof);
        }
        for (round, (&arity, &beta)) in opening
            .rounds
            .iter()
            .zip(fri.log_arities.iter().zip(fri.fri_betas.iter()))
        {
            let expected_arity = match round.evals.len() {
                2 => 1usize,
                8 => 3usize,
                _ => return Err(LedgerError::InvalidStarkProof),
            };
            if expected_arity != arity || round.beta != beta {
                return Err(LedgerError::InvalidStarkProof);
            }
        }
        if opening.final_value != fri.final_poly[0] {
            return Err(LedgerError::InvalidStarkProof);
        }
    }
    Ok(())
}

struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    fn push_u8(&mut self, v: u8) {
        self.buf.push(v);
    }
    fn push_u32(&mut self, v: usize) -> Result<(), LedgerError> {
        let x = u32::try_from(v).map_err(|_| LedgerError::InvalidStarkProof)?;
        self.buf.extend_from_slice(&x.to_le_bytes());
        Ok(())
    }
    fn push_val(&mut self, x: Val) {
        self.buf.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
    }
    fn push_digest(&mut self, d: &[Val; 8]) {
        for v in d {
            self.push_val(*v);
        }
    }
    fn push_challenge(&mut self, x: &Challenge) {
        for c in challenge_to_basis(x) {
            self.push_val(c);
        }
    }
    fn push_bytes(&mut self, b: &[u8]) -> Result<(), LedgerError> {
        self.push_u32(b.len())?;
        self.buf.extend_from_slice(b);
        Ok(())
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    fn ensure_bytes(&self, count: usize, item_size: usize) -> Result<(), LedgerError> {
        let need = count
            .checked_mul(item_size)
            .ok_or(LedgerError::InvalidStarkProof)?;
        if need > self.remaining() {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(())
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], LedgerError> {
        if n > self.remaining() {
            return Err(LedgerError::InvalidStarkProof);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn read_u8(&mut self) -> Result<u8, LedgerError> {
        Ok(self.take(1)?[0])
    }
    fn read_u32(&mut self) -> Result<usize, LedgerError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    }
    fn read_val(&mut self) -> Result<Val, LedgerError> {
        let b = self.take(4)?;
        let raw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if raw >= BABY_BEAR_P {
            return Err(LedgerError::NonCanonicalFieldEncoding);
        }
        Ok(Val::new(raw))
    }
    fn read_digest(&mut self) -> Result<[Val; 8], LedgerError> {
        let mut out = [Val::default(); 8];
        for v in &mut out {
            *v = self.read_val()?;
        }
        Ok(out)
    }
    fn read_challenge(&mut self) -> Result<Challenge, LedgerError> {
        let mut coeffs = [Val::default(); 5];
        for c in &mut coeffs {
            *c = self.read_val()?;
        }
        Ok(basis_to_challenge(coeffs))
    }
    fn read_len(&mut self, max: usize, item_size: usize) -> Result<usize, LedgerError> {
        let n = self.read_u32()?;
        if n > max {
            return Err(LedgerError::InvalidStarkProof);
        }
        self.ensure_bytes(n, item_size)?;
        Ok(n)
    }
    fn read_bytes(&mut self, max: usize) -> Result<Vec<u8>, LedgerError> {
        let n = self.read_u32()?;
        if n == 0 || n > max {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(self.take(n)?.to_vec())
    }
}

/// Encode a [`UnifiedRecursiveProof`] into compact `P3U3` bytes.
pub fn encode_unified_recursive_proof(
    proof: &UnifiedRecursiveProof,
) -> Result<Vec<u8>, LedgerError> {
    if proof.inners.is_empty() || proof.inners.len() > MAX_UNIFIED_BATCH {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof.outer_proof.is_empty()
        || proof.outer_proof.len() > MAX_STARK_BATCH_PROOF_BYTES
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut w = Writer {
        buf: Vec::with_capacity(65_536),
    };
    w.buf.extend_from_slice(&UNIFIED_PROOF_MAGIC);
    w.push_u8(UNIFIED_PROOF_VERSION);
    w.push_u8(proof.network.tag_byte());
    w.buf.extend_from_slice(&proof.binding_digest);
    w.push_u32(proof.inners.len())?;
    for inner in &proof.inners {
        w.push_u32(inner.sponge.steps.len())?;
        for step in &inner.sponge.steps {
            w.push_u8(step.num_absorbed);
            for v in &step.absorb_rate {
                w.push_val(*v);
            }
            match &step.check_output_rate {
                Some(rate) => {
                    w.push_u8(1);
                    for v in rate {
                        w.push_val(*v);
                    }
                }
                None => w.push_u8(0),
            }
        }
        w.push_challenge(&inner.sponge.alpha);
        w.push_challenge(&inner.sponge.zeta);
        w.push_challenge(&inner.ood.alpha);
        w.push_challenge(&inner.ood.z_h);
        if inner.ood.quotient_zps.len() != inner.ood.quotient_chunks.len() {
            return Err(LedgerError::InvalidStarkProof);
        }
        w.push_u32(inner.ood.quotient_zps.len())?;
        for x in &inner.ood.quotient_zps {
            w.push_challenge(x);
        }
        for x in &inner.ood.quotient_chunks {
            w.push_challenge(x);
        }
        w.push_u32(inner.ood.constraints.len())?;
        for x in &inner.ood.constraints {
            w.push_challenge(x);
        }
        let wit = &inner.fri.witness;
        w.push_u8(u8::try_from(wit.degree_bits).map_err(|_| LedgerError::InvalidStarkProof)?);
        w.push_digest(&wit.trace_cap);
        w.push_digest(&wit.quotient_cap);
        w.push_digest(&wit.random_cap);
        w.push_u32(wit.fri_commit_caps.len())?;
        for cap in &wit.fri_commit_caps {
            w.push_digest(cap);
        }
        w.push_challenge(&wit.alpha);
        w.push_challenge(&wit.zeta);
        w.push_challenge(&wit.recomposed_quotient);
        w.push_u32(wit.num_fri_queries)?;
        w.push_challenge(&inner.fri.pcs_alpha);
        w.push_u32(inner.fri.fri_betas.len())?;
        for x in &inner.fri.fri_betas {
            w.push_challenge(x);
        }
        w.push_u32(inner.fri.query_indices.len())?;
        for idx in &inner.fri.query_indices {
            w.push_u32(*idx)?;
        }
        w.push_u32(inner.fri.log_arities.len())?;
        for a in &inner.fri.log_arities {
            w.push_u8(u8::try_from(*a).map_err(|_| LedgerError::InvalidStarkProof)?);
        }
        w.push_u32(inner.fri.fold_openings.len())?;
        for op in &inner.fri.fold_openings {
            w.push_challenge(&op.initial);
            w.push_u32(op.rounds.len())?;
            for round in &op.rounds {
                w.push_u32(round.evals.len())?;
                for x in &round.evals {
                    w.push_challenge(x);
                }
                w.push_challenge(&round.beta);
                if round.points.len() != round.evals.len() {
                    return Err(LedgerError::InvalidStarkProof);
                }
                for p in &round.points {
                    w.push_val(*p);
                }
                w.push_u32(round.position)?;
                w.push_challenge(&round.folded);
            }
            w.push_challenge(&op.final_value);
        }
        w.push_u32(inner.fri.quotient_opening.steps.len())?;
        for step in &inner.fri.quotient_opening.steps {
            w.push_challenge(&step.chunk);
            w.push_challenge(&step.coeff);
        }
        w.push_challenge(&inner.fri.quotient_opening.recomposed);
        w.push_u32(inner.fri.final_poly.len())?;
        for x in &inner.fri.final_poly {
            w.push_challenge(x);
        }
        w.push_u32(inner.merkle_openings.len())?;
        for op in &inner.merkle_openings {
            w.push_digest(&op.leaf);
            w.push_digest(&op.root);
            w.push_u32(op.steps.len())?;
            for (sib, is_right) in &op.steps {
                w.push_digest(sib);
                w.push_u8(u8::from(*is_right));
            }
        }
    }
    w.push_bytes(&proof.outer_proof)?;
    if w.buf.len() > MAX_UNIFIED_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    Ok(w.buf)
}

/// Decode compact `P3U3` bytes, failing closed on oversize,
/// bad magic/version, non-canonical limbs, truncation, or
/// trailing bytes.
pub fn decode_unified_recursive_proof(
    bytes: &[u8],
) -> Result<UnifiedRecursiveProof, LedgerError> {
    if bytes.len() > MAX_UNIFIED_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let mut r = Reader { data: bytes, pos: 0 };
    if r.take(4)? != UNIFIED_PROOF_MAGIC {
        return Err(LedgerError::InvalidStarkProof);
    }
    if r.read_u8()? != UNIFIED_PROOF_VERSION {
        return Err(LedgerError::InvalidStarkProof);
    }
    let network = LedgerNetwork::from_tag_byte(r.read_u8()?)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let mut binding_digest = [0u8; 32];
    binding_digest.copy_from_slice(r.take(32)?);
    let n_inners = r.read_len(MAX_UNIFIED_BATCH, 64)?;
    if n_inners == 0 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut inners = Vec::with_capacity(n_inners);
    for _ in 0..n_inners {
        let n_steps = r.read_len(MAX_SPONGE_AIR_STEPS, 66)?;
        let mut steps = Vec::with_capacity(n_steps);
        for _ in 0..n_steps {
            let num_absorbed = r.read_u8()?;
            if usize::from(num_absorbed) > SPONGE_RATE {
                return Err(LedgerError::InvalidStarkProof);
            }
            let mut absorb_rate = [Val::default(); SPONGE_RATE];
            for v in &mut absorb_rate {
                *v = r.read_val()?;
            }
            let check_output_rate = match r.read_u8()? {
                0 => None,
                1 => {
                    let mut rate = [Val::default(); SPONGE_RATE];
                    for v in &mut rate {
                        *v = r.read_val()?;
                    }
                    Some(rate)
                }
                _ => return Err(LedgerError::InvalidStarkProof),
            };
            steps.push(DuplexSpongeStep {
                num_absorbed,
                absorb_rate,
                check_output_rate,
            });
        }
        let sponge = crate::recursive_sponge_air::DuplexSpongeTranscript {
            steps,
            alpha: r.read_challenge()?,
            zeta: r.read_challenge()?,
        };
        let ood_alpha = r.read_challenge()?;
        let z_h = r.read_challenge()?;
        let n_q = r.read_len(MAX_QUOTIENT_CHUNKS_PER_CLAIM, 20)?;
        if n_q == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        r.ensure_bytes(n_q, 40)?;
        let mut quotient_zps = Vec::with_capacity(n_q);
        for _ in 0..n_q {
            quotient_zps.push(r.read_challenge()?);
        }
        let mut quotient_chunks = Vec::with_capacity(n_q);
        for _ in 0..n_q {
            quotient_chunks.push(r.read_challenge()?);
        }
        let n_c = r.read_len(MAX_OOD_CONSTRAINTS_PER_CLAIM, 20)?;
        if n_c == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut constraints = Vec::with_capacity(n_c);
        for _ in 0..n_c {
            constraints.push(r.read_challenge()?);
        }
        let ood = RecursiveOodClaim {
            alpha: ood_alpha,
            z_h,
            quotient_zps,
            quotient_chunks,
            constraints,
        };
        let degree_bits = usize::from(r.read_u8()?);
        let trace_cap = r.read_digest()?;
        let quotient_cap = r.read_digest()?;
        let random_cap = r.read_digest()?;
        let n_caps = r.read_len(MAX_FRI_COMMIT_CAPS_PER_INNER, 32)?;
        let mut fri_commit_caps = Vec::with_capacity(n_caps);
        for _ in 0..n_caps {
            fri_commit_caps.push(r.read_digest()?);
        }
        let witness = crate::inner_transcript::RecursiveInnerWitness {
            network,
            degree_bits,
            trace_cap,
            quotient_cap,
            random_cap,
            fri_commit_caps,
            alpha: r.read_challenge()?,
            zeta: r.read_challenge()?,
            recomposed_quotient: r.read_challenge()?,
            num_fri_queries: r.read_u32()?,
        };
        let pcs_alpha = r.read_challenge()?;
        let n_betas = r.read_len(MAX_FRI_BETAS_PER_INNER, 20)?;
        let mut fri_betas = Vec::with_capacity(n_betas);
        for _ in 0..n_betas {
            fri_betas.push(r.read_challenge()?);
        }
        let n_idx = r.read_len(MAX_FOLD_CHAINS_PER_INNER, 4)?;
        let mut query_indices = Vec::with_capacity(n_idx);
        for _ in 0..n_idx {
            query_indices.push(r.read_u32()?);
        }
        let n_ar = r.read_len(MAX_FRI_BETAS_PER_INNER, 1)?;
        let mut log_arities = Vec::with_capacity(n_ar);
        for _ in 0..n_ar {
            log_arities.push(usize::from(r.read_u8()?));
        }
        let n_ops = r.read_len(MAX_FOLD_CHAINS_PER_INNER, 48)?;
        let mut fold_openings = Vec::with_capacity(n_ops);
        for _ in 0..n_ops {
            let initial = r.read_challenge()?;
            let n_rounds = r.read_len(MAX_FOLD_ROUNDS_PER_CHAIN, 48)?;
            if n_rounds == 0 {
                return Err(LedgerError::InvalidStarkProof);
            }
            let mut rounds = Vec::with_capacity(n_rounds);
            for _ in 0..n_rounds {
                let n_evals = r.read_u32()?;
                if n_evals != 2 && n_evals != 8 {
                    return Err(LedgerError::InvalidStarkProof);
                }
                r.ensure_bytes(n_evals, 24)?;
                let mut evals = Vec::with_capacity(n_evals);
                for _ in 0..n_evals {
                    evals.push(r.read_challenge()?);
                }
                let beta = r.read_challenge()?;
                let mut points = Vec::with_capacity(n_evals);
                for _ in 0..n_evals {
                    points.push(r.read_val()?);
                }
                let position = r.read_u32()?;
                if position >= n_evals {
                    return Err(LedgerError::InvalidStarkProof);
                }
                let folded = r.read_challenge()?;
                rounds.push(crate::recursive_fri_air::FriFoldRound {
                    evals,
                    beta,
                    points,
                    position,
                    folded,
                });
            }
            fold_openings.push(FriFoldOpening {
                initial,
                rounds,
                final_value: r.read_challenge()?,
            });
        }
        let n_qsteps = r.read_len(MAX_QUOTIENT_CHUNKS_PER_CLAIM, 40)?;
        if n_qsteps == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut qsteps = Vec::with_capacity(n_qsteps);
        for _ in 0..n_qsteps {
            qsteps.push(crate::recursive_fri_air::FriQuotientStep {
                chunk: r.read_challenge()?,
                coeff: r.read_challenge()?,
            });
        }
        let quotient_opening = FriQuotientOpening {
            steps: qsteps,
            recomposed: r.read_challenge()?,
        };
        let n_final = r.read_len(MAX_FRI_BETAS_PER_INNER, 20)?;
        let mut final_poly = Vec::with_capacity(n_final);
        for _ in 0..n_final {
            final_poly.push(r.read_challenge()?);
        }
        let fri = crate::recursive_fri_air::FriFoldExtraction {
            witness,
            pcs_alpha,
            fri_betas,
            query_indices,
            log_arities,
            fold_openings,
            quotient_opening,
            final_poly,
        };
        let n_merk = r.read_len(MAX_MERKLE_OPENINGS_PER_INNER, 65)?;
        if n_merk == 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut merkle_openings = Vec::with_capacity(n_merk);
        for _ in 0..n_merk {
            let leaf = r.read_digest()?;
            let root = r.read_digest()?;
            let n_msteps = r.read_len(MAX_MERKLE_PATH_DEPTH, 33)?;
            if n_msteps == 0 {
                return Err(LedgerError::InvalidStarkProof);
            }
            let mut msteps = Vec::with_capacity(n_msteps);
            for _ in 0..n_msteps {
                let sib = r.read_digest()?;
                let is_right = match r.read_u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(LedgerError::InvalidStarkProof),
                };
                msteps.push((sib, is_right));
            }
            merkle_openings.push(Poseidon2MerkleOpening {
                leaf,
                root,
                steps: msteps,
            });
        }
        inners.push(RecursiveAggregateInnerClaim {
            sponge,
            ood,
            fri,
            merkle_openings,
        });
    }
    let outer_proof = r.read_bytes(MAX_STARK_BATCH_PROOF_BYTES)?;
    if r.pos != r.data.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(UnifiedRecursiveProof {
        network,
        binding_digest,
        inners,
        outer_proof,
    })
}

type OuterCap = MerkleCap<Val, [u8; 32]>;
type OuterHidingMultiProof = (Vec<Vec<Vec<Val>>>, PrunedMerklePaths<u8, 32>);

struct CompactWriter {
    buf: Vec<u8>,
}

impl CompactWriter {
    fn push_u8(&mut self, v: usize) -> Result<(), LedgerError> {
        self.buf
            .push(u8::try_from(v).map_err(|_| LedgerError::InvalidStarkProof)?);
        Ok(())
    }
    fn push_u16(&mut self, v: usize) -> Result<(), LedgerError> {
        let x = u16::try_from(v).map_err(|_| LedgerError::InvalidStarkProof)?;
        self.buf.extend_from_slice(&x.to_le_bytes());
        Ok(())
    }
    fn push_val(&mut self, x: Val) {
        self.buf.extend_from_slice(&x.as_canonical_u32().to_le_bytes());
    }
    fn push_challenge(&mut self, x: &Challenge) {
        for c in <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(x) {
            self.push_val(*c);
        }
    }
    fn push_cap(&mut self, cap: &OuterCap) -> Result<(), LedgerError> {
        let roots = cap.roots();
        if roots.len() != 1 {
            return Err(LedgerError::InvalidStarkProof);
        }
        self.buf.extend_from_slice(&roots[0]);
        Ok(())
    }
    fn push_hiding(&mut self, mp: &OuterHidingMultiProof) -> Result<(), LedgerError> {
        let (salts, pruned) = mp;
        self.push_u16(salts.len())?;
        let num_mats = salts.first().map(|q| q.len()).unwrap_or(0);
        self.push_u8(num_mats)?;
        for q_salts in salts {
            if q_salts.len() != num_mats {
                return Err(LedgerError::InvalidStarkProof);
            }
            for m_salts in q_salts {
                if m_salts.len() != HIDING_SALT_LEN {
                    return Err(LedgerError::InvalidStarkProof);
                }
                for s in m_salts {
                    self.push_val(*s);
                }
            }
        }
        self.push_u16(pruned.sibling_hashes.len())?;
        for h in &pruned.sibling_hashes {
            self.buf.extend_from_slice(h);
        }
        Ok(())
    }
}

struct CompactReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> CompactReader<'a> {
    fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }
    fn ensure_bytes(&self, count: usize, item_size: usize) -> Result<(), LedgerError> {
        let need = count
            .checked_mul(item_size)
            .ok_or(LedgerError::InvalidStarkProof)?;
        if need > self.remaining() {
            return Err(LedgerError::InvalidStarkProof);
        }
        Ok(())
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], LedgerError> {
        if n > self.remaining() {
            return Err(LedgerError::InvalidStarkProof);
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn read_u8(&mut self) -> Result<usize, LedgerError> {
        Ok(usize::from(self.take(1)?[0]))
    }
    fn read_u16(&mut self) -> Result<usize, LedgerError> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_le_bytes([b[0], b[1]])))
    }
    fn read_digest(&mut self) -> Result<[u8; 32], LedgerError> {
        let b = self.take(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }
    fn read_cap(&mut self) -> Result<OuterCap, LedgerError> {
        Ok(MerkleCap::new(vec![self.read_digest()?]))
    }
    fn read_val(&mut self) -> Result<Val, LedgerError> {
        let b = self.take(4)?;
        let raw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        if raw >= BABY_BEAR_P {
            return Err(LedgerError::NonCanonicalFieldEncoding);
        }
        Ok(Val::new(raw))
    }
    fn read_challenge(&mut self) -> Result<Challenge, LedgerError> {
        let mut coeffs = [Val::default(); EXT_DEG];
        for c in &mut coeffs {
            *c = self.read_val()?;
        }
        <Challenge as BasedVectorSpace<Val>>::from_basis_coefficients_slice(&coeffs)
            .ok_or(LedgerError::InvalidStarkProof)
    }
    fn read_hiding(&mut self) -> Result<OuterHidingMultiProof, LedgerError> {
        let num_queries = self.read_u16()?;
        let num_mats = self.read_u8()?;
        let total_salts = num_queries
            .checked_mul(num_mats)
            .and_then(|x| x.checked_mul(HIDING_SALT_LEN))
            .ok_or(LedgerError::InvalidStarkProof)?;
        self.ensure_bytes(total_salts, 4)?;
        let mut salts = Vec::with_capacity(num_queries);
        for _ in 0..num_queries {
            let mut q_salts = Vec::with_capacity(num_mats);
            for _ in 0..num_mats {
                let mut m_salts = Vec::with_capacity(HIDING_SALT_LEN);
                for _ in 0..HIDING_SALT_LEN {
                    m_salts.push(self.read_val()?);
                }
                q_salts.push(m_salts);
            }
            salts.push(q_salts);
        }
        let num_siblings = self.read_u16()?;
        self.ensure_bytes(num_siblings, 32)?;
        let mut sibling_hashes = Vec::with_capacity(num_siblings);
        for _ in 0..num_siblings {
            sibling_hashes.push(self.read_digest()?);
        }
        Ok((salts, PrunedMerklePaths { sibling_hashes }))
    }
}

/// Compact `P3B2`-style encoding of the single outer
/// `StarkProof` (width [`UNIFIED_AIR_WIDTH`], no `bincode`
/// 8-byte length prefixes).
pub fn encode_unified_outer_proof(proof: &StarkProof) -> Result<Vec<u8>, LedgerError> {
    let mut w = CompactWriter {
        buf: Vec::with_capacity(65_536),
    };
    w.push_u8(proof.degree_bits)?;
    w.push_val(proof.ood_pow_witness);
    w.push_cap(&proof.commitments.trace)?;
    w.push_cap(&proof.commitments.quotient_chunks)?;
    let rand_com = proof
        .commitments
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    w.push_cap(rand_com)?;
    if proof.opened_values.trace_local.len() != UNIFIED_AIR_WIDTH {
        return Err(LedgerError::InvalidStarkProof);
    }
    let trace_next = proof
        .opened_values
        .trace_next
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    if trace_next.len() != UNIFIED_AIR_WIDTH || proof.opened_values.preprocessed.is_some() {
        return Err(LedgerError::InvalidStarkProof);
    }
    for x in &proof.opened_values.trace_local {
        w.push_challenge(x);
    }
    for x in trace_next {
        w.push_challenge(x);
    }
    let q_chunks = &proof.opened_values.quotient_chunks;
    let chunk_cols = q_chunks.first().map(|c| c.len()).unwrap_or(0);
    w.push_u8(q_chunks.len())?;
    w.push_u8(chunk_cols)?;
    for chunk in q_chunks {
        if chunk.len() != chunk_cols {
            return Err(LedgerError::InvalidStarkProof);
        }
        for x in chunk {
            w.push_challenge(x);
        }
    }
    let rand_evals = proof
        .opened_values
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    if rand_evals.len() != NUM_RANDOM_CODEWORDS {
        return Err(LedgerError::InvalidStarkProof);
    }
    for x in rand_evals {
        w.push_challenge(x);
    }
    let (rand_openings, fri) = &proof.opening_proof;
    w.push_u8(rand_openings.len())?;
    for round in rand_openings {
        w.push_u8(round.len())?;
        for mat in round {
            w.push_u8(mat.len())?;
            for pt in mat {
                w.push_u8(pt.len())?;
                for x in pt {
                    w.push_challenge(x);
                }
            }
        }
    }
    w.push_val(fri.batch_pow_witness);
    w.push_u8(fri.commit_phase_commits.len())?;
    for c in &fri.commit_phase_commits {
        w.push_cap(c)?;
    }
    w.push_u8(fri.commit_pow_witnesses.len())?;
    for pw in &fri.commit_pow_witnesses {
        w.push_val(*pw);
    }
    w.push_u8(fri.input_openings.len())?;
    for batch in &fri.input_openings {
        let num_queries = batch.opened_values.len();
        let num_mats = batch.opened_values.first().map(|q| q.len()).unwrap_or(0);
        w.push_u16(num_queries)?;
        w.push_u8(num_mats)?;
        let mat_widths: Vec<usize> = if let Some(first_q) = batch.opened_values.first() {
            first_q.iter().map(|m| m.len()).collect()
        } else {
            Vec::new()
        };
        for &mw in &mat_widths {
            w.push_u16(mw)?;
        }
        for q_rows in &batch.opened_values {
            if q_rows.len() != num_mats {
                return Err(LedgerError::InvalidStarkProof);
            }
            for (m_idx, row) in q_rows.iter().enumerate() {
                if row.len() != mat_widths[m_idx] {
                    return Err(LedgerError::InvalidStarkProof);
                }
                for val in row {
                    w.push_val(*val);
                }
            }
        }
        w.push_hiding(&batch.opening_proof)?;
    }
    w.push_u8(fri.commit_phase_openings.len())?;
    for step in &fri.commit_phase_openings {
        let sib_per_q = step.sibling_values.first().map(|q| q.len()).unwrap_or(0);
        w.push_u16(step.sibling_values.len())?;
        w.push_u8(sib_per_q)?;
        for q_sibs in &step.sibling_values {
            if q_sibs.len() != sib_per_q {
                return Err(LedgerError::InvalidStarkProof);
            }
            for x in q_sibs {
                w.push_challenge(x);
            }
        }
        w.push_hiding(&step.opening_proof)?;
    }
    w.push_u16(fri.final_poly.len())?;
    for x in &fri.final_poly {
        w.push_challenge(x);
    }
    w.push_val(fri.query_pow_witness);
    if w.buf.len() > MAX_STARK_BATCH_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    Ok(w.buf)
}

/// Decode the compact outer proof, failing closed on
/// truncation, non-canonical limbs, or trailing bytes.
pub fn decode_unified_outer_proof(bytes: &[u8]) -> Result<StarkProof, LedgerError> {
    if bytes.len() > MAX_STARK_BATCH_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let mut r = CompactReader { data: bytes, pos: 0 };
    let degree_bits = r.read_u8()?;
    let ood_pow_witness = r.read_val()?;
    let commitments = Commitments {
        trace: r.read_cap()?,
        quotient_chunks: r.read_cap()?,
        random: Some(r.read_cap()?),
    };
    r.ensure_bytes(UNIFIED_AIR_WIDTH * 2, EXT_DEG * 4)?;
    let mut trace_local = Vec::with_capacity(UNIFIED_AIR_WIDTH);
    for _ in 0..UNIFIED_AIR_WIDTH {
        trace_local.push(r.read_challenge()?);
    }
    let mut trace_next = Vec::with_capacity(UNIFIED_AIR_WIDTH);
    for _ in 0..UNIFIED_AIR_WIDTH {
        trace_next.push(r.read_challenge()?);
    }
    let num_chunks = r.read_u8()?;
    let chunk_cols = r.read_u8()?;
    let total_q = num_chunks
        .checked_mul(chunk_cols)
        .ok_or(LedgerError::InvalidStarkProof)?;
    r.ensure_bytes(total_q, EXT_DEG * 4)?;
    let mut quotient_chunks = Vec::with_capacity(num_chunks);
    for _ in 0..num_chunks {
        let mut chunk = Vec::with_capacity(chunk_cols);
        for _ in 0..chunk_cols {
            chunk.push(r.read_challenge()?);
        }
        quotient_chunks.push(chunk);
    }
    r.ensure_bytes(NUM_RANDOM_CODEWORDS, EXT_DEG * 4)?;
    let mut random_evals = Vec::with_capacity(NUM_RANDOM_CODEWORDS);
    for _ in 0..NUM_RANDOM_CODEWORDS {
        random_evals.push(r.read_challenge()?);
    }
    let opened_values = OpenedValues {
        trace_local,
        trace_next: Some(trace_next),
        preprocessed: None,
        quotient_chunks,
        random: Some(random_evals),
    };
    let num_rand_rounds = r.read_u8()?;
    r.ensure_bytes(num_rand_rounds, 1)?;
    let mut rand_openings = Vec::with_capacity(num_rand_rounds);
    for _ in 0..num_rand_rounds {
        let num_mats = r.read_u8()?;
        r.ensure_bytes(num_mats, 1)?;
        let mut round = Vec::with_capacity(num_mats);
        for _ in 0..num_mats {
            let num_pts = r.read_u8()?;
            r.ensure_bytes(num_pts, 1)?;
            let mut mat = Vec::with_capacity(num_pts);
            for _ in 0..num_pts {
                let num_vals = r.read_u8()?;
                r.ensure_bytes(num_vals, EXT_DEG * 4)?;
                let mut pt = Vec::with_capacity(num_vals);
                for _ in 0..num_vals {
                    pt.push(r.read_challenge()?);
                }
                mat.push(pt);
            }
            round.push(mat);
        }
        rand_openings.push(round);
    }
    let batch_pow_witness = r.read_val()?;
    let num_commits = r.read_u8()?;
    r.ensure_bytes(num_commits, 32)?;
    let mut commit_phase_commits = Vec::with_capacity(num_commits);
    for _ in 0..num_commits {
        commit_phase_commits.push(r.read_cap()?);
    }
    let num_pows = r.read_u8()?;
    r.ensure_bytes(num_pows, 4)?;
    let mut commit_pow_witnesses = Vec::with_capacity(num_pows);
    for _ in 0..num_pows {
        commit_pow_witnesses.push(r.read_val()?);
    }
    let num_input_batches = r.read_u8()?;
    r.ensure_bytes(num_input_batches, 3)?;
    let mut input_openings: Vec<BatchMultiOpening<Val, ValMmcs>> =
        Vec::with_capacity(num_input_batches);
    for _ in 0..num_input_batches {
        let num_queries = r.read_u16()?;
        let num_mats = r.read_u8()?;
        r.ensure_bytes(num_mats, 2)?;
        let mut mat_widths = Vec::with_capacity(num_mats);
        let mut row_vals_sum: usize = 0;
        for _ in 0..num_mats {
            let mw = r.read_u16()?;
            row_vals_sum = row_vals_sum
                .checked_add(mw)
                .ok_or(LedgerError::InvalidStarkProof)?;
            mat_widths.push(mw);
        }
        let total_vals = num_queries
            .checked_mul(row_vals_sum)
            .ok_or(LedgerError::InvalidStarkProof)?;
        r.ensure_bytes(total_vals, 4)?;
        let mut opened = Vec::with_capacity(num_queries);
        for _ in 0..num_queries {
            let mut q_rows = Vec::with_capacity(num_mats);
            for &mw in &mat_widths {
                let mut row = Vec::with_capacity(mw);
                for _ in 0..mw {
                    row.push(r.read_val()?);
                }
                q_rows.push(row);
            }
            opened.push(q_rows);
        }
        let opening_proof = r.read_hiding()?;
        input_openings.push(BatchMultiOpening {
            opened_values: opened,
            opening_proof,
        });
    }
    let num_commit_steps = r.read_u8()?;
    r.ensure_bytes(num_commit_steps, 3)?;
    let mut commit_phase_openings: Vec<CommitPhaseMultiStep<Challenge, ChallengeMmcs>> =
        Vec::with_capacity(num_commit_steps);
    for _ in 0..num_commit_steps {
        let num_queries = r.read_u16()?;
        let sib_per_q = r.read_u8()?;
        let total_sibs = num_queries
            .checked_mul(sib_per_q)
            .ok_or(LedgerError::InvalidStarkProof)?;
        r.ensure_bytes(total_sibs, EXT_DEG * 4)?;
        let mut sibling_values = Vec::with_capacity(num_queries);
        for _ in 0..num_queries {
            let mut q_sibs = Vec::with_capacity(sib_per_q);
            for _ in 0..sib_per_q {
                q_sibs.push(r.read_challenge()?);
            }
            sibling_values.push(q_sibs);
        }
        let opening_proof = r.read_hiding()?;
        commit_phase_openings.push(CommitPhaseMultiStep {
            sibling_values,
            opening_proof,
        });
    }
    let final_poly_len = r.read_u16()?;
    r.ensure_bytes(final_poly_len, EXT_DEG * 4)?;
    let mut final_poly = Vec::with_capacity(final_poly_len);
    for _ in 0..final_poly_len {
        final_poly.push(r.read_challenge()?);
    }
    let query_pow_witness = r.read_val()?;
    if r.remaining() != 0 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let fri_proof = FriProof {
        batch_pow_witness,
        commit_phase_commits,
        commit_pow_witnesses,
        input_openings,
        commit_phase_openings,
        final_poly,
        query_pow_witness,
    };
    Ok(StarkProof {
        commitments,
        opened_values,
        opening_proof: (rand_openings, fri_proof),
        degree_bits,
        ood_pow_witness,
    })
}

/// Read `degree_bits` from a compact outer proof.
pub fn parse_unified_outer_degree_bits(bytes: &[u8]) -> Option<usize> {
    Some(decode_unified_outer_proof(bytes).ok()?.degree_bits)
}

/// Replace `degree_bits` in a compact outer proof (attack tests).
pub fn with_unified_outer_degree_bits(bytes: &[u8], degree_bits: usize) -> Option<Vec<u8>> {
    let mut proof = decode_unified_outer_proof(bytes).ok()?;
    proof.degree_bits = degree_bits;
    encode_unified_outer_proof(&proof).ok()
}

/// Aggregate a batch of independent users' `P3I3` inner proofs
/// into ONE single unified outer proof (`P3U3`).
pub fn prove_unified_recursive_batch(
    network: LedgerNetwork,
    inner_entries: &[(PrivateTransferStatement, Vec<u8>)],
) -> Result<Vec<u8>, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if inner_entries.is_empty() || inner_entries.len() > MAX_UNIFIED_BATCH {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let statements: Vec<PrivateTransferStatement> =
        inner_entries.iter().map(|(s, _)| s.clone()).collect();
    check_statement_batch(&statements)?;
    for (_, proof_bytes) in inner_entries {
        if proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
            return Err(LedgerError::ProofTooLarge);
        }
    }
    let mut inners: Vec<RecursiveAggregateInnerClaim> =
        Vec::with_capacity(inner_entries.len());
    for (statement, inner_proof_bytes) in inner_entries {
        let sponge = record_inner_proof_sponge_transcript(
            network,
            statement,
            inner_proof_bytes,
        )?;
        let ood = extract_inner_ood_claim(network, statement, inner_proof_bytes)?;
        let fri = extract_real_inner_fri_fold_chains(
            network,
            statement,
            inner_proof_bytes,
        )?;
        let merkle_openings =
            extract_real_inner_merkle_openings(inner_proof_bytes, &fri.query_indices)?;
        let inner = RecursiveAggregateInnerClaim {
            sponge,
            ood,
            fri,
            merkle_openings,
        };
        verify_inner_cross_binding(network, statement, &inner)?;
        inners.push(inner);
    }
    let binding_digest = compute_unified_binding_digest(network, &statements, &inners)?;
    let height = unified_trace_height(&inners).ok_or(LedgerError::InvalidPrivateStatement)?;
    let trace = build_unified_trace(&inners)?;
    let pi_u32 = build_unified_public_inputs(network, &inners)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let air = UnifiedRecursiveAir::new(&inners)?;
    let log_q = unified_log_num_quotient_chunks(&air, height)?;
    if log_q > 2 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let config = batch_prover_config();
    let proof = p3_uni_stark::prove(&config, &air, trace, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    if proof.opened_values.quotient_chunks.len() != unified_num_quotient_chunks(log_q) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let outer_proof = encode_unified_outer_proof(&proof)?;
    let unified = UnifiedRecursiveProof {
        network,
        binding_digest,
        inners,
        outer_proof,
    };
    encode_unified_recursive_proof(&unified)
}

/// Alias for [`prove_unified_recursive_batch`].
pub fn prove_unified_recursive_inner_batch(
    network: LedgerNetwork,
    inner_entries: &[(PrivateTransferStatement, Vec<u8>)],
) -> Result<Vec<u8>, LedgerError> {
    prove_unified_recursive_batch(network, inner_entries)
}

fn verify_outer(
    f: impl FnOnce() -> Result<(), LedgerError>,
) -> Result<(), LedgerError> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(res) => res,
        Err(_) => Err(LedgerError::InvalidStarkProof),
    }
}

/// Fail-closed verifier for a `P3U3` unified proof against
/// only `(network, statements, proof_bytes)`. Verifies `N`
/// independent `P3I3` users using ONE single outer proof.
pub fn verify_unified_recursive_batch(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    proof_bytes: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof_bytes.len() > MAX_UNIFIED_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    check_statement_batch(statements)?;
    let proof = decode_unified_recursive_proof(proof_bytes)?;
    if proof.network != network {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof.inners.len() != statements.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    for (statement, inner) in statements.iter().zip(proof.inners.iter()) {
        verify_inner_cross_binding(network, statement, inner)?;
    }
    let expected_digest =
        compute_unified_binding_digest(network, statements, &proof.inners)?;
    if expected_digest != proof.binding_digest {
        return Err(LedgerError::InvalidStarkProof);
    }
    let height =
        unified_trace_height(&proof.inners).ok_or(LedgerError::InvalidStarkProof)?;
    let expected_degree_bits =
        unified_expected_degree_bits(&proof.inners).ok_or(LedgerError::InvalidStarkProof)?;
    let pi_u32 = build_unified_public_inputs(network, &proof.inners)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let outer = decode_unified_outer_proof(&proof.outer_proof)?;
    if outer.degree_bits != expected_degree_bits {
        return Err(LedgerError::InvalidStarkProof);
    }
    let air = UnifiedRecursiveAir::new(&proof.inners)?;
    let log_q = unified_log_num_quotient_chunks(&air, height)?;
    if log_q > 2 {
        return Err(LedgerError::InvalidStarkProof);
    }
    if outer.opened_values.quotient_chunks.len() != unified_num_quotient_chunks(log_q) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let config = batch_verifier_config();
    verify_outer(|| {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            p3_uni_stark::verify(&config, &air, &outer, &pi)
        })) {
            Ok(Ok(())) => Ok(()),
            _ => Err(LedgerError::InvalidStarkProof),
        }
    })
}

/// Alias for [`verify_unified_recursive_batch`].
pub fn verify_unified_recursive_inner_batch(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    proof_bytes: &[u8],
) -> Result<(), LedgerError> {
    verify_unified_recursive_batch(network, statements, proof_bytes)
}








