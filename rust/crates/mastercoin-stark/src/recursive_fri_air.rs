//! Phase 2B-3 recursive STARK primitive: in-circuit verification of
//! `F_{p^5}` (`Challenge = BinomialExtensionField<BabyBear, 5>`, `X^5 - 2`)
//! FRI folding rounds and quotient polynomial recomposition from a real
//! `P3I3` (`Poseidon2BabyBear<24>`-FRI) inner proof, inside ONE outer
//! SHA-256-FRI Plonky3 STARK proof (`PROTO_V3_AGG_0/1`).
//!
//! FRI fold formula (Plonky3 `=0.8.0`, `p3-fri/src/two_adic_pcs.rs`):
//! for arity 2 with points `{s, -s}`,
//! `fold = (y0 + y1) / 2 + beta * (y0 - y1) / (2 * s)`, i.e.
//! `(y0 + y1) + beta * (y0 - y1) * inv_x0 == 2 * y_next` with
//! `inv_x0 = 1 / s`. For arity `2^k` the verifier's Lagrange
//! interpolation at `beta` over the coset points equals `k` sequential
//! binary folds with challenges `beta, beta^2, beta^4, ...` and lo
//! points `s, s^2, s^4, ...` (the `fold_matrix` decomposition in
//! `p3-fri-0.8.0`); each wide round is checked inside one AIR row by
//! that binary tree. Every gated constraint is degree `<= 3`, so the
//! AIR stays at max constraint degree `<= 4` and `log_q <= 2`
//! (8 hiding quotient chunks under `HidingFriPcs`).

use std::borrow::Cow;

use crate::batch_air::BatchTransferAir;
use crate::config::{batch_prover_config, batch_verifier_config, Challenge, StarkProof, Val};
use crate::ext5_air::{basis_to_challenge, challenge_to_basis, ext5_add, ext5_assert_eq_gated, ext5_mul, ext5_scale_base, ext5_sub};
use crate::inner_codec::decode_inner_proof;
use crate::inner_config::{InnerChallengeMmcs, InnerCompress, InnerFieldHash, InnerValMmcs};
use crate::inner_stark::build_inner_public_inputs;
use crate::inner_transcript::{extract_and_verify_recursive_witness, RecursiveInnerWitness};
use crate::params::{
    private_transfers_activated, BATCH_FRI_LOG_BLOWUP, BATCH_FRI_LOG_FINAL_POLY_LEN,
    BATCH_FRI_MAX_LOG_ARITY, BATCH_FRI_NUM_QUERIES, BATCH_FRI_QUERY_POW_BITS,
    EXPECTED_INNER_PROOF_DEGREE_BITS, MAX_INNER_STARK_PROOF_BYTES, PROTO_V3_AGG_0,
    PROTO_V3_AGG_1, ZK_DEGREE_BITS_OFFSET,
};
use crate::public_inputs::validate_statement_shape;
use crate::sha256::sha256;
use bincode::Options;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateTransferStatement, MAX_STARK_BATCH_PROOF_BYTES,
};
use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_baby_bear::default_babybear_poseidon2_24;
use p3_commit::{CommitmentOpening, Pcs, PolynomialSpace};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{
    Dup, ExtensionField, Field, PrimeCharacteristicRing, PrimeField32, TwoAdicField,
};
use p3_fri::{
    fold_schedule, FriParameters, FriShape, PcsShape, PcsVerifierTranscript,
    VerifierTranscript as FriVerifierTranscript,
};
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::MerkleCap;
use p3_uni_stark::{
    get_log_num_quotient_chunks_for_domain, StarkGenericConfig, StarkShape,
    StarkVerifierTranscript,
};
use rand::rngs::StdRng;
use rand::SeedableRng;

// Main trace columns.
pub const F_LEAF: usize = 0; // [8][5] round evaluations
pub const F_L1: usize = F_LEAF + 40; // [4][5] level-1 fold outputs
pub const F_L2: usize = F_L1 + 20; // [2][5] level-2 fold outputs
pub const F_YNEXT: usize = F_L2 + 10; // [5] folded / accumulated output
pub const F_BETA: usize = F_YNEXT + 5; // [5] round beta / quotient coeff
pub const F_BETA2: usize = F_BETA + 5; // [5] beta^2
pub const F_BETA4: usize = F_BETA2 + 5; // [5] beta^4
pub const F_XS: usize = F_BETA4 + 5; // [8] coset points of the leaves
pub const F_X2: usize = F_XS + 8; // [2] squared lo points for level 2
pub const F_X3: usize = F_X2 + 2; // [1] squared lo point for the final pair
pub const F_CUR: usize = F_X3 + 1; // [5] incoming folded value / quotient acc
pub const F_ONEHOT: usize = F_CUR + 5; // [8] position of `F_CUR` inside `F_LEAF`
pub const F_INV_L1: usize = F_ONEHOT + 8; // [4] 1 / (2 * x_lo) for level 1
pub const F_INV_L2: usize = F_INV_L1 + 4; // [2] 1 / (2 * x_lo) for level 2
pub const F_INV_FIN: usize = F_INV_L2 + 2; // [1] 1 / (2 * x_lo) for the final pair
pub const F_MID_L1: usize = F_INV_FIN + 1; // [4][5] beta * (lo - hi) for level 1
pub const F_MID_L2: usize = F_MID_L1 + 20; // [2][5] beta^2 * (lo - hi) for level 2
pub const F_MID_FIN: usize = F_MID_L2 + 10; // [5] beta^4 * (lo - hi) for the final pair
pub const FRI_FOLD_AIR_WIDTH: usize = F_MID_FIN + 5;

const _: () = assert!(FRI_FOLD_AIR_WIDTH == 156);

// Periodic columns: schedule flags + pinned per-round & per-quotient public inputs
// so a malicious prover cannot forge beta, coset points, query position, sibling
// evaluations, or quotient chunks/coefficients.
pub const PF_FOLD2: usize = 0;
pub const PF_FOLD8: usize = 1;
pub const PF_QUOT: usize = 2;
pub const PF_CHAIN: usize = 3;
pub const PF_CHECK_INIT: usize = 4;
pub const PF_CHECK_FINAL: usize = 5;
pub const PF_INIT: usize = 6; // [5]
pub const PF_FINAL: usize = PF_INIT + 5; // [5]
pub const PF_BETA: usize = PF_FINAL + 5; // [5] round beta (fold) or coeff (quotient)
pub const PF_XS: usize = PF_BETA + 5; // [8] pinned coset points on fold rows
pub const PF_ONEHOT: usize = PF_XS + 8; // [8] pinned one-hot query position on fold rows
pub const PF_PIN_LEAF: usize = PF_ONEHOT + 8; // [8] 1 on pinned sibling slots (or slot 0 on quot)
pub const PF_LEAF: usize = PF_PIN_LEAF + 8; // [40] pinned sibling evals (or chunk at slot 0)
pub const FRI_FOLD_NUM_PERIODIC: usize = PF_LEAF + 40;

const _: () = assert!(FRI_FOLD_NUM_PERIODIC == 85);

/// Public inputs: `PROTO_V3_AGG_0/1` (2) + net (1) + num_chains (1) +
/// total_steps (1) + 16 `u16` limbs of the SHA-256 claim digest = 21.
pub const FRI_FOLD_PUBLIC_INPUTS_LEN: usize = 21;

/// Maximum total fold rounds plus quotient steps in one outer proof.
pub const MAX_FRI_FOLD_STEPS: usize = 4_096;

/// One FRI folding round: `arity` (`2` or `8`) evaluations over their
/// coset `points`, folded with `beta` to `folded`; `position` is the
/// index of the incoming folded value inside `evals` (`is_odd` for
/// arity 2 is `position == 1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriFoldRound {
    pub evals: Vec<Challenge>,
    pub beta: Challenge,
    pub points: Vec<Val>,
    pub position: usize,
    pub folded: Challenge,
}

impl FriFoldRound {
    /// `true` when the incoming value is the odd (`hi`) leaf of its pair.
    pub fn is_odd(&self) -> bool {
        self.position % 2 == 1
    }
    /// `1 / x_lo` of the incoming value's pair lo point, for arity 2.
    pub fn inv_x0(&self) -> Option<Val> {
        if self.evals.len() == 2 {
            let pair_lo = if self.position % 2 == 0 {
                self.points[self.position]
            } else {
                self.points[self.position - 1]
            };
            Some(pair_lo.inverse())
        } else {
            None
        }
    }
}

/// One query's full FRI fold chain from `initial` to `final_value`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriFoldOpening {
    pub initial: Challenge,
    pub rounds: Vec<FriFoldRound>,
    pub final_value: Challenge,
}

/// One quotient recomposition step: `acc += coeff * chunk`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriQuotientStep {
    pub chunk: Challenge,
    pub coeff: Challenge,
}

/// Quotient chunk evaluations at `zeta` recomposed to one value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriQuotientOpening {
    pub steps: Vec<FriQuotientStep>,
    pub recomposed: Challenge,
}

/// Public claim for one FRI fold round: everything the verifier binds
/// from Fiat-Shamir and MMCS openings (`log_arity`, `beta`, coset
/// `points`, `position`, and the `arity - 1` `siblings` in slot order
/// excluding `position`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriFoldRoundClaim {
    pub log_arity: usize,
    pub beta: Challenge,
    pub points: Vec<Val>,
    pub position: usize,
    pub siblings: Vec<Challenge>,
}

/// Public claim for one fold chain inside [`FriFoldBatchClaim`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriFoldChainClaim {
    pub initial: Challenge,
    pub final_value: Challenge,
    pub rounds: Vec<FriFoldRoundClaim>,
}

/// Public claim for one outer `FriFoldAir` proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriFoldBatchClaim {
    pub chains: Vec<FriFoldChainClaim>,
    pub quotient_steps: Vec<FriQuotientStep>,
    pub recomposed: Challenge,
}

/// Everything extracted from one real `P3I3` inner proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriFoldExtraction {
    pub witness: RecursiveInnerWitness,
    pub pcs_alpha: Challenge,
    pub fri_betas: Vec<Challenge>,
    pub query_indices: Vec<usize>,
    pub log_arities: Vec<usize>,
    pub fold_openings: Vec<FriFoldOpening>,
    pub quotient_opening: FriQuotientOpening,
    pub final_poly: Vec<Challenge>,
}

fn reverse_bits_len(x: usize, len: usize) -> usize {
    if len == 0 {
        0
    } else {
        x.reverse_bits() >> (usize::BITS as usize - len)
    }
}

fn reversed_points(start: Val, log_arity: usize, arity: usize) -> Vec<Val> {
    let w = Val::two_adic_generator(log_arity);
    let mut xs = Vec::with_capacity(arity);
    let mut cur = start;
    for _ in 0..arity {
        xs.push(cur);
        cur *= w;
    }
    if arity > 1 {
        let log_n = arity.trailing_zeros() as usize;
        let orig = xs.clone();
        for i in 0..arity {
            xs[reverse_bits_len(i, log_n)] = orig[i];
        }
    }
    xs
}

/// Exact Plonky3 `=0.8.0` binary fold:
/// `(y0 + y1) / 2 + beta * (y0 - y1) / (2 * x_lo)`.
pub fn fold_binary_native(
    y0: &Challenge,
    y1: &Challenge,
    beta: &Challenge,
    x_lo: Val,
) -> Challenge {
    let inv = (x_lo + x_lo).inverse();
    (*y0 + *y1).halve() + (*y0 - *y1) * *beta * basis_to_challenge([inv, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO])
}

/// Fold `evals` over coset `points` at `beta` by the binary tree that
/// equals Plonky3's Lagrange `fold_row` for any arity `2^k`.
pub fn tree_fold_native(
    evals: &[Challenge],
    beta: &Challenge,
    points: &[Val],
) -> Option<Challenge> {
    if evals.is_empty() || evals.len() != points.len() || !evals.len().is_power_of_two() {
        return None;
    }
    let mut cur_evals = evals.to_vec();
    let mut cur_points = points.to_vec();
    let mut cur_beta = *beta;
    while cur_evals.len() > 1 {
        let mut next_evals = Vec::with_capacity(cur_evals.len() / 2);
        let mut next_points = Vec::with_capacity(cur_evals.len() / 2);
        for k in (0..cur_evals.len()).step_by(2) {
            next_evals.push(fold_binary_native(
                &cur_evals[k],
                &cur_evals[k + 1],
                &cur_beta,
                cur_points[k],
            ));
            next_points.push(cur_points[k] * cur_points[k]);
        }
        cur_evals = next_evals;
        cur_points = next_points;
        cur_beta = cur_beta * cur_beta;
    }
    cur_evals.into_iter().next()
}

/// Native (outside-circuit) check of one [`FriFoldRound`].
pub fn verify_fri_fold_round_native(round: &FriFoldRound) -> Result<(), LedgerError> {
    if !(round.evals.len() == 2 || round.evals.len() == 8)
        || round.points.len() != round.evals.len()
        || round.position >= round.evals.len()
    {
        return Err(LedgerError::InvalidStarkProof);
    }
    for k in (0..round.points.len()).step_by(2) {
        if round.points[k + 1] != -round.points[k] {
            return Err(LedgerError::InvalidStarkProof);
        }
    }
    match tree_fold_native(&round.evals, &round.beta, &round.points) {
        Some(v) if v == round.folded => Ok(()),
        _ => Err(LedgerError::InvalidStarkProof),
    }
}

/// Native check of one full fold chain.
pub fn verify_fri_fold_opening_native(opening: &FriFoldOpening) -> Result<(), LedgerError> {
    if opening.rounds.is_empty() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut cur = opening.initial;
    for round in &opening.rounds {
        verify_fri_fold_round_native(round)?;
        if round.evals[round.position] != cur {
            return Err(LedgerError::InvalidStarkProof);
        }
        cur = round.folded;
    }
    if cur != opening.final_value {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(())
}

/// Native check of the quotient recomposition accumulation.
pub fn verify_fri_quotient_opening_native(
    opening: &FriQuotientOpening,
) -> Result<(), LedgerError> {
    if opening.steps.is_empty() {
        return Err(LedgerError::InvalidStarkProof);
    }
    let mut acc = Challenge::ZERO;
    for step in &opening.steps {
        acc += step.coeff * step.chunk;
    }
    if acc != opening.recomposed {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(())
}

fn validate_round_claim(r: &FriFoldRoundClaim) -> Option<usize> {
    if r.log_arity != 1 && r.log_arity != 3 {
        return None;
    }
    let arity = 1usize << r.log_arity;
    if r.points.len() != arity
        || r.position >= arity
        || r.siblings.len() + 1 != arity
    {
        return None;
    }
    for k in (0..arity).step_by(2) {
        if r.points[k] == Val::ZERO || r.points[k + 1] != -r.points[k] {
            return None;
        }
    }
    if arity == 8 {
        let x2_0 = r.points[0] * r.points[0];
        let x2_1 = r.points[4] * r.points[4];
        if x2_0 == Val::ZERO
            || x2_1 == Val::ZERO
            || r.points[2] * r.points[2] != -x2_0
            || r.points[6] * r.points[6] != -x2_1
            || x2_1 * x2_1 != -(x2_0 * x2_0)
        {
            return None;
        }
    }
    Some(arity)
}

fn fri_fold_total_steps(claim: &FriFoldBatchClaim) -> Option<usize> {
    if claim.chains.is_empty() || claim.quotient_steps.is_empty() {
        return None;
    }
    let mut total = claim.quotient_steps.len();
    if total > MAX_FRI_FOLD_STEPS {
        return None;
    }
    for c in &claim.chains {
        if c.rounds.is_empty() {
            return None;
        }
        for round in &c.rounds {
            validate_round_claim(round)?;
        }
        total = total.checked_add(c.rounds.len())?;
        if total > MAX_FRI_FOLD_STEPS {
            return None;
        }
    }
    Some(total)
}

pub fn fri_fold_trace_height(claim: &FriFoldBatchClaim) -> Option<usize> {
    let used = fri_fold_total_steps(claim)?;
    let mut height = used.max(128).next_power_of_two();
    if height <= used {
        height = height.checked_mul(2)?;
    }
    Some(height)
}

pub fn build_fri_fold_public_inputs(
    network: LedgerNetwork,
    claim: &FriFoldBatchClaim,
) -> Result<[u32; FRI_FOLD_PUBLIC_INPUTS_LEN], LedgerError> {
    let total = fri_fold_total_steps(claim).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MCL1-STARK-v3-AGG-FRI");
    pre.push(network.tag_byte());
    pre.extend_from_slice(&(claim.chains.len() as u32).to_be_bytes());
    pre.extend_from_slice(&(total as u32).to_be_bytes());
    for c in &claim.chains {
        pre.extend_from_slice(&(c.rounds.len() as u32).to_be_bytes());
        for w in challenge_to_basis(&c.initial) {
            pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
        }
        for w in challenge_to_basis(&c.final_value) {
            pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
        }
        for rd in &c.rounds {
            pre.extend_from_slice(&(rd.log_arity as u32).to_be_bytes());
            pre.extend_from_slice(&(rd.position as u32).to_be_bytes());
            for w in challenge_to_basis(&rd.beta) {
                pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
            }
            for &p in &rd.points {
                pre.extend_from_slice(&p.as_canonical_u32().to_be_bytes());
            }
            for sib in &rd.siblings {
                for w in challenge_to_basis(sib) {
                    pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
                }
            }
        }
    }
    pre.extend_from_slice(&(claim.quotient_steps.len() as u32).to_be_bytes());
    for step in &claim.quotient_steps {
        for w in challenge_to_basis(&step.chunk) {
            pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
        }
        for w in challenge_to_basis(&step.coeff) {
            pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
        }
    }
    for w in challenge_to_basis(&claim.recomposed) {
        pre.extend_from_slice(&w.as_canonical_u32().to_be_bytes());
    }
    let digest = sha256(&pre);
    let mut pi = [0u32; FRI_FOLD_PUBLIC_INPUTS_LEN];
    pi[0] = PROTO_V3_AGG_0;
    pi[1] = PROTO_V3_AGG_1;
    pi[2] = u32::from(network.tag_byte());
    pi[3] = claim.chains.len() as u32;
    pi[4] = total as u32;
    for i in 0..16 {
        pi[5 + i] = (u32::from(digest[2 * i]) << 8) | u32::from(digest[2 * i + 1]);
    }
    Ok(pi)
}

pub fn build_fri_fold_periodic_columns(
    claim: &FriFoldBatchClaim,
) -> Result<Vec<Vec<Val>>, LedgerError> {
    let height = fri_fold_trace_height(claim).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut cols = vec![vec![Val::ZERO; height]; FRI_FOLD_NUM_PERIODIC];
    let mut r = 0usize;
    // Quotient recomposition segment first.
    let q_len = claim.quotient_steps.len();
    for (i, step) in claim.quotient_steps.iter().enumerate() {
        cols[PF_QUOT][r] = Val::ONE;
        cols[PF_PIN_LEAF][r] = Val::ONE;
        let chunk_b = challenge_to_basis(&step.chunk);
        let coeff_b = challenge_to_basis(&step.coeff);
        for j in 0..5 {
            cols[PF_LEAF + j][r] = chunk_b[j];
            cols[PF_BETA + j][r] = coeff_b[j];
        }
        if i + 1 < q_len {
            cols[PF_CHAIN][r] = Val::ONE;
        }
        if i == 0 {
            cols[PF_CHECK_INIT][r] = Val::ONE;
        }
        if i + 1 == q_len {
            cols[PF_CHECK_FINAL][r] = Val::ONE;
            let rec_b = challenge_to_basis(&claim.recomposed);
            for j in 0..5 {
                cols[PF_FINAL + j][r] = rec_b[j];
            }
        }
        r += 1;
    }
    // One contiguous segment per fold chain.
    for c in &claim.chains {
        for (idx, rd) in c.rounds.iter().enumerate() {
            let arity = 1usize << rd.log_arity;
            if rd.log_arity == 1 {
                cols[PF_FOLD2][r] = Val::ONE;
            } else {
                cols[PF_FOLD8][r] = Val::ONE;
            }
            let beta_b = challenge_to_basis(&rd.beta);
            for j in 0..5 {
                cols[PF_BETA + j][r] = beta_b[j];
            }
            for k in 0..arity {
                cols[PF_XS + k][r] = rd.points[k];
            }
            cols[PF_ONEHOT + rd.position][r] = Val::ONE;
            let mut sib_iter = rd.siblings.iter();
            for k in 0..arity {
                if k != rd.position {
                    let sib = sib_iter.next().ok_or(LedgerError::InvalidPrivateStatement)?;
                    cols[PF_PIN_LEAF + k][r] = Val::ONE;
                    let sib_b = challenge_to_basis(sib);
                    for j in 0..5 {
                        cols[PF_LEAF + k * 5 + j][r] = sib_b[j];
                    }
                }
            }
            if idx + 1 < c.rounds.len() {
                cols[PF_CHAIN][r] = Val::ONE;
            }
            if idx == 0 {
                cols[PF_CHECK_INIT][r] = Val::ONE;
                let init_b = challenge_to_basis(&c.initial);
                for j in 0..5 {
                    cols[PF_INIT + j][r] = init_b[j];
                }
            }
            if idx + 1 == c.rounds.len() {
                cols[PF_CHECK_FINAL][r] = Val::ONE;
                let fin_b = challenge_to_basis(&c.final_value);
                for j in 0..5 {
                    cols[PF_FINAL + j][r] = fin_b[j];
                }
            }
            r += 1;
        }
    }
    Ok(cols)
}

/// Outer SHA-256-FRI Plonky3 AIR proving `F_{p^5}` FRI fold rounds
/// and quotient recomposition (8 hiding quotient chunks).
pub struct FriFoldAir {
    pub periodic: Vec<Vec<Val>>,
}

impl FriFoldAir {
    pub fn new(claim: &FriFoldBatchClaim) -> Result<Self, LedgerError> {
        Ok(Self {
            periodic: build_fri_fold_periodic_columns(claim)?,
        })
    }
}

impl BaseAir<Val> for FriFoldAir {
    fn width(&self) -> usize {
        FRI_FOLD_AIR_WIDTH
    }
    fn num_public_values(&self) -> usize {
        FRI_FOLD_PUBLIC_INPUTS_LEN
    }
    fn num_periodic_columns(&self) -> usize {
        FRI_FOLD_NUM_PERIODIC
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
}

type E<AB> = <AB as AirBuilder>::Expr;

impl<AB: AirBuilder<F = Val>> Air<AB> for FriFoldAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: [AB::Var; FRI_FOLD_AIR_WIDTH] = {
            let s = main.current_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let next: [AB::Var; FRI_FOLD_AIR_WIDTH] = {
            let s = main.next_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let pv: [E<AB>; FRI_FOLD_NUM_PERIODIC] = {
            let s = builder.periodic_values();
            core::array::from_fn(|i| s[i].dup().into())
        };
        let v = |col: usize| -> E<AB> { local[col].dup().into() };
        let vn = |col: usize| -> E<AB> { next[col].dup().into() };
        let per = |col: usize| -> E<AB> { pv[col].clone() };

        let pf_fold2 = per(PF_FOLD2);
        let pf_fold8 = per(PF_FOLD8);
        let is_fold = pf_fold2.clone() + pf_fold8.clone();
        let is_fold8 = pf_fold8.clone();
        let is_fold2 = pf_fold2.clone();
        let is_quot = per(PF_QUOT);
        let chain = per(PF_CHAIN);
        let check_init = per(PF_CHECK_INIT);
        let check_final = per(PF_CHECK_FINAL);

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

        // One-hot position of `cur` inside the leaves (fold rows only),
        // pinned to the public query position `PF_ONEHOT` and closing the
        // arity-2 domain escape (`PF_FOLD2` forces slots 2..8 == 0).
        for k in 0..8 {
            let o = v(F_ONEHOT + k);
            builder.assert_zero(o.clone() * (E::<AB>::ONE - o.clone()));
            builder.assert_zero(is_fold.clone() * (o.clone() - per(PF_ONEHOT + k)));
        }
        for k in 2..8 {
            builder.assert_zero(is_fold2.clone() * v(F_ONEHOT + k));
        }
        let mut sum_o = E::<AB>::ZERO;
        for k in 0..8 {
            sum_o = sum_o + v(F_ONEHOT + k);
        }
        builder.assert_zero(sum_o - is_fold.clone());
        for k in 0..8 {
            let o = v(F_ONEHOT + k);
            let lf = leaf(k);
            for j in 0..5 {
                builder.assert_zero(
                    is_fold.clone() * o.clone() * (lf[j].clone() - cur[j].clone()),
                );
            }
        }

        // Pin public `beta` (fold rows) / `coeff` (quotient rows), coset domain
        // points `F_XS`, and sibling evaluations / quotient chunks `F_LEAF` via
        // periodic columns (all strictly degree 2).
        let is_active = is_fold.clone() + is_quot.clone();
        for j in 0..5 {
            builder.assert_zero(is_active.clone() * (beta[j].clone() - per(PF_BETA + j)));
        }
        for k in 0..2 {
            builder.assert_zero(is_fold.clone() * (v(F_XS + k) - per(PF_XS + k)));
        }
        for k in 2..8 {
            builder.assert_zero(is_fold8.clone() * (v(F_XS + k) - per(PF_XS + k)));
        }
        for k in 0..8 {
            let pin = per(PF_PIN_LEAF + k);
            let lf = leaf(k);
            for j in 0..5 {
                builder.assert_zero(pin.clone() * (lf[j].clone() - per(PF_LEAF + k * 5 + j)));
            }
        }

        // beta^2 and beta^4 for arity-8 rows (degree 3 when gated).
        let prod_b2 = ext5_mul(&beta, &beta);
        ext5_assert_eq_gated(builder, is_fold8.clone(), &prod_b2, &beta2);
        let prod_b4 = ext5_mul(&beta2, &beta2);
        ext5_assert_eq_gated(builder, is_fold8.clone(), &prod_b4, &beta4);

        // Level-1 binary pairs: mid = beta * (lo - hi),
        // out = (lo + hi) / 2 + mid / (2 * x_lo). Strictly degree <= 3.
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
            builder.assert_zero(enable.clone() * (v(F_XS + 2 * k + 1) + v(F_XS + 2 * k)));
            builder.assert_zero(
                enable.clone()
                    * (inv * (v(F_XS + 2 * k) + v(F_XS + 2 * k)) - E::<AB>::ONE),
            );
        }

        // Squared lo points for level 2 and the final pair.
        builder.assert_zero(
            is_fold8.clone() * (v(F_X2) - v(F_XS) * v(F_XS)),
        );
        builder.assert_zero(
            is_fold8.clone() * (v(F_X2 + 1) - v(F_XS + 4) * v(F_XS + 4)),
        );
        builder.assert_zero(
            is_fold8.clone() * (v(F_XS + 2) * v(F_XS + 2) + v(F_X2)),
        );
        builder.assert_zero(
            is_fold8.clone() * (v(F_XS + 6) * v(F_XS + 6) + v(F_X2 + 1)),
        );
        builder.assert_zero(
            is_fold8.clone() * (v(F_X3) - v(F_X2) * v(F_X2)),
        );
        builder.assert_zero(
            is_fold8.clone() * (v(F_X2 + 1) * v(F_X2 + 1) + v(F_X3)),
        );

        // Level-2 binary pairs with challenge beta^2.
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

        // Final pair for arity 8 with challenge beta^4.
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
        // Arity-2 rows fold directly through level 1.
        ext5_assert_eq_gated(builder, is_fold2.clone(), &l1(0), &ynext);

        // Quotient recomposition: prod = coeff * chunk,
        // ynext = cur + prod. Strictly degree <= 3.
        {
            let chunk = leaf(0);
            let prod = ext5_mul(&beta, &chunk);
            let mid = mid_l1(0);
            ext5_assert_eq_gated(builder, is_quot.clone(), &prod, &mid);
            let expected = ext5_add(&cur, &mid);
            ext5_assert_eq_gated(builder, is_quot.clone(), &expected, &ynext);
        }

        // Initial and final pinning to periodic columns.
        for j in 0..5 {
            builder.assert_zero(
                check_init.clone() * (cur[j].clone() - per(PF_INIT + j)),
            );
            builder.assert_zero(
                check_final.clone() * (ynext[j].clone() - per(PF_FINAL + j)),
            );
        }

        // Chain `y_next` into the next row's `cur`.
        for j in 0..5 {
            builder
                .when_transition()
                .assert_zero(chain.clone() * (vn(F_CUR + j) - v(F_YNEXT + j)));
        }
    }
}

pub fn build_fri_fold_air_trace(
    fold_openings: &[FriFoldOpening],
    quotient_opening: &FriQuotientOpening,
) -> Result<(FriFoldBatchClaim, RowMajorMatrix<Val>), LedgerError> {
    if fold_openings.is_empty() {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    verify_fri_quotient_opening_native(quotient_opening)?;
    let mut chains = Vec::with_capacity(fold_openings.len());
    for op in fold_openings {
        verify_fri_fold_opening_native(op)?;
        let mut rounds = Vec::with_capacity(op.rounds.len());
        for round in &op.rounds {
            let log_arity = match round.evals.len() {
                2 => 1usize,
                8 => 3usize,
                _ => return Err(LedgerError::InvalidStarkProof),
            };
            let mut siblings = Vec::with_capacity(round.evals.len() - 1);
            for (slot, &eval) in round.evals.iter().enumerate() {
                if slot != round.position {
                    siblings.push(eval);
                }
            }
            rounds.push(FriFoldRoundClaim {
                log_arity,
                beta: round.beta,
                points: round.points.clone(),
                position: round.position,
                siblings,
            });
        }
        chains.push(FriFoldChainClaim {
            initial: op.initial,
            final_value: op.final_value,
            rounds,
        });
    }
    let claim = FriFoldBatchClaim {
        chains,
        quotient_steps: quotient_opening.steps.clone(),
        recomposed: quotient_opening.recomposed,
    };
    let height = fri_fold_trace_height(&claim).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut values = vec![Val::ZERO; height * FRI_FOLD_AIR_WIDTH];
    let put_ext = |values: &mut Vec<Val>, row: usize, base: usize, x: &Challenge| {
        let coeffs = challenge_to_basis(x);
        for j in 0..5 {
            values[row * FRI_FOLD_AIR_WIDTH + base + j] = coeffs[j];
        }
    };
    let mut r = 0usize;
    // Quotient segment.
    let mut acc = Challenge::ZERO;
    for step in &quotient_opening.steps {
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
    // Fold chains.
    for op in fold_openings {
        let mut cur = op.initial;
        for round in &op.rounds {
            let arity = round.evals.len();
            for k in 0..arity {
                put_ext(&mut values, r, F_LEAF + k * 5, &round.evals[k]);
                values[r * FRI_FOLD_AIR_WIDTH + F_XS + k] = round.points[k];
            }
            put_ext(&mut values, r, F_BETA, &round.beta);
            put_ext(&mut values, r, F_CUR, &cur);
            values[r * FRI_FOLD_AIR_WIDTH + F_ONEHOT + round.position] = Val::ONE;
            // Level 1.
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
                values[r * FRI_FOLD_AIR_WIDTH + F_INV_L1 + pair] = inv;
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
                values[r * FRI_FOLD_AIR_WIDTH + F_X2] = x2_0;
                values[r * FRI_FOLD_AIR_WIDTH + F_X2 + 1] = x2_1;
                values[r * FRI_FOLD_AIR_WIDTH + F_X3] = x3;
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
                    values[r * FRI_FOLD_AIR_WIDTH + F_INV_L2 + pair] = inv;
                    l2_out.push(out);
                }
                let inv_fin = (x3 + x3).inverse();
                let mid_fin = beta4 * (l2_out[0] - l2_out[1]);
                put_ext(&mut values, r, F_MID_FIN, &mid_fin);
                values[r * FRI_FOLD_AIR_WIDTH + F_INV_FIN] = inv_fin;
                put_ext(&mut values, r, F_YNEXT, &round.folded);
            }
            cur = round.folded;
            r += 1;
        }
    }
    Ok((claim, RowMajorMatrix::new(values, FRI_FOLD_AIR_WIDTH)))
}

/// Prove fold chains and quotient recomposition inside ONE outer
/// SHA-256-FRI Plonky3 STARK proof (`PROTO_V3_AGG_0/1`).
pub fn prove_fri_fold_batch(
    network: LedgerNetwork,
    fold_openings: &[FriFoldOpening],
    quotient_opening: &FriQuotientOpening,
) -> Result<(FriFoldBatchClaim, Vec<u8>), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let (claim, trace) = build_fri_fold_air_trace(fold_openings, quotient_opening)?;
    let pi_u32 = build_fri_fold_public_inputs(network, &claim)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let air = FriFoldAir::new(&claim)?;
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
    Ok((claim, bytes))
}

fn inner_fri_params() -> FriParameters<InnerChallengeMmcs> {
    let perm = default_babybear_poseidon2_24();
    let hash = InnerFieldHash::new(perm.clone());
    let compress = InnerCompress::new(perm);
    let challenge_val_mmcs = InnerValMmcs::new(hash, compress, 0, StdRng::seed_from_u64(0));
    let challenge_mmcs = InnerChallengeMmcs::new(challenge_val_mmcs);
    FriParameters {
        log_blowup: BATCH_FRI_LOG_BLOWUP,
        log_final_poly_len: BATCH_FRI_LOG_FINAL_POLY_LEN,
        max_log_arity: BATCH_FRI_MAX_LOG_ARITY,
        num_queries: BATCH_FRI_NUM_QUERIES,
        batch_proof_of_work_bits: crate::params::BATCH_FRI_BATCH_POW_BITS,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: BATCH_FRI_QUERY_POW_BITS,
        mmcs: challenge_mmcs,
    }
}

fn inner_input_mmcs() -> InnerValMmcs {
    let perm = default_babybear_poseidon2_24();
    let hash = InnerFieldHash::new(perm.clone());
    let compress = InnerCompress::new(perm);
    InnerValMmcs::new(hash, compress, 0, StdRng::seed_from_u64(0))
}

/// Fail-closed verifier for [`prove_fri_fold_batch`].
pub fn verify_fri_fold_batch(
    network: LedgerNetwork,
    claim: &FriFoldBatchClaim,
    proof_bytes: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof_bytes.len() > MAX_STARK_BATCH_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let height = fri_fold_trace_height(claim).ok_or(LedgerError::InvalidPrivateStatement)?;
    let expected_degree_bits = (height.trailing_zeros() as usize) + ZK_DEGREE_BITS_OFFSET;
    let pi_u32 = build_fri_fold_public_inputs(network, claim)?;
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
    let air = FriFoldAir::new(claim)?;
    let config = batch_verifier_config();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &proof, &pi)
    })) {
        Ok(Ok(())) => Ok(()),
        _ => Err(LedgerError::InvalidStarkProof),
    }
}

/// Parse a real `P3I3` proof from `prove_inner_private_transfer`,
/// replay the exact `DuplexChallenger` transcript (stark `alpha`/`zeta`,
/// PCS batching `alpha`, every FRI commit-phase `beta` and the query
/// indices), recompose the quotient at `zeta`, and extract every
/// query's FRI fold chain plus the final polynomial value. Every
/// extracted chain is checked natively here; the caller can then prove
/// all of them inside ONE outer [`FriFoldAir`] proof with
/// [`prove_fri_fold_batch`] / [`verify_fri_fold_batch`].
pub fn extract_real_inner_fri_fold_chains(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof_bytes: &[u8],
) -> Result<FriFoldExtraction, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if inner_proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    validate_statement_shape(statement)?;
    // Full inner verification and stark transcript witness (alpha/zeta/quotient).
    let rec = extract_and_verify_recursive_witness(network, statement, inner_proof_bytes)?;
    let proof = decode_inner_proof(inner_proof_bytes)?;
    if proof.degree_bits != EXPECTED_INNER_PROOF_DEGREE_BITS {
        return Err(LedgerError::InvalidStarkProof);
    }
    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let stmts = [statement.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let config = crate::inner_config::inner_verifier_config();
    let pcs = config.pcs();
    let base_degree_bits = proof.degree_bits - ZK_DEGREE_BITS_OFFSET;
    let base_degree = 1usize << base_degree_bits;
    let ext_degree = 1usize << proof.degree_bits;
    let trace_domain = <crate::inner_config::InnerPcs as Pcs<
        Challenge,
        crate::inner_config::InnerChallenger,
    >>::natural_domain_for_degree(pcs, ext_degree);
    let init_trace_domain = <crate::inner_config::InnerPcs as Pcs<
        Challenge,
        crate::inner_config::InnerChallenger,
    >>::natural_domain_for_degree(pcs, base_degree);
    let layout = p3_air::symbolic::AirLayout {
        main_width: p3_air::BaseAir::<Val>::width(&air),
        num_public_values: p3_air::BaseAir::<Val>::num_public_values(&air),
        num_periodic_columns: p3_air::BaseAir::<Val>::num_periodic_columns(&air),
        ..Default::default()
    };
    let log_num_quotient_chunks = get_log_num_quotient_chunks_for_domain::<Val, _>(
        &air,
        layout,
        init_trace_domain,
        config.is_zk(),
    );
    let num_quotient_chunks = 1usize << (log_num_quotient_chunks + config.is_zk());
    let quotient_domain_size = ext_degree << log_num_quotient_chunks;
    let quotient_domain = trace_domain
        .try_create_disjoint_domain(quotient_domain_size)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let quotient_chunks_domains = quotient_domain.split_domains(num_quotient_chunks);
    let randomized_domains: Vec<TwoAdicMultiplicativeCoset<Val>> = quotient_chunks_domains
        .iter()
        .map(|d| {
            <crate::inner_config::InnerPcs as Pcs<
                Challenge,
                crate::inner_config::InnerChallenger,
            >>::natural_domain_for_degree(pcs, d.size() << config.is_zk())
        })
        .collect();
    let zeta = rec.zeta;
    let zeta_next = init_trace_domain
        .next_point(zeta)
        .ok_or(LedgerError::InvalidStarkProof)?;
    let (rand_openings, fri_proof) = &proof.opening_proof;
    let extend = |vals: &[Challenge], rand: &[Challenge]| -> Vec<Challenge> {
        vals.iter().chain(rand.iter()).copied().collect()
    };
    let rand_at = |round: usize, mat: usize, pt: usize| -> Result<&Vec<Challenge>, LedgerError> {
        rand_openings
            .get(round)
            .and_then(|r| r.get(mat))
            .and_then(|m| m.get(pt))
            .ok_or(LedgerError::InvalidStarkProof)
    };
    let random_vals = proof
        .opened_values
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let trace_next_vals = proof
        .opened_values
        .trace_next
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let random_commit = proof
        .commitments
        .random
        .clone()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let mut quotient_mats: Vec<(
        TwoAdicMultiplicativeCoset<Val>,
        Vec<(Challenge, Vec<Challenge>)>,
    )> = Vec::with_capacity(num_quotient_chunks);
    for i in 0..num_quotient_chunks {
        let vals = proof
            .opened_values
            .quotient_chunks
            .get(i)
            .ok_or(LedgerError::InvalidStarkProof)?;
        quotient_mats.push((
            randomized_domains[i],
            vec![(zeta, extend(vals, rand_at(2, i, 0)?))],
        ));
    }
    type InnerCap = MerkleCap<Val, [Val; 8]>;
    let claims: Vec<CommitmentOpening<Challenge, InnerCap, TwoAdicMultiplicativeCoset<Val>>> =
        vec![
            (
                random_commit,
                vec![(
                    trace_domain,
                    vec![(zeta, extend(random_vals, rand_at(0, 0, 0)?))],
                )],
            )
                .into(),
            (
                proof.commitments.trace.clone(),
                vec![(
                    trace_domain,
                    vec![
                        (
                            zeta,
                            extend(&proof.opened_values.trace_local, rand_at(1, 0, 0)?),
                        ),
                        (zeta_next, extend(trace_next_vals, rand_at(1, 0, 1)?)),
                    ],
                )],
            )
                .into(),
            (proof.commitments.quotient_chunks.clone(), quotient_mats).into(),
        ];
    // FRI geometry from the claims.
    let fri_params = inner_fri_params();
    let mut input_log_heights: Vec<usize> = claims
        .iter()
        .flat_map(|c| {
            c.matrices
                .iter()
                .map(|m| (m.domain.size().trailing_zeros() as usize) + BATCH_FRI_LOG_BLOWUP)
        })
        .collect();
    input_log_heights.sort_unstable_by(|a, b| b.cmp(a));
    input_log_heights.dedup();
    let log_global_max_height = *input_log_heights
        .first()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let log_arities = fold_schedule(
        &input_log_heights,
        fri_params.log_blowup + fri_params.log_final_poly_len,
        fri_params.max_log_arity,
    );
    if log_arities.is_empty() || fri_proof.commit_phase_commits.len() != log_arities.len() {
        return Err(LedgerError::InvalidStarkProof);
    }
    // Replay stark -> PCS -> FRI transcripts on a fresh challenger.
    let mut challenger = config.initialise_challenger();
    let mut stark_tx = StarkVerifierTranscript::<
        crate::inner_config::InnerChallenger,
        Val,
        Challenge,
    >::new(
        &mut challenger,
        StarkShape::new::<Val, BatchTransferAir>(
            &air,
            0,
            proof.degree_bits,
            base_degree_bits,
            num_quotient_chunks,
            true,
            config.ood_proof_of_work_bits(),
        ),
    );
    let alpha2 = stark_tx
        .constraint_phase(proof.commitments.trace.clone(), None, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    if alpha2 != rec.alpha {
        return Err(LedgerError::InvalidStarkProof);
    }
    let zeta2 = stark_tx
        .ood_phase(
            proof.commitments.quotient_chunks.clone(),
            proof.commitments.random.clone(),
            proof.ood_pow_witness,
        )
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    if zeta2 != zeta {
        return Err(LedgerError::InvalidStarkProof);
    }
    let pcs_result = stark_tx.delegate(|challenger| -> Result<
        (Challenge, Vec<Challenge>, Vec<usize>),
        LedgerError,
    > {
        let mut pcs_tx = PcsVerifierTranscript::<
            crate::inner_config::InnerChallenger,
            Val,
            Challenge,
        >::new(challenger, PcsShape::from_claims(&fri_params, &claims));
        pcs_tx
            .claimed_openings(&claims)
            .map_err(|_| LedgerError::InvalidStarkProof)?;
        let pcs_alpha = pcs_tx
            .batch_phase(Some(fri_proof.batch_pow_witness))
            .map_err(|_| LedgerError::InvalidStarkProof)?;
        let fri_result = pcs_tx.delegate(|challenger| -> Result<
            (Vec<Challenge>, Vec<usize>),
            LedgerError,
        > {
            let mut fri_tx = FriVerifierTranscript::<
                crate::inner_config::InnerChallenger,
                Val,
                Challenge,
            >::new(
                challenger,
                FriShape::with_schedule(&fri_params, log_arities.clone(), log_global_max_height),
            );
            let betas = fri_tx
                .commit_rounds(
                    &fri_proof.commit_phase_commits,
                    &fri_proof.commit_pow_witnesses,
                )
                .map_err(|_| LedgerError::InvalidStarkProof)?;
            let indices = fri_tx
                .query_phase(&fri_proof.final_poly, Some(fri_proof.query_pow_witness))
                .map_err(|_| LedgerError::InvalidStarkProof)?;
            fri_tx.finish();
            Ok((betas, indices))
        });
        let (betas, indices) = fri_result?;
        pcs_tx.finish();
        Ok((pcs_alpha, betas, indices))
    });
    stark_tx.finish();
    let (pcs_alpha, betas, indices) = pcs_result?;
    // Reduced openings (also authenticates the input Merkle openings).
    let input_mmcs = inner_input_mmcs();
    let reduced = p3_fri::verifier::open_inputs(
        &fri_params,
        log_global_max_height,
        &indices,
        &fri_proof.input_openings,
        pcs_alpha,
        &input_mmcs,
        &claims,
    )
    .map_err(|_| LedgerError::InvalidStarkProof)?;
    // Quotient recomposition steps at zeta.
    let mut quotient_steps = Vec::with_capacity(num_quotient_chunks);
    for (i, domain) in quotient_chunks_domains.iter().enumerate() {
        let chunk_vals = proof
            .opened_values
            .quotient_chunks
            .get(i)
            .ok_or(LedgerError::InvalidStarkProof)?;
        let chunk_value =
            <Challenge as ExtensionField<Val>>::from_ext_basis_coefficients(chunk_vals)
                .ok_or(LedgerError::InvalidStarkProof)?;
        let mut coeff = Challenge::ONE;
        for (j, other) in quotient_chunks_domains.iter().enumerate() {
            if j != i {
                coeff *= other.vanishing_poly_at_point(zeta)
                    * other
                        .vanishing_poly_at_point(domain.first_point())
                        .inverse();
            }
        }
        quotient_steps.push(FriQuotientStep {
            chunk: chunk_value,
            coeff,
        });
    }
    let quotient_opening = FriQuotientOpening {
        steps: quotient_steps,
        recomposed: rec.recomposed_quotient,
    };
    verify_fri_quotient_opening_native(&quotient_opening)?;
    // Per-query fold chains through the real commit-phase openings.
    let folding: p3_fri::TwoAdicFriFoldingForMmcs<Val, InnerValMmcs> =
        p3_fri::TwoAdicFriFolding(core::marker::PhantomData);
    let log_final_height = fri_params.log_blowup + fri_params.log_final_poly_len;
    let mut fold_openings = Vec::with_capacity(indices.len());
    for (q, (&index, ro_list)) in indices.iter().zip(reduced.iter()).enumerate() {
        if ro_list.len() != 1 || ro_list[0].0 != log_global_max_height {
            return Err(LedgerError::InvalidStarkProof);
        }
        let initial = ro_list[0].1;
        let mut folded = initial;
        let mut domain_index = index;
        let mut log_current = log_global_max_height;
        let mut rounds = Vec::with_capacity(log_arities.len());
        for (round_idx, &log_arity) in log_arities.iter().enumerate() {
            let arity = 1usize << log_arity;
            let siblings = fri_proof
                .commit_phase_openings
                .get(round_idx)
                .and_then(|s| s.sibling_values.get(q))
                .ok_or(LedgerError::InvalidStarkProof)?;
            if siblings.len() + 1 != arity {
                return Err(LedgerError::InvalidStarkProof);
            }
            let position = domain_index % arity;
            let mut evals = vec![Challenge::ZERO; arity];
            evals[position] = folded;
            let mut sib_iter = siblings.iter();
            for (slot, eval) in evals.iter_mut().enumerate() {
                if slot != position {
                    *eval = *sib_iter.next().ok_or(LedgerError::InvalidStarkProof)?;
                }
            }
            let parent_index = domain_index >> log_arity;
            let log_folded = log_current - log_arity;
            let subgroup_start = Val::two_adic_generator(log_folded + log_arity)
                .exp_u64(reverse_bits_len(parent_index, log_folded) as u64);
            let points = reversed_points(subgroup_start, log_arity, arity);
            let beta = betas[round_idx];
            let folded_next = <p3_fri::TwoAdicFriFoldingForMmcs<Val, InnerValMmcs> as p3_fri::FriFoldingStrategy<Val, Challenge>>::fold_row(
                &folding,
                parent_index,
                log_folded,
                log_arity,
                beta,
                evals.iter().copied(),
            );
            // The in-circuit binary tree must agree with Plonky3 exactly.
            if tree_fold_native(&evals, &beta, &points) != Some(folded_next) {
                return Err(LedgerError::InvalidStarkProof);
            }
            rounds.push(FriFoldRound {
                evals,
                beta,
                points,
                position,
                folded: folded_next,
            });
            folded = folded_next;
            domain_index = parent_index;
            log_current = log_folded;
        }
        if log_current != log_final_height {
            return Err(LedgerError::InvalidStarkProof);
        }
        let x = Val::two_adic_generator(log_final_height)
            .exp_u64(reverse_bits_len(domain_index, log_final_height) as u64);
        let mut final_eval = Challenge::ZERO;
        for &c in fri_proof.final_poly.iter().rev() {
            final_eval = final_eval
                * basis_to_challenge([x, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO])
                + c;
        }
        if final_eval != folded {
            return Err(LedgerError::InvalidStarkProof);
        }
        let opening = FriFoldOpening {
            initial,
            rounds,
            final_value: folded,
        };
        verify_fri_fold_opening_native(&opening)?;
        fold_openings.push(opening);
    }
    Ok(FriFoldExtraction {
        witness: rec,
        pcs_alpha,
        fri_betas: betas,
        query_indices: indices,
        log_arities,
        fold_openings,
        quotient_opening,
        final_poly: fri_proof.final_poly.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_fold_matches_ext5_native_formula() {
        let y0 = basis_to_challenge([Val::new(3), Val::new(5), Val::new(7), Val::new(11), Val::new(13)]);
        let y1 = basis_to_challenge([Val::new(17), Val::new(19), Val::new(23), Val::new(29), Val::new(31)]);
        let beta = basis_to_challenge([Val::new(37), Val::new(41), Val::new(43), Val::new(47), Val::new(53)]);
        let x_lo = Val::new(12345);
        let got = fold_binary_native(&y0, &y1, &beta, x_lo);
        // (y0 + y1) + beta * (y0 - y1) * inv_x0 == 2 * y_next
        let inv_x0 = x_lo.inverse();
        let lhs = (y0 + y1)
            + beta * (y0 - y1)
                * basis_to_challenge([inv_x0, Val::ZERO, Val::ZERO, Val::ZERO, Val::ZERO]);
        assert_eq!(lhs, got + got);
    }
}





