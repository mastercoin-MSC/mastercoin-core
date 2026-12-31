//! Phase 2B-3 recursive STARK primitive: in-circuit `F_{p^5}` (`X^5 - 2`)
//! **quotient polynomial recomposition** and **out-of-domain (OOD) constraint
//! Horner folding** (`sum_i alpha^{M-1-i} * c_i(zeta) == Z_H(zeta) * Q(zeta)`)
//! verified inside ONE outer SHA-256-FRI Plonky3 STARK proof (`PROTO_V3_AGG_0/1`).
//!
//! Geometry: `WIDTH = 15` (`O_Q_ACC[5]`, `O_C_ACC[5]`, `O_ALPHA[5]`),
//! `NUM_PERIODIC = 18`, max constraint degree <= 4 => **8 hiding quotient
//! chunks** under `HidingFriPcs`.

use std::borrow::Cow;

use crate::batch_air::BatchTransferAir;
use crate::config::{batch_prover_config, batch_verifier_config, Challenge, StarkProof, Val};
use crate::ext5_air::{
    basis_to_challenge, challenge_to_basis, ext5_add, ext5_assert_eq_gated, ext5_mul,
};
use crate::inner_codec::decode_inner_proof;
use crate::inner_config::{inner_verifier_config, InnerConfig};
use crate::inner_stark::build_inner_public_inputs;
use crate::params::{
    private_transfers_activated, EXPECTED_INNER_PROOF_DEGREE_BITS, MAX_INNER_STARK_PROOF_BYTES,
    PROTO_V3_AGG_0, PROTO_V3_AGG_1, ZK_DEGREE_BITS_OFFSET,
};
use crate::public_inputs::validate_statement_shape;
use crate::sha256::sha256;
use bincode::Options;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateTransferStatement, MAX_STARK_BATCH_PROOF_BYTES,
};
use p3_air::symbolic::AirLayout;
use p3_air::{Air, AirBuilder, BaseAir, RowWindow, WindowAccess};
use p3_commit::{Pcs, PolynomialSpace};
use p3_field::{Dup, ExtensionField, Field, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_uni_stark::{
    get_log_num_quotient_chunks_for_domain, recompose_quotient_from_chunks, StarkGenericConfig,
    StarkShape, StarkVerifierTranscript,
};

/// Maximum total rows across all OOD claims in one [`RecursiveOodAir`] proof.
pub const MAX_OOD_AIR_ROWS: usize = 32_768;

// Main trace columns (15):
pub const O_Q_ACC: usize = 0; // [5] running Q(zeta) = sum zps[j] * q_chunks[j] in F_{p^5}
pub const O_C_ACC: usize = 5; // [5] running Horner constraint accumulator F(zeta) in F_{p^5}
pub const O_ALPHA: usize = 10; // [5] Fiat-Shamir batching challenge alpha in F_{p^5}
pub const OOD_AIR_WIDTH: usize = 15;

// Periodic columns (18):
pub const OP_Q_ZERO: usize = 0; // 1 on row 0 of claim: O_Q_ACC == 0
pub const OP_Q_STEP: usize = 1; // 1 on quotient rows: next.O_Q_ACC == O_Q_ACC + OP_A * OP_B
pub const OP_HOLD_Q: usize = 2; // 1 on constraint rows: next.O_Q_ACC == O_Q_ACC
pub const OP_C_ZERO: usize = 3; // 1 on first constraint row: O_C_ACC == 0
pub const OP_C_STEP: usize = 4; // 1 on constraint rows: next.O_C_ACC == O_C_ACC * O_ALPHA + OP_A
pub const OP_PIN_ALPHA: usize = 5; // 1 on first constraint row: O_ALPHA == OP_B
pub const OP_HOLD_ALPHA: usize = 6; // 1 on constraint rows: next.O_ALPHA == O_ALPHA
pub const OP_IS_FINAL: usize = 7; // 1 on final row: O_C_ACC == OP_A * O_Q_ACC (OP_A = Z_H(zeta))
pub const OP_A: usize = 8; // [5] zps[j] | c_i(zeta) | Z_H(zeta)
pub const OP_B: usize = 13; // [5] q_chunks[j] | alpha
pub const OOD_NUM_PERIODIC: usize = 18;

/// Public inputs length: PROTO_V3_AGG_0/1 (2) + net (1) + num_claims (1) +
/// total_rows (1) + 16 u16 limbs of SHA256 digest over all OOD claims = 21.
pub const OOD_PUBLIC_INPUTS_LEN: usize = 21;

/// Complete OOD algebraic verification claim extracted from one real `P3I3` proof:
/// - `quotient_zps` and `quotient_chunks` recompose `Q(zeta)` in `F_{p^5}`.
/// - `constraints` fold via Horner's rule with `alpha` to `F(zeta)`.
/// - Vanishing check verifies `F(zeta) == z_h * Q(zeta)` in `F_{p^5}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveOodClaim {
    pub alpha: Challenge,
    pub z_h: Challenge,
    pub quotient_zps: Vec<Challenge>,
    pub quotient_chunks: Vec<Challenge>,
    pub constraints: Vec<Challenge>,
}

/// Custom `AirBuilder` that evaluates every AIR constraint at OOD `(zeta, trace_local, trace_next)`
/// in `Challenge = F_{p^5}` and records each individual constraint residual in exact
/// `VerifierConstraintFolder` order.
struct CollectingOodFolder<'a> {
    trace_local: &'a [Challenge],
    trace_next: &'a [Challenge],
    empty_pre: RowWindow<'a, Challenge>,
    periodic_values: &'a [Challenge],
    public_values: &'a [Val],
    is_first_row: Challenge,
    is_last_row: Challenge,
    is_transition: Challenge,
    constraints: Vec<Challenge>,
}

impl<'a> AirBuilder for CollectingOodFolder<'a> {
    type F = Val;
    type Expr = Challenge;
    type Var = Challenge;
    type PreprocessedWindow = RowWindow<'a, Challenge>;
    type MainWindow = RowWindow<'a, Challenge>;
    type PublicVar = Val;
    type PeriodicVar = Challenge;

    fn main(&self) -> Self::MainWindow {
        RowWindow::from_two_rows(self.trace_local, self.trace_next)
    }

    fn preprocessed(&self) -> &Self::PreprocessedWindow {
        &self.empty_pre
    }

    fn is_first_row(&self) -> Self::Expr {
        self.is_first_row
    }

    fn is_last_row(&self) -> Self::Expr {
        self.is_last_row
    }

    fn is_transition(&self) -> Self::Expr {
        self.is_transition
    }

    fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
        self.constraints.push(x.into());
    }

    fn public_values(&self) -> &[Self::PublicVar] {
        self.public_values
    }

    fn periodic_values(&self) -> &[Self::PeriodicVar] {
        self.periodic_values
    }
}

/// Extract the exact [`RecursiveOodClaim`] (all 8 quotient chunk weights & openings +
/// all evaluated `BatchTransferAir` OOD constraint residuals + `alpha` + `Z_H(zeta)`)
/// from a real `P3I3` inner proof, verifying native algebraic parity before returning.
pub fn extract_inner_ood_claim(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof_bytes: &[u8],
) -> Result<RecursiveOodClaim, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if inner_proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    validate_statement_shape(statement)?;

    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let proof = decode_inner_proof(inner_proof_bytes)?;
    if proof.degree_bits != EXPECTED_INNER_PROOF_DEGREE_BITS {
        return Err(LedgerError::InvalidStarkProof);
    }

    let stmts = [statement.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let config = inner_verifier_config();

    // Verify full inner proof natively inside panic barrier first.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &proof, &pi)
    })) {
        Ok(Ok(())) => {}
        _ => return Err(LedgerError::InvalidStarkProof),
    }

    let pcs = config.pcs();
    let base_degree_bits = proof.degree_bits - ZK_DEGREE_BITS_OFFSET;
    let base_degree = 1usize << base_degree_bits;
    let ext_degree = 1usize << proof.degree_bits;

    type InnerPcs = <InnerConfig as StarkGenericConfig>::Pcs;
    type InnerChallenger = <InnerConfig as StarkGenericConfig>::Challenger;

    let trace_domain =
        <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(pcs, ext_degree);
    let init_trace_domain =
        <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(pcs, base_degree);

    let layout = AirLayout {
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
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

    let mut challenger = config.initialise_challenger();
    let mut transcript = StarkVerifierTranscript::<InnerChallenger, Val, Challenge>::new(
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
    let alpha = transcript
        .constraint_phase(proof.commitments.trace.clone(), None, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let zeta = transcript
        .ood_phase(
            proof.commitments.quotient_chunks.clone(),
            proof.commitments.random.clone(),
            proof.ood_pow_witness,
        )
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    transcript.delegate(|_| ());
    transcript.finish();

    // Compute exact Lagrange selector weights `zps` for each quotient chunk domain,
    // matching `p3_uni_stark::recompose_quotient_from_chunks`.
    let quotient_zps: Vec<Challenge> = quotient_chunks_domains
        .iter()
        .enumerate()
        .map(|(i, domain)| {
            quotient_chunks_domains
                .iter()
                .enumerate()
                .filter(|(j, _)| *j != i)
                .map(|(_, other)| {
                    other.vanishing_poly_at_point(zeta)
                        * other.vanishing_poly_at_point(domain.first_point()).inverse()
                })
                .product()
        })
        .collect();
    let quotient_chunks: Vec<Challenge> = proof
        .opened_values
        .quotient_chunks
        .iter()
        .map(|ch| {
            <Challenge as ExtensionField<Val>>::from_ext_basis_coefficients(ch)
                .ok_or(LedgerError::InvalidStarkProof)
        })
        .collect::<Result<Vec<_>, _>>()?;

    // Cross-check our explicit quotient recomposition against Plonky3's `recompose_quotient_from_chunks`.
    let expected_q = recompose_quotient_from_chunks::<InnerConfig>(
        &quotient_chunks_domains,
        &proof.opened_values.quotient_chunks,
        zeta,
    );
    let recomposed_q: Challenge = quotient_zps
        .iter()
        .zip(quotient_chunks.iter())
        .map(|(&w, &q)| w * q)
        .sum();
    if recomposed_q != expected_q {
        return Err(LedgerError::InvalidStarkProof);
    }

    // Evaluate periodic columns at `zeta` via exact barycentric formula over `init_trace_domain`.
    let periodic_cols = air.periodic_columns();
    let z_h = init_trace_domain.vanishing_poly_at_point(zeta);
    let g_base = init_trace_domain.first_point();
    let g_base_n = g_base.exp_u64(base_degree as u64);
    let denom_inv = Challenge::from(Val::from_usize(base_degree) * g_base_n).inverse();
    let g_step = init_trace_domain.next_point(g_base).unwrap() * g_base.inverse();
    let mut pows = Vec::with_capacity(base_degree);
    let mut cur = g_base;
    for _ in 0..base_degree {
        pows.push(cur);
        cur *= g_step;
    }
    let weights: Vec<Challenge> = pows
        .iter()
        .map(|&pt| {
            let pt_ext = Challenge::from(pt);
            (z_h * denom_inv) * pt_ext * (zeta - pt_ext).inverse()
        })
        .collect();
    let mut periodic_at_zeta = Vec::with_capacity(periodic_cols.len());
    for col in periodic_cols.iter() {
        let mut acc = Challenge::ZERO;
        for (i, &val) in col.iter().enumerate() {
            if val != Val::ZERO {
                acc += weights[i] * Challenge::from(val);
            }
        }
        periodic_at_zeta.push(acc);
    }

    // Collect every single constraint residual of `BatchTransferAir` at `zeta`.
    let sels = init_trace_domain.selectors_at_point(zeta);
    let trace_next = proof
        .opened_values
        .trace_next
        .as_deref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    let empty: [Challenge; 0] = [];
    let mut folder = CollectingOodFolder {
        trace_local: &proof.opened_values.trace_local,
        trace_next,
        empty_pre: RowWindow::from_two_rows(&empty, &empty),
        periodic_values: &periodic_at_zeta,
        public_values: &pi,
        is_first_row: sels.is_first_row,
        is_last_row: sels.is_last_row,
        is_transition: sels.is_transition,
        constraints: Vec::new(),
    };
    air.eval(&mut folder);

    let claim = RecursiveOodClaim {
        alpha,
        z_h,
        quotient_zps,
        quotient_chunks,
        constraints: folder.constraints,
    };
    verify_ood_claim_native(&claim)?;
    Ok(claim)
}

/// Native reference check for one [`RecursiveOodClaim`].
pub fn verify_ood_claim_native(claim: &RecursiveOodClaim) -> Result<(), LedgerError> {
    if claim.quotient_zps.is_empty()
        || claim.quotient_zps.len() != claim.quotient_chunks.len()
        || claim.constraints.is_empty()
    {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let mut q_acc = Challenge::ZERO;
    for (&w, &q) in claim.quotient_zps.iter().zip(claim.quotient_chunks.iter()) {
        q_acc += w * q;
    }
    let mut c_acc = Challenge::ZERO;
    for &c in &claim.constraints {
        c_acc = c_acc * claim.alpha + c;
    }
    if c_acc != claim.z_h * q_acc {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(())
}

pub fn ood_air_trace_height(claims: &[RecursiveOodClaim]) -> Option<usize> {
    if claims.is_empty() {
        return None;
    }
    let mut total_rows: usize = 0;
    for c in claims {
        if c.quotient_zps.is_empty()
            || c.quotient_zps.len() != c.quotient_chunks.len()
            || c.constraints.is_empty()
        {
            return None;
        }
        // Rows per claim: `quotient_chunks.len() + constraints.len() + 1`
        let rows = c
            .quotient_chunks
            .len()
            .checked_add(c.constraints.len())?
            .checked_add(1)?;
        total_rows = total_rows.checked_add(rows)?;
        if total_rows >= MAX_OOD_AIR_ROWS {
            return None;
        }
    }
    // Guarantee strictly `total_rows < height` so `when_transition()` never wraps.
    let height = (total_rows + 1).max(512).next_power_of_two();
    Some(height)
}

fn push_challenge_bytes(dst: &mut Vec<u8>, c: &Challenge) {
    for v in challenge_to_basis(c) {
        dst.extend_from_slice(&v.as_canonical_u32().to_be_bytes());
    }
}

pub fn build_ood_public_inputs(
    network: LedgerNetwork,
    claims: &[RecursiveOodClaim],
) -> Result<[u32; OOD_PUBLIC_INPUTS_LEN], LedgerError> {
    if claims.is_empty() {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    let mut total_rows: usize = 0;
    let mut pre = Vec::new();
    pre.extend_from_slice(b"MCL1-STARK-v3-AGG-OOD");
    pre.push(network.tag_byte());
    pre.extend_from_slice(&(claims.len() as u32).to_be_bytes());
    for c in claims {
        if c.quotient_zps.is_empty()
            || c.quotient_zps.len() != c.quotient_chunks.len()
            || c.constraints.is_empty()
        {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        let rows = c
            .quotient_chunks
            .len()
            .checked_add(c.constraints.len())
            .and_then(|x| x.checked_add(1))
            .ok_or(LedgerError::InvalidPrivateStatement)?;
        total_rows = total_rows
            .checked_add(rows)
            .ok_or(LedgerError::InvalidPrivateStatement)?;
        if total_rows >= MAX_OOD_AIR_ROWS {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        push_challenge_bytes(&mut pre, &c.alpha);
        push_challenge_bytes(&mut pre, &c.z_h);
        pre.extend_from_slice(&(c.quotient_chunks.len() as u32).to_be_bytes());
        for (w, q) in c.quotient_zps.iter().zip(c.quotient_chunks.iter()) {
            push_challenge_bytes(&mut pre, w);
            push_challenge_bytes(&mut pre, q);
        }
        pre.extend_from_slice(&(c.constraints.len() as u32).to_be_bytes());
        for ci in &c.constraints {
            push_challenge_bytes(&mut pre, ci);
        }
    }
    let digest = sha256(&pre);
    let mut pi = [0u32; OOD_PUBLIC_INPUTS_LEN];
    pi[0] = PROTO_V3_AGG_0;
    pi[1] = PROTO_V3_AGG_1;
    pi[2] = u32::from(network.tag_byte());
    pi[3] = claims.len() as u32;
    pi[4] = total_rows as u32;
    for i in 0..16 {
        pi[5 + i] = (u32::from(digest[2 * i]) << 8) | u32::from(digest[2 * i + 1]);
    }
    Ok(pi)
}

pub fn build_ood_periodic_columns(
    claims: &[RecursiveOodClaim],
) -> Result<Vec<Vec<Val>>, LedgerError> {
    let height = ood_air_trace_height(claims).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut cols = vec![vec![Val::ZERO; height]; OOD_NUM_PERIODIC];
    let mut r = 0usize;
    for c in claims {
        let q_len = c.quotient_chunks.len();
        let m_len = c.constraints.len();

        // Quotient recomposition rows: `r .. r + q_len`
        cols[OP_Q_ZERO][r] = Val::ONE;
        for j in 0..q_len {
            cols[OP_Q_STEP][r + j] = Val::ONE;
            let zp = challenge_to_basis(&c.quotient_zps[j]);
            let q = challenge_to_basis(&c.quotient_chunks[j]);
            for k in 0..5 {
                cols[OP_A + k][r + j] = zp[k];
                cols[OP_B + k][r + j] = q[k];
            }
        }

        // Constraint Horner folding rows: `r + q_len .. r + q_len + m_len`
        let c_start = r + q_len;
        cols[OP_C_ZERO][c_start] = Val::ONE;
        cols[OP_PIN_ALPHA][c_start] = Val::ONE;
        let alpha_b = challenge_to_basis(&c.alpha);
        for k in 0..5 {
            cols[OP_B + k][c_start] = alpha_b[k];
        }
        for i in 0..m_len {
            let row = c_start + i;
            cols[OP_HOLD_Q][row] = Val::ONE;
            cols[OP_HOLD_ALPHA][row] = Val::ONE;
            cols[OP_C_STEP][row] = Val::ONE;
            let ci = challenge_to_basis(&c.constraints[i]);
            for k in 0..5 {
                cols[OP_A + k][row] = ci[k];
            }
        }

        // Final vanishing identity row: `r + q_len + m_len`
        let final_row = c_start + m_len;
        cols[OP_IS_FINAL][final_row] = Val::ONE;
        let zh_b = challenge_to_basis(&c.z_h);
        for k in 0..5 {
            cols[OP_A + k][final_row] = zh_b[k];
        }

        r = final_row + 1;
    }
    Ok(cols)
}

/// Outer SHA-256-FRI Plonky3 AIR proving exact `F_{p^5}` quotient recomposition
/// and OOD constraint Horner folding (`F(zeta) == Z_H(zeta) * Q(zeta)`) across
/// a batch of independent `P3I3` proofs (pinned at 8 hiding quotient chunks).
pub struct RecursiveOodAir {
    pub periodic: Vec<Vec<Val>>,
}

impl RecursiveOodAir {
    pub fn new(claims: &[RecursiveOodClaim]) -> Result<Self, LedgerError> {
        Ok(Self {
            periodic: build_ood_periodic_columns(claims)?,
        })
    }
}

impl BaseAir<Val> for RecursiveOodAir {
    fn width(&self) -> usize {
        OOD_AIR_WIDTH
    }

    fn num_public_values(&self) -> usize {
        OOD_PUBLIC_INPUTS_LEN
    }

    fn num_periodic_columns(&self) -> usize {
        OOD_NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<Val>]> {
        Cow::Borrowed(&self.periodic)
    }
}

type E<AB> = <AB as AirBuilder>::Expr;

impl<AB: AirBuilder<F = Val>> Air<AB> for RecursiveOodAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: [AB::Var; OOD_AIR_WIDTH] = {
            let s = main.current_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let next: [AB::Var; OOD_AIR_WIDTH] = {
            let s = main.next_slice();
            core::array::from_fn(|i| s[i].dup())
        };
        let pv: [E<AB>; OOD_NUM_PERIODIC] = {
            let s = builder.periodic_values();
            core::array::from_fn(|i| s[i].dup().into())
        };

        let v5 = |base: usize| -> [E<AB>; 5] { core::array::from_fn(|k| local[base + k].dup().into()) };
        let vn5 = |base: usize| -> [E<AB>; 5] { core::array::from_fn(|k| next[base + k].dup().into()) };
        let per5 = |base: usize| -> [E<AB>; 5] { core::array::from_fn(|k| pv[base + k].clone()) };
        let zero5: [E<AB>; 5] = core::array::from_fn(|_| E::<AB>::ZERO);

        let q_acc = v5(O_Q_ACC);
        let q_acc_n = vn5(O_Q_ACC);
        let c_acc = v5(O_C_ACC);
        let c_acc_n = vn5(O_C_ACC);
        let alpha = v5(O_ALPHA);
        let alpha_n = vn5(O_ALPHA);
        let op_a = per5(OP_A);
        let op_b = per5(OP_B);

        // 1. Quotient accumulator init (deg 2) and step (deg 4 with when_transition).
        ext5_assert_eq_gated(builder, pv[OP_Q_ZERO].clone(), &q_acc, &zero5);
        let q_term = ext5_mul(&op_a, &op_b);
        let q_expected_next = ext5_add(&q_acc, &q_term);
        let mut tr = builder.when_transition();
        ext5_assert_eq_gated(&mut tr, pv[OP_Q_STEP].clone(), &q_acc_n, &q_expected_next);

        // 2. Hold Q(zeta) and alpha unchanged across constraint folding rows (deg 3).
        ext5_assert_eq_gated(&mut tr, pv[OP_HOLD_Q].clone(), &q_acc_n, &q_acc);
        ext5_assert_eq_gated(&mut tr, pv[OP_HOLD_ALPHA].clone(), &alpha_n, &alpha);

        // 3. Constraint Horner folding step: next.c_acc == c_acc * alpha + c_i (deg 4).
        let c_mul = ext5_mul(&c_acc, &alpha);
        let c_expected_next = ext5_add(&c_mul, &op_a);
        ext5_assert_eq_gated(&mut tr, pv[OP_C_STEP].clone(), &c_acc_n, &c_expected_next);

        // 4. Constraint init & alpha pin (deg 2).
        ext5_assert_eq_gated(builder, pv[OP_C_ZERO].clone(), &c_acc, &zero5);
        ext5_assert_eq_gated(builder, pv[OP_PIN_ALPHA].clone(), &alpha, &op_b);

        // 5. Final vanishing polynomial identity: F(zeta) == Z_H(zeta) * Q(zeta) (deg 3).
        let rhs = ext5_mul(&op_a, &q_acc);
        ext5_assert_eq_gated(builder, pv[OP_IS_FINAL].clone(), &c_acc, &rhs);
    }
}

pub fn build_ood_air_trace(
    claims: &[RecursiveOodClaim],
) -> Result<RowMajorMatrix<Val>, LedgerError> {
    let height = ood_air_trace_height(claims).ok_or(LedgerError::InvalidPrivateStatement)?;
    let mut values = vec![Val::ZERO; height * OOD_AIR_WIDTH];

    let mut r = 0usize;
    for c in claims {
        verify_ood_claim_native(c)?;
        let mut q_acc = Challenge::ZERO;
        for j in 0..c.quotient_chunks.len() {
            let off = (r + j) * OOD_AIR_WIDTH;
            values[off + O_Q_ACC..off + O_Q_ACC + 5]
                .copy_from_slice(&challenge_to_basis(&q_acc));
            q_acc += c.quotient_zps[j] * c.quotient_chunks[j];
        }

        let c_start = r + c.quotient_chunks.len();
        let alpha_b = challenge_to_basis(&c.alpha);
        let mut c_acc = Challenge::ZERO;
        for i in 0..c.constraints.len() {
            let off = (c_start + i) * OOD_AIR_WIDTH;
            values[off + O_Q_ACC..off + O_Q_ACC + 5]
                .copy_from_slice(&challenge_to_basis(&q_acc));
            values[off + O_C_ACC..off + O_C_ACC + 5]
                .copy_from_slice(&challenge_to_basis(&c_acc));
            values[off + O_ALPHA..off + O_ALPHA + 5].copy_from_slice(&alpha_b);
            c_acc = c_acc * c.alpha + c.constraints[i];
        }

        let final_off = (c_start + c.constraints.len()) * OOD_AIR_WIDTH;
        values[final_off + O_Q_ACC..final_off + O_Q_ACC + 5]
            .copy_from_slice(&challenge_to_basis(&q_acc));
        values[final_off + O_C_ACC..final_off + O_C_ACC + 5]
            .copy_from_slice(&challenge_to_basis(&c_acc));
        values[final_off + O_ALPHA..final_off + O_ALPHA + 5].copy_from_slice(&alpha_b);
        debug_assert_eq!(
            basis_to_challenge(challenge_to_basis(&c_acc)),
            c.z_h * q_acc
        );

        r = c_start + c.constraints.len() + 1;
    }

    Ok(RowMajorMatrix::new(values, OOD_AIR_WIDTH))
}

/// Prove a batch of [`RecursiveOodClaim`]s inside ONE outer SHA-256-FRI Plonky3 STARK proof.
pub fn prove_recursive_ood_batch(
    network: LedgerNetwork,
    claims: &[RecursiveOodClaim],
) -> Result<Vec<u8>, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let trace = build_ood_air_trace(claims)?;
    let pi_u32 = build_ood_public_inputs(network, claims)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let air = RecursiveOodAir::new(claims)?;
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
    Ok(bytes)
}

/// Fail-closed verifier for [`prove_recursive_ood_batch`].
pub fn verify_recursive_ood_batch(
    network: LedgerNetwork,
    claims: &[RecursiveOodClaim],
    proof_bytes: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if proof_bytes.len() > MAX_STARK_BATCH_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let height = ood_air_trace_height(claims).ok_or(LedgerError::InvalidPrivateStatement)?;
    let expected_degree_bits = (height.trailing_zeros() as usize) + ZK_DEGREE_BITS_OFFSET;
    let pi_u32 = build_ood_public_inputs(network, claims)?;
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
    let air = RecursiveOodAir::new(claims)?;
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
    use p3_field::BasedVectorSpace;

    #[test]
    fn wave8a_ood_air_exhaustive_trace_mutation_audit() {
        let alpha = Challenge::from_basis_coefficients_slice(&[
            Val::new(3),
            Val::new(5),
            Val::new(7),
            Val::new(11),
            Val::new(13),
        ])
        .unwrap();
        let z_h = Challenge::from(Val::new(17));
        let q_chunks = vec![Challenge::from(Val::new(2)), Challenge::from(Val::new(4))];
        let q_zps = vec![Challenge::from(Val::new(3)), Challenge::from(Val::new(5))];
        // Q = 2*3 + 4*5 = 26; z_h * Q = 17 * 26 = 442.
        // Horner(alpha, [c0, c1]) = c0 * alpha + c1. Pick c0 = 1, c1 = z_h * Q - alpha.
        let q_val = q_chunks[0] * q_zps[0] + q_chunks[1] * q_zps[1];
        let c0 = Challenge::ONE;
        let c1 = z_h * q_val - alpha;
        let claim = RecursiveOodClaim {
            alpha,
            z_h,
            quotient_chunks: q_chunks,
            quotient_zps: q_zps,
            constraints: vec![c0, c1],
        };
        let claims = [claim.clone(), claim];
        let air = RecursiveOodAir::new(&claims).unwrap();
        let trace = build_ood_air_trace(&claims).unwrap();
        let pi_u32 = build_ood_public_inputs(LedgerNetwork::Regtest, &claims).unwrap();
        let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
        p3_air::check_constraints(&air, &trace, &pi);

        let check_reject = |label: &str, f: &dyn Fn(&mut RowMajorMatrix<Val>)| {
            let mut bad = trace.clone();
            f(&mut bad);
            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                p3_air::check_constraints(&air, &bad, &pi);
            }));
            assert!(res.is_err(), "UNDER-CONSTRAINED OOD AIR CELL: {label}");
        };

        // Each claim has 2 quotient rows + 2 constraint rows + 1 final row = 5 rows.
        check_reject("O_Q_ACC[0] non-zero at OP_Q_ZERO", &|m| m.values[0 * OOD_AIR_WIDTH + O_Q_ACC] = Val::ONE);
        check_reject("O_Q_ACC[0] tampered mid-quotient", &|m| m.values[1 * OOD_AIR_WIDTH + O_Q_ACC] += Val::ONE);
        check_reject("O_Q_ACC[0] tampered at OP_HOLD_Q", &|m| m.values[3 * OOD_AIR_WIDTH + O_Q_ACC] += Val::ONE);
        check_reject("O_C_ACC[0] non-zero at OP_C_ZERO", &|m| m.values[2 * OOD_AIR_WIDTH + O_C_ACC] = Val::ONE);
        check_reject("O_C_ACC[0] tampered mid-Horner", &|m| m.values[3 * OOD_AIR_WIDTH + O_C_ACC] += Val::ONE);
        check_reject("O_ALPHA[0] tampered at OP_PIN_ALPHA", &|m| m.values[2 * OOD_AIR_WIDTH + O_ALPHA] += Val::ONE);
        check_reject("O_ALPHA[0] tampered at OP_HOLD_ALPHA", &|m| m.values[3 * OOD_AIR_WIDTH + O_ALPHA] += Val::ONE);
        check_reject("O_C_ACC[0] tampered at OP_IS_FINAL (claim 0)", &|m| m.values[4 * OOD_AIR_WIDTH + O_C_ACC] += Val::ONE);
        check_reject("O_Q_ACC[0] tampered at OP_IS_FINAL (claim 1)", &|m| m.values[9 * OOD_AIR_WIDTH + O_Q_ACC] += Val::ONE);
    }
}

