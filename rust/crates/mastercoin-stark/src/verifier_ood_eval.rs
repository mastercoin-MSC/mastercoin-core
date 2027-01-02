//! Phase P3A4-1: Explicit `EF5` (`BinomialExtensionField<BabyBear, 5>`)
//! out-of-domain (OOD) constraint evaluator for `BatchTransferAir`.
//!
//! Evaluates all `BatchTransferAir` constraints directly at the OOD point
//! `zeta` in `Challenge = F_{p^5}` and Horner-folds them with `alpha` to
//! produce `C(zeta) = sum_i alpha^{M-1-i} * c_i(zeta)` without trusting any
//! externally supplied `constraints[448]` vector or invoking `AirBuilder`.
//!
//! Every constraint is evaluated in exact `BatchTransferAir::eval` /
//! `VerifierConstraintFolder` order so the folded residual is bit-for-bit
//! identical to Plonky3's native verifier.

use crate::air::{round_constants, LinearLayers, PARTIAL, W};
use crate::batch_air::{
    partial_post_col, partial_x3_col, BatchTransferAir, CARRY_BIT_COLS, C_A, C_ACC, C_AP, C_AX3,
    C_B, C_BX3, C_BX6, C_C, C_ST, NUM_PERIODIC, P_ASSET_HI, P_ASSET_LO, P_CHAIN_HI, P_CHAIN_LO,
    P_DCONTRIB, P_EV_BIND_OUT, P_EV_CHECK_ROOT, P_EV_CONS, P_EV_LOAD_A_OUT, P_EV_SEED, P_KEEP_A,
    P_KEEP_ACC, P_KEEP_B, P_KEEP_DUMMY, P_NET, P_NX_MERK, P_NX_MERK_FIRST, P_NX_MERK_LEVEL,
    P_NX_N1I, P_NX_N1O, P_NX_N2, P_NX_NF, P_NX_PK, P_PH0, P_PH1, P_PH2, P_PH3, P_PH4, P_RG,
    P_STMT8, WIDTH,
};
use crate::config::{Challenge, Val};
use crate::inner_config::{inner_verifier_config, InnerConfig};
use crate::params::{
    BATCH_PUBLIC_INPUTS_LEN, OP_TAG_MERKLE_NODE, OP_TAG_NOTE, OP_TAG_NULLIFIER, OP_TAG_PK, PROTO_0,
    PROTO_1,
};
use mastercoin_ledger_core::{LedgerError, LedgerNetwork, PrivateTransferStatement};
use p3_air::BaseAir;
use p3_commit::{Pcs, PolynomialSpace};
use p3_field::{Field, PrimeCharacteristicRing};
use p3_poseidon2::GenericPoseidon2LinearLayers;
use p3_uni_stark::StarkGenericConfig;

/// Exact number of scalar constraints emitted by `BatchTransferAir::eval`.
pub const BATCH_TRANSFER_NUM_CONSTRAINTS: usize = 448;

/// Evaluate all `BatchTransferAir` constraints directly in `Challenge` (`EF5`)
/// given pre-evaluated periodic columns and domain selectors at `zeta`, and
/// Horner-fold them with `alpha` to compute `C(zeta)`.
///
/// Returns `(folded_c_zeta, constraint_count)`.
pub fn eval_batch_transfer_ood_at_selectors(
    trace_local: &[Challenge],
    trace_next: &[Challenge],
    periodic_values: &[Challenge],
    public_inputs: &[Val],
    is_first_row: Challenge,
    is_transition: Challenge,
    alpha: Challenge,
) -> Result<(Challenge, usize), LedgerError> {
    if trace_local.len() != WIDTH
        || trace_next.len() != WIDTH
        || periodic_values.len() != NUM_PERIODIC
        || public_inputs.len() != BATCH_PUBLIC_INPUTS_LEN
    {
        return Err(LedgerError::InvalidStarkProof);
    }

    let mut acc = Challenge::ZERO;
    let mut count = 0usize;
    let mut fold = |c: Challenge| {
        acc = acc * alpha + c;
        count += 1;
    };

    let k = |x: u32| -> Challenge { Challenge::from_u32(x) };
    let v = |col: usize| -> Challenge { trace_local[col] };
    let vn = |col: usize| -> Challenge { trace_next[col] };
    let per = |col: usize| -> Challenge { periodic_values[col] };

    // 0. First-row periodic network/chain bindings to public inputs.
    fold(is_first_row * (per(P_NET) - Challenge::from(public_inputs[2])));
    fold(is_first_row * (per(P_CHAIN_HI) - Challenge::from(public_inputs[3])));
    fold(is_first_row * (per(P_CHAIN_LO) - Challenge::from(public_inputs[4])));

    let ph0 = per(P_PH0);
    let ph1 = per(P_PH1);
    let ph2 = per(P_PH2);
    let ph3 = per(P_PH3);
    let ph4 = per(P_PH4);

    // 1. Full-round Poseidon2 segments (phases 0, 1, 3, 4).
    let is_full = ph0 + ph1 + ph3 + ph4;
    let is_full_chain = ph0 + ph1 + ph3;

    let constants = round_constants();
    let begin = constants.beginning_full_round_constants();
    let end = constants.ending_full_round_constants();

    let mut mid: [Challenge; W] = core::array::from_fn(|j| v(C_AP + j));
    for j in 0..W {
        let rc_a = ph0 * Challenge::from(begin[0][j])
            + ph1 * Challenge::from(begin[2][j])
            + ph3 * Challenge::from(end[0][j])
            + ph4 * Challenge::from(end[2][j]);
        let x = v(C_ST + j) + rc_a;
        let x3 = v(C_AX3 + j);
        let ap = v(C_AP + j);
        fold(is_full * (x3 - x.cube()));
        fold(is_full * (ap - x3.square() * x));
    }
    LinearLayers::external_linear_layer(&mut mid);

    let mut full_out: [Challenge; W] = [Challenge::ZERO; W];
    for j in 0..W {
        let rc_b = ph0 * Challenge::from(begin[1][j])
            + ph1 * Challenge::from(begin[3][j])
            + ph3 * Challenge::from(end[1][j])
            + ph4 * Challenge::from(end[3][j]);
        let y = mid[j] + rc_b;
        let y3 = v(C_BX3 + j);
        let y6 = v(C_BX6 + j);
        fold(is_full * (y3 - y.cube()));
        fold(is_full * (y6 - y3.square()));
        full_out[j] = y6 * y;
    }
    LinearLayers::external_linear_layer(&mut full_out);

    for j in 0..W {
        let diff = vn(C_ST + j) - full_out[j];
        fold(is_transition * (is_full_chain * diff));
    }

    // 2. Partial-round Poseidon2 segment (phase 2, 21 internal rounds).
    let mut p_cur: [Challenge; W] = core::array::from_fn(|j| v(C_ST + j));
    let partial_rc = constants.partial_round_constants();
    for r in 0..PARTIAL {
        let inp = p_cur[0] + Challenge::from(partial_rc[r]);
        let x3 = v(partial_x3_col(r));
        let post = v(partial_post_col(r));
        fold(ph2 * (x3 - inp.cube()));
        fold(ph2 * (post - x3.square() * inp));
        p_cur[0] = post;
        LinearLayers::internal_linear_layer(&mut p_cur);
    }
    for j in 0..W {
        let diff = vn(C_ST + j) - p_cur[j];
        fold(is_transition * (ph2 * diff));
    }

    // 3. Global booleanness for C_C[0] (dummy flag) & C_C[1] (Merkle bit).
    let dummy = v(C_C);
    fold(dummy * (Challenge::ONE - dummy));
    let pb = v(C_C + 1);
    fold(pb * (Challenge::ONE - pb));

    // 4. Register keep transitions across rows.
    let keep_a = per(P_KEEP_A);
    let keep_b = per(P_KEEP_B);
    let keep_dummy = per(P_KEEP_DUMMY);
    let keep_acc = per(P_KEEP_ACC);
    for j in 0..8 {
        fold(is_transition * (keep_a * (vn(C_A + j) - v(C_A + j))));
        fold(is_transition * (keep_b * (vn(C_B + j) - v(C_B + j))));
    }
    fold(is_transition * (keep_dummy * (vn(C_C) - dummy)));
    for limb in 0..4 {
        fold(is_transition * (keep_acc * (vn(C_ACC + limb) - v(C_ACC + limb))));
    }

    // 5. Amount-limb 16-bit range rows.
    let rg0 = per(P_RG);
    let rg1 = per(P_RG + 1);
    let rg2 = per(P_RG + 2);
    let rg3 = per(P_RG + 3);
    let is_range = rg0 + rg1 + rg2 + rg3;
    let mut bit_sum = Challenge::ZERO;
    for b in 0..16 {
        let bit = v(C_ST + b);
        fold(is_range * bit * (Challenge::ONE - bit));
        bit_sum += bit * k(1u32 << b);
    }
    fold(rg0 * (v(C_B) - bit_sum));
    fold(rg1 * (v(C_B + 1) - bit_sum));
    fold(rg2 * (v(C_B + 2) - bit_sum));
    fold(rg3 * (v(C_B + 3) - bit_sum));

    // 6. Next-op sponge setup & accumulator updates.
    let net = per(P_NET);
    let chain_hi = per(P_CHAIN_HI);
    let chain_lo = per(P_CHAIN_LO);
    let asset_hi = per(P_ASSET_HI);
    let asset_lo = per(P_ASSET_LO);

    let make_header = |op_tag: u32, absorb_meta: Challenge| -> [Challenge; 8] {
        [
            k(PROTO_0),
            k(PROTO_1),
            k(op_tag),
            net,
            chain_hi,
            chain_lo,
            absorb_meta,
            Challenge::ONE,
        ]
    };

    // 6a. Pk(i) setup.
    let nx_pk = per(P_NX_PK);
    {
        let hdr = make_header(OP_TAG_PK, k(8));
        let mut st: [Challenge; W] = core::array::from_fn(|j| {
            if j < 8 {
                vn(C_A + j)
            } else if j < 16 {
                Challenge::ZERO
            } else {
                hdr[j - 16]
            }
        });
        LinearLayers::external_linear_layer(&mut st);
        for j in 0..W {
            fold(is_transition * (nx_pk * (vn(C_ST + j) - st[j])));
        }
    }

    // 6b. Note1In(i) setup.
    let nx_n1i = per(P_NX_N1I);
    {
        let hdr = make_header(OP_TAG_NOTE, k(22));
        let mut st: [Challenge; W] = core::array::from_fn(|j| match j {
            0 => asset_hi,
            1 => asset_lo,
            2..=5 => v(C_B + (5 - j)),
            6..=13 => full_out[j - 6],
            14..=15 => vn(C_B + (j - 14)),
            _ => hdr[j - 16],
        });
        LinearLayers::external_linear_layer(&mut st);
        for j in 0..W {
            fold(is_transition * (nx_n1i * (vn(C_ST + j) - st[j])));
        }
        for limb in 0..4 {
            fold(nx_n1i * dummy * v(C_B + limb));
            fold(is_transition * (nx_n1i * (vn(C_ACC + limb) - (v(C_ACC + limb) + v(C_B + limb)))));
        }
    }

    // 6c. Note1Out(j) setup.
    let nx_n1o = per(P_NX_N1O);
    {
        let hdr = make_header(OP_TAG_NOTE, k(22));
        let mut st: [Challenge; W] = core::array::from_fn(|j| match j {
            0 => asset_hi,
            1 => asset_lo,
            2..=5 => v(C_B + (5 - j)),
            6..=13 => v(C_A + (j - 6)),
            14..=15 => vn(C_B + (j - 14)),
            _ => hdr[j - 16],
        });
        LinearLayers::external_linear_layer(&mut st);
        for j in 0..W {
            fold(is_transition * (nx_n1o * (vn(C_ST + j) - st[j])));
        }
        for limb in 0..4 {
            fold(is_transition * (nx_n1o * (vn(C_ACC + limb) - (v(C_ACC + limb) - v(C_B + limb)))));
        }
    }

    // 6d. Note2In / Note2Out setup.
    let nx_n2 = per(P_NX_N2);
    {
        let mut st: [Challenge; W] = core::array::from_fn(|j| {
            if j < 6 {
                full_out[j] + v(C_B + 2 + j)
            } else {
                full_out[j]
            }
        });
        LinearLayers::external_linear_layer(&mut st);
        for j in 0..W {
            fold(is_transition * (nx_n2 * (vn(C_ST + j) - st[j])));
        }
    }

    // 6e. Nf(i) setup.
    let nx_nf = per(P_NX_NF);
    {
        for j in 0..8 {
            fold(is_transition * (nx_nf * (vn(C_B + j) - full_out[j])));
        }
        let hdr = make_header(OP_TAG_NULLIFIER, k(16));
        let mut st: [Challenge; W] = core::array::from_fn(|j| {
            if j < 8 {
                v(C_A + j)
            } else if j < 16 {
                vn(C_B + (j - 8))
            } else {
                hdr[j - 16]
            }
        });
        LinearLayers::external_linear_layer(&mut st);
        for j in 0..W {
            fold(is_transition * (nx_nf * (vn(C_ST + j) - st[j])));
        }
    }

    // 6f. Merkle(i, level) setup.
    let nx_merk_first = per(P_NX_MERK_FIRST);
    for j in 0..8 {
        fold(is_transition * (nx_merk_first * (vn(C_A + j) - v(C_B + j))));
    }
    let ev_load_a_out = per(P_EV_LOAD_A_OUT);
    for j in 0..8 {
        fold(is_transition * (ev_load_a_out * (vn(C_A + j) - full_out[j])));
    }

    let nx_merk = per(P_NX_MERK);
    {
        let pb_n = vn(C_C + 1);
        let one_minus_pb = Challenge::ONE - pb_n;
        let meta = k(16u32 << 8) + per(P_NX_MERK_LEVEL);
        let hdr = make_header(OP_TAG_MERKLE_NODE, meta);
        let mut st: [Challenge; W] = core::array::from_fn(|j| {
            if j < 8 {
                pb_n * vn(C_B + j) + one_minus_pb * vn(C_A + j)
            } else if j < 16 {
                let jj = j - 8;
                pb_n * vn(C_A + jj) + one_minus_pb * vn(C_B + jj)
            } else {
                hdr[j - 16]
            }
        });
        LinearLayers::external_linear_layer(&mut st);
        for j in 0..W {
            fold(is_transition * (nx_merk * (vn(C_ST + j) - st[j])));
        }
    }

    // 7. Output / nullifier / Merkle-root bindings.
    let ev_bind_out = per(P_EV_BIND_OUT);
    let ev_check_root = per(P_EV_CHECK_ROOT);
    for j in 0..8 {
        let stmt_word = per(P_STMT8 + j);
        fold(ev_bind_out * (full_out[j] - stmt_word));
        fold(ev_check_root * (Challenge::ONE - dummy) * (v(C_A + j) - stmt_word));
    }

    // 8. Per-transfer conservation seed & carry-ripple check.
    let ev_seed = per(P_EV_SEED);
    for limb in 0..4 {
        fold(ev_seed * (v(C_ACC + limb) - per(P_DCONTRIB + limb)));
    }

    let ev_cons = per(P_EV_CONS);
    let mut carries: [Challenge; 3] = [Challenge::ZERO; 3];
    for c_idx in 0..3 {
        let cols = CARRY_BIT_COLS[c_idx];
        let p0 = v(cols[0]);
        let p1 = v(cols[1]);
        let n0 = v(cols[2]);
        let n1 = v(cols[3]);
        for bit in [p0, p1, n0, n1] {
            fold(ev_cons * bit * (Challenge::ONE - bit));
        }
        carries[c_idx] = p0 + p1 - n0 - n1;
    }
    let radix = k(65_536);
    for limb in 0..4 {
        let c_in = if limb == 0 {
            Challenge::ZERO
        } else {
            carries[limb - 1]
        };
        let c_out = if limb == 3 {
            Challenge::ZERO
        } else {
            carries[limb]
        };
        fold(ev_cons * (v(C_ACC + limb) + c_in - radix * c_out));
    }

    Ok((acc, count))
}

/// Evaluate the folded `BatchTransferAir` OOD constraint residual `C(zeta)`
/// directly from `(network, statements, base_degree_bits, trace_local,
/// trace_next, public_inputs, zeta, alpha)` without trusting any externally
/// supplied `constraints[448]`.
#[allow(clippy::too_many_arguments)]
pub fn eval_batch_transfer_ood(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    base_degree_bits: usize,
    trace_local: &[Challenge],
    trace_next: &[Challenge],
    public_inputs: &[Val],
    zeta: Challenge,
    alpha: Challenge,
) -> Result<Challenge, LedgerError> {
    if base_degree_bits == 0 || base_degree_bits > 20 {
        return Err(LedgerError::InvalidStarkProof);
    }
    let air = BatchTransferAir::new(network, statements)?;
    let base_degree = 1usize << base_degree_bits;

    let config = inner_verifier_config();
    let pcs = config.pcs();
    type InnerPcs = <InnerConfig as StarkGenericConfig>::Pcs;
    type InnerChallenger = <InnerConfig as StarkGenericConfig>::Challenger;

    let init_trace_domain =
        <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(pcs, base_degree);

    // Evaluate periodic columns at `zeta` via exact barycentric interpolation over `init_trace_domain`.
    let periodic_cols = air.periodic_columns();
    if periodic_cols.len() != NUM_PERIODIC
        || periodic_cols.iter().any(|col| col.len() != base_degree)
    {
        return Err(LedgerError::InvalidStarkProof);
    }

    let z_h = init_trace_domain.vanishing_poly_at_point(zeta);
    let g_base = init_trace_domain.first_point();
    let g_base_n = g_base.exp_u64(base_degree as u64);
    let denom_inv = Challenge::from(Val::from_usize(base_degree) * g_base_n).inverse();
    let g_step = init_trace_domain
        .next_point(g_base)
        .ok_or(LedgerError::InvalidStarkProof)?
        * g_base.inverse();

    let mut weights = Vec::with_capacity(base_degree);
    let mut cur = g_base;
    for _ in 0..base_degree {
        let pt_ext = Challenge::from(cur);
        let diff = zeta - pt_ext;
        if diff == Challenge::ZERO {
            return Err(LedgerError::InvalidStarkProof);
        }
        weights.push((z_h * denom_inv) * pt_ext * diff.inverse());
        cur *= g_step;
    }

    let mut periodic_at_zeta = Vec::with_capacity(NUM_PERIODIC);
    for col in periodic_cols.iter() {
        let mut col_acc = Challenge::ZERO;
        for (i, &val) in col.iter().enumerate() {
            if val != Val::ZERO {
                col_acc += weights[i] * Challenge::from(val);
            }
        }
        periodic_at_zeta.push(col_acc);
    }

    let sels = init_trace_domain.selectors_at_point(zeta);
    let (folded, count) = eval_batch_transfer_ood_at_selectors(
        trace_local,
        trace_next,
        &periodic_at_zeta,
        public_inputs,
        sels.is_first_row,
        sels.is_transition,
        alpha,
    )?;
    if count != BATCH_TRANSFER_NUM_CONSTRAINTS {
        return Err(LedgerError::InvalidStarkProof);
    }
    Ok(folded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest::StarkDigest;
    use crate::inner_codec::decode_inner_proof;
    use crate::inner_stark::{build_inner_public_inputs, prove_inner_private_transfer};
    use crate::params::{EXPECTED_INNER_PROOF_DEGREE_BITS, ZK_DEGREE_BITS_OFFSET};
    use crate::recursive_ood_air::extract_inner_ood_claim;
    use crate::witness::{
        keypair_from_seed, InputNoteWitness, NoteTree, OutputNoteWitness, TransferWitness,
    };
    use mastercoin_ledger_core::PrivateDeltaMode;
    use p3_air::symbolic::AirLayout;
    use p3_uni_stark::{
        get_log_num_quotient_chunks_for_domain, StarkShape, StarkVerifierTranscript,
    };

    fn sample_inner_proof() -> (PrivateTransferStatement, Vec<u8>) {
        let network = LedgerNetwork::Regtest;
        let asset = 1u32;
        let (sk_a, pk_a) = keypair_from_seed(network, &[0xA1; 32]);
        let (_sk_b, pk_b) = keypair_from_seed(network, &[0xB2; 32]);
        let tree = NoteTree::new(network);
        let root = tree.root().to_bytes();

        let witness = TransferWitness {
            inputs: [
                InputNoteWitness::dummy(sk_a.clone(), StarkDigest([1; 8])),
                InputNoteWitness::dummy(sk_a, StarkDigest([2; 8])),
            ],
            outputs: [
                OutputNoteWitness {
                    amount: 450,
                    pk_hash: pk_b,
                    salt: StarkDigest([3; 8]),
                },
                OutputNoteWitness {
                    amount: 250,
                    pk_hash: pk_a,
                    salt: StarkDigest([4; 8]),
                },
            ],
        };
        let account = Some([0x02u8; 33]);
        prove_inner_private_transfer(
            network,
            asset,
            PrivateDeltaMode::Shield,
            700,
            account,
            root,
            &witness,
        )
        .expect("inner proof")
    }

    fn extract_ood_challenges(
        network: LedgerNetwork,
        statement: &PrivateTransferStatement,
        inner_proof_bytes: &[u8],
    ) -> (Vec<Challenge>, Vec<Challenge>, Vec<Val>, Challenge, Challenge, usize) {
        let pi_u32 = build_inner_public_inputs(network, statement).expect("pi");
        let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
        let proof = decode_inner_proof(inner_proof_bytes).expect("decode");
        assert_eq!(proof.degree_bits, EXPECTED_INNER_PROOF_DEGREE_BITS);

        let stmts = [statement.clone()];
        let air = BatchTransferAir::new(network, &stmts).expect("air");
        let config = inner_verifier_config();
        let pcs = config.pcs();
        let base_degree_bits = proof.degree_bits - ZK_DEGREE_BITS_OFFSET;
        let base_degree = 1usize << base_degree_bits;

        type InnerPcs = <InnerConfig as StarkGenericConfig>::Pcs;
        type InnerChallenger = <InnerConfig as StarkGenericConfig>::Challenger;
        let init_trace_domain =
            <InnerPcs as Pcs<Challenge, InnerChallenger>>::natural_domain_for_degree(
                pcs,
                base_degree,
            );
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
            .expect("alpha");
        let zeta = transcript
            .ood_phase(
                proof.commitments.quotient_chunks.clone(),
                proof.commitments.random.clone(),
                proof.ood_pow_witness,
            )
            .expect("zeta");
        transcript.delegate(|_| ());
        transcript.finish();

        let trace_next = proof.opened_values.trace_next.expect("trace_next");
        (
            proof.opened_values.trace_local,
            trace_next,
            pi,
            zeta,
            alpha,
            base_degree_bits,
        )
    }

    #[test]
    fn verifier_ood_eval_bit_exact_differential_against_batch_transfer_air() {
        let (stmt, proof_bytes) = sample_inner_proof();
        let claim = extract_inner_ood_claim(LedgerNetwork::Regtest, &stmt, &proof_bytes)
            .expect("extract_inner_ood_claim");
        assert_eq!(claim.constraints.len(), BATCH_TRANSFER_NUM_CONSTRAINTS);

        // Native folded C(zeta) from BatchTransferAir::eval via CollectingOodFolder.
        let mut expected_c = Challenge::ZERO;
        for &c in &claim.constraints {
            expected_c = expected_c * claim.alpha + c;
        }
        let mut expected_q = Challenge::ZERO;
        for (&w, &q) in claim.quotient_zps.iter().zip(claim.quotient_chunks.iter()) {
            expected_q += w * q;
        }
        assert_eq!(expected_c, claim.z_h * expected_q);

        // Direct EF5 evaluator without trusting claim.constraints[448].
        let (trace_local, trace_next, pi, zeta, alpha, base_degree_bits) =
            extract_ood_challenges(LedgerNetwork::Regtest, &stmt, &proof_bytes);
        assert_eq!(alpha, claim.alpha);

        let computed_c = eval_batch_transfer_ood(
            LedgerNetwork::Regtest,
            &[stmt],
            base_degree_bits,
            &trace_local,
            &trace_next,
            &pi,
            zeta,
            alpha,
        )
        .expect("eval_batch_transfer_ood");

        assert_eq!(
            computed_c, expected_c,
            "direct EF5 evaluator must match BatchTransferAir::eval bit-for-bit"
        );
        assert_eq!(
            computed_c,
            claim.z_h * expected_q,
            "direct EF5 evaluator must satisfy C(zeta) == Z_H(zeta) * Q(zeta)"
        );
    }

    #[test]
    fn verifier_ood_eval_rejects_tampered_trace_and_public_inputs() {
        let (stmt, proof_bytes) = sample_inner_proof();
        let (trace_local, trace_next, pi, zeta, alpha, base_degree_bits) =
            extract_ood_challenges(LedgerNetwork::Regtest, &stmt, &proof_bytes);

        let baseline = eval_batch_transfer_ood(
            LedgerNetwork::Regtest,
            std::slice::from_ref(&stmt),
            base_degree_bits,
            &trace_local,
            &trace_next,
            &pi,
            zeta,
            alpha,
        )
        .expect("baseline");

        // 1. Flip one trace_local lane.
        let mut bad_local = trace_local.clone();
        bad_local[0] += Challenge::ONE;
        let tampered_local = eval_batch_transfer_ood(
            LedgerNetwork::Regtest,
            std::slice::from_ref(&stmt),
            base_degree_bits,
            &bad_local,
            &trace_next,
            &pi,
            zeta,
            alpha,
        )
        .expect("tampered local");
        assert_ne!(tampered_local, baseline, "trace_local tamper must change C(zeta)");

        // 2. Flip one trace_next lane.
        let mut bad_next = trace_next.clone();
        bad_next[C_ST] += Challenge::ONE;
        let tampered_next = eval_batch_transfer_ood(
            LedgerNetwork::Regtest,
            std::slice::from_ref(&stmt),
            base_degree_bits,
            &trace_local,
            &bad_next,
            &pi,
            zeta,
            alpha,
        )
        .expect("tampered next");
        assert_ne!(tampered_next, baseline, "trace_next tamper must change C(zeta)");

        // 3. Flip a public input bound by the AIR (pi[2] = network).
        let mut bad_pi = pi.clone();
        bad_pi[2] += Val::ONE;
        let tampered_pi = eval_batch_transfer_ood(
            LedgerNetwork::Regtest,
            std::slice::from_ref(&stmt),
            base_degree_bits,
            &trace_local,
            &trace_next,
            &bad_pi,
            zeta,
            alpha,
        )
        .expect("tampered pi");
        assert_ne!(tampered_pi, baseline, "public_inputs tamper must change C(zeta)");

        // 4. Reject malformed slice lengths.
        assert_eq!(
            eval_batch_transfer_ood(
                LedgerNetwork::Regtest,
                std::slice::from_ref(&stmt),
                base_degree_bits,
                &trace_local[..WIDTH - 1],
                &trace_next,
                &pi,
                zeta,
                alpha,
            ),
            Err(LedgerError::InvalidStarkProof)
        );
    }
}
