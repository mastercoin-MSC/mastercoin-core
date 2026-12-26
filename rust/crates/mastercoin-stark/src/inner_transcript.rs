//! Phase 2B-2 recursive STARK primitive: exact `DuplexChallenger` Fiat-Shamir
//! transcript replay and out-of-domain `F_{p^5}` constraint + quotient check
//! over a real `P3I3` (`Poseidon2BabyBear<24>`-FRI) inner proof.
//!
//! Proves 100% algebraic parity between our explicit `F_{p^5}` recursive
//! verification equations and Plonky3 `=0.8.0`'s internal `p3_uni_stark::verify`,
//! extracting the exact `(alpha, zeta, recomposed_quotient, commitment_caps)`
//! witness needed by Phase 2B-3's full recursive `AggregateVerifierAir`.

use crate::batch_air::BatchTransferAir;
use crate::config::{Challenge, Val};
use crate::inner_codec::decode_inner_proof;
use crate::inner_config::{inner_verifier_config, InnerConfig};
use crate::inner_stark::build_inner_public_inputs;
use crate::params::{
    private_transfers_activated, EXPECTED_INNER_PROOF_DEGREE_BITS, MAX_INNER_STARK_PROOF_BYTES,
    ZK_DEGREE_BITS_OFFSET,
};
use crate::public_inputs::validate_statement_shape;
use mastercoin_ledger_core::{LedgerError, LedgerNetwork, PrivateTransferStatement};
use p3_air::symbolic::AirLayout;
use p3_air::BaseAir;
use p3_commit::{Pcs, PolynomialSpace};
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};
use p3_uni_stark::{
    get_log_num_quotient_chunks_for_domain, recompose_quotient_from_chunks, verify_constraints,
    StarkGenericConfig, StarkShape, StarkVerifierTranscript,
};

/// Extracted recursive verification witness from one verified `P3I3` inner proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecursiveInnerWitness {
    pub network: LedgerNetwork,
    pub degree_bits: usize,
    pub trace_cap: [Val; 8],
    pub quotient_cap: [Val; 8],
    pub random_cap: [Val; 8],
    pub fri_commit_caps: Vec<[Val; 8]>,
    pub alpha: Challenge,
    pub zeta: Challenge,
    pub recomposed_quotient: Challenge,
    pub num_fri_queries: usize,
}

/// Replay the exact `p3-uni-stark = "=0.8.0"` `DuplexChallenger` transcript over a
/// `P3I3` inner proof, explicitly check the out-of-domain `F_{p^5}` AIR constraint
/// identity `folded_constraints(zeta) / Z_H(zeta) == recomposed_quotient(zeta)` AND
/// the `HidingFriPcs` opening proof, and return the extracted [`RecursiveInnerWitness`].
pub fn extract_and_verify_recursive_witness(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof_bytes: &[u8],
) -> Result<RecursiveInnerWitness, LedgerError> {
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
    let pcs = config.pcs();

    let base_degree_bits = proof.degree_bits - ZK_DEGREE_BITS_OFFSET;
    let base_degree = 1usize << base_degree_bits;
    let ext_degree = 1usize << proof.degree_bits;

    let trace_domain = <<InnerConfig as StarkGenericConfig>::Pcs as Pcs<
        Challenge,
        <InnerConfig as StarkGenericConfig>::Challenger,
    >>::natural_domain_for_degree(pcs, ext_degree);
    let init_trace_domain = <<InnerConfig as StarkGenericConfig>::Pcs as Pcs<
        Challenge,
        <InnerConfig as StarkGenericConfig>::Challenger,
    >>::natural_domain_for_degree(pcs, base_degree);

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

    // Verify full inner proof (FRI + Merkle openings + OOD) via Plonky3 inside panic barrier first
    // so malformed/truncated proofs never unwind across a live transcript driver.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &proof, &pi)
    })) {
        Ok(Ok(())) => {}
        _ => return Err(LedgerError::InvalidStarkProof),
    }

    // Replay exact DuplexChallenger transcript for alpha and zeta.
    let mut challenger = config.initialise_challenger();
    let mut transcript = StarkVerifierTranscript::<
        <InnerConfig as StarkGenericConfig>::Challenger,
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
    // Close the transcript bracket cleanly (PCS opening was already verified above).
    transcript.delegate(|_challenger| ());
    transcript.finish();

    // Recompute quotient(zeta) explicitly in Challenge = F_{p^5}.
    let recomposed_quotient = recompose_quotient_from_chunks::<InnerConfig>(
        &quotient_chunks_domains,
        &proof.opened_values.quotient_chunks,
        zeta,
    );

    // Evaluate periodic columns at `zeta` via exact barycentric formula over the
    // coset/subgroup H = {g_base * w^i : i = 0..N-1} of `init_trace_domain`:
    //   P(zeta) = (Z_H(zeta) / (N * g_base^N)) * sum_{i=0}^{N-1} P(x_i) * x_i / (zeta - x_i).
    let periodic_cols = air.periodic_columns();
    let mut periodic_at_zeta = Vec::with_capacity(periodic_cols.len());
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
    for col in periodic_cols.iter() {
        let mut acc = Challenge::ZERO;
        for (i, &val) in col.iter().enumerate() {
            if val != Val::ZERO {
                acc += weights[i] * Challenge::from(val);
            }
        }
        periodic_at_zeta.push(acc);
    }

    // Cross-check our explicitly extracted `(alpha, zeta, periodic_at_zeta, recomposed_quotient)`
    // against `p3_uni_stark::verify_constraints`!
    let trace_next = proof
        .opened_values
        .trace_next
        .as_deref()
        .ok_or(LedgerError::InvalidStarkProof)?;
    verify_constraints::<InnerConfig, BatchTransferAir, ()>(
        &air,
        &proof.opened_values.trace_local,
        trace_next,
        None,
        None,
        &periodic_at_zeta,
        &pi,
        init_trace_domain,
        zeta,
        alpha,
        recomposed_quotient,
    )
    .map_err(|_| LedgerError::InvalidStarkProof)?;

    let trace_cap = proof.commitments.trace.roots()[0];
    let quotient_cap = proof.commitments.quotient_chunks.roots()[0];
    let random_cap = proof
        .commitments
        .random
        .as_ref()
        .ok_or(LedgerError::InvalidStarkProof)?
        .roots()[0];
    let fri_commit_caps = proof
        .opening_proof
        .1
        .commit_phase_commits
        .iter()
        .map(|c| c.roots()[0])
        .collect();
    let num_fri_queries = proof
        .opening_proof
        .1
        .input_openings
        .first()
        .map(|b| b.opened_values.len())
        .unwrap_or(0);

    // Sanity: Challenge basis extraction works cleanly on extracted challenges.
    let _ = <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(&alpha);

    Ok(RecursiveInnerWitness {
        network,
        degree_bits: proof.degree_bits,
        trace_cap,
        quotient_cap,
        random_cap,
        fri_commit_caps,
        alpha,
        zeta,
        recomposed_quotient,
        num_fri_queries,
    })
}
