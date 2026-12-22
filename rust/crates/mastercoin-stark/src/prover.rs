//! The STARK prover (spec §2). Pipeline: execute the witness into
//! the 128x331 trace, fill the 75 unconstrained rows past
//! `ROW_FINAL` with uniform randomizers (more randomizer rows than
//! evaluations any proof opens per column, so every opened trace
//! evaluation is statistically independent of the witness), commit
//! the LDE trace under a salted SHA-256 Merkle tree, build the
//! constraint quotient, open trace and quotient at 5 out-of-domain
//! points, DEEP-combine, run FRI with 5 folds, grind 16 bits, and
//! answer 34 queries.
//!
//! The seed drives the randomizer rows and hiding salts; it must
//! come from OS entropy in production wallets. Deterministic seeds
//! are used by tests and the rehearsal transcript so runs reproduce
//! byte-for-byte.

use crate::air::{
    build_trace, eval_constraints, PublicCtx, FRI_FOLDS, LDE_SIZE, NUM_OOD_POINTS,
    NUM_QUOTIENT_CHUNKS, ROW_FINAL, TRACE_ROWS, TRACE_WIDTH,
};
use crate::field::BabyBear;
use crate::fri::{
    deep_combine_coeffs, fold_evals, fri_domains, fri_pair_leaf_hash, grind_pow, lde_domain,
    next_ood_point, quotient_leaf_hash, trace_domain, trace_leaf_hash, FRI_NODE_TAG,
    QUOTIENT_NODE_TAG, TRACE_NODE_TAG,
};
use crate::merkle::MerkleTree;
use crate::params::{private_transfers_activated, FRI_NUM_QUERIES};
use crate::poly::{eval, interpolate, lagrange_all, Poly};
use crate::proof::{QueryOpening, StarkProof};
use crate::public_inputs::build_public_inputs;
use crate::rng::StarkRng;
use crate::transcript::Transcript;
use crate::witness::{statement_for_witness, TransferWitness};
use mastercoin_ledger_core::{LedgerError, LedgerNetwork, PrivateTransferStatement};

/// Prove `statement` from `witness`. The statement is re-derived
/// from the witness and must match exactly — proving a statement
/// the witness does not attest is refused before any work.
pub fn prove_private_transfer(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    witness: &TransferWitness,
    seed: [u8; 32],
) -> Result<Vec<u8>, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let derived = statement_for_witness(
        network,
        statement.asset,
        statement.mode,
        statement.delta_amount,
        statement.bound_account,
        statement.merkle_root,
        witness,
    )?;
    if &derived != statement {
        return Err(LedgerError::InvalidStarkProof);
    }
    let proof = prove_inner(network, statement, witness, seed)?;
    let bytes = proof.serialize();
    if bytes.len() > mastercoin_ledger_core::MAX_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    Ok(bytes)
}

fn prove_inner(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    witness: &TransferWitness,
    seed: [u8; 32],
) -> Result<StarkProof, LedgerError> {
    let ctx = PublicCtx::new(network, statement)?;
    let pi = build_public_inputs(network, statement)?;
    let pi_fields: Vec<BabyBear> = pi.iter().map(|w| BabyBear::new(*w)).collect();

    let h = trace_domain();
    let omega = BabyBear::primitive_root_of_unity(TRACE_ROWS);
    let lde = lde_domain();
    let domains = fri_domains();

    // 1. Trace + column polynomials + LDE evaluations. The RNG is
    // seeded before interpolation: rows 53..TRACE_ROWS (75 rows,
    // strictly more than the 2 * NUM_OOD_POINTS + 34 evaluations a
    // proof opens per column) get independent uniform values in
    // every cell, so the interpolated columns hide the witness.
    let mut rng = StarkRng::new(seed);
    let mut rows = build_trace(network, statement, witness);
    for row in rows.iter_mut().skip(ROW_FINAL + 1) {
        for cell in row.iter_mut() {
            *cell = rng.next_field();
        }
    }
    let mut trace_polys: Vec<Poly> = Vec::with_capacity(TRACE_WIDTH);
    for c in 0..TRACE_WIDTH {
        let col: Vec<BabyBear> = rows.iter().map(|r| r[c]).collect();
        trace_polys.push(interpolate(&h, &col));
    }
    // lde_cols[c][j] = column c evaluated at LDE point j.
    let lde_cols: Vec<Vec<BabyBear>> =
        trace_polys.iter().map(|p| lde.iter().map(|x| eval(p, *x)).collect()).collect();
    let lde_row = |j: usize| -> Vec<BabyBear> { lde_cols.iter().map(|col| col[j]).collect() };

    // 2. Hiding commitment to the LDE trace (salts continue the
    // same RNG stream that filled the randomizer rows).
    let salts: Vec<[u8; 16]> = (0..LDE_SIZE).map(|_| rng.next_salt16()).collect();
    let trace_leaves: Vec<[u8; 32]> =
        (0..LDE_SIZE).map(|j| trace_leaf_hash(&lde_row(j), &salts[j])).collect();
    let trace_tree = MerkleTree::build(TRACE_NODE_TAG, trace_leaves);

    let mut t = Transcript::new();
    t.absorb_fields("public-inputs", &pi_fields);
    t.absorb("trace-root", &trace_tree.root());
    let alpha = t.challenge_field();

    // 3. Quotient evaluations on the coset, then chunk coefficients.
    let mut q_evals = Vec::with_capacity(LDE_SIZE);
    for (j, x) in lde.iter().enumerate() {
        let cur = lde_row(j);
        let nxt = lde_row((j + LDE_SIZE / TRACE_ROWS) % LDE_SIZE);
        let lag = lagrange_all(*x, &h);
        let c = eval_constraints(&cur, &nxt, &lag, &ctx, alpha);
        let zh = x.pow(TRACE_ROWS as u64) - BabyBear::ONE;
        q_evals.push(c * zh.inv());
    }
    let q_coeffs = interpolate(&lde, &q_evals);
    let chunk_span = NUM_QUOTIENT_CHUNKS * TRACE_ROWS;
    if q_coeffs[chunk_span..].iter().any(|c| !c.is_zero()) {
        // The degree bound (max constraint degree 1016, quotient
        // 888 < 7*128) is part of the protocol; a violation means the
        // trace or constraint code is broken. Never emit such proof.
        return Err(LedgerError::InvalidStarkProof);
    }
    let chunks: Vec<Poly> = (0..NUM_QUOTIENT_CHUNKS)
        .map(|j| q_coeffs[j * TRACE_ROWS..(j + 1) * TRACE_ROWS].to_vec())
        .collect();
    let q_lde: Vec<Vec<BabyBear>> =
        chunks.iter().map(|p| lde.iter().map(|x| eval(p, *x)).collect()).collect();
    let q_row = |j: usize| -> Vec<BabyBear> { q_lde.iter().map(|col| col[j]).collect() };
    let q_leaves: Vec<[u8; 32]> = (0..LDE_SIZE).map(|j| quotient_leaf_hash(&q_row(j))).collect();
    let q_tree = MerkleTree::build(QUOTIENT_NODE_TAG, q_leaves);
    t.absorb("quotient-root", &q_tree.root());

    // 4. Out-of-domain openings.
    let zs: Vec<BabyBear> = (0..NUM_OOD_POINTS).map(|_| next_ood_point(&mut t)).collect();
    let mut ood_trace: Vec<[Vec<BabyBear>; 2]> = Vec::with_capacity(NUM_OOD_POINTS);
    let mut ood_quotient: Vec<Vec<BabyBear>> = Vec::with_capacity(NUM_OOD_POINTS);
    for z in &zs {
        let at_z: Vec<BabyBear> = trace_polys.iter().map(|p| eval(p, *z)).collect();
        let at_wz: Vec<BabyBear> = trace_polys.iter().map(|p| eval(p, omega * *z)).collect();
        ood_trace.push([at_z, at_wz]);
        ood_quotient.push(chunks.iter().map(|p| eval(p, *z)).collect());
    }
    let flat_ood_trace: Vec<BabyBear> =
        ood_trace.iter().flat_map(|pt| pt.iter().flat_map(|slot| slot.iter().copied())).collect();
    t.absorb_fields("ood-trace", &flat_ood_trace);
    let flat_ood_q: Vec<BabyBear> = ood_quotient.iter().flat_map(|v| v.iter().copied()).collect();
    t.absorb_fields("ood-quotient", &flat_ood_q);
    let beta = t.challenge_field();

    // 5. DEEP combination + FRI.
    let g_coeffs = deep_combine_coeffs(&trace_polys, &chunks, &zs, omega, beta);
    let g_evals: Vec<BabyBear> = domains[0].iter().map(|x| eval(&g_coeffs, *x)).collect();
    let mut fri_evals: Vec<Vec<BabyBear>> = vec![g_evals];
    let mut fri_trees: Vec<MerkleTree> = Vec::with_capacity(FRI_FOLDS);
    let mut fri_roots: Vec<[u8; 32]> = Vec::with_capacity(FRI_FOLDS);
    for layer in 0..FRI_FOLDS {
        let evals = fri_evals.last().expect("layer evals").clone();
        let half = evals.len() / 2;
        let leaves: Vec<[u8; 32]> =
            (0..half).map(|j| fri_pair_leaf_hash(&[evals[j], evals[j + half]])).collect();
        let tree = MerkleTree::build(FRI_NODE_TAG, leaves);
        fri_roots.push(tree.root());
        fri_trees.push(tree);
        t.absorb("fri-root", &fri_roots[layer]);
        let gamma = t.challenge_field();
        let folded = fold_evals(&evals, &domains[layer], gamma);
        fri_evals.push(folded);
    }
    let fri_final = fri_evals.last().expect("final evals").clone();
    t.absorb_fields("fri-final", &fri_final);

    // 6. Grinding, then query indices.
    let pow_nonce = grind_pow(t.state());
    t.absorb("pow-nonce", &pow_nonce.to_be_bytes());
    let indices: Vec<usize> = (0..FRI_NUM_QUERIES).map(|_| t.challenge_index_2048()).collect();

    // 7. Openings.
    let mut queries = Vec::with_capacity(FRI_NUM_QUERIES);
    for idx in indices {
        let mut fri_pairs = Vec::with_capacity(FRI_FOLDS);
        let mut pos = idx;
        for layer in 0..FRI_FOLDS {
            let evals = &fri_evals[layer];
            let half = evals.len() / 2;
            let pair_index = pos % half;
            let pair = [evals[pair_index], evals[pair_index + half]];
            let path = fri_trees[layer].open(pair_index);
            fri_pairs.push((pair, path));
            pos = pair_index;
        }
        queries.push(QueryOpening {
            trace_row: lde_row(idx),
            trace_salt: salts[idx],
            trace_path: trace_tree.open(idx),
            quotient_row: q_row(idx),
            quotient_path: q_tree.open(idx),
            fri_pairs,
        });
    }

    Ok(StarkProof {
        trace_root: trace_tree.root(),
        quotient_root: q_tree.root(),
        ood_trace,
        ood_quotient,
        fri_roots,
        fri_final,
        pow_nonce,
        queries,
    })
}
