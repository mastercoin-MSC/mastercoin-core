//! The STARK verifier and the ledger `PrivateProofVerifier` impl.
//!
//! Slice B replaces the Slice A fail-closed skeleton with the real
//! verifier: it re-derives the 69 public inputs from the statement
//! (refusing non-canonical digests before any proof work), replays
//! the Fiat-Shamir transcript, checks the constraint identity at 5
//! out-of-domain points, checks the FRI final polynomial's degree
//! after 5 folds,
//! verifies the 16-bit grinding, and opens 34 DEEP/FRI queries
//! against the commitments. Only a proof produced from a satisfying
//! witness for exactly this statement on exactly this network can
//! pass; there is no test/mock acceptance path.
//!
//! Mainnet is refused outright (Slice B gate, #751): activation
//! stays parked behind #306 and the Slice C audit.

use crate::air::{
    eval_constraints, PublicCtx, FRI_FOLDS, NUM_OOD_POINTS, TRACE_ROWS,
};
use crate::digest::StarkDigest;
use crate::field::BabyBear;
use crate::fri::{
    deep_eval_at, fold_pair, fri_domains, fri_pair_leaf_hash, next_ood_point, pow_ok,
    quotient_leaf_hash, trace_leaf_hash, FRI_NODE_TAG, QUOTIENT_NODE_TAG, TRACE_NODE_TAG,
};
use crate::merkle::verify_path;
use crate::params::{private_transfers_activated, FRI_NUM_QUERIES};
use crate::poly::{eval, interpolate, lagrange_all};
use crate::poseidon2::{empty_root, hash_merkle_digest};
use crate::proof::StarkProof;
use crate::public_inputs::build_public_inputs;
use crate::transcript::Transcript;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateProofVerifier, PrivateTransferStatement, NOTE_TREE_DEPTH,
};

const ERR: LedgerError = LedgerError::InvalidStarkProof;

/// Verify raw proof bytes for exactly `statement` on `network`.
pub fn verify_stark_proof(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    proof_bytes: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(ERR);
    }
    if proof_bytes.len() > mastercoin_ledger_core::MAX_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let proof = StarkProof::parse(proof_bytes)?;
    let ctx = PublicCtx::new(network, statement)?;
    let pi = build_public_inputs(network, statement)?;
    let pi_fields: Vec<BabyBear> = pi.iter().map(|w| BabyBear::new(*w)).collect();

    let h = BabyBear::subgroup(TRACE_ROWS);
    let omega = BabyBear::primitive_root_of_unity(TRACE_ROWS);
    let domains = fri_domains();

    let mut t = Transcript::new();
    t.absorb_fields("public-inputs", &pi_fields);
    t.absorb("trace-root", &proof.trace_root);
    let alpha = t.challenge_field();
    t.absorb("quotient-root", &proof.quotient_root);
    let zs: Vec<BabyBear> = (0..NUM_OOD_POINTS).map(|_| next_ood_point(&mut t)).collect();

    // Constraint identity at every OOD point: C(z) == Z_H(z) * Q(z).
    for (i, z) in zs.iter().enumerate() {
        let lag = lagrange_all(*z, &h);
        let c = eval_constraints(&proof.ood_trace[i][0], &proof.ood_trace[i][1], &lag, &ctx, alpha);
        let mut qz = BabyBear::ZERO;
        let mut z_pow = BabyBear::ONE;
        let z_rows = z.pow(TRACE_ROWS as u64);
        for chunk_val in &proof.ood_quotient[i] {
            qz = qz + z_pow * *chunk_val;
            z_pow = z_pow * z_rows;
        }
        if c != (z_rows - BabyBear::ONE) * qz {
            return Err(ERR);
        }
    }

    let flat_ood_trace: Vec<BabyBear> =
        proof.ood_trace.iter().flat_map(|pt| pt.iter().flat_map(|slot| slot.iter().copied())).collect();
    t.absorb_fields("ood-trace", &flat_ood_trace);
    let flat_ood_q: Vec<BabyBear> =
        proof.ood_quotient.iter().flat_map(|v| v.iter().copied()).collect();
    t.absorb_fields("ood-quotient", &flat_ood_q);
    let beta = t.challenge_field();

    // FRI layer challenges, transcript-identical to the prover.
    let mut gammas = Vec::with_capacity(FRI_FOLDS);
    for root in &proof.fri_roots {
        t.absorb("fri-root", root);
        gammas.push(t.challenge_field());
    }
    t.absorb_fields("fri-final", &proof.fri_final);

    // The final FRI evaluations must lie on a polynomial of degree < 4.
    let final_coeffs = interpolate(&domains[FRI_FOLDS], &proof.fri_final);
    if final_coeffs.len() > 4 && final_coeffs[4..].iter().any(|c| !c.is_zero()) {
        return Err(ERR);
    }

    if !pow_ok(t.state(), proof.pow_nonce) {
        return Err(ERR);
    }
    t.absorb("pow-nonce", &proof.pow_nonce.to_be_bytes());
    let indices: Vec<usize> = (0..FRI_NUM_QUERIES).map(|_| t.challenge_index_2048()).collect();

    for (qi, idx) in indices.iter().enumerate() {
        let q = &proof.queries[qi];
        let x = domains[0][*idx];

        let leaf = trace_leaf_hash(&q.trace_row, &q.trace_salt);
        if !verify_path(TRACE_NODE_TAG, &proof.trace_root, &leaf, *idx, &q.trace_path) {
            return Err(ERR);
        }
        let qleaf = quotient_leaf_hash(&q.quotient_row);
        if !verify_path(QUOTIENT_NODE_TAG, &proof.quotient_root, &qleaf, *idx, &q.quotient_path) {
            return Err(ERR);
        }

        let mut expected = deep_eval_at(
            x,
            &q.trace_row,
            &q.quotient_row,
            &proof.ood_trace,
            &proof.ood_quotient,
            &zs,
            omega,
            beta,
        );
        let mut pos = *idx;
        for layer in 0..FRI_FOLDS {
            let (pair, path) = &q.fri_pairs[layer];
            let half = domains[layer].len() / 2;
            let pair_index = pos % half;
            let leaf = fri_pair_leaf_hash(pair);
            if !verify_path(FRI_NODE_TAG, &proof.fri_roots[layer], &leaf, pair_index, path) {
                return Err(ERR);
            }
            let value = if pos < half { pair[0] } else { pair[1] };
            if value != expected {
                return Err(ERR);
            }
            expected = fold_pair(pair[0], pair[1], domains[layer][pair_index], gammas[layer]);
            pos = pair_index;
        }
        if expected != proof.fri_final[pos] {
            return Err(ERR);
        }
    }

    // The OOD openings were only bound through DEEP terms whose
    // denominators could vanish if a query point equalled an OOD
    // point; `next_ood_point` excludes the whole LDE coset, so this
    // final `eval` use is only to keep the polynomial helper shared.
    let _ = eval(&final_coeffs, zs[0]);
    Ok(())
}

/// The production private-transfer verifier for `mastercoin-ledger-core`.
///
/// The name is kept from Slice A (the spec pins the Plonky3 backend
/// choice); this Slice B implementation is a from-scratch `std`-only
/// STARK honoring the spec's AIR, domains, and security parameters,
/// because the workspace builds with zero external crates (see
/// `poseidon2` module docs). The `PrivateProofVerifier` boundary is
/// unchanged, so the backend can be swapped without touching the
/// ledger.
#[derive(Clone, Copy, Debug, Default)]
pub struct Plonky3PrivateVerifier;

impl PrivateProofVerifier for Plonky3PrivateVerifier {
    fn empty_merkle_root(&self, network: LedgerNetwork) -> [u8; 32] {
        empty_root(network).to_bytes()
    }

    fn hash_merkle_node(
        &self,
        network: LedgerNetwork,
        level: u8,
        left: &[u8; 32],
        right: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError> {
        if (level as usize) >= NOTE_TREE_DEPTH {
            return Err(LedgerError::InvalidStarkProof);
        }
        let l = StarkDigest::from_bytes(left)?;
        let r = StarkDigest::from_bytes(right)?;
        Ok(hash_merkle_digest(network, level, &l, &r).to_bytes())
    }

    fn verify_private_transfer(
        &self,
        network: LedgerNetwork,
        statement: &PrivateTransferStatement,
        stark_proof: &[u8],
    ) -> Result<(), LedgerError> {
        verify_stark_proof(network, statement, stark_proof)
    }
}
