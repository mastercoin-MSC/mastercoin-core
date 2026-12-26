//! Plonky3 verifier for `BatchTransferAir` (`MCPT` v2, slice 2A-2) and
//! `PrivateBatchVerifier` implementation for [`Plonky3PrivateVerifier`].
//!
//! Fail-closed boundary: validates Mainnet activation gate, proof size
//! cap, batch & root table bounds, canonical field words, statement
//! shape invariants, intra-batch nullifier/commitment uniqueness,
//! exact `degree_bits` pin (`log2(batch_trace_height(N)) + 1`),
//! compact canonical `P3B2` decoding, and wraps `p3_uni_stark::verify`
//! in a panic barrier so untrusted bytes can never unwind across
//! callers or FFI.

use std::collections::HashSet;

use crate::batch_air::{build_batch_public_inputs, BatchTransferAir};
use crate::batch_codec::decode_batch_proof;
use crate::config::{batch_verifier_config, Val};
use crate::digest::StarkDigest;
use crate::params::{expected_batch_proof_degree_bits, private_transfers_activated};
use crate::public_inputs::validate_statement_shape;
use crate::verifier::Plonky3PrivateVerifier;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateBatchVerifier, PrivateTransferStatement, EMPTY_LEAF,
    MAX_BATCH_ROOTS, MAX_BATCH_TRANSFERS, MAX_STARK_BATCH_PROOF_BYTES,
};

/// Verify a `BatchTransferAir` (`MCPT` v2) compact canonical `P3B2`
/// proof attesting `statements` (in exact wire order) against the
/// snapshot `roots` table on `network`.
pub fn verify_batch_stark_proof(
    network: LedgerNetwork,
    roots: &[[u8; 32]],
    statements: &[PrivateTransferStatement],
    stark_proof: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if stark_proof.len() > MAX_STARK_BATCH_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    if statements.is_empty() || statements.len() > MAX_BATCH_TRANSFERS {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    if roots.is_empty() || roots.len() > MAX_BATCH_ROOTS {
        return Err(LedgerError::InvalidPrivateStatement);
    }

    let expected_degree_bits = expected_batch_proof_degree_bits(statements.len())
        .ok_or(LedgerError::InvalidPrivateStatement)?;

    // Canonical pairwise-distinct snapshot roots.
    let mut root_set = HashSet::with_capacity(roots.len());
    for r in roots {
        StarkDigest::from_bytes(r)?;
        if !root_set.insert(*r) {
            return Err(LedgerError::InvalidPrivateStatement);
        }
    }

    // Per-statement shape invariants & intra-batch uniqueness before
    // decoding or touching Plonky3.
    let mut seen_nfs = HashSet::with_capacity(statements.len() * 2);
    let mut seen_cms = HashSet::with_capacity(statements.len() * 2);
    for stmt in statements {
        validate_statement_shape(stmt)?;
        if !root_set.contains(&stmt.merkle_root) {
            return Err(LedgerError::UnknownMerkleRoot);
        }
        for nf in &stmt.nullifiers {
            if !seen_nfs.insert(*nf) {
                return Err(LedgerError::DuplicateNullifierInTx);
            }
        }
        for cm in &stmt.new_commitments {
            if *cm == EMPTY_LEAF {
                return Err(LedgerError::InvalidNoteCommitment);
            }
            if !seen_cms.insert(*cm) {
                return Err(LedgerError::DuplicateNoteCommitment);
            }
        }
    }

    let pi_u32 = build_batch_public_inputs(network, roots, statements)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();

    let proof = decode_batch_proof(stark_proof)?;
    if proof.degree_bits != expected_degree_bits {
        return Err(LedgerError::InvalidStarkProof);
    }

    let air = BatchTransferAir::new(network, statements)?;
    let config = batch_verifier_config();

    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &proof, &pi)
    })) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_e)) => {
            #[cfg(debug_assertions)]
            eprintln!("verify_batch_stark_proof: Plonky3 verification failed: {:?}", _e);
            Err(LedgerError::InvalidStarkProof)
        }
        Err(_) => {
            #[cfg(debug_assertions)]
            eprintln!("verify_batch_stark_proof: Plonky3 verifier panicked on untrusted proof");
            Err(LedgerError::InvalidStarkProof)
        }
    }
}

impl PrivateBatchVerifier for Plonky3PrivateVerifier {
    fn verify_private_batch(
        &self,
        network: LedgerNetwork,
        roots: &[[u8; 32]],
        statements: &[PrivateTransferStatement],
        stark_proof: &[u8],
    ) -> Result<(), LedgerError> {
        verify_batch_stark_proof(network, roots, statements, stark_proof)
    }
}
