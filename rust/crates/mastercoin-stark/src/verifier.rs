//! Plonky3 verifier behind the ledger's `PrivateProofVerifier`
//! hook (spec §3). Fails closed: oversized, truncated, mutated,
//! or wrong-network proofs all map to `InvalidStarkProof` (the
//! ledger checks the size cap first and reports `ProofTooLarge`).

use crate::air::TransferAir;
use crate::config::{verifier_config, StarkProof, Val};
use crate::digest::StarkDigest;
use crate::params::private_transfers_activated;
use crate::poseidon2::{empty_root, hash_merkle_digest};
use crate::public_inputs::build_public_inputs;
use bincode::Options;
use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateProofVerifier, PrivateTransferStatement,
    MAX_STARK_PROOF_BYTES,
};

pub fn verify_stark_proof(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    stark_proof: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if stark_proof.len() > MAX_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    let pi_u32 = build_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    // Cap attacker-controlled allocations before deserializing.
    let proof: StarkProof = bincode::options()
        .with_limit(MAX_STARK_PROOF_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(stark_proof)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let config = verifier_config();
    let air = TransferAir::new();
    p3_uni_stark::verify(&config, &air, &proof, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)
}

/// Drop-in `PrivateProofVerifier` for `LedgerState`.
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
