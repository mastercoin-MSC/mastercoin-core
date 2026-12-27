//! Plonky3 verifier behind the ledger's `PrivateProofVerifier`
//! hook (spec §3). Fails closed: oversized, truncated, mutated,
//! or wrong-network proofs all map to `InvalidStarkProof` (the
//! ledger checks the size cap first and reports `ProofTooLarge`).

use crate::air::TransferAir;
use crate::config::{verifier_config, StarkProof, Val};
use crate::digest::StarkDigest;
use crate::params::{private_transfers_activated, EXPECTED_PROOF_DEGREE_BITS};
use crate::poseidon2::{empty_root, hash_merkle_digest, hash_note};
use crate::public_inputs::{build_public_inputs, validate_statement_shape};
use bincode::Options;
use mastercoin_ledger_core::{
    AssetId, LedgerError, LedgerNetwork, PrivateProofVerifier, PrivateTransferStatement,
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
    // §2.1 statement invariants first (Gemini red-team B-3, PR
    // #757): this standalone verifier is a public API, so it may
    // not outsource statement validity to `LedgerState`. A proof
    // honestly generated for a shape-invalid statement (e.g.
    // `Transfer` with a non-zero delta, which the AIR's
    // conservation block multiplies by zero) must refuse here,
    // with the ledger's exact error variant.
    validate_statement_shape(statement)?;
    let pi_u32 = build_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    // Cap attacker-controlled allocations before deserializing.
    // Encoding must match the prover exactly: bincode 1.3's bare
    // `serialize`/`deserialize` use fixint encoding, while
    // `options()` defaults to varint, and the two cannot read each
    // other's output. The prover (prover.rs) and proof_inspect.rs
    // use the fixint form, so pin it here too.
    let proof: StarkProof = bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_STARK_PROOF_BYTES as u64)
        .reject_trailing_bytes()
        .deserialize(stark_proof)
        .map_err(|_e| {
            #[cfg(debug_assertions)]
            eprintln!("verify_stark_proof: proof deserialization failed: {}", _e);
            LedgerError::InvalidStarkProof
        })?;
    // Trace-height pin (Gemini red-team B-2, PR #757 Round 9;
    // value corrected in Round 10): reject any proof whose
    // extended degree is not `EXPECTED_PROOF_DEGREE_BITS` (8 =
    // log2(128) + is_zk under HidingFriPcs, i.e. base trace
    // height 128) before Plonky3 sees it, so a shorter-trace
    // forgery (rows whose limb range checks, Merkle folds, or
    // output commitments never execute; a 64-row proof carries
    // 7) cannot ride on PCS parameter coincidences. The AIR
    // enforces the same pin algebraically via its
    // `when_last_row` step constraint.
    if proof.degree_bits != EXPECTED_PROOF_DEGREE_BITS {
        return Err(LedgerError::InvalidStarkProof);
    }
    let config = verifier_config();
    let air = TransferAir::new();
    // Defense-in-depth panic barrier: `verify_stark_proof` is a public
    // consensus verification boundary (including C++ FFI callers). Any
    // unexpected panic inside external pre-1.0 Plonky3 verification on
    // malformed proof shapes must fail closed as `InvalidStarkProof`,
    // never abort or unwind across callers.
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &proof, &pi)
    })) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_e)) => {
            #[cfg(debug_assertions)]
            eprintln!("verify_stark_proof: Plonky3 verification failed: {:?}", _e);
            Err(LedgerError::InvalidStarkProof)
        }
        Err(_) => {
            #[cfg(debug_assertions)]
            eprintln!("verify_stark_proof: Plonky3 verifier panicked on untrusted proof");
            Err(LedgerError::InvalidStarkProof)
        }
    }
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

    fn terminal_drain_zero_commitment(
        &self,
        network: LedgerNetwork,
        asset: AssetId,
        nullifier: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError> {
        let salt = StarkDigest::from_bytes(nullifier)?;
        Ok(hash_note(network, asset, 0, &StarkDigest::zero(), &salt).to_bytes())
    }
}
