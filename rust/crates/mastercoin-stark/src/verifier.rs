//! Slice A verifier skeleton (STARK-PRIVATE-TRANSFER-SPEC §2/§6).
//!
//! The real verifier is Slice B work: `Plonky3 =0.8.0`, `BabyBear` +
//! degree-5 extension field, `Poseidon2BabyBear<24>` in-circuit,
//! `SHA-256` outer FRI commitments, and `HidingFriPcs` over dual
//! `MerkleTreeHidingMmcs` (see `params`). Until then this type is
//! fail-closed — it refuses every proof and every Merkle hash, so no
//! private transfer can land through it. That is the correct parked
//! behaviour while activation sits at `NEVER_ACTIVATED_BLOCK`: Slice A
//! proves the ledger-side refusal paths with mock verifiers, and
//! nothing here can be mistaken for a working proof system.

use mastercoin_ledger_core::{
    LedgerError, LedgerNetwork, PrivateProofVerifier, PrivateTransferStatement, EMPTY_LEAF,
};

/// Fail-closed placeholder for the Slice B Plonky3 verifier.
#[derive(Clone, Copy, Debug, Default)]
pub struct Plonky3PrivateVerifier;

impl PrivateProofVerifier for Plonky3PrivateVerifier {
    fn empty_merkle_root(&self, _network: LedgerNetwork) -> [u8; 32] {
        // Unreachable in practice: `LedgerState` folds the empty tree
        // through `hash_merkle_node` first, which refuses below.
        EMPTY_LEAF
    }

    fn hash_merkle_node(
        &self,
        _network: LedgerNetwork,
        _level: u8,
        _left: &[u8; 32],
        _right: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError> {
        Err(LedgerError::InvalidStarkProof)
    }

    fn verify_private_transfer(
        &self,
        _network: LedgerNetwork,
        _statement: &PrivateTransferStatement,
        _stark_proof: &[u8],
    ) -> Result<(), LedgerError> {
        Err(LedgerError::InvalidStarkProof)
    }
}
