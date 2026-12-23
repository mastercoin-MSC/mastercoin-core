//! The exact 69-element public-input layout of the unified 2-in/2-out
//! AIR (STARK-PRIVATE-TRANSFER-SPEC §2.1). Elements are canonical
//! BabyBear words held in `u32`; Slice B feeds this array verbatim to
//! the Plonky3 verifier, so the layout is frozen here in Slice A.

use crate::digest::{split_u32_be, split_u64_be, StarkDigest};
use crate::params::{PROTO_0, PROTO_1, PUBLIC_INPUTS_LEN};
use mastercoin_ledger_core::{
    AccountId, LedgerError, LedgerNetwork, PrivateDeltaMode, PrivateTransferStatement,
    EMPTY_LEAF,
};

/// The §2.1 statement invariants that are statements about the
/// public inputs themselves, checked with the ledger's exact
/// error variants (`state.rs`, `witness::statement_for_witness`):
/// `Transfer` carries `delta_amount == 0` and no bound account;
/// `Shield`/`Unshield` carry a bound account and a non-zero
/// delta; the two nullifiers differ; the two output commitments
/// differ and neither is the empty leaf.
///
/// `verify_stark_proof` runs this before any proof work (Gemini
/// red-team B-3 on PR #757). It cannot live in the AIR alone:
/// "differs from" and "is non-zero" are inequalities a
/// polynomial identity cannot express without extra inverse
/// witnesses, and in `Transfer` mode the AIR multiplies the
/// delta limbs by zero, so without this check a raw prover
/// could obtain a verifying proof for a §2.1-invalid statement
/// and any direct caller of the verifier would accept it. The
/// AIR additionally pins the `Transfer` equalities
/// (`delta == 0`, `account_binding == 0`, `mode in {0,1,2}`)
/// algebraically as defence in depth (`air.rs`).
pub fn validate_statement_shape(
    statement: &PrivateTransferStatement,
) -> Result<(), LedgerError> {
    match statement.mode {
        PrivateDeltaMode::Transfer => {
            if statement.delta_amount != 0 || statement.bound_account.is_some() {
                return Err(LedgerError::InvalidPrivateStatement);
            }
        }
        PrivateDeltaMode::Shield | PrivateDeltaMode::Unshield => {
            if statement.bound_account.is_none() {
                return Err(LedgerError::InvalidPrivateStatement);
            }
            if statement.delta_amount == 0 {
                return Err(LedgerError::ZeroAmount);
            }
        }
    }
    if statement.nullifiers[0] == statement.nullifiers[1] {
        return Err(LedgerError::DuplicateNullifierInTx);
    }
    if statement.new_commitments[0] == EMPTY_LEAF
        || statement.new_commitments[1] == EMPTY_LEAF
    {
        return Err(LedgerError::InvalidNoteCommitment);
    }
    if statement.new_commitments[0] == statement.new_commitments[1] {
        return Err(LedgerError::DuplicateNoteCommitment);
    }
    Ok(())
}

/// Raw 33-byte `AccountId` (+1 zero pad byte) as 17 big-endian `u16`
/// limbs; all zero when unbound (`Transfer` mode). Binding the raw
/// account inside the public inputs is what stops a relay from
/// substituting the destination of an unshield (§1.3, attack #9).
pub fn account_binding_limbs(account: Option<&AccountId>) -> [u32; 17] {
    let mut padded = [0u8; 34];
    if let Some(a) = account {
        padded[..33].copy_from_slice(a);
    }
    let mut out = [0u32; 17];
    for i in 0..17 {
        out[i] = u32::from(padded[i * 2]) << 8 | u32::from(padded[i * 2 + 1]);
    }
    out
}

/// Build the 69 public inputs for `statement` on `network`. Every
/// digest is canonicalized through `StarkDigest`, so a non-canonical
/// (aliased) digest refuses here with `NonCanonicalFieldEncoding`
/// before any proof is checked.
pub fn build_public_inputs(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
) -> Result<[u32; PUBLIC_INPUTS_LEN], LedgerError> {
    let mut pi = [0u32; PUBLIC_INPUTS_LEN];
    pi[0] = PROTO_0;
    pi[1] = PROTO_1;
    pi[2] = u32::from(network.tag_byte());
    pi[3..5].copy_from_slice(&split_u32_be(network.chain_id()));
    pi[5..7].copy_from_slice(&split_u32_be(statement.asset));
    pi[7] = u32::from(statement.mode.tag_byte());
    pi[8..12].copy_from_slice(&split_u64_be(statement.delta_amount));
    pi[12..29].copy_from_slice(&account_binding_limbs(statement.bound_account.as_ref()));
    pi[29..37].copy_from_slice(&StarkDigest::from_bytes(&statement.merkle_root)?.0);
    pi[37..45].copy_from_slice(&StarkDigest::from_bytes(&statement.nullifiers[0])?.0);
    pi[45..53].copy_from_slice(&StarkDigest::from_bytes(&statement.nullifiers[1])?.0);
    pi[53..61].copy_from_slice(&StarkDigest::from_bytes(&statement.new_commitments[0])?.0);
    pi[61..69].copy_from_slice(&StarkDigest::from_bytes(&statement.new_commitments[1])?.0);
    Ok(pi)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_ledger_core::PrivateDeltaMode;

    fn digest_bytes(seed: u32) -> [u8; 32] {
        let mut words = [0u32; 8];
        for i in 0..8 {
            words[i] = seed + i as u32 + 1;
        }
        StarkDigest(words).to_bytes()
    }

    fn statement() -> PrivateTransferStatement {
        PrivateTransferStatement {
            asset: 0x0001_0002,
            mode: PrivateDeltaMode::Unshield,
            delta_amount: 0x0001_0002_0003_0004,
            bound_account: Some([0x02; 33]),
            merkle_root: digest_bytes(10),
            nullifiers: [digest_bytes(20), digest_bytes(30)],
            new_commitments: [digest_bytes(40), digest_bytes(50)],
        }
    }

    #[test]
    fn public_input_layout_is_frozen() {
        let pi = build_public_inputs(LedgerNetwork::Signet, &statement()).expect("build");
        assert_eq!(pi.len(), 69);
        assert_eq!((pi[0], pi[1]), (PROTO_0, PROTO_1));
        assert_eq!(pi[2], 0x02, "signet tag byte");
        assert_eq!((pi[3], pi[4]), (0x4D53, 0x4302), "signet chain_id limbs");
        assert_eq!((pi[5], pi[6]), (1, 2), "asset limbs");
        assert_eq!(pi[7], 2, "unshield mode");
        assert_eq!(&pi[8..12], &[1, 2, 3, 4], "delta limbs");
        // 0x02-filled account: first limb 0x0202, last limb 0x0200 (pad).
        assert_eq!(pi[12], 0x0202);
        assert_eq!(pi[28], 0x0200);
        assert_eq!(pi[29], 11, "merkle root word 0");
        assert_eq!(pi[37], 21, "nullifier_0 word 0");
        assert_eq!(pi[45], 31, "nullifier_1 word 0");
        assert_eq!(pi[53], 41, "commitment_0 word 0");
        assert_eq!(pi[68], 58, "commitment_1 word 7");
    }

    #[test]
    fn unbound_account_is_all_zero_limbs() {
        assert_eq!(account_binding_limbs(None), [0; 17]);
    }
}
