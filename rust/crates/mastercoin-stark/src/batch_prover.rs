//! Plonky3 prover for `BatchTransferAir` (`MCPT` v2, slice 2A-2).
//!
//! Security policy (STARK-BATCHING-DESIGN §0 & §6): Option A
//! (`BatchTransferAir`) is strictly for **self-owned batches** where
//! the prover already holds every spending key in the batch (wallet
//! multi-send, payroll, exchange/merchant withdrawals, note
//! consolidation). Users must NEVER send spending keys (`sk`) or
//! private witnesses to third-party batchers.

use std::collections::HashSet;

use crate::batch_air::{build_batch_public_inputs, build_batch_trace, BatchTransferAir};
use crate::batch_codec::encode_batch_proof;
use crate::config::{batch_prover_config, Val};
use crate::digest::StarkDigest;
use crate::params::private_transfers_activated;
use crate::witness::{statement_for_witness, TransferWitness};
use mastercoin_ledger_core::{
    AccountId, Amount, AssetId, LedgerError, LedgerNetwork, PrivateDeltaMode,
    PrivateTransferStatement, EMPTY_LEAF, MAX_BATCH_ROOTS, MAX_BATCH_TRANSFERS,
};

/// One transfer item supplied to [`prove_private_batch`].
#[derive(Clone, Debug)]
pub struct BatchTransferInput {
    pub asset: AssetId,
    pub mode: PrivateDeltaMode,
    pub delta_amount: Amount,
    pub bound_account: Option<AccountId>,
    pub merkle_root: [u8; 32],
    pub witness: TransferWitness,
}

/// Prove a self-owned batch of `N` transfers (`1 <= N <= 100`) under
/// snapshot `roots` (`1 <= R <= 8`) with `BatchTransferAir`, returning
/// the derived public statements (in wire order) and the compact
/// canonical `P3B2` proof bytes.
///
/// Refuses Mainnet, empty/oversized batches, non-canonical or duplicate
/// roots, snapshot-root mismatches, inconsistent witnesses, or
/// intra-batch duplicate nullifiers/commitments before doing proving
/// work.
pub fn prove_private_batch(
    network: LedgerNetwork,
    roots: &[[u8; 32]],
    items: &[BatchTransferInput],
) -> Result<(Vec<PrivateTransferStatement>, Vec<u8>), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if items.is_empty() || items.len() > MAX_BATCH_TRANSFERS {
        return Err(LedgerError::InvalidPrivateStatement);
    }
    if roots.is_empty() || roots.len() > MAX_BATCH_ROOTS {
        return Err(LedgerError::InvalidPrivateStatement);
    }

    // Validate canonical pairwise-distinct snapshot roots.
    let mut root_set = HashSet::with_capacity(roots.len());
    for r in roots {
        StarkDigest::from_bytes(r)?;
        if !root_set.insert(*r) {
            return Err(LedgerError::InvalidPrivateStatement);
        }
    }

    // Derive and validate every statement, checking snapshot-root
    // membership and intra-batch nullifier/commitment uniqueness.
    let mut statements = Vec::with_capacity(items.len());
    let mut witnesses = Vec::with_capacity(items.len());
    let mut seen_nfs = HashSet::with_capacity(items.len() * 2);
    let mut seen_cms = HashSet::with_capacity(items.len() * 2);

    for item in items {
        if !root_set.contains(&item.merkle_root) {
            return Err(LedgerError::UnknownMerkleRoot);
        }
        let stmt = statement_for_witness(
            network,
            item.asset,
            item.mode,
            item.delta_amount,
            item.bound_account,
            item.merkle_root,
            &item.witness,
        )?;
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
        statements.push(stmt);
        witnesses.push(item.witness.clone());
    }

    let pi_u32 = build_batch_public_inputs(network, roots, &statements)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let air = BatchTransferAir::new(network, &statements)?;
    let trace = build_batch_trace(network, &statements, &witnesses)?;
    // Drop cloned witnesses immediately (triggers Drop zeroization on sk/salts).
    drop(witnesses);

    let config = batch_prover_config();
    let proof = p3_uni_stark::prove(&config, &air, trace, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let bytes = encode_batch_proof(&proof)?;
    Ok((statements, bytes))
}
