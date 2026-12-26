//! Phase 2B-1: Zero-trust multi-user `Poseidon2-FRI` inner STARK
//! prover, fail-closed single verifier, and multi-core parallel batch
//! verifier (`MCPT` v3 foundation).
//!
//! Security property: Every user runs [`prove_inner_private_transfer`]
//! locally on their own device and transmits ONLY
//! `(PrivateTransferStatement, P3I3 inner_proof)` to competing
//! untrusted L2 batchers/sequencers. Spending keys (`sk`), note salts,
//! amounts, and Merkle paths NEVER leave the user's device.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::batch_air::{
    build_batch_trace, pi_batch_digest, pi_batch_digest_limbs, BatchTransferAir,
};
use crate::config::Val;
use crate::digest::StarkDigest;
use crate::inner_codec::{decode_inner_proof, encode_inner_proof};
use crate::inner_config::{inner_prover_config, inner_verifier_config};
use crate::params::{
    private_transfers_activated, BATCH_PUBLIC_INPUTS_LEN, EXPECTED_INNER_PROOF_DEGREE_BITS,
    MAX_INNER_STARK_PROOF_BYTES, MAX_RECURSIVE_BATCH_TRANSFERS, PROTO_V3_INNER_0,
    PROTO_V3_INNER_1,
};
use crate::public_inputs::validate_statement_shape;
use crate::witness::{statement_for_witness, TransferWitness};
use mastercoin_ledger_core::{
    AccountId, Amount, AssetId, LedgerError, LedgerNetwork, PrivateDeltaMode,
    PrivateTransferStatement, EMPTY_LEAF, MAX_BATCH_ROOTS,
};

/// Build the 22 public inputs for a v3 `Poseidon2-FRI` inner proof
/// (`PROTO_V3_INNER_0/1` domain-separated from both v1 and v2).
pub fn build_inner_public_inputs(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
) -> Result<[u32; BATCH_PUBLIC_INPUTS_LEN], LedgerError> {
    StarkDigest::from_bytes(&statement.merkle_root)?;
    StarkDigest::from_bytes(&statement.nullifiers[0])?;
    StarkDigest::from_bytes(&statement.nullifiers[1])?;
    StarkDigest::from_bytes(&statement.new_commitments[0])?;
    StarkDigest::from_bytes(&statement.new_commitments[1])?;

    let roots = [statement.merkle_root];
    let stmts = [statement.clone()];
    let digest = pi_batch_digest(network, &roots, &stmts);
    let mut pi = [0u32; BATCH_PUBLIC_INPUTS_LEN];
    pi[0] = PROTO_V3_INNER_0;
    pi[1] = PROTO_V3_INNER_1;
    pi[2] = u32::from(network.tag_byte());
    pi[3] = (network.chain_id() >> 16) & 0xFFFF;
    pi[4] = network.chain_id() & 0xFFFF;
    pi[5] = 1;
    pi[6..22].copy_from_slice(&pi_batch_digest_limbs(&digest));
    Ok(pi)
}

/// Client-side zero-trust prover: generates one `Poseidon2-FRI` `P3I3`
/// inner proof for a single 2-in/2-out transfer on the user's device.
/// Secrets (`witness`) never leave this call.
#[allow(clippy::too_many_arguments)]
pub fn prove_inner_private_transfer(
    network: LedgerNetwork,
    asset: AssetId,
    mode: PrivateDeltaMode,
    delta_amount: Amount,
    bound_account: Option<AccountId>,
    merkle_root: [u8; 32],
    witness: &TransferWitness,
) -> Result<(PrivateTransferStatement, Vec<u8>), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    let statement = statement_for_witness(
        network,
        asset,
        mode,
        delta_amount,
        bound_account,
        merkle_root,
        witness,
    )?;
    let pi_u32 = build_inner_public_inputs(network, &statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();
    let stmts = [statement.clone()];
    let wits = [witness.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let trace = build_batch_trace(network, &stmts, &wits)?;
    drop(wits);

    let config = inner_prover_config();
    let proof = p3_uni_stark::prove(&config, &air, trace, &pi)
        .map_err(|_| LedgerError::InvalidStarkProof)?;
    let bytes = encode_inner_proof(&proof)?;
    Ok((statement, bytes))
}

/// Fail-closed verifier for one `P3I3` `Poseidon2-FRI` inner proof.
pub fn verify_inner_private_transfer(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    inner_proof: &[u8],
) -> Result<(), LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if inner_proof.len() > MAX_INNER_STARK_PROOF_BYTES {
        return Err(LedgerError::ProofTooLarge);
    }
    validate_statement_shape(statement)?;
    let pi_u32 = build_inner_public_inputs(network, statement)?;
    let pi: Vec<Val> = pi_u32.iter().map(|&x| Val::new(x)).collect();

    let proof = decode_inner_proof(inner_proof)?;
    if proof.degree_bits != EXPECTED_INNER_PROOF_DEGREE_BITS {
        return Err(LedgerError::InvalidStarkProof);
    }

    let stmts = [statement.clone()];
    let air = BatchTransferAir::new(network, &stmts)?;
    let config = inner_verifier_config();

    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(&config, &air, &proof, &pi)
    })) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_e)) => {
            #[cfg(debug_assertions)]
            eprintln!("verify_inner_private_transfer: Plonky3 verification failed: {:?}", _e);
            Err(LedgerError::InvalidStarkProof)
        }
        Err(_) => {
            #[cfg(debug_assertions)]
            eprintln!("verify_inner_private_transfer: Plonky3 verifier panicked on untrusted proof");
            Err(LedgerError::InvalidStarkProof)
        }
    }
}

/// Verified multi-user inner batch summary produced by an untrusted
/// L2 sequencer/batcher after checking all `N` independent users'
/// `P3I3` proofs (zero witness access; ready for Phase 2B-2 recursive
/// folding into one outer SHA-256-FRI proof).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InnerBatchVerificationReport {
    pub network: LedgerNetwork,
    /// Deduplicated snapshot root table (`1 <= len <= MAX_BATCH_ROOTS`).
    pub unique_roots: Vec<[u8; 32]>,
    pub verified_count: usize,
    /// Canonical `pi_batch_digest` committing to `(network, unique_roots, statements[0..N])`.
    pub batch_digest: [u8; 32],
    pub total_inner_proof_bytes: usize,
}

/// Verify a batch of `1..=256` independent users' `P3I3` inner proofs
/// in parallel across available CPU cores (zero external deps via
/// `std::thread::scope`).
///
/// Runs all cheap structural & uniqueness checks BEFORE spawning
/// threads: Mainnet gate, batch size cap, proof size caps, statement
/// shapes, deduplicated root table cap (`<= 8`), and intra-batch
/// distinct nullifiers & commitments. Fails fast if any inner proof
/// is invalid.
pub fn verify_inner_batch_parallel(
    network: LedgerNetwork,
    items: &[(PrivateTransferStatement, Vec<u8>)],
) -> Result<InnerBatchVerificationReport, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    if items.is_empty() || items.len() > MAX_RECURSIVE_BATCH_TRANSFERS {
        return Err(LedgerError::InvalidPrivateStatement);
    }

    let mut unique_roots: Vec<[u8; 32]> = Vec::new();
    let mut root_set: HashSet<[u8; 32]> = HashSet::new();
    let mut seen_nfs: HashSet<[u8; 32]> = HashSet::with_capacity(items.len() * 2);
    let mut seen_cms: HashSet<[u8; 32]> = HashSet::with_capacity(items.len() * 2);
    let mut statements: Vec<PrivateTransferStatement> = Vec::with_capacity(items.len());
    let mut total_inner_proof_bytes: usize = 0;

    for (stmt, proof_bytes) in items {
        if proof_bytes.len() > MAX_INNER_STARK_PROOF_BYTES {
            return Err(LedgerError::ProofTooLarge);
        }
        validate_statement_shape(stmt)?;
        StarkDigest::from_bytes(&stmt.merkle_root)?;
        if root_set.insert(stmt.merkle_root) {
            if unique_roots.len() >= MAX_BATCH_ROOTS {
                return Err(LedgerError::InvalidPrivateStatement);
            }
            unique_roots.push(stmt.merkle_root);
        }
        for nf in &stmt.nullifiers {
            StarkDigest::from_bytes(nf)?;
            if !seen_nfs.insert(*nf) {
                return Err(LedgerError::DuplicateNullifierInTx);
            }
        }
        for cm in &stmt.new_commitments {
            StarkDigest::from_bytes(cm)?;
            if *cm == EMPTY_LEAF {
                return Err(LedgerError::InvalidNoteCommitment);
            }
            if !seen_cms.insert(*cm) {
                return Err(LedgerError::DuplicateNoteCommitment);
            }
        }
        total_inner_proof_bytes = total_inner_proof_bytes
            .checked_add(proof_bytes.len())
            .ok_or(LedgerError::ProofTooLarge)?;
        statements.push(stmt.clone());
    }

    // Parallel verification across available cores with early abort on first failure.
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(items.len());

    let aborted = AtomicBool::new(false);
    let first_err: std::sync::Mutex<Option<LedgerError>> = std::sync::Mutex::new(None);
    let chunk_size = items.len().div_ceil(threads);

    std::thread::scope(|s| {
        for chunk in items.chunks(chunk_size) {
            let aborted_ref = &aborted;
            let err_ref = &first_err;
            s.spawn(move || {
                for (stmt, proof_bytes) in chunk {
                    if aborted_ref.load(Ordering::Relaxed) {
                        return;
                    }
                    if let Err(e) = verify_inner_private_transfer(network, stmt, proof_bytes) {
                        aborted_ref.store(true, Ordering::Relaxed);
                        if let Ok(mut guard) = err_ref.lock() {
                            if guard.is_none() {
                                *guard = Some(e);
                            }
                        }
                        return;
                    }
                }
            });
        }
    });

    if let Ok(guard) = first_err.lock() {
        if let Some(e) = guard.clone() {
            return Err(e);
        }
    }

    let batch_digest = pi_batch_digest(network, &unique_roots, &statements);
    Ok(InnerBatchVerificationReport {
        network,
        unique_roots,
        verified_count: items.len(),
        batch_digest,
        total_inner_proof_bytes,
    })
}
