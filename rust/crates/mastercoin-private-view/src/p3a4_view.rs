//! Zero-trust `P3A4` folded batch verification and binary statement Merkle
//! inclusion proofs for `mastercoin-private-view` (refs `#1151`).
//!
//! This module lets a light wallet verify a compact `P3A4` outer STARK proof
//! against `(network, statements)` with **zero** raw `inner_proofs` on the wire
//! and **zero** calls to `p3_uni_stark::verify` on any inner proof, and prove
//! that an owned note opens into a commitment contained inside a verified
//! statement leaf under `statements_merkle_root`.

use mastercoin_ledger_core::{LedgerNetwork, PrivateTransferStatement, BABY_BEAR_P};
use mastercoin_stark::config::Val;
use mastercoin_stark::fold_tree::MAX_P3A4_STATEMENTS_TREE_LEAVES;
use mastercoin_stark::{
    build_p3a4_public_inputs, compute_statements_merkle_root, decode_p3a4_proof,
    empty_statement_node, expected_p3a4_degree_bits, fold_statement_pair, statement_digest,
    verify_p3a4_folded_batch, INNER_VERIFIER_WIDTH, MAX_P3A4_DIRECT_LEAVES, MAX_P3A4_PROOF_BYTES,
};

use crate::{note_commitment, PrivateNote, PrivateViewState, VResult};

/// Inclusion proof for a single `PrivateTransferStatement` leaf inside a
/// binary `Poseidon2BabyBear<24>` statement Merkle tree (`1 <= batch_count <= 4096`).
///
/// All digests are stored as canonical BabyBear `u32` words (`< BABY_BEAR_P`)
/// matching `mastercoin_stark::fold_tree::compute_statements_merkle_root`
/// bit-for-bit. Odd trailing nodes are padded with `empty_statement_node()`
/// (domain-separated sentinel) to eliminate duplicate-leaf ambiguity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementMerkleProof {
    pub leaf_index: usize,
    pub leaf_digest: [u32; 8],
    pub siblings: Vec<[u32; 8]>,
    pub batch_count: usize,
}

/// Verified summary of a compact `P3A4` folded batch proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct P3a4ViewBatchSummary {
    pub batch_count: usize,
    pub statements_merkle_root: [u32; 8],
    pub proof_bytes_len: usize,
    pub nullifiers: Vec<[u8; 32]>,
    pub output_commitments: Vec<[u8; 32]>,
}

/// Verified ownership and statement-level inclusion of a received note in an
/// audited `P3A4` batch. Note that this proves batch inclusion and ownership
/// only; spent status must still be checked via canonical WAL nullifier sync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedNoteMembership {
    pub output_slot: usize,
    pub commitment: [u8; 32],
    pub batch_count: usize,
    pub leaf_index: usize,
    pub statements_merkle_root: [u32; 8],
}

/// Convert a `[Val; 8]` digest to canonical `[u32; 8]` BabyBear words without
/// pulling `p3-field` directly into `mastercoin-private-view`.
pub(crate) fn val_digest_to_words(digest: &[Val; 8]) -> VResult<[u32; 8]> {
    let pi = build_p3a4_public_inputs(LedgerNetwork::Signet, 1, digest)
        .map_err(|e| format!("failed to canonicalize P3A4 digest: {e:?}"))?;
    let mut words = [0u32; 8];
    words.copy_from_slice(&pi[4..12]);
    Ok(words)
}

/// Convert canonical `[u32; 8]` words to `[Val; 8]`, rejecting any word
/// `>= BABY_BEAR_P` (fail-closed anti-aliasing: never reduce mod `p`).
pub(crate) fn words_to_val_digest(words: &[u32; 8], label: &str) -> VResult<[Val; 8]> {
    for (i, &w) in words.iter().enumerate() {
        if w >= BABY_BEAR_P {
            return Err(format!(
                "non-canonical BabyBear word in {label}[{i}]: {w} >= {BABY_BEAR_P}"
            ));
        }
    }
    Ok(core::array::from_fn(|i| Val::new(words[i])))
}

fn ensure_supported_view_network(network: LedgerNetwork) -> VResult<()> {
    if matches!(network, LedgerNetwork::Mainnet) {
        return Err("mainnet refused: PRIVATE_TRANSFER is off on mainnet".into());
    }
    if !matches!(
        network,
        LedgerNetwork::Signet | LedgerNetwork::Regtest | LedgerNetwork::Testnet
    ) {
        return Err("unsupported private-view network".into());
    }
    Ok(())
}

fn expected_tree_depth(batch_count: usize) -> usize {
    batch_count.next_power_of_two().trailing_zeros() as usize
}

/// Build a binary `Poseidon2BabyBear<24>` inclusion proof for
/// `statements[leaf_index]`, matching `compute_statements_merkle_root`
/// bit-for-bit (`N = 1` produces zero siblings).
pub fn build_statement_inclusion_proof(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    leaf_index: usize,
) -> VResult<StatementMerkleProof> {
    if statements.is_empty() || statements.len() > MAX_P3A4_STATEMENTS_TREE_LEAVES {
        return Err(format!(
            "statement batch count must be in 1..={MAX_P3A4_STATEMENTS_TREE_LEAVES}, got {}",
            statements.len()
        ));
    }
    if leaf_index >= statements.len() {
        return Err(format!(
            "leaf_index {leaf_index} out of range for batch_count {}",
            statements.len()
        ));
    }

    let mut level = Vec::with_capacity(statements.len());
    for (i, stmt) in statements.iter().enumerate() {
        let digest = statement_digest(network, stmt)
            .map_err(|e| format!("invalid statement at index {i}: {e:?}"))?;
        level.push(digest);
    }

    let leaf_digest = val_digest_to_words(&level[leaf_index])?;
    if level.len() == 1 {
        return Ok(StatementMerkleProof {
            leaf_index,
            leaf_digest,
            siblings: Vec::new(),
            batch_count: 1,
        });
    }

    let empty = empty_statement_node();
    let depth = expected_tree_depth(level.len());
    let mut siblings = Vec::with_capacity(depth);
    let mut idx = leaf_index;

    while level.len() > 1 {
        let sib_idx = idx ^ 1;
        let sib = if sib_idx < level.len() {
            level[sib_idx]
        } else {
            empty
        };
        siblings.push(val_digest_to_words(&sib)?);

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0usize;
        while i < level.len() {
            let left = &level[i];
            let right = if i + 1 < level.len() {
                &level[i + 1]
            } else {
                &empty
            };
            next.push(fold_statement_pair(left, right));
            i += 2;
        }
        level = next;
        idx >>= 1;
    }

    debug_assert_eq!(siblings.len(), depth);
    Ok(StatementMerkleProof {
        leaf_index,
        leaf_digest,
        siblings,
        batch_count: statements.len(),
    })
}

/// Fail-closed verifier for a `StatementMerkleProof` against `expected_root`.
pub fn verify_statement_inclusion_proof(
    network: LedgerNetwork,
    statement: &PrivateTransferStatement,
    proof: &StatementMerkleProof,
    expected_root: &[u32; 8],
) -> VResult<()> {
    if proof.batch_count == 0 || proof.batch_count > MAX_P3A4_STATEMENTS_TREE_LEAVES {
        return Err(format!(
            "proof batch_count must be in 1..={MAX_P3A4_STATEMENTS_TREE_LEAVES}, got {}",
            proof.batch_count
        ));
    }
    if proof.leaf_index >= proof.batch_count {
        return Err(format!(
            "proof leaf_index {} out of range for batch_count {}",
            proof.leaf_index, proof.batch_count
        ));
    }

    let expected_depth = expected_tree_depth(proof.batch_count);
    if proof.siblings.len() != expected_depth {
        return Err(format!(
            "statement Merkle proof depth mismatch: expected {expected_depth} siblings for batch_count {}, got {}",
            proof.batch_count,
            proof.siblings.len()
        ));
    }

    let claimed_leaf = words_to_val_digest(&proof.leaf_digest, "leaf_digest")?;
    let expected_root_val = words_to_val_digest(expected_root, "expected_root")?;

    let computed_leaf =
        statement_digest(network, statement).map_err(|e| format!("invalid statement: {e:?}"))?;
    if computed_leaf != claimed_leaf {
        return Err("statement leaf digest mismatch".into());
    }

    let empty = empty_statement_node();
    let mut cur = computed_leaf;
    let mut idx = proof.leaf_index;
    let mut level_len = proof.batch_count;

    for (depth_i, sib_words) in proof.siblings.iter().enumerate() {
        let sib = words_to_val_digest(sib_words, &format!("siblings[{depth_i}]"))?;
        if (idx & 1) == 0 {
            if idx + 1 >= level_len && sib != empty {
                return Err(format!(
                    "unpaired trailing node at level {depth_i} must use empty_statement_node sentinel"
                ));
            }
            cur = fold_statement_pair(&cur, &sib);
        } else {
            cur = fold_statement_pair(&sib, &cur);
        }
        idx >>= 1;
        level_len = level_len.div_ceil(2);
    }

    if idx != 0 || level_len != 1 {
        return Err("statement Merkle proof failed to converge to tree root".into());
    }
    if cur != expected_root_val {
        return Err("statement Merkle root mismatch".into());
    }
    Ok(())
}

/// Verify a compact `P3A4` folded batch proof against `(network, statements)`
/// for a light wallet view. Rejects oversized proofs, wrong networks, mismatched
/// batch counts or degree bits, and invalid outer STARK proofs without ever
/// deserializing raw inner proofs.
pub fn verify_p3a4_folded_batch_for_view(
    network: LedgerNetwork,
    statements: &[PrivateTransferStatement],
    proof_bytes: &[u8],
) -> VResult<P3a4ViewBatchSummary> {
    ensure_supported_view_network(network)?;
    if proof_bytes.len() > MAX_P3A4_PROOF_BYTES {
        return Err(format!(
            "P3A4 proof exceeds max size ({} > {MAX_P3A4_PROOF_BYTES})",
            proof_bytes.len()
        ));
    }
    if statements.is_empty() || statements.len() > MAX_P3A4_DIRECT_LEAVES {
        return Err(format!(
            "P3A4 batch count must be in 1..={MAX_P3A4_DIRECT_LEAVES}, got {}",
            statements.len()
        ));
    }

    let expected_deg = expected_p3a4_degree_bits(statements.len())
        .map_err(|e| format!("invalid P3A4 batch size: {e:?}"))?;
    let expected_root_val = compute_statements_merkle_root(network, statements)
        .map_err(|e| format!("failed to compute statements Merkle root: {e:?}"))?;
    let expected_root_words = val_digest_to_words(&expected_root_val)?;

    let decoded = decode_p3a4_proof(proof_bytes, INNER_VERIFIER_WIDTH)
        .map_err(|e| format!("invalid P3A4 proof envelope: {e:?}"))?;
    if decoded.network != network {
        return Err("P3A4 proof network mismatch".into());
    }
    if decoded.batch_count as usize != statements.len() {
        return Err(format!(
            "P3A4 proof batch_count mismatch: envelope has {}, statements has {}",
            decoded.batch_count,
            statements.len()
        ));
    }
    if decoded.outer_proof.degree_bits != expected_deg {
        return Err("P3A4 proof degree_bits mismatch".into());
    }
    if decoded.statements_merkle_root != expected_root_val {
        return Err("P3A4 proof statements_merkle_root mismatch".into());
    }

    verify_p3a4_folded_batch(network, statements, proof_bytes)
        .map_err(|e| format!("P3A4 folded batch verification failed: {e:?}"))?;

    let mut nullifiers = Vec::with_capacity(statements.len() * 2);
    let mut output_commitments = Vec::with_capacity(statements.len() * 2);
    for stmt in statements {
        nullifiers.extend_from_slice(&stmt.nullifiers);
        output_commitments.extend_from_slice(&stmt.new_commitments);
    }

    Ok(P3a4ViewBatchSummary {
        batch_count: statements.len(),
        statements_merkle_root: expected_root_words,
        proof_bytes_len: proof_bytes.len(),
        nullifiers,
        output_commitments,
    })
}

/// Verify that `note` opens to `view`'s key, matches an output commitment in
/// `statement`, and that `statement` is included at `inclusion_proof.leaf_index`
/// under a previously verified `expected_root`.
pub fn verify_p3a4_note_membership(
    view: &PrivateViewState,
    note: &PrivateNote,
    statement: &PrivateTransferStatement,
    inclusion_proof: &StatementMerkleProof,
    expected_root: &[u32; 8],
) -> VResult<VerifiedNoteMembership> {
    ensure_supported_view_network(view.network)?;
    if note.amount == 0 {
        return Err("zero-amount note cannot prove received value membership".into());
    }
    if statement.asset != note.asset {
        return Err(format!(
            "statement asset {} does not match note asset {}",
            statement.asset, note.asset
        ));
    }
    if statement.new_commitments[0] == statement.new_commitments[1] {
        return Err("duplicate output commitment in statement".into());
    }

    let cm = note_commitment(view.network, view.stark_keypair().1, note);
    let output_slot = statement
        .new_commitments
        .iter()
        .position(|c| *c == cm)
        .ok_or_else(|| "note commitment not found in statement outputs".to_string())?;

    verify_statement_inclusion_proof(view.network, statement, inclusion_proof, expected_root)?;

    Ok(VerifiedNoteMembership {
        output_slot,
        commitment: cm,
        batch_count: inclusion_proof.batch_count,
        leaf_index: inclusion_proof.leaf_index,
        statements_merkle_root: *expected_root,
    })
}

/// End-to-end light-wallet check combining `verify_p3a4_folded_batch_for_view`,
/// `build_statement_inclusion_proof`, and `verify_p3a4_note_membership`.
pub fn verify_p3a4_note_membership_in_batch(
    view: &PrivateViewState,
    note: &PrivateNote,
    statements: &[PrivateTransferStatement],
    leaf_index: usize,
    proof_bytes: &[u8],
) -> VResult<(P3a4ViewBatchSummary, VerifiedNoteMembership)> {
    let summary = verify_p3a4_folded_batch_for_view(view.network, statements, proof_bytes)?;
    let inclusion_proof = build_statement_inclusion_proof(view.network, statements, leaf_index)?;
    let membership = verify_p3a4_note_membership(
        view,
        note,
        &statements[leaf_index],
        &inclusion_proof,
        &summary.statements_merkle_root,
    )?;
    Ok((summary, membership))
}
