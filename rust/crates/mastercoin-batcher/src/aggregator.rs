//! Trustless STARK Batch Aggregator & Sponsored Bitcoin L1 Settlement Anchor.
//!
//! Rolls `N` verified zero-fee `PrivateTransfer`s into:
//! 1. A canonical domain-separated binary Merkle tree (`batch_root`) with O(log N)
//!    [`BatchInclusionProof`]s for every transfer in the batch.
//! 2. A compact 32-byte L1 settlement commitment (`l1_anchor_commitment`) fitting
//!    inside a single ~154 vB Bitcoin `OP_RETURN` / Taproot anchor transaction
//!    (< 2 vB per transfer at batch 1,000, paid 100% by the sponsor fee pot so
//!    transacting users pay 0 satoshis).
//! 3. A pluggable [`BatchProofBackend`] trait that runs real Plonky3 STARK
//!    verification today (`Plonky3IndividualBackend`) and slots directly into
//!    `BatchTransferAir` single-proof aggregation (PR #811) once merged.

use mastercoin_ledger_core::{LedgerNetwork, PrivateProofVerifier, PrivateTransfer};
use mastercoin_stark::Plonky3PrivateVerifier;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};

/// Domain tag for leaf hashes in the STARK batch Merkle tree.
pub const BATCH_MERKLE_LEAF_DOMAIN: &[u8] = b"MSC_STARK_BATCH_LEAF_V1";

/// Domain tag for internal nodes in the STARK batch Merkle tree.
pub const BATCH_MERKLE_NODE_DOMAIN: &[u8] = b"MSC_STARK_BATCH_NODE_V1";

/// Domain tag for the final batch Merkle root binding exact `leaf_count`.
/// Prevents odd-leaf tail-duplication second-preimage ambiguity (`[A,B,C]` vs `[A,B,C,C]`).
pub const BATCH_MERKLE_ROOT_DOMAIN: &[u8] = b"MSC_STARK_BATCH_ROOT_V1";

/// Domain tag for the 32-byte Bitcoin L1 settlement commitment.
pub const L1_ANCHOR_COMMITMENT_DOMAIN: &[u8] = b"MSC_L1_SETTLE_ANCHOR_V1";

/// 4-byte OP_RETURN magic prefix identifying a Mastercoin batched settlement anchor.
pub const L1_ANCHOR_OP_RETURN_MAGIC: [u8; 4] = *b"MCB1";

/// Cryptographic proof that a specific zero-fee transfer (`transfer_digest`)
/// was committed inside a settled batch (`batch_root`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchInclusionProof {
    pub batch_id: u64,
    pub leaf_index: usize,
    pub leaf_count: usize,
    pub transfer_digest: [u8; 32],
    /// `(sibling_hash, is_right_sibling)` from leaf level up to root.
    pub siblings: Vec<([u8; 32], bool)>,
    pub batch_root: [u8; 32],
}

impl BatchInclusionProof {
    /// Independently verify this Merkle inclusion proof against `expected_root`.
    pub fn verify(&self, expected_root: &[u8; 32]) -> bool {
        if self.leaf_count == 0 || self.leaf_index >= self.leaf_count {
            return false;
        }
        let expected_depth = if self.leaf_count == 1 {
            0
        } else {
            (usize::BITS - (self.leaf_count - 1).leading_zeros()) as usize
        };
        if self.siblings.len() != expected_depth {
            return false;
        }
        if &self.batch_root != expected_root {
            return false;
        }
        let mut cur = hash_batch_leaf(&self.transfer_digest);
        for (sib, sib_is_right) in &self.siblings {
            cur = if *sib_is_right {
                hash_batch_node(&cur, sib)
            } else {
                hash_batch_node(sib, &cur)
            };
        }
        let finalized = finalize_batch_root(self.leaf_count, &cur);
        &finalized == expected_root
    }
}

pub fn finalize_batch_root(leaf_count: usize, raw_root: &[u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(BATCH_MERKLE_ROOT_DOMAIN.len() + 8 + 32);
    pre.extend_from_slice(BATCH_MERKLE_ROOT_DOMAIN);
    pre.extend_from_slice(&(leaf_count as u64).to_le_bytes());
    pre.extend_from_slice(raw_root);
    sha256(&pre)
}

pub fn hash_batch_leaf(transfer_digest: &[u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(BATCH_MERKLE_LEAF_DOMAIN.len() + 32);
    pre.extend_from_slice(BATCH_MERKLE_LEAF_DOMAIN);
    pre.extend_from_slice(transfer_digest);
    sha256(&pre)
}

pub fn hash_batch_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(BATCH_MERKLE_NODE_DOMAIN.len() + 64);
    pre.extend_from_slice(BATCH_MERKLE_NODE_DOMAIN);
    pre.extend_from_slice(left);
    pre.extend_from_slice(right);
    sha256(&pre)
}

/// Compute the canonical binary Merkle root over `digests` and return
/// `(root, inclusion_proofs)` for every leaf.
pub fn build_batch_merkle_tree(
    batch_id: u64,
    digests: &[[u8; 32]],
) -> Result<([u8; 32], Vec<BatchInclusionProof>), String> {
    if digests.is_empty() {
        return Err("cannot build batch Merkle tree for empty batch".into());
    }
    let mut levels: Vec<Vec<[u8; 32]>> = Vec::new();
    let leaves: Vec<[u8; 32]> = digests.iter().map(hash_batch_leaf).collect();
    levels.push(leaves);

    while levels.last().unwrap().len() > 1 {
        let prev = levels.last().unwrap();
        let mut next = Vec::with_capacity(prev.len().div_ceil(2));
        let mut i = 0;
        while i < prev.len() {
            let left = prev[i];
            let right = if i + 1 < prev.len() { prev[i + 1] } else { left };
            next.push(hash_batch_node(&left, &right));
            i += 2;
        }
        levels.push(next);
    }

    let raw_root = levels.last().unwrap()[0];
    let root = finalize_batch_root(digests.len(), &raw_root);
    let mut proofs = Vec::with_capacity(digests.len());
    for (leaf_idx, digest) in digests.iter().enumerate() {
        let mut siblings = Vec::with_capacity(levels.len().saturating_sub(1));
        let mut idx = leaf_idx;
        for level in &levels[..levels.len() - 1] {
            let is_right_child = idx % 2 == 1;
            let sib_idx = if is_right_child {
                idx - 1
            } else if idx + 1 < level.len() {
                idx + 1
            } else {
                idx
            };
            siblings.push((level[sib_idx], !is_right_child));
            idx /= 2;
        }
        proofs.push(BatchInclusionProof {
            batch_id,
            leaf_index: leaf_idx,
            leaf_count: digests.len(),
            transfer_digest: *digest,
            siblings,
            batch_root: root,
        });
    }

    Ok((root, proofs))
}

/// Compute the 32-byte Bitcoin L1 settlement commitment anchored on-chain for a batch.
pub fn compute_l1_anchor_commitment(
    network_tag: u8,
    batch_id: u64,
    batch_root: &[u8; 32],
    post_wal_digest: &[u8; 32],
    tx_count: u32,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(L1_ANCHOR_COMMITMENT_DOMAIN.len() + 1 + 8 + 32 + 32 + 4);
    pre.extend_from_slice(L1_ANCHOR_COMMITMENT_DOMAIN);
    pre.push(network_tag);
    pre.extend_from_slice(&batch_id.to_le_bytes());
    pre.extend_from_slice(batch_root);
    pre.extend_from_slice(post_wal_digest);
    pre.extend_from_slice(&tx_count.to_le_bytes());
    sha256(&pre)
}

/// Build the 38-byte `OP_RETURN` scriptPubKey carrying `MCB1 || commitment32`
/// (`0x6a 0x24 <4-byte magic> <32-byte commitment>`).
/// Fits comfortably inside standard 80-byte Bitcoin `OP_RETURN` relay limits and
/// yields a ~154 vB P2TR/P2WPKH settlement tx (~0.15 vB per transfer at batch 1,000).
pub fn build_l1_anchor_op_return_script(commitment: &[u8; 32]) -> Vec<u8> {
    let mut script = Vec::with_capacity(38);
    script.push(0x6a); // OP_RETURN
    script.push(36); // push 36 bytes (4-byte magic + 32-byte commitment)
    script.extend_from_slice(&L1_ANCHOR_OP_RETURN_MAGIC);
    script.extend_from_slice(commitment);
    script
}

/// Unsigned Bitcoin L1 anchor transaction template funded entirely by the sponsor UTXO
/// (transacting Mastercoin users pay 0 satoshis).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SponsoredL1AnchorTx {
    pub batch_id: u64,
    pub tx_count: usize,
    pub batch_root: [u8; 32],
    pub l1_anchor_commitment: [u8; 32],
    pub op_return_script: Vec<u8>,
    pub sponsor_fee_sats: u64,
    pub user_fee_sats: u64,
    pub unsigned_tx_bytes: Vec<u8>,
    /// Deterministic txid of the unsigned anchor template (non-witness serialization).
    pub anchor_txid_hex: String,
}

/// Build an unsigned Bitcoin L1 settlement anchor transaction paid by `sponsor_utxo`
/// returning change to `sponsor_change_spk`.
pub fn build_sponsored_l1_anchor_tx(
    batch_id: u64,
    tx_count: usize,
    batch_root: [u8; 32],
    l1_anchor_commitment: [u8; 32],
    sponsor_utxo: OutPoint,
    sponsor_utxo_value_sats: u64,
    sponsor_change_spk: Vec<u8>,
    sponsor_fee_sats: u64,
) -> Result<SponsoredL1AnchorTx, String> {
    const DUST_THRESHOLD_SATS: u64 = 546;

    if tx_count == 0 {
        return Err("cannot build L1 anchor for empty batch".into());
    }
    if sponsor_fee_sats == 0 {
        return Err("sponsor_fee_sats must be > 0 for Bitcoin L1 settlement".into());
    }
    if sponsor_utxo_value_sats < sponsor_fee_sats {
        return Err(format!(
            "sponsor UTXO ({sponsor_utxo_value_sats} sats) < sponsor_fee_sats ({sponsor_fee_sats} sats)"
        ));
    }
    let change_sats = sponsor_utxo_value_sats - sponsor_fee_sats;
    let op_return_script = build_l1_anchor_op_return_script(&l1_anchor_commitment);

    let mut outputs = vec![TxOut {
        value: 0,
        script_pubkey: op_return_script.clone(),
    }];
    if change_sats >= DUST_THRESHOLD_SATS {
        if sponsor_change_spk.is_empty() {
            return Err("sponsor_change_spk required when change >= dust".into());
        }
        outputs.push(TxOut {
            value: change_sats,
            script_pubkey: sponsor_change_spk,
        });
    }

    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: sponsor_utxo,
            script_sig: Vec::new(),
            sequence: 0xffff_fffd, // RBF-enabled
            witness: Vec::new(),
        }],
        outputs,
        lock_time: 0,
    };
    let unsigned_tx_bytes = tx.serialize();
    let mut txid = sha256(&sha256(&unsigned_tx_bytes));
    txid.reverse();
    let anchor_txid_hex = mastercoin_wire::hex::encode(&txid);

    Ok(SponsoredL1AnchorTx {
        batch_id,
        tx_count,
        batch_root,
        l1_anchor_commitment,
        op_return_script,
        sponsor_fee_sats,
        user_fee_sats: 0,
        unsigned_tx_bytes,
        anchor_txid_hex,
    })
}

/// Pluggable STARK batch verification / aggregation backend.
///
/// Ships with [`Plonky3IndividualBackend`] (verifies every transfer's Plonky3 STARK
/// proof on `main` today) and provides a clean seam to plug in single-proof
/// `BatchTransferAir` aggregation (PR #811) without changing the sequencer or HTTP API.
pub trait BatchProofBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;

    /// Verify a batch of `PrivateTransfer`s and produce an opaque aggregate proof
    /// commitment (either the batch Merkle root for individual proofs or a compressed
    /// `BatchTransferAir` STARK proof).
    fn aggregate_and_verify(
        &self,
        network: LedgerNetwork,
        transfers: &[&PrivateTransfer],
        batch_root: &[u8; 32],
    ) -> Result<Vec<u8>, String>;
}

/// Default production backend using the frozen `mastercoin-stark` Plonky3 verifier.
#[derive(Clone, Copy, Debug, Default)]
pub struct Plonky3IndividualBackend;

impl BatchProofBackend for Plonky3IndividualBackend {
    fn backend_name(&self) -> &'static str {
        "plonky3-individual-v1"
    }

    fn aggregate_and_verify(
        &self,
        network: LedgerNetwork,
        transfers: &[&PrivateTransfer],
        batch_root: &[u8; 32],
    ) -> Result<Vec<u8>, String> {
        if transfers.is_empty() {
            return Err("cannot aggregate empty transfer batch".into());
        }
        for (idx, pt) in transfers.iter().enumerate() {
            Plonky3PrivateVerifier
                .verify_private_transfer(network, &pt.statement, &pt.stark_proof)
                .map_err(|e| format!("batch transfer #{idx} failed Plonky3 STARK verification: {e:?}"))?;
        }
        // Compact 36-byte proof envelope: "P3B1" || batch_root (ready to be replaced by
        // single-proof BatchTransferAir bytes once PR #811 lands).
        let mut proof_blob = Vec::with_capacity(36);
        proof_blob.extend_from_slice(b"P3B1");
        proof_blob.extend_from_slice(batch_root);
        Ok(proof_blob)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_merkle_tree_inclusion_proofs_verify_and_reject_tamper() {
        let digests: Vec<[u8; 32]> = (0u8..7)
            .map(|i| sha256(&[b't', b'x', i]))
            .collect();
        let (root, proofs) = build_batch_merkle_tree(42, &digests).unwrap();
        assert_eq!(proofs.len(), 7);
        for p in &proofs {
            assert!(p.verify(&root));
        }
        let mut tampered = proofs[3].clone();
        tampered.transfer_digest[0] ^= 0xff;
        assert!(!tampered.verify(&root));

        // Regression: odd-leaf tail duplication ([A,B,C] vs [A,B,C,C]) must NOT collide.
        let d3 = vec![digests[0], digests[1], digests[2]];
        let d4 = vec![digests[0], digests[1], digests[2], digests[2]];
        let (root3, proofs3) = build_batch_merkle_tree(7, &d3).unwrap();
        let (root4, proofs4) = build_batch_merkle_tree(7, &d4).unwrap();
        assert_ne!(root3, root4, "odd-leaf duplication must produce distinct roots");
        assert!(!proofs3[0].verify(&root4));
        assert!(!proofs4[0].verify(&root3));
    }

    #[test]
    fn sponsored_l1_anchor_tx_charges_user_zero_and_embeds_mcb1_commitment() {
        let batch_root = sha256(b"batch-root");
        let wal_digest = sha256(b"post-wal");
        let commitment = compute_l1_anchor_commitment(2, 1, &batch_root, &wal_digest, 100);
        let anchor = build_sponsored_l1_anchor_tx(
            1,
            100,
            batch_root,
            commitment,
            OutPoint::from_display_hex(&"ab".repeat(32), 0).unwrap(),
            10_000,
            vec![0x51, 0x20, 0x11, 0x22],
            500,
        )
        .unwrap();
        assert_eq!(anchor.user_fee_sats, 0);
        assert_eq!(anchor.sponsor_fee_sats, 500);
        assert_eq!(anchor.op_return_script.len(), 38);
        assert_eq!(&anchor.op_return_script[2..6], &L1_ANCHOR_OP_RETURN_MAGIC);
        assert_eq!(&anchor.op_return_script[6..38], &commitment);
    }
}
