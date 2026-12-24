//! Private witnesses and statement derivation (spec §2.2).
//!
//! A `TransferWitness` is everything the AIR proves knowledge of:
//! two input notes (each possibly a fresh dummy) with Merkle paths,
//! and two output notes. `statement_for_witness` derives the public
//! statement *from* the witness and refuses inconsistent witnesses
//! (valued dummies, conservation breaks, paths that do not fold to
//! the claimed root, duplicate or empty outputs) before any proving
//! work happens, so the prover can never be asked to prove a false
//! statement.

use crate::balance::check_conservation_u64;
use crate::digest::StarkDigest;
use crate::params::private_transfers_activated;
use crate::poseidon2::{
    derive_secret_key, empty_subtree_hashes, hash_merkle_digest, hash_note, hash_nullifier,
    hash_pk,
};
use mastercoin_ledger_core::{
    AccountId, Amount, AssetId, LedgerError, LedgerNetwork, PrivateDeltaMode,
    PrivateTransferStatement, EMPTY_LEAF, NOTE_TREE_DEPTH,
};

#[derive(Clone, PartialEq, Eq)]
pub struct InputNoteWitness {
    pub is_dummy: bool,
    pub amount: Amount,
    pub secret_key: StarkDigest,
    pub salt: StarkDigest,
    pub path_bits: [bool; NOTE_TREE_DEPTH],
    pub siblings: [StarkDigest; NOTE_TREE_DEPTH],
}

impl std::fmt::Debug for InputNoteWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputNoteWitness")
            .field("is_dummy", &self.is_dummy)
            .field("amount", &self.amount)
            .field("secret_key", &"[redacted]")
            .field("salt", &"[redacted]")
            .field("path_bits", &self.path_bits)
            .field("siblings_len", &self.siblings.len())
            .finish()
    }
}

impl Drop for InputNoteWitness {
    fn drop(&mut self) {
        self.secret_key.0.fill(0);
        self.salt.0.fill(0);
        std::hint::black_box((&self.secret_key.0, &self.salt.0));
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct OutputNoteWitness {
    pub amount: Amount,
    pub pk_hash: StarkDigest,
    pub salt: StarkDigest,
}

impl std::fmt::Debug for OutputNoteWitness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputNoteWitness")
            .field("amount", &self.amount)
            .field("pk_hash", &self.pk_hash)
            .field("salt", &"[redacted]")
            .finish()
    }
}

impl Drop for OutputNoteWitness {
    fn drop(&mut self) {
        self.salt.0.fill(0);
        std::hint::black_box(&self.salt.0);
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferWitness {
    pub inputs: [InputNoteWitness; 2],
    pub outputs: [OutputNoteWitness; 2],
}

impl InputNoteWitness {
    /// A fresh dummy input: zero value, fresh key/salt material so
    /// its nullifier is indistinguishable from a real spend (§2.2).
    pub fn dummy(secret_key: StarkDigest, salt: StarkDigest) -> InputNoteWitness {
        InputNoteWitness {
            is_dummy: true,
            amount: 0,
            secret_key,
            salt,
            path_bits: [false; NOTE_TREE_DEPTH],
            siblings: [StarkDigest::zero(); NOTE_TREE_DEPTH],
        }
    }

    pub fn pk_hash(&self, network: LedgerNetwork) -> StarkDigest {
        hash_pk(network, &self.secret_key)
    }

    pub fn commitment(&self, network: LedgerNetwork, asset: AssetId) -> StarkDigest {
        hash_note(network, asset, self.amount, &self.pk_hash(network), &self.salt)
    }

    pub fn nullifier(&self, network: LedgerNetwork, asset: AssetId) -> StarkDigest {
        hash_nullifier(network, &self.secret_key, &self.commitment(network, asset))
    }
}

impl OutputNoteWitness {
    pub fn commitment(&self, network: LedgerNetwork, asset: AssetId) -> StarkDigest {
        hash_note(network, asset, self.amount, &self.pk_hash, &self.salt)
    }
}

/// Derive the static receiving key for a 32-byte wallet seed and its
/// public hash (the value a private address encodes).
pub fn keypair_from_seed(network: LedgerNetwork, seed: &[u8; 32]) -> (StarkDigest, StarkDigest) {
    let sk = derive_secret_key(network, seed);
    let pk = hash_pk(network, &sk);
    (sk, pk)
}

/// Fold a Merkle path from `leaf`; `path_bits[l] = true` means the
/// running node is the right child at level `l`.
pub fn fold_merkle_path(
    network: LedgerNetwork,
    leaf: &StarkDigest,
    path_bits: &[bool; NOTE_TREE_DEPTH],
    siblings: &[StarkDigest; NOTE_TREE_DEPTH],
) -> StarkDigest {
    let mut cur = *leaf;
    for lvl in 0..NOTE_TREE_DEPTH {
        cur = if path_bits[lvl] {
            hash_merkle_digest(network, lvl as u8, &siblings[lvl], &cur)
        } else {
            hash_merkle_digest(network, lvl as u8, &cur, &siblings[lvl])
        };
    }
    cur
}

/// Derive the public statement attested by `witness`, refusing any
/// witness the AIR itself would reject. Mirrors the ledger's own
/// mode/delta/binding consistency rules so a statement built here
/// cannot fail later for a shape reason.
pub fn statement_for_witness(
    network: LedgerNetwork,
    asset: AssetId,
    mode: PrivateDeltaMode,
    delta_amount: Amount,
    bound_account: Option<AccountId>,
    merkle_root: [u8; 32],
    witness: &TransferWitness,
) -> Result<PrivateTransferStatement, LedgerError> {
    if !private_transfers_activated(network) {
        return Err(LedgerError::InvalidStarkProof);
    }
    match mode {
        PrivateDeltaMode::Transfer => {
            if delta_amount != 0 || bound_account.is_some() {
                return Err(LedgerError::InvalidPrivateStatement);
            }
        }
        PrivateDeltaMode::Shield | PrivateDeltaMode::Unshield => {
            if bound_account.is_none() {
                return Err(LedgerError::InvalidPrivateStatement);
            }
            if delta_amount == 0 {
                return Err(LedgerError::ZeroAmount);
            }
        }
    }
    // The claimed root must itself be a canonical digest.
    let root_digest = StarkDigest::from_bytes(&merkle_root)?;
    for input in witness.inputs.iter() {
        if input.is_dummy && input.amount != 0 {
            return Err(LedgerError::InvalidStarkProof);
        }
        if !input.is_dummy {
            let cm = input.commitment(network, asset);
            let folded = fold_merkle_path(network, &cm, &input.path_bits, &input.siblings);
            if folded != root_digest {
                return Err(LedgerError::InvalidStarkProof);
            }
        }
    }
    check_conservation_u64(
        [witness.inputs[0].amount, witness.inputs[1].amount],
        [witness.outputs[0].amount, witness.outputs[1].amount],
        mode,
        delta_amount,
    )?;
    let nullifiers = [
        witness.inputs[0].nullifier(network, asset).to_bytes(),
        witness.inputs[1].nullifier(network, asset).to_bytes(),
    ];
    if nullifiers[0] == nullifiers[1] {
        return Err(LedgerError::DuplicateNullifierInTx);
    }
    let new_commitments = [
        witness.outputs[0].commitment(network, asset).to_bytes(),
        witness.outputs[1].commitment(network, asset).to_bytes(),
    ];
    if new_commitments[0] == EMPTY_LEAF || new_commitments[1] == EMPTY_LEAF {
        return Err(LedgerError::InvalidNoteCommitment);
    }
    if new_commitments[0] == new_commitments[1] {
        return Err(LedgerError::DuplicateNoteCommitment);
    }
    Ok(PrivateTransferStatement {
        asset,
        mode,
        delta_amount,
        bound_account,
        merkle_root,
        nullifiers,
        new_commitments,
    })
}

/// Sparse mirror of the ledger's note tree, for building witness
/// Merkle paths. Roots agree with `LedgerState`'s frontier by
/// construction (same leaf order, same empty subtrees, same hash).
pub struct NoteTree {
    network: LedgerNetwork,
    leaves: Vec<StarkDigest>,
    empties: [StarkDigest; NOTE_TREE_DEPTH + 1],
}

impl NoteTree {
    pub fn new(network: LedgerNetwork) -> NoteTree {
        NoteTree { network, leaves: Vec::new(), empties: empty_subtree_hashes(network) }
    }

    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Append a commitment; returns its leaf index.
    pub fn push(&mut self, commitment: StarkDigest) -> usize {
        self.leaves.push(commitment);
        self.leaves.len() - 1
    }

    /// Node covering leaves `[pos * 2^level, (pos+1) * 2^level)`.
    fn node(&self, level: usize, pos: usize) -> StarkDigest {
        let start = pos << level;
        if start >= self.leaves.len() {
            return self.empties[level];
        }
        if level == 0 {
            return self.leaves[start];
        }
        let left = self.node(level - 1, pos * 2);
        let right = self.node(level - 1, pos * 2 + 1);
        hash_merkle_digest(self.network, (level - 1) as u8, &left, &right)
    }

    pub fn root(&self) -> StarkDigest {
        self.node(NOTE_TREE_DEPTH, 0)
    }

    /// Authentication path for `index` (bits + siblings, leaf first).
    pub fn path(&self, index: usize) -> ([bool; NOTE_TREE_DEPTH], [StarkDigest; NOTE_TREE_DEPTH]) {
        let mut bits = [false; NOTE_TREE_DEPTH];
        let mut siblings = [StarkDigest::zero(); NOTE_TREE_DEPTH];
        for lvl in 0..NOTE_TREE_DEPTH {
            bits[lvl] = ((index >> lvl) & 1) == 1;
            siblings[lvl] = self.node(lvl, (index >> lvl) ^ 1);
        }
        (bits, siblings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poseidon2::empty_root;

    #[test]
    fn note_tree_paths_fold_to_root() {
        let net = LedgerNetwork::Signet;
        let mut tree = NoteTree::new(net);
        assert_eq!(tree.root(), empty_root(net));
        let mut digests = Vec::new();
        for i in 0..5u32 {
            let d = StarkDigest([i + 1, 2, 3, 4, 5, 6, 7, 8]);
            tree.push(d);
            digests.push(d);
        }
        let root = tree.root();
        for (i, d) in digests.iter().enumerate() {
            let (bits, siblings) = tree.path(i);
            assert_eq!(fold_merkle_path(net, d, &bits, &siblings), root, "leaf {i}");
        }
    }

    #[test]
    fn statement_derivation_refuses_bad_witnesses() {
        let net = LedgerNetwork::Signet;
        let (sk, pk) = keypair_from_seed(net, &[3u8; 32]);
        let salt = StarkDigest([9; 8]);
        let root = empty_root(net).to_bytes();
        let mut witness = TransferWitness {
            inputs: [
                InputNoteWitness::dummy(sk, salt),
                InputNoteWitness::dummy(StarkDigest([5; 8]), StarkDigest([6; 8])),
            ],
            outputs: [
                OutputNoteWitness { amount: 6, pk_hash: pk, salt: StarkDigest([1; 8]) },
                OutputNoteWitness { amount: 4, pk_hash: pk, salt: StarkDigest([2; 8]) },
            ],
        };
        let account = [0x02u8; 33];
        // Shield of exactly 10 balances.
        assert!(statement_for_witness(
            net, 1, PrivateDeltaMode::Shield, 10, Some(account), root, &witness
        )
        .is_ok());
        // Mint attempt: shield 9 for outputs of 10.
        assert!(matches!(
            statement_for_witness(net, 1, PrivateDeltaMode::Shield, 9, Some(account), root, &witness),
            Err(LedgerError::InvalidStarkProof)
        ));
        // Valued dummy refuses.
        witness.inputs[0].amount = 5;
        assert!(matches!(
            statement_for_witness(net, 1, PrivateDeltaMode::Shield, 10, Some(account), root, &witness),
            Err(LedgerError::InvalidStarkProof)
        ));
        // Mainnet is gated off entirely.
        witness.inputs[0].amount = 0;
        assert!(matches!(
            statement_for_witness(
                LedgerNetwork::Mainnet, 1, PrivateDeltaMode::Shield, 10, Some(account), root, &witness
            ),
            Err(LedgerError::InvalidStarkProof)
        ));
    }
}
