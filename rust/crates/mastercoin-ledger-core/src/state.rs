//! The ONE ledger state and its ONE transition boundary
//! (LEDGER-CORE-SPEC §2 I1, §4). Fields are private; `apply_transition`
//! is the mutation path reachable from the public API, with one
//! fenced exception: `settle_private_unshield` burns exactly the
//! credit a named, already-applied Unshield statement created (it
//! verifies that statement's effects are present and refuses any
//! other burn), because the L1 consensus host settles that release
//! on transparent tallies instead of in this ledger (issue #751).
//! Slice 2A-1 adds a second fenced entry, `apply_private_batch`,
//! with the same WAL-first atomicity discipline; no `Transition`
//! variant reaches it while the batch gate is parked.
//!
//! Atomicity discipline (I4): every transition is fully validated and its
//! post-values computed *before* the single WAL append; state is mutated
//! only after the append succeeds, with infallible inserts of the
//! precomputed values. A failed validation or a failed append therefore
//! changes nothing — balances, nonces, reserve, spent sets,
//! pre-commitments, anchors, and the epoch are all untouched.

use crate::commitment;
use crate::error::LedgerError;
use crate::types::{
    shield_signing_bytes, validate_canonical_digest, AccountId, Amount, AssetId, DepositVerifier,
    EpochId, ExitId, ExitPrecommitment, L1ExitVerifier, LedgerNetwork, Nonce, PayloadAvailability,
    PayloadStatus, PrivateBatchVerifier, PrivateDeltaMode, PrivateProofVerifier, PrivateTransfer,
    PrivateTransferBatch, PrivateTransferStatement, RejectPrivateProofs,
    SignatureVerifier, SignedExit, Transition, TransitionKind, TransitionReceipt, WalSink,
    EMPTY_LEAF, MAX_BATCH_ROOTS, MAX_BATCH_TRANSFERS, MAX_ENCRYPTED_MEMO_BYTES,
    MAX_HISTORICAL_MERKLE_ROOTS, MAX_STARK_BATCH_PROOF_BYTES, MAX_STARK_PROOF_BYTES,
    MIN_L1_CONFIRMATIONS, NOTE_TREE_CAPACITY, NOTE_TREE_DEPTH, NOTE_TREE_ENTRY_CAP,
};
use crate::wal::{WalBatchEntry, WalRecord};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Binary canonical key for a balance entry: account(33) || asset(u32 BE).
type BalanceKey = ([u8; 33], u32);

/// Normalized batch entry for `validate_private_batch`: the statement
/// (root already resolved) plus the consumed Shield nonce, so the
/// live path (from `ShieldAuth`) and WAL replay (from the stored
/// summary) share one validation core.
struct BatchEntryInput {
    statement: PrivateTransferStatement,
    root_idx: u8,
    shield_nonce: Option<Nonce>,
}

/// Post-values of a batch that passed `validate_private_batch`:
/// everything except the Merkle frontier update, which is deferred
/// until after signature and STARK proof verification so an
/// unauthenticated batch never pays (or forces) `2*N` note
/// insertions.
struct BatchValidation {
    final_balances: BTreeMap<BalanceKey, Amount>,
    final_supply: BTreeMap<AssetId, Amount>,
    final_nonces: BTreeMap<AccountId, Nonce>,
    statements: Vec<PrivateTransferStatement>,
}

/// Every post-value of a validated batch, computed before the WAL
/// append and applied infallibly afterwards.
struct BatchPlan {
    frontier: [[u8; 32]; NOTE_TREE_DEPTH],
    empties: [[u8; 32]; NOTE_TREE_DEPTH + 1],
    current_root: [u8; 32],
    tree_was_uninitialized: bool,
    new_root: [u8; 32],
    final_balances: BTreeMap<BalanceKey, Amount>,
    final_supply: BTreeMap<AssetId, Amount>,
    final_nonces: BTreeMap<AccountId, Nonce>,
    statements: Vec<PrivateTransferStatement>,
}

#[derive(Clone)]
pub struct LedgerState {
    network: LedgerNetwork,
    balances: BTreeMap<BalanceKey, Amount>,
    next_nonce: BTreeMap<AccountId, Nonce>,
    reserve: BTreeMap<AssetId, Amount>,
    credited_deposits: BTreeSet<[u8; 36]>,
    imported_l1_exits: BTreeSet<ExitId>,
    exit_precommitments: BTreeMap<BalanceKey, ExitPrecommitment>,
    anchors: BTreeMap<EpochId, ([u8; 32], [u8; 32])>,
    current_epoch: EpochId,
    /// Balance-moving transitions landed since the last anchor. Frozen
    /// unwind rule ([743-F5]): `UnwindEpoch` is admissible only while
    /// this is zero for the epoch that followed the anchor.
    transitions_in_current_epoch: u64,
    /// `transitions_in_current_epoch` at the moment each epoch anchored,
    /// so an unwind restores the reopened epoch's own activity count (a
    /// further unwind of the *previous* anchor must still see it).
    anchored_transition_counts: BTreeMap<EpochId, u64>,
    // --- STARK private pool (STARK-PRIVATE-TRANSFER-SPEC §1.3/§3) ---
    /// Per-asset turnstile supply. Extended invariant I4':
    /// `total_balances(a) + shielded_supply(a) == reserve(a)`.
    shielded_pool_supply: BTreeMap<AssetId, Amount>,
    /// Spent nullifiers; append-only, never rolled back (I9).
    nullifiers: BTreeSet<[u8; 32]>,
    /// Every note commitment ever appended (global uniqueness, §1.2).
    note_commitments: BTreeSet<[u8; 32]>,
    note_count: u64,
    /// Incremental Merkle frontier, built lazily through the verifier
    /// on the first private transfer (this crate has no hash of its own
    /// for the note tree). `None` until then.
    note_frontier: Option<[[u8; 32]; NOTE_TREE_DEPTH]>,
    /// Empty-subtree root per height `0..=NOTE_TREE_DEPTH`.
    empty_subtree_hashes: Option<[[u8; 32]; NOTE_TREE_DEPTH + 1]>,
    current_note_root: Option<[u8; 32]>,
    /// Every root that was ever current, oldest first, capped at
    /// `MAX_HISTORICAL_MERKLE_ROOTS` (spec §2.1).
    valid_merkle_roots: VecDeque<[u8; 32]>,
    /// Applied Unshields whose release credit has not yet been
    /// settled out of the ledger by `settle_private_unshield`:
    /// (bound account, asset, amount, nullifier pair), in apply
    /// order. This is what makes a settle one-shot and bound to a
    /// real, proof-verified Unshield instead of a general burn.
    unsettled_unshields: VecDeque<(AccountId, AssetId, Amount, [u8; 32], [u8; 32])>,
}

impl Default for LedgerState {
    fn default() -> Self {
        Self::new()
    }
}

fn append_wal(wal: &mut dyn WalSink, record: &WalRecord) -> Result<(), LedgerError> {
    // Spec §4: a transition whose WAL append fails returns WalSinkFailed,
    // whatever the sink's own error was.
    wal.append(record).map_err(|_| LedgerError::WalSinkFailed)
}

impl LedgerState {
    /// A fresh mainnet state. Use `with_network` for any other chain;
    /// the network is bound into every verified signature ([743-F4]).
    pub fn new() -> Self {
        Self::with_network(LedgerNetwork::Mainnet)
    }

    pub fn with_network(network: LedgerNetwork) -> Self {
        LedgerState {
            network,
            balances: BTreeMap::new(),
            next_nonce: BTreeMap::new(),
            reserve: BTreeMap::new(),
            credited_deposits: BTreeSet::new(),
            imported_l1_exits: BTreeSet::new(),
            exit_precommitments: BTreeMap::new(),
            anchors: BTreeMap::new(),
            current_epoch: 0,
            transitions_in_current_epoch: 0,
            anchored_transition_counts: BTreeMap::new(),
            shielded_pool_supply: BTreeMap::new(),
            nullifiers: BTreeSet::new(),
            note_commitments: BTreeSet::new(),
            note_count: 0,
            note_frontier: None,
            empty_subtree_hashes: None,
            current_note_root: None,
            valid_merkle_roots: VecDeque::new(),
            unsettled_unshields: VecDeque::new(),
        }
    }

    pub fn network(&self) -> LedgerNetwork {
        self.network
    }

    /// Rebuild a mainnet state by replaying a complete WAL.
    pub fn replay(wal_bytes: &[u8]) -> Result<LedgerState, LedgerError> {
        Self::replay_for_network(wal_bytes, LedgerNetwork::Mainnet)
    }

    /// Rebuild state for `network` by replaying a complete WAL. A
    /// truncated tail or a final-record checksum mismatch returns a
    /// typed error and yields no state; unknown tags fail closed
    /// (I10, I11). Records are re-validated against the state they
    /// produce (nonce sequence, checked arithmetic, anchor commitments),
    /// so a WAL that could not have been produced by `apply_transition`
    /// is refused rather than served.
    pub fn replay_for_network(
        wal_bytes: &[u8],
        network: LedgerNetwork,
    ) -> Result<LedgerState, LedgerError> {
        Self::replay_inner(wal_bytes, network, None)
    }

    /// Replay a WAL that may contain private-transfer records (`0x09`):
    /// rebuilding the note tree needs the verifier's Merkle hash, so a
    /// WAL with such records refuses plain replay with
    /// `PrivateVerifierRequired` instead of serving a partial state.
    pub fn replay_for_network_with_private(
        wal_bytes: &[u8],
        network: LedgerNetwork,
        private: &dyn PrivateProofVerifier,
    ) -> Result<LedgerState, LedgerError> {
        Self::replay_inner(wal_bytes, network, Some(private))
    }

    /// Replay like `replay_for_network_with_private`, also returning
    /// the WAL in current format: any #767 legacy settle record is
    /// rewritten with the nullifiers of the unsettled entry it
    /// settled, so a snapshot persisted after a legacy restore is
    /// byte-identical to one written by a current build. WALs that
    /// are already current come back byte-for-byte unchanged.
    pub fn replay_for_network_with_private_canonical(
        wal_bytes: &[u8],
        network: LedgerNetwork,
        private: &dyn PrivateProofVerifier,
    ) -> Result<(LedgerState, Vec<u8>), LedgerError> {
        Self::replay_inner_canonical(wal_bytes, network, Some(private))
    }

    fn replay_inner(
        wal_bytes: &[u8],
        network: LedgerNetwork,
        private: Option<&dyn PrivateProofVerifier>,
    ) -> Result<LedgerState, LedgerError> {
        Ok(Self::replay_inner_canonical(wal_bytes, network, private)?.0)
    }

    fn replay_inner_canonical(
        wal_bytes: &[u8],
        network: LedgerNetwork,
        private: Option<&dyn PrivateProofVerifier>,
    ) -> Result<(LedgerState, Vec<u8>), LedgerError> {
        let mut state = Self::with_network(network);
        let mut canonical = Vec::with_capacity(wal_bytes.len());
        let mut offset = 0usize;
        while offset < wal_bytes.len() {
            let (record, used) = WalRecord::decode(&wal_bytes[offset..])?;
            if used == 0 {
                return Err(LedgerError::WalTruncated);
            }
            match &record {
                WalRecord::PrivateUnshieldSettledLegacy {
                    account,
                    asset,
                    amount,
                } => {
                    let pos = state.resolve_legacy_unshield_settle(account, asset, amount)?;
                    let entry = state.unsettled_unshields[pos];
                    let current = WalRecord::PrivateUnshieldSettled {
                        account: *account,
                        asset: *asset,
                        amount: *amount,
                        nullifiers: [entry.3, entry.4],
                    };
                    let encoded = current.encode()?;
                    state.apply_record(&record, private)?;
                    canonical.extend_from_slice(&encoded);
                }
                _ => {
                    state.apply_record(&record, private)?;
                    canonical.extend_from_slice(&wal_bytes[offset..offset + used]);
                }
            }
            offset += used;
        }
        Ok((state, canonical))
    }

    /// Legacy settle rule (the #767 build's): the first unsettled
    /// Unshield matching `(account, asset, amount)`. Chosen because
    /// it is the only rule the writing build could have meant — it
    /// recorded nothing else — and because entry order is apply
    /// order, so it is deterministic. Fails closed when no entry
    /// matches, or when matching entries differ in nullifiers
    /// (settling any one of them would be a guess the record
    /// cannot justify).
    fn resolve_legacy_unshield_settle(
        &self,
        account: &AccountId,
        asset: &AssetId,
        amount: &Amount,
    ) -> Result<usize, LedgerError> {
        let mut first: Option<usize> = None;
        let mut pair: Option<([u8; 32], [u8; 32])> = None;
        for (i, u) in self.unsettled_unshields.iter().enumerate() {
            if u.0 != *account || u.1 != *asset || u.2 != *amount {
                continue;
            }
            match pair {
                None => {
                    first = Some(i);
                    pair = Some((u.3, u.4));
                }
                Some(p) if p != (u.3, u.4) => {
                    return Err(LedgerError::InvalidPrivateStatement);
                }
                _ => {}
            }
        }
        first.ok_or(LedgerError::InvalidPrivateStatement)
    }

    /// Shared settle mutation for current and legacy settle
    /// records: debit the Unshield credit and burn the reserve.
    fn apply_unshield_settle_at(
        &mut self,
        pos: usize,
        account: &AccountId,
        asset: AssetId,
        amount: Amount,
    ) -> Result<(), LedgerError> {
        if amount == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let balance = self.balance_of(account, asset);
        if balance < amount {
            return Err(LedgerError::InsufficientBalance);
        }
        let new_reserve = self.burn_reserve(asset, amount)?;
        self.unsettled_unshields.remove(pos);
        self.balances.insert((*account, asset), balance - amount);
        self.reserve.insert(asset, new_reserve);
        // Counted like the live path: replayed state must keep
        // the same UnwindEpoch guard ([743-F5]).
        self.transitions_in_current_epoch =
            self.transitions_in_current_epoch.saturating_add(1);
        Ok(())
    }

    fn check_nonce(&self, account: &AccountId, got: Nonce) -> Result<Nonce, LedgerError> {
        let expected = self.nonce_of(account);
        if got < expected {
            return Err(LedgerError::NonceReplay { expected, got });
        }
        if got > expected {
            return Err(LedgerError::NonceGap { expected, got });
        }
        // Exact-next nonce at u64::MAX can never be advanced; fail closed
        // rather than wrapping to 0 and reopening replay (spec §3).
        expected.checked_add(1).ok_or(LedgerError::NonceExhausted)
    }

    fn burn_reserve(&self, asset: AssetId, amount: Amount) -> Result<Amount, LedgerError> {
        self.reserve(asset)
            .checked_sub(amount)
            .ok_or(LedgerError::ConservationViolated)
    }

    /// THE transition boundary (spec §4). Every successful transition
    /// appends at most one `WalRecord` to `wal` within the same call; a
    /// failed transition — including a failed WAL append — changes
    /// nothing.
    pub fn apply_transition(
        &mut self,
        transition: &Transition,
        sig: &dyn SignatureVerifier,
        deposits: &dyn DepositVerifier,
        l1_exits: &dyn L1ExitVerifier,
        wal: &mut dyn WalSink,
    ) -> Result<TransitionReceipt, LedgerError> {
        // Parked by default (STARK-PRIVATE-TRANSFER-SPEC §3.2): without
        // an explicit private verifier, `Transition::PrivateTransfer`
        // refuses with `InvalidStarkProof` and changes nothing.
        self.apply_transition_with_private(
            transition,
            sig,
            deposits,
            l1_exits,
            &RejectPrivateProofs,
            wal,
        )
    }

    /// The transition boundary with a STARK private-proof verifier
    /// (spec §3). Identical to `apply_transition` for every other
    /// variant; only `Transition::PrivateTransfer` consults `private`.
    pub fn apply_transition_with_private(
        &mut self,
        transition: &Transition,
        sig: &dyn SignatureVerifier,
        deposits: &dyn DepositVerifier,
        l1_exits: &dyn L1ExitVerifier,
        private: &dyn PrivateProofVerifier,
        wal: &mut dyn WalSink,
    ) -> Result<TransitionReceipt, LedgerError> {
        match transition {
            Transition::PegInCredit { proof, exit_precommitment } => {
                deposits.verify_deposit(proof)?;
                if proof.l1_confirmations < MIN_L1_CONFIRMATIONS {
                    return Err(LedgerError::DepositUnconfirmed);
                }
                if self.credited_deposits.contains(&proof.deposit_id) {
                    return Err(LedgerError::DepositAlreadyCredited);
                }
                if proof.amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                if let Some(pre) = exit_precommitment {
                    if pre.account != proof.account || pre.asset != proof.asset {
                        return Err(LedgerError::ExitPrecommitmentMismatch);
                    }
                    if let Some(existing) =
                        self.exit_precommitments.get(&(pre.account, pre.asset))
                    {
                        if existing != pre {
                            return Err(LedgerError::ExitPrecommitmentConflict);
                        }
                    }
                }
                let new_balance = self
                    .balance_of(&proof.account, proof.asset)
                    .checked_add(proof.amount)
                    .ok_or(LedgerError::AmountOverflow)?;
                // Reserve is checked too (I3/I4, [745-F1]): a credit to
                // a second holder can fit that holder's balance yet
                // overflow the asset reserve. Saturating here would
                // leave sum(balances) > reserve and lock the first
                // holder's exit behind a reserve underflow.
                let new_reserve = self
                    .reserve(proof.asset)
                    .checked_add(proof.amount)
                    .ok_or(LedgerError::AmountOverflow)?;
                let record = WalRecord::PegInCredited {
                    deposit_id: proof.deposit_id,
                    account: proof.account,
                    asset: proof.asset,
                    amount: proof.amount,
                    exit_precommitment: exit_precommitment.clone(),
                };
                append_wal(wal, &record)?;
                self.balances.insert((proof.account, proof.asset), new_balance);
                self.reserve.insert(proof.asset, new_reserve);
                self.credited_deposits.insert(proof.deposit_id);
                if let Some(pre) = exit_precommitment {
                    self.exit_precommitments.insert((pre.account, pre.asset), pre.clone());
                }
                self.transitions_in_current_epoch =
                    self.transitions_in_current_epoch.saturating_add(1);
                Ok(TransitionReceipt {
                    epoch: self.current_epoch,
                    kind: TransitionKind::PegInCredit,
                })
            }
            Transition::Transfer(st) => {
                let t = &st.transfer;
                if !sig.verify(&t.from, &t.signing_bytes(self.network), &st.signature) {
                    return Err(LedgerError::BadSignature);
                }
                let next = self.check_nonce(&t.from, t.nonce)?;
                if t.amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                let from_balance = self.balance_of(&t.from, t.asset);
                if from_balance < t.amount {
                    return Err(LedgerError::InsufficientBalance);
                }
                let new_to = if t.from == t.to {
                    from_balance
                } else {
                    self.balance_of(&t.to, t.asset)
                        .checked_add(t.amount)
                        .ok_or(LedgerError::AmountOverflow)?
                };
                let record = WalRecord::TransferApplied {
                    from: t.from,
                    to: t.to,
                    asset: t.asset,
                    amount: t.amount,
                    nonce: t.nonce,
                };
                append_wal(wal, &record)?;
                self.balances.insert((t.from, t.asset), from_balance - t.amount);
                self.balances.insert((t.to, t.asset), new_to);
                self.next_nonce.insert(t.from, next);
                self.transitions_in_current_epoch =
                    self.transitions_in_current_epoch.saturating_add(1);
                Ok(TransitionReceipt {
                    epoch: self.current_epoch,
                    kind: TransitionKind::Transfer,
                })
            }
            Transition::Exit(se) => self.apply_burn(se, true, sig, wal),
            Transition::PegOut(se) => self.apply_burn(se, false, sig, wal),
            Transition::ImportL1Exit { proof } => {
                // Frozen check order (spec §4 variant 5, §6).
                l1_exits.verify_l1_exit(proof)?;
                if proof.l1_confirmations < MIN_L1_CONFIRMATIONS {
                    return Err(LedgerError::L1ExitUnconfirmed);
                }
                if self.imported_l1_exits.contains(&proof.exit_id) {
                    return Err(LedgerError::L1ExitAlreadyImported);
                }
                let pre = self
                    .exit_precommitments
                    .get(&(proof.account, proof.asset))
                    .ok_or(LedgerError::ExitNoPrecommitment)?;
                if pre.l1_destination != proof.l1_destination {
                    return Err(LedgerError::ExitDestinationMismatch);
                }
                if proof.amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                let balance = self.balance_of(&proof.account, proof.asset);
                if balance < proof.amount {
                    return Err(LedgerError::InsufficientBalance);
                }
                let new_reserve = self.burn_reserve(proof.asset, proof.amount)?;
                let record = WalRecord::L1ExitImported {
                    exit_id: proof.exit_id,
                    account: proof.account,
                    asset: proof.asset,
                    amount: proof.amount,
                    l1_destination: proof.l1_destination,
                    l1_height: proof.l1_height,
                };
                append_wal(wal, &record)?;
                self.balances
                    .insert((proof.account, proof.asset), balance - proof.amount);
                self.reserve.insert(proof.asset, new_reserve);
                self.imported_l1_exits.insert(proof.exit_id);
                self.transitions_in_current_epoch =
                    self.transitions_in_current_epoch.saturating_add(1);
                Ok(TransitionReceipt {
                    epoch: self.current_epoch,
                    kind: TransitionKind::ImportL1Exit,
                })
            }
            Transition::EpochAnchor {
                epoch,
                state_commitment,
                payload_commitment,
                anchor_txid,
            } => {
                if *epoch != self.current_epoch {
                    return Err(LedgerError::AnchorEpochOutOfOrder {
                        expected: self.current_epoch,
                        got: *epoch,
                    });
                }
                if *state_commitment != self.state_commitment()? {
                    return Err(LedgerError::AnchorStateMismatch);
                }
                let new_epoch = epoch.checked_add(1).ok_or(LedgerError::AmountOverflow)?;
                let record = WalRecord::EpochAnchored {
                    epoch: *epoch,
                    state_commitment: *state_commitment,
                    payload_commitment: *payload_commitment,
                    anchor_txid: *anchor_txid,
                };
                append_wal(wal, &record)?;
                self.anchors
                    .insert(*epoch, (*state_commitment, *payload_commitment));
                self.anchored_transition_counts
                    .insert(*epoch, self.transitions_in_current_epoch);
                self.transitions_in_current_epoch = 0;
                self.current_epoch = new_epoch;
                Ok(TransitionReceipt {
                    epoch: *epoch,
                    kind: TransitionKind::EpochAnchor,
                })
            }
            Transition::UnwindEpoch { epoch } => {
                let most_recent = self.anchors.keys().next_back().copied();
                if most_recent != Some(*epoch) || self.current_epoch != epoch.saturating_add(1) {
                    return Err(LedgerError::UnwindUnknownEpoch);
                }
                if self.transitions_in_current_epoch > 0 {
                    return Err(LedgerError::UnwindPostAnchorActivity);
                }
                let record = WalRecord::EpochUnwound { epoch: *epoch };
                append_wal(wal, &record)?;
                self.anchors.remove(epoch);
                self.transitions_in_current_epoch =
                    self.anchored_transition_counts.remove(epoch).unwrap_or(0);
                self.current_epoch = *epoch;
                Ok(TransitionReceipt {
                    epoch: *epoch,
                    kind: TransitionKind::UnwindEpoch,
                })
            }
            Transition::PrivateTransfer(pt) => {
                self.apply_private_transfer(pt, sig, private, wal)
            }
        }
    }

    /// Note-tree state as `(frontier, empty_subtree_hashes, root)`,
    /// computing the empty tree through the verifier on first use.
    /// Pure: returns owned copies; callers store them only after the
    /// WAL append succeeds, so a refusal never half-initializes state.
    fn tree_snapshot(
        &self,
        private: &dyn PrivateProofVerifier,
    ) -> Result<
        (
            [[u8; 32]; NOTE_TREE_DEPTH],
            [[u8; 32]; NOTE_TREE_DEPTH + 1],
            [u8; 32],
        ),
        LedgerError,
    > {
        if let (Some(frontier), Some(empties), Some(root)) = (
            self.note_frontier,
            self.empty_subtree_hashes,
            self.current_note_root,
        ) {
            return Ok((frontier, empties, root));
        }
        let mut empties = [EMPTY_LEAF; NOTE_TREE_DEPTH + 1];
        for lvl in 0..NOTE_TREE_DEPTH {
            empties[lvl + 1] =
                private.hash_merkle_node(self.network, lvl as u8, &empties[lvl], &empties[lvl])?;
            validate_canonical_digest(&empties[lvl + 1])?;
        }
        let root = empties[NOTE_TREE_DEPTH];
        // A verifier whose empty root disagrees with its own Merkle
        // hash is inconsistent; refuse rather than anchor wrong roots.
        if root != private.empty_merkle_root(self.network) {
            return Err(LedgerError::InvalidStarkProof);
        }
        let mut frontier = [EMPTY_LEAF; NOTE_TREE_DEPTH];
        frontier.copy_from_slice(&empties[..NOTE_TREE_DEPTH]);
        Ok((frontier, empties, root))
    }

    fn insert_note(
        &self,
        private: &dyn PrivateProofVerifier,
        frontier: &mut [[u8; 32]; NOTE_TREE_DEPTH],
        empties: &[[u8; 32]; NOTE_TREE_DEPTH + 1],
        index: u64,
        commitment: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError> {
        let mut idx = index;
        let mut cur = *commitment;
        for lvl in 0..NOTE_TREE_DEPTH {
            cur = if idx % 2 == 0 {
                frontier[lvl] = cur;
                private.hash_merkle_node(self.network, lvl as u8, &cur, &empties[lvl])?
            } else {
                private.hash_merkle_node(self.network, lvl as u8, &frontier[lvl], &cur)?
            };
            validate_canonical_digest(&cur)?;
            idx >>= 1;
        }
        Ok(cur)
    }

    /// STARK private transfer (STARK-PRIVATE-TRANSFER-SPEC §1.3/§3).
    /// Check order is deliberate: cheap intake caps and canonicality
    /// first, then statement/state consistency, then shield signature,
    /// then the STARK verifier — so aliasing, unknown-root, and
    /// double-spend attacks are refused with their exact errors before
    /// any proof work, and every failure changes nothing (I4).
    fn apply_private_transfer(
        &mut self,
        pt: &PrivateTransfer,
        sig: &dyn SignatureVerifier,
        private: &dyn PrivateProofVerifier,
        wal: &mut dyn WalSink,
    ) -> Result<TransitionReceipt, LedgerError> {
        let st = &pt.statement;
        if pt.stark_proof.len() > MAX_STARK_PROOF_BYTES {
            return Err(LedgerError::ProofTooLarge);
        }
        if pt.encrypted_memos.len() > MAX_ENCRYPTED_MEMO_BYTES {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        validate_canonical_digest(&st.merkle_root)?;
        validate_canonical_digest(&st.nullifiers[0])?;
        validate_canonical_digest(&st.nullifiers[1])?;
        validate_canonical_digest(&st.new_commitments[0])?;
        validate_canonical_digest(&st.new_commitments[1])?;
        // Mode / delta / binding / auth must agree exactly (§3.1).
        let shield_next_nonce = match st.mode {
            PrivateDeltaMode::Transfer => {
                if st.delta_amount != 0
                    || st.bound_account.is_some()
                    || pt.shield_auth.is_some()
                {
                    return Err(LedgerError::InvalidPrivateStatement);
                }
                None
            }
            PrivateDeltaMode::Shield => {
                let auth = pt
                    .shield_auth
                    .as_ref()
                    .ok_or(LedgerError::InvalidPrivateStatement)?;
                if st.bound_account != Some(auth.from) {
                    return Err(LedgerError::InvalidPrivateStatement);
                }
                if st.delta_amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                let message = shield_signing_bytes(
                    self.network,
                    &auth.from,
                    st.asset,
                    st.delta_amount,
                    auth.nonce,
                    &st.new_commitments,
                );
                if !sig.verify(&auth.from, &message, &auth.signature) {
                    return Err(LedgerError::BadSignature);
                }
                Some(self.check_nonce(&auth.from, auth.nonce)?)
            }
            PrivateDeltaMode::Unshield => {
                if st.bound_account.is_none() || pt.shield_auth.is_some() {
                    return Err(LedgerError::InvalidPrivateStatement);
                }
                if st.delta_amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                None
            }
        };
        if st.nullifiers[0] == st.nullifiers[1] {
            return Err(LedgerError::DuplicateNullifierInTx);
        }
        if self.nullifiers.contains(&st.nullifiers[0])
            || self.nullifiers.contains(&st.nullifiers[1])
        {
            return Err(LedgerError::NullifierAlreadySpent);
        }
        if st.new_commitments[0] == EMPTY_LEAF || st.new_commitments[1] == EMPTY_LEAF {
            return Err(LedgerError::InvalidNoteCommitment);
        }
        if st.new_commitments[0] == st.new_commitments[1]
            || self.note_commitments.contains(&st.new_commitments[0])
            || self.note_commitments.contains(&st.new_commitments[1])
        {
            return Err(LedgerError::DuplicateNoteCommitment);
        }
        // Exit-guarantee capacity invariant:
        // 1. Stop new Shield/Transfer entries once the tree reaches
        //    `NOTE_TREE_ENTRY_CAP` so two-thirds of the tree remains
        //    reserved for Unshields (strictly more than one exit per
        //    live note even under worst-case fragmentation).
        // 2. If repeated partial Unshields ever fill the entire tree
        //    (`note_count > NOTE_TREE_CAPACITY - 2`), Unshield enters
        //    terminal drain mode: it still verifies the STARK proof,
        //    spends the nullifiers, and releases funds without inserting
        //    new leaves, so shielded coins can NEVER be trapped.
        if st.mode != PrivateDeltaMode::Unshield && self.note_count > NOTE_TREE_ENTRY_CAP - 2 {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        let terminal_drain =
            st.mode == PrivateDeltaMode::Unshield && self.note_count > NOTE_TREE_CAPACITY - 2;
        if terminal_drain {
            // Consensus zero-change enforcement: because terminal drain does
            // not insert new leaves into the full tree, both outputs MUST be
            // the canonical zero-value commitments bound to the spent
            // nullifiers (`amount == 0`, `pk_hash == EMPTY_LEAF`, `salt == nf`).
            // Combined with the STARK conservation & commitment constraints,
            // this mathematically prevents partial Unshields from silently
            // burning change.
            let expected_cm0 =
                private.terminal_drain_zero_commitment(self.network, st.asset, &st.nullifiers[0])?;
            let expected_cm1 =
                private.terminal_drain_zero_commitment(self.network, st.asset, &st.nullifiers[1])?;
            validate_canonical_digest(&expected_cm0)?;
            validate_canonical_digest(&expected_cm1)?;
            if st.new_commitments[0] != expected_cm0 || st.new_commitments[1] != expected_cm1 {
                return Err(LedgerError::InvalidPrivateStatement);
            }
        }
        let (mut frontier, empties, current_root) = self.tree_snapshot(private)?;
        let tree_was_uninitialized = self.note_frontier.is_none();
        if st.merkle_root != current_root
            && !self.valid_merkle_roots.contains(&st.merkle_root)
        {
            return Err(LedgerError::UnknownMerkleRoot);
        }
        // Turnstile accounting, precomputed with checked arithmetic.
        let supply = self.shielded_supply(st.asset);
        let (debit, credit, new_supply) = match st.mode {
            PrivateDeltaMode::Transfer => (None, None, supply),
            PrivateDeltaMode::Shield => {
                let from = st.bound_account.expect("checked above");
                let balance = self.balance_of(&from, st.asset);
                if balance < st.delta_amount {
                    return Err(LedgerError::InsufficientBalance);
                }
                let new_supply = supply
                    .checked_add(st.delta_amount)
                    .ok_or(LedgerError::AmountOverflow)?;
                (Some((from, balance - st.delta_amount)), None, new_supply)
            }
            PrivateDeltaMode::Unshield => {
                let to = st.bound_account.expect("checked above");
                let new_supply = supply
                    .checked_sub(st.delta_amount)
                    .ok_or(LedgerError::ShieldedTurnstileExceeded)?;
                let new_balance = self
                    .balance_of(&to, st.asset)
                    .checked_add(st.delta_amount)
                    .ok_or(LedgerError::AmountOverflow)?;
                (None, Some((to, new_balance)), new_supply)
            }
        };
        private.verify_private_transfer(self.network, st, &pt.stark_proof)?;
        let new_root = if terminal_drain {
            current_root
        } else {
            self.insert_note(
                private,
                &mut frontier,
                &empties,
                self.note_count,
                &st.new_commitments[0],
            )?;
            self.insert_note(
                private,
                &mut frontier,
                &empties,
                self.note_count + 1,
                &st.new_commitments[1],
            )?
        };
        let record = WalRecord::PrivateTransferApplied {
            asset: st.asset,
            mode: st.mode,
            delta_amount: st.delta_amount,
            bound_account: st.bound_account,
            merkle_root: st.merkle_root,
            nullifiers: st.nullifiers,
            new_commitments: st.new_commitments,
            shield_nonce: pt.shield_auth.as_ref().map(|a| a.nonce),
            new_merkle_root: new_root,
            proof_sha256: commitment::sha256(&pt.stark_proof),
        };
        append_wal(wal, &record)?;
        // Infallible mutation of precomputed values only.
        if tree_was_uninitialized {
            self.empty_subtree_hashes = Some(empties);
            self.valid_merkle_roots.push_back(current_root);
        }
        if !terminal_drain {
            self.note_frontier = Some(frontier);
            self.current_note_root = Some(new_root);
            self.valid_merkle_roots.push_back(new_root);
            while self.valid_merkle_roots.len() > MAX_HISTORICAL_MERKLE_ROOTS {
                self.valid_merkle_roots.pop_front();
            }
            self.note_count += 2;
        }
        self.nullifiers.insert(st.nullifiers[0]);
        self.nullifiers.insert(st.nullifiers[1]);
        self.note_commitments.insert(st.new_commitments[0]);
        self.note_commitments.insert(st.new_commitments[1]);
        self.shielded_pool_supply.insert(st.asset, new_supply);
        if let Some((from, balance)) = debit {
            self.balances.insert((from, st.asset), balance);
        }
        if let Some((to, balance)) = credit {
            self.balances.insert((to, st.asset), balance);
        }
        if st.mode == PrivateDeltaMode::Unshield {
            self.unsettled_unshields.push_back((
                st.bound_account.expect("checked above"),
                st.asset,
                st.delta_amount,
                st.nullifiers[0],
                st.nullifiers[1],
            ));
        }
        if let (Some(auth), Some(next)) = (&pt.shield_auth, shield_next_nonce) {
            self.next_nonce.insert(auth.from, next);
        }
        self.transitions_in_current_epoch = self.transitions_in_current_epoch.saturating_add(1);
        Ok(TransitionReceipt {
            epoch: self.current_epoch,
            kind: TransitionKind::PrivateTransfer,
        })
    }

    /// Pure batch validation shared by the live apply and WAL
    /// replay: validates a normalized batch (statements + consumed
    /// Shield nonces) against committed state and precomputes the
    /// balance/supply/nonce post-values. Performs ZERO
    /// `hash_merkle_node` calls (the snapshot-root check reads the
    /// stored current root, or the verifier's empty root before the
    /// tree exists), so it is safe to run before signature and
    /// STARK proof verification. Mutates nothing, so any refusal
    /// leaves zero pool state changed. Check order follows
    /// STARK-BATCHING-DESIGN §3.3: caps, canonicality, snapshot
    /// roots, nullifier/commitment uniqueness, then sequential
    /// nonce/turnstile accounting.
    fn validate_private_batch(
        &self,
        private: &dyn PrivateProofVerifier,
        roots: &[[u8; 32]],
        inputs: &[BatchEntryInput],
    ) -> Result<BatchValidation, LedgerError> {
        if roots.is_empty()
            || roots.len() > MAX_BATCH_ROOTS
            || inputs.is_empty()
            || inputs.len() > MAX_BATCH_TRANSFERS
        {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        for root in roots {
            validate_canonical_digest(root)?;
        }
        for input in inputs {
            let st = &input.statement;
            if usize::from(input.root_idx) >= roots.len()
                || st.merkle_root != roots[usize::from(input.root_idx)]
            {
                return Err(LedgerError::InvalidPrivateStatement);
            }
            validate_canonical_digest(&st.nullifiers[0])?;
            validate_canonical_digest(&st.nullifiers[1])?;
            validate_canonical_digest(&st.new_commitments[0])?;
            validate_canonical_digest(&st.new_commitments[1])?;
        }
        // No tree_snapshot here: computing the empty-subtree hashes
        // for an uninitialized tree would spend hash_merkle_node
        // calls before authentication. The stored root (or the
        // verifier's empty root, cross-checked against its own
        // hashes later in finish_batch_plan) is all the
        // snapshot-root rule needs.
        let current_root = match self.current_note_root {
            Some(root) => root,
            None => private.empty_merkle_root(self.network),
        };
        let mut distinct_roots = BTreeSet::new();
        for root in roots {
            if !distinct_roots.insert(*root) {
                return Err(LedgerError::InvalidPrivateStatement);
            }
            // Snapshot-root rule: only roots valid BEFORE the batch.
            // A chained spend needs a root this batch itself would
            // create, which is by construction absent here.
            if *root != current_root && !self.valid_merkle_roots.contains(root) {
                return Err(LedgerError::UnknownMerkleRoot);
            }
        }
        let mut batch_nfs = BTreeSet::new();
        for input in inputs {
            for nf in &input.statement.nullifiers {
                if batch_nfs.contains(nf) {
                    return Err(LedgerError::DuplicateNullifierInTx);
                }
                if self.nullifiers.contains(nf) {
                    return Err(LedgerError::NullifierAlreadySpent);
                }
                batch_nfs.insert(*nf);
            }
        }
        let mut batch_cms = BTreeSet::new();
        for input in inputs {
            for cm in &input.statement.new_commitments {
                if *cm == EMPTY_LEAF {
                    return Err(LedgerError::InvalidNoteCommitment);
                }
                if batch_cms.contains(cm) || self.note_commitments.contains(cm) {
                    return Err(LedgerError::DuplicateNoteCommitment);
                }
                batch_cms.insert(*cm);
            }
        }
        let batch_leaves = 2u64.saturating_mul(inputs.len() as u64);
        let has_non_unshield = inputs
            .iter()
            .any(|i| i.statement.mode != PrivateDeltaMode::Unshield);
        if has_non_unshield && self.note_count > NOTE_TREE_ENTRY_CAP.saturating_sub(batch_leaves) {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        if self.note_count > NOTE_TREE_CAPACITY.saturating_sub(batch_leaves) {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        let mut final_balances: BTreeMap<BalanceKey, Amount> = BTreeMap::new();
        let mut final_supply: BTreeMap<AssetId, Amount> = BTreeMap::new();
        let mut final_nonces: BTreeMap<AccountId, Nonce> = BTreeMap::new();
        let balance_now = |map: &BTreeMap<BalanceKey, Amount>, acct: &AccountId, asset: AssetId| {
            map.get(&(*acct, asset)).copied().unwrap_or_else(|| self.balance_of(acct, asset))
        };
        let supply_now = |map: &BTreeMap<AssetId, Amount>, asset: AssetId| {
            map.get(&asset).copied().unwrap_or_else(|| self.shielded_supply(asset))
        };
        for input in inputs {
            let st = &input.statement;
            match st.mode {
                PrivateDeltaMode::Transfer => {
                    if st.delta_amount != 0
                        || st.bound_account.is_some()
                        || input.shield_nonce.is_some()
                    {
                        return Err(LedgerError::InvalidPrivateStatement);
                    }
                }
                PrivateDeltaMode::Shield => {
                    let from = st.bound_account.ok_or(LedgerError::InvalidPrivateStatement)?;
                    let nonce = input.shield_nonce.ok_or(LedgerError::InvalidPrivateStatement)?;
                    if st.delta_amount == 0 {
                        return Err(LedgerError::ZeroAmount);
                    }
                    let expected = final_nonces
                        .get(&from)
                        .copied()
                        .unwrap_or_else(|| self.nonce_of(&from));
                    if nonce < expected {
                        return Err(LedgerError::NonceReplay { expected, got: nonce });
                    }
                    if nonce > expected {
                        return Err(LedgerError::NonceGap { expected, got: nonce });
                    }
                    let next = expected.checked_add(1).ok_or(LedgerError::NonceExhausted)?;
                    final_nonces.insert(from, next);
                    let balance = balance_now(&final_balances, &from, st.asset);
                    if balance < st.delta_amount {
                        return Err(LedgerError::InsufficientBalance);
                    }
                    final_balances.insert((from, st.asset), balance - st.delta_amount);
                    let supply = supply_now(&final_supply, st.asset)
                        .checked_add(st.delta_amount)
                        .ok_or(LedgerError::AmountOverflow)?;
                    final_supply.insert(st.asset, supply);
                }
                PrivateDeltaMode::Unshield => {
                    let to = st.bound_account.ok_or(LedgerError::InvalidPrivateStatement)?;
                    if input.shield_nonce.is_some() {
                        return Err(LedgerError::InvalidPrivateStatement);
                    }
                    if st.delta_amount == 0 {
                        return Err(LedgerError::ZeroAmount);
                    }
                    // Sequential turnstile: the running supply must
                    // never dip below zero at any wire-order step,
                    // even if a later Shield would replenish it.
                    let supply = supply_now(&final_supply, st.asset)
                        .checked_sub(st.delta_amount)
                        .ok_or(LedgerError::ShieldedTurnstileExceeded)?;
                    final_supply.insert(st.asset, supply);
                    let balance = balance_now(&final_balances, &to, st.asset)
                        .checked_add(st.delta_amount)
                        .ok_or(LedgerError::AmountOverflow)?;
                    final_balances.insert((to, st.asset), balance);
                }
            }
        }
        Ok(BatchValidation {
            final_balances,
            final_supply,
            final_nonces,
            statements: inputs.iter().map(|i| i.statement.clone()).collect(),
        })
    }

    /// Merkle frontier update for an already-validated batch: the
    /// `2 * N * NOTE_TREE_DEPTH` `hash_merkle_node` calls. Runs
    /// ONLY after Shield signatures and the batch STARK proof have
    /// verified (live path), or as part of WAL replay of a record
    /// the live path already authenticated. Mutates nothing.
    fn finish_batch_plan(
        &self,
        private: &dyn PrivateProofVerifier,
        validation: BatchValidation,
        inputs: &[BatchEntryInput],
    ) -> Result<BatchPlan, LedgerError> {
        let (mut frontier, empties, current_root) = self.tree_snapshot(private)?;
        let tree_was_uninitialized = self.note_frontier.is_none();
        let mut new_root = current_root;
        for (i, input) in inputs.iter().enumerate() {
            let base = self.note_count + 2 * i as u64;
            self.insert_note(private, &mut frontier, &empties, base, &input.statement.new_commitments[0])?;
            new_root = self.insert_note(
                private,
                &mut frontier,
                &empties,
                base + 1,
                &input.statement.new_commitments[1],
            )?;
        }
        Ok(BatchPlan {
            frontier,
            empties,
            current_root,
            tree_was_uninitialized,
            new_root,
            final_balances: validation.final_balances,
            final_supply: validation.final_supply,
            final_nonces: validation.final_nonces,
            statements: validation.statements,
        })
    }

    /// Infallible mutation of a validated batch plan. Pushes exactly
    /// ONE new post-batch root, so an `N = 100` batch cannot evict
    /// the 128-root window the way `N` single applies would.
    fn commit_private_batch(&mut self, plan: BatchPlan) {
        if plan.tree_was_uninitialized {
            self.empty_subtree_hashes = Some(plan.empties);
            self.valid_merkle_roots.push_back(plan.current_root);
        }
        self.note_frontier = Some(plan.frontier);
        self.current_note_root = Some(plan.new_root);
        self.valid_merkle_roots.push_back(plan.new_root);
        while self.valid_merkle_roots.len() > MAX_HISTORICAL_MERKLE_ROOTS {
            self.valid_merkle_roots.pop_front();
        }
        for st in &plan.statements {
            self.nullifiers.insert(st.nullifiers[0]);
            self.nullifiers.insert(st.nullifiers[1]);
            self.note_commitments.insert(st.new_commitments[0]);
            self.note_commitments.insert(st.new_commitments[1]);
            if st.mode == PrivateDeltaMode::Unshield {
                if let Some(to) = st.bound_account {
                    self.unsettled_unshields.push_back((
                        to,
                        st.asset,
                        st.delta_amount,
                        st.nullifiers[0],
                        st.nullifiers[1],
                    ));
                }
            }
        }
        self.note_count += 2 * plan.statements.len() as u64;
        for (asset, supply) in plan.final_supply {
            self.shielded_pool_supply.insert(asset, supply);
        }
        for (key, balance) in plan.final_balances {
            self.balances.insert(key, balance);
        }
        for (account, next) in plan.final_nonces {
            self.next_nonce.insert(account, next);
        }
        self.transitions_in_current_epoch = self.transitions_in_current_epoch.saturating_add(1);
    }

    /// STARK self-batching apply (STARK-BATCHING-DESIGN §3, slice
    /// 2A-1): ONE atomic batch under ONE proof. On success exactly
    /// one WAL record (`0x0b`, proof bytes never stored) is appended
    /// and exactly one post-batch root is pushed; if ANY entry fails
    /// any check, zero WAL records are appended and zero pool state
    /// mutates. Reached only through this explicit entry point —
    /// `Transition` and v1 Shield acceptance are unchanged, and no
    /// C++ consensus gate for `FEATURE_PRIVATE_BATCH` exists until
    /// slice 2A-3, so no consensus path calls this yet.
    pub fn apply_private_batch(
        &mut self,
        batch: &PrivateTransferBatch,
        sig: &dyn SignatureVerifier,
        batch_verifier: &dyn PrivateBatchVerifier,
        wal: &mut dyn WalSink,
    ) -> Result<TransitionReceipt, LedgerError> {
        if batch.stark_proof.len() > MAX_STARK_BATCH_PROOF_BYTES {
            return Err(LedgerError::ProofTooLarge);
        }
        if batch.entries.is_empty()
            || batch.entries.len() > MAX_BATCH_TRANSFERS
            || batch.roots.is_empty()
            || batch.roots.len() > MAX_BATCH_ROOTS
        {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        for entry in &batch.entries {
            if entry.encrypted_memos.len() > MAX_ENCRYPTED_MEMO_BYTES {
                return Err(LedgerError::InvalidPrivateStatement);
            }
            if entry.mode == PrivateDeltaMode::Shield {
                let auth = entry.shield_auth.as_ref().ok_or(LedgerError::InvalidPrivateStatement)?;
                if entry.bound_account != Some(auth.from) {
                    return Err(LedgerError::InvalidPrivateStatement);
                }
            }
        }
        let statements = batch.statements().ok_or(LedgerError::InvalidPrivateStatement)?;
        let inputs: Vec<BatchEntryInput> = batch
            .entries
            .iter()
            .zip(statements.iter())
            .map(|(entry, statement)| BatchEntryInput {
                statement: statement.clone(),
                root_idx: entry.root_idx,
                shield_nonce: entry.shield_auth.as_ref().map(|a| a.nonce),
            })
            .collect();
        // Authentication before any expensive work (§3.3, matching
        // the v1 order and error precedence): Shield signatures
        // first, then the zero-hash state validation, then the
        // STARK proof; the 2*N Merkle insertions run only after
        // all three succeed, so a forged signature or garbage
        // proof forces zero hash_merkle_node calls.
        for entry in &batch.entries {
            if entry.mode == PrivateDeltaMode::Shield {
                let auth = entry.shield_auth.as_ref().expect("checked above");
                let message = shield_signing_bytes(
                    self.network,
                    &auth.from,
                    entry.asset,
                    entry.delta_amount,
                    auth.nonce,
                    &entry.new_commitments,
                );
                if !sig.verify(&auth.from, &message, &auth.signature) {
                    return Err(LedgerError::BadSignature);
                }
            }
        }
        let private: &dyn PrivateProofVerifier = batch_verifier;
        let validation = self.validate_private_batch(private, &batch.roots, &inputs)?;
        batch_verifier.verify_private_batch(self.network, &batch.roots, &statements, &batch.stark_proof)?;
        let plan = self.finish_batch_plan(private, validation, &inputs)?;
        let record = WalRecord::PrivateBatchApplied {
            roots: batch.roots.clone(),
            entries: batch
                .entries
                .iter()
                .map(|e| WalBatchEntry {
                    asset: e.asset,
                    mode: e.mode,
                    delta_amount: e.delta_amount,
                    bound_account: e.bound_account,
                    root_idx: e.root_idx,
                    nullifiers: e.nullifiers,
                    new_commitments: e.new_commitments,
                    shield_nonce: e.shield_auth.as_ref().map(|a| a.nonce),
                })
                .collect(),
            new_merkle_root: plan.new_root,
            proof_sha256: commitment::sha256(&batch.stark_proof),
        };
        append_wal(wal, &record)?;
        self.commit_private_batch(plan);
        Ok(TransitionReceipt { epoch: self.current_epoch, kind: TransitionKind::PrivateBatch })
    }

    /// Shared accounting for `Exit` (pre-committed force-exit, tag 0x02)
    /// and `PegOut` (cooperative release, tag 0x03); the two paths verify
    /// distinct signing bytes and only `Exit` requires a pre-commitment.
    fn apply_burn(
        &mut self,
        se: &SignedExit,
        is_exit: bool,
        sig: &dyn SignatureVerifier,
        wal: &mut dyn WalSink,
    ) -> Result<TransitionReceipt, LedgerError> {
        let e = &se.exit;
        let message = if is_exit {
            e.signing_bytes(self.network)
        } else {
            e.pegout_signing_bytes(self.network)
        };
        if !sig.verify(&e.from, &message, &se.signature) {
            return Err(LedgerError::BadSignature);
        }
        let next = self.check_nonce(&e.from, e.nonce)?;
        if e.amount == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        if is_exit {
            let pre = self
                .exit_precommitments
                .get(&(e.from, e.asset))
                .ok_or(LedgerError::ExitNoPrecommitment)?;
            if pre.l1_destination != e.l1_destination {
                return Err(LedgerError::ExitDestinationMismatch);
            }
        }
        let balance = self.balance_of(&e.from, e.asset);
        if balance < e.amount {
            return Err(LedgerError::InsufficientBalance);
        }
        let new_reserve = self.burn_reserve(e.asset, e.amount)?;
        let record = if is_exit {
            WalRecord::ExitApplied {
                from: e.from,
                asset: e.asset,
                amount: e.amount,
                nonce: e.nonce,
                l1_destination: e.l1_destination,
            }
        } else {
            WalRecord::PegOutApplied {
                from: e.from,
                asset: e.asset,
                amount: e.amount,
                nonce: e.nonce,
                l1_destination: e.l1_destination,
            }
        };
        append_wal(wal, &record)?;
        self.balances.insert((e.from, e.asset), balance - e.amount);
        self.reserve.insert(e.asset, new_reserve);
        self.next_nonce.insert(e.from, next);
        self.transitions_in_current_epoch = self.transitions_in_current_epoch.saturating_add(1);
        Ok(TransitionReceipt {
            epoch: self.current_epoch,
            kind: if is_exit {
                TransitionKind::Exit
            } else {
                TransitionKind::PegOut
            },
        })
    }

    /// Replay one decoded record, re-validating it against the state it
    /// produces. Only reachable from `replay_for_network`; failed replay
    /// yields no state at all (I11).
    fn apply_record(
        &mut self,
        record: &WalRecord,
        private: Option<&dyn PrivateProofVerifier>,
    ) -> Result<(), LedgerError> {
        match record {
            WalRecord::PegInCredited {
                deposit_id,
                account,
                asset,
                amount,
                exit_precommitment,
            } => {
                if *amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                if self.credited_deposits.contains(deposit_id) {
                    return Err(LedgerError::DepositAlreadyCredited);
                }
                if let Some(pre) = exit_precommitment {
                    if pre.account != *account || pre.asset != *asset {
                        return Err(LedgerError::ExitPrecommitmentMismatch);
                    }
                    if let Some(existing) = self.exit_precommitments.get(&(*account, *asset)) {
                        if existing != pre {
                            return Err(LedgerError::ExitPrecommitmentConflict);
                        }
                    }
                }
                let new_balance = self
                    .balance_of(account, *asset)
                    .checked_add(*amount)
                    .ok_or(LedgerError::AmountOverflow)?;
                // Checked like the live path (I3, [745-F1]): a WAL
                // whose credits overflow the reserve could not have
                // been produced by apply_transition, so refuse replay.
                let new_reserve = self
                    .reserve(*asset)
                    .checked_add(*amount)
                    .ok_or(LedgerError::AmountOverflow)?;
                self.balances.insert((*account, *asset), new_balance);
                self.reserve.insert(*asset, new_reserve);
                self.credited_deposits.insert(*deposit_id);
                if let Some(pre) = exit_precommitment {
                    self.exit_precommitments.insert((*account, *asset), pre.clone());
                }
                self.transitions_in_current_epoch =
                    self.transitions_in_current_epoch.saturating_add(1);
                Ok(())
            }
            WalRecord::TransferApplied { from, to, asset, amount, nonce } => {
                if *amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                let next = self.check_nonce(from, *nonce)?;
                let from_balance = self.balance_of(from, *asset);
                if from_balance < *amount {
                    return Err(LedgerError::InsufficientBalance);
                }
                let new_to = if from == to {
                    from_balance
                } else {
                    self.balance_of(to, *asset)
                        .checked_add(*amount)
                        .ok_or(LedgerError::AmountOverflow)?
                };
                self.balances.insert((*from, *asset), from_balance - amount);
                self.balances.insert((*to, *asset), new_to);
                self.next_nonce.insert(*from, next);
                self.transitions_in_current_epoch =
                    self.transitions_in_current_epoch.saturating_add(1);
                Ok(())
            }
            WalRecord::ExitApplied {
                from,
                asset,
                amount,
                nonce,
                l1_destination,
            } => {
                if *amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                // Replay enforces the same precommitment binding as the
                // live Exit path; a WAL the live path could not have
                // produced must refuse rather than burn.
                let pre = self
                    .exit_precommitments
                    .get(&(*from, *asset))
                    .ok_or(LedgerError::ExitNoPrecommitment)?;
                if pre.l1_destination != *l1_destination {
                    return Err(LedgerError::ExitDestinationMismatch);
                }
                let next = self.check_nonce(from, *nonce)?;
                let balance = self.balance_of(from, *asset);
                if balance < *amount {
                    return Err(LedgerError::InsufficientBalance);
                }
                let new_reserve = self.burn_reserve(*asset, *amount)?;
                self.balances.insert((*from, *asset), balance - amount);
                self.reserve.insert(*asset, new_reserve);
                self.next_nonce.insert(*from, next);
                self.transitions_in_current_epoch =
                    self.transitions_in_current_epoch.saturating_add(1);
                Ok(())
            }
            WalRecord::PegOutApplied { from, asset, amount, nonce, .. } => {
                if *amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                let next = self.check_nonce(from, *nonce)?;
                let balance = self.balance_of(from, *asset);
                if balance < *amount {
                    return Err(LedgerError::InsufficientBalance);
                }
                let new_reserve = self.burn_reserve(*asset, *amount)?;
                self.balances.insert((*from, *asset), balance - amount);
                self.reserve.insert(*asset, new_reserve);
                self.next_nonce.insert(*from, next);
                self.transitions_in_current_epoch =
                    self.transitions_in_current_epoch.saturating_add(1);
                Ok(())
            }
            WalRecord::EpochAnchored {
                epoch,
                state_commitment,
                payload_commitment,
                ..
            } => {
                if *epoch != self.current_epoch {
                    return Err(LedgerError::AnchorEpochOutOfOrder {
                        expected: self.current_epoch,
                        got: *epoch,
                    });
                }
                if *state_commitment != self.state_commitment()? {
                    return Err(LedgerError::AnchorStateMismatch);
                }
                let new_epoch = epoch.checked_add(1).ok_or(LedgerError::AmountOverflow)?;
                self.anchors.insert(*epoch, (*state_commitment, *payload_commitment));
                self.anchored_transition_counts
                    .insert(*epoch, self.transitions_in_current_epoch);
                self.transitions_in_current_epoch = 0;
                self.current_epoch = new_epoch;
                Ok(())
            }
            WalRecord::EpochUnwound { epoch } => {
                let most_recent = self.anchors.keys().next_back().copied();
                if most_recent != Some(*epoch) || self.current_epoch != epoch.saturating_add(1) {
                    return Err(LedgerError::UnwindUnknownEpoch);
                }
                if self.transitions_in_current_epoch > 0 {
                    return Err(LedgerError::UnwindPostAnchorActivity);
                }
                self.anchors.remove(epoch);
                self.transitions_in_current_epoch =
                    self.anchored_transition_counts.remove(epoch).unwrap_or(0);
                self.current_epoch = *epoch;
                Ok(())
            }
            WalRecord::L1ExitImported {
                exit_id,
                account,
                asset,
                amount,
                l1_destination,
                ..
            } => {
                if *amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                if self.imported_l1_exits.contains(exit_id) {
                    return Err(LedgerError::L1ExitAlreadyImported);
                }
                let pre = self
                    .exit_precommitments
                    .get(&(*account, *asset))
                    .ok_or(LedgerError::ExitNoPrecommitment)?;
                if pre.l1_destination != *l1_destination {
                    return Err(LedgerError::ExitDestinationMismatch);
                }
                let balance = self.balance_of(account, *asset);
                if balance < *amount {
                    return Err(LedgerError::InsufficientBalance);
                }
                let new_reserve = self.burn_reserve(*asset, *amount)?;
                self.balances.insert((*account, *asset), balance - amount);
                self.reserve.insert(*asset, new_reserve);
                self.imported_l1_exits.insert(*exit_id);
                self.transitions_in_current_epoch =
                    self.transitions_in_current_epoch.saturating_add(1);
                Ok(())
            }
            WalRecord::PrivateTransferApplied {
                asset,
                mode,
                delta_amount,
                bound_account,
                merkle_root,
                nullifiers,
                new_commitments,
                shield_nonce,
                new_merkle_root,
                ..
            } => {
                let private = private.ok_or(LedgerError::PrivateVerifierRequired)?;
                validate_canonical_digest(merkle_root)?;
                validate_canonical_digest(&nullifiers[0])?;
                validate_canonical_digest(&nullifiers[1])?;
                validate_canonical_digest(&new_commitments[0])?;
                validate_canonical_digest(&new_commitments[1])?;
                validate_canonical_digest(new_merkle_root)?;
                let shield_next = match mode {
                    PrivateDeltaMode::Transfer => {
                        if *delta_amount != 0
                            || bound_account.is_some()
                            || shield_nonce.is_some()
                        {
                            return Err(LedgerError::InvalidPrivateStatement);
                        }
                        None
                    }
                    PrivateDeltaMode::Shield => {
                        if *delta_amount == 0 {
                            return Err(LedgerError::ZeroAmount);
                        }
                        let from = bound_account
                            .ok_or(LedgerError::InvalidPrivateStatement)?;
                        let nonce = shield_nonce
                            .ok_or(LedgerError::InvalidPrivateStatement)?;
                        Some((from, self.check_nonce(&from, nonce)?))
                    }
                    PrivateDeltaMode::Unshield => {
                        if *delta_amount == 0 {
                            return Err(LedgerError::ZeroAmount);
                        }
                        if bound_account.is_none() || shield_nonce.is_some() {
                            return Err(LedgerError::InvalidPrivateStatement);
                        }
                        None
                    }
                };
                if nullifiers[0] == nullifiers[1] {
                    return Err(LedgerError::DuplicateNullifierInTx);
                }
                if self.nullifiers.contains(&nullifiers[0])
                    || self.nullifiers.contains(&nullifiers[1])
                {
                    return Err(LedgerError::NullifierAlreadySpent);
                }
                if new_commitments[0] == EMPTY_LEAF || new_commitments[1] == EMPTY_LEAF {
                    return Err(LedgerError::InvalidNoteCommitment);
                }
                if new_commitments[0] == new_commitments[1]
                    || self.note_commitments.contains(&new_commitments[0])
                    || self.note_commitments.contains(&new_commitments[1])
                {
                    return Err(LedgerError::DuplicateNoteCommitment);
                }
                if *mode != PrivateDeltaMode::Unshield
                    && self.note_count > NOTE_TREE_ENTRY_CAP - 2
                {
                    return Err(LedgerError::InvalidPrivateStatement);
                }
                let terminal_drain = *mode == PrivateDeltaMode::Unshield
                    && self.note_count > NOTE_TREE_CAPACITY - 2;
                if terminal_drain {
                    let expected_cm0 = private.terminal_drain_zero_commitment(
                        self.network,
                        *asset,
                        &nullifiers[0],
                    )?;
                    let expected_cm1 = private.terminal_drain_zero_commitment(
                        self.network,
                        *asset,
                        &nullifiers[1],
                    )?;
                    validate_canonical_digest(&expected_cm0)?;
                    validate_canonical_digest(&expected_cm1)?;
                    if new_commitments[0] != expected_cm0 || new_commitments[1] != expected_cm1 {
                        return Err(LedgerError::InvalidPrivateStatement);
                    }
                }
                let (mut frontier, empties, current_root) = self.tree_snapshot(private)?;
                let tree_was_uninitialized = self.note_frontier.is_none();
                if *merkle_root != current_root
                    && !self.valid_merkle_roots.contains(merkle_root)
                {
                    return Err(LedgerError::UnknownMerkleRoot);
                }
                let supply = self.shielded_supply(*asset);
                let (debit, credit, new_supply) = match mode {
                    PrivateDeltaMode::Transfer => (None, None, supply),
                    PrivateDeltaMode::Shield => {
                        let from = bound_account.expect("checked above");
                        let balance = self.balance_of(&from, *asset);
                        if balance < *delta_amount {
                            return Err(LedgerError::InsufficientBalance);
                        }
                        let new_supply = supply
                            .checked_add(*delta_amount)
                            .ok_or(LedgerError::AmountOverflow)?;
                        (Some((from, balance - delta_amount)), None, new_supply)
                    }
                    PrivateDeltaMode::Unshield => {
                        let to = bound_account.expect("checked above");
                        let new_supply = supply
                            .checked_sub(*delta_amount)
                            .ok_or(LedgerError::ShieldedTurnstileExceeded)?;
                        let new_balance = self
                            .balance_of(&to, *asset)
                            .checked_add(*delta_amount)
                            .ok_or(LedgerError::AmountOverflow)?;
                        (None, Some((to, new_balance)), new_supply)
                    }
                };
                let computed_root = if terminal_drain {
                    current_root
                } else {
                    self.insert_note(
                        private,
                        &mut frontier,
                        &empties,
                        self.note_count,
                        &new_commitments[0],
                    )?;
                    self.insert_note(
                        private,
                        &mut frontier,
                        &empties,
                        self.note_count + 1,
                        &new_commitments[1],
                    )?
                };
                // A WAL whose stored root the verifier cannot reproduce
                // could not have been produced by apply_transition.
                if computed_root != *new_merkle_root {
                    return Err(LedgerError::InvalidStarkProof);
                }
                if tree_was_uninitialized {
                    self.empty_subtree_hashes = Some(empties);
                    self.valid_merkle_roots.push_back(current_root);
                }
                if !terminal_drain {
                    self.note_frontier = Some(frontier);
                    self.current_note_root = Some(computed_root);
                    self.valid_merkle_roots.push_back(computed_root);
                    while self.valid_merkle_roots.len() > MAX_HISTORICAL_MERKLE_ROOTS {
                        self.valid_merkle_roots.pop_front();
                    }
                    self.note_count += 2;
                }
                self.nullifiers.insert(nullifiers[0]);
                self.nullifiers.insert(nullifiers[1]);
                self.note_commitments.insert(new_commitments[0]);
                self.note_commitments.insert(new_commitments[1]);
                self.shielded_pool_supply.insert(*asset, new_supply);
                if let Some((from, balance)) = debit {
                    self.balances.insert((from, *asset), balance);
                }
                if let Some((to, balance)) = credit {
                    self.balances.insert((to, *asset), balance);
                }
                if let Some((from, next)) = shield_next {
                    self.next_nonce.insert(from, next);
                }
                if *mode == PrivateDeltaMode::Unshield {
                    self.unsettled_unshields.push_back((
                        bound_account.expect("checked above"),
                        *asset,
                        *delta_amount,
                        nullifiers[0],
                        nullifiers[1],
                    ));
                }
                self.transitions_in_current_epoch =
                    self.transitions_in_current_epoch.saturating_add(1);
                Ok(())
            }
            WalRecord::PrivateBatchApplied { roots, entries, new_merkle_root, .. } => {
                let private = private.ok_or(LedgerError::PrivateVerifierRequired)?;
                validate_canonical_digest(new_merkle_root)?;
                let mut inputs = Vec::with_capacity(entries.len());
                for e in entries {
                    let merkle_root = *roots
                        .get(usize::from(e.root_idx))
                        .ok_or(LedgerError::InvalidPrivateStatement)?;
                    inputs.push(BatchEntryInput {
                        statement: PrivateTransferStatement {
                            asset: e.asset,
                            mode: e.mode,
                            delta_amount: e.delta_amount,
                            bound_account: e.bound_account,
                            merkle_root,
                            nullifiers: e.nullifiers,
                            new_commitments: e.new_commitments,
                        },
                        root_idx: e.root_idx,
                        shield_nonce: e.shield_nonce,
                    });
                }
                // Same validation core as the live path: a batch WAL
                // record that could not have been produced by
                // `apply_private_batch` refuses replay.
                let validation = self.validate_private_batch(private, roots, &inputs)?;
                let plan = self.finish_batch_plan(private, validation, &inputs)?;
                if plan.new_root != *new_merkle_root {
                    return Err(LedgerError::InvalidStarkProof);
                }
                self.commit_private_batch(plan);
                Ok(())
            }
            WalRecord::PrivateUnshieldSettled {
                account,
                asset,
                amount,
                nullifiers,
            } => {
                // Live settle only writes this record against an
                // applied, unsettled Unshield with exactly these
                // fields (nullifiers included); a WAL without one
                // could not have been produced by the live path.
                let pos = self
                    .unsettled_unshields
                    .iter()
                    .position(|u| {
                        u.0 == *account
                            && u.1 == *asset
                            && u.2 == *amount
                            && u.3 == nullifiers[0]
                            && u.4 == nullifiers[1]
                    })
                    .ok_or(LedgerError::InvalidPrivateStatement)?;
                self.apply_unshield_settle_at(pos, account, *asset, *amount)
            }
            WalRecord::PrivateUnshieldSettledLegacy {
                account,
                asset,
                amount,
            } => {
                // #767 rule: settle by (account, asset, amount)
                // alone, failing closed on no match or on
                // ambiguous matches (see resolve_legacy_*).
                let pos = self.resolve_legacy_unshield_settle(account, asset, amount)?;
                self.apply_unshield_settle_at(pos, account, *asset, *amount)
            }
        }
    }

    /// Burn the release of one already-applied Unshield out of the
    /// ledger: debit its `delta_amount` from its bound account's
    /// balance and from the asset reserve, WAL-first like every
    /// other mutation. The consensus FFI calls this in the same
    /// apply as an accepted Unshield (whose credit it reverses)
    /// because the transparent side settles on L1 tallies instead —
    /// without it, repeated shield/unshield cycles would leave
    /// ever-growing ledger balances and reserve behind (issue #751
    /// B-7). Preserves `total_balances + shielded_supply == reserve`.
    ///
    /// This is not a general burn: `statement` must name an
    /// Unshield this state applied and has not settled yet (tracked
    /// in `unsettled_unshields`, populated only by a proof-verified
    /// `apply_transition` or its WAL replay), so the only balance
    /// it can debit is the credit that Unshield itself made, for
    /// exactly its amount, exactly once. A forged, mismatched or
    /// repeated settle refuses with `InvalidPrivateStatement` and
    /// changes nothing.
    pub fn settle_private_unshield(
        &mut self,
        statement: &PrivateTransferStatement,
        wal: &mut dyn WalSink,
    ) -> Result<(), LedgerError> {
        if statement.mode != PrivateDeltaMode::Unshield {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        let Some(account) = statement.bound_account else {
            return Err(LedgerError::InvalidPrivateStatement);
        };
        let pos = self.unsettled_unshields.iter().position(|u| {
            u.0 == account
                && u.1 == statement.asset
                && u.2 == statement.delta_amount
                && u.3 == statement.nullifiers[0]
                && u.4 == statement.nullifiers[1]
        });
        let Some(pos) = pos else {
            return Err(LedgerError::InvalidPrivateStatement);
        };
        let (asset, amount) = (statement.asset, statement.delta_amount);
        if amount == 0 {
            return Err(LedgerError::ZeroAmount);
        }
        let balance = self.balance_of(&account, asset);
        if balance < amount {
            return Err(LedgerError::InsufficientBalance);
        }
        let new_reserve = self.burn_reserve(asset, amount)?;
        let record = WalRecord::PrivateUnshieldSettled {
            account,
            asset,
            amount,
            nullifiers: statement.nullifiers,
        };
        append_wal(wal, &record)?;
        self.unsettled_unshields.remove(pos);
        self.balances.insert((account, asset), balance - amount);
        self.reserve.insert(asset, new_reserve);
        // A settle is a transition in the epoch: omitting it would
        // leave the [743-F5] UnwindEpoch guard seeing an untouched
        // epoch after state moved in it.
        self.transitions_in_current_epoch = self.transitions_in_current_epoch.saturating_add(1);
        Ok(())
    }

    // --- Pure reads over committed state (no security logic). ---

    pub fn balance_of(&self, account: &AccountId, asset: AssetId) -> Amount {
        self.balances.get(&(*account, asset)).copied().unwrap_or(0)
    }

    pub fn nonce_of(&self, account: &AccountId) -> Nonce {
        self.next_nonce.get(account).copied().unwrap_or(0)
    }

    pub fn reserve(&self, asset: AssetId) -> Amount {
        self.reserve.get(&asset).copied().unwrap_or(0)
    }

    pub fn total_balances(&self, asset: AssetId) -> Amount {
        // Checked, never saturating ([745-F1]): saturation here masked
        // sum(balances) > reserve behind a total == reserve read. The
        // frozen signature returns u64 (spec §4), and under I3/I4 the
        // sum cannot overflow — every credit is checked against both
        // the holder balance and the reserve, live and on replay — so
        // an overflow is an internal invariant break and must fail
        // loudly rather than silently clamp.
        self.balances
            .iter()
            .filter(|((_, a), _)| *a == asset)
            .try_fold(0u64, |acc, (_, v)| acc.checked_add(*v))
            .expect("conservation invariant: sum(balances) exceeds u64::MAX")
    }

    pub fn current_epoch(&self) -> EpochId {
        self.current_epoch
    }

    pub fn deposit_already_credited(&self, deposit_id: &[u8; 36]) -> bool {
        self.credited_deposits.contains(deposit_id)
    }

    pub fn l1_exit_already_imported(&self, exit_id: &ExitId) -> bool {
        self.imported_l1_exits.contains(exit_id)
    }

    pub fn exit_precommitment(
        &self,
        account: &AccountId,
        asset: AssetId,
    ) -> Option<&ExitPrecommitment> {
        self.exit_precommitments.get(&(*account, asset))
    }

    /// Commitment over the produced state (spec §4); anchors must name
    /// exactly this value (I7). Byte layout pinned in `commitment.rs`.
    pub fn state_commitment(&self) -> Result<[u8; 32], LedgerError> {
        // v1 layout while the private pool is untouched, so the frozen
        // Slice B vectors and every pre-private anchor keep verifying;
        // v2 once any note has landed (spec §3.2, irreversible because
        // the tree is append-only).
        if self.note_count == 0 && self.nullifiers.is_empty() {
            return Ok(commitment::compute(
                self.network,
                self.current_epoch,
                &self.balances,
                &self.next_nonce,
                &self.reserve,
                &self.credited_deposits,
                &self.imported_l1_exits,
                &self.exit_precommitments,
            ));
        }
        let private = commitment::PrivateCommitmentData {
            shielded_supply: &self.shielded_pool_supply,
            note_count: self.note_count,
            note_root: self.current_note_root.unwrap_or(EMPTY_LEAF),
            nullifiers: &self.nullifiers,
        };
        Ok(commitment::compute_with_private(
            self.network,
            self.current_epoch,
            &self.balances,
            &self.next_nonce,
            &self.reserve,
            &self.credited_deposits,
            &self.imported_l1_exits,
            &self.exit_precommitments,
            &private,
        ))
    }

    /// Shielded (private) pool supply for `asset` (spec §1.3, I4').
    pub fn shielded_supply(&self, asset: AssetId) -> Amount {
        self.shielded_pool_supply.get(&asset).copied().unwrap_or(0)
    }

    pub fn nullifier_spent(&self, nullifier: &[u8; 32]) -> bool {
        self.nullifiers.contains(nullifier)
    }

    pub fn note_commitment_exists(&self, commitment: &[u8; 32]) -> bool {
        self.note_commitments.contains(commitment)
    }

    pub fn note_count(&self) -> u64 {
        self.note_count
    }

    /// True once `note_count` has reached `NOTE_TREE_ENTRY_CAP`: new `Shield`
    /// and `Transfer` transitions are refused while `Unshield` exits remain
    /// unconditionally open.
    pub fn is_exit_only_mode(&self) -> bool {
        self.note_count > NOTE_TREE_ENTRY_CAP - 2
    }

    /// True once the entire `2^NOTE_TREE_DEPTH` Merkle tree is full: `Unshield`
    /// still executes in terminal drain mode without inserting new leaves.
    pub fn is_terminal_drain_mode(&self) -> bool {
        self.note_count > NOTE_TREE_CAPACITY - 2
    }

    /// Number of 2-leaf `Shield`/`Transfer` transactions remaining before the
    /// pool enters exit-only mode.
    pub fn remaining_entry_slots(&self) -> u64 {
        NOTE_TREE_ENTRY_CAP.saturating_sub(self.note_count) / 2
    }

    /// Current note-tree root; `None` until the first private transfer
    /// initializes the tree through a verifier.
    pub fn current_note_root(&self) -> Option<[u8; 32]> {
        self.current_note_root
    }

    pub fn is_known_merkle_root(&self, root: &[u8; 32]) -> bool {
        self.current_note_root == Some(*root) || self.valid_merkle_roots.contains(root)
    }

    /// Number of roots in the historical window (capped at
    /// `MAX_HISTORICAL_MERKLE_ROOTS`). A batch apply grows this by
    /// exactly one (the single post-batch root), never by `N`.
    pub fn valid_merkle_root_count(&self) -> usize {
        self.valid_merkle_roots.len()
    }

    /// Hash-by-default DA status (spec §8, I8).
    pub fn payload_status(
        &self,
        epoch: EpochId,
        oracle: &dyn PayloadAvailability,
    ) -> PayloadStatus {
        match self.anchors.get(&epoch) {
            None => PayloadStatus::UnknownEpoch,
            Some((_, payload_commitment)) => {
                if oracle.payload_available(epoch, payload_commitment) {
                    PayloadStatus::Available
                } else {
                    PayloadStatus::WithheldEscalated
                }
            }
        }
    }
}

/// Pure, verifier-free wallet sync view extracted from a private-pool WAL
/// snapshot (`privatepool-<blockhash>.dat`). Gives any wallet everything it
/// needs to rebuild Merkle authentication paths and detect spent nullifiers
/// before building an `Unshield` exit proof.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrivatePoolWalSync {
    pub leaves: Vec<[u8; 32]>,
    pub spent_nullifiers: BTreeSet<[u8; 32]>,
    pub next_nonces: BTreeMap<AccountId, Nonce>,
    pub latest_root: Option<[u8; 32]>,
    pub exit_only_mode: bool,
    pub terminal_drain_mode: bool,
}

/// Decode a framed ledger WAL (validating every record's framing, tag, and
/// FNV-1a checksum; failing closed on truncation or corruption) and extract
/// the ordered Merkle leaves, spent nullifier set, account nonces, and pool
/// capacity mode for wallet exit synchronization.
pub fn extract_private_pool_sync_from_wal(
    wal_bytes: &[u8],
) -> Result<PrivatePoolWalSync, LedgerError> {
    let mut sync = PrivatePoolWalSync::default();
    let mut offset = 0usize;
    let mut note_count: u64 = 0;
    while offset < wal_bytes.len() {
        let (record, used) = WalRecord::decode(&wal_bytes[offset..])?;
        if used == 0 {
            return Err(LedgerError::WalTruncated);
        }
        match record {
            WalRecord::TransferApplied { from, nonce, .. }
            | WalRecord::ExitApplied { from, nonce, .. }
            | WalRecord::PegOutApplied { from, nonce, .. } => {
                sync.next_nonces.insert(from, nonce.saturating_add(1));
            }
            WalRecord::PrivateTransferApplied {
                mode,
                bound_account,
                nullifiers,
                new_commitments,
                shield_nonce,
                new_merkle_root,
                ..
            } => {
                sync.spent_nullifiers.insert(nullifiers[0]);
                sync.spent_nullifiers.insert(nullifiers[1]);
                let terminal_drain =
                    mode == PrivateDeltaMode::Unshield && note_count > NOTE_TREE_CAPACITY - 2;
                if !terminal_drain {
                    sync.leaves.push(new_commitments[0]);
                    sync.leaves.push(new_commitments[1]);
                    note_count = note_count.saturating_add(2);
                }
                sync.latest_root = Some(new_merkle_root);
                if let (Some(from), Some(nonce)) = (bound_account, shield_nonce) {
                    if mode == PrivateDeltaMode::Shield {
                        sync.next_nonces.insert(from, nonce.saturating_add(1));
                    }
                }
            }
            WalRecord::PrivateBatchApplied {
                entries,
                new_merkle_root,
                ..
            } => {
                for e in entries {
                    sync.spent_nullifiers.insert(e.nullifiers[0]);
                    sync.spent_nullifiers.insert(e.nullifiers[1]);
                    sync.leaves.push(e.new_commitments[0]);
                    sync.leaves.push(e.new_commitments[1]);
                    note_count = note_count.saturating_add(2);
                    if let (Some(from), Some(nonce)) = (e.bound_account, e.shield_nonce) {
                        if e.mode == PrivateDeltaMode::Shield {
                            sync.next_nonces.insert(from, nonce.saturating_add(1));
                        }
                    }
                }
                sync.latest_root = Some(new_merkle_root);
            }
            _ => {}
        }
        offset += used;
    }
    sync.exit_only_mode = note_count > NOTE_TREE_ENTRY_CAP - 2;
    sync.terminal_drain_mode = note_count > NOTE_TREE_CAPACITY - 2;
    Ok(sync)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{
        DepositProof, L1ExitProof, Signature, SignedTransfer, Transfer,
    };
    use crate::wal::WalRecord;

    struct AcceptSigs;
    impl SignatureVerifier for AcceptSigs {
        fn verify(&self, _account: &AccountId, _message: &[u8], _sig: &Signature) -> bool {
            true
        }
    }
    struct NoDeposits;
    impl DepositVerifier for NoDeposits {
        fn verify_deposit(&self, _proof: &DepositProof) -> Result<(), LedgerError> {
            Err(LedgerError::DepositUnconfirmed)
        }
    }
    struct NoExits;
    impl L1ExitVerifier for NoExits {
        fn verify_l1_exit(&self, _proof: &L1ExitProof) -> Result<(), LedgerError> {
            Err(LedgerError::L1ExitUnconfirmed)
        }
    }
    #[derive(Default)]
    struct VecWal {
        records: Vec<WalRecord>,
    }
    impl WalSink for VecWal {
        fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
            self.records.push(record.clone());
            Ok(())
        }
    }

    /// White-box only ([743-F5]): `NonceExhausted` is unreachable through
    /// the public API in test time (it needs 2^64 accepted transitions),
    /// so pin it here by constructing the boundary state directly. A
    /// transfer at `next_nonce == u64::MAX` must fail closed — applying
    /// it could only succeed by wrapping the nonce to 0 and reopening
    /// replay of the account's whole history. 
    #[test]
    fn nonce_exhaustion_fails_closed() {
        let alice = [0x11u8; 33];
        let bob = [0x22u8; 33];
        let mut state = LedgerState::new();
        state.balances.insert((alice, 31), 10);
        state.reserve.insert(31, 10);
        state.next_nonce.insert(alice, u64::MAX);
        let mut wal = VecWal::default();
        let t = Transition::Transfer(SignedTransfer {
            transfer: Transfer {
                from: alice,
                to: bob,
                asset: 31,
                amount: 1,
                nonce: u64::MAX,
            },
            signature: [0u8; 64],
        });
        let r = state.apply_transition(&t, &AcceptSigs, &NoDeposits, &NoExits, &mut wal);
        assert!(
            matches!(r, Err(LedgerError::NonceExhausted)),
            "nonce at u64::MAX must fail as NonceExhausted, got {r:?}"
        );
        assert_eq!(state.balance_of(&alice, 31), 10, "exhaustion refusal must change nothing");
        assert_eq!(state.nonce_of(&alice), u64::MAX);
        assert!(wal.records.is_empty(), "exhaustion refusal must not append to the WAL");
    }

    /// White-box only ([745-F1]): transfer credit-side overflow is
    /// unreachable through the public API under I4 — sum(balances) ==
    /// reserve <= u64::MAX bounds any sender by MAX - recipient — so
    /// pin the checked credit here with a directly constructed state
    /// whose balances deliberately exceed that bound. The transfer
    /// must refuse with AmountOverflow and change nothing.
    #[test]
    fn transfer_credit_overflow_refused_white_box() {
        let alice = [0x11u8; 33];
        let bob = [0x22u8; 33];
        let mut state = LedgerState::new();
        state.balances.insert((alice, 31), 100);
        state.balances.insert((bob, 31), u64::MAX - 5);
        state.reserve.insert(31, u64::MAX);
        let mut wal = VecWal::default();
        let t = Transition::Transfer(SignedTransfer {
            transfer: Transfer {
                from: alice,
                to: bob,
                asset: 31,
                amount: 10,
                nonce: 0,
            },
            signature: [0u8; 64],
        });
        let r = state.apply_transition(&t, &AcceptSigs, &NoDeposits, &NoExits, &mut wal);
        assert!(
            matches!(r, Err(LedgerError::AmountOverflow)),
            "credit past u64::MAX must fail as AmountOverflow, got {r:?}"
        );
        assert_eq!(state.balance_of(&alice, 31), 100, "overflow refusal must change nothing");
        assert_eq!(state.balance_of(&bob, 31), u64::MAX - 5);
        assert_eq!(state.nonce_of(&alice), 0, "overflow refusal must not consume the nonce");
        assert!(wal.records.is_empty(), "overflow refusal must not append to the WAL");
    }

    /// A hand-built WAL whose peg-in credits overflow the asset
    /// reserve across two holders could not have been produced by
    /// `apply_transition` ([745-F1]); replay must refuse it with
    /// AmountOverflow, not saturate the reserve and serve the state.
    #[test]
    fn replay_refuses_reserve_overflow_wal() {
        let alice = [0x11u8; 33];
        let bob = [0x22u8; 33];
        let recs = vec![
            WalRecord::PegInCredited {
                deposit_id: [3; 36],
                account: bob,
                asset: 31,
                amount: u64::MAX - 5,
                exit_precommitment: None,
            },
            WalRecord::PegInCredited {
                deposit_id: [4; 36],
                account: alice,
                asset: 31,
                amount: 100,
                exit_precommitment: None,
            },
        ];
        let mut bytes = Vec::new();
        for r in &recs {
            bytes.extend_from_slice(&r.encode().expect("encode"));
        }
        assert!(
            matches!(LedgerState::replay(&bytes), Err(LedgerError::AmountOverflow)),
            "reserve-overflow WAL must refuse replay as AmountOverflow"
        );
    }

    /// Replay must reproduce live state across an anchor, and must
    /// refuse an anchor record whose commitment was not produced by the
    /// records before it.
    #[test]
    fn replay_roundtrip_across_anchor() {
        let alice = [0x11u8; 33];
        let bob = [0x22u8; 33];
        let recs = vec![
            WalRecord::PegInCredited {
                deposit_id: [3; 36],
                account: alice,
                asset: 31,
                amount: 64,
                exit_precommitment: None,
            },
            WalRecord::TransferApplied { from: alice, to: bob, asset: 31, amount: 4, nonce: 0 },
        ];
        let mut bytes = Vec::new();
        for r in &recs {
            bytes.extend_from_slice(&r.encode().expect("encode"));
        }
        let pre = LedgerState::replay(&bytes).expect("replay pre-anchor");
        let commitment = pre.state_commitment().expect("commitment");
        let anchor = WalRecord::EpochAnchored {
            epoch: 0,
            state_commitment: commitment,
            payload_commitment: [0x50; 32],
            anchor_txid: [0xAA; 32],
        };
        bytes.extend_from_slice(&anchor.encode().expect("encode anchor"));
        let restored = LedgerState::replay(&bytes).expect("replay across anchor");
        assert_eq!(restored.balance_of(&alice, 31), 60);
        assert_eq!(restored.balance_of(&bob, 31), 4);
        assert_eq!(restored.nonce_of(&alice), 1);
        assert_eq!(restored.current_epoch(), 1);
        // A forged commitment in the anchor record must refuse replay.
        let mut forged = Vec::new();
        for r in &recs {
            forged.extend_from_slice(&r.encode().expect("encode"));
        }
        let mut bad = commitment;
        bad[0] ^= 0xFF;
        let bad_anchor = WalRecord::EpochAnchored {
            epoch: 0,
            state_commitment: bad,
            payload_commitment: [0x50; 32],
            anchor_txid: [0xAA; 32],
        };
        forged.extend_from_slice(&bad_anchor.encode().expect("encode bad anchor"));
        assert!(matches!(
            LedgerState::replay(&forged),
            Err(LedgerError::AnchorStateMismatch)
        ));
    }

    struct AcceptPrivate;
    impl PrivateProofVerifier for AcceptPrivate {
        fn empty_merkle_root(&self, network: LedgerNetwork) -> [u8; 32] {
            let mut cur = EMPTY_LEAF;
            for lvl in 0..NOTE_TREE_DEPTH {
                cur = self.hash_merkle_node(network, lvl as u8, &cur, &cur).unwrap();
            }
            cur
        }
        fn hash_merkle_node(
            &self,
            _network: LedgerNetwork,
            level: u8,
            left: &[u8; 32],
            right: &[u8; 32],
        ) -> Result<[u8; 32], LedgerError> {
            let mut out = [0u8; 32];
            for i in 0..32 {
                // Keep every 4-byte word strictly < BABY_BEAR_P (top byte < 0x78).
                out[i] = (left[i].wrapping_add(right[i]) ^ level.wrapping_add(i as u8)) & 0x3f;
            }
            if out == EMPTY_LEAF {
                out[31] = 1;
            }
            Ok(out)
        }
        fn verify_private_transfer(
            &self,
            _network: LedgerNetwork,
            _statement: &PrivateTransferStatement,
            _proof_bytes: &[u8],
        ) -> Result<(), LedgerError> {
            Ok(())
        }
        fn terminal_drain_zero_commitment(
            &self,
            _network: LedgerNetwork,
            asset: AssetId,
            nullifier: &[u8; 32],
        ) -> Result<[u8; 32], LedgerError> {
            let mut out = [0u8; 32];
            for i in 0..32 {
                out[i] = (nullifier[i] ^ (asset as u8).wrapping_add(0x55).wrapping_add(i as u8)) & 0x3f;
            }
            if out == EMPTY_LEAF {
                out[31] = 1;
            }
            Ok(out)
        }
    }

    fn canonical_digest(seed: u8) -> [u8; 32] {
        let mut d = [0u8; 32];
        d[31] = seed.max(1);
        d
    }

    /// Builds PegIn + Shield + Transfer + `unshields` through the
    /// live path and returns (live state, WAL bytes, last Unshield
    /// statement). No settle record is appended; callers add the
    /// current or legacy settle encoding themselves.
    fn build_private_wal_for_legacy_test(
        unshields: &[(u64, u8)],
    ) -> (LedgerState, Vec<u8>, PrivateTransferStatement) {
        struct AcceptDep;
        impl DepositVerifier for AcceptDep {
            fn verify_deposit(&self, _: &DepositProof) -> Result<(), LedgerError> {
                Ok(())
            }
        }
        struct ByteWal<'a>(&'a mut Vec<u8>);
        impl WalSink for ByteWal<'_> {
            fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
                self.0.extend_from_slice(&record.encode()?);
                Ok(())
            }
        }
        let alice = [0x11u8; 33];
        let asset = 1u32;
        let mut state = LedgerState::with_network(LedgerNetwork::Regtest);
        let mut wal_bytes = Vec::new();
        let dep = DepositProof {
            deposit_id: [0x66; 36],
            account: alice,
            asset,
            amount: 1_000,
            l1_height: 10,
            l1_confirmations: MIN_L1_CONFIRMATIONS,
        };
        state
            .apply_transition_with_private(
                &Transition::PegInCredit { proof: dep, exit_precommitment: None },
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut ByteWal(&mut wal_bytes),
            )
            .expect("peg-in");
        let (_, _, root0) = state.tree_snapshot(&AcceptPrivate).expect("root0");
        let shield = PrivateTransfer {
            statement: PrivateTransferStatement {
                asset,
                mode: PrivateDeltaMode::Shield,
                delta_amount: 500,
                bound_account: Some(alice),
                merkle_root: root0,
                nullifiers: [canonical_digest(41), canonical_digest(42)],
                new_commitments: [canonical_digest(43), canonical_digest(44)],
            },
            shield_auth: Some(crate::types::ShieldAuth {
                from: alice,
                nonce: 0,
                signature: [0u8; 64],
            }),
            stark_proof: vec![1u8; 8],
            encrypted_memos: Vec::new(),
        };
        state
            .apply_transition_with_private(
                &Transition::PrivateTransfer(shield),
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut ByteWal(&mut wal_bytes),
            )
            .expect("shield");
        let root1 = state.current_note_root().expect("root1");
        let transfer = PrivateTransfer {
            statement: PrivateTransferStatement {
                asset,
                mode: PrivateDeltaMode::Transfer,
                delta_amount: 0,
                bound_account: None,
                merkle_root: root1,
                nullifiers: [canonical_digest(45), canonical_digest(46)],
                new_commitments: [canonical_digest(47), canonical_digest(48)],
            },
            shield_auth: None,
            stark_proof: vec![2u8; 8],
            encrypted_memos: Vec::new(),
        };
        state
            .apply_transition_with_private(
                &Transition::PrivateTransfer(transfer),
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut ByteWal(&mut wal_bytes),
            )
            .expect("private transfer");
        let mut last_statement = None;
        for (i, (amount, seed)) in unshields.iter().enumerate() {
            let root = state.current_note_root().expect("unshield root");
            let pt = PrivateTransfer {
                statement: PrivateTransferStatement {
                    asset,
                    mode: PrivateDeltaMode::Unshield,
                    delta_amount: *amount,
                    bound_account: Some(alice),
                    merkle_root: root,
                    nullifiers: [canonical_digest(*seed), canonical_digest(seed + 1)],
                    new_commitments: [
                        canonical_digest(seed + 2),
                        canonical_digest(seed + 3),
                    ],
                },
                shield_auth: None,
                stark_proof: vec![3u8 + i as u8; 8],
                encrypted_memos: Vec::new(),
            };
            last_statement = Some(pt.statement.clone());
            state
                .apply_transition_with_private(
                    &Transition::PrivateTransfer(pt),
                    &AcceptSigs,
                    &AcceptDep,
                    &NoExits,
                    &AcceptPrivate,
                    &mut ByteWal(&mut wal_bytes),
                )
                .expect("unshield");
        }
        (state, wal_bytes, last_statement.expect("at least one unshield"))
    }

    #[test]
    fn legacy_767_unshield_settled_wal_restores_like_current_format() {
        let alice = [0x11u8; 33];
        let asset = 1u32;
        let (live, base_wal, unshield_stmt) =
            build_private_wal_for_legacy_test(&[(200, 51)]);
        // Current-format WAL: settle through the live path record.
        let mut live_settled = live.clone();
        struct ByteWal<'a>(&'a mut Vec<u8>);
        impl WalSink for ByteWal<'_> {
            fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
                self.0.extend_from_slice(&record.encode()?);
                Ok(())
            }
        }
        let mut current_wal = base_wal.clone();
        live_settled
            .settle_private_unshield(&unshield_stmt, &mut ByteWal(&mut current_wal))
            .expect("live settle");
        // #767-era WAL: same settle without nullifiers (framed 47).
        let legacy_record = WalRecord::PrivateUnshieldSettledLegacy {
            account: alice,
            asset,
            amount: 200,
        };
        let legacy_bytes = legacy_record.encode().expect("encode legacy");
        assert_eq!(
            u32::from_be_bytes(legacy_bytes[0..4].try_into().unwrap()),
            47,
            "legacy settle framed length must be 47"
        );
        let mut legacy_wal = base_wal.clone();
        legacy_wal.extend_from_slice(&legacy_bytes);

        let legacy_state = LedgerState::replay_for_network_with_private(
            &legacy_wal,
            LedgerNetwork::Regtest,
            &AcceptPrivate,
        )
        .expect("legacy WAL must restore");
        let current_state = LedgerState::replay_for_network_with_private(
            &current_wal,
            LedgerNetwork::Regtest,
            &AcceptPrivate,
        )
        .expect("current WAL must restore");
        for (label, s) in [("legacy", &legacy_state), ("current", &current_state)] {
            assert_eq!(s.shielded_supply(asset), 300, "{label} supply");
            assert_eq!(s.note_count(), 6, "{label} note count");
            assert_eq!(s.balance_of(&alice, asset), 500, "{label} balance");
            assert_eq!(s.reserve(asset), 800, "{label} reserve");
            assert_eq!(
                s.state_commitment().expect("commitment"),
                live_settled.state_commitment().expect("live commitment"),
                "{label} commitment must equal live settled state"
            );
        }
        assert_eq!(
            legacy_state.state_commitment().expect("legacy c"),
            current_state.state_commitment().expect("current c")
        );

        // Canonical replay upgrades the legacy record: the WAL a
        // restore persists next is byte-identical to current format.
        let (canon_state, canonical) =
            LedgerState::replay_for_network_with_private_canonical(
                &legacy_wal,
                LedgerNetwork::Regtest,
                &AcceptPrivate,
            )
            .expect("canonical legacy replay");
        assert_eq!(canonical, current_wal);
        assert_eq!(
            canon_state.state_commitment().expect("canon c"),
            current_state.state_commitment().expect("current c")
        );
        // An already-current WAL canonicalizes to itself.
        let (_, canonical_current) =
            LedgerState::replay_for_network_with_private_canonical(
                &current_wal,
                LedgerNetwork::Regtest,
                &AcceptPrivate,
            )
            .expect("canonical current replay");
        assert_eq!(canonical_current, current_wal);

        // Bad checksum on the legacy record is refused.
        let mut bad_checksum = legacy_wal.clone();
        *bad_checksum.last_mut().unwrap() ^= 0x01;
        assert!(LedgerState::replay_for_network_with_private(
            &bad_checksum,
            LedgerNetwork::Regtest,
            &AcceptPrivate
        )
        .is_err());
        // A legacy settle with no matching unsettled Unshield is refused.
        let mut no_match_wal = base_wal.clone();
        no_match_wal.extend_from_slice(
            &WalRecord::PrivateUnshieldSettledLegacy {
                account: alice,
                asset,
                amount: 999,
            }
            .encode()
            .expect("encode no-match legacy"),
        );
        assert!(matches!(
            LedgerState::replay_for_network_with_private(
                &no_match_wal,
                LedgerNetwork::Regtest,
                &AcceptPrivate
            ),
            Err(LedgerError::InvalidPrivateStatement)
        ));
        // A truncated legacy record is refused.
        let truncated = &legacy_wal[..legacy_wal.len() - 1];
        assert!(LedgerState::replay_for_network_with_private(
            truncated,
            LedgerNetwork::Regtest,
            &AcceptPrivate
        )
        .is_err());
        // Any other length for tag 0x0a is refused: a hand-built
        // 48-byte framed legacy record does not decode.
        let mut malformed = legacy_bytes.clone();
        malformed[3] = 48; // framed length 48, body unchanged
        malformed.insert(10, 0);
        let mut malformed_wal = base_wal.clone();
        malformed_wal.extend_from_slice(&malformed);
        assert!(LedgerState::replay_for_network_with_private(
            &malformed_wal,
            LedgerNetwork::Regtest,
            &AcceptPrivate
        )
        .is_err());
    }

    #[test]
    fn legacy_settle_with_ambiguous_unsettled_unshields_fails_closed() {
        let alice = [0x11u8; 33];
        // Two unsettled Unshields, same account/asset/amount (100),
        // different nullifiers: a legacy record cannot say which
        // one it settled, so replay must refuse rather than guess.
        let (_live, base_wal, _stmt) =
            build_private_wal_for_legacy_test(&[(100, 51), (100, 61)]);
        let mut legacy_wal = base_wal;
        legacy_wal.extend_from_slice(
            &WalRecord::PrivateUnshieldSettledLegacy {
                account: alice,
                asset: 1,
                amount: 100,
            }
            .encode()
            .expect("encode ambiguous legacy"),
        );
        assert!(matches!(
            LedgerState::replay_for_network_with_private(
                &legacy_wal,
                LedgerNetwork::Regtest,
                &AcceptPrivate
            ),
            Err(LedgerError::InvalidPrivateStatement)
        ));
    }

    /// Exit-guarantee invariant: once `note_count` reaches `NOTE_TREE_ENTRY_CAP`,
    /// new Shield and Transfer entries are refused while Unshield exits remain
    /// unconditionally open. Even if the full `2^NOTE_TREE_DEPTH` tree fills up,
    /// Unshield enters terminal drain mode (no leaf insertion) and still exits
    /// safely with full conservation, nullifier replay protection, settlement,
    /// and deterministic WAL replay.
    #[test]
    fn exit_reserve_and_terminal_full_tree_unshield_never_trap_coins() {
        let alice = [0x11u8; 33];
        let asset = 1u32;
        let mut state = LedgerState::with_network(LedgerNetwork::Regtest);
        let mut wal = VecWal::default();

        // Seed alice with 1_000 units and shield 500 units via normal path.
        let dep = DepositProof {
            deposit_id: [0x21; 36],
            account: alice,
            asset,
            amount: 1_000,
            l1_height: 100,
            l1_confirmations: MIN_L1_CONFIRMATIONS,
        };
        struct AcceptDep;
        impl DepositVerifier for AcceptDep {
            fn verify_deposit(&self, _: &DepositProof) -> Result<(), LedgerError> {
                Ok(())
            }
        }
        state
            .apply_transition_with_private(
                &Transition::PegInCredit { proof: dep, exit_precommitment: None },
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut wal,
            )
            .expect("peg-in");

        let (_, _, genesis_root) = state.tree_snapshot(&AcceptPrivate).expect("genesis root");
        let shield_pt = PrivateTransfer {
            statement: PrivateTransferStatement {
                asset,
                mode: PrivateDeltaMode::Shield,
                delta_amount: 500,
                bound_account: Some(alice),
                merkle_root: genesis_root,
                nullifiers: [canonical_digest(1), canonical_digest(2)],
                new_commitments: [canonical_digest(3), canonical_digest(4)],
            },
            shield_auth: Some(crate::types::ShieldAuth {
                from: alice,
                nonce: 0,
                signature: [0u8; 64],
            }),
            stark_proof: vec![0xAA; 16],
            encrypted_memos: Vec::new(),
        };
        state
            .apply_transition_with_private(
                &Transition::PrivateTransfer(shield_pt),
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut wal,
            )
            .expect("initial shield");
        assert_eq!(state.shielded_supply(asset), 500);
        assert_eq!(state.note_count(), 2);
        assert!(!state.is_exit_only_mode());

        // 1. Simulate reaching NOTE_TREE_ENTRY_CAP (exit-only reserve zone).
        state.note_count = NOTE_TREE_ENTRY_CAP;
        assert!(state.is_exit_only_mode());
        assert!(!state.is_terminal_drain_mode());
        let root_at_cap = state.current_note_root().expect("root");

        // Shield must be refused without mutating state or WAL.
        let wal_len_before = wal.records.len();
        let blocked_shield = PrivateTransfer {
            statement: PrivateTransferStatement {
                asset,
                mode: PrivateDeltaMode::Shield,
                delta_amount: 100,
                bound_account: Some(alice),
                merkle_root: root_at_cap,
                nullifiers: [canonical_digest(10), canonical_digest(11)],
                new_commitments: [canonical_digest(12), canonical_digest(13)],
            },
            shield_auth: Some(crate::types::ShieldAuth {
                from: alice,
                nonce: 1,
                signature: [0u8; 64],
            }),
            stark_proof: vec![0xBB; 16],
            encrypted_memos: Vec::new(),
        };
        assert_eq!(
            state.apply_transition_with_private(
                &Transition::PrivateTransfer(blocked_shield),
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut wal,
            ),
            Err(LedgerError::InvalidPrivateStatement)
        );
        assert_eq!(wal.records.len(), wal_len_before);

        // Transfer must also be refused in exit-only mode.
        let blocked_transfer = PrivateTransfer {
            statement: PrivateTransferStatement {
                asset,
                mode: PrivateDeltaMode::Transfer,
                delta_amount: 0,
                bound_account: None,
                merkle_root: root_at_cap,
                nullifiers: [canonical_digest(14), canonical_digest(15)],
                new_commitments: [canonical_digest(16), canonical_digest(17)],
            },
            shield_auth: None,
            stark_proof: vec![0xCC; 16],
            encrypted_memos: Vec::new(),
        };
        assert_eq!(
            state.apply_transition_with_private(
                &Transition::PrivateTransfer(blocked_transfer),
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut wal,
            ),
            Err(LedgerError::InvalidPrivateStatement)
        );

        // Unshield MUST still succeed in the exit-reserve zone!
        let reserve_unshield = PrivateTransfer {
            statement: PrivateTransferStatement {
                asset,
                mode: PrivateDeltaMode::Unshield,
                delta_amount: 200,
                bound_account: Some(alice),
                merkle_root: root_at_cap,
                nullifiers: [canonical_digest(20), canonical_digest(21)],
                new_commitments: [canonical_digest(22), canonical_digest(23)],
            },
            shield_auth: None,
            stark_proof: vec![0xDD; 16],
            encrypted_memos: Vec::new(),
        };
        state
            .apply_transition_with_private(
                &Transition::PrivateTransfer(reserve_unshield),
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut wal,
            )
            .expect("unshield in exit-reserve zone must succeed");
        assert_eq!(state.shielded_supply(asset), 300);
        assert_eq!(state.note_count(), NOTE_TREE_ENTRY_CAP + 2);
        assert_eq!(state.total_balances(asset) + state.shielded_supply(asset), state.reserve(asset));

        // 2. Simulate completely full tree (NOTE_TREE_CAPACITY): terminal drain mode.
        state.note_count = NOTE_TREE_CAPACITY;
        assert!(state.is_terminal_drain_mode());
        let root_full = state.current_note_root().expect("root at full capacity");

        // Partial / non-canonical-commitment Unshield MUST be refused in terminal
        // drain mode so change can NEVER be silently burned!
        let partial_terminal_unshield = PrivateTransfer {
            statement: PrivateTransferStatement {
                asset,
                mode: PrivateDeltaMode::Unshield,
                delta_amount: 100,
                bound_account: Some(alice),
                merkle_root: root_full,
                nullifiers: [canonical_digest(30), canonical_digest(31)],
                new_commitments: [canonical_digest(32), canonical_digest(33)],
            },
            shield_auth: None,
            stark_proof: vec![0xEE; 16],
            encrypted_memos: Vec::new(),
        };
        let wal_len_before_partial = wal.records.len();
        assert_eq!(
            state.apply_transition_with_private(
                &Transition::PrivateTransfer(partial_terminal_unshield),
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut wal,
            ),
            Err(LedgerError::InvalidPrivateStatement),
            "partial / non-zero-output Unshield in terminal drain mode must be refused"
        );
        assert_eq!(wal.records.len(), wal_len_before_partial);
        assert_eq!(state.shielded_supply(asset), 300);

        // Full-note zero-output Unshield with canonical terminal_drain_zero_commitment
        // outputs MUST succeed!
        let nf0 = canonical_digest(30);
        let nf1 = canonical_digest(31);
        let cm0 = AcceptPrivate
            .terminal_drain_zero_commitment(LedgerNetwork::Regtest, asset, &nf0)
            .expect("cm0");
        let cm1 = AcceptPrivate
            .terminal_drain_zero_commitment(LedgerNetwork::Regtest, asset, &nf1)
            .expect("cm1");
        let terminal_unshield = PrivateTransfer {
            statement: PrivateTransferStatement {
                asset,
                mode: PrivateDeltaMode::Unshield,
                delta_amount: 300,
                bound_account: Some(alice),
                merkle_root: root_full,
                nullifiers: [nf0, nf1],
                new_commitments: [cm0, cm1],
            },
            shield_auth: None,
            stark_proof: vec![0xEE; 16],
            encrypted_memos: Vec::new(),
        };
        let mut replay_state = state.clone();
        state
            .apply_transition_with_private(
                &Transition::PrivateTransfer(terminal_unshield.clone()),
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut wal,
            )
            .expect("terminal full-tree unshield must NEVER lock out");
        assert_eq!(state.shielded_supply(asset), 0);
        assert_eq!(state.note_count(), NOTE_TREE_CAPACITY);
        assert_eq!(state.current_note_root(), Some(root_full));
        assert_eq!(state.total_balances(asset) + state.shielded_supply(asset), state.reserve(asset));

        // Replay of the exact terminal Unshield WAL record must reproduce state byte-for-byte.
        let last_record = wal.records.last().expect("terminal record");
        replay_state
            .apply_record(last_record, Some(&AcceptPrivate))
            .expect("replay of terminal unshield record must succeed");
        assert_eq!(
            replay_state.state_commitment().expect("c1"),
            state.state_commitment().expect("c2")
        );

        // Replaying the same nullifiers in terminal drain mode must be refused.
        assert_eq!(
            state.apply_transition_with_private(
                &Transition::PrivateTransfer(terminal_unshield.clone()),
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut wal,
            ),
            Err(LedgerError::NullifierAlreadySpent)
        );

        // L1 settlement of the terminal Unshield must also succeed and preserve conservation.
        state
            .settle_private_unshield(&terminal_unshield.statement, &mut wal)
            .expect("settle terminal unshield");
        assert_eq!(state.total_balances(asset) + state.shielded_supply(asset), state.reserve(asset));
    }

    #[test]
    fn wal_sync_extractor_matches_state_and_fails_closed_on_corruption() {
        let alice = [0x11u8; 33];
        let asset = 1u32;
        let mut state = LedgerState::with_network(LedgerNetwork::Regtest);
        let mut wal_bytes = Vec::new();
        struct ByteWal<'a>(&'a mut Vec<u8>);
        impl WalSink for ByteWal<'_> {
            fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
                self.0.extend_from_slice(&record.encode()?);
                Ok(())
            }
        }
        struct AcceptDep;
        impl DepositVerifier for AcceptDep {
            fn verify_deposit(&self, _: &DepositProof) -> Result<(), LedgerError> {
                Ok(())
            }
        }
        let dep = DepositProof {
            deposit_id: [0x44; 36],
            account: alice,
            asset,
            amount: 500,
            l1_height: 10,
            l1_confirmations: MIN_L1_CONFIRMATIONS,
        };
        state
            .apply_transition_with_private(
                &Transition::PegInCredit { proof: dep, exit_precommitment: None },
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut ByteWal(&mut wal_bytes),
            )
            .expect("peg-in");
        let (_, _, root0) = state.tree_snapshot(&AcceptPrivate).expect("root0");
        let shield_pt = PrivateTransfer {
            statement: PrivateTransferStatement {
                asset,
                mode: PrivateDeltaMode::Shield,
                delta_amount: 500,
                bound_account: Some(alice),
                merkle_root: root0,
                nullifiers: [canonical_digest(41), canonical_digest(42)],
                new_commitments: [canonical_digest(43), canonical_digest(44)],
            },
            shield_auth: Some(crate::types::ShieldAuth {
                from: alice,
                nonce: 0,
                signature: [0u8; 64],
            }),
            stark_proof: vec![1u8; 8],
            encrypted_memos: Vec::new(),
        };
        state
            .apply_transition_with_private(
                &Transition::PrivateTransfer(shield_pt),
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut ByteWal(&mut wal_bytes),
            )
            .expect("shield");

        let sync = extract_private_pool_sync_from_wal(&wal_bytes).expect("extract sync");
        assert_eq!(sync.leaves, vec![canonical_digest(43), canonical_digest(44)]);
        assert_eq!(sync.leaves.len() as u64, state.note_count());
        assert_eq!(sync.latest_root, state.current_note_root());
        assert!(sync.spent_nullifiers.contains(&canonical_digest(41)));
        assert!(sync.spent_nullifiers.contains(&canonical_digest(42)));
        assert_eq!(sync.next_nonces.get(&alice), Some(&1));
        assert!(!sync.exit_only_mode);
        assert!(!sync.terminal_drain_mode);

        // Truncated WAL must fail closed.
        let truncated = &wal_bytes[..wal_bytes.len() - 1];
        assert!(extract_private_pool_sync_from_wal(truncated).is_err());

        // Corrupted checksum byte must fail closed.
        let mut corrupted = wal_bytes.clone();
        *corrupted.last_mut().unwrap() ^= 0x01;
        assert!(extract_private_pool_sync_from_wal(&corrupted).is_err());
    }

    #[test]
    fn private_batch_respects_exit_reserve_and_wal_sync_tracks_batch_records() {
        impl PrivateBatchVerifier for AcceptPrivate {
            fn verify_private_batch(
                &self,
                _network: LedgerNetwork,
                _roots: &[[u8; 32]],
                _statements: &[PrivateTransferStatement],
                _stark_proof: &[u8],
            ) -> Result<(), LedgerError> {
                Ok(())
            }
        }
        struct ByteWal<'a>(&'a mut Vec<u8>);
        impl WalSink for ByteWal<'_> {
            fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
                self.0.extend_from_slice(&record.encode()?);
                Ok(())
            }
        }
        struct AcceptDep;
        impl DepositVerifier for AcceptDep {
            fn verify_deposit(&self, _: &DepositProof) -> Result<(), LedgerError> {
                Ok(())
            }
        }

        let alice = [0x22u8; 33];
        let asset = 1u32;
        let mut state = LedgerState::with_network(LedgerNetwork::Regtest);
        let mut wal_bytes = Vec::new();
        let dep = DepositProof {
            deposit_id: [0x55; 36],
            account: alice,
            asset,
            amount: 1_000,
            l1_height: 10,
            l1_confirmations: MIN_L1_CONFIRMATIONS,
        };
        state
            .apply_transition_with_private(
                &Transition::PegInCredit { proof: dep, exit_precommitment: None },
                &AcceptSigs,
                &AcceptDep,
                &NoExits,
                &AcceptPrivate,
                &mut ByteWal(&mut wal_bytes),
            )
            .expect("peg-in");

        // Apply a valid Shield batch and verify WAL sync tracks batch leaves/nullifiers/nonce/root.
        let (_, _, root0) = state.tree_snapshot(&AcceptPrivate).expect("root0");
        let shield_batch = PrivateTransferBatch {
            roots: vec![root0],
            entries: vec![crate::PrivateBatchEntry {
                asset,
                mode: PrivateDeltaMode::Shield,
                delta_amount: 600,
                bound_account: Some(alice),
                root_idx: 0,
                nullifiers: [canonical_digest(51), canonical_digest(52)],
                new_commitments: [canonical_digest(53), canonical_digest(54)],
                shield_auth: Some(crate::types::ShieldAuth {
                    from: alice,
                    nonce: 0,
                    signature: [0u8; 64],
                }),
                encrypted_memos: Vec::new(),
            }],
            stark_proof: vec![0xAA; 16],
        };
        state
            .apply_private_batch(&shield_batch, &AcceptSigs, &AcceptPrivate, &mut ByteWal(&mut wal_bytes))
            .expect("initial shield batch");

        let sync = extract_private_pool_sync_from_wal(&wal_bytes).expect("extract sync");
        assert_eq!(sync.leaves, vec![canonical_digest(53), canonical_digest(54)]);
        assert!(sync.spent_nullifiers.contains(&canonical_digest(51)));
        assert!(sync.spent_nullifiers.contains(&canonical_digest(52)));
        assert_eq!(sync.next_nonces.get(&alice), Some(&1));
        assert_eq!(sync.latest_root, state.current_note_root());

        // Move note_count to NOTE_TREE_ENTRY_CAP: non-Unshield batch MUST be refused,
        // while a pure Unshield batch in the exit-only reserve zone MUST still succeed.
        state.note_count = NOTE_TREE_ENTRY_CAP;
        let root_cap = state.current_note_root().expect("root_cap");

        let blocked_shield_batch = PrivateTransferBatch {
            roots: vec![root_cap],
            entries: vec![crate::PrivateBatchEntry {
                asset,
                mode: PrivateDeltaMode::Shield,
                delta_amount: 100,
                bound_account: Some(alice),
                root_idx: 0,
                nullifiers: [canonical_digest(61), canonical_digest(62)],
                new_commitments: [canonical_digest(63), canonical_digest(64)],
                shield_auth: Some(crate::types::ShieldAuth {
                    from: alice,
                    nonce: 1,
                    signature: [0u8; 64],
                }),
                encrypted_memos: Vec::new(),
            }],
            stark_proof: vec![0xBB; 16],
        };
        assert_eq!(
            state.apply_private_batch(
                &blocked_shield_batch,
                &AcceptSigs,
                &AcceptPrivate,
                &mut ByteWal(&mut wal_bytes),
            ),
            Err(LedgerError::InvalidPrivateStatement)
        );

        let allowed_unshield_batch = PrivateTransferBatch {
            roots: vec![root_cap],
            entries: vec![crate::PrivateBatchEntry {
                asset,
                mode: PrivateDeltaMode::Unshield,
                delta_amount: 200,
                bound_account: Some(alice),
                root_idx: 0,
                nullifiers: [canonical_digest(71), canonical_digest(72)],
                new_commitments: [canonical_digest(73), canonical_digest(74)],
                shield_auth: None,
                encrypted_memos: Vec::new(),
            }],
            stark_proof: vec![0xCC; 16],
        };
        state
            .apply_private_batch(
                &allowed_unshield_batch,
                &AcceptSigs,
                &AcceptPrivate,
                &mut ByteWal(&mut wal_bytes),
            )
            .expect("pure Unshield batch must succeed in exit-only reserve zone");
    }
}
