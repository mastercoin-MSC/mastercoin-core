//! The ONE ledger state and its ONE transition boundary
//! (LEDGER-CORE-SPEC §2 I1, §4). Fields are private; `apply_transition`
//! is the only mutation path reachable from the public API.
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
    AccountId, Amount, AssetId, DepositVerifier, EpochId, ExitId, ExitPrecommitment,
    L1ExitVerifier, LedgerNetwork, Nonce, PayloadAvailability, PayloadStatus, SignatureVerifier,
    SignedExit, Transition, TransitionKind, TransitionReceipt, WalSink, MIN_L1_CONFIRMATIONS,
};
use crate::wal::WalRecord;
use std::collections::{BTreeMap, BTreeSet};

/// Binary canonical key for a balance entry: account(33) || asset(u32 BE).
type BalanceKey = ([u8; 33], u32);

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
        let mut state = Self::with_network(network);
        let mut offset = 0usize;
        while offset < wal_bytes.len() {
            let (record, used) = WalRecord::decode(&wal_bytes[offset..])?;
            if used == 0 {
                return Err(LedgerError::WalTruncated);
            }
            state.apply_record(&record)?;
            offset += used;
        }
        Ok(state)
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
        }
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
    fn apply_record(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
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
            WalRecord::ExitApplied { from, asset, amount, nonce, .. }
            | WalRecord::PegOutApplied { from, asset, amount, nonce, .. } => {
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
                ..
            } => {
                if *amount == 0 {
                    return Err(LedgerError::ZeroAmount);
                }
                if self.imported_l1_exits.contains(exit_id) {
                    return Err(LedgerError::L1ExitAlreadyImported);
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
        }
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
        Ok(commitment::compute(
            self.network,
            self.current_epoch,
            &self.balances,
            &self.next_nonce,
            &self.reserve,
            &self.credited_deposits,
            &self.imported_l1_exits,
            &self.exit_precommitments,
        ))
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
}
