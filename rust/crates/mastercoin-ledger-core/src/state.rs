//! The ONE ledger state and its ONE transition boundary
//! (LEDGER-CORE-SPEC §2 I1, §4). Fields are private; `apply_transition`
//! is the only mutation path reachable from the public API.

use crate::error::LedgerError;
use crate::types::{
    AccountId, Amount, AssetId, DepositVerifier, EpochId, ExitId, ExitPrecommitment,
    L1ExitVerifier, LedgerNetwork, Nonce, PayloadAvailability, PayloadStatus, SignatureVerifier,
    Transition, TransitionReceipt, WalSink,
};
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
    /// this is zero for the epoch that followed the anchor. Maintained
    /// by the Slice B `apply_transition` body; unread in the skeleton.
    #[allow(dead_code)]
    transitions_in_current_epoch: u64,
}

impl Default for LedgerState {
    fn default() -> Self {
        Self::new()
    }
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
    /// (I10, I11). Slice B body.
    pub fn replay_for_network(
        _wal_bytes: &[u8],
        _network: LedgerNetwork,
    ) -> Result<LedgerState, LedgerError> {
        Err(LedgerError::NotImplemented)
    }

    /// THE transition boundary (spec §4). Every successful transition
    /// appends at most one `WalRecord` to `wal` within the same call; a
    /// failed transition — including a failed WAL append — changes
    /// nothing. Slice B body.
    pub fn apply_transition(
        &mut self,
        _transition: &Transition,
        _sig: &dyn SignatureVerifier,
        _deposits: &dyn DepositVerifier,
        _l1_exits: &dyn L1ExitVerifier,
        _wal: &mut dyn WalSink,
    ) -> Result<TransitionReceipt, LedgerError> {
        Err(LedgerError::NotImplemented)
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
        self.balances
            .iter()
            .filter(|((_, a), _)| *a == asset)
            .fold(0u64, |acc, (_, v)| acc.saturating_add(*v))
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
    /// exactly this value (I7). Slice B body.
    pub fn state_commitment(&self) -> Result<[u8; 32], LedgerError> {
        Err(LedgerError::NotImplemented)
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
    /// replay of the account's whole history. Fails on the Slice A
    /// skeleton with `NotImplemented`; part of Slice B's red list.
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
}
