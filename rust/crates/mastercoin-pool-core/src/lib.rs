//! `mastercoin-pool-core` — clean-room shielded pool core (#306 Slice B).
//!
//! Implements `doc/mastercoin/design/POOL-CORE-SPEC.md`: ONE
//! [`CanonicalSpendStore`] read by pool spends, unshields, and L1
//! force-exits alike; ONE mutation boundary
//! ([`ShieldedPoolState::apply_transition`]) that validates, appends one
//! [`WalRecord`], then commits; binary canonical keys only; a 1-key
//! holder-only vault binding; unlinkable normal spends; and a
//! height-indexed, reorg-safe unwind. Activation defaults to
//! [`NEVER_ACTIVATED_BLOCK`] (parked inert). Not wired into
//! `pool_server` or the daemon — that is Slice C.

pub mod spend_store;
pub mod wal;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::{CanonicalDepositKey, CanonicalOutpoint};

pub use spend_store::CanonicalSpendStore;
pub use wal::WalRecord;

/// Matches `NEVER_ACTIVATED_BLOCK` (`INT_MAX`) in `src/omnicore/rules.h`.
pub const NEVER_ACTIVATED_BLOCK: u32 = 2_147_483_647;

pub type AssetId = u32;
pub type Amount = u64;
pub type Height = u32;
pub type NoteIndex = u64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolError {
    NotActivated,
    Halted,
    NonMonotonicHeight,
    DuplicateDeposit,
    DuplicateCommitment,
    ZeroAmount,
    ZeroCommitment,
    AlreadySpent,
    UnknownNote,
    NoteNotActive,
    DuplicateNullifierInTx,
    DuplicateInputNote,
    MixedAssets,
    ValueImbalance,
    BadProof,
    ZeroLinkToken,
    LinkTokenLeaksKeyImage,
    EmptySpend,
    UnknownAsset,
    InsufficientReserve,
    Overflow,
    NoBinding,
    VaultMismatch,
    HolderMismatch,
    BadHolderKey,
    ExitTooEarly,
    VaultNotSpent,
    AmountMismatch,
    RollbackFailed(String),
    Wal(String),
    CorruptWal(String),
}

impl fmt::Display for PoolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PoolError::RollbackFailed(m) => write!(f, "reserve rollback failed (pool halted): {m}"),
            PoolError::Wal(m) => write!(f, "WAL error: {m}"),
            PoolError::CorruptWal(m) => write!(f, "corrupt WAL, refusing startup: {m}"),
            other => write!(f, "{other:?}"),
        }
    }
}
impl std::error::Error for PoolError {}

/// Pool configuration. Default is parked inert at `NEVER_ACTIVATED_BLOCK`.
#[derive(Clone, Debug)]
pub struct PoolConfig {
    pub activation_height: Height,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self { activation_height: NEVER_ACTIVATED_BLOCK }
    }
}

impl PoolConfig {
    pub fn with_activation_height(activation_height: Height) -> Self {
        Self { activation_height }
    }
    pub fn is_activated(&self, height: Height) -> bool {
        height >= self.activation_height
    }
}

/// 1-key holder-only vault binding (Decision 2A / #463). Exactly one
/// holder key; there is no operator/quorum key in this interface.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VaultBinding {
    pub vault: CanonicalOutpoint,
    pub holder_pubkey: [u8; 33],
    pub cltv_height: Height,
    pub denomination: Amount,
}

impl VaultBinding {
    pub fn validate(&self) -> Result<(), PoolError> {
        validate_holder_pubkey(&self.holder_pubkey)?;
        if self.denomination == 0 {
            return Err(PoolError::ZeroAmount);
        }
        Ok(())
    }
}

pub fn validate_holder_pubkey(pk: &[u8; 33]) -> Result<(), PoolError> {
    if !matches!(pk[0], 0x02 | 0x03) {
        return Err(PoolError::BadHolderKey);
    }
    if pk[1..].iter().all(|b| *b == 0) {
        return Err(PoolError::BadHolderKey);
    }
    Ok(())
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NoteStatus {
    Active,
    Spent,
    /// Minted above an unwind point. The index is never reused.
    Reverted,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub index: NoteIndex,
    pub commitment: [u8; 32],
    pub asset: AssetId,
    pub amount: Amount,
    pub status: NoteStatus,
    pub minted_height: Height,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SpendInput {
    pub note_index: NoteIndex,
    pub nullifier: [u8; 32],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NoteOutput {
    pub commitment: [u8; 32],
    pub asset: AssetId,
    pub amount: Amount,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PegIn {
    pub height: Height,
    pub deposit: CanonicalDepositKey,
    pub asset: AssetId,
    pub amount: Amount,
    pub commitment: [u8; 32],
    pub vault: Option<VaultBinding>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Spend {
    pub height: Height,
    pub inputs: Vec<SpendInput>,
    pub outputs: Vec<NoteOutput>,
    /// Must be non-zero and unlinkable (never `H(key_image)`).
    pub link_token: [u8; 32],
    pub proof: [u8; 32],
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ForceExit {
    pub height: Height,
    pub note_index: NoteIndex,
    pub nullifier: [u8; 32],
    pub vault: CanonicalOutpoint,
    pub holder_pubkey: [u8; 33],
    /// Confirmed L1 evidence that the bound vault was spent in the same
    /// transaction that published this nullifier. Bare nullifier
    /// publications (`false`) spend nothing.
    pub vault_spent: bool,
    pub amount: Amount,
    pub destination: [u8; 20],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unshield {
    pub height: Height,
    pub inputs: Vec<SpendInput>,
    pub asset: AssetId,
    pub amount: Amount,
    pub destination: [u8; 20],
    pub link_token: [u8; 32],
    pub proof: [u8; 32],
}

/// The only way to mutate pool state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transition {
    PegIn(PegIn),
    Spend(Spend),
    ForceExit(ForceExit),
    Unshield(Unshield),
    Unwind { to_height: Height },
    Halt { height: Height },
}

impl Transition {
    pub fn height(&self) -> Height {
        match self {
            Transition::PegIn(p) => p.height,
            Transition::Spend(s) => s.height,
            Transition::ForceExit(f) => f.height,
            Transition::Unshield(u) => u.height,
            Transition::Unwind { to_height } => *to_height,
            Transition::Halt { height } => *height,
        }
    }
    fn is_value(&self) -> bool {
        matches!(
            self,
            Transition::PegIn(_) | Transition::Spend(_) | Transition::ForceExit(_) | Transition::Unshield(_)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionReceipt {
    pub height: Height,
    pub minted: Vec<NoteIndex>,
    pub spent_nullifiers: usize,
    pub state_root: [u8; 32],
}

/// Proof verification seam. Slice C plugs in Triptych/Bulletproofs.
pub trait SpendVerifier {
    fn verify_spend(&self, inputs: &[SpendInput], outputs: &[NoteOutput], link_token: &[u8; 32], proof: &[u8; 32]) -> bool;
    fn verify_unshield(&self, u: &Unshield) -> bool;
}

/// Deterministic binding digest an honest spender presents as `proof`
/// under [`HashBindingVerifier`]: `sha256("MCPC/SPEND/v1" || inputs ||
/// outputs || link_token)`.
pub fn spend_proof_digest(inputs: &[SpendInput], outputs: &[NoteOutput], link_token: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"MCPC/SPEND/v1");
    buf.extend_from_slice(&(inputs.len() as u32).to_be_bytes());
    for i in inputs {
        buf.extend_from_slice(&i.note_index.to_be_bytes());
        buf.extend_from_slice(&i.nullifier);
    }
    buf.extend_from_slice(&(outputs.len() as u32).to_be_bytes());
    for o in outputs {
        buf.extend_from_slice(&o.commitment);
        buf.extend_from_slice(&o.asset.to_be_bytes());
        buf.extend_from_slice(&o.amount.to_be_bytes());
    }
    buf.extend_from_slice(link_token);
    sha256(&buf)
}

/// Digest for an unshield under [`HashBindingVerifier`].
pub fn unshield_proof_digest(u: &Unshield) -> [u8; 32] {
    let out = [NoteOutput { commitment: sha256(&u.destination), asset: u.asset, amount: u.amount }];
    let mut buf = Vec::new();
    buf.extend_from_slice(b"MCPC/UNSHIELD/v1");
    buf.extend_from_slice(&spend_proof_digest(&u.inputs, &out, &u.link_token));
    sha256(&buf)
}

/// Default verifier: requires the exact binding digest above. It proves
/// the proof is bound to these inputs/outputs — it is not a privacy
/// proof and must be replaced by the real verifier in Slice C.
pub struct HashBindingVerifier;

impl SpendVerifier for HashBindingVerifier {
    fn verify_spend(&self, inputs: &[SpendInput], outputs: &[NoteOutput], link_token: &[u8; 32], proof: &[u8; 32]) -> bool {
        &spend_proof_digest(inputs, outputs, link_token) == proof
    }
    fn verify_unshield(&self, u: &Unshield) -> bool {
        &unshield_proof_digest(u) == &u.proof
    }
}

/// Inverse of one committed transition, for height-indexed unwind.
#[derive(Clone, Debug)]
struct Inverse {
    minted: Vec<NoteIndex>,
    spent: Vec<(NoteIndex, [u8; 32], bool)>, // (note, nullifier, was_exit)
    deposit: Option<CanonicalDepositKey>,
    reserve_delta: Option<(AssetId, i128)>, // signed change that was applied
    binding_note: Option<NoteIndex>,
    prev_halted: bool,
}

#[derive(Clone, Debug)]
struct JournalEntry {
    height: Height,
    inverse: Inverse,
}

/// The shielded pool core state. All mutation via `apply_transition`.
pub struct ShieldedPoolState {
    config: PoolConfig,
    verifier: Box<dyn SpendVerifier>,
    wal_path: Option<PathBuf>,
    notes: Vec<Note>,
    commitments: BTreeSet<[u8; 32]>,
    spend_store: CanonicalSpendStore,
    deposits: BTreeSet<Vec<u8>>,
    reserves: BTreeMap<AssetId, u128>,
    bindings: BTreeMap<NoteIndex, VaultBinding>,
    journal: Vec<JournalEntry>,
    last_height: Height,
    halted: bool,
}

impl ShieldedPoolState {
    pub fn new(config: PoolConfig) -> Self {
        Self::with_verifier(config, Box::new(HashBindingVerifier), None)
    }

    pub fn with_verifier(
        config: PoolConfig,
        verifier: Box<dyn SpendVerifier>,
        wal_path: Option<PathBuf>,
    ) -> Self {
        Self {
            config,
            verifier,
            wal_path,
            notes: Vec::new(),
            commitments: BTreeSet::new(),
            spend_store: CanonicalSpendStore::new(),
            deposits: BTreeSet::new(),
            reserves: BTreeMap::new(),
            bindings: BTreeMap::new(),
            journal: Vec::new(),
            last_height: 0,
            halted: false,
        }
    }

    /// Fresh state persisted at `wal_path` (created on first transition).
    pub fn with_wal(config: PoolConfig, wal_path: PathBuf) -> Result<Self, PoolError> {
        if wal_path.exists() && std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0) > 0 {
            return Err(PoolError::Wal(
                "WAL already exists and is non-empty; use replay_from_wal".into(),
            ));
        }
        Ok(Self::with_verifier(config, Box::new(HashBindingVerifier), Some(wal_path)))
    }

    /// Rebuild state by replaying the WAL. Any corrupt/torn byte refuses
    /// startup; nothing is truncated or skipped.
    pub fn replay_from_wal(config: PoolConfig, wal_path: &Path) -> Result<Self, PoolError> {
        let records = wal::read_wal_records(wal_path)?;
        let mut state = Self::new(config);
        for rec in records {
            let t = rec.into_transition();
            state.validate(&t)?;
            state.commit(t)?;
        }
        state.wal_path = Some(wal_path.to_path_buf());
        Ok(state)
    }

    pub fn halted(&self) -> bool {
        self.halted
    }
    pub fn last_height(&self) -> Height {
        self.last_height
    }
    pub fn config(&self) -> &PoolConfig {
        &self.config
    }
    pub fn spend_store(&self) -> &CanonicalSpendStore {
        &self.spend_store
    }
    pub fn is_spent_nullifier(&self, n: &[u8; 32]) -> bool {
        self.spend_store.contains_nullifier(n)
    }
    pub fn is_note_exit_spent(&self, idx: NoteIndex) -> bool {
        self.spend_store.contains_note_exit(idx)
    }
    pub fn reserve(&self, asset: AssetId) -> u128 {
        self.reserves.get(&asset).copied().unwrap_or(0)
    }
    pub fn tracks_asset(&self, asset: AssetId) -> bool {
        self.reserves.contains_key(&asset)
    }
    pub fn note(&self, idx: NoteIndex) -> Option<&Note> {
        self.notes.get(idx as usize)
    }
    pub fn note_count(&self) -> usize {
        self.notes.len()
    }
    pub fn binding(&self, idx: NoteIndex) -> Option<&VaultBinding> {
        self.bindings.get(&idx)
    }

    /// Test hook: force a reserve value to make rollback failure
    /// reachable in attack tests. Never called by production paths.
    #[doc(hidden)]
    pub fn debug_set_reserve(&mut self, asset: AssetId, amount: u128) {
        self.reserves.insert(asset, amount);
    }

    pub fn state_root(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"MCPC/STATE/v1");
        buf.extend_from_slice(&self.last_height.to_be_bytes());
        buf.push(u8::from(self.halted));
        buf.extend_from_slice(&(self.notes.len() as u64).to_be_bytes());
        for n in &self.notes {
            buf.extend_from_slice(&n.index.to_be_bytes());
            buf.extend_from_slice(&n.commitment);
            buf.extend_from_slice(&n.asset.to_be_bytes());
            buf.extend_from_slice(&n.amount.to_be_bytes());
            buf.push(match n.status {
                NoteStatus::Active => 1,
                NoteStatus::Spent => 2,
                NoteStatus::Reverted => 3,
            });
            buf.extend_from_slice(&n.minted_height.to_be_bytes());
        }
        for k in self.spend_store.keys_sorted() {
            buf.extend_from_slice(&(k.len() as u32).to_be_bytes());
            buf.extend_from_slice(k);
        }
        for d in &self.deposits {
            buf.extend_from_slice(&(d.len() as u32).to_be_bytes());
            buf.extend_from_slice(d);
        }
        for (asset, amount) in &self.reserves {
            buf.extend_from_slice(&asset.to_be_bytes());
            buf.extend_from_slice(&amount.to_be_bytes());
        }
        for (idx, b) in &self.bindings {
            buf.extend_from_slice(&idx.to_be_bytes());
            buf.extend_from_slice(&b.vault.to_bytes());
            buf.extend_from_slice(&b.holder_pubkey);
            buf.extend_from_slice(&b.cltv_height.to_be_bytes());
            buf.extend_from_slice(&b.denomination.to_be_bytes());
        }
        sha256(&buf)
    }

    /// The ONE transition boundary: validate (pure) → append WAL →
    /// commit. A WAL failure leaves in-memory state untouched.
    pub fn apply_transition(&mut self, t: Transition) -> Result<TransitionReceipt, PoolError> {
        if let Err(e) = self.validate(&t) {
            // A reserve rollback that cannot be applied halts the pool;
            // the failed unwind itself is never written or committed.
            if matches!(t, Transition::Unwind { .. }) && matches!(e, PoolError::RollbackFailed(_)) {
                self.halted = true;
            }
            return Err(e);
        }
        if let Some(path) = self.wal_path.clone() {
            wal::append_wal_record(&path, &WalRecord::from_transition(&t))?;
        }
        self.commit(t)
    }

    fn active_note(&self, idx: NoteIndex) -> Result<&Note, PoolError> {
        let n = self.notes.get(idx as usize).ok_or(PoolError::UnknownNote)?;
        if n.status != NoteStatus::Active {
            return Err(PoolError::NoteNotActive);
        }
        Ok(n)
    }

    /// Shared input checks; returns (asset, total input value).
    fn validate_inputs(&self, inputs: &[SpendInput], link_token: &[u8; 32]) -> Result<(AssetId, u128), PoolError> {
        if inputs.is_empty() {
            return Err(PoolError::EmptySpend);
        }
        if link_token == &[0u8; 32] {
            return Err(PoolError::ZeroLinkToken);
        }
        let mut asset: Option<AssetId> = None;
        let mut total: u128 = 0;
        let mut seen_notes = BTreeSet::new();
        let mut seen_nullifiers = BTreeSet::new();
        for i in inputs {
            if !seen_notes.insert(i.note_index) {
                return Err(PoolError::DuplicateInputNote);
            }
            if !seen_nullifiers.insert(i.nullifier) {
                return Err(PoolError::DuplicateNullifierInTx);
            }
            // Unlinkability: never let the link token be H(key_image).
            if &sha256(&i.nullifier) == link_token {
                return Err(PoolError::LinkTokenLeaksKeyImage);
            }
            if self.spend_store.contains_nullifier(&i.nullifier)
                || self.spend_store.contains_note_exit(i.note_index)
            {
                return Err(PoolError::AlreadySpent);
            }
            let n = self.active_note(i.note_index)?;
            match asset {
                None => asset = Some(n.asset),
                Some(a) if a != n.asset => return Err(PoolError::MixedAssets),
                _ => {}
            }
            total = total.checked_add(n.amount as u128).ok_or(PoolError::Overflow)?;
        }
        match asset {
            Some(a) => Ok((a, total)),
            None => Err(PoolError::EmptySpend),
        }
    }

    fn validate(&self, t: &Transition) -> Result<(), PoolError> {
        let h = t.height();
        if !matches!(t, Transition::Unwind { .. }) && h < self.last_height {
            return Err(PoolError::NonMonotonicHeight);
        }
        if t.is_value() {
            if self.halted {
                return Err(PoolError::Halted);
            }
            if !self.config.is_activated(h) {
                return Err(PoolError::NotActivated);
            }
        }
        match t {
            Transition::PegIn(p) => {
                if p.amount == 0 {
                    return Err(PoolError::ZeroAmount);
                }
                if p.commitment == [0u8; 32] {
                    return Err(PoolError::ZeroCommitment);
                }
                if self.commitments.contains(&p.commitment) {
                    return Err(PoolError::DuplicateCommitment);
                }
                if self.deposits.contains(&p.deposit.to_bytes()) {
                    return Err(PoolError::DuplicateDeposit);
                }
                if let Some(b) = &p.vault {
                    b.validate()?;
                    if b.denomination != p.amount {
                        return Err(PoolError::AmountMismatch);
                    }
                    if self.bindings.values().any(|x| x.vault == b.vault) {
                        return Err(PoolError::VaultMismatch);
                    }
                }
                let _ = self
                    .reserve(p.asset)
                    .checked_add(p.amount as u128)
                    .ok_or(PoolError::Overflow)?;
                Ok(())
            }
            Transition::Spend(s) => {
                if s.outputs.is_empty() {
                    return Err(PoolError::EmptySpend);
                }
                if s.inputs.len() > wal::MAX_SPEND_INPUTS || s.outputs.len() > wal::MAX_SPEND_OUTPUTS {
                    return Err(PoolError::Overflow);
                }
                let (asset, in_total) = self.validate_inputs(&s.inputs, &s.link_token)?;
                let mut out_total: u128 = 0;
                let mut seen = BTreeSet::new();
                for o in &s.outputs {
                    if o.amount == 0 {
                        return Err(PoolError::ZeroAmount);
                    }
                    if o.commitment == [0u8; 32] {
                        return Err(PoolError::ZeroCommitment);
                    }
                    if o.asset != asset {
                        return Err(PoolError::MixedAssets);
                    }
                    if !seen.insert(o.commitment) || self.commitments.contains(&o.commitment) {
                        return Err(PoolError::DuplicateCommitment);
                    }
                    out_total = out_total.checked_add(o.amount as u128).ok_or(PoolError::Overflow)?;
                }
                if in_total != out_total {
                    return Err(PoolError::ValueImbalance);
                }
                if !self.verifier.verify_spend(&s.inputs, &s.outputs, &s.link_token, &s.proof) {
                    return Err(PoolError::BadProof);
                }
                Ok(())
            }
            Transition::Unshield(u) => {
                if u.amount == 0 {
                    return Err(PoolError::ZeroAmount);
                }
                if u.inputs.len() > wal::MAX_SPEND_INPUTS {
                    return Err(PoolError::Overflow);
                }
                let (asset, in_total) = self.validate_inputs(&u.inputs, &u.link_token)?;
                if asset != u.asset {
                    return Err(PoolError::MixedAssets);
                }
                if in_total != u.amount as u128 {
                    return Err(PoolError::ValueImbalance);
                }
                if !self.tracks_asset(u.asset) {
                    return Err(PoolError::UnknownAsset);
                }
                if self.reserve(u.asset) < u.amount as u128 {
                    return Err(PoolError::InsufficientReserve);
                }
                if !self.verifier.verify_unshield(u) {
                    return Err(PoolError::BadProof);
                }
                Ok(())
            }
            Transition::ForceExit(f) => {
                validate_holder_pubkey(&f.holder_pubkey)?;
                if f.amount == 0 {
                    return Err(PoolError::ZeroAmount);
                }
                let n = self.active_note(f.note_index)?;
                if f.amount != n.amount {
                    return Err(PoolError::AmountMismatch);
                }
                let b = self.bindings.get(&f.note_index).ok_or(PoolError::NoBinding)?;
                if b.vault != f.vault {
                    return Err(PoolError::VaultMismatch);
                }
                if b.holder_pubkey != f.holder_pubkey {
                    return Err(PoolError::HolderMismatch);
                }
                if !f.vault_spent {
                    return Err(PoolError::VaultNotSpent);
                }
                if f.height < b.cltv_height {
                    return Err(PoolError::ExitTooEarly);
                }
                if self.spend_store.contains_nullifier(&f.nullifier)
                    || self.spend_store.contains_note_exit(f.note_index)
                {
                    return Err(PoolError::AlreadySpent);
                }
                if !self.tracks_asset(n.asset) {
                    return Err(PoolError::UnknownAsset);
                }
                if self.reserve(n.asset) < f.amount as u128 {
                    return Err(PoolError::InsufficientReserve);
                }
                Ok(())
            }
            Transition::Unwind { to_height } => self.validate_unwind(*to_height),
            Transition::Halt { .. } => Ok(()),
        }
    }

    /// Pre-check an unwind on a scratch reserve map so commit cannot
    /// fail part-way. A failed reserve inverse is `RollbackFailed`.
    fn validate_unwind(&self, to_height: Height) -> Result<(), PoolError> {
        if to_height > self.last_height {
            return Err(PoolError::NonMonotonicHeight);
        }
        let mut reserves = self.reserves.clone();
        for entry in self.journal.iter().rev() {
            if entry.height <= to_height {
                break;
            }
            if let Some((asset, delta)) = entry.inverse.reserve_delta {
                let cur = reserves.get(&asset).copied().unwrap_or(0);
                let next = cur
                    .checked_add_signed(-delta)
                    .ok_or_else(|| PoolError::RollbackFailed(format!("asset {asset} reserve underflow")))?;
                reserves.insert(asset, next);
            }
            for idx in &entry.inverse.minted {
                if self.notes.get(*idx as usize).is_none() {
                    return Err(PoolError::RollbackFailed(format!("missing minted note {idx}")));
                }
            }
        }
        Ok(())
    }

    fn mint_note(&mut self, commitment: [u8; 32], asset: AssetId, amount: Amount, height: Height) -> NoteIndex {
        let idx = self.notes.len() as NoteIndex;
        self.notes.push(Note {
            index: idx,
            commitment,
            asset,
            amount,
            status: NoteStatus::Active,
            minted_height: height,
        });
        self.commitments.insert(commitment);
        idx
    }

    fn spend_inputs(&mut self, inputs: &[SpendInput]) -> Vec<(NoteIndex, [u8; 32], bool)> {
        let mut spent = Vec::with_capacity(inputs.len());
        for i in inputs {
            let inserted = self.spend_store.mark_nullifier(&i.nullifier);
            debug_assert!(inserted);
            self.notes[i.note_index as usize].status = NoteStatus::Spent;
            spent.push((i.note_index, i.nullifier, false));
        }
        spent
    }

    fn credit_reserve(&mut self, asset: AssetId, amount: Amount) {
        let e = self.reserves.entry(asset).or_insert(0);
        *e = e.checked_add(amount as u128).expect("validated");
    }

    fn debit_reserve(&mut self, asset: AssetId, amount: Amount) {
        let e = self.reserves.get_mut(&asset).expect("validated tracked asset");
        *e = e.checked_sub(amount as u128).expect("validated sufficient reserve");
    }

    /// Commit a validated transition. Only `apply_transition` and WAL
    /// replay call this, always after `validate`.
    fn commit(&mut self, t: Transition) -> Result<TransitionReceipt, PoolError> {
        let height = t.height();
        let mut minted = Vec::new();
        let mut spent_count = 0usize;
        match t {
            Transition::PegIn(p) => {
                let idx = self.mint_note(p.commitment, p.asset, p.amount, p.height);
                minted.push(idx);
                self.deposits.insert(p.deposit.to_bytes());
                self.credit_reserve(p.asset, p.amount);
                let binding_note = p.vault.map(|b| {
                    self.bindings.insert(idx, b);
                    idx
                });
                self.journal.push(JournalEntry {
                    height: p.height,
                    inverse: Inverse {
                        minted: vec![idx],
                        spent: Vec::new(),
                        deposit: Some(p.deposit),
                        reserve_delta: Some((p.asset, p.amount as i128)),
                        binding_note,
                        prev_halted: self.halted,
                    },
                });
                self.last_height = p.height;
            }
            Transition::Spend(s) => {
                let spent = self.spend_inputs(&s.inputs);
                spent_count = spent.len();
                for o in &s.outputs {
                    minted.push(self.mint_note(o.commitment, o.asset, o.amount, s.height));
                }
                self.journal.push(JournalEntry {
                    height: s.height,
                    inverse: Inverse {
                        minted: minted.clone(),
                        spent,
                        deposit: None,
                        reserve_delta: None,
                        binding_note: None,
                        prev_halted: self.halted,
                    },
                });
                self.last_height = s.height;
            }
            Transition::Unshield(u) => {
                let spent = self.spend_inputs(&u.inputs);
                spent_count = spent.len();
                self.debit_reserve(u.asset, u.amount);
                self.journal.push(JournalEntry {
                    height: u.height,
                    inverse: Inverse {
                        minted: Vec::new(),
                        spent,
                        deposit: None,
                        reserve_delta: Some((u.asset, -(u.amount as i128))),
                        binding_note: None,
                        prev_halted: self.halted,
                    },
                });
                self.last_height = u.height;
            }
            Transition::ForceExit(f) => {
                // ONE store: both keys land in CanonicalSpendStore.
                let a = self.spend_store.mark_nullifier(&f.nullifier);
                let b = self.spend_store.mark_note_exit(f.note_index);
                debug_assert!(a && b);
                let asset = self.notes[f.note_index as usize].asset;
                self.notes[f.note_index as usize].status = NoteStatus::Spent;
                self.debit_reserve(asset, f.amount);
                spent_count = 1;
                self.journal.push(JournalEntry {
                    height: f.height,
                    inverse: Inverse {
                        minted: Vec::new(),
                        spent: vec![(f.note_index, f.nullifier, true)],
                        deposit: None,
                        reserve_delta: Some((asset, -(f.amount as i128))),
                        binding_note: None,
                        prev_halted: self.halted,
                    },
                });
                self.last_height = f.height;
            }
            Transition::Unwind { to_height } => {
                loop {
                    match self.journal.last().map(|e| e.height) {
                        Some(h) if h > to_height => {}
                        _ => break,
                    }
                    let entry = self.journal.pop().expect("checked last");
                    let inv = entry.inverse;
                    if let Some((asset, delta)) = inv.reserve_delta {
                        let e = self.reserves.entry(asset).or_insert(0);
                        *e = e.checked_add_signed(-delta).expect("unwind pre-validated");
                    }
                    if let Some(d) = inv.deposit {
                        self.deposits.remove(&d.to_bytes());
                    }
                    if let Some(idx) = inv.binding_note {
                        self.bindings.remove(&idx);
                    }
                    for idx in &inv.minted {
                        // Index stays allocated forever; only status changes.
                        self.notes[*idx as usize].status = NoteStatus::Reverted;
                    }
                    for (idx, nullifier, was_exit) in &inv.spent {
                        self.spend_store.unmark_nullifier(nullifier);
                        if *was_exit {
                            self.spend_store.unmark_note_exit(*idx);
                        }
                        if self.notes[*idx as usize].status == NoteStatus::Spent {
                            self.notes[*idx as usize].status = NoteStatus::Active;
                        }
                    }
                    self.halted = inv.prev_halted;
                }
                self.last_height = to_height;
            }
            Transition::Halt { height } => {
                self.journal.push(JournalEntry {
                    height,
                    inverse: Inverse {
                        minted: Vec::new(),
                        spent: Vec::new(),
                        deposit: None,
                        reserve_delta: None,
                        binding_note: None,
                        prev_halted: self.halted,
                    },
                });
                self.halted = true;
                self.last_height = height;
            }
        }
        Ok(TransitionReceipt {
            height,
            minted,
            spent_nullifiers: spent_count,
            state_root: self.state_root(),
        })
    }
}
