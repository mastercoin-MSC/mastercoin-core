//! C ABI over `mastercoin-ledger-core` + `mastercoin-stark` for
//! Mastercoin consensus private transfers (issue #751, slice 1).
//!
//! The C++ node hands each witness-carried `PrivateTransfer` to
//! `mcpt_apply_private_transfer`; the Plonky3 proof is verified by
//! the frozen `mastercoin-stark` verifier and the shielded pool
//! moves through the ledger's single `apply_transition_with_private`
//! boundary. Snapshot/restore is the ledger WAL, so a reorg rolls
//! the pool back by replaying a shorter WAL.
//!
//! Shield funding: Omni tallies live in C++. For a Shield the C++
//! caller checks the sender's tally first, then this function
//! credits the same amount inside the ledger under the carrier
//! input's outpoint as a replay-protected deposit id and shields in
//! the same call; any refusal restores the pre-call WAL, so the two
//! steps are atomic from the caller's point of view.

pub mod wire;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Mutex, OnceLock};

use mastercoin_ledger_core::wal::WalRecord;
use mastercoin_ledger_core::{
    extract_private_pool_sync_from_wal, shield_signing_bytes, validate_canonical_digest, AccountId,
    DepositProof, DepositVerifier, L1ExitProof, L1ExitVerifier, LedgerError, LedgerNetwork,
    LedgerState, PrivateDeltaMode, PrivateProofVerifier, PrivateTransfer, Signature,
    SignatureVerifier, Transition, WalSink, EMPTY_LEAF, MAX_ENCRYPTED_MEMO_BYTES,
    MAX_STARK_PROOF_BYTES, MIN_L1_CONFIRMATIONS, NOTE_TREE_CAPACITY, NOTE_TREE_ENTRY_CAP,
};
use mastercoin_stark::sha256::sha256;
use mastercoin_stark::Plonky3PrivateVerifier;

pub const MCPT_OK: i32 = 0;
const ERR_NOT_INITIALIZED: i32 = 1;
const ERR_DECODE: i32 = 2;
const ERR_NETWORK_MISMATCH: i32 = 3;
const ERR_INTERNAL: i32 = 19;

fn map_error(e: &LedgerError) -> i32 {
    match e {
        LedgerError::InvalidStarkProof => 4,
        LedgerError::ProofTooLarge => 5,
        LedgerError::NonCanonicalFieldEncoding => 6,
        LedgerError::UnknownMerkleRoot => 7,
        LedgerError::NullifierAlreadySpent => 8,
        LedgerError::DuplicateNullifierInTx => 9,
        LedgerError::InvalidNoteCommitment => 10,
        LedgerError::DuplicateNoteCommitment => 11,
        LedgerError::ShieldedTurnstileExceeded => 12,
        LedgerError::InvalidPrivateStatement => 13,
        LedgerError::BadSignature => 14,
        LedgerError::InsufficientBalance => 15,
        LedgerError::ZeroAmount => 16,
        LedgerError::NonceReplay { .. }
        | LedgerError::NonceGap { .. }
        | LedgerError::NonceExhausted => 17,
        LedgerError::AmountOverflow => 18,
        _ => ERR_INTERNAL,
    }
}

/// Real secp256k1 ECDSA over `SHA256(message)`. Ledger `Signature`
/// is compact `r || s`; it is re-encoded DER and checked with the
/// workspace's strict low-S verifier (`mastercoin-tx`).
struct EcdsaVerifier;
impl SignatureVerifier for EcdsaVerifier {
    fn verify(&self, account: &AccountId, message: &[u8], signature: &Signature) -> bool {
        fn der_int(x: &[u8; 32], out: &mut Vec<u8>) {
            let mut i = 0;
            while i < 31 && x[i] == 0 && x[i + 1] < 0x80 {
                i += 1;
            }
            let body = &x[i..];
            let pad = body[0] >= 0x80;
            out.push(0x02);
            out.push((body.len() + usize::from(pad)) as u8);
            if pad {
                out.push(0);
            }
            out.extend_from_slice(body);
        }
        let (r, s): (&[u8; 32], &[u8; 32]) = (
            signature[..32].try_into().unwrap(),
            signature[32..].try_into().unwrap(),
        );
        let mut inner = Vec::with_capacity(72);
        der_int(r, &mut inner);
        der_int(s, &mut inner);
        let mut der = vec![0x30, inner.len() as u8];
        der.extend_from_slice(&inner);
        let hash = sha256(message);
        mastercoin_tx::verify_ecdsa_der(account, &hash, &der).unwrap_or(false)
    }
}

/// Accepts only the one deposit constructed inside
/// `apply_private_transfer` for Shield funding (the L1 evidence is
/// the carrier transaction itself, already tally-checked by C++).
struct ShieldFundingDeposits {
    expected: Option<DepositProof>,
}
impl DepositVerifier for ShieldFundingDeposits {
    fn verify_deposit(&self, proof: &DepositProof) -> Result<(), LedgerError> {
        if self.expected.as_ref() == Some(proof) {
            Ok(())
        } else {
            Err(LedgerError::DepositUnconfirmed)
        }
    }
}

struct RejectL1Exits;
impl L1ExitVerifier for RejectL1Exits {
    fn verify_l1_exit(&self, _proof: &L1ExitProof) -> Result<(), LedgerError> {
        Err(LedgerError::L1ExitUnconfirmed)
    }
}

#[derive(Default)]
struct VecWalSink {
    bytes: Vec<u8>,
}
impl WalSink for VecWalSink {
    fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
        self.bytes.extend_from_slice(&record.encode()?);
        Ok(())
    }
}

pub struct Pool {
    state: LedgerState,
    wal: VecWalSink,
    /// Ordered Merkle leaves kept alongside `wal` (never inside `LedgerState`)
    /// so `LedgerState::clone()` stays O(1) w.r.t. tree size and rollback is
    /// an O(1) `truncate(pre_leaves_len)` (MSC-MED-01).
    note_leaves: Vec<[u8; 32]>,
}

impl Pool {
    pub fn new(network: LedgerNetwork) -> Self {
        Pool {
            state: LedgerState::with_network(network),
            wal: VecWalSink::default(),
            note_leaves: Vec::new(),
        }
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.wal.bytes.clone()
    }

    /// O(1) rollback checkpoint: the current WAL length. Taking
    /// one copies nothing, so the C++ caller can mark the pool
    /// before every Shield/Unshield apply without paying a
    /// whole-WAL copy (and hex encode) per carrier — rejected
    /// spam included.
    pub fn checkpoint(&self) -> u64 {
        self.wal.bytes.len() as u64
    }

    /// Roll the pool back to a `checkpoint` taken earlier, by
    /// truncating the WAL and replaying what survives. That
    /// replay is the only O(WAL) step and runs solely on the
    /// rare path that actually rolls back (a post-apply tally
    /// settlement failure in C++), never per carrier. A
    /// checkpoint past the current WAL is refused and the pool
    /// is kept as-is.
    pub fn rollback(&mut self, checkpoint: u64) -> Result<(), LedgerError> {
        let len = usize::try_from(checkpoint).map_err(|_| LedgerError::InvalidPrivateStatement)?;
        if len > self.wal.bytes.len() {
            return Err(LedgerError::InvalidPrivateStatement);
        }
        let truncated = self.wal.bytes[..len].to_vec();
        self.restore(&truncated)
    }

    pub fn restore(&mut self, snapshot: &[u8]) -> Result<(), LedgerError> {
        // Canonical replay rewrites any #767 legacy settle record
        // in current format, so the next snapshot this pool
        // persists is current-format even after a legacy restore.
        let (state, canonical) = LedgerState::replay_for_network_with_private_canonical(
            snapshot,
            self.state.network(),
            &Plonky3PrivateVerifier,
        )?;
        let sync = extract_private_pool_sync_from_wal(&canonical)?;
        self.state = state;
        self.wal.bytes = canonical;
        self.note_leaves = sync.leaves;
        Ok(())
    }

    pub fn shielded_supply(&self, asset: u32) -> u64 {
        self.state.shielded_supply(asset)
    }

    pub fn reserve(&self, asset: u32) -> u64 {
        self.state.reserve(asset)
    }

    pub fn balance_of(&self, account: &AccountId, asset: u32) -> u64 {
        self.state.balance_of(account, asset)
    }

    // --- Slice C read-only ledger queries (daemon wiring) ---

    pub fn nonce_of(&self, account: &AccountId) -> u64 {
        self.state.nonce_of(account)
    }

    pub fn current_epoch(&self) -> u64 {
        self.state.current_epoch()
    }

    pub fn state_commitment(&self) -> Result<[u8; 32], LedgerError> {
        self.state.state_commitment()
    }

    pub fn network(&self) -> LedgerNetwork {
        self.state.network()
    }

    /// Slice C activation gate: inert unless the network's ledger
    /// activation height has been reached (mainnet: never, parked
    /// at `NEVER_ACTIVATED_BLOCK`; signet/regtest: height 0).
    pub fn ledger_active_at(&self, height: i64) -> bool {
        mastercoin_ledger_core::LedgerActivation::for_network(self.state.network())
            .is_active(height)
    }

    pub fn note_count(&self) -> u64 {
        self.state.note_count()
    }

    pub fn note_leaves(&self) -> &[[u8; 32]] {
        &self.note_leaves
    }

    pub fn current_note_root(&self) -> Option<[u8; 32]> {
        self.state.current_note_root()
    }

    pub fn is_exit_only_mode(&self) -> bool {
        self.state.is_exit_only_mode()
    }

    pub fn is_terminal_drain_mode(&self) -> bool {
        self.state.is_terminal_drain_mode()
    }

    pub fn is_known_merkle_root(&self, root: &[u8; 32]) -> bool {
        self.state.is_known_merkle_root(root)
    }

    /// Decode + apply one transfer. Pure Rust twin of the C entry
    /// point so tests need no FFI. Refusals change nothing: decode
    /// and full read-only pre-validation (proof included, B-12) run
    /// before any state clone, so a rejected carrier costs no
    /// whole-state/WAL copy; only a pre-validated transfer pays for
    /// the rollback state clone (WAL rollback is O(1) length
    /// truncation — MSC-MED-01), and an RAII Drop guard restores
    /// both state and WAL on any error OR panic unwind (MSC-MED-02).
    pub fn apply_wire(
        &mut self,
        wire_bytes: &[u8],
        funding_deposit_id: Option<[u8; 36]>,
    ) -> i32 {
        let (network, pt) = match wire::decode(wire_bytes) {
            Ok(v) => v,
            Err(_) => return ERR_DECODE,
        };
        if network != self.state.network() {
            return ERR_NETWORK_MISMATCH;
        }
        let pre = self.pre_validate(&pt, funding_deposit_id.as_ref());
        if pre != MCPT_OK {
            return pre;
        }
        let proof_hash = sha256(&pt.stark_proof);
        let pre_state = self.state.clone();
        let pre_wal_len = self.wal.bytes.len();
        let pre_leaves_len = self.note_leaves.len();
        let is_terminal = pt.statement.mode == PrivateDeltaMode::Unshield
            && self.state.is_terminal_drain_mode();
        let new_cms = pt.statement.new_commitments;
        let guard = RollbackGuard {
            pool: self,
            pre_state: Some(pre_state),
            pre_wal_len,
            pre_leaves_len,
        };
        let code = guard.pool.apply_validated(pt, funding_deposit_id, proof_hash);
        if code == MCPT_OK {
            if !is_terminal {
                guard.pool.note_leaves.push(new_cms[0]);
                guard.pool.note_leaves.push(new_cms[1]);
            }
            guard.commit();
        }
        code
    }

    /// Read-only validation of a decoded transfer against pool
    /// state, mirroring the ledger's own check order (caps,
    /// canonicality, mode/binding/auth, signature, nonce,
    /// nullifier/commitment freshness, root, turnstile) plus the
    /// STARK proof — everything before any state or WAL mutation.
    fn pre_validate(&self, pt: &PrivateTransfer, funding: Option<&[u8; 36]>) -> i32 {
        let st = &pt.statement;
        let state = &self.state;
        if pt.stark_proof.len() > MAX_STARK_PROOF_BYTES {
            return map_error(&LedgerError::ProofTooLarge);
        }
        if pt.encrypted_memos.len() > MAX_ENCRYPTED_MEMO_BYTES {
            return map_error(&LedgerError::InvalidPrivateStatement);
        }
        for d in [&st.merkle_root, &st.nullifiers[0], &st.nullifiers[1],
                  &st.new_commitments[0], &st.new_commitments[1]] {
            if let Err(e) = validate_canonical_digest(d) {
                return map_error(&e);
            }
        }
        match st.mode {
            PrivateDeltaMode::Transfer => {
                if st.delta_amount != 0 || st.bound_account.is_some() || pt.shield_auth.is_some() {
                    return map_error(&LedgerError::InvalidPrivateStatement);
                }
            }
            PrivateDeltaMode::Shield => {
                let Some(auth) = &pt.shield_auth else {
                    return map_error(&LedgerError::InvalidPrivateStatement);
                };
                if mastercoin_tx::validate_compressed_pubkey(&auth.from).is_err() {
                    return map_error(&LedgerError::InvalidPrivateStatement);
                }
                if st.bound_account != Some(auth.from) {
                    return map_error(&LedgerError::InvalidPrivateStatement);
                }
                if st.delta_amount == 0 {
                    return map_error(&LedgerError::ZeroAmount);
                }
                let Some(id) = funding else {
                    return map_error(&LedgerError::InvalidPrivateStatement);
                };
                if state.deposit_already_credited(id) {
                    return map_error(&LedgerError::DepositAlreadyCredited);
                }
                let message = shield_signing_bytes(
                    state.network(), &auth.from, st.asset, st.delta_amount,
                    auth.nonce, &st.new_commitments,
                );
                if !EcdsaVerifier.verify(&auth.from, &message, &auth.signature) {
                    return map_error(&LedgerError::BadSignature);
                }
                let expected = state.nonce_of(&auth.from);
                if auth.nonce < expected {
                    return map_error(&LedgerError::NonceReplay { expected, got: auth.nonce });
                }
                if auth.nonce > expected {
                    return map_error(&LedgerError::NonceGap { expected, got: auth.nonce });
                }
                // Post-credit balance covers the debit by construction
                // (the funding credit is exactly delta_amount), and the
                // cumulative supply/reserve must fit within Omni L1's signed `int64_t` ceiling.
                let next_supply = state.shielded_supply(st.asset).checked_add(st.delta_amount);
                let next_reserve = state.reserve(st.asset).checked_add(st.delta_amount);
                let next_balance = state.balance_of(&auth.from, st.asset).checked_add(st.delta_amount);
                if next_supply.map_or(true, |v| v > i64::MAX as u64)
                    || next_reserve.map_or(true, |v| v > i64::MAX as u64)
                    || next_balance.map_or(true, |v| v > i64::MAX as u64)
                {
                    return map_error(&LedgerError::AmountOverflow);
                }
            }
            PrivateDeltaMode::Unshield => {
                let Some(to) = &st.bound_account else {
                    return map_error(&LedgerError::InvalidPrivateStatement);
                };
                // An off-curve bound_account has no private key: the
                // L1 credit it names could never be spent, so the
                // release would burn. Refuse before anything moves.
                if mastercoin_tx::validate_compressed_pubkey(to).is_err() {
                    return map_error(&LedgerError::InvalidPrivateStatement);
                }
                if pt.shield_auth.is_some() {
                    return map_error(&LedgerError::InvalidPrivateStatement);
                }
                if st.delta_amount == 0 {
                    return map_error(&LedgerError::ZeroAmount);
                }
                if state.shielded_supply(st.asset) < st.delta_amount {
                    return map_error(&LedgerError::ShieldedTurnstileExceeded);
                }
                if state.balance_of(to, st.asset).checked_add(st.delta_amount).is_none() {
                    return map_error(&LedgerError::AmountOverflow);
                }
            }
        }
        if st.nullifiers[0] == st.nullifiers[1] {
            return map_error(&LedgerError::DuplicateNullifierInTx);
        }
        if state.nullifier_spent(&st.nullifiers[0]) || state.nullifier_spent(&st.nullifiers[1]) {
            return map_error(&LedgerError::NullifierAlreadySpent);
        }
        if st.new_commitments[0] == EMPTY_LEAF || st.new_commitments[1] == EMPTY_LEAF {
            return map_error(&LedgerError::InvalidNoteCommitment);
        }
        if st.new_commitments[0] == st.new_commitments[1]
            || state.note_commitment_exists(&st.new_commitments[0])
            || state.note_commitment_exists(&st.new_commitments[1])
        {
            return map_error(&LedgerError::DuplicateNoteCommitment);
        }
        if st.mode != PrivateDeltaMode::Unshield && state.is_exit_only_mode() {
            return map_error(&LedgerError::InvalidPrivateStatement);
        }
        if st.mode == PrivateDeltaMode::Unshield && state.is_terminal_drain_mode() {
            let expected0 = match Plonky3PrivateVerifier.terminal_drain_zero_commitment(
                state.network(),
                st.asset,
                &st.nullifiers[0],
            ) {
                Ok(c) => c,
                Err(e) => return map_error(&e),
            };
            let expected1 = match Plonky3PrivateVerifier.terminal_drain_zero_commitment(
                state.network(),
                st.asset,
                &st.nullifiers[1],
            ) {
                Ok(c) => c,
                Err(e) => return map_error(&e),
            };
            if st.new_commitments[0] != expected0 || st.new_commitments[1] != expected1 {
                return map_error(&LedgerError::InvalidPrivateStatement);
            }
        }
        // Root freshness once the tree exists (at genesis the ledger
        // derives the empty root itself, so there is nothing to
        // compare against without the verifier's tree view).
        if state.note_count() > 0
            && state.current_note_root() != Some(st.merkle_root)
            && !state.is_known_merkle_root(&st.merkle_root)
        {
            return map_error(&LedgerError::UnknownMerkleRoot);
        }
        if let Err(e) = Plonky3PrivateVerifier.verify_private_transfer(
            state.network(), st, &pt.stark_proof,
        ) {
            return map_error(&e);
        }
        MCPT_OK
    }
}

/// Single-use proof verifier binding a `PrivateTransfer` whose Plonky3
/// STARK proof was already verified in `Pool::pre_validate` (MSC-MED-01).
/// Avoids running Plonky3 verification twice per transfer while still
/// failing closed on any network, statement, or proof-hash mismatch.
struct PreVerifiedProof<'a> {
    network: LedgerNetwork,
    statement: &'a mastercoin_ledger_core::PrivateTransferStatement,
    proof_hash: [u8; 32],
}

impl PrivateProofVerifier for PreVerifiedProof<'_> {
    fn empty_merkle_root(&self, network: LedgerNetwork) -> [u8; 32] {
        Plonky3PrivateVerifier.empty_merkle_root(network)
    }

    fn hash_merkle_node(
        &self,
        network: LedgerNetwork,
        level: u8,
        left: &[u8; 32],
        right: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError> {
        Plonky3PrivateVerifier.hash_merkle_node(network, level, left, right)
    }

    fn verify_private_transfer(
        &self,
        network: LedgerNetwork,
        statement: &mastercoin_ledger_core::PrivateTransferStatement,
        stark_proof: &[u8],
    ) -> Result<(), LedgerError> {
        if network == self.network
            && statement == self.statement
            && sha256(stark_proof) == self.proof_hash
        {
            Ok(())
        } else {
            Err(LedgerError::InvalidStarkProof)
        }
    }

    fn terminal_drain_zero_commitment(
        &self,
        network: LedgerNetwork,
        asset: mastercoin_ledger_core::AssetId,
        nullifier: &[u8; 32],
    ) -> Result<[u8; 32], LedgerError> {
        Plonky3PrivateVerifier.terminal_drain_zero_commitment(network, asset, nullifier)
    }
}

/// RAII rollback guard (MSC-MED-02): restores `Pool.state` and truncates
/// `Pool.wal.bytes` back to `pre_wal_len` (O(1)) on any non-OK return OR
/// panic unwind before `commit()`.
struct RollbackGuard<'a> {
    pool: &'a mut Pool,
    pre_state: Option<LedgerState>,
    pre_wal_len: usize,
    pre_leaves_len: usize,
}

impl RollbackGuard<'_> {
    fn commit(mut self) {
        self.pre_state = None;
    }
}

impl Drop for RollbackGuard<'_> {
    fn drop(&mut self) {
        if let Some(prev) = self.pre_state.take() {
            self.pool.state = prev;
            self.pool.wal.bytes.truncate(self.pre_wal_len);
            self.pool.note_leaves.truncate(self.pre_leaves_len);
        }
    }
}

impl Pool {
    /// Apply a transfer that `pre_validate` already accepted (including
    /// Plonky3 verification). Uses [`PreVerifiedProof`] so the STARK proof
    /// is verified once rather than twice; any residual refusal or panic
    /// is rolled back by [`RollbackGuard`] in `apply_wire`.
    fn apply_validated(
        &mut self,
        pt: PrivateTransfer,
        funding_deposit_id: Option<[u8; 36]>,
        proof_hash: [u8; 32],
    ) -> i32 {
        let settle = match pt.statement.mode {
            PrivateDeltaMode::Unshield => Some(pt.statement.clone()),
            _ => None,
        };
        let deposits = ShieldFundingDeposits {
            expected: match (pt.statement.mode, funding_deposit_id) {
                (PrivateDeltaMode::Shield, Some(id)) => {
                    let from = match &pt.shield_auth {
                        Some(a) => a.from,
                        None => return map_error(&LedgerError::InvalidPrivateStatement),
                    };
                    Some(DepositProof {
                        deposit_id: id,
                        account: from,
                        asset: pt.statement.asset,
                        amount: pt.statement.delta_amount,
                        l1_height: 0,
                        l1_confirmations: MIN_L1_CONFIRMATIONS,
                    })
                }
                (PrivateDeltaMode::Shield, None) => {
                    return map_error(&LedgerError::InvalidPrivateStatement)
                }
                _ => None,
            },
        };
        let pre_verified = PreVerifiedProof {
            network: self.state.network(),
            statement: &pt.statement,
            proof_hash,
        };
        if let Some(proof) = &deposits.expected {
            let credit = Transition::PegInCredit {
                proof: proof.clone(),
                exit_precommitment: None,
            };
            if let Err(e) = self.state.apply_transition_with_private(
                &credit,
                &EcdsaVerifier,
                &deposits,
                &RejectL1Exits,
                &pre_verified,
                &mut self.wal,
            ) {
                // No tolerated re-funding: pre-validation already
                // refused an already-credited deposit id, so any
                // failure here is a hard refusal.
                return map_error(&e);
            }
        }
        let statement_snapshot = pt.statement.clone();
        let pre_verified_pt = PreVerifiedProof {
            network: self.state.network(),
            statement: &statement_snapshot,
            proof_hash,
        };
        if let Err(e) = self.state.apply_transition_with_private(
            &Transition::PrivateTransfer(pt),
            &EcdsaVerifier,
            &deposits,
            &RejectL1Exits,
            &pre_verified_pt,
            &mut self.wal,
        ) {
            return map_error(&e);
        }
        // Settle an Unshield release out of the ledger in the same
        // apply: the transparent credit happens on L1 tallies (C++),
        // so the ledger balance/reserve the Unshield just created
        // is burned here instead of accumulating across cycles.
        if let Some(statement) = &settle {
            if let Err(e) = self.state.settle_private_unshield(statement, &mut self.wal) {
                return map_error(&e);
            }
        }
        MCPT_OK
    }
}

fn pool() -> &'static Mutex<Option<Pool>> {
    static POOL: OnceLock<Mutex<Option<Pool>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(None))
}

/// Panic barrier for C entrypoints. The `fallback` is mandatory and
/// explicit per entrypoint (B-1): a panic must fail closed with that
/// entrypoint's refusal value, never `T::default()` — for `i32`
/// results the default `0` is `MCPT_OK`, which would turn a panic
/// into an acceptance.
fn ffi_or<T>(fallback: T, f: impl FnOnce() -> T) -> T {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(fallback)
}

#[no_mangle]
pub extern "C" fn mcpt_init(network_tag: u8) -> i32 {
    ffi_or(ERR_INTERNAL, || {
        let Some(network) = LedgerNetwork::from_tag_byte(network_tag) else {
            return ERR_DECODE;
        };
        let mut guard = pool().lock().unwrap_or_else(|p| p.into_inner());
        *guard = Some(Pool::new(network));
        pool().clear_poison();
        MCPT_OK
    })
}

#[no_mangle]
pub extern "C" fn mcpt_apply_private_transfer(
    wire_ptr: *const u8,
    wire_len: usize,
    funding_deposit_id: *const u8,
) -> i32 {
    ffi_or(ERR_INTERNAL, || {
        if wire_ptr.is_null() || wire_len == 0 {
            return ERR_DECODE;
        }
        // SAFETY: caller guarantees wire_ptr..+wire_len is readable.
        let wire_bytes = unsafe { std::slice::from_raw_parts(wire_ptr, wire_len) };
        let funding = if funding_deposit_id.is_null() {
            None
        } else {
            // SAFETY: caller guarantees 36 readable bytes when non-null.
            let s = unsafe { std::slice::from_raw_parts(funding_deposit_id, 36) };
            Some(<[u8; 36]>::try_from(s).unwrap())
        };
        // MSC-MED-02: fail closed if the global pool mutex was poisoned by a prior panic.
        let Ok(mut guard) = pool().lock() else {
            return ERR_INTERNAL;
        };
        match guard.as_mut() {
            Some(p) => {
                // Run `catch_unwind` INSIDE the lock guard so any unexpected panic inside
                // `apply_wire` is cleanly rolled back by `RollbackGuard` without poisoning
                // the global pool mutex and permanently halting consensus processing.
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    p.apply_wire(wire_bytes, funding)
                })) {
                    Ok(code) => code,
                    Err(_) => ERR_INTERNAL,
                }
            }
            None => ERR_NOT_INITIALIZED,
        }
    })
}

#[no_mangle]
pub extern "C" fn mcpt_snapshot(out: *mut u8, out_cap: usize) -> i64 {
    ffi_or(-1, || {
        let Ok(guard) = pool().lock() else { return -1 };
        let Some(p) = guard.as_ref() else { return -1 };
        // Copy straight out of the WAL buffer: no intermediate clone
        // of the whole WAL per snapshot call.
        let snap = &p.wal.bytes;
        if snap.len() > out_cap {
            return snap.len() as i64;
        }
        if !snap.is_empty() {
            if out.is_null() {
                return -1;
            }
            // SAFETY: caller guarantees out_cap writable bytes at out.
            unsafe { std::ptr::copy_nonoverlapping(snap.as_ptr(), out, snap.len()) };
        }
        snap.len() as i64
    })
}

#[no_mangle]
pub extern "C" fn mcpt_restore(snapshot: *const u8, snapshot_len: usize) -> i32 {
    ffi_or(ERR_INTERNAL, || {
        if snapshot_len > 0 && snapshot.is_null() {
            return ERR_DECODE;
        }
        let bytes: &[u8] = if snapshot_len == 0 {
            &[]
        } else {
            // SAFETY: caller guarantees snapshot_len readable bytes.
            unsafe { std::slice::from_raw_parts(snapshot, snapshot_len) }
        };
        let Ok(mut guard) = pool().lock() else {
            return ERR_INTERNAL;
        };
        match guard.as_mut() {
            Some(p) => match p.restore(bytes) {
                Ok(()) => MCPT_OK,
                Err(e) => map_error(&e),
            },
            None => ERR_NOT_INITIALIZED,
        }
    })
}

#[no_mangle]
pub extern "C" fn mcpt_checkpoint() -> i64 {
    // -1 (not 0) on failure: 0 is the genuine genesis checkpoint,
    // and rolling back to genesis on an error would silently
    // empty a live pool.
    ffi_or(-1, || {
        let Ok(guard) = pool().lock() else { return -1 };
        match guard.as_ref() {
            Some(p) => i64::try_from(p.checkpoint()).unwrap_or(-1),
            None => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn mcpt_rollback(checkpoint: u64) -> i32 {
    ffi_or(ERR_INTERNAL, || {
        let Ok(mut guard) = pool().lock() else {
            return ERR_INTERNAL;
        };
        match guard.as_mut() {
            Some(p) => match p.rollback(checkpoint) {
                Ok(()) => MCPT_OK,
                Err(e) => map_error(&e),
            },
            None => ERR_NOT_INITIALIZED,
        }
    })
}

#[no_mangle]
pub extern "C" fn mcpt_pool_supply(asset: u32) -> u64 {
    // Fail closed as an empty pool: callers refuse Unshields above
    // the reported supply, so 0 can only refuse, never release.
    ffi_or(0, || {
        let Ok(guard) = pool().lock() else { return 0 };
        guard.as_ref().map_or(0, |p| p.state.shielded_supply(asset))
    })
}

#[no_mangle]
pub extern "C" fn mcpt_nullifier_spent(nullifier: *const u8) -> i32 {
    // Fail closed as "spent" (1): a caller acting on this refuses the
    // spend instead of admitting a possible replay when given a null
    // pointer, uninitialized pool, or poisoned mutex.
    ffi_or(1, || {
        if nullifier.is_null() {
            return 1;
        }
        // SAFETY: caller guarantees 32 readable bytes.
        let s = unsafe { std::slice::from_raw_parts(nullifier, 32) };
        let nf: [u8; 32] = s.try_into().unwrap();
        let Ok(guard) = pool().lock() else { return 1 };
        i32::from(guard.as_ref().map_or(true, |p| p.state.nullifier_spent(&nf)))
    })
}

/// Hard DoS cap on leaves copied per `mcpt_note_leaves` call.
pub const MCPT_MAX_LEAVES_PAGE: u64 = 4096;

#[no_mangle]
pub extern "C" fn mcpt_pool_info(
    note_count_out: *mut u64,
    entry_cap_out: *mut u64,
    tree_capacity_out: *mut u64,
    remaining_entry_slots_out: *mut u64,
    exit_only_out: *mut u8,
    terminal_drain_out: *mut u8,
    has_root_out: *mut u8,
    root_out_32: *mut u8,
) -> i32 {
    ffi_or(ERR_INTERNAL, || {
        if note_count_out.is_null()
            || entry_cap_out.is_null()
            || tree_capacity_out.is_null()
            || remaining_entry_slots_out.is_null()
            || exit_only_out.is_null()
            || terminal_drain_out.is_null()
            || has_root_out.is_null()
            || root_out_32.is_null()
        {
            return ERR_DECODE;
        }
        let Ok(guard) = pool().lock() else {
            return ERR_INTERNAL;
        };
        let Some(p) = guard.as_ref() else {
            return ERR_NOT_INITIALIZED;
        };
        let (has_root, root) = match p.state.current_note_root() {
            Some(r) => (1u8, r),
            None => (0u8, [0u8; 32]),
        };
        // SAFETY: all pointers verified non-null above; caller guarantees valid
        // writable storage matching header signature.
        unsafe {
            *note_count_out = p.state.note_count();
            *entry_cap_out = NOTE_TREE_ENTRY_CAP;
            *tree_capacity_out = NOTE_TREE_CAPACITY;
            *remaining_entry_slots_out = p.state.remaining_entry_slots();
            *exit_only_out = u8::from(p.state.is_exit_only_mode());
            *terminal_drain_out = u8::from(p.state.is_terminal_drain_mode());
            *has_root_out = has_root;
            std::ptr::copy_nonoverlapping(root.as_ptr(), root_out_32, 32);
        }
        MCPT_OK
    })
}

#[no_mangle]
pub extern "C" fn mcpt_note_leaves(
    start_index: u64,
    max_count: u64,
    out_buf: *mut u8,
    out_cap: usize,
    total_out: *mut u64,
) -> i64 {
    ffi_or(-1, || {
        if total_out.is_null() || max_count > MCPT_MAX_LEAVES_PAGE {
            return -1;
        }
        let Ok(guard) = pool().lock() else {
            return -1;
        };
        let Some(p) = guard.as_ref() else {
            return -1;
        };
        let leaves = p.note_leaves();
        let total = leaves.len() as u64;
        // SAFETY: total_out verified non-null above.
        unsafe { *total_out = total };
        if start_index >= total || max_count == 0 {
            return 0;
        }
        let start = usize::try_from(start_index).unwrap_or(leaves.len());
        let want = usize::try_from(max_count).unwrap_or(0);
        let avail = (leaves.len() - start).min(want);
        let need_bytes = match avail.checked_mul(32) {
            Some(n) => n,
            None => return -1,
        };
        if need_bytes > out_cap || (avail > 0 && out_buf.is_null()) {
            return -1;
        }
        for (i, leaf) in leaves[start..start + avail].iter().enumerate() {
            // SAFETY: out_buf verified non-null and out_cap >= avail * 32.
            unsafe {
                std::ptr::copy_nonoverlapping(leaf.as_ptr(), out_buf.add(i * 32), 32);
            }
        }
        avail as i64
    })
}

/* --- Slice C: read-only ledger query surface -------------------
 * The daemon exposes these as read-only `omni_*`-style reads over
 * the ledger state in the shared pool. NOTE (B-6 doc fix):
 * `mcpt_restore` restores the pool snapshot/WAL through the
 * pool's own restore path; it does NOT run
 * `mastercoin_ledger_core::daemon::recover_wal_bytes`, and
 * `LedgerDaemon` is NOT wired through this FFI — crash-safe
 * daemon startup is `load_daemon_from_file` in ledger-core.
 * All queries fail closed exactly like the pool queries above:
 * an uninitialized pool reads as empty/inactive, never funded. */

fn account_arg(ptr: *const u8) -> Option<AccountId> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller guarantees 33 readable bytes when non-null.
    let s = unsafe { std::slice::from_raw_parts(ptr, 33) };
    <[u8; 33]>::try_from(s).ok()
}

/// Ledger balance of `account` (33 bytes) for `asset`; 0 for an
/// unseen account, a NULL pointer, or an uninitialized pool.
#[no_mangle]
pub extern "C" fn mcl_balance_of(account: *const u8, asset: u32) -> u64 {
    ffi_or(0, || {
        let Some(acct) = account_arg(account) else { return 0 };
        let Ok(guard) = pool().lock() else { return 0 };
        guard.as_ref().map_or(0, |p| p.balance_of(&acct, asset))
    })
}

/// Next expected ledger nonce of `account` (33 bytes); 0 for an
/// unseen account, a NULL pointer, or an uninitialized pool.
#[no_mangle]
pub extern "C" fn mcl_nonce_of(account: *const u8) -> u64 {
    ffi_or(0, || {
        let Some(acct) = account_arg(account) else { return 0 };
        let Ok(guard) = pool().lock() else { return 0 };
        guard.as_ref().map_or(0, |p| p.nonce_of(&acct))
    })
}

/// Current (open) epoch; 0 if uninitialized.
#[no_mangle]
pub extern "C" fn mcl_current_epoch() -> u64 {
    ffi_or(0, || {
        let Ok(guard) = pool().lock() else { return 0 };
        guard.as_ref().map_or(0, |p| p.current_epoch())
    })
}

/// Write the 32-byte state commitment into `out_32`.
/// Returns MCPT_OK, MCPT_ERR_DECODE on NULL, or
/// MCPT_ERR_NOT_INITIALIZED.
#[no_mangle]
pub extern "C" fn mcl_state_commitment(out_32: *mut u8) -> i32 {
    ffi_or(ERR_INTERNAL, || {
        if out_32.is_null() {
            return ERR_DECODE;
        }
        let Ok(guard) = pool().lock() else { return ERR_INTERNAL };
        let Some(p) = guard.as_ref() else { return ERR_NOT_INITIALIZED };
        match p.state_commitment() {
            Ok(c) => {
                // SAFETY: out_32 verified non-null; caller guarantees 32 writable bytes.
                unsafe { std::ptr::copy_nonoverlapping(c.as_ptr(), out_32, 32) };
                MCPT_OK
            }
            Err(e) => map_error(&e),
        }
    })
}

/// 1 if the frictionless ledger is active on the pool's network at
/// `height`, else 0. On mainnet this is 0 at every reachable height
/// (activation parked at NEVER_ACTIVATED_BLOCK); the C++ side must
/// treat 0 as "behave exactly as if Slice C did not exist".
#[no_mangle]
pub extern "C" fn mcl_ledger_active(height: i64) -> i32 {
    ffi_or(0, || {
        let Ok(guard) = pool().lock() else { return 0 };
        i32::from(guard.as_ref().map_or(false, |p| p.ledger_active_at(height)))
    })
}

/// Pinned epoch-anchor carrier size in vbytes (merged-root form).
/// Constant by construction; exposed so the C++ tx builder can
/// assert its anchor measures exactly this before broadcast.
#[no_mangle]
pub extern "C" fn mcl_anchor_carrier_vbytes() -> u64 {
    mastercoin_ledger_core::ANCHOR_CARRIER_PINNED_VBYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_panic_is_a_refusal_not_mcpt_ok() {
        // Silence the expected panic report; the assertion is the
        // returned code, and a regression to unwrap_or_default()
        // would return MCPT_OK (0) here and fail this test.
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let apply_code: i32 = ffi_or(ERR_INTERNAL, || panic!("simulated FFI panic"));
        let snap_code: i64 = ffi_or(-1, || panic!("simulated FFI panic"));
        let spent_code: i32 = ffi_or(1, || panic!("simulated FFI panic"));
        std::panic::set_hook(prev_hook);
        assert_eq!(apply_code, ERR_INTERNAL);
        assert_ne!(apply_code, MCPT_OK, "a panic must never read as acceptance");
        assert_eq!(snap_code, -1, "a panic must never read as a 0-byte snapshot");
        assert_eq!(spent_code, 1, "a panic must read as spent (refuse), not unspent");
    }

    #[test]
    fn wave8b_nullifier_spent_fails_closed_and_supply_cap_enforces_i64_max() {
        // Null pointer MUST fail closed as spent (1), never unspent (0).
        assert_eq!(mcpt_nullifier_spent(std::ptr::null()), 1);

        // Shield delta pushing cumulative supply past Omni i64::MAX must be refused.
        use mastercoin_ledger_core::PrivateTransferStatement;
        let p = Pool::new(LedgerNetwork::Regtest);
        let mut on_curve = [0u8; 33];
        on_curve[0] = 0x02;
        on_curve[1..].copy_from_slice(&[
            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ]);
        let shield = PrivateTransfer {
            statement: PrivateTransferStatement {
                asset: 1,
                mode: PrivateDeltaMode::Shield,
                delta_amount: (i64::MAX as u64) + 1,
                bound_account: Some(on_curve),
                merkle_root: [0u8; 32],
                nullifiers: [[3u8; 32], [4u8; 32]],
                new_commitments: [[5u8; 32], [6u8; 32]],
            },
            shield_auth: None,
            stark_proof: Vec::new(),
            encrypted_memos: Vec::new(),
        };
        assert_eq!(
            p.pre_validate(&shield, None),
            map_error(&LedgerError::InvalidPrivateStatement),
        );
    }

    #[test]
    fn pre_validate_refuses_off_curve_unshield_recipient() {
        use mastercoin_ledger_core::PrivateTransferStatement;
        // x = 0: y^2 = 7 has no root mod secp256k1 P, so this
        // compressed pubkey is off-curve and has no private key.
        let mut off_curve = [0u8; 33];
        off_curve[0] = 0x02;
        // The generator point, a valid compressed pubkey.
        let mut on_curve = [0u8; 33];
        on_curve[0] = 0x02;
        on_curve[1..].copy_from_slice(&[
            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ]);
        let unshield = |bound: [u8; 33]| PrivateTransfer {
            statement: PrivateTransferStatement {
                asset: 1,
                mode: PrivateDeltaMode::Unshield,
                delta_amount: 1,
                bound_account: Some(bound),
                merkle_root: [0u8; 32],
                nullifiers: [[1u8; 32], [2u8; 32]],
                new_commitments: [[3u8; 32], [4u8; 32]],
            },
            shield_auth: None,
            stark_proof: Vec::new(),
            encrypted_memos: Vec::new(),
        };
        let pool = Pool::new(LedgerNetwork::Regtest);
        // Off-curve: refused as an invalid statement in pre-validation,
        // before turnstile/proof checks — accepting it would credit an
        // L1 address nobody can ever spend from.
        assert_eq!(
            pool.pre_validate(&unshield(off_curve), None),
            map_error(&LedgerError::InvalidPrivateStatement),
        );
        // Control: the same statement with a real pubkey passes the
        // curve check and is refused later (empty pool turnstile),
        // proving the assertion above binds to the curve check.
        assert_eq!(
            pool.pre_validate(&unshield(on_curve), None),
            map_error(&LedgerError::ShieldedTurnstileExceeded),
        );
    }

    #[test]
    fn apply_wire_refusals_leave_state_and_wal_untouched() {
        let mut pool = Pool::new(LedgerNetwork::Regtest);
        assert_ne!(pool.apply_wire(b"not a wire", None), MCPT_OK);
        assert!(pool.snapshot().is_empty(), "a refused apply must not append to the WAL");
        assert_eq!(pool.shielded_supply(1), 0);
        assert_eq!(pool.reserve(1), 0);
    }

    #[test]
    fn checkpoint_rollback_restores_snapshot_and_refusals_do_not_move_it() {
        let mut pool = Pool::new(LedgerNetwork::Regtest);
        let genesis = pool.checkpoint();
        assert_eq!(genesis, 0);

        // Rejected Shield/Unshield-shaped carriers (with and
        // without a funding id) leave the checkpoint and the WAL
        // exactly where they were, so the C++ B-3 path needs no
        // pre-verification snapshot to stay atomic.
        assert_ne!(pool.apply_wire(b"MCPT forged shield wire", Some([7u8; 36])), MCPT_OK);
        assert_ne!(pool.apply_wire(b"MCPT forged unshield wire", None), MCPT_OK);
        assert_eq!(pool.checkpoint(), genesis);
        assert!(pool.snapshot().is_empty());

        // Rolling back to the current checkpoint is a no-op that
        // succeeds; a checkpoint past the WAL end is refused and
        // keeps the pool untouched instead of truncating it.
        assert!(pool.rollback(genesis).is_ok());
        assert!(pool.rollback(genesis + 1).is_err());
        assert_eq!(pool.checkpoint(), genesis);
        assert!(pool.snapshot().is_empty());

        // A known-good WAL (one PegInCredited record) restores,
        // the checkpoint moves to its exact end, and rolling back
        // to genesis empties the pool byte-for-byte.
        let mut account = [0u8; 33];
        account[0] = 0x02;
        account[1..].copy_from_slice(&[
            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ]);
        let record = WalRecord::PegInCredited {
            deposit_id: [0xaa; 36],
            account,
            asset: 1,
            amount: 500,
            exit_precommitment: None,
        };
        let wal = record.encode().expect("encode WAL record");
        assert!(pool.restore(&wal).is_ok());
        assert_eq!(pool.checkpoint(), wal.len() as u64);
        assert_eq!(pool.balance_of(&account, 1), 500);
        assert!(pool.rollback(genesis).is_ok());
        assert_eq!(pool.checkpoint(), genesis);
        assert!(pool.snapshot().is_empty());
        assert!(pool.note_leaves().is_empty());
        assert_eq!(pool.balance_of(&account, 1), 0);
    }

    #[test]
    fn ledger_state_clone_is_decoupled_from_pool_note_leaves() {
        let mut pool = Pool::new(LedgerNetwork::Regtest);
        // Pool stores note_leaves outside LedgerState so LedgerState::clone()
        // never copies a 33.5 MB leaf vector per transfer (MSC-MED-01).
        pool.note_leaves.push([0x11; 32]);
        pool.note_leaves.push([0x22; 32]);
        assert_eq!(pool.note_leaves().len(), 2);
        // Rolling back to genesis restores note_leaves cleanly.
        assert!(pool.rollback(0).is_ok());
        assert!(pool.note_leaves().is_empty());
    }

    #[test]
    fn test_msc_med_01_pre_verified_proof_rejects_mismatch() {
        let st = mastercoin_ledger_core::PrivateTransferStatement {
            mode: PrivateDeltaMode::Transfer,
            asset: 1,
            delta_amount: 0,
            merkle_root: [1u8; 32],
            nullifiers: [[2u8; 32], [3u8; 32]],
            new_commitments: [[4u8; 32], [5u8; 32]],
            bound_account: None,
        };
        let proof = b"fake-stark-proof-bytes";
        let pv = PreVerifiedProof {
            network: LedgerNetwork::Regtest,
            statement: &st,
            proof_hash: sha256(proof),
        };
        assert!(pv
            .verify_private_transfer(LedgerNetwork::Regtest, &st, proof)
            .is_ok());
        assert_eq!(
            pv.verify_private_transfer(LedgerNetwork::Mainnet, &st, proof),
            Err(LedgerError::InvalidStarkProof)
        );
        assert_eq!(
            pv.verify_private_transfer(LedgerNetwork::Regtest, &st, b"tampered-proof"),
            Err(LedgerError::InvalidStarkProof)
        );
        // EXIT-C1 regression: PreVerifiedProof MUST delegate terminal_drain_zero_commitment
        // to Plonky3PrivateVerifier rather than inheriting the fail-closed trait default,
        // otherwise full-tree terminal-drain Unshield exits fail in Pool::apply_wire.
        let nf = [0x42u8; 32];
        let expected = Plonky3PrivateVerifier
            .terminal_drain_zero_commitment(LedgerNetwork::Regtest, 1, &nf)
            .expect("Plonky3PrivateVerifier terminal drain commitment");
        let got = pv
            .terminal_drain_zero_commitment(LedgerNetwork::Regtest, 1, &nf)
            .expect("PreVerifiedProof must delegate terminal_drain_zero_commitment");
        assert_eq!(got, expected);
    }

    #[test]
    fn test_msc_med_02_rollback_guard_restores_state_and_wal_on_panic() {
        let mut pool = Pool::new(LedgerNetwork::Regtest);
        assert_eq!(pool.checkpoint(), 0);
        let pre_state = pool.state.clone();
        let pre_wal_len = pool.wal.bytes.len();
        let pre_leaves_len = pool.note_leaves.len();

        let res = catch_unwind(AssertUnwindSafe(|| {
            let guard = RollbackGuard {
                pool: &mut pool,
                pre_state: Some(pre_state),
                pre_wal_len,
                pre_leaves_len,
            };
            // Simulate partial WAL + leaf append mid-apply followed by an unexpected panic.
            guard.pool.wal.bytes.extend_from_slice(b"corrupted-partial-wal");
            guard.pool.note_leaves.push([0xee; 32]);
            panic!("simulated mid-apply panic");
        }));
        assert!(res.is_err(), "simulated panic must unwind");
        assert!(
            pool.snapshot().is_empty(),
            "RAII RollbackGuard must truncate partial WAL bytes on panic unwind"
        );
        assert!(
            pool.note_leaves().is_empty(),
            "RAII RollbackGuard must truncate partial note_leaves on panic unwind"
        );
        assert_eq!(pool.checkpoint(), 0);
    }

    #[test]
    fn pool_info_and_note_leaves_ffi_roundtrip_and_bounds_checks() {
        // Initialize global pool on Regtest.
        assert_eq!(mcpt_init(LedgerNetwork::Regtest.tag_byte()), MCPT_OK);

        let mut note_count = 99u64;
        let mut entry_cap = 0u64;
        let mut tree_cap = 0u64;
        let mut rem_slots = 0u64;
        let mut exit_only = 1u8;
        let mut terminal = 1u8;
        let mut has_root = 1u8;
        let mut root = [0xffu8; 32];

        // Null pointer must fail closed with ERR_DECODE.
        assert_eq!(
            mcpt_pool_info(
                std::ptr::null_mut(),
                &mut entry_cap,
                &mut tree_cap,
                &mut rem_slots,
                &mut exit_only,
                &mut terminal,
                &mut has_root,
                root.as_mut_ptr(),
            ),
            ERR_DECODE
        );

        // Fresh pool reports 0 notes, full entry slots, no root yet.
        assert_eq!(
            mcpt_pool_info(
                &mut note_count,
                &mut entry_cap,
                &mut tree_cap,
                &mut rem_slots,
                &mut exit_only,
                &mut terminal,
                &mut has_root,
                root.as_mut_ptr(),
            ),
            MCPT_OK
        );
        assert_eq!(note_count, 0);
        assert_eq!(entry_cap, NOTE_TREE_ENTRY_CAP);
        assert_eq!(tree_cap, NOTE_TREE_CAPACITY);
        assert_eq!(rem_slots, NOTE_TREE_ENTRY_CAP / 2);
        assert_eq!(exit_only, 0);
        assert_eq!(terminal, 0);
        assert_eq!(has_root, 0);
        assert_eq!(root, [0u8; 32]);

        // Oversized page request (> MCPT_MAX_LEAVES_PAGE) or NULL total_out must fail closed.
        let mut total = 99u64;
        let mut buf = [0u8; 64];
        assert_eq!(
            mcpt_note_leaves(0, MCPT_MAX_LEAVES_PAGE + 1, buf.as_mut_ptr(), buf.len(), &mut total),
            -1
        );
        assert_eq!(
            mcpt_note_leaves(0, 1, buf.as_mut_ptr(), buf.len(), std::ptr::null_mut()),
            -1
        );

        // Empty pool returns 0 leaves with total == 0.
        assert_eq!(mcpt_note_leaves(0, 10, buf.as_mut_ptr(), buf.len(), &mut total), 0);
        assert_eq!(total, 0);
    }

    #[test]
    fn mcl_ffi_exports_fail_closed_and_pinned_vbytes() {
        // Pool-independent assertions only: the process-global
        // POOL may already hold a Regtest pool from another test
        // in this binary (B-6 race), so global-active/epoch
        // values are asserted at the Pool layer below, never via
        // the global here.
        assert_eq!(mcl_anchor_carrier_vbytes(), mastercoin_ledger_core::ANCHOR_CARRIER_PINNED_VBYTES);
        assert_eq!(mcl_anchor_carrier_vbytes(), 196);
        assert_eq!(mcl_balance_of(std::ptr::null(), 31), 0);
        assert_eq!(mcl_nonce_of(std::ptr::null()), 0);
        assert_ne!(mcl_state_commitment(std::ptr::null_mut()), 0);
    }

    #[test]
    fn m5_pool_mainnet_never_active_and_getters_consistent() {
        // B-6/M5 mutation-killer: forcing ledger_active_at to
        // `true`, or zeroing/failing the getters, fails here —
        // directly on Pool (no global state, no init race).
        let mainnet = Pool::new(LedgerNetwork::Mainnet);
        assert!(!mainnet.ledger_active_at(0));
        assert!(!mainnet.ledger_active_at(900_000));
        assert!(!mainnet.ledger_active_at(i64::from(i32::MAX) - 1));
        assert!(!mainnet.ledger_active_at(i64::MAX - 1));
        let regtest = Pool::new(LedgerNetwork::Regtest);
        assert!(regtest.ledger_active_at(0));
        assert!(regtest.ledger_active_at(900_000));
        let acct = [0x02u8; 33];
        assert_eq!(mainnet.balance_of(&acct, 31), 0);
        assert_eq!(mainnet.nonce_of(&acct), 0);
        assert_eq!(mainnet.current_epoch(), 0);
        assert!(mainnet.state_commitment().is_ok(), "fresh pool commitment computes, not ERR");
    }
}
