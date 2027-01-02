//! Production Rust Shielded Pool Server (`ShieldedPoolState` + `ShieldedPoolServer`).
//!
//! Zero-dependency HTTP/1.1 federation coordinator backed by crash-safe WAL persistence
//! (`wal.rs`), single-nullifier Triptych-only M2 verification (`shielded_m2.rs`),
//! incremental Merkle note tree (`merkle.rs`), 2-of-3 operator quorum checkpoints
//! (`operator.rs`), and 48-byte pool-bound `MSC1` L1 `OP_RETURN` encoding.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_wire::hex;

use crate::force_exit::{
    wallet_verify_vault, BindingRegistry, ConfirmedExitEvidence, ExitLedger, Outpoint,
    VaultDescriptor, EXIT_MARKER,
};
use crate::merkle::{hash_note_leaf, IncrementalMerkleTree};
use crate::operator::{QuorumCheckpoint, QuorumCoordinator};
use crate::secp256k1::{AffinePoint, Scalar};
use crate::sha256::Sha256;
use crate::shielded::SchnorrProof;
use crate::shielded_m2::{verify_transfer_m2, ShieldedTransferM2};
use crate::shielded_v2::triptych_depth;
use crate::spent_registry::{
    vault_value_proof_context, verify_vault_value_opening, CanonicalNullifierProof, SpentError,
    SpentRegistry,
};
use crate::swap_lock::{
    extract_adaptor_balance_secret, verify_shielded_adaptor_lock, ShieldedAdaptorLockM2,
    ShieldedPoolSwapRecord, ShieldedSwapStatus,
};
use crate::timing::{
    drain_and_shed_overload, next_grid_tick, read_http_request_with_deadline,
    write_http_json_graceful, ConcurrencyCap, HttpReadOutcome, PoolTimingPolicy, ResponsePacer,
    WorkerTracker, DEFAULT_HTTP_BODY_READ_TIMEOUT, DEFAULT_HTTP_HEADER_READ_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_HTTP_CONNS, DEFAULT_MAX_CONNS_PER_PEER, DEFAULT_MAX_HTTP_INTAKE_CONNS,
};
use crate::wal::{
    append_wal_record, encode_checkpoint_opreturn, recover_wal_truncate, MAX_WAL_RECORD_LEN,
};
use crate::zeroize::{ct_eq_bytes, SecretBytes};

const WAL_REC_PEGIN: u8 = 0x01;
const WAL_REC_TRANSFER_M2: u8 = 0x02;
const WAL_REC_EPOCH: u8 = 0x03;
const WAL_REC_SWAP_LOCK: u8 = 0x04;
const WAL_REC_SWAP_CLAIM: u8 = 0x05;
const WAL_REC_SWAP_REFUND: u8 = 0x06;
const WAL_REC_VAULT_BIND: u8 = 0x07;
const WAL_REC_VAULT_ROTATE: u8 = 0x08;
const WAL_REC_L1_EXIT_IMPORT: u8 = 0x09;
const WAL_REC_BLIND_KEY: u8 = 0x0A;
const WAL_REC_SOLVENCY_FAULT: u8 = 0x0B;

const SCHNORR_PROOF_LEN: usize = 65;

fn generate_blind_key() -> SecretBytes<32> {
    let mut buf = [0u8; 32];
    loop {
        crate::secp256k1::fill_os_random(&mut buf);
        if buf != [0u8; 32] {
            return SecretBytes::new(buf);
        }
    }
}

fn format_pool_nullifier_err(input_idx: usize, err: SpentError) -> String {
    match err {
        SpentError::VaultBoundNoteCannotSpendInPool => format!(
            "input {input_idx} nullifier is bound to an active L1 vault ({err}): in-pool spend refused until atomic spend+vault-rotation exists"
        ),
        SpentError::NullifierRetiredByRotation => format!(
            "input {input_idx} nullifier retired by vault rotation ({err}; canonical spent registry; double-spend rejected)"
        ),
        SpentError::CanonicalNullifierSpent | SpentError::NullifierReserved => format!(
            "input {input_idx} nullifier already spent or queued ({err}; canonical spent registry; double-spend rejected)"
        ),
        other => format!("input {input_idx} canonical spent registry refused nullifier: {other}"),
    }
}

fn validate_wal_operator_id(op_id: &str) -> Result<(), String> {
    if op_id.is_empty() {
        return Err("empty operator_id in WAL epoch record".to_string());
    }
    if op_id
        .bytes()
        .any(|b| b < 0x20 || b == 0x7f || b == b'"' || b == b'\\')
    {
        return Err("invalid characters in WAL epoch operator_id".to_string());
    }
    Ok(())
}

/// Fail closed on M2 public exits: committing a transfer with non-empty
/// `exits` burns the exited amount in-pool, but the pool creates no L1
/// payout. Until payout exists, such transfers are refused.
fn ensure_no_public_exits(tx: &ShieldedTransferM2) -> Result<(), String> {
    if tx.exits.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "M2 public exits are disabled until L1 payout exists ({} unpaid public exit(s) refused)",
            tx.exits.len()
        ))
    }
}

/// Encode an entire flushed epoch (shuffled M2 transfer batch + quorum checkpoint)
/// into a single checksummed WAL frame so crash/I/O failures cannot split transfers
/// from their epoch checkpoint.
fn encode_wal_epoch_record(batch: &[Vec<u8>], cp: &QuorumCheckpoint) -> Result<Vec<u8>, String> {
    let tx_count = u32::try_from(batch.len())
        .map_err(|_| "too many batch transfers for WAL epoch record".to_string())?;
    let att_count = u16::try_from(cp.attestations.len())
        .map_err(|_| "too many operator attestations for WAL record".to_string())?;
    let mut rec = Vec::with_capacity(1 + 4 + 32 + 4 + 2 + cp.attestations.len() * 80);
    rec.push(WAL_REC_EPOCH);
    rec.extend_from_slice(&cp.epoch.to_be_bytes());
    rec.extend_from_slice(&cp.state_root);
    rec.extend_from_slice(&tx_count.to_be_bytes());
    for tx_bytes in batch {
        let tx_len = u32::try_from(tx_bytes.len())
            .map_err(|_| "transfer too large for WAL epoch record".to_string())?;
        rec.extend_from_slice(&tx_len.to_be_bytes());
        rec.extend_from_slice(tx_bytes);
    }
    rec.extend_from_slice(&att_count.to_be_bytes());
    for (op_id, sig) in &cp.attestations {
        validate_wal_operator_id(op_id)?;
        let op_bytes = op_id.as_bytes();
        let op_len = u16::try_from(op_bytes.len())
            .map_err(|_| "operator_id too long for WAL record".to_string())?;
        if sig.len() != SCHNORR_PROOF_LEN {
            return Err(format!(
                "invalid attestation signature length {} (expected {SCHNORR_PROOF_LEN})",
                sig.len()
            ));
        }
        let sig_len = SCHNORR_PROOF_LEN as u16;
        rec.extend_from_slice(&op_len.to_be_bytes());
        rec.extend_from_slice(op_bytes);
        rec.extend_from_slice(&sig_len.to_be_bytes());
        rec.extend_from_slice(sig);
    }
    if rec.len() > MAX_WAL_RECORD_LEN {
        return Err(format!(
            "encoded WAL epoch record ({} bytes) exceeds MAX_WAL_RECORD_LEN ({MAX_WAL_RECORD_LEN})",
            rec.len()
        ));
    }
    Ok(rec)
}

fn decode_wal_epoch_record(
    rec: &[u8],
    pool_id: [u8; 32],
) -> Result<(Vec<Vec<u8>>, QuorumCheckpoint), String> {
    if rec.len() < 1 + 4 + 32 + 4 + 2 || rec[0] != WAL_REC_EPOCH {
        return Err("truncated WAL epoch record".to_string());
    }
    let epoch = u32::from_be_bytes(rec[1..5].try_into().unwrap());
    let state_root: [u8; 32] = rec[5..37].try_into().unwrap();
    let tx_count = u32::from_be_bytes(rec[37..41].try_into().unwrap()) as usize;
    let mut pos = 41usize;
    let mut batch = Vec::with_capacity(tx_count.min(1024));
    for _ in 0..tx_count {
        if pos + 4 > rec.len() {
            return Err("truncated WAL epoch transfer length".to_string());
        }
        let tx_len = u32::from_be_bytes(rec[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if tx_len == 0 || tx_len > rec.len() - pos {
            return Err("truncated WAL epoch transfer bytes".to_string());
        }
        batch.push(rec[pos..pos + tx_len].to_vec());
        pos += tx_len;
    }
    if pos + 2 > rec.len() {
        return Err("truncated WAL epoch attestation count".to_string());
    }
    let att_count = u16::from_be_bytes(rec[pos..pos + 2].try_into().unwrap()) as usize;
    pos += 2;
    let mut attestations = BTreeMap::new();
    for _ in 0..att_count {
        if pos + 2 > rec.len() {
            return Err("truncated WAL epoch operator_id length".to_string());
        }
        let op_len = u16::from_be_bytes(rec[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if op_len == 0 || pos + op_len > rec.len() {
            return Err("invalid WAL epoch operator_id".to_string());
        }
        let op_id = std::str::from_utf8(&rec[pos..pos + op_len])
            .map_err(|_| "invalid UTF-8 operator_id in WAL epoch record".to_string())?
            .to_string();
        validate_wal_operator_id(&op_id)?;
        pos += op_len;
        if pos + 2 > rec.len() {
            return Err("truncated WAL epoch signature length".to_string());
        }
        let sig_len = u16::from_be_bytes(rec[pos..pos + 2].try_into().unwrap()) as usize;
        pos += 2;
        if sig_len != SCHNORR_PROOF_LEN || pos + sig_len > rec.len() {
            return Err("invalid WAL epoch signature bytes".to_string());
        }
        let sig = rec[pos..pos + sig_len].to_vec();
        pos += sig_len;
        if attestations.insert(op_id, sig).is_some() {
            return Err("duplicate operator_id in WAL epoch record".to_string());
        }
    }
    if pos != rec.len() {
        return Err("WAL epoch record has trailing bytes".to_string());
    }
    Ok((
        batch,
        QuorumCheckpoint {
            pool_id,
            epoch,
            state_root,
            attestations,
        },
    ))
}

/// Stored shielded note entry inside the federation pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolNoteRecord {
    pub commitment: [u8; 33],
    pub note_pk: [u8; 33],
    pub envelope_bytes: Vec<u8>,
}

/// Durable record of a confirmed L1 vault exit that conflicted with a
/// previously settled in-pool spend (unbacked/solvency-fault state).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolvencyFaultRecord {
    pub note_commitment: [u8; 33],
    pub vault_outpoint: Outpoint,
    pub exit_nullifier: [u8; 32],
    pub canonical_nullifier: Option<[u8; 33]>,
}

/// Core deterministic state machine for the M2 shielded federation pool.
pub struct ShieldedPoolState {
    pub pool_id: [u8; 32],
    pub allowed_assets: Vec<u32>,
    pub decoy_ring_size: usize,
    pub notes: Vec<PoolNoteRecord>,
    pub note_tree: IncrementalMerkleTree,
    pub epoch: u32,
    pub latest_checkpoint: Option<QuorumCheckpoint>,
    pub wal_path: Option<PathBuf>,
    /// Queued M2 transfers awaiting Fisher-Yates shuffled batch commit on `flush_epoch`.
    pub pending_epoch_txs: Vec<Vec<u8>>,
    /// Active and settled zero-knowledge adaptor swap locks indexed by `swap_id`.
    pub swaps: BTreeMap<[u8; 32], ShieldedPoolSwapRecord>,
    /// Unified #306 canonical vault-to-note binding registry (ONE state machine).
    pub exit_registry: BindingRegistry,
    /// Unified #306 canonical L1 force-exit spent-note ledger. Its
    /// embedded [`SpentRegistry`] is the ONE spent-fact owner for
    /// both the exit path and every pool spend path below; this
    /// state keeps no nullifier or pending set of its own.
    pub exit_ledger: ExitLedger,
    /// Pinned canonical vault descriptors keyed by `(tx_hash, vout)` so rotation
    /// can never substitute a forged `old_vault` descriptor.
    pub vault_descriptors: BTreeMap<([u8; 32], u32), VaultDescriptor>,
    /// Server-held 32-byte blinding secret persisted in WAL (`WAL_REC_BLIND_KEY`)
    /// so `state_root()` commits to vault bindings and canonical pins without
    /// leaking `(note_commitment, outpoint, nullifier)` linkability to public pollers.
    state_root_blind_key: SecretBytes<32>,
    /// Whether `WAL_REC_BLIND_KEY` has already been written to (or replayed from) WAL.
    blind_key_persisted: bool,
    /// Recorded solvency faults keyed by `exit_nullifier`: populated if a confirmed
    /// L1 exit ever arrives for a note/nullifier already settled-spent in-pool.
    /// When non-empty, all subsequent pool spends fail closed and `state_root()` +
    /// `/v2/status` reflect the halted/unbacked state.
    pub solvency_faults: BTreeMap<[u8; 32], SolvencyFaultRecord>,
}

impl ShieldedPoolState {
    pub fn new(
        pool_id: [u8; 32],
        allowed_assets: Vec<u32>,
        decoy_ring_size: usize,
        wal_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        if triptych_depth(decoy_ring_size).is_none() {
            return Err(format!(
                "decoy_ring_size {} must be a power of two >= 2 (P4-F7)",
                decoy_ring_size
            ));
        }
        if allowed_assets.is_empty() {
            return Err("allowed_assets must be non-empty".to_string());
        }
        Ok(Self {
            pool_id,
            allowed_assets,
            decoy_ring_size,
            notes: Vec::new(),
            note_tree: IncrementalMerkleTree::new(),
            epoch: 0,
            latest_checkpoint: None,
            wal_path,
            pending_epoch_txs: Vec::new(),
            swaps: BTreeMap::new(),
            exit_registry: BindingRegistry::new(0),
            exit_ledger: ExitLedger::new(),
            vault_descriptors: BTreeMap::new(),
            state_root_blind_key: generate_blind_key(),
            blind_key_persisted: false,
            solvency_faults: BTreeMap::new(),
        })
    }

    /// Whether the pool has halted new spends due to a recorded solvency fault.
    pub fn is_solvency_halted(&self) -> bool {
        !self.solvency_faults.is_empty()
    }

    /// Read-only view of recorded solvency faults keyed by `exit_nullifier`.
    pub fn solvency_faults(&self) -> &BTreeMap<[u8; 32], SolvencyFaultRecord> {
        &self.solvency_faults
    }

    fn ensure_solvent(&self) -> Result<(), String> {
        if self.is_solvency_halted() {
            return Err(format!(
                "pool halted due to solvency fault ({} conflicting L1 exit(s) recorded): new pool spends refused",
                self.solvency_faults.len()
            ));
        }
        Ok(())
    }

    fn ensure_blind_key_in_wal(&mut self) -> Result<(), String> {
        if !self.blind_key_persisted {
            if let Some(ref path) = self.wal_path {
                let mut rec = [0u8; 33];
                rec[0] = WAL_REC_BLIND_KEY;
                rec[1..33].copy_from_slice(self.state_root_blind_key.as_bytes());
                append_wal_record(path, &rec)?;
            }
            self.blind_key_persisted = true;
        }
        Ok(())
    }

    /// The one canonical spent registry (owned by `exit_ledger`).
    pub fn spent_registry(&self) -> &SpentRegistry {
        self.exit_ledger.spent_registry()
    }
    fn registry_mut(&mut self) -> &mut SpentRegistry {
        self.exit_ledger.spent_registry_mut()
    }
    /// Read-only view of the spent canonical nullifier set
    /// (replaces the former public `nullifiers` field; the set is
    /// writable only through the registry's record methods).
    pub fn nullifiers(&self) -> &BTreeSet<[u8; 33]> {
        self.spent_registry().canonical_nullifiers()
    }

    /// Note-admission uniqueness: a 33-byte commitment keys the
    /// spent registry's pins and spent-note sets, so it must name
    /// exactly ONE pool note — admitting a second note with an
    /// existing commitment would let its presenter alias (and
    /// burn) the first note. Peg-in paths additionally require a
    /// fresh `note_pk` (no proof yet ties the pair together);
    /// transfer/swap outputs may reuse a recipient `note_pk`
    /// because their commitments are fresh and create no pin.
    fn check_note_admission(
        &self,
        commitment: &[u8; 33],
        note_pk: &[u8; 33],
        unique_note_pk: bool,
    ) -> Result<(), String> {
        if self.notes.iter().any(|n| &n.commitment == commitment) {
            return Err("duplicate note commitment refused: commitment already in pool".to_string());
        }
        if unique_note_pk && self.notes.iter().any(|n| &n.note_pk == note_pk) {
            return Err("duplicate note_pk refused: note_pk already in pool".to_string());
        }
        Ok(())
    }

    /// Output-batch admission for transfers and swap branches:
    /// every output commitment must be fresh against the pool
    /// and within the batch itself.
    fn check_output_commitments(
        &self,
        commitments: impl Iterator<Item = [u8; 33]>,
    ) -> Result<(), String> {
        let mut batch: BTreeSet<[u8; 33]> = BTreeSet::new();
        for cm in commitments {
            if !batch.insert(cm) || self.notes.iter().any(|n| n.commitment == cm) {
                return Err(
                    "duplicate note commitment refused: output commitment already in pool"
                        .to_string(),
                );
            }
        }
        Ok(())
    }

    /// Compute the deterministic pool state root committing to `pool_id`,
    /// incremental note Merkle root, sorted nullifier set, active/settled
    /// zero-knowledge swap locks, and (when vault-backed notes or exits exist)
    /// the unified #306 binding registry root and exit-spent note set.
    pub fn state_root(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"Mastercoin:PoolRoot:M2:Rust");
        h.update(&self.pool_id);
        h.update(&self.note_tree.root());
        h.update(&(self.nullifiers().len() as u64).to_be_bytes());
        for nf in self.nullifiers() {
            h.update(nf);
        }
        if !self.swaps.is_empty() {
            h.update(b"Mastercoin:SwapsRoot:v1");
            h.update(&(self.swaps.len() as u64).to_be_bytes());
            for (swap_id, rec) in &self.swaps {
                h.update(swap_id);
                h.update(&rec.lock.t_secp);
                h.update(&rec.lock.refund_epoch.to_be_bytes());
                h.update(&rec.claim_digest);
                h.update(&rec.refund_digest);
                match &rec.status {
                    ShieldedSwapStatus::Locked => {
                        h.update(&[0x00]);
                    }
                    ShieldedSwapStatus::Claimed {
                        completed_sig,
                        claim_tx_digest,
                    } => {
                        h.update(&[0x01]);
                        h.update(claim_tx_digest);
                        h.update(&completed_sig.r_point);
                        h.update(&completed_sig.s.to_be_bytes());
                    }
                    ShieldedSwapStatus::Refunded { refund_tx_digest } => {
                        h.update(&[0x02]);
                        h.update(refund_tx_digest);
                    }
                }
            }
        }
        if self.exit_registry.leaf_count() > 0 || !self.exit_ledger.spent_notes().is_empty() {
            h.update(b"Mastercoin:VaultExitRoot:v2");
            h.update(&[self.exit_registry.network_tag()]);
            h.update(&(self.exit_registry.leaf_count() as u64).to_be_bytes());
            // Blind the binding registry root, per-pin commitments, and rotation
            // retirements with the server-held `state_root_blind_key` so external
            // observers polling `/v2/status` and `/v2/notes` cannot brute-force
            // `(note_commitment, L1_outpoint, nullifier)` linkability while WAL
            // replay reproduces the exact same state_root deterministically.
            let blind_key = self.state_root_blind_key.as_bytes();
            let mut reg_h = Sha256::new();
            reg_h.update(b"Mastercoin:BlindedBindingRoot:v1");
            reg_h.update(blind_key);
            reg_h.update(&self.exit_registry.root());
            h.update(&reg_h.finalize());

            h.update(&(self.exit_ledger.spent_notes().len() as u64).to_be_bytes());
            for note_cm in self.exit_ledger.spent_notes() {
                h.update(note_cm);
            }
            // Commit to the canonical pin table and rotation
            // retirements via server-key-blinded per-entry hashes so
            // pinned vs unpinned WAL replays still diverge without
            // leaking vault-to-nullifier linkability via public status.
            let registry = self.spent_registry();
            h.update(&(registry.pins().len() as u64).to_be_bytes());
            for (cm, j) in registry.pins() {
                let mut pin_h = Sha256::new();
                pin_h.update(b"Mastercoin:BlindedVaultPin:v1");
                pin_h.update(blind_key);
                pin_h.update(cm);
                pin_h.update(j);
                h.update(&pin_h.finalize());
            }
            h.update(&(registry.rotation_retired_nullifiers().len() as u64).to_be_bytes());
            for j in registry.rotation_retired_nullifiers() {
                let mut rot_h = Sha256::new();
                rot_h.update(b"Mastercoin:BlindedRotationRetired:v1");
                rot_h.update(blind_key);
                rot_h.update(j);
                h.update(&rot_h.finalize());
            }
        }
        if !self.solvency_faults.is_empty() {
            h.update(b"Mastercoin:SolvencyFaultsRoot:v1");
            h.update(&(self.solvency_faults.len() as u64).to_be_bytes());
            for fault in self.solvency_faults.values() {
                h.update(&fault.note_commitment);
                h.update(&fault.vault_outpoint.tx_hash);
                h.update(&fault.vault_outpoint.vout.to_be_bytes());
                h.update(&fault.exit_nullifier);
                match &fault.canonical_nullifier {
                    Some(j) => {
                        h.update(&[1u8]);
                        h.update(j);
                    }
                    None => h.update(&[0u8]),
                }
            }
        }
        h.finalize()
    }

    /// Canonical #306 L1-exit exclusion check: refuse any Triptych input
    /// whose decoy ring includes a note already confirmed force-exited on L1.
    /// Because Triptych soundness requires the real spent note to appear in
    /// `ring_indices`, an L1-exited note can NEVER be double-spent in-pool.
    /// Notes merely spent IN-POOL are deliberately NOT excluded here:
    /// their canonical nullifier already refuses any re-spend, and they
    /// must remain usable decoys for unrelated spends, queued batches,
    /// and locked-swap settlement.
    fn ensure_ring_not_exited(
        &self,
        input_idx: usize,
        ring_indices: &[u32],
    ) -> Result<(), String> {
        if self.exit_ledger.spent_notes().is_empty() {
            return Ok(());
        }
        for &idx_u32 in ring_indices {
            let idx = idx_u32 as usize;
            let note = self.notes.get(idx).ok_or_else(|| {
                format!("input {input_idx} ring index {idx} out of bounds")
            })?;
            if self.exit_ledger.spent_notes().contains(&note.commitment) {
                return Err(format!(
                    "input {input_idx} ring member {idx} was force-exited on L1 (canonical spent registry; double-spend rejected)"
                ));
            }
        }
        Ok(())
    }

    /// Pool-wide note-commitment uniqueness: the exit ledger and the
    /// canonical spent registry key on `commitment`, so a second note carrying an
    /// existing commitment would inherit that note's vault-bound/exited
    /// status (retroactively freezing a plain note, or reviving an exited
    /// one). Every path that mints or reserves notes must reject duplicates
    /// first, against ALL THREE places a commitment can already be taken:
    /// live `notes`, the queued `pending_epoch_txs` outputs (a later mint
    /// of a queued output wedges `flush_epoch` permanently), and the
    /// claim/refund outputs of every `Locked` adaptor swap (a later mint
    /// of a locked swap's output bricks that swap's settlement while the
    /// counterparty leg may already be locked).
    fn ensure_new_commitments_unused(
        &self,
        commitments: &[[u8; 33]],
    ) -> Result<(), String> {
        self.ensure_commitments_unused_except(commitments, None)
    }

    /// As [`Self::ensure_new_commitments_unused`], except the swap named by
    /// `exempt_swap_id` does not reserve against itself: its own claim or
    /// refund settlement mints exactly the outputs its lock reserved.
    /// Reservations are derived from the authoritative state (`notes`,
    /// `pending_epoch_txs`, `swaps`), so a swap's outputs stop reserving
    /// the moment it leaves `Locked` — settlement moves the winning
    /// branch into `notes`, and `import_confirmed_l1_exit` purge removes
    /// the record outright.
    fn ensure_commitments_unused_except(
        &self,
        commitments: &[[u8; 33]],
        exempt_swap_id: Option<&[u8; 32]>,
    ) -> Result<(), String> {
        let mut seen = BTreeSet::new();
        for cm in commitments {
            if !seen.insert(cm) {
                return Err(
                    "duplicate note commitment within new outputs (refused)".to_string(),
                );
            }
            if self.notes.iter().any(|n| &n.commitment == cm) {
                return Err(
                    "duplicate note commitment already present in pool (refused)".to_string(),
                );
            }
        }
        for tx_bytes in &self.pending_epoch_txs {
            let pending = ShieldedTransferM2::deserialize(tx_bytes)?;
            for out in &pending.outputs {
                if commitments.contains(&out.commitment) {
                    return Err(
                        "duplicate note commitment already queued in pending epoch (refused)"
                            .to_string(),
                    );
                }
            }
        }
        for (swap_id, rec) in &self.swaps {
            if exempt_swap_id == Some(swap_id)
                || !matches!(rec.status, ShieldedSwapStatus::Locked)
            {
                continue;
            }
            for out in rec
                .lock
                .claim_tx_unsigned
                .outputs
                .iter()
                .chain(rec.lock.refund_tx.outputs.iter())
            {
                if commitments.contains(&out.commitment) {
                    return Err(
                        "duplicate note commitment reserved by a locked adaptor swap (refused)"
                            .to_string(),
                    );
                }
            }
        }
        Ok(())
    }

    /// Return all pool note indices not marked force-exited on L1 (for decoy selection).
    pub fn unexited_note_indices(&self) -> Vec<usize> {
        self.notes
            .iter()
            .enumerate()
            .filter(|(_, n)| !self.exit_ledger.spent_notes().contains(&n.commitment))
            .map(|(i, _)| i)
            .collect()
    }

    /// Return `(commitment, note_pk)` affine pairs for M2 verification.
    pub fn ring_points(&self) -> Result<Vec<(AffinePoint, AffinePoint)>, String> {
        let mut out = Vec::with_capacity(self.notes.len());
        for n in &self.notes {
            let c = AffinePoint::from_bytes(&n.commitment).map_err(|e| e.to_string())?;
            let p = AffinePoint::from_bytes(&n.note_pk).map_err(|e| e.to_string())?;
            out.push((c, p));
        }
        Ok(out)
    }

    /// Append a peg-in note (validates curve points, persists to WAL if configured).
    pub fn peg_in(
        &mut self,
        commitment: [u8; 33],
        note_pk: [u8; 33],
        envelope_bytes: Vec<u8>,
    ) -> Result<usize, String> {
        self.apply_pegin_inner(commitment, note_pk, envelope_bytes, true)
    }

    fn apply_pegin_inner(
        &mut self,
        commitment: [u8; 33],
        note_pk: [u8; 33],
        envelope_bytes: Vec<u8>,
        write_wal: bool,
    ) -> Result<usize, String> {
        let c = AffinePoint::from_bytes(&commitment).map_err(|e| format!("pegin commitment: {e}"))?;
        let p = AffinePoint::from_bytes(&note_pk).map_err(|e| format!("pegin note_pk: {e}"))?;
        if !c.is_on_curve() || !p.is_on_curve() {
            return Err("pegin points must be on secp256k1".to_string());
        }
        self.check_note_admission(&commitment, &note_pk, true)?;
        self.ensure_new_commitments_unused(&[commitment])?;
        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut rec = Vec::with_capacity(1 + 33 + 33 + 4 + envelope_bytes.len());
                rec.push(WAL_REC_PEGIN);
                rec.extend_from_slice(&commitment);
                rec.extend_from_slice(&note_pk);
                rec.extend_from_slice(&(envelope_bytes.len() as u32).to_be_bytes());
                rec.extend_from_slice(&envelope_bytes);
                append_wal_record(path, &rec)?;
            }
        }
        let idx = self.notes.len();
        self.note_tree.append(hash_note_leaf(&commitment, &note_pk));
        self.notes.push(PoolNoteRecord {
            commitment,
            note_pk,
            envelope_bytes,
        });
        Ok(idx)
    }

    /// Verify and commit a single-nullifier Triptych M2 shielded transfer immediately.
    /// Rejects nullifiers already spent, queued, rotation-retired, or bound to an active L1 vault.
    pub fn submit_transfer_m2(&mut self, tx_bytes: &[u8]) -> Result<[u8; 32], String> {
        self.apply_transfer_m2_inner(tx_bytes, true, false)
    }

    /// Queue a verified M2 shielded transfer into the pending epoch batch (not visible in
    /// `/v2/notes` until `flush_epoch` shuffles and commits the batch, breaking timing correlation).
    pub fn queue_transfer_m2(&mut self, tx_bytes: &[u8]) -> Result<[u8; 32], String> {
        self.ensure_solvent()?;
        let tx = ShieldedTransferM2::deserialize(tx_bytes)?;
        ensure_no_public_exits(&tx)?;
        for (i, inp) in tx.inputs.iter().enumerate() {
            if inp.ring_indices.len() != self.decoy_ring_size {
                return Err(format!(
                    "input {} decoy ring size {} != pool decoy_ring_size {}",
                    i,
                    inp.ring_indices.len(),
                    self.decoy_ring_size
                ));
            }
            self.ensure_ring_not_exited(i, &inp.ring_indices)?;
            self.spent_registry()
                .check_pool_nullifier(&inp.nullifier)
                .map_err(|e| format_pool_nullifier_err(i, e))?;
        }
        let out_cms: Vec<[u8; 33]> = tx.outputs.iter().map(|o| o.commitment).collect();
        self.ensure_new_commitments_unused(&out_cms)?;
        let ring_pts = self.ring_points()?;
        verify_transfer_m2(&ring_pts, &self.pool_id, &self.allowed_assets, &tx)?;
        let digest = tx.digest(&ring_pts)?;
        for inp in &tx.inputs {
            self.registry_mut().reserve_pending(inp.nullifier);
        }
        self.pending_epoch_txs.push(tx_bytes.to_vec());
        Ok(digest)
    }

    fn apply_transfer_m2_inner(
        &mut self,
        tx_bytes: &[u8],
        write_wal: bool,
        allow_legacy_vault_spend: bool,
    ) -> Result<[u8; 32], String> {
        if !allow_legacy_vault_spend {
            self.ensure_solvent()?;
        }
        let tx = ShieldedTransferM2::deserialize(tx_bytes)?;
        ensure_no_public_exits(&tx)?;
        for (i, inp) in tx.inputs.iter().enumerate() {
            if inp.ring_indices.len() != self.decoy_ring_size {
                return Err(format!(
                    "input {} decoy ring size {} != pool decoy_ring_size {}",
                    i,
                    inp.ring_indices.len(),
                    self.decoy_ring_size
                ));
            }
            self.ensure_ring_not_exited(i, &inp.ring_indices)?;
            if allow_legacy_vault_spend {
                if self.spent_registry().is_spent_or_queued(&inp.nullifier) {
                    return Err(format!(
                        "input {} nullifier already spent or queued (double-spend rejected)",
                        i
                    ));
                }
            } else {
                self.spent_registry()
                    .check_pool_nullifier(&inp.nullifier)
                    .map_err(|e| format_pool_nullifier_err(i, e))?;
            }
        }
        let ring_pts = self.ring_points()?;
        verify_transfer_m2(&ring_pts, &self.pool_id, &self.allowed_assets, &tx)?;
        self.check_output_commitments(tx.outputs.iter().map(|o| o.commitment))?;
        let out_cms: Vec<[u8; 33]> = tx.outputs.iter().map(|o| o.commitment).collect();
        self.ensure_new_commitments_unused(&out_cms)?;

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut rec = Vec::with_capacity(1 + tx_bytes.len());
                rec.push(WAL_REC_TRANSFER_M2);
                rec.extend_from_slice(tx_bytes);
                append_wal_record(path, &rec).map_err(|e| format!("wal: {e}"))?;
            }
        }

        let digest = tx.digest(&ring_pts)?;
        for inp in &tx.inputs {
            // Pre-checked above against the same registry state;
            // the writer re-checks and a refusal here can only mean
            // a same-tx duplicate the M2 verifier also rejects.
            let res = if allow_legacy_vault_spend {
                self.registry_mut()
                    .record_pool_spend_legacy_replay(inp.nullifier)
            } else {
                self.registry_mut().record_pool_spend(inp.nullifier)
            };
            res.map_err(|e| format!("canonical spent registry refused pool spend: {e}"))?;
        }
        for out in &tx.outputs {
            self.note_tree
                .append(hash_note_leaf(&out.commitment, &out.note_pk));
            self.notes.push(PoolNoteRecord {
                commitment: out.commitment,
                note_pk: out.note_pk,
                envelope_bytes: out.envelope_bytes.clone(),
            });
        }
        Ok(digest)
    }

    /// Shuffle and commit any queued epoch transfers (Fisher-Yates seeded from the OS CSPRNG:
    /// `BCryptGenRandom` on Windows, `/dev/urandom` on Unix),
    /// advance the epoch, collect M-of-N operator signatures if a coordinator is attached,
    /// persist committed batch records and the epoch checkpoint to the WAL,
    /// and return `(QuorumCheckpoint, 48-byte MSC1 OP_RETURN payload)`.
    ///
    /// Fail-closed atomicity: queued transfers are staged in memory and the quorum checkpoint is
    /// collected *before* mutating live pool state or appending to the WAL. If quorum collection
    /// fails (e.g., fewer than M operators reachable), `notes`, `nullifiers`, `epoch`,
    /// `pending_epoch_txs`, and the WAL remain completely unchanged.
    pub fn flush_epoch(
        &mut self,
        coordinator: Option<&QuorumCoordinator>,
    ) -> Result<(QuorumCheckpoint, [u8; 48]), String> {
        self.ensure_solvent()?;
        let next_epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| "epoch counter overflow".to_string())?;
        let mut batch = self.pending_epoch_txs.clone();
        if batch.len() > 1 {
            // Cryptographic Fisher-Yates shuffle to break submission-time <-> output-index correlation
            let mut rbuf = [0u8; 8];
            for i in (1..batch.len()).rev() {
                crate::secp256k1::fill_os_random(&mut rbuf);
                let j = (u64::from_le_bytes(rbuf) as usize) % (i + 1);
                batch.swap(i, j);
            }
        }
        let mut staged_ledger = self.exit_ledger.clone();
        staged_ledger.spent_registry_mut().clear_pending();
        let mut staged = Self {
            pool_id: self.pool_id,
            allowed_assets: self.allowed_assets.clone(),
            decoy_ring_size: self.decoy_ring_size,
            notes: self.notes.clone(),
            note_tree: self.note_tree.clone(),
            epoch: self.epoch,
            latest_checkpoint: None,
            wal_path: None,
            pending_epoch_txs: Vec::new(),
            swaps: self.swaps.clone(),
            exit_registry: self.exit_registry.clone(),
            exit_ledger: staged_ledger,
            vault_descriptors: self.vault_descriptors.clone(),
            state_root_blind_key: SecretBytes::new(*self.state_root_blind_key.as_bytes()),
            blind_key_persisted: self.blind_key_persisted,
            solvency_faults: self.solvency_faults.clone(),
        };
        for tx_bytes in &batch {
            staged.apply_transfer_m2_inner(tx_bytes, false, false)?;
        }

        let root = staged.state_root();
        let cp = match coordinator {
            Some(coord) => {
                let (cp, _errs) = coord.collect_checkpoint(self.pool_id, next_epoch, root)?;
                cp
            }
            None => QuorumCheckpoint {
                pool_id: self.pool_id,
                epoch: next_epoch,
                state_root: root,
                attestations: Default::default(),
            },
        };
        let opreturn = encode_checkpoint_opreturn(&self.pool_id, next_epoch, &root);
        let epoch_rec = encode_wal_epoch_record(&batch, &cp)?;

        if self.exit_registry.leaf_count() > 0 || !self.exit_ledger.spent_notes().is_empty() {
            self.ensure_blind_key_in_wal()?;
        }
        if let Some(ref path) = self.wal_path {
            append_wal_record(path, &epoch_rec)?;
        }

        self.notes = staged.notes;
        self.exit_ledger = staged.exit_ledger;
        self.note_tree = staged.note_tree;
        self.pending_epoch_txs.clear();
        self.epoch = next_epoch;
        self.latest_checkpoint = Some(cp.clone());
        Ok((cp, opreturn))
    }

    /// Verify and atomically lock a dual-branch [`ShieldedAdaptorLockM2`], immediately reserving
    /// all input nullifiers so Maker cannot front-run or double-spend while the counterparty leg locks.
    pub fn lock_adaptor_swap(&mut self, lock_bytes: &[u8]) -> Result<[u8; 32], String> {
        self.apply_swap_lock_inner(lock_bytes, true, false)
    }

    fn apply_swap_lock_inner(
        &mut self,
        lock_bytes: &[u8],
        write_wal: bool,
        allow_legacy_vault_spend: bool,
    ) -> Result<[u8; 32], String> {
        if !allow_legacy_vault_spend {
            self.ensure_solvent()?;
        }
        let lock = ShieldedAdaptorLockM2::deserialize(lock_bytes)?;
        if self.swaps.contains_key(&lock.swap_id) {
            return Err("swap_id already exists".into());
        }
        if lock.refund_epoch <= self.epoch {
            return Err(format!(
                "refund_epoch ({}) must be strictly after current pool epoch ({})",
                lock.refund_epoch, self.epoch
            ));
        }
        for (i, inp) in lock.claim_tx_unsigned.inputs.iter().enumerate() {
            self.ensure_ring_not_exited(i, &inp.ring_indices)?;
            if allow_legacy_vault_spend {
                if self.spent_registry().is_spent_or_queued(&inp.nullifier) {
                    return Err(format!(
                        "swap input {} nullifier already spent or queued",
                        i
                    ));
                }
            } else {
                self.spent_registry()
                    .check_pool_nullifier(&inp.nullifier)
                    .map_err(|e| format!("swap {}", format_pool_nullifier_err(i, e)))?;
            }
        }
        for (i, inp) in lock.refund_tx.inputs.iter().enumerate() {
            self.ensure_ring_not_exited(i, &inp.ring_indices)?;
            if allow_legacy_vault_spend {
                if self.spent_registry().is_spent_or_queued(&inp.nullifier) {
                    return Err(format!(
                        "swap refund input {} nullifier already spent or queued",
                        i
                    ));
                }
            } else {
                self.spent_registry()
                    .check_pool_nullifier(&inp.nullifier)
                    .map_err(|e| format!("swap refund {}", format_pool_nullifier_err(i, e)))?;
            }
        }
        let ring_pts = self.ring_points()?;
        let (claim_digest, refund_digest, claim_balance_pt) = verify_shielded_adaptor_lock(
            &ring_pts,
            &self.pool_id,
            &self.allowed_assets,
            self.decoy_ring_size,
            &lock,
        )?;

        self.commit_verified_swap_lock(
            lock_bytes,
            lock,
            claim_digest,
            refund_digest,
            claim_balance_pt,
            write_wal,
            allow_legacy_vault_spend,
        )
    }

    /// Re-check mutable pool invariants under lock and commit a swap lock whose
    /// expensive ZK proof was already verified off-lock (MSC-MED-03).
    #[allow(clippy::too_many_arguments)]
    fn commit_verified_swap_lock(
        &mut self,
        lock_bytes: &[u8],
        lock: ShieldedAdaptorLockM2,
        claim_digest: [u8; 32],
        refund_digest: [u8; 32],
        claim_balance_pt: AffinePoint,
        write_wal: bool,
        allow_legacy_vault_spend: bool,
    ) -> Result<[u8; 32], String> {
        const MAX_POOL_SWAP_RECORDS: usize = 1024;

        if !allow_legacy_vault_spend {
            self.ensure_solvent()?;
        }
        if self.swaps.contains_key(&lock.swap_id) {
            return Err("swap_id already exists".into());
        }
        let evict_key = if self.swaps.len() >= MAX_POOL_SWAP_RECORDS {
            let candidate = self
                .swaps
                .iter()
                .find(|(_, r)| matches!(r.status, ShieldedSwapStatus::Refunded { .. }))
                .or_else(|| {
                    self.swaps
                        .iter()
                        .find(|(_, r)| matches!(r.status, ShieldedSwapStatus::Claimed { .. }))
                })
                .map(|(k, _)| *k);
            match candidate {
                Some(k) => Some(k),
                None => return Err("pool active locked swap capacity reached".into()),
            }
        } else {
            None
        };
        if lock.refund_epoch <= self.epoch {
            return Err(format!(
                "refund_epoch ({}) must be strictly after current pool epoch ({})",
                lock.refund_epoch, self.epoch
            ));
        }
        for (i, inp) in lock.claim_tx_unsigned.inputs.iter().enumerate() {
            self.ensure_ring_not_exited(i, &inp.ring_indices)?;
            if allow_legacy_vault_spend {
                if self.spent_registry().is_spent_or_queued(&inp.nullifier) {
                    return Err(format!(
                        "swap input {} nullifier already spent or queued",
                        i
                    ));
                }
            } else {
                self.spent_registry()
                    .check_pool_nullifier(&inp.nullifier)
                    .map_err(|e| format!("swap {}", format_pool_nullifier_err(i, e)))?;
            }
        }
        for (i, inp) in lock.refund_tx.inputs.iter().enumerate() {
            self.ensure_ring_not_exited(i, &inp.ring_indices)?;
            if allow_legacy_vault_spend {
                if self.spent_registry().is_spent_or_queued(&inp.nullifier) {
                    return Err(format!(
                        "swap refund input {} nullifier already spent or queued",
                        i
                    ));
                }
            } else {
                self.spent_registry()
                    .check_pool_nullifier(&inp.nullifier)
                    .map_err(|e| format!("swap refund {}", format_pool_nullifier_err(i, e)))?;
            }
        }
        // Both settlement branches must mint fresh commitments;
        // refuse the lock now rather than bricking claim/refund.
        // Each branch also mints unbound successor notes, so its
        // outputs must not collide with pending-epoch outputs or
        // another locked swap's reserved outputs either.
        self.check_output_commitments(lock.claim_tx_unsigned.outputs.iter().map(|o| o.commitment))?;
        self.check_output_commitments(lock.refund_tx.outputs.iter().map(|o| o.commitment))?;
        let claim_cms: Vec<[u8; 33]> = lock
            .claim_tx_unsigned
            .outputs
            .iter()
            .map(|o| o.commitment)
            .collect();
        self.ensure_new_commitments_unused(&claim_cms)?;
        let refund_cms: Vec<[u8; 33]> =
            lock.refund_tx.outputs.iter().map(|o| o.commitment).collect();
        self.ensure_new_commitments_unused(&refund_cms)?;

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut rec = Vec::with_capacity(1 + lock_bytes.len());
                rec.push(WAL_REC_SWAP_LOCK);
                rec.extend_from_slice(lock_bytes);
                append_wal_record(path, &rec)?;
            }
        }

        if let Some(k) = evict_key {
            self.swaps.remove(&k);
        }
        let swap_id = lock.swap_id;
        for inp in &lock.claim_tx_unsigned.inputs {
            let res = if allow_legacy_vault_spend {
                self.registry_mut()
                    .record_swap_lock_legacy_replay(inp.nullifier)
            } else {
                self.registry_mut().record_swap_lock(inp.nullifier)
            };
            res.map_err(|e| format!("canonical spent registry refused swap lock: {e}"))?;
        }
        self.swaps.insert(
            swap_id,
            ShieldedPoolSwapRecord {
                lock,
                claim_digest,
                refund_digest,
                claim_balance_pt,
                status: ShieldedSwapStatus::Locked,
            },
        );
        Ok(swap_id)
    }

    /// Settle the claim branch of a locked swap using `completed_sig` (strictly before `refund_epoch`),
    /// minting Taker's shielded output(s) and recording `completed_sig` so Maker extracts `t`.
    pub fn claim_adaptor_swap(
        &mut self,
        swap_id: &[u8; 32],
        completed_sig: SchnorrProof,
    ) -> Result<[u8; 32], String> {
        self.apply_swap_claim_inner(swap_id, completed_sig, true, false)
    }

    fn apply_swap_claim_inner(
        &mut self,
        swap_id: &[u8; 32],
        completed_sig: SchnorrProof,
        write_wal: bool,
        allow_legacy_replay: bool,
    ) -> Result<[u8; 32], String> {
        if !allow_legacy_replay {
            self.ensure_solvent()?;
        }
        let current_epoch = self.epoch;
        let rec = self
            .swaps
            .get(swap_id)
            .ok_or_else(|| "unknown swap_id".to_string())?;
        if !matches!(rec.status, ShieldedSwapStatus::Locked) {
            return Err("swap already settled".into());
        }
        if current_epoch >= rec.lock.refund_epoch {
            return Err(format!(
                "swap claim window expired at epoch {} (current={})",
                rec.lock.refund_epoch, current_epoch
            ));
        }
        for (i, inp) in rec.lock.claim_tx_unsigned.inputs.iter().enumerate() {
            self.ensure_ring_not_exited(i, &inp.ring_indices)?;
        }
        for (i, inp) in rec.lock.refund_tx.inputs.iter().enumerate() {
            self.ensure_ring_not_exited(i, &inp.ring_indices)?;
        }
        // Verify completed balance signature AND valid adaptor secret extraction against T_secp
        let _secret_check = extract_adaptor_balance_secret(
            &rec.lock.presig,
            &completed_sig,
            rec.claim_balance_pt,
            &rec.claim_digest,
            &rec.lock.t_secp,
        )?;
        let claim_digest = rec.claim_digest;
        let claim_nullifiers: Vec<[u8; 33]> = rec
            .lock
            .claim_tx_unsigned
            .inputs
            .iter()
            .map(|inp| inp.nullifier)
            .collect();
        let refund_nullifiers: Vec<[u8; 33]> = rec
            .lock
            .refund_tx
            .inputs
            .iter()
            .map(|inp| inp.nullifier)
            .collect();
        let outputs = rec.lock.claim_tx_unsigned.outputs.clone();
        self.check_output_commitments(outputs.iter().map(|o| o.commitment))?;
        let out_cms: Vec<[u8; 33]> = outputs.iter().map(|o| o.commitment).collect();
        // Exempt this swap's own reservation; every other taken
        // commitment (notes, pending epoch, other locked swaps) refuses.
        self.ensure_commitments_unused_except(&out_cms, Some(swap_id))?;
        // Defense-in-depth (#1171): re-verify that every input nullifier still
        // holds an active swap reservation (e.g. not already spent by an L1 exit).
        for (i, nf) in claim_nullifiers
            .iter()
            .chain(refund_nullifiers.iter())
            .enumerate()
        {
            self.spent_registry()
                .check_swap_settlement_nullifier(nf)
                .map_err(|e| {
                    format!(
                        "swap claim input {i} nullifier no longer settleable ({e}; canonical spent registry)"
                    )
                })?;
        }

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut wal_rec = Vec::with_capacity(1 + 32 + 33 + 32);
                wal_rec.push(WAL_REC_SWAP_CLAIM);
                wal_rec.extend_from_slice(swap_id);
                wal_rec.extend_from_slice(&completed_sig.r_point);
                wal_rec.extend_from_slice(&completed_sig.s.to_be_bytes());
                append_wal_record(path, &wal_rec)?;
            }
        }

        for nf in &claim_nullifiers {
            self.registry_mut()
                .settle_swap_lock(nf)
                .map_err(|e| format!("canonical spent registry refused swap claim: {e}"))?;
        }
        for out in &outputs {
            self.note_tree
                .append(hash_note_leaf(&out.commitment, &out.note_pk));
            self.notes.push(PoolNoteRecord {
                commitment: out.commitment,
                note_pk: out.note_pk,
                envelope_bytes: out.envelope_bytes.clone(),
            });
        }
        if let Some(r) = self.swaps.get_mut(swap_id) {
            r.status = ShieldedSwapStatus::Claimed {
                completed_sig,
                claim_tx_digest: claim_digest,
            };
        }
        Ok(claim_digest)
    }

    /// Settle the timeout refund branch of a locked swap once `self.epoch >= refund_epoch`,
    /// minting Maker's fresh blinded Hybrid-PQ refund note(s) and permanently voiding `claim`.
    pub fn refund_adaptor_swap(&mut self, swap_id: &[u8; 32]) -> Result<[u8; 32], String> {
        self.apply_swap_refund_inner(swap_id, true, false)
    }

    fn apply_swap_refund_inner(
        &mut self,
        swap_id: &[u8; 32],
        write_wal: bool,
        allow_legacy_replay: bool,
    ) -> Result<[u8; 32], String> {
        if !allow_legacy_replay {
            self.ensure_solvent()?;
        }
        let current_epoch = self.epoch;
        let rec = self
            .swaps
            .get(swap_id)
            .ok_or_else(|| "unknown swap_id".to_string())?;
        if !matches!(rec.status, ShieldedSwapStatus::Locked) {
            return Err("swap already settled".into());
        }
        if current_epoch < rec.lock.refund_epoch {
            return Err(format!(
                "swap refund locked until epoch {} (current={})",
                rec.lock.refund_epoch, current_epoch
            ));
        }
        for (i, inp) in rec.lock.refund_tx.inputs.iter().enumerate() {
            self.ensure_ring_not_exited(i, &inp.ring_indices)?;
        }
        for (i, inp) in rec.lock.claim_tx_unsigned.inputs.iter().enumerate() {
            self.ensure_ring_not_exited(i, &inp.ring_indices)?;
        }
        let refund_digest = rec.refund_digest;
        let claim_nullifiers: Vec<[u8; 33]> = rec
            .lock
            .claim_tx_unsigned
            .inputs
            .iter()
            .map(|inp| inp.nullifier)
            .collect();
        let refund_nullifiers: Vec<[u8; 33]> = rec
            .lock
            .refund_tx
            .inputs
            .iter()
            .map(|inp| inp.nullifier)
            .collect();
        let outputs = rec.lock.refund_tx.outputs.clone();
        self.check_output_commitments(outputs.iter().map(|o| o.commitment))?;
        let out_cms: Vec<[u8; 33]> = outputs.iter().map(|o| o.commitment).collect();
        self.ensure_commitments_unused_except(&out_cms, Some(swap_id))?;
        // Defense-in-depth (#1171): re-verify that every input nullifier still
        // holds an active swap reservation before refunding.
        for (i, nf) in claim_nullifiers
            .iter()
            .chain(refund_nullifiers.iter())
            .enumerate()
        {
            self.spent_registry()
                .check_swap_settlement_nullifier(nf)
                .map_err(|e| {
                    format!(
                        "swap refund input {i} nullifier no longer settleable ({e}; canonical spent registry)"
                    )
                })?;
        }

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut wal_rec = [0u8; 33];
                wal_rec[0] = WAL_REC_SWAP_REFUND;
                wal_rec[1..33].copy_from_slice(swap_id);
                append_wal_record(path, &wal_rec)?;
            }
        }

        for nf in &claim_nullifiers {
            self.registry_mut()
                .settle_swap_lock(nf)
                .map_err(|e| format!("canonical spent registry refused swap refund: {e}"))?;
        }
        for out in &outputs {
            self.note_tree
                .append(hash_note_leaf(&out.commitment, &out.note_pk));
            self.notes.push(PoolNoteRecord {
                commitment: out.commitment,
                note_pk: out.note_pk,
                envelope_bytes: out.envelope_bytes.clone(),
            });
        }
        if let Some(r) = self.swaps.get_mut(swap_id) {
            r.status = ShieldedSwapStatus::Refunded {
                refund_tx_digest: refund_digest,
            };
        }
        Ok(refund_digest)
    }

    /// Atomically admit a vault-backed peg-in note and bind it to its verified
    /// canonical P2WSH force-exit vault inside the ONE pool state + WAL.
    ///
    /// Guarantees:
    /// - Vault script is verified byte-for-byte via [`wallet_verify_vault`] (T4).
    /// - Both `(note_commitment, note_pk)` must lie on secp256k1.
    /// - One-to-one binding: duplicate note or duplicate/superseded vault is refused
    ///   before any state or WAL mutation.
    /// - The exact `VaultDescriptor` is pinned by outpoint so future rotations can
    ///   never substitute a forged `old_vault`.
    /// - #306 Gate 1: the note's canonical Triptych nullifier is pinned in the
    ///   ONE [`SpentRegistry`] under a DLEQ proof binding it to `note_pk`, so a
    ///   later pool spend of this note refuses its L1 exit (and vice versa).
    /// - The commitment must be fresh (no aliasing an existing pool note) and
    ///   `value_proof` must show it opens to exactly the vault denomination
    ///   (`C - denom*H_BTC = r*G`, bound to pool/network/vault/note/pin), so a
    ///   small vault can never back an arbitrary-value or victim commitment.
    #[allow(clippy::too_many_arguments)]
    pub fn peg_in_vault_backed(
        &mut self,
        commitment: [u8; 33],
        note_pk: [u8; 33],
        envelope_bytes: Vec<u8>,
        vault_outpoint: Outpoint,
        vault: VaultDescriptor,
        network_tag: u8,
        canonical_nullifier: [u8; 33],
        canonical_proof: &CanonicalNullifierProof,
        value_proof: &SchnorrProof,
    ) -> Result<(usize, u64), String> {
        self.apply_vault_pegin_inner(
            commitment,
            note_pk,
            envelope_bytes,
            vault_outpoint,
            vault,
            network_tag,
            Some((canonical_nullifier, canonical_proof.clone(), Some(value_proof.clone()))),
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_vault_pegin_inner(
        &mut self,
        commitment: [u8; 33],
        note_pk: [u8; 33],
        envelope_bytes: Vec<u8>,
        vault_outpoint: Outpoint,
        vault: VaultDescriptor,
        network_tag: u8,
        canonical_pin: Option<([u8; 33], CanonicalNullifierProof, Option<SchnorrProof>)>,
        write_wal: bool,
    ) -> Result<(usize, u64), String> {
        let c = AffinePoint::from_bytes(&commitment).map_err(|e| format!("pegin commitment: {e}"))?;
        let p = AffinePoint::from_bytes(&note_pk).map_err(|e| format!("pegin note_pk: {e}"))?;
        if !c.is_on_curve() || !p.is_on_curve() {
            return Err("pegin points must be on secp256k1".to_string());
        }
        // A commitment already in `self.notes` (plain peg-in or transfer
        // output) must never become vault-bound retroactively: vault-bound
        // status keys on the commitment, so binding it here would freeze
        // the existing note and poison queued rings referencing it.
        self.ensure_new_commitments_unused(&[commitment])?;
        if vault.rebind_count() != 0 {
            return Err(
                "initial vault peg-in requires rebind_count == 0 (fresh vault)".to_string(),
            );
        }
        let spk = vault.script_pubkey().map_err(|e| e.to_string())?;
        let ws = vault.witness_script();
        wallet_verify_vault(&vault, &spk, &ws).map_err(|e| format!("vault verify: {e}"))?;

        // Fresh-note admission first: binding a vault to an
        // already-pooled commitment/note_pk would alias that note
        // (the binding registry alone cannot see unpinned notes).
        self.check_note_admission(&commitment, &note_pk, true)?;

        // Pre-validate binding on a staged copy before touching WAL or live state.
        let mut staged_reg = if self.exit_registry.leaf_count() == 0 {
            BindingRegistry::new(network_tag)
        } else if self.exit_registry.network_tag() != network_tag {
            return Err(format!(
                "vault network_tag {} != pool exit_registry network_tag {}",
                network_tag,
                self.exit_registry.network_tag()
            ));
        } else {
            self.exit_registry.clone()
        };
        let bind_idx = staged_reg
            .bind_vault(&commitment, &vault_outpoint, &vault)
            .map_err(|e| format!("vault bind refused: {e}"))?;
        // Canonical-pin admission (DLEQ + conflicts) and the
        // denomination value-opening proof, also staged before
        // WAL. Outer `None` occurs only when replaying a
        // pre-Gate-1 WAL vault-bind record; such legacy notes stay
        // unpinned and keep only the spent-note (exit-first)
        // protection. Inner value-proof `None` occurs only when
        // replaying a WAL written before value proofs existed;
        // live admission (`write_wal`) always carries one.
        if let Some((j, proof, value_proof)) = &canonical_pin {
            self.spent_registry()
                .validate_pin(&commitment, &note_pk, j, proof)
                .map_err(|e| format!("canonical nullifier pin refused: {e}"))?;
            match value_proof {
                Some(vp) => {
                    let ctx = vault_value_proof_context(
                        &self.pool_id,
                        network_tag,
                        &vault_outpoint.tx_hash,
                        vault_outpoint.vout,
                        vault.denomination_sats(),
                        &commitment,
                        &note_pk,
                        j,
                    );
                    if !verify_vault_value_opening(&commitment, vault.denomination_sats(), vp, &ctx)
                    {
                        return Err(format!(
                            "vault value opening proof refused: {}",
                            SpentError::InvalidValueProof
                        ));
                    }
                }
                None if write_wal => {
                    return Err(format!(
                        "vault value opening proof refused: {}",
                        SpentError::InvalidValueProof
                    ));
                }
                None => {}
            }
        }

        if write_wal {
            self.ensure_blind_key_in_wal()?;
            if let Some(ref path) = self.wal_path {
                let ev_len = u32::try_from(envelope_bytes.len())
                    .map_err(|_| "envelope too large for WAL".to_string())?;
                let mut rec = Vec::with_capacity(
                    1 + 1 + 33 + 33 + 32 + 4 + 8 + 33 + 99 + 4 + 32 + 4 + envelope_bytes.len(),
                );
                rec.push(WAL_REC_VAULT_BIND);
                rec.push(network_tag);
                rec.extend_from_slice(&commitment);
                rec.extend_from_slice(&note_pk);
                rec.extend_from_slice(&vault_outpoint.tx_hash);
                rec.extend_from_slice(&vault_outpoint.vout.to_be_bytes());
                rec.extend_from_slice(&vault.denomination_sats().to_be_bytes());
                rec.extend_from_slice(vault.holder_pubkey());
                for op in vault.operator_pubkeys() {
                    rec.extend_from_slice(op);
                }
                rec.extend_from_slice(&vault.funding_height().to_be_bytes());
                rec.extend_from_slice(vault.exit_preimage_hash());
                rec.extend_from_slice(&ev_len.to_be_bytes());
                rec.extend_from_slice(&envelope_bytes);
                if let Some((j, proof, value_proof)) = &canonical_pin {
                    rec.extend_from_slice(j);
                    rec.extend_from_slice(&proof.r_g);
                    rec.extend_from_slice(&proof.r_j);
                    rec.extend_from_slice(&proof.s.to_be_bytes());
                    // Live writes always carry the value proof
                    // (checked above); `expect` documents that
                    // invariant rather than silently shortening
                    // the trailer.
                    let vp = value_proof
                        .as_ref()
                        .expect("live vault bind carries a value proof");
                    rec.extend_from_slice(&vp.r_point);
                    rec.extend_from_slice(&vp.s.to_be_bytes());
                }
                append_wal_record(path, &rec)?;
            }
        }

        let note_idx = self.notes.len();
        self.note_tree.append(hash_note_leaf(&commitment, &note_pk));
        self.notes.push(PoolNoteRecord {
            commitment,
            note_pk,
            envelope_bytes,
        });
        self.exit_registry = staged_reg;
        if let Some((j, proof, _)) = &canonical_pin {
            // Validated above against the pre-bind registry state;
            // the writer re-verifies the DLEQ proof itself, and
            // nothing since then writes pins, so this cannot refuse
            // — propagate rather than unwrap to stay fail-closed.
            self.registry_mut()
                .pin_canonical_nullifier(&commitment, &note_pk, j, proof)
                .map_err(|e| format!("canonical nullifier pin refused: {e}"))?;
        }
        self.vault_descriptors
            .insert((vault_outpoint.tx_hash, vault_outpoint.vout), vault);
        Ok((note_idx, bind_idx))
    }

    /// Atomically rotate a bound note from `old_outpoint` to `new_outpoint`
    /// under `new_holder_pubkey` + `new_preimage_hash`, verifying against the
    /// pinned `old_vault` descriptor and refusing if the note was already
    /// force-exited on L1 (`exit_ledger`), pool-spent, or merely queued
    /// (pending epoch transfer / swap lock). A pinned note's canonical
    /// nullifier is retired for pool spends by the rotation, so the old
    /// holder's bearer key cannot pool-spend it afterwards; the note
    /// remains exitable exactly once via the rotated vault.
    #[allow(clippy::too_many_arguments)]
    pub fn rotate_bound_vault(
        &mut self,
        note_commitment: [u8; 33],
        old_outpoint: Outpoint,
        new_outpoint: Outpoint,
        new_holder_pubkey: [u8; 33],
        new_preimage_hash: [u8; 32],
        authorizing_holder_pubkey: [u8; 33],
    ) -> Result<u64, String> {
        self.apply_vault_rotate_inner(
            note_commitment,
            old_outpoint,
            new_outpoint,
            new_holder_pubkey,
            new_preimage_hash,
            authorizing_holder_pubkey,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_vault_rotate_inner(
        &mut self,
        note_commitment: [u8; 33],
        old_outpoint: Outpoint,
        new_outpoint: Outpoint,
        new_holder_pubkey: [u8; 33],
        new_preimage_hash: [u8; 32],
        authorizing_holder_pubkey: [u8; 33],
        write_wal: bool,
    ) -> Result<u64, String> {
        let old_key = (old_outpoint.tx_hash, old_outpoint.vout);
        let old_vault = self
            .vault_descriptors
            .get(&old_key)
            .ok_or_else(|| "unknown or unpinned old vault outpoint".to_string())?
            .clone();
        let new_vault = old_vault
            .rebind(new_holder_pubkey, new_preimage_hash)
            .map_err(|e| format!("vault rebind failed: {e}"))?;
        let new_spk = new_vault.script_pubkey().map_err(|e| e.to_string())?;
        let new_ws = new_vault.witness_script();
        wallet_verify_vault(&new_vault, &new_spk, &new_ws)
            .map_err(|e| format!("rotated vault verify: {e}"))?;

        let mut staged_reg = self.exit_registry.clone();
        let leaf_idx = staged_reg
            .rotate(
                &note_commitment,
                &old_outpoint,
                &old_vault,
                &new_outpoint,
                &new_vault,
                &new_holder_pubkey,
                &authorizing_holder_pubkey,
                &self.exit_ledger,
            )
            .map_err(|e| format!("vault rotate refused: {e}"))?;
        // Retire the note's pinned canonical nullifier for pool
        // spends in the same staged step: rotation hands the
        // vault to a new holder, but the old holder still knows
        // the bearer `note_sk`/`J` for the unchanged commitment.
        // After this, only the L1 exit via the rotated vault can
        // spend the note. (A fresh-note rotation protocol that
        // re-mints under a transferee-only key is a spec decision
        // beyond this state machine; exit-only is fail-closed.)
        let mut staged_ledger = self.exit_ledger.clone();
        staged_ledger
            .spent_registry_mut()
            .retire_pinned_for_rotation(&note_commitment)
            .map_err(|e| format!("vault rotate refused: {e}"))?;

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut rec = Vec::with_capacity(1 + 33 + 36 + 36 + 33 + 32 + 33);
                rec.push(WAL_REC_VAULT_ROTATE);
                rec.extend_from_slice(&note_commitment);
                rec.extend_from_slice(&old_outpoint.tx_hash);
                rec.extend_from_slice(&old_outpoint.vout.to_be_bytes());
                rec.extend_from_slice(&new_outpoint.tx_hash);
                rec.extend_from_slice(&new_outpoint.vout.to_be_bytes());
                rec.extend_from_slice(&new_holder_pubkey);
                rec.extend_from_slice(&new_preimage_hash);
                rec.extend_from_slice(&authorizing_holder_pubkey);
                append_wal_record(path, &rec)?;
            }
        }

        self.exit_registry = staged_reg;
        self.exit_ledger = staged_ledger;
        self.vault_descriptors.remove(&old_key);
        self.vault_descriptors
            .insert((new_outpoint.tx_hash, new_outpoint.vout), new_vault);
        Ok(leaf_idx)
    }

    /// Import a confirmed L1 unilateral force-exit into the ONE pool state + WAL.
    ///
    /// Atomicity & race closure (#306):
    /// 1. Validates `evidence` against `exit_registry` (pair-bound note & nullifier,
    ///    never caller-supplied note substitution) before WAL write.
    /// 2. Persists `WAL_REC_L1_EXIT_IMPORT` and marks the note exit-spent in
    ///    `exit_ledger`, permanently banning it from all future transfers, swaps,
    ///    and rotations.
    /// 3. Immediately purges any pending queued transfer in `pending_epoch_txs`
    ///    whose Triptych ring includes the newly exited note and rebuilds
    ///    `pending_nullifiers`, closing the in-flight batch-queue double-spend race.
    pub fn import_confirmed_l1_exit(
        &mut self,
        evidence: &ConfirmedExitEvidence,
    ) -> Result<bool, String> {
        self.apply_l1_exit_import_inner(evidence, true)
    }

    fn apply_l1_exit_import_inner(
        &mut self,
        evidence: &ConfirmedExitEvidence,
        write_wal: bool,
    ) -> Result<bool, String> {
        // Verify evidence against the binding registry first so malformed/unregistered
        // evidence refuses cleanly without mutating state or triggering a solvency fault.
        let bound_note = ExitLedger::verify_confirmed_exit_evidence(&self.exit_registry, evidence)
            .map_err(|e| format!("L1 exit import refused: {e}"))?;

        let mut staged_ledger = self.exit_ledger.clone();
        match staged_ledger.import_confirmed_exit(&self.exit_registry, Some(evidence)) {
            Ok(false) => return Ok(false),
            Ok(true) => {}
            Err(e) => {
                // Distinguish a duplicate L1 exit replay (harmless refusal) from a
                // genuine confirmed L1 exit whose bound note/nullifier was ALREADY
                // settled-spent in-pool (lost L1 backing -> solvency fault halt!).
                let already_l1_exited = self.spent_registry().spent_notes().contains(&bound_note)
                    || self
                        .spent_registry()
                        .is_exit_nullifier_spent(&evidence.nullifier);
                let already_pool_spent = self
                    .spent_registry()
                    .pool_spent_notes()
                    .contains(&bound_note)
                    || self
                        .spent_registry()
                        .pinned_nullifier(&bound_note)
                        .is_some_and(|j| {
                            self.spent_registry().is_canonical_spent(&j)
                                && !self.spent_registry().is_swap_reserved(&j)
                        });
                if !already_l1_exited && already_pool_spent {
                    self.record_solvency_fault_inner(bound_note, evidence, write_wal)?;
                    return Err(format!(
                        "solvency fault recorded (DoubleClaim): confirmed L1 exit for already pool-spent note {} (vault {}:{}); pool halted for new spends",
                        hex::encode(&bound_note),
                        hex::encode(&evidence.vault_outpoint.tx_hash),
                        evidence.vault_outpoint.vout
                    ));
                }
                return Err(format!("L1 exit import refused: {e}"));
            }
        }

        if write_wal {
            self.ensure_blind_key_in_wal()?;
            if let Some(ref path) = self.wal_path {
                let mut rec = Vec::with_capacity(1 + 32 + 4 + 32);
                rec.push(WAL_REC_L1_EXIT_IMPORT);
                rec.extend_from_slice(&evidence.vault_outpoint.tx_hash);
                rec.extend_from_slice(&evidence.vault_outpoint.vout.to_be_bytes());
                rec.extend_from_slice(&evidence.nullifier);
                append_wal_record(path, &rec)?;
            }
        }

        self.exit_ledger = staged_ledger;
        self.evict_conflicting_pending_and_swaps();
        Ok(true)
    }

    fn record_solvency_fault_inner(
        &mut self,
        bound_note: [u8; 33],
        evidence: &ConfirmedExitEvidence,
        write_wal: bool,
    ) -> Result<(), String> {
        if write_wal {
            self.ensure_blind_key_in_wal()?;
            if let Some(ref path) = self.wal_path {
                let mut rec = Vec::with_capacity(1 + 32 + 4 + 32);
                rec.push(WAL_REC_SOLVENCY_FAULT);
                rec.extend_from_slice(&evidence.vault_outpoint.tx_hash);
                rec.extend_from_slice(&evidence.vault_outpoint.vout.to_be_bytes());
                rec.extend_from_slice(&evidence.nullifier);
                append_wal_record(path, &rec)?;
            }
        }
        let canonical_nullifier = self.spent_registry().pinned_nullifier(&bound_note);
        self.solvency_faults.insert(
            evidence.nullifier,
            SolvencyFaultRecord {
                note_commitment: bound_note,
                vault_outpoint: evidence.vault_outpoint,
                exit_nullifier: evidence.nullifier,
                canonical_nullifier,
            },
        );
        self.registry_mut().record_conflicting_exit_fault(
            &bound_note,
            evidence.nullifier,
            (evidence.vault_outpoint.tx_hash, evidence.vault_outpoint.vout),
        );
        self.evict_conflicting_pending_and_swaps();
        Ok(())
    }

    /// Evict any pending queued epoch transfers and unsettled Locked adaptor swaps
    /// whose decoy ring references an L1-exited note OR whose canonical input
    /// nullifier is no longer spendable/reserved (e.g., spent by an L1 exit of a
    /// vault-bound note sharing the same canonical nullifier `J`).
    fn evict_conflicting_pending_and_swaps(&mut self) {
        if !self.pending_epoch_txs.is_empty() {
            let mut surviving = Vec::with_capacity(self.pending_epoch_txs.len());
            let mut rebuilt_pending_nfs = BTreeSet::new();
            for tx_bytes in std::mem::take(&mut self.pending_epoch_txs) {
                let keep = match ShieldedTransferM2::deserialize(&tx_bytes) {
                    Ok(tx) => {
                        let clean = tx.inputs.iter().enumerate().all(|(i, inp)| {
                            self.ensure_ring_not_exited(i, &inp.ring_indices).is_ok()
                                && !self.spent_registry().is_canonical_spent(&inp.nullifier)
                                && !self.spent_registry().is_rotation_retired(&inp.nullifier)
                                && !rebuilt_pending_nfs.contains(&inp.nullifier)
                        });
                        if clean {
                            for inp in &tx.inputs {
                                rebuilt_pending_nfs.insert(inp.nullifier);
                            }
                        }
                        clean
                    }
                    Err(_) => false,
                };
                if keep {
                    surviving.push(tx_bytes);
                }
            }
            self.pending_epoch_txs = surviving;
            self.registry_mut().rebuild_pending(rebuilt_pending_nfs);
        }

        // Purge any active Locked adaptor swaps referencing an L1-exited note OR
        // whose input nullifier lost its active swap reservation (e.g. consumed by
        // an L1 exit of a pinned note sharing `J`) so neither `claim_adaptor_swap`
        // nor `refund_adaptor_swap` can settle an already-exited nullifier.
        if !self.swaps.is_empty() {
            let mut doomed_swaps = Vec::new();
            for (swap_id, rec) in &self.swaps {
                if !matches!(rec.status, ShieldedSwapStatus::Locked) {
                    continue;
                }
                let claim_ok = rec
                    .lock
                    .claim_tx_unsigned
                    .inputs
                    .iter()
                    .enumerate()
                    .all(|(i, inp)| {
                        self.ensure_ring_not_exited(i, &inp.ring_indices).is_ok()
                            && self.spent_registry().is_swap_reserved(&inp.nullifier)
                    });
                let refund_ok = rec
                    .lock
                    .refund_tx
                    .inputs
                    .iter()
                    .enumerate()
                    .all(|(i, inp)| {
                        self.ensure_ring_not_exited(i, &inp.ring_indices).is_ok()
                            && self.spent_registry().is_swap_reserved(&inp.nullifier)
                    });
                if !claim_ok || !refund_ok {
                    doomed_swaps.push(*swap_id);
                }
            }
            for swap_id in doomed_swaps {
                if let Some(rec) = self.swaps.remove(&swap_id) {
                    // Release only still-reserved input nullifiers so an innocent Maker
                    // whose note merely used the L1-exited vault as a decoy can re-spend
                    // with a fresh ring; any nullifier already consumed by the L1 exit
                    // is no longer in `swap_reservations` and remains permanently spent.
                    for inp in &rec.lock.claim_tx_unsigned.inputs {
                        self.registry_mut().release_swap_lock(&inp.nullifier);
                    }
                }
            }
        }
    }

    /// Reconstruct pool state deterministically from a WAL file (truncating any torn crash tail).
    pub fn replay_from_wal(
        pool_id: [u8; 32],
        allowed_assets: Vec<u32>,
        decoy_ring_size: usize,
        wal_path: &Path,
    ) -> Result<(Self, usize), String> {
        let (records, torn_bytes) = recover_wal_truncate(wal_path)?;
        let mut state = Self::new(
            pool_id,
            allowed_assets,
            decoy_ring_size,
            Some(wal_path.to_path_buf()),
        )?;
        for rec in records {
            if rec.is_empty() {
                return Err("empty WAL record".to_string());
            }
            match rec[0] {
                WAL_REC_PEGIN => {
                    if rec.len() < 1 + 33 + 33 + 4 {
                        return Err("truncated WAL pegin record".to_string());
                    }
                    let commitment: [u8; 33] = rec[1..34].try_into().unwrap();
                    let note_pk: [u8; 33] = rec[34..67].try_into().unwrap();
                    let ev_len = u32::from_be_bytes(rec[67..71].try_into().unwrap()) as usize;
                    if rec.len() != 71 + ev_len {
                        return Err("WAL pegin length mismatch".to_string());
                    }
                    state.apply_pegin_inner(commitment, note_pk, rec[71..].to_vec(), false)?;
                }
                WAL_REC_TRANSFER_M2 => {
                    state.apply_transfer_m2_inner(&rec[1..], false, true)?;
                }
                WAL_REC_SWAP_LOCK => {
                    state.apply_swap_lock_inner(&rec[1..], false, true)?;
                }
                WAL_REC_SWAP_CLAIM => {
                    if rec.len() != 1 + 32 + 33 + 32 {
                        return Err("WAL swap claim length mismatch".to_string());
                    }
                    let swap_id: [u8; 32] = rec[1..33].try_into().unwrap();
                    let r_point: [u8; 33] = rec[33..66].try_into().unwrap();
                    let s_bytes: [u8; 32] = rec[66..98].try_into().unwrap();
                    let s = Scalar::from_be_bytes_exact(&s_bytes)
                        .ok_or_else(|| "WAL swap claim scalar >= N".to_string())?;
                    state.apply_swap_claim_inner(&swap_id, SchnorrProof { r_point, s }, false, true)?;
                }
                WAL_REC_SWAP_REFUND => {
                    if rec.len() != 1 + 32 {
                        return Err("WAL swap refund length mismatch".to_string());
                    }
                    let swap_id: [u8; 32] = rec[1..33].try_into().unwrap();
                    state.apply_swap_refund_inner(&swap_id, false, true)?;
                }
                WAL_REC_VAULT_BIND => {
                    const HDR: usize = 1 + 1 + 33 + 33 + 32 + 4 + 8 + 33 + 99 + 4 + 32 + 4;
                    if rec.len() < HDR {
                        return Err("truncated WAL vault bind record".to_string());
                    }
                    let network_tag = rec[1];
                    let commitment: [u8; 33] = rec[2..35].try_into().unwrap();
                    let note_pk: [u8; 33] = rec[35..68].try_into().unwrap();
                    let tx_hash: [u8; 32] = rec[68..100].try_into().unwrap();
                    let vout = u32::from_be_bytes(rec[100..104].try_into().unwrap());
                    let denom = u64::from_be_bytes(rec[104..112].try_into().unwrap());
                    let holder: [u8; 33] = rec[112..145].try_into().unwrap();
                    let op0: [u8; 33] = rec[145..178].try_into().unwrap();
                    let op1: [u8; 33] = rec[178..211].try_into().unwrap();
                    let op2: [u8; 33] = rec[211..244].try_into().unwrap();
                    let funding_height = u32::from_be_bytes(rec[244..248].try_into().unwrap());
                    let preimage_hash: [u8; 32] = rec[248..280].try_into().unwrap();
                    let ev_len = u32::from_be_bytes(rec[280..284].try_into().unwrap()) as usize;
                    // Optional Gate-1 trailer appended after the
                    // envelope: canonical pin (J 33 + DLEQ r_g 33 +
                    // r_j 33 + s 32 = 131 bytes), optionally followed
                    // by the value-opening Schnorr proof (r 33 +
                    // s 32 = 65 bytes; 196 total). Absent only in
                    // pre-Gate-1 WALs (legacy unpinned bind); the
                    // 131-byte form predates value proofs.
                    const PIN_TRAILER: usize = 33 + 33 + 33 + 32;
                    const VALUE_TRAILER: usize = PIN_TRAILER + 33 + 32;
                    let base_len = HDR.checked_add(ev_len);
                    let canonical_pin = match base_len {
                        Some(n) if n == rec.len() => None,
                        Some(n) if n + PIN_TRAILER == rec.len() || n + VALUE_TRAILER == rec.len() => {
                            let t = &rec[n..];
                            let j: [u8; 33] = t[0..33].try_into().unwrap();
                            let r_g: [u8; 33] = t[33..66].try_into().unwrap();
                            let r_j: [u8; 33] = t[66..99].try_into().unwrap();
                            let s_bytes: [u8; 32] = t[99..131].try_into().unwrap();
                            let s = Scalar::from_be_bytes_exact(&s_bytes).ok_or_else(|| {
                                "WAL canonical pin scalar >= N".to_string()
                            })?;
                            let value_proof = if t.len() == VALUE_TRAILER {
                                let r_point: [u8; 33] = t[131..164].try_into().unwrap();
                                let vs_bytes: [u8; 32] = t[164..196].try_into().unwrap();
                                let vs = Scalar::from_be_bytes_exact(&vs_bytes).ok_or_else(|| {
                                    "WAL value proof scalar >= N".to_string()
                                })?;
                                Some(SchnorrProof { r_point, s: vs })
                            } else {
                                None
                            };
                            Some((j, CanonicalNullifierProof { r_g, r_j, s }, value_proof))
                        }
                        _ => {
                            return Err("WAL vault bind length mismatch".to_string());
                        }
                    };
                    let vault = VaultDescriptor::new(
                        crate::force_exit::VaultOuterForm::default_form(),
                        denom,
                        holder,
                        [op0, op1, op2],
                        funding_height,
                        preimage_hash,
                    )
                    .map_err(|e| format!("WAL vault descriptor invalid: {e}"))?;
                    state.apply_vault_pegin_inner(
                        commitment,
                        note_pk,
                        rec[HDR..HDR + ev_len].to_vec(),
                        Outpoint { tx_hash, vout },
                        vault,
                        network_tag,
                        canonical_pin,
                        false,
                    )?;
                }
                WAL_REC_VAULT_ROTATE => {
                    const LEN: usize = 1 + 33 + 36 + 36 + 33 + 32 + 33;
                    if rec.len() != LEN {
                        return Err("WAL vault rotate length mismatch".to_string());
                    }
                    let note_commitment: [u8; 33] = rec[1..34].try_into().unwrap();
                    let old_tx: [u8; 32] = rec[34..66].try_into().unwrap();
                    let old_vout = u32::from_be_bytes(rec[66..70].try_into().unwrap());
                    let new_tx: [u8; 32] = rec[70..102].try_into().unwrap();
                    let new_vout = u32::from_be_bytes(rec[102..106].try_into().unwrap());
                    let new_holder: [u8; 33] = rec[106..139].try_into().unwrap();
                    let new_preimage_hash: [u8; 32] = rec[139..171].try_into().unwrap();
                    let auth_holder: [u8; 33] = rec[171..204].try_into().unwrap();
                    state.apply_vault_rotate_inner(
                        note_commitment,
                        Outpoint {
                            tx_hash: old_tx,
                            vout: old_vout,
                        },
                        Outpoint {
                            tx_hash: new_tx,
                            vout: new_vout,
                        },
                        new_holder,
                        new_preimage_hash,
                        auth_holder,
                        false,
                    )?;
                }
                WAL_REC_L1_EXIT_IMPORT => {
                    if rec.len() != 1 + 32 + 4 + 32 {
                        return Err("WAL L1 exit import length mismatch".to_string());
                    }
                    let tx_hash: [u8; 32] = rec[1..33].try_into().unwrap();
                    let vout = u32::from_be_bytes(rec[33..37].try_into().unwrap());
                    let nullifier: [u8; 32] = rec[37..69].try_into().unwrap();
                    let mut opret = Vec::with_capacity(EXIT_MARKER.len() + 32);
                    opret.extend_from_slice(EXIT_MARKER);
                    opret.extend_from_slice(&nullifier);
                    let ev = ConfirmedExitEvidence {
                        vault_outpoint: Outpoint { tx_hash, vout },
                        nullifier,
                        nullifier_opreturn: opret,
                    };
                    state.apply_l1_exit_import_inner(&ev, false)?;
                }
                WAL_REC_BLIND_KEY => {
                    if rec.len() != 1 + 32 {
                        return Err("WAL blind key length mismatch".to_string());
                    }
                    if state.blind_key_persisted {
                        return Err("duplicate WAL blind key record".to_string());
                    }
                    let key: [u8; 32] = rec[1..33].try_into().unwrap();
                    if key == [0u8; 32] {
                        return Err("all-zero WAL blind key refused".to_string());
                    }
                    state.state_root_blind_key = SecretBytes::new(key);
                    state.blind_key_persisted = true;
                }
                WAL_REC_SOLVENCY_FAULT => {
                    if rec.len() != 1 + 32 + 4 + 32 {
                        return Err("WAL solvency fault length mismatch".to_string());
                    }
                    let tx_hash: [u8; 32] = rec[1..33].try_into().unwrap();
                    let vout = u32::from_be_bytes(rec[33..37].try_into().unwrap());
                    let nullifier: [u8; 32] = rec[37..69].try_into().unwrap();
                    let mut opret = Vec::with_capacity(EXIT_MARKER.len() + 32);
                    opret.extend_from_slice(EXIT_MARKER);
                    opret.extend_from_slice(&nullifier);
                    let ev = ConfirmedExitEvidence {
                        vault_outpoint: Outpoint { tx_hash, vout },
                        nullifier,
                        nullifier_opreturn: opret,
                    };
                    let bound_note = ExitLedger::verify_confirmed_exit_evidence(
                        &state.exit_registry,
                        &ev,
                    )
                    .map_err(|e| format!("WAL solvency fault invalid evidence: {e}"))?;
                    state.record_solvency_fault_inner(bound_note, &ev, false)?;
                }
                WAL_REC_EPOCH => {
                    let (batch, cp) = decode_wal_epoch_record(&rec, state.pool_id)?;
                    let expected_epoch = state
                        .epoch
                        .checked_add(1)
                        .ok_or_else(|| "WAL epoch counter overflow".to_string())?;
                    if cp.epoch != expected_epoch {
                        return Err(format!(
                            "non-contiguous WAL epoch record: expected {}, got {}",
                            expected_epoch, cp.epoch
                        ));
                    }
                    for tx_bytes in &batch {
                        state.apply_transfer_m2_inner(tx_bytes, false, true)?;
                    }
                    let expected_root = state.state_root();
                    if cp.state_root != expected_root {
                        return Err(format!(
                            "WAL epoch {} state_root mismatch: expected {}, got {}",
                            cp.epoch,
                            hex::encode(&expected_root),
                            hex::encode(&cp.state_root)
                        ));
                    }
                    state.epoch = cp.epoch;
                    state.latest_checkpoint = Some(cp);
                }
                tag => return Err(format!("unknown WAL record tag 0x{tag:02x}")),
            }
        }
        Ok((state, torn_bytes))
    }
}

/// Privacy-hardening policy governing shuffled epoch batching on [`ShieldedPoolServer`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EpochFlushPolicy {
    /// Minimum number of queued transfers required before an epoch flush proceeds
    /// (unless `{"force":true}` is explicitly passed by the admin). `0` disables the floor.
    pub min_batch_size: usize,
    /// If `> 0`, automatically flush the epoch every `flush_interval_secs` seconds whenever
    /// at least `min_batch_size.max(1)` transfers are queued. `0` disables auto-flushing.
    pub flush_interval_secs: u64,
    /// When `true`, `POST /v2/transfer` (immediate unbatched transfers) is rejected with HTTP 403
    /// so every transfer must enter the shuffled epoch anonymity set via `POST /v2/epoch/submit`.
    pub batch_only: bool,
}

/// Running multi-threaded zero-dependency Rust HTTP/1.1 Shielded Pool Server.
pub struct ShieldedPoolServer {
    pub bind_addr: String,
    pub state: Arc<Mutex<ShieldedPoolState>>,
    stop: Arc<AtomicBool>,
    workers: Arc<WorkerTracker>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ShieldedPoolServer {
    pub fn start(
        bind_addr: &str,
        state: ShieldedPoolState,
        admin_token: [u8; 32],
        coordinator: Option<QuorumCoordinator>,
    ) -> Result<Self, String> {
        Self::start_with_policy(
            bind_addr,
            state,
            admin_token,
            coordinator,
            EpochFlushPolicy::default(),
        )
    }

    pub fn start_with_policy(
        bind_addr: &str,
        state: ShieldedPoolState,
        admin_token: [u8; 32],
        coordinator: Option<QuorumCoordinator>,
        policy: EpochFlushPolicy,
    ) -> Result<Self, String> {
        Self::start_with_policies(
            bind_addr,
            state,
            admin_token,
            coordinator,
            policy,
            PoolTimingPolicy::default(),
        )
    }

    pub fn start_with_policies(
        bind_addr: &str,
        state: ShieldedPoolState,
        admin_token: [u8; 32],
        coordinator: Option<QuorumCoordinator>,
        policy: EpochFlushPolicy,
        timing: PoolTimingPolicy,
    ) -> Result<Self, String> {
        let listener =
            TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let shared_state = Arc::new(Mutex::new(state));
        let bg_state = shared_state.clone();
        let admin_secret = Arc::new(SecretBytes::new(admin_token));
        let coord = Arc::new(coordinator);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let conn_cap = ConcurrencyCap::with_per_peer(
            DEFAULT_MAX_CONCURRENT_HTTP_CONNS,
            DEFAULT_MAX_CONNS_PER_PEER,
        );
        let intake_cap = ConcurrencyCap::new(DEFAULT_MAX_HTTP_INTAKE_CONNS);
        let workers = Arc::new(WorkerTracker::new());
        let workers_bg = workers.clone();

        let handle = thread::spawn(move || {
            let server_origin = Instant::now();
            let flush_interval = Duration::from_secs(policy.flush_interval_secs);
            let mut next_auto_flush = server_origin + flush_interval;
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, peer_addr)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Some(intake_permit) = intake_cap.try_acquire() {
                            let st_c = bg_state.clone();
                            let sec_c = admin_secret.clone();
                            let coord_c = coord.clone();
                            let cap_c = conn_cap.clone();
                            let stop_w = stop_bg.clone();
                            let peer_ip = Some(peer_addr.ip());
                            let _ = workers_bg.spawn(move || {
                                let _intake = intake_permit;
                                handle_pool_http(
                                    &mut stream,
                                    peer_ip,
                                    &st_c,
                                    &sec_c,
                                    coord_c.as_ref().as_ref(),
                                    policy,
                                    timing,
                                    server_origin,
                                    &cap_c,
                                    &stop_w,
                                );
                            });
                        } else {
                            drain_and_shed_overload(
                                &mut stream,
                                "",
                                timing.admin_pad_ms,
                                &stop_bg,
                            );
                        }
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
                if policy.flush_interval_secs > 0 {
                    let now = Instant::now();
                    if now >= next_auto_flush {
                        // Advance on a fixed monotonic tick grid even when pending < min_batch_size
                        // so epoch flushes only occur on scheduled ticks, never triggered on demand
                        // by the arrival instant of the min_batch_size-th transaction.
                        let min_needed = policy.min_batch_size.max(1);
                        if let Ok(mut st) = bg_state.lock() {
                            if st.pending_epoch_txs.len() >= min_needed {
                                if let Err(e) = st.flush_epoch(coord.as_ref().as_ref()) {
                                    eprintln!("warn: auto-flush epoch failed: {e}");
                                }
                            }
                        } else {
                            eprintln!("error: pool state lock poisoned; skipping auto-flush");
                        }
                        let after = Instant::now();
                        next_auto_flush = next_grid_tick(server_origin, flush_interval, after);
                    }
                }
            }
        });

        Ok(Self {
            bind_addr: actual_addr,
            state: shared_state,
            stop,
            workers,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.workers.join_all();
    }
}

impl Drop for ShieldedPoolServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_json(stream: &mut TcpStream, status: &str, body: &str) {
    write_http_json_graceful(stream, status, "", body);
}

fn write_pool_503(stream: &mut TcpStream) {
    write_http_json_graceful(
        stream,
        "503 Service Unavailable",
        "Retry-After: 1\r\n",
        r#"{"error":"server busy"}"#,
    );
}

const POISONED_STATE_JSON: &str = r#"{"error":"internal state lock poisoned"}"#;

fn check_bearer(headers: &str, expected: &SecretBytes<32>) -> bool {
    let presented = headers.lines().find_map(|line| {
        if line.to_ascii_lowercase().starts_with("authorization:") {
            let val = line.split_once(':')?.1.trim();
            val.strip_prefix("Bearer ").map(|t| t.trim().to_string())
        } else {
            None
        }
    });
    match presented.and_then(|h| hex::decode(&h).ok()) {
        Some(b) => ct_eq_bytes(&b, expected.as_bytes()),
        None => false,
    }
}

fn handle_pool_http(
    stream: &mut TcpStream,
    peer_ip: Option<std::net::IpAddr>,
    state: &Arc<Mutex<ShieldedPoolState>>,
    admin_secret: &SecretBytes<32>,
    coordinator: Option<&QuorumCoordinator>,
    policy: EpochFlushPolicy,
    timing: PoolTimingPolicy,
    server_origin: Instant,
    conn_cap: &ConcurrencyCap,
    stop: &AtomicBool,
) {
    let (headers, body) = match read_http_request_with_deadline(
        stream,
        DEFAULT_HTTP_HEADER_READ_TIMEOUT,
        DEFAULT_HTTP_BODY_READ_TIMEOUT,
        2 * 1024 * 1024,
    ) {
        HttpReadOutcome::Ok { headers, body } => (headers, body),
        HttpReadOutcome::Timeout => {
            write_json(stream, "408 Request Timeout", r#"{"error":"request read timeout"}"#);
            return;
        }
        HttpReadOutcome::PayloadTooLarge => {
            write_json(stream, "413 Payload Too Large", r#"{"error":"body too large"}"#);
            return;
        }
        HttpReadOutcome::MalformedOrEof => {
            write_json(stream, "400 Bad Request", r#"{"error":"malformed http"}"#);
            return;
        }
    };
    let started_at = Instant::now();
    let req_line = headers.lines().next().unwrap_or("");
    let transfer_pacer = ResponsePacer::new(server_origin, timing.transfer_pad_ms, timing.tick_ms);
    let admin_pacer = ResponsePacer::new(server_origin, timing.admin_pad_ms, timing.tick_ms);

    if req_line.starts_with("GET /v2/status ") {
        let Ok(st) = state.lock() else {
            write_json(stream, "500 Internal Server Error", POISONED_STATE_JSON);
            return;
        };
        let assets: Vec<String> = st.allowed_assets.iter().map(|a| a.to_string()).collect();
        let resp = format!(
            r#"{{"pool_id":"{}","epoch":{},"note_count":{},"nullifier_count":{},"decoy_ring_size":{},"pending_epoch_txs":{},"min_batch_size":{},"flush_interval_secs":{},"batch_only":{},"response_pad_ms":{},"admin_pad_ms":{},"response_tick_ms":{},"solvency_halted":{},"solvency_fault_count":{},"allowed_assets":[{}],"state_root":"{}"}}"#,
            hex::encode(&st.pool_id),
            st.epoch,
            st.notes.len(),
            st.nullifiers().len(),
            st.decoy_ring_size,
            st.pending_epoch_txs.len(),
            policy.min_batch_size,
            policy.flush_interval_secs,
            policy.batch_only,
            timing.transfer_pad_ms,
            timing.admin_pad_ms,
            timing.tick_ms,
            st.is_solvency_halted(),
            st.solvency_faults.len(),
            assets.join(","),
            hex::encode(&st.state_root())
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("GET /v2/notes ") || req_line.starts_with("GET /v2/notes?") {
        let target = req_line.split_whitespace().nth(1).unwrap_or("");
        let since: usize = if let Some(query) = target.strip_prefix("/v2/notes?") {
            match query.strip_prefix("since=").and_then(|v| {
                if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                    v.parse::<usize>().ok()
                } else {
                    None
                }
            }) {
                Some(n) => n,
                None => {
                    write_json(
                        stream,
                        "400 Bad Request",
                        r#"{"error":"invalid query parameter; expected ?since=<uint>"}"#,
                    );
                    return;
                }
            }
        } else if target == "/v2/notes" {
            0
        } else {
            write_json(stream, "404 Not Found", r#"{"error":"not found"}"#);
            return;
        };

        let Ok(st) = state.lock() else {
            write_json(stream, "500 Internal Server Error", POISONED_STATE_JSON);
            return;
        };
        let total = st.notes.len();
        let start = since.min(total);
        let mut items = Vec::with_capacity(total - start);
        for (offset, n) in st.notes[start..].iter().enumerate() {
            let global_idx = start + offset;
            items.push(format!(
                r#"{{"index":{},"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
                global_idx,
                hex::encode(&n.commitment),
                hex::encode(&n.note_pk),
                hex::encode(&n.envelope_bytes)
            ));
        }
        let nfs: Vec<String> = st
            .nullifiers()
            .iter()
            .map(|nf| format!(r#""{}""#, hex::encode(nf)))
            .collect();
        let resp = format!(
            r#"{{"notes":[{}],"nullifiers":[{}],"total_notes":{},"next_since":{},"epoch":{}}}"#,
            items.join(","),
            nfs.join(","),
            total,
            total,
            st.epoch
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("GET /v2/checkpoint ") {
        let Ok(st) = state.lock() else {
            write_json(stream, "500 Internal Server Error", POISONED_STATE_JSON);
            return;
        };
        if let Some(ref cp) = st.latest_checkpoint {
            let opret = encode_checkpoint_opreturn(&cp.pool_id, cp.epoch, &cp.state_root);
            let mut att = Vec::new();
            for (k, v) in &cp.attestations {
                att.push(format!(r#""{}":"{}""#, k, hex::encode(v)));
            }
            let resp = format!(
                r#"{{"pool_id":"{}","epoch":{},"state_root":"{}","opreturn_hex":"{}","attestations":{{{}}}}}"#,
                hex::encode(&cp.pool_id),
                cp.epoch,
                hex::encode(&cp.state_root),
                hex::encode(&opret),
                att.join(",")
            );
            write_json(stream, "200 OK", &resp);
        } else {
            write_json(stream, "404 Not Found", r#"{"error":"no checkpoint yet"}"#);
        }
        return;
    }

    if req_line.starts_with("POST /v2/pegin ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_pegin(&headers, &body, state, admin_secret);
        admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/transfer ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_transfer(&body, state, policy);
        transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/epoch/submit ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_epoch_submit(&body, state);
        transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/epoch/flush ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_epoch_flush(&headers, &body, state, admin_secret, coordinator, policy);
        admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/swap/lock ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_swap_lock(&body, state);
        transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/swap/claim ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_swap_claim(&body, state);
        transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/swap/refund ") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
            write_pool_503(stream);
            return;
        };
        let (status, resp) = process_swap_refund(&body, state);
        transfer_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("GET /v2/swap/") {
        let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
            write_pool_503(stream);
            return;
        };
        let target = req_line.split_whitespace().nth(1).unwrap_or("");
        let id_hex = target.strip_prefix("/v2/swap/").unwrap_or("");
        let (status, resp) = process_swap_get(id_hex, state);
        write_json(stream, status, &resp);
        return;
    }

    write_json(stream, "404 Not Found", r#"{"error":"not found"}"#);
}

fn json_escape_err(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn process_swap_lock(
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let Some(lock_hex) = extract_json_str(body, "lock_hex") else {
        return ("400 Bad Request", r#"{"error":"missing lock_hex"}"#.to_string());
    };
    let Ok(lock_bytes) = hex::decode(&lock_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid lock_hex"}"#.to_string());
    };
    let lock = match ShieldedAdaptorLockM2::deserialize(&lock_bytes) {
        Ok(l) => l,
        Err(e) => {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
            );
        }
    };

    // Phase 1 (brief lock): pre-check invariants and snapshot ring points so expensive
    // ZK verification (`verify_shielded_adaptor_lock`, ~160ms+ CPU) runs off-lock (MSC-MED-03).
    let (ring_pts, pool_id, allowed_assets, decoy_ring_size) = {
        let Ok(st) = state.lock() else {
            return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
        };
        if let Err(e) = st.ensure_solvent() {
            return (
                "503 Service Unavailable",
                format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
            );
        }
        if st.swaps.contains_key(&lock.swap_id) {
            return (
                "400 Bad Request",
                r#"{"error":"swap_id already exists"}"#.to_string(),
            );
        }
        if lock.refund_epoch <= st.epoch {
            return (
                "400 Bad Request",
                format!(
                    r#"{{"error":"refund_epoch ({}) must be strictly after current pool epoch ({})"}}"#,
                    lock.refund_epoch, st.epoch
                ),
            );
        }
        for (i, inp) in lock.claim_tx_unsigned.inputs.iter().enumerate() {
            if let Err(e) = st.ensure_ring_not_exited(i, &inp.ring_indices) {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
                );
            }
            if let Err(e) = st.spent_registry().check_pool_nullifier(&inp.nullifier) {
                let msg = format!("swap {}", format_pool_nullifier_err(i, e));
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape_err(&msg)),
                );
            }
        }
        for (i, inp) in lock.refund_tx.inputs.iter().enumerate() {
            if let Err(e) = st.ensure_ring_not_exited(i, &inp.ring_indices) {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
                );
            }
            if let Err(e) = st.spent_registry().check_pool_nullifier(&inp.nullifier) {
                let msg = format!("swap refund {}", format_pool_nullifier_err(i, e));
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape_err(&msg)),
                );
            }
        }
        let ring_pts = match st.ring_points() {
            Ok(pts) => pts,
            Err(e) => {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
                );
            }
        };
        (
            ring_pts,
            st.pool_id,
            st.allowed_assets.clone(),
            st.decoy_ring_size,
        )
    };

    // Phase 2 (off-lock): verify Triptych, Bulletproofs+, surjection, and adaptor presig.
    let (claim_digest, refund_digest, claim_balance_pt) = match verify_shielded_adaptor_lock(
        &ring_pts,
        &pool_id,
        &allowed_assets,
        decoy_ring_size,
        &lock,
    ) {
        Ok(v) => v,
        Err(e) => {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
            );
        }
    };

    // Phase 3 (brief re-lock): re-check mutable invariants (TOCTOU guard) and commit.
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    match st.commit_verified_swap_lock(
        &lock_bytes,
        lock,
        claim_digest,
        refund_digest,
        claim_balance_pt,
        true,
        false,
    ) {
        Ok(swap_id) => {
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","epoch":{},"state_root":"{}"}}"#,
                hex::encode(&swap_id),
                st.epoch,
                hex::encode(&st.state_root())
            );
            ("200 OK", resp)
        }
        Err(e) => (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        ),
    }
}

fn process_swap_claim(
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let (Some(id_hex), Some(r_hex), Some(s_hex)) = (
        extract_json_str(body, "swap_id"),
        extract_json_str(body, "r_point"),
        extract_json_str(body, "s"),
    ) else {
        return (
            "400 Bad Request",
            r#"{"error":"missing swap_id, r_point, or s"}"#.to_string(),
        );
    };
    let (Ok(id_v), Ok(r_v), Ok(s_v)) = (
        hex::decode(&id_hex),
        hex::decode(&r_hex),
        hex::decode(&s_hex),
    ) else {
        return ("400 Bad Request", r#"{"error":"invalid hex"}"#.to_string());
    };
    if id_v.len() != 32 || r_v.len() != 33 || s_v.len() != 32 {
        return (
            "400 Bad Request",
            r#"{"error":"invalid field lengths"}"#.to_string(),
        );
    }
    let swap_id: [u8; 32] = id_v.try_into().unwrap();
    let r_point: [u8; 33] = r_v.try_into().unwrap();
    let s_arr: [u8; 32] = s_v.try_into().unwrap();
    let Some(s) = Scalar::from_be_bytes_exact(&s_arr) else {
        return ("400 Bad Request", r#"{"error":"s >= secp256k1 order N"}"#.to_string());
    };
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    match st.claim_adaptor_swap(&swap_id, SchnorrProof { r_point, s }) {
        Ok(digest) => {
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","claim_tx_digest":"{}","note_count":{},"state_root":"{}"}}"#,
                hex::encode(&swap_id),
                hex::encode(&digest),
                st.notes.len(),
                hex::encode(&st.state_root())
            );
            ("200 OK", resp)
        }
        Err(e) => (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        ),
    }
}

fn process_swap_refund(
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let Some(id_hex) = extract_json_str(body, "swap_id") else {
        return ("400 Bad Request", r#"{"error":"missing swap_id"}"#.to_string());
    };
    let Ok(id_v) = hex::decode(&id_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid swap_id hex"}"#.to_string());
    };
    if id_v.len() != 32 {
        return ("400 Bad Request", r#"{"error":"swap_id must be 32 bytes"}"#.to_string());
    }
    let swap_id: [u8; 32] = id_v.try_into().unwrap();
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    match st.refund_adaptor_swap(&swap_id) {
        Ok(digest) => {
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","refund_tx_digest":"{}","note_count":{},"state_root":"{}"}}"#,
                hex::encode(&swap_id),
                hex::encode(&digest),
                st.notes.len(),
                hex::encode(&st.state_root())
            );
            ("200 OK", resp)
        }
        Err(e) => (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        ),
    }
}

fn process_swap_get(
    id_hex: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let Ok(id_v) = hex::decode(id_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid swap_id hex"}"#.to_string());
    };
    if id_v.len() != 32 {
        return ("400 Bad Request", r#"{"error":"swap_id must be 32 bytes"}"#.to_string());
    }
    let swap_id: [u8; 32] = id_v.try_into().unwrap();
    let Ok(st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    let Some(rec) = st.swaps.get(&swap_id) else {
        return ("404 Not Found", r#"{"error":"unknown swap_id"}"#.to_string());
    };
    let lock_hex = hex::encode(&rec.lock.serialize());
    let base = format!(
        r#""swap_id":"{}","current_epoch":{},"refund_epoch":{},"t_secp":"{}","r_nonce":"{}","r_total":"{}","s_hat":"{}","claim_digest":"{}","claim_balance_pt":"{}","lock_hex":"{}""#,
        hex::encode(&swap_id),
        st.epoch,
        rec.lock.refund_epoch,
        hex::encode(&rec.lock.t_secp),
        hex::encode(&rec.lock.presig.r_nonce),
        hex::encode(&rec.lock.presig.r_total),
        hex::encode(&rec.lock.presig.s_hat.to_be_bytes()),
        hex::encode(&rec.claim_digest),
        hex::encode(&rec.claim_balance_pt.to_bytes()),
        lock_hex
    );
    let resp = match &rec.status {
        ShieldedSwapStatus::Locked => format!(r#"{{{base},"status":"locked"}}"#),
        ShieldedSwapStatus::Claimed {
            completed_sig,
            claim_tx_digest,
        } => format!(
            r#"{{{base},"status":"claimed","completed_r_point":"{}","completed_s":"{}","claim_tx_digest":"{}"}}"#,
            hex::encode(&completed_sig.r_point),
            hex::encode(&completed_sig.s.to_be_bytes()),
            hex::encode(claim_tx_digest)
        ),
        ShieldedSwapStatus::Refunded { refund_tx_digest } => format!(
            r#"{{{base},"status":"refunded","refund_tx_digest":"{}"}}"#,
            hex::encode(refund_tx_digest)
        ),
    };
    ("200 OK", resp)
}

fn process_pegin(
    headers: &str,
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
    admin_secret: &SecretBytes<32>,
) -> (&'static str, String) {
    if !check_bearer(headers, admin_secret) {
        return ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string());
    }
    let (Some(c_hex), Some(p_hex), Some(ev_hex)) = (
        extract_json_str(body, "commitment"),
        extract_json_str(body, "note_pk"),
        extract_json_str(body, "envelope_hex"),
    ) else {
        return ("400 Bad Request", r#"{"error":"missing pegin fields"}"#.to_string());
    };
    let (Ok(c_v), Ok(p_v), Ok(ev_v)) =
        (hex::decode(&c_hex), hex::decode(&p_hex), hex::decode(&ev_hex))
    else {
        return ("400 Bad Request", r#"{"error":"invalid hex"}"#.to_string());
    };
    if c_v.len() != 33 || p_v.len() != 33 {
        return ("400 Bad Request", r#"{"error":"points must be 33 bytes"}"#.to_string());
    }
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    match st.peg_in(c_v.try_into().unwrap(), p_v.try_into().unwrap(), ev_v) {
        Ok(idx) => {
            let resp = format!(
                r#"{{"ok":true,"note_index":{},"state_root":"{}"}}"#,
                idx,
                hex::encode(&st.state_root())
            );
            ("200 OK", resp)
        }
        Err(e) => ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    }
}

fn process_transfer(
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
    policy: EpochFlushPolicy,
) -> (&'static str, String) {
    if policy.batch_only {
        return (
            "403 Forbidden",
            r#"{"error":"immediate transfers disabled in batch_only mode; use /v2/epoch/submit"}"#
                .to_string(),
        );
    }
    let Some(tx_hex) = extract_json_str(body, "tx_hex") else {
        return ("400 Bad Request", r#"{"error":"missing tx_hex"}"#.to_string());
    };
    let Ok(tx_bytes) = hex::decode(&tx_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid tx_hex"}"#.to_string());
    };
    // Deserialize and verify Triptych/Bulletproofs/Surjection proofs OUTSIDE `state.lock()`
    // so the shared pool mutex is held for microseconds rather than ~80ms, preventing
    // concurrent `/v2/status` or `/v2/notes` probes from observing proof-verification lock contention.
    let tx = match ShieldedTransferM2::deserialize(&tx_bytes) {
        Ok(t) => t,
        Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    };
    if let Err(e) = ensure_no_public_exits(&tx) {
        return (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        );
    }
    let (pool_id, allowed_assets, ring_pts) = {
        let Ok(st) = state.lock() else {
            return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
        };
        if let Err(e) = st.ensure_solvent() {
            return (
                "503 Service Unavailable",
                format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
            );
        }
        for (i, inp) in tx.inputs.iter().enumerate() {
            if inp.ring_indices.len() != st.decoy_ring_size {
                return (
                    "400 Bad Request",
                    format!(
                        r#"{{"error":"input {} decoy ring size {} != pool decoy_ring_size {}"}}"#,
                        i,
                        inp.ring_indices.len(),
                        st.decoy_ring_size
                    ),
                );
            }
            if let Err(e) = st.ensure_ring_not_exited(i, &inp.ring_indices) {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
                );
            }
            if let Err(e) = st.spent_registry().check_pool_nullifier(&inp.nullifier) {
                let msg = format_pool_nullifier_err(i, e);
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape_err(&msg)),
                );
            }
        }
        match st.ring_points() {
            Ok(pts) => (st.pool_id, st.allowed_assets.clone(), pts),
            Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
        }
    };
    if let Err(e) = verify_transfer_m2(&ring_pts, &pool_id, &allowed_assets, &tx) {
        return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#));
    }
    let digest = match tx.digest(&ring_pts) {
        Ok(d) => d,
        Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    };

    // Re-acquire lock briefly to atomically re-check nullifiers & L1-exited rings (TOCTOU guard) and commit WAL/state.
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    if let Err(e) = st.ensure_solvent() {
        return (
            "503 Service Unavailable",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        );
    }
    for (i, inp) in tx.inputs.iter().enumerate() {
        if let Err(e) = st.ensure_ring_not_exited(i, &inp.ring_indices) {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
            );
        }
        if let Err(e) = st.spent_registry().check_pool_nullifier(&inp.nullifier) {
            let msg = format_pool_nullifier_err(i, e);
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, json_escape_err(&msg)),
            );
        }
    }
    if let Err(e) = st.check_output_commitments(tx.outputs.iter().map(|o| o.commitment)) {
        return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#));
    }
    let out_cms: Vec<[u8; 33]> = tx.outputs.iter().map(|o| o.commitment).collect();
    if let Err(e) = st.ensure_new_commitments_unused(&out_cms) {
        return (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        );
    }
    if let Some(ref path) = st.wal_path {
        let mut rec = Vec::with_capacity(1 + tx_bytes.len());
        rec.push(WAL_REC_TRANSFER_M2);
        rec.extend_from_slice(&tx_bytes);
        if let Err(e) = append_wal_record(path, &rec) {
            return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#));
        }
    }
    for inp in &tx.inputs {
        if let Err(e) = st.registry_mut().record_pool_spend(inp.nullifier) {
            return ("400 Bad Request", format!(r#"{{"error":"canonical spent registry refused pool spend: {e}"}}"#));
        }
    }
    for out in &tx.outputs {
        st.note_tree
            .append(hash_note_leaf(&out.commitment, &out.note_pk));
        st.notes.push(PoolNoteRecord {
            commitment: out.commitment,
            note_pk: out.note_pk,
            envelope_bytes: out.envelope_bytes.clone(),
        });
    }
    let resp = format!(
        r#"{{"ok":true,"tx_digest":"{}","note_count":{},"state_root":"{}"}}"#,
        hex::encode(&digest),
        st.notes.len(),
        hex::encode(&st.state_root())
    );
    ("200 OK", resp)
}

fn process_epoch_submit(
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let Some(tx_hex) = extract_json_str(body, "tx_hex") else {
        return ("400 Bad Request", r#"{"error":"missing tx_hex"}"#.to_string());
    };
    let Ok(tx_bytes) = hex::decode(&tx_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid tx_hex"}"#.to_string());
    };
    // Verify heavy M2 proofs OUTSIDE `state.lock()`, then re-check nullifiers & L1-exited rings atomically on commit.
    let tx = match ShieldedTransferM2::deserialize(&tx_bytes) {
        Ok(t) => t,
        Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    };
    if let Err(e) = ensure_no_public_exits(&tx) {
        return (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        );
    }
    let (pool_id, allowed_assets, ring_pts) = {
        let Ok(st) = state.lock() else {
            return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
        };
        if let Err(e) = st.ensure_solvent() {
            return (
                "503 Service Unavailable",
                format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
            );
        }
        for (i, inp) in tx.inputs.iter().enumerate() {
            if inp.ring_indices.len() != st.decoy_ring_size {
                return (
                    "400 Bad Request",
                    format!(
                        r#"{{"error":"input {} decoy ring size {} != pool decoy_ring_size {}"}}"#,
                        i,
                        inp.ring_indices.len(),
                        st.decoy_ring_size
                    ),
                );
            }
            if let Err(e) = st.ensure_ring_not_exited(i, &inp.ring_indices) {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
                );
            }
            if let Err(e) = st.spent_registry().check_pool_nullifier(&inp.nullifier) {
                let msg = format_pool_nullifier_err(i, e);
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape_err(&msg)),
                );
            }
        }
        match st.ring_points() {
            Ok(pts) => (st.pool_id, st.allowed_assets.clone(), pts),
            Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
        }
    };
    if let Err(e) = verify_transfer_m2(&ring_pts, &pool_id, &allowed_assets, &tx) {
        return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#));
    }
    let digest = match tx.digest(&ring_pts) {
        Ok(d) => d,
        Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    };

    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    if let Err(e) = st.ensure_solvent() {
        return (
            "503 Service Unavailable",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        );
    }
    for (i, inp) in tx.inputs.iter().enumerate() {
        if let Err(e) = st.ensure_ring_not_exited(i, &inp.ring_indices) {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
            );
        }
        if let Err(e) = st.spent_registry().check_pool_nullifier(&inp.nullifier) {
            let msg = format_pool_nullifier_err(i, e);
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, json_escape_err(&msg)),
            );
        }
    }
    let out_cms: Vec<[u8; 33]> = tx.outputs.iter().map(|o| o.commitment).collect();
    if let Err(e) = st.ensure_new_commitments_unused(&out_cms) {
        return (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        );
    }
    for inp in &tx.inputs {
        st.registry_mut().reserve_pending(inp.nullifier);
    }
    st.pending_epoch_txs.push(tx_bytes);
    let resp = format!(
        r#"{{"ok":true,"queued":true,"tx_digest":"{}","pending_count":{}}}"#,
        hex::encode(&digest),
        st.pending_epoch_txs.len()
    );
    ("200 OK", resp)
}

fn process_epoch_flush(
    headers: &str,
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
    admin_secret: &SecretBytes<32>,
    coordinator: Option<&QuorumCoordinator>,
    policy: EpochFlushPolicy,
) -> (&'static str, String) {
    if !check_bearer(headers, admin_secret) {
        return ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string());
    }
    let force = extract_json_bool(body, "force").unwrap_or(false);
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    if !force && policy.min_batch_size > 0 && st.pending_epoch_txs.len() < policy.min_batch_size {
        let resp = format!(
            r#"{{"error":"pending batch ({}) below min_batch_size ({})"}}"#,
            st.pending_epoch_txs.len(),
            policy.min_batch_size
        );
        return ("409 Conflict", resp);
    }
    match st.flush_epoch(coordinator) {
        Ok((cp, opret)) => {
            let resp = format!(
                r#"{{"ok":true,"epoch":{},"state_root":"{}","opreturn_hex":"{}","attestation_count":{}}}"#,
                cp.epoch,
                hex::encode(&cp.state_root),
                hex::encode(&opret),
                cp.attestations.len()
            );
            ("200 OK", resp)
        }
        Err(e) => ("503 Service Unavailable", format!(r#"{{"error":"{e}"}}"#)),
    }
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let val = after_colon.trim_start();
    if val.starts_with("true") {
        let next = val[4..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(true);
        }
    } else if val.starts_with("false") {
        let next = val[5..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(false);
        }
    }
    None
}
