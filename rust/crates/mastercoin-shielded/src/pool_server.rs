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

use crate::exit_wiring::{ForceExitConfig, VaultBindingClaim};
use crate::force_exit::{
    BindingRegistry, ConfirmedExitEvidence, ExitLedger, MAX_BINDING_COUNT,
};
use crate::merkle::{hash_note_leaf, IncrementalMerkleTree};
use crate::operator::{QuorumCheckpoint, QuorumCoordinator};
use crate::secp256k1::{AffinePoint, Scalar};
use crate::sha256::Sha256;
use crate::shielded::SchnorrProof;
use crate::shielded_m2::{verify_transfer_m2, ShieldedTransferM2};
use crate::shielded_v2::triptych_depth;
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
/// Peg-in minted together with its #306 vault binding (atomic pair).
const WAL_REC_PEGIN_VAULT: u8 = 0x07;
/// Confirmed L1 exit imported into the pool's `ExitLedger`.
const WAL_REC_EXIT_IMPORT: u8 = 0x08;

const SCHNORR_PROOF_LEN: usize = 65;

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

/// #306 force-exit state carried by the pool when an operator set
/// is explicitly configured. `None` on `ShieldedPoolState` is the
/// parked state: no binding is ever minted, no endpoint answers,
/// and the state root is computed exactly as before this wiring.
#[derive(Clone)]
pub struct ForceExitPoolState {
    pub config: ForceExitConfig,
    pub registry: BindingRegistry,
    pub ledger: ExitLedger,
    /// CP-12: L1 chain view the import endpoint verifies a
    /// `ScannedExit` against before anything is spent
    /// (`exit_l1::import_scanned_exit`). `None` means imports are
    /// refused outright — raw caller-asserted JSON never spends a
    /// note, however correct its nullifier looks.
    pub chain_view: Option<Arc<dyn crate::exit_l1::ConfirmedChainView + Send + Sync>>,
    /// Confirmation depth the verified import requires.
    pub min_exit_confirmations: u32,
}

/// Default confirmation depth for verified force-exit imports.
pub const DEFAULT_MIN_EXIT_CONFIRMATIONS: u32 = 6;

impl ForceExitPoolState {
    pub fn new(config: ForceExitConfig) -> Self {
        Self {
            registry: BindingRegistry::new(config.network_tag),
            config,
            ledger: ExitLedger::new(),
            chain_view: None,
            min_exit_confirmations: DEFAULT_MIN_EXIT_CONFIRMATIONS,
        }
    }
}

/// Stored shielded note entry inside the federation pool.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolNoteRecord {
    pub commitment: [u8; 33],
    pub note_pk: [u8; 33],
    pub envelope_bytes: Vec<u8>,
}

/// Core deterministic state machine for the M2 shielded federation pool.
pub struct ShieldedPoolState {
    pub pool_id: [u8; 32],
    pub allowed_assets: Vec<u32>,
    pub decoy_ring_size: usize,
    pub notes: Vec<PoolNoteRecord>,
    pub nullifiers: BTreeSet<[u8; 33]>,
    pub note_tree: IncrementalMerkleTree,
    pub epoch: u32,
    pub latest_checkpoint: Option<QuorumCheckpoint>,
    pub wal_path: Option<PathBuf>,
    /// Queued M2 transfers awaiting Fisher-Yates shuffled batch commit on `flush_epoch`.
    pub pending_epoch_txs: Vec<Vec<u8>>,
    pending_nullifiers: BTreeSet<[u8; 33]>,
    /// Active and settled zero-knowledge adaptor swap locks indexed by `swap_id`.
    pub swaps: BTreeMap<[u8; 32], ShieldedPoolSwapRecord>,
    /// #306 force-exit bindings, present only when an operator set
    /// is configured (parked otherwise; see `ForceExitPoolState`).
    pub force_exit: Option<ForceExitPoolState>,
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
            nullifiers: BTreeSet::new(),
            note_tree: IncrementalMerkleTree::new(),
            epoch: 0,
            latest_checkpoint: None,
            wal_path,
            pending_epoch_txs: Vec::new(),
            pending_nullifiers: BTreeSet::new(),
            swaps: BTreeMap::new(),
            force_exit: None,
        })
    }

    /// Configure the #306 vault path with an explicit operator
    /// set. Without this call the pool is parked: vault peg-ins
    /// are refused and every other behaviour is unchanged.
    pub fn enable_force_exit(&mut self, config: ForceExitConfig) {
        self.force_exit = Some(ForceExitPoolState::new(config));
    }

    pub fn force_exit_enabled(&self) -> bool {
        self.force_exit.is_some()
    }

    /// Attach the L1 chain view verified force-exit imports are
    /// checked against (CP-12), with the required confirmation
    /// depth. Returns false (changing nothing) when the vault
    /// path is parked or `min_confirmations` is zero.
    pub fn set_force_exit_chain_view(
        &mut self,
        chain_view: Arc<dyn crate::exit_l1::ConfirmedChainView + Send + Sync>,
        min_confirmations: u32,
    ) -> bool {
        if min_confirmations == 0 {
            return false;
        }
        match &mut self.force_exit {
            Some(fe) => {
                fe.chain_view = Some(chain_view);
                fe.min_exit_confirmations = min_confirmations;
                true
            }
            None => false,
        }
    }

    /// Compute the deterministic pool state root committing to `pool_id`,
    /// incremental note Merkle root, sorted nullifier set, and (when present)
    /// active/settled zero-knowledge swap locks.
    pub fn state_root(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"Mastercoin:PoolRoot:M2:Rust");
        h.update(&self.pool_id);
        h.update(&self.note_tree.root());
        h.update(&(self.nullifiers.len() as u64).to_be_bytes());
        for nf in &self.nullifiers {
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
        // #306: commit the binding root and spent-exit nullifiers
        // only when bindings exist, so a parked or unused pool
        // produces byte-identical roots to the pre-wiring code.
        if let Some(fe) = &self.force_exit {
            if fe.registry.leaf_count() > 0 {
                h.update(b"Mastercoin:ForceExitBindings:v1");
                h.update(&fe.registry.root());
                h.update(&(fe.ledger.spent_nullifiers().len() as u64).to_be_bytes());
                for nf in fe.ledger.spent_nullifiers() {
                    h.update(nf);
                }
            }
        }
        h.finalize()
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

    /// Peg in a note AND bind it to its L1 force-exit vault as one
    /// atomic step (#306 production wiring). Every fallible check
    /// runs before the WAL write and before either mutation, under
    /// this `&mut self`: if the vault descriptor is invalid, the
    /// operator set is wrong, or the (note, vault) pair cannot
    /// bind, no note is minted and no binding is recorded — a
    /// deposit whose exit cannot be produced fails whole, never
    /// half. Returns `(note_index, binding_leaf_index)`.
    ///
    /// Trust note: the note commitment is value-hiding, so the
    /// pool cannot prove here that the note's amount equals the
    /// claim's denomination. That equality is asserted by the
    /// admin-bearer bridge, which minted the note from the
    /// confirmed L1 deposit amount — the same trust the ordinary
    /// `peg_in` path already places in the bridge.
    pub fn peg_in_with_vault(
        &mut self,
        commitment: [u8; 33],
        note_pk: [u8; 33],
        envelope_bytes: Vec<u8>,
        claim: &VaultBindingClaim,
    ) -> Result<(usize, u64), String> {
        self.apply_pegin_vault_inner(commitment, note_pk, envelope_bytes, claim, true)
    }

    fn apply_pegin_vault_inner(
        &mut self,
        commitment: [u8; 33],
        note_pk: [u8; 33],
        envelope_bytes: Vec<u8>,
        claim: &VaultBindingClaim,
        write_wal: bool,
    ) -> Result<(usize, u64), String> {
        let Some(fe) = &self.force_exit else {
            return Err("force-exit not activated on this pool".to_string());
        };
        // Descriptor + pool policy validation (no mutation yet).
        let _descriptor = claim
            .validate_against(&fe.config)
            .map_err(|e| format!("vault claim refused: {e}"))?;
        let c = AffinePoint::from_bytes(&commitment).map_err(|e| format!("pegin commitment: {e}"))?;
        let p = AffinePoint::from_bytes(&note_pk).map_err(|e| format!("pegin note_pk: {e}"))?;
        if !c.is_on_curve() || !p.is_on_curve() {
            return Err("pegin points must be on secp256k1".to_string());
        }
        // Bindability dry-run: mirror every refusal `bind` can
        // produce so the mutation below cannot fail half-way.
        if fe.registry.binding_index_for_note(&commitment).is_some()
            || fe.registry.binding_index_for_vault(&claim.vault_outpoint).is_some()
        {
            return Err("vault claim refused: DoubleClaim".to_string());
        }
        if fe.registry.leaf_count() >= MAX_BINDING_COUNT {
            return Err("vault claim refused: CountTooLarge".to_string());
        }
        if fe.ledger.is_note_spent(&commitment) {
            return Err("vault claim refused: note already exit-spent".to_string());
        }

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let claim_bytes = claim.encode_wal();
                let mut rec = Vec::with_capacity(
                    1 + 33 + 33 + 4 + envelope_bytes.len() + claim_bytes.len(),
                );
                rec.push(WAL_REC_PEGIN_VAULT);
                rec.extend_from_slice(&commitment);
                rec.extend_from_slice(&note_pk);
                rec.extend_from_slice(&(envelope_bytes.len() as u32).to_be_bytes());
                rec.extend_from_slice(&envelope_bytes);
                rec.extend_from_slice(&claim_bytes);
                append_wal_record(path, &rec)?;
            }
        }

        // Mutation: bind first, then mint. Both are infallible at
        // this point (bind's refusals were dry-run above under the
        // same exclusive borrow).
        let fe = self.force_exit.as_mut().expect("checked above");
        let binding_idx = fe
            .registry
            .bind(&commitment, &claim.vault_outpoint, claim.denomination_sats)
            .map_err(|e| format!("vault bind failed after dry-run: {e}"))?;
        let idx = self.notes.len();
        self.note_tree.append(hash_note_leaf(&commitment, &note_pk));
        self.notes.push(PoolNoteRecord {
            commitment,
            note_pk,
            envelope_bytes,
        });
        Ok((idx, binding_idx))
    }

    /// Import a confirmed L1 exit into the pool ledger. The note
    /// is sourced from the binding registry inside
    /// `ExitLedger::import_confirmed_exit` (never from the
    /// caller), so a vault spend can only burn its own bound
    /// note. Returns true when the note is newly spent. The WAL
    /// record is written before the ledger swap, using a
    /// trial import on a cloned ledger, so a crash can never
    /// leave a spent note unrecorded.
    pub fn import_confirmed_exit(
        &mut self,
        evidence: &ConfirmedExitEvidence,
    ) -> Result<bool, String> {
        self.apply_exit_import_inner(evidence, true)
    }

    /// CP-12: import a scanned exit only after `exit_l1` has
    /// re-verified it against the current best chain — the named
    /// transaction in the named block, spending the claimed
    /// vault, publishing that pair's derived `MCEX` nullifier.
    /// This is the ONLY import path the HTTP endpoint may use; a
    /// caller-built `ScannedExit` naming no real on-chain exit
    /// (or one reorged out since the scan) spends nothing. With
    /// no chain view configured every import is refused — the
    /// pre-CP-12 behaviour of trusting raw JSON evidence is gone.
    /// Same WAL-before-swap discipline as `import_confirmed_exit`.
    pub fn import_scanned_exit_verified(
        &mut self,
        scanned: &crate::exit_l1::ScannedExit,
    ) -> Result<bool, String> {
        let Some(fe) = &self.force_exit else {
            return Err("force-exit not activated on this pool".to_string());
        };
        let Some(chain) = fe.chain_view.clone() else {
            return Err(
                "force-exit import refused: no L1 chain view configured; \
                 unverified exit evidence is never accepted (CP-12)"
                    .to_string(),
            );
        };
        let min_confirmations = fe.min_exit_confirmations;
        let mut trial = fe.ledger.clone();
        let spent = crate::exit_l1::import_scanned_exit(
            &mut trial,
            &fe.registry,
            chain.as_ref(),
            scanned,
            min_confirmations,
        )
        .map_err(|e| format!("scanned-exit import refused: {e}"))?;
        if !spent {
            return Ok(false);
        }
        if let Some(ref path) = self.wal_path {
            let mut rec = Vec::with_capacity(1 + 32 + 4 + 32);
            rec.push(WAL_REC_EXIT_IMPORT);
            rec.extend_from_slice(&scanned.evidence.vault_outpoint.tx_hash);
            rec.extend_from_slice(&scanned.evidence.vault_outpoint.vout.to_be_bytes());
            rec.extend_from_slice(&scanned.evidence.nullifier);
            append_wal_record(path, &rec)?;
        }
        self.force_exit.as_mut().expect("checked above").ledger = trial;
        Ok(true)
    }

    fn apply_exit_import_inner(
        &mut self,
        evidence: &ConfirmedExitEvidence,
        write_wal: bool,
    ) -> Result<bool, String> {
        let Some(fe) = &self.force_exit else {
            return Err("force-exit not activated on this pool".to_string());
        };
        let mut trial = fe.ledger.clone();
        let spent = trial
            .import_confirmed_exit(&fe.registry, Some(evidence))
            .map_err(|e| format!("confirmed-exit import refused: {e}"))?;
        if !spent {
            return Ok(false);
        }
        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut rec = Vec::with_capacity(1 + 32 + 4 + 32);
                rec.push(WAL_REC_EXIT_IMPORT);
                rec.extend_from_slice(&evidence.vault_outpoint.tx_hash);
                rec.extend_from_slice(&evidence.vault_outpoint.vout.to_be_bytes());
                rec.extend_from_slice(&evidence.nullifier);
                append_wal_record(path, &rec)?;
            }
        }
        self.force_exit.as_mut().expect("checked above").ledger = trial;
        Ok(true)
    }

    /// 530-F1: an imported L1 force-exit must block every in-pool
    /// spend of the same note. The M2 Triptych nullifier is
    /// unlinkable to the note commitment by design, so the pool
    /// cannot tell which ring member is real — but a spend MUST
    /// include its real note in the ring. Refusing any ring that
    /// contains an exit-spent note therefore blocks the
    /// double-spend fail-closed; honest spenders re-pick decoys
    /// that exclude exit-spent notes. Checked on every spend
    /// path (immediate transfer, epoch queue + flush replay,
    /// swap lock/claim/refund) under the same borrow as the
    /// nullifier checks, so an exit imported between queue and
    /// flush still blocks the queued spend.
    /// CP-01: a vault-backed note's BTC lives in its L1 vault,
    /// not in the pool's peg reserve. An M2 transfer carrying a
    /// `BTC_ASSET_ID = 0` exit burns shielded BTC against that
    /// pooled reserve, so if the spender's real note were the
    /// vault-bound one, the same sats would be claimable twice
    /// (reserve peg-out now, vault force-exit later). The ring
    /// hides which member is real, so — exactly as 530-F1 does
    /// for exit-spent notes — any BTC-exit transfer whose ring
    /// contains a vault-bound note is refused fail-closed;
    /// honest peg-outs re-pick decoys excluding bound notes, and
    /// bound notes leave only through their vault (or in-pool
    /// transfers with no BTC exit, which stay allowed).
    fn reject_vault_bound_btc_exits(&self, tx: &ShieldedTransferM2) -> Result<(), String> {
        let Some(fe) = &self.force_exit else {
            return Ok(());
        };
        if fe.registry.leaf_count() == 0
            || !tx
                .exits
                .iter()
                .any(|e| e.asset_id == crate::l1_bridge::BTC_ASSET_ID)
        {
            return Ok(());
        }
        for inp in &tx.inputs {
            for &idx in &inp.ring_indices {
                if let Some(note) = self.notes.get(idx as usize) {
                    if fe.registry.binding_index_for_note(&note.commitment).is_some() {
                        return Err(format!(
                            "ring member {idx} is vault-bound; BTC reserve exit refused (CP-01)"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn reject_exit_spent_ring_members<'a>(
        &self,
        rings: impl Iterator<Item = &'a [u32]>,
    ) -> Result<(), String> {
        let Some(fe) = &self.force_exit else {
            return Ok(());
        };
        if fe.ledger.spent_notes().is_empty() {
            return Ok(());
        }
        for ring in rings {
            for &idx in ring {
                if let Some(note) = self.notes.get(idx as usize) {
                    if fe.ledger.is_note_spent(&note.commitment) {
                        return Err(format!(
                            "ring member {idx} is exit-spent via imported L1 force-exit; in-pool spend refused (530-F1)"
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    /// Verify and commit a single-nullifier Triptych M2 shielded transfer immediately.
    /// Rejects nullifiers already spent OR already reserved in the pending epoch queue.
    pub fn submit_transfer_m2(&mut self, tx_bytes: &[u8]) -> Result<[u8; 32], String> {
        self.apply_transfer_m2_inner(tx_bytes, true)
    }

    /// Queue a verified M2 shielded transfer into the pending epoch batch (not visible in
    /// `/v2/notes` until `flush_epoch` shuffles and commits the batch, breaking timing correlation).
    pub fn queue_transfer_m2(&mut self, tx_bytes: &[u8]) -> Result<[u8; 32], String> {
        let tx = ShieldedTransferM2::deserialize(tx_bytes)?;
        for (i, inp) in tx.inputs.iter().enumerate() {
            if inp.ring_indices.len() != self.decoy_ring_size {
                return Err(format!(
                    "input {} decoy ring size {} != pool decoy_ring_size {}",
                    i,
                    inp.ring_indices.len(),
                    self.decoy_ring_size
                ));
            }
            if self.nullifiers.contains(&inp.nullifier)
                || self.pending_nullifiers.contains(&inp.nullifier)
            {
                return Err(format!("input {} nullifier already spent or queued", i));
            }
        }
        self.reject_exit_spent_ring_members(
            tx.inputs.iter().map(|i| i.ring_indices.as_slice()),
        )?;
        self.reject_vault_bound_btc_exits(&tx)?;
        let ring_pts = self.ring_points()?;
        verify_transfer_m2(&ring_pts, &self.pool_id, &self.allowed_assets, &tx)?;
        let digest = tx.digest(&ring_pts)?;
        for inp in &tx.inputs {
            self.pending_nullifiers.insert(inp.nullifier);
        }
        self.pending_epoch_txs.push(tx_bytes.to_vec());
        Ok(digest)
    }

    fn apply_transfer_m2_inner(
        &mut self,
        tx_bytes: &[u8],
        write_wal: bool,
    ) -> Result<[u8; 32], String> {
        let tx = ShieldedTransferM2::deserialize(tx_bytes)?;
        for (i, inp) in tx.inputs.iter().enumerate() {
            if inp.ring_indices.len() != self.decoy_ring_size {
                return Err(format!(
                    "input {} decoy ring size {} != pool decoy_ring_size {}",
                    i,
                    inp.ring_indices.len(),
                    self.decoy_ring_size
                ));
            }
            if self.nullifiers.contains(&inp.nullifier)
                || self.pending_nullifiers.contains(&inp.nullifier)
            {
                return Err(format!("input {} nullifier already spent or queued (double-spend rejected)", i));
            }
        }
        self.reject_exit_spent_ring_members(
            tx.inputs.iter().map(|i| i.ring_indices.as_slice()),
        )?;
        self.reject_vault_bound_btc_exits(&tx)?;
        let ring_pts = self.ring_points()?;
        verify_transfer_m2(&ring_pts, &self.pool_id, &self.allowed_assets, &tx)?;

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
            self.nullifiers.insert(inp.nullifier);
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
        let mut staged = Self {
            pool_id: self.pool_id,
            allowed_assets: self.allowed_assets.clone(),
            decoy_ring_size: self.decoy_ring_size,
            notes: self.notes.clone(),
            nullifiers: self.nullifiers.clone(),
            note_tree: self.note_tree.clone(),
            epoch: self.epoch,
            latest_checkpoint: None,
            wal_path: None,
            pending_epoch_txs: Vec::new(),
            pending_nullifiers: BTreeSet::new(),
            swaps: self.swaps.clone(),
            // Staged roots must commit the same bindings as the
            // live state or checkpoint verification would diverge.
            force_exit: self.force_exit.clone(),
        };
        for tx_bytes in &batch {
            staged.apply_transfer_m2_inner(tx_bytes, false)?;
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

        if let Some(ref path) = self.wal_path {
            append_wal_record(path, &epoch_rec)?;
        }

        self.notes = staged.notes;
        self.nullifiers = staged.nullifiers;
        self.note_tree = staged.note_tree;
        self.pending_epoch_txs.clear();
        self.pending_nullifiers.clear();
        self.epoch = next_epoch;
        self.latest_checkpoint = Some(cp.clone());
        Ok((cp, opreturn))
    }

    /// Verify and atomically lock a dual-branch [`ShieldedAdaptorLockM2`], immediately reserving
    /// all input nullifiers so Maker cannot front-run or double-spend while the counterparty leg locks.
    pub fn lock_adaptor_swap(&mut self, lock_bytes: &[u8]) -> Result<[u8; 32], String> {
        self.apply_swap_lock_inner(lock_bytes, true)
    }

    fn apply_swap_lock_inner(
        &mut self,
        lock_bytes: &[u8],
        write_wal: bool,
    ) -> Result<[u8; 32], String> {
        const MAX_POOL_SWAP_RECORDS: usize = 1024;

        let lock = ShieldedAdaptorLockM2::deserialize(lock_bytes)?;
        if self.swaps.contains_key(&lock.swap_id) {
            return Err("swap_id already exists".into());
        }
        let evict_key = if self.swaps.len() >= MAX_POOL_SWAP_RECORDS {
            // Deterministically select one settled swap record (preferring Refunded, then Claimed)
            // in canonical BTreeMap key order, but do NOT mutate `self.swaps` until all ZK checks
            // and WAL persistence succeed so invalid requests never mutate live `state_root()`.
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
            if self.nullifiers.contains(&inp.nullifier)
                || self.pending_nullifiers.contains(&inp.nullifier)
            {
                return Err(format!(
                    "swap input {} nullifier already spent or queued",
                    i
                ));
            }
        }
        self.reject_exit_spent_ring_members(
            lock.claim_tx_unsigned
                .inputs
                .iter()
                .chain(lock.refund_tx.inputs.iter())
                .map(|i| i.ring_indices.as_slice()),
        )?;
        let ring_pts = self.ring_points()?;
        let (claim_digest, refund_digest, claim_balance_pt) = verify_shielded_adaptor_lock(
            &ring_pts,
            &self.pool_id,
            &self.allowed_assets,
            self.decoy_ring_size,
            &lock,
        )?;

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
            self.nullifiers.insert(inp.nullifier);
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
        self.apply_swap_claim_inner(swap_id, completed_sig, true)
    }

    fn apply_swap_claim_inner(
        &mut self,
        swap_id: &[u8; 32],
        completed_sig: SchnorrProof,
        write_wal: bool,
    ) -> Result<[u8; 32], String> {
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
        // 530-F1 (same root cause): an exit imported after the
        // lock must still block settlement of the locked spend.
        self.reject_exit_spent_ring_members(
            rec.lock
                .claim_tx_unsigned
                .inputs
                .iter()
                .map(|i| i.ring_indices.as_slice()),
        )?;
        // Verify completed balance signature AND valid adaptor secret extraction against T_secp
        let _secret_check = extract_adaptor_balance_secret(
            &rec.lock.presig,
            &completed_sig,
            rec.claim_balance_pt,
            &rec.claim_digest,
            &rec.lock.t_secp,
        )?;
        let claim_digest = rec.claim_digest;
        let outputs = rec.lock.claim_tx_unsigned.outputs.clone();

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
        self.apply_swap_refund_inner(swap_id, true)
    }

    fn apply_swap_refund_inner(
        &mut self,
        swap_id: &[u8; 32],
        write_wal: bool,
    ) -> Result<[u8; 32], String> {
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
        // 530-F1 (same root cause): refund settlement spends the
        // same locked inputs, so an intervening exit blocks it too.
        self.reject_exit_spent_ring_members(
            rec.lock
                .refund_tx
                .inputs
                .iter()
                .map(|i| i.ring_indices.as_slice()),
        )?;
        let refund_digest = rec.refund_digest;
        let outputs = rec.lock.refund_tx.outputs.clone();

        if write_wal {
            if let Some(ref path) = self.wal_path {
                let mut wal_rec = [0u8; 33];
                wal_rec[0] = WAL_REC_SWAP_REFUND;
                wal_rec[1..33].copy_from_slice(swap_id);
                append_wal_record(path, &wal_rec)?;
            }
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

    /// Reconstruct pool state deterministically from a WAL file (truncating any torn crash tail).
    pub fn replay_from_wal(
        pool_id: [u8; 32],
        allowed_assets: Vec<u32>,
        decoy_ring_size: usize,
        wal_path: &Path,
    ) -> Result<(Self, usize), String> {
        Self::replay_from_wal_with_force_exit(
            pool_id,
            allowed_assets,
            decoy_ring_size,
            wal_path,
            None,
        )
    }

    /// WAL replay with the #306 vault path configured. A WAL
    /// containing vault records replayed without the matching
    /// config fails closed, so bindings can never silently vanish
    /// across a restart.
    pub fn replay_from_wal_with_force_exit(
        pool_id: [u8; 32],
        allowed_assets: Vec<u32>,
        decoy_ring_size: usize,
        wal_path: &Path,
        force_exit: Option<ForceExitConfig>,
    ) -> Result<(Self, usize), String> {
        let (records, torn_bytes) = recover_wal_truncate(wal_path)?;
        let mut state = Self::new(
            pool_id,
            allowed_assets,
            decoy_ring_size,
            Some(wal_path.to_path_buf()),
        )?;
        if let Some(cfg) = force_exit {
            state.enable_force_exit(cfg);
        }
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
                    state.apply_transfer_m2_inner(&rec[1..], false)?;
                }
                WAL_REC_SWAP_LOCK => {
                    state.apply_swap_lock_inner(&rec[1..], false)?;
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
                    state.apply_swap_claim_inner(&swap_id, SchnorrProof { r_point, s }, false)?;
                }
                WAL_REC_SWAP_REFUND => {
                    if rec.len() != 1 + 32 {
                        return Err("WAL swap refund length mismatch".to_string());
                    }
                    let swap_id: [u8; 32] = rec[1..33].try_into().unwrap();
                    state.apply_swap_refund_inner(&swap_id, false)?;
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
                        state.apply_transfer_m2_inner(tx_bytes, false)?;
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
                WAL_REC_PEGIN_VAULT => {
                    if state.force_exit.is_none() {
                        return Err(
                            "WAL contains force-exit vault records but no operator set is configured (fail closed)"
                                .to_string(),
                        );
                    }
                    if rec.len()
                        < 1 + 33 + 33 + 4 + crate::exit_wiring::VAULT_CLAIM_WAL_LEN_V1
                    {
                        return Err("truncated WAL pegin-vault record".to_string());
                    }
                    let commitment: [u8; 33] = rec[1..34].try_into().unwrap();
                    let note_pk: [u8; 33] = rec[34..67].try_into().unwrap();
                    let ev_len = u32::from_be_bytes(rec[67..71].try_into().unwrap()) as usize;
                    // v1 (pre-RT-03) and v2 claim codecs both replay.
                    if rec.len() != 71 + ev_len + crate::exit_wiring::VAULT_CLAIM_WAL_LEN
                        && rec.len() != 71 + ev_len + crate::exit_wiring::VAULT_CLAIM_WAL_LEN_V1
                    {
                        return Err("WAL pegin-vault length mismatch".to_string());
                    }
                    let envelope = rec[71..71 + ev_len].to_vec();
                    let claim = VaultBindingClaim::decode_wal(&rec[71 + ev_len..])
                        .ok_or_else(|| "WAL pegin-vault claim undecodable".to_string())?;
                    state.apply_pegin_vault_inner(commitment, note_pk, envelope, &claim, false)?;
                }
                WAL_REC_EXIT_IMPORT => {
                    if state.force_exit.is_none() {
                        return Err(
                            "WAL contains force-exit import records but no operator set is configured (fail closed)"
                                .to_string(),
                        );
                    }
                    if rec.len() != 1 + 32 + 4 + 32 {
                        return Err("WAL exit-import length mismatch".to_string());
                    }
                    let mut tx_hash = [0u8; 32];
                    tx_hash.copy_from_slice(&rec[1..33]);
                    let vout = u32::from_be_bytes(rec[33..37].try_into().unwrap());
                    let mut payload = Vec::with_capacity(36);
                    payload.extend_from_slice(crate::force_exit::EXIT_MARKER);
                    payload.extend_from_slice(&rec[37..69]);
                    let evidence = ConfirmedExitEvidence::from_l1_observation(
                        crate::force_exit::Outpoint { tx_hash, vout },
                        payload,
                    )
                    .map_err(|e| format!("WAL exit-import evidence invalid: {e}"))?;
                    state.apply_exit_import_inner(&evidence, false)?;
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
            r#"{{"pool_id":"{}","epoch":{},"note_count":{},"nullifier_count":{},"decoy_ring_size":{},"pending_epoch_txs":{},"min_batch_size":{},"flush_interval_secs":{},"batch_only":{},"response_pad_ms":{},"admin_pad_ms":{},"response_tick_ms":{},"allowed_assets":[{}],"state_root":"{}"}}"#,
            hex::encode(&st.pool_id),
            st.epoch,
            st.notes.len(),
            st.nullifiers.len(),
            st.decoy_ring_size,
            st.pending_epoch_txs.len(),
            policy.min_batch_size,
            policy.flush_interval_secs,
            policy.batch_only,
            timing.transfer_pad_ms,
            timing.admin_pad_ms,
            timing.tick_ms,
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
            .nullifiers
            .iter()
            .map(|nf| format!(r#""{}""#, hex::encode(nf)))
            .collect();
        let resp = format!(
            r#"{{"notes":[{}],"nullifiers":[{}],"total_notes":{},"next_since":{}}}"#,
            items.join(","),
            nfs.join(","),
            total,
            total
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
        let (status, resp) = process_swap_lock(&body, state);
        transfer_pacer.wait_from(started_at);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/swap/claim ") {
        let (status, resp) = process_swap_claim(&body, state);
        transfer_pacer.wait_from(started_at);
        write_json(stream, status, &resp);
        return;
    }

    if req_line.starts_with("POST /v2/swap/refund ") {
        let (status, resp) = process_swap_refund(&body, state);
        transfer_pacer.wait_from(started_at);
        write_json(stream, status, &resp);
        return;
    }

    // #306 force-exit routes. Parked by default: with no operator
    // set configured these paths fall through to the ordinary
    // not-found response, byte-for-byte.
    let is_force_exit_route = req_line.starts_with("POST /v2/pegin-vault ")
        || req_line.starts_with("POST /v2/force-exit/import-exit ")
        || req_line.starts_with("GET /v2/force-exit/status ")
        || req_line.starts_with("GET /v2/force-exit/binding")
            && (req_line.starts_with("GET /v2/force-exit/binding ")
                || req_line.starts_with("GET /v2/force-exit/binding?"));
    if is_force_exit_route {
        let enabled = match state.lock() {
            Ok(st) => st.force_exit_enabled(),
            Err(_) => {
                write_json(stream, "500 Internal Server Error", POISONED_STATE_JSON);
                return;
            }
        };
        if enabled {
            if req_line.starts_with("POST /v2/pegin-vault ") {
                let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
                    admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
                    write_pool_503(stream);
                    return;
                };
                let (status, resp) = process_pegin_vault(&headers, &body, state, admin_secret);
                admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
                write_json(stream, status, &resp);
                return;
            }
            if req_line.starts_with("POST /v2/force-exit/import-exit ") {
                let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
                    admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
                    write_pool_503(stream);
                    return;
                };
                let (status, resp) =
                    process_force_exit_import(&headers, &body, state, admin_secret);
                admin_pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
                write_json(stream, status, &resp);
                return;
            }
            if req_line.starts_with("GET /v2/force-exit/status ") {
                let (status, resp) = process_force_exit_status(state);
                write_json(stream, status, &resp);
                return;
            }
            // GET /v2/force-exit/binding?commitment=<66hex>
            let target = req_line.split_whitespace().nth(1).unwrap_or("");
            let (status, resp) = process_force_exit_binding(target, state);
            write_json(stream, status, &resp);
            return;
        }
    }

    if req_line.starts_with("GET /v2/swap/") {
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
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
    match st.lock_adaptor_swap(&lock_bytes) {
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
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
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
    let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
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
    let st = state.lock().unwrap_or_else(|e| e.into_inner());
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

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let idx = json.find(&needle)? + needle.len();
    let rest = json[idx..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

fn claim_from_json(body: &str) -> Result<VaultBindingClaim, String> {
    let fixed = |key: &str, len: usize| -> Result<Vec<u8>, String> {
        let v = hex::decode(
            &extract_json_str(body, key).ok_or_else(|| format!("missing {key}"))?,
        )
        .map_err(|_| format!("invalid {key} hex"))?;
        if v.len() != len {
            return Err(format!("{key} must be {len} bytes"));
        }
        Ok(v)
    };
    let holder: [u8; 33] = fixed("holder_pubkey", 33)?.try_into().unwrap();
    let mut ops = [[0u8; 33]; 3];
    for (i, slot) in ops.iter_mut().enumerate() {
        *slot = fixed(&format!("operator_pubkey_{i}"), 33)?.try_into().unwrap();
    }
    let mut preimage_hash = [0u8; 32];
    preimage_hash.copy_from_slice(&fixed("exit_preimage_hash", 32)?);
    let denom = extract_json_u64(body, "denomination_sats")
        .ok_or_else(|| "missing denomination_sats".to_string())?;
    let funding = extract_json_u64(body, "funding_height")
        .ok_or_else(|| "missing funding_height".to_string())?;
    let vout = extract_json_u64(body, "vault_vout")
        .ok_or_else(|| "missing vault_vout".to_string())?;
    let txid = extract_json_str(body, "vault_txid")
        .ok_or_else(|| "missing vault_txid".to_string())?;
    let outpoint = crate::exit_l1::outpoint_from_display_txid(
        &txid,
        u32::try_from(vout).map_err(|_| "vault_vout out of range".to_string())?,
    )
    .map_err(|e| format!("vault_txid invalid: {e}"))?;
    // RT-03: ladder position travels with the claim. Absent means
    // a pre-RT-03 bridge, which only ever minted fresh vaults.
    let rebind_count = match extract_json_u64(body, "rebind_count") {
        Some(v) => u32::try_from(v).map_err(|_| "rebind_count out of range".to_string())?,
        None => 0,
    };
    Ok(VaultBindingClaim {
        denomination_sats: denom,
        funding_height: u32::try_from(funding)
            .map_err(|_| "funding_height out of range".to_string())?,
        holder_pubkey: holder,
        operator_pubkeys: ops,
        exit_preimage_hash: preimage_hash,
        vault_outpoint: outpoint,
        rebind_count,
    })
}

/// `POST /v2/pegin-vault` — atomic note mint + vault binding.
/// Refused outright when force-exit is parked (route 404s before
/// reaching here); refused without minting when the claim cannot
/// produce a valid exit package.
fn process_pegin_vault(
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
    let claim = match claim_from_json(body) {
        Ok(c) => c,
        Err(e) => {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
            )
        }
    };
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    match st.peg_in_with_vault(
        c_v.try_into().unwrap(),
        p_v.try_into().unwrap(),
        ev_v,
        &claim,
    ) {
        Ok((note_idx, binding_idx)) => {
            let root = st
                .force_exit
                .as_ref()
                .map(|fe| hex::encode(&fe.registry.root()))
                .unwrap_or_default();
            let resp = format!(
                r#"{{"ok":true,"note_index":{},"binding_index":{},"binding_root":"{}","state_root":"{}"}}"#,
                note_idx,
                binding_idx,
                root,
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

/// `POST /v2/force-exit/import-exit` — record a confirmed L1
/// exit. The disciplined evidence producer is `exit_l1`'s block
/// scanner at the bridge; the pool here only runs the
/// registry-verified import, which sources the note from the
/// binding and refuses anything else.
fn process_force_exit_import(
    headers: &str,
    body: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
    admin_secret: &SecretBytes<32>,
) -> (&'static str, String) {
    if !check_bearer(headers, admin_secret) {
        return ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string());
    }
    let (Some(txid), Some(vout), Some(nf_hex)) = (
        extract_json_str(body, "vault_txid"),
        extract_json_u64(body, "vault_vout"),
        extract_json_str(body, "nullifier"),
    ) else {
        return ("400 Bad Request", r#"{"error":"missing evidence fields"}"#.to_string());
    };
    let Ok(nf_v) = hex::decode(&nf_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid nullifier hex"}"#.to_string());
    };
    if nf_v.len() != 32 {
        return ("400 Bad Request", r#"{"error":"nullifier must be 32 bytes"}"#.to_string());
    }
    let vout32 = match u32::try_from(vout) {
        Ok(v) => v,
        Err(_) => return ("400 Bad Request", r#"{"error":"vault_vout out of range"}"#.to_string()),
    };
    let outpoint = match crate::exit_l1::outpoint_from_display_txid(&txid, vout32) {
        Ok(o) => o,
        Err(e) => {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"vault_txid invalid: {}"}}"#, json_escape_err(&e.to_string())),
            )
        }
    };
    let mut payload = Vec::with_capacity(36);
    payload.extend_from_slice(crate::force_exit::EXIT_MARKER);
    payload.extend_from_slice(&nf_v);
    let evidence = match ConfirmedExitEvidence::from_l1_observation(outpoint, payload) {
        Ok(ev) => ev,
        Err(e) => {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"evidence invalid: {e}"}}"#),
            )
        }
    };
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    match st.import_confirmed_exit(&evidence) {
        Ok(spent) => {
            let bound = st
                .force_exit
                .as_ref()
                .and_then(|fe| fe.registry.bound_note_for_vault(&outpoint))
                .map(|n| hex::encode(&n))
                .unwrap_or_default();
            (
                "200 OK",
                format!(
                    r#"{{"ok":true,"note_spent":{},"note_commitment":"{}","state_root":"{}"}}"#,
                    spent,
                    bound,
                    hex::encode(&st.state_root())
                ),
            )
        }
        Err(e) => (
            "400 Bad Request",
            format!(r#"{{"error":"{}"}}"#, json_escape_err(&e)),
        ),
    }
}

fn process_force_exit_status(
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let Ok(st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    let Some(fe) = &st.force_exit else {
        return ("404 Not Found", r#"{"error":"not found"}"#.to_string());
    };
    let ops: Vec<String> = fe
        .config
        .operator_pubkeys
        .iter()
        .map(|k| format!(r#""{}""#, hex::encode(k)))
        .collect();
    (
        "200 OK",
        format!(
            r#"{{"enabled":true,"network_tag":{},"operator_pubkeys":[{}],"binding_count":{},"binding_root":"{}","spent_exit_count":{}}}"#,
            fe.config.network_tag,
            ops.join(","),
            fe.registry.leaf_count(),
            hex::encode(&fe.registry.root()),
            fe.ledger.spent_nullifiers().len()
        ),
    )
}

fn process_force_exit_binding(
    target: &str,
    state: &Arc<Mutex<ShieldedPoolState>>,
) -> (&'static str, String) {
    let Some(query) = target.strip_prefix("/v2/force-exit/binding?") else {
        return (
            "400 Bad Request",
            r#"{"error":"expected ?commitment=<66hex>"}"#.to_string(),
        );
    };
    let Some(c_hex) = query.strip_prefix("commitment=") else {
        return (
            "400 Bad Request",
            r#"{"error":"expected ?commitment=<66hex>"}"#.to_string(),
        );
    };
    let Ok(c_v) = hex::decode(c_hex) else {
        return ("400 Bad Request", r#"{"error":"invalid commitment hex"}"#.to_string());
    };
    if c_v.len() != 33 {
        return ("400 Bad Request", r#"{"error":"commitment must be 33 bytes"}"#.to_string());
    }
    let commitment: [u8; 33] = c_v.try_into().unwrap();
    let Ok(st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    let Some(fe) = &st.force_exit else {
        return ("404 Not Found", r#"{"error":"not found"}"#.to_string());
    };
    let Some(idx) = fe.registry.binding_index_for_note(&commitment) else {
        return ("404 Not Found", r#"{"error":"no binding for note"}"#.to_string());
    };
    let Some(proof) = fe.registry.prove(idx) else {
        return ("404 Not Found", r#"{"error":"no binding for note"}"#.to_string());
    };
    let vault = fe.registry.bound_vault_for_note(&commitment);
    let (vault_txid, vault_vout) = match vault {
        Some(op) => (crate::exit_l1::display_hex(&op.tx_hash), op.vout),
        None => (String::new(), 0),
    };
    let siblings: Vec<String> = proof
        .siblings
        .iter()
        .map(|s| format!(r#""{}""#, hex::encode(s)))
        .collect();
    (
        "200 OK",
        format!(
            r#"{{"binding_index":{},"binding_root":"{}","vault_txid":"{}","vault_vout":{},"note_exit_spent":{},"siblings":[{}]}}"#,
            idx,
            hex::encode(&fe.registry.root()),
            vault_txid,
            vault_vout,
            fe.ledger.is_note_spent(&commitment),
            siblings.join(",")
        ),
    )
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
    let (pool_id, allowed_assets, ring_pts) = {
        let Ok(st) = state.lock() else {
            return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
        };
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
            if st.nullifiers.contains(&inp.nullifier) {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"input {} nullifier already spent (double-spend rejected)"}}"#, i),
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

    // Re-acquire lock briefly to atomically re-check nullifiers (TOCTOU guard) and commit WAL/state.
    let Ok(mut st) = state.lock() else {
        return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
    };
    for (i, inp) in tx.inputs.iter().enumerate() {
        if st.nullifiers.contains(&inp.nullifier) {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"input {} nullifier already spent (double-spend rejected)"}}"#, i),
            );
        }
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
        st.nullifiers.insert(inp.nullifier);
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
    // Verify heavy M2 proofs OUTSIDE `state.lock()`, then re-check nullifiers atomically on commit.
    let tx = match ShieldedTransferM2::deserialize(&tx_bytes) {
        Ok(t) => t,
        Err(e) => return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#)),
    };
    let (pool_id, allowed_assets, ring_pts) = {
        let Ok(st) = state.lock() else {
            return ("500 Internal Server Error", POISONED_STATE_JSON.to_string());
        };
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
            if st.nullifiers.contains(&inp.nullifier)
                || st.pending_nullifiers.contains(&inp.nullifier)
            {
                return (
                    "400 Bad Request",
                    format!(r#"{{"error":"input {} nullifier already spent or queued"}}"#, i),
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
    for (i, inp) in tx.inputs.iter().enumerate() {
        if st.nullifiers.contains(&inp.nullifier)
            || st.pending_nullifiers.contains(&inp.nullifier)
        {
            return (
                "400 Bad Request",
                format!(r#"{{"error":"input {} nullifier already spent or queued"}}"#, i),
            );
        }
    }
    for inp in &tx.inputs {
        st.pending_nullifiers.insert(inp.nullifier);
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
