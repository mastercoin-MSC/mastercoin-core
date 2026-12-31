//! Slice C daemon wiring layer (LEDGER rescope, 29 Dec 2026).
//!
//! This module is the daemon-facing shell around the frozen core in
//! `state.rs`. It does not add a second mutation path: every state
//! change still goes through `LedgerState::apply_transition` with its
//! single WAL append. What lives here is everything the daemon needs
//! around that boundary:
//!
//! * activation gating (`LedgerActivation`) — inert on mainnet behind
//!   `NEVER_ACTIVATED_BLOCK`, exercisable on signet/regtest;
//! * crash-safe WAL handling (`FileWalSink`, `recover_wal_bytes`):
//!   appends are sequential and fsync'd, so a kill mid-write can only
//!   tear the tail; recovery replays to the last committed record and
//!   reports the discarded byte count. The core `replay*` API still
//!   refuses a torn WAL outright (spec I11) — recovery is the daemon's
//!   explicit, audited decision, never a silent partial serve;
//! * the pinned L1 epoch-anchor carrier (merged-root form, exact
//!   vsize fixed in code and spec — no floating size);
//! * anchor observation with the FP-4 tie-break (first-valid by
//!   `(block_height, tx_index)`) and pre-confirmation RBF/reorg
//!   handling: ledger state derives only from confirmed anchors;
//! * anyone-can-relay envelopes: a holder's signed payload is
//!   content-addressed and fee attachment (ANYONECANPAY / P2A) is
//!   verified to leave those signed bytes untouched;
//! * read-only queries (`balance_of`, `nonce_of`, `state_commitment`,
//!   `current_epoch`) for the FFI/RPC surface.

use crate::commitment::Sha256;
use crate::error::LedgerError;
use crate::state::LedgerState;
use crate::types::{
    AccountId, AssetId, DepositVerifier, EpochId, L1ExitVerifier, LedgerNetwork, SignatureVerifier,
    SignedTransfer, Transition, TransitionReceipt, WalSink,
};
use crate::wal::WalRecord;
use crate::NEVER_ACTIVATED_BLOCK;
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

fn sha256_parts(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize()
}

/// Daemon-layer refusals. Core refusals keep their frozen
/// `LedgerError` variants (spec §9 is not amended by Slice C).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DaemonError {
    /// The ledger is not activated on this network at this height.
    NotActivated { network: LedgerNetwork, height: i64 },
    /// An epoch anchor was submitted before L1 confirmation; state
    /// derives only from confirmed anchors.
    AnchorNotConfirmed,
    /// A confirmed anchor lost the FP-4 race to an earlier
    /// `(block_height, tx_index)` anchor for the same epoch.
    AnchorNotWinner,
    /// RBF/reorg handling was requested for a txid the tracker does
    /// not know, or for a confirmed anchor via the mempool path.
    UnknownAnchorTx,
    /// Fee attachment tried to spend the holder's own prevout or to
    /// change the signed payload (FP-1 / malleation).
    FeeAttachmentInvalid,
    /// Relay envelope does not use ANYONECANPAY, so a third party
    /// cannot attach fees without invalidating the holder signature.
    MissingAnyoneCanPay,
    Core(LedgerError),
    Io,
    /// The anchor carrier template no longer measures in the
    /// pinned vbyte set (NB-4: distinct from a state mismatch).
    CarrierVsizeDrift { vbytes: u64 },
}

impl From<LedgerError> for DaemonError {
    fn from(e: LedgerError) -> Self {
        DaemonError::Core(e)
    }
}

impl std::fmt::Display for DaemonError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DaemonError {}

// ------------------------------------------------------------------
// Activation gating (deliverable 5: INERT on mainnet)
// ------------------------------------------------------------------

/// Per-network activation height for the ledger. Mainnet (and
/// testnet) sit at `NEVER_ACTIVATED_BLOCK` (`i32::MAX`), so no
/// reachable height activates them and mainnet behaviour stays
/// byte-identical to the pre-Slice-C daemon. Signet and regtest
/// activate at height 0 so the full path is exercisable there.
/// Raising mainnet is a separate, maintainer-only change
/// (AGENTS.md ground rule 1); this struct only *reads* the height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LedgerActivation {
    pub network: LedgerNetwork,
    pub activation_block: i32,
}

impl LedgerActivation {
    pub fn for_network(network: LedgerNetwork) -> Self {
        let activation_block = match network {
            LedgerNetwork::Signet | LedgerNetwork::Regtest => 0,
            LedgerNetwork::Mainnet | LedgerNetwork::Testnet => NEVER_ACTIVATED_BLOCK,
        };
        LedgerActivation { network, activation_block }
    }

    /// Test/operator override; production callers use `for_network`.
    pub fn with_height(network: LedgerNetwork, activation_block: i32) -> Self {
        let activation_block = if network == LedgerNetwork::Mainnet { NEVER_ACTIVATED_BLOCK } else { activation_block };
        LedgerActivation { network, activation_block }
    }

    pub fn is_active(&self, height: i64) -> bool {
        self.activation_block != NEVER_ACTIVATED_BLOCK
            && height >= i64::from(self.activation_block)
    }

    pub fn require_active(&self, height: i64) -> Result<(), DaemonError> {
        if self.is_active(height) {
            Ok(())
        } else {
            Err(DaemonError::NotActivated { network: self.network, height })
        }
    }
}

// ------------------------------------------------------------------
// Crash-safe WAL (deliverable 1)
// ------------------------------------------------------------------

/// Outcome of crash-safe recovery over raw WAL bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalRecovery {
    /// Byte length of the committed prefix (whole records only).
    pub committed_len: usize,
    /// Bytes past `committed_len` — the torn tail of a kill
    /// mid-append. Zero on a clean shutdown.
    pub discarded_bytes: usize,
    pub records: u64,
}

/// Scan `bytes` record by record and return the committed prefix.
///
/// Red-team B-1 (f174c8f10b): the previous scan trusted the
/// unauthenticated `len` header and treated any final-record decode
/// failure as a torn tail, so 1-bit corruption permanently erased
/// committed transfers/exits via `set_len`. The rules now are:
///
/// * a **complete** frame (`offset + 4 + len + 4 <= bytes.len()`)
///   that fails tag/checksum/payload validation is corruption of a
///   committed record — fail closed, never truncate (this covers
///   final-record bit-rot on a cleanly closed WAL and any complete
///   unknown-tag record, `0xFF` included, per spec I10);
/// * an **incomplete** final frame (or an all-zero preallocation
///   tail) is the only automatic torn-tail case — *unless* a valid
///   record chain exists later in the file (`has_valid_suffix`),
///   which proves committed records sit after the bad offset
///   (mid-file `len`-header corruption) and also fails closed;
/// * `FileWalSink` additionally persists an fsync'd checkpoint
///   length (see below), which is authoritative on the file path:
///   a corrupted committed prefix fails closed there even when a
///   bytes-only scan could not distinguish bit-rot from a tear.
pub fn recover_wal_bytes(bytes: &[u8]) -> Result<WalRecovery, LedgerError> {
    fn record_total(b: &[u8], off: usize) -> Option<usize> {
        if b.len().saturating_sub(off) < 4 { return None; }
        let len = u32::from_be_bytes([b[off], b[off+1], b[off+2], b[off+3]]) as usize;
        if len == 0 { return None; }
        4usize.checked_add(len).and_then(|n| n.checked_add(4))
    }
    // True iff some start in `(off, off + SCAN]` decodes as a chain
    // of whole valid records ending exactly at EOF: proof that
    // committed bytes exist after `off`, so discarding from `off`
    // would erase them.
    fn has_valid_suffix(b: &[u8], off: usize) -> bool {
        const SCAN: usize = 1 << 20;
        let end = (off + SCAN).min(b.len());
        'candidate: for start in (off + 1)..end {
            let mut p = start;
            let mut n = 0u32;
            while p < b.len() {
                match WalRecord::decode(&b[p..]) {
                    Ok((_, used)) if used > 0 => { p += used; n += 1; }
                    _ => continue 'candidate,
                }
            }
            if n > 0 && p == b.len() { return true; }
        }
        false
    }
    let mut offset = 0usize;
    let mut records = 0u64;
    while offset < bytes.len() {
        if bytes[offset..].iter().all(|&x| x == 0) { break; }
        match WalRecord::decode(&bytes[offset..]) {
            Ok((_, used)) if used > 0 => { offset += used; records += 1; }
            Ok(_) => break,
            Err(e) => {
                let complete = matches!(record_total(bytes, offset), Some(tot) if offset + tot <= bytes.len());
                if complete {
                    // Corruption of a whole committed frame (incl.
                    // unknown tags incl. 0xFF per I10): fail closed.
                    return Err(e);
                }
                // Incomplete frame: a torn final append — unless
                // valid committed records follow it.
                if has_valid_suffix(bytes, offset) {
                    return Err(LedgerError::WalTruncated);
                }
                break;
            }
        }
    }
    Ok(WalRecovery { committed_len: offset, discarded_bytes: bytes.len() - offset, records })
}

/// Replay only the committed prefix of a possibly torn WAL.
pub fn replay_crash_safe(
    bytes: &[u8],
    network: LedgerNetwork,
) -> Result<(LedgerState, WalRecovery), LedgerError> {
    let recovery = recover_wal_bytes(bytes)?;
    let state = LedgerState::replay_for_network(&bytes[..recovery.committed_len], network)?;
    Ok((state, recovery))
}

/// Crash-safe replay for WALs containing private-transfer records
/// (NB-1): same committed-prefix discipline, with the verifier the
/// note-tree rebuild needs.
pub fn replay_crash_safe_with_private(
    bytes: &[u8],
    network: LedgerNetwork,
    private: &dyn crate::types::PrivateProofVerifier,
) -> Result<(LedgerState, WalRecovery), LedgerError> {
    let recovery = recover_wal_bytes(bytes)?;
    let state = LedgerState::replay_for_network_with_private(&bytes[..recovery.committed_len], network, private)?;
    Ok((state, recovery))
}

/// Append-only file WAL. Each record is written and `sync_all`'d
/// before `apply_transition` mutates in-memory state, so anything
/// the daemon acknowledged survives a kill, and anything it did not
/// acknowledge is at most a torn tail (see `recover_wal_bytes`).
pub struct FileWalSink {
    path: PathBuf,
    file: File,
    ckpt_file: Option<File>,
    pub bytes_written: u64,
    poisoned: bool,
}

/// Checkpoint sidecar (`<wal>.ckpt`): the fsync'd committed length.
/// Format `b"MCLWCK1\0" || len(u64 BE) || SHA256(magic || len)`.
/// A torn/invalid checkpoint is treated as absent (strict bytes
/// recovery then applies); a *valid* checkpoint is authoritative:
/// the checkpointed prefix must decode cleanly end-to-end or
/// recovery fails closed without truncating anything.
const WAL_CKPT_MAGIC: &[u8; 8] = b"MCLWCK1\0";
fn wal_ckpt_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(".ckpt");
    PathBuf::from(s)
}
fn wal_ckpt_encode(len: u64) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..8].copy_from_slice(WAL_CKPT_MAGIC);
    out[8..16].copy_from_slice(&len.to_be_bytes());
    let tag = sha256_parts(&[WAL_CKPT_MAGIC, &len.to_be_bytes()]);
    out[16..48].copy_from_slice(&tag);
    out
}
fn wal_ckpt_decode(bytes: &[u8]) -> Option<u64> {
    if bytes.len() != 48 || &bytes[..8] != WAL_CKPT_MAGIC { return None; }
    let len = u64::from_be_bytes(bytes[8..16].try_into().ok()?);
    let tag = sha256_parts(&[WAL_CKPT_MAGIC, &len.to_be_bytes()]);
    if tag[..] != bytes[16..48] { return None; }
    Some(len)
}
fn wal_ckpt_write(file: &mut File, len: u64) -> io::Result<()> {
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&wal_ckpt_encode(len))?;
    file.set_len(48)?;
    file.sync_all()
}

impl FileWalSink {
    /// Open (creating if needed) and recover: a torn tail left by a
    /// kill mid-write is truncated back to the last committed
    /// record before any new append, and the recovered state plus
    /// the recovery report are returned alongside the sink.
    /// Returns `(sink, state, recovery, committed_bytes)`; the
    /// committed bytes let callers rehydrate daemon-side trackers
    /// without a second file read (NB-2).
    pub fn open_and_recover(
        path: &Path,
        network: LedgerNetwork,
    ) -> Result<(FileWalSink, LedgerState, WalRecovery, Vec<u8>), DaemonError> {
        // Read with a short-lived handle first: an append-mode
        // handle cannot be truncated in place on Windows, and
        // recovery must be free to shrink a torn file.
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(_) => return Err(DaemonError::Io),
        };
        let ckpt = std::fs::read(wal_ckpt_path(path)).ok().and_then(|b| wal_ckpt_decode(&b));
        let recovery = match ckpt {
            Some(ckpt_len) => {
                let ckpt_len = usize::try_from(ckpt_len).map_err(|_| DaemonError::Io)?;
                if ckpt_len > bytes.len() {
                    // Checkpointed bytes are missing: fail closed,
                    // truncate nothing.
                    return Err(DaemonError::Core(LedgerError::WalTruncated));
                }
                // Authoritative prefix must decode cleanly to
                // exactly the checkpoint; any corruption inside it
                // fails closed (B-1) with the file left untouched.
                let prefix = recover_wal_bytes(&bytes[..ckpt_len])?;
                if prefix.committed_len != ckpt_len || prefix.discarded_bytes != 0 {
                    return Err(DaemonError::Core(LedgerError::WalChecksumMismatch));
                }
                WalRecovery { committed_len: ckpt_len, discarded_bytes: bytes.len() - ckpt_len, records: prefix.records }
            }
            None => recover_wal_bytes(&bytes)?,
        };
        // Replay BEFORE truncating: corruption fails closed above
        // and never reaches set_len.
        let state = LedgerState::replay_for_network(&bytes[..recovery.committed_len], network)?;
        let committed_bytes = bytes[..recovery.committed_len].to_vec();
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .open(path)
            .map_err(|_| DaemonError::Io)?;
        if recovery.discarded_bytes > 0 {
            file.set_len(recovery.committed_len as u64)
                .map_err(|_| DaemonError::Io)?;
            file.sync_all().map_err(|_| DaemonError::Io)?;
        }
        file.seek(SeekFrom::End(0)).map_err(|_| DaemonError::Io)?;
        // (Re)write the checkpoint for the recovered length so a
        // legacy pre-checkpoint WAL gains one at first open.
        let mut ckpt_file = OpenOptions::new()
            .write(true)
            .create(true)
            .open(wal_ckpt_path(path))
            .map_err(|_| DaemonError::Io)?;
        wal_ckpt_write(&mut ckpt_file, recovery.committed_len as u64).map_err(|_| DaemonError::Io)?;
        let sink = FileWalSink {
            path: path.to_path_buf(),
            file,
            ckpt_file: Some(ckpt_file),
            bytes_written: recovery.committed_len as u64,
            poisoned: false,
        };
        Ok((sink, state, recovery, committed_bytes))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl WalSink for FileWalSink {
    fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
        if self.poisoned { return Err(LedgerError::WalSinkFailed); }
        let encoded = record.encode()?;
        // Record fsync first, then checkpoint fsync; the append is
        // acknowledged only after both, so the checkpoint never
        // claims bytes that are not durable in the WAL itself.
        let new_len = self.bytes_written + encoded.len() as u64;
        let attempt = self.file.write_all(&encoded).and_then(|_| self.file.sync_all()).and_then(|_| match &mut self.ckpt_file { Some(f) => wal_ckpt_write(f, new_len), None => Ok(()) });
        if attempt.is_err() {
            let old_len = self.bytes_written;
            let restored = self.file.set_len(old_len).and_then(|_| self.file.seek(SeekFrom::Start(old_len))).and_then(|_| self.file.sync_all()).and_then(|_| match &mut self.ckpt_file { Some(f) => wal_ckpt_write(f, old_len), None => Ok(()) });
            if restored.is_err() { self.poisoned = true; }
            return Err(LedgerError::WalSinkFailed);
        }
        self.bytes_written += encoded.len() as u64;
        Ok(())
    }
}

/// In-memory WAL bytes sink (tests, FFI snapshot/restore).
#[derive(Clone, Default)]
pub struct VecWalSink {
    pub bytes: Vec<u8>,
}

impl WalSink for VecWalSink {
    fn append(&mut self, record: &WalRecord) -> Result<(), LedgerError> {
        self.bytes.extend_from_slice(&record.encode()?);
        Ok(())
    }
}

// ------------------------------------------------------------------
// Pinned epoch-anchor carrier (deliverable 2, merged-root form)
// ------------------------------------------------------------------

/// Anchor payload magic: Mastercoin Ledger Anchor.
pub const ANCHOR_MAGIC: &[u8; 4] = b"MCLA";
/// `magic(4) || epoch(u64 BE) || merged_root(32)` — fixed width, so
/// the carrier size cannot float with the epoch or the roots.
pub const ANCHOR_PAYLOAD_LEN: usize = 44;

/// The ONE pinned carrier size (merged-root form), inside the
/// 168–201 vB band fixed by the job. No code path may emit a
/// carrier of any other size; `anchor_carrier_vbytes` recomputes it
/// from the template below and a unit test pins equality.
///
/// Template: 1× P2WPKH input (ANYONECANPAY-able fee input may be
/// attached by a relayer *instead*, never in addition, so the input
/// count stays 1 in the pinned form), outputs =
/// OP_RETURN anchor payload + P2WPKH change + a **funded** P2WPKH
/// CPFP output (`ANCHOR_CPFP_VALUE_SATS`).
///
/// Red-team B-5: the previous third output was a zero-value
/// BIP-433 P2A script, which `mastercoind` (Bitcoin Core 24.1 base,
/// no BIP-431/433 policy) hard-rejects as dust and whose spend is
/// discouraged-upgradable — unrelayable on signet/regtest. A
/// standard funded P2WPKH output relays today. ECDSA DER sig items
/// are 70–72 bytes, so an honest carrier measures 195 or 196 vB;
/// the pinned set is exactly that pair and the pinned constant is
/// its maximum (the fee-estimation value).
pub const ANCHOR_CPFP_VALUE_SATS: u64 = 330;
pub const ANCHOR_CARRIER_PINNED_VBYTES: u64 = 196;
pub const ANCHOR_CARRIER_VBYTES_ALLOWED: [u64; 2] = [195, 196];
pub fn is_pinned_carrier_vbytes(vbytes: u64) -> bool {
    ANCHOR_CARRIER_VBYTES_ALLOWED.contains(&vbytes)
}

/// Merged root committing both halves of an epoch in one hash:
/// `SHA256("MCLA" || state_commitment || payload_commitment)`.
pub fn merged_anchor_root(state_commitment: &[u8; 32], payload_commitment: &[u8; 32]) -> [u8; 32] {
    sha256_parts(&[ANCHOR_MAGIC, state_commitment, payload_commitment])
}

/// Fixed-width OP_RETURN payload for the epoch anchor.
pub fn anchor_payload(epoch: EpochId, merged_root: &[u8; 32]) -> [u8; ANCHOR_PAYLOAD_LEN] {
    let mut out = [0u8; ANCHOR_PAYLOAD_LEN];
    out[..4].copy_from_slice(ANCHOR_MAGIC);
    out[4..12].copy_from_slice(&epoch.to_be_bytes());
    out[12..].copy_from_slice(merged_root);
    out
}

/// Parse an anchor payload; `None` on wrong length or magic.
pub fn parse_anchor_payload(bytes: &[u8]) -> Option<(EpochId, [u8; 32])> {
    if bytes.len() != ANCHOR_PAYLOAD_LEN || &bytes[..4] != ANCHOR_MAGIC {
        return None;
    }
    let epoch = u64::from_be_bytes(bytes[4..12].try_into().ok()?);
    let mut root = [0u8; 32];
    root.copy_from_slice(&bytes[12..]);
    Some((epoch, root))
}

/// Virtual size of the pinned carrier template, recomputed from
/// first principles (BIP-141 weight arithmetic). Must always equal
/// `ANCHOR_CARRIER_PINNED_VBYTES`; the daemon refuses to build an
/// anchor if it ever drifts (see `build_epoch_anchor`).
pub fn anchor_carrier_vbytes() -> u64 {
    anchor_carrier_vbytes_for_sig_len(72)
}

/// Carrier vsize for a given DER+sighash witness item length
/// (70–72 for canonical low-R/low-S P2WPKH signatures).
pub fn anchor_carrier_vbytes_for_sig_len(sig_item_len: u64) -> u64 {
    // Base (non-witness) bytes.
    let version: u64 = 4;
    let locktime: u64 = 4;
    let vin_count: u64 = 1;
    let vout_count: u64 = 1;
    // One P2WPKH input base: prevout(36) + script_len(1) + seq(4).
    let input_base: u64 = 36 + 1 + 4;
    // OP_RETURN output: value(8) + script_len(1) +
    // OP_RETURN(1) + push_len(1) + payload(44).
    let op_return_out: u64 = 8 + 1 + 1 + 1 + ANCHOR_PAYLOAD_LEN as u64;
    // P2WPKH change: value(8) + script_len(1) + script(22).
    let change_out: u64 = 8 + 1 + 22;
    // Funded CPFP output (P2WPKH, ANCHOR_CPFP_VALUE_SATS):
    // value(8) + script_len(1) + script(22). Standard on Core 24.1,
    // unlike a zero-value BIP-433 P2A output (B-5).
    let cpfp_out: u64 = 8 + 1 + 22;
    let base = version + locktime + vin_count + vout_count + input_base + op_return_out
        + change_out + cpfp_out;
    // Witness bytes: marker+flag(2) + per-input stack
    // count(1) + sig item (1 + sig_item_len) + pubkey item (1 + 33).
    let witness: u64 = 2 + 1 + (1 + sig_item_len) + (1 + 33);
    let weight = base * 4 + witness;
    weight.div_ceil(4)
}

/// A constructed (template-level) epoch-anchor carrier. The daemon
/// hands `payload` to its wallet/tx builder; `vbytes` is the pinned
/// size the resulting transaction MUST measure before broadcast —
/// any deviation means the builder changed the template and the
/// anchor must not be broadcast in pinned form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochAnchorCarrier {
    pub epoch: EpochId,
    pub state_commitment: [u8; 32],
    pub payload_commitment: [u8; 32],
    pub merged_root: [u8; 32],
    pub payload: [u8; ANCHOR_PAYLOAD_LEN],
    pub vbytes: u64,
}

pub fn build_epoch_anchor(
    state: &LedgerState,
    payload_commitment: [u8; 32],
) -> Result<EpochAnchorCarrier, DaemonError> {
    let epoch = state.current_epoch();
    let state_commitment = state.state_commitment()?;
    let merged_root = merged_anchor_root(&state_commitment, &payload_commitment);
    let vbytes = anchor_carrier_vbytes();
    if !is_pinned_carrier_vbytes(vbytes) {
        // Template drift: refuse rather than broadcast a
        // floating-size anchor (deliverable 2).
        return Err(DaemonError::CarrierVsizeDrift { vbytes });
    }
    Ok(EpochAnchorCarrier {
        epoch,
        state_commitment,
        payload_commitment,
        merged_root,
        payload: anchor_payload(epoch, &merged_root),
        vbytes,
    })
}

// ------------------------------------------------------------------
// Anchor observation: FP-4 tie-break + RBF/reorg (deliverables 3b/3c)
// ------------------------------------------------------------------

/// One observed L1 anchor carrier for an epoch.
///
/// Red-team B-2: unpacked commitments are `Option`s, not `[0;32]`
/// sentinels. L1 `"MCLA"` payloads carry only `(epoch, merged_root)`,
/// so anchors parsed from chain have `commitments: None` until the
/// daemon binds them to a verified `(state, payload)` pair; the old
/// sentinel encoding made `winner()` self-hash-filter every real
/// L1 anchor to `None` while accepting garbage poison anchors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedAnchor {
    pub txid: [u8; 32],
    pub epoch: EpochId,
    /// `Some((state_commitment, payload_commitment))` when the
    /// daemon observed/verified the unpacked pair, `None` for
    /// merged-root-only L1 observations.
    pub commitments: Option<([u8; 32], [u8; 32])>,
    pub merged_root: [u8; 32],
    /// `None` while mempool-only. State is NEVER derived from an
    /// anchor in this state (deliverable 3c).
    pub block_height: Option<i64>,
    pub tx_index: Option<u32>,
}

impl ObservedAnchor {
    pub fn new(txid: [u8;32], epoch: EpochId, state_commitment: [u8;32], payload_commitment: [u8;32], block_height: Option<i64>, tx_index: Option<u32>) -> Self {
        let merged_root = merged_anchor_root(&state_commitment, &payload_commitment);
        Self { txid, epoch, commitments: Some((state_commitment, payload_commitment)), merged_root, block_height, tx_index }
    }
    pub fn from_merged_root(txid: [u8;32], epoch: EpochId, merged_root: [u8;32], block_height: Option<i64>, tx_index: Option<u32>) -> Self {
        Self { txid, epoch, commitments: None, merged_root, block_height, tx_index }
    }
    pub fn state_commitment(&self) -> Option<[u8; 32]> { self.commitments.map(|(s, _)| s) }
    pub fn payload_commitment(&self) -> Option<[u8; 32]> { self.commitments.map(|(_, p)| p) }
    /// Confirmed means a sane `(height >= 0, tx_index)` pair; a
    /// negative height or a half-set pair never counts (B-2.4).
    pub fn is_confirmed(&self) -> bool {
        matches!(self.block_height, Some(h) if h >= 0) && self.tx_index.is_some()
    }
    fn order_key(&self) -> Option<(i64, u32, [u8; 32])> {
        if !self.is_confirmed() { return None; }
        Some((self.block_height?, self.tx_index?, self.txid))
    }
    fn sanitized(mut self) -> Self {
        if !self.is_confirmed() { self.block_height = None; self.tx_index = None; }
        self
    }
}

/// Tracks competing anchors per epoch. The winner for an epoch is
/// the first *confirmed* valid anchor by `(block_height, tx_index)`
/// (FP-4); txid breaks the (impossible on one chain) exact tie so
/// the rule is total and deterministic across nodes.
#[derive(Default)]
pub struct AnchorTracker {
    by_txid: BTreeMap<[u8; 32], ObservedAnchor>,
}

impl AnchorTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a mempool sighting (pre-confirmation). Recording is
    /// not applying: nothing here touches `LedgerState`.
    pub fn observe_mempool(&mut self, mut anchor: ObservedAnchor) {
        anchor.block_height = None;
        anchor.tx_index = None;
        self.by_txid.entry(anchor.txid).or_insert(anchor);
    }

    /// Mark an observed anchor confirmed in a block, binding the
    /// `(epoch, merged_root)` actually seen in that block — never
    /// latching an unverified mempool root (B-2.4). If the bound
    /// root no longer matches previously unpacked commitments,
    /// they are dropped back to merged-only.
    pub fn confirm(
        &mut self,
        txid: &[u8; 32],
        epoch: EpochId,
        merged_root: [u8; 32],
        block_height: i64,
        tx_index: u32,
    ) -> Result<(), DaemonError> {
        if block_height < 0 { return Err(DaemonError::UnknownAnchorTx); }
        let a = self.by_txid.get_mut(txid).ok_or(DaemonError::UnknownAnchorTx)?;
        a.epoch = epoch;
        a.merged_root = merged_root;
        if let Some((s, p)) = a.commitments {
            if merged_anchor_root(&s, &p) != merged_root { a.commitments = None; }
        }
        a.block_height = Some(block_height);
        a.tx_index = Some(tx_index);
        Ok(())
    }

    /// Observe-and-confirm in one step (anchor first seen in a
    /// block). Insane confirmation pairs (negative height, missing
    /// tx_index) are demoted to mempool-observed on entry.
    pub fn observe_confirmed(&mut self, anchor: ObservedAnchor) {
        let anchor = anchor.sanitized();
        self.by_txid.insert(anchor.txid, anchor);
    }

    /// Forget an anchor entirely (e.g. its epoch was unwound).
    pub fn forget(&mut self, txid: &[u8; 32]) {
        self.by_txid.remove(txid);
    }

    /// The anchor's carrier was RBF-replaced before confirmation:
    /// forget it. It never reached the ledger, so ledger state is
    /// untouched by construction. Refused for confirmed anchors —
    /// those leave only through `reorg_out` + `UnwindEpoch`.
    pub fn rbf_replaced(&mut self, txid: &[u8; 32]) -> Result<(), DaemonError> {
        match self.by_txid.get(txid) {
            Some(a) if a.block_height.is_none() => {
                self.by_txid.remove(txid);
                Ok(())
            }
            _ => Err(DaemonError::UnknownAnchorTx),
        }
    }

    /// A confirmed anchor was reorged out: demote it back to
    /// mempool-observed. The caller must pair this with
    /// `Transition::UnwindEpoch` if the anchor had been applied;
    /// the frozen core refuses that unwind once post-anchor
    /// activity landed, which is the halt-and-escalate signal.
    pub fn reorg_out(&mut self, txid: &[u8; 32]) -> Result<ObservedAnchor, DaemonError> {
        let a = self.by_txid.get_mut(txid).ok_or(DaemonError::UnknownAnchorTx)?;
        if a.block_height.is_none() {
            return Err(DaemonError::UnknownAnchorTx);
        }
        a.block_height = None;
        a.tx_index = None;
        Ok(a.clone())
    }

    /// FP-4 winner for `epoch`: the earliest confirmed anchor.
    /// (No self-hash filter: merged-only L1 anchors are real
    /// candidates; commitment binding is `LedgerDaemon::submit`'s
    /// job, where the verified state/payload are known.)
    pub fn winner(&self, epoch: EpochId) -> Option<&ObservedAnchor> {
        self.by_txid.values()
            .filter(|a| a.epoch == epoch && a.order_key().is_some())
            .min_by_key(|a| a.order_key())
    }
    pub fn winner_for(&self, epoch: EpochId, state_commitment: &[u8;32], payload_commitment: &[u8;32]) -> Option<&ObservedAnchor> {
        let want = merged_anchor_root(state_commitment, payload_commitment);
        self.by_txid.values()
            .filter(|a| a.epoch == epoch && a.order_key().is_some() && a.merged_root == want)
            .min_by_key(|a| a.order_key())
    }
    /// Earliest confirmed anchor committing `state_commitment`
    /// (any payload): the single cross-payload FP-4 field `submit`
    /// races on, so a later anchor with a different payload cannot
    /// fork away from an earlier one. With no verified-payload set,
    /// only anchors with unpacked commitments can be attributed to
    /// a state — a merged root is a hash and cannot be inverted.
    pub fn winner_for_state(&self, epoch: EpochId, state_commitment: &[u8;32]) -> Option<&ObservedAnchor> {
        self.winner_for_state_filtered(epoch, state_commitment, None)
    }
    /// As `winner_for_state`, restricted to payloads the daemon
    /// verified — a poison anchor with an unverified payload then
    /// cannot block an honest verified one.
    ///
    /// QA-1 (PR #1090): this is ONE unified field over both anchor
    /// representations. An anchor is in the field when it commits
    /// `(state_commitment, p)` for some verified `p`, judged either
    /// by its unpacked commitments or — for merged-root-only L1
    /// anchors, whose `MCLA` payload carries nothing else — by
    /// `merged_root == merged_anchor_root(state_commitment, p)`.
    /// Racing merged-only anchors only within their own root class
    /// (`winner_for`) let a later merged-only anchor with a
    /// different verified payload fork away from an earlier one.
    pub fn winner_for_state_filtered(&self, epoch: EpochId, state_commitment: &[u8;32], verified: Option<&std::collections::BTreeSet<[u8; 32]>>) -> Option<&ObservedAnchor> {
        let verified_roots: Option<std::collections::BTreeSet<[u8; 32]>> = verified
            .map(|set| set.iter().map(|p| merged_anchor_root(state_commitment, p)).collect());
        self.by_txid.values()
            .filter(|a| a.epoch == epoch && a.order_key().is_some()
                && ((a.state_commitment().as_ref() == Some(state_commitment)
                        && verified.map_or(true, |set| a.payload_commitment().is_some_and(|p| set.contains(&p))))
                    || verified_roots.as_ref().is_some_and(|roots| roots.contains(&a.merged_root))))
            .min_by_key(|a| a.order_key())
    }
    pub fn get(&self, txid: &[u8;32]) -> Option<&ObservedAnchor> { self.by_txid.get(txid) }
    pub fn rehydrate_anchored(&mut self, anchor: ObservedAnchor) { self.by_txid.insert(anchor.txid, anchor.sanitized()); }

    pub fn is_confirmed(&self, txid: &[u8; 32]) -> bool {
        self.by_txid.get(txid).is_some_and(|a| a.is_confirmed())
    }
}

// ------------------------------------------------------------------
// Anyone-can-relay (deliverable 3a)
// ------------------------------------------------------------------

/// Bitcoin `SIGHASH_ALL | SIGHASH_ANYONECANPAY`: the holder signs
/// their own input and all outputs, while anyone may attach
/// additional fee inputs without invalidating the signature.
pub const SIGHASH_ALL_ANYONECANPAY: u32 = 0x81;
/// Pay-to-anchor witness program marker (`OP_1` + push): a
/// zero-value ephemeral output anyone may spend to CPFP-bump the
/// carrier fee without touching the signed payload.
pub const P2A_SCRIPT: [u8; 4] = [0x51, 0x02, 0x4e, 0x73]; // BIP-433 Pay-to-Anchor

/// A holder-signed transfer packaged for third-party relay. The
/// signed payload is exactly the core `SignedTransfer`; fee
/// attachment happens outside those bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayEnvelope {
    pub signed: SignedTransfer,
    /// Sighash type the holder's L1 carrier input uses. Must carry
    /// the ANYONECANPAY bit or relay fee-attachment is impossible.
    pub sighash_type: u32,
    /// The holder's own carrier prevout (txid || vout LE). A fee
    /// funder may never spend it (FP-1 exclusive funder inputs).
    pub holder_prevout: [u8; 36],
    /// Holder signature (by `signed.transfer.from`) over
    /// `relay_holder_authorization_message`. Red-team B-4: the
    /// unkeyed payload digest alone let any relayer overwrite
    /// `holder_prevout`/`sighash_type` and recompute the digest,
    /// bypassing FP-1; only the holder's key can authorize the
    /// prevout binding now.
    pub holder_authorization: [u8; 64],
}

/// Exact bytes the holder signs to bind their carrier prevout and
/// sighash type to this signed transfer:
/// `"MCL1RELAY1" || signing_bytes(network) || holder_prevout || sighash_type(BE)`.
pub fn relay_holder_authorization_message(
    signed: &SignedTransfer,
    sighash_type: u32,
    holder_prevout: &[u8; 36],
    network: LedgerNetwork,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"MCL1RELAY1");
    out.extend_from_slice(&signed.transfer.signing_bytes(network));
    out.extend_from_slice(&signed.signature);
    out.extend_from_slice(holder_prevout);
    out.extend_from_slice(&sighash_type.to_be_bytes());
    out
}

impl RelayEnvelope {
    pub fn new(
        signed: SignedTransfer,
        sighash_type: u32,
        holder_prevout: [u8; 36],
        holder_authorization: [u8; 64],
    ) -> Result<Self, DaemonError> {
        if sighash_type != SIGHASH_ALL_ANYONECANPAY {
            return Err(DaemonError::MissingAnyoneCanPay);
        }
        Ok(RelayEnvelope { signed, sighash_type, holder_prevout, holder_authorization })
    }

    pub fn authorization_message(&self, network: LedgerNetwork) -> Vec<u8> {
        relay_holder_authorization_message(&self.signed, self.sighash_type, &self.holder_prevout, network)
    }

    /// Content address of the exact signed bytes:
    /// `SHA256(signing_bytes(network) || signature || holder_prevout
    /// || sighash_type || holder_authorization)`. NB: this digest is
    /// an unkeyed malleation tripwire only — authentication of the
    /// prevout binding comes from `holder_authorization`, checked
    /// in `verify_relay_package_authorized`.
    pub fn signed_payload_digest(&self, network: LedgerNetwork) -> [u8; 32] {
        let bytes = self.signed.transfer.signing_bytes(network);
        sha256_parts(&[&bytes, &self.signed.signature, &self.holder_prevout, &self.sighash_type.to_be_bytes(), &self.holder_authorization])
    }
}

/// Third-party fee attachment: extra funder inputs plus fee offered.
/// Carries no field that can express a transfer change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeAttachment {
    pub funder_prevouts: Vec<[u8; 36]>,
    pub fee_sats: u64,
    /// True when the bump is delivered by spending the carrier's
    /// P2A output (CPFP) instead of adding inputs.
    pub via_p2a: bool,
}

/// Envelope + attached fees, with the signed-payload digest frozen
/// at attach time so verification is a single comparison.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayPackage {
    pub envelope: RelayEnvelope,
    pub attachment: FeeAttachment,
    pub signed_payload_digest: [u8; 32],
}

pub fn attach_fees(
    envelope: RelayEnvelope,
    attachment: FeeAttachment,
    network: LedgerNetwork,
) -> Result<RelayPackage, DaemonError> {
    // FP-1: funder inputs are exclusive — the holder's own prevout
    // is never a "fee" input, and a 0-input attachment must come
    // through the P2A/CPFP branch with a real fee.
    if attachment.funder_prevouts.contains(&envelope.holder_prevout) {
        return Err(DaemonError::FeeAttachmentInvalid);
    }
    if attachment.fee_sats == 0 || attachment.funder_prevouts.len() > 16
        || (attachment.funder_prevouts.is_empty() && !attachment.via_p2a)
        || (attachment.via_p2a && !attachment.funder_prevouts.is_empty())
        || { let mut s = std::collections::BTreeSet::new(); attachment.funder_prevouts.iter().any(|f| !s.insert(*f)) }
    {
        return Err(DaemonError::FeeAttachmentInvalid);
    }
    let signed_payload_digest = envelope.signed_payload_digest(network);
    Ok(RelayPackage { envelope, attachment, signed_payload_digest })
}

/// Structural relay checks (FP-1 shape, caps, digest tripwire).
/// This does NOT authenticate `holder_prevout` — the digest is
/// unkeyed and any relayer can recompute it. Daemon acceptance
/// must go through `verify_relay_package_authorized` (B-4).
pub fn verify_relay_package(package: &RelayPackage, network: LedgerNetwork) -> Result<(), DaemonError> {
    if package.envelope.sighash_type != SIGHASH_ALL_ANYONECANPAY { return Err(DaemonError::MissingAnyoneCanPay); }
    let funders = &package.attachment.funder_prevouts;
    if package.attachment.fee_sats == 0 || funders.len() > 16
        || (funders.is_empty() && !package.attachment.via_p2a)
        || (package.attachment.via_p2a && !funders.is_empty())
        || funders.contains(&package.envelope.holder_prevout) {
        return Err(DaemonError::FeeAttachmentInvalid);
    }
    let mut seen = std::collections::BTreeSet::new();
    if funders.iter().any(|f| !seen.insert(*f)) { return Err(DaemonError::FeeAttachmentInvalid); }
    if package.envelope.signed_payload_digest(network) != package.signed_payload_digest { return Err(DaemonError::FeeAttachmentInvalid); }
    Ok(())
}

/// Full relay acceptance: structural checks plus the holder's
/// cryptographic authorization of `(holder_prevout, sighash_type)`
/// under the transfer sender's key (B-4). A relayer who overwrites
/// the prevout and recomputes the unkeyed digest fails here.
pub fn verify_relay_package_authorized(
    package: &RelayPackage,
    network: LedgerNetwork,
    verifier: &dyn SignatureVerifier,
) -> Result<(), DaemonError> {
    verify_relay_package(package, network)?;
    let msg = package.envelope.authorization_message(network);
    if !verifier.verify(&package.envelope.signed.transfer.from, &msg, &package.envelope.holder_authorization) {
        return Err(DaemonError::FeeAttachmentInvalid);
    }
    Ok(())
}

// ------------------------------------------------------------------
// The daemon shell (deliverable 1)
// ------------------------------------------------------------------

/// `LedgerState` + its WAL sink + activation + anchor tracking,
/// maintained alongside (never inside) the existing Omni state.
/// The C++ daemon reaches this through `mastercoin-consensus-ffi`,
/// the established path for ledger state (issue #751).
pub struct LedgerDaemon<S: WalSink> {
    state: LedgerState,
    wal: S,
    activation: LedgerActivation,
    pub anchors: AnchorTracker,
    /// Payload commitments this daemon itself verified for an
    /// epoch (e.g. via `mastercoin-sponsor::mode2` batch
    /// verification). Merged-root-only anchors can only be
    /// accepted against a registered payload (B-2.2).
    verified_payloads: std::collections::BTreeMap<EpochId, std::collections::BTreeSet<[u8; 32]>>,
}

impl<S: WalSink> LedgerDaemon<S> {
    pub fn new(network: LedgerNetwork, wal: S) -> Self {
        LedgerDaemon {
            state: LedgerState::with_network(network),
            wal,
            activation: LedgerActivation::for_network(network),
            anchors: AnchorTracker::new(),
            verified_payloads: std::collections::BTreeMap::new(),
        }
    }

    pub fn from_state(state: LedgerState, wal: S) -> Self {
        let network = state.network();
        LedgerDaemon {
            state,
            wal,
            activation: LedgerActivation::for_network(network),
            anchors: AnchorTracker::new(),
            verified_payloads: std::collections::BTreeMap::new(),
        }
    }

    /// Register a payload commitment this daemon verified itself
    /// (the mode2/sponsor batch path) for `epoch`. Required before
    /// a merged-root-only L1 anchor can be accepted (B-2.2).
    pub fn register_verified_payload_commitment(&mut self, epoch: EpochId, payload_commitment: [u8; 32]) {
        self.verified_payloads.entry(epoch).or_default().insert(payload_commitment);
    }

    pub fn state(&self) -> &LedgerState {
        &self.state
    }

    pub fn activation(&self) -> LedgerActivation {
        self.activation
    }

    pub fn is_active(&self, height: i64) -> bool {
        self.activation.is_active(height)
    }

    // --- read-only query surface (FFI/RPC `omni_*`-style reads) ---

    pub fn balance_of(&self, account: &AccountId, asset: AssetId) -> u64 {
        self.state.balance_of(account, asset)
    }

    pub fn nonce_of(&self, account: &AccountId) -> u64 {
        self.state.nonce_of(account)
    }

    pub fn state_commitment(&self) -> Result<[u8; 32], LedgerError> {
        self.state.state_commitment()
    }

    pub fn current_epoch(&self) -> EpochId {
        self.state.current_epoch()
    }

    /// Apply one transition at chain `height`. Refuses everything
    /// while inactive (mainnet today: always), and refuses epoch
    /// anchors that are not the confirmed FP-4 winner — state
    /// derives only from confirmed anchors (3c).
    pub fn submit(
        &mut self,
        transition: &Transition,
        height: i64,
        sig: &dyn SignatureVerifier,
        deposits: &dyn DepositVerifier,
        l1_exits: &dyn L1ExitVerifier,
    ) -> Result<TransitionReceipt, DaemonError> {
        self.activation.require_active(height)?;
        if let Transition::EpochAnchor { epoch, anchor_txid, state_commitment, payload_commitment } = transition {
            if !self.anchors.is_confirmed(anchor_txid) { return Err(DaemonError::AnchorNotConfirmed); }
            let Some(obs) = self.anchors.get(anchor_txid).cloned() else { return Err(DaemonError::AnchorNotConfirmed); };
            if obs.epoch != *epoch || obs.merged_root != merged_anchor_root(state_commitment, payload_commitment) {
                return Err(DaemonError::AnchorNotWinner);
            }
            // B-2/M2: the anchored state must be THIS daemon's
            // current state — caller-supplied commitments are
            // never trusted on their own.
            if &self.state.state_commitment()? != state_commitment {
                return Err(DaemonError::Core(LedgerError::AnchorStateMismatch));
            }
            match obs.commitments {
                Some((s, p)) => {
                    if &s != state_commitment || &p != payload_commitment {
                        return Err(DaemonError::AnchorNotWinner);
                    }
                }
                None => {
                    // Merged-root-only: the payload half is only
                    // trustworthy if this daemon verified it.
                    let verified = self.verified_payloads.get(epoch).is_some_and(|set| set.contains(payload_commitment));
                    if !verified { return Err(DaemonError::AnchorNotWinner); }
                }
            }
            if let Some(set) = self.verified_payloads.get(epoch) {
                if !set.is_empty() && !set.contains(payload_commitment) {
                    return Err(DaemonError::AnchorNotWinner);
                }
            }
            // FP-4 across ALL anchors committing this state with a
            // verified payload (any payload, either representation),
            // not per-payload or per-representation partitions
            // (B-2.2 fork; QA-1 on PR #1090 for the merged-only
            // branch): a later anchor loses even if its caller
            // prefers its payload — tx_index=2 always loses to a
            // valid tx_index=1. `winner_for_state_filtered` is the
            // one unified field; merged-only anchors enter it via
            // their merged root (see its docs). The submitted anchor
            // is always in that field (unpacked: by its commitments;
            // merged-only: its payload was required verified above),
            // so `earliest` is never spuriously empty. The extra
            // `winner_for` check covers the no-registry unpacked
            // case, where a same-root merged-only competitor cannot
            // be attributed to this state through a verified set.
            let verified_set = self.verified_payloads.get(epoch).filter(|s| !s.is_empty());
            let by_root = self.anchors.winner_for(*epoch, state_commitment, payload_commitment).map(|w| w.txid);
            if by_root.as_ref() != Some(anchor_txid) { return Err(DaemonError::AnchorNotWinner); }
            let earliest = self.anchors.winner_for_state_filtered(*epoch, state_commitment, verified_set).map(|w| w.txid);
            match earliest {
                Some(t) if &t == anchor_txid => {}
                _ => return Err(DaemonError::AnchorNotWinner),
            }
        }
        Ok(self
            .state
            .apply_transition(transition, sig, deposits, l1_exits, &mut self.wal)?)
    }

    /// Relay entry point for a 0-BTC holder's transfer: verify the
    /// fee attachment left the signed bytes untouched, then run the
    /// normal gated transition boundary.
    pub fn submit_relayed_transfer(
        &mut self,
        package: &RelayPackage,
        height: i64,
        sig: &dyn SignatureVerifier,
        deposits: &dyn DepositVerifier,
        l1_exits: &dyn L1ExitVerifier,
    ) -> Result<TransitionReceipt, DaemonError> {
        verify_relay_package_authorized(package, self.state.network(), sig)?;
        self.submit(
            &Transition::Transfer(package.envelope.signed.clone()),
            height,
            sig,
            deposits,
            l1_exits,
        )
    }

    pub fn build_current_epoch_anchor(
        &self,
        payload_commitment: [u8; 32],
    ) -> Result<EpochAnchorCarrier, DaemonError> {
        build_epoch_anchor(&self.state, payload_commitment)
    }
}

/// Startup load for the in-memory/FFI path: crash-safe replay of
/// the persisted WAL bytes, returning the daemon and the recovery
/// report so the caller can log (and persist back) any torn tail.
fn rehydrate_anchors<S: WalSink>(daemon: &mut LedgerDaemon<S>, wal_bytes: &[u8]) {
    // B-2.1: replay the anchor lifecycle exactly as state replay
    // does. `EpochUnwound` removes the epoch's anchor, and no
    // anchor is ever resurrected with a fabricated (0, 0)
    // confirmation — historical anchors are restored unconfirmed
    // (their epochs are already settled in replayed state), so a
    // canonical re-anchor after unwind+restart is judged only by
    // real L1 observations made after startup.
    let mut active: BTreeMap<EpochId, ObservedAnchor> = BTreeMap::new();
    let mut off = 0usize;
    while off < wal_bytes.len() {
        match WalRecord::decode(&wal_bytes[off..]) {
            Ok((rec, used)) if used > 0 => {
                match rec {
                    WalRecord::EpochAnchored { epoch, state_commitment, payload_commitment, anchor_txid } => {
                        active.insert(epoch, ObservedAnchor::new(anchor_txid, epoch, state_commitment, payload_commitment, None, None));
                    }
                    WalRecord::EpochUnwound { epoch } => { active.remove(&epoch); }
                    _ => {}
                }
                off += used;
            }
            _ => break,
        }
    }
    for (_, anchor) in active {
        daemon.anchors.rehydrate_anchored(anchor);
    }
}
pub fn load_daemon_from_wal_bytes(
    wal_bytes: &[u8],
    network: LedgerNetwork,
) -> Result<(LedgerDaemon<VecWalSink>, WalRecovery), LedgerError> {
    let (state, recovery) = replay_crash_safe(wal_bytes, network)?;
    let wal = VecWalSink { bytes: wal_bytes[..recovery.committed_len].to_vec() };
    let mut d = LedgerDaemon::from_state(state, wal); rehydrate_anchors(&mut d, &wal_bytes[..recovery.committed_len]); Ok((d, recovery))
}

/// Startup load for the on-disk path used by a long-running daemon.
pub fn load_daemon_from_file(
    path: &Path,
    network: LedgerNetwork,
) -> Result<(LedgerDaemon<FileWalSink>, WalRecovery), DaemonError> {
    let (sink, state, recovery, committed_bytes) = FileWalSink::open_and_recover(path, network)?;
    let mut d = LedgerDaemon::from_state(state, sink); rehydrate_anchors(&mut d, &committed_bytes); Ok((d, recovery))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchor_carrier_size_is_pinned_inside_band() {
        assert_eq!(anchor_carrier_vbytes(), ANCHOR_CARRIER_PINNED_VBYTES);
        assert!((168..=201).contains(&ANCHOR_CARRIER_PINNED_VBYTES));
        let p = anchor_payload(7, &[9u8; 32]);
        assert_eq!(parse_anchor_payload(&p), Some((7, [9u8; 32])));
        assert_eq!(parse_anchor_payload(&p[..43]), None);
    }

    #[test]
    fn activation_matrix_inert_mainnet_live_signet_regtest() {
        for (net, active) in [
            (LedgerNetwork::Mainnet, false),
            (LedgerNetwork::Testnet, false),
            (LedgerNetwork::Signet, true),
            (LedgerNetwork::Regtest, true),
        ] {
            let a = LedgerActivation::for_network(net);
            assert_eq!(a.is_active(900_000), active, "{net:?}");
            assert_eq!(a.is_active(i64::from(i32::MAX) - 1), active, "{net:?} near NEVER");
        }
    }
}

