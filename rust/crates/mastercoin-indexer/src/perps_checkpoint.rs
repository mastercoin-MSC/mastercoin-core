//! Reorg-safe Bitcoin L1 `MCPP1` Mastercoin Private Perps Solvency Checkpoint Indexer
//! & Unilateral Force-Exit Halt Monitor (#816).
//!
//! Design invariants:
//! - **Zero L1 consensus change:** Indexes mainnet-live Type 200 (`MSC_TYPE_ANYDATA`) payloads
//!   carrying the canonical 76-byte `"MCPP1"` v1 wire checkpoint emitted by `mastercoin-perps`
//!   Phase 2C. Malformed, non-`MCPP1`, or zero-tollman-violating payloads are ignored without
//!   affecting L1 `AnyData` transaction validity.
//! - **Excluded from consensus `OmniState::state_hash()` and `PartialEq`:** Moved out via
//!   `std::mem::take` inside `OmniState::apply_tx` and automatically rolled back across Bitcoin
//!   L1 reorganizations via `ReorgSafeIndexer`.
//! - **Zero-Tollman enforcement:** Rejects any `MCPP1` checkpoint with `protocol_fee_bps != 0`
//!   or `insurance_fund_atomic > vault_reserves_atomic`.
//! - **Equivocation & Halt detection:** If an authenticated `vin[0]` operator anchors conflicting
//!   commitments for the same `(operator, epoch)`, the first confirmed checkpoint stays canonical
//!   while the conflict is recorded in `equivocations`, immediately arming `force_exit_armed`.
//!   If `tip_height - latest.block_height >= halt_blocks` (default `144`, ~24h Bitcoin blocks),
//!   `force_exit_armed` flips `true` so traders can trustlessly prove unilateral L1 force-exit.

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_wire::OmniPayload;

use crate::pq_recovery::is_exodus_str;

/// 5-byte magic prefix for Bitcoin L1 Mastercoin Private Perps checkpoints (`MCPP1`).
pub const MCPP1_MAGIC: [u8; 5] = *b"MCPP1";

/// Wire format version for `MCPP1`.
pub const MCPP1_VERSION: u8 = 1;

/// Exact encoded byte length of an `MCPP1` checkpoint (76 bytes <= 80-byte `OP_RETURN`).
pub const MCPP1_WIRE_BYTES: usize = 76;

/// Default L1 halt threshold in blocks before unilateral force-exit arms (~24h on Bitcoin).
pub const DEFAULT_PERPS_HALT_BLOCKS: u64 = 144;

/// Maximum distinct `(operator, epoch)` checkpoints retained in memory against L1 spam.
pub const MAX_INDEXED_PERPS_CHECKPOINTS: usize = 250_000;

/// Maximum duplicate txids retained per canonical `(operator, epoch)` checkpoint.
pub const MAX_PERPS_DUPLICATES: usize = 64;

/// Maximum equivocation conflicts retained per canonical `(operator, epoch)` checkpoint.
pub const MAX_PERPS_EQUIVOCATIONS: usize = 64;

/// Maximum checkpoints returned in a single `omni_listperpscheckpoints` RPC response.
pub const MAX_LIST_PERPS_CHECKPOINTS: usize = 500;

/// Unique key scoping an indexed checkpoint to `(operator_address, epoch)`.
pub type PerpsCheckpointKey = (String, u64);

/// Decoded 76-byte `MCPP1` Bitcoin L1 solvency checkpoint (wire-identical to `mastercoin-perps`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedMcpp1Checkpoint {
    pub epoch: u64,
    pub state_root: [u8; 32],
    pub mark_price: u64,
    pub vault_reserves_atomic: u64,
    pub insurance_fund_atomic: u64,
    pub account_count: u32,
    pub protocol_fee_bps: u16,
}

impl DecodedMcpp1Checkpoint {
    /// Strictly decode and validate a 76-byte `MCPP1` checkpoint payload.
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() != MCPP1_WIRE_BYTES {
            return Err(format!(
                "invalid MCPP1 length: expected {MCPP1_WIRE_BYTES}, got {}",
                bytes.len()
            ));
        }
        if bytes[0..5] != MCPP1_MAGIC {
            return Err("invalid MCPP1 magic".to_string());
        }
        if bytes[5] != MCPP1_VERSION {
            return Err(format!("unsupported MCPP1 version {}", bytes[5]));
        }
        let epoch = u64::from_be_bytes(bytes[6..14].try_into().unwrap());
        let mut state_root = [0u8; 32];
        state_root.copy_from_slice(&bytes[14..46]);
        let mark_price = u64::from_be_bytes(bytes[46..54].try_into().unwrap());
        let vault_reserves_atomic = u64::from_be_bytes(bytes[54..62].try_into().unwrap());
        let insurance_fund_atomic = u64::from_be_bytes(bytes[62..70].try_into().unwrap());
        let account_count = u32::from_be_bytes(bytes[70..74].try_into().unwrap());
        let protocol_fee_bps = u16::from_be_bytes(bytes[74..76].try_into().unwrap());

        if epoch == 0 {
            return Err("MCPP1 epoch must be >= 1".to_string());
        }
        if state_root == [0u8; 32] {
            return Err("MCPP1 state_root must be non-zero".to_string());
        }
        if mark_price == 0 {
            return Err("MCPP1 mark_price must be > 0".to_string());
        }
        if protocol_fee_bps != 0 {
            return Err(format!(
                "MCPP1 zero-tollman violation: protocol_fee_bps={protocol_fee_bps} != 0"
            ));
        }
        if insurance_fund_atomic > vault_reserves_atomic {
            return Err("MCPP1 insurance_fund_atomic exceeds vault_reserves_atomic".to_string());
        }

        Ok(Self {
            epoch,
            state_root,
            mark_price,
            vault_reserves_atomic,
            insurance_fund_atomic,
            account_count,
            protocol_fee_bps,
        })
    }

    /// Encode into the canonical 76-byte `MCPP1` payload.
    pub fn encode(&self) -> Result<[u8; MCPP1_WIRE_BYTES], String> {
        if self.epoch == 0
            || self.state_root == [0u8; 32]
            || self.mark_price == 0
            || self.protocol_fee_bps != 0
            || self.insurance_fund_atomic > self.vault_reserves_atomic
        {
            return Err("invalid MCPP1 checkpoint fields".to_string());
        }
        let mut out = [0u8; MCPP1_WIRE_BYTES];
        out[0..5].copy_from_slice(&MCPP1_MAGIC);
        out[5] = MCPP1_VERSION;
        out[6..14].copy_from_slice(&self.epoch.to_be_bytes());
        out[14..46].copy_from_slice(&self.state_root);
        out[46..54].copy_from_slice(&self.mark_price.to_be_bytes());
        out[54..62].copy_from_slice(&self.vault_reserves_atomic.to_be_bytes());
        out[62..70].copy_from_slice(&self.insurance_fund_atomic.to_be_bytes());
        out[70..74].copy_from_slice(&self.account_count.to_be_bytes());
        out[74..76].copy_from_slice(&self.protocol_fee_bps.to_be_bytes());
        Ok(out)
    }
}

/// Indexed canonical Bitcoin L1 `MCPP1` checkpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedPerpsCheckpoint {
    pub txid: String,
    pub operator: String,
    pub block_height: u32,
    pub position_in_block: usize,
    pub checkpoint: DecodedMcpp1Checkpoint,
    pub duplicate_deliveries: u64,
    pub duplicate_txids: Vec<String>,
}

/// Recorded conflicting `MCPP1` checkpoint published by the same operator for the same epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerpsCheckpointEquivocation {
    pub txid: String,
    pub block_height: u32,
    pub position_in_block: usize,
    pub conflicting: DecodedMcpp1Checkpoint,
}

/// Trustless operator liveness & unilateral force-exit readiness report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerpsHaltStatus {
    pub operator: String,
    pub tip_height: u32,
    pub min_indexed_height: u32,
    pub halt_blocks: u64,
    pub latest: Option<IndexedPerpsCheckpoint>,
    pub blocks_since_checkpoint: u64,
    pub equivocated_epochs: Vec<u64>,
    pub force_exit_armed: bool,
    pub reason: String,
}

/// Reorg-safe query index for Bitcoin L1 `MCPP1` Private Perps solvency checkpoints.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PerpsCheckpointState {
    pub checkpoints: BTreeMap<PerpsCheckpointKey, IndexedPerpsCheckpoint>,
    pub equivocations: BTreeMap<PerpsCheckpointKey, Vec<PerpsCheckpointEquivocation>>,
    pub seen_txids: BTreeSet<String>,
    pub min_indexed_height: u32,
    pub ignored_invalid_mcpp1: u64,
}

fn normalize_operator_key(raw: &str) -> String {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("bcrt1") {
        lower
    } else {
        trimmed.to_string()
    }
}

impl PerpsCheckpointState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn seed_from_snapshot(tip_height: u32) -> Self {
        Self {
            min_indexed_height: tip_height.saturating_add(1),
            ..Self::default()
        }
    }

    /// Process an Omni Type 200 (`AnyData`) payload during block ingestion.
    pub fn process_anydata(
        &mut self,
        txid: &str,
        sender: &str,
        payload: &OmniPayload,
        block_height: u32,
        position_in_block: usize,
    ) {
        let OmniPayload::AnyData { data } = payload else {
            return;
        };
        self.process_mcpp1_bytes(txid, sender, data, block_height, position_in_block);
    }

    /// Process raw candidate `MCPP1` bytes anchored by authenticated `sender`.
    pub fn process_mcpp1_bytes(
        &mut self,
        txid: &str,
        sender: &str,
        data: &[u8],
        block_height: u32,
        position_in_block: usize,
    ) {
        if data.len() < MCPP1_MAGIC.len() || data[0..5] != MCPP1_MAGIC {
            return;
        }
        let op = normalize_operator_key(sender);
        if op.is_empty() || op.len() > 256 || is_exodus_str(&op) {
            self.ignored_invalid_mcpp1 = self.ignored_invalid_mcpp1.saturating_add(1);
            return;
        }
        let cp = match DecodedMcpp1Checkpoint::decode(data) {
            Ok(c) => c,
            Err(_) => {
                self.ignored_invalid_mcpp1 = self.ignored_invalid_mcpp1.saturating_add(1);
                return;
            }
        };
        if !self.seen_txids.insert(txid.to_string()) {
            return;
        }

        let key = (op.clone(), cp.epoch);
        if let Some(existing) = self.checkpoints.get_mut(&key) {
            if existing.checkpoint == cp {
                existing.duplicate_deliveries = existing.duplicate_deliveries.saturating_add(1);
                if existing.duplicate_txids.len() < MAX_PERPS_DUPLICATES {
                    existing.duplicate_txids.push(txid.to_string());
                }
            } else {
                let list = self.equivocations.entry(key).or_default();
                if list.len() < MAX_PERPS_EQUIVOCATIONS {
                    list.push(PerpsCheckpointEquivocation {
                        txid: txid.to_string(),
                        block_height,
                        position_in_block,
                        conflicting: cp,
                    });
                }
            }
            return;
        }

        if self.checkpoints.len() >= MAX_INDEXED_PERPS_CHECKPOINTS {
            self.ignored_invalid_mcpp1 = self.ignored_invalid_mcpp1.saturating_add(1);
            return;
        }

        self.checkpoints.insert(
            key,
            IndexedPerpsCheckpoint {
                txid: txid.to_string(),
                operator: op,
                block_height,
                position_in_block,
                checkpoint: cp,
                duplicate_deliveries: 0,
                duplicate_txids: Vec::new(),
            },
        );
    }

    pub fn checkpoint_for(&self, operator: &str, epoch: u64) -> Option<&IndexedPerpsCheckpoint> {
        self.checkpoints.get(&(normalize_operator_key(operator), epoch))
    }

    pub fn latest_for(&self, operator: &str) -> Option<&IndexedPerpsCheckpoint> {
        let op = normalize_operator_key(operator);
        self.checkpoints
            .range((op.clone(), 0u64)..=(op, u64::MAX))
            .next_back()
            .map(|(_, cp)| cp)
    }

    pub fn equivocations_for(
        &self,
        operator: &str,
        epoch: u64,
    ) -> &[PerpsCheckpointEquivocation] {
        self.equivocations
            .get(&(normalize_operator_key(operator), epoch))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    pub fn equivocated_epochs_for(&self, operator: &str) -> Vec<u64> {
        let op = normalize_operator_key(operator);
        self.equivocations
            .range((op.clone(), 0u64)..=(op, u64::MAX))
            .filter(|(_, list)| !list.is_empty())
            .map(|((_, ep), _)| *ep)
            .collect()
    }

    pub fn checkpoints_for_operator(
        &self,
        operator: Option<&str>,
    ) -> Vec<&IndexedPerpsCheckpoint> {
        match operator {
            Some(op_raw) => {
                let op = normalize_operator_key(op_raw);
                self.checkpoints
                    .range((op.clone(), 0u64)..=(op, u64::MAX))
                    .take(MAX_LIST_PERPS_CHECKPOINTS)
                    .map(|(_, cp)| cp)
                    .collect()
            }
            None => self
                .checkpoints
                .values()
                .take(MAX_LIST_PERPS_CHECKPOINTS)
                .collect(),
        }
    }

    /// Evaluate whether unilateral force-exit is armed for `operator` at `tip_height`.
    pub fn halt_status(
        &self,
        operator: &str,
        tip_height: u32,
        halt_blocks: u64,
    ) -> PerpsHaltStatus {
        let op = normalize_operator_key(operator);
        let effective_halt = halt_blocks.max(1);
        let latest = self.latest_for(&op).cloned();
        let equivocated_epochs = self.equivocated_epochs_for(&op);

        match &latest {
            None => PerpsHaltStatus {
                operator: op,
                tip_height,
                min_indexed_height: self.min_indexed_height,
                halt_blocks: effective_halt,
                latest: None,
                blocks_since_checkpoint: 0,
                equivocated_epochs,
                force_exit_armed: false,
                reason: "no MCPP1 checkpoint indexed for operator".to_string(),
            },
            Some(cp) => {
                let elapsed = (tip_height as u64).saturating_sub(cp.block_height as u64);
                let has_equivocation = !equivocated_epochs.is_empty();
                let halted = elapsed >= effective_halt;
                let armed = has_equivocation || halted;
                let reason = if has_equivocation && halted {
                    format!(
                        "FORCE-EXIT ARMED: operator equivocated on epoch(s) {:?} AND halted ({elapsed} >= {effective_halt} blocks)",
                        equivocated_epochs
                    )
                } else if has_equivocation {
                    format!(
                        "FORCE-EXIT ARMED: operator equivocated on epoch(s) {:?}",
                        equivocated_epochs
                    )
                } else if halted {
                    format!(
                        "FORCE-EXIT ARMED: {elapsed} blocks since epoch {} checkpoint (>= {effective_halt} halt window)",
                        cp.checkpoint.epoch
                    )
                } else {
                    format!(
                        "healthy: epoch {} anchored {elapsed} blocks ago (< {effective_halt} halt window)",
                        cp.checkpoint.epoch
                    )
                };
                PerpsHaltStatus {
                    operator: op,
                    tip_height,
                    min_indexed_height: self.min_indexed_height,
                    halt_blocks: effective_halt,
                    latest,
                    blocks_since_checkpoint: elapsed,
                    equivocated_epochs,
                    force_exit_armed: armed,
                    reason,
                }
            }
        }
    }
}
