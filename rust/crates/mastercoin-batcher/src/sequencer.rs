//! Zero-Fee Off-Chain Sequencer, Instant Receipt Engine, and On-Demand Escape Hatch.
//!
//! Users submit Plonky3-proved `PrivateTransfer`s with **0 satoshi fee** and a lightweight
//! client micro-PoW nonce. The sequencer verifies the real Plonky3 STARK proof, stages
//! the state transition on the consensus `Pool`, issues an instant off-chain receipt,
//! and periodically (or on demand) rolls all pending transfers into one sponsored
//! Bitcoin L1 settlement anchor.

use std::collections::BTreeMap;

use mastercoin_consensus_ffi::{wire, Pool, MCPT_OK};
use mastercoin_ledger_core::{LedgerNetwork, PrivateTransfer};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::tx::OutPoint;

use crate::aggregator::{
    build_batch_merkle_tree, build_sponsored_l1_anchor_tx, compute_l1_anchor_commitment,
    BatchInclusionProof, BatchProofBackend, SponsoredL1AnchorTx,
};
use crate::antispam::{verify_pow, ZeroFeeRateLimiter, MAX_POW_DIFFICULTY_BITS};

/// Hard cap on pending transfers per un-settled batch to bound memory and proving work.
pub const MAX_PENDING_BATCH_SIZE: usize = 1024;

/// Hard cap on retained settled batch history in memory.
pub const MAX_SETTLED_BATCH_HISTORY: usize = 256;

/// Policy configuration for [`ZeroFeeSequencer`].
#[derive(Clone, Debug)]
pub struct BatcherConfig {
    pub network: LedgerNetwork,
    /// Client micro-PoW leading-zero-bit requirement (0 = disabled for tests; 12–16 typical).
    pub pow_difficulty_bits: u8,
    /// Per-sender sliding-window duration in seconds.
    pub rate_limit_window_secs: u64,
    /// Maximum zero-fee transfers per sender per window.
    pub max_txs_per_window: usize,
    /// Target batch size that signals automatic L1 settlement readiness.
    pub target_batch_size: usize,
    /// Maximum pending transfers buffered before forcing a settlement flush.
    pub max_pending_batch: usize,
    /// Target L1 Bitcoin fee (in satoshis) paid by the sponsor pot for one batch anchor tx.
    pub target_l1_fee_sats: u64,
}

impl Default for BatcherConfig {
    fn default() -> Self {
        Self {
            network: LedgerNetwork::Signet,
            pow_difficulty_bits: 12,
            rate_limit_window_secs: 60,
            max_txs_per_window: 20,
            target_batch_size: 64,
            max_pending_batch: 256,
            target_l1_fee_sats: 500,
        }
    }
}

/// Lifecycle state of a zero-fee Mastercoin transfer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReceiptStatus {
    /// Verified by Plonky3 STARK and sequenced off-chain at 0 satoshis; awaiting Bitcoin anchor.
    SequencedOffChain,
    /// Rolled into a STARK batch and anchored in a sponsored Bitcoin L1 transaction.
    SettledOnBitcoin {
        batch_id: u64,
        anchor_txid_hex: String,
        l1_anchor_commitment: [u8; 32],
    },
}

/// Instant receipt returned to a zero-fee user upon submission (and upgraded on L1 settlement).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZeroFeeReceipt {
    pub transfer_digest: [u8; 32],
    pub batch_id: u64,
    pub seq_index: usize,
    pub asset: u32,
    pub new_commitments: [[u8; 32]; 2],
    /// Always 0 — transacting users pay zero BTC fees.
    pub user_fee_sats: u64,
    pub sequenced_at_secs: u64,
    pub status: ReceiptStatus,
    pub inclusion_proof: Option<BatchInclusionProof>,
}

/// Summary of a settled STARK batch anchored on Bitcoin L1.
#[derive(Clone, Debug)]
pub struct SettledBatch {
    pub batch_id: u64,
    pub tx_count: usize,
    pub backend_name: &'static str,
    pub batch_root: [u8; 32],
    pub post_wal_digest: [u8; 32],
    pub aggregate_proof_bytes: Vec<u8>,
    pub anchor_tx: SponsoredL1AnchorTx,
    pub settled_at_secs: u64,
}

/// Live status snapshot of the zero-fee sequencer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SequencerStatus {
    pub network_tag: u8,
    pub current_batch_id: u64,
    pub pending_count: usize,
    pub target_batch_size: usize,
    pub ready_to_settle: bool,
    pub settled_batches: usize,
    pub total_zero_fee_txs: u64,
    pub user_fee_sats: u64,
    pub pow_difficulty_bits: u8,
    pub sponsor_pot_sats: u64,
    pub target_l1_fee_sats: u64,
    pub wal_checkpoint: u64,
}

struct PendingZeroFeeTx {
    transfer_digest: [u8; 32],
    wire_bytes: Vec<u8>,
    pt: PrivateTransfer,
}

/// Stateful zero-fee Mastercoin sequencer + sponsored STARK batch aggregator.
pub struct ZeroFeeSequencer {
    config: BatcherConfig,
    pool: Pool,
    rate_limiter: ZeroFeeRateLimiter,
    pending: Vec<PendingZeroFeeTx>,
    receipts: BTreeMap<[u8; 32], ZeroFeeReceipt>,
    /// Preserved wire bytes per transfer digest so any user can ALWAYS export their
    /// unilateral Bitcoin L1 escape-hatch carrier without operator cooperation.
    escape_carriers: BTreeMap<[u8; 32], Vec<u8>>,
    settled_batches: BTreeMap<u64, SettledBatch>,
    sponsor_pot_sats: u64,
    next_batch_id: u64,
    total_zero_fee_txs: u64,
}

impl ZeroFeeSequencer {
    pub fn new(config: BatcherConfig) -> Result<Self, String> {
        if config.pow_difficulty_bits > MAX_POW_DIFFICULTY_BITS {
            return Err(format!(
                "pow_difficulty_bits ({}) exceeds MAX_POW_DIFFICULTY_BITS ({MAX_POW_DIFFICULTY_BITS})",
                config.pow_difficulty_bits
            ));
        }
        if config.max_pending_batch == 0 || config.max_pending_batch > MAX_PENDING_BATCH_SIZE {
            return Err(format!(
                "max_pending_batch must be 1..={MAX_PENDING_BATCH_SIZE}"
            ));
        }
        let pool = Pool::new(config.network);
        let rate_limiter =
            ZeroFeeRateLimiter::new(config.rate_limit_window_secs, config.max_txs_per_window);
        Ok(Self {
            config,
            pool,
            rate_limiter,
            pending: Vec::new(),
            receipts: BTreeMap::new(),
            escape_carriers: BTreeMap::new(),
            settled_batches: BTreeMap::new(),
            sponsor_pot_sats: 0,
            next_batch_id: 1,
            total_zero_fee_txs: 0,
        })
    }

    pub fn config(&self) -> &BatcherConfig {
        &self.config
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    pub fn status(&self) -> SequencerStatus {
        SequencerStatus {
            network_tag: self.config.network.tag_byte(),
            current_batch_id: self.next_batch_id,
            pending_count: self.pending.len(),
            target_batch_size: self.config.target_batch_size,
            ready_to_settle: self.pending.len() >= self.config.target_batch_size
                && self.sponsor_pot_sats >= self.config.target_l1_fee_sats,
            settled_batches: self.settled_batches.len(),
            total_zero_fee_txs: self.total_zero_fee_txs,
            user_fee_sats: 0,
            pow_difficulty_bits: self.config.pow_difficulty_bits,
            sponsor_pot_sats: self.sponsor_pot_sats,
            target_l1_fee_sats: self.config.target_l1_fee_sats,
            wal_checkpoint: self.pool.checkpoint(),
        }
    }

    /// Top up the sponsor fee pot that pays the single Bitcoin L1 settlement fee
    /// so transacting Mastercoin users pay 0 satoshis.
    pub fn fund_sponsor_pot(&mut self, sats: u64) -> Result<u64, String> {
        if sats == 0 {
            return Err("sponsor funding amount must be > 0".into());
        }
        self.sponsor_pot_sats = self
            .sponsor_pot_sats
            .checked_add(sats)
            .ok_or_else(|| "sponsor_pot_sats overflow".to_string())?;
        Ok(self.sponsor_pot_sats)
    }

    /// Submit a zero-fee Plonky3 `PrivateTransfer` (wire-encoded) to the off-chain sequencer.
    ///
    /// Enforces:
    /// 1. Pending batch capacity cap.
    /// 2. Duplicate transfer rejection.
    /// 3. Client micro-PoW anti-spam check (`pow_difficulty_bits`).
    /// 4. Per-sender sliding-window rate limit.
    /// 5. Full Plonky3 STARK proof + consensus pool state transition verification.
    pub fn submit_zero_fee(
        &mut self,
        wire_bytes: &[u8],
        funding_deposit_id: Option<[u8; 36]>,
        sender_tag: &str,
        pow_nonce: u64,
        now_secs: u64,
    ) -> Result<ZeroFeeReceipt, String> {
        if wire_bytes.is_empty() {
            return Err("empty wire_bytes".into());
        }
        if self.pending.len() >= self.config.max_pending_batch {
            return Err(format!(
                "pending batch full ({}); settle batch before submitting more transfers",
                self.config.max_pending_batch
            ));
        }

        let transfer_digest = sha256(wire_bytes);
        if self.receipts.contains_key(&transfer_digest) {
            return Err("duplicate transfer already sequenced".into());
        }

        // Anti-spam check 1: O(1) micro-PoW verification (before expensive STARK verify!).
        if !verify_pow(
            self.config.network.tag_byte(),
            &transfer_digest,
            pow_nonce,
            self.config.pow_difficulty_bits,
        ) {
            return Err(format!(
                "invalid micro-PoW nonce (requires {} leading zero bits)",
                self.config.pow_difficulty_bits
            ));
        }

        // Anti-spam check 2: per-sender sliding-window rate limit.
        self.rate_limiter.check_and_record(sender_tag, now_secs)?;

        // Decode and verify network match before touching consensus Pool.
        let (decoded_net, pt) = wire::decode(wire_bytes)
            .map_err(|e| format!("invalid PrivateTransfer wire encoding: {e:?}"))?;
        if decoded_net != self.config.network {
            return Err(format!(
                "network mismatch: transfer is {:?}, sequencer is {:?}",
                decoded_net, self.config.network
            ));
        }

        // Full Plonky3 STARK proof + nullifier + turnstile + commitment verification.
        let code = self.pool.apply_wire(wire_bytes, funding_deposit_id);
        if code != MCPT_OK {
            return Err(format!(
                "consensus pool rejected transfer (code={code})"
            ));
        }

        let seq_index = self.pending.len();
        let receipt = ZeroFeeReceipt {
            transfer_digest,
            batch_id: self.next_batch_id,
            seq_index,
            asset: pt.statement.asset,
            new_commitments: pt.statement.new_commitments,
            user_fee_sats: 0,
            sequenced_at_secs: now_secs,
            status: ReceiptStatus::SequencedOffChain,
            inclusion_proof: None,
        };

        self.pending.push(PendingZeroFeeTx {
            transfer_digest,
            wire_bytes: wire_bytes.to_vec(),
            pt,
        });
        self.escape_carriers
            .insert(transfer_digest, wire_bytes.to_vec());
        self.receipts.insert(transfer_digest, receipt.clone());
        self.total_zero_fee_txs = self.total_zero_fee_txs.saturating_add(1);
        Ok(receipt)
    }

    pub fn receipt(&self, transfer_digest: &[u8; 32]) -> Option<&ZeroFeeReceipt> {
        self.receipts.get(transfer_digest)
    }

    /// On-demand unilateral escape hatch: export the exact `PrivateTransfer` wire bytes
    /// so any user can broadcast directly to Bitcoin L1 without sequencer cooperation.
    pub fn export_unilateral_escape_carrier(&self, transfer_digest: &[u8; 32]) -> Option<&[u8]> {
        self.escape_carriers.get(transfer_digest).map(Vec::as_slice)
    }

    pub fn settled_batch(&self, batch_id: u64) -> Option<&SettledBatch> {
        self.settled_batches.get(&batch_id)
    }

    /// Aggregate all pending zero-fee transfers into one STARK-verified batch and build
    /// the single sponsored Bitcoin L1 settlement anchor transaction.
    pub fn settle_batch(
        &mut self,
        backend: &dyn BatchProofBackend,
        sponsor_utxo: OutPoint,
        sponsor_utxo_value_sats: u64,
        sponsor_change_spk: Vec<u8>,
        fee_sats: u64,
        now_secs: u64,
    ) -> Result<SettledBatch, String> {
        if self.pending.is_empty() {
            return Err("no pending zero-fee transfers to settle".into());
        }
        if fee_sats == 0 {
            return Err("L1 settlement fee_sats must be > 0".into());
        }
        if self.sponsor_pot_sats < fee_sats {
            return Err(format!(
                "insufficient sponsor pot ({} sats) for L1 settlement fee ({fee_sats} sats)",
                self.sponsor_pot_sats
            ));
        }

        let batch_id = self.next_batch_id;
        let digests: Vec<[u8; 32]> = self.pending.iter().map(|p| p.transfer_digest).collect();
        let (batch_root, inclusion_proofs) = build_batch_merkle_tree(batch_id, &digests)?;

        let pt_refs: Vec<&PrivateTransfer> = self.pending.iter().map(|p| &p.pt).collect();
        let aggregate_proof_bytes =
            backend.aggregate_and_verify(self.config.network, &pt_refs, &batch_root)?;

        let post_wal_digest = sha256(&self.pool.snapshot());
        let tx_count_u32 = u32::try_from(self.pending.len())
            .map_err(|_| "batch tx_count exceeds u32::MAX".to_string())?;
        let l1_anchor_commitment = compute_l1_anchor_commitment(
            self.config.network.tag_byte(),
            batch_id,
            &batch_root,
            &post_wal_digest,
            tx_count_u32,
        );

        let anchor_tx = build_sponsored_l1_anchor_tx(
            batch_id,
            self.pending.len(),
            batch_root,
            l1_anchor_commitment,
            sponsor_utxo,
            sponsor_utxo_value_sats,
            sponsor_change_spk,
            fee_sats,
        )?;

        // Commit settlement atomically after all checks and tx construction succeed.
        self.sponsor_pot_sats -= fee_sats;
        let tx_count = self.pending.len();
        let anchor_txid_hex = anchor_tx.anchor_txid_hex.clone();

        for (pending_tx, proof) in self.pending.drain(..).zip(inclusion_proofs.into_iter()) {
            if let Some(rec) = self.receipts.get_mut(&pending_tx.transfer_digest) {
                rec.status = ReceiptStatus::SettledOnBitcoin {
                    batch_id,
                    anchor_txid_hex: anchor_txid_hex.clone(),
                    l1_anchor_commitment,
                };
                rec.inclusion_proof = Some(proof);
            }
            let _ = pending_tx.wire_bytes;
        }

        let settled = SettledBatch {
            batch_id,
            tx_count,
            backend_name: backend.backend_name(),
            batch_root,
            post_wal_digest,
            aggregate_proof_bytes,
            anchor_tx,
            settled_at_secs: now_secs,
        };

        if self.settled_batches.len() >= MAX_SETTLED_BATCH_HISTORY {
            if let Some(&oldest_id) = self.settled_batches.keys().next() {
                self.settled_batches.remove(&oldest_id);
            }
        }
        self.settled_batches.insert(batch_id, settled.clone());
        self.next_batch_id = self.next_batch_id.saturating_add(1);
        Ok(settled)
    }
}
