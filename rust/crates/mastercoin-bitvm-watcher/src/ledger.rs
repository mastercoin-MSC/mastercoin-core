//! Tamper-evident hash-chained claim ledger, daily Bitcoin L1 anchor commitment,
//! BIP-340 signed public status output, and graceful exit manager
//! (BITVM-WATCHER-DESIGN.md §§3.3, 7.1–7.6).

use crate::addr::network_byte;
use crate::capital::CapitalAccountingSnapshot;
use crate::types::{
    BundleHash, BundleProvenance, ClaimId, DataEscalationStage, OperatorId, TrustDisclosure,
    WatcherError,
};
use mastercoin_tx::crypto::{tagged_hash, verify_bip340_schnorr, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex::encode as hex_encode;
use mastercoin_wire::Network;
use std::collections::BTreeSet;

/// Magic header for daily Bitcoin L1 watcher ledger anchor OP_RETURN payloads (§7.5).
/// Layout (50 bytes total, <= 80 byte standard OP_RETURN):
/// `"MCBW" (4) || version (1) || network (1) || btc_height (4 BE) || ledger_seq (8 BE) || head_hash (32)`
pub const MCBW_ANCHOR_MAGIC: &[u8; 4] = b"MCBW";
pub const MCBW_ANCHOR_VERSION: u8 = 2;
pub const MCBW_ANCHOR_LEN: usize = 50;

/// BIP-340 domain separation tag for signed public watcher status reports (§7.4).
pub const STATUS_SIG_TAG: &str = "MastercoinBitvmWatcherStatus/v1";
/// Dead-man liveness threshold (§7.1): >6h silence triggers public monitor "watcher down" notice.
pub const DEAD_MAN_SILENCE_SECS: u64 = 6 * 3600;
/// Minimum graceful exit advance notice: 2 full challenge windows (§7.6).
pub const GRACEFUL_EXIT_MIN_WINDOWS: u64 = 2;

/// Append-only event recorded inside the watcher's hash-chained claim ledger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LedgerEvent {
    ClaimObserved {
        claim_id: ClaimId,
        operator: OperatorId,
        amount_sats: u64,
        confirmed_height: u64,
        window_close_ts: u64,
    },
    BundlePinned {
        claim_id: ClaimId,
        bundle_hash: BundleHash,
        provenance: BundleProvenance,
    },
    DataUnavailableEscalated {
        claim_id: ClaimId,
        operator: OperatorId,
        stage: DataEscalationStage,
        missing_detail: String,
    },
    ClaimVerifiedClean {
        claim_id: ClaimId,
        basis_hash: [u8; 32],
    },
    FraudDetectedAndRechecked {
        claim_id: ClaimId,
        first_false_chunk: u32,
        disproof_hash: [u8; 32],
    },
    DisputeBroadcast {
        claim_id: ClaimId,
        disproof_txid: [u8; 32],
        fee_sats: u64,
    },
    DisputeResolved {
        claim_id: ClaimId,
        won: bool,
        actual_fee_sats: u64,
        slash_recovered_sats: u64,
    },
    GracefulExitAnnounced {
        announced_ts: u64,
        earliest_exit_ts: u64,
        tail_claim_count: usize,
    },
    GracefulExitCompleted {
        completed_ts: u64,
        released_bond_sats: u64,
        final_head_hash: [u8; 32],
    },
    ClaimWindowExpired {
        claim_id: ClaimId,
    },
    ClaimLevelFraud {
        claim_id: ClaimId,
        reason: String,
    },
}

impl LedgerEvent {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        match self {
            LedgerEvent::ClaimObserved {
                claim_id,
                operator,
                amount_sats,
                confirmed_height,
                window_close_ts,
            } => {
                out.push(0x01);
                out.extend_from_slice(&claim_id.0);
                out.extend_from_slice(&operator.0);
                out.extend_from_slice(&amount_sats.to_be_bytes());
                out.extend_from_slice(&confirmed_height.to_be_bytes());
                out.extend_from_slice(&window_close_ts.to_be_bytes());
            }
            LedgerEvent::BundlePinned {
                claim_id,
                bundle_hash,
                provenance,
            } => {
                out.push(0x02);
                out.extend_from_slice(&claim_id.0);
                out.extend_from_slice(&bundle_hash.0);
                out.push(match provenance {
                    BundleProvenance::IndependentSource => 1,
                    BundleProvenance::ClaimantOnly => 2,
                });
            }
            LedgerEvent::DataUnavailableEscalated {
                claim_id,
                operator,
                stage,
                missing_detail,
            } => {
                out.push(0x03);
                out.extend_from_slice(&claim_id.0);
                out.extend_from_slice(&operator.0);
                out.push(*stage as u8);
                let b = missing_detail.as_bytes();
                let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_be_bytes());
                if b.len() <= u32::MAX as usize {
                    out.extend_from_slice(b);
                }
            }
            LedgerEvent::ClaimVerifiedClean {
                claim_id,
                basis_hash,
            } => {
                out.push(0x04);
                out.extend_from_slice(&claim_id.0);
                out.extend_from_slice(basis_hash);
            }
            LedgerEvent::FraudDetectedAndRechecked {
                claim_id,
                first_false_chunk,
                disproof_hash,
            } => {
                out.push(0x05);
                out.extend_from_slice(&claim_id.0);
                out.extend_from_slice(&first_false_chunk.to_be_bytes());
                out.extend_from_slice(disproof_hash);
            }
            LedgerEvent::DisputeBroadcast {
                claim_id,
                disproof_txid,
                fee_sats,
            } => {
                out.push(0x06);
                out.extend_from_slice(&claim_id.0);
                out.extend_from_slice(disproof_txid);
                out.extend_from_slice(&fee_sats.to_be_bytes());
            }
            LedgerEvent::DisputeResolved {
                claim_id,
                won,
                actual_fee_sats,
                slash_recovered_sats,
            } => {
                out.push(0x07);
                out.extend_from_slice(&claim_id.0);
                out.push(u8::from(*won));
                out.extend_from_slice(&actual_fee_sats.to_be_bytes());
                out.extend_from_slice(&slash_recovered_sats.to_be_bytes());
            }
            LedgerEvent::GracefulExitAnnounced {
                announced_ts,
                earliest_exit_ts,
                tail_claim_count,
            } => {
                out.push(0x08);
                out.extend_from_slice(&announced_ts.to_be_bytes());
                out.extend_from_slice(&earliest_exit_ts.to_be_bytes());
                out.extend_from_slice(&(*tail_claim_count as u64).to_be_bytes());
            }
            LedgerEvent::GracefulExitCompleted {
                completed_ts,
                released_bond_sats,
                final_head_hash,
            } => {
                out.push(0x09);
                out.extend_from_slice(&completed_ts.to_be_bytes());
                out.extend_from_slice(&released_bond_sats.to_be_bytes());
                out.extend_from_slice(final_head_hash);
            }
            LedgerEvent::ClaimWindowExpired { claim_id } => {
                out.push(0x0a);
                out.extend_from_slice(&claim_id.0);
            }
            LedgerEvent::ClaimLevelFraud { claim_id, reason } => {
                out.push(0x0b);
                out.extend_from_slice(&claim_id.0);
                let b = reason.as_bytes();
                let len = u32::try_from(b.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&len.to_be_bytes());
                if b.len() <= u32::MAX as usize {
                    out.extend_from_slice(b);
                }
            }
        }
        out
    }
}

/// One hash-chained entry in the watcher's immutable audit log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerEntry {
    pub seq: u64,
    pub timestamp: u64,
    pub prev_hash: [u8; 32],
    pub event: LedgerEvent,
    pub entry_hash: [u8; 32],
}

/// Append-only SHA-256 hash-chained claim ledger (§3.3, §7.3, §7.5).
#[derive(Clone, Debug)]
pub struct ClaimLedger {
    network: Network,
    entries: Vec<LedgerEntry>,
    head_hash: [u8; 32],
}

impl Default for ClaimLedger {
    fn default() -> Self {
        Self {
            network: Network::Mainnet,
            entries: Vec::new(),
            head_hash: [0u8; 32],
        }
    }
}

impl ClaimLedger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_network(network: Network) -> Self {
        Self {
            network,
            entries: Vec::new(),
            head_hash: [0u8; 32],
        }
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn head_hash(&self) -> [u8; 32] {
        self.head_hash
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn entries(&self) -> &[LedgerEntry] {
        &self.entries
    }

    fn compute_entry_hash_with_network(
        network: Network,
        seq: u64,
        timestamp: u64,
        prev_hash: &[u8; 32],
        event: &LedgerEvent,
    ) -> [u8; 32] {
        let mut buf = Vec::with_capacity(196);
        buf.extend_from_slice(b"MCBW-LEDGER-V2");
        buf.push(network_byte(network));
        buf.extend_from_slice(&seq.to_be_bytes());
        buf.extend_from_slice(&timestamp.to_be_bytes());
        buf.extend_from_slice(prev_hash);
        buf.extend_from_slice(&event.canonical_bytes());
        sha256(&buf)
    }

    pub fn append(&mut self, timestamp: u64, event: LedgerEvent) -> [u8; 32] {
        let seq = self.entries.len() as u64;
        let prev_hash = self.head_hash;
        let entry_hash =
            Self::compute_entry_hash_with_network(self.network, seq, timestamp, &prev_hash, &event);
        self.entries.push(LedgerEntry {
            seq,
            timestamp,
            prev_hash,
            event,
            entry_hash,
        });
        self.head_hash = entry_hash;
        entry_hash
    }

    /// Re-verifies every link in the hash chain from genesis; fails closed on any tamper.
    pub fn verify_integrity(&self) -> Result<(), WatcherError> {
        let mut expected_prev = [0u8; 32];
        for (idx, entry) in self.entries.iter().enumerate() {
            let seq = idx as u64;
            if entry.seq != seq || entry.prev_hash != expected_prev {
                return Err(WatcherError::ChainTampered { seq });
            }
            let recomputed = Self::compute_entry_hash_with_network(
                self.network,
                seq,
                entry.timestamp,
                &expected_prev,
                &entry.event,
            );
            if recomputed != entry.entry_hash {
                return Err(WatcherError::ChainTampered { seq });
            }
            expected_prev = recomputed;
        }
        if expected_prev != self.head_hash {
            return Err(WatcherError::ChainTampered {
                seq: self.entries.len() as u64,
            });
        }
        Ok(())
    }

    /// Encode the 49-byte Bitcoin L1 daily anchor OP_RETURN commitment (§7.5).
    pub fn encode_l1_anchor(&self, btc_height: u32) -> [u8; MCBW_ANCHOR_LEN] {
        let mut out = [0u8; MCBW_ANCHOR_LEN];
        out[0..4].copy_from_slice(MCBW_ANCHOR_MAGIC);
        out[4] = MCBW_ANCHOR_VERSION;
        out[5] = network_byte(self.network);
        out[6..10].copy_from_slice(&btc_height.to_be_bytes());
        out[10..18].copy_from_slice(&(self.entries.len() as u64).to_be_bytes());
        out[18..50].copy_from_slice(&self.head_hash);
        out
    }

    /// Decode and validate a 50-byte `MCBW` L1 anchor payload.
    pub fn decode_l1_anchor(raw: &[u8]) -> Result<(Network, u32, u64, [u8; 32]), WatcherError> {
        if raw.len() != MCBW_ANCHOR_LEN {
            return Err(WatcherError::InvalidInput(format!(
                "MCBW anchor must be {MCBW_ANCHOR_LEN} bytes, got {}",
                raw.len()
            )));
        }
        if &raw[0..4] != MCBW_ANCHOR_MAGIC {
            return Err(WatcherError::InvalidInput("invalid MCBW magic".into()));
        }
        if raw[4] != MCBW_ANCHOR_VERSION {
            return Err(WatcherError::InvalidInput(format!(
                "unsupported MCBW anchor version {}",
                raw[4]
            )));
        }
        let network = crate::addr::network_from_byte(raw[5])?;
        let btc_height = u32::from_be_bytes(raw[6..10].try_into().unwrap());
        let seq = u64::from_be_bytes(raw[10..18].try_into().unwrap());
        let mut head = [0u8; 32];
        head.copy_from_slice(&raw[18..50]);
        Ok((network, btc_height, seq, head))
    }

    #[cfg(test)]
    pub(crate) fn tamper_entry_for_test(&mut self, idx: usize) {
        if let Some(e) = self.entries.get_mut(idx) {
            e.timestamp = e.timestamp.wrapping_add(1);
        }
    }
}

/// Public data-unavailable flag emitted while challenge window is still open (§3.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataUnavailableFlag {
    pub claim_id: ClaimId,
    pub operator: OperatorId,
    pub stage: DataEscalationStage,
    pub missing_detail: String,
    pub window_close_ts: u64,
}

/// Public graceful-exit state (§7.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GracefulExitNotice {
    pub announced_ts: u64,
    pub earliest_exit_ts: u64,
    pub tail_claims: BTreeSet<ClaimId>,
    pub successor_heartbeat_seen: bool,
    pub completed: bool,
}

/// Manages §7.6 graceful exit rules: >=2 full challenge windows notice + tail-claim retention.
#[derive(Clone, Debug, Default)]
pub struct GracefulExitManager {
    notice: Option<GracefulExitNotice>,
}

impl GracefulExitManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn notice(&self) -> Option<&GracefulExitNotice> {
        self.notice.as_ref()
    }

    pub fn is_exiting_or_completed(&self) -> bool {
        self.notice.is_some()
    }

    pub fn announce(
        &mut self,
        now_ts: u64,
        challenge_window_secs: u64,
        in_flight_claims: BTreeSet<ClaimId>,
    ) -> Result<&GracefulExitNotice, WatcherError> {
        if self.notice.is_some() {
            return Err(WatcherError::GracefulExitViolation(
                "graceful exit already announced".into(),
            ));
        }
        let min_notice = challenge_window_secs
            .checked_mul(GRACEFUL_EXIT_MIN_WINDOWS)
            .ok_or(WatcherError::ArithmeticOverflow("graceful exit notice"))?;
        let earliest_exit_ts = now_ts
            .checked_add(min_notice)
            .ok_or(WatcherError::ArithmeticOverflow("earliest_exit_ts"))?;
        self.notice = Some(GracefulExitNotice {
            announced_ts: now_ts,
            earliest_exit_ts,
            tail_claims: in_flight_claims,
            successor_heartbeat_seen: false,
            completed: false,
        });
        Ok(self.notice.as_ref().unwrap())
    }

    pub fn mark_tail_claim_resolved(&mut self, claim_id: ClaimId) {
        if let Some(n) = &mut self.notice {
            n.tail_claims.remove(&claim_id);
        }
    }

    pub fn add_tail_claim(&mut self, claim_id: ClaimId) {
        if let Some(n) = &mut self.notice {
            if !n.completed {
                n.tail_claims.insert(claim_id);
            }
        }
    }

    pub fn record_successor_heartbeat(&mut self) {
        if let Some(n) = &mut self.notice {
            n.successor_heartbeat_seen = true;
        }
    }

    /// Complete graceful exit only when ALL tail claims resolved AND (notice period elapsed OR
    /// successor heartbeat observed, per §7.6).
    pub fn complete(&mut self, now_ts: u64) -> Result<(), WatcherError> {
        let n = self.notice.as_mut().ok_or_else(|| {
            WatcherError::GracefulExitViolation("cannot complete exit before announcing".into())
        })?;
        if n.completed {
            return Err(WatcherError::GracefulExitViolation(
                "graceful exit already completed".into(),
            ));
        }
        if !n.tail_claims.is_empty() {
            return Err(WatcherError::GracefulExitViolation(format!(
                "{} tail claim(s) still open inside challenge window (§7.6)",
                n.tail_claims.len()
            )));
        }
        if now_ts < n.earliest_exit_ts && !n.successor_heartbeat_seen {
            return Err(WatcherError::GracefulExitViolation(format!(
                "notice period ends at {} (now={now_ts}) and no successor heartbeat recorded",
                n.earliest_exit_ts
            )));
        }
        n.completed = true;
        Ok(())
    }
}

/// Public, BIP-340-signed epoch status output (§7.1, §7.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicStatusPayload {
    pub network: Network,
    pub epoch: u64,
    pub timestamp: u64,
    pub btc_height: u64,
    pub ledger_seq: u64,
    pub ledger_head_hash: [u8; 32],
    pub active_claims: usize,
    pub verified_clean_count: usize,
    pub disputes_filed_count: usize,
    pub disputes_won_count: usize,
    pub disputes_lost_count: usize,
    pub data_unavailable_flags: Vec<DataUnavailableFlag>,
    pub capital: CapitalAccountingSnapshot,
    pub trust_disclosure: TrustDisclosure,
    pub exit_notice: Option<GracefulExitNotice>,
    pub is_final_status: bool,
}

impl PublicStatusPayload {
    pub fn digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(768);
        buf.extend_from_slice(b"MCBW-STATUS-V2");
        buf.push(network_byte(self.network));
        buf.extend_from_slice(&self.epoch.to_be_bytes());
        buf.extend_from_slice(&self.timestamp.to_be_bytes());
        buf.extend_from_slice(&self.btc_height.to_be_bytes());
        buf.extend_from_slice(&self.ledger_seq.to_be_bytes());
        buf.extend_from_slice(&self.ledger_head_hash);
        buf.extend_from_slice(&(self.active_claims as u64).to_be_bytes());
        buf.extend_from_slice(&(self.verified_clean_count as u64).to_be_bytes());
        buf.extend_from_slice(&(self.disputes_filed_count as u64).to_be_bytes());
        buf.extend_from_slice(&(self.disputes_won_count as u64).to_be_bytes());
        buf.extend_from_slice(&(self.disputes_lost_count as u64).to_be_bytes());
        buf.extend_from_slice(&(self.data_unavailable_flags.len() as u64).to_be_bytes());
        for f in &self.data_unavailable_flags {
            buf.extend_from_slice(&f.claim_id.0);
            buf.extend_from_slice(&f.operator.0);
            buf.push(f.stage as u8);
            buf.extend_from_slice(&f.window_close_ts.to_be_bytes());
            push_len_prefixed(&mut buf, f.missing_detail.as_bytes());
        }
        buf.extend_from_slice(&self.capital.float_balance_sats.to_be_bytes());
        buf.extend_from_slice(&self.capital.reserved_dispute_sats.to_be_bytes());
        buf.extend_from_slice(&self.capital.available_float_sats.to_be_bytes());
        buf.extend_from_slice(&self.capital.watcher_bond_sats.to_be_bytes());
        buf.extend_from_slice(&self.capital.per_dispute_budget_sats.to_be_bytes());
        buf.extend_from_slice(&self.capital.low_float_alert_sats.to_be_bytes());
        buf.push(u8::from(self.capital.low_float_alert_active));
        buf.extend_from_slice(&self.capital.total_dispute_spend_sats.to_be_bytes());
        buf.extend_from_slice(&self.capital.total_slash_recovered_sats.to_be_bytes());
        buf.extend_from_slice(&self.capital.total_replenished_sats.to_be_bytes());
        buf.extend_from_slice(&self.capital.total_verification_fees_sats.to_be_bytes());
        push_len_prefixed(&mut buf, self.trust_disclosure.summary_line().as_bytes());
        match &self.exit_notice {
            None => buf.push(0),
            Some(n) => {
                buf.push(1);
                buf.extend_from_slice(&n.announced_ts.to_be_bytes());
                buf.extend_from_slice(&n.earliest_exit_ts.to_be_bytes());
                buf.push(u8::from(n.successor_heartbeat_seen));
                buf.push(u8::from(n.completed));
                buf.extend_from_slice(&(n.tail_claims.len() as u64).to_be_bytes());
                for id in &n.tail_claims {
                    buf.extend_from_slice(&id.0);
                }
            }
        }
        buf.push(u8::from(self.is_final_status));
        tagged_hash(STATUS_SIG_TAG, &buf)
    }

    pub fn to_json(&self, attestation_pubkey: &[u8; 32], sig: &[u8; 64]) -> String {
        let flags_json: Vec<String> = self
            .data_unavailable_flags
            .iter()
            .map(|f| {
                format!(
                    "{{\"claim_id\":\"{}\",\"operator\":\"{}\",\"stage\":\"{:?}\",\"window_close_ts\":{},\"missing\":\"{}\"}}",
                    hex_encode(&f.claim_id.0),
                    hex_encode(&f.operator.0),
                    f.stage,
                    f.window_close_ts,
                    escape_json(&f.missing_detail)
                )
            })
            .collect();
        format!(
            concat!(
                "{{",
                "\"epoch\":{},",
                "\"timestamp\":{},",
                "\"btc_height\":{},",
                "\"ledger_seq\":{},",
                "\"ledger_head_hash\":\"{}\",",
                "\"active_claims\":{},",
                "\"verified_clean_count\":{},",
                "\"disputes_filed\":{},",
                "\"disputes_won\":{},",
                "\"disputes_lost\":{},",
                "\"data_unavailable_flags\":[{}],",
                "\"capital\":{{\"float_balance_sats\":{},\"available_float_sats\":{},\"reserved_dispute_sats\":{},\"watcher_bond_sats\":{},\"low_float_alert\":{}}},",
                "\"trust_disclosure\":\"{}\",",
                "\"is_final_status\":{},",
                "\"attestation_pubkey\":\"{}\",",
                "\"bip340_signature\":\"{}\"",
                "}}"
            ),
            self.epoch,
            self.timestamp,
            self.btc_height,
            self.ledger_seq,
            hex_encode(&self.ledger_head_hash),
            self.active_claims,
            self.verified_clean_count,
            self.disputes_filed_count,
            self.disputes_won_count,
            self.disputes_lost_count,
            flags_json.join(","),
            self.capital.float_balance_sats,
            self.capital.available_float_sats,
            self.capital.reserved_dispute_sats,
            self.capital.watcher_bond_sats,
            self.capital.low_float_alert_active,
            escape_json(&self.trust_disclosure.summary_line()),
            self.is_final_status,
            hex_encode(attestation_pubkey),
            hex_encode(sig),
        )
    }
}

/// BIP-340-signed epoch status output verifiable by any third party (§7.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedStatusReport {
    pub payload: PublicStatusPayload,
    pub attestation_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

impl SignedStatusReport {
    pub fn sign(
        payload: PublicStatusPayload,
        attestation_sk: &SecretKey,
    ) -> Result<Self, WatcherError> {
        let digest = payload.digest();
        let signature = attestation_sk
            .sign_bip340(&digest)
            .map_err(WatcherError::SignatureError)?;
        Ok(Self {
            payload,
            attestation_pubkey: attestation_sk.xonly_pubkey(),
            signature,
        })
    }

    pub fn verify(&self) -> Result<(), WatcherError> {
        let digest = self.payload.digest();
        let ok = verify_bip340_schnorr(&self.attestation_pubkey, &digest, &self.signature)
            .map_err(WatcherError::SignatureError)?;
        if !ok {
            return Err(WatcherError::SignatureError(
                "invalid BIP-340 attestation signature on watcher status report".into(),
            ));
        }
        Ok(())
    }

    /// Evaluate dead-man liveness monitor (§7.1): returns `true` if > 6h silent (must emit "watcher down").
    pub fn is_dead_man_triggered(&self, now_ts: u64) -> bool {
        now_ts.saturating_sub(self.payload.timestamp) > DEAD_MAN_SILENCE_SECS
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::OperatorId;

    #[test]
    fn tampered_ledger_entry_fails_closed_on_verify_integrity() {
        let mut ledger = ClaimLedger::new();
        ledger.append(
            1_000,
            LedgerEvent::ClaimObserved {
                claim_id: ClaimId([0x01; 32]),
                operator: OperatorId([0x02; 32]),
                amount_sats: 1_000_000_000,
                confirmed_height: 900_000,
                window_close_ts: 1_129_600,
            },
        );
        ledger.verify_integrity().unwrap();
        ledger.tamper_entry_for_test(0);
        assert!(matches!(
            ledger.verify_integrity(),
            Err(WatcherError::ChainTampered { seq: 0 })
        ));
    }
}
