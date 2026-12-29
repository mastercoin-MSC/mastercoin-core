//! Wrapped-BTC (`mBTC`) Mastercoin L1 property profile, eligibility verifier,
//! and complete Federation `m-of-n` + BitVM2 bridge state machine
//! (BITVM-BRIDGE.md §§3–4, ready for native `mscp1...` shielding).
//!
//! Because `src/omnicore/privatetransfer.cpp` accepts ANY valid fungible Mastercoin
//! L1 property ID into the Plonky3 STARK pool (`mscp1...`), a non-freezable divisible
//! `mBTC` property works inside `mscp1...` with zero STARK circuit changes.
//!
//! This module implements BOTH backing tracks under one uniform safety gate:
//! 1. **Federation `m-of-n` (short-term / Signet-ready):** BIP-67 threshold vault +
//!    idempotent peg-in `Grant` / peg-out `Revoke` (to ANY Bitcoin address type:
//!    `1...`, `3...`, `bc1q...`, `bc1p...`) + `MCPR1`-compatible Proof-of-Reserve.
//!    Explicitly discloses `m-of-n` custodial trust.
//! 2. **BitVM2 / BitVM3 (long-term 1-of-N trust-minimized):** Fixed-tranche pre-signed
//!    vault graph monitored by `WatcherEngine` with live watcher health + council disclosure.

use crate::addr::{
    network_byte, reject_forbidden_destination, vault_address_commits_to_script_hash,
};
use crate::types::{BridgeInstanceId, TrustDisclosure, WatcherError};
use mastercoin_wire::address::{AddressKind, Network};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex::encode as hex_encode;
use std::collections::{BTreeMap, BTreeSet};

/// Minimum BIP-67 federation threshold (`m >= 2` to prevent single-key custody).
pub const MIN_FEDERATION_THRESHOLD: u16 = 2;
/// Maximum BIP-67 P2WSH multisig signer count (`n <= 15` standard script limit).
pub const MAX_FEDERATION_SIGNERS: u16 = 15;
/// Maximum basis points for 1:1 reserve ratio (10,000 bps = 100.00%).
pub const FULL_BACKING_BPS: u64 = 10_000;

/// Backing mode for an `mBTC` Mastercoin L1 property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MbtcBackingMode {
    /// Short-term BIP-67 `m-of-n` multisig federation vault + Proof-of-Reserve.
    FederationMultisig {
        bridge_name: String,
        threshold_m: u16,
        total_n: u16,
        bip67_vault_script_hash: [u8; 32],
        vault_address: String,
        por_max_stale_blocks: u64,
    },
    /// Long-term BitVM2 1-of-N trust-minimized pre-signed vault bridge.
    BitVm2 {
        bridge_name: String,
        instance_id: BridgeInstanceId,
        setup_signer_count: u16,
        tranche_sats: u64,
        challenge_window_secs: u64,
        active_watcher_count: u16,
        security_council_note: Option<String>,
        watcher_max_stale_blocks: u64,
    },
}

impl MbtcBackingMode {
    pub fn trust_disclosure(&self) -> TrustDisclosure {
        match self {
            MbtcBackingMode::FederationMultisig {
                bridge_name,
                threshold_m,
                total_n,
                ..
            } => TrustDisclosure::FederationMultisig {
                bridge_name: bridge_name.clone(),
                threshold_m: *threshold_m,
                total_n: *total_n,
                custody_warning:
                    "BTC reserves are custodied by m-of-n federation signers; no unilateral L1 force-exit"
                        .into(),
            },
            MbtcBackingMode::BitVm2 {
                bridge_name,
                setup_signer_count,
                challenge_window_secs,
                security_council_note,
                ..
            } => TrustDisclosure::BitVm2 {
                bridge_name: bridge_name.clone(),
                setup_signer_count: *setup_signer_count,
                challenge_window_secs: *challenge_window_secs,
                security_council_note: security_council_note.clone(),
            },
        }
    }
}

/// Snapshot of an `mBTC` L1 property and its live backing state evaluated by `verify_mbtc_profile`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MbtcPropertyProfile {
    pub network: Network,
    pub property_id: u32,
    pub divisible: bool,
    /// MUST be `false` (§4 rule 5): freezing would allow blocking `mscp1...` L1 `Unshield`.
    pub freezing_enabled: bool,
    pub issuer_of_record_pubkey: [u8; 32],
    /// Optional peg issuer key (if used as PEG-DESIGN bond collateral); must differ from issuer-of-record.
    pub peg_issuer_pubkey: Option<[u8; 32]>,
    /// Watcher attestation key; must differ from issuer-of-record (§6).
    pub watcher_attestation_pubkey: [u8; 32],
    /// Confirmed Bitcoin L1 balance currently locked in the vault(s).
    pub verified_vault_btc_sats: u64,
    /// Circulating total supply of `mBTC` on Mastercoin L1.
    pub total_mbtc_supply_sats: u64,
    /// Confirmed burns whose BTC payout has not yet left the vault.
    pub pending_pegouts_sats: u64,
    /// Blocks elapsed since last verified Proof-of-Reserve (`MCPR1`) or Watcher heartbeat.
    pub blocks_since_last_attestation: u64,
    pub backing: MbtcBackingMode,
}

/// Deterministic pass/fail verification receipt for an `mBTC` property before shielding into `mscp1...`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MbtcVerificationReceipt {
    pub safe_for_mscp1: bool,
    pub property_id: u32,
    pub reserve_ratio_bps: u64,
    pub trust_disclosure: TrustDisclosure,
    pub failure_reasons: Vec<String>,
}

impl MbtcPropertyProfile {
    /// Canonical digest of every field `verify-mbtc` must authenticate (H-8).
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(b"MBTC-PROFILE-V2");
        buf.push(network_byte(self.network));
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.push(u8::from(self.divisible));
        buf.push(u8::from(self.freezing_enabled));
        buf.extend_from_slice(&self.issuer_of_record_pubkey);
        match self.peg_issuer_pubkey {
            None => buf.push(0),
            Some(pk) => {
                buf.push(1);
                buf.extend_from_slice(&pk);
            }
        }
        buf.extend_from_slice(&self.watcher_attestation_pubkey);
        buf.extend_from_slice(&self.verified_vault_btc_sats.to_be_bytes());
        buf.extend_from_slice(&self.total_mbtc_supply_sats.to_be_bytes());
        buf.extend_from_slice(&self.pending_pegouts_sats.to_be_bytes());
        buf.extend_from_slice(&self.blocks_since_last_attestation.to_be_bytes());
        match &self.backing {
            MbtcBackingMode::FederationMultisig {
                bridge_name,
                threshold_m,
                total_n,
                bip67_vault_script_hash,
                vault_address,
                por_max_stale_blocks,
            } => {
                buf.push(1);
                buf.extend_from_slice(&(bridge_name.len() as u32).to_be_bytes());
                buf.extend_from_slice(bridge_name.as_bytes());
                buf.extend_from_slice(&threshold_m.to_be_bytes());
                buf.extend_from_slice(&total_n.to_be_bytes());
                buf.extend_from_slice(bip67_vault_script_hash);
                buf.extend_from_slice(&(vault_address.len() as u32).to_be_bytes());
                buf.extend_from_slice(vault_address.as_bytes());
                buf.extend_from_slice(&por_max_stale_blocks.to_be_bytes());
            }
            MbtcBackingMode::BitVm2 {
                bridge_name,
                instance_id,
                setup_signer_count,
                tranche_sats,
                challenge_window_secs,
                active_watcher_count,
                security_council_note,
                watcher_max_stale_blocks,
            } => {
                buf.push(2);
                buf.extend_from_slice(&(bridge_name.len() as u32).to_be_bytes());
                buf.extend_from_slice(bridge_name.as_bytes());
                buf.extend_from_slice(&instance_id.0);
                buf.extend_from_slice(&setup_signer_count.to_be_bytes());
                buf.extend_from_slice(&tranche_sats.to_be_bytes());
                buf.extend_from_slice(&challenge_window_secs.to_be_bytes());
                buf.extend_from_slice(&active_watcher_count.to_be_bytes());
                match security_council_note {
                    None => buf.push(0),
                    Some(n) => {
                        buf.push(1);
                        buf.extend_from_slice(&(n.len() as u32).to_be_bytes());
                        buf.extend_from_slice(n.as_bytes());
                    }
                }
                buf.extend_from_slice(&watcher_max_stale_blocks.to_be_bytes());
            }
        }
        sha256(&buf)
    }

    /// Enforce ALL BITVM-BRIDGE.md §3–§4 and `mscp1...` exit-safety invariants (fail-closed).
    pub fn verify(&self) -> MbtcVerificationReceipt {
        let mut reasons = Vec::new();
        let zero = [0u8; 32];

        if self.property_id == 0 {
            reasons.push("property_id must be a valid Mastercoin L1 property (> 0)".into());
        }
        if !self.divisible {
            reasons.push("mBTC property must be divisible to the satoshi (§4 rule 7)".into());
        }
        if self.freezing_enabled {
            reasons.push(
                "freezing_enabled=true is FORBIDDEN: issuer freezing can block mscp1... Unshield (§4 rule 5)"
                    .into(),
            );
        }
        if self.issuer_of_record_pubkey == zero {
            reasons.push("issuer_of_record_pubkey must be non-zero".into());
        }
        if self.watcher_attestation_pubkey == zero {
            reasons.push("watcher_attestation_pubkey must be non-zero".into());
        }
        if self.issuer_of_record_pubkey == self.watcher_attestation_pubkey {
            reasons.push(
                "issuer_of_record_pubkey must be separate from watcher_attestation_pubkey (§6)"
                    .into(),
            );
        }
        if let Some(peg_pk) = self.peg_issuer_pubkey {
            if peg_pk == zero {
                reasons.push("peg_issuer_pubkey must be non-zero when present".into());
            }
            if peg_pk == self.issuer_of_record_pubkey {
                reasons.push(
                    "issuer_of_record_pubkey must be independent of peg issuer (§4 rule 3)".into(),
                );
            }
            if peg_pk == self.watcher_attestation_pubkey {
                reasons.push(
                    "peg_issuer_pubkey must be independent of watcher_attestation_pubkey".into(),
                );
            }
        }
        let liabilities = match self
            .total_mbtc_supply_sats
            .checked_add(self.pending_pegouts_sats)
        {
            Some(v) => v,
            None => {
                reasons.push("mBTC supply + pending peg-out liabilities overflow".into());
                u64::MAX
            }
        };
        if self.verified_vault_btc_sats < liabilities {
            reasons.push(format!(
                "UNDERCOLLATERALIZED: vault holds {} sats < circulating {} + pending peg-outs {} = {} sats",
                self.verified_vault_btc_sats,
                self.total_mbtc_supply_sats,
                self.pending_pegouts_sats,
                liabilities
            ));
        }

        match &self.backing {
            MbtcBackingMode::FederationMultisig {
                threshold_m,
                total_n,
                bip67_vault_script_hash,
                vault_address,
                por_max_stale_blocks,
                ..
            } => {
                if *threshold_m < MIN_FEDERATION_THRESHOLD
                    || *total_n < *threshold_m
                    || *total_n > MAX_FEDERATION_SIGNERS
                {
                    reasons.push(format!(
                        "invalid BIP-67 federation quorum {threshold_m}-of-{total_n} (require 2 <= m <= n <= 15)"
                    ));
                }
                if *bip67_vault_script_hash == zero {
                    reasons.push("bip67_vault_script_hash must be non-zero".into());
                }
                if let Err(e) = vault_address_commits_to_script_hash(
                    vault_address,
                    self.network,
                    bip67_vault_script_hash,
                ) {
                    reasons.push(format!("vault address/script hash mismatch: {e}"));
                }
                if *por_max_stale_blocks == 0 {
                    reasons.push("por_max_stale_blocks must be > 0".into());
                } else if self.blocks_since_last_attestation > *por_max_stale_blocks {
                    reasons.push(format!(
                        "Proof-of-Reserve attestation stale: {} blocks > max {}",
                        self.blocks_since_last_attestation, por_max_stale_blocks
                    ));
                }
            }
            MbtcBackingMode::BitVm2 {
                instance_id,
                setup_signer_count,
                tranche_sats,
                challenge_window_secs,
                active_watcher_count,
                watcher_max_stale_blocks,
                ..
            } => {
                if instance_id.0 == zero {
                    reasons.push("BitVM2 instance_id must be non-zero".into());
                }
                if *setup_signer_count < 2 {
                    reasons
                        .push("BitVM2 setup_signer_count must be >= 2 for 1-of-N honesty".into());
                }
                if *tranche_sats == 0 {
                    reasons.push("BitVM2 tranche_sats must be > 0".into());
                }
                if *challenge_window_secs < crate::budget::TOTAL_WORST_CASE_BUDGET_SECS {
                    reasons.push(format!(
                        "BitVM2 challenge_window_secs ({challenge_window_secs}) < 21h watcher budget"
                    ));
                }
                if *active_watcher_count == 0 {
                    reasons.push(
                        "BitVM2 active_watcher_count is 0 (1-of-N safety unmonitored)".into(),
                    );
                }
                if *watcher_max_stale_blocks == 0 {
                    reasons.push("watcher_max_stale_blocks must be > 0".into());
                } else if self.blocks_since_last_attestation > *watcher_max_stale_blocks {
                    reasons.push(format!(
                        "BitVM2 watcher heartbeat stale: {} blocks > max {}",
                        self.blocks_since_last_attestation, watcher_max_stale_blocks
                    ));
                }
            }
        }

        let liabilities = self
            .total_mbtc_supply_sats
            .saturating_add(self.pending_pegouts_sats);
        let reserve_ratio_bps = if liabilities == 0 {
            FULL_BACKING_BPS
        } else {
            ((u128::from(self.verified_vault_btc_sats) * u128::from(FULL_BACKING_BPS))
                / u128::from(liabilities))
            .min(u128::from(u64::MAX)) as u64
        };

        MbtcVerificationReceipt {
            safe_for_mscp1: reasons.is_empty(),
            property_id: self.property_id,
            reserve_ratio_bps,
            trust_disclosure: self.backing.trust_disclosure(),
            failure_reasons: reasons,
        }
    }
}

/// Authorized 1:1 `mBTC` Omni `Grant` order generated by a confirmed BTC vault peg-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MbtcGrantOrder {
    pub deposit_txid: [u8; 32],
    pub deposit_vout: u32,
    pub property_id: u32,
    pub amount_sats: u64,
    /// Classical Bitcoin/Omni L1 recipient (`1...`/`3...` on mainnet; `m`/`n`/`2` on testnet/regtest).
    pub recipient_l1_address: String,
}

/// Authorized 1:1 BTC peg-out order generated by a confirmed `mBTC` Omni `Revoke`/burn.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MbtcPegoutOrder {
    pub burn_txid: [u8; 32],
    pub property_id: u32,
    pub amount_sats: u64,
    /// ANY valid Bitcoin L1 destination (`1...`, `3...`, `bc1q...`, `bc1p...`).
    pub btc_exit_address: String,
    pub exit_address_kind: AddressKind,
    pub broadcast_txid: Option<[u8; 32]>,
}

/// Deterministic Proof-of-Reserve snapshot compatible with `MCPR1` L1 reserve anchors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MbtcPorSnapshot {
    pub property_id: u32,
    pub block_height: u64,
    pub vault_btc_sats: u64,
    pub circulating_supply_sats: u64,
    pub reserve_ratio_bps: u64,
    pub pending_pegouts_count: usize,
    pub pending_pegouts_sats: u64,
    pub trust_disclosure: TrustDisclosure,
    pub snapshot_hash: [u8; 32],
}

/// Complete, idempotent Federation `m-of-n` `mBTC` bridge controller finishing out the
/// short-term federation model for native `mscp1...` shielding.
#[derive(Clone, Debug)]
pub struct FederationMbtcController {
    network: Network,
    property_id: u32,
    bridge_name: String,
    threshold_m: u16,
    total_n: u16,
    bip67_vault_script_hash: [u8; 32],
    vault_address: String,
    min_confirmations: u64,
    vault_btc_sats: u64,
    circulating_supply_sats: u64,
    processed_deposits: BTreeSet<([u8; 32], u32)>,
    grants: Vec<MbtcGrantOrder>,
    pegouts: BTreeMap<[u8; 32], MbtcPegoutOrder>,
}

impl FederationMbtcController {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: Network,
        property_id: u32,
        bridge_name: impl Into<String>,
        threshold_m: u16,
        total_n: u16,
        bip67_vault_script_hash: [u8; 32],
        vault_address: impl Into<String>,
        min_confirmations: u64,
    ) -> Result<Self, WatcherError> {
        if property_id == 0 {
            return Err(WatcherError::InvalidInput("property_id must be > 0".into()));
        }
        if threshold_m < MIN_FEDERATION_THRESHOLD
            || total_n < threshold_m
            || total_n > MAX_FEDERATION_SIGNERS
        {
            return Err(WatcherError::InvalidInput(format!(
                "invalid BIP-67 quorum {threshold_m}-of-{total_n}"
            )));
        }
        if bip67_vault_script_hash == [0u8; 32] {
            return Err(WatcherError::InvalidInput(
                "bip67_vault_script_hash must be non-zero".into(),
            ));
        }
        if min_confirmations == 0 {
            return Err(WatcherError::InvalidInput(
                "min_confirmations must be >= 1".into(),
            ));
        }
        let vault_address = vault_address.into();
        vault_address_commits_to_script_hash(&vault_address, network, &bip67_vault_script_hash)?;
        Ok(Self {
            network,
            property_id,
            bridge_name: bridge_name.into(),
            threshold_m,
            total_n,
            bip67_vault_script_hash,
            vault_address,
            min_confirmations,
            vault_btc_sats: 0,
            circulating_supply_sats: 0,
            processed_deposits: BTreeSet::new(),
            grants: Vec::new(),
            pegouts: BTreeMap::new(),
        })
    }

    pub fn vault_btc_sats(&self) -> u64 {
        self.vault_btc_sats
    }

    pub fn circulating_supply_sats(&self) -> u64 {
        self.circulating_supply_sats
    }

    pub fn pending_pegouts_sats(&self) -> u64 {
        self.pegouts
            .values()
            .filter(|o| o.broadcast_txid.is_none())
            .fold(0u64, |acc, o| acc.saturating_add(o.amount_sats))
    }

    pub fn grants(&self) -> &[MbtcGrantOrder] {
        &self.grants
    }

    pub fn pegout(&self, burn_txid: &[u8; 32]) -> Option<&MbtcPegoutOrder> {
        self.pegouts.get(burn_txid)
    }

    /// Register a confirmed Bitcoin L1 deposit to the BIP-67 vault and emit an exact 1:1
    /// `mBTC` Grant order to a classical Omni L1 recipient (`1...`/`3...` on mainnet).
    pub fn register_pegin_deposit(
        &mut self,
        deposit_txid: [u8; 32],
        deposit_vout: u32,
        amount_sats: u64,
        recipient_l1_address: &str,
        confirmations: u64,
    ) -> Result<MbtcGrantOrder, WatcherError> {
        if amount_sats == 0 {
            return Err(WatcherError::InvalidInput(
                "deposit amount must be > 0".into(),
            ));
        }
        if confirmations < self.min_confirmations {
            return Err(WatcherError::InvalidInput(format!(
                "deposit has {confirmations} confirmations < required {}",
                self.min_confirmations
            )));
        }
        let key = (deposit_txid, deposit_vout);
        if self.processed_deposits.contains(&key) {
            return Err(WatcherError::DuplicateReplay(format!(
                "deposit {}:{} already minted",
                hex_encode(&deposit_txid),
                deposit_vout
            )));
        }
        // Omni Class C v0.12.0.1 requires P2PKH/P2SH recipient outputs on L1 (rejects SegWit/Taproot).
        let parsed = reject_forbidden_destination(recipient_l1_address, self.network)?;
        if !matches!(parsed.kind, AddressKind::P2pkh(_) | AddressKind::P2sh(_)) {
            return Err(WatcherError::InvalidInput(format!(
                "Omni Class C mBTC Grant recipient must be classical P2PKH/P2SH (got {:?})",
                parsed.kind
            )));
        }

        let new_vault = self
            .vault_btc_sats
            .checked_add(amount_sats)
            .ok_or(WatcherError::ArithmeticOverflow("vault_btc_sats"))?;
        let new_supply = self
            .circulating_supply_sats
            .checked_add(amount_sats)
            .ok_or(WatcherError::ArithmeticOverflow("circulating_supply_sats"))?;
        self.processed_deposits.insert(key);
        self.vault_btc_sats = new_vault;
        self.circulating_supply_sats = new_supply;

        let order = MbtcGrantOrder {
            deposit_txid,
            deposit_vout,
            property_id: self.property_id,
            amount_sats,
            recipient_l1_address: recipient_l1_address.to_string(),
        };
        self.grants.push(order.clone());
        Ok(order)
    }

    /// Register a confirmed `mBTC` burn (`Revoke`) on Mastercoin L1 and queue a BIP-67
    /// `m-of-n` BTC peg-out to **ANY** standard Bitcoin address type (`1...`, `3...`, `bc1q...`, `bc1p...`).
    pub fn register_pegout_burn(
        &mut self,
        burn_txid: [u8; 32],
        amount_sats: u64,
        btc_exit_address: &str,
        confirmations: u64,
    ) -> Result<MbtcPegoutOrder, WatcherError> {
        if amount_sats == 0 {
            return Err(WatcherError::InvalidInput("burn amount must be > 0".into()));
        }
        if confirmations < self.min_confirmations {
            return Err(WatcherError::InvalidInput(format!(
                "burn has {confirmations} confirmations < required {}",
                self.min_confirmations
            )));
        }
        if self.pegouts.contains_key(&burn_txid) {
            return Err(WatcherError::DuplicateReplay(format!(
                "burn {} already queued",
                hex_encode(&burn_txid)
            )));
        }
        let parsed = reject_forbidden_destination(btc_exit_address, self.network)?;
        if amount_sats > self.circulating_supply_sats {
            return Err(WatcherError::SolvencyViolation {
                vault_sats: self.vault_btc_sats,
                supply_sats: self.circulating_supply_sats,
            });
        }
        // Decrement circulating supply immediately on confirmed burn; vault BTC leaves when payout broadcasts.
        self.circulating_supply_sats -= amount_sats;
        let order = MbtcPegoutOrder {
            burn_txid,
            property_id: self.property_id,
            amount_sats,
            btc_exit_address: btc_exit_address.to_string(),
            exit_address_kind: parsed.kind,
            broadcast_txid: None,
        };
        self.pegouts.insert(burn_txid, order.clone());
        Ok(order)
    }

    /// Reconcile a broadcast BIP-67 `m-of-n` BTC peg-out transaction (`miner_fee_sats` paid
    /// from the user's peg-out amount or separate operator fee buffer, never creating a reserve deficit!).
    pub fn mark_pegout_broadcast(
        &mut self,
        burn_txid: [u8; 32],
        payout_txid: [u8; 32],
        vault_debit_sats: u64,
    ) -> Result<(), WatcherError> {
        let already_broadcast = self
            .pegouts
            .get(&burn_txid)
            .ok_or_else(|| WatcherError::InvalidInput("unknown peg-out burn_txid".into()))?
            .broadcast_txid
            .is_some();
        if already_broadcast {
            return Err(WatcherError::DuplicateReplay(format!(
                "peg-out for burn {} already broadcast",
                hex_encode(&burn_txid)
            )));
        }
        if payout_txid == [0u8; 32] {
            return Err(WatcherError::InvalidInput(
                "payout_txid must be non-zero".into(),
            ));
        }
        let order_amount = self.pegouts.get(&burn_txid).unwrap().amount_sats;
        if vault_debit_sats == 0 || vault_debit_sats < order_amount {
            return Err(WatcherError::InvalidInput(format!(
                "vault_debit_sats ({vault_debit_sats}) must be >= peg-out amount ({order_amount})"
            )));
        }
        let new_vault = self.vault_btc_sats.checked_sub(vault_debit_sats).ok_or(
            WatcherError::SolvencyViolation {
                vault_sats: self.vault_btc_sats,
                supply_sats: self.circulating_supply_sats,
            },
        )?;
        // Strict solvency invariant: remaining vault BTC must cover all circulating supply + all other pending peg-outs.
        let other_pending: u64 = self
            .pegouts
            .iter()
            .filter(|(id, o)| **id != burn_txid && o.broadcast_txid.is_none())
            .fold(0u64, |acc, (_, o)| acc.saturating_add(o.amount_sats));
        let required_vault = self
            .circulating_supply_sats
            .checked_add(other_pending)
            .ok_or(WatcherError::ArithmeticOverflow("required_vault"))?;
        if new_vault < required_vault {
            return Err(WatcherError::SolvencyViolation {
                vault_sats: new_vault,
                supply_sats: required_vault,
            });
        }
        self.vault_btc_sats = new_vault;
        self.pegouts.get_mut(&burn_txid).unwrap().broadcast_txid = Some(payout_txid);
        Ok(())
    }

    /// Reverse a peg-in whose deposit was reorged out (M-2). Fails if already rolled back.
    pub fn rollback_pegin_deposit(
        &mut self,
        deposit_txid: [u8; 32],
        deposit_vout: u32,
    ) -> Result<(), WatcherError> {
        let key = (deposit_txid, deposit_vout);
        if !self.processed_deposits.remove(&key) {
            return Err(WatcherError::InvalidInput(
                "unknown deposit for rollback".into(),
            ));
        }
        let idx = self
            .grants
            .iter()
            .position(|g| g.deposit_txid == deposit_txid && g.deposit_vout == deposit_vout)
            .ok_or_else(|| WatcherError::InvalidInput("grant missing for rollback".into()))?;
        let amount = self.grants[idx].amount_sats;
        self.grants.remove(idx);
        self.vault_btc_sats = self
            .vault_btc_sats
            .checked_sub(amount)
            .ok_or(WatcherError::ArithmeticOverflow("vault rollback"))?;
        self.circulating_supply_sats = self
            .circulating_supply_sats
            .checked_sub(amount)
            .ok_or(WatcherError::ArithmeticOverflow("supply rollback"))?;
        Ok(())
    }

    /// Reverse an unpaid peg-out burn that was reorged out (M-2).
    pub fn rollback_pegout_burn(&mut self, burn_txid: [u8; 32]) -> Result<(), WatcherError> {
        let order = self
            .pegouts
            .get(&burn_txid)
            .ok_or_else(|| WatcherError::InvalidInput("unknown burn for rollback".into()))?;
        if order.broadcast_txid.is_some() {
            return Err(WatcherError::InvalidInput(
                "cannot roll back a peg-out whose payout already broadcast".into(),
            ));
        }
        let amount = order.amount_sats;
        self.pegouts.remove(&burn_txid);
        self.circulating_supply_sats = self
            .circulating_supply_sats
            .checked_add(amount)
            .ok_or(WatcherError::ArithmeticOverflow("supply restore"))?;
        Ok(())
    }

    /// Export a deterministic `MCPR1`-compatible Proof-of-Reserve snapshot.
    pub fn export_por_snapshot(&self, block_height: u64) -> MbtcPorSnapshot {
        let mut pending_count = 0usize;
        let mut pending_sats = 0u64;
        for o in self.pegouts.values() {
            if o.broadcast_txid.is_none() {
                pending_count += 1;
                pending_sats = pending_sats.saturating_add(o.amount_sats);
            }
        }
        let total_liabilities = self.circulating_supply_sats.saturating_add(pending_sats);
        let ratio_bps = if total_liabilities == 0 {
            FULL_BACKING_BPS
        } else {
            ((u128::from(self.vault_btc_sats) * u128::from(FULL_BACKING_BPS))
                / u128::from(total_liabilities))
            .min(u128::from(u64::MAX)) as u64
        };
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"MBTC-POR-V2");
        buf.push(network_byte(self.network));
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&block_height.to_be_bytes());
        buf.extend_from_slice(&self.bip67_vault_script_hash);
        buf.extend_from_slice(&self.vault_btc_sats.to_be_bytes());
        buf.extend_from_slice(&self.circulating_supply_sats.to_be_bytes());
        buf.extend_from_slice(&pending_sats.to_be_bytes());
        let snapshot_hash = sha256(&buf);
        MbtcPorSnapshot {
            property_id: self.property_id,
            block_height,
            vault_btc_sats: self.vault_btc_sats,
            circulating_supply_sats: self.circulating_supply_sats,
            reserve_ratio_bps: ratio_bps,
            pending_pegouts_count: pending_count,
            pending_pegouts_sats: pending_sats,
            trust_disclosure: TrustDisclosure::FederationMultisig {
                bridge_name: self.bridge_name.clone(),
                threshold_m: self.threshold_m,
                total_n: self.total_n,
                custody_warning:
                    "BTC reserves are custodied by m-of-n federation signers; no unilateral L1 force-exit"
                        .into(),
            },
            snapshot_hash,
        }
    }

    /// Build a live `MbtcPropertyProfile` view suitable for `MbtcPropertyProfile::verify()`.
    pub fn to_property_profile(
        &self,
        issuer_of_record_pubkey: [u8; 32],
        watcher_attestation_pubkey: [u8; 32],
        blocks_since_last_attestation: u64,
        por_max_stale_blocks: u64,
    ) -> MbtcPropertyProfile {
        MbtcPropertyProfile {
            network: self.network,
            property_id: self.property_id,
            divisible: true,
            freezing_enabled: false,
            issuer_of_record_pubkey,
            peg_issuer_pubkey: None,
            watcher_attestation_pubkey,
            verified_vault_btc_sats: self.vault_btc_sats,
            total_mbtc_supply_sats: self.circulating_supply_sats,
            pending_pegouts_sats: self.pending_pegouts_sats(),
            blocks_since_last_attestation,
            backing: MbtcBackingMode::FederationMultisig {
                bridge_name: self.bridge_name.clone(),
                threshold_m: self.threshold_m,
                total_n: self.total_n,
                bip67_vault_script_hash: self.bip67_vault_script_hash,
                vault_address: self.vault_address.clone(),
                por_max_stale_blocks,
            },
        }
    }
}
