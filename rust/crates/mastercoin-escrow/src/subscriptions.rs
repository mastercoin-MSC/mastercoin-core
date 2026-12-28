//! Chained On-Chain Milestone Escrow, Delivery-Triggered Adaptor Release &
//! Non-Custodial Subscriptions (`COMMERCE-PRIMITIVES.md` Track 3).
//!
//! Zero L1 consensus changes (100% mainnet-valid on Omni Core `v0.12.0.1` today):
//! - **Part A — Chained Milestone Escrow & Delivery-Triggered Release:**
//!   Up to [`MAX_MILESTONE_TRANCHES`] ordered payout tranches over a single funded
//!   `2-of-3` (`Standard2Of3`) or `3-of-5` (`Panel3Of5`) P2SH escrow lock, chained via
//!   Type 0 `SimpleSend` continuation UTXOs (`vout[1] = escrow P2SH`, `vout[last] = recipient`),
//!   paired with per-tranche remaining-balance pre-signed `nLockTime` buyer refunds and three
//!   settlement triggers:
//!   1. [`MilestoneReleaseTrigger::CounterpartyCosign`] — standard M-of-N multisig co-signing.
//!   2. [`MilestoneReleaseTrigger::DoorstepQrConfirmation`] — buyer pre-signs an ECDSA adaptor
//!      signature under `delivery_point = delivery_secret * G`; revealing `delivery_secret` via
//!      a doorstep QR code lets the seller finalize and broadcast in 1 step without arbiter
//!      involvement.
//!   3. [`MilestoneReleaseTrigger::CarrierOracleAttestation`] — buyer pre-signs an ECDSA adaptor
//!      signature under the deterministic DLC anticipated outcome point `S = R_O + e * P_O`
//!      (matching [`crate::dlc`]); the seller unlocks the buyer's signature as soon as the
//!      carrier oracle publishes its Schnorr attestation scalar `s`.
//! - **Part B — Non-Custodial Subscriptions & Retainers:**
//!   Buyer-signed [`SubscriptionMandate`], merchant-signed [`RecurringInvoiceRequest`],
//!   offline-verifiable [`SubscriptionCancellationReceipt`], and bounded local wallet controller
//!   [`SubscriptionBook`] enforcing zero merchant pull custody, per-period & lifetime spend caps,
//!   anti-replay period tracking, premature early-charge rejection, 1-tap pause/resume/cancel,
//!   and explicit user approval when `auto_approve_under_cap == false`.

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_tx::builder::{build_simple_send, BuildSimpleSendRequest, UtxoInput};
use mastercoin_tx::crypto::{
    ecdsa_adaptor_decrypt, ecdsa_adaptor_extract, ecdsa_adaptor_sign, ecdsa_adaptor_verify,
    secp_point_from_scalar, secp_schnorr_attest_scalar, secp_schnorr_outcome_point, tagged_hash,
    validate_compressed_pubkey, verify_ecdsa_der, EcdsaAdaptorSig, SecretKey,
};
use mastercoin_tx::sighash::SIGHASH_ALL;
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::dust::DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, MAX_MONEY_SATS};

use crate::commerce_link::QrCode;
use crate::dlc::{DLC_OUTCOME_TAG, MAX_DLC_LABEL_BYTES};
use crate::flow::{
    build_refund_tx, build_release_agent_fee_tx, build_settlement_leg, txid_of, EscrowSpendDraft,
    EscrowTerms, SettlementLeg, LOCKTIME_ENABLED_SEQUENCE,
};
use crate::multisig::{
    legacy_p2sh_sighash, verify_p2sh_multisig_script_sig, EscrowScript, PartialSig,
};

/// Maximum number of ordered milestone tranches per [`MilestoneEscrowSchedule`].
pub const MAX_MILESTONE_TRANCHES: usize = 16;

/// Maximum UTF-8 byte length of a milestone tranche `label` or subscription `merchant_label`.
pub const MAX_MILESTONE_LABEL_LEN: usize = 80;

/// Maximum UTF-8 byte length of `SubscriptionMandate::merchant_label`.
pub const MAX_SUBSCRIPTION_LABEL_LEN: usize = 80;

/// Minimum recurring billing period duration in seconds (1 minute).
pub const MIN_SUBSCRIPTION_PERIOD_SECONDS: u64 = 60;

/// Maximum recurring billing period duration in seconds (365 days).
pub const MAX_SUBSCRIPTION_PERIOD_SECONDS: u64 = 31_536_000;

/// Maximum number of concurrently tracked mandates in a [`SubscriptionBook`].
pub const MAX_TRACKED_SUBSCRIPTIONS: usize = 256;

/// Hard upper bound on settled billing periods stored per tracked subscription.
pub const MAX_SETTLED_PERIODS_PER_SUBSCRIPTION: usize = 4_096;

/// Hard upper bound on a doorstep delivery QR payload URI in bytes.
pub const MAX_DOORSTEP_QR_URI_LEN: usize = 512;

/// Omni consensus signed 64-bit token amount ceiling (`i64::MAX as u64`).
pub const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

/// Bitcoin `nLockTime` threshold separating block heights (`< 500_000_000`) from UNIX timestamps.
const LOCKTIME_THRESHOLD: u32 = 500_000_000;

/// Protocol version `1` for [`SubscriptionMandate`].
pub const SUBSCRIPTION_MANDATE_VERSION: u8 = 1;
/// Protocol version `1` for [`RecurringInvoiceRequest`].
pub const RECURRING_INVOICE_VERSION: u8 = 1;
/// Protocol version `1` for [`SubscriptionCancellationReceipt`].
pub const SUBSCRIPTION_CANCEL_VERSION: u8 = 1;

/// Null-terminated domain separation tag for [`SubscriptionMandate`] buyer signatures.
pub const SUBSCRIPTION_MANDATE_DOMAIN: &[u8] = b"Mastercoin:SubscriptionMandate:v1\0";
/// Null-terminated domain separation tag for [`RecurringInvoiceRequest`] merchant signatures.
pub const RECURRING_INVOICE_DOMAIN: &[u8] = b"Mastercoin:RecurringInvoice:v1\0";
/// Null-terminated domain separation tag for [`SubscriptionCancellationReceipt`] buyer signatures.
pub const SUBSCRIPTION_CANCEL_DOMAIN: &[u8] = b"Mastercoin:SubscriptionCancel:v1\0";
/// Null-terminated domain separation tag for [`DoorstepDeliveryPair`] QR payload checksums.
pub const DOORSTEP_QR_DOMAIN: &[u8] = b"Mastercoin:DoorstepDeliveryQr:v1\0";

const DOORSTEP_QR_PREFIX: &str = "mastercoin://delivery-confirm?";
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;

/// Mainnet Exodus HASH160 (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`).
const EXODUS_MAINNET_PKH: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];

/// Testnet/regtest Exodus HASH160 (`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
const EXODUS_TESTNET_PKH: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

/// Big-endian secp256k1 group order `n`.
const SECP256K1_N_BE: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// Constant-time 32-byte array equality comparison.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    let mut i = 0;
    while i < 32 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Zeroize a mutable byte slice via volatile writes and a compiler fence so the optimizer
/// cannot elide secret wiping on drop.
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn validate_nonzero_scalar_lt_n(scalar: &[u8; 32], label: &str) -> Result<(), String> {
    if scalar.iter().all(|&b| b == 0) || *scalar >= SECP256K1_N_BE {
        return Err(format!("{} must be in secp256k1 scalar range 1..n", label));
    }
    Ok(())
}

fn validate_printable_label(s: &str, max_bytes: usize, field_name: &str) -> Result<(), String> {
    if s.is_empty() || s.len() > max_bytes {
        return Err(format!(
            "{} length {} bytes must be in 1..={}",
            field_name,
            s.len(),
            max_bytes
        ));
    }
    if s.trim().is_empty() {
        return Err(format!(
            "{} must contain at least one non-whitespace character",
            field_name
        ));
    }
    if s.chars().any(|c| c.is_control()) {
        return Err(format!(
            "{} must not contain control characters",
            field_name
        ));
    }
    Ok(())
}

fn validate_omni_amount(amount: u64, field_name: &str) -> Result<(), String> {
    if amount == 0 || amount > MAX_INT_8_BYTES {
        return Err(format!(
            "{} ({}) must be in Omni consensus range 1..={}",
            field_name, amount, MAX_INT_8_BYTES
        ));
    }
    Ok(())
}

fn validate_btc_sats(sats: u64, field_name: &str) -> Result<(), String> {
    if sats > MAX_MONEY_SATS {
        return Err(format!(
            "{} ({}) exceeds Bitcoin MAX_MONEY_SATS ({})",
            field_name, sats, MAX_MONEY_SATS
        ));
    }
    Ok(())
}

fn networks_compatible_for_address(addr: &Address, expected_network: Network) -> bool {
    let is_witness = matches!(
        addr.kind,
        AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
    );
    // Bech32/Bech32m HRPs distinguish Testnet (`tb`) vs Regtest (`bcrt`), whereas Base58 P2PKH/P2SH
    // share version bytes (0x6f / 0xc4) across Testnet and Regtest.
    if is_witness {
        addr.network == expected_network
    } else {
        (addr.network == Network::Mainnet) == (expected_network == Network::Mainnet)
    }
}

fn is_exodus_address(addr: &Address) -> bool {
    match addr.kind {
        AddressKind::P2pkh(h) => h == EXODUS_MAINNET_PKH || h == EXODUS_TESTNET_PKH,
        AddressKind::P2sh(_)
        | AddressKind::P2wpkh(_)
        | AddressKind::P2wsh(_)
        | AddressKind::P2tr(_) => false,
    }
}

/// Validate an Omni Class C token recipient address:
/// - Matches `expected_network`
/// - Never equals `forbidden_self_spk` (when provided, e.g. escrow P2SH self-send trap)
/// - Never `ExodusAddress` (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P` / `mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`)
/// - On `Network::Mainnet`, rejects native witness (`P2wpkh`/`P2wsh`/`P2tr`) recipients because
///   Omni Core `v0.12.0.1` ignores mainnet witness outputs during Class C reference selection.
pub fn validate_class_c_recipient_address(
    addr: &Address,
    expected_network: Network,
    forbidden_self_spk: Option<&[u8]>,
    field_name: &str,
) -> Result<(), String> {
    if !networks_compatible_for_address(addr, expected_network) {
        return Err(format!(
            "{} network {:?} does not match expected network {:?}",
            field_name, addr.network, expected_network
        ));
    }
    if let Some(self_spk) = forbidden_self_spk {
        if addr.script_pubkey() == self_spk {
            return Err(format!(
                "{} must not equal the escrow/self address (would trap or misroute tokens)",
                field_name
            ));
        }
    }
    if is_exodus_address(addr) {
        return Err(format!(
            "{} must not be the Omni ExodusAddress (omnicored skips Exodus during Class C reference selection)",
            field_name
        ));
    }
    let is_witness = matches!(
        addr.kind,
        AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_)
    );
    if (expected_network == Network::Mainnet || addr.network == Network::Mainnet) && is_witness {
        return Err(format!(
            "{} cannot use native SegWit/Taproot on Mainnet (omnicored v0.12.0.1 ignores witness outputs during Class C reference selection; use P2PKH or P2SH-P2WPKH)",
            field_name
        ));
    }
    Ok(())
}

fn network_tag(net: Network) -> u8 {
    match net {
        Network::Mainnet => 0x01,
        Network::Testnet => 0x02,
        Network::Regtest => 0x03,
    }
}

/// Canonical injective encoding of an [`Address`] (`1B network || 1B kind || 4B len_be || payload`)
/// for domain-separated cryptographic signing preimages.
fn encode_address_preimage(out: &mut Vec<u8>, addr: &Address) {
    out.push(network_tag(addr.network));
    match &addr.kind {
        AddressKind::P2pkh(h) => {
            out.push(0x01);
            out.extend_from_slice(&(h.len() as u32).to_be_bytes());
            out.extend_from_slice(h);
        }
        AddressKind::P2sh(h) => {
            out.push(0x02);
            out.extend_from_slice(&(h.len() as u32).to_be_bytes());
            out.extend_from_slice(h);
        }
        AddressKind::P2wpkh(h) => {
            out.push(0x03);
            out.extend_from_slice(&(h.len() as u32).to_be_bytes());
            out.extend_from_slice(h);
        }
        AddressKind::P2wsh(h) => {
            out.push(0x04);
            out.extend_from_slice(&(h.len() as u32).to_be_bytes());
            out.extend_from_slice(h);
        }
        AddressKind::P2tr(xonly) => {
            out.push(0x05);
            out.extend_from_slice(&(xonly.len() as u32).to_be_bytes());
            out.extend_from_slice(xonly);
        }
    }
}

fn encode_len_prefixed_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn decode_canonical_lower_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N], String> {
    if s.len() != N * 2 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "{} must be {} canonical lowercase hex characters",
            label,
            N * 2
        ));
    }
    let raw = hex::decode(s).map_err(|e| format!("invalid {}: {}", label, e))?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(&raw);
    Ok(arr)
}

// ============================================================================
// Part A: Chained On-Chain Milestone Escrow & Delivery-Triggered Release
// ============================================================================

/// Zeroizing `(delivery_secret, delivery_point = delivery_secret * G)` keypair for
/// [`MilestoneReleaseTrigger::DoorstepQrConfirmation`].
///
/// The buyer generates a [`DoorstepDeliveryPair`], commits `delivery_point` inside the tranche
/// schedule, and pre-signs an ECDSA adaptor signature on the tranche release transaction.
/// At physical handoff (or digital sign-off), the buyer displays a QR code containing
/// `delivery_secret`, allowing the seller to decrypt the buyer's adaptor signature and settle
/// the tranche immediately on-chain without arbiter involvement.
pub struct DoorstepDeliveryPair {
    secret: [u8; 32],
    delivery_point: [u8; 33],
}

impl Clone for DoorstepDeliveryPair {
    fn clone(&self) -> Self {
        Self {
            secret: self.secret,
            delivery_point: self.delivery_point,
        }
    }
}

impl Drop for DoorstepDeliveryPair {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.secret);
    }
}

impl std::fmt::Debug for DoorstepDeliveryPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoorstepDeliveryPair")
            .field("secret", &"<redacted>")
            .field("delivery_point", &hex::encode(&self.delivery_point))
            .finish()
    }
}

impl DoorstepDeliveryPair {
    /// Construct a [`DoorstepDeliveryPair`] from a 32-byte non-zero secp256k1 scalar `< n`.
    pub fn from_secret(mut delivery_secret: [u8; 32]) -> Result<Self, String> {
        if let Err(e) = validate_nonzero_scalar_lt_n(&delivery_secret, "delivery_secret") {
            zeroize_bytes(&mut delivery_secret);
            return Err(e);
        }
        let delivery_point = match secp_point_from_scalar(&delivery_secret) {
            Ok(pt) => pt,
            Err(e) => {
                zeroize_bytes(&mut delivery_secret);
                return Err(e);
            }
        };
        Ok(Self {
            secret: delivery_secret,
            delivery_point,
        })
    }

    /// Borrow the 32-byte secret adaptor scalar `t` (`T = t * G`).
    pub fn delivery_secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Return the 33-byte compressed secp256k1 adaptor point `T = delivery_secret * G`.
    pub fn delivery_point(&self) -> [u8; 33] {
        self.delivery_point
    }

    fn qr_mac(escrow_txid: &[u8; 32], tranche_index: u32, secret: &[u8; 32]) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(DOORSTEP_QR_DOMAIN.len() + 32 + 4 + 32);
        preimage.extend_from_slice(DOORSTEP_QR_DOMAIN);
        preimage.extend_from_slice(escrow_txid);
        preimage.extend_from_slice(&tranche_index.to_be_bytes());
        preimage.extend_from_slice(secret);
        sha256(&preimage)
    }

    /// Encode a domain-bound, checksummed doorstep QR URI for `(escrow_txid, tranche_index)`.
    pub fn to_qr_payload(&self, escrow_txid: &[u8; 32], tranche_index: u32) -> String {
        let tag = Self::qr_mac(escrow_txid, tranche_index, &self.secret);
        format!(
            "{}txid={}&tranche={}&secret={}&cs={}",
            DOORSTEP_QR_PREFIX,
            hex::encode(escrow_txid),
            tranche_index,
            hex::encode(&self.secret),
            hex::encode(&tag)
        )
    }

    /// Render the doorstep handoff confirmation directly as a scannable Level-M [`QrCode`].
    pub fn to_qr_matrix(
        &self,
        escrow_txid: &[u8; 32],
        tranche_index: u32,
    ) -> Result<QrCode, String> {
        let uri = self.to_qr_payload(escrow_txid, tranche_index);
        QrCode::encode_byte_m(uri.as_bytes())
    }

    /// Parse and authenticate a doorstep QR URI against `(expected_escrow_txid, expected_tranche_index)`
    /// in constant time, failing closed on truncation, wrong tranche, wrong escrow, or tampered secret.
    pub fn from_qr_payload(
        payload: &str,
        expected_escrow_txid: &[u8; 32],
        expected_tranche_index: u32,
    ) -> Result<Self, String> {
        if payload.is_empty() || payload.len() > MAX_DOORSTEP_QR_URI_LEN {
            return Err(format!(
                "doorstep QR URI length {} out of bounds 1..={}",
                payload.len(),
                MAX_DOORSTEP_QR_URI_LEN
            ));
        }
        let query = payload
            .strip_prefix(DOORSTEP_QR_PREFIX)
            .ok_or_else(|| "invalid doorstep QR URI scheme prefix".to_string())?;

        let mut txid_opt: Option<[u8; 32]> = None;
        let mut tranche_opt: Option<u32> = None;
        let mut secret_opt: Option<[u8; 32]> = None;
        let mut cs_opt: Option<[u8; 32]> = None;

        for kv in query.split('&') {
            let (k, v) = kv
                .split_once('=')
                .ok_or_else(|| "malformed key=value pair in doorstep QR URI".to_string())?;
            match k {
                "txid" => {
                    if txid_opt.is_some() {
                        return Err("duplicate 'txid' parameter in doorstep QR URI".to_string());
                    }
                    txid_opt = Some(decode_canonical_lower_hex_fixed::<32>(v, "txid")?);
                }
                "tranche" => {
                    if tranche_opt.is_some() {
                        return Err("duplicate 'tranche' parameter in doorstep QR URI".to_string());
                    }
                    if v.is_empty()
                        || !v.bytes().all(|b| b.is_ascii_digit())
                        || (v.len() > 1 && v.starts_with('0'))
                    {
                        return Err("non-canonical decimal 'tranche' in doorstep QR URI".to_string());
                    }
                    tranche_opt = Some(
                        v.parse::<u32>()
                            .map_err(|_| "invalid 'tranche' index in doorstep QR URI".to_string())?,
                    );
                }
                "secret" => {
                    if secret_opt.is_some() {
                        return Err("duplicate 'secret' parameter in doorstep QR URI".to_string());
                    }
                    secret_opt = Some(decode_canonical_lower_hex_fixed::<32>(v, "secret")?);
                }
                "cs" => {
                    if cs_opt.is_some() {
                        return Err("duplicate 'cs' parameter in doorstep QR URI".to_string());
                    }
                    cs_opt = Some(decode_canonical_lower_hex_fixed::<32>(v, "cs")?);
                }
                other => {
                    return Err(format!(
                        "unknown parameter '{}' in doorstep QR URI",
                        other
                    ));
                }
            }
        }

        let txid = txid_opt.ok_or_else(|| "missing 'txid' in doorstep QR URI".to_string())?;
        let tranche =
            tranche_opt.ok_or_else(|| "missing 'tranche' in doorstep QR URI".to_string())?;
        let mut secret =
            secret_opt.ok_or_else(|| "missing 'secret' in doorstep QR URI".to_string())?;
        let cs = cs_opt.ok_or_else(|| "missing 'cs' in doorstep QR URI".to_string())?;

        if !ct_eq_32(&txid, expected_escrow_txid) {
            zeroize_bytes(&mut secret);
            return Err("doorstep QR escrow_txid does not match expected escrow".to_string());
        }
        if tranche != expected_tranche_index {
            zeroize_bytes(&mut secret);
            return Err(format!(
                "doorstep QR tranche index {} does not match expected tranche {}",
                tranche, expected_tranche_index
            ));
        }

        let expected_cs = Self::qr_mac(&txid, tranche, &secret);
        if !ct_eq_32(&cs, &expected_cs) {
            zeroize_bytes(&mut secret);
            return Err("doorstep QR checksum verification failed".to_string());
        }

        Self::from_secret(secret)
    }
}

/// Settlement authorization mechanism for an individual milestone tranche.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MilestoneReleaseTrigger {
    /// Standard M-of-N (`2-of-3` or `3-of-5`) co-signing via [`crate::flow::sign_escrow_input`]
    /// and [`crate::flow::finalize_escrow_spend`].
    CounterpartyCosign,
    /// Buyer pre-signs an ECDSA adaptor signature encrypted under `delivery_point = delivery_secret * G`.
    /// At physical or digital handoff, revealing `delivery_secret` (e.g. via QR code) lets the seller
    /// decrypt the buyer's signature and finalize the release in 1 step without arbiter involvement.
    DoorstepQrConfirmation {
        delivery_point: [u8; 33],
    },
    /// Buyer pre-signs an ECDSA adaptor signature encrypted under the carrier oracle's deterministic
    /// anticipated outcome point `S = R_O + e * P_O` (matching [`crate::dlc`]). Once the carrier
    /// oracle publishes its Schnorr attestation scalar `s` for `(event_id, delivered_outcome)`,
    /// the seller unlocks the buyer's signature and broadcasts immediately.
    CarrierOracleAttestation {
        oracle_pubkey: [u8; 33],
        event_id: String,
        delivered_outcome: String,
    },
}

impl MilestoneReleaseTrigger {
    /// Validate all curve points and string bounds on this release trigger.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::CounterpartyCosign => Ok(()),
            Self::DoorstepQrConfirmation { delivery_point } => {
                validate_compressed_pubkey(delivery_point)
                    .map_err(|e| format!("invalid DoorstepQrConfirmation delivery_point: {}", e))
            }
            Self::CarrierOracleAttestation {
                oracle_pubkey,
                event_id,
                delivered_outcome,
            } => {
                validate_compressed_pubkey(oracle_pubkey)
                    .map_err(|e| format!("invalid CarrierOracleAttestation oracle_pubkey: {}", e))?;
                validate_printable_label(event_id, MAX_DLC_LABEL_BYTES, "carrier event_id")?;
                validate_printable_label(
                    delivered_outcome,
                    MAX_DLC_LABEL_BYTES,
                    "carrier delivered_outcome",
                )
            }
        }
    }

    /// Resolve the 33-byte compressed ECDSA adaptor encryption point `T` for this trigger:
    /// - `CounterpartyCosign` -> `Ok(None)` (rejects unexpected `carrier_nonce_point`)
    /// - `DoorstepQrConfirmation` -> `Ok(Some(delivery_point))` (rejects unexpected `carrier_nonce_point`)
    /// - `CarrierOracleAttestation` -> requires `carrier_nonce_point` (`R_O = r_O * G`) and returns
    ///   `Ok(Some(carrier_oracle_outcome_point(...)))` matching [`crate::dlc`].
    pub fn resolve_adaptor_point(
        &self,
        carrier_nonce_point: Option<&[u8; 33]>,
    ) -> Result<Option<[u8; 33]>, String> {
        self.validate()?;
        match self {
            Self::CounterpartyCosign => {
                if carrier_nonce_point.is_some() {
                    return Err(
                        "CounterpartyCosign trigger does not accept a carrier_nonce_point"
                            .to_string(),
                    );
                }
                Ok(None)
            }
            Self::DoorstepQrConfirmation { delivery_point } => {
                if carrier_nonce_point.is_some() {
                    return Err(
                        "DoorstepQrConfirmation trigger does not accept a carrier_nonce_point"
                            .to_string(),
                    );
                }
                Ok(Some(*delivery_point))
            }
            Self::CarrierOracleAttestation {
                oracle_pubkey,
                event_id,
                delivered_outcome,
            } => {
                let nonce_pt = carrier_nonce_point.ok_or_else(|| {
                    "CarrierOracleAttestation trigger requires carrier_nonce_point (R_O)"
                        .to_string()
                })?;
                let pt = carrier_oracle_outcome_point(
                    oracle_pubkey,
                    nonce_pt,
                    event_id,
                    delivered_outcome,
                )?;
                Ok(Some(pt))
            }
        }
    }
}

/// Compute the deterministic Schnorr DLC outcome challenge `e` matching [`crate::dlc::OracleAnnouncement::outcome_challenge`]:
///
/// ```text
/// H_tag("Mastercoin:DLC:Outcome:v1",
///     nonce_point (33B) || oracle_pubkey (33B) || u16_be(event_id) || event_id || u16_be(delivered_outcome) || delivered_outcome)
/// ```
pub fn carrier_oracle_outcome_challenge(
    oracle_pubkey: &[u8; 33],
    nonce_point: &[u8; 33],
    event_id: &str,
    delivered_outcome: &str,
) -> Result<[u8; 32], String> {
    validate_compressed_pubkey(oracle_pubkey)
        .map_err(|e| format!("invalid oracle_pubkey: {}", e))?;
    validate_compressed_pubkey(nonce_point).map_err(|e| format!("invalid nonce_point: {}", e))?;
    validate_printable_label(event_id, MAX_DLC_LABEL_BYTES, "event_id")?;
    validate_printable_label(
        delivered_outcome,
        MAX_DLC_LABEL_BYTES,
        "delivered_outcome",
    )?;

    let ev_bytes = event_id.as_bytes();
    let out_bytes = delivered_outcome.as_bytes();
    let mut preimage = Vec::with_capacity(33 + 33 + 2 + ev_bytes.len() + 2 + out_bytes.len());
    preimage.extend_from_slice(nonce_point);
    preimage.extend_from_slice(oracle_pubkey);
    preimage.extend_from_slice(&(ev_bytes.len() as u16).to_be_bytes());
    preimage.extend_from_slice(ev_bytes);
    preimage.extend_from_slice(&(out_bytes.len() as u16).to_be_bytes());
    preimage.extend_from_slice(out_bytes);
    Ok(tagged_hash(DLC_OUTCOME_TAG, &preimage))
}

/// Compute the carrier oracle's deterministic anticipated outcome point `S = R_O + e * P_O`
/// (byte-for-byte compatible with [`crate::dlc::OracleAnnouncement::anticipated_outcome_point`]).
pub fn carrier_oracle_outcome_point(
    oracle_pubkey: &[u8; 33],
    nonce_point: &[u8; 33],
    event_id: &str,
    delivered_outcome: &str,
) -> Result<[u8; 33], String> {
    let e =
        carrier_oracle_outcome_challenge(oracle_pubkey, nonce_point, event_id, delivered_outcome)?;
    secp_schnorr_outcome_point(nonce_point, oracle_pubkey, &e)
}

/// Produce and self-verify the carrier oracle's Schnorr attestation scalar
/// `s = (r_O + e * sk_O) mod n` for `(event_id, delivered_outcome)`, matching [`crate::dlc::OracleAttestation::sign`].
pub fn carrier_oracle_attest_delivery(
    oracle_sk: &SecretKey,
    nonce_secret: &[u8; 32],
    event_id: &str,
    delivered_outcome: &str,
) -> Result<[u8; 32], String> {
    validate_nonzero_scalar_lt_n(nonce_secret, "nonce_secret")?;
    let oracle_pk = oracle_sk.compressed_pubkey();
    let nonce_pt = secp_point_from_scalar(nonce_secret)?;
    let e = carrier_oracle_outcome_challenge(&oracle_pk, &nonce_pt, event_id, delivered_outcome)?;
    let scalar_s = secp_schnorr_attest_scalar(nonce_secret, oracle_sk, &e)?;
    let expected_pt = secp_schnorr_outcome_point(&nonce_pt, &oracle_pk, &e)?;
    let derived_pt = secp_point_from_scalar(&scalar_s)?;
    if derived_pt != expected_pt {
        return Err("carrier oracle attestation scalar self-verification failed".to_string());
    }
    Ok(scalar_s)
}

/// Specification of a single payout tranche within a [`MilestoneEscrowSchedule`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MilestoneTrancheSpec {
    /// Human-readable milestone description (`1..=80` UTF-8 bytes without control characters).
    pub label: String,
    /// Omni Class C recipient for this tranche (defaults to `terms.seller_address` via
    /// [`Self::for_seller`], or any valid split recipient such as a supplier or co-creator).
    pub recipient: Address,
    /// Omni atomic token units released in this tranche (`1..=MAX_INT_8_BYTES`).
    pub amount_atomic: u64,
    /// Bitcoin `nLockTime` (`> 0`, monotonically non-decreasing across tranches) after which
    /// all remaining unreleased tranches refund to `terms.buyer_address` if settlement stalls here.
    pub refund_locktime: u32,
    /// Authorization mechanism for releasing this tranche.
    pub trigger: MilestoneReleaseTrigger,
}

impl MilestoneTrancheSpec {
    /// Construct a tranche paying an explicit `recipient`.
    pub fn new(
        label: impl Into<String>,
        recipient: Address,
        amount_atomic: u64,
        refund_locktime: u32,
        trigger: MilestoneReleaseTrigger,
    ) -> Self {
        Self {
            label: label.into(),
            recipient,
            amount_atomic,
            refund_locktime,
            trigger,
        }
    }

    /// Construct a tranche defaulting `recipient` to `terms.seller_address`.
    pub fn for_seller(
        terms: &EscrowTerms,
        label: impl Into<String>,
        amount_atomic: u64,
        refund_locktime: u32,
        trigger: MilestoneReleaseTrigger,
    ) -> Self {
        Self {
            label: label.into(),
            recipient: terms.seller_address.clone(),
            amount_atomic,
            refund_locktime,
            trigger,
        }
    }
}

/// Validated multi-tranche milestone schedule over a single funded M-of-N P2SH escrow lock.
#[derive(Debug, Clone)]
pub struct MilestoneEscrowSchedule {
    pub terms: EscrowTerms,
    pub tranches: Vec<MilestoneTrancheSpec>,
    pub escrow_script: EscrowScript,
}

impl MilestoneEscrowSchedule {
    /// Validate `terms` and `tranches` and construct a [`MilestoneEscrowSchedule`].
    ///
    /// Enforces:
    /// - `terms.validate_and_script()`
    /// - `1 <= tranches.len() <= MAX_MILESTONE_TRANCHES` (16)
    /// - Checked conservation: `sum(tranche.amount_atomic) + terms.agent_fee_amount == terms.amount`
    /// - Monotonically non-decreasing, positive `refund_locktime` in a consistent `nLockTime` domain
    ///   (all block heights `< 500_000_000` or all UNIX timestamps `>= 500_000_000`)
    /// - Omni Class C recipient safety on `terms.buyer_address`, `terms.seller_address`, optional
    ///   `terms.agent_fee_address`, and every `tranche.recipient` (network match, no self-send to
    ///   `escrow_script.address`, no `ExodusAddress`, and no native witness recipient on `Network::Mainnet`).
    pub fn new(terms: EscrowTerms, tranches: Vec<MilestoneTrancheSpec>) -> Result<Self, String> {
        let escrow_script = Self::validate_components(&terms, &tranches)?;
        Ok(Self {
            terms,
            tranches,
            escrow_script,
        })
    }

    fn validate_components(
        terms: &EscrowTerms,
        tranches: &[MilestoneTrancheSpec],
    ) -> Result<EscrowScript, String> {
        let escrow_script = terms.validate_and_script()?;
        if tranches.is_empty() || tranches.len() > MAX_MILESTONE_TRANCHES {
            return Err(format!(
                "milestone schedule must contain 1..={} tranches, got {}",
                MAX_MILESTONE_TRANCHES,
                tranches.len()
            ));
        }

        let escrow_spk = &escrow_script.script_pubkey;
        validate_class_c_recipient_address(
            &terms.buyer_address,
            terms.network,
            Some(escrow_spk),
            "terms.buyer_address",
        )?;
        validate_class_c_recipient_address(
            &terms.seller_address,
            terms.network,
            Some(escrow_spk),
            "terms.seller_address",
        )?;
        if terms.agent_fee_amount > 0 {
            let fee_addr = terms
                .agent_fee_address
                .as_ref()
                .ok_or_else(|| "agent_fee_address required when agent_fee_amount > 0".to_string())?;
            validate_class_c_recipient_address(
                fee_addr,
                terms.network,
                Some(escrow_spk),
                "terms.agent_fee_address",
            )?;
        }

        let first_is_height = tranches[0].refund_locktime < LOCKTIME_THRESHOLD;
        let mut prev_locktime = 0u32;
        let mut tranche_sum = 0u64;

        for (idx, t) in tranches.iter().enumerate() {
            validate_printable_label(
                &t.label,
                MAX_MILESTONE_LABEL_LEN,
                &format!("tranches[{}].label", idx),
            )?;
            validate_omni_amount(t.amount_atomic, &format!("tranches[{}].amount_atomic", idx))?;
            if t.refund_locktime == 0 {
                return Err(format!(
                    "tranches[{}].refund_locktime must be > 0 for enforceable nLockTime refunds",
                    idx
                ));
            }
            let cur_is_height = t.refund_locktime < LOCKTIME_THRESHOLD;
            if cur_is_height != first_is_height {
                return Err(format!(
                    "tranches[{}].refund_locktime ({}) mixes Bitcoin block-height (< {}) and UNIX-timestamp (>= {}) domains",
                    idx, t.refund_locktime, LOCKTIME_THRESHOLD, LOCKTIME_THRESHOLD
                ));
            }
            if idx > 0 && t.refund_locktime < prev_locktime {
                return Err(format!(
                    "tranches[{}].refund_locktime ({}) must be monotonically non-decreasing (previous was {})",
                    idx, t.refund_locktime, prev_locktime
                ));
            }
            prev_locktime = t.refund_locktime;

            validate_class_c_recipient_address(
                &t.recipient,
                terms.network,
                Some(escrow_spk),
                &format!("tranches[{}].recipient", idx),
            )?;
            t.trigger
                .validate()
                .map_err(|e| format!("tranches[{}].trigger: {}", idx, e))?;

            tranche_sum = tranche_sum
                .checked_add(t.amount_atomic)
                .ok_or_else(|| "sum of milestone tranche amounts overflowed u64".to_string())?;
        }

        let conserved_total = tranche_sum
            .checked_add(terms.agent_fee_amount)
            .ok_or_else(|| "tranche sum + agent_fee_amount overflowed u64".to_string())?;
        if conserved_total != terms.amount {
            return Err(format!(
                "milestone amount conservation mismatch: sum(tranches)={} + agent_fee_amount={} == {}, expected terms.amount={}",
                tranche_sum, terms.agent_fee_amount, conserved_total, terms.amount
            ));
        }

        Ok(escrow_script)
    }

    /// Re-validate all invariants of this schedule (defending against post-construction field mutation).
    pub fn validate(&self) -> Result<EscrowScript, String> {
        let derived = Self::validate_components(&self.terms, &self.tranches)?;
        if derived != self.escrow_script {
            return Err(
                "schedule escrow_script does not match derived terms.validate_and_script()"
                    .to_string(),
            );
        }
        Ok(derived)
    }

    /// Compute the exact unreleased Omni token balance remaining from `from_tranche_index` onward,
    /// including `terms.agent_fee_amount`.
    pub fn remaining_amount_from(&self, from_tranche_index: usize) -> Result<u64, String> {
        self.validate()?;
        if from_tranche_index >= self.tranches.len() {
            return Err(format!(
                "from_tranche_index {} out of bounds (schedule has {} tranches)",
                from_tranche_index,
                self.tranches.len()
            ));
        }
        let mut rem = self.terms.agent_fee_amount;
        for t in &self.tranches[from_tranche_index..] {
            rem = rem
                .checked_add(t.amount_atomic)
                .ok_or_else(|| "remaining milestone amount overflow".to_string())?;
        }
        validate_omni_amount(rem, "remaining_amount")?;
        Ok(rem)
    }
}

/// Build an unsigned chained Type 0 `SimpleSend` release draft for `schedule.tranches[tranche_index]`.
///
/// - Whenever more tranches OR a non-zero `terms.agent_fee_amount` leg remain after `tranche_index`,
///   sets `is_final_leg = false` so outputs are strictly ordered:
///   `vout[0] = OP_RETURN`, `vout[1] = escrow continuation P2SH UTXO`, `vout[2] = tranche.recipient` (highest `vout`!).
/// - On the final tranche when `terms.agent_fee_amount == 0`, sets `is_final_leg = true` so any BTC
///   change sits at `vout[1]` and `tranche.recipient` sits at `vout[last]` (highest `vout`!).
pub fn build_milestone_tranche_draft(
    schedule: &MilestoneEscrowSchedule,
    tranche_index: usize,
    current_escrow_outpoint: OutPoint,
    current_escrow_sats: u64,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
) -> Result<EscrowSpendDraft, String> {
    let escrow_script = schedule.validate()?;
    validate_btc_sats(current_escrow_sats, "current_escrow_sats")?;
    let tranche = schedule.tranches.get(tranche_index).ok_or_else(|| {
        format!(
            "tranche_index {} out of bounds (schedule has {} tranches)",
            tranche_index,
            schedule.tranches.len()
        )
    })?;

    let more_tranches_remain = tranche_index + 1 < schedule.tranches.len();
    let has_agent_fee_leg = schedule.terms.agent_fee_amount > 0;
    let is_final_leg = !more_tranches_remain && !has_agent_fee_leg;

    let leg = SettlementLeg {
        recipient: tranche.recipient.clone(),
        amount: tranche.amount_atomic,
    };
    let draft = build_settlement_leg(
        &schedule.terms,
        &leg,
        is_final_leg,
        current_escrow_outpoint,
        current_escrow_sats,
        fee_utxo,
        change_address,
        fee_rate_sat_vb,
    )?;

    // Post-condition enforcement of Omni Class C highest-vout & continuation invariants.
    let last_out = draft
        .tx
        .outputs
        .last()
        .ok_or_else(|| "milestone tranche draft has no outputs".to_string())?;
    if last_out.script_pubkey != tranche.recipient.script_pubkey() {
        return Err("milestone tranche recipient is not at the highest vout".to_string());
    }
    if is_final_leg {
        if draft.continuation_vout.is_some() {
            return Err("final milestone leg must not emit an escrow continuation output".to_string());
        }
    } else {
        if draft.continuation_vout != Some(1) || draft.tx.outputs.len() != 3 {
            return Err(
                "intermediate milestone leg must emit [OP_RETURN, continuation_vout=1, recipient_vout=2]"
                    .to_string(),
            );
        }
        if draft.tx.outputs[1].script_pubkey != escrow_script.script_pubkey {
            return Err(
                "intermediate milestone leg vout[1] does not match escrow continuation scriptPubKey"
                    .to_string(),
            );
        }
    }

    Ok(draft)
}

/// Build the final chained Type 0 `SimpleSend` agent-fee draft spending the last tranche's
/// continuation outpoint when `schedule.terms.agent_fee_amount > 0`.
pub fn build_milestone_agent_fee_draft(
    schedule: &MilestoneEscrowSchedule,
    continuation_outpoint: OutPoint,
    continuation_sats: u64,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
) -> Result<EscrowSpendDraft, String> {
    schedule.validate()?;
    validate_btc_sats(continuation_sats, "continuation_sats")?;
    if schedule.terms.agent_fee_amount == 0 {
        return Err(
            "schedule.terms.agent_fee_amount is 0; no milestone agent fee leg exists".to_string(),
        );
    }
    let agent_addr = schedule
        .terms
        .agent_fee_address
        .as_ref()
        .ok_or_else(|| "agent_fee_address required when agent_fee_amount > 0".to_string())?;

    let draft = build_release_agent_fee_tx(
        &schedule.terms,
        continuation_outpoint,
        continuation_sats,
        fee_utxo,
        change_address,
        fee_rate_sat_vb,
    )?;

    let last_out = draft
        .tx
        .outputs
        .last()
        .ok_or_else(|| "milestone agent fee draft has no outputs".to_string())?;
    if last_out.script_pubkey != agent_addr.script_pubkey() || draft.continuation_vout.is_some() {
        return Err(
            "milestone agent fee draft must be a final leg with agent_fee_address at highest vout"
                .to_string(),
        );
    }
    Ok(draft)
}

/// Build an unsigned pre-signed `nLockTime` buyer refund draft for the exact remaining balance
/// `sum(tranches[from_tranche_index..].amount_atomic) + terms.agent_fee_amount` back to
/// `terms.buyer_address` (`tx.lock_time = tranches[from_tranche_index].refund_locktime`,
/// `sequence = LOCKTIME_ENABLED_SEQUENCE`).
///
/// By pre-signing a fresh remaining-balance refund over each continuation outpoint before
/// releasing the prior tranche (or immediately after deriving the continuation outpoint), the
/// buyer is guaranteed automatic timeout recovery of the remaining `70%` / `30%` if the vendor
/// stalls mid-project.
pub fn build_remaining_milestone_refund_draft(
    schedule: &MilestoneEscrowSchedule,
    from_tranche_index: usize,
    current_escrow_outpoint: OutPoint,
    current_escrow_sats: u64,
    fee_utxo: Option<UtxoInput>,
    change_address: &Address,
    fee_rate_sat_vb: u64,
) -> Result<EscrowSpendDraft, String> {
    let remaining_amount = schedule.remaining_amount_from(from_tranche_index)?;
    validate_btc_sats(current_escrow_sats, "current_escrow_sats")?;
    let tranche_locktime = schedule.tranches[from_tranche_index].refund_locktime;

    let mut refund_terms = schedule.terms.clone();
    refund_terms.amount = remaining_amount;
    refund_terms.agent_fee_amount = 0;
    refund_terms.agent_fee_address = None;
    refund_terms.refund_locktime = tranche_locktime;

    let draft = build_refund_tx(
        &refund_terms,
        current_escrow_outpoint,
        current_escrow_sats,
        fee_utxo,
        change_address,
        fee_rate_sat_vb,
        Some(tranche_locktime),
    )?;

    if draft.tx.lock_time != tranche_locktime {
        return Err("milestone refund draft lock_time mismatch".to_string());
    }
    if draft
        .tx
        .inputs
        .iter()
        .any(|inp| inp.sequence != LOCKTIME_ENABLED_SEQUENCE)
    {
        return Err("milestone refund draft inputs must carry LOCKTIME_ENABLED_SEQUENCE".to_string());
    }
    let last_out = draft
        .tx
        .outputs
        .last()
        .ok_or_else(|| "milestone refund draft has no outputs".to_string())?;
    if last_out.script_pubkey != schedule.terms.buyer_address.script_pubkey() {
        return Err("milestone refund buyer_address is not at the highest vout".to_string());
    }
    Ok(draft)
}

/// Produce and self-verify an ECDSA adaptor pre-signature (with Chaum-Pedersen DLEQ proof) on
/// `vin[0]` of an [`EscrowSpendDraft`], encrypted under `adaptor_point` (`T = t * G`).
pub fn sign_escrow_adaptor_input(
    draft: &EscrowSpendDraft,
    sk: &SecretKey,
    adaptor_point: &[u8; 33],
) -> Result<EcdsaAdaptorSig, String> {
    validate_compressed_pubkey(adaptor_point)
        .map_err(|e| format!("invalid adaptor_point: {}", e))?;
    let pubkey = sk.compressed_pubkey();
    if !draft.escrow_script.sorted_pubkeys.contains(&pubkey) {
        return Err("signing key is not a member of this escrow redeemScript".to_string());
    }
    let sighash = legacy_p2sh_sighash(&draft.tx, 0, &draft.escrow_script.redeem_script)?;
    let sig = ecdsa_adaptor_sign(sk, &sighash, adaptor_point)?;
    if !ecdsa_adaptor_verify(&pubkey, &sighash, adaptor_point, &sig)? {
        return Err("internal self-verify failed for escrow ECDSA adaptor signature".to_string());
    }
    Ok(sig)
}

/// Verify a participant's ECDSA adaptor pre-signature on `vin[0]` of an [`EscrowSpendDraft`].
pub fn verify_escrow_adaptor_input(
    draft: &EscrowSpendDraft,
    signer_pubkey: &[u8; 33],
    adaptor_point: &[u8; 33],
    adaptor_sig: &EcdsaAdaptorSig,
) -> Result<bool, String> {
    validate_compressed_pubkey(signer_pubkey)
        .map_err(|e| format!("invalid signer_pubkey: {}", e))?;
    validate_compressed_pubkey(adaptor_point)
        .map_err(|e| format!("invalid adaptor_point: {}", e))?;
    if !draft.escrow_script.sorted_pubkeys.contains(signer_pubkey) {
        return Err("signer_pubkey is not a member of this escrow redeemScript".to_string());
    }
    let sighash = legacy_p2sh_sighash(&draft.tx, 0, &draft.escrow_script.redeem_script)?;
    ecdsa_adaptor_verify(signer_pubkey, &sighash, adaptor_point, adaptor_sig)
}

/// Decrypt a participant's ECDSA adaptor pre-signature on `vin[0]` of an [`EscrowSpendDraft`]
/// using `adaptor_secret` (`adaptor_point == adaptor_secret * G`), returning a BIP-66 low-S
/// [`PartialSig`] ready for [`crate::flow::finalize_escrow_spend`].
pub fn decrypt_escrow_adaptor_input(
    draft: &EscrowSpendDraft,
    signer_pubkey: &[u8; 33],
    adaptor_point: &[u8; 33],
    adaptor_sig: &EcdsaAdaptorSig,
    adaptor_secret: &[u8; 32],
) -> Result<PartialSig, String> {
    validate_compressed_pubkey(signer_pubkey)
        .map_err(|e| format!("invalid signer_pubkey: {}", e))?;
    validate_compressed_pubkey(adaptor_point)
        .map_err(|e| format!("invalid adaptor_point: {}", e))?;
    validate_nonzero_scalar_lt_n(adaptor_secret, "adaptor_secret")?;
    if !draft.escrow_script.sorted_pubkeys.contains(signer_pubkey) {
        return Err("signer_pubkey is not a member of this escrow redeemScript".to_string());
    }
    let sighash = legacy_p2sh_sighash(&draft.tx, 0, &draft.escrow_script.redeem_script)?;
    let der = ecdsa_adaptor_decrypt(
        signer_pubkey,
        &sighash,
        adaptor_point,
        adaptor_sig,
        adaptor_secret,
    )?;
    let mut sig_with_hashtype = der;
    sig_with_hashtype.push(SIGHASH_ALL as u8);
    Ok(PartialSig {
        pubkey: *signer_pubkey,
        sig_with_hashtype,
    })
}

fn read_push_element<'a>(script: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], String> {
    if *cursor >= script.len() {
        return Err("unexpected end of scriptSig".to_string());
    }
    let op = script[*cursor];
    *cursor += 1;
    let len = if op <= 75 {
        op as usize
    } else if op == OP_PUSHDATA1 {
        if *cursor >= script.len() {
            return Err("truncated OP_PUSHDATA1 in scriptSig".to_string());
        }
        let n = script[*cursor] as usize;
        *cursor += 1;
        if n <= 75 {
            return Err("non-minimal OP_PUSHDATA1 in scriptSig".to_string());
        }
        n
    } else if op == OP_PUSHDATA2 {
        if *cursor + 2 > script.len() {
            return Err("truncated OP_PUSHDATA2 in scriptSig".to_string());
        }
        let n = u16::from_le_bytes([script[*cursor], script[*cursor + 1]]) as usize;
        *cursor += 2;
        if n <= 255 {
            return Err("non-minimal OP_PUSHDATA2 in scriptSig".to_string());
        }
        n
    } else {
        return Err(format!("unexpected opcode 0x{:02x} in scriptSig", op));
    };
    if *cursor + len > script.len() {
        return Err("truncated pushdata payload in scriptSig".to_string());
    }
    let slice = &script[*cursor..*cursor + len];
    *cursor += len;
    Ok(slice)
}

/// Extract the 32-byte adaptor secret (`delivery_secret` or carrier `oracle_scalar`) directly
/// from an on-chain finalized P2SH multisig transaction and the original `adaptor_sig`.
///
/// Gives the buyer an immutable on-chain cryptographic proof of delivery once the seller
/// broadcasts the unlocked tranche transaction.
pub fn extract_escrow_adaptor_secret(
    finalized_tx: &Transaction,
    draft: &EscrowSpendDraft,
    signer_pubkey: &[u8; 33],
    adaptor_point: &[u8; 33],
    adaptor_sig: &EcdsaAdaptorSig,
) -> Result<[u8; 32], String> {
    validate_compressed_pubkey(signer_pubkey)
        .map_err(|e| format!("invalid signer_pubkey: {}", e))?;
    validate_compressed_pubkey(adaptor_point)
        .map_err(|e| format!("invalid adaptor_point: {}", e))?;
    let signers =
        verify_p2sh_multisig_script_sig(finalized_tx, 0, &draft.escrow_script.script_pubkey)?;
    if !signers.contains(signer_pubkey) {
        return Err("signer_pubkey did not sign finalized_tx vin[0]".to_string());
    }

    let script_sig = &finalized_tx.inputs[0].script_sig;
    let mut cursor = 1usize; // skip leading OP_0 (NULLDUMMY)
    let mut elements = Vec::new();
    while cursor < script_sig.len() {
        elements.push(read_push_element(script_sig, &mut cursor)?);
    }
    if elements.len() < 2 {
        return Err("malformed finalized P2SH multisig scriptSig".to_string());
    }
    let _redeem = elements.pop();
    let sighash = legacy_p2sh_sighash(finalized_tx, 0, &draft.escrow_script.redeem_script)?;

    for sig_with_ht in elements {
        if sig_with_ht.len() >= 9 && *sig_with_ht.last().unwrap() == SIGHASH_ALL as u8 {
            let der = &sig_with_ht[..sig_with_ht.len() - 1];
            if verify_ecdsa_der(signer_pubkey, &sighash, der)? {
                return ecdsa_adaptor_extract(adaptor_sig, der, adaptor_point);
            }
        }
    }
    Err("matching DER signature for signer_pubkey not found in scriptSig".to_string())
}

// ============================================================================
// Part B: Non-Custodial Subscriptions & Retainers
// ============================================================================

/// Buyer-signed non-custodial recurring payment mandate (`b"Mastercoin:SubscriptionMandate:v1\0"`).
///
/// Grants zero pull custody to the merchant: the buyer's local [`SubscriptionBook`] evaluates
/// each [`RecurringInvoiceRequest`] against this mandate's period cap, lifetime cap, billing
/// window, expiration, and active/paused/cancelled state before signing an on-chain Type 0
/// `SimpleSend`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionMandate {
    pub version: u8,
    pub mandate_id: [u8; 32],
    pub buyer_pubkey: [u8; 33],
    pub buyer_refund_or_change_address: Address,
    pub merchant_pubkey: [u8; 33],
    pub merchant_receive_address: Address,
    pub network: Network,
    pub property_id: u32,
    pub max_per_period_atomic: u64,
    pub max_lifetime_atomic: u64,
    pub period_seconds: u64,
    pub start_unix: u64,
    pub expires_at_unix: u64,
    pub merchant_label: String,
    pub auto_approve_under_cap: bool,
    pub buyer_sig: Vec<u8>,
}

impl SubscriptionMandate {
    /// Construct and sign a version-1 [`SubscriptionMandate`] with `buyer_sk`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        buyer_sk: &SecretKey,
        mandate_id: [u8; 32],
        buyer_refund_or_change_address: Address,
        merchant_pubkey: [u8; 33],
        merchant_receive_address: Address,
        network: Network,
        property_id: u32,
        max_per_period_atomic: u64,
        max_lifetime_atomic: u64,
        period_seconds: u64,
        start_unix: u64,
        expires_at_unix: u64,
        merchant_label: String,
        auto_approve_under_cap: bool,
    ) -> Result<Self, String> {
        let mut mandate = Self {
            version: SUBSCRIPTION_MANDATE_VERSION,
            mandate_id,
            buyer_pubkey: buyer_sk.compressed_pubkey(),
            buyer_refund_or_change_address,
            merchant_pubkey,
            merchant_receive_address,
            network,
            property_id,
            max_per_period_atomic,
            max_lifetime_atomic,
            period_seconds,
            start_unix,
            expires_at_unix,
            merchant_label,
            auto_approve_under_cap,
            buyer_sig: Vec::new(),
        };
        mandate.sign(buyer_sk)?;
        Ok(mandate)
    }

    /// Validate all structural bounds and Omni Class C recipient rules (excluding `buyer_sig`).
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != SUBSCRIPTION_MANDATE_VERSION {
            return Err(format!(
                "unsupported SubscriptionMandate version {} (expected {})",
                self.version, SUBSCRIPTION_MANDATE_VERSION
            ));
        }
        if self.mandate_id == [0u8; 32] {
            return Err("mandate_id must not be all zeros".to_string());
        }
        validate_compressed_pubkey(&self.buyer_pubkey)
            .map_err(|e| format!("invalid buyer_pubkey: {}", e))?;
        validate_compressed_pubkey(&self.merchant_pubkey)
            .map_err(|e| format!("invalid merchant_pubkey: {}", e))?;
        if self.buyer_pubkey == self.merchant_pubkey {
            return Err("buyer_pubkey and merchant_pubkey must be distinct".to_string());
        }
        if self.property_id == 0 {
            return Err("property_id must be >= 1".to_string());
        }
        validate_omni_amount(self.max_per_period_atomic, "max_per_period_atomic")?;
        validate_omni_amount(self.max_lifetime_atomic, "max_lifetime_atomic")?;
        if self.max_lifetime_atomic < self.max_per_period_atomic {
            return Err(format!(
                "max_lifetime_atomic ({}) must be >= max_per_period_atomic ({})",
                self.max_lifetime_atomic, self.max_per_period_atomic
            ));
        }
        if !(MIN_SUBSCRIPTION_PERIOD_SECONDS..=MAX_SUBSCRIPTION_PERIOD_SECONDS)
            .contains(&self.period_seconds)
        {
            return Err(format!(
                "period_seconds ({}) must be in {}..={}",
                self.period_seconds,
                MIN_SUBSCRIPTION_PERIOD_SECONDS,
                MAX_SUBSCRIPTION_PERIOD_SECONDS
            ));
        }
        if self.expires_at_unix <= self.start_unix {
            return Err(format!(
                "expires_at_unix ({}) must be strictly greater than start_unix ({})",
                self.expires_at_unix, self.start_unix
            ));
        }
        validate_printable_label(
            &self.merchant_label,
            MAX_SUBSCRIPTION_LABEL_LEN,
            "merchant_label",
        )?;

        if !networks_compatible_for_address(&self.buyer_refund_or_change_address, self.network) {
            return Err(
                "buyer_refund_or_change_address network does not match mandate network".to_string(),
            );
        }
        if is_exodus_address(&self.buyer_refund_or_change_address) {
            return Err(
                "buyer_refund_or_change_address must not be the Omni ExodusAddress".to_string(),
            );
        }

        let buyer_change_spk = self.buyer_refund_or_change_address.script_pubkey();
        validate_class_c_recipient_address(
            &self.merchant_receive_address,
            self.network,
            Some(&buyer_change_spk),
            "merchant_receive_address",
        )?;

        Ok(())
    }

    /// Compute the injective domain-separated SHA-256 signing digest over all mandate fields.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(256 + self.merchant_label.len());
        preimage.extend_from_slice(SUBSCRIPTION_MANDATE_DOMAIN);
        preimage.push(self.version);
        preimage.extend_from_slice(&self.mandate_id);
        preimage.extend_from_slice(&self.buyer_pubkey);
        encode_address_preimage(&mut preimage, &self.buyer_refund_or_change_address);
        preimage.extend_from_slice(&self.merchant_pubkey);
        encode_address_preimage(&mut preimage, &self.merchant_receive_address);
        preimage.push(network_tag(self.network));
        preimage.extend_from_slice(&self.property_id.to_be_bytes());
        preimage.extend_from_slice(&self.max_per_period_atomic.to_be_bytes());
        preimage.extend_from_slice(&self.max_lifetime_atomic.to_be_bytes());
        preimage.extend_from_slice(&self.period_seconds.to_be_bytes());
        preimage.extend_from_slice(&self.start_unix.to_be_bytes());
        preimage.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        encode_len_prefixed_bytes(&mut preimage, self.merchant_label.as_bytes());
        preimage.push(u8::from(self.auto_approve_under_cap));
        sha256(&preimage)
    }

    /// Sign this mandate with `buyer_sk` and self-verify.
    pub fn sign(&mut self, buyer_sk: &SecretKey) -> Result<(), String> {
        if buyer_sk.compressed_pubkey() != self.buyer_pubkey {
            return Err("buyer_sk does not match mandate.buyer_pubkey".to_string());
        }
        self.validate_fields()?;
        let digest = self.signing_digest();
        self.buyer_sig = buyer_sk.sign_ecdsa_der(&digest);
        if !self.verify()? {
            return Err("internal self-verify failed for SubscriptionMandate".to_string());
        }
        Ok(())
    }

    /// Validate all fields and verify `buyer_sig` against `buyer_pubkey` (BIP-66 low-S DER).
    pub fn verify(&self) -> Result<bool, String> {
        self.validate_fields()?;
        let digest = self.signing_digest();
        verify_ecdsa_der(&self.buyer_pubkey, &digest, &self.buyer_sig)
    }

    /// Compute the exact billing window start timestamp `start_unix + period_index * period_seconds`
    /// using checked 64-bit integer arithmetic.
    pub fn period_window_start(&self, period_index: u64) -> Result<u64, String> {
        let offset = period_index
            .checked_mul(self.period_seconds)
            .ok_or_else(|| "period_index * period_seconds overflowed u64".to_string())?;
        self.start_unix
            .checked_add(offset)
            .ok_or_else(|| "start_unix + period_offset overflowed u64".to_string())
    }
}

/// Merchant-signed invoice requesting settlement for one specific billing `period_index`
/// (`b"Mastercoin:RecurringInvoice:v1\0"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecurringInvoiceRequest {
    pub version: u8,
    pub mandate_id: [u8; 32],
    pub period_index: u64,
    pub amount_atomic: u64,
    pub billed_at_unix: u64,
    pub due_by_unix: u64,
    pub memo_hash: Option<[u8; 32]>,
    pub merchant_sig: Vec<u8>,
}

impl RecurringInvoiceRequest {
    /// Construct and sign a version-1 [`RecurringInvoiceRequest`] with `merchant_sk`.
    pub fn create_signed(
        merchant_sk: &SecretKey,
        mandate_id: [u8; 32],
        period_index: u64,
        amount_atomic: u64,
        billed_at_unix: u64,
        due_by_unix: u64,
        memo_hash: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        let mut req = Self {
            version: RECURRING_INVOICE_VERSION,
            mandate_id,
            period_index,
            amount_atomic,
            billed_at_unix,
            due_by_unix,
            memo_hash,
            merchant_sig: Vec::new(),
        };
        req.sign(merchant_sk)?;
        Ok(req)
    }

    /// Validate structural bounds on this invoice (excluding `merchant_sig`).
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != RECURRING_INVOICE_VERSION {
            return Err(format!(
                "unsupported RecurringInvoiceRequest version {} (expected {})",
                self.version, RECURRING_INVOICE_VERSION
            ));
        }
        if self.mandate_id == [0u8; 32] {
            return Err("invoice mandate_id must not be all zeros".to_string());
        }
        validate_omni_amount(self.amount_atomic, "invoice.amount_atomic")?;
        if self.due_by_unix < self.billed_at_unix {
            return Err(format!(
                "invoice due_by_unix ({}) must be >= billed_at_unix ({})",
                self.due_by_unix, self.billed_at_unix
            ));
        }
        Ok(())
    }

    /// Compute the injective domain-separated SHA-256 signing digest over all invoice fields,
    /// using an explicit `0x00` / `0x01` presence tag on `memo_hash`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(140);
        preimage.extend_from_slice(RECURRING_INVOICE_DOMAIN);
        preimage.push(self.version);
        preimage.extend_from_slice(&self.mandate_id);
        preimage.extend_from_slice(&self.period_index.to_be_bytes());
        preimage.extend_from_slice(&self.amount_atomic.to_be_bytes());
        preimage.extend_from_slice(&self.billed_at_unix.to_be_bytes());
        preimage.extend_from_slice(&self.due_by_unix.to_be_bytes());
        match &self.memo_hash {
            None => preimage.push(0x00),
            Some(hash) => {
                preimage.push(0x01);
                preimage.extend_from_slice(hash);
            }
        }
        sha256(&preimage)
    }

    /// Sign this invoice with `merchant_sk` and self-verify.
    pub fn sign(&mut self, merchant_sk: &SecretKey) -> Result<(), String> {
        self.validate_fields()?;
        let pk = merchant_sk.compressed_pubkey();
        let digest = self.signing_digest();
        self.merchant_sig = merchant_sk.sign_ecdsa_der(&digest);
        if !self.verify(&pk)? {
            return Err("internal self-verify failed for RecurringInvoiceRequest".to_string());
        }
        Ok(())
    }

    /// Validate fields and verify `merchant_sig` against `merchant_pubkey` (BIP-66 low-S DER).
    pub fn verify(&self, merchant_pubkey: &[u8; 33]) -> Result<bool, String> {
        self.validate_fields()?;
        validate_compressed_pubkey(merchant_pubkey)
            .map_err(|e| format!("invalid merchant_pubkey: {}", e))?;
        let digest = self.signing_digest();
        verify_ecdsa_der(merchant_pubkey, &digest, &self.merchant_sig)
    }
}

/// Portable, offline-verifiable buyer-signed cancellation receipt
/// (`b"Mastercoin:SubscriptionCancel:v1\0"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionCancellationReceipt {
    pub version: u8,
    pub mandate_id: [u8; 32],
    pub buyer_pubkey: [u8; 33],
    pub merchant_pubkey: [u8; 33],
    pub cancelled_at_unix: u64,
    pub cumulative_paid_atomic: u64,
    pub settled_periods_count: u64,
    pub buyer_sig: Vec<u8>,
}

impl SubscriptionCancellationReceipt {
    /// Validate structural invariants on this cancellation receipt.
    pub fn validate_fields(&self) -> Result<(), String> {
        if self.version != SUBSCRIPTION_CANCEL_VERSION {
            return Err(format!(
                "unsupported SubscriptionCancellationReceipt version {} (expected {})",
                self.version, SUBSCRIPTION_CANCEL_VERSION
            ));
        }
        if self.mandate_id == [0u8; 32] {
            return Err("cancellation receipt mandate_id must not be all zeros".to_string());
        }
        validate_compressed_pubkey(&self.buyer_pubkey)
            .map_err(|e| format!("invalid receipt buyer_pubkey: {}", e))?;
        validate_compressed_pubkey(&self.merchant_pubkey)
            .map_err(|e| format!("invalid receipt merchant_pubkey: {}", e))?;
        if self.buyer_pubkey == self.merchant_pubkey {
            return Err("receipt buyer_pubkey and merchant_pubkey must be distinct".to_string());
        }
        if self.cumulative_paid_atomic > MAX_INT_8_BYTES {
            return Err("receipt cumulative_paid_atomic exceeds MAX_INT_8_BYTES".to_string());
        }
        if self.settled_periods_count > MAX_SETTLED_PERIODS_PER_SUBSCRIPTION as u64 {
            return Err("receipt settled_periods_count exceeds maximum tracked periods".to_string());
        }
        Ok(())
    }

    /// Compute the injective domain-separated SHA-256 signing digest over all receipt fields.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut preimage = Vec::with_capacity(160);
        preimage.extend_from_slice(SUBSCRIPTION_CANCEL_DOMAIN);
        preimage.push(self.version);
        preimage.extend_from_slice(&self.mandate_id);
        preimage.extend_from_slice(&self.buyer_pubkey);
        preimage.extend_from_slice(&self.merchant_pubkey);
        preimage.extend_from_slice(&self.cancelled_at_unix.to_be_bytes());
        preimage.extend_from_slice(&self.cumulative_paid_atomic.to_be_bytes());
        preimage.extend_from_slice(&self.settled_periods_count.to_be_bytes());
        sha256(&preimage)
    }

    /// Verify this receipt offline against `expected_buyer_pubkey`.
    pub fn verify(&self, expected_buyer_pubkey: &[u8; 33]) -> Result<bool, String> {
        verify_cancellation_receipt(self, expected_buyer_pubkey)
    }

    /// Verify this receipt offline against the full [`SubscriptionMandate`] it cancels.
    pub fn verify_against_mandate(&self, mandate: &SubscriptionMandate) -> Result<bool, String> {
        if !mandate.verify()? {
            return Ok(false);
        }
        if !ct_eq_32(&self.mandate_id, &mandate.mandate_id)
            || self.buyer_pubkey != mandate.buyer_pubkey
            || self.merchant_pubkey != mandate.merchant_pubkey
            || self.cumulative_paid_atomic > mandate.max_lifetime_atomic
        {
            return Ok(false);
        }
        verify_cancellation_receipt(self, &mandate.buyer_pubkey)
    }
}

/// Offline-verify a [`SubscriptionCancellationReceipt`] against `expected_buyer_pubkey`.
pub fn verify_cancellation_receipt(
    receipt: &SubscriptionCancellationReceipt,
    expected_buyer_pubkey: &[u8; 33],
) -> Result<bool, String> {
    receipt.validate_fields()?;
    validate_compressed_pubkey(expected_buyer_pubkey)
        .map_err(|e| format!("invalid expected_buyer_pubkey: {}", e))?;
    if receipt.buyer_pubkey != *expected_buyer_pubkey {
        return Ok(false);
    }
    let digest = receipt.signing_digest();
    verify_ecdsa_der(expected_buyer_pubkey, &digest, &receipt.buyer_sig)
}

/// Local wallet lifecycle status of a tracked [`SubscriptionMandate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionStatus {
    Active,
    Paused {
        paused_at_unix: u64,
    },
    Cancelled {
        cancelled_at_unix: u64,
        receipt: SubscriptionCancellationReceipt,
    },
}

/// Tracked state for a single subscription inside [`SubscriptionBook`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedSubscription {
    pub mandate: SubscriptionMandate,
    pub status: SubscriptionStatus,
    pub cumulative_paid_atomic: u64,
    pub settled_periods: BTreeSet<u64>,
}

/// Signed, ready-to-broadcast Omni Class C Type 0 `SimpleSend` subscription payment produced by
/// [`SubscriptionBook::authorize_and_build_charge`].
#[derive(Debug, Clone)]
pub struct AuthorizedSubscriptionPayment {
    pub tx: Transaction,
    pub txid: [u8; 32],
    pub period_index: u64,
    pub amount_atomic: u64,
    pub remaining_lifetime_cap_atomic: u64,
}

/// Bounded local non-custodial wallet subscription controller (zero merchant pull custody).
#[derive(Debug, Clone, Default)]
pub struct SubscriptionBook {
    subscriptions: BTreeMap<[u8; 32], TrackedSubscription>,
}

impl SubscriptionBook {
    /// Construct an empty [`SubscriptionBook`].
    pub fn new() -> Self {
        Self {
            subscriptions: BTreeMap::new(),
        }
    }

    /// Number of tracked subscriptions (`<= MAX_TRACKED_SUBSCRIPTIONS`).
    pub fn len(&self) -> usize {
        self.subscriptions.len()
    }

    /// Returns `true` if no mandates are tracked.
    pub fn is_empty(&self) -> bool {
        self.subscriptions.is_empty()
    }

    /// Verify and register a new [`SubscriptionMandate`] in `Active` state.
    pub fn register_mandate(&mut self, mandate: SubscriptionMandate) -> Result<(), String> {
        if self.subscriptions.contains_key(&mandate.mandate_id) {
            return Err("duplicate mandate_id already registered in SubscriptionBook".to_string());
        }
        if self.subscriptions.len() >= MAX_TRACKED_SUBSCRIPTIONS {
            return Err(format!(
                "SubscriptionBook capacity limit ({}) reached",
                MAX_TRACKED_SUBSCRIPTIONS
            ));
        }
        if !mandate.verify()? {
            return Err("SubscriptionMandate buyer signature verification failed".to_string());
        }
        let id = mandate.mandate_id;
        self.subscriptions.insert(
            id,
            TrackedSubscription {
                mandate,
                status: SubscriptionStatus::Active,
                cumulative_paid_atomic: 0,
                settled_periods: BTreeSet::new(),
            },
        );
        Ok(())
    }

    /// Inspect a tracked subscription by `mandate_id`.
    pub fn get(&self, mandate_id: &[u8; 32]) -> Option<&TrackedSubscription> {
        self.subscriptions.get(mandate_id)
    }

    /// Inspect the current [`SubscriptionStatus`] of `mandate_id`.
    pub fn status(&self, mandate_id: &[u8; 32]) -> Option<&SubscriptionStatus> {
        self.subscriptions.get(mandate_id).map(|s| &s.status)
    }

    /// 1-tap pause: blocks all incoming recurring charges until [`Self::resume`] is called.
    pub fn pause(&mut self, mandate_id: &[u8; 32], now_unix: u64) -> Result<(), String> {
        let sub = self
            .subscriptions
            .get_mut(mandate_id)
            .ok_or_else(|| "unknown mandate_id in SubscriptionBook".to_string())?;
        match sub.status {
            SubscriptionStatus::Active => {
                sub.status = SubscriptionStatus::Paused {
                    paused_at_unix: now_unix,
                };
                Ok(())
            }
            SubscriptionStatus::Paused { .. } => {
                Err("subscription is already paused".to_string())
            }
            SubscriptionStatus::Cancelled { .. } => {
                Err("cannot pause a permanently cancelled subscription".to_string())
            }
        }
    }

    /// 1-tap resume: restores an unexpired `Paused` subscription back to `Active`.
    pub fn resume(&mut self, mandate_id: &[u8; 32], now_unix: u64) -> Result<(), String> {
        let sub = self
            .subscriptions
            .get_mut(mandate_id)
            .ok_or_else(|| "unknown mandate_id in SubscriptionBook".to_string())?;
        if now_unix >= sub.mandate.expires_at_unix {
            return Err("cannot resume an expired subscription mandate".to_string());
        }
        match sub.status {
            SubscriptionStatus::Paused { .. } => {
                sub.status = SubscriptionStatus::Active;
                Ok(())
            }
            SubscriptionStatus::Active => Err("subscription is already active".to_string()),
            SubscriptionStatus::Cancelled { .. } => {
                Err("cannot resume a permanently cancelled subscription".to_string())
            }
        }
    }

    /// 1-tap permanent cancel: transitions `Active` or `Paused` -> `Cancelled` and signs an
    /// offline-verifiable [`SubscriptionCancellationReceipt`] with `buyer_sk`.
    pub fn cancel_with_receipt(
        &mut self,
        mandate_id: &[u8; 32],
        buyer_sk: &SecretKey,
        now_unix: u64,
    ) -> Result<SubscriptionCancellationReceipt, String> {
        let sub = self
            .subscriptions
            .get_mut(mandate_id)
            .ok_or_else(|| "unknown mandate_id in SubscriptionBook".to_string())?;
        if matches!(sub.status, SubscriptionStatus::Cancelled { .. }) {
            return Err("subscription is already permanently cancelled".to_string());
        }
        if buyer_sk.compressed_pubkey() != sub.mandate.buyer_pubkey {
            return Err("buyer_sk does not match mandate.buyer_pubkey".to_string());
        }

        let mut receipt = SubscriptionCancellationReceipt {
            version: SUBSCRIPTION_CANCEL_VERSION,
            mandate_id: sub.mandate.mandate_id,
            buyer_pubkey: sub.mandate.buyer_pubkey,
            merchant_pubkey: sub.mandate.merchant_pubkey,
            cancelled_at_unix: now_unix,
            cumulative_paid_atomic: sub.cumulative_paid_atomic,
            settled_periods_count: sub.settled_periods.len() as u64,
            buyer_sig: Vec::new(),
        };
        let digest = receipt.signing_digest();
        receipt.buyer_sig = buyer_sk.sign_ecdsa_der(&digest);
        if !receipt.verify_against_mandate(&sub.mandate)? {
            return Err(
                "internal self-verify failed for SubscriptionCancellationReceipt".to_string(),
            );
        }

        sub.status = SubscriptionStatus::Cancelled {
            cancelled_at_unix: now_unix,
            receipt: receipt.clone(),
        };
        Ok(receipt)
    }

    /// Evaluate a merchant's [`RecurringInvoiceRequest`] against all non-custodial policy gates
    /// and, if authorized, build & sign the Omni Class C Type 0 `SimpleSend` transaction.
    ///
    /// Fails closed without mutating state if:
    /// - `mandate_id` is unknown, `Paused`, or `Cancelled`
    /// - `now_unix < mandate.start_unix` or `now_unix >= mandate.expires_at_unix`
    /// - `now_unix > invoice.due_by_unix`
    /// - `!invoice.verify(&mandate.merchant_pubkey)?`
    /// - `invoice.amount_atomic > mandate.max_per_period_atomic` (surprise price hike)
    /// - `cumulative_paid_atomic + invoice.amount_atomic > mandate.max_lifetime_atomic`
    /// - `invoice.period_index` was already settled (anti-replay)
    /// - `now_unix < start_unix + period_index * period_seconds` (premature early charge)
    /// - `!mandate.auto_approve_under_cap && !explicit_user_tap`
    /// - Any input is unsigned or fails transaction assembly.
    pub fn authorize_and_build_charge(
        &mut self,
        invoice: &RecurringInvoiceRequest,
        buyer_inputs: Vec<UtxoInput>,
        fee_inputs: Vec<UtxoInput>,
        fee_rate_sat_vb: u64,
        now_unix: u64,
        explicit_user_tap: bool,
    ) -> Result<AuthorizedSubscriptionPayment, String> {
        let (
            property_id,
            merchant_receive_address,
            buyer_change_address,
            new_cumulative,
            remaining_lifetime_cap_atomic,
        ) = {
            let sub = self
                .subscriptions
                .get(&invoice.mandate_id)
                .ok_or_else(|| "unknown mandate_id in SubscriptionBook".to_string())?;

            if !sub.mandate.verify()? {
                return Err("stored SubscriptionMandate failed verification".to_string());
            }

            match sub.status {
                SubscriptionStatus::Active => {}
                SubscriptionStatus::Paused { .. } => {
                    return Err("subscription is paused; recurring charge blocked".to_string());
                }
                SubscriptionStatus::Cancelled { .. } => {
                    return Err(
                        "subscription is permanently cancelled; recurring charge blocked"
                            .to_string(),
                    );
                }
            }

            if now_unix >= sub.mandate.expires_at_unix {
                return Err(format!(
                    "subscription mandate expired at {} (now_unix={})",
                    sub.mandate.expires_at_unix, now_unix
                ));
            }
            if now_unix < sub.mandate.start_unix {
                return Err(format!(
                    "subscription mandate has not started yet (start_unix={}, now_unix={})",
                    sub.mandate.start_unix, now_unix
                ));
            }
            if now_unix > invoice.due_by_unix {
                return Err(format!(
                    "recurring invoice expired past due_by_unix {} (now_unix={})",
                    invoice.due_by_unix, now_unix
                ));
            }
            if !invoice.verify(&sub.mandate.merchant_pubkey)? {
                return Err(
                    "recurring invoice merchant ECDSA signature verification failed".to_string(),
                );
            }
            if invoice.amount_atomic > sub.mandate.max_per_period_atomic {
                return Err(format!(
                    "invoice amount {} exceeds mandate max_per_period_atomic {} (price hike blocked)",
                    invoice.amount_atomic, sub.mandate.max_per_period_atomic
                ));
            }

            let next_cum = sub
                .cumulative_paid_atomic
                .checked_add(invoice.amount_atomic)
                .ok_or_else(|| "cumulative_paid_atomic + invoice.amount_atomic overflow".to_string())?;
            if next_cum > sub.mandate.max_lifetime_atomic {
                return Err(format!(
                    "cumulative spend {} would exceed mandate max_lifetime_atomic {}",
                    next_cum, sub.mandate.max_lifetime_atomic
                ));
            }

            if sub.settled_periods.contains(&invoice.period_index) {
                return Err(format!(
                    "billing period_index {} already settled (duplicate replay blocked)",
                    invoice.period_index
                ));
            }
            if sub.settled_periods.len() >= MAX_SETTLED_PERIODS_PER_SUBSCRIPTION {
                return Err(format!(
                    "settled_periods reached maximum tracked cap ({})",
                    MAX_SETTLED_PERIODS_PER_SUBSCRIPTION
                ));
            }

            let period_window_start = sub.mandate.period_window_start(invoice.period_index)?;
            if period_window_start >= sub.mandate.expires_at_unix {
                return Err(format!(
                    "billing period {} window start ({}) is at or past mandate expiration ({})",
                    invoice.period_index, period_window_start, sub.mandate.expires_at_unix
                ));
            }
            if now_unix < period_window_start {
                return Err(format!(
                    "premature charge for period {}: now_unix ({}) < period_window_start ({})",
                    invoice.period_index, now_unix, period_window_start
                ));
            }

            if !sub.mandate.auto_approve_under_cap && !explicit_user_tap {
                return Err(
                    "explicit_user_tap required when mandate.auto_approve_under_cap is false"
                        .to_string(),
                );
            }

            let remaining = sub
                .mandate
                .max_lifetime_atomic
                .checked_sub(next_cum)
                .ok_or_else(|| "remaining_lifetime_cap_atomic underflow".to_string())?;

            (
                sub.mandate.property_id,
                sub.mandate.merchant_receive_address.clone(),
                sub.mandate.buyer_refund_or_change_address.clone(),
                next_cum,
                remaining,
            )
        };

        if buyer_inputs.is_empty() {
            return Err("at least one buyer UTXO input is required".to_string());
        }
        if buyer_inputs
            .iter()
            .chain(fee_inputs.iter())
            .any(|u| u.secret_key.is_none())
        {
            return Err(
                "all subscription payment inputs must carry signing keys so txid is final"
                    .to_string(),
            );
        }

        let built = build_simple_send(&BuildSimpleSendRequest {
            property_id,
            amount: invoice.amount_atomic,
            recipient: merchant_receive_address.clone(),
            sender_inputs: buyer_inputs,
            fee_inputs,
            change_address: buyer_change_address.clone(),
            fee_rate_sat_vb,
            min_relay_fee_sat_kvb: DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
            reference_amount_sats: None,
        })?;

        if !built.signed {
            return Err("built subscription payment transaction is not fully signed".to_string());
        }
        let last_out = built
            .tx
            .outputs
            .last()
            .ok_or_else(|| "built subscription transaction has no outputs".to_string())?;
        if last_out.script_pubkey != merchant_receive_address.script_pubkey() {
            return Err(
                "built subscription payment highest-vout output does not match merchant_receive_address"
                    .to_string(),
            );
        }
        if built.tx.outputs.len() == 3
            && built.tx.outputs[1].script_pubkey != buyer_change_address.script_pubkey()
        {
            return Err(
                "built subscription payment change output must sit at vout[1] below recipient"
                    .to_string(),
            );
        }

        let txid = txid_of(&built.tx);

        // Commit state mutation atomically ONLY after transaction build & verification succeeded.
        let sub_mut = self
            .subscriptions
            .get_mut(&invoice.mandate_id)
            .ok_or_else(|| "unknown mandate_id in SubscriptionBook".to_string())?;
        sub_mut.settled_periods.insert(invoice.period_index);
        sub_mut.cumulative_paid_atomic = new_cumulative;

        Ok(AuthorizedSubscriptionPayment {
            tx: built.tx,
            txid,
            period_index: invoice.period_index,
            amount_atomic: invoice.amount_atomic,
            remaining_lifetime_cap_atomic,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dlc::{OracleAnnouncement, OracleAttestation};
    use crate::flow::{
        build_funding_tx, finalize_escrow_spend, next_continuation_outpoint, sign_escrow_input,
    };
    use crate::multisig::EscrowTopology;
    use mastercoin_tx::builder::SpendingKind;
    use mastercoin_wire::payload::OmniPayload;
    use mastercoin_wire::script::parse_omni_class_c_script;

    fn sk(seed: u8, net: Network) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x11;
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, net).expect("valid test SecretKey")
    }

    fn scalar_bytes(seed: u8) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x42;
        bytes[31] = seed;
        bytes
    }

    fn p2pkh(sk: &SecretKey, net: Network) -> Address {
        Address::p2pkh_from_pubkey(&sk.compressed_pubkey(), net)
    }

    fn decode_class_c_simple_send(tx: &Transaction) -> (u32, u64) {
        let raw = parse_omni_class_c_script(&tx.outputs[0].script_pubkey)
            .expect("vout[0] must be a valid Omni Class C OP_RETURN");
        match OmniPayload::decode(&raw).expect("valid OmniPayload") {
            OmniPayload::SimpleSend {
                property_id,
                amount,
            } => (property_id, amount),
            other => panic!("expected SimpleSend payload, got {:?}", other),
        }
    }

    #[test]
    fn chained_3_tranche_milestone_escrow_cosign_doorstep_qr_and_carrier_oracle_e2e() {
        let net = Network::Regtest;
        let buyer_sk = sk(1, net);
        let seller_sk = sk(2, net);
        let agent_sk = sk(3, net);
        let supplier_sk = sk(4, net);
        let carrier_oracle_sk = sk(5, net);

        let total_amount = 100_000_000u64; // 1.00000000 MSC
        let terms = EscrowTerms {
            network: net,
            property_id: 1,
            amount: total_amount,
            topology: EscrowTopology::Standard2Of3 {
                buyer: buyer_sk.compressed_pubkey(),
                seller: seller_sk.compressed_pubkey(),
                agent: agent_sk.compressed_pubkey(),
            },
            buyer_address: p2pkh(&buyer_sk, net),
            seller_address: p2pkh(&seller_sk, net),
            agent_fee_amount: 0,
            agent_fee_address: None,
            refund_locktime: 500_100,
        };

        // Doorstep QR adaptor secret/point for Tranche 2 (40% draft sign-off)
        let doorstep_pair =
            DoorstepDeliveryPair::from_secret(scalar_bytes(77)).expect("doorstep pair");
        assert!(format!("{:?}", doorstep_pair).contains("<redacted>"));

        // Carrier oracle announcement for Tranche 3 (30% final delivery)
        let carrier_nonce_secret = scalar_bytes(88);
        let carrier_nonce_point =
            secp_point_from_scalar(&carrier_nonce_secret).expect("carrier nonce point");
        let event_id = "CARRIER-SHIPMENT-TRACK-99281".to_string();
        let delivered_outcome = "DELIVERED".to_string();

        // Verify 100% parity with crate::dlc::OracleAnnouncement::anticipated_outcome_point
        let dlc_ann = OracleAnnouncement {
            oracle_pubkey: carrier_oracle_sk.compressed_pubkey(),
            nonce_pubkey: carrier_nonce_point,
            event_id: event_id.clone(),
            outcomes: vec![delivered_outcome.clone(), "LOST_OR_RETURNED".to_string()],
            maturity_height: 500_300,
        };
        let expected_dlc_pt = dlc_ann
            .anticipated_outcome_point(&delivered_outcome)
            .expect("dlc anticipated point");

        // Build 30% / 40% / 30% schedule (Tranche 1 splits directly to supplier, Tranches 2 & 3 to seller)
        let tranches = vec![
            MilestoneTrancheSpec::new(
                "Tranche 1: 30% upfront raw-materials mobilization",
                p2pkh(&supplier_sk, net),
                30_000_000,
                500_100,
                MilestoneReleaseTrigger::CounterpartyCosign,
            ),
            MilestoneTrancheSpec::for_seller(
                &terms,
                "Tranche 2: 40% prototype handoff (Doorstep QR)",
                40_000_000,
                500_200,
                MilestoneReleaseTrigger::DoorstepQrConfirmation {
                    delivery_point: doorstep_pair.delivery_point(),
                },
            ),
            MilestoneTrancheSpec::for_seller(
                &terms,
                "Tranche 3: 30% final carrier delivery",
                30_000_000,
                500_300,
                MilestoneReleaseTrigger::CarrierOracleAttestation {
                    oracle_pubkey: carrier_oracle_sk.compressed_pubkey(),
                    event_id: event_id.clone(),
                    delivered_outcome: delivered_outcome.clone(),
                },
            ),
        ];

        let schedule = MilestoneEscrowSchedule::new(terms.clone(), tranches).expect("valid schedule");
        assert_eq!(schedule.remaining_amount_from(0).unwrap(), 100_000_000);
        assert_eq!(schedule.remaining_amount_from(1).unwrap(), 70_000_000);
        assert_eq!(schedule.remaining_amount_from(2).unwrap(), 30_000_000);

        // 1. Fund 2-of-3 P2SH lock with enough BTC sats (25,000 sat) to carry across all 3 legs
        let buyer_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0xa1; 32],
                vout: 0,
            },
            value_sats: 60_000,
            kind: SpendingKind::P2pkh,
            secret_key: Some(buyer_sk.clone()),
        };
        let funded = build_funding_tx(
            &schedule.terms,
            vec![buyer_utxo],
            vec![],
            schedule.terms.buyer_address.clone(),
            5,
            Some(25_000),
        )
        .expect("escrow funding tx");
        let funding_txid = txid_of(&funded.built.tx);

        // 2. Pre-sign 100% remaining refund BEFORE releasing anything
        let refund_100_draft = build_remaining_milestone_refund_draft(
            &schedule,
            0,
            funded.escrow_outpoint.clone(),
            funded.escrow_output_value_sats,
            None,
            &schedule.terms.buyer_address,
            5,
        )
        .expect("100% refund draft");
        assert_eq!(refund_100_draft.tx.lock_time, 500_100);
        assert_eq!(
            refund_100_draft.tx.inputs[0].sequence,
            LOCKTIME_ENABLED_SEQUENCE
        );
        let r100_b = sign_escrow_input(&refund_100_draft, &buyer_sk).unwrap();
        let r100_s = sign_escrow_input(&refund_100_draft, &seller_sk).unwrap();
        let refund_100_tx =
            finalize_escrow_spend(&refund_100_draft, &[r100_b, r100_s], None).unwrap();
        verify_p2sh_multisig_script_sig(&refund_100_tx, 0, &schedule.escrow_script.script_pubkey)
            .expect("valid 100% refund 2-of-3 scriptSig");
        assert_eq!(decode_class_c_simple_send(&refund_100_tx), (1, 100_000_000));
        assert_eq!(
            refund_100_tx.outputs.last().unwrap().script_pubkey,
            schedule.terms.buyer_address.script_pubkey()
        );

        // 3. Settle Tranche 1 (30% to supplier) via standard CounterpartyCosign
        let t1_draft = build_milestone_tranche_draft(
            &schedule,
            0,
            funded.escrow_outpoint.clone(),
            funded.escrow_output_value_sats,
            None,
            &schedule.terms.seller_address,
            5,
        )
        .expect("tranche 1 draft");
        assert_eq!(t1_draft.continuation_vout, Some(1));
        assert_eq!(t1_draft.tx.outputs.len(), 3);
        assert_eq!(
            t1_draft.tx.outputs[1].script_pubkey,
            schedule.escrow_script.script_pubkey
        );
        assert_eq!(
            t1_draft.tx.outputs[2].script_pubkey,
            p2pkh(&supplier_sk, net).script_pubkey()
        );

        let t1_b = sign_escrow_input(&t1_draft, &buyer_sk).unwrap();
        let t1_s = sign_escrow_input(&t1_draft, &seller_sk).unwrap();
        let t1_tx = finalize_escrow_spend(&t1_draft, &[t1_s, t1_b], None).unwrap();
        let t1_signers =
            verify_p2sh_multisig_script_sig(&t1_tx, 0, &schedule.escrow_script.script_pubkey)
                .expect("valid tranche 1 scriptSig");
        assert!(!t1_signers.contains(&agent_sk.compressed_pubkey()));
        assert_eq!(decode_class_c_simple_send(&t1_tx), (1, 30_000_000));

        // 4. Derive continuation outpoint after Tranche 1 & pre-sign 70% remaining refund (nLockTime=500_200)
        let (cont1_op, cont1_sats) =
            next_continuation_outpoint(&t1_tx, &t1_draft).expect("continuation 1");
        let refund_70_draft = build_remaining_milestone_refund_draft(
            &schedule,
            1,
            cont1_op.clone(),
            cont1_sats,
            None,
            &schedule.terms.buyer_address,
            5,
        )
        .expect("70% remaining refund draft");
        assert_eq!(refund_70_draft.tx.lock_time, 500_200);
        assert_eq!(
            refund_70_draft.tx.inputs[0].sequence,
            LOCKTIME_ENABLED_SEQUENCE
        );
        let r70_b = sign_escrow_input(&refund_70_draft, &buyer_sk).unwrap();
        let r70_s = sign_escrow_input(&refund_70_draft, &seller_sk).unwrap();
        let refund_70_tx =
            finalize_escrow_spend(&refund_70_draft, &[r70_b, r70_s], None).unwrap();
        verify_p2sh_multisig_script_sig(&refund_70_tx, 0, &schedule.escrow_script.script_pubkey)
            .expect("valid 70% refund scriptSig");
        assert_eq!(decode_class_c_simple_send(&refund_70_tx), (1, 70_000_000));
        assert_eq!(
            refund_70_tx.outputs.last().unwrap().script_pubkey,
            schedule.terms.buyer_address.script_pubkey()
        );

        // 5. Settle Tranche 2 (40% to seller) via Doorstep QR ECDSA Adaptor Signature!
        let t2_draft = build_milestone_tranche_draft(
            &schedule,
            1,
            cont1_op,
            cont1_sats,
            None,
            &schedule.terms.seller_address,
            5,
        )
        .expect("tranche 2 draft");
        assert_eq!(t2_draft.continuation_vout, Some(1));

        let t2_adaptor_pt = schedule.tranches[1]
            .trigger
            .resolve_adaptor_point(None)
            .unwrap()
            .expect("doorstep adaptor point");
        assert_eq!(t2_adaptor_pt, doorstep_pair.delivery_point());

        // Buyer pre-signs adaptor sig; Seller verifies DLEQ proof BEFORE driving to doorstep!
        let buyer_t2_adaptor_sig =
            sign_escrow_adaptor_input(&t2_draft, &buyer_sk, &t2_adaptor_pt).expect("adaptor sign");
        assert!(verify_escrow_adaptor_input(
            &t2_draft,
            &buyer_sk.compressed_pubkey(),
            &t2_adaptor_pt,
            &buyer_t2_adaptor_sig,
        )
        .unwrap());

        // At doorstep handoff: Buyer renders QR payload & QR matrix; Seller scans QR -> extracts delivery_secret
        let qr_uri = doorstep_pair.to_qr_payload(&funding_txid, 1);
        let qr_matrix = doorstep_pair.to_qr_matrix(&funding_txid, 1).expect("QR matrix");
        assert!(qr_matrix.size >= 21);
        let scanned_pair =
            DoorstepDeliveryPair::from_qr_payload(&qr_uri, &funding_txid, 1).expect("scan QR");

        // Seller decrypts Buyer's adaptor sig, adds Seller's own sig, and finalizes Tranche 2 without arbiter!
        let buyer_t2_decrypted = decrypt_escrow_adaptor_input(
            &t2_draft,
            &buyer_sk.compressed_pubkey(),
            &t2_adaptor_pt,
            &buyer_t2_adaptor_sig,
            scanned_pair.delivery_secret(),
        )
        .expect("decrypt doorstep adaptor sig");
        let seller_t2_sig = sign_escrow_input(&t2_draft, &seller_sk).unwrap();
        let t2_tx = finalize_escrow_spend(&t2_draft, &[buyer_t2_decrypted, seller_t2_sig], None)
            .expect("finalize tranche 2");
        verify_p2sh_multisig_script_sig(&t2_tx, 0, &schedule.escrow_script.script_pubkey)
            .expect("valid tranche 2 scriptSig");
        assert_eq!(decode_class_c_simple_send(&t2_tx), (1, 40_000_000));
        assert_eq!(
            t2_tx.outputs.last().unwrap().script_pubkey,
            schedule.terms.seller_address.script_pubkey()
        );

        // Buyer can extract delivery_secret back from the broadcast on-chain tx as proof of delivery!
        let extracted_doorstep_secret = extract_escrow_adaptor_secret(
            &t2_tx,
            &t2_draft,
            &buyer_sk.compressed_pubkey(),
            &t2_adaptor_pt,
            &buyer_t2_adaptor_sig,
        )
        .expect("extract doorstep secret");
        assert_eq!(extracted_doorstep_secret, *doorstep_pair.delivery_secret());

        // 6. Derive continuation outpoint after Tranche 2, pre-sign 30% remaining refund (nLockTime=500_300),
        //    and settle Tranche 3 (final leg, 30%) via Carrier Oracle Schnorr Attestation Scalar!
        let (cont2_op, cont2_sats) =
            next_continuation_outpoint(&t2_tx, &t2_draft).expect("continuation 2");
        let refund_30_draft = build_remaining_milestone_refund_draft(
            &schedule,
            2,
            cont2_op.clone(),
            cont2_sats,
            None,
            &schedule.terms.buyer_address,
            5,
        )
        .expect("30% remaining refund draft");
        assert_eq!(refund_30_draft.tx.lock_time, 500_300);
        assert_eq!(
            decode_class_c_simple_send(&refund_30_draft.tx),
            (1, 30_000_000)
        );

        let t3_draft = build_milestone_tranche_draft(
            &schedule,
            2,
            cont2_op,
            cont2_sats,
            None,
            &schedule.terms.buyer_address, // BTC dust change swept back to buyer at vout[1]!
            5,
        )
        .expect("tranche 3 final draft");
        assert_eq!(t3_draft.continuation_vout, None);
        // With remaining BTC change > dust, vout[0]=OP_RETURN, vout[1]=buyer BTC change, vout[2]=seller (highest vout!)
        assert_eq!(t3_draft.tx.outputs.len(), 3);
        assert_eq!(
            t3_draft.tx.outputs[1].script_pubkey,
            schedule.terms.buyer_address.script_pubkey()
        );
        assert_eq!(
            t3_draft.tx.outputs[2].script_pubkey,
            schedule.terms.seller_address.script_pubkey()
        );

        let t3_outcome_pt = schedule.tranches[2]
            .trigger
            .resolve_adaptor_point(Some(&carrier_nonce_point))
            .unwrap()
            .expect("carrier outcome point");
        assert_eq!(t3_outcome_pt, expected_dlc_pt);

        // Buyer pre-signs Tranche 3 under carrier oracle outcome_point
        let buyer_t3_adaptor_sig =
            sign_escrow_adaptor_input(&t3_draft, &buyer_sk, &t3_outcome_pt).unwrap();
        assert!(verify_escrow_adaptor_input(
            &t3_draft,
            &buyer_sk.compressed_pubkey(),
            &t3_outcome_pt,
            &buyer_t3_adaptor_sig,
        )
        .unwrap());

        // Carrier oracle attests "LOST_OR_RETURNED" on a different scalar -> MUST FAIL to unlock Tranche 3!
        let wrong_att = OracleAttestation::sign(
            &dlc_ann,
            &carrier_nonce_secret,
            &carrier_oracle_sk,
            "LOST_OR_RETURNED",
        )
        .unwrap();
        assert!(decrypt_escrow_adaptor_input(
            &t3_draft,
            &buyer_sk.compressed_pubkey(),
            &t3_outcome_pt,
            &buyer_t3_adaptor_sig,
            &wrong_att.scalar_s,
        )
        .is_err());

        // Carrier oracle publishes "DELIVERED" attestation scalar -> Seller unlocks Tranche 3 immediately!
        let oracle_scalar = carrier_oracle_attest_delivery(
            &carrier_oracle_sk,
            &carrier_nonce_secret,
            &event_id,
            &delivered_outcome,
        )
        .expect("carrier oracle attestation");
        let dlc_att = OracleAttestation::sign(
            &dlc_ann,
            &carrier_nonce_secret,
            &carrier_oracle_sk,
            &delivered_outcome,
        )
        .unwrap();
        assert_eq!(oracle_scalar, dlc_att.scalar_s);

        let buyer_t3_decrypted = decrypt_escrow_adaptor_input(
            &t3_draft,
            &buyer_sk.compressed_pubkey(),
            &t3_outcome_pt,
            &buyer_t3_adaptor_sig,
            &oracle_scalar,
        )
        .expect("decrypt carrier oracle adaptor sig");
        let seller_t3_sig = sign_escrow_input(&t3_draft, &seller_sk).unwrap();
        let t3_tx = finalize_escrow_spend(&t3_draft, &[seller_t3_sig, buyer_t3_decrypted], None)
            .expect("finalize tranche 3");

        let t3_signers =
            verify_p2sh_multisig_script_sig(&t3_tx, 0, &schedule.escrow_script.script_pubkey)
                .expect("valid tranche 3 scriptSig");
        assert!(!t3_signers.contains(&agent_sk.compressed_pubkey()));
        assert_eq!(decode_class_c_simple_send(&t3_tx), (1, 30_000_000));
        assert_eq!(
            t3_tx.outputs.last().unwrap().script_pubkey,
            schedule.terms.seller_address.script_pubkey()
        );

        let extracted_oracle_scalar = extract_escrow_adaptor_secret(
            &t3_tx,
            &t3_draft,
            &buyer_sk.compressed_pubkey(),
            &t3_outcome_pt,
            &buyer_t3_adaptor_sig,
        )
        .unwrap();
        assert_eq!(extracted_oracle_scalar, oracle_scalar);
    }

    #[test]
    fn milestone_schedule_with_agent_fee_chains_final_fee_leg_and_adversarial_bounds() {
        let net = Network::Mainnet;
        let buyer_sk = sk(11, net);
        let seller_sk = sk(12, net);
        let agent_sk = sk(13, net);
        let outsider_sk = sk(14, net);

        let terms = EscrowTerms {
            network: net,
            property_id: 31, // USDT
            amount: 50_000_000,
            topology: EscrowTopology::Standard2Of3 {
                buyer: buyer_sk.compressed_pubkey(),
                seller: seller_sk.compressed_pubkey(),
                agent: agent_sk.compressed_pubkey(),
            },
            buyer_address: p2pkh(&buyer_sk, net),
            seller_address: p2pkh(&seller_sk, net),
            agent_fee_amount: 500_000, // 1%
            agent_fee_address: Some(p2pkh(&agent_sk, net)),
            refund_locktime: 850_000,
        };

        // Valid 2-tranche + agent fee schedule: 20M + 29.5M + 0.5M = 50M
        let tranches = vec![
            MilestoneTrancheSpec::for_seller(
                &terms,
                "Milestone A",
                20_000_000,
                850_000,
                MilestoneReleaseTrigger::CounterpartyCosign,
            ),
            MilestoneTrancheSpec::for_seller(
                &terms,
                "Milestone B",
                29_500_000,
                850_500,
                MilestoneReleaseTrigger::CounterpartyCosign,
            ),
        ];
        let schedule = MilestoneEscrowSchedule::new(terms.clone(), tranches.clone()).unwrap();

        // Because agent_fee_amount > 0, EVEN the last tranche (index 1) must keep is_final_leg = false!
        let d0 = build_milestone_tranche_draft(
            &schedule,
            0,
            OutPoint {
                txid: [0x33; 32],
                vout: 1,
            },
            20_000,
            None,
            &terms.seller_address,
            5,
        )
        .unwrap();
        assert_eq!(d0.continuation_vout, Some(1));
        let tx0 = finalize_escrow_spend(
            &d0,
            &[
                sign_escrow_input(&d0, &buyer_sk).unwrap(),
                sign_escrow_input(&d0, &seller_sk).unwrap(),
            ],
            None,
        )
        .unwrap();
        let (c1_op, c1_sats) = next_continuation_outpoint(&tx0, &d0).unwrap();

        // Remaining refund after Milestone A includes Milestone B (29.5M) + agent fee (0.5M) == 30.0M!
        let rem_refund = build_remaining_milestone_refund_draft(
            &schedule,
            1,
            c1_op.clone(),
            c1_sats,
            None,
            &terms.buyer_address,
            5,
        )
        .unwrap();
        assert_eq!(decode_class_c_simple_send(&rem_refund.tx), (31, 30_000_000));

        let d1 = build_milestone_tranche_draft(
            &schedule,
            1,
            c1_op,
            c1_sats,
            None,
            &terms.seller_address,
            5,
        )
        .unwrap();
        assert_eq!(d1.continuation_vout, Some(1));
        let tx1 = finalize_escrow_spend(
            &d1,
            &[
                sign_escrow_input(&d1, &buyer_sk).unwrap(),
                sign_escrow_input(&d1, &seller_sk).unwrap(),
            ],
            None,
        )
        .unwrap();
        let (c2_op, c2_sats) = next_continuation_outpoint(&tx1, &d1).unwrap();

        // Final agent fee leg
        let fee_draft = build_milestone_agent_fee_draft(
            &schedule,
            c2_op,
            c2_sats,
            None,
            &terms.buyer_address,
            5,
        )
        .unwrap();
        assert_eq!(fee_draft.continuation_vout, None);
        let fee_tx = finalize_escrow_spend(
            &fee_draft,
            &[
                sign_escrow_input(&fee_draft, &buyer_sk).unwrap(),
                sign_escrow_input(&fee_draft, &seller_sk).unwrap(),
            ],
            None,
        )
        .unwrap();
        verify_p2sh_multisig_script_sig(&fee_tx, 0, &schedule.escrow_script.script_pubkey).unwrap();
        assert_eq!(decode_class_c_simple_send(&fee_tx), (31, 500_000));
        assert_eq!(
            fee_tx.outputs.last().unwrap().script_pubkey,
            p2pkh(&agent_sk, net).script_pubkey()
        );

        // --- Adversarial Negative Matrix for Part A ---
        // 1. Conservation mismatch rejected
        let mut bad_sum = tranches.clone();
        bad_sum[1].amount_atomic += 1;
        assert!(MilestoneEscrowSchedule::new(terms.clone(), bad_sum).is_err());

        // 2. Empty or > MAX_MILESTONE_TRANCHES (17) rejected
        assert!(MilestoneEscrowSchedule::new(terms.clone(), vec![]).is_err());
        let mut too_many_terms = terms.clone();
        too_many_terms.amount = 17;
        too_many_terms.agent_fee_amount = 0;
        too_many_terms.agent_fee_address = None;
        let seventeen: Vec<MilestoneTrancheSpec> = (0..17)
            .map(|i| {
                MilestoneTrancheSpec::for_seller(
                    &too_many_terms,
                    format!("T{}", i),
                    1,
                    850_000 + i,
                    MilestoneReleaseTrigger::CounterpartyCosign,
                )
            })
            .collect();
        assert!(MilestoneEscrowSchedule::new(too_many_terms, seventeen).is_err());

        // 3. Non-monotonic refund_locktime & mixed height/timestamp locktime domain rejected
        let mut non_mono = tranches.clone();
        non_mono[0].refund_locktime = 860_000;
        non_mono[1].refund_locktime = 859_999;
        assert!(MilestoneEscrowSchedule::new(terms.clone(), non_mono).is_err());

        let mut mixed_domain = tranches.clone();
        mixed_domain[0].refund_locktime = 850_000;
        mixed_domain[1].refund_locktime = 1_700_000_000;
        assert!(MilestoneEscrowSchedule::new(terms.clone(), mixed_domain).is_err());

        // 4. Control character or >80-byte label rejected
        let mut ctrl_label = tranches.clone();
        ctrl_label[0].label = "Bad\nLabel".to_string();
        assert!(MilestoneEscrowSchedule::new(terms.clone(), ctrl_label).is_err());

        let mut long_label = tranches.clone();
        long_label[0].label = "x".repeat(81);
        assert!(MilestoneEscrowSchedule::new(terms.clone(), long_label).is_err());

        // 5. Self-send to escrow P2SH address rejected
        let mut self_send = tranches.clone();
        self_send[0].recipient = schedule.escrow_script.address.clone();
        assert!(MilestoneEscrowSchedule::new(terms.clone(), self_send).is_err());

        // 6. Mainnet ExodusAddress & Mainnet native SegWit/Taproot recipients rejected
        let exodus_main = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2pkh(EXODUS_MAINNET_PKH),
        };
        let mut exodus_tranche = tranches.clone();
        exodus_tranche[0].recipient = exodus_main;
        assert!(MilestoneEscrowSchedule::new(terms.clone(), exodus_tranche).is_err());

        let witness_main = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2wpkh([0x55; 20]),
        };
        let mut witness_tranche = tranches.clone();
        witness_tranche[0].recipient = witness_main;
        assert!(MilestoneEscrowSchedule::new(terms.clone(), witness_tranche).is_err());

        let taproot_main = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2tr([0x66; 32]),
        };
        let mut tr_tranche = tranches;
        tr_tranche[0].recipient = taproot_main;
        assert!(MilestoneEscrowSchedule::new(terms, tr_tranche).is_err());

        // 7. Non-member key & tampered QR payload rejected
        let pt = secp_point_from_scalar(&scalar_bytes(9)).unwrap();
        assert!(sign_escrow_adaptor_input(&d0, &outsider_sk, &pt).is_err());

        let pair = DoorstepDeliveryPair::from_secret(scalar_bytes(19)).unwrap();
        let txid = [0x44; 32];
        let uri = pair.to_qr_payload(&txid, 0);
        // Wrong tranche index
        assert!(DoorstepDeliveryPair::from_qr_payload(&uri, &txid, 1).is_err());
        // Tampered checksum byte
        let mut bad_uri = uri.clone();
        let last_ch = if bad_uri.ends_with('0') { '1' } else { '0' };
        bad_uri.pop();
        bad_uri.push(last_ch);
        assert!(DoorstepDeliveryPair::from_qr_payload(&bad_uri, &txid, 0).is_err());
    }

    #[test]
    fn non_custodial_subscription_e2e_and_adversarial_negative_matrix() {
        let net = Network::Regtest;
        let buyer_sk = sk(21, net);
        let merchant_sk = sk(22, net);
        let attacker_sk = sk(23, net);

        let mandate_id = [0x7a; 32];
        let start_unix = 1_700_000_000u64;
        let period_seconds = 2_592_000u64; // 30 days
        let expires_at_unix = start_unix + 12 * period_seconds;

        // Per-period cap = 15.00 USDT, Lifetime cap = 35.00 USDT (allows two 15.00 charges, blocks a third 15.00!)
        let mandate = SubscriptionMandate::create_signed(
            &buyer_sk,
            mandate_id,
            p2pkh(&buyer_sk, net),
            merchant_sk.compressed_pubkey(),
            p2pkh(&merchant_sk, net),
            net,
            31,
            15_000_000,
            35_000_000,
            period_seconds,
            start_unix,
            expires_at_unix,
            "Acme Sovereign Cloud Pro".to_string(),
            true,
        )
        .expect("signed mandate");
        assert!(mandate.verify().unwrap());

        let mut book = SubscriptionBook::new();
        assert!(book.is_empty());
        book.register_mandate(mandate.clone())
            .expect("register mandate");
        assert_eq!(book.len(), 1);
        // Duplicate mandate_id registration rejected
        assert!(book.register_mandate(mandate.clone()).is_err());

        let make_buyer_utxo = |tag: u8| UtxoInput {
            outpoint: OutPoint {
                txid: [tag; 32],
                vout: 0,
            },
            value_sats: 50_000,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(buyer_sk.clone()),
        };

        // 1. Valid Period 0 charge (12.00 USDT <= 15.00 cap) succeeds
        let inv0 = RecurringInvoiceRequest::create_signed(
            &merchant_sk,
            mandate_id,
            0,
            12_000_000,
            start_unix,
            start_unix + 86_400,
            Some([0x11; 32]),
        )
        .unwrap();
        let pay0 = book
            .authorize_and_build_charge(&inv0, vec![make_buyer_utxo(1)], vec![], 5, start_unix + 10, false)
            .expect("period 0 payment");
        assert_eq!(pay0.period_index, 0);
        assert_eq!(pay0.amount_atomic, 12_000_000);
        assert_eq!(pay0.remaining_lifetime_cap_atomic, 23_000_000);
        assert_eq!(decode_class_c_simple_send(&pay0.tx), (31, 12_000_000));
        // Highest vout MUST be merchant_receive_address, with buyer change strictly lower at vout[1]
        assert_eq!(pay0.tx.outputs.len(), 3);
        assert_eq!(
            pay0.tx.outputs[1].script_pubkey,
            mandate.buyer_refund_or_change_address.script_pubkey()
        );
        assert_eq!(
            pay0.tx.outputs[2].script_pubkey,
            mandate.merchant_receive_address.script_pubkey()
        );

        // 2. Valid Period 1 charge (15.00 USDT == 15.00 cap) succeeds
        let p1_start = start_unix + period_seconds;
        let inv1 = RecurringInvoiceRequest::create_signed(
            &merchant_sk,
            mandate_id,
            1,
            15_000_000,
            p1_start,
            p1_start + 86_400,
            None,
        )
        .unwrap();
        // Verify Option<memo_hash> presence tag injectivity: None vs Some([0; 32]) must differ!
        let mut inv1_zero_memo = inv1.clone();
        inv1_zero_memo.memo_hash = Some([0u8; 32]);
        assert_ne!(inv1.signing_digest(), inv1_zero_memo.signing_digest());

        let pay1 = book
            .authorize_and_build_charge(&inv1, vec![make_buyer_utxo(2)], vec![], 5, p1_start, false)
            .expect("period 1 payment");
        assert_eq!(pay1.period_index, 1);
        assert_eq!(pay1.remaining_lifetime_cap_atomic, 8_000_000); // 35M - (12M + 15M) = 8M
        assert_eq!(decode_class_c_simple_send(&pay1.tx), (31, 15_000_000));

        // 3. Duplicate Period 1 replay rejected (state unchanged!)
        assert!(book
            .authorize_and_build_charge(
                &inv1,
                vec![make_buyer_utxo(3)],
                vec![],
                5,
                p1_start + 60,
                false,
            )
            .is_err());
        assert_eq!(
            book.get(&mandate_id).unwrap().cumulative_paid_atomic,
            27_000_000
        );

        // 4. Premature Period 2 early-charge (1 second before p2_start) rejected!
        let p2_start = start_unix + 2 * period_seconds;
        let inv2_valid = RecurringInvoiceRequest::create_signed(
            &merchant_sk,
            mandate_id,
            2,
            8_000_000,
            p2_start - 3_600,
            p2_start + 86_400,
            None,
        )
        .unwrap();
        assert!(book
            .authorize_and_build_charge(
                &inv2_valid,
                vec![make_buyer_utxo(4)],
                vec![],
                5,
                p2_start - 1,
                false,
            )
            .is_err());

        // 5. Over-period-cap surprise price hike (15_000_001 > 15_000_000) rejected!
        let inv2_hike = RecurringInvoiceRequest::create_signed(
            &merchant_sk,
            mandate_id,
            2,
            15_000_001,
            p2_start,
            p2_start + 86_400,
            None,
        )
        .unwrap();
        assert!(book
            .authorize_and_build_charge(
                &inv2_hike,
                vec![make_buyer_utxo(5)],
                vec![],
                5,
                p2_start,
                false,
            )
            .is_err());

        // 6. Lifetime-cap overflow (27M paid + 9M = 36M > 35M lifetime cap, despite 9M <= 15M period cap!) rejected!
        let inv2_over_lifetime = RecurringInvoiceRequest::create_signed(
            &merchant_sk,
            mandate_id,
            2,
            9_000_000,
            p2_start,
            p2_start + 86_400,
            None,
        )
        .unwrap();
        assert!(book
            .authorize_and_build_charge(
                &inv2_over_lifetime,
                vec![make_buyer_utxo(6)],
                vec![],
                5,
                p2_start,
                false,
            )
            .is_err());

        // 7. Forged merchant signature (signed by attacker_sk) rejected!
        let inv2_forged = RecurringInvoiceRequest::create_signed(
            &attacker_sk,
            mandate_id,
            2,
            8_000_000,
            p2_start,
            p2_start + 86_400,
            None,
        )
        .unwrap();
        assert!(book
            .authorize_and_build_charge(
                &inv2_forged,
                vec![make_buyer_utxo(7)],
                vec![],
                5,
                p2_start,
                false,
            )
            .is_err());

        // 8. 1-tap `pause` blocks valid Period 2 charge -> `resume` allows Period 2 charge ->
        //    `cancel_with_receipt` permanently blocks Period 3 & produces valid SubscriptionCancellationReceipt!
        book.pause(&mandate_id, p2_start).expect("pause");
        assert!(matches!(
            book.status(&mandate_id),
            Some(SubscriptionStatus::Paused { .. })
        ));
        assert!(book
            .authorize_and_build_charge(
                &inv2_valid,
                vec![make_buyer_utxo(8)],
                vec![],
                5,
                p2_start + 5,
                true,
            )
            .is_err());

        book.resume(&mandate_id, p2_start + 10).expect("resume");
        let pay2 = book
            .authorize_and_build_charge(
                &inv2_valid,
                vec![make_buyer_utxo(9)],
                vec![],
                5,
                p2_start + 15,
                false,
            )
            .expect("period 2 charge after resume");
        assert_eq!(pay2.remaining_lifetime_cap_atomic, 0);

        // Wrong key cannot cancel buyer's mandate
        assert!(book
            .cancel_with_receipt(&mandate_id, &attacker_sk, p2_start + 20)
            .is_err());

        let cancel_receipt = book
            .cancel_with_receipt(&mandate_id, &buyer_sk, p2_start + 20)
            .expect("cancel_with_receipt");
        assert_eq!(cancel_receipt.cumulative_paid_atomic, 35_000_000);
        assert_eq!(cancel_receipt.settled_periods_count, 3);
        assert!(verify_cancellation_receipt(&cancel_receipt, &buyer_sk.compressed_pubkey()).unwrap());
        assert!(
            !verify_cancellation_receipt(&cancel_receipt, &attacker_sk.compressed_pubkey())
                .unwrap()
        );
        assert!(cancel_receipt.verify_against_mandate(&mandate).unwrap());

        // Tampered cancellation receipt rejected
        let mut tampered_receipt = cancel_receipt.clone();
        tampered_receipt.cumulative_paid_atomic -= 1;
        assert!(
            !verify_cancellation_receipt(&tampered_receipt, &buyer_sk.compressed_pubkey()).unwrap()
        );

        // Cancelled subscription cannot be resumed, paused, cancelled twice, or charged
        assert!(book.resume(&mandate_id, p2_start + 30).is_err());
        assert!(book.pause(&mandate_id, p2_start + 30).is_err());
        assert!(book
            .cancel_with_receipt(&mandate_id, &buyer_sk, p2_start + 30)
            .is_err());
        let p3_start = start_unix + 3 * period_seconds;
        let inv3 = RecurringInvoiceRequest::create_signed(
            &merchant_sk,
            mandate_id,
            3,
            1,
            p3_start,
            p3_start + 86_400,
            None,
        )
        .unwrap();
        assert!(book
            .authorize_and_build_charge(&inv3, vec![make_buyer_utxo(10)], vec![], 5, p3_start, true)
            .is_err());

        // 9. Explicit user tap enforcement when `auto_approve_under_cap == false`
        let manual_id = [0x8b; 32];
        let manual_mandate = SubscriptionMandate::create_signed(
            &buyer_sk,
            manual_id,
            p2pkh(&buyer_sk, net),
            merchant_sk.compressed_pubkey(),
            p2pkh(&merchant_sk, net),
            net,
            31,
            5_000_000,
            20_000_000,
            period_seconds,
            start_unix,
            expires_at_unix,
            "Manual Approval Retainer".to_string(),
            false, // requires explicit_user_tap!
        )
        .unwrap();
        book.register_mandate(manual_mandate).unwrap();
        let manual_inv0 = RecurringInvoiceRequest::create_signed(
            &merchant_sk,
            manual_id,
            0,
            5_000_000,
            start_unix,
            start_unix + 3_600,
            None,
        )
        .unwrap();
        // Blocked without explicit_user_tap
        assert!(book
            .authorize_and_build_charge(
                &manual_inv0,
                vec![make_buyer_utxo(11)],
                vec![],
                5,
                start_unix + 1,
                false,
            )
            .is_err());
        // Allowed with explicit_user_tap = true
        book.authorize_and_build_charge(
            &manual_inv0,
            vec![make_buyer_utxo(11)],
            vec![],
            5,
            start_unix + 1,
            true,
        )
        .expect("manual tap approved");

        // 10. Exodus & Mainnet native witness merchant_receive_address rejected in SubscriptionMandate
        let main_buyer_sk = sk(31, Network::Mainnet);
        let main_merch_sk = sk(32, Network::Mainnet);
        let exodus_testnet = Address {
            network: Network::Testnet,
            kind: AddressKind::P2pkh(EXODUS_TESTNET_PKH),
        };
        assert!(SubscriptionMandate::create_signed(
            &buyer_sk,
            [0x91; 32],
            p2pkh(&buyer_sk, net),
            merchant_sk.compressed_pubkey(),
            exodus_testnet,
            net,
            31,
            1_000,
            10_000,
            3_600,
            start_unix,
            expires_at_unix,
            "Bad Exodus Merchant".to_string(),
            true,
        )
        .is_err());

        let mainnet_witness = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2wpkh([0x77; 20]),
        };
        assert!(SubscriptionMandate::create_signed(
            &main_buyer_sk,
            [0x92; 32],
            p2pkh(&main_buyer_sk, Network::Mainnet),
            main_merch_sk.compressed_pubkey(),
            mainnet_witness,
            Network::Mainnet,
            31,
            1_000,
            10_000,
            3_600,
            start_unix,
            expires_at_unix,
            "Mainnet Witness Merchant".to_string(),
            true,
        )
        .is_err());

        // Distinct buyer/merchant pubkeys enforced
        assert!(SubscriptionMandate::create_signed(
            &buyer_sk,
            [0x93; 32],
            p2pkh(&buyer_sk, net),
            buyer_sk.compressed_pubkey(),
            p2pkh(&merchant_sk, net),
            net,
            31,
            1_000,
            10_000,
            3_600,
            start_unix,
            expires_at_unix,
            "Self Mandate".to_string(),
            true,
        )
        .is_err());
    }

    #[test]
    fn panel_3of5_milestone_fee_utxo_adaptor_tamper_and_mutation_defenses() {
        let net = Network::Regtest;
        let buyer_sk = sk(41, net);
        let seller_sk = sk(42, net);
        let a1_sk = sk(43, net);
        let a2_sk = sk(44, net);
        let a3_sk = sk(45, net);
        let fee_sk = sk(46, net);
        let fee_addr = p2pkh(&fee_sk, net);

        // Zero and >= N adaptor secrets rejected
        assert!(DoorstepDeliveryPair::from_secret([0u8; 32]).is_err());
        assert!(DoorstepDeliveryPair::from_secret(SECP256K1_N_BE).is_err());
        assert!(DoorstepDeliveryPair::from_secret([0xFF; 32]).is_err());

        // Off-curve pubkey (x=0 -> y^2=7 has no root mod P) rejected on triggers
        let mut off_curve = [0u8; 33];
        off_curve[0] = 0x02;
        assert!(MilestoneReleaseTrigger::DoorstepQrConfirmation {
            delivery_point: off_curve
        }
        .validate()
        .is_err());
        assert!(MilestoneReleaseTrigger::CarrierOracleAttestation {
            oracle_pubkey: off_curve,
            event_id: "EVT-1".to_string(),
            delivered_outcome: "DELIVERED".to_string(),
        }
        .validate()
        .is_err());

        // Trigger resolve_adaptor_point strictness
        let valid_pt = secp_point_from_scalar(&scalar_bytes(12)).unwrap();
        assert!(MilestoneReleaseTrigger::CounterpartyCosign
            .resolve_adaptor_point(Some(&valid_pt))
            .is_err());
        assert!(MilestoneReleaseTrigger::DoorstepQrConfirmation {
            delivery_point: valid_pt
        }
        .resolve_adaptor_point(Some(&valid_pt))
        .is_err());
        assert!(MilestoneReleaseTrigger::CarrierOracleAttestation {
            oracle_pubkey: valid_pt,
            event_id: "EVT-1".to_string(),
            delivered_outcome: "DELIVERED".to_string(),
        }
        .resolve_adaptor_point(None)
        .is_err());

        let door_pair = DoorstepDeliveryPair::from_secret(scalar_bytes(55)).unwrap();
        let terms = EscrowTerms {
            network: net,
            property_id: 1,
            amount: 90_000_000,
            topology: EscrowTopology::Panel3Of5 {
                buyer: buyer_sk.compressed_pubkey(),
                seller: seller_sk.compressed_pubkey(),
                agents: [
                    a1_sk.compressed_pubkey(),
                    a2_sk.compressed_pubkey(),
                    a3_sk.compressed_pubkey(),
                ],
            },
            buyer_address: p2pkh(&buyer_sk, net),
            seller_address: p2pkh(&seller_sk, net),
            agent_fee_amount: 0,
            agent_fee_address: None,
            refund_locktime: 600_000,
        };
        let tranches = vec![
            MilestoneTrancheSpec::for_seller(
                &terms,
                "3-of-5 Tranche 1 (Doorstep QR)",
                40_000_000,
                600_000,
                MilestoneReleaseTrigger::DoorstepQrConfirmation {
                    delivery_point: door_pair.delivery_point(),
                },
            ),
            MilestoneTrancheSpec::for_seller(
                &terms,
                "3-of-5 Tranche 2 (Final)",
                50_000_000,
                600_100,
                MilestoneReleaseTrigger::CounterpartyCosign,
            ),
        ];
        let schedule = MilestoneEscrowSchedule::new(terms.clone(), tranches).unwrap();

        // Escrow UTXO holds only minimal Omni dust (1,620 sat); external P2shP2wpkh fee_utxo funds fees!
        let fee_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0xb1; 32],
                vout: 0,
            },
            value_sats: 25_000,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(fee_sk.clone()),
        };

        // Remaining refund with fee_utxo enforces LOCKTIME_ENABLED_SEQUENCE on BOTH vin[0] and vin[1]
        let ref_draft = build_remaining_milestone_refund_draft(
            &schedule,
            0,
            OutPoint {
                txid: [0xc1; 32],
                vout: 1,
            },
            1_620,
            Some(fee_utxo.clone()),
            &fee_addr,
            5,
        )
        .unwrap();
        assert_eq!(ref_draft.tx.inputs.len(), 2);
        assert_eq!(ref_draft.tx.inputs[0].sequence, LOCKTIME_ENABLED_SEQUENCE);
        assert_eq!(ref_draft.tx.inputs[1].sequence, LOCKTIME_ENABLED_SEQUENCE);

        let d0 = build_milestone_tranche_draft(
            &schedule,
            0,
            OutPoint {
                txid: [0xc1; 32],
                vout: 1,
            },
            1_620,
            Some(fee_utxo),
            &fee_addr,
            5,
        )
        .unwrap();

        let buyer_adaptor =
            sign_escrow_adaptor_input(&d0, &buyer_sk, &door_pair.delivery_point()).unwrap();

        // Tampered DLEQ proof / s_hat / wrong secret rejected
        let mut bad_adaptor = buyer_adaptor.clone();
        bad_adaptor.dleq_z[31] ^= 0x01;
        assert!(!verify_escrow_adaptor_input(
            &d0,
            &buyer_sk.compressed_pubkey(),
            &door_pair.delivery_point(),
            &bad_adaptor,
        )
        .unwrap());
        assert!(decrypt_escrow_adaptor_input(
            &d0,
            &buyer_sk.compressed_pubkey(),
            &door_pair.delivery_point(),
            &bad_adaptor,
            door_pair.delivery_secret(),
        )
        .is_err());
        assert!(decrypt_escrow_adaptor_input(
            &d0,
            &buyer_sk.compressed_pubkey(),
            &door_pair.delivery_point(),
            &buyer_adaptor,
            &scalar_bytes(56),
        )
        .is_err());

        let sig_buyer = decrypt_escrow_adaptor_input(
            &d0,
            &buyer_sk.compressed_pubkey(),
            &door_pair.delivery_point(),
            &buyer_adaptor,
            door_pair.delivery_secret(),
        )
        .unwrap();
        let sig_seller = sign_escrow_input(&d0, &seller_sk).unwrap();
        // 2 sigs insufficient for 3-of-5
        assert!(
            finalize_escrow_spend(&d0, &[sig_buyer.clone(), sig_seller.clone()], Some(&fee_sk))
                .is_err()
        );
        // 3 sigs (decrypted buyer + seller + agent 2) succeeds
        let sig_a2 = sign_escrow_input(&d0, &a2_sk).unwrap();
        let tx0 =
            finalize_escrow_spend(&d0, &[sig_a2, sig_buyer, sig_seller], Some(&fee_sk)).unwrap();
        let signers =
            verify_p2sh_multisig_script_sig(&tx0, 0, &schedule.escrow_script.script_pubkey)
                .unwrap();
        assert_eq!(signers.len(), 3);
        assert!(!tx0.inputs[1].witness.is_empty());

        // Post-construction struct mutation defense: mutating tranches after `new()` fails closed!
        let mut mutated = schedule.clone();
        mutated.tranches[0].amount_atomic += 1;
        assert!(build_milestone_tranche_draft(
            &mutated,
            0,
            OutPoint {
                txid: [0xc1; 32],
                vout: 1,
            },
            20_000,
            None,
            &terms.seller_address,
            5,
        )
        .is_err());
        assert!(build_remaining_milestone_refund_draft(
            &mutated,
            0,
            OutPoint {
                txid: [0xc1; 32],
                vout: 1,
            },
            20_000,
            None,
            &terms.buyer_address,
            5,
        )
        .is_err());
    }

    #[test]
    fn subscription_preimage_injectivity_book_capacity_expiry_and_paused_cancel() {
        let net = Network::Regtest;
        let buyer_sk = sk(61, net);
        let merchant_sk = sk(62, net);
        let alt_sk = sk(63, net);

        let base = SubscriptionMandate::create_signed(
            &buyer_sk,
            [0x51; 32],
            p2pkh(&buyer_sk, net),
            merchant_sk.compressed_pubkey(),
            p2pkh(&merchant_sk, net),
            net,
            1,
            10_000,
            100_000,
            3_600,
            1_700_000_000,
            1_700_100_000,
            "Injectivity Service".to_string(),
            true,
        )
        .unwrap();
        let base_digest = base.signing_digest();

        // Every single field in SubscriptionMandate must perturb signing_digest() and invalidate buyer_sig
        let mut m_id = base.clone();
        m_id.mandate_id[0] ^= 0x01;
        assert_ne!(m_id.signing_digest(), base_digest);
        assert!(!m_id.verify().unwrap());

        let mut m_chg = base.clone();
        m_chg.buyer_refund_or_change_address = p2pkh(&alt_sk, net);
        assert_ne!(m_chg.signing_digest(), base_digest);
        assert!(!m_chg.verify().unwrap());

        let mut m_rcpt = base.clone();
        m_rcpt.merchant_receive_address = p2pkh(&alt_sk, net);
        assert_ne!(m_rcpt.signing_digest(), base_digest);
        assert!(!m_rcpt.verify().unwrap());

        let mut m_prop = base.clone();
        m_prop.property_id = 2;
        assert_ne!(m_prop.signing_digest(), base_digest);
        assert!(!m_prop.verify().unwrap());

        let mut m_cap = base.clone();
        m_cap.max_per_period_atomic = 9_999;
        assert_ne!(m_cap.signing_digest(), base_digest);
        assert!(!m_cap.verify().unwrap());

        let mut m_life = base.clone();
        m_life.max_lifetime_atomic = 100_001;
        assert_ne!(m_life.signing_digest(), base_digest);
        assert!(!m_life.verify().unwrap());

        let mut m_per = base.clone();
        m_per.period_seconds = 3_601;
        assert_ne!(m_per.signing_digest(), base_digest);
        assert!(!m_per.verify().unwrap());

        let mut m_lbl = base.clone();
        m_lbl.merchant_label = "Injectivity Service 2".to_string();
        assert_ne!(m_lbl.signing_digest(), base_digest);
        assert!(!m_lbl.verify().unwrap());

        let mut m_auto = base.clone();
        m_auto.auto_approve_under_cap = false;
        assert_ne!(m_auto.signing_digest(), base_digest);
        assert!(!m_auto.verify().unwrap());

        // Pre-start, post-expiry, overdue invoice, period_index overflow, unsigned input, and Paused->Cancelled
        let mut book = SubscriptionBook::new();
        book.register_mandate(base.clone()).unwrap();

        let utxo_signed = UtxoInput {
            outpoint: OutPoint {
                txid: [0xd1; 32],
                vout: 0,
            },
            value_sats: 40_000,
            kind: SpendingKind::P2pkh,
            secret_key: Some(buyer_sk.clone()),
        };
        let utxo_unsigned = UtxoInput {
            outpoint: OutPoint {
                txid: [0xd2; 32],
                vout: 0,
            },
            value_sats: 40_000,
            kind: SpendingKind::P2pkh,
            secret_key: None,
        };

        let inv0 = RecurringInvoiceRequest::create_signed(
            &merchant_sk,
            base.mandate_id,
            0,
            5_000,
            1_700_000_000,
            1_700_000_600,
            None,
        )
        .unwrap();

        // Before start_unix
        assert!(book
            .authorize_and_build_charge(
                &inv0,
                vec![utxo_signed.clone()],
                vec![],
                5,
                1_699_999_999,
                false,
            )
            .is_err());
        // Past invoice due_by_unix
        assert!(book
            .authorize_and_build_charge(
                &inv0,
                vec![utxo_signed.clone()],
                vec![],
                5,
                1_700_000_601,
                false,
            )
            .is_err());
        // At/after mandate expires_at_unix
        let inv_late = RecurringInvoiceRequest::create_signed(
            &merchant_sk,
            base.mandate_id,
            0,
            5_000,
            1_700_000_000,
            1_700_200_000,
            None,
        )
        .unwrap();
        assert!(book
            .authorize_and_build_charge(
                &inv_late,
                vec![utxo_signed.clone()],
                vec![],
                5,
                1_700_100_000,
                false,
            )
            .is_err());
        // Checked overflow on huge period_index
        let inv_overflow = RecurringInvoiceRequest::create_signed(
            &merchant_sk,
            base.mandate_id,
            u64::MAX,
            5_000,
            1_700_000_000,
            1_700_050_000,
            None,
        )
        .unwrap();
        assert!(book
            .authorize_and_build_charge(
                &inv_overflow,
                vec![utxo_signed.clone()],
                vec![],
                5,
                1_700_000_010,
                false,
            )
            .is_err());
        // Empty or unsigned inputs rejected without mutating state
        assert!(book
            .authorize_and_build_charge(&inv0, vec![], vec![], 5, 1_700_000_010, false)
            .is_err());
        assert!(book
            .authorize_and_build_charge(
                &inv0,
                vec![utxo_unsigned],
                vec![],
                5,
                1_700_000_010,
                false,
            )
            .is_err());
        assert!(book.get(&base.mandate_id).unwrap().settled_periods.is_empty());

        // Direct Paused -> Cancelled transition produces valid receipt
        book.pause(&base.mandate_id, 1_700_000_020).unwrap();
        assert!(book.pause(&base.mandate_id, 1_700_000_021).is_err());
        // Cannot resume past expires_at_unix
        assert!(book.resume(&base.mandate_id, 1_700_100_000).is_err());
        let receipt = book
            .cancel_with_receipt(&base.mandate_id, &buyer_sk, 1_700_000_030)
            .unwrap();
        assert!(receipt.verify(&buyer_sk.compressed_pubkey()).unwrap());

        // Enforce MAX_TRACKED_SUBSCRIPTIONS = 256 hard cap
        let mut full_book = SubscriptionBook::new();
        for i in 0..MAX_TRACKED_SUBSCRIPTIONS {
            let mut mid = [0u8; 32];
            mid[0] = 0xaa;
            mid[30] = ((i >> 8) & 0xff) as u8;
            mid[31] = (i & 0xff) as u8;
            let m = SubscriptionMandate::create_signed(
                &buyer_sk,
                mid,
                p2pkh(&buyer_sk, net),
                merchant_sk.compressed_pubkey(),
                p2pkh(&merchant_sk, net),
                net,
                1,
                1_000,
                10_000,
                3_600,
                1_700_000_000,
                1_700_100_000,
                "Cap Test".to_string(),
                true,
            )
            .unwrap();
            full_book.register_mandate(m).unwrap();
        }
        assert_eq!(full_book.len(), MAX_TRACKED_SUBSCRIPTIONS);
        let overflow_mandate = SubscriptionMandate::create_signed(
            &buyer_sk,
            [0xff; 32],
            p2pkh(&buyer_sk, net),
            merchant_sk.compressed_pubkey(),
            p2pkh(&merchant_sk, net),
            net,
            1,
            1_000,
            10_000,
            3_600,
            1_700_000_000,
            1_700_100_000,
            "Cap Overflow".to_string(),
            true,
        )
        .unwrap();
        assert!(full_book.register_mandate(overflow_mandate).is_err());
    }
}
