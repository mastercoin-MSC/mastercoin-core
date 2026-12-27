//! Zero-Trust Pre-Flight Safety Receipt Verifier (`safety_receipt`).
//!
//! Allows any user, CLI, or wallet UI to independently verify **every** cryptographic,
//! timelock, address, bytecode, and unilateral-refund invariant **before signing or
//! funding** a swap or shielded vault deposit:
//!
//! 1. **BTC Taproot <-> Omni/MSC P2SH HTLC (`verify_btc_msc_preflight`)**:
//!    verifies on-curve distinct keys, symmetric rogue-key rejection, network parity,
//!    absolute CLTV (never gameable CSV on Omni), no-Exodus / no-mainnet-witness
//!    destinations, cross-chain timelock ordering, and both unilateral refund templates.
//! 2. **BTC Taproot <-> Arbitrum One USDT / EVM (`verify_btc_usdt_arb_preflight`)**:
//!    verifies network parity, canonical Arbitrum One USDT/USDC/ETH asset, exact ERC-20
//!    `approve` cap (refusing unlimited allowances), Arbitrum 24h L1 force-inclusion +
//!    2h BTC reorg margin (`>= 26h` post-BTC-CSV), `Stage.Pending` early-abort closure,
//!    immutable `MastercoinXmrEvmSwap.sol` runtime bytecode pin (offline or live RPC),
//!    canonical domain-separated `swapId`, and BTC unilateral CSV refund template.
//! 3. **Shielded BTC Vault Deposit (`verify_shielded_vault_preflight`)**:
//!    runs `wallet_verify_vault` (proving zero operator-only spend path), verifies
//!    pre-broadcast `ExitPackage` preimage + `(note, vault)` nullifier binding, and
//!    builds/verifies the unilateral CLTV `ExitTx` with CPFP anchor before depositing.
//!
//! Zero external `crates.io` dependencies (`std`-only). Fails closed on every invariant
//! and prints explicit non-eliminable external risk disclosures.

use mastercoin_shielded::force_exit::{
    build_unilateral_exit, derive_nullifier, wallet_verify_vault, ExitPackage, Outpoint as VaultOutpoint,
    VaultDescriptor, VaultOuterForm, CPFP_ANCHOR_SATS, EXIT_MARKER, EXIT_SEQUENCE,
};
use mastercoin_tx::crypto::validate_compressed_pubkey;
use mastercoin_wire::address::{Address, AddressKind, Network as WireNetwork};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

use crate::adapter::evm::{
    chain_by_id, commitment_from_secp_point, EvmFinalityTag, MAINNET_CLAIM_WINDOW_SECS,
};
use crate::adapter::evm_rpc::{
    abi_encode_swaps_query, compute_evm_swap_id, EvmRpcClient, EvmSwapStage, EvmSwapTuple,
};
use crate::monero_leg::keccak256;
use crate::omni_p2sh_spend::{
    OmniP2shSpend, OmniP2shSpendLockDescriptor, MAX_REFUND_LOCKTIME, MIN_REFUND_LOCKTIME,
    REFUND_SEQUENCE,
};
use crate::secp340::{
    agg_internal_xonly, bip340_sign, bip340_verify, mul_g_ct, AffinePoint, Bip340AdaptorPreSig,
    Scalar,
};
use crate::swap_leg::SwapError;
use crate::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork};

/// Canonical Tether USD (USDT0 / USDT, 6 decimals) on Arbitrum One (`0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9`).
pub const CANONICAL_ARBITRUM_ONE_USDT: [u8; 20] = [
    0xfd, 0x08, 0x6b, 0xc7, 0xcd, 0x5c, 0x48, 0x1d, 0xcc, 0x9c, 0x85, 0xeb, 0xe4, 0x78, 0xa1,
    0xc0, 0xb6, 0x9f, 0xcb, 0xb9,
];
/// Canonical Native USDC (6 decimals) on Arbitrum One (`0xaf88d065e77c8cC2239327C5EDb3A432268e5831`).
pub const CANONICAL_ARBITRUM_ONE_USDC: [u8; 20] = [
    0xaf, 0x88, 0xd0, 0x65, 0xe7, 0x7c, 0x8c, 0xc2, 0x23, 0x93, 0x27, 0xc5, 0xed, 0xb3, 0xa4,
    0x32, 0x26, 0x8e, 0x58, 0x31,
];
/// Canonical USDT on Ethereum Mainnet (`0xdAC17F958D2ee523a2206206994597C13D831ec7`).
pub const CANONICAL_ETHEREUM_USDT: [u8; 20] = [
    0xda, 0xc1, 0x7f, 0x95, 0x8d, 0x2e, 0xe5, 0x23, 0xa2, 0x20, 0x62, 0x06, 0x99, 0x45, 0x97,
    0xc1, 0x3d, 0x83, 0x1e, 0xc7,
];
/// Canonical USDC on Ethereum Mainnet (`0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`).
pub const CANONICAL_ETHEREUM_USDC: [u8; 20] = [
    0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b, 0x36, 0xc1, 0xd1, 0x9d, 0x4a, 0x2e, 0x9e, 0xb0,
    0xce, 0x36, 0x06, 0xeb, 0x48,
];

/// Minimum Bitcoin dust payout threshold for unilateral refund outputs (sats).
pub const MIN_REFUND_DUST_SATS: u64 = 546;
/// Minimum BTC CSV blocks on mainnet (~4h) and testnet/signet/regtest.
pub const PREFLIGHT_MAINNET_MIN_BTC_CSV_BLOCKS: u32 = 24;
pub const PREFLIGHT_TESTNET_MIN_BTC_CSV_BLOCKS: u32 = 6;
/// Minimum cross-leg block safety separation between BTC CSV and Omni CLTV.
pub const PREFLIGHT_MAINNET_TIMELOCK_MARGIN_BLOCKS: u32 = 12;
pub const PREFLIGHT_TESTNET_TIMELOCK_MARGIN_BLOCKS: u32 = 3;
/// Post-BTC-CSV EVM mainnet claim margin: 26 hours (93,600s) > Arbitrum One's 24h L1
/// delayed-inbox force-inclusion delay + 2h BTC 6-conf/reorg buffer.
pub const PREFLIGHT_MAINNET_POST_BTC_EVM_MARGIN_SECS: u64 = 93_600;
/// Post-BTC-CSV EVM testnet claim margin (10 minutes).
pub const PREFLIGHT_TESTNET_POST_BTC_EVM_MARGIN_SECS: u64 = 600;
/// Nominal Bitcoin block interval (seconds) for conservative cross-chain bounds.
pub const PREFLIGHT_BTC_BLOCK_SECS: u64 = 600;
/// Canonical JSON schema version for machine-readable pre-flight & settlement receipts.
pub const SAFETY_RECEIPT_SCHEMA_VERSION: &str = "1.0";
/// Selective disclosure scope label guaranteeing single-settlement isolation.
pub const SELECTIVE_DISCLOSURE_SCOPE: &str = "single-settlement-selective-disclosure";
/// Deterministic Bitcoin block-height anchor (block 840,000 = 2024-04-20T00:09:27Z).
const BTC_ANCHOR_HEIGHT: u64 = 840_000;
const BTC_ANCHOR_UNIX_SECS: u64 = 1_713_571_767;
const BTC_GENESIS_UNIX_SECS: u64 = 1_231_006_505;

/// Convert Unix epoch seconds to a canonical ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
/// Zero external dependencies (Howard Hinnant's civil-from-days algorithm).
pub fn unix_secs_to_iso8601_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Validate a canonical ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn is_valid_iso8601_utc(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 20 {
        return false;
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' || b[19] != b'Z' {
        return false;
    }
    let parse_u32 = |slice: &str| slice.parse::<u32>().ok();
    let (Some(year), Some(month), Some(day), Some(hour), Some(min), Some(sec)) = (
        parse_u32(&s[0..4]),
        parse_u32(&s[5..7]),
        parse_u32(&s[8..10]),
        parse_u32(&s[11..13]),
        parse_u32(&s[14..16]),
        parse_u32(&s[17..19]),
    ) else {
        return false;
    };
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || min > 59 || sec > 59 {
        return false;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

fn estimate_btc_height_eta_utc(target_height: u32) -> String {
    if target_height == 0 {
        return String::new();
    }
    let h = target_height as u64;
    let unix_secs = if h >= BTC_ANCHOR_HEIGHT {
        BTC_ANCHOR_UNIX_SECS.saturating_add((h - BTC_ANCHOR_HEIGHT).saturating_mul(PREFLIGHT_BTC_BLOCK_SECS))
    } else {
        BTC_ANCHOR_UNIX_SECS
            .saturating_sub((BTC_ANCHOR_HEIGHT - h).saturating_mul(PREFLIGHT_BTC_BLOCK_SECS))
            .max(BTC_GENESIS_UNIX_SECS)
    };
    unix_secs_to_iso8601_utc(unix_secs)
}

fn validate_positive_decimal_u128(s: &str, field: &str) -> Result<u128, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{field} must be a non-empty base-10 unsigned integer"));
    }
    let val = s
        .parse::<u128>()
        .map_err(|_| format!("{field} overflows u128"))?;
    if val == 0 {
        return Err(format!("{field} must be > 0"));
    }
    Ok(val)
}

fn validate_hex32_str(s: &str, field: &str) -> Result<String, String> {
    let clean = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    let bytes = hex::decode(clean).map_err(|e| format!("{field} invalid hex: {e}"))?;
    if bytes.len() != 32 {
        return Err(format!(
            "{field} must be 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        ));
    }
    Ok(hex::encode(&bytes))
}

/// All-in pre-trade quote summary embedded in every canonical [`SafetyReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuoteSummary {
    pub send_asset: String,
    pub send_amount: String,
    pub receive_asset: String,
    pub receive_amount: String,
    pub max_slippage_bps: u32,
    pub estimated_miner_fee_sats: u64,
    pub worst_case_refund_fee_sats: u64,
    pub refund_lock_height: u32,
    pub refund_eta_utc: String,
}

impl QuoteSummary {
    /// Fail-closed validation of all required quote, fee, and refund-lock fields.
    pub fn validate(&self) -> Result<(), String> {
        if self.send_asset.trim().is_empty() {
            return Err("quote_summary.send_asset is missing or empty".into());
        }
        validate_positive_decimal_u128(&self.send_amount, "quote_summary.send_amount")?;
        if self.receive_asset.trim().is_empty() {
            return Err("quote_summary.receive_asset is missing or empty".into());
        }
        validate_positive_decimal_u128(&self.receive_amount, "quote_summary.receive_amount")?;
        if self.max_slippage_bps > 10_000 {
            return Err(format!(
                "quote_summary.max_slippage_bps ({}) exceeds 10000",
                self.max_slippage_bps
            ));
        }
        if self.estimated_miner_fee_sats == 0 {
            return Err("quote_summary.estimated_miner_fee_sats must be > 0".into());
        }
        if self.worst_case_refund_fee_sats == 0 {
            return Err("quote_summary.worst_case_refund_fee_sats must be > 0".into());
        }
        if self.worst_case_refund_fee_sats < self.estimated_miner_fee_sats {
            return Err(format!(
                "quote_summary.worst_case_refund_fee_sats ({}) < estimated_miner_fee_sats ({})",
                self.worst_case_refund_fee_sats, self.estimated_miner_fee_sats
            ));
        }
        if self.refund_lock_height == 0 {
            return Err("quote_summary.refund_lock_height must be > 0".into());
        }
        if !is_valid_iso8601_utc(&self.refund_eta_utc) {
            return Err(format!(
                "quote_summary.refund_eta_utc '{}' is missing or not valid ISO-8601 UTC (YYYY-MM-DDTHH:MM:SSZ)",
                self.refund_eta_utc
            ));
        }
        Ok(())
    }
}

/// Deterministic policy-assertion summary for automated AI agent callers and policy engines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyAssertions {
    pub safe_to_sign: bool,
    pub all_checks_passed: bool,
    pub checks_total: usize,
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub failed_check_ids: Vec<String>,
    pub network_parity_verified: bool,
    pub unilateral_refund_verified: bool,
    pub fee_and_lock_fields_complete: bool,
    pub canonical_payload_sha256: String,
}

/// Single auditable check inside a [`SafetyReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyCheck {
    pub id: String,
    pub passed: bool,
    pub detail: String,
}

impl SafetyCheck {
    pub fn pass(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            passed: true,
            detail: detail.into(),
        }
    }

    pub fn fail(id: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            passed: false,
            detail: detail.into(),
        }
    }
}

/// Complete, self-contained pre-flight safety receipt produced BEFORE signing or funding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyReceipt {
    pub schema_version: String,
    pub flow: String,
    pub verdict_safe_to_sign: bool,
    pub network_summary: String,
    pub lock_address_or_id: String,
    pub unilateral_exit_summary: String,
    pub quote_summary: QuoteSummary,
    pub policy_assertions: PolicyAssertions,
    pub checks: Vec<SafetyCheck>,
    pub external_risks: Vec<String>,
    pub receipt_hash_sha256: String,
    pub signer_pubkey_hex: Option<String>,
    pub signature_hex: Option<String>,
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn compute_safety_receipt_hash(
    schema_version: &str,
    flow: &str,
    verdict_safe_to_sign: bool,
    network_summary: &str,
    lock_address_or_id: &str,
    unilateral_exit_summary: &str,
    quote_summary: &QuoteSummary,
    checks: &[SafetyCheck],
    external_risks: &[String],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(b"MCL1PREFLIGHT1\0");
    push_len_prefixed(&mut buf, schema_version.as_bytes());
    push_len_prefixed(&mut buf, flow.as_bytes());
    buf.push(u8::from(verdict_safe_to_sign));
    push_len_prefixed(&mut buf, network_summary.as_bytes());
    push_len_prefixed(&mut buf, lock_address_or_id.as_bytes());
    push_len_prefixed(&mut buf, unilateral_exit_summary.as_bytes());
    push_len_prefixed(&mut buf, quote_summary.send_asset.as_bytes());
    push_len_prefixed(&mut buf, quote_summary.send_amount.as_bytes());
    push_len_prefixed(&mut buf, quote_summary.receive_asset.as_bytes());
    push_len_prefixed(&mut buf, quote_summary.receive_amount.as_bytes());
    buf.extend_from_slice(&quote_summary.max_slippage_bps.to_be_bytes());
    buf.extend_from_slice(&quote_summary.estimated_miner_fee_sats.to_be_bytes());
    buf.extend_from_slice(&quote_summary.worst_case_refund_fee_sats.to_be_bytes());
    buf.extend_from_slice(&quote_summary.refund_lock_height.to_be_bytes());
    push_len_prefixed(&mut buf, quote_summary.refund_eta_utc.as_bytes());
    buf.extend_from_slice(&(checks.len() as u64).to_be_bytes());
    for c in checks {
        push_len_prefixed(&mut buf, c.id.as_bytes());
        buf.push(u8::from(c.passed));
        push_len_prefixed(&mut buf, c.detail.as_bytes());
    }
    buf.extend_from_slice(&(external_risks.len() as u64).to_be_bytes());
    for r in external_risks {
        push_len_prefixed(&mut buf, r.as_bytes());
    }
    sha256(&buf)
}

fn build_policy_assertions(
    verdict_safe_to_sign: bool,
    quote_summary: &QuoteSummary,
    checks: &[SafetyCheck],
    canonical_payload_sha256: String,
) -> PolicyAssertions {
    let checks_total = checks.len();
    let checks_passed = checks.iter().filter(|c| c.passed).count();
    let checks_failed = checks_total - checks_passed;
    let failed_check_ids: Vec<String> = checks
        .iter()
        .filter(|c| !c.passed)
        .map(|c| c.id.clone())
        .collect();
    let all_checks_passed = checks_total > 0 && checks_failed == 0;
    let network_parity_verified = checks
        .iter()
        .find(|c| c.id == "network_parity")
        .map(|c| c.passed)
        .unwrap_or(true);
    let unilateral_refund_verified = checks.iter().any(|c| {
        matches!(
            c.id.as_str(),
            "unilateral_refund_templates_verified"
                | "btc_unilateral_csv_refund_verified"
                | "unilateral_cltv_exit_tx_verified"
        ) && c.passed
    });
    let fee_and_lock_fields_complete = quote_summary.validate().is_ok();
    PolicyAssertions {
        safe_to_sign: verdict_safe_to_sign,
        all_checks_passed,
        checks_total,
        checks_passed,
        checks_failed,
        failed_check_ids,
        network_parity_verified,
        unilateral_refund_verified,
        fee_and_lock_fields_complete,
        canonical_payload_sha256,
    }
}

impl SafetyReceipt {
    fn from_parts(
        flow: &str,
        network_summary: String,
        lock_address_or_id: String,
        unilateral_exit_summary: String,
        quote_summary: QuoteSummary,
        mut checks: Vec<SafetyCheck>,
        external_risks: Vec<String>,
    ) -> Self {
        match quote_summary.validate() {
            Ok(()) => checks.push(SafetyCheck::pass(
                "quote_summary_complete",
                format!(
                    "all-in quote complete: {} {} -> {} {} (miner_fee={} sats, worst_refund_fee={} sats, refund_lock_height={}, eta={})",
                    quote_summary.send_amount,
                    quote_summary.send_asset,
                    quote_summary.receive_amount,
                    quote_summary.receive_asset,
                    quote_summary.estimated_miner_fee_sats,
                    quote_summary.worst_case_refund_fee_sats,
                    quote_summary.refund_lock_height,
                    quote_summary.refund_eta_utc
                ),
            )),
            Err(e) => checks.push(SafetyCheck::fail(
                "quote_summary_complete",
                format!("fail-closed quote/fee/lock check failed: {e}"),
            )),
        }
        let schema_version = SAFETY_RECEIPT_SCHEMA_VERSION.to_string();
        let verdict_safe_to_sign = !checks.is_empty() && checks.iter().all(|c| c.passed);
        let hash = compute_safety_receipt_hash(
            &schema_version,
            flow,
            verdict_safe_to_sign,
            &network_summary,
            &lock_address_or_id,
            &unilateral_exit_summary,
            &quote_summary,
            &checks,
            &external_risks,
        );
        let receipt_hash_sha256 = hex::encode(&hash);
        let policy_assertions = build_policy_assertions(
            verdict_safe_to_sign,
            &quote_summary,
            &checks,
            receipt_hash_sha256.clone(),
        );
        Self {
            schema_version,
            flow: flow.to_string(),
            verdict_safe_to_sign,
            network_summary,
            lock_address_or_id,
            unilateral_exit_summary,
            quote_summary,
            policy_assertions,
            checks,
            external_risks,
            receipt_hash_sha256,
            signer_pubkey_hex: None,
            signature_hex: None,
        }
    }

    /// Update `max_slippage_bps` (e.g. from CLI `--max-slippage-bps`) and recompute canonical hash & assertions.
    pub fn with_max_slippage_bps(mut self, max_slippage_bps: u32) -> Self {
        self.quote_summary.max_slippage_bps = max_slippage_bps;
        if let Some(c) = self.checks.iter_mut().find(|c| c.id == "quote_summary_complete") {
            match self.quote_summary.validate() {
                Ok(()) => {
                    c.passed = true;
                    c.detail = format!(
                        "all-in quote complete: {} {} -> {} {} (max_slippage_bps={}, miner_fee={} sats, worst_refund_fee={} sats, refund_lock_height={}, eta={})",
                        self.quote_summary.send_amount,
                        self.quote_summary.send_asset,
                        self.quote_summary.receive_amount,
                        self.quote_summary.receive_asset,
                        self.quote_summary.max_slippage_bps,
                        self.quote_summary.estimated_miner_fee_sats,
                        self.quote_summary.worst_case_refund_fee_sats,
                        self.quote_summary.refund_lock_height,
                        self.quote_summary.refund_eta_utc
                    );
                }
                Err(e) => {
                    c.passed = false;
                    c.detail = format!("fail-closed quote/fee/lock check failed: {e}");
                }
            }
        }
        self.verdict_safe_to_sign = !self.checks.is_empty() && self.checks.iter().all(|c| c.passed);
        let hash = self.compute_canonical_hash();
        self.receipt_hash_sha256 = hex::encode(&hash);
        self.policy_assertions = build_policy_assertions(
            self.verdict_safe_to_sign,
            &self.quote_summary,
            &self.checks,
            self.receipt_hash_sha256.clone(),
        );
        self.signer_pubkey_hex = None;
        self.signature_hex = None;
        self
    }

    pub fn compute_canonical_hash(&self) -> [u8; 32] {
        compute_safety_receipt_hash(
            &self.schema_version,
            &self.flow,
            self.verdict_safe_to_sign,
            &self.network_summary,
            &self.lock_address_or_id,
            &self.unilateral_exit_summary,
            &self.quote_summary,
            &self.checks,
            &self.external_risks,
        )
    }

    /// Sign the canonical receipt payload hash with a BIP-340 Schnorr secret key.
    pub fn sign_bip340(&mut self, sk: Scalar, aux_rand: &[u8; 32]) -> Result<(), String> {
        let msg = self.compute_canonical_hash();
        self.receipt_hash_sha256 = hex::encode(&msg);
        self.policy_assertions.canonical_payload_sha256 = self.receipt_hash_sha256.clone();
        let sig = bip340_sign(sk, &msg, aux_rand)?;
        let pk_xonly = mul_g_ct(sk).x_only_bytes();
        self.signer_pubkey_hex = Some(hex::encode(&pk_xonly));
        self.signature_hex = Some(hex::encode(&sig));
        Ok(())
    }

    /// Verify the attached BIP-340 Schnorr signature against the recomputed canonical hash.
    pub fn verify_bip340_signature(&self) -> Result<(), String> {
        let expected_hash = self.compute_canonical_hash();
        if self.receipt_hash_sha256 != hex::encode(&expected_hash) {
            return Err("receipt_hash_sha256 mismatch against recomputed canonical payload".into());
        }
        let pk_hex = self
            .signer_pubkey_hex
            .as_deref()
            .ok_or_else(|| "missing signer_pubkey_hex".to_string())?;
        let sig_hex = self
            .signature_hex
            .as_deref()
            .ok_or_else(|| "missing signature_hex".to_string())?;
        let pk_bytes = hex::decode(pk_hex).map_err(|e| format!("invalid signer_pubkey_hex: {e}"))?;
        if pk_bytes.len() != 32 {
            return Err(format!("signer_pubkey_hex must be 32 bytes, got {}", pk_bytes.len()));
        }
        let sig_bytes = hex::decode(sig_hex).map_err(|e| format!("invalid signature_hex: {e}"))?;
        if sig_bytes.len() != 64 {
            return Err(format!("signature_hex must be 64 bytes, got {}", sig_bytes.len()));
        }
        let mut pk = [0u8; 32];
        pk.copy_from_slice(&pk_bytes);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&sig_bytes);
        if !bip340_verify(&pk, &expected_hash, &sig) {
            return Err("BIP-340 Schnorr signature verification failed".into());
        }
        Ok(())
    }

    /// Fail-closed validation of schema version, required fee/lock fields, policy assertions,
    /// canonical hash integrity, and optional BIP-340 signature.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SAFETY_RECEIPT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version '{}' (expected '{}')",
                self.schema_version, SAFETY_RECEIPT_SCHEMA_VERSION
            ));
        }
        if self.flow.trim().is_empty() {
            return Err("flow must not be empty".into());
        }
        self.quote_summary.validate()?;
        let recomputed_hash = hex::encode(&self.compute_canonical_hash());
        if self.receipt_hash_sha256 != recomputed_hash {
            return Err(format!(
                "receipt_hash_sha256 mismatch: got '{}', expected '{recomputed_hash}'",
                self.receipt_hash_sha256
            ));
        }
        let expected_verdict = !self.checks.is_empty() && self.checks.iter().all(|c| c.passed);
        if self.verdict_safe_to_sign != expected_verdict {
            return Err("verdict_safe_to_sign inconsistent with checks".into());
        }
        let expected_pa = build_policy_assertions(
            self.verdict_safe_to_sign,
            &self.quote_summary,
            &self.checks,
            recomputed_hash,
        );
        if self.policy_assertions != expected_pa {
            return Err("policy_assertions inconsistent with receipt contents".into());
        }
        match (&self.signer_pubkey_hex, &self.signature_hex) {
            (Some(_), Some(_)) => self.verify_bip340_signature()?,
            (None, None) => {}
            _ => {
                return Err(
                    "partial signature envelope: both signer_pubkey_hex and signature_hex are required"
                        .into(),
                )
            }
        }
        Ok(())
    }

    pub fn failed_checks(&self) -> Vec<&SafetyCheck> {
        self.checks.iter().filter(|c| !c.passed).collect()
    }

    /// Render a human-readable terminal safety receipt.
    pub fn render_human(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "=== Mastercoin Pre-Flight Safety Receipt ({}, schema v{}) ===\n",
            self.flow, self.schema_version
        ));
        out.push_str(&format!("Network:          {}\n", self.network_summary));
        out.push_str(&format!("Lock / Target:    {}\n", self.lock_address_or_id));
        out.push_str(&format!("Unilateral Exit:  {}\n", self.unilateral_exit_summary));
        out.push_str(&format!(
            "Quote:            {} {} -> {} {} (max slippage: {} bps)\n",
            self.quote_summary.send_amount,
            self.quote_summary.send_asset,
            self.quote_summary.receive_amount,
            self.quote_summary.receive_asset,
            self.quote_summary.max_slippage_bps
        ));
        out.push_str(&format!(
            "Fees & Refund:    est_miner={} sats | worst_refund={} sats | lock_height={} | eta={}\n",
            self.quote_summary.estimated_miner_fee_sats,
            self.quote_summary.worst_case_refund_fee_sats,
            self.quote_summary.refund_lock_height,
            self.quote_summary.refund_eta_utc
        ));
        out.push_str(&format!("Receipt SHA-256:  {}\n\n", self.receipt_hash_sha256));
        out.push_str("Invariants:\n");
        for c in &self.checks {
            let tag = if c.passed { "PASS" } else { "FAIL" };
            out.push_str(&format!("  [{tag}] {}: {}\n", c.id, c.detail));
        }
        out.push_str("\nNon-Eliminable External Risks (Disclosed Honestly):\n");
        for r in &self.external_risks {
            out.push_str(&format!("  ! {r}\n"));
        }
        let verdict = if self.verdict_safe_to_sign {
            "SAFE TO SIGN (all pre-flight invariants verified)"
        } else {
            "REFUSE TO SIGN (one or more safety invariants FAILED)"
        };
        out.push_str(&format!("\nVERDICT: {verdict}\n"));
        out
    }

    /// Render a deterministic, zero-dependency canonical JSON safety receipt for wallet/UI/agent gating.
    pub fn render_json(&self) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!(
            "  \"schema_version\": \"{}\",\n",
            json_escape(&self.schema_version)
        ));
        out.push_str(&format!("  \"flow\": \"{}\",\n", json_escape(&self.flow)));
        out.push_str(&format!(
            "  \"verdict_safe_to_sign\": {},\n",
            self.verdict_safe_to_sign
        ));
        out.push_str(&format!(
            "  \"verdict\": \"{}\",\n",
            if self.verdict_safe_to_sign {
                "SAFE_TO_SIGN"
            } else {
                "REFUSE_TO_SIGN"
            }
        ));
        out.push_str(&format!(
            "  \"network_summary\": \"{}\",\n",
            json_escape(&self.network_summary)
        ));
        out.push_str(&format!(
            "  \"lock_address_or_id\": \"{}\",\n",
            json_escape(&self.lock_address_or_id)
        ));
        out.push_str(&format!(
            "  \"unilateral_exit_summary\": \"{}\",\n",
            json_escape(&self.unilateral_exit_summary)
        ));
        out.push_str("  \"quote_summary\": {\n");
        out.push_str(&format!(
            "    \"send_asset\": \"{}\",\n",
            json_escape(&self.quote_summary.send_asset)
        ));
        out.push_str(&format!(
            "    \"send_amount\": \"{}\",\n",
            json_escape(&self.quote_summary.send_amount)
        ));
        out.push_str(&format!(
            "    \"receive_asset\": \"{}\",\n",
            json_escape(&self.quote_summary.receive_asset)
        ));
        out.push_str(&format!(
            "    \"receive_amount\": \"{}\",\n",
            json_escape(&self.quote_summary.receive_amount)
        ));
        out.push_str(&format!(
            "    \"max_slippage_bps\": {},\n",
            self.quote_summary.max_slippage_bps
        ));
        out.push_str(&format!(
            "    \"estimated_miner_fee_sats\": {},\n",
            self.quote_summary.estimated_miner_fee_sats
        ));
        out.push_str(&format!(
            "    \"worst_case_refund_fee_sats\": {},\n",
            self.quote_summary.worst_case_refund_fee_sats
        ));
        out.push_str(&format!(
            "    \"refund_lock_height\": {},\n",
            self.quote_summary.refund_lock_height
        ));
        out.push_str(&format!(
            "    \"refund_eta_utc\": \"{}\"\n",
            json_escape(&self.quote_summary.refund_eta_utc)
        ));
        out.push_str("  },\n");
        out.push_str("  \"policy_assertions\": {\n");
        out.push_str(&format!(
            "    \"safe_to_sign\": {},\n",
            self.policy_assertions.safe_to_sign
        ));
        out.push_str(&format!(
            "    \"all_checks_passed\": {},\n",
            self.policy_assertions.all_checks_passed
        ));
        out.push_str(&format!(
            "    \"checks_total\": {},\n",
            self.policy_assertions.checks_total
        ));
        out.push_str(&format!(
            "    \"checks_passed\": {},\n",
            self.policy_assertions.checks_passed
        ));
        out.push_str(&format!(
            "    \"checks_failed\": {},\n",
            self.policy_assertions.checks_failed
        ));
        out.push_str("    \"failed_check_ids\": [");
        for (i, id) in self.policy_assertions.failed_check_ids.iter().enumerate() {
            if i > 0 {
                out.push_str(", ");
            }
            out.push_str(&format!("\"{}\"", json_escape(id)));
        }
        out.push_str("],\n");
        out.push_str(&format!(
            "    \"network_parity_verified\": {},\n",
            self.policy_assertions.network_parity_verified
        ));
        out.push_str(&format!(
            "    \"unilateral_refund_verified\": {},\n",
            self.policy_assertions.unilateral_refund_verified
        ));
        out.push_str(&format!(
            "    \"fee_and_lock_fields_complete\": {},\n",
            self.policy_assertions.fee_and_lock_fields_complete
        ));
        out.push_str(&format!(
            "    \"canonical_payload_sha256\": \"{}\"\n",
            json_escape(&self.policy_assertions.canonical_payload_sha256)
        ));
        out.push_str("  },\n");
        out.push_str("  \"checks\": [\n");
        for (i, c) in self.checks.iter().enumerate() {
            let comma = if i + 1 < self.checks.len() { "," } else { "" };
            out.push_str(&format!(
                "    {{\"id\": \"{}\", \"passed\": {}, \"detail\": \"{}\"}}{comma}\n",
                json_escape(&c.id),
                c.passed,
                json_escape(&c.detail)
            ));
        }
        out.push_str("  ],\n");
        out.push_str("  \"external_risks\": [\n");
        for (i, r) in self.external_risks.iter().enumerate() {
            let comma = if i + 1 < self.external_risks.len() { "," } else { "" };
            out.push_str(&format!("    \"{}\"{comma}\n", json_escape(r)));
        }
        out.push_str("  ],\n");
        out.push_str(&format!(
            "  \"receipt_hash_sha256\": \"{}\"",
            json_escape(&self.receipt_hash_sha256)
        ));
        if let (Some(ref pk), Some(ref sig)) = (&self.signer_pubkey_hex, &self.signature_hex) {
            out.push_str(",\n");
            out.push_str(&format!(
                "  \"signer_pubkey_hex\": \"{}\",\n",
                json_escape(pk)
            ));
            out.push_str(&format!("  \"signature_hex\": \"{}\"\n", json_escape(sig)));
        } else {
            out.push('\n');
        }
        out.push('}');
        out
    }

    /// Deserialize and fail-closed validate a canonical JSON [`SafetyReceipt`].
    pub fn from_json(json: &str) -> Result<Self, String> {
        let root = parse_json(json)?;
        let obj = root.as_object("root")?;
        let schema_version = obj.req_str("schema_version")?;
        let flow = obj.req_str("flow")?;
        let verdict_safe_to_sign = obj.req_bool("verdict_safe_to_sign")?;
        let verdict_str = obj.req_str("verdict")?;
        let expected_verdict_str = if verdict_safe_to_sign {
            "SAFE_TO_SIGN"
        } else {
            "REFUSE_TO_SIGN"
        };
        if verdict_str != expected_verdict_str {
            return Err(format!(
                "verdict '{verdict_str}' disagrees with verdict_safe_to_sign={verdict_safe_to_sign}"
            ));
        }
        let network_summary = obj.req_str("network_summary")?;
        let lock_address_or_id = obj.req_str("lock_address_or_id")?;
        let unilateral_exit_summary = obj.req_str("unilateral_exit_summary")?;

        let qs_obj = obj.req_obj("quote_summary")?;
        let quote_summary = QuoteSummary {
            send_asset: qs_obj.req_str("send_asset")?,
            send_amount: qs_obj.req_str("send_amount")?,
            receive_asset: qs_obj.req_str("receive_asset")?,
            receive_amount: qs_obj.req_str("receive_amount")?,
            max_slippage_bps: qs_obj.req_u32("max_slippage_bps")?,
            estimated_miner_fee_sats: qs_obj.req_u64("estimated_miner_fee_sats")?,
            worst_case_refund_fee_sats: qs_obj.req_u64("worst_case_refund_fee_sats")?,
            refund_lock_height: qs_obj.req_u32("refund_lock_height")?,
            refund_eta_utc: qs_obj.req_str("refund_eta_utc")?,
        };

        let pa_obj = obj.req_obj("policy_assertions")?;
        let failed_ids_arr = pa_obj.req_arr("failed_check_ids")?;
        let mut failed_check_ids = Vec::with_capacity(failed_ids_arr.len());
        for item in failed_ids_arr {
            failed_check_ids.push(item.as_str("failed_check_ids[]")?.to_string());
        }
        let policy_assertions = PolicyAssertions {
            safe_to_sign: pa_obj.req_bool("safe_to_sign")?,
            all_checks_passed: pa_obj.req_bool("all_checks_passed")?,
            checks_total: pa_obj.req_usize("checks_total")?,
            checks_passed: pa_obj.req_usize("checks_passed")?,
            checks_failed: pa_obj.req_usize("checks_failed")?,
            failed_check_ids,
            network_parity_verified: pa_obj.req_bool("network_parity_verified")?,
            unilateral_refund_verified: pa_obj.req_bool("unilateral_refund_verified")?,
            fee_and_lock_fields_complete: pa_obj.req_bool("fee_and_lock_fields_complete")?,
            canonical_payload_sha256: pa_obj.req_str("canonical_payload_sha256")?,
        };

        let checks_arr = obj.req_arr("checks")?;
        let mut checks = Vec::with_capacity(checks_arr.len());
        for item in checks_arr {
            let c_obj = item.as_object("checks[]")?;
            checks.push(SafetyCheck {
                id: c_obj.req_str("id")?,
                passed: c_obj.req_bool("passed")?,
                detail: c_obj.req_str("detail")?,
            });
        }

        let risks_arr = obj.req_arr("external_risks")?;
        let mut external_risks = Vec::with_capacity(risks_arr.len());
        for item in risks_arr {
            external_risks.push(item.as_str("external_risks[]")?.to_string());
        }

        let receipt_hash_sha256 = obj.req_str("receipt_hash_sha256")?;
        let signer_pubkey_hex = obj.opt_str("signer_pubkey_hex")?;
        let signature_hex = obj.opt_str("signature_hex")?;

        let receipt = Self {
            schema_version,
            flow,
            verdict_safe_to_sign,
            network_summary,
            lock_address_or_id,
            unilateral_exit_summary,
            quote_summary,
            policy_assertions,
            checks,
            external_risks,
            receipt_hash_sha256,
            signer_pubkey_hex,
            signature_hex,
        };
        receipt.validate()?;
        Ok(receipt)
    }
}

fn json_escape(s: &str) -> String {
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

fn taproot_to_wire_network(net: TaprootNetwork) -> WireNetwork {
    match net {
        TaprootNetwork::Mainnet => WireNetwork::Mainnet,
        TaprootNetwork::Testnet | TaprootNetwork::Signet => WireNetwork::Testnet,
        TaprootNetwork::Regtest => WireNetwork::Regtest,
    }
}

/// Strict Bitcoin address-to-network check:
/// - Mainnet only matches Mainnet.
/// - Bech32(m) addresses (`tb1...` vs `bcrt1...`) must match Testnet/Signet vs Regtest exactly.
/// - Base58 P2PKH/P2SH share version bytes between Testnet and Regtest, so accept either test net.
fn address_matches_wire_network(addr: &Address, expected: WireNetwork) -> bool {
    if addr.network == expected {
        return true;
    }
    matches!(
        (addr.network, expected),
        (WireNetwork::Testnet, WireNetwork::Regtest)
            | (WireNetwork::Regtest, WireNetwork::Testnet)
    ) && matches!(addr.kind, AddressKind::P2pkh(_) | AddressKind::P2sh(_))
}

// ===========================================================================
// Flow 1: BTC Taproot <-> Omni / MSC P2SH HTLC Pre-Flight Verifier
// ===========================================================================

/// Which chain locks first (determines which leg MUST carry the strictly longer refund timeout).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtcMscFundingOrder {
    /// BTC Taproot locks first -> BTC CSV window MUST exceed Omni CLTV remaining window by safety margin.
    BtcLocksFirst,
    /// Omni/MSC P2SH HTLC locks first -> Omni CLTV remaining window MUST exceed BTC CSV by safety margin.
    OmniLocksFirst,
}

/// Complete pre-flight verification input for a **BTC Taproot <-> Omni/MSC P2SH HTLC** atomic swap.
#[derive(Clone, Debug)]
pub struct BtcMscPreflightInput {
    pub btc_network: TaprootNetwork,
    pub omni_network: WireNetwork,
    pub funding_order: BtcMscFundingOrder,
    pub current_btc_height: u32,
    pub btc_amount_sats: u64,
    pub btc_fee_sats: u64,
    pub btc_csv_blocks: u32,
    pub btc_maker_internal_xonly: [u8; 32],
    pub btc_maker_refund_xonly: [u8; 32],
    pub adaptor_point_t: AffinePoint,
    pub btc_refund_dest_address: String,
    pub expected_btc_p2tr_address: Option<String>,
    pub omni_property_id: u32,
    pub omni_property_amount: u64,
    pub omni_funding_btc_sats: u64,
    pub omni_fee_sats: u64,
    pub omni_taker_pubkey: [u8; 33],
    pub omni_maker_pubkey: [u8; 33],
    pub omni_preimage_hash: [u8; 32],
    pub omni_refund_locktime: u32,
    pub omni_claim_dest_address: String,
    pub omni_refund_dest_address: String,
    pub expected_omni_p2sh_address: Option<String>,
}

/// Run all pre-flight safety checks for a **BTC Taproot <-> Omni/MSC P2SH HTLC** atomic swap.
pub fn verify_btc_msc_preflight(input: &BtcMscPreflightInput) -> SafetyReceipt {
    let mut checks = Vec::new();
    let is_mainnet = input.btc_network == TaprootNetwork::Mainnet;

    // 1. Cross-network parity (never mix mainnet/testnet/regtest across BTC and Omni)
    let expected_omni_wire = taproot_to_wire_network(input.btc_network);
    if input.omni_network == expected_omni_wire {
        checks.push(SafetyCheck::pass(
            "network_parity",
            format!("BTC {:?} <-> Omni {:?} networks match", input.btc_network, input.omni_network),
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "network_parity",
            format!(
                "cross-network mismatch: BTC {:?} (expected {:?}) cannot pair with Omni {:?}",
                input.btc_network, expected_omni_wire, input.omni_network
            ),
        ));
    }

    // 2. Amounts & non-dust refund headroom
    let btc_refund_net = input.btc_amount_sats.saturating_sub(input.btc_fee_sats);
    let omni_refund_net = input.omni_funding_btc_sats.saturating_sub(input.omni_fee_sats);
    if input.btc_amount_sats >= 1_000
        && input.btc_fee_sats > 0
        && btc_refund_net >= MIN_REFUND_DUST_SATS
        && input.omni_property_id > 0
        && input.omni_property_amount > 0
        && input.omni_fee_sats > 0
        && omni_refund_net >= MIN_REFUND_DUST_SATS
    {
        checks.push(SafetyCheck::pass(
            "amounts_and_fees",
            format!(
                "BTC {} sats (refund net {} sats) <-> Omni property #{} amount {} (carrier net {} sats)",
                input.btc_amount_sats,
                btc_refund_net,
                input.omni_property_id,
                input.omni_property_amount,
                omni_refund_net
            ),
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "amounts_and_fees",
            format!(
                "invalid amount/fee bounds: btc_sats={}, btc_fee={}, omni_prop={}, omni_amt={}, omni_carrier={}, omni_fee={}",
                input.btc_amount_sats,
                input.btc_fee_sats,
                input.omni_property_id,
                input.omni_property_amount,
                input.omni_funding_btc_sats,
                input.omni_fee_sats
            ),
        ));
    }

    // 3. On-curve pubkey validation & distinctness
    let mut key_errs: Vec<String> = Vec::new();
    if AffinePoint::lift_x(&input.btc_maker_internal_xonly).is_none() {
        key_errs.push("btc_maker_internal_xonly is not a valid secp256k1 x-only key".into());
    }
    if AffinePoint::lift_x(&input.btc_maker_refund_xonly).is_none() {
        key_errs.push("btc_maker_refund_xonly is not a valid secp256k1 x-only key".into());
    }
    if !input.adaptor_point_t.is_on_curve() || input.adaptor_point_t.infinity {
        key_errs.push("adaptor_point_t is off-curve or at infinity".into());
    }
    if let Err(e) = validate_compressed_pubkey(&input.omni_taker_pubkey) {
        key_errs.push(format!("omni_taker_pubkey invalid: {e}"));
    }
    if let Err(e) = validate_compressed_pubkey(&input.omni_maker_pubkey) {
        key_errs.push(format!("omni_maker_pubkey invalid: {e}"));
    }
    if input.omni_taker_pubkey == input.omni_maker_pubkey {
        key_errs.push("omni_taker_pubkey and omni_maker_pubkey must be distinct".into());
    }
    if input.omni_preimage_hash == [0u8; 32] {
        key_errs.push("omni_preimage_hash must not be all-zero".into());
    }
    if key_errs.is_empty() {
        checks.push(SafetyCheck::pass(
            "pubkeys_on_curve_and_distinct",
            "all Taproot x-only keys, adaptor point T, and Omni compressed pubkeys verified on secp256k1 and distinct",
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "pubkeys_on_curve_and_distinct",
            key_errs.join("; "),
        ));
    }

    // 4. Symmetric Taproot rogue-key collapse & key-doubling guard
    // Rejects P_agg == P_maker, P_agg == T, infinity, AND single-party key doubling (P_maker.x == T.x).
    let t_xonly = input.adaptor_point_t.x_only_bytes();
    let agg_x_opt = if input.btc_maker_internal_xonly == t_xonly {
        None
    } else {
        agg_internal_xonly(&input.btc_maker_internal_xonly, input.adaptor_point_t)
    };
    let agg_x_safe = match agg_x_opt {
        Some(ax) if ax != input.btc_maker_internal_xonly && ax != t_xonly => {
            checks.push(SafetyCheck::pass(
                "rogue_key_collapse_guard",
                format!("aggregate Taproot internal key {} is non-degenerate (distinct from P_maker, T, and 2*P)", hex::encode(&ax[..8])),
            ));
            Some(ax)
        }
        _ => {
            checks.push(SafetyCheck::fail(
                "rogue_key_collapse_guard",
                "aggregate Taproot internal key collapsed or doubled (P_maker == T, P_agg == P_maker, P_agg == T, or infinity)",
            ));
            None
        }
    };

    // 5. BTC Taproot descriptor & CSV minimum
    let min_csv = if is_mainnet {
        PREFLIGHT_MAINNET_MIN_BTC_CSV_BLOCKS
    } else {
        PREFLIGHT_TESTNET_MIN_BTC_CSV_BLOCKS
    };
    let taproot_desc = if let Some(ax) = agg_x_safe {
        if input.btc_csv_blocks < min_csv {
            checks.push(SafetyCheck::fail(
                "taproot_descriptor_and_csv",
                format!("btc_csv_blocks={} below minimum {} for {:?}", input.btc_csv_blocks, min_csv, input.btc_network),
            ));
            None
        } else {
            match TaprootLockDescriptor::derive(
                input.btc_network,
                ax,
                input.btc_maker_refund_xonly,
                input.btc_csv_blocks,
            ) {
                Ok(desc) => {
                    if let Some(ref exp) = input.expected_btc_p2tr_address {
                        if exp.trim() != desc.address {
                            checks.push(SafetyCheck::fail(
                                "taproot_descriptor_and_csv",
                                format!("presented BTC P2TR address '{}' != derived '{}'", exp.trim(), desc.address),
                            ));
                            None
                        } else {
                            checks.push(SafetyCheck::pass(
                                "taproot_descriptor_and_csv",
                                format!("verified P2TR lock {} (CSV {} blocks)", desc.address, desc.refund_blocks),
                            ));
                            Some(desc)
                        }
                    } else {
                        checks.push(SafetyCheck::pass(
                            "taproot_descriptor_and_csv",
                            format!("derived P2TR lock {} (CSV {} blocks)", desc.address, desc.refund_blocks),
                        ));
                        Some(desc)
                    }
                }
                Err(e) => {
                    checks.push(SafetyCheck::fail(
                        "taproot_descriptor_and_csv",
                        format!("Taproot descriptor derivation failed: {e}"),
                    ));
                    None
                }
            }
        }
    } else {
        checks.push(SafetyCheck::fail(
            "taproot_descriptor_and_csv",
            "skipped due to failed aggregate key check",
        ));
        None
    };

    // 6. Omni P2SH HTLC lock (absolute CLTV block-height, never gameable CSV)
    let mut omni_p2sh_addr_str = String::from("<invalid>");
    let omni_lock = if input.omni_refund_locktime < MIN_REFUND_LOCKTIME
        || input.omni_refund_locktime > MAX_REFUND_LOCKTIME
    {
        checks.push(SafetyCheck::fail(
            "omni_p2sh_htlc_absolute_cltv",
            format!(
                "omni_refund_locktime {} outside block-height CLTV range {}..={} (timestamps rejected)",
                input.omni_refund_locktime, MIN_REFUND_LOCKTIME, MAX_REFUND_LOCKTIME
            ),
        ));
        None
    } else {
        match OmniP2shSpendLockDescriptor::new(
            input.omni_taker_pubkey,
            input.omni_maker_pubkey,
            input.omni_preimage_hash,
            input.omni_refund_locktime,
        ) {
            Ok(desc) => {
                let addr = Address {
                    network: input.omni_network,
                    kind: AddressKind::P2sh(desc.script_hash),
                }
                .encode();
                omni_p2sh_addr_str = addr.clone();
                if let Some(ref exp) = input.expected_omni_p2sh_address {
                    if exp.trim() != addr {
                        checks.push(SafetyCheck::fail(
                            "omni_p2sh_htlc_absolute_cltv",
                            format!("presented Omni P2SH address '{}' != derived '{addr}'", exp.trim()),
                        ));
                        None
                    } else {
                        checks.push(SafetyCheck::pass(
                            "omni_p2sh_htlc_absolute_cltv",
                            format!("verified P2SH HTLC {addr} (absolute CLTV height {})", desc.refund_locktime),
                        ));
                        Some(desc)
                    }
                } else {
                    checks.push(SafetyCheck::pass(
                        "omni_p2sh_htlc_absolute_cltv",
                        format!("derived P2SH HTLC {addr} (absolute CLTV height {})", desc.refund_locktime),
                    ));
                    Some(desc)
                }
            }
            Err(e) => {
                checks.push(SafetyCheck::fail(
                    "omni_p2sh_htlc_absolute_cltv",
                    format!("Omni P2SH HTLC derivation failed: {e}"),
                ));
                None
            }
        }
    };

    // 7. Strict cross-chain timelock ordering margin
    let margin_blocks = if is_mainnet {
        PREFLIGHT_MAINNET_TIMELOCK_MARGIN_BLOCKS
    } else {
        PREFLIGHT_TESTNET_TIMELOCK_MARGIN_BLOCKS
    };
    if input.omni_refund_locktime <= input.current_btc_height {
        checks.push(SafetyCheck::fail(
            "timelock_ordering_safety_margin",
            format!(
                "omni_refund_locktime ({}) is already expired or <= current height ({})",
                input.omni_refund_locktime, input.current_btc_height
            ),
        ));
    } else {
        let omni_remaining = input.omni_refund_locktime - input.current_btc_height;
        let ok = match input.funding_order {
            BtcMscFundingOrder::BtcLocksFirst => {
                input.btc_csv_blocks >= omni_remaining.saturating_add(margin_blocks)
                    && omni_remaining >= min_csv
            }
            BtcMscFundingOrder::OmniLocksFirst => {
                omni_remaining >= input.btc_csv_blocks.saturating_add(margin_blocks)
            }
        };
        if ok {
            checks.push(SafetyCheck::pass(
                "timelock_ordering_safety_margin",
                format!(
                    "{:?}: btc_csv={} blocks, omni_remaining={} blocks (safety margin >= {} blocks)",
                    input.funding_order, input.btc_csv_blocks, omni_remaining, margin_blocks
                ),
            ));
        } else {
            checks.push(SafetyCheck::fail(
                "timelock_ordering_safety_margin",
                format!(
                    "unsafe timelock ordering for {:?}: btc_csv={} blocks vs omni_remaining={} blocks (need >= {} blocks separation)",
                    input.funding_order, input.btc_csv_blocks, omni_remaining, margin_blocks
                ),
            ));
        }
    }

    // 8. Destination safety (no Exodus, no mainnet witness for Omni tokens, valid BTC refund dest)
    let mut dest_ok = true;
    let mut dest_notes = Vec::new();
    let btc_refund_spk = match Address::parse(input.btc_refund_dest_address.trim()) {
        Ok(addr) => {
            let expected_wire = taproot_to_wire_network(input.btc_network);
            if !address_matches_wire_network(&addr, expected_wire) {
                dest_ok = false;
                dest_notes.push(format!(
                    "BTC refund destination '{}' network mismatch ({:?} vs {:?})",
                    input.btc_refund_dest_address, addr.network, expected_wire
                ));
                Vec::new()
            } else {
                addr.script_pubkey()
            }
        }
        Err(e) => {
            dest_ok = false;
            dest_notes.push(format!("invalid BTC refund destination: {e}"));
            Vec::new()
        }
    };

    let omni_spend_opt = omni_lock.as_ref().map(|lock| OmniP2shSpend {
        lock: lock.clone(),
        funding_outpoint: OutPoint {
            txid: sha256(b"preflight-placeholder-omni-outpoint"),
            vout: 0,
        },
        funding_btc_sats: input.omni_funding_btc_sats,
        property_id: input.omni_property_id,
        property_amount: input.omni_property_amount,
        fee_sats: input.omni_fee_sats,
        network: input.omni_network,
        claim_dest_address: input.omni_claim_dest_address.clone(),
        refund_dest_address: input.omni_refund_dest_address.clone(),
    });
    if let Some(ref spend) = omni_spend_opt {
        if let Err(e) = spend.claim_dest_script() {
            dest_ok = false;
            dest_notes.push(format!("Omni claim dest rejected: {e}"));
        }
        if let Err(e) = spend.refund_dest_script() {
            dest_ok = false;
            dest_notes.push(format!("Omni refund dest rejected: {e}"));
        }
    } else {
        dest_ok = false;
        dest_notes.push("Omni P2SH lock unavailable to check destinations".into());
    }

    if dest_ok {
        checks.push(SafetyCheck::pass(
            "omni_and_btc_destinations_safe",
            "claim/refund destinations verified: non-Exodus, non-lock, network-matched, and legacy P2PKH/P2SH on Omni mainnet",
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "omni_and_btc_destinations_safe",
            dest_notes.join("; "),
        ));
    }

    // 9. Unilateral refund transaction templates & sighash pre-verification (both legs)
    let mut refund_errs = Vec::new();
    let mut btc_refund_sighash_hex = String::new();
    if let Some(ref desc) = taproot_desc {
        if btc_refund_spk.is_empty() {
            refund_errs.push("missing valid BTC refund scriptPubKey".into());
        } else {
            let leg = BitcoinTaprootLeg {
                descriptor: desc.clone(),
                funding_outpoint: OutPoint {
                    txid: sha256(b"preflight-placeholder-btc-outpoint"),
                    vout: 0,
                },
                funding_amount_sats: input.btc_amount_sats,
                funding_confirmations: input.btc_csv_blocks as u64,
                min_confs: 1,
                claim_dest_script_pubkey: Vec::new(),
                refund_dest_script_pubkey: btc_refund_spk,
                fee_sats: input.btc_fee_sats,
                adaptor_point: input.adaptor_point_t,
                adaptor_presig: Bip340AdaptorPreSig {
                    r_compressed: [0x02; 33],
                    s_hat: [0u8; 32],
                    negated_t: false,
                },
                maker_refund_sk: None,
                agg_internal_claim: true,
            };
            match (leg.refund_tx_template(), leg.refund_sighash()) {
                (Ok(tx), Ok(sh)) => {
                    if tx.inputs[0].sequence != desc.refund_blocks || tx.outputs[0].value < MIN_REFUND_DUST_SATS {
                        refund_errs.push("BTC CSV refund template failed sequence or dust check".into());
                    } else {
                        btc_refund_sighash_hex = hex::encode(&sh[..8]);
                    }
                }
                (Err(e), _) | (_, Err(e)) => {
                    refund_errs.push(format!("BTC CSV refund template failed: {e}"));
                }
            }
        }
    } else {
        refund_errs.push("Taproot descriptor unavailable for BTC refund verification".into());
    }

    let mut omni_refund_sighash_hex = String::new();
    if let Some(ref spend) = omni_spend_opt {
        match (spend.refund_tx_template(), spend.refund_sighash()) {
            (Ok(tx), Ok(sh)) => {
                let locktime_ok = tx.lock_time == input.omni_refund_locktime;
                let seq_ok = tx.inputs[0].sequence == REFUND_SEQUENCE && tx.inputs[0].sequence != 0xffff_ffff;
                let class_c_ok = tx.outputs.len() == 2 && tx.outputs[0].value == 0 && tx.outputs[1].value >= MIN_REFUND_DUST_SATS;
                if !locktime_ok || !seq_ok || !class_c_ok {
                    refund_errs.push("Omni CLTV refund template violated nLockTime/nSequence/Class-C layout".into());
                } else {
                    omni_refund_sighash_hex = hex::encode(&sh[..8]);
                }
            }
            (Err(e), _) | (_, Err(e)) => {
                refund_errs.push(format!("Omni CLTV refund template failed: {e}"));
            }
        }
    } else {
        refund_errs.push("Omni P2SH descriptor unavailable for refund verification".into());
    }

    if refund_errs.is_empty() {
        checks.push(SafetyCheck::pass(
            "unilateral_refund_templates_verified",
            format!(
                "BTC CSV refund sighash {}.. & Omni CLTV refund sighash {}.. verified (nSequence=0xfffffffe, Class-C reference output pinned)",
                btc_refund_sighash_hex, omni_refund_sighash_hex
            ),
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "unilateral_refund_templates_verified",
            refund_errs.join("; "),
        ));
    }

    let btc_addr = taproot_desc
        .as_ref()
        .map(|d| d.address.as_str())
        .unwrap_or("<invalid>");
    let external_risks = vec![
        "Liveness / Watchtower: you (or your watchtower) must remain online before the opposite leg's timeout to broadcast a claim or refund.".into(),
        "Bitcoin Fee Market: severe fee spikes require sufficient fee reserves (CPFP/RBF) to confirm before timelock deadlines.".into(),
        "Market Risk: converting BTC into MSC changes your asset exposure to MSC on Omni L1.".into(),
        "Audit Status: do not commit high-value mainnet funds until pending swap hardening PRs (#873/#810) merge and an independent external security audit completes.".into(),
    ];

    let estimated_miner_fee_sats = input.btc_fee_sats.saturating_add(input.omni_fee_sats);
    let worst_case_refund_fee_sats = estimated_miner_fee_sats.saturating_mul(2);
    let refund_lock_height = match input.funding_order {
        BtcMscFundingOrder::BtcLocksFirst => {
            if input.btc_csv_blocks == 0 {
                0
            } else {
                input.current_btc_height.saturating_add(input.btc_csv_blocks)
            }
        }
        BtcMscFundingOrder::OmniLocksFirst => input.omni_refund_locktime,
    };
    let quote_summary = QuoteSummary {
        send_asset: "BTC".to_string(),
        send_amount: input.btc_amount_sats.to_string(),
        receive_asset: format!("OMNI:PROPERTY:{}", input.omni_property_id),
        receive_amount: input.omni_property_amount.to_string(),
        max_slippage_bps: 0,
        estimated_miner_fee_sats,
        worst_case_refund_fee_sats,
        refund_lock_height,
        refund_eta_utc: estimate_btc_height_eta_utc(refund_lock_height),
    };

    SafetyReceipt::from_parts(
        "btc-msc-atomic-swap",
        format!("BTC {:?} <-> Omni {:?}", input.btc_network, input.omni_network),
        format!("BTC P2TR={btc_addr} | Omni P2SH={omni_p2sh_addr_str}"),
        format!(
            "BTC CSV after {} blocks (~{:.1}h) | Omni CLTV at block {}",
            input.btc_csv_blocks,
            (input.btc_csv_blocks as f64) / 6.0,
            input.omni_refund_locktime
        ),
        quote_summary,
        checks,
        external_risks,
    )
}

// ===========================================================================
// Flow 2: BTC Taproot <-> Arbitrum One USDT / EVM Pre-Flight Verifier
// ===========================================================================

/// Observed on-chain EVM escrow snapshot (either supplied offline or fetched live via JSON-RPC).
#[derive(Clone, Debug)]
pub struct ObservedEvmEscrowState {
    pub chain_id: u64,
    pub finalized_block_number: u64,
    pub finalized_block_timestamp: u64,
    pub stage: EvmSwapStage,
    pub escrow_runtime_code_hash: [u8; 32],
    pub escrow_code_non_empty: bool,
}

/// Complete pre-flight verification input for a **BTC Taproot <-> Arbitrum One USDT / EVM** swap.
#[derive(Clone, Debug)]
pub struct BtcUsdtArbPreflightInput {
    pub btc_network: TaprootNetwork,
    pub evm_chain_id: u64,
    pub escrow: [u8; 20],
    /// `[0; 20]` for native ETH, else ERC-20 token address (e.g. `CANONICAL_ARBITRUM_ONE_USDT`).
    pub evm_asset: [u8; 20],
    /// Set `false` (recommended default) to fail closed on unknown non-canonical mainnet ERC-20 addresses.
    pub allow_custom_erc20: bool,
    pub btc_amount_sats: u64,
    pub btc_fee_sats: u64,
    pub evm_amount_atomic: u128,
    /// Exact ERC-20 `approve()` amount planned (for ERC-20 swaps, MUST equal `evm_amount_atomic`).
    pub planned_erc20_approve_amount: u128,
    pub csv_btc_blocks: u32,
    pub evm_depositor: [u8; 20],
    pub evm_recipient: [u8; 20],
    pub btc_locker_internal_xonly: [u8; 32],
    pub btc_locker_refund_xonly: [u8; 32],
    pub btc_refund_dest_address: String,
    pub adaptor_point_t: AffinePoint,
    pub evm_refund_point_r: AffinePoint,
    pub now_unix: u64,
    pub t0_unix: u64,
    pub t1_unix: u64,
    pub escrow_nonce: u64,
    /// Optional pinned `keccak256(runtime_bytecode)` for immutable `MastercoinXmrEvmSwap.sol`.
    pub expected_escrow_code_hash: Option<[u8; 32]>,
    /// Observed EVM state when verifying an already-locked escrow before funding BTC.
    pub observed_evm_state: Option<ObservedEvmEscrowState>,
}

/// Fetch [`ObservedEvmEscrowState`] live from an Arbitrum/EVM JSON-RPC endpoint (supports SOCKS5/Tor).
pub fn fetch_live_evm_escrow_state(
    rpc_url: &str,
    socks5_proxy: Option<&str>,
    evm_chain_id: u64,
    escrow: &[u8; 20],
    swap_id: &[u8; 32],
) -> Result<ObservedEvmEscrowState, SwapError> {
    let chain = chain_by_id(evm_chain_id)
        .ok_or_else(|| SwapError::InvalidState(format!("unsupported EVM chain_id {evm_chain_id}")))?;
    let mut rpc = EvmRpcClient::new(rpc_url.to_string());
    if let Some(px) = socks5_proxy {
        rpc = rpc.with_socks5_proxy(px.to_string());
    }
    let observed_chain_id = rpc.eth_chain_id()?;
    let tag = match chain.finality {
        EvmFinalityTag::Safe => "safe",
        EvmFinalityTag::Finalized => "finalized",
    };
    let blk = rpc.eth_get_block_by_tag(tag)?;

    // Fetch deployed runtime bytecode via `eth_getCode`
    let code_params = format!(r#"["0x{}","{tag}"]"#, hex::encode(escrow));
    let code_resp = rpc.call_raw("eth_getCode", &code_params)?;
    if code_resp.contains(r#""error""#) && !code_resp.contains(r#""error":null"#) && !code_resp.contains(r#""error": null"#) {
        return Err(SwapError::Rpc(format!("eth_getCode RPC error: {code_resp}")));
    }
    let code_hex = extract_json_str_local(&code_resp, "result")
        .ok_or_else(|| SwapError::Rpc(format!("missing result in eth_getCode: {code_resp}")))?;
    let stripped = code_hex
        .strip_prefix("0x")
        .or_else(|| code_hex.strip_prefix("0X"))
        .unwrap_or(&code_hex);
    let code_bytes = if stripped.is_empty() {
        Vec::new()
    } else {
        hex::decode(stripped).map_err(|e| SwapError::Rpc(format!("invalid eth_getCode hex: {e}")))?
    };
    let code_hash = keccak256(&code_bytes);

    let stage_raw = rpc.eth_call(escrow, &abi_encode_swaps_query(swap_id), tag)?;
    let stage = EvmSwapStage::from_abi_word(&stage_raw)?;
    Ok(ObservedEvmEscrowState {
        chain_id: observed_chain_id,
        finalized_block_number: blk.number,
        finalized_block_timestamp: blk.timestamp,
        stage,
        escrow_runtime_code_hash: code_hash,
        escrow_code_non_empty: !code_bytes.is_empty(),
    })
}

fn extract_json_str_local(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let bytes = after.as_bytes();
    let mut i = 1usize;
    let mut out = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            out.push(bytes[i + 1] as char);
            i += 2;
        } else if bytes[i] == b'"' {
            return Some(out);
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    None
}

fn canonical_asset_label(chain_id: u64, asset: &[u8; 20]) -> Option<&'static str> {
    if *asset == [0u8; 20] {
        return Some("Native ETH");
    }
    match (chain_id, *asset) {
        (42161, CANONICAL_ARBITRUM_ONE_USDT) => Some("Canonical Arbitrum One USDT (USDT0)"),
        (42161, CANONICAL_ARBITRUM_ONE_USDC) => Some("Canonical Arbitrum One USDC"),
        (1, CANONICAL_ETHEREUM_USDT) => Some("Canonical Ethereum Mainnet USDT"),
        (1, CANONICAL_ETHEREUM_USDC) => Some("Canonical Ethereum Mainnet USDC"),
        _ => None,
    }
}

/// Run all pre-flight safety checks for a **BTC Taproot <-> Arbitrum One USDT / EVM** swap.
pub fn verify_btc_usdt_arb_preflight(input: &BtcUsdtArbPreflightInput) -> SafetyReceipt {
    let mut checks = Vec::new();
    let btc_is_mainnet = input.btc_network == TaprootNetwork::Mainnet;

    // 1. Chain support & strict cross-network parity (Mainnet BTC <-> Mainnet EVM only!)
    let evm_chain = chain_by_id(input.evm_chain_id);
    let chain_name = evm_chain.map(|c| c.name).unwrap_or("unsupported");
    match evm_chain {
        Some(c) if c.mainnet == btc_is_mainnet => {
            checks.push(SafetyCheck::pass(
                "network_parity",
                format!(
                    "BTC {:?} <-> {} (chain_id={}, mainnet={}) networks match",
                    input.btc_network, c.name, c.chain_id, c.mainnet
                ),
            ));
        }
        Some(c) => {
            checks.push(SafetyCheck::fail(
                "network_parity",
                format!(
                    "refusing cross-network mixing: BTC {:?} (mainnet={btc_is_mainnet}) paired with {} (chain_id={}, mainnet={})",
                    input.btc_network, c.name, c.chain_id, c.mainnet
                ),
            ));
        }
        None => {
            checks.push(SafetyCheck::fail(
                "network_parity",
                format!("unsupported EVM chain_id {}", input.evm_chain_id),
            ));
        }
    }

    // 2. Escrow, depositor, recipient & canonical asset verification
    let mut addr_errs = Vec::new();
    if input.escrow == [0u8; 20] {
        addr_errs.push("escrow address must not be zero".into());
    }
    if input.evm_depositor == [0u8; 20] || input.evm_recipient == [0u8; 20] {
        addr_errs.push("depositor and recipient addresses must not be zero".into());
    }
    if input.evm_depositor == input.evm_recipient {
        addr_errs.push("depositor and recipient addresses must be distinct".into());
    }
    let asset_label = canonical_asset_label(input.evm_chain_id, &input.evm_asset);
    let evm_is_mainnet = evm_chain.map(|c| c.mainnet).unwrap_or(false);
    if evm_is_mainnet && asset_label.is_none() && !input.allow_custom_erc20 {
        addr_errs.push(format!(
            "asset 0x{} is not a pinned canonical mainnet stablecoin/ETH on chain_id {} (pass allow_custom_erc20 only after manual contract audit)",
            hex::encode(&input.evm_asset),
            input.evm_chain_id
        ));
    }
    if addr_errs.is_empty() {
        checks.push(SafetyCheck::pass(
            "canonical_asset_and_addresses",
            format!(
                "{} (0x{}) | escrow 0x{} | depositor != recipient",
                asset_label.unwrap_or("Custom/Testnet ERC-20"),
                hex::encode(&input.evm_asset),
                hex::encode(&input.escrow)
            ),
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "canonical_asset_and_addresses",
            addr_errs.join("; "),
        ));
    }

    // 3. Amounts & exact ERC-20 approve cap (refuse unlimited allowances!)
    let btc_net = input.btc_amount_sats.saturating_sub(input.btc_fee_sats);
    if input.btc_amount_sats < 1_000
        || input.btc_fee_sats == 0
        || btc_net < MIN_REFUND_DUST_SATS
        || input.evm_amount_atomic == 0
    {
        checks.push(SafetyCheck::fail(
            "amounts_and_exact_approve_cap",
            format!(
                "invalid amounts/fees: btc_sats={}, btc_fee={}, evm_amount={}",
                input.btc_amount_sats, input.btc_fee_sats, input.evm_amount_atomic
            ),
        ));
    } else if input.evm_asset != [0u8; 20]
        && input.planned_erc20_approve_amount != input.evm_amount_atomic
    {
        checks.push(SafetyCheck::fail(
            "amounts_and_exact_approve_cap",
            format!(
                "ERC-20 approve cap {} != exact swap amount {} (refusing unlimited or over-scoped allowance)",
                input.planned_erc20_approve_amount, input.evm_amount_atomic
            ),
        ));
    } else {
        checks.push(SafetyCheck::pass(
            "amounts_and_exact_approve_cap",
            format!(
                "BTC {} sats (refund net {} sats) <-> EVM atomic {} with exact ERC-20 approve cap",
                input.btc_amount_sats, btc_net, input.evm_amount_atomic
            ),
        ));
    }

    // 4. Keys, secp256k1 commitments & symmetric rogue-key guard
    let mut crypto_errs: Vec<String> = Vec::new();
    if AffinePoint::lift_x(&input.btc_locker_internal_xonly).is_none() {
        crypto_errs.push("btc_locker_internal_xonly off-curve".into());
    }
    if AffinePoint::lift_x(&input.btc_locker_refund_xonly).is_none() {
        crypto_errs.push("btc_locker_refund_xonly off-curve".into());
    }
    let claim_comm = commitment_from_secp_point(input.adaptor_point_t);
    let refund_comm = commitment_from_secp_point(input.evm_refund_point_r);
    if claim_comm.is_err() {
        crypto_errs.push("adaptor_point_t invalid".into());
    }
    if refund_comm.is_err() {
        crypto_errs.push("evm_refund_point_r invalid".into());
    }
    if let (Ok(c), Ok(r)) = (&claim_comm, &refund_comm) {
        if c == r {
            crypto_errs.push("claimCommitment and refundCommitment must be distinct".into());
        }
    }
    let t_xonly = input.adaptor_point_t.x_only_bytes();
    let agg_x_opt = if input.btc_locker_internal_xonly == t_xonly {
        None
    } else {
        agg_internal_xonly(&input.btc_locker_internal_xonly, input.adaptor_point_t)
    };
    let agg_x_ok = match agg_x_opt {
        Some(ax) if ax != input.btc_locker_internal_xonly && ax != t_xonly => Some(ax),
        _ => {
            crypto_errs.push(
                "Taproot aggregate internal key collapsed or doubled (P_locker == T, P_agg == P_locker, P_agg == T, or infinity)"
                    .into(),
            );
            None
        }
    };
    if crypto_errs.is_empty() {
        checks.push(SafetyCheck::pass(
            "commitments_and_rogue_key_guard",
            format!(
                "distinct claim/refund secp256k1 commitments verified; aggregate P2TR key {}.. non-degenerate",
                hex::encode(&agg_x_ok.unwrap()[..8])
            ),
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "commitments_and_rogue_key_guard",
            crypto_errs.join("; "),
        ));
    }

    // 5. Arbitrum 24h L1 force-inclusion + BTC CSV timelock margin
    let min_csv = if btc_is_mainnet {
        PREFLIGHT_MAINNET_MIN_BTC_CSV_BLOCKS
    } else {
        PREFLIGHT_TESTNET_MIN_BTC_CSV_BLOCKS
    };
    let post_btc_margin = if evm_is_mainnet {
        PREFLIGHT_MAINNET_POST_BTC_EVM_MARGIN_SECS
    } else {
        PREFLIGHT_TESTNET_POST_BTC_EVM_MARGIN_SECS
    };
    let required_remaining = (input.csv_btc_blocks as u64)
        .saturating_mul(PREFLIGHT_BTC_BLOCK_SECS)
        .saturating_add(post_btc_margin);
    let remaining_now = input.t1_unix.saturating_sub(input.now_unix);
    let mut tl_errs = Vec::new();
    if input.csv_btc_blocks < min_csv {
        tl_errs.push(format!("csv_btc_blocks={} < min {}", input.csv_btc_blocks, min_csv));
    }
    if input.t1_unix < input.t0_unix.saturating_add(300) {
        tl_errs.push("t1_unix < t0_unix + 300s".into());
    }
    if evm_is_mainnet && input.t1_unix < input.t0_unix.saturating_add(MAINNET_CLAIM_WINDOW_SECS) {
        tl_errs.push(format!(
            "mainnet EVM claim window t1-t0={}s < required 26h ({MAINNET_CLAIM_WINDOW_SECS}s)",
            input.t1_unix.saturating_sub(input.t0_unix)
        ));
    }
    if remaining_now < required_remaining {
        tl_errs.push(format!(
            "remaining EVM claim window ({remaining_now}s) < required {required_remaining}s (BTC CSV {} blocks + {}s post-BTC Arbitrum force-inclusion margin)",
            input.csv_btc_blocks, post_btc_margin
        ));
    }
    if tl_errs.is_empty() {
        checks.push(SafetyCheck::pass(
            "arbitrum_force_inclusion_timelock_margin",
            format!(
                "BTC CSV={} blocks (~{:.1}h); EVM t1 remaining={:.1}h >= required {:.1}h (clears Arbitrum 24h L1 force-inclusion delay)",
                input.csv_btc_blocks,
                (input.csv_btc_blocks as f64) / 6.0,
                (remaining_now as f64) / 3600.0,
                (required_remaining as f64) / 3600.0
            ),
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "arbitrum_force_inclusion_timelock_margin",
            tl_errs.join("; "),
        ));
    }

    // 6. Canonical swapId + optional live/observed escrow state (early-abort closure & bytecode pin!)
    let swap_id = match (claim_comm, refund_comm) {
        (Ok(c), Ok(r)) => {
            let tuple = EvmSwapTuple {
                depositor: input.evm_depositor,
                recipient: input.evm_recipient,
                asset: input.evm_asset,
                amount: input.evm_amount_atomic,
                claim_commitment: c,
                refund_commitment: r,
                t0: input.t0_unix,
                t1: input.t1_unix,
                nonce: input.escrow_nonce,
            };
            Some(compute_evm_swap_id(input.evm_chain_id, &input.escrow, &tuple))
        }
        _ => None,
    };

    if let Some(ref obs) = input.observed_evm_state {
        // 6a. RPC chainId parity
        if obs.chain_id != input.evm_chain_id {
            checks.push(SafetyCheck::fail(
                "observed_evm_chain_id",
                format!("observed RPC chain_id {} != expected {}", obs.chain_id, input.evm_chain_id),
            ));
        } else {
            checks.push(SafetyCheck::pass(
                "observed_evm_chain_id",
                format!("on-chain eth_chainId {} confirmed at finalized block #{}", obs.chain_id, obs.finalized_block_number),
            ));
        }

        // 6b. Deployed escrow bytecode check (non-empty + pinned hash if provided)
        if !obs.escrow_code_non_empty {
            checks.push(SafetyCheck::fail(
                "immutable_escrow_bytecode_pin",
                format!("escrow 0x{} has empty runtime bytecode (EOA / undeployed)", hex::encode(&input.escrow)),
            ));
        } else if let Some(expected_hash) = input.expected_escrow_code_hash {
            if obs.escrow_runtime_code_hash != expected_hash {
                checks.push(SafetyCheck::fail(
                    "immutable_escrow_bytecode_pin",
                    format!(
                        "escrow runtime bytecode hash 0x{} != pinned expected 0x{} (possible fake or proxy contract)",
                        hex::encode(&obs.escrow_runtime_code_hash),
                        hex::encode(&expected_hash)
                    ),
                ));
            } else {
                checks.push(SafetyCheck::pass(
                    "immutable_escrow_bytecode_pin",
                    format!("on-chain escrow runtime bytecode hash matches pinned 0x{}", hex::encode(&expected_hash[..8])),
                ));
            }
        } else {
            checks.push(SafetyCheck::fail(
                "immutable_escrow_bytecode_pin",
                format!(
                    "on-chain code hash is 0x{}, but no --expected-code-hash pin was provided; pin audited MastercoinXmrEvmSwap.sol runtime bytecode hash before funding",
                    hex::encode(&obs.escrow_runtime_code_hash)
                ),
            ));
        }

        // 6c. Early-abort `Stage.Pending && finalized_timestamp < t0` closure!
        let irrevocable = match obs.stage {
            EvmSwapStage::Ready => true,
            EvmSwapStage::Pending => obs.finalized_block_timestamp >= input.t0_unix,
            _ => false,
        };
        let remaining_at_finalized = input.t1_unix.saturating_sub(obs.finalized_block_timestamp);
        if !irrevocable {
            checks.push(SafetyCheck::fail(
                "early_abort_pending_closure",
                format!(
                    "CRITICAL: EVM escrow stage={:?} at finalized_ts={} < t0={} allows depositor early-abort refund! Require Stage::Ready or finalized_ts >= t0 before funding BTC",
                    obs.stage, obs.finalized_block_timestamp, input.t0_unix
                ),
            ));
        } else if remaining_at_finalized < required_remaining {
            checks.push(SafetyCheck::fail(
                "early_abort_pending_closure",
                format!(
                    "EVM escrow is irrevocable ({:?}), but remaining time from finalized_ts ({}s) < required {}s",
                    obs.stage, remaining_at_finalized, required_remaining
                ),
            ));
        } else {
            checks.push(SafetyCheck::pass(
                "early_abort_pending_closure",
                format!(
                    "EVM escrow is irrevocable (stage={:?}, finalized_ts={}, t0={}) with {:.1}h remaining before t1",
                    obs.stage,
                    obs.finalized_block_timestamp,
                    input.t0_unix,
                    (remaining_at_finalized as f64) / 3600.0
                ),
            ));
        }
    } else {
        checks.push(SafetyCheck::fail(
            "observed_evm_escrow_required",
            "missing live/observed on-chain EVM escrow state (--evm-rpc or --observed-stage + --observed-code-hash): refusing SAFE_TO_SIGN without verifying contract deployment, bytecode pin, and Stage.Pending early-abort closure",
        ));
    }

    // 7. BTC Taproot descriptor & unilateral CSV refund template verification
    let mut btc_addr = String::from("<invalid>");
    let btc_refund_res = (|| -> Result<String, String> {
        let ax = agg_x_ok.ok_or_else(|| "aggregate key failed".to_string())?;
        let desc = TaprootLockDescriptor::derive(
            input.btc_network,
            ax,
            input.btc_locker_refund_xonly,
            input.csv_btc_blocks,
        )
        .map_err(|e| e.to_string())?;
        btc_addr = desc.address.clone();
        let dest = Address::parse(input.btc_refund_dest_address.trim())
            .map_err(|e| format!("invalid BTC refund dest: {e}"))?;
        let expected_wire = taproot_to_wire_network(input.btc_network);
        if !address_matches_wire_network(&dest, expected_wire) {
            return Err(format!(
                "BTC refund dest network {:?} != {:?}",
                dest.network, expected_wire
            ));
        }
        let leg = BitcoinTaprootLeg {
            descriptor: desc.clone(),
            funding_outpoint: OutPoint {
                txid: sha256(b"preflight-btc-evm-placeholder"),
                vout: 0,
            },
            funding_amount_sats: input.btc_amount_sats,
            funding_confirmations: input.csv_btc_blocks as u64,
            min_confs: 1,
            claim_dest_script_pubkey: Vec::new(),
            refund_dest_script_pubkey: dest.script_pubkey(),
            fee_sats: input.btc_fee_sats,
            adaptor_point: input.adaptor_point_t,
            adaptor_presig: Bip340AdaptorPreSig {
                r_compressed: [0x02; 33],
                s_hat: [0u8; 32],
                negated_t: false,
            },
            maker_refund_sk: None,
            agg_internal_claim: true,
        };
        let tx = leg.refund_tx_template().map_err(|e| e.to_string())?;
        let sh = leg.refund_sighash().map_err(|e| e.to_string())?;
        if tx.inputs[0].sequence != input.csv_btc_blocks || tx.outputs[0].value < MIN_REFUND_DUST_SATS {
            return Err("BTC CSV refund tx sequence or dust check failed".into());
        }
        Ok(hex::encode(&sh[..8]))
    })();

    match btc_refund_res {
        Ok(sh) => checks.push(SafetyCheck::pass(
            "btc_unilateral_csv_refund_verified",
            format!("BTC Taproot P2TR {btc_addr} unilateral CSV refund verified (sighash {sh}.., {} blocks)", input.csv_btc_blocks),
        )),
        Err(e) => checks.push(SafetyCheck::fail("btc_unilateral_csv_refund_verified", e)),
    }

    let swap_id_str = swap_id
        .map(|s| format!("0x{}", hex::encode(&s[..8])))
        .unwrap_or_else(|| "<invalid>".into());
    let external_risks = vec![
        "Tether Admin Keys (USDT): Tether can freeze/blacklist an Arbitrum USDT address or escrow contract; payout override `to` mitigates recipient blacklisting but cannot unfreeze a blacklisted escrow contract.".into(),
        "Arbitrum L2 Assumptions: Arbitrum relies on sequencer liveness (with 24h Ethereum L1 forced-inclusion fallback) and an Arbitrum Security Council upgrade path.".into(),
        "Audit & Deployment Status: MastercoinXmrEvmSwap.sol and mastercoin-swap have NOT yet completed an independent third-party mainnet audit; verify exact Arbiscan/Sourcify bytecode before real funds.".into(),
    ];

    let receive_asset = match asset_label {
        Some(lbl) => format!("{lbl} (chain_id={})", input.evm_chain_id),
        None => format!("ERC20:0x{} (chain_id={})", hex::encode(&input.evm_asset), input.evm_chain_id),
    };
    let worst_case_refund_fee_sats = input.btc_fee_sats.saturating_mul(2);
    let refund_eta_utc = if input.t1_unix > 0 {
        unix_secs_to_iso8601_utc(input.t1_unix)
    } else {
        String::new()
    };
    let quote_summary = QuoteSummary {
        send_asset: "BTC".to_string(),
        send_amount: input.btc_amount_sats.to_string(),
        receive_asset,
        receive_amount: input.evm_amount_atomic.to_string(),
        max_slippage_bps: 0,
        estimated_miner_fee_sats: input.btc_fee_sats,
        worst_case_refund_fee_sats,
        refund_lock_height: input.csv_btc_blocks,
        refund_eta_utc,
    };

    SafetyReceipt::from_parts(
        "btc-usdt-arbitrum-atomic-swap",
        format!("BTC {:?} <-> {} (chain_id={})", input.btc_network, chain_name, input.evm_chain_id),
        format!("BTC P2TR={btc_addr} | EVM swapId={swap_id_str}.. @ 0x{}", hex::encode(&input.escrow)),
        format!(
            "BTC CSV refund after {} blocks (~{:.1}h) | EVM refund after t1={} (t0={})",
            input.csv_btc_blocks,
            (input.csv_btc_blocks as f64) / 6.0,
            input.t1_unix,
            input.t0_unix
        ),
        quote_summary,
        checks,
        external_risks,
    )
}

// ===========================================================================
// Flow 3: Shielded BTC Vault Deposit (#306) Pre-Flight Verifier
// ===========================================================================

/// Pre-flight input for verifying a segregated **#306 Shielded BTC Vault** before funding.
#[derive(Clone, Debug)]
pub struct ShieldedVaultPreflightInput {
    pub denomination_sats: u64,
    pub holder_pubkey: [u8; 33],
    pub operator_pubkeys: [[u8; 33]; 3],
    pub funding_height: u32,
    pub vault_outpoint: VaultOutpoint,
    pub note_commitment: [u8; 33],
    pub exit_preimage: [u8; 32],
    pub presented_script_pubkey: Vec<u8>,
    pub revealed_witness_script: Vec<u8>,
    pub exit_fee_rate_sat_per_vb: u64,
}

/// Run all pre-flight safety checks for a **#306 Shielded BTC Vault** deposit BEFORE funding.
pub fn verify_shielded_vault_preflight(input: &ShieldedVaultPreflightInput) -> SafetyReceipt {
    let mut checks = Vec::new();
    let exit_preimage_hash = sha256(&input.exit_preimage);

    // 1. Canonical VaultDescriptor validation (denomination, distinct on-curve quorum, CLTV)
    let vault_opt = match VaultDescriptor::new(
        VaultOuterForm::P2wsh,
        input.denomination_sats,
        input.holder_pubkey,
        input.operator_pubkeys,
        input.funding_height,
        exit_preimage_hash,
    ) {
        Ok(v) => {
            checks.push(SafetyCheck::pass(
                "canonical_vault_descriptor",
                format!(
                    "P2WSH hash-hidden vault ({} sats, CLTV height {}, 3 distinct on-curve operators != holder)",
                    v.denomination_sats(), v.cltv_height()
                ),
            ));
            Some(v)
        }
        Err(e) => {
            checks.push(SafetyCheck::fail(
                "canonical_vault_descriptor",
                format!("VaultDescriptor validation failed: {e:?}"),
            ));
            None
        }
    };

    // 2. wallet_verify_vault: proves ZERO operator-only spend path!
    if let Some(ref vault) = vault_opt {
        match wallet_verify_vault(
            vault,
            &input.presented_script_pubkey,
            &input.revealed_witness_script,
        ) {
            Ok(()) => checks.push(SafetyCheck::pass(
                "wallet_verify_vault_no_operator_only_path",
                "scriptPubKey and witnessScript match canonical P2WSH vault; holder signature mandatory on BOTH spend branches (0 operator-only paths)",
            )),
            Err(e) => checks.push(SafetyCheck::fail(
                "wallet_verify_vault_no_operator_only_path",
                format!("CRITICAL: presented vault script failed wallet_verify_vault ({e:?}); DO NOT DEPOSIT"),
            )),
        }
    } else {
        checks.push(SafetyCheck::fail(
            "wallet_verify_vault_no_operator_only_path",
            "skipped due to invalid vault descriptor",
        ));
    }

    // 3. Pre-broadcast ExitPackage & unilateral CLTV ExitTx verification (with CPFP anchor)
    let mut exit_summary = String::from("<unverified>");
    let mut exit_fee_sats: u64 = 0;
    let mut exit_lock_height: u32 = vault_opt.as_ref().map(|v| v.cltv_height()).unwrap_or(0);
    if let Some(ref vault) = vault_opt {
        let nullifier = derive_nullifier(&input.note_commitment, &input.vault_outpoint);
        match ExitPackage::new(
            input.vault_outpoint,
            vault.clone(),
            input.exit_preimage,
            nullifier,
            input.note_commitment,
        ) {
            Ok(pkg) => {
                checks.push(SafetyCheck::pass(
                    "pre_broadcast_exit_package",
                    format!(
                        "ExitPackage verified: sha256(preimage)==hash and nullifier {}.. bound to (note, vault)",
                        hex::encode(&nullifier[..8])
                    ),
                ));
                match build_unilateral_exit(&pkg, input.exit_fee_rate_sat_per_vb, vault.cltv_height()) {
                    Ok(exit_tx) => {
                        exit_fee_sats = exit_tx.fee_sats;
                        exit_lock_height = exit_tx.locktime;
                        let op_ok = exit_tx.nullifier_opreturn.len() == 36
                            && &exit_tx.nullifier_opreturn[..4] == EXIT_MARKER
                            && &exit_tx.nullifier_opreturn[4..] == nullifier;
                        if exit_tx.locktime == vault.cltv_height()
                            && exit_tx.sequence == EXIT_SEQUENCE
                            && exit_tx.anchor_sats == CPFP_ANCHOR_SATS
                            && exit_tx.payout_sats >= MIN_REFUND_DUST_SATS
                            && op_ok
                        {
                            exit_summary = format!(
                                "Unilateral CLTV exit at block {} (payout {} sats + {} sat CPFP anchor, fee {} sats @ {} sat/vB)",
                                exit_tx.locktime,
                                exit_tx.payout_sats,
                                exit_tx.anchor_sats,
                                exit_tx.fee_sats,
                                input.exit_fee_rate_sat_per_vb.max(1)
                            );
                            checks.push(SafetyCheck::pass(
                                "unilateral_cltv_exit_tx_verified",
                                exit_summary.clone(),
                            ));
                        } else {
                            checks.push(SafetyCheck::fail(
                                "unilateral_cltv_exit_tx_verified",
                                format!(
                                    "ExitTx invariant failure: locktime={}, seq=0x{:x}, payout={}, anchor={}",
                                    exit_tx.locktime, exit_tx.sequence, exit_tx.payout_sats, exit_tx.anchor_sats
                                ),
                            ));
                        }
                    }
                    Err(e) => {
                        checks.push(SafetyCheck::fail(
                            "unilateral_cltv_exit_tx_verified",
                            format!("unilateral ExitTx failed to build at {} sat/vB: {e:?}", input.exit_fee_rate_sat_per_vb),
                        ));
                    }
                }
            }
            Err(e) => {
                checks.push(SafetyCheck::fail(
                    "pre_broadcast_exit_package",
                    format!("ExitPackage validation failed: {e:?}"),
                ));
                checks.push(SafetyCheck::fail(
                    "unilateral_cltv_exit_tx_verified",
                    "skipped due to invalid ExitPackage",
                ));
            }
        }
    } else {
        checks.push(SafetyCheck::fail(
            "pre_broadcast_exit_package",
            "skipped due to invalid vault descriptor",
        ));
        checks.push(SafetyCheck::fail(
            "unilateral_cltv_exit_tx_verified",
            "skipped due to invalid vault descriptor",
        ));
    }

    let spk_hex = if input.presented_script_pubkey.is_empty() {
        "<empty>".into()
    } else {
        format!("p2wsh:{}", hex::encode(&input.presented_script_pubkey))
    };
    let external_risks = vec![
        "Prototype / Non-Mainnet Status: #306 segregated BTC vaults are NOT yet wired into live mainnet pool daemons or externally audited; test on Signet/Regtest only.".into(),
        "Quorum Liveness vs Unilateral Delay: if all operators go offline, your funds remain safe but you must wait until CLTV height to broadcast the unilateral exit.".into(),
        "Intra-Epoch Exposure (FORCE-EXIT.md §11.3): received shielded notes carry previous-holder collusion exposure until an L1 vault rotation confirms.".into(),
    ];

    let worst_case_refund_fee_sats = exit_fee_sats.saturating_add(CPFP_ANCHOR_SATS);
    let quote_summary = QuoteSummary {
        send_asset: "BTC".to_string(),
        send_amount: input.denomination_sats.to_string(),
        receive_asset: "BTC-SHIELDED-VAULT-306".to_string(),
        receive_amount: input.denomination_sats.to_string(),
        max_slippage_bps: 0,
        estimated_miner_fee_sats: exit_fee_sats,
        worst_case_refund_fee_sats,
        refund_lock_height: exit_lock_height,
        refund_eta_utc: estimate_btc_height_eta_utc(exit_lock_height),
    };

    SafetyReceipt::from_parts(
        "shielded-btc-vault-deposit",
        "Bitcoin L1 P2WSH Segregated Vault (#306)".into(),
        spk_hex,
        exit_summary,
        quote_summary,
        checks,
        external_risks,
    )
}

// ===========================================================================
// Flow 4: Opt-In Selective Disclosure Settlement / Tax-Lot Receipt Export
// ===========================================================================

/// Settlement lifecycle status for an exported tax-lot / proof-of-payment receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettlementStatus {
    Pending,
    Locked,
    Claimed,
    Refunded,
    Failed,
}

impl SettlementStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Locked => "locked",
            Self::Claimed => "claimed",
            Self::Refunded => "refunded",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pending" => Ok(Self::Pending),
            "locked" => Ok(Self::Locked),
            "claimed" => Ok(Self::Claimed),
            "refunded" => Ok(Self::Refunded),
            "failed" => Ok(Self::Failed),
            other => Err(format!(
                "invalid settlement status '{other}' (expected pending|locked|claimed|refunded|failed)"
            )),
        }
    }
}

/// Input parameters for constructing an opt-in selective disclosure [`SettlementReceiptExport`].
#[derive(Clone, Debug)]
pub struct SettlementReceiptInput {
    pub timestamp_utc: String,
    pub flow: String,
    pub status: SettlementStatus,
    pub send_asset_id: String,
    pub send_amount: String,
    pub receive_asset_id: String,
    pub receive_amount: String,
    pub funding_txid: String,
    pub settlement_txid: Option<String>,
    pub lock_hash: String,
    pub claim_hash: Option<String>,
    pub miner_fee_sats: u64,
    pub worst_case_refund_fee_sats: u64,
    pub refund_lock_height: u32,
    pub preflight_receipt_hash: Option<String>,
}

/// Opt-in selective disclosure settlement / tax-lot receipt for exchange ramps and accounting.
///
/// Strictly scoped to a single settlement record (`SELECTIVE_DISCLOSURE_SCOPE`): never exports
/// unrelated wallet history, xpubs, change outputs, or other transactions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettlementReceiptExport {
    pub schema_version: String,
    pub disclosure_scope: String,
    pub timestamp_utc: String,
    pub flow: String,
    pub status: SettlementStatus,
    pub send_asset_id: String,
    pub send_amount: String,
    pub receive_asset_id: String,
    pub receive_amount: String,
    pub funding_txid: String,
    pub settlement_txid: Option<String>,
    pub lock_hash: String,
    pub claim_hash: Option<String>,
    pub miner_fee_sats: u64,
    pub worst_case_refund_fee_sats: u64,
    pub refund_lock_height: u32,
    pub preflight_receipt_hash: Option<String>,
    pub record_hash_sha256: String,
}

impl SettlementReceiptExport {
    /// Construct and fail-closed validate a single-settlement selective disclosure record.
    pub fn new(input: SettlementReceiptInput) -> Result<Self, String> {
        let funding_txid = validate_hex32_str(&input.funding_txid, "funding_txid")?;
        let settlement_txid = match input.settlement_txid {
            Some(ref s) if !s.trim().is_empty() => {
                Some(validate_hex32_str(s, "settlement_txid")?)
            }
            _ => None,
        };
        let lock_hash = validate_hex32_str(&input.lock_hash, "lock_hash")?;
        let claim_hash = match input.claim_hash {
            Some(ref s) if !s.trim().is_empty() => Some(validate_hex32_str(s, "claim_hash")?),
            _ => None,
        };
        let preflight_receipt_hash = match input.preflight_receipt_hash {
            Some(ref s) if !s.trim().is_empty() => {
                Some(validate_hex32_str(s, "preflight_receipt_hash")?)
            }
            _ => None,
        };

        let mut rec = Self {
            schema_version: SAFETY_RECEIPT_SCHEMA_VERSION.to_string(),
            disclosure_scope: SELECTIVE_DISCLOSURE_SCOPE.to_string(),
            timestamp_utc: input.timestamp_utc.trim().to_string(),
            flow: input.flow.trim().to_string(),
            status: input.status,
            send_asset_id: input.send_asset_id.trim().to_string(),
            send_amount: input.send_amount.trim().to_string(),
            receive_asset_id: input.receive_asset_id.trim().to_string(),
            receive_amount: input.receive_amount.trim().to_string(),
            funding_txid,
            settlement_txid,
            lock_hash,
            claim_hash,
            miner_fee_sats: input.miner_fee_sats,
            worst_case_refund_fee_sats: input.worst_case_refund_fee_sats,
            refund_lock_height: input.refund_lock_height,
            preflight_receipt_hash,
            record_hash_sha256: String::new(),
        };
        rec.record_hash_sha256 = hex::encode(&rec.compute_record_hash());
        rec.validate()?;
        Ok(rec)
    }

    pub fn compute_record_hash(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(512);
        buf.extend_from_slice(b"MCL1SETTLE1\0");
        push_len_prefixed(&mut buf, self.schema_version.as_bytes());
        push_len_prefixed(&mut buf, self.disclosure_scope.as_bytes());
        push_len_prefixed(&mut buf, self.timestamp_utc.as_bytes());
        push_len_prefixed(&mut buf, self.flow.as_bytes());
        push_len_prefixed(&mut buf, self.status.as_str().as_bytes());
        push_len_prefixed(&mut buf, self.send_asset_id.as_bytes());
        push_len_prefixed(&mut buf, self.send_amount.as_bytes());
        push_len_prefixed(&mut buf, self.receive_asset_id.as_bytes());
        push_len_prefixed(&mut buf, self.receive_amount.as_bytes());
        push_len_prefixed(&mut buf, self.funding_txid.as_bytes());
        push_len_prefixed(
            &mut buf,
            self.settlement_txid.as_deref().unwrap_or("").as_bytes(),
        );
        push_len_prefixed(&mut buf, self.lock_hash.as_bytes());
        push_len_prefixed(
            &mut buf,
            self.claim_hash.as_deref().unwrap_or("").as_bytes(),
        );
        buf.extend_from_slice(&self.miner_fee_sats.to_be_bytes());
        buf.extend_from_slice(&self.worst_case_refund_fee_sats.to_be_bytes());
        buf.extend_from_slice(&self.refund_lock_height.to_be_bytes());
        push_len_prefixed(
            &mut buf,
            self.preflight_receipt_hash.as_deref().unwrap_or("").as_bytes(),
        );
        sha256(&buf)
    }

    /// Fail-closed validation of all required settlement, fee, lock, and integrity fields.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != SAFETY_RECEIPT_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version '{}' (expected '{}')",
                self.schema_version, SAFETY_RECEIPT_SCHEMA_VERSION
            ));
        }
        if self.disclosure_scope != SELECTIVE_DISCLOSURE_SCOPE {
            return Err(format!(
                "invalid disclosure_scope '{}' (expected '{}')",
                self.disclosure_scope, SELECTIVE_DISCLOSURE_SCOPE
            ));
        }
        if !is_valid_iso8601_utc(&self.timestamp_utc) {
            return Err(format!(
                "timestamp_utc '{}' is missing or not valid ISO-8601 UTC (YYYY-MM-DDTHH:MM:SSZ)",
                self.timestamp_utc
            ));
        }
        if self.flow.trim().is_empty() {
            return Err("flow must not be empty".into());
        }
        if self.send_asset_id.trim().is_empty() {
            return Err("send_asset_id must not be empty".into());
        }
        validate_positive_decimal_u128(&self.send_amount, "send_amount")?;
        if self.receive_asset_id.trim().is_empty() {
            return Err("receive_asset_id must not be empty".into());
        }
        validate_positive_decimal_u128(&self.receive_amount, "receive_amount")?;
        validate_hex32_str(&self.funding_txid, "funding_txid")?;
        if let Some(ref txid) = self.settlement_txid {
            validate_hex32_str(txid, "settlement_txid")?;
        }
        validate_hex32_str(&self.lock_hash, "lock_hash")?;
        if let Some(ref ch) = self.claim_hash {
            validate_hex32_str(ch, "claim_hash")?;
        }
        if let Some(ref ph) = self.preflight_receipt_hash {
            validate_hex32_str(ph, "preflight_receipt_hash")?;
        }
        if self.miner_fee_sats == 0 {
            return Err("miner_fee_sats must be > 0".into());
        }
        if self.worst_case_refund_fee_sats == 0 {
            return Err("worst_case_refund_fee_sats must be > 0".into());
        }
        if self.worst_case_refund_fee_sats < self.miner_fee_sats {
            return Err(format!(
                "worst_case_refund_fee_sats ({}) < miner_fee_sats ({})",
                self.worst_case_refund_fee_sats, self.miner_fee_sats
            ));
        }
        if self.refund_lock_height == 0 {
            return Err("refund_lock_height must be > 0".into());
        }
        let expected_hash = hex::encode(&self.compute_record_hash());
        if self.record_hash_sha256 != expected_hash {
            return Err(format!(
                "record_hash_sha256 mismatch: got '{}', expected '{expected_hash}'",
                self.record_hash_sha256
            ));
        }
        Ok(())
    }

    /// Render canonical JSON for opt-in selective disclosure / exchange-ramp verification.
    pub fn render_json(&self) -> String {
        let opt_json = |v: &Option<String>| match v {
            Some(s) => format!("\"{}\"", json_escape(s)),
            None => "null".to_string(),
        };
        let mut out = String::from("{\n");
        out.push_str(&format!(
            "  \"schema_version\": \"{}\",\n",
            json_escape(&self.schema_version)
        ));
        out.push_str(&format!(
            "  \"disclosure_scope\": \"{}\",\n",
            json_escape(&self.disclosure_scope)
        ));
        out.push_str(&format!(
            "  \"timestamp_utc\": \"{}\",\n",
            json_escape(&self.timestamp_utc)
        ));
        out.push_str(&format!("  \"flow\": \"{}\",\n", json_escape(&self.flow)));
        out.push_str(&format!(
            "  \"status\": \"{}\",\n",
            json_escape(self.status.as_str())
        ));
        out.push_str(&format!(
            "  \"send_asset_id\": \"{}\",\n",
            json_escape(&self.send_asset_id)
        ));
        out.push_str(&format!(
            "  \"send_amount\": \"{}\",\n",
            json_escape(&self.send_amount)
        ));
        out.push_str(&format!(
            "  \"receive_asset_id\": \"{}\",\n",
            json_escape(&self.receive_asset_id)
        ));
        out.push_str(&format!(
            "  \"receive_amount\": \"{}\",\n",
            json_escape(&self.receive_amount)
        ));
        out.push_str(&format!(
            "  \"funding_txid\": \"{}\",\n",
            json_escape(&self.funding_txid)
        ));
        out.push_str(&format!(
            "  \"settlement_txid\": {},\n",
            opt_json(&self.settlement_txid)
        ));
        out.push_str(&format!(
            "  \"lock_hash\": \"{}\",\n",
            json_escape(&self.lock_hash)
        ));
        out.push_str(&format!("  \"claim_hash\": {},\n", opt_json(&self.claim_hash)));
        out.push_str(&format!("  \"miner_fee_sats\": {},\n", self.miner_fee_sats));
        out.push_str(&format!(
            "  \"worst_case_refund_fee_sats\": {},\n",
            self.worst_case_refund_fee_sats
        ));
        out.push_str(&format!(
            "  \"refund_lock_height\": {},\n",
            self.refund_lock_height
        ));
        out.push_str(&format!(
            "  \"preflight_receipt_hash\": {},\n",
            opt_json(&self.preflight_receipt_hash)
        ));
        out.push_str(&format!(
            "  \"record_hash_sha256\": \"{}\"\n",
            json_escape(&self.record_hash_sha256)
        ));
        out.push('}');
        out
    }

    /// Parse and fail-closed validate a JSON [`SettlementReceiptExport`].
    pub fn from_json(json: &str) -> Result<Self, String> {
        let root = parse_json(json)?;
        let obj = root.as_object("root")?;
        let rec = Self {
            schema_version: obj.req_str("schema_version")?,
            disclosure_scope: obj.req_str("disclosure_scope")?,
            timestamp_utc: obj.req_str("timestamp_utc")?,
            flow: obj.req_str("flow")?,
            status: SettlementStatus::parse(&obj.req_str("status")?)?,
            send_asset_id: obj.req_str("send_asset_id")?,
            send_amount: obj.req_str("send_amount")?,
            receive_asset_id: obj.req_str("receive_asset_id")?,
            receive_amount: obj.req_str("receive_amount")?,
            funding_txid: obj.req_str("funding_txid")?,
            settlement_txid: obj.opt_str("settlement_txid")?,
            lock_hash: obj.req_str("lock_hash")?,
            claim_hash: obj.opt_str("claim_hash")?,
            miner_fee_sats: obj.req_u64("miner_fee_sats")?,
            worst_case_refund_fee_sats: obj.req_u64("worst_case_refund_fee_sats")?,
            refund_lock_height: obj.req_u32("refund_lock_height")?,
            preflight_receipt_hash: obj.opt_str("preflight_receipt_hash")?,
            record_hash_sha256: obj.req_str("record_hash_sha256")?,
        };
        rec.validate()?;
        Ok(rec)
    }

    /// Canonical CSV header row for tax-lot / accounting export.
    pub fn csv_header() -> &'static str {
        "schema_version,disclosure_scope,timestamp_utc,flow,status,send_asset_id,send_amount,receive_asset_id,receive_amount,funding_txid,settlement_txid,lock_hash,claim_hash,miner_fee_sats,worst_case_refund_fee_sats,refund_lock_height,preflight_receipt_hash,record_hash_sha256"
    }

    /// Render a single RFC-4180 escaped CSV data row (without header).
    pub fn render_csv_row(&self) -> String {
        let fields = [
            csv_escape(&self.schema_version),
            csv_escape(&self.disclosure_scope),
            csv_escape(&self.timestamp_utc),
            csv_escape(&self.flow),
            csv_escape(self.status.as_str()),
            csv_escape(&self.send_asset_id),
            csv_escape(&self.send_amount),
            csv_escape(&self.receive_asset_id),
            csv_escape(&self.receive_amount),
            csv_escape(&self.funding_txid),
            csv_escape(self.settlement_txid.as_deref().unwrap_or("")),
            csv_escape(&self.lock_hash),
            csv_escape(self.claim_hash.as_deref().unwrap_or("")),
            self.miner_fee_sats.to_string(),
            self.worst_case_refund_fee_sats.to_string(),
            self.refund_lock_height.to_string(),
            csv_escape(self.preflight_receipt_hash.as_deref().unwrap_or("")),
            csv_escape(&self.record_hash_sha256),
        ];
        fields.join(",")
    }

    /// Render a complete 2-line CSV document (header + single tax-lot row).
    pub fn render_csv(&self) -> String {
        format!("{}\n{}\n", Self::csv_header(), self.render_csv_row())
    }
}

fn csv_escape(field: &str) -> String {
    let needs_quote = field.contains(',')
        || field.contains('"')
        || field.contains('\n')
        || field.contains('\r');
    if needs_quote {
        let escaped = field.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        field.to_string()
    }
}

// ===========================================================================
// Zero-Dependency Strict JSON Parser (for fail-closed receipt round-trips)
// ===========================================================================

#[derive(Debug)]
enum JsonValue {
    Null,
    Bool(bool),
    Uint(u64),
    Str(String),
    Arr(Vec<JsonValue>),
    Obj(JsonObject),
}

#[derive(Debug)]
struct JsonObject {
    entries: Vec<(String, JsonValue)>,
}

impl JsonValue {
    fn as_object(&self, ctx: &str) -> Result<&JsonObject, String> {
        match self {
            JsonValue::Obj(o) => Ok(o),
            _ => Err(format!("expected JSON object for '{ctx}'")),
        }
    }

    fn as_str(&self, ctx: &str) -> Result<&str, String> {
        match self {
            JsonValue::Str(s) => Ok(s.as_str()),
            _ => Err(format!("expected JSON string for '{ctx}'")),
        }
    }
}

impl JsonObject {
    fn get(&self, key: &str) -> Option<&JsonValue> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn req_str(&self, key: &str) -> Result<String, String> {
        match self.get(key) {
            Some(JsonValue::Str(s)) => Ok(s.clone()),
            Some(_) => Err(format!("field '{key}' must be a JSON string")),
            None => Err(format!("missing required field '{key}'")),
        }
    }

    fn opt_str(&self, key: &str) -> Result<Option<String>, String> {
        match self.get(key) {
            None | Some(JsonValue::Null) => Ok(None),
            Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
            Some(_) => Err(format!("field '{key}' must be a JSON string or null")),
        }
    }

    fn req_bool(&self, key: &str) -> Result<bool, String> {
        match self.get(key) {
            Some(JsonValue::Bool(b)) => Ok(*b),
            Some(_) => Err(format!("field '{key}' must be a JSON boolean")),
            None => Err(format!("missing required field '{key}'")),
        }
    }

    fn req_u64(&self, key: &str) -> Result<u64, String> {
        match self.get(key) {
            Some(JsonValue::Uint(n)) => Ok(*n),
            Some(_) => Err(format!("field '{key}' must be an unsigned integer")),
            None => Err(format!("missing required field '{key}'")),
        }
    }

    fn req_u32(&self, key: &str) -> Result<u32, String> {
        let v = self.req_u64(key)?;
        u32::try_from(v).map_err(|_| format!("field '{key}' ({v}) overflows u32"))
    }

    fn req_usize(&self, key: &str) -> Result<usize, String> {
        let v = self.req_u64(key)?;
        usize::try_from(v).map_err(|_| format!("field '{key}' ({v}) overflows usize"))
    }

    fn req_obj(&self, key: &str) -> Result<&JsonObject, String> {
        match self.get(key) {
            Some(JsonValue::Obj(o)) => Ok(o),
            Some(_) => Err(format!("field '{key}' must be a JSON object")),
            None => Err(format!("missing required field '{key}'")),
        }
    }

    fn req_arr(&self, key: &str) -> Result<&[JsonValue], String> {
        match self.get(key) {
            Some(JsonValue::Arr(a)) => Ok(a.as_slice()),
            Some(_) => Err(format!("field '{key}' must be a JSON array")),
            None => Err(format!("missing required field '{key}'")),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, String> {
        if depth > 32 {
            return Err("JSON nesting depth exceeded".into());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => self.consume_lit(b"true").map(|()| JsonValue::Bool(true)),
            Some(b'f') => self.consume_lit(b"false").map(|()| JsonValue::Bool(false)),
            Some(b'n') => self.consume_lit(b"null").map(|()| JsonValue::Null),
            Some(b'0'..=b'9') => self.parse_uint().map(JsonValue::Uint),
            Some(c) => Err(format!("unexpected byte '{}' at offset {}", c as char, self.pos)),
            None => Err("unexpected end of JSON input".into()),
        }
    }

    fn consume_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_uint(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in integer")?;
        slice
            .parse::<u64>()
            .map_err(|e| format!("invalid unsigned integer '{slice}': {e}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            } else if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("unterminated escape sequence".into());
                }
                match self.bytes[self.pos] {
                    b'"' => {
                        out.push('"');
                        self.pos += 1;
                    }
                    b'\\' => {
                        out.push('\\');
                        self.pos += 1;
                    }
                    b'/' => {
                        out.push('/');
                        self.pos += 1;
                    }
                    b'n' => {
                        out.push('\n');
                        self.pos += 1;
                    }
                    b'r' => {
                        out.push('\r');
                        self.pos += 1;
                    }
                    b't' => {
                        out.push('\t');
                        self.pos += 1;
                    }
                    b'u' => {
                        self.pos += 1;
                        if self.pos + 4 > self.bytes.len() {
                            return Err("truncated \\uXXXX escape".into());
                        }
                        let hex_str = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                            .map_err(|_| "invalid UTF-8 in \\u escape")?;
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| format!("invalid \\u escape '{hex_str}'"))?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| format!("invalid Unicode scalar U+{code:04X}"))?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    other => return Err(format!("unsupported JSON escape '\\{}'", other as char)),
                }
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8 in JSON string")?;
                let ch = s.chars().next().ok_or("unexpected EOF in string")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Obj(JsonObject { entries }));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            if entries.iter().any(|(k, _)| k == &key) {
                return Err(format!("duplicate JSON object key '{key}'"));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after key '{key}' at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Obj(JsonObject { entries }));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}

fn parse_json(input: &str) -> Result<JsonValue, String> {
    let mut parser = JsonParser::new(input);
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes in JSON at offset {}", parser.pos));
    }
    Ok(val)
}
