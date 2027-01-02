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
//!    Public `T` and `H` cannot prove `sha256(t)==H`, so this flow always refuses.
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
    canonical_evm_asset, chain_by_id, commitment_from_secp_point, detect_proxy_or_mutable_opcodes,
    ensure_finalized_timestamp_fresh, system_local_now_unix, validate_local_now_unix,
    EvmAdapter, EvmFinalityTag, ARBITRUM_ONE_USDC, ARBITRUM_ONE_USDT, BASE_USDC, BASE_USDT,
    ETHEREUM_USDC, ETHEREUM_USDT, MAINNET_CLAIM_WINDOW_SECS, MAX_EVM_RPC_TIMESTAMP_AHEAD_SECS,
    MAX_EVM_SEQUENCER_STALL_SECS,
};
use crate::adapter::evm_rpc::{
    abi_encode_swaps_query, compute_evm_swap_id, EvmRpcClient, EvmSwapStage, EvmSwapTuple,
};
use crate::btc_evm_swap::musig2_key_agg;
use crate::dleq::{verify_cross_curve_dleq, CrossCurveDLEQProof};
use crate::monero_leg::keccak256;
use crate::omni_p2sh_spend::{
    OmniP2shSpend, OmniP2shSpendLockDescriptor, MAX_REFUND_LOCKTIME, MIN_REFUND_LOCKTIME,
    REFUND_SEQUENCE,
};
use crate::secp340::{
    agg_internal_xonly, bip340_adaptor_preverify_agg_internal, point_add, scalar_mul_public,
    tagged_hash, AffinePoint, Bip340AdaptorPreSig, Scalar,
};
use crate::swap_leg::SwapError;
use crate::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork};

/// Maximum permitted upper horizon for swap timelocks (RT-M8) so a malicious
/// counterparty cannot lock funds until `u64::MAX` / block `499_999_999`.
pub const MAX_SWAP_TIMELOCK_HORIZON_SECS: u64 = 30 * 86_400; // 30 days
pub const MAX_SWAP_CSV_BLOCKS: u32 = 4_320; // ~30 days at 10m/block
pub const MAX_OMNI_CLTV_HORIZON_BLOCKS: u32 = 4_320; // ~30 days above current height

/// Canonical Tether USD (USDT0 / USDT, 6 decimals) on Arbitrum One (`0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9`).
pub const CANONICAL_ARBITRUM_ONE_USDT: [u8; 20] = ARBITRUM_ONE_USDT;
/// Canonical Native USDC (6 decimals) on Arbitrum One (`0xaf88d065e77c8cC2239327C5EDb3A432268e5831`).
pub const CANONICAL_ARBITRUM_ONE_USDC: [u8; 20] = ARBITRUM_ONE_USDC;
/// Canonical L2 Standard Bridged USDT (6 decimals) on Base (`0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2`).
pub const CANONICAL_BASE_USDT: [u8; 20] = BASE_USDT;
/// Canonical Native USDC (6 decimals) on Base (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`).
pub const CANONICAL_BASE_USDC: [u8; 20] = BASE_USDC;
/// Canonical USDT (6 decimals) on Ethereum Mainnet (`0xdAC17F958D2ee523a2206206994597C13D831ec7`).
pub const CANONICAL_ETHEREUM_USDT: [u8; 20] = ETHEREUM_USDT;
/// Canonical USDC (6 decimals) on Ethereum Mainnet (`0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`).
pub const CANONICAL_ETHEREUM_USDC: [u8; 20] = ETHEREUM_USDC;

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

/// Single auditable check inside a [`SafetyReceipt`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyCheck {
    pub id: &'static str,
    pub passed: bool,
    pub detail: String,
}

impl SafetyCheck {
    pub fn pass(id: &'static str, detail: impl Into<String>) -> Self {
        Self {
            id,
            passed: true,
            detail: detail.into(),
        }
    }

    pub fn fail(id: &'static str, detail: impl Into<String>) -> Self {
        Self {
            id,
            passed: false,
            detail: detail.into(),
        }
    }
}

/// Mandatory fail-closed pre-flight gate for a live Taproot BTC <-> XMR swap daemon/CLI
/// BEFORE funding or signing: enforces network parity (Mainnet BTC <-> Mainnet XMR only),
/// non-dust claim output, minimum CSV refund blocks, on-curve distinct keys, and symmetric
/// rogue-key collapse + key-doubling rejection.
pub fn verify_btc_xmr_preflight(
    btc_network: TaprootNetwork,
    xmr_network: crate::monero_leg::MoneroNetwork,
    btc_amount_sats: u64,
    btc_fee_sats: u64,
    csv_refund_blocks: u32,
    maker_internal_xonly: &[u8; 32],
    maker_refund_xonly: &[u8; 32],
    adaptor_point_t: AffinePoint,
) -> SafetyReceipt {
    let mut checks = Vec::new();
    let btc_is_mainnet = btc_network == TaprootNetwork::Mainnet;
    let xmr_is_mainnet = xmr_network == crate::monero_leg::MoneroNetwork::Mainnet;
    if btc_is_mainnet == xmr_is_mainnet {
        checks.push(SafetyCheck::pass(
            "network_parity",
            format!("BTC {btc_network:?} <-> XMR {xmr_network:?} networks match"),
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "network_parity",
            format!("cross-network mismatch: BTC {btc_network:?} cannot pair with XMR {xmr_network:?}"),
        ));
    }

    let net = btc_amount_sats.saturating_sub(btc_fee_sats);
    if btc_amount_sats >= 1_000 && btc_fee_sats >= 141 && net >= MIN_REFUND_DUST_SATS {
        checks.push(SafetyCheck::pass(
            "amounts_and_fees",
            format!("BTC {btc_amount_sats} sats (net {net} sats after {btc_fee_sats} sat fee)"),
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "amounts_and_fees",
            format!("invalid BTC amount/fee bounds: amount={btc_amount_sats}, fee={btc_fee_sats}"),
        ));
    }

    let min_csv = if btc_is_mainnet {
        PREFLIGHT_MAINNET_MIN_BTC_CSV_BLOCKS
    } else {
        PREFLIGHT_TESTNET_MIN_BTC_CSV_BLOCKS
    };
    if csv_refund_blocks >= min_csv {
        checks.push(SafetyCheck::pass(
            "csv_timelock_floor",
            format!("csv_refund_blocks={csv_refund_blocks} >= min {min_csv}"),
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "csv_timelock_floor",
            format!("csv_refund_blocks={csv_refund_blocks} < min {min_csv} for {btc_network:?}"),
        ));
    }

    let mut key_ok = AffinePoint::lift_x(maker_internal_xonly).is_some()
        && AffinePoint::lift_x(maker_refund_xonly).is_some()
        && adaptor_point_t.is_on_curve()
        && !adaptor_point_t.infinity;
    let t_x = adaptor_point_t.x_only_bytes();
    if *maker_internal_xonly == t_x {
        key_ok = false;
    }
    if key_ok {
        match agg_internal_xonly(maker_internal_xonly, adaptor_point_t) {
            Some(ax) if ax != *maker_internal_xonly && ax != t_x => {
                checks.push(SafetyCheck::pass(
                    "rogue_key_collapse_guard",
                    format!(
                        "aggregate Taproot key {}.. non-degenerate (distinct from P_maker, T, 2*P)",
                        hex::encode(&ax[..8])
                    ),
                ));
            }
            _ => checks.push(SafetyCheck::fail(
                "rogue_key_collapse_guard",
                "aggregate Taproot key collapsed or doubled",
            )),
        }
    } else {
        checks.push(SafetyCheck::fail(
            "rogue_key_collapse_guard",
            "off-curve Taproot/adaptor key or single-party key doubling (P_maker == T)",
        ));
    }

    SafetyReceipt::from_parts(
        "btc-xmr-atomic-swap",
        format!("BTC {btc_network:?} <-> XMR {xmr_network:?}"),
        format!("P_maker={}..", hex::encode(&maker_internal_xonly[..8])),
        format!("BTC CSV refund after {csv_refund_blocks} blocks"),
        checks,
        vec![
            "Liveness / Watchtower: monitor the BTC Taproot lock before CSV expiry.".into(),
        ],
    )
}

/// Complete, self-contained pre-flight safety receipt produced BEFORE signing or funding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SafetyReceipt {
    pub flow: &'static str,
    pub verdict_safe_to_sign: bool,
    pub network_summary: String,
    pub lock_address_or_id: String,
    pub unilateral_exit_summary: String,
    pub checks: Vec<SafetyCheck>,
    pub external_risks: Vec<String>,
    /// Public swap id bound into this receipt, when the flow has one.
    pub swap_id_hex: Option<String>,
}

impl SafetyReceipt {
    fn from_parts(
        flow: &'static str,
        network_summary: String,
        lock_address_or_id: String,
        unilateral_exit_summary: String,
        checks: Vec<SafetyCheck>,
        external_risks: Vec<String>,
    ) -> Self {
        let verdict_safe_to_sign = !checks.is_empty() && checks.iter().all(|c| c.passed);
        Self {
            flow,
            verdict_safe_to_sign,
            network_summary,
            lock_address_or_id,
            unilateral_exit_summary,
            checks,
            external_risks,
            swap_id_hex: None,
        }
    }

    pub fn failed_checks(&self) -> Vec<&SafetyCheck> {
        self.checks.iter().filter(|c| !c.passed).collect()
    }

    /// Fail-closed pre-flight gate: returns `Ok(())` ONLY when `verdict_safe_to_sign` is true,
    /// otherwise returns `SwapError::InvalidState` enumerating every failed invariant.
    pub fn enforce_safe_to_sign(&self) -> Result<(), SwapError> {
        if self.verdict_safe_to_sign {
            return Ok(());
        }
        let failed: Vec<String> = self
            .failed_checks()
            .into_iter()
            .map(|c| format!("{}: {}", c.id, c.detail))
            .collect();
        Err(SwapError::InvalidState(format!(
            "mastercoin-preflight REFUSE_TO_SIGN ({}): {}",
            self.flow,
            failed.join(" | ")
        )))
    }

    /// Render a human-readable terminal safety receipt.
    pub fn render_human(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("=== Mastercoin Pre-Flight Safety Receipt ({}) ===\n", self.flow));
        if let Some(ref id) = self.swap_id_hex {
            out.push_str(&format!("Swap id:          {id}\n"));
        }
        out.push_str(&format!("Network:          {}\n", self.network_summary));
        out.push_str(&format!("Lock / Target:    {}\n", self.lock_address_or_id));
        out.push_str(&format!("Unilateral Exit:  {}\n\n", self.unilateral_exit_summary));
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

    /// Render a deterministic, zero-dependency JSON safety receipt for wallet/UI gating.
    pub fn render_json(&self) -> String {
        let mut out = String::from("{\n");
        out.push_str(&format!("  \"flow\": \"{}\",\n", json_escape(self.flow)));
        if let Some(ref id) = self.swap_id_hex {
            out.push_str(&format!("  \"swap_id\": \"{}\",\n", json_escape(id)));
        }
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
        out.push_str("  \"checks\": [\n");
        for (i, c) in self.checks.iter().enumerate() {
            let comma = if i + 1 < self.checks.len() { "," } else { "" };
            out.push_str(&format!(
                "    {{\"id\": \"{}\", \"passed\": {}, \"detail\": \"{}\"}}{comma}\n",
                json_escape(c.id),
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
        out.push_str("  ]\n}");
        out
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

/// BIP-327 KeyAgg x-only internal key with the mandated `a_second = 1` coefficient.
/// The in-tree [`musig2_key_agg`] hashes both coefficients; this helper exists only so
/// preflight can fail closed when a presented encoding follows BIP-327 instead of the
/// swap engine's wire format. It does not change aggregation.
fn bip327_a_second_one_agg_xonly(bob_pubkey: [u8; 33], alice_pubkey: [u8; 33]) -> Option<[u8; 32]> {
    if bob_pubkey == alice_pubkey {
        return None;
    }
    let parse = |bytes: &[u8; 33]| -> Option<AffinePoint> {
        if bytes[0] != 0x02 && bytes[0] != 0x03 {
            return None;
        }
        let x: [u8; 32] = bytes[1..33].try_into().ok()?;
        let even = AffinePoint::lift_x(&x)?;
        Some(if bytes[0] == 0x03 { even.neg() } else { even })
    };
    let p_bob = parse(&bob_pubkey)?;
    let p_alice = parse(&alice_pubkey)?;
    let (k0, k1) = if bob_pubkey < alice_pubkey {
        (&bob_pubkey, &alice_pubkey)
    } else {
        (&alice_pubkey, &bob_pubkey)
    };
    let l_hash = tagged_hash(b"KeyAgg list", &[k0, k1]);
    // BIP-327: the second distinct key in list order has coefficient 1.
    let second = *k1;
    let coeff = |pk: &[u8; 33]| -> Scalar {
        if pk == &second {
            Scalar::ONE
        } else {
            Scalar::from_be_bytes_mod_n(&tagged_hash(b"KeyAgg coefficient", &[&l_hash, pk]))
        }
    };
    let a_bob = coeff(&bob_pubkey);
    let a_alice = coeff(&alice_pubkey);
    if a_bob.is_zero() || a_alice.is_zero() {
        return None;
    }
    let p_agg = point_add(
        scalar_mul_public(a_bob, p_bob),
        scalar_mul_public(a_alice, p_alice),
    );
    if p_agg.infinity || !p_agg.is_on_curve() {
        return None;
    }
    Some(p_agg.x_only_bytes())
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
    /// Confirmations already accumulated on the BTC Taproot funding tx (`0` if not yet funded).
    /// Under `BtcLocksFirst`, the remaining CSV window is `btc_csv_blocks - btc_funding_confirmations`.
    pub btc_funding_confirmations: u32,
    pub btc_amount_sats: u64,
    pub btc_fee_sats: u64,
    pub btc_csv_blocks: u32,
    pub btc_maker_internal_xonly: [u8; 32],
    pub btc_maker_refund_xonly: [u8; 32],
    pub adaptor_point_t: AffinePoint,
    /// Domain-separated swap id committing the public `(T, H)` pair and swap parameters.
    /// Recomputed by [`compute_btc_msc_swap_id`]; a proof from another swap fails closed.
    pub swap_id: [u8; 32],
    /// Public BIP-340 adaptor pre-signature over [`Self::btc_claim_sighash`], bound to `T`.
    /// Never a raw adaptor secret.
    pub adaptor_presig: Option<Bip340AdaptorPreSig>,
    /// Public claim sighash the adaptor pre-signature is bound to.
    pub btc_claim_sighash: Option<[u8; 32]>,
    /// Optional Ed25519 adaptor point. When set, [`Self::cross_curve_dleq`] is required.
    pub adaptor_point_ed: Option<[u8; 32]>,
    /// Optional `Mastercoin:CrossCurveDLEQ:v2` proof that `T_secp` and `T_ed` share a secret.
    pub cross_curve_dleq: Option<CrossCurveDLEQProof>,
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

/// Domain-separated public swap id for a BTC Taproot <-> Omni/MSC HTLC pair.
/// Binds adaptor point `T`, HTLC hash `H`, keys, amounts, and timelocks. Contains no secrets.
pub fn compute_btc_msc_swap_id(input: &BtcMscPreflightInput) -> [u8; 32] {
    let mut buf = Vec::with_capacity(512);
    buf.extend_from_slice(b"Mastercoin:BtcMscPreflightBinding:v1");
    buf.push(match input.btc_network {
        TaprootNetwork::Mainnet => 0,
        TaprootNetwork::Testnet => 1,
        TaprootNetwork::Signet => 2,
        TaprootNetwork::Regtest => 3,
    });
    buf.push(match input.omni_network {
        WireNetwork::Mainnet => 0,
        WireNetwork::Testnet => 1,
        WireNetwork::Regtest => 2,
    });
    buf.push(match input.funding_order {
        BtcMscFundingOrder::BtcLocksFirst => 0,
        BtcMscFundingOrder::OmniLocksFirst => 1,
    });
    buf.extend_from_slice(&input.adaptor_point_t.to_compressed_bytes());
    buf.extend_from_slice(&input.omni_preimage_hash);
    buf.extend_from_slice(&input.btc_maker_internal_xonly);
    buf.extend_from_slice(&input.btc_maker_refund_xonly);
    buf.extend_from_slice(&input.omni_taker_pubkey);
    buf.extend_from_slice(&input.omni_maker_pubkey);
    buf.extend_from_slice(&input.btc_amount_sats.to_be_bytes());
    buf.extend_from_slice(&input.btc_fee_sats.to_be_bytes());
    buf.extend_from_slice(&input.btc_csv_blocks.to_be_bytes());
    buf.extend_from_slice(&input.omni_property_id.to_be_bytes());
    buf.extend_from_slice(&input.omni_property_amount.to_be_bytes());
    buf.extend_from_slice(&input.omni_funding_btc_sats.to_be_bytes());
    buf.extend_from_slice(&input.omni_fee_sats.to_be_bytes());
    buf.extend_from_slice(&input.omni_refund_locktime.to_be_bytes());
    buf.extend_from_slice(input.btc_refund_dest_address.as_bytes());
    buf.push(0);
    buf.extend_from_slice(input.omni_claim_dest_address.as_bytes());
    buf.push(0);
    buf.extend_from_slice(input.omni_refund_dest_address.as_bytes());
    sha256(&buf)
}

/// Run all pre-flight safety checks for a **BTC Taproot <-> Omni/MSC P2SH HTLC** atomic swap.
/// This hybrid adaptor/`sha256(t)` pair cannot prove `T` and `H` share a secret from public
/// data, so the receipt always fails `cross_leg_th_correspondence`.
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
    if input.btc_maker_refund_xonly == input.btc_maker_internal_xonly {
        key_errs.push("btc_maker_refund_xonly must differ from btc_maker_internal_xonly".into());
    }
    if input.btc_maker_refund_xonly == input.adaptor_point_t.x_only_bytes() {
        key_errs.push("btc_maker_refund_xonly must differ from adaptor point T".into());
    }
    if input.omni_preimage_hash == [0u8; 32] {
        key_errs.push("omni_preimage_hash must not be all-zero".into());
    }
    let t_compressed = input.adaptor_point_t.to_compressed_bytes();
    if input.omni_preimage_hash == sha256(&t_compressed)
        || input.omni_preimage_hash == sha256(&input.adaptor_point_t.x_only_bytes())
        || input.omni_preimage_hash == sha256(&input.btc_maker_internal_xonly)
        || input.omni_preimage_hash == sha256(&input.btc_maker_refund_xonly)
    {
        key_errs.push(
            "omni_preimage_hash equals sha256 of a public key/point; HTLC preimage would be public"
                .into(),
        );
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
        } else if input.btc_csv_blocks > MAX_SWAP_CSV_BLOCKS {
            checks.push(SafetyCheck::fail(
                "taproot_descriptor_and_csv",
                format!("btc_csv_blocks={} exceeds maximum safe horizon {}", input.btc_csv_blocks, MAX_SWAP_CSV_BLOCKS),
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
    } else if input.omni_refund_locktime
        > input.current_btc_height.saturating_add(MAX_OMNI_CLTV_HORIZON_BLOCKS)
    {
        checks.push(SafetyCheck::fail(
            "omni_p2sh_htlc_absolute_cltv",
            format!(
                "omni_refund_locktime {} exceeds max horizon current_height ({}) + {} blocks",
                input.omni_refund_locktime, input.current_btc_height, MAX_OMNI_CLTV_HORIZON_BLOCKS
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

    // 6b. Cross-leg public binding (SWAP-C2): never accept a raw adaptor secret `t`.
    // Bind T and H with public evidence only: swap_id, committed Omni hashlock,
    // adaptor pre-signature against T, and optional cross-curve DLEQ.
    let mut bind_errs: Vec<String> = Vec::new();
    let expected_swap_id = compute_btc_msc_swap_id(input);
    if input.swap_id != expected_swap_id {
        bind_errs.push(
            "swap_id does not match public (T, H, keys, amounts, timelocks) for this swap".into(),
        );
    }
    if let Some(ref lock) = omni_lock {
        if lock.preimage_hash != input.omni_preimage_hash {
            bind_errs.push("Omni P2SH descriptor hashlock != omni_preimage_hash".into());
        }
    } else {
        bind_errs.push("Omni P2SH lock unavailable to bind HTLC hash H".into());
    }
    match (input.adaptor_presig.as_ref(), input.btc_claim_sighash.as_ref(), taproot_desc.as_ref()) {
        (Some(presig), Some(sighash), Some(desc)) => {
            if !bip340_adaptor_preverify_agg_internal(
                &desc.output_xonly,
                input.adaptor_point_t,
                sighash,
                presig,
            ) {
                bind_errs.push(
                    "adaptor pre-signature failed public verification against T and the Taproot output key"
                        .into(),
                );
            }
        }
        (None, _, _) | (_, None, _) => {
            bind_errs.push(
                "missing public adaptor pre-signature or claim sighash bound to T (raw secret t is never accepted)"
                    .into(),
            );
        }
        (_, _, None) => {
            bind_errs.push("Taproot descriptor unavailable to verify adaptor pre-signature".into());
        }
    }
    match (input.adaptor_point_ed, input.cross_curve_dleq.as_ref()) {
        (Some(t_ed), Some(proof)) => {
            let t_secp = input.adaptor_point_t.to_compressed_bytes();
            if !verify_cross_curve_dleq(&t_secp, &t_ed, proof, &input.swap_id) {
                bind_errs.push(
                    "cross-curve DLEQ proof missing, malformed, or bound to a different swap/T"
                        .into(),
                );
            }
        }
        (Some(_), None) => {
            bind_errs.push("adaptor_point_ed supplied without a cross-curve DLEQ proof".into());
        }
        (None, Some(_)) => {
            bind_errs.push("cross-curve DLEQ proof supplied without adaptor_point_ed".into());
        }
        (None, None) => {}
    }
    if bind_errs.is_empty() {
        checks.push(SafetyCheck::pass(
            "cross_leg_secret_binding",
            "public swap_id, committed Omni HTLC hash H, and adaptor pre-signature bind T to this swap; raw secret t is never required",
        ));
    } else {
        checks.push(SafetyCheck::fail(
            "cross_leg_secret_binding",
            format!("CRITICAL: {}", bind_errs.join("; ")),
        ));
    }

    // 6c. T/H correspondence (SWAP-C2). Public T and H cannot prove sha256(t)==H.
    // DLEQ is secp256k1<->Ed25519 only and is never a substitute. Fail closed for
    // every caller and funding order. Preflight never accepts the adaptor secret.
    checks.push(SafetyCheck::fail(
        "cross_leg_th_correspondence",
        "UNSAFE: BTC adaptor point T and Omni SHA-256 hash H cannot be shown to share secret t from public evidence; DLEQ is not a substitute. Fail closed.",
    ));

    // 7. Strict cross-chain timelock ordering margin (SWAP-H2: subtract elapsed BTC funding confs)
    let margin_blocks = if is_mainnet {
        PREFLIGHT_MAINNET_TIMELOCK_MARGIN_BLOCKS
    } else {
        PREFLIGHT_TESTNET_TIMELOCK_MARGIN_BLOCKS
    };
    let btc_csv_remaining = input
        .btc_csv_blocks
        .saturating_sub(input.btc_funding_confirmations);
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
        // `t` is revealed by the Omni claim. BTC must stay unrefundable until that
        // claim deadline plus margin, for both lock orders. Elapsed BTC confirmations
        // shrink `btc_csv_remaining` and can only make this check stricter.
        let ok = btc_csv_remaining >= omni_remaining.saturating_add(margin_blocks)
            && omni_remaining >= min_csv
            && btc_csv_remaining >= min_csv;
        if ok {
            checks.push(SafetyCheck::pass(
                "timelock_ordering_safety_margin",
                format!(
                    "{:?}: btc_csv_remaining={} blocks (csv={} - confs={}), omni_remaining={} blocks (safety margin >= {} blocks)",
                    input.funding_order,
                    btc_csv_remaining,
                    input.btc_csv_blocks,
                    input.btc_funding_confirmations,
                    omni_remaining,
                    margin_blocks
                ),
            ));
        } else {
            checks.push(SafetyCheck::fail(
                "timelock_ordering_safety_margin",
                format!(
                    "unsafe timelock ordering for {:?}: btc_csv_remaining={} blocks (csv={} - confs={}) vs omni_remaining={} blocks (need >= {} blocks separation and >= {} min remaining)",
                    input.funding_order,
                    btc_csv_remaining,
                    input.btc_csv_blocks,
                    input.btc_funding_confirmations,
                    omni_remaining,
                    margin_blocks,
                    min_csv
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

    checks.push(SafetyCheck::fail(
        "btc_adaptor_custody",
        "UNSAFE: BTC-MSC Taproot internal key is P_maker+T. The Omni claimant must know t to claim MSC, and that knowledge lets the BTC maker complete the key path without the CSV delay. The BTC claimant knowing t can take BTC before Omni settlement. Fail closed until the BTC leg is 2-of-2 MuSig2.",
    ));

    let mut receipt = SafetyReceipt::from_parts(
        "btc-msc-atomic-swap",
        format!("BTC {:?} <-> Omni {:?}", input.btc_network, input.omni_network),
        format!("BTC P2TR={btc_addr} | Omni P2SH={omni_p2sh_addr_str}"),
        format!(
            "BTC CSV after {} blocks (~{:.1}h) | Omni CLTV at block {}",
            input.btc_csv_blocks,
            (input.btc_csv_blocks as f64) / 6.0,
            input.omni_refund_locktime
        ),
        checks,
        external_risks,
    );
    receipt.swap_id_hex = Some(hex::encode(&input.swap_id));
    receipt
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
    /// True if deployed escrow runtime bytecode contains EIP-1167 proxy prefix or
    /// `DELEGATECALL`/`CALLCODE`/`SELFDESTRUCT` (upgradeable/mutable proxy trap).
    pub escrow_has_proxy_or_mutable_opcodes: bool,
    /// True if the ERC-20 stablecoin contract reports `paused() == true`.
    pub token_paused: bool,
    /// True if `evm_depositor` is blacklisted (`isBlackListed` / `isBlacklisted`).
    pub depositor_blacklisted: bool,
    /// True if `evm_recipient` is blacklisted (`isBlackListed` / `isBlacklisted`).
    pub recipient_blacklisted: bool,
    /// True if the escrow contract itself is blacklisted (`isBlackListed` / `isBlacklisted`).
    pub escrow_blacklisted: bool,
    /// Optional on-chain ERC-20 `decimals()` reading (verified against pinned decimals when present).
    pub observed_token_decimals: Option<u8>,
    /// Optional on-chain ERC-20 `balanceOf(escrow)` reading (verified `>= evm_amount_atomic` when present).
    pub observed_escrow_token_balance: Option<u128>,
}

impl ObservedEvmEscrowState {
    /// Construct a clean non-proxy, non-paused, non-blacklisted snapshot for offline verification/tests.
    pub fn clean_immutable(
        chain_id: u64,
        finalized_block_number: u64,
        finalized_block_timestamp: u64,
        stage: EvmSwapStage,
        escrow_runtime_code_hash: [u8; 32],
        escrow_code_non_empty: bool,
    ) -> Self {
        Self {
            chain_id,
            finalized_block_number,
            finalized_block_timestamp,
            stage,
            escrow_runtime_code_hash,
            escrow_code_non_empty,
            escrow_has_proxy_or_mutable_opcodes: false,
            token_paused: false,
            depositor_blacklisted: false,
            recipient_blacklisted: false,
            escrow_blacklisted: false,
            observed_token_decimals: None,
            observed_escrow_token_balance: None,
        }
    }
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
    /// Compressed secp256k1 pubkey of the BTC locker (Bob) for BIP-327 2-of-2 MuSig2 KeyAgg.
    pub btc_locker_pubkey: [u8; 33],
    /// Compressed secp256k1 pubkey of the EVM depositor (Alice) for BIP-327 2-of-2 MuSig2 KeyAgg.
    pub evm_depositor_btc_pubkey: [u8; 33],
    pub btc_locker_refund_xonly: [u8; 32],
    pub btc_refund_dest_address: String,
    /// Optional presented BTC P2TR address; when set, MUST match the BIP-327 MuSig2 derived descriptor.
    pub expected_btc_p2tr_address: Option<String>,
    pub adaptor_point_t: AffinePoint,
    pub evm_refund_point_r: AffinePoint,
    pub t0_unix: u64,
    pub t1_unix: u64,
    pub escrow_nonce: u64,
    /// Optional pinned `keccak256(runtime_bytecode)` for immutable `MastercoinXmrEvmSwap.sol`.
    pub expected_escrow_code_hash: Option<[u8; 32]>,
    /// Observed EVM state when verifying an already-locked escrow before funding BTC.
    pub observed_evm_state: Option<ObservedEvmEscrowState>,
}

/// Fetch [`ObservedEvmEscrowState`] live from an Arbitrum/Base/Ethereum JSON-RPC endpoint
/// (supports SOCKS5/Tor), including immutable bytecode proxy scan, stage, and optional
/// ERC-20 freeze/blacklist/pause/decimals/balance checks when `asset != [0; 20]`.
#[allow(clippy::too_many_arguments)]
pub fn fetch_live_evm_escrow_state_for_swap(
    rpc_url: &str,
    socks5_proxy: Option<&str>,
    evm_chain_id: u64,
    escrow: &[u8; 20],
    asset: &[u8; 20],
    depositor: &[u8; 20],
    recipient: &[u8; 20],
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

    let code_bytes = rpc.eth_get_code(escrow, tag)?;
    let code_hash = keccak256(&code_bytes);
    let escrow_has_proxy_or_mutable_opcodes =
        !code_bytes.is_empty() && detect_proxy_or_mutable_opcodes(&code_bytes).is_err();

    let stage_raw = rpc.eth_call(escrow, &abi_encode_swaps_query(swap_id), tag)?;
    let stage = EvmSwapStage::from_abi_word(&stage_raw)?;

    let mut token_paused = false;
    let mut depositor_blacklisted = false;
    let mut recipient_blacklisted = false;
    let mut escrow_blacklisted = false;
    let mut observed_token_decimals = None;
    let mut observed_escrow_token_balance = None;

    if *asset != [0u8; 20] {
        let mut adapter = EvmAdapter::new(evm_chain_id, rpc_url.to_string(), *escrow)?;
        if let Some(px) = socks5_proxy {
            adapter = adapter.with_socks5_proxy(px.to_string());
        }
        match adapter.check_token_freeze_and_pause(asset, depositor, recipient, escrow, tag) {
            Ok(health) => {
                observed_token_decimals = health.decimals;
            }
            Err(SwapError::InvalidState(msg)) => {
                if msg.contains("PAUSED") {
                    token_paused = true;
                } else if msg.contains("depositor") {
                    depositor_blacklisted = true;
                } else if msg.contains("recipient") {
                    recipient_blacklisted = true;
                } else if msg.contains("escrow") {
                    escrow_blacklisted = true;
                } else {
                    return Err(SwapError::InvalidState(msg));
                }
            }
            Err(SwapError::InvalidProof(msg)) if msg.contains("decimals()") => {
                // Capture actual decimals so preflight emits a clean FAIL invariant rather than transport error.
                if let Ok(raw) = rpc.eth_call(
                    asset,
                    &crate::adapter::evm_rpc::abi_encode_erc20_decimals(),
                    tag,
                ) {
                    if let Ok(d) = crate::adapter::evm_rpc::decode_abi_u64(&raw) {
                        observed_token_decimals = Some(d.min(u8::MAX as u64) as u8);
                    }
                }
            }
            Err(e) => return Err(e),
        }
        if let Ok(bal) = adapter.query_erc20_balance_at(asset, escrow, tag) {
            observed_escrow_token_balance = Some(bal);
        }
    }

    Ok(ObservedEvmEscrowState {
        chain_id: observed_chain_id,
        finalized_block_number: blk.number,
        finalized_block_timestamp: blk.timestamp,
        stage,
        escrow_runtime_code_hash: code_hash,
        escrow_code_non_empty: !code_bytes.is_empty(),
        escrow_has_proxy_or_mutable_opcodes,
        token_paused,
        depositor_blacklisted,
        recipient_blacklisted,
        escrow_blacklisted,
        observed_token_decimals,
        observed_escrow_token_balance,
    })
}

/// Fetch [`ObservedEvmEscrowState`] live from an Arbitrum/EVM JSON-RPC endpoint (supports SOCKS5/Tor).
pub fn fetch_live_evm_escrow_state(
    rpc_url: &str,
    socks5_proxy: Option<&str>,
    evm_chain_id: u64,
    escrow: &[u8; 20],
    swap_id: &[u8; 32],
) -> Result<ObservedEvmEscrowState, SwapError> {
    fetch_live_evm_escrow_state_for_swap(
        rpc_url,
        socks5_proxy,
        evm_chain_id,
        escrow,
        &[0u8; 20],
        &[0u8; 20],
        &[0u8; 20],
        swap_id,
    )
}

fn canonical_asset_label(chain_id: u64, asset: &[u8; 20]) -> Option<&'static str> {
    if *asset == [0u8; 20] {
        return Some("Native ETH");
    }
    canonical_evm_asset(chain_id, asset).map(|a| a.label)
}

/// Run all pre-flight safety checks for a **BTC Taproot <-> Arbitrum One USDT / EVM** swap.
///
/// Production entry: samples this node's own `SystemTime`; no caller
/// clock can be supplied, so an RPC-copied timestamp cannot stand in
/// for local time. Fails closed when the local clock is unavailable
/// or implausible.
pub fn verify_btc_usdt_arb_preflight(input: &BtcUsdtArbPreflightInput) -> SafetyReceipt {
    match system_local_now_unix() {
        Ok(local_now_unix) => verify_btc_usdt_arb_preflight_with_local_clock(input, local_now_unix),
        Err(e) => SafetyReceipt::from_parts(
            "btc-usdt-arbitrum-atomic-swap",
            format!("BTC {:?} <-> chain_id={}", input.btc_network, input.evm_chain_id),
            format!("EVM escrow 0x{}", hex::encode(&input.escrow)),
            "local wall-clock unavailable; refusing to judge EVM timelocks".into(),
            vec![SafetyCheck::fail("local_clock_plausible", e.to_string())],
            Vec::new(),
        ),
    }
}

/// Test-only seam: same as [`verify_btc_usdt_arb_preflight`] but with
/// an injected local clock. Exists only under the non-default
/// `test-clock` feature, which production builds never enable; the
/// injected value must still be a plausible unix-seconds reading and
/// all freshness rules still apply.
#[cfg(feature = "test-clock")]
pub fn verify_btc_usdt_arb_preflight_at_time(
    input: &BtcUsdtArbPreflightInput,
    local_now_unix: u64,
) -> SafetyReceipt {
    verify_btc_usdt_arb_preflight_with_local_clock(input, local_now_unix)
}

/// Crate-internal implementation threading a single sampled local
/// clock snapshot from internal production callers.
pub(crate) fn verify_btc_usdt_arb_preflight_with_local_clock(
    input: &BtcUsdtArbPreflightInput,
    local_now_unix: u64,
) -> SafetyReceipt {
    let mut checks = Vec::new();
    let now_unix = local_now_unix;
    match validate_local_now_unix(local_now_unix) {
        Ok(validated) => checks.push(SafetyCheck::pass(
            "local_clock_plausible",
            format!("local wall-clock {validated} is a plausible unix-seconds reading"),
        )),
        Err(e) => checks.push(SafetyCheck::fail("local_clock_plausible", e.to_string())),
    }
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

    // 4. Keys, secp256k1 commitments & BIP-327 MuSig2 KeyAgg anti-rogue-key guard (SWAP-C1)
    let mut crypto_errs: Vec<String> = Vec::new();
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
    let agg_x_ok = match musig2_key_agg(input.btc_locker_pubkey, input.evm_depositor_btc_pubkey) {
        Ok(key_agg) => {
            let bob_x: [u8; 32] = key_agg.bob_pubkey[1..33].try_into().unwrap();
            let alice_x: [u8; 32] = key_agg.alice_pubkey[1..33].try_into().unwrap();
            if t_xonly == bob_x
                || t_xonly == alice_x
                || t_xonly == key_agg.agg_internal_xonly
            {
                crypto_errs.push(
                    "adaptor_point_t collides with bob_pubkey, alice_pubkey, or MuSig2 agg_internal_xonly"
                        .into(),
                );
                None
            } else if input.btc_locker_refund_xonly == bob_x
                || input.btc_locker_refund_xonly == alice_x
                || input.btc_locker_refund_xonly == t_xonly
                || input.btc_locker_refund_xonly == key_agg.agg_internal_xonly
            {
                crypto_errs.push(
                    "btc_locker_refund_xonly must differ from alice_x, bob_x, adaptor T, and MuSig2 aggregate"
                        .into(),
                );
                None
            } else {
                Some(key_agg.agg_internal_xonly)
            }
        }
        Err(e) => {
            crypto_errs.push(format!("BIP-327 MuSig2 KeyAgg failed: {e}"));
            None
        }
    };
    if crypto_errs.is_empty() {
        checks.push(SafetyCheck::pass(
            "commitments_and_rogue_key_guard",
            format!(
                "distinct claim/refund secp256k1 commitments verified; BIP-327 MuSig2 P2TR internal key {}.. non-degenerate",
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
    let remaining_now = input.t1_unix.saturating_sub(now_unix);
    let mut tl_errs = Vec::new();
    if input.csv_btc_blocks < min_csv {
        tl_errs.push(format!("csv_btc_blocks={} < min {}", input.csv_btc_blocks, min_csv));
    }
    if input.csv_btc_blocks > MAX_SWAP_CSV_BLOCKS {
        tl_errs.push(format!(
            "csv_btc_blocks={} exceeds max safe horizon {}",
            input.csv_btc_blocks, MAX_SWAP_CSV_BLOCKS
        ));
    }
    if input.t1_unix > now_unix.saturating_add(MAX_SWAP_TIMELOCK_HORIZON_SECS) {
        tl_errs.push(format!(
            "t1_unix={} exceeds max safe horizon now+{}s",
            input.t1_unix, MAX_SWAP_TIMELOCK_HORIZON_SECS
        ));
    }
    // Subtraction form (not `t1 < t0.saturating_add(delta)`), so a
    // zero-length window at `t0 == t1 == u64::MAX` is still refused.
    if input.t1_unix < input.t0_unix || input.t1_unix - input.t0_unix < 300 {
        tl_errs.push("t1_unix < t0_unix + 300s".into());
    }
    if evm_is_mainnet
        && (input.t1_unix < input.t0_unix
            || input.t1_unix - input.t0_unix < MAINNET_CLAIM_WINDOW_SECS)
    {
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

        // 6b. Deployed escrow bytecode check (non-empty + non-proxy + pinned hash)
        if !obs.escrow_code_non_empty {
            checks.push(SafetyCheck::fail(
                "immutable_escrow_bytecode_pin",
                format!("escrow 0x{} has empty runtime bytecode (EOA / undeployed)", hex::encode(&input.escrow)),
            ));
        } else if obs.escrow_has_proxy_or_mutable_opcodes {
            checks.push(SafetyCheck::fail(
                "immutable_escrow_bytecode_pin",
                format!(
                    "CRITICAL: escrow 0x{} contains upgradeable proxy or mutable opcodes (EIP-1167/DELEGATECALL/CALLCODE/SELFDESTRUCT); refusing proxy escrow fail-closed",
                    hex::encode(&input.escrow)
                ),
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
                    format!("on-chain immutable escrow runtime bytecode hash matches pinned 0x{}", hex::encode(&expected_hash[..8])),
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

        // 6b2. Stablecoin blacklist / pause / decimals / escrow balanceOf checks
        if input.evm_asset != [0u8; 20] {
            let mut token_errs = Vec::new();
            if obs.token_paused {
                token_errs.push("ERC-20 token contract is PAUSED".into());
            }
            if obs.depositor_blacklisted {
                token_errs.push("evm_depositor is BLACKLISTED/frozen on token contract".into());
            }
            if obs.recipient_blacklisted {
                token_errs.push("evm_recipient is BLACKLISTED/frozen on token contract".into());
            }
            if obs.escrow_blacklisted {
                token_errs.push("escrow contract is BLACKLISTED/frozen on token contract".into());
            }
            if let (Some(pinned), Some(obs_dec)) = (
                canonical_evm_asset(input.evm_chain_id, &input.evm_asset),
                obs.observed_token_decimals,
            ) {
                if obs_dec != pinned.decimals {
                    token_errs.push(format!(
                        "on-chain decimals()={obs_dec} != pinned {} decimals={}",
                        pinned.symbol, pinned.decimals
                    ));
                }
            }
            if let Some(escrow_bal) = obs.observed_escrow_token_balance {
                if escrow_bal < input.evm_amount_atomic {
                    token_errs.push(format!(
                        "escrow balanceOf ({escrow_bal}) < swap amount ({}) — fee-on-transfer or rebasing short deposit",
                        input.evm_amount_atomic
                    ));
                }
            }
            if token_errs.is_empty() {
                checks.push(SafetyCheck::pass(
                    "stablecoin_blacklist_pause_and_balance",
                    "ERC-20 token not paused; depositor, recipient, and escrow not blacklisted; pinned decimals and escrow balance verified",
                ));
            } else {
                checks.push(SafetyCheck::fail(
                    "stablecoin_blacklist_pause_and_balance",
                    token_errs.join("; "),
                ));
            }
        }

        // 6b3. L2 sequencer freshness: one shared rule (lag <= 1800s,
        // lead <= 300s) via the same helper the funding paths use.
        match ensure_finalized_timestamp_fresh(obs.finalized_block_timestamp, now_unix) {
            Ok(()) => {
                let stall_age = now_unix.saturating_sub(obs.finalized_block_timestamp);
                checks.push(SafetyCheck::pass(
                    "l2_sequencer_freshness",
                    format!(
                        "finalized block timestamp {} is fresh relative to local wall-clock {} (lag {stall_age}s <= {}s, lead <= {}s)",
                        obs.finalized_block_timestamp,
                        now_unix,
                        MAX_EVM_SEQUENCER_STALL_SECS,
                        MAX_EVM_RPC_TIMESTAMP_AHEAD_SECS
                    ),
                ));
            }
            Err(e) => checks.push(SafetyCheck::fail("l2_sequencer_freshness", e.to_string())),
        }

        // 6c. Early-abort closure: Pending needs BOTH finalized_ts >= t0
        // and local_now >= t0, so a future-dated RPC ts cannot close it.
        let irrevocable = match obs.stage {
            EvmSwapStage::Ready => true,
            EvmSwapStage::Pending => {
                obs.finalized_block_timestamp >= input.t0_unix && now_unix >= input.t0_unix
            }
            _ => false,
        };
        let effective_now = now_unix.max(obs.finalized_block_timestamp);
        let remaining_at_finalized = input.t1_unix.saturating_sub(effective_now);
        if !irrevocable {
            checks.push(SafetyCheck::fail(
                "early_abort_pending_closure",
                format!(
                    "CRITICAL: EVM escrow stage={:?} at finalized_ts={} with local_now={now_unix} vs t0={} allows depositor early-abort refund! Require Stage::Ready or (finalized_ts >= t0 and local_now >= t0) before funding BTC",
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
        if let Some(ref exp) = input.expected_btc_p2tr_address {
            if exp.trim() != desc.address {
                if let Some(bip327_x) = bip327_a_second_one_agg_xonly(
                    input.btc_locker_pubkey,
                    input.evm_depositor_btc_pubkey,
                ) {
                    if bip327_x != ax {
                        if let Ok(bip327_desc) = TaprootLockDescriptor::derive(
                            input.btc_network,
                            bip327_x,
                            input.btc_locker_refund_xonly,
                            input.csv_btc_blocks,
                        ) {
                            if exp.trim() == bip327_desc.address {
                                return Err(format!(
                                    "presented BTC P2TR '{}' uses BIP-327 a_second=1 KeyAgg encoding, incompatible with this swap engine's MuSig2 wire format '{}'",
                                    exp.trim(),
                                    desc.address
                                ));
                            }
                        }
                    }
                }
                return Err(format!(
                    "presented BTC P2TR address '{}' != MuSig2 derived '{}'",
                    exp.trim(),
                    desc.address
                ));
            }
        }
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
            agg_internal_claim: false,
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

    SafetyReceipt::from_parts(
        "shielded-btc-vault-deposit",
        "Bitcoin L1 P2WSH Segregated Vault (#306)".into(),
        spk_hex,
        exit_summary,
        checks,
        external_risks,
    )
}
