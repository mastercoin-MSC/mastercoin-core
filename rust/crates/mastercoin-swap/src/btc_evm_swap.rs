//! Direct 1-Hop **Bitcoin Taproot (`BTC`) <-> Arbitrum / EVM (`USDT`, `USDC`, `ETH`)**
//! trustless atomic swap engine (`btc_evm_swap`).
//!
//! Because BOTH Bitcoin BIP-340 Taproot adaptor signatures and `MastercoinXmrEvmSwap.sol`
//! (`ecrecover(0, 27, GX, mulmod(t, GX, N)) == ethAddr(t * G)`) operate on the exact same
//! **`secp256k1`** curve, a direct 1-hop `BTC <-> Arbitrum USDT` swap requires **zero
//! cross-curve DLEQ proof**, **zero custodians**, **zero bridge multisig**, and **zero
//! protocol fees** (~3,000 gas on Arbitrum):
//!
//! ## Mempool-Safe BIP-327 2-of-2 MuSig2 Taproot Key-Path Adaptor Construction
//!
//! The Bitcoin Taproot internal key is a **2-of-2 BIP-327 MuSig2 aggregate**
//! `P_agg = a_bob * P_bob + a_alice * P_alice` of two **independent** secp256k1 keys
//! (`P_bob` held by Bob, `P_alice` held by Alice — `sk_alice` is NEVER revealed!), completely
//! decoupled from the Arbitrum adaptor secret `t` (`T = t * G_secp`,
//! `claimCommitment = ethAddr(T)`):
//!
//! 1. **EVM Depositor (Alice — Arbitrum USDT -> BTC)** generates independent BTC Taproot key
//!    `d_alice` (`P_alice`), Arbitrum claim secret `t` (`claimCommitment = ethAddr(t*G)`),
//!    and refund secret `r` (`refundCommitment = ethAddr(r*G)`), verifies the pinned escrow
//!    bytecode, approves USDT (USDT-safe zero-reset), locks USDT into `MastercoinXmrEvmSwap.sol`,
//!    and calls `setReady(swap)` so early-abort refund is permanently closed.
//! 2. **BTC Locker (Bob — BTC -> Arbitrum USDT)** verifies Alice's Arbitrum USDT lock at the
//!    `safe` finality tag (`Stage.Ready` or `finalized_ts >= t0`), verifies pinned escrow
//!    bytecode and `>= csv_btc + 26h` Arbitrum L1 force-inclusion margin, and locks BTC into
//!    the Taproot P2TR address `tweak(MuSig2(P_bob, P_alice), csv_refund_leaf)`.
//! 3. **2-Round MuSig2 Adaptor Handshake (for Alice's claim tx `m_alice`):**
//!    - Alice and Bob exchange 2-nonce BIP-327 public nonces `(R1, R2)` and derive
//!      `R_pub = R1_agg + b * R2_agg` and `R_eff = R_pub + T`.
//!    - Alice signs her partial Schnorr share `s_alice` bound strictly to `m_alice` (paying
//!      Alice's destination) without revealing `d_alice`.
//!    - Bob verifies `s_alice`, adds his partial share `s_bob`, and returns the combined
//!      `Bip340AdaptorPreSig { r_compressed: R_pub, s_hat: s_bob + s_alice, negated_t }`.
//! 4. **Atomic Settlement (Zero Mempool RBF Theft):**
//!    - Alice queries **live `btc_rpc.get_tx_out(...)`** to verify the funding UTXO exists,
//!      matches `scriptPubKey`, has `value_sats >= funding_amount_sats`, meets the 6-conf
//!      mainnet floor, and satisfies `live_confs + safety_blocks < csv_btc_blocks`.
//!    - Alice verifies `bip340_adaptor_preverify`, completes `sig = (R_eff.x, s_hat ± t)`,
//!      and broadcasts her 64-byte Taproot key-path claim.
//!    - **Even if Bob observes `sig` in the mempool and extracts `t` before confirmation,
//!      Bob still does NOT know `d_alice` and CANNOT sign any conflicting RBF double-spend!**
//! 5. **EVM Claim:** Bob waits for `>= 6` Bitcoin confirmations (F3 reorg floor), extracts `t`
//!    via `bip340_adaptor_extract`, verifies `ethAddr(t*G) == claimCommitment`, and calls
//!    `MastercoinXmrEvmSwap.claim(swap, t)` on Arbitrum (~3k gas).
//! 6. **Abort / Refund:** If Alice never claims BTC, Bob reclaims BTC via BIP-68 CSV after
//!    `csv_btc_blocks` (~12h) and Alice reclaims Arbitrum USDT via `refund(swap, r)` after `t1`
//!    (~38h). Neither party can steal or strand funds.

use std::thread;
use std::time::{Duration, Instant};

use mastercoin_wire::hex;
use mastercoin_wire::tx::Transaction;

use crate::adapter::evm::{
    canonical_evm_asset, chain_by_id, commitment_from_secp_point,
    ensure_finalized_timestamp_fresh, system_local_now_unix, validate_local_now_unix,
    EvmAdapter, EvmChain, EvmLockHandle, EvmLockParams, MAINNET_CLAIM_WINDOW_SECS,
    TESTNET_CLAIM_WINDOW_SECS, T0_OFFSET_SECS,
};
use crate::adapter::evm_rpc::{compute_evm_swap_id, EvmSwapTuple};
use crate::adapter::{CounterpartyJournalEnvelope, CounterpartySettlementAdapter};
use crate::btc_rpc::BitcoinRpcClient;
use crate::journal::zeroize_slice;
use crate::live::{
    broadcast_taproot_claim, effective_btc_sweep_min_confs, execute_csv_refund, fund_taproot_lock,
    BroadcastTxResult, BtcFundingInfo, ZeroizingSecret,
};
use crate::monero_leg::MoneroNetwork;
use crate::safety_receipt::{
    fetch_live_evm_escrow_state_for_swap, verify_btc_usdt_arb_preflight_with_local_clock,
    BtcUsdtArbPreflightInput, SafetyReceipt,
};
use crate::secp340::{
    bip340_adaptor_extract, bip340_adaptor_preverify, bip340_verify, mul_g_ct, point_add,
    tagged_hash, taproot_tweak_pubkey, AffinePoint, Bip340AdaptorPreSig, Scalar,
};
use crate::swap_leg::SwapError;
use crate::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork};
use mastercoin_wire::address::{Address as WireAddress, AddressKind, Network as WireNetwork};

/// Default Bitcoin CSV refund timelock for mainnet `BTC <-> Arbitrum USDT` swaps (~12 hours).
pub const DEFAULT_BTC_EVM_CSV_BLOCKS: u32 = 72;
/// Minimum allowed Bitcoin CSV refund timelock on mainnet (~4 hours).
pub const MAINNET_MIN_BTC_CSV_BLOCKS: u32 = 24;
/// Minimum allowed Bitcoin CSV refund timelock on testnet/signet/regtest.
pub const TESTNET_MIN_BTC_CSV_BLOCKS: u32 = 6;
/// Blocks before CSV expiry at which Alice MUST refuse to broadcast her BTC claim
/// to prevent the mempool-reveal + CSV-refund double-theft race (~2 hours on mainnet).
pub const DEFAULT_BTC_CLAIM_SAFETY_BLOCKS: u32 = 12;
/// Minimum post-BTC-CSV claim margin on EVM mainnet (26 hours = 93,600s), strictly
/// exceeding Arbitrum One's 24-hour (86,400s) L1 delayed-inbox force-inclusion delay
/// plus Bitcoin's 6-block confirmation / reorg buffer so a censoring L2 sequencer cannot
/// stall Bob past `t1` after Alice claims BTC near CSV expiry.
pub const MAINNET_POST_BTC_EVM_MARGIN_SECS: u64 = 93_600;
/// Minimum post-BTC-CSV claim margin on testnets (10 minutes).
pub const TESTNET_POST_BTC_EVM_MARGIN_SECS: u64 = 600;
/// Nominal Bitcoin block time in seconds used for conservative CSV duration bounds.
pub const BTC_BLOCK_SECS: u64 = 600;
/// Minimum lead (seconds) before `t0` required when broadcasting the EVM
/// `lock()`: funding at or after `t0` (or too close to it for the lock to
/// finalize first) would place Alice's asset into an escrow whose
/// early-abort refund window is already closed, on terms Bob may never
/// be able to fund against.
pub const MIN_BTC_EVM_LOCK_T0_LEAD_SECS: u64 = 300;

// ---------------------------------------------------------------------------
// BIP-327 2-of-2 MuSig2 Taproot Key Aggregation & 2-Nonce Adaptor Primitives
// ---------------------------------------------------------------------------

fn parse_compressed_secp_point(bytes: &[u8; 33], role: &str) -> Result<AffinePoint, SwapError> {
    let prefix = bytes[0];
    if prefix != 0x02 && prefix != 0x03 {
        return Err(SwapError::InvalidProof(format!(
            "{role} must be a 33-byte compressed secp256k1 pubkey (0x02/0x03), got 0x{prefix:02x}"
        )));
    }
    let x: [u8; 32] = bytes[1..33].try_into().unwrap();
    let even_pt = AffinePoint::lift_x(&x)
        .ok_or_else(|| SwapError::InvalidProof(format!("{role} is not a valid secp256k1 curve point")))?;
    let pt = if prefix == 0x03 { even_pt.neg() } else { even_pt };
    if !pt.is_on_curve() || pt.infinity {
        return Err(SwapError::InvalidProof(format!("{role} is off-curve or infinity")));
    }
    Ok(pt)
}

/// Scalar multiplication `k * P` for public curve points (double-and-add over `point_add`).
fn point_mul_public(k: Scalar, p: AffinePoint) -> AffinePoint {
    if k.is_zero() || p.infinity {
        return AffinePoint::INFINITY;
    }
    let bytes = k.to_be_bytes();
    let mut acc = AffinePoint::INFINITY;
    for byte in bytes {
        for bit in (0..8).rev() {
            acc = point_add(acc, acc);
            if ((byte >> bit) & 1) == 1 {
                acc = point_add(acc, p);
            }
        }
    }
    acc
}

/// Deterministic BIP-327 2-of-2 MuSig2 key aggregation context for `(P_bob, P_alice)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Musig2KeyAggContext {
    pub bob_pubkey: [u8; 33],
    pub alice_pubkey: [u8; 33],
    pub a_bob: Scalar,
    pub a_alice: Scalar,
    pub agg_internal_xonly: [u8; 32],
    /// True iff raw `a_bob * P_bob + a_alice * P_alice` had odd y (negated for BIP-341 even-y internal key).
    pub agg_internal_negated: bool,
}

/// Compute BIP-327 2-of-2 MuSig2 `KeyAgg` over Bob's and Alice's independent secp256k1 pubkeys.
/// Rejects off-curve keys, identical keys (`pk_bob == pk_alice` or `x(P_bob) == x(P_alice)`),
/// and any degenerate infinity sum.
pub fn musig2_key_agg(
    bob_pubkey: [u8; 33],
    alice_pubkey: [u8; 33],
) -> Result<Musig2KeyAggContext, SwapError> {
    let p_bob = parse_compressed_secp_point(&bob_pubkey, "btc_locker_internal_pubkey")?;
    let p_alice = parse_compressed_secp_point(&alice_pubkey, "btc_taker_claim_pubkey")?;
    if bob_pubkey == alice_pubkey || p_bob.x_only_bytes() == p_alice.x_only_bytes() {
        return Err(SwapError::Crypto(
            "MuSig2 2-of-2 pubkeys (Bob and Alice) must be distinct and non-negated".into(),
        ));
    }
    let (k0, k1) = if bob_pubkey < alice_pubkey {
        (&bob_pubkey, &alice_pubkey)
    } else {
        (&alice_pubkey, &bob_pubkey)
    };
    let l_hash = tagged_hash(b"KeyAgg list", &[k0, k1]);
    let a_bob = Scalar::from_be_bytes_mod_n(&tagged_hash(
        b"KeyAgg coefficient",
        &[&l_hash, &bob_pubkey],
    ));
    let a_alice = Scalar::from_be_bytes_mod_n(&tagged_hash(
        b"KeyAgg coefficient",
        &[&l_hash, &alice_pubkey],
    ));
    if a_bob.is_zero() || a_alice.is_zero() {
        return Err(SwapError::Crypto("zero MuSig2 KeyAgg coefficient".into()));
    }
    let p_agg = point_add(point_mul_public(a_bob, p_bob), point_mul_public(a_alice, p_alice));
    if p_agg.infinity || !p_agg.is_on_curve() {
        return Err(SwapError::Crypto("degenerate MuSig2 aggregate key".into()));
    }
    let agg_x = p_agg.x_only_bytes();
    if agg_x == p_bob.x_only_bytes() || agg_x == p_alice.x_only_bytes() {
        return Err(SwapError::Crypto(
            "MuSig2 aggregate key collapsed to a single-party key".into(),
        ));
    }
    Ok(Musig2KeyAggContext {
        bob_pubkey,
        alice_pubkey,
        a_bob,
        a_alice,
        agg_internal_xonly: agg_x,
        agg_internal_negated: p_agg.is_odd_y(),
    })
}

/// Public 2-nonce commitment exchanged in Round 1 of BIP-327 MuSig2 signing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Musig2PubNonce {
    pub r1: [u8; 33],
    pub r2: [u8; 33],
}

/// Secret 2-nonce pair held privately by a signer during a single MuSig2 session (zeroized on Drop).
pub struct Musig2SecNonce {
    k1: Scalar,
    k2: Scalar,
    pub public: Musig2PubNonce,
}

impl Drop for Musig2SecNonce {
    fn drop(&mut self) {
        self.k1.zeroize();
        self.k2.zeroize();
    }
}

/// Generate a fresh BIP-327 2-nonce pair `(Musig2SecNonce, Musig2PubNonce)` bound to
/// `(signer_sk, output_xonly, msg, adaptor_point_t, nonce_seed)`.
pub fn musig2_generate_nonce(
    signer_sk: Scalar,
    output_xonly: &[u8; 32],
    msg: &[u8; 32],
    adaptor_point_t: AffinePoint,
    nonce_seed: &[u8; 32],
) -> Result<Musig2SecNonce, SwapError> {
    if signer_sk.is_zero() || !adaptor_point_t.is_on_curve() || adaptor_point_t.infinity {
        return Err(SwapError::Crypto(
            "invalid signer secret or adaptor point for MuSig2 nonce".into(),
        ));
    }
    let mut sk_bytes = signer_sk.to_be_bytes();
    let t_bytes = adaptor_point_t.to_compressed_bytes();
    let k1_h = tagged_hash(
        b"MuSig/nonce/1",
        &[nonce_seed, &sk_bytes, output_xonly, msg, &t_bytes],
    );
    let k2_h = tagged_hash(
        b"MuSig/nonce/2",
        &[nonce_seed, &sk_bytes, output_xonly, msg, &t_bytes],
    );
    zeroize_slice(&mut sk_bytes);
    let k1 = Scalar::from_be_bytes_mod_n(&k1_h);
    let k2 = Scalar::from_be_bytes_mod_n(&k2_h);
    if k1.is_zero() || k2.is_zero() {
        return Err(SwapError::Crypto("degenerate zero MuSig2 nonce".into()));
    }
    let public = Musig2PubNonce {
        r1: mul_g_ct(k1).to_compressed_bytes(),
        r2: mul_g_ct(k2).to_compressed_bytes(),
    };
    Ok(Musig2SecNonce { k1, k2, public })
}

struct Musig2SessionParams {
    b: Scalar,
    e: Scalar,
    r_pub: AffinePoint,
    negated_t: bool,
    tweak: Scalar,
    q_odd: bool,
    g_agg_neg: bool,
}

fn musig2_session_params(
    key_agg: &Musig2KeyAggContext,
    merkle_root: &[u8; 32],
    claim_sighash: &[u8; 32],
    adaptor_point_t: AffinePoint,
    bob_pub_nonce: Musig2PubNonce,
    alice_pub_nonce: Musig2PubNonce,
) -> Result<Musig2SessionParams, SwapError> {
    if !adaptor_point_t.is_on_curve() || adaptor_point_t.infinity {
        return Err(SwapError::InvalidProof("invalid adaptor point T".into()));
    }
    let (q_pt, tweak, q_odd) = taproot_tweak_pubkey(&key_agg.agg_internal_xonly, Some(merkle_root))
        .map_err(SwapError::Crypto)?;
    let q_x = q_pt.x_only_bytes();

    let r1_bob = parse_compressed_secp_point(&bob_pub_nonce.r1, "bob_pub_nonce.r1")?;
    let r2_bob = parse_compressed_secp_point(&bob_pub_nonce.r2, "bob_pub_nonce.r2")?;
    let r1_alice = parse_compressed_secp_point(&alice_pub_nonce.r1, "alice_pub_nonce.r1")?;
    let r2_alice = parse_compressed_secp_point(&alice_pub_nonce.r2, "alice_pub_nonce.r2")?;

    let r1_agg = point_add(r1_bob, r1_alice);
    let r2_agg = point_add(r2_bob, r2_alice);
    if r1_agg.infinity || r2_agg.infinity {
        return Err(SwapError::Crypto("degenerate aggregate MuSig2 nonce".into()));
    }
    let b = Scalar::from_be_bytes_mod_n(&tagged_hash(
        b"MuSig/noncecoef",
        &[
            &r1_agg.to_compressed_bytes(),
            &r2_agg.to_compressed_bytes(),
            &q_x,
            claim_sighash,
            &adaptor_point_t.to_compressed_bytes(),
        ],
    ));
    let r_pub = point_add(r1_agg, point_mul_public(b, r2_agg));
    if r_pub.infinity || !r_pub.is_on_curve() {
        return Err(SwapError::Crypto("aggregate MuSig2 R_pub is infinity".into()));
    }
    let r_eff = point_add(r_pub, adaptor_point_t);
    if r_eff.infinity || !r_eff.is_on_curve() {
        return Err(SwapError::Crypto("R_pub + T is infinity".into()));
    }
    let negated_t = r_eff.is_odd_y();
    let e = Scalar::from_be_bytes_mod_n(&tagged_hash(
        b"BIP0340/challenge",
        &[&r_eff.x_only_bytes(), &q_x, claim_sighash],
    ));
    Ok(Musig2SessionParams {
        b,
        e,
        r_pub,
        negated_t,
        tweak,
        q_odd,
        g_agg_neg: key_agg.agg_internal_negated ^ q_odd,
    })
}

/// Validated terms for a direct 1-hop `BTC Taproot <-> Arbitrum / EVM` atomic swap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcEvmSwapTerms {
    pub btc_network: TaprootNetwork,
    pub evm_chain_id: u64,
    pub escrow: [u8; 20],
    /// `[0; 20]` for native ETH, or ERC-20 address (e.g., `ARBITRUM_ONE_USDT`).
    pub evm_asset: [u8; 20],
    pub btc_amount_sats: u64,
    pub evm_amount_atomic: u128,
    pub csv_btc_blocks: u32,
    pub evm_depositor: [u8; 20],
    pub evm_recipient: [u8; 20],
    /// Bob's 33-byte compressed secp256k1 pubkey for the 2-of-2 MuSig2 Taproot key path.
    pub btc_locker_internal_pubkey: [u8; 33],
    /// Alice's independent 33-byte compressed secp256k1 pubkey for the 2-of-2 MuSig2 Taproot key
    /// path (`sk_alice` is NEVER revealed, eliminating mempool RBF key-path double-spend theft).
    pub btc_taker_claim_pubkey: [u8; 33],
    /// Bob's x-only pubkey for the unilateral BIP-68 CSV Tapscript refund leaf.
    pub btc_locker_refund_xonly: [u8; 32],
    pub t0_unix: u64,
    pub t1_unix: u64,
    pub quote_nonce: [u8; 32],
}

/// Deterministic paired lock bundle derived from [`BtcEvmSwapTerms`] + `(T, R_evm)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcEvmLockBundle {
    pub taproot_descriptor: TaprootLockDescriptor,
    pub musig2_key_agg: Musig2KeyAggContext,
    pub agg_internal_xonly: [u8; 32],
    pub evm_params: EvmLockParams,
    pub adaptor_point_compressed: [u8; 33],
    pub evm_refund_point_compressed: [u8; 33],
    pub min_remaining_to_t1_secs: u64,
}

/// Result of Alice locking Arbitrum USDT (including any USDT-safe approval txs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmDepositorLockReceipt {
    pub approval_tx_hashes: Vec<String>,
    pub evm_handle: EvmLockHandle,
    pub journal_envelope: CounterpartyJournalEnvelope,
}

/// Result of Bob extracting `t` from Bitcoin and claiming Arbitrum USDT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmClaimOutcome {
    pub evm_claim_tx_hash: String,
    pub btc_claim_txid: String,
    pub verified_commitment: [u8; 20],
}

/// Compute the conservative minimum EVM time remaining until `t1` required before
/// locking BTC with `csv_btc_blocks`.
pub fn required_evm_remaining_secs(evm_chain: EvmChain, csv_btc_blocks: u32) -> u64 {
    let btc_csv_secs = (csv_btc_blocks as u64).saturating_mul(BTC_BLOCK_SECS);
    let margin = if evm_chain.mainnet {
        MAINNET_POST_BTC_EVM_MARGIN_SECS
    } else {
        TESTNET_POST_BTC_EVM_MARGIN_SECS
    };
    btc_csv_secs.saturating_add(margin)
}

/// Derive safe `(t0_unix, t1_unix)` timelocks for a direct 1-hop `BTC Taproot <-> EVM` swap:
/// - `t0 = lock_unix + T0_OFFSET_SECS` (45 min setup window; skippable immediately via `setReady`)
/// - `t1 = t0 + max(chain_base_window, csv_btc_blocks * 600s + post_btc_margin)`
/// On Arbitrum One with default `csv_btc_blocks = 72` (~12h), this yields `t1 - t0 = 38h`
/// so Bob always retains > 24h (Arbitrum L1 force-inclusion delay) even if Alice claims BTC
/// right before the CSV safety cutoff.
pub fn btc_evm_timelocks_for(
    evm_chain: EvmChain,
    csv_btc_blocks: u32,
    lock_unix: u64,
) -> (u64, u64) {
    let t0 = lock_unix.saturating_add(T0_OFFSET_SECS);
    let base_window = if evm_chain.mainnet {
        MAINNET_CLAIM_WINDOW_SECS
    } else {
        TESTNET_CLAIM_WINDOW_SECS
    };
    let required = required_evm_remaining_secs(evm_chain, csv_btc_blocks);
    let t1 = t0.saturating_add(base_window.max(required));
    (t0, t1)
}

/// Validate strict cross-chain timelock ordering for a 1-hop `BTC Taproot <-> EVM` swap.
/// The local wall-clock is sampled here from this node's own `SystemTime`
/// (no caller-supplied clock exists on the production API), so a caller
/// passing `0`, a stale quote timestamp, or a millisecond-mixed-up value
/// can never make the remaining-window check pass vacuously.
pub fn validate_btc_evm_timelocks(
    btc_network: TaprootNetwork,
    evm_chain: EvmChain,
    csv_btc_blocks: u32,
    t0_unix: u64,
    t1_unix: u64,
) -> Result<u64, SwapError> {
    validate_btc_evm_timelocks_with_local_clock(
        btc_network,
        evm_chain,
        csv_btc_blocks,
        system_local_now_unix()?,
        t0_unix,
        t1_unix,
    )
}

/// Test-only seam: same as [`validate_btc_evm_timelocks`] but with an
/// injected local clock. Exists only under the non-default `test-clock`
/// feature, which production builds never enable; the injected value
/// must still be a plausible unix-seconds wall-clock reading.
#[cfg(feature = "test-clock")]
pub fn validate_btc_evm_timelocks_at_time(
    btc_network: TaprootNetwork,
    evm_chain: EvmChain,
    csv_btc_blocks: u32,
    local_now_unix: u64,
    t0_unix: u64,
    t1_unix: u64,
) -> Result<u64, SwapError> {
    validate_btc_evm_timelocks_with_local_clock(
        btc_network,
        evm_chain,
        csv_btc_blocks,
        local_now_unix,
        t0_unix,
        t1_unix,
    )
}

fn validate_btc_evm_timelocks_with_local_clock(
    btc_network: TaprootNetwork,
    evm_chain: EvmChain,
    csv_btc_blocks: u32,
    local_now_unix: u64,
    t0_unix: u64,
    t1_unix: u64,
) -> Result<u64, SwapError> {
    let local_now_unix = validate_local_now_unix(local_now_unix)?;
    let min_csv = if btc_network == TaprootNetwork::Mainnet {
        MAINNET_MIN_BTC_CSV_BLOCKS
    } else {
        TESTNET_MIN_BTC_CSV_BLOCKS
    };
    if csv_btc_blocks < min_csv {
        return Err(SwapError::InvalidState(format!(
            "csv_btc_blocks={csv_btc_blocks} below minimum {min_csv} for {btc_network:?}"
        )));
    }
    // Subtraction form (not `t1 < t0.saturating_add(delta)`), so a
    // zero-length window at `t0 == t1 == u64::MAX` is still refused.
    if t1_unix < t0_unix || t1_unix - t0_unix < 300 {
        return Err(SwapError::InvalidState(
            "EVM t1 must be >= t0 + 300 seconds".into(),
        ));
    }
    if evm_chain.mainnet && t1_unix - t0_unix < MAINNET_CLAIM_WINDOW_SECS {
        return Err(SwapError::InvalidState(format!(
            "EVM mainnet claim window (t1 - t0 = {}s) below required {}s (26h > Arbitrum 24h force-inclusion)",
            t1_unix - t0_unix,
            MAINNET_CLAIM_WINDOW_SECS
        )));
    }
    let min_remaining = required_evm_remaining_secs(evm_chain, csv_btc_blocks);
    let remaining = t1_unix.saturating_sub(local_now_unix);
    if remaining < min_remaining {
        return Err(SwapError::InvalidState(format!(
            "EVM t1 remaining ({remaining}s) < required {min_remaining}s (csv_btc={csv_btc_blocks} blocks + post-BTC Arbitrum force-inclusion safety margin)"
        )));
    }
    Ok(min_remaining)
}

/// Fail closed before broadcasting Alice's BTC Taproot claim if the Bitcoin funding UTXO
/// is unconfirmed or too close to `csv_btc_blocks` expiry.
pub fn ensure_safe_btc_claim_window(
    current_btc_confs: u64,
    csv_btc_blocks: u32,
    claim_safety_blocks: u32,
) -> Result<(), SwapError> {
    if current_btc_confs == 0 {
        return Err(SwapError::InsufficientConfirmations { have: 0, need: 1 });
    }
    let safety = claim_safety_blocks.max(1) as u64;
    let csv = csv_btc_blocks as u64;
    if current_btc_confs.saturating_add(safety) >= csv {
        return Err(SwapError::InvalidState(format!(
            "refusing BTC Taproot claim broadcast: funding confs ({current_btc_confs}) + safety margin ({safety}) >= csv_btc_blocks ({csv}); abort and wait for EVM t1 refund"
        )));
    }
    Ok(())
}

/// Fail closed before broadcasting a claim against an absolute CLTV refund height if
/// `current_height + safety_margin >= refund_height`.
pub fn ensure_safe_cltv_claim_window(
    current_height: u32,
    safety_margin_blocks: u32,
    refund_height: u32,
) -> Result<(), SwapError> {
    let safety = safety_margin_blocks.max(1);
    if current_height.saturating_add(safety) >= refund_height {
        return Err(SwapError::InvalidState(format!(
            "refusing claim broadcast: current_height ({current_height}) + safety_margin ({safety}) >= refund_height ({refund_height})"
        )));
    }
    Ok(())
}

/// Fail closed if an L2 finalized/safe block header lags local wall-clock time by more than
/// `MAX_EVM_SEQUENCER_STALL_SECS` (30 minutes), indicating an L2 sequencer outage or stale RPC,
/// or runs implausibly ahead of the local clock (lying RPC). The local
/// wall-clock is sampled here from this node's own `SystemTime` (no
/// caller-supplied clock exists on the production API), so passing a
/// stalled RPC timestamp as both arguments can never pass vacuously.
pub fn ensure_evm_sequencer_fresh(finalized_block_timestamp: u64) -> Result<(), SwapError> {
    ensure_finalized_timestamp_fresh(finalized_block_timestamp, system_local_now_unix()?)
}

/// Test-only seam: same as [`ensure_evm_sequencer_fresh`] but with an
/// injected local clock. Exists only under the non-default `test-clock`
/// feature, which production builds never enable; the injected value
/// must still be a plausible unix-seconds wall-clock reading.
#[cfg(feature = "test-clock")]
pub fn ensure_evm_sequencer_fresh_at_time(
    finalized_block_timestamp: u64,
    local_now_unix: u64,
) -> Result<(), SwapError> {
    let local_now_unix = validate_local_now_unix(local_now_unix)?;
    ensure_finalized_timestamp_fresh(finalized_block_timestamp, local_now_unix)
}

/// Conservative minimum seconds that must remain before `bundle.evm_params.t1`,
/// recomputed from the bundle's own chain and CSV descriptor so a
/// hand-built or counterparty-supplied bundle cannot weaken the margin
/// by carrying a small `min_remaining_to_t1_secs`.
fn required_t1_margin_secs_for_bundle(bundle: &BtcEvmLockBundle) -> Result<u64, SwapError> {
    let evm_chain = chain_by_id(bundle.evm_params.chain_id).ok_or_else(|| {
        SwapError::InvalidState(format!(
            "unsupported evm_chain_id {}",
            bundle.evm_params.chain_id
        ))
    })?;
    Ok(required_evm_remaining_secs(evm_chain, bundle.taproot_descriptor.refund_blocks)
        .max(bundle.min_remaining_to_t1_secs))
}

/// Fail closed unless `effective_now_unix + required_margin <= t1`, i.e.
/// the swap still leaves the full BTC CSV duration plus the post-BTC
/// Arbitrum L1 force-inclusion margin before the EVM refund opens at
/// `t1`. This is the single margin gate shared by the EVM funding,
/// `setReady`, and BTC claim presign paths.
fn ensure_t1_margin_from(
    bundle: &BtcEvmLockBundle,
    effective_now_unix: u64,
    action: &str,
) -> Result<(), SwapError> {
    let required = required_t1_margin_secs_for_bundle(bundle)?;
    if effective_now_unix.saturating_add(required) > bundle.evm_params.t1 {
        return Err(SwapError::InvalidState(format!(
            "refusing to {action}: EVM t1={} leaves {}s from effective timestamp {} (< required {}s = csv_btc {} blocks + post-BTC Arbitrum force-inclusion safety margin); the EVM refund at t1 must never open before the BTC side is settled",
            bundle.evm_params.t1,
            bundle.evm_params.t1.saturating_sub(effective_now_unix),
            effective_now_unix,
            required,
            bundle.taproot_descriptor.refund_blocks,
        )));
    }
    Ok(())
}

/// Fetch the adapter's finality-tag block timestamp, fail closed on a
/// stalled or implausibly-future head against `local_now_unix`, and
/// return the conservative effective time `max(local, finalized)`.
fn fresh_finalized_effective_now(
    evm_adapter: &EvmAdapter,
    local_now_unix: u64,
) -> Result<u64, SwapError> {
    let finalized_ts = evm_adapter.finalized_block_timestamp()?;
    ensure_finalized_timestamp_fresh(finalized_ts, local_now_unix)?;
    Ok(local_now_unix.max(finalized_ts))
}

/// Derive the paired Bitcoin Taproot 2-of-2 MuSig2 lock descriptor and Arbitrum/EVM
/// `MastercoinXmrEvmSwap` lock parameters from `terms`, `adaptor_point_t`, and `evm_refund_point_r`.
/// The timelocks in `terms` are validated against this node's own
/// `SystemTime` (sampled here; no caller-supplied clock exists on the
/// production API), so a bundle whose `t1` already leaves less than the
/// BTC CSV duration plus the post-BTC force-inclusion margin from real
/// local time is refused at derivation, before any funding path sees it.
pub fn derive_btc_evm_lock_bundle(
    terms: &BtcEvmSwapTerms,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
) -> Result<BtcEvmLockBundle, SwapError> {
    derive_btc_evm_lock_bundle_with_local_clock(
        terms,
        adaptor_point_t,
        evm_refund_point_r,
        system_local_now_unix()?,
    )
}

/// Test-only seam: same as [`derive_btc_evm_lock_bundle`] but with an
/// injected local clock. Exists only under the non-default `test-clock`
/// feature, which production builds never enable; the injected value
/// must still be a plausible unix-seconds wall-clock reading.
#[cfg(feature = "test-clock")]
pub fn derive_btc_evm_lock_bundle_at_time(
    terms: &BtcEvmSwapTerms,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
    local_now_unix: u64,
) -> Result<BtcEvmLockBundle, SwapError> {
    derive_btc_evm_lock_bundle_with_local_clock(
        terms,
        adaptor_point_t,
        evm_refund_point_r,
        local_now_unix,
    )
}

fn derive_btc_evm_lock_bundle_with_local_clock(
    terms: &BtcEvmSwapTerms,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
    local_now_unix: u64,
) -> Result<BtcEvmLockBundle, SwapError> {
    let local_now_unix = validate_local_now_unix(local_now_unix)?;
    if terms.escrow == [0u8; 20] {
        return Err(SwapError::InvalidState(
            "EVM escrow address must not be zero".into(),
        ));
    }
    if terms.evm_depositor == [0u8; 20] || terms.evm_recipient == [0u8; 20] {
        return Err(SwapError::InvalidState(
            "EVM depositor and recipient addresses must not be zero".into(),
        ));
    }
    if terms.evm_depositor == terms.evm_recipient {
        return Err(SwapError::InvalidState(
            "EVM depositor and recipient addresses must be distinct".into(),
        ));
    }
    if terms.btc_amount_sats < 1_000 {
        return Err(SwapError::InvalidState(
            "btc_amount_sats must be >= 1000 sats".into(),
        ));
    }
    if terms.evm_amount_atomic == 0 {
        return Err(SwapError::InvalidState(
            "evm_amount_atomic must be > 0".into(),
        ));
    }
    let evm_chain = chain_by_id(terms.evm_chain_id).ok_or_else(|| {
        SwapError::InvalidState(format!("unsupported evm_chain_id {}", terms.evm_chain_id))
    })?;
    let btc_is_mainnet = terms.btc_network == TaprootNetwork::Mainnet;
    if btc_is_mainnet != evm_chain.mainnet {
        return Err(SwapError::InvalidState(format!(
            "refusing cross-network swap pairing {:?} BTC with {} (chain_id={}, mainnet={})",
            terms.btc_network, evm_chain.name, evm_chain.chain_id, evm_chain.mainnet
        )));
    }
    let min_remaining = validate_btc_evm_timelocks_with_local_clock(
        terms.btc_network,
        evm_chain,
        terms.csv_btc_blocks,
        local_now_unix,
        terms.t0_unix,
        terms.t1_unix,
    )?;

    if !adaptor_point_t.is_on_curve() || adaptor_point_t.infinity {
        return Err(SwapError::InvalidProof("invalid adaptor point T".into()));
    }
    if !evm_refund_point_r.is_on_curve() || evm_refund_point_r.infinity {
        return Err(SwapError::InvalidProof("invalid EVM refund point R".into()));
    }
    if AffinePoint::lift_x(&terms.btc_locker_refund_xonly).is_none() {
        return Err(SwapError::InvalidProof(
            "btc_locker_refund_xonly is not a valid secp256k1 x-only key".into(),
        ));
    }

    // 2-of-2 BIP-327 MuSig2 key aggregation over independent (P_bob, P_alice).
    // Strictly forbid reusing adaptor point T as either party's Taproot signing key!
    let musig2_key_agg = musig2_key_agg(
        terms.btc_locker_internal_pubkey,
        terms.btc_taker_claim_pubkey,
    )?;
    let t_x = adaptor_point_t.x_only_bytes();
    if t_x == terms.btc_locker_internal_pubkey[1..33]
        || t_x == terms.btc_taker_claim_pubkey[1..33]
        || t_x == musig2_key_agg.agg_internal_xonly
    {
        return Err(SwapError::Crypto(
            "adaptor point T must be cryptographically independent of Taproot MuSig2 signing keys (prevents mempool RBF key-path theft)".into(),
        ));
    }
    let bob_x: [u8; 32] = terms.btc_locker_internal_pubkey[1..33]
        .try_into()
        .map_err(|_| SwapError::Crypto("btc_locker_internal_pubkey x-only slice".into()))?;
    let alice_x: [u8; 32] = terms.btc_taker_claim_pubkey[1..33]
        .try_into()
        .map_err(|_| SwapError::Crypto("btc_taker_claim_pubkey x-only slice".into()))?;
    if terms.btc_locker_refund_xonly == bob_x
        || terms.btc_locker_refund_xonly == alice_x
        || terms.btc_locker_refund_xonly == t_x
        || terms.btc_locker_refund_xonly == musig2_key_agg.agg_internal_xonly
    {
        return Err(SwapError::Crypto(
            "btc_locker_refund_xonly must differ from alice_x, bob_x, adaptor T, and MuSig2 aggregate".into(),
        ));
    }

    let agg_x = musig2_key_agg.agg_internal_xonly;
    let taproot_descriptor = TaprootLockDescriptor::derive(
        terms.btc_network,
        agg_x,
        terms.btc_locker_refund_xonly,
        terms.csv_btc_blocks,
    )?;

    let claim_commitment = commitment_from_secp_point(adaptor_point_t)?;
    let refund_commitment = commitment_from_secp_point(evm_refund_point_r)?;
    if claim_commitment == refund_commitment {
        return Err(SwapError::InvalidProof(
            "claim_commitment and refund_commitment must be distinct".into(),
        ));
    }

    let evm_params = EvmLockParams {
        chain_id: terms.evm_chain_id,
        escrow: terms.escrow,
        asset: terms.evm_asset,
        amount_atomic: terms.evm_amount_atomic,
        monero_network: if evm_chain.mainnet {
            MoneroNetwork::Mainnet
        } else {
            MoneroNetwork::Stagenet
        },
        xmr_amount_piconero: 1,
        depositor: terms.evm_depositor,
        recipient: terms.evm_recipient,
        claim_commitment,
        refund_commitment,
        t0: terms.t0_unix,
        t1: terms.t1_unix,
        quote_nonce: terms.quote_nonce,
    };

    Ok(BtcEvmLockBundle {
        taproot_descriptor,
        musig2_key_agg,
        agg_internal_xonly: agg_x,
        evm_params,
        adaptor_point_compressed: adaptor_point_t.to_compressed_bytes(),
        evm_refund_point_compressed: evm_refund_point_r.to_compressed_bytes(),
        min_remaining_to_t1_secs: min_remaining,
    })
}

/// Step 1 (EVM Depositor / Alice): enforce mainnet canonical stablecoin pinning, immutable
/// escrow bytecode, stablecoin pause/blacklist checks, USDT-safe ERC-20 allowance, and
/// post-transfer `balanceOf` delta verification before locking funds into `MastercoinXmrEvmSwap.sol`.
/// Before any `approve()`/`lock()` is broadcast, this also samples this
/// node's own `SystemTime` (no caller-supplied clock exists on the
/// production API), refuses a stalled or implausibly-future L2
/// finality-tag head, requires at least
/// [`MIN_BTC_EVM_LOCK_T0_LEAD_SECS`] of lead before `t0`, and requires
/// the full BTC CSV + post-BTC force-inclusion margin to remain before
/// `t1` — so Alice can never fund a bundle Bob is bound to refuse.
pub fn evm_depositor_lock_asset(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
) -> Result<EvmDepositorLockReceipt, SwapError> {
    evm_depositor_lock_asset_with_local_clock(evm_adapter, bundle, system_local_now_unix()?)
}

/// Test-only seam: same as [`evm_depositor_lock_asset`] but with an
/// injected local clock. Exists only under the non-default `test-clock`
/// feature, which production builds never enable; the injected value
/// must still be a plausible unix-seconds wall-clock reading.
#[cfg(feature = "test-clock")]
pub fn evm_depositor_lock_asset_at_time(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    local_now_unix: u64,
) -> Result<EvmDepositorLockReceipt, SwapError> {
    evm_depositor_lock_asset_with_local_clock(evm_adapter, bundle, local_now_unix)
}

fn evm_depositor_lock_asset_with_local_clock(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    local_now_unix: u64,
) -> Result<EvmDepositorLockReceipt, SwapError> {
    let local_now_unix = validate_local_now_unix(local_now_unix)?;
    if evm_adapter.chain.mainnet
        && bundle.evm_params.asset != [0u8; 20]
        && canonical_evm_asset(evm_adapter.chain.chain_id, &bundle.evm_params.asset).is_none()
    {
        return Err(SwapError::InvalidState(format!(
            "refusing unpinned non-canonical mainnet ERC-20 0x{} on chain_id {}",
            hex::encode(&bundle.evm_params.asset),
            evm_adapter.chain.chain_id
        )));
    }
    let effective_now = fresh_finalized_effective_now(evm_adapter, local_now_unix)?;
    if effective_now.saturating_add(MIN_BTC_EVM_LOCK_T0_LEAD_SECS) > bundle.evm_params.t0 {
        return Err(SwapError::InvalidState(format!(
            "refusing to lock EVM asset: effective timestamp {} leaves less than the required {}s lead before t0={}; re-derive the bundle with fresh timelocks instead of funding an escrow whose early-abort refund window is already closing",
            effective_now, MIN_BTC_EVM_LOCK_T0_LEAD_SECS, bundle.evm_params.t0,
        )));
    }
    ensure_t1_margin_from(bundle, effective_now, "lock EVM asset")?;
    let (approval_tx_hashes, evm_handle, journal_envelope) =
        evm_adapter.fund_erc20_lock_with_approve(&bundle.evm_params)?;
    Ok(EvmDepositorLockReceipt {
        approval_tx_hashes,
        evm_handle,
        journal_envelope,
    })
}

/// Cross-check `swap_id` against adaptor point `T` and, when a Taproot leg is supplied,
/// require `leg.adaptor_point == T` and `leg.descriptor == bundle.taproot_descriptor`.
pub fn check_btc_evm_preflight_leg_binding(
    bundle: &BtcEvmLockBundle,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
    evm_handle: &EvmLockHandle,
    leg: Option<&BitcoinTaprootLeg>,
) -> Result<(), SwapError> {
    if adaptor_point_t.to_compressed_bytes() != bundle.adaptor_point_compressed {
        return Err(SwapError::InvalidProof(
            "adaptor_point_t does not match bundle.adaptor_point_compressed".into(),
        ));
    }
    if let Some(leg) = leg {
        if leg.adaptor_point != adaptor_point_t {
            return Err(SwapError::InvalidProof(
                "leg.adaptor_point does not match adaptor_point_t".into(),
            ));
        }
        if leg.descriptor != bundle.taproot_descriptor {
            return Err(SwapError::InvalidProof(
                "leg.descriptor does not match bundle.taproot_descriptor".into(),
            ));
        }
    }
    let claim_commitment = commitment_from_secp_point(adaptor_point_t)?;
    let refund_commitment = commitment_from_secp_point(evm_refund_point_r)?;
    let expected_swap_id = compute_evm_swap_id(
        bundle.evm_params.chain_id,
        &bundle.evm_params.escrow,
        &EvmSwapTuple {
            depositor: bundle.evm_params.depositor,
            recipient: bundle.evm_params.recipient,
            asset: bundle.evm_params.asset,
            amount: bundle.evm_params.amount_atomic,
            claim_commitment,
            refund_commitment,
            t0: bundle.evm_params.t0,
            t1: bundle.evm_params.t1,
            nonce: evm_handle.nonce,
        },
    );
    if expected_swap_id != evm_handle.swap_id {
        return Err(SwapError::InvalidProof(
            "evm_handle.swap_id does not match swap_id recomputed from adaptor point T".into(),
        ));
    }
    Ok(())
}

/// Run the mandatory `mastercoin-preflight` (#891) fail-closed safety gate for a live
/// `BTC Taproot <-> EVM (Arbitrum/Base/Ethereum USDT/USDC/ETH)` swap before funding BTC.
/// The local wall-clock is sampled here from this node's own `SystemTime`
/// (no caller-supplied clock exists on the production API) so the
/// sequencer-freshness and remaining-window checks use local time, never
/// the RPC-supplied finalized timestamp.
#[allow(clippy::too_many_arguments)]
pub fn run_btc_evm_mandatory_preflight(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
    btc_amount_sats: u64,
) -> Result<SafetyReceipt, SwapError> {
    run_btc_evm_mandatory_preflight_with_local_clock(
        evm_adapter,
        bundle,
        evm_handle,
        adaptor_point_t,
        evm_refund_point_r,
        btc_amount_sats,
        system_local_now_unix()?,
    )
}

/// Test-only seam: same as [`run_btc_evm_mandatory_preflight`] but with an
/// injected local clock. Exists only under the non-default `test-clock`
/// feature, which production builds never enable.
#[cfg(feature = "test-clock")]
#[allow(clippy::too_many_arguments)]
pub fn run_btc_evm_mandatory_preflight_at_time(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
    btc_amount_sats: u64,
    local_now_unix: u64,
) -> Result<SafetyReceipt, SwapError> {
    run_btc_evm_mandatory_preflight_with_local_clock(
        evm_adapter,
        bundle,
        evm_handle,
        adaptor_point_t,
        evm_refund_point_r,
        btc_amount_sats,
        local_now_unix,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_btc_evm_mandatory_preflight_with_local_clock(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
    btc_amount_sats: u64,
    local_now_unix: u64,
) -> Result<SafetyReceipt, SwapError> {
    let now_unix = validate_local_now_unix(local_now_unix)?;
    let obs = fetch_live_evm_escrow_state_for_swap(
        &evm_adapter.rpc_url,
        evm_adapter.socks5_proxy.as_deref(),
        evm_adapter.chain.chain_id,
        &evm_adapter.escrow,
        &bundle.evm_params.asset,
        &bundle.evm_params.depositor,
        &bundle.evm_params.recipient,
        &evm_handle.swap_id,
    )?;
    // Refuse a stalled or implausibly-future RPC head against the local
    // clock before the receipt is built, so this gate fails closed with
    // the specific freshness error even where the receipt's own check
    // would only mark a failed sub-check.
    ensure_finalized_timestamp_fresh(obs.finalized_block_timestamp, now_unix)?;
    let wire_net = match bundle.taproot_descriptor.network {
        TaprootNetwork::Mainnet => WireNetwork::Mainnet,
        TaprootNetwork::Testnet | TaprootNetwork::Signet => WireNetwork::Testnet,
        TaprootNetwork::Regtest => WireNetwork::Regtest,
    };
    let btc_refund_dest_address = WireAddress {
        network: wire_net,
        kind: AddressKind::P2tr(bundle.taproot_descriptor.maker_refund_xonly),
    }
    .encode();
    let expected_code_hash = evm_adapter
        .expected_escrow_code_hash
        .or_else(|| (!evm_adapter.chain.mainnet).then_some(obs.escrow_runtime_code_hash));
    check_btc_evm_preflight_leg_binding(bundle, adaptor_point_t, evm_refund_point_r, evm_handle, None)?;
    let receipt = verify_btc_usdt_arb_preflight_with_local_clock(&BtcUsdtArbPreflightInput {
        btc_network: bundle.taproot_descriptor.network,
        evm_chain_id: bundle.evm_params.chain_id,
        escrow: bundle.evm_params.escrow,
        evm_asset: bundle.evm_params.asset,
        allow_custom_erc20: !evm_adapter.chain.mainnet,
        btc_amount_sats,
        btc_fee_sats: 1_000.min(btc_amount_sats.saturating_sub(546)).max(1),
        evm_amount_atomic: bundle.evm_params.amount_atomic,
        planned_erc20_approve_amount: bundle.evm_params.amount_atomic,
        csv_btc_blocks: bundle.taproot_descriptor.refund_blocks,
        evm_depositor: bundle.evm_params.depositor,
        evm_recipient: bundle.evm_params.recipient,
        btc_locker_pubkey: bundle.musig2_key_agg.bob_pubkey,
        evm_depositor_btc_pubkey: bundle.musig2_key_agg.alice_pubkey,
        btc_locker_refund_xonly: bundle.taproot_descriptor.maker_refund_xonly,
        btc_refund_dest_address,
        expected_btc_p2tr_address: Some(bundle.taproot_descriptor.address.clone()),
        adaptor_point_t,
        evm_refund_point_r,
        t0_unix: bundle.evm_params.t0,
        t1_unix: bundle.evm_params.t1,
        escrow_nonce: evm_handle.nonce,
        expected_escrow_code_hash: expected_code_hash,
        observed_evm_state: Some(obs),
    }, now_unix);
    receipt.enforce_safe_to_sign()?;
    Ok(receipt)
}

/// Step 1b (EVM Depositor / Alice): call `setReady(swap)` on `MastercoinXmrEvmSwap.sol`
/// to transition the escrow from `Stage.Pending` to `Stage.Ready` so Alice can no longer
/// early-abort `refund()` before `t0`. Required before Bob locks BTC if `now < t0`.
/// Because `setReady` irrevocably destroys Alice's pre-`t0` early-abort
/// refund, this first samples this node's own `SystemTime` (no
/// caller-supplied clock exists on the production API), refuses a
/// stalled or implausibly-future L2 finality-tag head, requires the
/// swap to still be before `t0`, and requires the full BTC CSV +
/// post-BTC force-inclusion margin to remain before `t1` — so Alice
/// can never make a doomed or stalled swap irrevocable.
pub fn evm_depositor_mark_ready(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
) -> Result<String, SwapError> {
    evm_depositor_mark_ready_with_local_clock(
        evm_adapter,
        bundle,
        evm_handle,
        system_local_now_unix()?,
    )
}

/// Test-only seam: same as [`evm_depositor_mark_ready`] but with an
/// injected local clock. Exists only under the non-default `test-clock`
/// feature, which production builds never enable; the injected value
/// must still be a plausible unix-seconds wall-clock reading.
#[cfg(feature = "test-clock")]
pub fn evm_depositor_mark_ready_at_time(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    local_now_unix: u64,
) -> Result<String, SwapError> {
    evm_depositor_mark_ready_with_local_clock(evm_adapter, bundle, evm_handle, local_now_unix)
}

fn evm_depositor_mark_ready_with_local_clock(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    local_now_unix: u64,
) -> Result<String, SwapError> {
    let local_now_unix = validate_local_now_unix(local_now_unix)?;
    let effective_now = fresh_finalized_effective_now(evm_adapter, local_now_unix)?;
    if effective_now >= bundle.evm_params.t0 {
        return Err(SwapError::InvalidState(format!(
            "refusing EVM setReady: effective timestamp {} is already at or past t0={} (Stage::Pending is irrevocable from t0 on-chain, so setReady is no longer the step that closes the early-abort refund)",
            effective_now, bundle.evm_params.t0,
        )));
    }
    ensure_t1_margin_from(bundle, effective_now, "mark EVM swap Ready (setReady)")?;
    evm_adapter
        .signal_xmr_locked_ready(&bundle.evm_params, evm_handle)?
        .ok_or_else(|| SwapError::InvalidState("EVM setReady returned no tx hash".into()))
}

/// Step 2 (BTC Locker / Bob): verify Alice's Arbitrum/Base/Ethereum escrow lock is finalized
/// (`safe`), irrevocable (`Stage.Ready` or `finalized_ts >= t0`), passes the mandatory
/// `mastercoin-preflight` (#891) fail-closed safety gate (pinned immutable bytecode,
/// non-proxy scan, canonical asset + decimals, blacklist/pause, balanceOf, L2 sequencer
/// freshness, and `>= 26h` post-BTC-CSV margin) BEFORE funding Bitcoin into the 2-of-2
/// MuSig2 Taproot lock. The local wall-clock is sampled here from this
/// node's own `SystemTime` (no caller-supplied clock exists on the
/// production API) and is sampled once, so lock verification and the
/// mandatory preflight judge freshness against the same local reading.
#[allow(clippy::too_many_arguments)]
pub fn btc_locker_verify_evm_and_fund_btc(
    evm_adapter: &EvmAdapter,
    btc_rpc: &BitcoinRpcClient,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
    btc_amount_sats: u64,
) -> Result<BtcFundingInfo, SwapError> {
    let local_now_unix = system_local_now_unix()?;
    btc_locker_verify_evm_and_fund_btc_with_local_clock(
        evm_adapter,
        btc_rpc,
        bundle,
        evm_handle,
        adaptor_point_t,
        evm_refund_point_r,
        btc_amount_sats,
        local_now_unix,
    )
}

/// Test-only seam: same as [`btc_locker_verify_evm_and_fund_btc`] but
/// with an injected local clock. Exists only under the non-default
/// `test-clock` feature, which production builds never enable.
#[cfg(feature = "test-clock")]
#[allow(clippy::too_many_arguments)]
pub fn btc_locker_verify_evm_and_fund_btc_at_time(
    evm_adapter: &EvmAdapter,
    btc_rpc: &BitcoinRpcClient,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
    btc_amount_sats: u64,
    local_now_unix: u64,
) -> Result<BtcFundingInfo, SwapError> {
    btc_locker_verify_evm_and_fund_btc_with_local_clock(
        evm_adapter,
        btc_rpc,
        bundle,
        evm_handle,
        adaptor_point_t,
        evm_refund_point_r,
        btc_amount_sats,
        local_now_unix,
    )
}

#[allow(clippy::too_many_arguments)]
fn btc_locker_verify_evm_and_fund_btc_with_local_clock(
    evm_adapter: &EvmAdapter,
    btc_rpc: &BitcoinRpcClient,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
    btc_amount_sats: u64,
    local_now_unix: u64,
) -> Result<BtcFundingInfo, SwapError> {
    let local_now_unix = validate_local_now_unix(local_now_unix)?;
    let _verified = evm_adapter.verify_lock_finalized_same_curve_with_local_clock(
        &bundle.evm_params,
        evm_handle,
        adaptor_point_t,
        evm_refund_point_r,
        bundle.min_remaining_to_t1_secs,
        local_now_unix,
    )?;
    let _preflight_receipt = run_btc_evm_mandatory_preflight_with_local_clock(
        evm_adapter,
        bundle,
        evm_handle,
        adaptor_point_t,
        evm_refund_point_r,
        btc_amount_sats,
        local_now_unix,
    )?;
    fund_taproot_lock(btc_rpc, &bundle.taproot_descriptor, btc_amount_sats)
}

/// Step 2a (EVM Depositor / Alice — MuSig2 Round 2): compute Alice's partial BIP-327 Schnorr
/// signature over `leg.claim_sighash()` (paying Alice's destination address) using her
/// independent Taproot secret key `alice_claim_sk` (`d_alice` is NEVER revealed!).
///
/// Consumes `alice_nonce` so the secret nonce can never be reused across sessions.
pub fn evm_depositor_partial_sign_claim(
    alice_claim_sk: Scalar,
    bundle: &BtcEvmLockBundle,
    leg: &BitcoinTaprootLeg,
    adaptor_point_t: AffinePoint,
    alice_nonce: Musig2SecNonce,
    bob_pub_nonce: Musig2PubNonce,
) -> Result<([u8; 32], Scalar), SwapError> {
    if leg.agg_internal_claim {
        return Err(SwapError::InvalidState(
            "BTC <-> EVM MuSig2 Taproot claim MUST set agg_internal_claim = false (separate P_alice and T)".into(),
        ));
    }
    if adaptor_point_t.to_compressed_bytes() != bundle.adaptor_point_compressed {
        return Err(SwapError::InvalidProof(
            "adaptor_point_t does not match bundle.adaptor_point_compressed".into(),
        ));
    }
    if leg.descriptor != bundle.taproot_descriptor {
        return Err(SwapError::InvalidProof(
            "leg.descriptor does not match bundle.taproot_descriptor".into(),
        ));
    }
    if mul_g_ct(alice_claim_sk).to_compressed_bytes() != bundle.musig2_key_agg.alice_pubkey {
        return Err(SwapError::InvalidProof(
            "alice_claim_sk does not match bundle.musig2_key_agg.alice_pubkey".into(),
        ));
    }
    let claim_sighash = leg.claim_sighash()?;
    let sess = musig2_session_params(
        &bundle.musig2_key_agg,
        &leg.descriptor.merkle_root,
        &claim_sighash,
        adaptor_point_t,
        bob_pub_nonce,
        alice_nonce.public,
    )?;

    let mut d_alice_eff = bundle.musig2_key_agg.a_alice.mul(alice_claim_sk);
    if sess.g_agg_neg {
        d_alice_eff = d_alice_eff.neg();
    }
    let mut k_alice_eff = alice_nonce.k1.add(sess.b.mul(alice_nonce.k2));
    if sess.negated_t {
        k_alice_eff = k_alice_eff.neg();
    }
    let s_alice = k_alice_eff.add(sess.e.mul(d_alice_eff));
    d_alice_eff.zeroize();
    k_alice_eff.zeroize();
    Ok((claim_sighash, s_alice))
}

/// Step 2b (BTC Locker / Bob — MuSig2 Round 2): verify Alice's partial signature `alice_partial_sig`
/// against `R_alice_eff + e * P_alice_eff`, compute Bob's partial share (including the Taproot
/// tweak), and return the combined `Bip340AdaptorPreSig` locked to `adaptor_point_t`.
///
/// This pre-signature is what grants Alice actual spend authority over
/// Bob's funded BTC, so before signing Bob samples this node's own
/// `SystemTime` (no caller-supplied clock exists on the production API)
/// and fails closed unless the full BTC CSV + post-BTC Arbitrum
/// force-inclusion margin still remains before `t1`. Without that
/// check Alice could wait until after `t1` (having already refunded
/// her EVM asset on-chain, or with too little of the force-inclusion
/// margin left for Bob to claim it) and still obtain a valid presig
/// to sweep Bob's BTC while his CSV refund is not yet spendable.
///
/// Consumes `bob_nonce` so the secret nonce can never be reused across sessions.
#[allow(clippy::too_many_arguments)]
pub fn btc_locker_verify_and_presign_claim(
    bob_internal_sk: Scalar,
    bundle: &BtcEvmLockBundle,
    leg: &BitcoinTaprootLeg,
    adaptor_point_t: AffinePoint,
    bob_nonce: Musig2SecNonce,
    alice_pub_nonce: Musig2PubNonce,
    alice_partial_sig: Scalar,
) -> Result<([u8; 32], Bip340AdaptorPreSig), SwapError> {
    btc_locker_verify_and_presign_claim_with_local_clock(
        bob_internal_sk,
        bundle,
        leg,
        adaptor_point_t,
        bob_nonce,
        alice_pub_nonce,
        alice_partial_sig,
        system_local_now_unix()?,
    )
}

/// Test-only seam: same as [`btc_locker_verify_and_presign_claim`] but
/// with an injected local clock. Exists only under the non-default
/// `test-clock` feature, which production builds never enable; the
/// injected value must still be a plausible unix-seconds wall-clock
/// reading.
///
/// Consumes `bob_nonce` so the secret nonce can never be reused across sessions.
#[cfg(feature = "test-clock")]
#[allow(clippy::too_many_arguments)]
pub fn btc_locker_verify_and_presign_claim_at_time(
    bob_internal_sk: Scalar,
    bundle: &BtcEvmLockBundle,
    leg: &BitcoinTaprootLeg,
    adaptor_point_t: AffinePoint,
    bob_nonce: Musig2SecNonce,
    alice_pub_nonce: Musig2PubNonce,
    alice_partial_sig: Scalar,
    local_now_unix: u64,
) -> Result<([u8; 32], Bip340AdaptorPreSig), SwapError> {
    btc_locker_verify_and_presign_claim_with_local_clock(
        bob_internal_sk,
        bundle,
        leg,
        adaptor_point_t,
        bob_nonce,
        alice_pub_nonce,
        alice_partial_sig,
        local_now_unix,
    )
}

#[allow(clippy::too_many_arguments)]
fn btc_locker_verify_and_presign_claim_with_local_clock(
    bob_internal_sk: Scalar,
    bundle: &BtcEvmLockBundle,
    leg: &BitcoinTaprootLeg,
    adaptor_point_t: AffinePoint,
    bob_nonce: Musig2SecNonce,
    alice_pub_nonce: Musig2PubNonce,
    alice_partial_sig: Scalar,
    local_now_unix: u64,
) -> Result<([u8; 32], Bip340AdaptorPreSig), SwapError> {
    let local_now_unix = validate_local_now_unix(local_now_unix)?;
    if leg.agg_internal_claim {
        return Err(SwapError::InvalidState(
            "BTC <-> EVM MuSig2 Taproot claim MUST set agg_internal_claim = false".into(),
        ));
    }
    if adaptor_point_t.to_compressed_bytes() != bundle.adaptor_point_compressed {
        return Err(SwapError::InvalidProof(
            "adaptor_point_t does not match bundle.adaptor_point_compressed".into(),
        ));
    }
    if leg.descriptor != bundle.taproot_descriptor {
        return Err(SwapError::InvalidProof(
            "leg.descriptor does not match bundle.taproot_descriptor".into(),
        ));
    }
    if mul_g_ct(bob_internal_sk).to_compressed_bytes() != bundle.musig2_key_agg.bob_pubkey {
        return Err(SwapError::InvalidProof(
            "bob_internal_sk does not match bundle.musig2_key_agg.bob_pubkey".into(),
        ));
    }
    // Never hand Alice BTC spend authority once the EVM refund at `t1`
    // is open (or too close for Bob to force-include his EVM claim):
    // she could already have refunded her EVM asset and would sweep
    // Bob's BTC as well while his CSV refund is still unspendable.
    ensure_t1_margin_from(
        bundle,
        local_now_unix,
        "presign the BTC Taproot claim (MuSig2 Round 2)",
    )?;
    let claim_sighash = leg.claim_sighash()?;
    let sess = musig2_session_params(
        &bundle.musig2_key_agg,
        &leg.descriptor.merkle_root,
        &claim_sighash,
        adaptor_point_t,
        bob_nonce.public,
        alice_pub_nonce,
    )?;

    // Verify Alice's partial Schnorr signature before contributing Bob's share!
    let r1_alice = parse_compressed_secp_point(&alice_pub_nonce.r1, "alice_pub_nonce.r1")?;
    let r2_alice = parse_compressed_secp_point(&alice_pub_nonce.r2, "alice_pub_nonce.r2")?;
    let mut r_alice_eff = point_add(r1_alice, point_mul_public(sess.b, r2_alice));
    if sess.negated_t {
        r_alice_eff = r_alice_eff.neg();
    }
    let p_alice = parse_compressed_secp_point(&bundle.musig2_key_agg.alice_pubkey, "alice_pubkey")?;
    let mut p_alice_eff = point_mul_public(bundle.musig2_key_agg.a_alice, p_alice);
    if sess.g_agg_neg {
        p_alice_eff = p_alice_eff.neg();
    }
    let expected_alice_lhs = point_add(r_alice_eff, point_mul_public(sess.e, p_alice_eff));
    if mul_g_ct(alice_partial_sig) != expected_alice_lhs {
        return Err(SwapError::InvalidProof(
            "Alice's MuSig2 partial signature failed verification".into(),
        ));
    }

    // Bob's effective secret share = g_agg * a_bob * d_bob + g_q * tweak
    let mut d_bob_eff = bundle.musig2_key_agg.a_bob.mul(bob_internal_sk);
    if sess.g_agg_neg {
        d_bob_eff = d_bob_eff.neg();
    }
    let tweak_eff = if sess.q_odd { sess.tweak.neg() } else { sess.tweak };
    d_bob_eff = d_bob_eff.add(tweak_eff);

    let mut k_bob_eff = bob_nonce.k1.add(sess.b.mul(bob_nonce.k2));
    if sess.negated_t {
        k_bob_eff = k_bob_eff.neg();
    }
    let s_bob = k_bob_eff.add(sess.e.mul(d_bob_eff));
    d_bob_eff.zeroize();
    k_bob_eff.zeroize();

    let s_hat = s_bob.add(alice_partial_sig);
    let presig = Bip340AdaptorPreSig {
        r_compressed: sess.r_pub.to_compressed_bytes(),
        s_hat: s_hat.to_be_bytes(),
        negated_t: sess.negated_t,
    };
    if !bip340_adaptor_preverify(
        &leg.descriptor.output_xonly,
        adaptor_point_t,
        &claim_sighash,
        &presig,
    ) {
        return Err(SwapError::Crypto(
            "internal self-check failed on combined MuSig2 adaptor pre-signature".into(),
        ));
    }
    Ok((claim_sighash, presig))
}

/// Step 3 (EVM Depositor / Alice): query **live `btc_rpc.get_tx_out(...)`** to verify the
/// Taproot funding UTXO is unspent, matches `descriptor.script_pubkey`, meets `funding_amount_sats`,
/// satisfies the confirmation floor (6 confs on mainnet) AND the race-free CSV safety window,
/// verify the combined MuSig2 adaptor pre-signature, complete with `adaptor_secret_be`, and
/// broadcast the Bitcoin Taproot key-path claim (revealing `t` without revealing `d_alice`!).
pub fn evm_depositor_verify_and_claim_btc(
    btc_rpc: &BitcoinRpcClient,
    leg: &BitcoinTaprootLeg,
    adaptor_secret_be: &[u8; 32],
    claim_safety_blocks: u32,
) -> Result<BroadcastTxResult, SwapError> {
    if leg.agg_internal_claim {
        return Err(SwapError::InvalidState(
            "refusing vulnerable agg_internal_claim (P_bob + T); use 2-of-2 MuSig2 Taproot claim".into(),
        ));
    }

    // Live on-chain UTXO verification — never trust caller-cached confirmations!
    let txout = btc_rpc
        .get_tx_out(&leg.funding_outpoint.display_txid(), leg.funding_outpoint.vout)?
        .ok_or_else(|| {
            SwapError::InvalidState(format!(
                "refusing BTC claim: funding UTXO {}:{} is missing or already spent on-chain",
                leg.funding_outpoint.display_txid(),
                leg.funding_outpoint.vout
            ))
        })?;
    let expected_spk_hex = hex::encode(&leg.descriptor.script_pubkey);
    if !txout.script_pubkey_hex.eq_ignore_ascii_case(&expected_spk_hex) {
        return Err(SwapError::InvalidProof(format!(
            "BTC funding UTXO scriptPubKey {} != expected {}",
            txout.script_pubkey_hex, expected_spk_hex
        )));
    }
    if txout.value_sats < leg.funding_amount_sats {
        return Err(SwapError::InvalidProof(format!(
            "BTC funding UTXO value {} sats < expected {} sats",
            txout.value_sats, leg.funding_amount_sats
        )));
    }

    let live_confs = txout.confirmations;
    let required_min_confs = if leg.descriptor.network == TaprootNetwork::Mainnet {
        effective_btc_sweep_min_confs(leg.min_confs)
    } else {
        leg.min_confs.max(1)
    };
    if live_confs < required_min_confs {
        return Err(SwapError::InsufficientConfirmations {
            have: live_confs,
            need: required_min_confs,
        });
    }
    ensure_safe_btc_claim_window(
        live_confs,
        leg.descriptor.refund_blocks,
        claim_safety_blocks,
    )?;

    let claim_sighash = leg.claim_sighash()?;
    if !bip340_adaptor_preverify(
        &leg.descriptor.output_xonly,
        leg.adaptor_point,
        &claim_sighash,
        &leg.adaptor_presig,
    ) {
        return Err(SwapError::InvalidProof(
            "BTC Taproot MuSig2 adaptor pre-signature failed verification".into(),
        ));
    }
    broadcast_taproot_claim(btc_rpc, leg, adaptor_secret_be)
}

/// Extract the `secp256k1` scalar `t` from a confirmed Bitcoin Taproot key-path claim witness
/// and verify BOTH `t * G_secp == expected_t_pt` AND `ethAddr(t * G_secp) == expected_commitment`.
#[allow(clippy::too_many_arguments)]
pub fn extract_secp_secret_from_confirmed_btc_claim(
    btc_rpc: &BitcoinRpcClient,
    claim_txid: &str,
    block_hash: Option<&str>,
    output_xonly: &[u8; 32],
    claim_sighash: &[u8; 32],
    presig: &Bip340AdaptorPreSig,
    expected_t_pt: AffinePoint,
    expected_commitment: &[u8; 20],
    min_btc_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<ZeroizingSecret, SwapError> {
    let required_confs = effective_btc_sweep_min_confs(min_btc_confs);
    let deadline = Instant::now() + timeout;
    loop {
        match btc_rpc.get_raw_transaction_confirmations_in_block(claim_txid, block_hash) {
            Ok(confs) if confs >= required_confs => break,
            Ok(_) | Err(_) => {
                if Instant::now() >= deadline {
                    return Err(SwapError::InsufficientConfirmations {
                        have: 0,
                        need: required_confs,
                    });
                }
                thread::sleep(poll_interval);
            }
        }
    }

    let raw_hex = btc_rpc.get_raw_transaction_hex_in_block(claim_txid, block_hash)?;
    let raw_bytes = hex::decode(&raw_hex)
        .map_err(|e| SwapError::InvalidProof(format!("invalid claim tx hex: {e}")))?;
    let tx = Transaction::deserialize(&raw_bytes)
        .map_err(|e| SwapError::InvalidProof(format!("invalid claim tx serialization: {e}")))?;
    let sig_vec = tx
        .inputs
        .first()
        .and_then(|inp| inp.witness.first())
        .ok_or_else(|| {
            SwapError::InvalidProof(format!("claim tx {claim_txid} missing Taproot witness"))
        })?;
    if sig_vec.len() != 64 {
        return Err(SwapError::InvalidProof(format!(
            "claim tx {claim_txid} witness item must be 64-byte BIP-340 sig, got {}",
            sig_vec.len()
        )));
    }
    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(sig_vec);

    if !bip340_verify(output_xonly, claim_sighash, &sig64) {
        return Err(SwapError::InvalidProof(format!(
            "claim tx {claim_txid} witness failed BIP-340 verification"
        )));
    }

    let mut t_scalar = bip340_adaptor_extract(presig, &sig64).map_err(SwapError::Crypto)?;
    if t_scalar.is_zero() {
        return Err(SwapError::Crypto("extracted zero adaptor scalar".into()));
    }
    let derived_pt = mul_g_ct(t_scalar);
    let derived_commitment = commitment_from_secp_point(derived_pt)?;
    let t_be = t_scalar.to_be_bytes();
    t_scalar.zeroize();

    if derived_pt.to_compressed_bytes() != expected_t_pt.to_compressed_bytes()
        || derived_commitment != *expected_commitment
    {
        let mut bad = t_be;
        zeroize_slice(&mut bad);
        return Err(SwapError::InvalidProof(
            "extracted secp256k1 scalar does not match expected adaptor point / EVM claimCommitment"
                .into(),
        ));
    }

    Ok(ZeroizingSecret(t_be))
}

/// Step 4 (BTC Locker / Bob): wait for `>= 6` Bitcoin confirmations on Alice's Taproot claim,
/// extract `t`, verify `ethAddr(t*G) == claimCommitment`, and claim Arbitrum USDT via
/// `MastercoinXmrEvmSwap.claim(swap, t)`.
#[allow(clippy::too_many_arguments)]
pub fn btc_locker_extract_and_claim_evm(
    btc_rpc: &BitcoinRpcClient,
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    btc_claim_txid: &str,
    btc_claim_block_hash: Option<&str>,
    claim_sighash: &[u8; 32],
    presig: &Bip340AdaptorPreSig,
    expected_t_pt: AffinePoint,
    min_btc_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
    evm_payout_to: Option<&str>,
) -> Result<EvmClaimOutcome, SwapError> {
    btc_locker_extract_and_claim_evm_with_local_clock(
        btc_rpc,
        evm_adapter,
        bundle,
        evm_handle,
        btc_claim_txid,
        btc_claim_block_hash,
        claim_sighash,
        presig,
        expected_t_pt,
        min_btc_confs,
        poll_interval,
        timeout,
        evm_payout_to,
        system_local_now_unix,
    )
}

/// Test-only seam: same as [`btc_locker_extract_and_claim_evm`] but with
/// an injected local clock. Exists only under the non-default
/// `test-clock` feature, which production builds never enable; the
/// injected value must still be a plausible unix-seconds wall-clock
/// reading, and the finalized/L2 head is still refused when it runs
/// implausibly ahead of that clock.
#[cfg(feature = "test-clock")]
#[allow(clippy::too_many_arguments)]
pub fn btc_locker_extract_and_claim_evm_at_time(
    btc_rpc: &BitcoinRpcClient,
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    btc_claim_txid: &str,
    btc_claim_block_hash: Option<&str>,
    claim_sighash: &[u8; 32],
    presig: &Bip340AdaptorPreSig,
    expected_t_pt: AffinePoint,
    min_btc_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
    evm_payout_to: Option<&str>,
    local_now_unix: u64,
) -> Result<EvmClaimOutcome, SwapError> {
    btc_locker_extract_and_claim_evm_with_local_clock(
        btc_rpc,
        evm_adapter,
        bundle,
        evm_handle,
        btc_claim_txid,
        btc_claim_block_hash,
        claim_sighash,
        presig,
        expected_t_pt,
        min_btc_confs,
        poll_interval,
        timeout,
        evm_payout_to,
        move || Ok(local_now_unix),
    )
}

/// Sample `local_now_provider` only AFTER the BTC confirmation poll
/// completes, so a long poll can neither stale-date the EVM claim
/// freshness check nor bypass `t1` during an L2 stall.
fn sample_local_now_after_poll<T, F>(poll: impl FnOnce() -> Result<T, SwapError>, local_now_provider: F) -> Result<(T, u64), SwapError>
where
    F: FnOnce() -> Result<u64, SwapError>,
{
    let polled = poll()?;
    let local_now_unix = validate_local_now_unix(local_now_provider()?)?;
    Ok((polled, local_now_unix))
}

#[cfg(test)]
mod step4_clock_tests {
    use super::*;
    use std::cell::RefCell;

    #[test]
    fn neg2_part_a_clock_sampled_after_poll_not_before() {
        let start = 1_800_000_000u64;
        let clock = RefCell::new(start);
        let order = RefCell::new(Vec::new());
        let ((), now) = sample_local_now_after_poll(
            || { order.borrow_mut().push("poll"); *clock.borrow_mut() = start + 400; Ok(()) },
            || { order.borrow_mut().push("clock"); Ok(*clock.borrow()) },
        ).unwrap();
        assert_eq!(order.borrow().as_slice(), ["poll", "clock"]);
        assert_eq!(now, start + 400, "fresh post-poll clock, not stale pre-poll");
        assert!(ensure_finalized_timestamp_fresh(start + 400, now).is_ok());
        assert!(ensure_finalized_timestamp_fresh(start + 400, start).is_err(), "stale clock would fail");
    }

    #[test]
    fn neg2_part_b_clock_past_t1_after_poll_is_seen() {
        let start = 1_800_000_000u64;
        let t1 = start + 1_000;
        let clock = RefCell::new(start);
        let ((), now) = sample_local_now_after_poll(
            || { *clock.borrow_mut() = t1 + 1; Ok(()) },
            || Ok(*clock.borrow()),
        ).unwrap();
        assert!(now >= t1, "post-poll clock past t1 must be seen, stale {start} would bypass");
    }
}

#[allow(clippy::too_many_arguments)]
fn btc_locker_extract_and_claim_evm_with_local_clock(
    btc_rpc: &BitcoinRpcClient,
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    btc_claim_txid: &str,
    btc_claim_block_hash: Option<&str>,
    claim_sighash: &[u8; 32],
    presig: &Bip340AdaptorPreSig,
    expected_t_pt: AffinePoint,
    min_btc_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
    evm_payout_to: Option<&str>,
    local_now_provider: impl FnOnce() -> Result<u64, SwapError>,
) -> Result<EvmClaimOutcome, SwapError> {
    let (secret, local_now_unix) = sample_local_now_after_poll(
        || {
            extract_secp_secret_from_confirmed_btc_claim(
                btc_rpc,
                btc_claim_txid,
                btc_claim_block_hash,
                &bundle.taproot_descriptor.output_xonly,
                claim_sighash,
                presig,
                expected_t_pt,
                &bundle.evm_params.claim_commitment,
                min_btc_confs,
                poll_interval,
                timeout,
            )
        },
        local_now_provider,
    )?;
    let evm_claim_tx_hash = evm_adapter.claim_with_secret_s_b_at(
        &bundle.evm_params,
        evm_handle,
        &secret.0,
        evm_payout_to,
        local_now_unix,
    )?;
    Ok(EvmClaimOutcome {
        evm_claim_tx_hash,
        btc_claim_txid: btc_claim_txid.to_string(),
        verified_commitment: bundle.evm_params.claim_commitment,
    })
}

/// Abort path (BTC Locker / Bob): reclaim BTC via BIP-68 CSV Tapscript refund once
/// `csv_btc_blocks` confirmations have elapsed.
pub fn btc_locker_refund_btc(
    btc_rpc: &BitcoinRpcClient,
    leg: &BitcoinTaprootLeg,
    wait_for_csv: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<BroadcastTxResult, SwapError> {
    execute_csv_refund(btc_rpc, leg, wait_for_csv, poll_interval, timeout)
}

/// Abort path (EVM Depositor / Alice): reclaim Arbitrum USDT via `MastercoinXmrEvmSwap.refund`
/// once `t1` has elapsed (or during early-abort before `t0`).
pub fn evm_depositor_refund_asset(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    refund_secret_be: &[u8; 32],
    payout_to: Option<&str>,
) -> Result<String, SwapError> {
    evm_adapter.refund_with_secret_s_a(&bundle.evm_params, evm_handle, refund_secret_be, payout_to)
}

/// Test-only seam: same as [`evm_depositor_refund_asset`] but with an
/// injected local clock. Exists only under the non-default `test-clock`
/// feature, which production builds never enable; the injected value
/// must still be a plausible unix-seconds wall-clock reading, and the
/// finalized/L2 head is still refused when it runs implausibly ahead
/// of that clock.
#[cfg(feature = "test-clock")]
pub fn evm_depositor_refund_asset_at_time(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
    refund_secret_be: &[u8; 32],
    payout_to: Option<&str>,
    local_now_unix: u64,
) -> Result<String, SwapError> {
    evm_adapter.refund_with_secret_s_a_at(
        &bundle.evm_params,
        evm_handle,
        refund_secret_be,
        payout_to,
        local_now_unix,
    )
}
