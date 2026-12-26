//! Direct 1-Hop **Bitcoin Taproot (`BTC`) <-> Arbitrum / EVM (`USDT`, `USDC`, `ETH`)**
//! trustless atomic swap engine (`btc_evm_swap`).
//!
//! Because BOTH Bitcoin BIP-340 Taproot adaptor signatures and `MastercoinXmrEvmSwap.sol`
//! (`ecrecover(0, 27, GX, mulmod(t, GX, N)) == ethAddr(t * G)`) operate on the exact same
//! **`secp256k1`** curve, a direct 1-hop `BTC <-> Arbitrum USDT` swap requires **zero
//! cross-curve DLEQ proof**, **zero custodians**, **zero bridge multisig**, and **zero
//! protocol fees** (~3,000 gas on Arbitrum):
//!
//! 1. **EVM Depositor (Alice — Arbitrum USDT -> BTC)** generates secret `t` (`T = t*G_secp`,
//!    `claimCommitment = ethAddr(T)`) and refund secret `r` (`refundCommitment = ethAddr(r*G)`),
//!    approves USDT (with USDT-safe zero-reset), and locks USDT into `MastercoinXmrEvmSwap.sol`
//!    with timelocks `(t0, t1)` (`t1 - t0 >= 26h` on Arbitrum One).
//! 2. **BTC Locker (Bob — BTC -> Arbitrum USDT)** verifies Alice's Arbitrum USDT lock at the
//!    `safe` finality tag, checks `remaining_window >= csv_btc + safety_margin`, and locks BTC
//!    into an aggregate Taproot P2TR address `agg_internal_xonly(P_bob, T)` with a BIP-68 CSV
//!    script-path refund to Bob after `csv_btc_blocks` (default `72` blocks ~12h < `26h`).
//!    Bob signs the BIP-340 aggregate adaptor pre-signature over Alice's Taproot claim sighash.
//! 3. **Atomic Settlement:** Alice verifies Bob's pre-signature, enforces the race-free BTC
//!    claim safety window (`current_confs + safety_blocks < csv_btc_blocks`), and broadcasts
//!    her Taproot key-path claim tx, revealing `t` in the Bitcoin witness.
//! 4. **EVM Claim:** Bob waits for `>= 6` Bitcoin confirmations (F3 reorg floor), extracts `t`
//!    from the confirmed witness, verifies `ethAddr(t*G) == claimCommitment`, and calls
//!    `MastercoinXmrEvmSwap.claim(swap, t)` on Arbitrum (~3k gas) to receive USDT.
//! 5. **Abort / Refund:** If Alice never claims BTC, Bob reclaims BTC via BIP-68 CSV after
//!    `csv_btc_blocks` (~12h) and Alice reclaims Arbitrum USDT via `refund(swap, r)` after `t1`
//!    (~26h). Neither party can steal or strand funds.

use std::thread;
use std::time::{Duration, Instant};

use mastercoin_wire::hex;
use mastercoin_wire::tx::Transaction;

use crate::adapter::evm::{
    chain_by_id, commitment_from_secp_point, EvmAdapter, EvmChain, EvmLockHandle, EvmLockParams,
    MAINNET_CLAIM_WINDOW_SECS, TESTNET_CLAIM_WINDOW_SECS, T0_OFFSET_SECS,
};
use crate::adapter::{CounterpartyJournalEnvelope, CounterpartySettlementAdapter};
use crate::btc_rpc::BitcoinRpcClient;
use crate::journal::zeroize_slice;
use crate::live::{
    broadcast_taproot_claim, effective_btc_sweep_min_confs, execute_csv_refund, fund_taproot_lock,
    BroadcastTxResult, BtcFundingInfo, ZeroizingSecret,
};
use crate::monero_leg::MoneroNetwork;
use crate::secp340::{
    agg_internal_xonly, bip340_adaptor_extract_agg_internal, bip340_adaptor_presign_agg_internal,
    bip340_adaptor_preverify_agg_internal, bip340_verify, mul_g_ct, AffinePoint,
    Bip340AdaptorPreSig, Scalar,
};
use crate::swap_leg::SwapError;
use crate::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork};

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
    pub btc_locker_internal_xonly: [u8; 32],
    pub btc_locker_refund_xonly: [u8; 32],
    pub t0_unix: u64,
    pub t1_unix: u64,
    pub quote_nonce: [u8; 32],
}

/// Deterministic paired lock bundle derived from [`BtcEvmSwapTerms`] + `(T, R_evm)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcEvmLockBundle {
    pub taproot_descriptor: TaprootLockDescriptor,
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

/// Validate strict cross-chain timelock ordering for a 1-hop `BTC Taproot <-> EVM` swap:
/// - Mainnet BTC CSV >= 24 blocks; testnet/regtest >= 6 blocks.
/// - `t1 >= t0 + 300` (and `>= 26h` on EVM mainnet to clear Arbitrum's 24h force-inclusion delay).
/// - `t1 - now_unix >= csv_btc_blocks * 600s + post_btc_margin` (`26h` on mainnet) so the BTC
///   locker always has > 24h to force-include `claim()` on Arbitrum L1 after BTC locks/confirms.
pub fn validate_btc_evm_timelocks(
    btc_network: TaprootNetwork,
    evm_chain: EvmChain,
    csv_btc_blocks: u32,
    now_unix: u64,
    t0_unix: u64,
    t1_unix: u64,
) -> Result<u64, SwapError> {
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
    if t1_unix < t0_unix.saturating_add(300) {
        return Err(SwapError::InvalidState(
            "EVM t1 must be >= t0 + 300 seconds".into(),
        ));
    }
    if evm_chain.mainnet && t1_unix < t0_unix.saturating_add(MAINNET_CLAIM_WINDOW_SECS) {
        return Err(SwapError::InvalidState(format!(
            "EVM mainnet claim window (t1 - t0 = {}s) below required {}s (26h > Arbitrum 24h force-inclusion)",
            t1_unix.saturating_sub(t0_unix),
            MAINNET_CLAIM_WINDOW_SECS
        )));
    }
    let min_remaining = required_evm_remaining_secs(evm_chain, csv_btc_blocks);
    let remaining = t1_unix.saturating_sub(now_unix);
    if remaining < min_remaining {
        return Err(SwapError::InvalidState(format!(
            "EVM t1 remaining ({remaining}s) < required {min_remaining}s (csv_btc={csv_btc_blocks} blocks + post-BTC Arbitrum force-inclusion safety margin)"
        )));
    }
    Ok(min_remaining)
}

/// Fail closed before broadcasting Alice's BTC Taproot claim if the Bitcoin funding UTXO
/// is too close to `csv_btc_blocks` expiry. Broadcasting near CSV maturity risks leaking `t`
/// in the mempool while Bob sweeps the BTC refund AND claims Alice's Arbitrum USDT.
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

/// Derive the paired Bitcoin Taproot aggregate lock descriptor and Arbitrum/EVM
/// `MastercoinXmrEvmSwap` lock parameters from `terms`, `adaptor_point_t`, and `evm_refund_point_r`.
pub fn derive_btc_evm_lock_bundle(
    terms: &BtcEvmSwapTerms,
    adaptor_point_t: AffinePoint,
    evm_refund_point_r: AffinePoint,
    now_unix: u64,
) -> Result<BtcEvmLockBundle, SwapError> {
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
    let min_remaining = validate_btc_evm_timelocks(
        terms.btc_network,
        evm_chain,
        terms.csv_btc_blocks,
        now_unix,
        terms.t0_unix,
        terms.t1_unix,
    )?;

    if !adaptor_point_t.is_on_curve() || adaptor_point_t.infinity {
        return Err(SwapError::InvalidProof("invalid adaptor point T".into()));
    }
    if !evm_refund_point_r.is_on_curve() || evm_refund_point_r.infinity {
        return Err(SwapError::InvalidProof("invalid EVM refund point R".into()));
    }

    // Symmetric rogue-key collapse guard (blocks both P_agg == +/-P_bob AND P_agg == +/-T).
    let agg_x = agg_internal_xonly(&terms.btc_locker_internal_xonly, adaptor_point_t)
        .ok_or_else(|| {
            SwapError::Crypto("degenerate aggregate Taproot internal key".into())
        })?;
    if agg_x == terms.btc_locker_internal_xonly || agg_x == adaptor_point_t.x_only_bytes() {
        return Err(SwapError::Crypto(
            "aggregate Taproot internal key collapsed to a single-party key; refusing".into(),
        ));
    }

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
        // Direct 1-hop BTC <-> EVM has no Monero leg; set non-zero sentinel for struct validation.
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
        agg_internal_xonly: agg_x,
        evm_params,
        adaptor_point_compressed: adaptor_point_t.to_compressed_bytes(),
        evm_refund_point_compressed: evm_refund_point_r.to_compressed_bytes(),
        min_remaining_to_t1_secs: min_remaining,
    })
}

/// Step 1 (EVM Depositor / Alice): ensure USDT-safe ERC-20 allowance and lock funds into
/// `MastercoinXmrEvmSwap.sol` on Arbitrum / EVM.
pub fn evm_depositor_lock_asset(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
) -> Result<EvmDepositorLockReceipt, SwapError> {
    let (approval_tx_hashes, evm_handle, journal_envelope) =
        evm_adapter.fund_erc20_lock_with_approve(&bundle.evm_params)?;
    Ok(EvmDepositorLockReceipt {
        approval_tx_hashes,
        evm_handle,
        journal_envelope,
    })
}

/// Step 1b (EVM Depositor / Alice): call `setReady(swap)` on `MastercoinXmrEvmSwap.sol`
/// to transition the escrow from `Stage.Pending` to `Stage.Ready` so Alice can no longer
/// early-abort `refund()` before `t0`. Required before Bob locks BTC if `now < t0`.
pub fn evm_depositor_mark_ready(
    evm_adapter: &EvmAdapter,
    bundle: &BtcEvmLockBundle,
    evm_handle: &EvmLockHandle,
) -> Result<String, SwapError> {
    evm_adapter
        .signal_xmr_locked_ready(&bundle.evm_params, evm_handle)?
        .ok_or_else(|| SwapError::InvalidState("EVM setReady returned no tx hash".into()))
}

/// Step 2 (BTC Locker / Bob): verify Alice's Arbitrum/EVM escrow lock is finalized (`safe`)
/// and irrevocable (`Stage.Ready`, or `Stage.Pending` with `finalized_block.timestamp >= t0`),
/// with matching `secp256k1` commitments and sufficient remaining claim window BEFORE funding
/// Bitcoin into the aggregate Taproot lock.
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
    let _verified = evm_adapter.verify_lock_finalized_same_curve(
        &bundle.evm_params,
        evm_handle,
        adaptor_point_t,
        evm_refund_point_r,
        bundle.min_remaining_to_t1_secs,
    )?;
    fund_taproot_lock(btc_rpc, &bundle.taproot_descriptor, btc_amount_sats)
}

/// Step 2b (BTC Locker / Bob): produce the BIP-340 aggregate-internal adaptor pre-signature
/// over Alice's Taproot key-path claim sighash.
pub fn btc_locker_presign_claim(
    btc_locker_internal_sk: Scalar,
    adaptor_point_t: AffinePoint,
    leg: &BitcoinTaprootLeg,
    nonce_seed: &[u8; 32],
) -> Result<([u8; 32], Bip340AdaptorPreSig), SwapError> {
    if !leg.agg_internal_claim {
        return Err(SwapError::InvalidState(
            "BTC <-> EVM Taproot claim MUST use aggregate internal key".into(),
        ));
    }
    let claim_sighash = leg.claim_sighash()?;
    let presig = bip340_adaptor_presign_agg_internal(
        btc_locker_internal_sk,
        adaptor_point_t,
        Some(&leg.descriptor.merkle_root),
        &claim_sighash,
        nonce_seed,
    )
    .map_err(SwapError::Crypto)?;
    Ok((claim_sighash, presig))
}

/// Step 3 (EVM Depositor / Alice): verify Bob's adaptor pre-signature, enforce the race-free
/// BTC claim safety window, complete the BIP-340 Taproot signature with `adaptor_secret_be`,
/// and broadcast the Bitcoin claim transaction (revealing `t` on Bitcoin).
pub fn evm_depositor_verify_and_claim_btc(
    btc_rpc: &BitcoinRpcClient,
    leg: &BitcoinTaprootLeg,
    adaptor_secret_be: &[u8; 32],
    current_btc_confs: u64,
    claim_safety_blocks: u32,
) -> Result<BroadcastTxResult, SwapError> {
    if !leg.agg_internal_claim {
        return Err(SwapError::InvalidState(
            "refusing non-aggregate Taproot claim".into(),
        ));
    }
    // Enforce reorg-safety floor before revealing adaptor secret `t` on Bitcoin:
    // mainnet enforces the 6-conf floor via effective_btc_sweep_min_confs; test
    // networks enforce leg.min_confs.max(1). Never allow 0-conf RBF double-spends!
    let required_min_confs = if leg.descriptor.network == TaprootNetwork::Mainnet {
        effective_btc_sweep_min_confs(leg.min_confs)
    } else {
        leg.min_confs.max(1)
    };
    if current_btc_confs < required_min_confs {
        return Err(SwapError::InsufficientConfirmations {
            have: current_btc_confs,
            need: required_min_confs,
        });
    }
    ensure_safe_btc_claim_window(
        current_btc_confs,
        leg.descriptor.refund_blocks,
        claim_safety_blocks,
    )?;
    let claim_sighash = leg.claim_sighash()?;
    if !bip340_adaptor_preverify_agg_internal(
        &leg.descriptor.output_xonly,
        leg.adaptor_point,
        &claim_sighash,
        &leg.adaptor_presig,
    ) {
        return Err(SwapError::InvalidProof(
            "BTC locker BIP-340 adaptor pre-signature failed verification".into(),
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

    let mut t_scalar = bip340_adaptor_extract_agg_internal(presig, &sig64, output_xonly, claim_sighash)
        .map_err(SwapError::Crypto)?;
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
    let secret = extract_secp_secret_from_confirmed_btc_claim(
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
    )?;
    let evm_claim_tx_hash = evm_adapter.claim_with_secret_s_b(
        &bundle.evm_params,
        evm_handle,
        &secret.0,
        evm_payout_to,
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
