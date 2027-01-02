//! Issue #30 Stage E — Live on-chain atomic swap execution engine.
//!
//! Wires together:
//! - Live Bitcoin/Omni Taproot funding + confirmation polling (`BitcoinRpcClient`)
//! - Live Monero stagenet/mainnet lock funding + confirmation polling (`MoneroWalletRpcClient`)
//! - Taproot key-path adaptor claim broadcast + confirmed witness secret extraction
//! - Automatic Monero lock sweeping (`generate_from_keys` -> `refresh` -> `sweep_all`)
//! - BIP-68 CSV Tapscript timeout refund execution
//! - Crash-safe journal persistence and post-crash resume/refund recovery

use std::fmt;
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction};

use crate::btc_rpc::BitcoinRpcClient;
use crate::dleq::{extract_cross_curve_scalar, map_secp_adaptor_secret_to_ed_scalar};
use crate::journal::{
    zeroize_slice, ConfirmedSpendProof, SwapJournal, SwapJournalRecord, SwapPhase, SwapRole,
};
use crate::monero_leg::{
    combine_monero_spend_keys, combine_monero_spend_keys_from_shares_be,
    encode_monero_standard_address, monero_public_from_secret_le, MoneroNetwork,
    MoneroWalletRpcClient,
};
use crate::omni_leg::{validate_omni_lock_form, OmniPropertyLeg};
use crate::secp340::{
    bip340_adaptor_extract, bip340_verify, mul_g_ct, AffinePoint, Bip340AdaptorPreSig, Scalar,
};
use crate::shielded_leg::ShieldedPoolLeg;
use crate::swap_leg::{ClaimArtifact, SwapError, SwapLeg};
use crate::taproot_leg::{
    complete_refund_adaptor, extract_maker_share_from_refund_sig, BitcoinTaprootLeg,
    TaprootLockDescriptor,
};

/// 32-byte secret buffer that zeroizes itself on [`Drop`].
#[derive(Clone, PartialEq, Eq)]
pub struct ZeroizingSecret(pub [u8; 32]);

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

impl fmt::Debug for ZeroizingSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ZeroizingSecret([redacted])")
    }
}

/// Minimum Bitcoin confirmations the maker must observe on the Taproot claim
/// transaction before sweeping the Monero lock (swap audit F3).
///
/// One confirmation left a routine reorg able to evict the claim after the XMR was
/// swept, racing the maker's CSV refund against the taker's claim rebroadcast. Six
/// confirmations is the standard Bitcoin settlement rule of thumb and puts the claim
/// beyond ordinary 1–2 block signet/mainnet reorgs; callers may configure more, never
/// less (see [`effective_btc_sweep_min_confs`]).
pub const DEFAULT_BTC_SWEEP_MIN_CONFS: u64 = 6;

/// Confirmation count actually enforced before a maker XMR sweep: the configured
/// value raised to at least [`DEFAULT_BTC_SWEEP_MIN_CONFS`].
pub fn effective_btc_sweep_min_confs(configured: u64) -> u64 {
    configured.max(DEFAULT_BTC_SWEEP_MIN_CONFS)
}

/// Observe `txid` and return a [`ConfirmedSpendProof`] only when confirmations
/// meet `floor`. `Ok(None)` means the spend is visible but still below the floor.
pub fn observe_confirmed_spend(
    btc_rpc: &BitcoinRpcClient,
    txid: &str,
    block_hash: Option<&str>,
    floor: u64,
) -> Result<Option<ConfirmedSpendProof>, SwapError> {
    let floor = floor.max(1);
    let confirmations = btc_rpc.get_raw_transaction_confirmations_in_block(txid, block_hash)?;
    if confirmations < floor {
        return Ok(None);
    }
    Ok(Some(ConfirmedSpendProof::from_observed(
        txid.to_string(),
        confirmations,
        floor,
    )?))
}

fn is_taproot_schnorr_sig(witness_item: &[u8]) -> bool {
    witness_item.len() == 64 || (witness_item.len() == 65 && witness_item[64] == 0x01)
}

fn settle_refund_at_confirmation_floor(
    rec: &mut SwapJournalRecord,
    btc_rpc: &BitcoinRpcClient,
    refund_txid: &str,
    block_hash: Option<&str>,
) -> Result<bool, SwapError> {
    rec.btc_refund_txid = Some(refund_txid.to_string());
    if let Some(bh) = block_hash.filter(|s| !s.is_empty()) {
        rec.btc_refund_block_hash = Some(bh.to_string());
    }
    let floor = effective_btc_sweep_min_confs(rec.btc_min_confs);
    match observe_confirmed_spend(btc_rpc, refund_txid, block_hash, floor) {
        Ok(Some(proof)) => {
            rec.phase = SwapPhase::BtcRefunded;
            rec.scrub_after_confirmed_spend(&proof)?;
            Ok(true)
        }
        Ok(None) | Err(_) => {
            rec.phase = SwapPhase::BtcRefundBroadcast;
            Ok(false)
        }
    }
}

/// Which kind of spend of the funding outpoint a witness represents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SpendKind {
    /// 1-element Taproot key-path claim witness.
    Claim,
    /// 4-element dual-key CSV Tapscript refund witness bound to this
    /// swap's exact refund script and control block.
    Refund,
    /// Anything else; never settle on it.
    Other,
}

fn classify_spend_witness(
    witness: &[Vec<u8>],
    refund_script: &[u8],
    control_block: &[u8],
) -> SpendKind {
    if witness.len() == 1 && is_taproot_schnorr_sig(&witness[0]) {
        SpendKind::Claim
    } else if witness.len() == 4
        && is_taproot_schnorr_sig(&witness[0])
        && is_taproot_schnorr_sig(&witness[1])
        && witness[2] == refund_script
        && witness[3] == control_block
    {
        SpendKind::Refund
    } else {
        SpendKind::Other
    }
}

/// Fetch `spend_txid` and classify its funding-outpoint input witness.
/// `None` on any lookup/parse/rebuild failure: callers must fail
/// closed (keep waiting) rather than settle on an unknown spend.
fn classify_spending_tx(
    rec: &SwapJournalRecord,
    btc_rpc: &BitcoinRpcClient,
    spend_txid: &str,
    block_hash: Option<&str>,
) -> Option<SpendKind> {
    let leg = rebuild_taproot_leg_from_journal(rec).ok()?;
    let raw_hex = btc_rpc
        .get_raw_transaction_hex_in_block(spend_txid, block_hash)
        .ok()?;
    let raw = hex::decode(&raw_hex).ok()?;
    let tx = Transaction::deserialize(&raw).ok()?;
    // Fail closed on a tx that does not spend this swap's funding
    // outpoint; never classify some other input's witness.
    let inp = tx
        .inputs
        .iter()
        .find(|i| i.previous_output == leg.funding_outpoint)?;
    Some(classify_spend_witness(
        &inp.witness,
        &leg.descriptor.refund_script,
        leg.descriptor.control_block.as_slice(),
    ))
}

/// Maximum blocks a spend scan may walk when the journal has no
/// funding height (shared with `btc_rpc::find_spending_txid_with_block_bounded`).
/// Bounds watchtower work per tick without capping per-block txs.
use crate::btc_rpc::MAX_SPEND_SCAN_BLOCKS;

/// Start height for a funding-spend scan: the journaled funding
/// height when present, otherwise a bounded recent window ending
/// at `tip`. Never an unbounded walk to genesis on a tall chain.
fn scan_start_height(funding_height: Option<u64>, tip: u64) -> u64 {
    match funding_height {
        Some(h) => h.min(tip),
        None => tip.saturating_sub(MAX_SPEND_SCAN_BLOCKS),
    }
}

/// Whether the funding UTXO is provably spent: `gettxout` with
/// `include_mempool = true` returning `Ok(None)` means neither the
/// active chain nor the mempool holds it unspent. Any other outcome
/// (unspent, RPC error, missing funding txid) is not proof of a
/// spend, so callers must not scan or settle on it.
fn funding_utxo_provably_spent(rec: &SwapJournalRecord, btc_rpc: &BitcoinRpcClient) -> bool {
    let Some(funding_txid) = rec.btc_funding_txid.as_deref().filter(|s| !s.is_empty()) else {
        return false;
    };
    let funding_vout = rec.btc_funding_vout.unwrap_or(0);
    matches!(btc_rpc.get_tx_out(funding_txid, funding_vout), Ok(None))
}

/// Whether the funding UTXO is spent in a CONFIRMED block:
/// `gettxout` with `include_mempool=false` returning `Ok(None)`.
/// Unlike [`funding_utxo_provably_spent`], a live 0-conf mempool
/// claim/refund does NOT count — it still reports unspent here.
fn funding_utxo_confirmed_spent(rec: &SwapJournalRecord, btc_rpc: &BitcoinRpcClient) -> bool {
    let Some(funding_txid) = rec.btc_funding_txid.as_deref().filter(|s| !s.is_empty()) else {
        return false;
    };
    let funding_vout = rec.btc_funding_vout.unwrap_or(0);
    matches!(
        btc_rpc.get_tx_out_confirmed(funding_txid, funding_vout),
        Ok(None)
    )
}

/// Bounded scan for the transaction spending the funding outpoint.
/// Callers must already know (or have just proven via
/// [`funding_utxo_provably_spent`]) that the UTXO is spent, because
/// the scan itself walks the mempool and blocks.
fn find_funding_spend_bounded(
    rec: &SwapJournalRecord,
    btc_rpc: &BitcoinRpcClient,
) -> Result<Option<(String, Option<String>)>, SwapError> {
    let funding_txid = rec.btc_funding_txid.as_deref().unwrap_or_default();
    if funding_txid.is_empty() {
        return Ok(None);
    }
    let funding_vout = rec.btc_funding_vout.unwrap_or(0);
    let tip = btc_rpc.get_block_count()?;
    let start_h = scan_start_height(rec.btc_funding_height, tip);
    // A spend already proven confirmed is found in blocks first via
    // `getblock <hash> 2` (1 RPC per block, bounded independently by
    // `MAX_SPEND_SCAN_BLOCKS`), so the common case never walks
    // `getrawmempool`. `MAX_SPEND_SCAN_TX_FETCHES` caps only mempool
    // raw-tx fetches so a full mempool never starves block discovery.
    let include_mempool = !funding_utxo_confirmed_spent(rec, btc_rpc);
    btc_rpc.find_spending_txid_with_block_bounded(
        funding_txid,
        funding_vout,
        start_h,
        include_mempool,
        crate::btc_rpc::MAX_SPEND_SCAN_TX_FETCHES,
    )
}

/// Rediscover the transaction that actually spends the funding
/// outpoint when it differs from a recorded (e.g. still 0-conf)
/// `recorded_txid`. `None` when no different spend is found or the
/// scan fails, so callers keep their previous waiting behaviour.
/// The 1-RPC `gettxout` precheck runs first: an unspent UTXO (in
/// chain or mempool) proves there is no other spend to find, so
/// the mempool/block scan never runs for still-unspent swaps.
fn rediscover_funding_spend(
    rec: &SwapJournalRecord,
    btc_rpc: &BitcoinRpcClient,
    recorded_txid: &str,
) -> Option<(String, Option<String>)> {
    // A recorded spend still in the mempool cannot coexist with a
    // conflicting spend of the same outpoint (mempool or chain):
    // there is nothing to rediscover, and scanning for one on
    // every normal 0-conf wait would walk the whole mempool.
    if btc_rpc.is_in_mempool(recorded_txid) {
        return None;
    }
    if !funding_utxo_provably_spent(rec, btc_rpc) {
        return None;
    }
    match find_funding_spend_bounded(rec, btc_rpc) {
        // `txid == recorded_txid` with a block hash is a real
        // rediscovery on `-txindex=0`: the recorded tx confirmed
        // but is unlookupable without its block hash.
        Ok(Some((txid, bhash))) if txid != recorded_txid || bhash.is_some() => {
            Some((txid, bhash))
        }
        _ => None,
    }
}

fn scrub_after_observed_spend(
    rec: &mut SwapJournalRecord,
    btc_rpc: &BitcoinRpcClient,
    txid: &str,
    block_hash: Option<&str>,
) -> Result<(), SwapError> {
    let floor = effective_btc_sweep_min_confs(rec.btc_min_confs);
    let observed = match observe_confirmed_spend(btc_rpc, txid, block_hash, floor) {
        Ok(v) => v,
        Err(_) if block_hash.is_none() => {
            match find_funding_spend_bounded(rec, btc_rpc)? {
                Some((found_txid, found_bhash)) => observe_confirmed_spend(
                    btc_rpc,
                    &found_txid,
                    found_bhash.as_deref(),
                    floor,
                )?,
                None => {
                    return Err(SwapError::InvalidState(
                        "confirmed spend required before scrubbing recovery secrets".to_string(),
                    ))
                }
            }
        }
        Err(e) => return Err(e),
    };
    match observed {
        Some(proof) => rec.scrub_after_confirmed_spend(&proof),
        None => Err(SwapError::InsufficientConfirmations {
            have: 0,
            need: floor,
        }),
    }
}

/// On-chain Bitcoin P2TR funding receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcFundingInfo {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub start_height: u64,
}

/// On-chain Monero lock funding receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmrFundingInfo {
    pub txid: String,
    pub restore_height: u64,
}

/// Result of broadcasting a Taproot key-path claim or CSV refund transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastTxResult {
    pub txid: String,
    pub raw_tx_hex: String,
}

/// Fund a P2TR Taproot lock address on-chain via `sendtoaddress` and locate its exact `(vout, value_sats)`.
pub fn fund_taproot_lock(
    btc_rpc: &BitcoinRpcClient,
    descriptor: &TaprootLockDescriptor,
    amount_sats: u64,
) -> Result<BtcFundingInfo, SwapError> {
    if amount_sats == 0 {
        return Err(SwapError::InvalidProof("amount_sats must be > 0".to_string()));
    }
    let start_height = btc_rpc.get_block_count()?;
    let txid = btc_rpc.send_to_address(&descriptor.address, amount_sats)?;
    let (vout, actual_sats) =
        btc_rpc.find_vout_for_script_pubkey(&txid, &descriptor.script_pubkey)?;
    if actual_sats < amount_sats {
        return Err(SwapError::InvalidProof(format!(
            "funded output {txid}:{vout} has {actual_sats} sats < expected {amount_sats} sats"
        )));
    }
    Ok(BtcFundingInfo {
        txid,
        vout,
        amount_sats: actual_sats,
        start_height,
    })
}

/// Poll `gettxout` until `(funding_txid, funding_vout)` is unspent, matches `expected_spk`,
/// carries `>= expected_sats`, and has `>= min_confs` confirmations.
pub fn poll_btc_lock_confirmations(
    btc_rpc: &BitcoinRpcClient,
    funding_txid: &str,
    funding_vout: u32,
    expected_spk: &[u8],
    expected_sats: u64,
    min_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<u64, SwapError> {
    let expected_spk_hex = hex::encode(expected_spk);
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(info) = btc_rpc.get_tx_out(funding_txid, funding_vout)? {
            if info.script_pubkey_hex != expected_spk_hex {
                return Err(SwapError::InvalidProof(format!(
                    "UTXO {funding_txid}:{funding_vout} scriptPubKey mismatch: got {}, expected {expected_spk_hex}",
                    info.script_pubkey_hex
                )));
            }
            if info.value_sats < expected_sats {
                return Err(SwapError::InvalidProof(format!(
                    "UTXO {funding_txid}:{funding_vout} underfunded: {} < {expected_sats} sats",
                    info.value_sats
                )));
            }
            if info.confirmations >= min_confs {
                return Ok(info.confirmations);
            }
        }
        if Instant::now() >= deadline {
            return Err(SwapError::InsufficientConfirmations {
                have: 0,
                need: min_confs,
            });
        }
        thread::sleep(poll_interval);
    }
}

/// Proof that the maker's Bitcoin lock was verified confirmed on-chain (swap audit F2).
///
/// Constructible only via [`verify_btc_lock_confirmed`], which checks the funding UTXO
/// is unspent, pays the expected lock script and amount, and has at least the required
/// confirmations. [`fund_monero_lock_after_btc_lock`] requires this token, so the
/// taker-side XMR funding path cannot run before the maker's BTC lock is confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedBtcLock {
    pub txid: String,
    pub vout: u32,
    pub confirmations: u64,
}

/// Verify the maker's Bitcoin lock is confirmed on-chain, returning the
/// [`VerifiedBtcLock`] token the XMR funding path requires.
#[allow(clippy::too_many_arguments)]
pub fn verify_btc_lock_confirmed(
    btc_rpc: &BitcoinRpcClient,
    funding_txid: &str,
    funding_vout: u32,
    expected_spk: &[u8],
    expected_sats: u64,
    min_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<VerifiedBtcLock, SwapError> {
    let confirmations = poll_btc_lock_confirmations(
        btc_rpc,
        funding_txid,
        funding_vout,
        expected_spk,
        expected_sats,
        min_confs,
        poll_interval,
        timeout,
    )?;
    Ok(VerifiedBtcLock {
        txid: funding_txid.to_string(),
        vout: funding_vout,
        confirmations,
    })
}

/// Fund a Monero lock address, gated on a verified-confirmed maker Bitcoin lock
/// (swap audit F2: safe funding order, enforced in code). Taker paths must use this
/// function; [`fund_monero_lock`] remains only as the low-level transfer primitive.
pub fn fund_monero_lock_after_btc_lock(
    xmr_rpc: &MoneroWalletRpcClient,
    lock_address: &str,
    amount_piconero: u64,
    _verified_btc_lock: &VerifiedBtcLock,
) -> Result<XmrFundingInfo, SwapError> {
    fund_monero_lock(xmr_rpc, lock_address, amount_piconero)
}

/// Proof that the taker verified the shielded-swap Monero lock target before
/// funding it (CP-10b): the 2-of-2 lock address was independently re-derived
/// and the conveyed lock view secret opens the quoted lock view key, so the
/// taker can scan and refund-sweep the lock after a maker abort. Minted only
/// by [`verify_shielded_xmr_funding_target`]; [`fund_monero_lock_after_shielded_verification`]
/// requires it and funds only the verified address and amount.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifiedShieldedXmrFunding {
    pub proposal_id: [u8; 32],
    pub lock_address: String,
    pub amount_piconero: u64,
}

/// Verify the pre-funding shielded lock bundle and mint the funding token.
/// Fails closed when the maker's lock address differs from the taker's
/// independently re-derived address, when the conveyed view secret does not
/// open the quoted view key, or when the amount is zero.
pub fn verify_shielded_xmr_funding_target(
    proposal_id: [u8; 32],
    expected_lock_address: &str,
    maker_lock_address: &str,
    lock_view_sk_le: &[u8; 32],
    quoted_view_pk: &[u8; 32],
    amount_piconero: u64,
) -> Result<VerifiedShieldedXmrFunding, SwapError> {
    if amount_piconero == 0 {
        return Err(SwapError::InvalidProof(
            "shielded XMR funding amount must be > 0".to_string(),
        ));
    }
    if expected_lock_address.is_empty() || maker_lock_address != expected_lock_address {
        return Err(SwapError::InvalidProof(
            "maker Monero lock address does not match taker-verified 2-of-2 lock address"
                .to_string(),
        ));
    }
    if crate::monero_leg::monero_public_from_secret_le(lock_view_sk_le) != *quoted_view_pk {
        return Err(SwapError::Crypto(
            "maker conveyed lock view secret does not match quoted maker_xmr_view_pk".to_string(),
        ));
    }
    Ok(VerifiedShieldedXmrFunding {
        proposal_id,
        lock_address: expected_lock_address.to_string(),
        amount_piconero,
    })
}

/// Fund a shielded-swap Monero lock, gated on [`VerifiedShieldedXmrFunding`]
/// (CP-10b). Refuses — before any wallet RPC — when the requested address or
/// amount differs from the verified bundle, so XMR can never be sent to an
/// unverified lock address ahead of shielded-lock verification.
pub fn fund_monero_lock_after_shielded_verification(
    xmr_rpc: &MoneroWalletRpcClient,
    verified: &VerifiedShieldedXmrFunding,
    lock_address: &str,
    amount_piconero: u64,
) -> Result<XmrFundingInfo, SwapError> {
    if lock_address != verified.lock_address || amount_piconero != verified.amount_piconero {
        return Err(SwapError::InvalidProof(
            "XMR funding refused: target does not match the verified shielded lock bundle"
                .to_string(),
        ));
    }
    fund_monero_lock(xmr_rpc, &verified.lock_address, verified.amount_piconero)
}

/// Fund a Monero lock address on-chain via `monero-wallet-rpc` `transfer`.
///
/// Low-level primitive with no funding-order check: taker swap paths must go through
/// [`fund_monero_lock_after_btc_lock`] so XMR is never funded before the maker's
/// Bitcoin lock is verified confirmed.
pub fn fund_monero_lock(
    xmr_rpc: &MoneroWalletRpcClient,
    lock_address: &str,
    amount_piconero: u64,
) -> Result<XmrFundingInfo, SwapError> {
    if amount_piconero == 0 {
        return Err(SwapError::InvalidProof(
            "amount_piconero must be > 0".to_string(),
        ));
    }
    let height = xmr_rpc.get_height()?;
    // Subtract a small safety margin so `generate_from_keys` never misses the lock block.
    let restore_height = height.saturating_sub(2);
    let txid = xmr_rpc.transfer(lock_address, amount_piconero)?;
    Ok(XmrFundingInfo {
        txid,
        restore_height,
    })
}

/// Poll `monero-wallet-rpc` until an incoming transfer to `lock_address` with `>= expected_piconero`
/// has `>= min_confs` confirmations.
pub fn poll_xmr_lock_confirmations(
    xmr_rpc: &MoneroWalletRpcClient,
    lock_address: &str,
    expected_piconero: u64,
    min_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<(String, u64), SwapError> {
    let deadline = Instant::now() + timeout;
    let mut best_confs = 0u64;
    loop {
        let _ = xmr_rpc.refresh();
        let transfers = xmr_rpc.get_incoming_transfers()?;
        if let Some(m) = transfers
            .into_iter()
            .filter(|t| t.is_unencumbered_lock_candidate(lock_address, expected_piconero))
            .max_by_key(|t| t.confirmations)
        {
            best_confs = m.confirmations;
            if m.is_safe_lock(lock_address, expected_piconero, min_confs) {
                return Ok((m.txid, m.confirmations));
            }
        }
        if Instant::now() >= deadline {
            return Err(SwapError::InsufficientConfirmations {
                have: best_confs,
                need: min_confs,
            });
        }
        thread::sleep(poll_interval);
    }
}

/// Complete the Taproot key-path adaptor claim using `adaptor_secret_be` and broadcast it via `sendrawtransaction`.
pub fn broadcast_taproot_claim(
    btc_rpc: &BitcoinRpcClient,
    leg: &BitcoinTaprootLeg,
    adaptor_secret_be: &[u8; 32],
) -> Result<BroadcastTxResult, SwapError> {
    let claim = leg.claim_with_secret(adaptor_secret_be)?;
    let txid = btc_rpc.send_raw_transaction(&claim.txid_or_hex)?;
    Ok(BroadcastTxResult {
        txid,
        raw_tx_hex: claim.txid_or_hex,
    })
}

/// Poll until `claim_txid` has `>= min_confs` confirmations on-chain (passing optional
/// `block_hash` so standard `bitcoind` nodes with `-txindex=0` succeed), fetch its raw bytes,
/// verify its 64-byte BIP-340 Taproot key-path witness signature, extract the adaptor scalar `t`,
/// and verify cross-curve equality against BOTH `expected_t_secp` and `expected_t_ed`.
#[allow(clippy::too_many_arguments)]
pub fn extract_secret_from_confirmed_taproot_tx_in_block(
    btc_rpc: &BitcoinRpcClient,
    claim_txid: &str,
    block_hash: Option<&str>,
    output_xonly: &[u8; 32],
    claim_sighash: &[u8; 32],
    presig: &Bip340AdaptorPreSig,
    expected_t_secp: &[u8; 33],
    expected_t_ed: &[u8; 32],
    min_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<ZeroizingSecret, SwapError> {
    let deadline = Instant::now() + timeout;
    loop {
        match btc_rpc.get_raw_transaction_confirmations_in_block(claim_txid, block_hash) {
            Ok(confs) if confs >= min_confs => break,
            Ok(_) | Err(_) => {
                if Instant::now() >= deadline {
                    return Err(SwapError::InsufficientConfirmations {
                        have: 0,
                        need: min_confs,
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
            "claim tx {claim_txid} witness item must be 64-byte BIP-340 sig, got {} bytes",
            sig_vec.len()
        )));
    }
    let mut sig64 = [0u8; 64];
    sig64.copy_from_slice(sig_vec);

    if !bip340_verify(output_xonly, claim_sighash, &sig64) {
        return Err(SwapError::InvalidProof(format!(
            "claim tx {claim_txid} witness signature failed BIP-340 verification"
        )));
    }

    // Accept either the legacy solo-internal extraction or the
    // aggregate-internal extraction (712-F2); the cross-curve check
    // against both expected points below is the binding verification.
    let mut t_secp = match bip340_adaptor_extract(presig, &sig64) {
        Ok(t) if extract_cross_curve_scalar(t, expected_t_secp, expected_t_ed).is_some() => t,
        _ => crate::secp340::bip340_adaptor_extract_agg_internal(
            presig,
            &sig64,
            output_xonly,
            claim_sighash,
        )
        .map_err(SwapError::Crypto)?,
    };
    let cross_ok = extract_cross_curve_scalar(t_secp, expected_t_secp, expected_t_ed).is_some();
    let t_be = t_secp.to_be_bytes();
    t_secp.zeroize();
    if !cross_ok {
        let mut bad = t_be;
        zeroize_slice(&mut bad);
        return Err(SwapError::InvalidProof(
            "extracted adaptor secret failed cross-curve secp256k1 <-> Ed25519 verification"
                .to_string(),
        ));
    }

    Ok(ZeroizingSecret(t_be))
}

/// Poll until `claim_txid` has `>= min_confs` confirmations on-chain, fetch its raw bytes,
/// verify its 64-byte BIP-340 Taproot key-path witness signature, extract the adaptor scalar `t`,
/// and verify cross-curve equality against BOTH `expected_t_secp` and `expected_t_ed`.
#[allow(clippy::too_many_arguments)]
pub fn extract_secret_from_confirmed_taproot_tx(
    btc_rpc: &BitcoinRpcClient,
    claim_txid: &str,
    output_xonly: &[u8; 32],
    claim_sighash: &[u8; 32],
    presig: &Bip340AdaptorPreSig,
    expected_t_secp: &[u8; 33],
    expected_t_ed: &[u8; 32],
    min_confs: u64,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<ZeroizingSecret, SwapError> {
    extract_secret_from_confirmed_taproot_tx_in_block(
        btc_rpc,
        claim_txid,
        None,
        output_xonly,
        claim_sighash,
        presig,
        expected_t_secp,
        expected_t_ed,
        min_confs,
        poll_interval,
        timeout,
    )
}

/// Derive the combined Monero spend key `(local_spend_share + t) mod L`, import the lock wallet
/// via `monero-wallet-rpc` `generate_from_keys` (falling back to `open_wallet` if the deterministic
/// wallet file already exists from an earlier interrupted attempt), refresh, optionally wait for
/// unlock (10 confs), and sweep the locked XMR to `claim_dest_address`.
#[allow(clippy::too_many_arguments)]
pub fn sweep_monero_lock_with_secret(
    xmr_rpc: &MoneroWalletRpcClient,
    network: MoneroNetwork,
    lock_spend_pk: &[u8; 32],
    lock_view_pk: &[u8; 32],
    local_spend_share_le: Option<&[u8; 32]>,
    view_sk_le: &[u8; 32],
    restore_height: u64,
    wallet_filename: &str,
    wallet_password: &str,
    claim_dest_address: &str,
    adaptor_secret_be: &[u8; 32],
    wait_for_unlock: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<String, SwapError> {
    let mut combined_sk_le = combine_monero_spend_keys(local_spend_share_le, adaptor_secret_be)?;
    let derived_spend_pk = monero_public_from_secret_le(&combined_sk_le);
    if derived_spend_pk != *lock_spend_pk {
        zeroize_slice(&mut combined_sk_le);
        return Err(SwapError::InvalidProof(
            "derived Monero spend key does not match lock_spend_pk".to_string(),
        ));
    }
    if monero_public_from_secret_le(view_sk_le) != *lock_view_pk {
        zeroize_slice(&mut combined_sk_le);
        return Err(SwapError::InvalidProof(
            "Monero view_sk_le does not match lock_view_pk".to_string(),
        ));
    }

    let lock_addr = encode_monero_standard_address(network, lock_spend_pk, lock_view_pk);
    let mut spend_hex = hex::encode(&combined_sk_le);
    let mut view_hex = hex::encode(view_sk_le);
    zeroize_slice(&mut combined_sk_le);

    let gen_res = xmr_rpc.generate_from_keys(
        wallet_filename,
        &lock_addr,
        &spend_hex,
        &view_hex,
        wallet_password,
        restore_height,
    );
    // Zeroize hex copies of private keys immediately.
    unsafe {
        zeroize_slice(spend_hex.as_bytes_mut());
        zeroize_slice(view_hex.as_bytes_mut());
    }
    match gen_res {
        Ok(()) => {}
        Err(gen_err) => {
            xmr_rpc
                .open_wallet(wallet_filename, wallet_password)
                .map_err(|open_err| {
                    SwapError::Rpc(format!(
                        "generate_from_keys failed ({gen_err}) and open_wallet fallback failed ({open_err})"
                    ))
                })?;
        }
    }
    xmr_rpc.refresh()?;

    if wait_for_unlock {
        let deadline = Instant::now() + timeout;
        loop {
            let _ = xmr_rpc.refresh();
            let (_bal, unlocked) = xmr_rpc.get_balance()?;
            if unlocked > 0 {
                break;
            }
            if Instant::now() >= deadline {
                return Err(SwapError::InsufficientConfirmations { have: 0, need: 10 });
            }
            thread::sleep(poll_interval);
        }
    }

    xmr_rpc.sweep_all(claim_dest_address)
}

/// Wait until the funding UTXO reaches the BIP-68 CSV maturity
/// (`need_confs` confirmations). If the UTXO is already spent (for
/// example by a counterparty Taproot claim), returns an error so the
/// caller can locate the claim transaction and extract `t` instead.
fn wait_for_csv_maturity(
    btc_rpc: &BitcoinRpcClient,
    funding_outpoint: &OutPoint,
    need_confs: u64,
    spent_message: &str,
    wait_for_csv: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<(), SwapError> {
    let funding_txid = funding_outpoint.display_txid();
    let funding_vout = funding_outpoint.vout;
    let deadline = Instant::now() + timeout;

    loop {
        let Some(utxo) = btc_rpc.get_tx_out(&funding_txid, funding_vout)? else {
            return Err(SwapError::InvalidState(format!(
                "{spent_message} {funding_txid}:{funding_vout}"
            )));
        };
        if utxo.confirmations >= need_confs {
            return Ok(());
        }
        if !wait_for_csv || Instant::now() >= deadline {
            return Err(SwapError::InsufficientConfirmations {
                have: utxo.confirmations,
                need: need_confs,
            });
        }
        thread::sleep(poll_interval);
    }
}

/// Execute the BIP-68 CSV Tapscript refund after `descriptor.refund_blocks` confirmations.
///
/// Single-key form: only usable with a single-key refund descriptor
/// ([`TaprootLockDescriptor::derive`]); on a dual-key descriptor
/// `build_refund` fails closed — use [`execute_csv_refund_dual`].
pub fn execute_csv_refund(
    btc_rpc: &BitcoinRpcClient,
    leg: &BitcoinTaprootLeg,
    wait_for_csv: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<BroadcastTxResult, SwapError> {
    wait_for_csv_maturity(
        btc_rpc,
        &leg.funding_outpoint,
        leg.descriptor.refund_blocks as u64,
        "funding UTXO is already spent or unknown; inspect spending tx for adaptor secret:",
        wait_for_csv,
        poll_interval,
        timeout,
    )?;
    let refund = leg.build_refund()?;
    let txid = btc_rpc.send_raw_transaction(&refund.txid_or_hex)?;
    Ok(BroadcastTxResult {
        txid,
        raw_tx_hex: refund.txid_or_hex,
    })
}

/// Execute the dual-key BIP-68 CSV Tapscript refund (737-F2): maker refund
/// signature plus the taker's adaptor-completed refund signature.
/// Broadcasting reveals the maker's Monero spend share to the taker, which
/// is the taker's unilateral XMR refund path.
pub fn execute_csv_refund_dual(
    btc_rpc: &BitcoinRpcClient,
    leg: &BitcoinTaprootLeg,
    taker_refund_xonly: &[u8; 32],
    taker_completed_sig: &[u8; 64],
    wait_for_csv: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<BroadcastTxResult, SwapError> {
    wait_for_csv_maturity(
        btc_rpc,
        &leg.funding_outpoint,
        leg.descriptor.refund_blocks as u64,
        "funding UTXO is already spent or unknown; inspect spending tx for adaptor secret:",
        wait_for_csv,
        poll_interval,
        timeout,
    )?;
    let refund = leg.build_refund_dual(taker_refund_xonly, taker_completed_sig)?;
    let txid = btc_rpc.send_raw_transaction(&refund.txid_or_hex)?;
    Ok(BroadcastTxResult {
        txid,
        raw_tx_hex: refund.txid_or_hex,
    })
}

/// Reconstruct a [`BitcoinTaprootLeg`] from a persisted [`SwapJournalRecord`], verifying
/// deterministic Taproot descriptor parity before allowing any claim or refund.
///
/// 737-F2: the descriptor is always re-derived in its dual-key refund
/// form. A journal record without a taker refund key describes a legacy
/// 1-key maker refund lock; rebuilding it here would resurrect the maker
/// solo sweep, so it fails closed instead.
pub fn rebuild_taproot_leg_from_journal(
    rec: &SwapJournalRecord,
) -> Result<BitcoinTaprootLeg, SwapError> {
    let taker_refund_xonly = rec.taker_refund_xonly.ok_or_else(|| {
        SwapError::InvalidState(
            "journal record has no taker refund key; refusing to rebuild a legacy single-key refund lock"
                .to_string(),
        )
    })?;
    let desc = TaprootLockDescriptor::derive_dual_refund(
        rec.btc_network,
        rec.btc_internal_xonly,
        rec.btc_refund_xonly,
        taker_refund_xonly,
        rec.csv_refund_blocks,
    )?;
    if desc.output_xonly != rec.btc_output_xonly || desc.address != rec.btc_p2tr_address {
        return Err(SwapError::InvalidProof(
            "journal Taproot descriptor does not match persisted output_xonly/address".to_string(),
        ));
    }

    let funding_txid = rec
        .btc_funding_txid
        .as_deref()
        .ok_or_else(|| SwapError::InvalidState("journal missing btc_funding_txid".to_string()))?;
    let funding_vout = rec
        .btc_funding_vout
        .ok_or_else(|| SwapError::InvalidState("journal missing btc_funding_vout".to_string()))?;
    let funding_sats = rec.btc_funding_sats.unwrap_or(rec.btc_amount_sats);
    let funding_outpoint = OutPoint::from_display_hex(funding_txid, funding_vout)
        .map_err(|e| SwapError::InvalidState(format!("invalid journal funding_txid: {e}")))?;

    let adaptor_point = parse_secp_compressed(&rec.t_secp)
        .ok_or_else(|| SwapError::InvalidProof("invalid t_secp in journal".to_string()))?;
    let presig = rec.presig.clone().unwrap_or(Bip340AdaptorPreSig {
        r_compressed: [0x02; 33],
        s_hat: [0u8; 32],
        negated_t: false,
    });

    let maker_refund_sk = match rec.secrets.btc_refund_sk_be {
        Some(sk_bytes) => Some(
            Scalar::from_be_bytes_exact(&sk_bytes)
                .ok_or_else(|| SwapError::Crypto("invalid btc_refund_sk in journal".to_string()))?,
        ),
        None => None,
    };

    Ok(BitcoinTaprootLeg {
        descriptor: desc,
        funding_outpoint,
        funding_amount_sats: funding_sats,
        funding_confirmations: 0,
        min_confs: rec.btc_min_confs,
        claim_dest_script_pubkey: rec.btc_claim_dest_spk.clone().unwrap_or_default(),
        refund_dest_script_pubkey: rec.btc_refund_dest_spk.clone().unwrap_or_default(),
        fee_sats: rec.btc_fee_sats,
        adaptor_point,
        adaptor_presig: presig,
        maker_refund_sk,
        agg_internal_claim: rec.agg_internal_claim,
    })
}

/// Reconstruct an [`OmniPropertyLeg`] from a persisted [`SwapJournalRecord`] + [`crate::journal::OmniJournalMeta`].
pub fn rebuild_omni_leg_from_journal(
    rec: &SwapJournalRecord,
    omni: crate::journal::OmniJournalMeta,
) -> Result<OmniPropertyLeg, SwapError> {
    // 742-F1: a journaled mainnet Omni P2TR+CSV lock must never be
    // resurrected into a usable leg.
    validate_omni_lock_form(rec.btc_network)?;
    let base = rebuild_taproot_leg_from_journal(rec)?;
    Ok(OmniPropertyLeg {
        property_id: omni.property_id,
        property_amount: omni.property_amount,
        descriptor: base.descriptor,
        funding_outpoint: base.funding_outpoint,
        funding_btc_sats: base.funding_amount_sats,
        funding_confirmations: base.funding_confirmations,
        min_confs: base.min_confs,
        claim_dest_script_pubkey: base.claim_dest_script_pubkey,
        refund_dest_script_pubkey: base.refund_dest_script_pubkey,
        fee_sats: base.fee_sats,
        adaptor_point: base.adaptor_point,
        adaptor_presig: base.adaptor_presig,
        maker_refund_sk: base.maker_refund_sk,
            agg_internal_claim: base.agg_internal_claim,
    })
}

/// Complete the taker's journaled refund adaptor pre-signature with the
/// maker's journaled Monero spend share (737-F2). Fails closed — before
/// any RPC — when the record lacks the taker refund key, the verified
/// refund pre-signature, or the share secret, or when the share secret
/// does not open the journaled share secp point. The returned signature
/// is the taker half of the dual-key CSV refund witness; broadcasting it
/// is what reveals the share to the taker.
fn completed_taker_refund_sig_from_journal(
    rec: &SwapJournalRecord,
) -> Result<([u8; 32], [u8; 64]), SwapError> {
    let taker_refund_xonly = rec.taker_refund_xonly.ok_or_else(|| {
        SwapError::InvalidState(
            "journal record has no taker refund key; dual-key refund cannot be built".to_string(),
        )
    })?;
    let refund_presig = rec.refund_presig.as_ref().ok_or_else(|| {
        SwapError::InvalidState(
            "journal record has no verified refund presig; dual-key refund cannot be built"
                .to_string(),
        )
    })?;
    let share_le = rec.secrets.xmr_spend_share_le.ok_or_else(|| {
        SwapError::InvalidState(
            "journal record has no maker spend-share secret to complete the refund presig"
                .to_string(),
        )
    })?;
    let mut share_be = share_le;
    share_be.reverse();
    let share_scalar = Scalar::from_be_bytes_exact(&share_be);
    zeroize_slice(&mut share_be);
    let mut share_scalar = share_scalar.ok_or_else(|| {
        SwapError::Crypto("journal maker spend share is not a valid secp256k1 scalar".to_string())
    })?;
    if share_scalar.is_zero() {
        return Err(SwapError::Crypto(
            "journal maker spend share is zero".to_string(),
        ));
    }
    let share_point = mul_g_ct(share_scalar);
    if let Some(expected) = rec.maker_share_secp {
        if share_point.to_compressed_bytes() != expected {
            share_scalar.zeroize();
            return Err(SwapError::InvalidProof(
                "journal maker spend share secret does not match journaled share secp point"
                    .to_string(),
            ));
        }
    }
    let completed = complete_refund_adaptor(refund_presig, share_scalar, share_point);
    share_scalar.zeroize();
    let completed = completed?;
    Ok((taker_refund_xonly, completed))
}

/// Broadcast the taker's deterministically rebuilt claim, branching
/// on the journaled asset: an `L1Omni` presig commits to the Omni
/// Class C claim template (`OmniPropertyLeg::claim_sighash`), so it
/// must be completed against that template — completing it against
/// the plain BTC template fails BIP-340 verification every time.
/// Callers must have proven the funding UTXO unspent, a journaled
/// presig present, and a non-empty claim destination.
fn broadcast_journaled_taker_claim(
    btc_rpc: &BitcoinRpcClient,
    rec: &SwapJournalRecord,
    leg: &BitcoinTaprootLeg,
    t_be: &[u8; 32],
) -> Result<BroadcastTxResult, SwapError> {
    if let Some(omni_meta) = rec.omni_property {
        let omni_leg = rebuild_omni_leg_from_journal(rec, omni_meta)?;
        broadcast_omni_taproot_claim(btc_rpc, &omni_leg, t_be)
    } else {
        broadcast_taproot_claim(btc_rpc, leg, t_be)
    }
}

/// Resume a persisted swap (`L1Btc`, `L1Omni`, or `ShieldedPool`) after a crash/restart:
/// - **ShieldedPool mode:**
///   * If `force_refund == true`, executes `POST /v2/swap/refund` on `ShieldedPoolServer`.
///   * Otherwise, polls `GET /v2/swap/<swap_id>` for a settled claim, extracts `t = s - s_hat (mod N)`
///     with cross-curve `secp256k1 <-> Ed25519` verification, and sweeps the 2-of-2 Monero lock.
/// - **L1Omni mode:**
///   * If `force_refund == true`, executes `execute_omni_csv_refund_dual` (constructing the Class C
///     `OP_RETURN` SimpleSend refund so Omni tokens return to `btc_refund_dest_spk`, never burned!).
///   * Otherwise, extracts `t` from the confirmed Taproot claim witness and sweeps Monero.
/// - **L1Btc mode:**
///   * If `force_refund == true`, executes `execute_csv_refund_dual`.
///   * Otherwise, extracts `t` from the confirmed Taproot claim witness and sweeps Monero.
/// - For the L1 modes, if `rec.secrets.adaptor_secret_be` was already durably persisted (for
///   example by `POST /swap/settle` or an earlier interrupted sweep), cross-curve parity is
///   validated and the resume proceeds directly to the Monero lock sweep without requiring
///   `bitcoind` `-txindex`; otherwise `gettxout` is checked first (failing fast in 1 RPC call
///   if the funding UTXO is still unspent) before locating the spending claim tx with its
///   confirming `block_hash`.
pub fn resume_swap_from_journal(
    journal: &SwapJournal,
    swap_id: &[u8; 32],
    btc_rpc: &BitcoinRpcClient,
    xmr_rpc: Option<&MoneroWalletRpcClient>,
    force_refund: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<SwapJournalRecord, SwapError> {
    let mut rec = journal.load(swap_id)?;
    if rec.phase.is_terminal() {
        return Ok(rec);
    }

    // 1. Shielded Pool crash recovery (`sBTC`, `sMSC`, `sUSDT`, Smart Property <-> XMR)
    if let Some(sh) = rec.shielded_swap.clone() {
        let leg = ShieldedPoolLeg {
            pool_addr: sh.pool_addr,
            expected_pool_id: sh.expected_pool_id,
            socks5_proxy: btc_rpc.socks5_proxy.clone(),
            swap_id: sh.shielded_swap_id,
            asset_id: sh.asset_id,
            expected_amount: sh.shielded_amount,
            t_secp: rec.t_secp,
            expected_t_ed: Some(rec.t_ed),
            taker_msc1_address: sh.taker_msc1_address,
            taker_wallet: None,
            maker_wallet: None,
        };
        if force_refund {
            let refund_art = leg.build_refund()?;
            rec.btc_refund_txid = Some(refund_art.txid_or_hex);
            rec.phase = SwapPhase::BtcRefunded;
            rec.scrub_after_shielded_pool_settlement();
            journal.save(&rec)?;
            return Ok(rec);
        }
        let secret = extract_secret_from_shielded_pool_claim(&leg, poll_interval, timeout)?;
        rec.btc_claim_txid = Some(hex::encode(&sh.shielded_swap_id));
        rec.phase = SwapPhase::BtcClaimed;
        rec.secrets.adaptor_secret_be = Some(secret.0);
        journal.save(&rec)?;

        if let (Some(xmr_rpc), Some(view_sk_le), Some(dest_addr)) = (
            xmr_rpc,
            rec.secrets.xmr_view_sk_le,
            rec.xmr_claim_dest_address.clone(),
        ) {
            let wallet_name = format!("swap-sweep-{}", &hex::encode(&rec.swap_id)[..16]);
            let sweep_txid = sweep_monero_lock_with_secret(
                xmr_rpc,
                rec.xmr_network,
                &rec.xmr_lock_spend_pk,
                &rec.xmr_lock_view_pk,
                rec.secrets.xmr_spend_share_le.as_ref(),
                &view_sk_le,
                rec.xmr_restore_height.unwrap_or(0),
                &wallet_name,
                "",
                &dest_addr,
                &secret.0,
                true,
                poll_interval,
                timeout,
            )?;
            rec.xmr_sweep_txid = Some(sweep_txid);
            rec.phase = SwapPhase::XmrSwept;
            rec.scrub_after_shielded_pool_settlement();
            journal.save(&rec)?;
        }
        return Ok(rec);
    }

    // A spend rediscovered by the early `BtcRefundBroadcast` handler,
    // forwarded (with its block hash) to Maker claim recovery below so
    // `-txindex=0` nodes need no second scan.
    let mut prediscovered_spend: Option<(String, Option<String>)> = None;

    // Broadcast-but-unconfirmed CSV refund: re-check the confirmation floor
    // before any terminal transition. Watchtower must keep polling this phase.
    // Maker-only: only Maker code broadcasts a CSV refund, and a Taker
    // record in this phase must keep its own claim/refund recovery below
    // instead of being settled (and scrubbed) as a Maker refund.
    if rec.role == SwapRole::Maker && rec.phase == SwapPhase::BtcRefundBroadcast {
        if let Some(refund_txid) = rec.btc_refund_txid.clone() {
            match observe_confirmed_spend(
                btc_rpc,
                &refund_txid,
                rec.btc_refund_block_hash.as_deref(),
                effective_btc_sweep_min_confs(rec.btc_min_confs),
            ) {
                Ok(Some(proof)) => {
                    rec.phase = SwapPhase::BtcRefunded;
                    rec.scrub_after_confirmed_spend(&proof)?;
                    journal.save(&rec)?;
                    return Ok(rec);
                }
                Ok(None) | Err(_) => {
                    // Below the floor, OR unlookupable: an evicted
                    // never-mined refund errors on every node, and a
                    // confirmed refund errors on `-txindex=0`
                    // without a block hash. Both need the same
                    // rediscovery + classification below; falling
                    // through unclassified would feed a confirmed
                    // CSV refund witness into claim extraction.
                    // The recorded refund is still below the floor.
                    // At >= 1 confirmation it is in the active chain,
                    // so no different tx can spend the same outpoint
                    // there: keep waiting without rescanning the whole
                    // mempool/chain on every watchtower tick. Only a
                    // 0-conf (or unlookupable) recorded refund may have
                    // been displaced by a different spend (a replaced
                    // refund, or the counterparty's claim winning the
                    // race); rediscover the real spend then.
                    let recorded_confs = btc_rpc
                        .get_raw_transaction_confirmations_in_block(
                            &refund_txid,
                            rec.btc_refund_block_hash.as_deref(),
                        );
                    if matches!(recorded_confs, Ok(confs) if confs >= 1) {
                        journal.save(&rec)?;
                        return Ok(rec);
                    }
                    match rediscover_funding_spend(&rec, btc_rpc, &refund_txid) {
                        Some((found_txid, found_bhash)) => match classify_spending_tx(
                            &rec,
                            btc_rpc,
                            &found_txid,
                            found_bhash.as_deref(),
                        ) {
                            Some(SpendKind::Refund) => {
                                settle_refund_at_confirmation_floor(
                                    &mut rec,
                                    btc_rpc,
                                    &found_txid,
                                    found_bhash.as_deref(),
                                )?;
                                journal.save(&rec)?;
                                return Ok(rec);
                            }
                            Some(SpendKind::Claim) => {
                                // Counterparty claim, not our refund:
                                // adopt it and fall through to the claim
                                // recovery below. Never settle/scrub as
                                // a refund on a claim spend. Keep the
                                // recorded refund txid until the claim
                                // reaches the floor: if the claim is
                                // evicted/reorged and our refund later
                                // confirms, recovery must still find it.
                                rec.btc_claim_txid = Some(found_txid.clone());
                                if let Some(bh) = &found_bhash {
                                    rec.btc_claim_block_hash = Some(bh.clone());
                                }
                                prediscovered_spend = Some((found_txid, found_bhash));
                                journal.save(&rec)?;
                            }
                            _ => {
                                // Unknown/unclassifiable spend: fail
                                // closed and keep waiting on the
                                // recorded refund.
                                journal.save(&rec)?;
                                return Ok(rec);
                            }
                        },
                        None => {
                            // No different spend exists. When the
                            // caller demands a refund (watchtower
                            // `force_refund`) and `gettxout`
                            // (include_mempool) proves the funding
                            // UTXO unspent again — e.g. the recorded
                            // refund was reorged out or evicted, which
                            // `-txindex=1` nodes still report as
                            // `Ok(0)` — fall through so the refund is
                            // rebroadcast instead of waiting forever
                            // on a dead txid.
                            let funding_txid =
                                rec.btc_funding_txid.as_deref().unwrap_or_default();
                            let funding_vout = rec.btc_funding_vout.unwrap_or(0);
                            let provably_unspent = !funding_txid.is_empty()
                                && matches!(
                                    btc_rpc.get_tx_out(funding_txid, funding_vout),
                                    Ok(Some(_))
                                );
                            if !(force_refund && provably_unspent) {
                                journal.save(&rec)?;
                                return Ok(rec);
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. L1 Omni / L1 BTC Taproot crash recovery — Taker role (MSC-HIGH-02):
    // Taker's journal persists `adaptor_secret_be = Some(t)` from inception, so it MUST NOT
    // enter the Maker's `adaptor_secret_be` claim-sweep fast path or broadcast a Maker CSV refund.
    // Instead, inspect the on-chain spend of the funding outpoint:
    // - 1-element 64-byte Taproot key-path witness -> Taker's own BTC claim (`SwapPhase::BtcClaimed`).
    // - 4-element dual-key CSV Tapscript refund witness -> extract `s_maker` from witness[0] via
    //   `extract_maker_share_from_refund_sig`, combine `(t, s_maker)`, sweep locked XMR to
    //   `rec.xmr_refund_dest_address`, and transition to `SwapPhase::XmrRefunded`.
    if rec.role == SwapRole::Taker && rec.secrets.xmr_spend_share_le.is_none() {
        let leg = rebuild_taproot_leg_from_journal(&rec)?;
        let (mut spend_txid, mut spend_bhash) = if let Some(ref txid) = rec.btc_refund_txid {
            (txid.clone(), rec.btc_refund_block_hash.clone())
        } else if let Some(ref txid) = rec.btc_claim_txid {
            (txid.clone(), rec.btc_claim_block_hash.clone())
        } else {
            let funding_txid = rec.btc_funding_txid.as_deref().unwrap_or_default();
            let funding_vout = rec.btc_funding_vout.unwrap_or(0);
            if let Some(utxo) = btc_rpc.get_tx_out(funding_txid, funding_vout)? {
                if rec.btc_funding_height.is_none() && utxo.confirmations > 0 {
                    if let Ok(tip) = btc_rpc.get_block_count() {
                        rec.btc_funding_height =
                            Some(tip.saturating_sub(utxo.confirmations.saturating_sub(1)));
                        let _ = journal.save(&rec);
                    }
                }
                // Crash window: the taker journaled its verified
                // claim presig and adaptor secret but crashed before
                // persisting `btc_claim_txid`. The daemon saves that
                // presig while the phase is still `XmrFunded` (it
                // only sets `BtcClaimed` on the same save as the
                // claim txid), so both phases must be accepted here.
                // The UTXO is provably unspent (chain + mempool), so
                // no claim reached the network: rebuild and
                // broadcast it now instead of failing recovery on
                // every tick. `presig.is_some()` is load-bearing:
                // the daemon leaves it `None` until the presig is
                // verified against the claim sighash.
                let claim_dest_ready = rec
                    .btc_claim_dest_spk
                    .as_ref()
                    .map(|s| !s.is_empty())
                    .unwrap_or(false);
                if matches!(rec.phase, SwapPhase::XmrFunded | SwapPhase::BtcClaimed)
                    && rec.presig.is_some()
                    && claim_dest_ready
                {
                    if let Some(t_be) = rec.secrets.adaptor_secret_be {
                        let rebroadcast = broadcast_journaled_taker_claim(btc_rpc, &rec, &leg, &t_be)?;
                        rec.btc_claim_txid = Some(rebroadcast.txid.clone());
                        rec.phase = SwapPhase::BtcClaimed;
                        journal.save(&rec)?;
                        (rebroadcast.txid, None)
                    } else {
                        return Err(SwapError::InvalidState(
                            "swap funding UTXO is still unspent and force_refund=false"
                                .to_string(),
                        ));
                    }
                } else {
                    return Err(SwapError::InvalidState(
                        "swap funding UTXO is still unspent and force_refund=false".to_string(),
                    ));
                }
            } else {
                match find_funding_spend_bounded(&rec, btc_rpc)? {
                    Some((txid, bhash)) => (txid, bhash),
                    None => {
                        return Err(SwapError::InvalidState(
                            "swap funding UTXO is still unspent and force_refund=false"
                                .to_string(),
                        ));
                    }
                }
            }
        };

        // Evicted taker claim rebroadcast: the recorded claim txid is
        // unknown to the node (evicted from the mempool before it
        // confirmed) while the funding UTXO is still unspent. The
        // claim is deterministic from journaled state (funding
        // outpoint, claim destination, fee, presig, adaptor secret),
        // so rebuild and rebroadcast it instead of polling the missing
        // txid until timeout. Never rebroadcast when the UTXO is
        // already spent (the confirmation loop below rediscovers that
        // spend), and never without a journaled presig: the rebuilt
        // leg falls back to a dummy presig then, which must fail
        // closed rather than broadcast a bogus claim.
        // Do NOT gate on `spend_bhash.is_none()`: a claim observed at
        // 1..=5 confs persists `btc_claim_block_hash`, and if a reorg
        // subsequently orphans that block and evicts the claim, the
        // `get_tx_out` check below (include_mempool) is the authority
        // proving the outpoint is unspent in both chain and mempool.
        if rec.btc_refund_txid.is_none() {
            if let Some(claim_txid) = rec.btc_claim_txid.clone() {
                // `Ok(0)` counts as unknown, not just `Err`: on a
                // `-txindex=1` node a reorged-out/evicted claim is
                // still locatable and reports 0 confirmations. The
                // `gettxout` check below (include_mempool) is the
                // authority: `Ok(Some(_))` proves the claim is in
                // neither the chain nor the mempool, while a live
                // mempool claim reports the UTXO spent and is never
                // double-broadcast.
                let claim_unknown = claim_txid == spend_txid
                    && matches!(
                        btc_rpc.get_raw_transaction_confirmations_in_block(
                            &claim_txid,
                            spend_bhash.as_deref()
                        ),
                        Err(_) | Ok(0)
                    );
                if claim_unknown {
                    let funding_txid = rec.btc_funding_txid.as_deref().unwrap_or_default();
                    let funding_vout = rec.btc_funding_vout.unwrap_or(0);
                    let still_unspent =
                        matches!(btc_rpc.get_tx_out(funding_txid, funding_vout), Ok(Some(_)));
                    let claim_dest_ready = rec
                        .btc_claim_dest_spk
                        .as_ref()
                        .map(|s| !s.is_empty())
                        .unwrap_or(false);
                    if still_unspent && rec.presig.is_some() && claim_dest_ready {
                        if let Some(t_be) = rec.secrets.adaptor_secret_be {
                            let rebroadcast =
                                broadcast_journaled_taker_claim(btc_rpc, &rec, &leg, &t_be)?;
                            rec.btc_claim_txid = Some(rebroadcast.txid.clone());
                            rec.btc_claim_block_hash = None;
                            spend_txid = rebroadcast.txid;
                            spend_bhash = None;
                            journal.save(&rec)?;
                        }
                    }
                }
            }
        }

        let min_confs = effective_btc_sweep_min_confs(rec.btc_min_confs);
        let deadline = Instant::now() + timeout;
        loop {
            match btc_rpc
                .get_raw_transaction_confirmations_in_block(&spend_txid, spend_bhash.as_deref())
            {
                Ok(confs) if confs >= min_confs => break,
                Ok(confs) if confs >= 1 => {
                    // In the active chain below the floor: no other
                    // tx can spend this outpoint there. Just wait.
                }
                Ok(_) | Err(_) => {
                    // 0-conf or unlookupable (incl. SWAP-H4
                    // `-txindex=0` lookups without `block_hash`, and
                    // reorged-out txs a `-txindex=1` node still
                    // reports at `Ok(0)`): the recorded spend may
                    // have been displaced by a competing confirmed
                    // spend (Maker CSV refund, or an RBF replacement).
                    // Rescan regardless of any stale `spend_bhash`,
                    // but only when `gettxout` proves the UTXO spent
                    // — an unspent UTXO has no spend to find, and
                    // scanning for one every tick would walk the
                    // whole mempool/chain. Without this the taker
                    // polls a dead txid forever and never learns the
                    // maker share revealed by a confirmed refund.
                    // Never rescan while the recorded spend is
                    // still in the mempool: `gettxout
                    // include_mempool=true` reports the UTXO spent
                    // for our own live 0-conf claim, but no
                    // conflicting spend can coexist with it.
                    if !btc_rpc.is_in_mempool(&spend_txid)
                        && funding_utxo_provably_spent(&rec, btc_rpc)
                    {
                        if let Ok(Some((found_txid, found_bhash))) =
                            find_funding_spend_bounded(&rec, btc_rpc)
                        {
                            if found_txid != spend_txid || found_bhash != spend_bhash {
                                spend_txid = found_txid;
                                spend_bhash = found_bhash;
                                // Persist the confirming block hash so
                                // later 1..=5-conf ticks on
                                // `-txindex=0` are 1 RPC, not a scan.
                                if let Some(bh) = &spend_bhash {
                                    match classify_spending_tx(
                                        &rec,
                                        btc_rpc,
                                        &spend_txid,
                                        Some(bh),
                                    ) {
                                        Some(SpendKind::Refund) => {
                                            rec.btc_refund_block_hash =
                                                Some(bh.clone());
                                            let _ = journal.save(&rec);
                                        }
                                        Some(SpendKind::Claim) => {
                                            rec.btc_claim_block_hash = Some(bh.clone());
                                            let _ = journal.save(&rec);
                                        }
                                        _ => {}
                                    }
                                }
                                continue;
                            }
                        }
                    }
                }
            }
            if Instant::now() >= deadline {
                return Err(SwapError::InsufficientConfirmations {
                    have: 0,
                    need: min_confs,
                });
            }
            thread::sleep(poll_interval);
        }

        let raw_hex =
            btc_rpc.get_raw_transaction_hex_in_block(&spend_txid, spend_bhash.as_deref())?;
        let raw_bytes = hex::decode(&raw_hex)
            .map_err(|e| SwapError::InvalidProof(format!("invalid spending tx hex: {e}")))?;
        let tx = Transaction::deserialize(&raw_bytes).map_err(|e| {
            SwapError::InvalidProof(format!("invalid spending tx serialization: {e}"))
        })?;
        let spend_input = tx
            .inputs
            .iter()
            .find(|inp| inp.previous_output == leg.funding_outpoint)
            .ok_or_else(|| {
                SwapError::InvalidProof(format!(
                    "spending tx {spend_txid} does not spend the swap funding outpoint"
                ))
            })?;

        if spend_input.witness.len() == 1 && is_taproot_schnorr_sig(&spend_input.witness[0]) {
            rec.btc_claim_txid = Some(spend_txid.clone());
            if spend_bhash.is_some() {
                rec.btc_claim_block_hash = spend_bhash.clone();
            }
            rec.phase = SwapPhase::BtcClaimed;
            // Claim is confirmed at the floor; taker recovery secrets may be scrubbed.
            scrub_after_observed_spend(&mut rec, btc_rpc, &spend_txid, spend_bhash.as_deref())?;
            journal.save(&rec)?;
            return Ok(rec);
        }

        if spend_input.witness.len() != 4
            || !is_taproot_schnorr_sig(&spend_input.witness[0])
            || !is_taproot_schnorr_sig(&spend_input.witness[1])
            || spend_input.witness[2] != leg.descriptor.refund_script
            || spend_input.witness[3] != leg.descriptor.control_block.as_slice()
        {
            return Err(SwapError::InvalidProof(format!(
                "spending tx {spend_txid} witness is neither a valid Taproot claim nor the expected dual-key CSV refund"
            )));
        }

        let mut completed_sig = [0u8; 64];
        completed_sig.copy_from_slice(&spend_input.witness[0][..64]);

        let refund_presig = rec.refund_presig.as_ref().ok_or_else(|| {
            SwapError::InvalidState(
                "taker journal missing refund_presig required to extract maker spend share"
                    .to_string(),
            )
        })?;
        let maker_share_secp = rec.maker_share_secp.ok_or_else(|| {
            SwapError::InvalidState(
                "taker journal missing maker_share_secp required to verify extracted share"
                    .to_string(),
            )
        })?;
        let expected_maker_share_point =
            parse_secp_compressed(&maker_share_secp).ok_or_else(|| {
                SwapError::InvalidProof("invalid maker_share_secp in taker journal".to_string())
            })?;
        let mut maker_share_be = extract_maker_share_from_refund_sig(
            refund_presig,
            &completed_sig,
            expected_maker_share_point,
        )?;
        let taker_t_be = rec.secrets.adaptor_secret_be.ok_or_else(|| {
            zeroize_slice(&mut maker_share_be);
            SwapError::InvalidState(
                "taker journal missing adaptor_secret_be required for XMR refund sweep".to_string(),
            )
        })?;

        // Verify the two-share combination matches the locked 2-of-2 Monero spend pubkey.
        let mut combined_sk_le =
            match combine_monero_spend_keys_from_shares_be(&taker_t_be, &maker_share_be) {
                Ok(sk) => sk,
                Err(e) => {
                    zeroize_slice(&mut maker_share_be);
                    return Err(e);
                }
            };
        let derived_pk = monero_public_from_secret_le(&combined_sk_le);
        zeroize_slice(&mut combined_sk_le);
        if derived_pk != rec.xmr_lock_spend_pk {
            zeroize_slice(&mut maker_share_be);
            return Err(SwapError::InvalidProof(
                "extracted maker share + taker adaptor secret does not match xmr_lock_spend_pk"
                    .to_string(),
            ));
        }

        rec.btc_refund_txid = Some(spend_txid.clone());
        if spend_bhash.is_some() {
            rec.btc_refund_block_hash = spend_bhash.clone();
        }
        journal.save(&rec)?;

        if let Some(xmr_rpc) = xmr_rpc {
            let view_sk_le = rec.secrets.xmr_view_sk_le.ok_or_else(|| {
                zeroize_slice(&mut maker_share_be);
                SwapError::InvalidState(
                    "taker journal missing xmr_view_sk_le required for XMR refund sweep"
                        .to_string(),
                )
            })?;
            let dest_addr = rec.xmr_refund_dest_address.clone().ok_or_else(|| {
                zeroize_slice(&mut maker_share_be);
                SwapError::InvalidState(
                    "taker journal missing xmr_refund_dest_address required for XMR refund sweep"
                        .to_string(),
                )
            })?;
            let maker_share_ed = match map_secp_adaptor_secret_to_ed_scalar(&maker_share_be) {
                Some(sc) => sc,
                None => {
                    zeroize_slice(&mut maker_share_be);
                    return Err(SwapError::Crypto(
                        "extracted maker share is not a canonical Ed25519 scalar".to_string(),
                    ));
                }
            };
            let mut maker_share_ed_le = maker_share_ed.to_le_bytes();
            zeroize_slice(&mut maker_share_be);

            let wallet_name = format!("swap-refund-sweep-{}", &hex::encode(&rec.swap_id)[..16]);
            let sweep_res = sweep_monero_lock_with_secret(
                xmr_rpc,
                rec.xmr_network,
                &rec.xmr_lock_spend_pk,
                &rec.xmr_lock_view_pk,
                Some(&maker_share_ed_le),
                &view_sk_le,
                rec.xmr_restore_height.unwrap_or(0),
                &wallet_name,
                "",
                &dest_addr,
                &taker_t_be,
                true,
                poll_interval,
                timeout,
            );
            zeroize_slice(&mut maker_share_ed_le);
            let sweep_txid = sweep_res?;
            rec.xmr_refund_sweep_txid = Some(sweep_txid);
            rec.phase = SwapPhase::XmrRefunded;
            scrub_after_observed_spend(&mut rec, btc_rpc, &spend_txid, spend_bhash.as_deref())?;
            journal.save(&rec)?;
        } else {
            zeroize_slice(&mut maker_share_be);
        }
        return Ok(rec);
    }

    // 3. L1 Omni / L1 BTC Taproot crash recovery — Maker role
    // If `force_refund` is requested (e.g. Watchtower post-CSV maturity), first verify the
    // funding UTXO is still unspent (MSC-HIGH-01). If the Taker already claimed on-chain while
    // the Maker was offline, do NOT deadlock retrying a rejected refund — fall through to
    // spending-tx inspection and XMR sweep!
    // Skip when `BtcRefundBroadcast` already rediscovered the
    // spend this call: rescanning here would repeat the whole
    // bounded scan in a single watchtower tick.
    if force_refund && prediscovered_spend.is_none() {
        let funding_txid = rec.btc_funding_txid.as_deref().unwrap_or_default();
        let funding_vout = rec.btc_funding_vout.unwrap_or(0);
        let utxo_already_spent = if !funding_txid.is_empty() {
            btc_rpc.get_tx_out(funding_txid, funding_vout)?.is_none()
        } else {
            false
        };

        if utxo_already_spent {
            let leg = rebuild_taproot_leg_from_journal(&rec)?;
            if let Some((spend_txid, spend_bhash)) = find_funding_spend_bounded(&rec, btc_rpc)? {
                // Distinguish our own previously-broadcast CSV refund (crash before journal save)
                // from the Taker's key-path claim.
                if let Ok(raw_hex) =
                    btc_rpc.get_raw_transaction_hex_in_block(&spend_txid, spend_bhash.as_deref())
                {
                    if let Ok(raw_bytes) = hex::decode(&raw_hex) {
                        if let Ok(tx) = Transaction::deserialize(&raw_bytes) {
                            let is_our_csv_refund = tx
                                .inputs
                                .iter()
                                .find(|inp| inp.previous_output == leg.funding_outpoint)
                                .map(|inp| {
                                    inp.witness.len() == 4
                                        && inp.witness[2] == leg.descriptor.refund_script
                                        && inp.witness[3] == leg.descriptor.control_block.as_slice()
                                })
                                .unwrap_or(false);
                            if is_our_csv_refund {
                                // Discovery may see a mempool (0-conf) refund:
                                // `find_spending_txid_with_block` scans mempool
                                // first and returns `block_hash == None`. Keep
                                // secrets and a non-terminal phase until the floor.
                                settle_refund_at_confirmation_floor(
                                    &mut rec,
                                    btc_rpc,
                                    &spend_txid,
                                    spend_bhash.as_deref(),
                                )?;
                                journal.save(&rec)?;
                                return Ok(rec);
                            }
                        }
                    }
                }
                prediscovered_spend = Some((spend_txid, spend_bhash));
            }
        } else {
            if rec
                .btc_refund_dest_spk
                .as_ref()
                .map(|s| s.is_empty())
                .unwrap_or(true)
            {
                return Err(SwapError::InvalidState(
                    "journal missing non-empty btc_refund_dest_spk required for CSV refund"
                        .to_string(),
                ));
            }
            // 737-F2: journal rebuilds are dual-key only, so the refund is
            // executed in its dual form — maker signature plus the taker's
            // adaptor-completed signature (which reveals the maker's Monero
            // spend share to the taker on broadcast).
            let (taker_refund_xonly, taker_completed_sig) =
                completed_taker_refund_sig_from_journal(&rec)?;
            let refund_res = if let Some(omni_meta) = rec.omni_property {
                let omni_leg = rebuild_omni_leg_from_journal(&rec, omni_meta)?;
                execute_omni_csv_refund_dual(
                    btc_rpc,
                    &omni_leg,
                    &taker_refund_xonly,
                    &taker_completed_sig,
                    true,
                    poll_interval,
                    timeout,
                )?
            } else {
                let leg = rebuild_taproot_leg_from_journal(&rec)?;
                execute_csv_refund_dual(
                    btc_rpc,
                    &leg,
                    &taker_refund_xonly,
                    &taker_completed_sig,
                    true,
                    poll_interval,
                    timeout,
                )?
            };
            settle_refund_at_confirmation_floor(&mut rec, btc_rpc, &refund_res.txid, None)?;
            journal.save(&rec)?;
            return Ok(rec);
        }
    }

    // Fast path (Maker only): if the verified adaptor secret `t` was already persisted prior to
    // an XMR RPC outage or process crash, validate cross-curve parity and resume directly to the
    // XMR sweep.
    let secret = if let Some(persisted_t) = rec.secrets.adaptor_secret_be {
        let mut t_secp = Scalar::from_be_bytes_exact(&persisted_t)
            .ok_or_else(|| SwapError::Crypto("invalid persisted adaptor_secret_be".to_string()))?;
        let cross_ok = extract_cross_curve_scalar(t_secp, &rec.t_secp, &rec.t_ed).is_some();
        t_secp.zeroize();
        if !cross_ok {
            return Err(SwapError::InvalidProof(
                "persisted adaptor_secret_be failed cross-curve secp256k1 <-> Ed25519 verification"
                    .to_string(),
            ));
        }
        ZeroizingSecret(persisted_t)
    } else {
        let _ = rebuild_taproot_leg_from_journal(&rec)?;
        let (claim_txid, claim_bhash) = if let Some((txid, bhash)) = prediscovered_spend {
            (Some(txid), bhash)
        } else {
            match &rec.btc_claim_txid {
                Some(txid) => {
                    // SWAP-H4: recorded claim txid lookup without block_hash
                    // fails on `-txindex=0`; fall back to a funding-height scan.
                    // A recorded claim still at 0 confirmations gets the
                    // same scan: it may be stale/replaced while a
                    // different transaction actually spent the funding
                    // outpoint and confirmed.
                    if matches!(
                        btc_rpc.get_raw_transaction_confirmations_in_block(
                            txid,
                            rec.btc_claim_block_hash.as_deref()
                        ),
                        Ok(confs) if confs > 0
                    ) {
                        (Some(txid.clone()), rec.btc_claim_block_hash.clone())
                    } else if btc_rpc.is_in_mempool(txid)
                        || !funding_utxo_provably_spent(&rec, btc_rpc)
                    {
                        // The recorded claim is still in the mempool
                        // (normal 0-conf wait: `gettxout
                        // include_mempool=true` then reports the
                        // UTXO spent, but no conflicting spend can
                        // coexist), or the UTXO is unspent in chain +
                        // mempool (evicted claim). Either way no
                        // different spend exists: skip the scan
                        // entirely and keep waiting on the txid.
                        (Some(txid.clone()), None)
                    } else {
                        match find_funding_spend_bounded(&rec, btc_rpc)? {
                            Some((found_txid, found_bhash)) => (Some(found_txid), found_bhash),
                            None => (Some(txid.clone()), None),
                        }
                    }
                }
                None => {
                    let funding_txid = rec.btc_funding_txid.as_deref().unwrap_or_default();
                    let funding_vout = rec.btc_funding_vout.unwrap_or(0);
                    // Check UTXO set (`include_mempool = true`) first in 1 RPC call so unspent swaps
                    // never trigger an unbounded backward block scan down to Genesis block 0!
                    if let Some(utxo) = btc_rpc.get_tx_out(funding_txid, funding_vout)? {
                        if rec.btc_funding_height.is_none() && utxo.confirmations > 0 {
                            if let Ok(tip) = btc_rpc.get_block_count() {
                                rec.btc_funding_height = Some(
                                    tip.saturating_sub(utxo.confirmations.saturating_sub(1)),
                                );
                                let _ = journal.save(&rec);
                            }
                        }
                        return Err(SwapError::InvalidState(
                            "swap funding UTXO is still unspent and force_refund=false"
                                .to_string(),
                        ));
                    }
                    match find_funding_spend_bounded(&rec, btc_rpc)? {
                        Some((txid, bhash)) => (Some(txid), bhash),
                        None => (None, None),
                    }
                }
            }
        };

        let Some(claim_txid) = claim_txid else {
            return Err(SwapError::InvalidState(
                "swap funding UTXO is still unspent and force_refund=false".to_string(),
            ));
        };

        // Classify the discovered spend before treating it as a
        // claim: the maker's own CSV refund may have confirmed
        // (e.g. a crash before `BtcRefundBroadcast` was journaled),
        // and feeding its witness into secret extraction would
        // fail with `InvalidProof` on every tick instead of
        // settling the refund. An unknown witness fails closed.
        // `None` (tx not fetchable yet — still 0-conf/evicted)
        // keeps the previous behaviour: extraction polls and times
        // out with `InsufficientConfirmations`.
        match classify_spending_tx(&rec, btc_rpc, &claim_txid, claim_bhash.as_deref()) {
            Some(SpendKind::Refund) => {
                settle_refund_at_confirmation_floor(
                    &mut rec,
                    btc_rpc,
                    &claim_txid,
                    claim_bhash.as_deref(),
                )?;
                journal.save(&rec)?;
                return Ok(rec);
            }
            Some(SpendKind::Other) => {
                return Err(SwapError::InvalidProof(format!(
                    "funding spend {claim_txid} is neither a Taproot claim nor this swap's dual-key CSV refund"
                )));
            }
            _ => {}
        }
        if let Some(bh) = &claim_bhash {
            rec.btc_claim_block_hash = Some(bh.clone());
        }

        let presig = rec
            .presig
            .as_ref()
            .ok_or_else(|| SwapError::InvalidState("journal missing adaptor presig".to_string()))?;
        let extracted = extract_secret_from_confirmed_taproot_tx_in_block(
            btc_rpc,
            &claim_txid,
            claim_bhash.as_deref(),
            &rec.btc_output_xonly,
            &rec.claim_sighash,
            presig,
            &rec.t_secp,
            &rec.t_ed,
            // F3: never sweep XMR off a shallow claim confirmation, even when the
            // journal was written with a 1-confirmation configuration.
            effective_btc_sweep_min_confs(rec.btc_min_confs),
            poll_interval,
            timeout,
        )?;
        rec.btc_claim_txid = Some(claim_txid);
        rec.phase = SwapPhase::BtcClaimed;
        rec.secrets.adaptor_secret_be = Some(extracted.0);
        journal.save(&rec)?;
        extracted
    };

    if let (Some(xmr_rpc), Some(view_sk_le), Some(dest_addr)) = (
        xmr_rpc,
        rec.secrets.xmr_view_sk_le,
        rec.xmr_claim_dest_address.clone(),
    ) {
        let wallet_name = format!("swap-sweep-{}", &hex::encode(&rec.swap_id)[..16]);
        let sweep_txid = sweep_monero_lock_with_secret(
            xmr_rpc,
            rec.xmr_network,
            &rec.xmr_lock_spend_pk,
            &rec.xmr_lock_view_pk,
            rec.secrets.xmr_spend_share_le.as_ref(),
            &view_sk_le,
            rec.xmr_restore_height.unwrap_or(0),
            &wallet_name,
            "",
            &dest_addr,
            &secret.0,
            true,
            poll_interval,
            timeout,
        )?;
        rec.xmr_sweep_txid = Some(sweep_txid);
        rec.phase = SwapPhase::XmrSwept;
        let claim_txid = rec.btc_claim_txid.clone().ok_or_else(|| {
            SwapError::InvalidState(
                "maker journal missing btc_claim_txid required to scrub after XMR sweep"
                    .to_string(),
            )
        })?;
        let claim_bhash = rec.btc_claim_block_hash.clone();
        scrub_after_observed_spend(&mut rec, btc_rpc, &claim_txid, claim_bhash.as_deref())?;
        journal.save(&rec)?;
    }
    Ok(rec)
}

fn parse_secp_compressed(bytes: &[u8; 33]) -> Option<AffinePoint> {
    let rx: [u8; 32] = bytes[1..33].try_into().ok()?;
    let pt = AffinePoint::lift_x(&rx)?;
    match bytes[0] {
        0x02 => Some(pt),
        0x03 => Some(pt.neg()),
        _ => None,
    }
}

/// Poll `omni_getbalance` + `omni_gettransaction` + `gettxout` until `OmniPropertyLeg`'s Taproot
/// lock address holds at least `expected_property_amount` of `property_id`, the funding UTXO is
/// still unspent with matching `script_pubkey` and `>= min_confs`, AND (when `omni_gettransaction`
/// is supported) the Omni transfer itself is valid and has `>= min_confs` confirmations.
pub fn poll_omni_lock_confirmations(
    btc_rpc: &BitcoinRpcClient,
    leg: &OmniPropertyLeg,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<u64, SwapError> {
    let funding_txid = leg.funding_outpoint.display_txid();
    let expected_spk_hex = hex::encode(&leg.descriptor.script_pubkey);
    let deadline = Instant::now() + timeout;

    loop {
        let omni_bal = btc_rpc.omni_get_balance_atomic(&leg.descriptor.address, leg.property_id)?;
        if omni_bal >= leg.property_amount {
            // Re-verify AFTER balance check that the Taproot lock UTXO is STILL unspent and confirmed!
            if let Some(utxo) = btc_rpc.get_tx_out(&funding_txid, leg.funding_outpoint.vout)? {
                if !utxo.script_pubkey_hex.eq_ignore_ascii_case(&expected_spk_hex) {
                    return Err(SwapError::InvalidProof(format!(
                        "Omni lock UTXO scriptPubKey mismatch: got {}, expected {}",
                        utxo.script_pubkey_hex, expected_spk_hex
                    )));
                }
                if utxo.value_sats < leg.funding_btc_sats {
                    return Err(SwapError::InvalidProof(format!(
                        "Omni lock UTXO underfunded BTC dust: got {} sats, need {}",
                        utxo.value_sats, leg.funding_btc_sats
                    )));
                }
                if utxo.confirmations >= leg.min_confs {
                    match btc_rpc.omni_get_transaction_info(&funding_txid)? {
                        Some((valid, pid, amt, omni_confs)) => {
                            if !valid || pid != leg.property_id || amt < leg.property_amount {
                                return Err(SwapError::InvalidProof(format!(
                                    "Omni funding tx {funding_txid} invalid or mismatched (valid={valid}, property={pid}, amount={amt})"
                                )));
                            }
                            if omni_confs >= leg.min_confs {
                                return Ok(utxo.confirmations.min(omni_confs));
                            }
                        }
                        None => {
                            return Ok(utxo.confirmations);
                        }
                    }
                }
            } else {
                return Err(SwapError::InvalidProof(format!(
                    "Omni lock UTXO {} already spent or missing",
                    funding_txid
                )));
            }
        }
        if Instant::now() >= deadline {
            return Err(SwapError::InvalidProof(format!(
                "Omni lock address {} failed to reach {} confirmed units of property {} (>= {} confs)",
                leg.descriptor.address, leg.property_amount, leg.property_id, leg.min_confs
            )));
        }
        thread::sleep(poll_interval);
    }
}

/// Complete an [`OmniPropertyLeg`] Taproot Class C `OP_RETURN` key-path adaptor claim using
/// `adaptor_secret_be` and broadcast it via `sendrawtransaction`.
pub fn broadcast_omni_taproot_claim(
    btc_rpc: &BitcoinRpcClient,
    leg: &OmniPropertyLeg,
    adaptor_secret_be: &[u8; 32],
) -> Result<BroadcastTxResult, SwapError> {
    let claim = leg.claim_with_secret(adaptor_secret_be)?;
    let txid = btc_rpc.send_raw_transaction(&claim.txid_or_hex)?;
    Ok(BroadcastTxResult {
        txid,
        raw_tx_hex: claim.txid_or_hex,
    })
}

/// Execute the BIP-68 CSV Tapscript timeout refund for an [`OmniPropertyLeg`] once
/// `descriptor.refund_blocks` confirmations have elapsed on the lock UTXO.
pub fn execute_omni_csv_refund(
    btc_rpc: &BitcoinRpcClient,
    leg: &OmniPropertyLeg,
    wait_for_csv: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<BroadcastTxResult, SwapError> {
    wait_for_csv_maturity(
        btc_rpc,
        &leg.funding_outpoint,
        leg.descriptor.refund_blocks as u64,
        "Omni lock UTXO already spent; inspect spending tx for adaptor secret:",
        wait_for_csv,
        poll_interval,
        timeout,
    )?;
    let refund = leg.build_refund()?;
    let txid = btc_rpc.send_raw_transaction(&refund.txid_or_hex)?;
    Ok(BroadcastTxResult {
        txid,
        raw_tx_hex: refund.txid_or_hex,
    })
}

/// Execute the dual-key Omni CSV refund (737-F2): maker refund signature
/// plus the taker's adaptor-completed refund signature over the Omni
/// Class C refund template.
pub fn execute_omni_csv_refund_dual(
    btc_rpc: &BitcoinRpcClient,
    leg: &OmniPropertyLeg,
    taker_refund_xonly: &[u8; 32],
    taker_completed_sig: &[u8; 64],
    wait_for_csv: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<BroadcastTxResult, SwapError> {
    wait_for_csv_maturity(
        btc_rpc,
        &leg.funding_outpoint,
        leg.descriptor.refund_blocks as u64,
        "Omni lock UTXO already spent; inspect spending tx for adaptor secret:",
        wait_for_csv,
        poll_interval,
        timeout,
    )?;
    let refund = leg.build_refund_dual(taker_refund_xonly, taker_completed_sig)?;
    let txid = btc_rpc.send_raw_transaction(&refund.txid_or_hex)?;
    Ok(BroadcastTxResult {
        txid,
        raw_tx_hex: refund.txid_or_hex,
    })
}

/// Poll `ShieldedPoolServer` (`GET /v2/swap/<swap_id>`) until the shielded swap lock is claimed,
/// verify the completed `Mastercoin:Balance:v1` Schnorr signature, extract the 32-byte adaptor
/// secret `t = s - s_hat (mod N)`, and verify cross-curve `secp256k1 <-> Ed25519` equality when
/// `leg.expected_t_ed` is present.
pub fn extract_secret_from_shielded_pool_claim(
    leg: &ShieldedPoolLeg,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<ZeroizingSecret, SwapError> {
    let deadline = Instant::now() + timeout;
    loop {
        let snap = leg.fetch_pool_swap_snapshot()?;
        if snap.status == "claimed" {
            let dummy = ClaimArtifact {
                txid_or_hex: String::new(),
                revealed_secret: None,
            };
            let secret = leg.extract_secret_from_claim(&dummy)?;
            return Ok(ZeroizingSecret(secret));
        }
        if snap.status == "refunded" {
            return Err(SwapError::InvalidState(
                "shielded swap lock was refunded; no adaptor secret revealed".into(),
            ));
        }
        if Instant::now() >= deadline {
            return Err(SwapError::InsufficientConfirmations { have: 0, need: 1 });
        }
        thread::sleep(poll_interval);
    }
}

#[cfg(test)]
mod spend_classification_tests {
    use super::{classify_spend_witness, scan_start_height, SpendKind, MAX_SPEND_SCAN_BLOCKS};

    const SCRIPT: &[u8] = b"expected-refund-script";
    const CB: &[u8] = b"expected-control-block";

    #[test]
    fn key_path_witness_classifies_as_claim() {
        assert_eq!(
            classify_spend_witness(&[vec![0xAA; 64]], SCRIPT, CB),
            SpendKind::Claim
        );
        // 65-byte form is a claim only with a trailing 0x01
        // (SIGHASH_ALL) sighash-type byte; the 64-byte form is the
        // implicit SIGHASH_DEFAULT signature our own claims carry.
        let mut sig65 = vec![0xAA; 65];
        sig65[64] = 0x01;
        assert_eq!(
            classify_spend_witness(&[sig65], SCRIPT, CB),
            SpendKind::Claim
        );
    }

    #[test]
    fn dual_key_refund_witness_classifies_as_refund_only_when_bound() {
        let good = vec![
            vec![0x11; 64],
            vec![0x22; 64],
            SCRIPT.to_vec(),
            CB.to_vec(),
        ];
        assert_eq!(classify_spend_witness(&good, SCRIPT, CB), SpendKind::Refund);
        // Attack: a 4-element witness carrying a DIFFERENT script or
        // control block must never settle as this swap's refund.
        let wrong_script = vec![
            vec![0x11; 64],
            vec![0x22; 64],
            b"attacker-script".to_vec(),
            CB.to_vec(),
        ];
        assert_eq!(
            classify_spend_witness(&wrong_script, SCRIPT, CB),
            SpendKind::Other
        );
        let wrong_cb = vec![
            vec![0x11; 64],
            vec![0x22; 64],
            SCRIPT.to_vec(),
            b"attacker-cb".to_vec(),
        ];
        assert_eq!(
            classify_spend_witness(&wrong_cb, SCRIPT, CB),
            SpendKind::Other
        );
    }

    #[test]
    fn scan_start_height_is_bounded_without_funding_height() {
        // Journaled height wins, clamped to the tip.
        assert_eq!(scan_start_height(Some(123), 500), 123);
        assert_eq!(scan_start_height(Some(900), 500), 500);
        // No journaled height: bounded recent window, never genesis
        // on a tall chain. Literal bound, not the constant itself:
        // Literal block-window bound shared with `btc_rpc`: raising it
        // must fail here. Confirmed blocks scan via `getblock <hash> 2`
        // with no per-tx cutoff.
        assert_eq!(MAX_SPEND_SCAN_BLOCKS, 2016);
        assert_eq!(crate::btc_rpc::MAX_SPEND_SCAN_BLOCKS, 2016);
        // Literal mempool-only raw-tx fetch budget: raising it must fail here.
        assert_eq!(crate::btc_rpc::MAX_SPEND_SCAN_TX_FETCHES, 512);
        assert_eq!(scan_start_height(None, 900_000), 900_000 - 2016);
        assert_eq!(scan_start_height(None, 100), 0);
    }

    #[test]
    fn malformed_witnesses_classify_as_other() {
        // 65-byte sig without the SIGHASH_ALL trailing byte is not a claim.
        let mut sig65_bad = vec![0xAA; 65];
        sig65_bad[64] = 0x02;
        assert_eq!(
            classify_spend_witness(&[sig65_bad], SCRIPT, CB),
            SpendKind::Other
        );
        assert_eq!(classify_spend_witness(&[], SCRIPT, CB), SpendKind::Other);
        assert_eq!(
            classify_spend_witness(&[vec![0xAA; 63]], SCRIPT, CB),
            SpendKind::Other
        );
        assert_eq!(
            classify_spend_witness(&[vec![0xAA; 64], vec![0xBB; 64]], SCRIPT, CB),
            SpendKind::Other
        );
    }
}
