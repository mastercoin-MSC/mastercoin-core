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
use crate::dleq::extract_cross_curve_scalar;
use crate::journal::{zeroize_slice, SwapJournal, SwapJournalRecord, SwapPhase, SwapRole};
use crate::monero_leg::{
    combine_monero_spend_keys, combine_monero_spend_keys_from_shares_be,
    encode_monero_standard_address, monero_public_from_secret_le, MoneroNetwork,
    MoneroWalletRpcClient,
};
use crate::omni_leg::{validate_omni_lock_form, OmniPropertyLeg, OMNI_REFERENCE_DUST_SATS};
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

/// B3: Monero confirmations required before a broadcast sweep (maker
/// claim sweep or taker refund sweep) may be marked terminal and its
/// secrets zeroized. Matches Monero's standard 10-block unlock.
pub const XMR_SWEEP_TERMINAL_CONFS: u64 = 10;

/// Canonical sweep wallet filename for a swap (maker claim sweep).
pub fn swap_sweep_wallet_name(swap_id: &[u8; 32]) -> String {
    format!("swap-sweep-{}", &hex::encode(swap_id)[..16])
}

/// Canonical refund-sweep wallet filename for a swap (taker refund).
pub fn swap_refund_wallet_name(swap_id: &[u8; 32]) -> String {
    format!("swap-refund-{}", &hex::encode(swap_id)[..16])
}

/// B3 helper: confirmations of a broadcast Monero sweep tx.
///
/// `Ok(None)` means the wallet affirmatively does not know the tx
/// (dropped/never propagated — the caller may re-sweep because secrets
/// were retained). Transport/RPC failures return `Err` so callers fail
/// closed and never downgrade state or double-sweep on a transient
/// outage. `monero-wallet-rpc` holds one open wallet globally, so the
/// swap's own sweep wallet is (re)opened and refreshed first — best
/// effort, because the file may already be the open wallet.
fn xmr_sweep_confirmations(
    xmr_rpc: &MoneroWalletRpcClient,
    wallet_name: &str,
    sweep_txid: &str,
) -> Result<Option<u64>, SwapError> {
    let _ = xmr_rpc.open_wallet(wallet_name, "");
    let _ = xmr_rpc.refresh();
    match xmr_rpc.get_transfer_by_txid(sweep_txid) {
        Ok((_amount, confs, _unlocked)) => Ok(Some(confs)),
        Err(e) => {
            let msg = e.to_string().to_ascii_lowercase();
            if msg.contains("not found")
                || msg.contains("no transfer")
                || msg.contains("transaction id not")
                || msg.contains("tx not")
            {
                Ok(None)
            } else {
                Err(e)
            }
        }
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
    csv_refund_blocks: u32,
    xmr_min_confs: u64,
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
    // B6: the CSV clock started when the funding UTXO confirmed, so
    // only `csv_refund_blocks - confirmations` blocks of refund
    // lead-time remain. Refuse to mint the token (and thus to fund
    // XMR) when the remaining window fails the timeout ordering.
    crate::omni_leg::validate_timeout_ordering_elapsed(
        csv_refund_blocks,
        confirmations,
        xmr_min_confs,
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
            .filter(|t| {
                t.amount_piconero >= expected_piconero
                    && (t.address.is_empty() || t.address == lock_address)
                    && t.acceptable_for_lock(min_confs)
            })
            .max_by_key(|t| t.confirmations)
        {
            best_confs = m.confirmations;
            if m.confirmations >= min_confs {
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
    expected_funding_outpoint: &OutPoint,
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

    // B5: the claimed spend must be a Taproot key-path spend (exactly
    // one witness item) of *this swap's* funding outpoint — never an
    // unrelated confirmed tx that happens to carry the signature.
    let claim_input = tx
        .inputs
        .iter()
        .find(|inp| &inp.previous_output == expected_funding_outpoint)
        .ok_or_else(|| {
            SwapError::InvalidProof(format!(
                "claim tx {claim_txid} does not spend the swap funding outpoint {}:{}",
                expected_funding_outpoint.display_txid(),
                expected_funding_outpoint.vout
            ))
        })?;
    if claim_input.witness.len() != 1 {
        return Err(SwapError::InvalidProof(format!(
            "claim tx {claim_txid} funding input must be a Taproot key-path spend (1 witness item), got {}",
            claim_input.witness.len()
        )));
    }
    let sig_vec = claim_input.witness.first().ok_or_else(|| {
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
    expected_funding_outpoint: &OutPoint,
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
        expected_funding_outpoint,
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
    let combined_sk_le = combine_monero_spend_keys(local_spend_share_le, adaptor_secret_be)?;
    sweep_monero_lock_with_combined_key(
        xmr_rpc,
        network,
        lock_spend_pk,
        lock_view_pk,
        combined_sk_le,
        view_sk_le,
        restore_height,
        wallet_filename,
        wallet_password,
        claim_dest_address,
        wait_for_unlock,
        poll_interval,
        timeout,
    )
}

/// Sweep a Monero 2-of-2 lock with an already-combined spend key
/// (B4 taker refund path: `t + s_maker` via
/// `combine_monero_spend_keys_from_shares_be`). Verifies the key opens
/// `lock_spend_pk` before any wallet RPC and zeroizes its copy.
#[allow(clippy::too_many_arguments)]
pub fn sweep_monero_lock_with_combined_key(
    xmr_rpc: &MoneroWalletRpcClient,
    network: MoneroNetwork,
    lock_spend_pk: &[u8; 32],
    lock_view_pk: &[u8; 32],
    mut combined_sk_le: [u8; 32],
    view_sk_le: &[u8; 32],
    restore_height: u64,
    wallet_filename: &str,
    wallet_password: &str,
    claim_dest_address: &str,
    wait_for_unlock: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<String, SwapError> {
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

    // B3: settle broadcast-but-unconfirmed phases before anything
    // else. Secrets were deliberately retained at broadcast time, so
    // every outcome (confirm, still-pending, dropped, race lost) is
    // recoverable here.
    if rec.phase == SwapPhase::XmrSweepBroadcast {
        match (xmr_rpc, rec.xmr_sweep_txid.clone()) {
            (Some(xmr_rpc), Some(sweep_txid)) => {
                // `?` fails closed on transport errors: state is never
                // downgraded (and no re-sweep attempted) on an outage.
                match xmr_sweep_confirmations(
                    xmr_rpc,
                    &swap_sweep_wallet_name(&rec.swap_id),
                    &sweep_txid,
                )? {
                    Some(confs) if confs >= XMR_SWEEP_TERMINAL_CONFS => {
                        rec.phase = SwapPhase::XmrSwept;
                        rec.secrets.zeroize_all();
                        journal.save(&rec)?;
                        return Ok(rec);
                    }
                    Some(_) => return Ok(rec),
                    None => {
                        // Sweep tx unknown to the wallet (dropped):
                        // fall through and re-sweep with retained secrets.
                        rec.xmr_sweep_txid = None;
                        rec.phase = SwapPhase::BtcClaimed;
                    }
                }
            }
            _ => return Ok(rec),
        }
    }
    if rec.phase == SwapPhase::XmrRefundBroadcast {
        match (xmr_rpc, rec.xmr_refund_sweep_txid.clone()) {
            (Some(xmr_rpc), Some(sweep_txid)) => {
                match xmr_sweep_confirmations(
                    xmr_rpc,
                    &swap_refund_wallet_name(&rec.swap_id),
                    &sweep_txid,
                )? {
                    Some(confs) if confs >= XMR_SWEEP_TERMINAL_CONFS => {
                        rec.phase = SwapPhase::XmrRefunded;
                        rec.secrets.zeroize_all();
                        journal.save(&rec)?;
                        return Ok(rec);
                    }
                    Some(_) => return Ok(rec),
                    None => {
                        rec.xmr_refund_sweep_txid = None;
                        rec.phase = SwapPhase::XmrFunded;
                    }
                }
            }
            _ => return Ok(rec),
        }
    }
    if rec.phase == SwapPhase::BtcRefundBroadcast && rec.role == SwapRole::Maker {
        if let Some(refund_txid) = rec.btc_refund_txid.clone() {
            // `-txindex=0` nodes cannot serve a confirmed tx by txid
            // alone; the journaled (or block-scanned) confirming block
            // hash must ride along, or this branch stalls forever.
            let confs = btc_rpc
                .get_raw_transaction_confirmations_in_block(
                    &refund_txid,
                    rec.btc_refund_block_hash.as_deref(),
                )
                .unwrap_or(0);
            if confs >= effective_btc_sweep_min_confs(rec.btc_min_confs) {
                rec.phase = SwapPhase::BtcRefunded;
                rec.secrets.zeroize_all();
                journal.save(&rec)?;
                return Ok(rec);
            }
        }
        let funding_txid = rec.btc_funding_txid.clone().unwrap_or_default();
        let funding_vout = rec.btc_funding_vout.unwrap_or(0);
        if btc_rpc.get_tx_out(&funding_txid, funding_vout)?.is_some() {
            // Refund still pending, or evicted: rebroadcast the
            // persisted signed raw tx when the node no longer knows it.
            if let (Some(raw_hex), Some(refund_txid)) =
                (rec.btc_refund_tx_hex.clone(), rec.btc_refund_txid.clone())
            {
                if btc_rpc
                    .get_raw_transaction_confirmations_in_block(
                        &refund_txid,
                        rec.btc_refund_block_hash.as_deref(),
                    )
                    .is_err()
                {
                    let txid = btc_rpc.send_raw_transaction(&raw_hex)?;
                    rec.btc_refund_txid = Some(txid);
                    journal.save(&rec)?;
                }
            }
            return Ok(rec);
        }
        // Funding UTXO spent: if the spender is our refund it is still
        // confirming; otherwise the taker claim won the race and we
        // pivot to secret extraction + XMR sweep below. RPC errors
        // propagate (fail closed) instead of being read as "claim won".
        let spender = btc_rpc.find_spending_txid_with_block(
            &funding_txid,
            funding_vout,
            rec.btc_funding_height.unwrap_or(0),
        )?;
        match spender {
            Some((spend_txid, spend_bhash)) => {
                if Some(&spend_txid) == rec.btc_refund_txid.as_ref() {
                    // Persist the confirming block so later confirmation
                    // checks work without `-txindex`, then re-check.
                    if spend_bhash.is_some()
                        && rec.btc_refund_block_hash.as_deref()
                            != spend_bhash.as_deref()
                    {
                        rec.btc_refund_block_hash = spend_bhash.clone();
                        journal.save(&rec)?;
                    }
                    let confs = btc_rpc
                        .get_raw_transaction_confirmations_in_block(
                            &spend_txid,
                            spend_bhash.as_deref(),
                        )
                        .unwrap_or(0);
                    if confs >= effective_btc_sweep_min_confs(rec.btc_min_confs) {
                        rec.phase = SwapPhase::BtcRefunded;
                        rec.secrets.zeroize_all();
                        journal.save(&rec)?;
                    }
                    return Ok(rec);
                }
            }
            None => return Ok(rec),
        }
        rec.phase = SwapPhase::XmrFunded;
        journal.save(&rec)?;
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
            rec.secrets.zeroize_all();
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
            let wallet_name = swap_sweep_wallet_name(&rec.swap_id);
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
            // B3: 0-conf sweep broadcast; terminal XmrSwept + secret
            // zeroization wait for >=10 Monero confirmations (resume).
            rec.phase = SwapPhase::XmrSweepBroadcast;
            journal.save(&rec)?;
        }
        return Ok(rec);
    }

    // B4: taker-side XMR refund recovery. The taker cannot sweep the
    // 2-of-2 Monero lock until the maker's dual-key CSV refund spends
    // the BTC funding UTXO with the 4-item witness
    // [taker_completed_sig, maker_sig, refund_script, control_block]:
    // witness[0] completed under the maker's spend share reveals
    // `s_maker` against the journaled refund presig, and `t + s_maker`
    // is the lock spend key.
    // Single-pass guard block: a labelled `for` over one item (not a
    // labelled block, whose `break` in `let-else` position is E0308,
    // and not `loop`, which would rely on the final `return` to
    // terminate). This can never iterate twice or hang on fallthrough.
    'b4: for _ in 0..1 {
        if rec.role != SwapRole::Taker || force_refund {
            break 'b4;
        }
        let (Some(funding_txid), Some(funding_vout)) =
            (rec.btc_funding_txid.clone(), rec.btc_funding_vout)
        else {
            break 'b4;
        };
        if btc_rpc.get_tx_out(&funding_txid, funding_vout)?.is_some() {
            // No refund spend yet: the generic paths below decide
            // (persisted-secret sweep or the unspent-lock error).
            break 'b4;
        }
        // B6 retry fast path: a previous pass already extracted the
        // maker share and journaled it (with the refund txid and its
        // confirming block hash) before its sweep attempt failed.
        // Reuse the journaled share and go straight to the sweep: the
        // refund tx itself must never be re-fetched here, because a
        // `-txindex=0` node cannot serve it by txid alone.
        let mut s_maker_be = if let (Some(share), Some(_)) = (
            rec.secrets.extracted_maker_share_be,
            rec.btc_refund_txid.clone(),
        ) {
            share
        } else {
        let (spend_txid, mut spend_bhash) = match rec.btc_refund_txid.clone() {
            Some(txid) => (txid, rec.btc_refund_block_hash.clone()),
            None => btc_rpc
                .find_spending_txid_with_block(
                    &funding_txid,
                    funding_vout,
                    rec.btc_funding_height.unwrap_or(0),
                )?
                .ok_or_else(|| {
                    SwapError::InvalidState(
                        "funding UTXO spent but spending transaction not found".to_string(),
                    )
                })
                .map(|(txid, bhash)| (txid, bhash))?,
        };
        // `-txindex=0` retry path: a journaled refund txid without its
        // confirming block hash cannot be fetched by txid alone once
        // confirmed. Resolve (and persist) the block by scanning for
        // the spend instead of bricking the taker's XMR recovery.
        let raw_hex = match btc_rpc
            .get_raw_transaction_hex_in_block(&spend_txid, spend_bhash.as_deref())
        {
            Ok(h) => h,
            Err(first_err) => {
                let (found_txid, found_bhash) = btc_rpc
                    .find_spending_txid_with_block(
                        &funding_txid,
                        funding_vout,
                        rec.btc_funding_height.unwrap_or(0),
                    )?
                    .ok_or(first_err)?;
                if found_txid != spend_txid {
                    return Err(SwapError::InvalidProof(format!(
                        "journaled refund txid {spend_txid} does not match on-chain spender {found_txid}"
                    )));
                }
                spend_bhash = found_bhash;
                btc_rpc
                    .get_raw_transaction_hex_in_block(&spend_txid, spend_bhash.as_deref())?
            }
        };
        let raw_bytes = hex::decode(&raw_hex)
            .map_err(|e| SwapError::InvalidProof(format!("invalid spending tx hex: {e}")))?;
        let spend_tx = Transaction::deserialize(&raw_bytes).map_err(|e| {
            SwapError::InvalidProof(format!("invalid spending tx serialization: {e}"))
        })?;
        let funding_outpoint = OutPoint::from_display_hex(&funding_txid, funding_vout)
            .map_err(|e| SwapError::InvalidState(format!("invalid funding txid: {e}")))?;
        let spend_input = spend_tx
            .inputs
            .iter()
            .find(|inp| inp.previous_output == funding_outpoint)
            .ok_or_else(|| {
                SwapError::InvalidProof(format!(
                    "spending tx {spend_txid} does not spend the swap funding outpoint"
                ))
            })?;
        if spend_input.witness.len() == 1 {
            // Key-path claim, not a dual-key refund: fall through to
            // the generic F3-floored witness-extraction/sweep path.
            break 'b4;
        }
        if spend_input.witness.len() != 4 {
            return Err(SwapError::InvalidProof(format!(
                "spending tx {spend_txid} funding input has {} witness items; expected 1 (key-path claim) or 4 (dual-key CSV refund)",
                spend_input.witness.len()
            )));
        }
        let leg = rebuild_taproot_leg_from_journal(&rec)?;
        if spend_input.witness[2] != leg.descriptor.refund_script
            || spend_input.witness[3].as_slice() != leg.descriptor.control_block.as_slice()
        {
            return Err(SwapError::InvalidProof(
                "spending tx witness does not carry this swap's dual-key refund script/control block"
                    .to_string(),
            ));
        }
        let taker_sig_vec = &spend_input.witness[0];
        if taker_sig_vec.len() != 64 {
            return Err(SwapError::InvalidProof(
                "dual-refund witness[0] must be the 64-byte completed taker signature"
                    .to_string(),
            ));
        }
        let mut taker_completed_sig = [0u8; 64];
        taker_completed_sig.copy_from_slice(taker_sig_vec);
        let taker_refund_xonly = rec.taker_refund_xonly.ok_or_else(|| {
            SwapError::InvalidState("taker journal missing taker_refund_xonly".to_string())
        })?;
        let refund_sighash = if let Some(omni_meta) = rec.omni_property {
            rebuild_omni_leg_from_journal(&rec, omni_meta)?.refund_sighash()?
        } else {
            leg.refund_sighash()?
        };
        if !bip340_verify(&taker_refund_xonly, &refund_sighash, &taker_completed_sig) {
            return Err(SwapError::InvalidProof(
                "dual-refund witness[0] failed BIP-340 verification against the taker refund key"
                    .to_string(),
            ));
        }
        let refund_presig = rec.refund_presig.as_ref().ok_or_else(|| {
            SwapError::InvalidState("taker journal missing refund_presig".to_string())
        })?;
        let maker_share_secp = rec.maker_share_secp.ok_or_else(|| {
            SwapError::InvalidState("taker journal missing maker_share_secp".to_string())
        })?;
        let maker_share_point = parse_secp_compressed(&maker_share_secp).ok_or_else(|| {
            SwapError::InvalidProof("invalid maker_share_secp in taker journal".to_string())
        })?;
        let s_maker_be = extract_maker_share_from_refund_sig(
            refund_presig,
            &taker_completed_sig,
            maker_share_point,
        )?;
        // Persist txid + confirming block + extracted share BEFORE the
        // sweep attempt, so a transient sweep failure retries without
        // depending on `-txindex` to re-derive any of them.
        rec.btc_refund_txid = Some(spend_txid);
        rec.btc_refund_block_hash = spend_bhash;
        rec.secrets.extracted_maker_share_be = Some(s_maker_be);
        journal.save(&rec)?;
        s_maker_be
        };

        let (Some(xmr_rpc), Some(mut t_be), Some(view_sk_le), Some(dest_addr)) = (
            xmr_rpc,
            rec.secrets.adaptor_secret_be,
            rec.secrets.xmr_view_sk_le,
            rec.xmr_refund_dest_address.clone(),
        ) else {
            zeroize_slice(&mut s_maker_be);
            return Err(SwapError::InvalidState(
                "maker share revealed by BTC refund, but taker XMR refund sweep inputs are incomplete (need xmr_rpc, adaptor_secret_be, xmr_view_sk_le, xmr_refund_dest_address)"
                    .to_string(),
            ));
        };
        let combined_res = combine_monero_spend_keys_from_shares_be(&t_be, &s_maker_be);
        zeroize_slice(&mut t_be);
        zeroize_slice(&mut s_maker_be);
        let combined_sk_le = combined_res?;
        let wallet_name = swap_refund_wallet_name(&rec.swap_id);
        let sweep_txid = sweep_monero_lock_with_combined_key(
            xmr_rpc,
            rec.xmr_network,
            &rec.xmr_lock_spend_pk,
            &rec.xmr_lock_view_pk,
            combined_sk_le,
            &view_sk_le,
            rec.xmr_restore_height.unwrap_or(0),
            &wallet_name,
            "",
            &dest_addr,
            true,
            poll_interval,
            timeout,
        )?;
        rec.xmr_refund_sweep_txid = Some(sweep_txid);
        // B3: terminal XmrRefunded + zeroization only after the
        // refund sweep reaches >=10 Monero confirmations (resume top).
        rec.phase = SwapPhase::XmrRefundBroadcast;
        journal.save(&rec)?;
        return Ok(rec);
    }

    // 2. L1 Omni / L1 BTC Taproot crash recovery
    if force_refund {
        if rec
            .btc_refund_dest_spk
            .as_ref()
            .map(|s| s.is_empty())
            .unwrap_or(true)
        {
            return Err(SwapError::InvalidState(
                "journal missing non-empty btc_refund_dest_spk required for CSV refund".to_string(),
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
        // B3: broadcast is not settlement. Persist the signed raw
        // refund tx and keep every secret until the refund reaches
        // the confirmation floor (handled at the top of resume).
        rec.btc_refund_txid = Some(refund_res.txid);
        rec.btc_refund_tx_hex = Some(refund_res.raw_tx_hex);
        rec.phase = SwapPhase::BtcRefundBroadcast;
        journal.save(&rec)?;
        return Ok(rec);
    }

    // Fast path: if the verified adaptor secret `t` was already persisted prior to an XMR RPC
    // outage or process crash, validate cross-curve parity and resume directly to the XMR sweep.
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
        let (claim_txid, claim_bhash) = match &rec.btc_claim_txid {
            Some(txid) => (Some(txid.clone()), None),
            None => {
                let funding_txid = rec.btc_funding_txid.as_deref().unwrap_or_default();
                let funding_vout = rec.btc_funding_vout.unwrap_or(0);
                // Check UTXO set (`include_mempool = true`) first in 1 RPC call so unspent swaps
                // never trigger an unbounded backward block scan down to Genesis block 0!
                if let Some(utxo) = btc_rpc.get_tx_out(funding_txid, funding_vout)? {
                    if rec.btc_funding_height.is_none() && utxo.confirmations > 0 {
                        if let Ok(tip) = btc_rpc.get_block_count() {
                            rec.btc_funding_height =
                                Some(tip.saturating_sub(utxo.confirmations.saturating_sub(1)));
                            let _ = journal.save(&rec);
                        }
                    }
                    return Err(SwapError::InvalidState(
                        "swap funding UTXO is still unspent and force_refund=false".to_string(),
                    ));
                }
                let start_h = rec.btc_funding_height.unwrap_or(0);
                match btc_rpc.find_spending_txid_with_block(funding_txid, funding_vout, start_h)? {
                    Some((txid, bhash)) => (Some(txid), bhash),
                    None => (None, None),
                }
            }
        };

        let Some(claim_txid) = claim_txid else {
            return Err(SwapError::InvalidState(
                "swap funding UTXO is still unspent and force_refund=false".to_string(),
            ));
        };

        let presig = rec
            .presig
            .as_ref()
            .ok_or_else(|| SwapError::InvalidState("journal missing adaptor presig".to_string()))?;
        let funding_outpoint = OutPoint::from_display_hex(
            rec.btc_funding_txid.as_deref().unwrap_or_default(),
            rec.btc_funding_vout.unwrap_or(0),
        )
        .map_err(|e| SwapError::InvalidState(format!("invalid journal funding_txid: {e}")))?;
        let extracted = extract_secret_from_confirmed_taproot_tx_in_block(
            btc_rpc,
            &claim_txid,
            claim_bhash.as_deref(),
            &funding_outpoint,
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
        let wallet_name = swap_sweep_wallet_name(&rec.swap_id);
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
        // B3: 0-conf sweep broadcast; see resume broadcast handling.
        rec.phase = SwapPhase::XmrSweepBroadcast;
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
    poll_omni_lock_confirmations_for(btc_rpc, leg, None, poll_interval, timeout)
}

/// [`poll_omni_lock_confirmations`] bound to the specific `omni_send`
/// txid that funded the lock (B4): that transaction must itself be a
/// valid Omni transfer of at least `property_amount` with at least
/// `min_confs` confirmations.
pub fn poll_omni_lock_confirmations_for(
    btc_rpc: &BitcoinRpcClient,
    leg: &OmniPropertyLeg,
    omni_funding_txid: Option<&str>,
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
                    // B4: the Omni transfer has its OWN txid and its own
                    // confirmation count. When the caller knows it (the
                    // journaled `omni_send` txid), that tx must verify;
                    // the BTC funding UTXO's age never substitutes. A
                    // `None` (not an Omni tx / not yet indexed) keeps
                    // polling and times out fail-closed.
                    let omni_txid = omni_funding_txid.unwrap_or(&funding_txid);
                    match btc_rpc.omni_get_transaction_info(omni_txid)? {
                        Some((valid, pid, amt, omni_confs)) => {
                            if !valid || pid != leg.property_id || amt < leg.property_amount {
                                return Err(SwapError::InvalidProof(format!(
                                    "Omni funding tx {omni_txid} invalid or mismatched (valid={valid}, property={pid}, amount={amt})"
                                )));
                            }
                            if omni_confs >= leg.min_confs {
                                return Ok(utxo.confirmations.min(omni_confs));
                            }
                        }
                        None => {}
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

// ---------------------------------------------------------------------------
// Track B — L1Omni live driver (Mastercoin Signet <-> Monero Stagenet).
//
// The leg, polling, claim, refund, and journal-recovery primitives above
// existed, but nothing funded an Omni lock (`omni_send` was never called)
// or broadcast the taker-side Omni claim end to end. The functions below
// close that gap without touching the `L1Btc` or `ShieldedPool` paths.
//
// Funding model (address-balance Omni semantics): the claim/refund spend
// a single Taproot UTXO at the lock address, so funding is two steps —
// (1) a BTC `sendtoaddress` UTXO carrying at least reference dust + fee
// (this is the leg's `funding_outpoint`), then (2) `omni_send` moving the
// property balance to the same lock address. Each step is journaled
// before the next begins, and replay never double-funds: step (1) is
// skipped when the journal already records a funding outpoint and step
// (2) is skipped when the lock balance already covers the amount.
// ---------------------------------------------------------------------------

/// Format an atomic Omni amount as the decimal string `omni_send` expects:
/// 8-decimal fixed point for divisible properties, integer for indivisible.
pub fn format_omni_amount_str(property_amount_atomic: u64, divisible: bool) -> String {
    if divisible {
        format!(
            "{}.{:08}",
            property_amount_atomic / 100_000_000,
            property_amount_atomic % 100_000_000
        )
    } else {
        property_amount_atomic.to_string()
    }
}

/// Minimum BTC sats the Omni lock UTXO must carry (reference dust + fee),
/// or `None` on overflow.
pub fn omni_lock_min_btc_sats(fee_sats: u64) -> Option<u64> {
    OMNI_REFERENCE_DUST_SATS.checked_add(fee_sats)
}

/// Receipt for a funded Omni lock: the BTC UTXO funding plus the
/// `omni_send` txid (`None` when the token balance was already present,
/// e.g. crash replay after a successful `omni_send`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmniLockFundingInfo {
    pub btc_funding: BtcFundingInfo,
    pub omni_txid: Option<String>,
}

/// Refuse — before any RPC — an Omni funding request that can never
/// produce a claimable lock: mainnet P2TR+CSV form (712-F3), zero amount,
/// empty funding source, or BTC funding below dust + fee.
fn omni_funding_preflight(
    network: crate::taproot_leg::TaprootNetwork,
    from_address: &str,
    property_amount: u64,
    funding_btc_sats: u64,
    fee_sats: u64,
) -> Result<(), SwapError> {
    validate_omni_lock_form(network)?;
    if from_address.trim().is_empty() {
        return Err(SwapError::InvalidProof(
            "Omni funding source address must not be empty".to_string(),
        ));
    }
    if property_amount == 0 {
        return Err(SwapError::InvalidProof(
            "Omni property_amount must be > 0".to_string(),
        ));
    }
    let min_needed = omni_lock_min_btc_sats(fee_sats)
        .ok_or_else(|| SwapError::InvalidProof("Omni fee_sats overflow".to_string()))?;
    if funding_btc_sats < min_needed {
        return Err(SwapError::InvalidProof(format!(
            "Omni lock BTC funding {funding_btc_sats} sats < dust+fee {min_needed} sats"
        )));
    }
    Ok(())
}

/// Move the property balance to the lock address via `omni_send`, unless
/// `omni_getbalance` already shows at least `property_amount` there (in
/// which case `Ok(None)` is returned and nothing is sent). The balance
/// pre-check makes crash replay idempotent: tokens are never sent twice.
fn omni_send_lock_tokens(
    btc_rpc: &BitcoinRpcClient,
    from_address: &str,
    lock_address: &str,
    property_id: u32,
    property_amount: u64,
    divisible: bool,
) -> Result<Option<String>, SwapError> {
    let existing = btc_rpc.omni_get_balance_atomic(lock_address, property_id)?;
    if existing >= property_amount {
        return Ok(None);
    }
    let amount_str = format_omni_amount_str(property_amount, divisible);
    let txid = btc_rpc.omni_send(from_address, lock_address, property_id, &amount_str)?;
    Ok(Some(txid))
}

/// Fund an [`OmniPropertyLeg`] lock on-chain (low-level, no journal):
/// BTC-fund the Taproot lock address, then `omni_send` the property to
/// it. If the `omni_send` step fails the BTC funding UTXO remains at the
/// lock address (recoverable through the leg's CSV refund once a funding
/// outpoint is recorded); the error names that outpoint so it is never
/// lost. Callers wanting crash safety should use
/// [`drive_omni_lock_funding`], which journals between the two steps.
#[allow(clippy::too_many_arguments)]
pub fn fund_omni_lock(
    btc_rpc: &BitcoinRpcClient,
    descriptor: &TaprootLockDescriptor,
    from_address: &str,
    property_id: u32,
    property_amount: u64,
    divisible: bool,
    funding_btc_sats: u64,
    fee_sats: u64,
) -> Result<OmniLockFundingInfo, SwapError> {
    omni_funding_preflight(
        descriptor.network,
        from_address,
        property_amount,
        funding_btc_sats,
        fee_sats,
    )?;
    let btc_funding = fund_taproot_lock(btc_rpc, descriptor, funding_btc_sats)?;
    let omni_txid = omni_send_lock_tokens(
        btc_rpc,
        from_address,
        &descriptor.address,
        property_id,
        property_amount,
        divisible,
    )
    .map_err(|e| {
        SwapError::Rpc(format!(
            "omni_send funding failed after BTC lock funding {}:{} ({} sats): {e}",
            btc_funding.txid, btc_funding.vout, btc_funding.amount_sats
        ))
    })?;
    Ok(OmniLockFundingInfo {
        btc_funding,
        omni_txid,
    })
}

/// Journal-driven Omni lock funding for a persisted `L1Omni` swap:
/// BTC-fund the lock (journaled), `omni_send` the property, then poll
/// until [`poll_omni_lock_confirmations`] accepts the lock. Safe to
/// re-run after a crash at any point — completed steps are detected and
/// skipped, never repeated. On any failure the swap stays in its
/// journaled pre-funding / BTC-only-funded phase and does not proceed.
pub fn drive_omni_lock_funding(
    journal: &SwapJournal,
    swap_id: &[u8; 32],
    btc_rpc: &BitcoinRpcClient,
    from_address: &str,
    divisible: bool,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<(OmniPropertyLeg, u64), SwapError> {
    let mut rec = journal.load(swap_id)?;
    // B3: funding is only ever valid before any spend exists. Non-
    // terminal broadcast phases (BtcClaimed/BtcRefundBroadcast/
    // XmrSweepBroadcast/...) already spent the lock: the Omni balance
    // reads 0 again there, and re-sending would strand tokens forever.
    if !matches!(rec.phase, SwapPhase::Proposed | SwapPhase::BtcFunded)
        || rec.btc_claim_txid.is_some()
        || rec.btc_refund_txid.is_some()
    {
        return Err(SwapError::InvalidState(format!(
            "swap phase {} (claim={:?}, refund={:?}); refusing to (re)fund an Omni lock",
            rec.phase.as_str(),
            rec.btc_claim_txid.is_some(),
            rec.btc_refund_txid.is_some()
        )));
    }
    let omni_meta = rec.omni_property.ok_or_else(|| {
        SwapError::InvalidState(
            "journal record has no Omni property metadata; not an L1Omni swap".to_string(),
        )
    })?;
    // 712-F3 gate first: a mainnet record must be refused before any RPC.
    validate_omni_lock_form(rec.btc_network)?;

    let funding_btc_sats = rec.btc_funding_sats.unwrap_or(rec.btc_amount_sats);
    omni_funding_preflight(
        rec.btc_network,
        from_address,
        omni_meta.property_amount,
        funding_btc_sats,
        rec.btc_fee_sats,
    )?;

    // Step 1: BTC funding UTXO (skipped when already journaled).
    if rec.btc_funding_txid.is_none() {
        let taker_refund_xonly = rec.taker_refund_xonly.ok_or_else(|| {
            SwapError::InvalidState(
                "journal record has no taker refund key; refusing to fund a legacy single-key refund lock"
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
                "journal Taproot descriptor does not match persisted output_xonly/address"
                    .to_string(),
            ));
        }
        let fund = fund_taproot_lock(btc_rpc, &desc, funding_btc_sats)?;
        rec.btc_funding_txid = Some(fund.txid);
        rec.btc_funding_vout = Some(fund.vout);
        rec.btc_funding_sats = Some(fund.amount_sats);
        if rec.btc_funding_height.is_none() {
            rec.btc_funding_height = Some(fund.start_height);
        }
        if rec.phase == SwapPhase::Proposed {
            rec.phase = SwapPhase::BtcFunded;
        }
        journal.save(&rec)?;
    }

    // The journaled funding UTXO must still be unspent before any
    // tokens move (a spent lock must never receive a fresh send).
    if let (Some(ftxid), Some(fvout)) = (&rec.btc_funding_txid, rec.btc_funding_vout) {
        if btc_rpc.get_tx_out(ftxid, fvout)?.is_none() {
            return Err(SwapError::InvalidState(format!(
                "Omni lock UTXO {ftxid}:{fvout} already spent; funding refused"
            )));
        }
    }

    // Step 2: move the property balance to the lock address. The
    // `omni_send` txid is journaled IMMEDIATELY: `omni_getbalance`
    // stays 0 until the send mines, so without the txid a crash/retry
    // in that window would send again (double-funding, excess burned).
    if rec.omni_funding_txid.is_none() {
        if let Some(omni_txid) = omni_send_lock_tokens(
            btc_rpc,
            from_address,
            &rec.btc_p2tr_address,
            omni_meta.property_id,
            omni_meta.property_amount,
            divisible,
        )? {
            rec.omni_funding_txid = Some(omni_txid);
            journal.save(&rec)?;
        }
    }

    // Step 3: rebuild the leg from the journal and poll until the lock
    // verifies against the Omni transfer's OWN txid/confirmations.
    let mut leg = rebuild_omni_leg_from_journal(&rec, omni_meta)?;
    let confs = poll_omni_lock_confirmations_for(
        btc_rpc,
        &leg,
        rec.omni_funding_txid.as_deref(),
        poll_interval,
        timeout,
    )?;
    // B6: the CSV clock started at funding confirmation; refuse a lock
    // whose remaining refund window no longer covers the XMR leg.
    crate::omni_leg::validate_timeout_ordering_elapsed(
        rec.csv_refund_blocks,
        confs,
        rec.xmr_min_confs,
    )?;
    leg.funding_confirmations = confs;
    Ok((leg, confs))
}

/// Taker/rehearsal-side Omni claim driver: complete and broadcast the
/// Omni Taproot key-path claim ([`broadcast_omni_taproot_claim`]), wait
/// for it to confirm, extract and cross-verify the adaptor secret from
/// its witness, then sweep the Monero lock when `xmr_rpc` and the
/// journaled sweep inputs are present (otherwise the record stops at
/// `BtcClaimed` with the secret persisted, exactly like
/// [`resume_swap_from_journal`]).
///
/// Fail-closed properties:
/// - Only the secret holder can broadcast: with no journaled
///   `adaptor_secret_be` and no journaled claim, this refuses before any
///   RPC (the maker side must use `resume` after the taker's claim).
/// - An invalid adaptor secret is refused inside
///   `claim_with_secret` before `sendrawtransaction` is ever called.
/// - A lock UTXO that is already spent (claim/refund race lost) is
///   refused instead of double-spending against the winner.
/// - Re-running after a crash never re-broadcasts: a journaled
///   `btc_claim_txid` goes straight to extraction/sweep.
pub fn drive_omni_claim_and_sweep(
    journal: &SwapJournal,
    swap_id: &[u8; 32],
    btc_rpc: &BitcoinRpcClient,
    xmr_rpc: Option<&MoneroWalletRpcClient>,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<SwapJournalRecord, SwapError> {
    let mut rec = journal.load(swap_id)?;
    if rec.phase.is_terminal() {
        return Ok(rec);
    }
    let omni_meta = rec.omni_property.ok_or_else(|| {
        SwapError::InvalidState(
            "journal record has no Omni property metadata; not an L1Omni swap".to_string(),
        )
    })?;
    // 712-F3 gate first: refuse mainnet before any RPC.
    validate_omni_lock_form(rec.btc_network)?;

    // B6: exactly one spend. A journaled refund (broadcast or not)
    // bars any claim broadcast, mirroring drive_omni_csv_refund.
    if rec.btc_refund_txid.is_some() || rec.phase == SwapPhase::BtcRefundBroadcast {
        return Err(SwapError::InvalidState(
            "Omni refund already broadcast for this swap; claim refused (exactly one spend)"
                .to_string(),
        ));
    }
    if rec
        .btc_claim_dest_spk
        .as_ref()
        .map(|s| s.is_empty())
        .unwrap_or(true)
    {
        return Err(SwapError::InvalidState(
            "journal missing non-empty btc_claim_dest_spk required for Omni claim".to_string(),
        ));
    }
    // B3: a previously broadcast sweep settles here, exactly as in
    // resume; never re-sweep while it is still confirming.
    if rec.phase == SwapPhase::XmrSweepBroadcast {
        match (xmr_rpc, rec.xmr_sweep_txid.clone()) {
            (Some(xmr_rpc), Some(sweep_txid)) => {
                match xmr_sweep_confirmations(
                    xmr_rpc,
                    &swap_sweep_wallet_name(&rec.swap_id),
                    &sweep_txid,
                )? {
                    Some(confs) if confs >= XMR_SWEEP_TERMINAL_CONFS => {
                        rec.phase = SwapPhase::XmrSwept;
                        rec.secrets.zeroize_all();
                        journal.save(&rec)?;
                        return Ok(rec);
                    }
                    Some(_) => return Ok(rec),
                    None => {
                        rec.xmr_sweep_txid = None;
                        rec.phase = SwapPhase::BtcClaimed;
                    }
                }
            }
            _ => return Ok(rec),
        }
    }

    if rec.btc_claim_txid.is_none() {
        let secret_be = rec.secrets.adaptor_secret_be.ok_or_else(|| {
            SwapError::InvalidState(
                "adaptor secret not in journal; only the secret holder can broadcast the Omni claim (counterparty side: use resume after the claim lands)"
                    .to_string(),
            )
        })?;
        let funding_txid = rec.btc_funding_txid.clone().ok_or_else(|| {
            SwapError::InvalidState(
                "Omni lock is not funded yet; fund it before claiming".to_string(),
            )
        })?;
        let funding_vout = rec.btc_funding_vout.ok_or_else(|| {
            SwapError::InvalidState("journal missing btc_funding_vout".to_string())
        })?;
        // Exactly-one-spend guard: a spent lock means the refund (or a
        // claim someone else broadcast) already won the race.
        if btc_rpc.get_tx_out(&funding_txid, funding_vout)?.is_none() {
            return Err(SwapError::InvalidState(format!(
                "Omni lock UTXO {funding_txid}:{funding_vout} already spent; claim refused (inspect the spending transaction via resume)"
            )));
        }
        let leg = rebuild_omni_leg_from_journal(&rec, omni_meta)?;
        let claim = broadcast_omni_taproot_claim(btc_rpc, &leg, &secret_be)?;
        rec.btc_claim_txid = Some(claim.txid);
        rec.btc_claim_tx_hex = Some(claim.raw_tx_hex);
        rec.phase = SwapPhase::BtcClaimed;
        journal.save(&rec)?;
    } else if let (Some(raw_hex), Some(claim_txid)) =
        (rec.btc_claim_tx_hex.clone(), rec.btc_claim_txid.clone())
    {
        // Replay after crash: rebroadcast an evicted claim byte-for-byte
        // when the node no longer knows it and the lock is still unspent.
        let funding_txid = rec.btc_funding_txid.clone().unwrap_or_default();
        let funding_vout = rec.btc_funding_vout.unwrap_or(0);
        if btc_rpc.get_tx_out(&funding_txid, funding_vout)?.is_some()
            && btc_rpc.get_raw_transaction_confirmations(&claim_txid).is_err()
        {
            let txid = btc_rpc.send_raw_transaction(&raw_hex)?;
            rec.btc_claim_txid = Some(txid);
            journal.save(&rec)?;
        }
    }

    let claim_txid = rec
        .btc_claim_txid
        .clone()
        .ok_or_else(|| SwapError::InvalidState("journal missing btc_claim_txid".to_string()))?;
    let presig = rec
        .presig
        .as_ref()
        .ok_or_else(|| SwapError::InvalidState("journal missing adaptor presig".to_string()))?;
    let funding_outpoint = OutPoint::from_display_hex(
        rec.btc_funding_txid.as_deref().unwrap_or_default(),
        rec.btc_funding_vout.unwrap_or(0),
    )
    .map_err(|e| SwapError::InvalidState(format!("invalid journal funding_txid: {e}")))?;
    // `-txindex=0`: resolve the claim's confirming block by scanning
    // for the spend when possible, so extraction does not depend on a
    // txid-only lookup of a confirmed transaction.
    let claim_bhash = btc_rpc
        .find_spending_txid_with_block(
            rec.btc_funding_txid.as_deref().unwrap_or_default(),
            rec.btc_funding_vout.unwrap_or(0),
            rec.btc_funding_height.unwrap_or(0),
        )
        .ok()
        .flatten()
        .and_then(|(txid, bhash)| (txid == claim_txid).then_some(bhash).flatten());
    let extracted = extract_secret_from_confirmed_taproot_tx_in_block(
        btc_rpc,
        &claim_txid,
        claim_bhash.as_deref(),
        &funding_outpoint,
        &rec.btc_output_xonly,
        &rec.claim_sighash,
        presig,
        &rec.t_secp,
        &rec.t_ed,
        effective_btc_sweep_min_confs(rec.btc_min_confs),
        poll_interval,
        timeout,
    )?;
    if let Some(persisted) = rec.secrets.adaptor_secret_be {
        if extracted.0 != persisted {
            return Err(SwapError::InvalidProof(
                "witness-extracted adaptor secret does not match the journaled secret"
                    .to_string(),
            ));
        }
    }
    rec.secrets.adaptor_secret_be = Some(extracted.0);
    rec.phase = SwapPhase::BtcClaimed;
    journal.save(&rec)?;

    if let (Some(xmr_rpc), Some(view_sk_le), Some(dest_addr)) = (
        xmr_rpc,
        rec.secrets.xmr_view_sk_le,
        rec.xmr_claim_dest_address.clone(),
    ) {
        let wallet_name = swap_sweep_wallet_name(&rec.swap_id);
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
            &extracted.0,
            true,
            poll_interval,
            timeout,
        )?;
        rec.xmr_sweep_txid = Some(sweep_txid);
        // B3: 0-conf sweep broadcast; see resume broadcast handling.
        rec.phase = SwapPhase::XmrSweepBroadcast;
        journal.save(&rec)?;
    }
    Ok(rec)
}

/// Omni CSV refund driver: refuse (before any broadcast) when a claim
/// was already journaled, then delegate to the journaled dual-key
/// refund path ([`resume_swap_from_journal`] with `force_refund`),
/// which waits for BIP-68 CSV maturity, broadcasts
/// `execute_omni_csv_refund_dual`, and journals `BtcRefunded`. A lock
/// already spent by a claim is likewise refused by the maturity check,
/// so claim-vs-refund resolves to exactly one on-chain spend.
pub fn drive_omni_csv_refund(
    journal: &SwapJournal,
    swap_id: &[u8; 32],
    btc_rpc: &BitcoinRpcClient,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<SwapJournalRecord, SwapError> {
    let rec = journal.load(swap_id)?;
    if rec.phase.is_terminal() {
        return Ok(rec);
    }
    if rec.omni_property.is_none() {
        return Err(SwapError::InvalidState(
            "journal record has no Omni property metadata; not an L1Omni swap".to_string(),
        ));
    }
    validate_omni_lock_form(rec.btc_network)?;
    if rec.btc_claim_txid.is_some() {
        return Err(SwapError::InvalidState(
            "Omni claim already broadcast for this swap; CSV refund refused (exactly one spend)"
                .to_string(),
        ));
    }
    resume_swap_from_journal(journal, swap_id, btc_rpc, None, true, poll_interval, timeout)
}
