//! Issue #30 Stage D — Interactive Maker/Taker Atomic Swap Coordination Daemon.
//!
//! Zero-dependency HTTP/1.1 (+ optional RFC 1928 SOCKS5/Tor) negotiation protocol
//! orchestrating cross-curve (`secp256k1 <-> Ed25519`) Taproot adaptor swaps:
//!
//! 1. `GET  /swap/quote`   — Maker advertises pair-agnostic swap terms, Taproot keys,
//!                           Monero view pubkey, and `protocol_fee_msc: 0`.
//! 2. `POST /swap/propose` — Taker submits `(T_secp, T_ed)` + 128-round
//!                           `Mastercoin:CrossCurveDLEQ:v2` proof + Taproot sighash.
//!                           Maker verifies `swap_id == SHA256(T_secp || T_ed || sighash)`
//!                           and DLEQ (outside the state lock), derives deterministic P2TR
//!                           + Monero lock descriptors, and returns a BIP-340 adaptor
//!                           pre-signature. The Taproot internal key is the aggregate
//!                           `lift_x(P_maker) + T_secp` (712-F2: no maker-only key path
//!                           exists on this daemon), and the conveyed Monero view
//!                           secret is derived per swap (712-F4).
//! 2b. `POST /swap/refund_presig` — Taker registers the refund adaptor
//!                           pre-signature for the refund x-only key it bound into
//!                           the lock at `/swap/propose` (the descriptor is always
//!                           the dual-key refund form, `737-F2`). The daemon
//!                           recomputes the canonical dual-refund sighash from the
//!                           recorded funding outpoint and pre-verifies the
//!                           pre-signature against the taker key and the maker's
//!                           per-swap spend-share point before storing anything
//!                           (`737-F3`). The daemon refuses to accept XMR funding
//!                           (`/swap/fund` with an `xmr_lock_txid`) for a swap whose
//!                           refund pre-signature is not yet registered (712-F2).
//! 3. `POST /swap/settle`  — Taker independently re-derives the quoted P2TR + Monero lock
//!                           addresses, verifies the Maker's pre-signature, completes the
//!                           64-byte BIP-340 claim signature with secret `t`, and submits it;
//!                           Maker verifies the BIP-340 signature and extracts the verified
//!                           cross-curve Ed25519 adaptor scalar `t_ed` (`t_ed * G_ed == T_ed`).
//! 4. `GET  /swap/status/<swap_id>` — Inspect swap session state (`proposed` / `claimed`).
//!
//! Authentication: `GET /swap/quote` is public. Proposal responses issue a
//! per-swap participant bearer token required on every later per-swap call;
//! preparing/broadcasting BTC funding requires the maker-operator token.
//! Standard startup refuses to run without a configured operator token hash.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_shielded::wallet_daemon::{http_request_via, ShieldedRecipient, ShieldedWallet};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

use crate::btc_rpc::{connect_tcp_or_socks5, BitcoinRpcClient, BitcoinTxOutInfo};
use crate::dest_rule::{classify_omni_dest_script, OmniDestKind};
use crate::dleq::{
    ed_add, ed_bytes_to_point, ed_point_to_bytes, ed_reduce_mod_l,
    extract_cross_curve_scalar, fill_os_random, generate_adaptor_secret, prove_cross_curve_dleq,
    verify_cross_curve_dleq, AdaptorSecret, CrossCurveDLEQProof, DEFAULT_DLEQ_ROUNDS,
    REQUIRED_DLEQ_ROUNDS, U256,
};
use crate::journal::{
    swap_phase_transition, ConfirmedSpendProof, OmniJournalMeta, ShieldedJournalMeta, SwapJournal,
    SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
};
use crate::live::{
    broadcast_taproot_claim, effective_btc_sweep_min_confs, fund_monero_lock_after_btc_lock,
    poll_xmr_lock_confirmations, sweep_monero_lock_with_secret,
    verify_btc_lock_confirmed,
};
use crate::monero_leg::{
    encode_monero_standard_address, monero_public_from_secret_le, MoneroNetwork,
    MoneroWalletRpcClient,
};
use crate::omni_leg::{validate_omni_lock_form, validate_timeout_ordering, OmniPropertyLeg};
use crate::secp340::{
    agg_internal_xonly, bip340_adaptor_complete_agg_internal, bip340_adaptor_extract,
    bip340_adaptor_extract_agg_internal, bip340_adaptor_presign_agg_internal,
    bip340_adaptor_preverify_agg_internal, bip340_verify, mul_g_ct, AffinePoint,
    Bip340AdaptorPreSig, Scalar,
};
use crate::shielded_leg::{shielded_asset_symbol, ShieldedPoolLeg};
use crate::swap_leg::{ClaimArtifact, SwapError, SwapLeg};
use crate::taproot_leg::{
    presign_refund_adaptor, verify_refund_adaptor_presig, BitcoinTaprootLeg,
    TaprootLockDescriptor, TaprootNetwork,
};

const MAX_HTTP_HEADER_BYTES: usize = 16_384;
const MAX_HTTP_BODY_BYTES: usize = 128_000;
const MAX_ACTIVE_SWAPS: usize = 256;
const MAX_CONCURRENT_CONNS: usize = 16;
const REQUEST_DEADLINE: Duration = Duration::from_secs(15);

/// Constant-time byte-slice equality (used for hex scriptPubKey checks).
fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = (a.len() ^ b.len()) as u32;
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= (x ^ y) as u32;
    }
    diff == 0
}

/// Verify an observed `gettxout` result against the expected BTC lock
/// terms before a swap may be marked funded: the UTXO exists (unspent),
/// pays exactly the expected lock script, carries exactly the quoted
/// amount (BIP-341 sighashes commit to the prevout amount, so an
/// overfunded UTXO would make claim/refund signatures invalid), and
/// has at least `min_confs` (floor 1) confirmations.
fn check_btc_funding_txout(
    info: Option<&BitcoinTxOutInfo>,
    expected_spk: &[u8],
    expected_sats: u64,
    min_confs: u64,
) -> Result<(), String> {
    let Some(info) = info else {
        return Err("btc funding tx not found on chain (unknown or spent UTXO)".to_string());
    };
    let expected_hex = hex::encode(expected_spk);
    let got_hex = info.script_pubkey_hex.to_ascii_lowercase();
    if !ct_bytes_eq(got_hex.as_bytes(), expected_hex.as_bytes()) {
        return Err(format!(
            "btc funding output pays wrong script: got {}, expected {expected_hex}",
            info.script_pubkey_hex
        ));
    }
    if info.value_sats != expected_sats {
        return Err(format!(
            "btc funding output amount mismatch: {} != {expected_sats} sats (exact amount required)",
            info.value_sats
        ));
    }
    let need = min_confs.max(1);
    if info.confirmations < need {
        return Err(format!(
            "btc funding unconfirmed: {} < {need} confirmations",
            info.confirmations
        ));
    }
    Ok(())
}

/// Durable single-use registry of BTC funding outpoints:
/// `(lowercase txid, vout)` -> owning `swap_id`. `vout: None` means
/// the claim was journaled/registered before a vout was known, so it
/// conflicts with every vout of that txid (not provably distinct).
type UsedBtcFundingOutpoints = HashMap<(String, Option<u32>), [u8; 32]>;

/// Whether `(txid, vout)` is already claimed by a swap other than
/// `swap_id` in `used`. Comparison is case-insensitive on the txid
/// and an unknown vout on either side counts as a conflict.
fn btc_outpoint_claimed_by_other(
    used: &UsedBtcFundingOutpoints,
    swap_id: &[u8; 32],
    txid: &str,
    vout: Option<u32>,
) -> bool {
    let txid = txid.to_ascii_lowercase();
    used.iter().any(|((t, v), owner)| {
        owner != swap_id && *t == txid && (*v == vout || v.is_none() || vout.is_none())
    })
}

/// Claim `(txid, vout)` for `swap_id` in `used`, refining the swap's
/// own unknown-vout claim once the vout becomes known. Returns
/// `false` (claiming nothing) when another swap holds the outpoint
/// or the registry is at its hard cap. Entries are never removed for
/// a different outpoint: a once-claimed outpoint stays claimed.
fn claim_btc_funding_outpoint(
    used: &mut UsedBtcFundingOutpoints,
    swap_id: &[u8; 32],
    txid: &str,
    vout: Option<u32>,
) -> bool {
    if btc_outpoint_claimed_by_other(used, swap_id, txid, vout) {
        return false;
    }
    let txid = txid.to_ascii_lowercase();
    let mut effective = vout;
    if effective.is_none() {
        effective = used
            .iter()
            .find(|((t, v), owner)| *owner == swap_id && *t == txid && v.is_some())
            .map(|((_, v), _)| *v)
            .unwrap_or(None);
    }
    let key = (txid.clone(), effective);
    let refines_own_ambiguous =
        effective.is_some() && used.get(&(txid.clone(), None)) == Some(swap_id);
    if !used.contains_key(&key)
        && !refines_own_ambiguous
        && used.len() >= MAX_USED_MAKER_SPEND_PKS
    {
        return false;
    }
    if refines_own_ambiguous {
        used.remove(&(txid, None));
    }
    used.insert(key, *swap_id);
    true
}

/// Whether `phase` still accepts funding-state updates (BTC/XMR
/// funding registration, refund-presig registration, funding
/// preparation/broadcast, live claim-presig issuance). This is the
/// daemon-side precondition derived from the one central transition
/// table ([`swap_phase_transition`]): once a swap reaches claim
/// settlement (`BtcClaimed`), a broadcast CSV refund, or any
/// terminal phase, its funding state is frozen and no funding
/// endpoint may mutate it — the transition table has no edge back
/// to a funding phase, and handlers refuse up front instead of
/// discovering that at persist time.
fn accepts_funding_updates(phase: SwapPhase) -> bool {
    matches!(
        phase,
        SwapPhase::Proposed
            | SwapPhase::BtcBroadcastPending
            | SwapPhase::BtcFunded
            | SwapPhase::XmrFunded
    )
}

/// Route preconditions for `POST /swap/fund` that the phase
/// transition table alone cannot express: the L1 funding route is
/// disabled for shielded-pool swaps (their phase is owned by
/// `lock_shielded`), and a swap whose BTC funding
/// preparation/broadcast is in flight must not have its pinned
/// outpoint raced by a concurrent registration. Phase freezing
/// itself comes from [`accepts_funding_updates`].
fn fund_route_conflict(is_shielded_pool: bool, rec: &MakerSwapRecord) -> Option<&'static str> {
    if is_shielded_pool || rec.shielded_swap_id.is_some() {
        return Some("swap is a shielded-pool swap; L1 funding updates are refused");
    }
    if !accepts_funding_updates(rec.journal_phase) {
        return Some("swap already in claim settlement; funding state is frozen");
    }
    if rec.btc_fund_in_progress {
        return Some("BTC lock funding already in progress for swap_id");
    }
    None
}

/// Whether settlement of `rec` must prove a live BTC claim on
/// chain: real BTC funding was broadcast or verified, is
/// write-ahead pending, or already entered claim settlement
/// from such funding. `BtcClaimed` alone is not funding
/// evidence — an offline (never-funded) settle also journals
/// `BtcClaimed` before the Monero sweep so a failed sweep can
/// be retried — so a `BtcClaimed` record counts as funded only
/// when the live claim presig was issued, which the funded
/// gate requires before a funded swap can reach that phase.
fn settle_requires_live_claim(rec: &MakerSwapRecord) -> bool {
    rec.btc_funding_broadcast
        || matches!(
            rec.journal_phase,
            SwapPhase::BtcBroadcastPending | SwapPhase::BtcFunded | SwapPhase::XmrFunded
        )
        || (rec.journal_phase == SwapPhase::BtcClaimed && rec.live_claim_presig_issued)
}

/// Target phase after BTC funding is known live on chain (the
/// maker's own broadcast landed, or an external funding output
/// verified via `gettxout`): `XmrFunded` when an XMR lock is also
/// registered, else `BtcFunded`. Callers must only use this for a
/// swap whose BTC funding was actually verified/broadcast in the
/// current request or earlier; unverified registration keeps the
/// current phase.
fn funded_phase_for(rec: &MakerSwapRecord) -> SwapPhase {
    if rec.xmr_lock_txid.is_some() {
        SwapPhase::XmrFunded
    } else {
        SwapPhase::BtcFunded
    }
}

/// Probe whether the journaled/staged funding transaction is known
/// on chain (mempool or confirmed), for write-ahead broadcast
/// recovery: after a crash, a disk error, an RPC read timeout, or
/// bitcoind `-27` ("Transaction already in block chain") following
/// `sendrawtransaction`, the txid — never the error — decides
/// whether the broadcast landed. A visible funding UTXO is
/// conclusive; otherwise a transaction lookup that succeeds at any
/// confirmation count (including mempool `0`) proves the node
/// accepted the transaction (its output may already be spent).
fn probe_btc_funding_on_chain(btc_rpc: &BitcoinRpcClient, txid: &str, vout: u32) -> bool {
    if matches!(btc_rpc.get_tx_out(txid, vout), Ok(Some(_))) {
        return true;
    }
    btc_rpc.get_raw_transaction_confirmations(txid).is_ok()
}

#[inline(never)]
fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(Ordering::SeqCst);
}

// Maker HTTP API authentication. Tokens are 32 random bytes carried as
// 64 lowercase hex chars in `Authorization: Bearer <hex>`. Only
// domain-separated SHA-256 hashes of token bytes are ever stored (in
// memory or in the journal); token strings are never logged.
const OPERATOR_TOKEN_TAG: &[u8] = b"Mastercoin:SwapMakerAuth:v1:operator";
const PARTICIPANT_TOKEN_TAG: &[u8] = b"Mastercoin:SwapMakerAuth:v1:participant";

fn token_auth_hash(tag: &[u8], token_bytes: &[u8; 32]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(tag.len() + 32);
    preimage.extend_from_slice(tag);
    preimage.extend_from_slice(token_bytes);
    let digest = sha256(&preimage);
    zeroize_bytes(&mut preimage);
    digest
}

/// Constant-time equality over fixed 32-byte token hashes.
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    core::hint::black_box(diff) == 0
}

/// Decode a maker API token from its 64-char ASCII hex form. Rejects
/// non-ASCII, wrong-length, non-hex, and all-zero tokens.
fn token_bytes_from_hex(token_hex: &str) -> Option<[u8; 32]> {
    if token_hex.len() != 64 || !token_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let v = hex::decode(token_hex).ok()?;
    let bytes: [u8; 32] = v.try_into().ok()?;
    if bytes == [0u8; 32] {
        return None;
    }
    Some(bytes)
}

/// Hash an operator token for [`MakerConfig::operator_token_hash`].
/// Returns an error for any malformed token so an invalid configured
/// token prevents startup instead of silently disabling authentication.
pub fn maker_operator_token_hash(token_hex: &str) -> Result<[u8; 32], SwapError> {
    let mut bytes = token_bytes_from_hex(token_hex).ok_or_else(|| {
        SwapError::InvalidState(
            "maker operator token must be 64 ASCII hex chars (32 bytes) and non-zero".to_string(),
        )
    })?;
    let hash = token_auth_hash(OPERATOR_TOKEN_TAG, &bytes);
    zeroize_bytes(&mut bytes);
    Ok(hash)
}

/// Hash a per-swap participant token (as returned in a proposal
/// response) into the form stored in memory and in the journal.
pub fn maker_participant_token_hash(token_hex: &str) -> Option<[u8; 32]> {
    let mut bytes = token_bytes_from_hex(token_hex)?;
    let hash = token_auth_hash(PARTICIPANT_TOKEN_TAG, &bytes);
    zeroize_bytes(&mut bytes);
    Some(hash)
}

/// Generate a fresh participant token: returns `(token_hex, token_hash)`.
/// The caller conveys `token_hex` once, in the direct proposal
/// response, and stores only `token_hash`.
fn generate_participant_token() -> (String, [u8; 32]) {
    let mut bytes = [0u8; 32];
    fill_os_random(&mut bytes);
    if bytes == [0u8; 32] {
        bytes[0] = 1;
    }
    let token_hex = hex::encode(&bytes);
    let hash = token_auth_hash(PARTICIPANT_TOKEN_TAG, &bytes);
    zeroize_bytes(&mut bytes);
    (token_hex, hash)
}

/// Deterministic proposal commitment binding `(t_secp, t_ed, claim_sighash)`
/// so a single DLEQ proof cannot be replayed under fresh commitments to
/// exhaust Maker memory. This is the value the taker submits as `swap_id`
/// to `POST /swap/propose`; the authoritative record key is the
/// nonce-bound identifier from [`compute_swap_id_with_maker_nonce`]
/// returned in the proposal response (742-F3).
pub fn compute_swap_id(t_secp: &[u8; 33], t_ed: &[u8; 32], claim_sighash: &[u8; 32]) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(97);
    preimage.extend_from_slice(t_secp);
    preimage.extend_from_slice(t_ed);
    preimage.extend_from_slice(claim_sighash);
    sha256(&preimage)
}

/// Authoritative swap identifier (742-F3): the taker's deterministic
/// proposal commitment bound to a fresh maker CSPRNG nonce. Because the
/// per-swap maker Monero spend share derives from this identifier, a
/// replayed commitment after a restart without a journal yields a fresh
/// share instead of rebinding a share an earlier refund may have
/// published. Within one daemon lifetime (or across restarts with a
/// journal) the commitment itself is single-use; see
/// `MakerSwapState::used_proposal_commitments`.
pub fn compute_swap_id_with_maker_nonce(
    proposal_commitment: &[u8; 32],
    maker_nonce: &[u8; 32],
) -> [u8; 32] {
    const TAG: &[u8] = b"Mastercoin:SwapId:v2:maker-nonce";
    let mut preimage = Vec::with_capacity(TAG.len() + 64);
    preimage.extend_from_slice(TAG);
    preimage.extend_from_slice(proposal_commitment);
    preimage.extend_from_slice(maker_nonce);
    sha256(&preimage)
}

/// DLEQ context binding the maker's per-swap spend-share proof (742-F2):
/// domain-separated from the taker's own adaptor-secret proof so neither
/// proof can be substituted for the other.
pub fn maker_share_dleq_context(context: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(context.len() + 28);
    out.extend_from_slice(context);
    out.extend_from_slice(b":maker-xmr-spend-share:v1");
    out
}

/// Hard cap on the ever-used maker spend-share / proposal-commitment
/// registries (742-F3). Unauthenticated proposals must never grow maker
/// memory without bound; at the cap new proposals fail closed.
pub const MAX_USED_MAKER_SPEND_PKS: usize = 4096;

/// Derive the 2-of-2 Monero lock spend public key `S_lock = S_maker + T_ed` so neither Maker
/// (who knows `s_maker` and `v_maker`, but not `t`) nor Taker (who knows `t` and the Monero
/// funding tx key `r`, so Taker can compute the CryptoNote output derivation `H_s(r * V_maker || idx)`,
/// but does not know `s_maker`) can unilaterally sweep the locked XMR before `t` is revealed.
pub fn derive_2of2_monero_lock_spend_pk(
    maker_xmr_spend_pk: &[u8; 32],
    t_ed: &[u8; 32],
) -> Result<[u8; 32], SwapError> {
    let s_maker_pt = ed_bytes_to_point(maker_xmr_spend_pk)
        .map_err(|e| SwapError::Crypto(format!("invalid maker_xmr_spend_pk: {e}")))?;
    let t_ed_pt = ed_bytes_to_point(t_ed)
        .map_err(|e| SwapError::Crypto(format!("invalid t_ed: {e}")))?;
    let combined_pt = ed_add(s_maker_pt, t_ed_pt);
    // Reject Ed25519 identity `(0, 1)` (`[0x01, 0, ..., 0]`) or small-order torsion sum `8 * P == I`
    let mut oct = ed_add(combined_pt, combined_pt);
    oct = ed_add(oct, oct);
    oct = ed_add(oct, oct);
    let mut id_bytes = [0u8; 32];
    id_bytes[0] = 0x01;
    let combined_bytes = ed_point_to_bytes(combined_pt);
    if combined_bytes == id_bytes || ed_point_to_bytes(oct) == id_bytes {
        return Err(SwapError::Crypto(
            "degenerate identity or small-order 2-of-2 Monero spend pubkey".into(),
        ));
    }
    Ok(combined_bytes)
}

fn p2tr_spk_from_xonly(xonly: &[u8; 32]) -> Vec<u8> {
    let mut spk = Vec::with_capacity(34);
    spk.push(0x51);
    spk.push(0x20);
    spk.extend_from_slice(xonly);
    spk
}

/// Refund fee used for the canonical refund sighash when no live backend is
/// configured. Matches the journal default (`btc_fee_sats` parse fallback),
/// so the sighash verified at `/swap/refund_presig` equals the sighash the
/// journal-rebuilt refund execution will later sign over (737-F3).
const DEFAULT_BTC_REFUND_FEE_SATS: u64 = 500;

/// Recompute the canonical dual-key CSV refund sighash for a daemon swap
/// from first principles (737-F3): re-derive the descriptor with
/// `derive_dual_refund`, require it to reproduce the lock address handed
/// out at propose time, then hash the same refund template the
/// journal-rebuilt leg will execute (funding outpoint from the record,
/// quoted amount, journaled fee, maker P2TR refund destination). Building
/// the sighash through the production leg types — never a parallel
/// template — keeps verification and execution in lockstep.
#[allow(clippy::too_many_arguments)]
fn canonical_daemon_refund_sighash(
    asset_mode: &SwapAssetMode,
    btc_network: TaprootNetwork,
    btc_internal_xonly: [u8; 32],
    maker_refund_xonly: [u8; 32],
    taker_refund_xonly: [u8; 32],
    csv_refund_blocks: u32,
    expected_output_xonly: &[u8; 32],
    expected_address: &str,
    funding_txid: &str,
    funding_vout: u32,
    btc_amount_sats: u64,
    fee_sats: u64,
    t_secp: &[u8; 33],
    claim_presig: &Bip340AdaptorPreSig,
) -> Result<[u8; 32], SwapError> {
    let desc = TaprootLockDescriptor::derive_dual_refund(
        btc_network,
        btc_internal_xonly,
        maker_refund_xonly,
        taker_refund_xonly,
        csv_refund_blocks,
    )?;
    if &desc.output_xonly != expected_output_xonly || desc.address != expected_address {
        return Err(SwapError::InvalidProof(
            "re-derived dual-refund descriptor does not reproduce the proposed lock".to_string(),
        ));
    }
    let funding_outpoint = OutPoint::from_display_hex(funding_txid, funding_vout)
        .map_err(|e| SwapError::InvalidState(format!("invalid recorded funding txid: {e}")))?;
    let refund_dest_script_pubkey = p2tr_spk_from_xonly(&maker_refund_xonly);
    let adaptor_point = parse_secp_compressed(t_secp)
        .ok_or_else(|| SwapError::InvalidProof("invalid recorded t_secp point".to_string()))?;
    match asset_mode {
        SwapAssetMode::L1Omni {
            property_id,
            property_amount,
        } => {
            let leg = OmniPropertyLeg {
                property_id: *property_id,
                property_amount: *property_amount,
                descriptor: desc,
                funding_outpoint,
                funding_btc_sats: btc_amount_sats,
                funding_confirmations: 0,
                min_confs: 1,
                claim_dest_script_pubkey: Vec::new(),
                refund_dest_script_pubkey,
                fee_sats,
                adaptor_point,
                adaptor_presig: claim_presig.clone(),
                maker_refund_sk: None,
                agg_internal_claim: true,
            };
            leg.refund_sighash()
        }
        _ => {
            let leg = BitcoinTaprootLeg {
                descriptor: desc,
                funding_outpoint,
                funding_amount_sats: btc_amount_sats,
                funding_confirmations: 0,
                min_confs: 1,
                claim_dest_script_pubkey: Vec::new(),
                refund_dest_script_pubkey,
                fee_sats,
                adaptor_point,
                adaptor_presig: claim_presig.clone(),
                maker_refund_sk: None,
                agg_internal_claim: true,
            };
            leg.refund_sighash()
        }
    }
}

/// Maker per-swap spend-share secp256k1 point for `share_le` (the Ed25519
/// little-endian encoding of the same integer). This is the adaptor point
/// the taker's refund pre-signature must be encrypted under: completing it
/// on a maker refund is what reveals the share to the taker (737-F3).
/// Maker per-swap spend share as a cross-curve adaptor secret (742-F2).
/// The per-swap share derivation is masked to 192 bits, so the same
/// integer is provable by `Mastercoin:CrossCurveDLEQ:v2` on both curves.
fn maker_share_adaptor_secret(share_le: &[u8; 32]) -> Option<AdaptorSecret> {
    let mut share_be = *share_le;
    share_be.reverse();
    let secret = AdaptorSecret::from_be_bytes(&share_be);
    zeroize_bytes(&mut share_be);
    secret
}

fn maker_share_secp_point(share_le: &[u8; 32]) -> Option<AffinePoint> {
    let mut share_be = *share_le;
    share_be.reverse();
    let scalar = Scalar::from_be_bytes_exact(&share_be);
    zeroize_bytes(&mut share_be);
    let mut scalar = scalar?;
    if scalar.is_zero() {
        return None;
    }
    let point = mul_g_ct(scalar);
    scalar.zeroize();
    Some(point)
}

/// Escape a string for safe embedding inside a JSON string literal.
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Strict binary encoder for `CrossCurveDLEQProof`:
/// `[rounds: u32 BE] || r_secp[rounds * 33] || r_ed[rounds * 32] || responses[rounds * 32]`.
pub fn encode_dleq_proof(proof: &CrossCurveDLEQProof) -> Result<Vec<u8>, SwapError> {
    let r = proof.rounds as usize;
    if proof.rounds != REQUIRED_DLEQ_ROUNDS
        || proof.r_secp.len() != r
        || proof.r_ed.len() != r
        || proof.responses.len() != r
    {
        return Err(SwapError::Crypto("invalid DLEQ proof dimensions".to_string()));
    }
    let mut out = Vec::with_capacity(4 + r * 97);
    out.extend_from_slice(&proof.rounds.to_be_bytes());
    for pt in &proof.r_secp {
        out.extend_from_slice(pt);
    }
    for pt in &proof.r_ed {
        out.extend_from_slice(pt);
    }
    for resp in &proof.responses {
        out.extend_from_slice(&resp.to_be_bytes());
    }
    Ok(out)
}

/// Strict binary decoder for `CrossCurveDLEQProof` (rejects wrong round count or trailing bytes).
pub fn decode_dleq_proof(bytes: &[u8]) -> Result<CrossCurveDLEQProof, SwapError> {
    if bytes.len() < 4 {
        return Err(SwapError::Crypto("DLEQ proof truncated".to_string()));
    }
    let rounds = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
    if rounds != REQUIRED_DLEQ_ROUNDS {
        return Err(SwapError::Crypto(format!(
            "DLEQ rounds must be {REQUIRED_DLEQ_ROUNDS}, got {rounds}"
        )));
    }
    let r = rounds as usize;
    let expected_len = 4 + r * 97;
    if bytes.len() != expected_len {
        return Err(SwapError::Crypto(format!(
            "DLEQ proof length mismatch: expected {expected_len}, got {}",
            bytes.len()
        )));
    }
    let mut off = 4;
    let mut r_secp = Vec::with_capacity(r);
    for _ in 0..r {
        r_secp.push(bytes[off..off + 33].try_into().unwrap());
        off += 33;
    }
    let mut r_ed = Vec::with_capacity(r);
    for _ in 0..r {
        r_ed.push(bytes[off..off + 32].try_into().unwrap());
        off += 32;
    }
    let mut responses = Vec::with_capacity(r);
    for _ in 0..r {
        let arr: [u8; 32] = bytes[off..off + 32].try_into().unwrap();
        responses.push(U256::from_be_bytes(&arr));
        off += 32;
    }
    Ok(CrossCurveDLEQProof {
        rounds,
        r_secp,
        r_ed,
        responses,
    })
}

fn parse_secp_compressed(bytes: &[u8]) -> Option<AffinePoint> {
    if bytes.len() != 33 {
        return None;
    }
    let rx: [u8; 32] = bytes[1..33].try_into().ok()?;
    let pt = AffinePoint::lift_x(&rx)?;
    match bytes[0] {
        0x02 => Some(pt),
        0x03 => Some(pt.neg()),
        _ => None,
    }
}

fn btc_net_str(net: TaprootNetwork) -> &'static str {
    match net {
        TaprootNetwork::Mainnet => "mainnet",
        TaprootNetwork::Testnet => "testnet",
        TaprootNetwork::Signet => "signet",
        TaprootNetwork::Regtest => "regtest",
    }
}

fn parse_btc_net_str(s: &str) -> Result<TaprootNetwork, SwapError> {
    match s {
        "mainnet" => Ok(TaprootNetwork::Mainnet),
        "testnet" => Ok(TaprootNetwork::Testnet),
        "signet" => Ok(TaprootNetwork::Signet),
        "regtest" => Ok(TaprootNetwork::Regtest),
        other => Err(SwapError::Rpc(format!("unknown btc_network '{other}'"))),
    }
}

fn xmr_net_str(net: MoneroNetwork) -> &'static str {
    match net {
        MoneroNetwork::Mainnet => "mainnet",
        MoneroNetwork::Testnet => "testnet",
        MoneroNetwork::Stagenet => "stagenet",
    }
}

fn parse_xmr_net_str(s: &str) -> Result<MoneroNetwork, SwapError> {
    match s {
        "mainnet" => Ok(MoneroNetwork::Mainnet),
        "testnet" => Ok(MoneroNetwork::Testnet),
        "stagenet" => Ok(MoneroNetwork::Stagenet),
        other => Err(SwapError::Rpc(format!("unknown xmr_network '{other}'"))),
    }
}

/// Configuration for a Stage D Atomic Swap Maker daemon.
/// Zeroizes `internal_sk` and the lock view secret on drop.
#[derive(Clone)]
pub struct MakerConfig {
    pub internal_sk: Scalar,
    pub refund_xonly: [u8; 32],
    pub xmr_view_pk: [u8; 32],
    /// Daemon master Monero view secret (32-byte little-endian scalar whose
    /// public key is `xmr_view_pk`). It is a derivation seed only (712-F4):
    /// it is **never** conveyed to any caller and never used directly as a
    /// lock view key. Each swap's lock uses a fresh per-swap view keypair
    /// derived from it under `Mastercoin:LockViewKey:v2:per-swap` (see
    /// [`MakerConfig::xmr_lock_view_sk_le_for_swap`]), and only that
    /// per-swap secret is conveyed, in the direct propose response, to the
    /// taker that proved its DLEQ for that swap — so a free propose call
    /// yields visibility into one unfunded lock of the caller's own making,
    /// never into any other swap this daemon runs. When `None`, the live
    /// backend's `xmr_view_sk_le` is the seed; propose fails closed when
    /// neither source yields a secret matching `xmr_view_pk`. Never log
    /// this value.
    pub xmr_lock_view_sk_le: Option<[u8; 32]>,
    pub btc_network: TaprootNetwork,
    pub xmr_network: MoneroNetwork,
    pub btc_amount_sats: u64,
    pub xmr_amount_piconero: u64,
    pub csv_refund_blocks: u32,
    pub context: String,
    /// Domain-separated hash of the maker-operator API token (see
    /// [`maker_operator_token_hash`]). Standard startup refuses to run
    /// when this is `None` or all-zero: operator-only routes (preparing
    /// and broadcasting BTC funding) and every per-swap route require a
    /// bearer token, so an unauthenticated production daemon must never
    /// exist. The plaintext token is never stored or logged.
    pub operator_token_hash: Option<[u8; 32]>,
}

impl Drop for MakerConfig {
    fn drop(&mut self) {
        self.internal_sk.zeroize();
        if let Some(vk) = self.xmr_lock_view_sk_le.as_mut() {
            zeroize_bytes(vk);
        }
    }
}

impl MakerConfig {
    pub fn internal_xonly(&self) -> [u8; 32] {
        mul_g_ct(self.internal_sk).x_only_bytes()
    }

    /// Set the operator API token from its 64-char hex form, storing
    /// only its hash. Fails on any malformed token.
    pub fn with_operator_token_hex(mut self, token_hex: &str) -> Result<Self, SwapError> {
        self.operator_token_hash = Some(maker_operator_token_hash(token_hex)?);
        Ok(self)
    }

    /// Deterministically derive Maker's local Ed25519 Monero private spend-key share `s_maker`
    /// (32-byte little-endian scalar mod `ED_L`) from `internal_sk` under domain separation
    /// `Mastercoin:MakerXmrSpendShare:v1`.
    pub fn xmr_spend_share_le(&self) -> [u8; 32] {
        const TAG: &[u8] = b"Mastercoin:MakerXmrSpendShare:v1";
        let mut sk_be = self.internal_sk.to_be_bytes();
        let mut preimage = [0u8; 64];
        preimage[..32].copy_from_slice(TAG);
        preimage[32..].copy_from_slice(&sk_be);
        let mut digest = sha256(&preimage);
        zeroize_bytes(&mut sk_be);
        zeroize_bytes(&mut preimage);
        let mut s_ed = ed_reduce_mod_l(U256::from_be_bytes(&digest));
        zeroize_bytes(&mut digest);
        if s_ed.is_zero() {
            s_ed = U256([1, 0, 0, 0]);
        }
        s_ed.to_le_bytes()
    }

    /// Maker's compressed 32-byte Ed25519 Monero spend-key share public point `S_maker = s_maker * G_ed`.
    ///
    /// This is the maker's long-lived *quote identity* point only. It must
    /// never be used as the spend-share point of an actual Monero lock:
    /// every lock uses the fresh per-swap share from
    /// [`Self::xmr_spend_share_le_for_swap`] (CP-10a).
    pub fn xmr_spend_pk(&self) -> [u8; 32] {
        let mut share_le = self.xmr_spend_share_le();
        let pk = monero_public_from_secret_le(&share_le);
        zeroize_bytes(&mut share_le);
        pk
    }

    /// Per-swap Monero spend share `s_maker[swap_id]` (CP-10a, audit #481 F2/F3 line).
    ///
    /// The legacy [`Self::xmr_spend_share_le`] derivation is a pure function
    /// of `internal_sk`, so one daemon reused the same `s_maker` in every
    /// swap. Once any one refund publishes that share (dual-key refund
    /// reveal), the counterparty could combine it with a fresh adaptor
    /// secret of its own in a later swap and sweep that swap's 2-of-2 XMR
    /// lock before the Bitcoin leg settles. Binding the share to `swap_id`
    /// under a separate domain tag makes a revealed share useful only for
    /// the swap that revealed it.
    pub fn xmr_spend_share_le_for_swap(&self, swap_id: &[u8; 32]) -> [u8; 32] {
        const TAG: &[u8] = b"Mastercoin:MakerXmrSpendShare:v2:per-swap";
        let mut sk_be = self.internal_sk.to_be_bytes();
        let mut preimage = Vec::with_capacity(TAG.len() + 64);
        preimage.extend_from_slice(TAG);
        preimage.extend_from_slice(&sk_be);
        preimage.extend_from_slice(swap_id);
        let mut digest = sha256(&preimage);
        zeroize_bytes(&mut sk_be);
        zeroize_bytes(&mut preimage);
        // 742-F2: mask to the 192-bit cross-curve range so the maker can
        // DLEQ-prove `S_maker_secp == s_maker * G_secp` for exactly the
        // Ed25519 share inside the 2-of-2 lock, and the taker can verify
        // that binding before funding XMR or pre-signing the refund.
        digest[..8].fill(0);
        let mut s_ed = ed_reduce_mod_l(U256::from_be_bytes(&digest));
        zeroize_bytes(&mut digest);
        if s_ed.is_zero() {
            s_ed = U256([1, 0, 0, 0]);
        }
        s_ed.to_le_bytes()
    }

    /// Per-swap spend-share public point for `swap_id`; see
    /// [`Self::xmr_spend_share_le_for_swap`].
    pub fn xmr_spend_pk_for_swap(&self, swap_id: &[u8; 32]) -> [u8; 32] {
        let mut share_le = self.xmr_spend_share_le_for_swap(swap_id);
        let pk = monero_public_from_secret_le(&share_le);
        zeroize_bytes(&mut share_le);
        pk
    }

    /// Per-swap Monero lock view secret for `swap_id`, derived from this
    /// daemon's master view secret (712-F4). Returns `None` when no master
    /// secret is configured on the config itself. The master secret never
    /// leaves the daemon; only this per-swap value is conveyed, and it
    /// opens only this swap's lock view key.
    pub fn xmr_lock_view_sk_le_for_swap(&self, swap_id: &[u8; 32]) -> Option<[u8; 32]> {
        self.xmr_lock_view_sk_le
            .map(|master| derive_per_swap_view_secret_le(&master, swap_id))
    }
}

/// Derive a per-swap Monero lock view secret from the daemon master view
/// secret under domain separation (712-F4), mirroring the per-swap
/// spend-share derivation of CP-10a.
pub fn derive_per_swap_view_secret_le(master_sk_le: &[u8; 32], swap_id: &[u8; 32]) -> [u8; 32] {
    const TAG: &[u8] = b"Mastercoin:LockViewKey:v2:per-swap";
    let mut preimage = Vec::with_capacity(TAG.len() + 64);
    preimage.extend_from_slice(TAG);
    preimage.extend_from_slice(master_sk_le);
    preimage.extend_from_slice(swap_id);
    let mut digest = sha256(&preimage);
    zeroize_bytes(&mut preimage);
    let mut v_ed = ed_reduce_mod_l(U256::from_be_bytes(&digest));
    zeroize_bytes(&mut digest);
    if v_ed.is_zero() {
        v_ed = U256([1, 0, 0, 0]);
    }
    v_ed.to_le_bytes()
}

/// Mastercoin-side asset class offered by a [`MakerSwapServer`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SwapAssetMode {
    /// Raw L1 Bitcoin Taproot (`BitcoinTaprootLeg` <-> `MoneroAdapterLeg`).
    L1Btc,
    /// Any L1 Mastercoin / Omni property (`OmniPropertyLeg` <-> `MoneroAdapterLeg`),
    /// e.g. `1` = MSC/OMNI, `31` = USDT, or any user-issued Smart Property.
    L1Omni {
        property_id: u32,
        property_amount: u64,
    },
    /// Any confidential asset inside `ShieldedPoolServer` (`ShieldedPoolLeg` <-> `MoneroAdapterLeg`),
    /// including **Shielded Bitcoin** (`asset_id = 0`), **Shielded MSC** (`1`), **Shielded USDT** (`31`),
    /// and any **Shielded Smart Property** (`#N`).
    ShieldedPool {
        pool_addr: String,
        asset_id: u32,
        shielded_amount: u64,
        refund_epoch_delta: u32,
    },
}

impl Default for SwapAssetMode {
    fn default() -> Self {
        SwapAssetMode::L1Btc
    }
}

/// Public quote returned by `GET /swap/quote`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakerQuote {
    pub asset_mode: SwapAssetMode,
    pub maker_internal_xonly: [u8; 32],
    pub maker_refund_xonly: [u8; 32],
    pub maker_xmr_spend_pk: [u8; 32],
    pub maker_xmr_view_pk: [u8; 32],
    pub btc_network: TaprootNetwork,
    pub xmr_network: MoneroNetwork,
    pub btc_amount_sats: u64,
    pub xmr_amount_piconero: u64,
    pub csv_refund_blocks: u32,
    pub context: String,
}

/// Response returned by `POST /swap/propose`.
///
/// `xmr_lock_view_sk_le` is this swap's per-swap Monero lock view secret
/// (712-F4), conveyed to the proposing taker before any XMR funding so it
/// can import the 2-of-2 lock wallet and sweep its refund without maker
/// cooperation after an abort. It opens `xmr_lock_view_pk` only — never
/// the daemon's master view key or any other swap's lock. It is redacted
/// from `Debug` and zeroized on drop; never log it.
#[derive(Clone, PartialEq, Eq)]
pub struct SwapProposalResponse {
    pub swap_id: [u8; 32],
    /// Maker CSPRNG nonce binding `swap_id` to the taker's proposal
    /// commitment (742-F3); verifiable via
    /// [`compute_swap_id_with_maker_nonce`].
    pub maker_nonce: [u8; 32],
    pub btc_p2tr_address: String,
    pub btc_output_xonly: [u8; 32],
    /// Per-swap maker Monero spend-share point `S_maker[swap_id]` used for
    /// this swap's 2-of-2 lock (CP-10a). The taker re-derives the lock
    /// address from this point, never from the static quote identity point,
    /// and refuses a proposal whose point equals that static point.
    pub maker_xmr_spend_pk: [u8; 32],
    /// Secp256k1 point of the same per-swap maker spend share
    /// (`S_maker_secp = s_maker * G_secp`, 742-F2). This is the adaptor
    /// point the taker's refund pre-signature must be encrypted under;
    /// conveying it (with `maker_share_dleq`) lets a taker that does not
    /// know the maker's secret config build and verify that pre-signature.
    pub maker_share_secp: [u8; 33],
    /// Cross-curve DLEQ proof binding `maker_share_secp` to
    /// `maker_xmr_spend_pk` under [`maker_share_dleq_context`] (742-F2).
    pub maker_share_dleq: CrossCurveDLEQProof,
    pub xmr_lock_address: String,
    /// Per-swap lock view public key this swap's lock address was built
    /// with; `xmr_lock_view_sk_le` opens exactly this key.
    pub xmr_lock_view_pk: [u8; 32],
    pub xmr_lock_view_sk_le: [u8; 32],
    pub presig: Bip340AdaptorPreSig,
    /// Per-swap participant API token (64 hex chars) issued with this
    /// proposal. Required as `Authorization: Bearer <token>` on every
    /// later per-swap call for `swap_id` (and exclusively on
    /// `POST /swap/claim_presig`). Redacted from `Debug`, zeroized on
    /// drop; never log it.
    pub participant_token: String,
}

impl fmt::Debug for SwapProposalResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwapProposalResponse")
            .field("swap_id", &self.swap_id)
            .field("maker_nonce", &self.maker_nonce)
            .field("btc_p2tr_address", &self.btc_p2tr_address)
            .field("btc_output_xonly", &self.btc_output_xonly)
            .field("maker_xmr_spend_pk", &self.maker_xmr_spend_pk)
            .field("maker_share_secp", &self.maker_share_secp)
            .field("xmr_lock_address", &self.xmr_lock_address)
            .field("xmr_lock_view_pk", &self.xmr_lock_view_pk)
            .field("xmr_lock_view_sk_le", &"[redacted]")
            .field("presig", &self.presig)
            .field("participant_token", &"[redacted]")
            .finish()
    }
}

impl Drop for SwapProposalResponse {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.xmr_lock_view_sk_le);
        // SAFETY: scrubbing ASCII hex token bytes before dropping the String.
        unsafe {
            zeroize_bytes(self.participant_token.as_bytes_mut());
        }
    }
}

/// Taker-side verification of the maker spend-share conveyance (742-F2):
/// the conveyed `S_maker_secp` must DLEQ-bind to the conveyed Ed25519
/// share point inside the 2-of-2 lock, under the quote context. Returns
/// the verified secp point the taker encrypts its refund pre-signature
/// under. A proposal without a valid binding is refused here, before any
/// XMR funding or refund pre-signing.
pub fn verify_maker_share_conveyance(
    proposal: &SwapProposalResponse,
    context: &[u8],
) -> Result<AffinePoint, SwapError> {
    let ctx = maker_share_dleq_context(context);
    if !verify_cross_curve_dleq(
        &proposal.maker_share_secp,
        &proposal.maker_xmr_spend_pk,
        &proposal.maker_share_dleq,
        &ctx,
    ) {
        return Err(SwapError::InvalidProof(
            "maker spend-share DLEQ proof does not bind S_maker_secp to maker_xmr_spend_pk"
                .to_string(),
        ));
    }
    parse_secp_compressed(&proposal.maker_share_secp).ok_or_else(|| {
        SwapError::InvalidProof("conveyed maker_share_secp is not a valid secp256k1 point".to_string())
    })
}

/// Step-1 response returned by `POST /swap/propose_shielded` after Maker verifies Taker's
/// 128-round cross-curve DLEQ proof and derives the 2-of-2 Monero lock address `S_maker + T_ed`
/// (before Maker locks any shielded pool notes, preventing unauthenticated liquidity DoS and
/// premature `AdaptorBalancePreSig` exposure).
#[derive(Clone, PartialEq, Eq)]
pub struct ShieldedSwapProposalResponse {
    pub proposal_id: [u8; 32],
    pub shielded_pool_addr: String,
    pub shielded_asset_id: u32,
    pub shielded_amount: u64,
    /// Per-swap maker Monero spend-share point (see [`SwapProposalResponse`]).
    pub maker_xmr_spend_pk: [u8; 32],
    pub xmr_lock_address: String,
    /// Per-swap lock view public key (see [`SwapProposalResponse`]).
    pub xmr_lock_view_pk: [u8; 32],
    /// Per-swap Monero lock view secret (see [`SwapProposalResponse`]); redacted
    /// from `Debug`, zeroized on drop, never log it.
    pub xmr_lock_view_sk_le: [u8; 32],
    /// Per-swap participant API token for `proposal_id` (see
    /// [`SwapProposalResponse::participant_token`]).
    pub participant_token: String,
}

impl fmt::Debug for ShieldedSwapProposalResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShieldedSwapProposalResponse")
            .field("proposal_id", &self.proposal_id)
            .field("shielded_pool_addr", &self.shielded_pool_addr)
            .field("shielded_asset_id", &self.shielded_asset_id)
            .field("shielded_amount", &self.shielded_amount)
            .field("maker_xmr_spend_pk", &self.maker_xmr_spend_pk)
            .field("xmr_lock_address", &self.xmr_lock_address)
            .field("xmr_lock_view_pk", &self.xmr_lock_view_pk)
            .field("xmr_lock_view_sk_le", &"[redacted]")
            .field("participant_token", &"[redacted]")
            .finish()
    }
}

impl Drop for ShieldedSwapProposalResponse {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.xmr_lock_view_sk_le);
        // SAFETY: scrubbing ASCII hex token bytes before dropping the String.
        unsafe {
            zeroize_bytes(self.participant_token.as_bytes_mut());
        }
    }
}

/// Step-2 response returned by `POST /swap/lock_shielded` once Maker has verified Taker's
/// confirmed Monero funding at `xmr_lock_address` via `monero-wallet-rpc` and locked the
/// dual-branch [`mastercoin_shielded::swap_lock::ShieldedAdaptorLockM2`] on `ShieldedPoolServer`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShieldedSwapLockResponse {
    pub proposal_id: [u8; 32],
    pub shielded_swap_id: [u8; 32],
    pub expected_pool_id: [u8; 32],
    pub refund_epoch: u32,
}

/// Settlement confirmation returned by `POST /swap/settle` or `POST /swap/settle_shielded`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SwapSettlementResponse {
    pub swap_id: [u8; 32],
    pub status: String,
    pub cross_curve_secret_verified: bool,
}

/// Optional Stage E live on-chain backend for [`MakerSwapServer`]:
/// crash-safe atomic journal persistence, live `bitcoind`/`omnicored` RPC,
/// and live `monero-wallet-rpc` automatic lock verification & sweeping.
#[derive(Clone)]
pub struct MakerLiveBackend {
    pub journal: Option<SwapJournal>,
    pub btc_rpc: Option<BitcoinRpcClient>,
    pub xmr_rpc: Option<MoneroWalletRpcClient>,
    pub refund_sk: Option<Scalar>,
    pub xmr_view_sk_le: Option<[u8; 32]>,
    pub xmr_claim_dest_address: Option<String>,
    pub btc_min_confs: u64,
    pub xmr_min_confs: u64,
    pub btc_fee_sats: u64,
}

impl Drop for MakerLiveBackend {
    fn drop(&mut self) {
        if let Some(sk) = self.refund_sk.as_mut() {
            sk.zeroize();
        }
        if let Some(vk) = self.xmr_view_sk_le.as_mut() {
            zeroize_bytes(vk);
        }
    }
}

/// Minimum age (`2 hours`) before an unfunded/unlocked `Proposed` record becomes eligible
/// for capacity eviction, ensuring proposals whose Taker XMR funding is currently confirming
/// on-chain (~20 minutes for 10 Monero blocks) can never be evicted by proposal spam.
const PROPOSAL_UNFUNDED_TTL: Duration = Duration::from_secs(7_200);

#[derive(Clone)]
struct MakerSwapRecord {
    created_seq: u64,
    created_at: Instant,
    t_secp: [u8; 33],
    t_ed: [u8; 32],
    claim_sighash: [u8; 32],
    btc_p2tr_address: String,
    btc_output_xonly: [u8; 32],
    xmr_lock_spend_pk: [u8; 32],
    /// Per-swap maker spend-share point `S_maker[swap_id]` (CP-10a).
    maker_xmr_spend_pk: [u8; 32],
    /// Per-swap maker spend share secret for this record only; zeroized on drop.
    maker_xmr_spend_share_le: [u8; 32],
    xmr_lock_address: String,
    /// Per-swap lock view public key the lock address was built with (712-F4).
    xmr_lock_view_pk: [u8; 32],
    /// Taproot internal x-only key of this swap's descriptor. On the
    /// `/swap/propose` path this is always the aggregate
    /// `lift_x(P_maker) + T_secp`, never the maker's solo key (712-F2).
    btc_internal_xonly: [u8; 32],
    /// Claim uses the aggregated internal key (712-F2); always `true` for
    /// records created by `/swap/propose`, `false` only for shielded
    /// proposals, which have no Taproot leg.
    agg_internal_claim: bool,
    presig: Bip340AdaptorPreSig,
    /// Taker refund x-only key bound into the dual-key refund leaf at
    /// `/swap/propose` (737-F2); `None` only for shielded proposals, which
    /// have no Taproot leg.
    taker_refund_xonly: Option<[u8; 32]>,
    /// Taker refund adaptor pre-signature registered via
    /// `/swap/refund_presig`; XMR funding is refused until present (712-F2).
    refund_presig: Option<Bip340AdaptorPreSig>,
    /// `(btc_funding_txid, btc_funding_vout)` the registered
    /// `refund_presig` was cryptographically verified against.
    /// `POST /swap/fund_btc` refuses to broadcast unless this
    /// equals the staged outpoint, so a presig can never arm a
    /// funding transaction it does not commit to.
    refund_presig_btc_outpoint: Option<(String, u32)>,
    taker_msc1_address: Option<String>,
    shielded_lock_in_progress: bool,
    shielded_swap_id: Option<[u8; 32]>,
    shielded_expected_pool_id: Option<[u8; 32]>,
    shielded_refund_epoch: Option<u32>,
    /// SHA-256 of this swap's participant bearer token, issued at
    /// propose. `POST /swap/claim_presig` requires the token, so only
    /// the swap participant can pin the BTC claim destination.
    participant_token_hash: Option<[u8; 32]>,
    /// Last phase durably journaled for this record (or the phase
    /// it would journal as, when no journal is configured). Every
    /// phase change validates against [`swap_phase_transition`]
    /// from this value and updates it only after the journal write
    /// succeeds, so in-memory and on-disk phases never diverge.
    journal_phase: SwapPhase,
    claimed: bool,
    extracted_ed_verified: bool,
    btc_fund_in_progress: bool,
    live_claim_presig_issued: bool,
    btc_claim_dest_spk: Option<Vec<u8>>,
    btc_claim_fee_sats: Option<u64>,
    staged_btc_funding_raw_hex: Option<String>,
    btc_funding_broadcast: bool,
    btc_funding_txid: Option<String>,
    btc_funding_vout: Option<u32>,
    btc_funding_height: Option<u64>,
    btc_claim_txid: Option<String>,
    xmr_lock_txid: Option<String>,
    xmr_restore_height: Option<u64>,
    xmr_sweep_txid: Option<String>,
    adaptor_secret_be: Option<[u8; 32]>,
}

impl Drop for MakerSwapRecord {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.maker_xmr_spend_share_le);
        if let Some(sec) = self.adaptor_secret_be.as_mut() {
            zeroize_bytes(sec);
        }
    }
}

/// Shared state for a running `MakerSwapServer`.
pub struct MakerSwapState {
    pub config: MakerConfig,
    pub asset_mode: SwapAssetMode,
    pub live: Option<MakerLiveBackend>,
    pub maker_shielded_wallet: Option<Arc<Mutex<ShieldedWallet>>>,
    shielded_socks5_proxy: Option<String>,
    /// Serializes multi-step `monero-wallet-rpc` active-wallet sessions (`generate_from_keys` +
    /// `get_transfers` / `sweep_all`) across concurrent HTTP worker threads because a
    /// `monero-wallet-rpc` daemon has only one globally open active wallet at a time.
    xmr_rpc_mutex: Arc<Mutex<()>>,
    next_seq: u64,
    records: HashMap<[u8; 32], MakerSwapRecord>,
    /// Every per-swap maker spend-share point this daemon has ever bound to
    /// a lock, mapped to its swap. Entries are never removed (not even by
    /// record eviction): a point that served one swap must never serve
    /// another, because one refund reveal publishes its share (CP-10a).
    /// Growth is one small entry per proposed swap, hard-capped at
    /// [`MAX_USED_MAKER_SPEND_PKS`] with fail-closed refusal (742-F3).
    used_maker_xmr_spend_pks: HashMap<[u8; 32], [u8; 32]>,
    /// Taker proposal commitments (`compute_swap_id(t_secp, t_ed, sighash)`)
    /// ever accepted by this daemon (742-F3). Single-use within a lifetime
    /// and, when a journal is present, across restarts (reloaded from
    /// journaled `(t_secp, t_ed, claim_sighash)` triples). Bounded by the
    /// same cap as `used_maker_xmr_spend_pks`.
    used_proposal_commitments: HashSet<[u8; 32]>,
    /// Every BTC funding outpoint ever bound to a swap by this
    /// daemon, mapped to its swap. Entries are never removed (not
    /// even by record eviction): one outpoint funds exactly one
    /// swap, because two proposals can derive the same lock script
    /// and binding one UTXO to two swaps with different maker spend
    /// shares can burn the first swap's XMR on the second's refund.
    /// Reloaded from the journal at startup like the registries
    /// above, so the guarantee survives restarts.
    used_btc_funding_outpoints: UsedBtcFundingOutpoints,
    /// Participant token hashes restored from the journal at startup,
    /// keyed by swap id. In-memory records carry their own hash; this
    /// map restores hashes for swaps journaled by a previous process
    /// so authorization data survives restarts alongside the records
    /// that recovery tooling rebuilds from the same journal.
    restored_participant_token_hashes: HashMap<[u8; 32], [u8; 32]>,
}

impl MakerSwapState {
    pub fn new(config: MakerConfig) -> Self {
        Self {
            config,
            asset_mode: SwapAssetMode::L1Btc,
            live: None,
            maker_shielded_wallet: None,
            shielded_socks5_proxy: None,
            xmr_rpc_mutex: Arc::new(Mutex::new(())),
            next_seq: 1,
            records: HashMap::new(),
            used_maker_xmr_spend_pks: HashMap::new(),
            used_proposal_commitments: HashSet::new(),
            used_btc_funding_outpoints: HashMap::new(),
            restored_participant_token_hashes: HashMap::new(),
        }
    }

    pub fn new_with_live(config: MakerConfig, live: MakerLiveBackend) -> Self {
        let mut st = Self {
            config,
            asset_mode: SwapAssetMode::L1Btc,
            live: Some(live),
            maker_shielded_wallet: None,
            shielded_socks5_proxy: None,
            xmr_rpc_mutex: Arc::new(Mutex::new(())),
            next_seq: 1,
            records: HashMap::new(),
            used_maker_xmr_spend_pks: HashMap::new(),
            used_proposal_commitments: HashSet::new(),
            used_btc_funding_outpoints: HashMap::new(),
            restored_participant_token_hashes: HashMap::new(),
        };
        // 712-F5: the used-spend-share registry must survive restarts. The
        // journal is the durable boundary: every proposal is journaled
        // (with its per-swap maker spend-share point) before its lock
        // address is handed out, so reloading the registry from the
        // journal at startup restores every binding a previous process
        // ever made.
        st.reload_used_spend_shares_from_journal();
        st
    }

    /// Rebuild `used_maker_xmr_spend_pks` from every journaled swap record
    /// (712-F5). Records written before the point was journaled fall back
    /// to the deterministic per-swap derivation, which is a pure function
    /// of `(internal_sk, swap_id)`. Returns the number of bindings loaded.
    pub fn reload_used_spend_shares_from_journal(&mut self) -> usize {
        let Some(journal) = self.live.as_ref().and_then(|l| l.journal.as_ref()) else {
            return 0;
        };
        let Ok(records) = journal.list() else {
            return 0;
        };
        let mut loaded = 0usize;
        for rec in records {
            if rec.role != SwapRole::Maker {
                continue;
            }
            let spend_pk = rec
                .maker_xmr_spend_pk
                .unwrap_or_else(|| self.config.xmr_spend_pk_for_swap(&rec.swap_id));
            self.used_maker_xmr_spend_pks
                .entry(spend_pk)
                .or_insert(rec.swap_id);
            // 742-F3: persist the single-use proposal commitment with the
            // journal too, recomputed from the journaled triple. Reload
            // never drops an entry to fit the cap (dropping would allow
            // reuse); an over-cap registry simply refuses new proposals.
            self.used_proposal_commitments
                .insert(compute_swap_id(&rec.t_secp, &rec.t_ed, &rec.claim_sighash));
            // BTC funding outpoints are single-use across restarts
            // too: `st.records` starts empty, so without this reload
            // a post-restart proposal deriving the same lock script
            // could bind a previous swap's still-unspent funding
            // UTXO to a new swap. Never drop an entry to fit a cap;
            // first journaled claim wins on (corrupt) duplicates.
            if let Some(txid) = &rec.btc_funding_txid {
                self.used_btc_funding_outpoints
                    .entry((txid.to_ascii_lowercase(), rec.btc_funding_vout))
                    .or_insert(rec.swap_id);
            }
            // Restore the participant token hash issued for this swap.
            // Old journals have none (`None`): such swaps simply have no
            // participant credential and only the operator token passes.
            if let Some(hash) = rec.participant_token_hash {
                self.restored_participant_token_hashes
                    .insert(rec.swap_id, hash);
                if let Some(sh) = &rec.shielded_swap {
                    self.restored_participant_token_hashes
                        .insert(sh.shielded_swap_id, hash);
                }
            }
            loaded += 1;
        }
        loaded
    }

    /// Participant token hash for `swap_id`, resolving the shielded
    /// swap-id alias the same way the handlers do (a record may be
    /// addressed by its proposal key or by its `shielded_swap_id`).
    /// Falls back to hashes restored from the journal.
    fn participant_token_hash_for(&self, swap_id: &[u8; 32]) -> Option<[u8; 32]> {
        // Mirror the handlers' resolution: direct record key first,
        // shielded swap-id alias only when no direct record exists.
        let rec_hash = match self.records.get(swap_id) {
            Some(rec) => Some(rec.participant_token_hash),
            None => self
                .records
                .values()
                .find(|r| r.shielded_swap_id == Some(*swap_id))
                .map(|rec| rec.participant_token_hash),
        };
        match rec_hash {
            Some(hash) => hash.or_else(|| {
                self.restored_participant_token_hashes.get(swap_id).copied()
            }),
            None => self.restored_participant_token_hashes.get(swap_id).copied(),
        }
    }

    /// Number of participant token hashes restored from the journal at
    /// startup; exposed for tests verifying journal restore.
    pub fn restored_participant_token_hash_count(&self) -> usize {
        self.restored_participant_token_hashes.len()
    }

    /// Claim `maker_xmr_spend_pk` for `swap_id`, refusing any reuse
    /// (CP-10a + 712-F5). Returns `false` when the point is already bound
    /// to **any** swap, including this one: re-proposal of an already-used
    /// `swap_id` is refused outright, because after a restart (or an
    /// eviction) an identical re-proposal would otherwise rebind the
    /// maker to a spend share an earlier refund already published. The
    /// caller must abort the proposal without handing out a lock address.
    fn claim_maker_xmr_spend_pk(
        &mut self,
        swap_id: &[u8; 32],
        maker_xmr_spend_pk: &[u8; 32],
    ) -> bool {
        if self.used_maker_xmr_spend_pks.contains_key(maker_xmr_spend_pk)
            || self
                .used_maker_xmr_spend_pks
                .values()
                .any(|used_swap| used_swap == swap_id)
        {
            return false;
        }
        // 742-F3: hard cap, fail closed. Unauthenticated propose floods
        // must never grow this registry (or maker RAM) without bound.
        if self.used_maker_xmr_spend_pks.len() >= MAX_USED_MAKER_SPEND_PKS {
            return false;
        }
        self.used_maker_xmr_spend_pks
            .insert(*maker_xmr_spend_pk, *swap_id);
        true
    }

    /// Number of ever-used maker spend-share points currently registered
    /// (742-F3); never exceeds [`MAX_USED_MAKER_SPEND_PKS`] for entries
    /// claimed through `claim_maker_xmr_spend_pk`.
    pub fn used_maker_spend_pk_count(&self) -> usize {
        self.used_maker_xmr_spend_pks.len()
    }

    /// Whether the ever-used registries have reached their hard cap
    /// (742-F3), in which case new proposals must fail closed.
    pub fn used_spend_pk_registry_full(&self) -> bool {
        self.used_maker_xmr_spend_pks.len() >= MAX_USED_MAKER_SPEND_PKS
            || self.used_proposal_commitments.len() >= MAX_USED_MAKER_SPEND_PKS
    }

    pub fn with_asset_mode(mut self, mode: SwapAssetMode) -> Self {
        self.asset_mode = mode;
        self
    }

    pub fn with_shielded_wallet(mut self, wallet: Arc<Mutex<ShieldedWallet>>) -> Self {
        self.shielded_socks5_proxy = wallet
            .lock()
            .ok()
            .and_then(|g| g.socks5_proxy.clone());
        self.maker_shielded_wallet = Some(wallet);
        self
    }

    pub fn active_swap_count(&self) -> usize {
        self.records.len()
    }

    pub fn is_claimed(&self, swap_id: &[u8; 32]) -> bool {
        self.records
            .get(swap_id)
            .map(|r| r.claimed && r.extracted_ed_verified)
            .unwrap_or(false)
    }

    fn alloc_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        s
    }

    /// Reclaim one completed (`claimed`) record immediately, or one expired (`>= PROPOSAL_UNFUNDED_TTL`)
    /// unfunded/unlocked `Proposed` record when `self.records.len() >= MAX_ACTIVE_SWAPS`, never
    /// evicting fresh confirming proposals, active `shielded_lock_in_progress` calls, or funded swaps.
    fn ensure_capacity(&mut self) -> bool {
        if self.records.len() < MAX_ACTIVE_SWAPS {
            return true;
        }
        if let Some(done_id) = self
            .records
            .iter()
            .filter(|(_, r)| r.claimed)
            .min_by_key(|(_, r)| r.created_seq)
            .map(|(k, _)| *k)
        {
            self.records.remove(&done_id);
            return true;
        }
        if let Some(expired_unfunded_id) = self
            .records
            .iter()
            .filter(|(_, r)| {
                !r.claimed
                    && !r.shielded_lock_in_progress
                    && !r.btc_fund_in_progress
                    && r.shielded_swap_id.is_none()
                    && r.btc_funding_txid.is_none()
                    && r.xmr_lock_txid.is_none()
                    && r.created_at.elapsed() >= PROPOSAL_UNFUNDED_TTL
            })
            .min_by_key(|(_, r)| r.created_seq)
            .map(|(k, _)| *k)
        {
            self.records.remove(&expired_unfunded_id);
            return true;
        }
        false
    }

    /// Daemon master Monero view secret, verified against the configured
    /// master view public key. This is a derivation seed only (712-F4): it
    /// is never conveyed to a caller and never used as a lock view key
    /// directly. Fails closed when no configured secret (config or live
    /// backend) matches `xmr_view_pk`, so a lock address the taker could
    /// never scan or refund-sweep is never handed out.
    fn lock_view_master_le(&self) -> Option<[u8; 32]> {
        let secret = self.config.xmr_lock_view_sk_le.or_else(|| {
            self.live
                .as_ref()
                .and_then(|live| live.xmr_view_sk_le)
        })?;
        if monero_public_from_secret_le(&secret) != self.config.xmr_view_pk {
            return None;
        }
        Some(secret)
    }

    /// Per-swap lock view `(secret, public)` pair for `swap_id` (712-F4):
    /// the secret is derived from the daemon master secret and opens only
    /// this swap's lock view key. `None` when no valid master secret is
    /// configured (propose then fails closed).
    fn per_swap_view_keys(&self, swap_id: &[u8; 32]) -> Option<([u8; 32], [u8; 32])> {
        let mut master = self.lock_view_master_le()?;
        let sk_le = derive_per_swap_view_secret_le(&master, swap_id);
        zeroize_bytes(&mut master);
        let pk = monero_public_from_secret_le(&sk_le);
        Some((sk_le, pk))
    }

    /// Persist `rec` at `phase`, keeping recovery secrets. Thin
    /// wrapper over [`Self::persist_record_with_scrub`] for the
    /// common case (and for proposal creation, where the record is
    /// journaled before it enters the record map).
    fn persist_record(
        &self,
        swap_id: &[u8; 32],
        rec: &MakerSwapRecord,
        phase: SwapPhase,
    ) -> Result<(), SwapError> {
        self.persist_record_with_scrub(swap_id, rec, phase, PersistScrub::Keep)
    }

    /// Persist `rec` at `phase` through the one central transition
    /// table: the move from `rec.journal_phase` to `phase` is
    /// validated before anything is written, whether or not a
    /// journal is configured, so a downgrade is impossible on every
    /// route. Recovery secrets are wiped from the journaled record
    /// only when `scrub` carries the matching settlement proof
    /// (a confirmed on-chain spend, shielded-pool settlement, or
    /// a completed sweep of a swap that never had live BTC
    /// funding); a terminal phase alone never wipes them.
    fn persist_record_with_scrub(
        &self,
        swap_id: &[u8; 32],
        rec: &MakerSwapRecord,
        phase: SwapPhase,
        scrub: PersistScrub<'_>,
    ) -> Result<(), SwapError> {
        swap_phase_transition(rec.journal_phase, phase)?;
        let Some(live) = &self.live else {
            return Ok(());
        };
        let Some(journal) = &live.journal else {
            return Ok(());
        };
        let wipe_secrets = match scrub {
            PersistScrub::ConfirmedSpend(proof) => {
                proof.confirmations() >= proof.floor() && proof.floor() >= 1
            }
            PersistScrub::ShieldedSettlement => true,
            PersistScrub::SweptWithoutLiveFunding => true,
            PersistScrub::Keep => false,
        };
        let secrets = if wipe_secrets {
            SwapJournalSecrets::default()
        } else {
            SwapJournalSecrets {
                adaptor_secret_be: rec.adaptor_secret_be,
                btc_internal_sk_be: Some(self.config.internal_sk.to_be_bytes()),
                btc_refund_sk_be: live.refund_sk.map(|s| s.to_be_bytes()),
                // Per-swap view secret (712-F4): journal the secret bound to
                // this record's lock, never the daemon master secret.
                xmr_view_sk_le: self.per_swap_view_keys(swap_id).map(|(sk, _)| sk),
                // Per-swap share (CP-10a): journal the share bound to this
                // record, never the daemon-wide static share.
                xmr_spend_share_le: Some(rec.maker_xmr_spend_share_le),
            }
        };
        let omni_property = match self.asset_mode {
            SwapAssetMode::L1Omni {
                property_id,
                property_amount,
            } => Some(OmniJournalMeta {
                property_id,
                property_amount,
            }),
            _ => None,
        };
        let shielded_swap = match (
            &self.asset_mode,
            rec.shielded_swap_id,
            rec.shielded_expected_pool_id,
            rec.shielded_refund_epoch,
            rec.taker_msc1_address.as_ref(),
        ) {
            (
                SwapAssetMode::ShieldedPool {
                    pool_addr,
                    asset_id,
                    shielded_amount,
                    ..
                },
                Some(sh_id),
                Some(exp_pool_id),
                Some(ref_ep),
                Some(taker_addr),
            ) => Some(ShieldedJournalMeta {
                pool_addr: pool_addr.clone(),
                expected_pool_id: exp_pool_id,
                shielded_swap_id: sh_id,
                asset_id: *asset_id,
                shielded_amount: *shielded_amount,
                refund_epoch: ref_ep,
                taker_msc1_address: taker_addr.clone(),
            }),
            _ => None,
        };
        let jr = SwapJournalRecord {
            version: crate::journal::JOURNAL_SCHEMA_VERSION,
            role: SwapRole::Maker,
            swap_id: *swap_id,
            phase,
            btc_network: self.config.btc_network,
            xmr_network: self.config.xmr_network,
            btc_amount_sats: self.config.btc_amount_sats,
            xmr_amount_piconero: self.config.xmr_amount_piconero,
            csv_refund_blocks: self.config.csv_refund_blocks,
            btc_min_confs: live.btc_min_confs,
            xmr_min_confs: live.xmr_min_confs,
            // Per-record keys (712-F2/F4): the aggregate internal key this
            // swap's descriptor was actually built from, and this swap's
            // own lock view public key — never daemon-wide identities.
            btc_internal_xonly: rec.btc_internal_xonly,
            btc_refund_xonly: self.config.refund_xonly,
            btc_p2tr_address: rec.btc_p2tr_address.clone(),
            btc_output_xonly: rec.btc_output_xonly,
            xmr_lock_spend_pk: rec.xmr_lock_spend_pk,
            xmr_lock_view_pk: rec.xmr_lock_view_pk,
            xmr_lock_address: rec.xmr_lock_address.clone(),
            t_secp: rec.t_secp,
            t_ed: rec.t_ed,
            claim_sighash: rec.claim_sighash,
            presig: Some(rec.presig.clone()),
            btc_funding_txid: rec.btc_funding_txid.clone(),
            btc_funding_raw_hex: rec.staged_btc_funding_raw_hex.clone(),
            btc_funding_vout: rec.btc_funding_vout,
            btc_funding_sats: Some(self.config.btc_amount_sats),
            btc_funding_height: rec.btc_funding_height,
            btc_fee_sats: live.btc_fee_sats,
            btc_claim_dest_spk: rec.btc_claim_dest_spk.clone(),
            btc_refund_dest_spk: Some(p2tr_spk_from_xonly(&self.config.refund_xonly)),
            btc_claim_txid: rec.btc_claim_txid.clone(),
            btc_refund_txid: None,
            xmr_lock_txid: rec.xmr_lock_txid.clone(),
            xmr_restore_height: rec.xmr_restore_height,
            xmr_claim_dest_address: live.xmr_claim_dest_address.clone(),
            xmr_sweep_txid: rec.xmr_sweep_txid.clone(),
            taker_refund_xonly: rec.taker_refund_xonly,
            refund_presig: rec.refund_presig.clone(),
            // Secp point of this record's per-swap spend share (737-F3):
            // journaled so crash-recovery refund completion can cross-check
            // the share secret it completes the refund presig with.
            maker_share_secp: maker_share_secp_point(&rec.maker_xmr_spend_share_le)
                .map(|pt| pt.to_compressed_bytes()),
            // Journaled so the used-spend-share registry can be rebuilt
            // from disk after a restart (712-F5).
            maker_xmr_spend_pk: Some(rec.maker_xmr_spend_pk),
            agg_internal_claim: rec.agg_internal_claim,
            xmr_refund_sweep_txid: None,
            xmr_refund_dest_address: None,
            omni_property,
            shielded_swap,
            participant_token_hash: rec.participant_token_hash,
            secrets,
        };
        journal.save(&jr).map(|_| ())
    }

    /// Transition the stored record for `swap_id` to `phase` and
    /// persist it, updating `journal_phase` only after the journal
    /// write succeeds. This is the daemon's single phase-changing
    /// entry point for records already in the map; handlers mutate
    /// record fields, then call this with their target phase.
    fn transition_and_persist(
        &mut self,
        swap_id: &[u8; 32],
        phase: SwapPhase,
        scrub: PersistScrub<'_>,
    ) -> Result<(), SwapError> {
        let snapshot = self.records.get(swap_id).cloned().ok_or_else(|| {
            SwapError::InvalidState("cannot persist unknown swap record".to_string())
        })?;
        self.persist_record_with_scrub(swap_id, &snapshot, phase, scrub)?;
        if let Some(rec) = self.records.get_mut(swap_id) {
            rec.journal_phase = phase;
        }
        Ok(())
    }
}

/// Whether a [`MakerSwapState::persist_record_with_scrub`] write
/// may wipe recovery secrets from the journaled record. `Keep` is
/// the default everywhere; wiping requires the settlement proof
/// named by the variant, never a bare terminal phase.
enum PersistScrub<'a> {
    Keep,
    /// A Bitcoin spend of the funding output was observed confirmed
    /// at the sweep confirmation floor in this request.
    ConfirmedSpend(&'a ConfirmedSpendProof),
    /// The shielded pool reported the claim settled and the
    /// extracted secret passed cross-curve verification.
    ShieldedSettlement,
    /// The Monero sweep completed for a swap that never had live
    /// BTC funding (`settle_requires_live_claim` was false), so
    /// no on-chain spend exists whose confirmation could still
    /// be needed to recover the BTC leg.
    SweptWithoutLiveFunding,
}

struct ConnGuard(Arc<AtomicUsize>);
impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Running Stage D Maker HTTP/1.1 swap coordination daemon.
pub struct MakerSwapServer {
    pub bind_addr: String,
    pub state: Arc<Mutex<MakerSwapState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MakerSwapServer {
    pub fn start(bind_addr: &str, config: MakerConfig) -> Result<Self, SwapError> {
        Self::start_inner(bind_addr, MakerSwapState::new(config))
    }

    pub fn start_with_live(
        bind_addr: &str,
        config: MakerConfig,
        live: MakerLiveBackend,
    ) -> Result<Self, SwapError> {
        Self::start_inner(bind_addr, MakerSwapState::new_with_live(config, live))
    }

    /// Start a Maker swap daemon offering any [`SwapAssetMode`] (`L1Btc`, `L1Omni`, or `ShieldedPool`).
    pub fn start_with_mode(
        bind_addr: &str,
        config: MakerConfig,
        asset_mode: SwapAssetMode,
        live: Option<MakerLiveBackend>,
        maker_shielded_wallet: Option<Arc<Mutex<ShieldedWallet>>>,
    ) -> Result<Self, SwapError> {
        let mut st = match live {
            Some(l) => MakerSwapState::new_with_live(config, l),
            None => MakerSwapState::new(config),
        };
        st.asset_mode = asset_mode;
        if let Some(w) = maker_shielded_wallet {
            st = st.with_shielded_wallet(w);
        }
        Self::start_inner(bind_addr, st)
    }

    /// Like [`Self::start_with_mode`], overriding `config.operator_token_hash`
    /// with the domain-separated hash of `operator_token` (64 non-zero hex
    /// chars). Invalid tokens fail closed before binding.
    #[allow(clippy::too_many_arguments)]
    pub fn start_with_mode_and_token(
        bind_addr: &str,
        mut config: MakerConfig,
        asset_mode: SwapAssetMode,
        live: Option<MakerLiveBackend>,
        maker_shielded_wallet: Option<Arc<Mutex<ShieldedWallet>>>,
        operator_token: Option<String>,
    ) -> Result<Self, SwapError> {
        if let Some(t) = operator_token {
            config.operator_token_hash = Some(maker_operator_token_hash(&t)?);
        }
        Self::start_with_mode(bind_addr, config, asset_mode, live, maker_shielded_wallet)
    }

    /// Start from a fully built [`MakerSwapState`].
    pub fn start_from_state(bind_addr: &str, state: MakerSwapState) -> Result<Self, SwapError> {
        Self::start_inner(bind_addr, state)
    }

    fn start_inner(bind_addr: &str, initial_state: MakerSwapState) -> Result<Self, SwapError> {
        // Standard startup always requires operator authentication, on
        // loopback and non-loopback binds alike. A missing or all-zero
        // operator token hash is a startup error, never a reason to run
        // unauthenticated, and is refused before any socket is bound.
        match initial_state.config.operator_token_hash {
            Some(hash) if hash != [0u8; 32] => {}
            _ => {
                return Err(SwapError::InvalidState(format!(
                    "maker operator authentication is not configured; refusing to start ({})",
                    if bind_addr_is_loopback(bind_addr) {
                        "standard startup requires an operator token"
                    } else {
                        "non-loopback bind without operator authentication"
                    }
                )));
            }
        }
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| SwapError::Rpc(format!("bind {bind_addr}: {e}")))?;
        let local = listener
            .local_addr()
            .map_err(|e| SwapError::Rpc(format!("local_addr: {e}")))?;
        // Re-check the bound address against operator_token_hash for
        // defense-in-depth (already verified above before binding).
        if !local.ip().is_loopback()
            && !matches!(initial_state.config.operator_token_hash, Some(h) if h != [0u8; 32])
        {
            return Err(SwapError::InvalidState(format!(
                "refusing non-loopback bind {bind_addr} (resolved {local}) without operator authentication"
            )));
        }
        let actual_addr = local.to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| SwapError::Rpc(format!("set_nonblocking: {e}")))?;

        let state = Arc::new(Mutex::new(initial_state));
        let bg_state = state.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let active_conns = Arc::new(AtomicUsize::new(0));

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_write_timeout(Some(REQUEST_DEADLINE));
                        if active_conns.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CONNS {
                            active_conns.fetch_sub(1, Ordering::AcqRel);
                            write_json(
                                &mut stream,
                                "503 Service Unavailable",
                                r#"{"error":"too many concurrent connections"}"#,
                            );
                            continue;
                        }
                        let st_clone = bg_state.clone();
                        let guard = ConnGuard(active_conns.clone());
                        thread::spawn(move || {
                            let _guard = guard;
                            handle_maker_http(&mut stream, &st_clone);
                        });
                    }
                    Err(ref e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            bind_addr: actual_addr,
            state,
            stop,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MakerSwapServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_json<W: Write>(stream: &mut W, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn write_error<W: Write>(stream: &mut W, status: &str, msg: &str) {
    write_json(stream, status, &format!(r#"{{"error":"{}"}}"#, json_escape(msg)));
}

/// Whether a bind address names only the loopback interface. Hostnames
/// other than `localhost` and unparseable hosts are treated as
/// non-loopback (fail closed).
fn bind_addr_is_loopback(bind_addr: &str) -> bool {
    if let Ok(sa) = bind_addr.parse::<std::net::SocketAddr>() {
        return sa.ip().is_loopback();
    }
    let host = bind_addr
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(bind_addr);
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

enum PresentedToken {
    None,
    Token([u8; 32]),
    Malformed,
}

/// Parse the single `Authorization: Bearer <64hex>` header from raw
/// header bytes. Duplicate headers (any casing), non-ASCII values, a
/// missing/wrong scheme, and any non-64-hex or all-zero token are
/// malformed and must be rejected, never partially honoured.
fn parse_authorization_token(header_bytes: &[u8]) -> PresentedToken {
    let mut found: Option<&[u8]> = None;
    for line in header_bytes.split(|b| *b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.len() >= 14 && line[..14].eq_ignore_ascii_case(b"authorization:") {
            if found.is_some() {
                return PresentedToken::Malformed;
            }
            found = Some(&line[14..]);
        }
    }
    let Some(mut val) = found else {
        return PresentedToken::None;
    };
    while matches!(val.first(), Some(b' ') | Some(b'\t')) {
        val = &val[1..];
    }
    while matches!(val.last(), Some(b' ') | Some(b'\t')) {
        val = &val[..val.len() - 1];
    }
    if val.is_empty() || !val.is_ascii() {
        return PresentedToken::Malformed;
    }
    let Ok(s) = core::str::from_utf8(val) else {
        return PresentedToken::Malformed;
    };
    if s.len() <= 7 || !s[..7].eq_ignore_ascii_case("bearer ") {
        return PresentedToken::Malformed;
    }
    match token_bytes_from_hex(&s[7..]) {
        Some(bytes) => PresentedToken::Token(bytes),
        None => PresentedToken::Malformed,
    }
}

fn json_key_count(body: &str, key: &str) -> usize {
    body.matches(&format!("\"{key}\"")).count()
}

/// Extract the swap identifier an authenticated route is bound to,
/// using exactly the JSON keys the handler itself reads. Duplicate
/// keys, conflicting alias keys, and malformed values are errors so
/// the authorization check and the handler can never disagree about
/// which swap is being acted on.
fn extract_bound_swap_id(body: &str, keys: &[&str]) -> Result<Option<[u8; 32]>, ()> {
    let mut bound: Option<[u8; 32]> = None;
    for key in keys {
        if json_key_count(body, key) > 1 {
            return Err(());
        }
        if let Some(v) = extract_json_str(body, key) {
            let bytes = hex::decode(&v).map_err(|_| ())?;
            let id: [u8; 32] = bytes.try_into().map_err(|_| ())?;
            match bound {
                None => bound = Some(id),
                Some(prev) if prev != id => return Err(()),
                _ => {}
            }
        }
    }
    Ok(bound)
}

enum MakerRouteClass {
    /// `GET /swap/quote`: public terms only, no per-swap state.
    Public,
    /// Proposal routes: these issue the participant token, so no
    /// bearer token exists yet. They remain gated by their DLEQ proof
    /// and the daemon capacity caps.
    CreateParticipant,
    /// Maker-operator actions (prepare/broadcast BTC funding).
    OperatorOnly,
    /// Per-swap participant actions bound to the given ID keys.
    Participant(&'static [&'static str]),
    /// `GET /swap/status/<id>` bound to the path identifier.
    ParticipantStatus,
}

/// Classify every route the maker API serves. Anything not listed
/// here is unclassified: mutating requests to it fail closed in
/// [`authorize_maker_request`] even if a dispatch arm is added later
/// without updating this table.
fn classify_maker_route(req_line: &str) -> Option<MakerRouteClass> {
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let path = parts.next()?;
    Some(match (method, path) {
        ("GET", "/swap/quote") => MakerRouteClass::Public,
        ("POST", "/swap/propose") | ("POST", "/swap/propose_shielded") => {
            MakerRouteClass::CreateParticipant
        }
        ("POST", "/swap/prepare_btc_funding") | ("POST", "/swap/fund_btc") => {
            MakerRouteClass::OperatorOnly
        }
        ("POST", "/swap/refund_presig")
        | ("POST", "/swap/fund")
        | ("POST", "/swap/claim_presig")
        | ("POST", "/swap/settle") => MakerRouteClass::Participant(&["swap_id"]),
        ("POST", "/swap/lock_shielded") => MakerRouteClass::Participant(&["proposal_id"]),
        ("POST", "/swap/settle_shielded") => {
            MakerRouteClass::Participant(&["proposal_id", "swap_id"])
        }
        ("GET", p) if p.starts_with("/swap/status/") => MakerRouteClass::ParticipantStatus,
        _ => return None,
    })
}

/// Central authorization gate for the maker HTTP API, run once in
/// [`handle_maker_http`] after the request is fully read and before
/// any route handler reads per-swap state or changes state. Returns
/// `true` only when the handler may run; on `false` the response has
/// already been written and no state was touched.
fn authorize_maker_request<W: Write>(
    stream: &mut W,
    state: &Arc<Mutex<MakerSwapState>>,
    req_line: &str,
    header_bytes: &[u8],
    body: &str,
) -> bool {
    let mut presented = parse_authorization_token(header_bytes);
    let class = classify_maker_route(req_line);
    let allowed = authorize_maker_request_inner(stream, state, req_line, body, class, &presented);
    if let PresentedToken::Token(bytes) = &mut presented {
        zeroize_bytes(bytes);
    }
    allowed
}

fn authorize_maker_request_inner<W: Write>(
    stream: &mut W,
    state: &Arc<Mutex<MakerSwapState>>,
    req_line: &str,
    body: &str,
    class: Option<MakerRouteClass>,
    presented: &PresentedToken,
) -> bool {
    let is_operator = |st: &MakerSwapState, token: &[u8; 32]| -> bool {
        let presented_hash = token_auth_hash(OPERATOR_TOKEN_TAG, token);
        match st.config.operator_token_hash {
            Some(stored) => ct_eq_32(&presented_hash, &stored),
            None => {
                let _ = ct_eq_32(&presented_hash, &[0u8; 32]);
                false
            }
        }
    };
    if matches!(presented, PresentedToken::Malformed) && class.is_some() {
        write_error(stream, "400 Bad Request", "malformed Authorization header");
        return false;
    }
    match class {
        None => {
            let method = req_line.split_whitespace().next().unwrap_or("");
            if method == "GET" || method == "HEAD" {
                // Unknown reads keep the existing 404 fallthrough.
                return true;
            }
            // Unknown or newly added mutating routes fail closed,
            // valid operator token or not.
            write_error(stream, "403 Forbidden", "route not authorized");
            false
        }
        Some(MakerRouteClass::Public) | Some(MakerRouteClass::CreateParticipant) => {
            if matches!(presented, PresentedToken::Malformed) {
                write_error(stream, "400 Bad Request", "malformed Authorization header");
                return false;
            }
            true
        }
        Some(MakerRouteClass::OperatorOnly) => {
            if json_key_count(body, "swap_id") > 1 {
                write_error(stream, "400 Bad Request", "duplicate swap_id field");
                return false;
            }
            match presented {
                PresentedToken::Malformed => {
                    write_error(stream, "400 Bad Request", "malformed Authorization header");
                    false
                }
                PresentedToken::None => {
                    write_error(stream, "401 Unauthorized", "authentication required");
                    false
                }
                PresentedToken::Token(token) => {
                    let st = state.lock().unwrap_or_else(|e| e.into_inner());
                    if is_operator(&st, token) {
                        true
                    } else {
                        write_error(stream, "401 Unauthorized", "authentication required");
                        false
                    }
                }
            }
        }
        Some(route) => {
            let bound_id: Option<[u8; 32]> = match &route {
                MakerRouteClass::Participant(keys) => match extract_bound_swap_id(body, keys) {
                    Ok(id) => id,
                    Err(()) => {
                        write_error(
                            stream,
                            "400 Bad Request",
                            "ambiguous or duplicate swap identifier",
                        );
                        return false;
                    }
                },
                MakerRouteClass::ParticipantStatus => {
                    let path = req_line.split_whitespace().nth(1).unwrap_or("");
                    let id_hex = path.strip_prefix("/swap/status/").unwrap_or("");
                    match hex::decode(id_hex)
                        .ok()
                        .and_then(|v| <[u8; 32]>::try_from(v).ok())
                    {
                        Some(id) => Some(id),
                        None => {
                            write_error(stream, "400 Bad Request", "invalid swap_id");
                            return false;
                        }
                    }
                }
                _ => None,
            };
            let PresentedToken::Token(token) = presented else {
                write_error(stream, "401 Unauthorized", "authentication required");
                return false;
            };
            let Some(swap_id) = bound_id else {
                write_error(stream, "400 Bad Request", "missing swap_id");
                return false;
            };
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            let operator_ok = is_operator(&st, token);
            let presented_participant = token_auth_hash(PARTICIPANT_TOKEN_TAG, token);
            let stored_participant = st.participant_token_hash_for(&swap_id);
            let participant_ok = match stored_participant {
                Some(stored) => ct_eq_32(&presented_participant, &stored),
                None => {
                    let _ = ct_eq_32(&presented_participant, &[0u8; 32]);
                    false
                }
            };
            // Only the swap participant may pin the BTC claim destination:
            // when a record carries a participant token hash, `claim_presig`
            // refuses the operator token alone. Unknown swaps fail closed
            // with 401 so existence/mode does not leak.
            let allowed = if req_line.starts_with("POST /swap/claim_presig ") {
                match stored_participant {
                    Some(_) => participant_ok,
                    None => st.records.contains_key(&swap_id) && operator_ok,
                }
            } else {
                operator_ok | participant_ok
            };
            if allowed {
                true
            } else {
                write_error(stream, "401 Unauthorized", "authentication required");
                false
            }
        }
    }
}

fn handle_maker_http(stream: &mut TcpStream, state: &Arc<Mutex<MakerSwapState>>) {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            write_error(stream, "408 Request Timeout", "header read timed out");
            return;
        };
        let _ = stream.set_read_timeout(Some(rem));
        let Ok(n) = stream.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos > MAX_HTTP_HEADER_BYTES {
                write_error(stream, "431 Request Header Fields Too Large", "headers too large");
                return;
            }
            header_end = pos;
            break;
        }
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            write_error(stream, "431 Request Header Fields Too Large", "headers too large");
            return;
        }
    }
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();

    // Strict Content-Length parsing: reject malformed or conflicting duplicate headers
    let mut parsed_cl: Option<usize> = None;
    for line in headers.lines().skip(1) {
        if line.to_ascii_lowercase().starts_with("content-length:") {
            let Some((_, v)) = line.split_once(':') else {
                write_error(stream, "400 Bad Request", "malformed Content-Length");
                return;
            };
            let Ok(cl) = v.trim().parse::<usize>() else {
                write_error(stream, "400 Bad Request", "invalid Content-Length");
                return;
            };
            if let Some(prev) = parsed_cl {
                if prev != cl {
                    write_error(stream, "400 Bad Request", "conflicting Content-Length");
                    return;
                }
            }
            parsed_cl = Some(cl);
        }
    }
    let content_len = parsed_cl.unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        write_error(stream, "413 Payload Too Large", "body too large");
        return;
    }

    let body_start = header_end + 4;
    while raw.len() - body_start < content_len {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            write_error(stream, "408 Request Timeout", "body read timed out");
            return;
        };
        let _ = stream.set_read_timeout(Some(rem));
        let Ok(n) = stream.read(&mut chunk) else {
            write_error(stream, "400 Bad Request", "incomplete request body");
            return;
        };
        if n == 0 {
            write_error(stream, "400 Bad Request", "truncated request body");
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    if raw.len() - body_start < content_len {
        write_error(stream, "400 Bad Request", "truncated request body");
        return;
    }
    let body = String::from_utf8_lossy(&raw[body_start..body_start + content_len]).to_string();
    let req_line_owned = headers.lines().next().unwrap_or("").to_string();
    dispatch_maker_http(stream, state, &req_line_owned, &raw[..header_end], &body);
}

/// Request dispatch for one parsed maker HTTP request: central auth
/// gate plus every route handler, generic over the response sink so
/// tests can drive the real handlers in-process without binding
/// sockets (response bytes are identical to the socket path, which
/// only adds request reading with deadlines).
fn dispatch_maker_http<W: Write>(
    stream: &mut W,
    state: &Arc<Mutex<MakerSwapState>>,
    req_line: &str,
    header_bytes: &[u8],
    body: &str,
) {
    let body = body.to_string();
    // One central authorization gate for every route, before any
    // handler reads per-swap private state or changes state.
    if !authorize_maker_request(stream, state, req_line, header_bytes, &body) {
        return;
    }

    if req_line.starts_with("GET /swap/quote ") {
        let st = state.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = &st.config;
        let mode_fields = match &st.asset_mode {
            SwapAssetMode::L1Btc => r#""asset_mode":"l1_btc""#.to_string(),
            SwapAssetMode::L1Omni {
                property_id,
                property_amount,
            } => format!(
                r#""asset_mode":"l1_omni","omni_property_id":{property_id},"omni_property_amount":{property_amount}"#
            ),
            SwapAssetMode::ShieldedPool {
                pool_addr,
                asset_id,
                shielded_amount,
                refund_epoch_delta,
            } => format!(
                r#""asset_mode":"shielded","shielded_pool_addr":"{}","shielded_asset_id":{},"shielded_asset_symbol":"{}","shielded_amount":{},"shielded_refund_epoch_delta":{}"#,
                json_escape(pool_addr),
                asset_id,
                shielded_asset_symbol(*asset_id),
                shielded_amount,
                refund_epoch_delta
            ),
        };
        let resp = format!(
            r#"{{{mode_fields},"maker_internal_xonly":"{}","maker_refund_xonly":"{}","maker_xmr_spend_pk":"{}","maker_xmr_view_pk":"{}","btc_network":"{}","xmr_network":"{}","btc_amount_sats":{},"xmr_amount_piconero":{},"csv_refund_blocks":{},"context":"{}","protocol_fee_msc":0}}"#,
            hex::encode(&cfg.internal_xonly()),
            hex::encode(&cfg.refund_xonly),
            hex::encode(&cfg.xmr_spend_pk()),
            hex::encode(&cfg.xmr_view_pk),
            btc_net_str(cfg.btc_network),
            xmr_net_str(cfg.xmr_network),
            cfg.btc_amount_sats,
            cfg.xmr_amount_piconero,
            cfg.csv_refund_blocks,
            json_escape(&cfg.context)
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("POST /swap/propose ") {
        let (Some(id_hex), Some(ts_hex), Some(te_hex), Some(dleq_hex), Some(sh_hex), Some(rx_hex)) = (
            extract_json_str(&body, "swap_id"),
            extract_json_str(&body, "t_secp"),
            extract_json_str(&body, "t_ed"),
            extract_json_str(&body, "dleq_hex"),
            extract_json_str(&body, "claim_sighash"),
            // 737-F2: the taker refund key is bound into the lock descriptor
            // here, before any lock address exists — the refund leaf is
            // dual-key from birth, never upgraded later.
            extract_json_str(&body, "taker_refund_xonly"),
        ) else {
            write_error(stream, "400 Bad Request", "missing propose fields");
            return;
        };

        let (Ok(id_v), Ok(ts_v), Ok(te_v), Ok(dleq_v), Ok(sh_v), Ok(rx_v)) = (
            hex::decode(&id_hex),
            hex::decode(&ts_hex),
            hex::decode(&te_hex),
            hex::decode(&dleq_hex),
            hex::decode(&sh_hex),
            hex::decode(&rx_hex),
        ) else {
            write_error(stream, "400 Bad Request", "invalid hex in propose");
            return;
        };
        if id_v.len() != 32 || ts_v.len() != 33 || te_v.len() != 32 || sh_v.len() != 32 || rx_v.len() != 32 {
            write_error(stream, "400 Bad Request", "invalid field lengths");
            return;
        }
        let proposal_commitment: [u8; 32] = id_v.try_into().unwrap();
        let t_secp: [u8; 33] = ts_v.try_into().unwrap();
        let t_ed: [u8; 32] = te_v.try_into().unwrap();
        let claim_sighash: [u8; 32] = sh_v.try_into().unwrap();
        let taker_refund_xonly: [u8; 32] = rx_v.try_into().unwrap();
        if AffinePoint::lift_x(&taker_refund_xonly).is_none() {
            write_error(stream, "400 Bad Request", "invalid taker_refund_xonly point");
            return;
        }

        // Bind the submitted commitment deterministically to
        // (t_secp, t_ed, claim_sighash), then bind the authoritative
        // swap_id to a fresh maker CSPRNG nonce (742-F3).
        if proposal_commitment != compute_swap_id(&t_secp, &t_ed, &claim_sighash) {
            write_error(stream, "400 Bad Request", "swap_id does not match (t_secp, t_ed, claim_sighash)");
            return;
        }
        let mut maker_nonce = [0u8; 32];
        fill_os_random(&mut maker_nonce);
        let swap_id = compute_swap_id_with_maker_nonce(&proposal_commitment, &maker_nonce);

        let proof = match decode_dleq_proof(&dleq_v) {
            Ok(p) => p,
            Err(e) => {
                write_error(stream, "400 Bad Request", &e.to_string());
                return;
            }
        };

        // Snapshot context and check duplicate BEFORE releasing lock for heavy DLEQ verification
        let (context_bytes, maker_xmr_spend_pk, mut maker_share_le) = {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            if st.records.contains_key(&swap_id)
                || st.used_proposal_commitments.contains(&proposal_commitment)
            {
                write_error(stream, "409 Conflict", "duplicate swap_id");
                return;
            }
            if st.used_spend_pk_registry_full() {
                write_error(stream, "503 Service Unavailable", "maker spend-share registry capacity reached");
                return;
            }
            (
                st.config.context.as_bytes().to_vec(),
                st.config.xmr_spend_pk_for_swap(&swap_id),
                st.config.xmr_spend_share_le_for_swap(&swap_id),
            )
        };

        // Verify 128-round Mastercoin:CrossCurveDLEQ:v2 proof OUTSIDE the state mutex!
        if !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &context_bytes) {
            zeroize_bytes(&mut maker_share_le);
            write_error(stream, "400 Bad Request", "invalid cross-curve DLEQ proof");
            return;
        }

        // 742-F2: prove the maker spend-share binding OUTSIDE the lock as
        // well, so the taker receives S_maker_secp + DLEQ and never needs
        // the maker's secret config to build its refund pre-signature.
        let maker_share_secret = maker_share_adaptor_secret(&maker_share_le);
        let maker_share_proof = maker_share_secret.as_ref().and_then(|secret| {
            prove_cross_curve_dleq(
                secret,
                &maker_share_dleq_context(&context_bytes),
                DEFAULT_DLEQ_ROUNDS,
            )
            .ok()
        });
        let Some((maker_share_secp, maker_share_ed, maker_share_dleq)) = maker_share_proof else {
            zeroize_bytes(&mut maker_share_le);
            write_error(stream, "500 Internal Server Error", "maker spend-share DLEQ proving failed");
            return;
        };
        if maker_share_ed != maker_xmr_spend_pk {
            zeroize_bytes(&mut maker_share_le);
            write_error(stream, "500 Internal Server Error", "maker spend-share DLEQ point mismatch");
            return;
        }
        let maker_share_dleq_hex = match encode_dleq_proof(&maker_share_dleq) {
            Ok(bytes) => hex::encode(&bytes),
            Err(e) => {
                zeroize_bytes(&mut maker_share_le);
                write_error(stream, "500 Internal Server Error", &e.to_string());
                return;
            }
        };

        let Some(t_secp_pt) = parse_secp_compressed(&t_secp) else {
            write_error(stream, "400 Bad Request", "invalid t_secp point");
            return;
        };
        let xmr_lock_spend_pk = match derive_2of2_monero_lock_spend_pk(&maker_xmr_spend_pk, &t_ed) {
            Ok(pk) => pk,
            Err(e) => {
                write_error(stream, "400 Bad Request", &e.to_string());
                return;
            }
        };

        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        if st.records.contains_key(&swap_id)
            || st.used_proposal_commitments.contains(&proposal_commitment)
        {
            zeroize_bytes(&mut maker_share_le);
            write_error(stream, "409 Conflict", "duplicate swap_id");
            return;
        }
        if st.used_spend_pk_registry_full() {
            zeroize_bytes(&mut maker_share_le);
            write_error(stream, "503 Service Unavailable", "maker spend-share registry capacity reached");
            return;
        }
        if !st.ensure_capacity() {
            zeroize_bytes(&mut maker_share_le);
            write_error(stream, "503 Service Unavailable", "maker active swap capacity reached");
            return;
        }

        // 712-F3: refuse the gameable mainnet Omni lock form and any
        // timeout ordering where the BTC CSV refund expires before the
        // taker's XMR refund becomes sweepable. Checked before claiming
        // the spend share / commitment so a misconfigured daemon does
        // not burn single-use registry entries on refused proposals.
        if matches!(st.asset_mode, SwapAssetMode::L1Omni { .. }) {
            if let Err(e) = validate_omni_lock_form(st.config.btc_network) {
                zeroize_bytes(&mut maker_share_le);
                write_error(stream, "503 Service Unavailable", &e.to_string());
                return;
            }
        }
        let xmr_min_confs = st
            .live
            .as_ref()
            .map(|l| l.xmr_min_confs)
            .unwrap_or(crate::omni_leg::XMR_UNLOCK_CONFIRMATIONS);
        if let Err(e) = validate_timeout_ordering(st.config.csv_refund_blocks, xmr_min_confs) {
            zeroize_bytes(&mut maker_share_le);
            write_error(stream, "503 Service Unavailable", &e.to_string());
            return;
        }

        // CP-10a: refuse to bind a maker spend-share point that already
        // serves another swap; one refund reveal publishes its share.
        if !st.claim_maker_xmr_spend_pk(&swap_id, &maker_xmr_spend_pk) {
            zeroize_bytes(&mut maker_share_le);
            write_error(
                stream,
                "409 Conflict",
                "maker Monero spend share already used by another swap",
            );
            return;
        }
        st.used_proposal_commitments.insert(proposal_commitment);

        // 712-F2: the Taproot internal key is the aggregate
        // `lift_x(P_maker) + T_secp`. There is no maker-only key path on
        // this daemon: the maker cannot sweep the lock at block +0, and
        // the taker cannot spend without the maker's partial pre-sig.
        let maker_internal_x = st.config.internal_xonly();
        let Some(internal_x) = agg_internal_xonly(&maker_internal_x, t_secp_pt) else {
            zeroize_bytes(&mut maker_share_le);
            write_error(stream, "400 Bad Request", "degenerate aggregate internal key");
            return;
        };
        // 737-F2: the refund leaf is the dual-key form — after the CSV
        // deadline the maker must also complete the taker's refund
        // adaptor pre-signature, revealing its Monero spend share. There
        // is no 1-key maker refund on this daemon.
        let desc = match TaprootLockDescriptor::derive_dual_refund(
            st.config.btc_network,
            internal_x,
            st.config.refund_xonly,
            taker_refund_xonly,
            st.config.csv_refund_blocks,
        ) {
            Ok(d) => d,
            Err(e) => {
                zeroize_bytes(&mut maker_share_le);
                write_error(stream, "500 Internal Server Error", &e.to_string());
                return;
            }
        };

        let mut nonce_seed = [0u8; 32];
        fill_os_random(&mut nonce_seed);
        let presig_res = bip340_adaptor_presign_agg_internal(
            st.config.internal_sk,
            t_secp_pt,
            Some(&desc.merkle_root),
            &claim_sighash,
            &nonce_seed,
        );
        zeroize_bytes(&mut nonce_seed);

        let presig = match presig_res {
            Ok(p) => p,
            Err(e) => {
                zeroize_bytes(&mut maker_share_le);
                write_error(stream, "500 Internal Server Error", &e);
                return;
            }
        };
        // 712-F4: this swap's lock is built under a fresh per-swap view
        // key. Only the per-swap secret is conveyed, in this direct
        // response to the DLEQ-proven proposer; the daemon master view
        // secret is never sent anywhere. Fail closed (no record, no lock
        // address) when no valid master secret is configured.
        let Some((mut lock_view_sk_le, lock_view_pk)) = st.per_swap_view_keys(&swap_id) else {
            zeroize_bytes(&mut maker_share_le);
            write_error(
                stream,
                "503 Service Unavailable",
                "maker has no lock view secret matching its quoted view key to convey to the taker",
            );
            return;
        };
        let xmr_lock_addr = encode_monero_standard_address(
            st.config.xmr_network,
            &xmr_lock_spend_pk,
            &lock_view_pk,
        );
        let mut lock_view_hex = hex::encode(&lock_view_sk_le);
        zeroize_bytes(&mut lock_view_sk_le);

        // Issue this swap's participant API token: the plaintext goes
        // only in this direct response to the DLEQ-proven proposer;
        // the record and journal store only its hash.
        let (mut participant_token, participant_token_hash) = generate_participant_token();

        let mut resp = format!(
            r#"{{"ok":true,"swap_id":"{}","maker_nonce":"{}","btc_p2tr_address":"{}","btc_output_xonly":"{}","maker_xmr_spend_pk":"{}","maker_share_secp":"{}","maker_share_dleq":"{}","xmr_lock_address":"{}","xmr_lock_view_pk":"{}","xmr_lock_view_sk_le":"{}","participant_token":"{}","agg_internal_claim":true,"presig_r":"{}","presig_s_hat":"{}","presig_negated_t":{}}}"#,
            hex::encode(&swap_id),
            hex::encode(&maker_nonce),
            desc.address,
            hex::encode(&desc.output_xonly),
            hex::encode(&maker_xmr_spend_pk),
            hex::encode(&maker_share_secp),
            maker_share_dleq_hex,
            xmr_lock_addr,
            hex::encode(&lock_view_pk),
            lock_view_hex,
            participant_token,
            hex::encode(&presig.r_compressed),
            hex::encode(&presig.s_hat),
            presig.negated_t
        );
        // SAFETY: zeroizing valid UTF-8 ASCII hex bytes with NULs before dropping String.
        unsafe {
            zeroize_bytes(lock_view_hex.as_bytes_mut());
            zeroize_bytes(participant_token.as_bytes_mut());
        }

        let created_seq = st.alloc_seq();
        let rec = MakerSwapRecord {
            created_seq,
            created_at: Instant::now(),
            t_secp,
            t_ed,
            claim_sighash,
            btc_p2tr_address: desc.address,
            btc_output_xonly: desc.output_xonly,
            xmr_lock_spend_pk,
            maker_xmr_spend_pk,
            maker_xmr_spend_share_le: st.config.xmr_spend_share_le_for_swap(&swap_id),
            xmr_lock_address: xmr_lock_addr,
            xmr_lock_view_pk: lock_view_pk,
            btc_internal_xonly: internal_x,
            agg_internal_claim: true,
            presig,
            taker_refund_xonly: Some(taker_refund_xonly),
            refund_presig: None,
            refund_presig_btc_outpoint: None,
            taker_msc1_address: None,
            shielded_lock_in_progress: false,
            shielded_swap_id: None,
            shielded_expected_pool_id: None,
            shielded_refund_epoch: None,
            journal_phase: SwapPhase::Proposed,
            claimed: false,
            extracted_ed_verified: false,
            btc_fund_in_progress: false,
            live_claim_presig_issued: false,
            btc_claim_dest_spk: None,
            btc_claim_fee_sats: None,
            staged_btc_funding_raw_hex: None,
            btc_funding_broadcast: false,
            btc_funding_txid: None,
            btc_funding_vout: None,
            btc_funding_height: None,
            btc_claim_txid: None,
            xmr_lock_txid: None,
            xmr_restore_height: None,
            xmr_sweep_txid: None,
            adaptor_secret_be: None,
            participant_token_hash: Some(participant_token_hash),
        };
        if let Err(e) = st.persist_record(&swap_id, &rec, SwapPhase::Proposed) {
            // SAFETY: scrubbing the unsent response (it carries the view secret).
            unsafe {
                zeroize_bytes(resp.as_bytes_mut());
            }
            write_error(
                stream,
                "500 Internal Server Error",
                &format!("journal save failed: {e}"),
            );
            return;
        }
        st.records.insert(swap_id, rec);
        write_json(stream, "200 OK", &resp);
        // SAFETY: scrubbing the sent response buffer (it carries the view secret).
        unsafe {
            zeroize_bytes(resp.as_bytes_mut());
        }
        return;
    }

    if req_line.starts_with("POST /swap/refund_presig ") {
        // 712-F2: register the taker's refund x-only key + refund adaptor
        // pre-signature for an existing proposal. XMR funding stays
        // refused until this lands, so the taker never funds a swap whose
        // refund path is unarmed.
        let (Some(id_hex), Some(rx_hex), Some(r_hex), Some(s_hex)) = (
            extract_json_str(&body, "swap_id"),
            extract_json_str(&body, "taker_refund_xonly"),
            extract_json_str(&body, "refund_presig_r"),
            extract_json_str(&body, "refund_presig_s_hat"),
        ) else {
            write_error(stream, "400 Bad Request", "missing refund_presig fields");
            return;
        };
        let Some(negated_t) = extract_json_bool(&body, "refund_presig_negated_t") else {
            write_error(stream, "400 Bad Request", "missing refund_presig_negated_t");
            return;
        };
        let (Ok(id_v), Ok(rx_v), Ok(r_v), Ok(s_v)) = (
            hex::decode(&id_hex),
            hex::decode(&rx_hex),
            hex::decode(&r_hex),
            hex::decode(&s_hex),
        ) else {
            write_error(stream, "400 Bad Request", "invalid hex in refund_presig");
            return;
        };
        if id_v.len() != 32 || rx_v.len() != 32 || r_v.len() != 33 || s_v.len() != 32 {
            write_error(stream, "400 Bad Request", "invalid refund_presig field lengths");
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let taker_refund_xonly: [u8; 32] = rx_v.try_into().unwrap();
        if AffinePoint::lift_x(&taker_refund_xonly).is_none() {
            write_error(stream, "400 Bad Request", "invalid taker_refund_xonly point");
            return;
        }
        let refund_presig = Bip340AdaptorPreSig {
            r_compressed: r_v.try_into().unwrap(),
            s_hat: s_v.try_into().unwrap(),
            negated_t,
        };
        // 737-F3: snapshot everything verification needs, verify OUTSIDE
        // the state mutex (pure-Rust field arithmetic must not serialize
        // the daemon), and only then re-lock to store. Nothing is
        // accepted — and nothing is mutated — before the pre-signature
        // pre-verifies against the counterparty key over the recomputed
        // canonical refund sighash.
        enum PresigGate {
            UnknownSwap,
            AlreadySettled,
            InClaimSettlement,
            NoTaprootRefundLeg,
            KeyMismatch,
            AlreadyRegistered,
            ConflictingRegistration,
            BtcFundingMissing,
            Verify {
                asset_mode: SwapAssetMode,
                btc_network: TaprootNetwork,
                btc_internal_xonly: [u8; 32],
                maker_refund_xonly: [u8; 32],
                csv_refund_blocks: u32,
                btc_output_xonly: [u8; 32],
                btc_p2tr_address: String,
                btc_funding_txid: String,
                btc_funding_vout: u32,
                btc_amount_sats: u64,
                fee_sats: u64,
                t_secp: [u8; 33],
                claim_presig: Bip340AdaptorPreSig,
                maker_share_le: [u8; 32],
            },
        }
        let gate = {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            match st.records.get(&swap_id) {
                None => PresigGate::UnknownSwap,
                Some(rec) if rec.claimed => PresigGate::AlreadySettled,
                Some(rec) if !accepts_funding_updates(rec.journal_phase) => {
                    PresigGate::InClaimSettlement
                }
                Some(rec) if !rec.agg_internal_claim => PresigGate::NoTaprootRefundLeg,
                Some(rec) if rec.taker_refund_xonly != Some(taker_refund_xonly) => {
                    PresigGate::KeyMismatch
                }
                Some(rec) => match &rec.refund_presig {
                    Some(existing) if *existing == refund_presig => {
                        PresigGate::AlreadyRegistered
                    }
                    Some(_) => PresigGate::ConflictingRegistration,
                    None => match (&rec.btc_funding_txid, rec.btc_funding_vout) {
                        (Some(txid), Some(vout)) => PresigGate::Verify {
                            asset_mode: st.asset_mode.clone(),
                            btc_network: st.config.btc_network,
                            btc_internal_xonly: rec.btc_internal_xonly,
                            maker_refund_xonly: st.config.refund_xonly,
                            csv_refund_blocks: st.config.csv_refund_blocks,
                            btc_output_xonly: rec.btc_output_xonly,
                            btc_p2tr_address: rec.btc_p2tr_address.clone(),
                            btc_funding_txid: txid.clone(),
                            btc_funding_vout: vout,
                            btc_amount_sats: st.config.btc_amount_sats,
                            fee_sats: st
                                .live
                                .as_ref()
                                .map(|l| l.btc_fee_sats)
                                .unwrap_or(DEFAULT_BTC_REFUND_FEE_SATS),
                            t_secp: rec.t_secp,
                            claim_presig: rec.presig.clone(),
                            maker_share_le: rec.maker_xmr_spend_share_le,
                        },
                        _ => PresigGate::BtcFundingMissing,
                    },
                },
            }
        };
        // The outpoint this pre-signature is about to be verified
        // against; re-checked and recorded at store time so the
        // stored presig stays bound to exactly this outpoint.
        let verified_outpoint: Option<(String, u32)> = match &gate {
            PresigGate::Verify {
                btc_funding_txid,
                btc_funding_vout,
                ..
            } => Some((btc_funding_txid.clone(), *btc_funding_vout)),
            _ => None,
        };
        let mut gate = gate;
        match &mut gate {
            PresigGate::UnknownSwap => {
                write_error(stream, "404 Not Found", "unknown swap_id");
                return;
            }
            PresigGate::AlreadySettled => {
                write_error(stream, "409 Conflict", "swap already settled; cannot register refund presig");
                return;
            }
            PresigGate::InClaimSettlement => {
                write_error(stream, "409 Conflict", "swap already in claim settlement; cannot register refund presig");
                return;
            }
            PresigGate::NoTaprootRefundLeg => {
                write_error(stream, "409 Conflict", "swap has no Taproot refund leg");
                return;
            }
            PresigGate::KeyMismatch => {
                write_error(
                    stream,
                    "409 Conflict",
                    "taker_refund_xonly does not match the refund key bound into the lock at propose",
                );
                return;
            }
            PresigGate::AlreadyRegistered => {
                // Identical re-registration of an already-verified
                // pre-signature is an idempotent no-op.
                let resp = format!(r#"{{"ok":true,"swap_id":"{}","refund_presig_registered":true}}"#, hex::encode(&swap_id));
                write_json(stream, "200 OK", &resp);
                return;
            }
            PresigGate::ConflictingRegistration => {
                write_error(stream, "409 Conflict", "a different refund presig is already registered for this swap");
                return;
            }
            PresigGate::BtcFundingMissing => {
                write_error(
                    stream,
                    "409 Conflict",
                    "register BTC funding (POST /swap/fund with btc_funding_txid) before the refund presig so its sighash can be recomputed and verified",
                );
                return;
            }
            PresigGate::Verify {
                asset_mode,
                btc_network,
                btc_internal_xonly,
                maker_refund_xonly,
                csv_refund_blocks,
                btc_output_xonly,
                btc_p2tr_address,
                btc_funding_txid,
                btc_funding_vout,
                btc_amount_sats,
                fee_sats,
                t_secp,
                claim_presig,
                maker_share_le,
            } => {
                let sighash = canonical_daemon_refund_sighash(
                    asset_mode,
                    *btc_network,
                    *btc_internal_xonly,
                    *maker_refund_xonly,
                    taker_refund_xonly,
                    *csv_refund_blocks,
                    btc_output_xonly,
                    btc_p2tr_address,
                    btc_funding_txid,
                    *btc_funding_vout,
                    *btc_amount_sats,
                    *fee_sats,
                    t_secp,
                    claim_presig,
                );
                let share_point = maker_share_secp_point(maker_share_le);
                zeroize_bytes(maker_share_le);
                let verified = match (sighash, share_point) {
                    (Ok(sighash), Some(share_point)) => verify_refund_adaptor_presig(
                        &taker_refund_xonly,
                        share_point,
                        &sighash,
                        &refund_presig,
                    ),
                    _ => false,
                };
                if !verified {
                    write_error(
                        stream,
                        "400 Bad Request",
                        "refund presig failed BIP-340 adaptor pre-verification against the taker refund key and recomputed refund sighash",
                    );
                    return;
                }
            }
        }
        // Verified. Re-lock and re-check the record still matches the
        // snapshot before storing (a settle or conflicting registration
        // may have landed while verification ran unlocked).
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.records.get_mut(&swap_id) else {
            write_error(stream, "404 Not Found", "unknown swap_id");
            return;
        };
        if rec.claimed || rec.taker_refund_xonly != Some(taker_refund_xonly) {
            write_error(stream, "409 Conflict", "swap state changed during refund presig verification");
            return;
        }
        if !accepts_funding_updates(rec.journal_phase) {
            write_error(stream, "409 Conflict", "swap already in claim settlement; cannot register refund presig");
            return;
        }
        // The verified sighash commits to the snapshot outpoint: if
        // funding moved while verification ran unlocked, storing
        // this presig would arm the wrong outpoint.
        if let Some((v_txid, v_vout)) = &verified_outpoint {
            if rec.btc_funding_txid.as_deref() != Some(v_txid.as_str())
                || rec.btc_funding_vout != Some(*v_vout)
            {
                write_error(stream, "409 Conflict", "swap funding outpoint changed during refund presig verification");
                return;
            }
        }
        if let Some(existing) = &rec.refund_presig {
            if *existing != refund_presig {
                write_error(stream, "409 Conflict", "a different refund presig is already registered for this swap");
                return;
            }
            if rec.refund_presig_btc_outpoint.is_none() {
                rec.refund_presig_btc_outpoint = verified_outpoint.clone();
            }
            let resp = format!(r#"{{"ok":true,"swap_id":"{}","refund_presig_registered":true}}"#, hex::encode(&swap_id));
            write_json(stream, "200 OK", &resp);
            return;
        }
        rec.refund_presig = Some(refund_presig);
        rec.refund_presig_btc_outpoint = verified_outpoint.clone();
        // Only verified/broadcast BTC funding advances the phase; a
        // merely registered (unverified or staged-unbroadcast)
        // outpoint keeps the current phase even with an XMR lock
        // registered, matching POST /swap/fund. The transition
        // itself goes through the central table, so it can never
        // move backward over a settling swap.
        let phase = if rec.btc_funding_broadcast {
            funded_phase_for(rec)
        } else {
            rec.journal_phase
        };
        if let Err(e) = st.transition_and_persist(&swap_id, phase, PersistScrub::Keep) {
            write_error(stream, "500 Internal Server Error", &format!("journal save failed: {e}"));
            return;
        }
        let resp = format!(r#"{{"ok":true,"swap_id":"{}","refund_presig_registered":true}}"#, hex::encode(&swap_id));
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("POST /swap/prepare_btc_funding ") {
        struct BtcPrepareInProgressGuard<'a> {
            state: &'a Arc<Mutex<MakerSwapState>>,
            swap_id: [u8; 32],
            armed: bool,
        }
        impl<'a> Drop for BtcPrepareInProgressGuard<'a> {
            fn drop(&mut self) {
                if self.armed {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(rec) = st.records.get_mut(&self.swap_id) {
                        rec.btc_fund_in_progress = false;
                    }
                }
            }
        }

        let Some(id_hex) = extract_json_str(&body, "swap_id") else {
            write_error(stream, "400 Bad Request", "missing swap_id in prepare_btc_funding");
            return;
        };
        let Ok(id_v) = hex::decode(&id_hex) else {
            write_error(stream, "400 Bad Request", "invalid swap_id hex");
            return;
        };
        if id_v.len() != 32 {
            write_error(stream, "400 Bad Request", "swap_id must be 32 bytes");
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();

        let (
            btc_rpc,
            btc_network,
            btc_internal_xonly,
            maker_refund_xonly,
            taker_refund_xonly,
            csv_refund_blocks,
            expected_output_xonly,
            expected_address,
            btc_amount_sats,
        ) = {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            if !matches!(st.asset_mode, SwapAssetMode::L1Btc) {
                write_error(stream, "400 Bad Request", "maker is not in l1_btc swap mode");
                return;
            }
            let Some(btc_rpc) = st.live.as_ref().and_then(|l| l.btc_rpc.clone()) else {
                write_error(
                    stream,
                    "503 Service Unavailable",
                    "maker requires live bitcoind RPC (--btc-rpc) to prepare BTC lock funding",
                );
                return;
            };
            let btc_network = st.config.btc_network;
            let maker_refund_xonly = st.config.refund_xonly;
            let csv_refund_blocks = st.config.csv_refund_blocks;
            let btc_amount_sats = st.config.btc_amount_sats;

            let Some(rec) = st.records.get_mut(&swap_id) else {
                write_error(stream, "404 Not Found", "unknown swap_id");
                return;
            };
            if rec.claimed {
                write_error(stream, "409 Conflict", "swap already settled");
                return;
            }
            if !accepts_funding_updates(rec.journal_phase) {
                write_error(stream, "409 Conflict", "swap already in claim settlement; funding state is frozen");
                return;
            }
            if let (Some(txid), Some(vout)) = (&rec.btc_funding_txid, rec.btc_funding_vout) {
                let height_field = match rec.btc_funding_height {
                    Some(h) => format!(r#","btc_funding_height":{h}"#),
                    None => String::new(),
                };
                let phase = if rec.btc_funding_broadcast {
                    "btc_funded"
                } else {
                    "btc_prepared"
                };
                let resp = format!(
                    r#"{{"ok":true,"swap_id":"{}","btc_funding_txid":"{}","btc_funding_vout":{},"btc_funding_sats":{}{height_field},"staged":{},"phase":"{phase}"}}"#,
                    hex::encode(&swap_id),
                    json_escape(txid),
                    vout,
                    btc_amount_sats,
                    !rec.btc_funding_broadcast,
                );
                write_json(stream, "200 OK", &resp);
                return;
            }
            if rec.btc_fund_in_progress {
                write_error(
                    stream,
                    "409 Conflict",
                    "BTC lock funding preparation already in progress for swap_id",
                );
                return;
            }
            let Some(taker_refund_xonly) = rec.taker_refund_xonly else {
                write_error(stream, "409 Conflict", "swap has no Taproot dual-refund leg");
                return;
            };
            rec.btc_fund_in_progress = true;
            (
                btc_rpc,
                btc_network,
                rec.btc_internal_xonly,
                maker_refund_xonly,
                taker_refund_xonly,
                csv_refund_blocks,
                rec.btc_output_xonly,
                rec.btc_p2tr_address.clone(),
                btc_amount_sats,
            )
        };

        let mut prep_guard = BtcPrepareInProgressGuard {
            state,
            swap_id,
            armed: true,
        };

        let desc = match TaprootLockDescriptor::derive_dual_refund(
            btc_network,
            btc_internal_xonly,
            maker_refund_xonly,
            taker_refund_xonly,
            csv_refund_blocks,
        ) {
            Ok(d) => d,
            Err(e) => {
                write_error(stream, "500 Internal Server Error", &e.to_string());
                return;
            }
        };
        if desc.output_xonly != expected_output_xonly || desc.address != expected_address {
            write_error(
                stream,
                "500 Internal Server Error",
                "re-derived Taproot lock descriptor does not match recorded proposal",
            );
            return;
        }

        // Build, fund (lockUnspents: true), and sign a non-malleable SegWit funding tx
        // WITHOUT broadcasting it. No BTC leaves the wallet until Taker registers a valid
        // dual-key CSV refund adaptor pre-signature over this exact (txid, vout).
        let prepared = match btc_rpc.create_and_sign_funding_tx(
            &desc.address,
            btc_amount_sats,
            &desc.script_pubkey,
        ) {
            Ok(p) => p,
            Err(e) => {
                write_error(
                    stream,
                    "502 Bad Gateway",
                    &format!("btc lock funding preparation failed: {e}"),
                );
                return;
            }
        };

        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        // Re-check the record before claiming or recording anything:
        // funding, a refund presig, or settlement may have landed
        // while the funding tx was built outside the state lock.
        // Overwriting a pinned outpoint here would orphan the
        // outpoint the refund presig commits to and burn the staged
        // BTC once broadcast, so abort instead (the guard clears
        // `btc_fund_in_progress` on the way out).
        let state_changed = match st.records.get(&swap_id) {
            None => {
                write_error(stream, "404 Not Found", "unknown swap_id");
                return;
            }
            Some(rec) => {
                rec.claimed
                    || !accepts_funding_updates(rec.journal_phase)
                    || rec.journal_phase != SwapPhase::Proposed
                    || rec.btc_funding_txid.is_some()
                    || rec.refund_presig.is_some()
                    || rec.staged_btc_funding_raw_hex.is_some()
            }
        };
        if state_changed {
            write_error(
                stream,
                "409 Conflict",
                "swap funding state changed during BTC funding preparation; staged funding discarded",
            );
            return;
        }
        // The staged outpoint is bound to this swap the moment it is
        // handed out (the refund presig sighash commits to it), so
        // claim it in the ever-used registry before recording it.
        if !claim_btc_funding_outpoint(
            &mut st.used_btc_funding_outpoints,
            &swap_id,
            &prepared.txid,
            Some(prepared.vout),
        ) {
            write_error(
                stream,
                "409 Conflict",
                "btc funding outpoint already claimed by another swap",
            );
            return;
        }
        let Some(rec) = st.records.get_mut(&swap_id) else {
            write_error(stream, "404 Not Found", "unknown swap_id");
            return;
        };
        rec.btc_fund_in_progress = false;
        rec.staged_btc_funding_raw_hex = Some(prepared.raw_tx_hex);
        rec.btc_funding_broadcast = false;
        rec.btc_funding_txid = Some(prepared.txid.clone());
        rec.btc_funding_vout = Some(prepared.vout);
        rec.btc_funding_height = Some(prepared.start_height);
        prep_guard.armed = false;

        let resp = format!(
            r#"{{"ok":true,"swap_id":"{}","btc_funding_txid":"{}","btc_funding_vout":{},"btc_funding_sats":{},"btc_funding_height":{},"staged":true,"phase":"btc_prepared"}}"#,
            hex::encode(&swap_id),
            json_escape(&prepared.txid),
            prepared.vout,
            prepared.amount_sats,
            prepared.start_height,
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("POST /swap/fund_btc ") {
        struct BtcFundInProgressGuard<'a> {
            state: &'a Arc<Mutex<MakerSwapState>>,
            swap_id: [u8; 32],
            armed: bool,
        }
        impl<'a> Drop for BtcFundInProgressGuard<'a> {
            fn drop(&mut self) {
                if self.armed {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(rec) = st.records.get_mut(&self.swap_id) {
                        rec.btc_fund_in_progress = false;
                    }
                }
            }
        }

        let Some(id_hex) = extract_json_str(&body, "swap_id") else {
            write_error(stream, "400 Bad Request", "missing swap_id in fund_btc");
            return;
        };
        let Ok(id_v) = hex::decode(&id_hex) else {
            write_error(stream, "400 Bad Request", "invalid swap_id hex");
            return;
        };
        if id_v.len() != 32 {
            write_error(stream, "400 Bad Request", "swap_id must be 32 bytes");
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();

        let (
            btc_rpc,
            staged_raw_hex,
            expected_txid,
            expected_vout,
            start_height,
            btc_amount_sats,
        ) = {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            if !matches!(st.asset_mode, SwapAssetMode::L1Btc) {
                write_error(stream, "400 Bad Request", "maker is not in l1_btc swap mode");
                return;
            }
            let Some(btc_rpc) = st.live.as_ref().and_then(|l| l.btc_rpc.clone()) else {
                write_error(
                    stream,
                    "503 Service Unavailable",
                    "maker requires live bitcoind RPC (--btc-rpc) to fund BTC lock",
                );
                return;
            };
            let btc_amount_sats = st.config.btc_amount_sats;

            let Some(rec) = st.records.get_mut(&swap_id) else {
                write_error(stream, "404 Not Found", "unknown swap_id");
                return;
            };
            if rec.claimed {
                write_error(stream, "409 Conflict", "swap already settled");
                return;
            }
            if !accepts_funding_updates(rec.journal_phase) {
                write_error(stream, "409 Conflict", "swap already in claim settlement; funding state is frozen");
                return;
            }
            if rec.btc_funding_broadcast {
                if let (Some(txid), Some(vout)) = (&rec.btc_funding_txid, rec.btc_funding_vout) {
                    let height_field = match rec.btc_funding_height {
                        Some(h) => format!(r#","btc_funding_height":{h}"#),
                        None => String::new(),
                    };
                    let resp = format!(
                        r#"{{"ok":true,"swap_id":"{}","btc_funding_txid":"{}","btc_funding_vout":{},"btc_funding_sats":{}{height_field},"phase":"btc_funded"}}"#,
                        hex::encode(&swap_id),
                        json_escape(txid),
                        vout,
                        btc_amount_sats,
                    );
                    write_json(stream, "200 OK", &resp);
                    return;
                }
            }
            if rec.btc_fund_in_progress {
                write_error(
                    stream,
                    "409 Conflict",
                    "BTC lock funding already in progress for swap_id",
                );
                return;
            }
            // CRITICAL safety gate: NEVER broadcast real BTC to a 2-of-2 dual-refund Taproot
            // lock until Taker's dual-key refund adaptor pre-signature has been cryptographically
            // verified over the exact staged (txid, vout). Otherwise an unauthenticated caller
            // could ghost after broadcast and permanently burn Maker's BTC hot wallet.
            if rec.refund_presig.is_none() {
                write_error(
                    stream,
                    "409 Conflict",
                    "refund_presig must be registered (POST /swap/refund_presig) before broadcasting BTC lock funding",
                );
                return;
            }
            // The presig must be the one verified against the staged
            // outpoint: a presig committing to any other outpoint
            // (or none recorded) leaves the broadcast BTC with a
            // consensus-invalid refund witness, i.e. burned if the
            // taker ghosts. Fail closed before any broadcast.
            let presig_bound = match (
                &rec.refund_presig_btc_outpoint,
                &rec.btc_funding_txid,
                rec.btc_funding_vout,
            ) {
                (Some((p_txid, p_vout)), Some(s_txid), Some(s_vout)) => {
                    p_txid == s_txid && *p_vout == s_vout
                }
                _ => false,
            };
            if !presig_bound {
                write_error(
                    stream,
                    "409 Conflict",
                    "refund_presig is not bound to the staged BTC funding outpoint; refusing to broadcast",
                );
                return;
            }
            let (Some(raw_hex), Some(txid), Some(vout)) = (
                rec.staged_btc_funding_raw_hex.clone(),
                rec.btc_funding_txid.clone(),
                rec.btc_funding_vout,
            ) else {
                write_error(
                    stream,
                    "409 Conflict",
                    "BTC funding tx must be prepared (POST /swap/prepare_btc_funding) before broadcasting",
                );
                return;
            };
            let start_height = rec.btc_funding_height.unwrap_or(0);
            rec.btc_fund_in_progress = true;
            // WRITE-AHEAD: durably journal the broadcast intent —
            // phase `BtcBroadcastPending` with the signed funding
            // transaction (`btc_funding_raw_hex`) and its txid —
            // BEFORE any broadcast. If this write fails, nothing is
            // broadcast. A crash, disk error, or RPC timeout after
            // the broadcast then leaves a journaled pending swap
            // that recovery resolves by probing the txid on chain,
            // instead of live BTC invisible in `Proposed`.
            if let Err(e) = st.transition_and_persist(
                &swap_id,
                SwapPhase::BtcBroadcastPending,
                PersistScrub::Keep,
            ) {
                if let Some(rec) = st.records.get_mut(&swap_id) {
                    rec.btc_fund_in_progress = false;
                }
                write_error(
                    stream,
                    "500 Internal Server Error",
                    &format!("journal write-ahead failed, refusing to broadcast: {e}"),
                );
                return;
            }
            (btc_rpc, raw_hex, txid, vout, start_height, btc_amount_sats)
        };

        let mut fund_guard = BtcFundInProgressGuard {
            state,
            swap_id,
            armed: true,
        };

        let broadcast_txid = match btc_rpc.send_raw_transaction(&staged_raw_hex) {
            Ok(t) => t,
            Err(e) => {
                // The broadcast may still have landed: an RPC read
                // timeout after the node accepted the transaction,
                // or a retry hitting bitcoind -27 ("Transaction
                // already in block chain") because an earlier
                // attempt's broadcast confirmed. The write-ahead
                // journaled txid decides — probe the chain, and
                // only fail (leaving the swap in
                // `BtcBroadcastPending` for an idempotent retry)
                // when the transaction is not on chain.
                if probe_btc_funding_on_chain(&btc_rpc, &expected_txid, expected_vout) {
                    expected_txid.clone()
                } else {
                    write_error(
                        stream,
                        "502 Bad Gateway",
                        &format!("btc lock broadcast failed: {e}"),
                    );
                    return;
                }
            }
        };
        if broadcast_txid.to_ascii_lowercase() != expected_txid.to_ascii_lowercase() {
            write_error(
                stream,
                "502 Bad Gateway",
                &format!(
                    "broadcast txid {broadcast_txid} does not match prepared SegWit txid {expected_txid}"
                ),
            );
            return;
        }

        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.records.get_mut(&swap_id) else {
            write_error(stream, "404 Not Found", "unknown swap_id");
            return;
        };
        rec.btc_fund_in_progress = false;
        rec.btc_funding_broadcast = true;
        rec.staged_btc_funding_raw_hex = None;
        let phase = funded_phase_for(rec);
        if let Err(e) = st.transition_and_persist(&swap_id, phase, PersistScrub::Keep) {
            // The BTC is broadcast but the journal still holds the
            // write-ahead `BtcBroadcastPending` record (intent,
            // signed tx, txid), so recovery can resolve it on
            // chain; report the failure honestly.
            write_error(
                stream,
                "500 Internal Server Error",
                &format!("journal save failed: {e}"),
            );
            return;
        }
        fund_guard.armed = false;

        let resp = format!(
            r#"{{"ok":true,"swap_id":"{}","btc_funding_txid":"{}","btc_funding_vout":{},"btc_funding_sats":{},"btc_funding_height":{},"phase":"{}"}}"#,
            hex::encode(&swap_id),
            json_escape(&expected_txid),
            expected_vout,
            btc_amount_sats,
            start_height,
            phase.as_str(),
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("POST /swap/claim_presig ") {
        let (Some(id_hex), Some(dest_spk_hex)) = (
            extract_json_str(&body, "swap_id"),
            extract_json_str(&body, "btc_claim_dest_spk"),
        ) else {
            write_error(
                stream,
                "400 Bad Request",
                "missing swap_id or btc_claim_dest_spk in claim_presig",
            );
            return;
        };
        let (Ok(id_v), Ok(dest_spk)) = (hex::decode(&id_hex), hex::decode(&dest_spk_hex)) else {
            write_error(stream, "400 Bad Request", "invalid hex in claim_presig");
            return;
        };
        if id_v.len() != 32 {
            write_error(stream, "400 Bad Request", "swap_id must be 32 bytes");
            return;
        }
        if classify_omni_dest_script(&dest_spk) == OmniDestKind::Other {
            write_error(
                stream,
                "400 Bad Request",
                "btc_claim_dest_spk must be a standard P2PKH/P2SH/P2WPKH/P2WSH/P2TR scriptPubKey",
            );
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let req_fee_opt = extract_json_u64(&body, "btc_fee_sats");

        let (
            rec_snapshot,
            internal_sk,
            btc_network,
            maker_refund_xonly,
            csv_refund_blocks,
            btc_amount_sats,
            expected_xmr_piconero,
            fee_sats,
            live_snapshot,
            xmr_rpc_mutex,
            swap_view_sk_le,
        ) = {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            if !matches!(st.asset_mode, SwapAssetMode::L1Btc) {
                write_error(stream, "400 Bad Request", "maker is not in l1_btc swap mode");
                return;
            }
            let Some(rec) = st.records.get(&swap_id) else {
                write_error(stream, "404 Not Found", "unknown swap_id");
                return;
            };
            if rec.claimed {
                write_error(stream, "409 Conflict", "swap already settled");
                return;
            }
            if !accepts_funding_updates(rec.journal_phase) {
                write_error(stream, "409 Conflict", "swap already in claim settlement; funding state is frozen");
                return;
            }
            let default_fee = st
                .live
                .as_ref()
                .map(|l| l.btc_fee_sats)
                .unwrap_or(DEFAULT_BTC_REFUND_FEE_SATS);
            let fee_sats = req_fee_opt.unwrap_or(default_fee);
            if fee_sats < 141 || st.config.btc_amount_sats.saturating_sub(fee_sats) < 546 {
                write_error(
                    stream,
                    "400 Bad Request",
                    "btc_fee_sats out of bounds (must be >= 141 sats and leave >= 546 sats above dust)",
                );
                return;
            }
            if rec.live_claim_presig_issued {
                if rec.btc_claim_dest_spk.as_deref() == Some(dest_spk.as_slice())
                    && rec.btc_claim_fee_sats == Some(fee_sats)
                {
                    let resp = format!(
                        r#"{{"ok":true,"swap_id":"{}","claim_sighash":"{}","presig_r":"{}","presig_s_hat":"{}","presig_negated_t":{}}}"#,
                        hex::encode(&swap_id),
                        hex::encode(&rec.claim_sighash),
                        hex::encode(&rec.presig.r_compressed),
                        hex::encode(&rec.presig.s_hat),
                        rec.presig.negated_t,
                    );
                    write_json(stream, "200 OK", &resp);
                    return;
                }
                write_error(
                    stream,
                    "409 Conflict",
                    "live claim_presig already issued for a different destination or fee",
                );
                return;
            }
            if !rec.btc_funding_broadcast
                || rec.btc_funding_txid.is_none()
                || rec.btc_funding_vout.is_none()
            {
                write_error(
                    stream,
                    "409 Conflict",
                    "BTC lock must be funded and broadcast before requesting live claim_presig",
                );
                return;
            }
            if rec.agg_internal_claim && rec.refund_presig.is_none() {
                write_error(
                    stream,
                    "409 Conflict",
                    "refund_presig must be registered before requesting live claim_presig",
                );
                return;
            }
            if rec.xmr_lock_txid.is_none() {
                write_error(
                    stream,
                    "409 Conflict",
                    "XMR lock funding must be registered (POST /swap/fund) before requesting live claim_presig",
                );
                return;
            }
            (
                rec.clone(),
                st.config.internal_sk,
                st.config.btc_network,
                st.config.refund_xonly,
                st.config.csv_refund_blocks,
                st.config.btc_amount_sats,
                st.config.xmr_amount_piconero,
                fee_sats,
                st.live.clone(),
                st.xmr_rpc_mutex.clone(),
                st.per_swap_view_keys(&swap_id).map(|(sk, _)| sk),
            )
        };

        // Fail closed: NEVER issue a real BIP-341 BTC claim adaptor pre-signature without
        // verifying Taker's Monero lock confirmations via a live monero-wallet-rpc backend!
        let (live, xmr_rpc) = match live_snapshot.as_ref().and_then(|l| l.xmr_rpc.as_ref().map(|x| (l, x))) {
            Some(pair) => pair,
            None => {
                write_error(
                    stream,
                    "503 Service Unavailable",
                    "maker requires live monero-wallet-rpc (--xmr-rpc) to verify XMR lock confirmations before issuing live claim_presig",
                );
                return;
            }
        };
        {
            let Some(mut view_sk_le) = swap_view_sk_le else {
                write_error(
                    stream,
                    "503 Service Unavailable",
                    "maker missing per-swap view secret to verify XMR lock confirmations",
                );
                return;
            };
            let restore_height = rec_snapshot.xmr_restore_height.unwrap_or(0);
            let watch_wallet = format!("maker-btc-watch-{}", &hex::encode(&swap_id)[..16]);
            let mut view_sk_hex = hex::encode(&view_sk_le);
            zeroize_bytes(&mut view_sk_le);
            let poll_res = {
                let _xmr_guard = xmr_rpc_mutex.lock().unwrap_or_else(|e| e.into_inner());
                let gen_res = xmr_rpc.generate_from_keys(
                    &watch_wallet,
                    &rec_snapshot.xmr_lock_address,
                    "",
                    &view_sk_hex,
                    "",
                    restore_height,
                );
                unsafe {
                    zeroize_bytes(view_sk_hex.as_bytes_mut());
                }
                if let Err(e) = gen_res {
                    Err(SwapError::Rpc(format!(
                        "monero watch-wallet provisioning failed: {e}"
                    )))
                } else {
                    let r = poll_xmr_lock_confirmations(
                        xmr_rpc,
                        &rec_snapshot.xmr_lock_address,
                        expected_xmr_piconero,
                        live.xmr_min_confs,
                        Duration::from_millis(50),
                        Duration::from_secs(5),
                    );
                    let _ = xmr_rpc.close_wallet();
                    r
                }
            };
            if let Err(e) = poll_res {
                write_error(
                    stream,
                    "400 Bad Request",
                    &format!(
                        "monero lock funding unconfirmed at {}: {e}",
                        rec_snapshot.xmr_lock_address
                    ),
                );
                return;
            }
        }

        let Some(taker_refund_xonly) = rec_snapshot.taker_refund_xonly else {
            write_error(stream, "409 Conflict", "swap has no Taproot dual-refund leg");
            return;
        };
        let desc = match TaprootLockDescriptor::derive_dual_refund(
            btc_network,
            rec_snapshot.btc_internal_xonly,
            maker_refund_xonly,
            taker_refund_xonly,
            csv_refund_blocks,
        ) {
            Ok(d) => d,
            Err(e) => {
                write_error(stream, "500 Internal Server Error", &e.to_string());
                return;
            }
        };
        if desc.output_xonly != rec_snapshot.btc_output_xonly
            || desc.address != rec_snapshot.btc_p2tr_address
        {
            write_error(
                stream,
                "500 Internal Server Error",
                "re-derived Taproot descriptor mismatch",
            );
            return;
        }
        let funding_outpoint = match OutPoint::from_display_hex(
            rec_snapshot.btc_funding_txid.as_deref().unwrap_or_default(),
            rec_snapshot.btc_funding_vout.unwrap_or(0),
        ) {
            Ok(op) => op,
            Err(e) => {
                write_error(
                    stream,
                    "500 Internal Server Error",
                    &format!("invalid recorded btc_funding_txid: {e}"),
                );
                return;
            }
        };
        let Some(t_secp_pt) = parse_secp_compressed(&rec_snapshot.t_secp) else {
            write_error(stream, "500 Internal Server Error", "invalid recorded t_secp");
            return;
        };

        let leg = BitcoinTaprootLeg {
            descriptor: desc.clone(),
            funding_outpoint,
            funding_amount_sats: btc_amount_sats,
            funding_confirmations: 0,
            min_confs: 1,
            claim_dest_script_pubkey: dest_spk.clone(),
            refund_dest_script_pubkey: p2tr_spk_from_xonly(&maker_refund_xonly),
            fee_sats,
            adaptor_point: t_secp_pt,
            adaptor_presig: rec_snapshot.presig.clone(),
            maker_refund_sk: None,
            agg_internal_claim: true,
        };
        let real_claim_sighash = match leg.claim_sighash() {
            Ok(sh) => sh,
            Err(e) => {
                write_error(stream, "400 Bad Request", &e.to_string());
                return;
            }
        };

        let mut nonce_seed = [0u8; 32];
        fill_os_random(&mut nonce_seed);
        let presig_res = bip340_adaptor_presign_agg_internal(
            internal_sk,
            t_secp_pt,
            Some(&desc.merkle_root),
            &real_claim_sighash,
            &nonce_seed,
        );
        zeroize_bytes(&mut nonce_seed);
        let real_presig = match presig_res {
            Ok(p) => p,
            Err(e) => {
                write_error(stream, "500 Internal Server Error", &e);
                return;
            }
        };

        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.records.get_mut(&swap_id) else {
            write_error(stream, "404 Not Found", "unknown swap_id");
            return;
        };
        if rec.claimed {
            write_error(stream, "409 Conflict", "swap already settled");
            return;
        }
        if !accepts_funding_updates(rec.journal_phase) {
            write_error(stream, "409 Conflict", "swap already in claim settlement; funding state is frozen");
            return;
        }
        // Re-check the funding gate against current state before
        // persisting XmrFunded: the snapshot check ran before the
        // unlocked verification above.
        if !rec.btc_funding_broadcast || rec.xmr_lock_txid.is_none() {
            write_error(
                stream,
                "409 Conflict",
                "BTC lock must be funded and broadcast before requesting live claim_presig",
            );
            return;
        }
        if rec.live_claim_presig_issued {
            if rec.btc_claim_dest_spk.as_deref() == Some(dest_spk.as_slice())
                && rec.btc_claim_fee_sats == Some(fee_sats)
            {
                let resp = format!(
                    r#"{{"ok":true,"swap_id":"{}","claim_sighash":"{}","presig_r":"{}","presig_s_hat":"{}","presig_negated_t":{}}}"#,
                    hex::encode(&swap_id),
                    hex::encode(&rec.claim_sighash),
                    hex::encode(&rec.presig.r_compressed),
                    hex::encode(&rec.presig.s_hat),
                    rec.presig.negated_t,
                );
                write_json(stream, "200 OK", &resp);
                return;
            }
            write_error(
                stream,
                "409 Conflict",
                "live claim_presig already issued for a different destination or fee",
            );
            return;
        }
        let prev_claim_sighash = rec.claim_sighash;
        let prev_presig = rec.presig.clone();
        let prev_btc_claim_dest_spk = rec.btc_claim_dest_spk.clone();
        let prev_btc_claim_fee_sats = rec.btc_claim_fee_sats;
        let prev_live_claim_presig_issued = rec.live_claim_presig_issued;
        rec.claim_sighash = real_claim_sighash;
        rec.presig = real_presig.clone();
        rec.btc_claim_dest_spk = Some(dest_spk);
        rec.btc_claim_fee_sats = Some(fee_sats);
        rec.live_claim_presig_issued = true;
        if let Err(e) =
            st.transition_and_persist(&swap_id, SwapPhase::XmrFunded, PersistScrub::Keep)
        {
            if let Some(rec) = st.records.get_mut(&swap_id) {
                rec.claim_sighash = prev_claim_sighash;
                rec.presig = prev_presig;
                rec.btc_claim_dest_spk = prev_btc_claim_dest_spk;
                rec.btc_claim_fee_sats = prev_btc_claim_fee_sats;
                rec.live_claim_presig_issued = prev_live_claim_presig_issued;
            }
            write_error(
                stream,
                "500 Internal Server Error",
                &format!("journal save failed: {e}"),
            );
            return;
        }
        let resp = format!(
            r#"{{"ok":true,"swap_id":"{}","claim_sighash":"{}","presig_r":"{}","presig_s_hat":"{}","presig_negated_t":{}}}"#,
            hex::encode(&swap_id),
            hex::encode(&real_claim_sighash),
            hex::encode(&real_presig.r_compressed),
            hex::encode(&real_presig.s_hat),
            real_presig.negated_t,
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("POST /swap/fund ") {
        let Some(id_hex) = extract_json_str(&body, "swap_id") else {
            write_error(stream, "400 Bad Request", "missing swap_id in fund");
            return;
        };
        let Ok(id_v) = hex::decode(&id_hex) else {
            write_error(stream, "400 Bad Request", "invalid swap_id hex");
            return;
        };
        if id_v.len() != 32 {
            write_error(stream, "400 Bad Request", "swap_id must be 32 bytes");
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let btc_txid = match extract_json_str(&body, "btc_funding_txid") {
            Some(txid) => match validate_txid_hex(&txid) {
                Ok(v) => Some(v),
                Err(msg) => {
                    write_error(stream, "400 Bad Request", msg);
                    return;
                }
            },
            None => None,
        };
        let btc_vout = match extract_json_u64(&body, "btc_funding_vout") {
            Some(v) => match u32::try_from(v) {
                Ok(vout) => Some(vout),
                Err(_) => {
                    write_error(stream, "400 Bad Request", "btc_funding_vout overflow");
                    return;
                }
            },
            None => None,
        };
        let xmr_txid = match extract_json_str(&body, "xmr_lock_txid") {
            Some(txid) => match validate_txid_hex(&txid) {
                Ok(v) => Some(v),
                Err(msg) => {
                    write_error(stream, "400 Bad Request", msg);
                    return;
                }
            },
            None => None,
        };
        let xmr_height = extract_json_u64(&body, "xmr_restore_height");
        // A caller-supplied `btc_funding_height` is never trusted:
        // it drives CSV refund maturity and the funding-spend scan
        // start, so pinning an attacker-chosen value (e.g. u64::MAX)
        // would permanently suppress refunds and claim discovery.
        // The height is derived from the chain below when funding
        // verifies, and left unset otherwise (recovery backfills it
        // from `gettxout`); any value sent here is ignored.
        let _caller_btc_height = extract_json_u64(&body, "btc_funding_height");

        if btc_txid.is_none() && xmr_txid.is_none() {
            write_error(
                stream,
                "400 Bad Request",
                "at least one of btc_funding_txid or xmr_lock_txid is required",
            );
            return;
        }
        // Fail fast on records this endpoint must never mutate
        // (shielded-pool, claim-settling, or funding in flight)
        // before spending an on-chain verification RPC; the same
        // check runs again under the lock before any mutation.
        {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rec) = st.records.get(&swap_id) {
                let is_shielded_pool =
                    matches!(st.asset_mode, SwapAssetMode::ShieldedPool { .. });
                if let Some(msg) = fund_route_conflict(is_shielded_pool, rec) {
                    write_error(stream, "409 Conflict", msg);
                    return;
                }
            }
        }
        // Verify claimed BTC funding on chain before it may mark the
        // swap funded. With a live bitcoind backend this is a hard
        // check (UTXO exists, pays the expected lock script and
        // exactly the quoted amount, enough confirmations); failure
        // rejects the call without recording anything. Without a
        // backend the outpoint is still recorded (the refund-presig
        // sighash binds to it) but never marked broadcast/funded, so
        // the claim_presig gate stays closed.
        let mut btc_funding_verified = false;
        let mut verified_btc_height: Option<u64> = None;
        if let Some(txid) = &btc_txid {
            let snap = {
                let st = state.lock().unwrap_or_else(|e| e.into_inner());
                st.records.get(&swap_id).map(|rec| {
                    (
                        p2tr_spk_from_xonly(&rec.btc_output_xonly),
                        rec.btc_funding_vout,
                        rec.btc_p2tr_address.clone(),
                        st.config.btc_amount_sats,
                        st.asset_mode.clone(),
                        st.live.as_ref().and_then(|l| {
                            l.btc_rpc.clone().map(|rpc| (rpc, l.btc_min_confs))
                        }),
                    )
                })
            };
            if let Some((expected_spk, recorded_vout, lock_address, expected_sats, asset_mode, rpc_opt)) = snap {
                // L1Omni funding must verify the Omni property id
                // and amount via Omni RPC; without a live
                // bitcoind/omnicored backend that cannot be done
                // cleanly, so the route refuses outright instead of
                // recording an unverifiable Omni lock.
                if matches!(asset_mode, SwapAssetMode::L1Omni { .. }) && rpc_opt.is_none() {
                    write_error(
                        stream,
                        "503 Service Unavailable",
                        "maker requires live omnicored RPC (--btc-rpc) to verify Omni property funding",
                    );
                    return;
                }
                if let Some((btc_rpc, min_confs)) = rpc_opt {
                    let Some(vout) = btc_vout.or(recorded_vout) else {
                        write_error(
                            stream,
                            "400 Bad Request",
                            "btc_funding_vout required to verify BTC funding on chain",
                        );
                        return;
                    };
                    // Query the tip BEFORE `gettxout`: the derived
                    // funding height is then conservative (a block
                    // arriving between the calls can only
                    // underestimate it by one, never push the CSV /
                    // claim-scan window past the real funding block).
                    let tip = match btc_rpc.get_block_count() {
                        Ok(tip) => tip,
                        Err(e) => {
                            write_error(
                                stream,
                                "400 Bad Request",
                                &format!("btc funding verification failed: {e}"),
                            );
                            return;
                        }
                    };
                    let txout = match btc_rpc.get_tx_out(txid, vout) {
                        Ok(info) => info,
                        Err(e) => {
                            write_error(
                                stream,
                                "400 Bad Request",
                                &format!("btc funding verification failed: {e}"),
                            );
                            return;
                        }
                    };
                    if let Err(msg) = check_btc_funding_txout(
                        txout.as_ref(),
                        &expected_spk,
                        expected_sats,
                        min_confs,
                    ) {
                        write_error(stream, "400 Bad Request", &msg);
                        return;
                    }
                    // L1Omni asset binding: the carrier-dust UTXO
                    // alone proves nothing about Omni tokens. The
                    // lock address must hold at least the quoted
                    // property amount AND the funding transaction
                    // itself must be a valid Omni transfer of that
                    // property/amount at the confirmation floor.
                    // Any gap fails closed before anything is
                    // recorded.
                    if let SwapAssetMode::L1Omni {
                        property_id,
                        property_amount,
                    } = asset_mode
                    {
                        let omni_ok = (|| -> Result<bool, String> {
                            let bal = btc_rpc
                                .omni_get_balance_atomic(&lock_address, property_id)
                                .map_err(|e| format!("omni funding verification failed: {e}"))?;
                            if bal < property_amount {
                                return Ok(false);
                            }
                            match btc_rpc
                                .omni_get_transaction_info(txid)
                                .map_err(|e| format!("omni funding verification failed: {e}"))?
                            {
                                Some((valid, pid, amt, confs)) => Ok(valid
                                    && pid == property_id
                                    && amt >= property_amount
                                    && confs >= min_confs.max(1)),
                                None => Ok(false),
                            }
                        })();
                        match omni_ok {
                            Ok(true) => {}
                            Ok(false) => {
                                write_error(
                                    stream,
                                    "400 Bad Request",
                                    "omni funding verification failed: lock address does not hold the quoted property amount in a valid confirmed Omni transfer",
                                );
                                return;
                            }
                            Err(msg) => {
                                write_error(stream, "400 Bad Request", &msg);
                                return;
                            }
                        }
                    }
                    // Derive the authoritative funding height from
                    // the chain (tip minus confirmations-1, matching
                    // recovery's backfill) — never the caller's.
                    let confirmations = txout.map(|i| i.confirmations).unwrap_or(0);
                    verified_btc_height =
                        Some(tip.saturating_sub(confirmations.saturating_sub(1)));
                    btc_funding_verified = true;
                }
            }
        }
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref new_xmr_txid) = xmr_txid {
            if st
                .records
                .iter()
                .any(|(k, r)| k != &swap_id && r.xmr_lock_txid.as_deref() == Some(new_xmr_txid.as_str()))
            {
                write_error(
                    stream,
                    "409 Conflict",
                    "xmr_lock_txid already claimed by another swap",
                );
                return;
            }
        }
        // One BTC funding outpoint funds exactly one swap: two
        // proposals can share a lock script, so the same confirmed
        // UTXO must never mark a second swap funded. Checked against
        // the ever-used registry (reloaded from the journal, so it
        // survives restarts and record eviction) and, defensively,
        // the in-memory records.
        if let Some(ref new_btc_txid) = btc_txid {
            let effective_vout = btc_vout.or_else(|| {
                st.records.get(&swap_id).and_then(|r| r.btc_funding_vout)
            });
            let claimed = btc_outpoint_claimed_by_other(
                &st.used_btc_funding_outpoints,
                &swap_id,
                new_btc_txid,
                effective_vout,
            ) || st.records.iter().any(|(k, r)| {
                k != &swap_id
                    && r.btc_funding_txid.as_deref() == Some(new_btc_txid.as_str())
                    && match (r.btc_funding_vout, effective_vout) {
                        (Some(a), Some(b)) => a == b,
                        // Unknown vout on either side: same txid is
                        // not provably a distinct outpoint.
                        _ => true,
                    }
            });
            if claimed {
                write_error(
                    stream,
                    "409 Conflict",
                    "btc funding outpoint already claimed by another swap",
                );
                return;
            }
        }
        let is_shielded_pool = matches!(st.asset_mode, SwapAssetMode::ShieldedPool { .. });
        // Split-borrow the record map and the outpoint registry so
        // the claim below can run while the record is borrowed.
        let MakerSwapState {
            records,
            used_btc_funding_outpoints,
            ..
        } = &mut *st;
        let Some(rec) = records.get_mut(&swap_id) else {
            write_error(stream, "404 Not Found", "unknown swap_id");
            return;
        };
        if rec.claimed {
            write_error(
                stream,
                "409 Conflict",
                "swap already settled; cannot update funding",
            );
            return;
        }
        // Re-check under the lock: the record may have become a
        // locked shielded swap, entered claim settlement, or
        // started funding preparation while verification ran.
        if let Some(msg) = fund_route_conflict(is_shielded_pool, rec) {
            write_error(stream, "409 Conflict", msg);
            return;
        }
        // 712-F2: never accept XMR funding for an aggregate-internal swap
        // whose refund pre-signature is not yet registered — the taker
        // must arm its refund path before any XMR moves.
        if xmr_txid.is_some() && rec.agg_internal_claim && rec.refund_presig.is_none() {
            write_error(
                stream,
                "409 Conflict",
                "refund presig required before XMR funding is accepted (POST /swap/refund_presig first)",
            );
            return;
        }
        if let (Some(existing), Some(new_txid)) = (&rec.btc_funding_txid, &btc_txid) {
            if existing != new_txid {
                write_error(
                    stream,
                    "409 Conflict",
                    "btc_funding_txid already recorded for swap",
                );
                return;
            }
        }
        if let (Some(existing), Some(new_vout)) = (rec.btc_funding_vout, btc_vout) {
            if existing != new_vout {
                write_error(
                    stream,
                    "409 Conflict",
                    "btc_funding_vout already recorded for swap",
                );
                return;
            }
        }
        if let (Some(existing), Some(new_txid)) = (&rec.xmr_lock_txid, &xmr_txid) {
            if existing != new_txid {
                write_error(
                    stream,
                    "409 Conflict",
                    "xmr_lock_txid already recorded for swap",
                );
                return;
            }
        }
        // Heights are pinned once recorded (checked before any
        // mutation below): overwriting them would break Monero
        // scanning or trick CSV/refund timing.
        if let (Some(existing), Some(new_h)) = (rec.xmr_restore_height, xmr_height) {
            if existing != new_h {
                write_error(stream, "409 Conflict", "xmr_restore_height already recorded for swap");
                return;
            }
        }
        // No caller-height pin check for BTC: the caller's height
        // is ignored entirely (see above); the recorded height
        // only ever comes from chain verification or preparation.
        // All pin checks passed: bind the outpoint to this swap in
        // the ever-used registry before mutating the record, so the
        // binding survives restarts (via the journal) and eviction.
        if let Some(ref new_btc_txid) = btc_txid {
            let effective_vout = btc_vout.or(rec.btc_funding_vout);
            if !claim_btc_funding_outpoint(
                used_btc_funding_outpoints,
                &swap_id,
                new_btc_txid,
                effective_vout,
            ) {
                write_error(
                    stream,
                    "409 Conflict",
                    "btc funding outpoint already claimed by another swap",
                );
                return;
            }
        }
        if let Some(txid) = btc_txid {
            rec.btc_funding_txid = Some(txid);
            // Only an on-chain-verified funding output (or the maker's
            // own `fund_btc` broadcast, which set this earlier) counts
            // as broadcast; mere registration never does.
            rec.btc_funding_broadcast = rec.btc_funding_broadcast || btc_funding_verified;
        }
        if let Some(vout) = btc_vout {
            rec.btc_funding_vout = Some(vout);
        }
        if let Some(txid) = xmr_txid {
            rec.xmr_lock_txid = Some(txid);
        }
        if let Some(h) = xmr_height {
            rec.xmr_restore_height = Some(h);
        }
        if rec.btc_funding_height.is_none() {
            if let Some(bh) = verified_btc_height {
                rec.btc_funding_height = Some(bh);
            }
        }
        // Forward-only target through the central transition
        // table: verified/broadcast funding advances to the funded
        // phase, anything else keeps the current phase. There is
        // no recomputation that can move the journal backward.
        let phase = if rec.btc_funding_broadcast {
            funded_phase_for(rec)
        } else {
            rec.journal_phase
        };
        if let Err(e) = st.transition_and_persist(&swap_id, phase, PersistScrub::Keep) {
            write_error(
                stream,
                "500 Internal Server Error",
                &format!("journal save failed: {e}"),
            );
            return;
        }
        write_json(
            stream,
            "200 OK",
            &format!(
                r#"{{"ok":true,"swap_id":"{}","phase":"{}"}}"#,
                hex::encode(&swap_id),
                phase.as_str()
            ),
        );
        return;
    }

    if req_line.starts_with("POST /swap/settle ") {
        let (Some(id_hex), Some(sig_hex)) = (
            extract_json_str(&body, "swap_id"),
            extract_json_str(&body, "bip340_sig"),
        ) else {
            write_error(stream, "400 Bad Request", "missing settle fields");
            return;
        };
        let mut claim_txid_opt = match extract_json_str(&body, "btc_claim_txid") {
            Some(txid) => match validate_txid_hex(&txid) {
                Ok(v) => Some(v),
                Err(msg) => {
                    write_error(stream, "400 Bad Request", msg);
                    return;
                }
            },
            None => None,
        };
        let mut claim_bhash_opt = match extract_json_str(&body, "btc_claim_block_hash") {
            Some(bh) => match validate_txid_hex(&bh) {
                Ok(v) => Some(v),
                Err(msg) => {
                    write_error(stream, "400 Bad Request", msg);
                    return;
                }
            },
            None => None,
        };
        let (Ok(id_v), Ok(sig_v)) = (hex::decode(&id_hex), hex::decode(&sig_hex)) else {
            write_error(stream, "400 Bad Request", "invalid hex in settle");
            return;
        };
        if id_v.len() != 32 || sig_v.len() != 64 {
            write_error(stream, "400 Bad Request", "invalid settle field lengths");
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let sig: [u8; 64] = sig_v.try_into().unwrap();

        let (rec_snapshot, live_snapshot, xmr_rpc_mutex, xmr_net, expected_xmr_piconero, mut maker_xmr_share_le, mut swap_view_sk_le, is_l1_btc) = {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(rec) = st.records.get(&swap_id) else {
                write_error(stream, "404 Not Found", "unknown swap_id");
                return;
            };
            (
                rec.clone(),
                st.live.clone(),
                st.xmr_rpc_mutex.clone(),
                st.config.xmr_network,
                st.config.xmr_amount_piconero,
                // Per-swap share bound to this record (CP-10a).
                rec.maker_xmr_spend_share_le,
                // Per-swap lock view secret for this record's lock (712-F4).
                st.per_swap_view_keys(&swap_id).map(|(sk, _)| sk),
                matches!(st.asset_mode, SwapAssetMode::L1Btc),
            )
        };

        // Live-swap settlement gate: once real BTC funding exists
        // (broadcast, or journaled write-ahead past `Proposed`),
        // the propose-time placeholder pre-signature is never
        // valid here for L1 BTC swaps. Settlement requires the real
        // claim pre-signature issued by `POST /swap/claim_presig` —
        // which itself verified confirmed XMR funding at the full
        // agreed amount — before any journal phase may advance.
        // L1 Omni swaps cannot call `/swap/claim_presig` (which is
        // L1Btc-only), so do not deadlock them on this flag.
        let has_real_funding = settle_requires_live_claim(&rec_snapshot);
        if is_l1_btc && has_real_funding && !rec_snapshot.live_claim_presig_issued {
            zeroize_bytes(&mut maker_xmr_share_le);
            write_error(
                stream,
                "409 Conflict",
                "live claim presig required before settling a funded swap (POST /swap/claim_presig first)",
            );
            return;
        }

        if !bip340_verify(&rec_snapshot.btc_output_xonly, &rec_snapshot.claim_sighash, &sig) {
            zeroize_bytes(&mut maker_xmr_share_le);
            write_error(stream, "400 Bad Request", "invalid BIP-340 claim signature");
            return;
        }
        // 712-F2: aggregate-internal records extract via the agg relation;
        // the legacy extractor remains only for pre-agg records.
        let extract_res = if rec_snapshot.agg_internal_claim {
            bip340_adaptor_extract_agg_internal(
                &rec_snapshot.presig,
                &sig,
                &rec_snapshot.btc_output_xonly,
                &rec_snapshot.claim_sighash,
            )
        } else {
            bip340_adaptor_extract(&rec_snapshot.presig, &sig)
        };
        let Ok(mut t_secp_scalar) = extract_res else {
            zeroize_bytes(&mut maker_xmr_share_le);
            write_error(stream, "400 Bad Request", "adaptor extraction failed");
            return;
        };
        // Map revealed secp256k1 scalar across curves and verify BOTH T_secp and T_ed!
        let extracted_ok = extract_cross_curve_scalar(
            t_secp_scalar,
            &rec_snapshot.t_secp,
            &rec_snapshot.t_ed,
        )
        .is_some();
        let mut t_be = t_secp_scalar.to_be_bytes();
        t_secp_scalar.zeroize();
        if !extracted_ok {
            zeroize_bytes(&mut t_be);
            zeroize_bytes(&mut maker_xmr_share_le);
            write_error(
                stream,
                "400 Bad Request",
                "extracted scalar failed cross-curve Ed25519 verification",
            );
            return;
        }

        let has_live_xmr_sweep = swap_view_sk_le.is_some()
            && live_snapshot
                .as_ref()
                .map(|l| l.xmr_rpc.is_some() && l.xmr_claim_dest_address.is_some())
                .unwrap_or(false);

        // Idempotent short-circuit: never re-run live RPCs or Monero sweep on duplicate settle.
        if rec_snapshot.claimed && (!has_live_xmr_sweep || rec_snapshot.xmr_sweep_txid.is_some()) {
            zeroize_bytes(&mut t_be);
            zeroize_bytes(&mut maker_xmr_share_le);
            let sweep_field = match &rec_snapshot.xmr_sweep_txid {
                Some(txid) => format!(r#","xmr_sweep_txid":"{}""#, json_escape(txid)),
                None => String::new(),
            };
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true{sweep_field}}}"#,
                hex::encode(&swap_id)
            );
            write_json(stream, "200 OK", &resp);
            return;
        }

        // Live-swap settlement proof: a funded swap may only enter
        // claim settlement with a claim txid verified on chain at
        // the sweep confirmation floor (yielding the
        // `ConfirmedSpendProof` that later authorizes wiping
        // recovery secrets) and, when a live XMR sweep will run,
        // with the Monero lock still holding at least the agreed
        // amount. All of this runs BEFORE `BtcClaimed` is
        // journaled, so a failed check moves nothing.
        let mut claim_proof: Option<ConfirmedSpendProof> = None;
        if has_real_funding {
            let Some(live) = &live_snapshot else {
                zeroize_bytes(&mut t_be);
                zeroize_bytes(&mut maker_xmr_share_le);
                write_error(stream, "503 Service Unavailable", "maker requires live backend to verify BTC claim before settling a funded swap");
                return;
            };
            let Some(btc_rpc) = &live.btc_rpc else {
                zeroize_bytes(&mut t_be);
                zeroize_bytes(&mut maker_xmr_share_le);
                write_error(stream, "503 Service Unavailable", "maker requires live bitcoind RPC to verify BTC claim before settling a funded swap");
                return;
            };
            // Resolve the claim txid: caller-supplied, else
            // discovered as the spend of the funding outpoint.
            if claim_txid_opt.is_none() {
                if let Some(ftxid) = &rec_snapshot.btc_funding_txid {
                    if let Ok(Some((found_txid, found_bh))) = btc_rpc
                        .find_spending_txid_with_block(
                            ftxid,
                            rec_snapshot.btc_funding_vout.unwrap_or(0),
                            rec_snapshot.btc_funding_height.unwrap_or(0),
                        )
                    {
                        claim_txid_opt = Some(found_txid);
                        if claim_bhash_opt.is_none() {
                            claim_bhash_opt = found_bh;
                        }
                    }
                }
            }
            let Some(claim_txid) = claim_txid_opt.clone() else {
                zeroize_bytes(&mut t_be);
                zeroize_bytes(&mut maker_xmr_share_le);
                write_error(stream, "409 Conflict", "btc claim txid required and no on-chain spend of the funding outpoint found; refusing to settle a funded swap");
                return;
            };
            let mut resolved_bhash = claim_bhash_opt.clone();
            if resolved_bhash.is_none()
                && btc_rpc.get_raw_transaction_confirmations(&claim_txid).is_err()
            {
                if let Some(ftxid) = &rec_snapshot.btc_funding_txid {
                    if let Ok(Some((found_txid, found_bh))) = btc_rpc
                        .find_spending_txid_with_block(
                            ftxid,
                            rec_snapshot.btc_funding_vout.unwrap_or(0),
                            rec_snapshot.btc_funding_height.unwrap_or(0),
                        )
                    {
                        if found_txid == claim_txid {
                            resolved_bhash = found_bh;
                        }
                    }
                }
            }
            // Bind the claim transaction to this swap's funding outpoint
            // so an unrelated confirmed Taproot transaction carrying the
            // adapted signature cannot authorize scrubbing recovery secrets.
            let (Some(ftxid), Some(fvout)) = (
                rec_snapshot.btc_funding_txid.as_deref(),
                rec_snapshot.btc_funding_vout,
            ) else {
                zeroize_bytes(&mut t_be);
                zeroize_bytes(&mut maker_xmr_share_le);
                write_error(
                    stream,
                    "409 Conflict",
                    "swap is missing funding outpoint; cannot verify claim spend",
                );
                return;
            };
            let Ok(target_outpoint) = OutPoint::from_display_hex(ftxid, fvout) else {
                zeroize_bytes(&mut t_be);
                zeroize_bytes(&mut maker_xmr_share_le);
                write_error(
                    stream,
                    "500 Internal Server Error",
                    "swap has invalid funding outpoint",
                );
                return;
            };
            let spends_funding_outpoint = btc_rpc
                .get_raw_transaction_hex_in_block(&claim_txid, resolved_bhash.as_deref())
                .ok()
                .and_then(|raw_hex| hex::decode(&raw_hex).ok())
                .and_then(|raw| mastercoin_wire::tx::Transaction::deserialize(&raw).ok())
                .map(|tx| {
                    tx.inputs
                        .iter()
                        .any(|inp| inp.previous_output == target_outpoint)
                })
                .unwrap_or(false);
            if !spends_funding_outpoint {
                zeroize_bytes(&mut t_be);
                zeroize_bytes(&mut maker_xmr_share_le);
                write_error(
                    stream,
                    "400 Bad Request",
                    "btc_claim_txid does not spend this swap's funding outpoint",
                );
                return;
            }
            if let Err(e) = crate::live::extract_secret_from_confirmed_taproot_tx_in_block(
                btc_rpc,
                &claim_txid,
                resolved_bhash.as_deref(),
                &rec_snapshot.btc_output_xonly,
                &rec_snapshot.claim_sighash,
                &rec_snapshot.presig,
                &rec_snapshot.t_secp,
                &rec_snapshot.t_ed,
                effective_btc_sweep_min_confs(live.btc_min_confs),
                Duration::from_millis(500),
                Duration::from_secs(30),
            ) {
                zeroize_bytes(&mut t_be);
                zeroize_bytes(&mut maker_xmr_share_le);
                write_error(stream, "400 Bad Request", &e.to_string());
                return;
            }
            match crate::live::observe_confirmed_spend(
                btc_rpc,
                &claim_txid,
                resolved_bhash.as_deref(),
                effective_btc_sweep_min_confs(live.btc_min_confs),
            ) {
                Ok(Some(proof)) => claim_proof = Some(proof),
                _ => {
                    zeroize_bytes(&mut t_be);
                    zeroize_bytes(&mut maker_xmr_share_le);
                    write_error(stream, "400 Bad Request", "btc claim not confirmed at the sweep confirmation floor");
                    return;
                }
            }
            // The Monero lock must still hold at least the agreed
            // amount before anything is swept or settled.
            if has_live_xmr_sweep {
                let xmr_rpc = live.xmr_rpc.as_ref().expect("live sweep backend");
                let mut view_sk_le = swap_view_sk_le.expect("live sweep view secret");
                let restore_height = rec_snapshot.xmr_restore_height.unwrap_or(0);
                let watch_wallet = format!("maker-settle-watch-{}", &hex::encode(&swap_id)[..16]);
                let mut view_sk_hex = hex::encode(&view_sk_le);
                zeroize_bytes(&mut view_sk_le);
                let poll_res = {
                    let _xmr_guard = xmr_rpc_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    let gen_res = xmr_rpc.generate_from_keys(
                        &watch_wallet,
                        &rec_snapshot.xmr_lock_address,
                        "",
                        &view_sk_hex,
                        "",
                        restore_height,
                    );
                    unsafe {
                        zeroize_bytes(view_sk_hex.as_bytes_mut());
                    }
                    if let Err(e) = gen_res {
                        Err(SwapError::Rpc(format!(
                            "monero watch-wallet provisioning failed: {e}"
                        )))
                    } else {
                        let r = poll_xmr_lock_confirmations(
                            xmr_rpc,
                            &rec_snapshot.xmr_lock_address,
                            expected_xmr_piconero,
                            live.xmr_min_confs,
                            Duration::from_millis(50),
                            Duration::from_secs(5),
                        );
                        let _ = xmr_rpc.close_wallet();
                        r
                    }
                };
                if let Err(e) = poll_res {
                    zeroize_bytes(&mut t_be);
                    zeroize_bytes(&mut maker_xmr_share_le);
                    write_error(
                        stream,
                        "400 Bad Request",
                        &format!(
                            "monero lock does not hold the agreed amount at {}: {e}",
                            rec_snapshot.xmr_lock_address
                        ),
                    );
                    return;
                }
                // The sweep below derives the spend wallet from the
                // same view secret; re-derive the snapshot copy it
                // consumed.
                swap_view_sk_le = {
                    let st = state.lock().unwrap_or_else(|e| e.into_inner());
                    st.per_swap_view_keys(&swap_id).map(|(sk, _)| sk)
                };
            }
        } else if let Some(live) = &live_snapshot {
            // Optional Stage E live on-chain witness verification
            // for never-funded (offline) swaps when the caller
            // supplies a claim txid (supports `-txindex=0` via
            // blockhash).
            if let (Some(claim_txid), Some(btc_rpc)) = (&claim_txid_opt, &live.btc_rpc) {
                let mut resolved_bhash = claim_bhash_opt;
                if resolved_bhash.is_none()
                    && btc_rpc.get_raw_transaction_confirmations(claim_txid).is_err()
                {
                    if let Some(ftxid) = &rec_snapshot.btc_funding_txid {
                        if let Ok(Some((found_txid, found_bh))) = btc_rpc
                            .find_spending_txid_with_block(
                                ftxid,
                                rec_snapshot.btc_funding_vout.unwrap_or(0),
                                rec_snapshot.btc_funding_height.unwrap_or(0),
                            )
                        {
                            if &found_txid == claim_txid {
                                resolved_bhash = found_bh;
                            }
                        }
                    }
                }
                if let Err(e) = crate::live::extract_secret_from_confirmed_taproot_tx_in_block(
                    btc_rpc,
                    claim_txid,
                    resolved_bhash.as_deref(),
                    &rec_snapshot.btc_output_xonly,
                    &rec_snapshot.claim_sighash,
                    &rec_snapshot.presig,
                    &rec_snapshot.t_secp,
                    &rec_snapshot.t_ed,
                    // F3: maker sweeps XMR only after the claim clears the sweep
                    // confirmation floor, regardless of a 1-conf backend config.
                    effective_btc_sweep_min_confs(live.btc_min_confs),
                    Duration::from_millis(500),
                    Duration::from_secs(30),
                ) {
                    zeroize_bytes(&mut t_be);
                    zeroize_bytes(&mut maker_xmr_share_le);
                    write_error(stream, "400 Bad Request", &e.to_string());
                    return;
                }
            }
        }

        // CRITICAL DURABILITY STEP: Persist `SwapPhase::BtcClaimed` WITH `adaptor_secret_be` to the
        // atomic disk journal BEFORE invoking `monero-wallet-rpc` so an RPC failure or crash can
        // never lose the revealed adaptor secret `t`!
        {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(rec) = st.records.get_mut(&swap_id) else {
                zeroize_bytes(&mut t_be);
                zeroize_bytes(&mut maker_xmr_share_le);
                write_error(stream, "404 Not Found", "unknown swap_id");
                return;
            };
            if rec.claimed && (!has_live_xmr_sweep || rec.xmr_sweep_txid.is_some()) {
                zeroize_bytes(&mut t_be);
                zeroize_bytes(&mut maker_xmr_share_le);
                let sweep_field = match &rec.xmr_sweep_txid {
                    Some(txid) => format!(r#","xmr_sweep_txid":"{}""#, json_escape(txid)),
                    None => String::new(),
                };
                let resp = format!(
                    r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true{sweep_field}}}"#,
                    hex::encode(&swap_id)
                );
                write_json(stream, "200 OK", &resp);
                return;
            }
            rec.extracted_ed_verified = true;
            if claim_txid_opt.is_some() {
                rec.btc_claim_txid = claim_txid_opt.clone();
            }
            rec.adaptor_secret_be = Some(t_be);
            if !has_live_xmr_sweep {
                rec.claimed = true;
            }
            if let Err(e) =
                st.transition_and_persist(&swap_id, SwapPhase::BtcClaimed, PersistScrub::Keep)
            {
                zeroize_bytes(&mut t_be);
                zeroize_bytes(&mut maker_xmr_share_le);
                write_error(
                    stream,
                    "500 Internal Server Error",
                    &format!("journal save failed: {e}"),
                );
                return;
            }
        }

        if !has_live_xmr_sweep {
            zeroize_bytes(&mut t_be);
            zeroize_bytes(&mut maker_xmr_share_le);
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true}}"#,
                hex::encode(&swap_id)
            );
            write_json(stream, "200 OK", &resp);
            return;
        }

        // Serialize `monero-wallet-rpc` sweeps on `xmr_rpc_mutex` across concurrent settle
        // requests so wallet open/generate + refresh + sweep_all can never race the single
        // active RPC wallet slot (a `monero-wallet-rpc` daemon has only one globally open
        // wallet at a time).
        let sweep_txid = {
            let _xmr_guard = xmr_rpc_mutex.lock().unwrap_or_else(|e| e.into_inner());
            {
                let st = state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(rec) = st.records.get(&swap_id) {
                    if rec.claimed && rec.xmr_sweep_txid.is_some() {
                        zeroize_bytes(&mut t_be);
                        zeroize_bytes(&mut maker_xmr_share_le);
                        let txid = rec.xmr_sweep_txid.as_deref().unwrap_or_default();
                        let resp = format!(
                            r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true,"xmr_sweep_txid":"{}"}}"#,
                            hex::encode(&swap_id),
                            json_escape(txid)
                        );
                        write_json(stream, "200 OK", &resp);
                        return;
                    }
                }
            }
            let live = live_snapshot.as_ref().unwrap();
            let xmr_rpc = live.xmr_rpc.as_ref().unwrap();
            let view_sk_le = swap_view_sk_le.unwrap();
            let dest_addr = live.xmr_claim_dest_address.as_ref().unwrap();
            let view_pk = rec_snapshot.xmr_lock_view_pk;
            let wallet_name = format!("maker-sweep-{}", &hex::encode(&swap_id)[..16]);
            let sweep_res = sweep_monero_lock_with_secret(
                xmr_rpc,
                xmr_net,
                &rec_snapshot.xmr_lock_spend_pk,
                &view_pk,
                Some(&maker_xmr_share_le),
                &view_sk_le,
                rec_snapshot.xmr_restore_height.unwrap_or(0),
                &wallet_name,
                "",
                dest_addr,
                &t_be,
                false,
                Duration::from_secs(2),
                Duration::from_secs(60),
            );
            zeroize_bytes(&mut t_be);
            zeroize_bytes(&mut maker_xmr_share_le);
            match sweep_res {
                Ok(txid) => txid,
                Err(e) => {
                    // Note: `SwapPhase::BtcClaimed` + `adaptor_secret_be` remain durably persisted in
                    // `SwapJournal` so a retry of `/swap/settle` or `mastercoin-swap resume` recovers!
                    write_error(stream, "502 Bad Gateway", &format!("xmr sweep failed: {e}"));
                    return;
                }
            }
        };

        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.records.get_mut(&swap_id) else {
            write_error(stream, "404 Not Found", "unknown swap_id");
            return;
        };
        rec.claimed = true;
        rec.xmr_sweep_txid = Some(sweep_txid.clone());
        if let Some(sec) = rec.adaptor_secret_be.as_mut() {
            zeroize_bytes(sec);
        }
        rec.adaptor_secret_be = None;
        // Recovery secrets are wiped from the journal only when
        // this settlement observed the BTC claim confirmed at the
        // floor (`claim_proof`), or when the swap never had live
        // BTC funding to recover; a funded swap without that
        // proof keeps its secrets (fail closed).
        let scrub = match claim_proof.as_ref() {
            Some(proof) => PersistScrub::ConfirmedSpend(proof),
            None if !has_real_funding => PersistScrub::SweptWithoutLiveFunding,
            None => PersistScrub::Keep,
        };
        if let Err(e) = st.transition_and_persist(&swap_id, SwapPhase::XmrSwept, scrub) {
            write_error(
                stream,
                "500 Internal Server Error",
                &format!("journal save failed: {e}"),
            );
            return;
        }

        let resp = format!(
            r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true,"xmr_sweep_txid":"{}"}}"#,
            hex::encode(&swap_id),
            json_escape(&sweep_txid)
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if let Some(rest) = req_line.strip_prefix("GET /swap/status/") {
        let id_hex = rest.split_whitespace().next().unwrap_or("");
        let Ok(id_v) = hex::decode(id_hex) else {
            write_error(stream, "400 Bad Request", "invalid swap_id hex");
            return;
        };
        if id_v.len() != 32 {
            write_error(stream, "400 Bad Request", "swap_id must be 32 bytes");
            return;
        }
        let swap_id: [u8; 32] = id_v.try_into().unwrap();
        let st = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.records.get(&swap_id).or_else(|| {
            st.records
                .values()
                .find(|r| r.shielded_swap_id == Some(swap_id))
        }) else {
            write_error(stream, "404 Not Found", "unknown swap_id");
            return;
        };
        let status = if rec.claimed {
            "claimed"
        } else if rec.shielded_swap_id.is_some() {
            "locked"
        } else {
            "proposed"
        };
        let resp = format!(
            r#"{{"swap_id":"{}","status":"{}","btc_p2tr_address":"{}","xmr_lock_address":"{}","cross_curve_secret_verified":{}}}"#,
            hex::encode(&swap_id),
            status,
            json_escape(&rec.btc_p2tr_address),
            json_escape(&rec.xmr_lock_address),
            rec.extracted_ed_verified
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("POST /swap/propose_shielded ") {
        let (Some(ts_hex), Some(te_hex), Some(dleq_hex), Some(taker_msc1)) = (
            extract_json_str(&body, "t_secp"),
            extract_json_str(&body, "t_ed"),
            extract_json_str(&body, "dleq_hex"),
            extract_json_str(&body, "taker_msc1_address"),
        ) else {
            write_error(stream, "400 Bad Request", "missing propose_shielded fields");
            return;
        };
        let (Ok(ts_v), Ok(te_v), Ok(dleq_v)) = (
            hex::decode(&ts_hex),
            hex::decode(&te_hex),
            hex::decode(&dleq_hex),
        ) else {
            write_error(stream, "400 Bad Request", "invalid hex in propose_shielded");
            return;
        };
        if ts_v.len() != 33 || te_v.len() != 32 {
            write_error(stream, "400 Bad Request", "invalid t_secp or t_ed length");
            return;
        }
        let t_secp: [u8; 33] = ts_v.try_into().unwrap();
        let t_ed: [u8; 32] = te_v.try_into().unwrap();

        if let Err(e) = ShieldedRecipient::decode_unified(&taker_msc1) {
            write_error(stream, "400 Bad Request", &format!("invalid taker_msc1_address: {e}"));
            return;
        }
        let proof = match decode_dleq_proof(&dleq_v) {
            Ok(p) => p,
            Err(e) => {
                write_error(stream, "400 Bad Request", &e.to_string());
                return;
            }
        };

        let addr_tag = sha256(taker_msc1.as_bytes());
        let proposal_id = compute_swap_id(&t_secp, &t_ed, &addr_tag);

        let (context_bytes, pool_addr, asset_id, shielded_amount, xmr_net, maker_xmr_spend_pk, xmr_view_pk_opt) = {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            let SwapAssetMode::ShieldedPool {
                ref pool_addr,
                asset_id,
                shielded_amount,
                ..
            } = st.asset_mode
            else {
                write_error(stream, "400 Bad Request", "maker is not in shielded swap mode");
                return;
            };
            if st.maker_shielded_wallet.is_none() {
                write_error(stream, "503 Service Unavailable", "maker shielded wallet not attached");
                return;
            }
            if st.records.contains_key(&proposal_id) || st.records.values().any(|r| r.t_secp == t_secp) {
                write_error(stream, "409 Conflict", "duplicate t_secp adaptor proposal");
                return;
            }
            (
                st.config.context.as_bytes().to_vec(),
                pool_addr.clone(),
                asset_id,
                shielded_amount,
                st.config.xmr_network,
                st.config.xmr_spend_pk_for_swap(&proposal_id),
                st.per_swap_view_keys(&proposal_id).map(|(_, pk)| pk),
            )
        };

        // 1. Verify 128-round cross-curve DLEQ proof OUTSIDE state mutex!
        if !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &context_bytes) {
            write_error(stream, "400 Bad Request", "invalid cross-curve DLEQ proof");
            return;
        }
        // 2. Derive 2-of-2 Monero lock spend key S_lock = S_maker + T_ed (prevents unilateral Taker spend!)
        let xmr_lock_spend_pk = match derive_2of2_monero_lock_spend_pk(&maker_xmr_spend_pk, &t_ed) {
            Ok(pk) => pk,
            Err(e) => {
                write_error(stream, "400 Bad Request", &e.to_string());
                return;
            }
        };
        let Some(xmr_view_pk) = xmr_view_pk_opt else {
            write_error(stream, "503 Service Unavailable", "maker has no lock view secret matching its quoted view key to convey to the taker");
            return;
        };
        let xmr_lock_addr = encode_monero_standard_address(xmr_net, &xmr_lock_spend_pk, &xmr_view_pk);

        // 3. Record proposal WITHOUT locking Maker's shielded notes yet!
        //    Maker only locks shielded funds on `POST /swap/lock_shielded` AFTER verifying
        //    confirmed Monero funding at `xmr_lock_addr` via `monero-wallet-rpc`.
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        if st.records.contains_key(&proposal_id) || st.records.values().any(|r| r.t_secp == t_secp) {
            write_error(stream, "409 Conflict", "duplicate t_secp adaptor proposal");
            return;
        }
        if !st.ensure_capacity() {
            write_error(stream, "503 Service Unavailable", "maker active swap capacity reached");
            return;
        }
        // CP-10a: same cross-swap spend-share reuse refusal as `/swap/propose`.
        if !st.claim_maker_xmr_spend_pk(&proposal_id, &maker_xmr_spend_pk) {
            write_error(
                stream,
                "409 Conflict",
                "maker Monero spend share already used by another swap",
            );
            return;
        }
        // Same per-swap lock-view-secret conveyance as `/swap/propose`
        // (712-F4): fail closed before recording a proposal whose XMR
        // lock the taker cannot scan.
        let Some((mut lock_view_sk_le, rec_view_pk)) = st.per_swap_view_keys(&proposal_id) else {
            write_error(
                stream,
                "503 Service Unavailable",
                "maker has no lock view secret matching its quoted view key to convey to the taker",
            );
            return;
        };
        let mut lock_view_hex = hex::encode(&lock_view_sk_le);
        zeroize_bytes(&mut lock_view_sk_le);
        // Same participant-token issuance as `/swap/propose`.
        let (mut participant_token, participant_token_hash) = generate_participant_token();
        let created_seq = st.alloc_seq();
        let rec = MakerSwapRecord {
            created_seq,
            created_at: Instant::now(),
            t_secp,
            t_ed,
            claim_sighash: addr_tag,
            btc_p2tr_address: taker_msc1.clone(),
            btc_output_xonly: [0u8; 32],
            xmr_lock_spend_pk,
            maker_xmr_spend_pk,
            maker_xmr_spend_share_le: st.config.xmr_spend_share_le_for_swap(&proposal_id),
            xmr_lock_address: xmr_lock_addr.clone(),
            xmr_lock_view_pk: rec_view_pk,
            btc_internal_xonly: st.config.internal_xonly(),
            agg_internal_claim: false,
            taker_refund_xonly: None,
            refund_presig: None,
            refund_presig_btc_outpoint: None,
            presig: Bip340AdaptorPreSig {
                r_compressed: [0x02; 33],
                s_hat: [0u8; 32],
                negated_t: false,
            },
            taker_msc1_address: Some(taker_msc1),
            shielded_lock_in_progress: false,
            shielded_swap_id: None,
            shielded_expected_pool_id: None,
            shielded_refund_epoch: None,
            journal_phase: SwapPhase::Proposed,
            claimed: false,
            extracted_ed_verified: false,
            btc_fund_in_progress: false,
            live_claim_presig_issued: false,
            btc_claim_dest_spk: None,
            btc_claim_fee_sats: None,
            staged_btc_funding_raw_hex: None,
            btc_funding_broadcast: false,
            btc_funding_txid: None,
            btc_funding_vout: None,
            btc_funding_height: None,
            btc_claim_txid: None,
            xmr_lock_txid: None,
            xmr_restore_height: None,
            xmr_sweep_txid: None,
            adaptor_secret_be: None,
            participant_token_hash: Some(participant_token_hash),
        };
        if let Err(e) = st.persist_record(&proposal_id, &rec, SwapPhase::Proposed) {
            // SAFETY: scrubbing the unsent view-secret hex before dropping it.
            unsafe {
                zeroize_bytes(lock_view_hex.as_bytes_mut());
                zeroize_bytes(participant_token.as_bytes_mut());
            }
            write_error(
                stream,
                "500 Internal Server Error",
                &format!("journal save failed: {e}"),
            );
            return;
        }
        st.records.insert(proposal_id, rec);

        let mut resp = format!(
            r#"{{"ok":true,"proposal_id":"{}","shielded_pool_addr":"{}","shielded_asset_id":{},"shielded_amount":{},"maker_xmr_spend_pk":"{}","xmr_lock_address":"{}","xmr_lock_view_pk":"{}","xmr_lock_view_sk_le":"{}","participant_token":"{}"}}"#,
            hex::encode(&proposal_id),
            json_escape(&pool_addr),
            asset_id,
            shielded_amount,
            hex::encode(&maker_xmr_spend_pk),
            json_escape(&xmr_lock_addr),
            hex::encode(&xmr_view_pk),
            lock_view_hex,
            participant_token
        );
        // SAFETY: zeroizing valid UTF-8 ASCII hex bytes with NULs before dropping String.
        unsafe {
            zeroize_bytes(lock_view_hex.as_bytes_mut());
            zeroize_bytes(participant_token.as_bytes_mut());
        }
        write_json(stream, "200 OK", &resp);
        // SAFETY: scrubbing the sent response buffer (it carries the view secret).
        unsafe {
            zeroize_bytes(resp.as_bytes_mut());
        }
        return;
    }

    if req_line.starts_with("POST /swap/lock_shielded ") {
        struct ShieldedLockInProgressGuard<'a> {
            state: &'a Arc<Mutex<MakerSwapState>>,
            proposal_id: [u8; 32],
            armed: bool,
        }
        impl<'a> Drop for ShieldedLockInProgressGuard<'a> {
            fn drop(&mut self) {
                if self.armed {
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(rec) = st.records.get_mut(&self.proposal_id) {
                        rec.shielded_lock_in_progress = false;
                    }
                }
            }
        }

        let Some(pid_hex) = extract_json_str(&body, "proposal_id") else {
            write_error(stream, "400 Bad Request", "missing proposal_id");
            return;
        };
        let Ok(pid_v) = hex::decode(&pid_hex) else {
            write_error(stream, "400 Bad Request", "invalid proposal_id hex");
            return;
        };
        if pid_v.len() != 32 {
            write_error(stream, "400 Bad Request", "proposal_id must be 32 bytes");
            return;
        }
        let proposal_id: [u8; 32] = pid_v.try_into().unwrap();
        let req_restore_height = extract_json_u64(&body, "xmr_restore_height");

        let (
            rec_snapshot,
            pool_addr,
            asset_id,
            shielded_amount,
            refund_delta,
            wallet_arc,
            socks5_opt,
            expected_xmr_piconero,
            live_snapshot,
            xmr_rpc_mutex,
            swap_view_sk_le,
        ) = {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            let (pool_addr, asset_id, shielded_amount, refund_delta) = match st.asset_mode {
                SwapAssetMode::ShieldedPool {
                    ref pool_addr,
                    asset_id,
                    shielded_amount,
                    refund_epoch_delta,
                } => (
                    pool_addr.clone(),
                    asset_id,
                    shielded_amount,
                    refund_epoch_delta.max(1),
                ),
                _ => {
                    write_error(stream, "400 Bad Request", "maker is not in shielded swap mode");
                    return;
                }
            };
            let Some(w_arc) = st.maker_shielded_wallet.clone() else {
                write_error(stream, "503 Service Unavailable", "maker shielded wallet not attached");
                return;
            };
            let socks5_opt = st.shielded_socks5_proxy.clone();
            let expected_xmr_piconero = st.config.xmr_amount_piconero;
            let live_snapshot = st.live.clone();
            let xmr_rpc_mutex = st.xmr_rpc_mutex.clone();

            let Some(rec) = st.records.get_mut(&proposal_id) else {
                write_error(stream, "404 Not Found", "unknown proposal_id");
                return;
            };
            // Idempotent short-circuit if already locked (before marking lock_in_progress!)
            if let (Some(sh_id), Some(exp_pool_id), Some(ref_ep)) = (
                rec.shielded_swap_id,
                rec.shielded_expected_pool_id,
                rec.shielded_refund_epoch,
            ) {
                let resp = format!(
                    r#"{{"ok":true,"proposal_id":"{}","shielded_swap_id":"{}","expected_pool_id":"{}","refund_epoch":{}}}"#,
                    hex::encode(&proposal_id),
                    hex::encode(&sh_id),
                    hex::encode(&exp_pool_id),
                    ref_ep
                );
                write_json(stream, "200 OK", &resp);
                return;
            }
            if rec.shielded_lock_in_progress {
                write_error(
                    stream,
                    "409 Conflict",
                    "shielded lock already in progress for proposal_id",
                );
                return;
            }
            rec.shielded_lock_in_progress = true;
            (
                rec.clone(),
                pool_addr,
                asset_id,
                shielded_amount,
                refund_delta,
                w_arc,
                socks5_opt,
                expected_xmr_piconero,
                live_snapshot,
                xmr_rpc_mutex,
                st.per_swap_view_keys(&proposal_id).map(|(sk, _)| sk),
            )
        };

        let mut lock_in_progress_guard = ShieldedLockInProgressGuard {
            state,
            proposal_id,
            armed: true,
        };

        // Fail closed unless Maker has a live `monero-wallet-rpc` + view key to verify Taker's
        // confirmed Monero lock at `xmr_lock_address` BEFORE exposing `AdaptorBalancePreSig` (`s_hat`)!
        let (xmr_rpc, mut view_sk_le, xmr_min_confs) = match live_snapshot {
            Some(ref l) if l.xmr_rpc.is_some() && swap_view_sk_le.is_some() => (
                l.xmr_rpc.as_ref().unwrap().clone(),
                swap_view_sk_le.unwrap(),
                l.xmr_min_confs,
            ),
            _ => {
                write_error(
                    stream,
                    "503 Service Unavailable",
                    "maker requires live monero-wallet-rpc and view key to verify XMR funding before locking shielded funds",
                );
                return;
            }
        };

        let restore_height = req_restore_height
            .or(rec_snapshot.xmr_restore_height)
            .unwrap_or(0);
        let watch_wallet = format!("maker-watch-{}", &hex::encode(&proposal_id)[..16]);
        let mut view_sk_hex = hex::encode(&view_sk_le);
        zeroize_bytes(&mut view_sk_le);

        // Serialize the entire `generate_from_keys` + `poll_xmr_lock_confirmations` session on
        // `xmr_rpc_mutex` because `monero-wallet-rpc` maintains only a single open active wallet!
        let xmr_txid = {
            let _xmr_guard = xmr_rpc_mutex.lock().unwrap_or_else(|e| e.into_inner());
            let gen_res = xmr_rpc.generate_from_keys(
                &watch_wallet,
                &rec_snapshot.xmr_lock_address,
                "",
                &view_sk_hex,
                "",
                restore_height,
            );
            unsafe {
                zeroize_bytes(view_sk_hex.as_bytes_mut());
            }
            if let Err(e) = gen_res {
                write_error(
                    stream,
                    "502 Bad Gateway",
                    &format!("monero watch-wallet provisioning failed: {e}"),
                );
                return;
            }
            let poll_res = poll_xmr_lock_confirmations(
                &xmr_rpc,
                &rec_snapshot.xmr_lock_address,
                expected_xmr_piconero,
                xmr_min_confs,
                Duration::from_millis(50),
                Duration::from_secs(5),
            );
            let _ = xmr_rpc.close_wallet();
            match poll_res {
                Ok((txid, _confs)) => txid,
                Err(e) => {
                    write_error(
                        stream,
                        "400 Bad Request",
                        &format!(
                            "monero lock funding unconfirmed at {}: {e}",
                            rec_snapshot.xmr_lock_address
                        ),
                    );
                    return;
                }
            }
        };

        // Enforce cross-proposal `xmr_lock_txid` uniqueness BEFORE locking any Maker shielded note!
        {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            if st
                .records
                .iter()
                .any(|(k, r)| k != &proposal_id && r.xmr_lock_txid.as_deref() == Some(xmr_txid.as_str()))
            {
                write_error(
                    stream,
                    "409 Conflict",
                    "xmr_lock_txid already claimed by another swap",
                );
                return;
            }
        }

        // Fetch pool `/v2/status` OUTSIDE `wallet_arc` mutex so other handlers never block on HTTP!
        let status_body = match http_request_via(
            &pool_addr,
            socks5_opt.as_deref(),
            "GET",
            "/v2/status",
            None,
            None,
        ) {
            Ok(b) => b,
            Err(e) => {
                write_error(stream, "502 Bad Gateway", &format!("pool status error: {e}"));
                return;
            }
        };
        let pool_id = match parse_json_hex32(&status_body, "pool_id") {
            Ok(pid) => pid,
            Err(e) => {
                write_error(stream, "502 Bad Gateway", &format!("pool_id error: {e}"));
                return;
            }
        };
        let Some(cur_ep_u64) = extract_json_u64(&status_body, "epoch") else {
            write_error(stream, "502 Bad Gateway", "missing epoch in /v2/status");
            return;
        };
        let Ok(cur_ep) = u32::try_from(cur_ep_u64) else {
            write_error(stream, "502 Bad Gateway", "pool epoch overflow");
            return;
        };
        let refund_epoch = cur_ep.saturating_add(refund_delta);

        let Some(ref taker_msc1) = rec_snapshot.taker_msc1_address else {
            write_error(stream, "500 Internal Server Error", "missing taker_msc1_address");
            return;
        };
        let taker_recipient = match ShieldedRecipient::decode_unified(taker_msc1) {
            Ok(r) => r,
            Err(e) => {
                write_error(stream, "400 Bad Request", &e);
                return;
            }
        };

        let lock = {
            let mut w = wallet_arc.lock().unwrap_or_else(|e| e.into_inner());
            match w.lock_adaptor_swap(
                &taker_recipient,
                asset_id,
                shielded_amount,
                &rec_snapshot.t_secp,
                refund_epoch,
                b"xmr-swap",
            ) {
                Ok(l) => l,
                Err(e) => {
                    write_error(stream, "400 Bad Request", &format!("shielded lock failed: {e}"));
                    return;
                }
            }
        };

        let sh_id = lock.swap_id;
        let final_refund_ep = lock.refund_epoch;
        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.records.get_mut(&proposal_id) else {
            write_error(stream, "404 Not Found", "unknown proposal_id");
            return;
        };
        rec.presig = Bip340AdaptorPreSig {
            r_compressed: lock.presig.r_total,
            s_hat: lock.presig.s_hat.to_be_bytes(),
            negated_t: false,
        };
        rec.shielded_lock_in_progress = false;
        rec.shielded_swap_id = Some(sh_id);
        rec.shielded_expected_pool_id = Some(pool_id);
        rec.shielded_refund_epoch = Some(final_refund_ep);
        rec.btc_funding_txid = Some(hex::encode(&sh_id));
        rec.btc_funding_vout = Some(0);
        rec.xmr_lock_txid = Some(xmr_txid);
        rec.xmr_restore_height = Some(restore_height);
        // Keep the ever-used outpoint registry in step with the
        // journal reload, which registers every journaled
        // btc_funding_txid (this synthetic shielded id included).
        st.used_btc_funding_outpoints
            .entry((hex::encode(&sh_id), Some(0)))
            .or_insert(proposal_id);
        if let Err(e) =
            st.transition_and_persist(&proposal_id, SwapPhase::XmrFunded, PersistScrub::Keep)
        {
            write_error(
                stream,
                "500 Internal Server Error",
                &format!("journal save failed: {e}"),
            );
            return;
        }
        lock_in_progress_guard.armed = false;

        let resp = format!(
            r#"{{"ok":true,"proposal_id":"{}","shielded_swap_id":"{}","expected_pool_id":"{}","refund_epoch":{}}}"#,
            hex::encode(&proposal_id),
            hex::encode(&sh_id),
            hex::encode(&pool_id),
            final_refund_ep
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    if req_line.starts_with("POST /swap/settle_shielded ") {
        let Some(id_hex) = extract_json_str(&body, "proposal_id")
            .or_else(|| extract_json_str(&body, "swap_id"))
        else {
            write_error(stream, "400 Bad Request", "missing proposal_id or swap_id");
            return;
        };
        let Ok(id_v) = hex::decode(&id_hex) else {
            write_error(stream, "400 Bad Request", "invalid swap_id hex");
            return;
        };
        if id_v.len() != 32 {
            write_error(stream, "400 Bad Request", "swap_id must be 32 bytes");
            return;
        }
        let query_id: [u8; 32] = id_v.try_into().unwrap();

        let (
            proposal_key,
            rec_snapshot,
            pool_addr,
            asset_id,
            shielded_amount,
            socks5_opt,
            live_snapshot,
            xmr_rpc_mutex,
            xmr_net,
            mut maker_xmr_share_le,
            swap_view_sk_le,
        ) = {
            let st = state.lock().unwrap_or_else(|e| e.into_inner());
            let SwapAssetMode::ShieldedPool {
                ref pool_addr,
                asset_id,
                shielded_amount,
                ..
            } = st.asset_mode
            else {
                write_error(stream, "400 Bad Request", "maker is not in shielded swap mode");
                return;
            };
            let found = st
                .records
                .get_key_value(&query_id)
                .map(|(k, r)| (*k, r.clone()))
                .or_else(|| {
                    st.records
                        .iter()
                        .find(|(_, r)| r.shielded_swap_id == Some(query_id))
                        .map(|(k, r)| (*k, r.clone()))
                });
            let Some((pkey, rec)) = found else {
                write_error(stream, "404 Not Found", "unknown proposal_id or shielded_swap_id");
                return;
            };
            let rec_share_le = rec.maker_xmr_spend_share_le;
            (
                pkey,
                rec,
                pool_addr.clone(),
                asset_id,
                shielded_amount,
                st.shielded_socks5_proxy.clone(),
                st.live.clone(),
                st.xmr_rpc_mutex.clone(),
                st.config.xmr_network,
                // Per-swap share bound to this record (CP-10a).
                rec_share_le,
                st.per_swap_view_keys(&pkey).map(|(sk, _)| sk),
            )
        };

        let Some(shielded_swap_id) = rec_snapshot.shielded_swap_id else {
            zeroize_bytes(&mut maker_xmr_share_le);
            write_error(
                stream,
                "409 Conflict",
                "shielded swap lock has not been created yet (call POST /swap/lock_shielded first)",
            );
            return;
        };
        let expected_pool_id = rec_snapshot.shielded_expected_pool_id.unwrap_or([0u8; 32]);

        if rec_snapshot.claimed {
            zeroize_bytes(&mut maker_xmr_share_le);
            let sweep_field = match &rec_snapshot.xmr_sweep_txid {
                Some(txid) => format!(r#","xmr_sweep_txid":"{}""#, json_escape(txid)),
                None => String::new(),
            };
            let resp = format!(
                r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true{sweep_field}}}"#,
                hex::encode(&shielded_swap_id)
            );
            write_json(stream, "200 OK", &resp);
            return;
        }

        // Authoritatively fetch the settled Schnorr balance signature from `ShieldedPoolServer`,
        // extract `t = s - s_hat (mod N)`, and verify cross-curve equality `t * G_ed == T_ed`!
        let leg = ShieldedPoolLeg {
            pool_addr,
            expected_pool_id,
            socks5_proxy: socks5_opt,
            swap_id: shielded_swap_id,
            asset_id,
            expected_amount: shielded_amount,
            t_secp: rec_snapshot.t_secp,
            expected_t_ed: Some(rec_snapshot.t_ed),
            taker_msc1_address: rec_snapshot.taker_msc1_address.clone().unwrap_or_default(),
            taker_wallet: None,
            maker_wallet: None,
        };
        let dummy_claim = ClaimArtifact {
            txid_or_hex: String::new(),
            revealed_secret: None,
        };
        let mut t_be = match leg.extract_secret_from_claim(&dummy_claim) {
            Ok(s) => s,
            Err(e) => {
                zeroize_bytes(&mut maker_xmr_share_le);
                write_error(stream, "400 Bad Request", &e.to_string());
                return;
            }
        };

        let mut xmr_sweep_txid: Option<String> = None;
        if let Some(live) = &live_snapshot {
            if let (Some(xmr_rpc), Some(view_sk_le), Some(dest_addr)) = (
                &live.xmr_rpc,
                swap_view_sk_le,
                &live.xmr_claim_dest_address,
            ) {
                let view_pk = rec_snapshot.xmr_lock_view_pk;
                let wallet_name =
                    format!("maker-shielded-sweep-{}", &hex::encode(&shielded_swap_id)[..16]);
                let sweep_res = {
                    let _xmr_guard = xmr_rpc_mutex.lock().unwrap_or_else(|e| e.into_inner());
                    sweep_monero_lock_with_secret(
                        xmr_rpc,
                        xmr_net,
                        &rec_snapshot.xmr_lock_spend_pk,
                        &view_pk,
                        Some(&maker_xmr_share_le),
                        &view_sk_le,
                        rec_snapshot.xmr_restore_height.unwrap_or(0),
                        &wallet_name,
                        "",
                        dest_addr,
                        &t_be,
                        false,
                        Duration::from_secs(2),
                        Duration::from_secs(60),
                    )
                };
                match sweep_res {
                    Ok(txid) => xmr_sweep_txid = Some(txid),
                    Err(e) => {
                        zeroize_bytes(&mut t_be);
                        zeroize_bytes(&mut maker_xmr_share_le);
                        write_error(stream, "502 Bad Gateway", &format!("xmr sweep failed: {e}"));
                        return;
                    }
                }
            }
        }
        zeroize_bytes(&mut t_be);
        zeroize_bytes(&mut maker_xmr_share_le);

        let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = st.records.get_mut(&proposal_key) else {
            write_error(stream, "404 Not Found", "unknown proposal_id");
            return;
        };
        let final_sweep_txid = if !rec.claimed {
            rec.claimed = true;
            rec.extracted_ed_verified = true;
            rec.xmr_sweep_txid = xmr_sweep_txid;
            let phase = if rec.xmr_sweep_txid.is_some() {
                SwapPhase::XmrSwept
            } else {
                SwapPhase::BtcClaimed
            };
            let sweep = rec.xmr_sweep_txid.clone();
            // The pool claim was extracted and cross-curve
            // verified above; that shielded settlement proof is
            // what authorizes wiping recovery secrets at the
            // terminal phase.
            let scrub = if phase == SwapPhase::XmrSwept {
                PersistScrub::ShieldedSettlement
            } else {
                PersistScrub::Keep
            };
            if let Err(e) = st.transition_and_persist(&proposal_key, phase, scrub) {
                write_error(
                    stream,
                    "500 Internal Server Error",
                    &format!("journal save failed: {e}"),
                );
                return;
            }
            sweep
        } else {
            rec.xmr_sweep_txid.clone()
        };

        let sweep_field = match final_sweep_txid {
            Some(txid) => format!(r#","xmr_sweep_txid":"{}""#, json_escape(&txid)),
            None => String::new(),
        };
        let resp = format!(
            r#"{{"ok":true,"swap_id":"{}","status":"claimed","cross_curve_secret_verified":true{sweep_field}}}"#,
            hex::encode(&shielded_swap_id)
        );
        write_json(stream, "200 OK", &resp);
        return;
    }

    write_error(stream, "404 Not Found", "not found");
}

/// Receipt returned by `POST /swap/fund_btc` once Maker locks BTC into the Taproot P2TR address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcFundingReceipt {
    pub txid: String,
    pub vout: u32,
    pub amount_sats: u64,
    pub start_height: Option<u64>,
}

/// Parameters for executing a live, crash-safe on-chain **BTC <-> XMR** swap as Taker.
#[derive(Clone)]
pub struct LiveBtcXmrTakerParams {
    pub btc_rpc: BitcoinRpcClient,
    pub xmr_rpc: MoneroWalletRpcClient,
    pub journal: SwapJournal,
    pub btc_claim_dest_spk: Vec<u8>,
    pub xmr_refund_dest_address: Option<String>,
    pub btc_min_confs: u64,
    pub xmr_min_confs: u64,
    pub btc_fee_sats: u64,
    pub maker_refund_fee_sats: u64,
    pub poll_interval: Duration,
    pub timeout: Duration,
}

/// Completed outcome of a live on-chain **BTC <-> XMR** Taker swap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveBtcXmrSwapOutcome {
    pub swap_id: [u8; 32],
    pub btc_network: TaprootNetwork,
    pub xmr_network: MoneroNetwork,
    pub btc_amount_sats: u64,
    pub xmr_amount_piconero: u64,
    pub btc_p2tr_address: String,
    pub xmr_lock_address: String,
    pub btc_funding_txid: String,
    pub btc_funding_vout: u32,
    pub xmr_lock_txid: String,
    pub xmr_restore_height: u64,
    pub btc_claim_txid: String,
    pub maker_notified: bool,
}

#[derive(Clone, Copy)]
enum MakerHttpAuth {
    None,
    Operator,
    Participant([u8; 32]),
}

/// Zero-dependency HTTP/1.1 (+ optional SOCKS5/Tor) Taker client for `MakerSwapServer`.
///
/// Credentials: participant tokens returned by the proposal calls are
/// remembered per swap and sent automatically on later per-swap calls.
/// Maker-operator calls (preparing/broadcasting BTC funding) use the
/// operator token set via [`Self::with_operator_token`]. Tokens are
/// redacted from `Debug` and never logged by this client.
#[derive(Clone)]
pub struct TakerSwapClient {
    pub maker_addr: String,
    pub socks5_proxy: Option<String>,
    operator_token: Option<String>,
    participant_tokens: Arc<Mutex<HashMap<[u8; 32], String>>>,
}

impl fmt::Debug for TakerSwapClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TakerSwapClient")
            .field("maker_addr", &self.maker_addr)
            .field("socks5_proxy", &self.socks5_proxy)
            .field("operator_token", &"[redacted]")
            .field("participant_tokens", &"[redacted]")
            .finish()
    }
}

impl Drop for TakerSwapClient {
    fn drop(&mut self) {
        if let Some(tok) = self.operator_token.as_mut() {
            // SAFETY: scrubbing ASCII hex token bytes before dropping the String.
            unsafe {
                zeroize_bytes(tok.as_bytes_mut());
            }
        }
    }
}

impl TakerSwapClient {
    pub fn new(maker_addr: impl Into<String>) -> Self {
        Self {
            maker_addr: maker_addr.into(),
            socks5_proxy: None,
            operator_token: None,
            participant_tokens: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    /// Supply the maker-operator token (64 hex chars) used for
    /// operator-only calls and as a fallback on per-swap calls with no
    /// remembered participant token. Callers should load it from the
    /// environment or a file, not from process arguments.
    pub fn with_operator_token(mut self, token: impl Into<String>) -> Self {
        self.operator_token = Some(token.into());
        self
    }

    /// Remember a participant token for `swap_id` (for clients that did
    /// not make the proposal call themselves, e.g. after a restart).
    pub fn with_participant_token(
        self,
        swap_id: [u8; 32],
        token: impl Into<String>,
    ) -> Self {
        self.set_participant_token(swap_id, token.into());
        self
    }

    /// Store (or replace) the participant token for `swap_id`.
    pub fn set_participant_token(&self, swap_id: [u8; 32], token: String) {
        if let Ok(mut map) = self.participant_tokens.lock() {
            map.insert(swap_id, token);
        }
    }

    /// The remembered participant token for `swap_id`, if any.
    pub fn participant_token_for(&self, swap_id: &[u8; 32]) -> Option<String> {
        self.participant_tokens
            .lock()
            .ok()
            .and_then(|map| map.get(swap_id).cloned())
    }

    fn auth_header_value(&self, auth: MakerHttpAuth) -> Option<String> {
        match auth {
            MakerHttpAuth::None => None,
            MakerHttpAuth::Operator => self.operator_token.clone(),
            MakerHttpAuth::Participant(swap_id) => self
                .participant_token_for(&swap_id)
                .or_else(|| self.operator_token.clone()),
        }
    }

    fn http_call(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, String), SwapError> {
        self.http_call_auth(method, path, body, MakerHttpAuth::None)
    }

    fn http_call_auth(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
        auth: MakerHttpAuth,
    ) -> Result<(u16, String), SwapError> {
        let payload = body.unwrap_or("");
        let mut auth_token = self.auth_header_value(auth);
        // Never interpolate an unvalidated token into a header line:
        // a malformed token with CR/LF would inject arbitrary headers.
        if let Some(tok) = auth_token.as_ref() {
            if token_bytes_from_hex(tok).is_none() {
                if let Some(t) = auth_token.as_mut() {
                    // SAFETY: scrubbing invalid token bytes before returning error.
                    unsafe {
                        zeroize_bytes(t.as_bytes_mut());
                    }
                }
                return Err(SwapError::Rpc(
                    "refusing to send invalid bearer token (must be 64 non-zero ASCII hex chars)"
                        .to_string(),
                ));
            }
        }
        let mut stream =
            connect_tcp_or_socks5(&self.maker_addr, self.socks5_proxy.as_deref(), 60_000)?;
        let mut auth_line = match &auth_token {
            Some(tok) => format!("Authorization: Bearer {tok}\r\n"),
            None => String::new(),
        };
        if let Some(tok) = auth_token.as_mut() {
            // SAFETY: scrubbing the cloned token once it is inside the request line.
            unsafe {
                zeroize_bytes(tok.as_bytes_mut());
            }
        }
        let mut req = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\n{auth_line}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                self.maker_addr,
                payload.len()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\n{auth_line}Connection: close\r\n\r\n",
                self.maker_addr
            )
        };
        let had_token = !auth_line.is_empty();
        if had_token {
            // SAFETY: scrubbing the header buffer that carried the token.
            unsafe {
                zeroize_bytes(auth_line.as_bytes_mut());
            }
        }
        let write_res = stream.write_all(req.as_bytes());
        if had_token {
            // SAFETY: scrubbing the request buffer that carried the token.
            unsafe {
                zeroize_bytes(req.as_bytes_mut());
            }
        }
        write_res.map_err(|e| SwapError::Rpc(format!("http write: {e}")))?;

        let max_resp = (MAX_HTTP_HEADER_BYTES + MAX_HTTP_BODY_BYTES) as u64;
        let mut raw = Vec::new();
        stream
            .take(max_resp + 1)
            .read_to_end(&mut raw)
            .map_err(|e| SwapError::Rpc(format!("http read: {e}")))?;
        if (raw.len() as u64) > max_resp {
            return Err(SwapError::Rpc("HTTP response from maker exceeded size limit".to_string()));
        }
        let text = String::from_utf8_lossy(&raw).to_string();
        let Some((hdr, resp_body)) = text.split_once("\r\n\r\n") else {
            return Err(SwapError::Rpc("malformed HTTP response from maker".to_string()));
        };
        let status_code = hdr
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        Ok((status_code, resp_body.to_string()))
    }

    /// Fetch per-swap status from `GET /swap/status/<swap_id>` using
    /// the remembered participant token (or the operator token).
    pub fn fetch_swap_status(&self, swap_id: &[u8; 32]) -> Result<String, SwapError> {
        let path = format!("/swap/status/{}", hex::encode(swap_id));
        let (code, body) =
            self.http_call_auth("GET", &path, None, MakerHttpAuth::Participant(*swap_id))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("status HTTP {code}: {body}")));
        }
        Ok(body)
    }

    /// Fetch live swap quote from `GET /swap/quote`.
    pub fn fetch_quote(&self) -> Result<MakerQuote, SwapError> {
        let (code, body) = self.http_call("GET", "/swap/quote", None)?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("quote HTTP {code}: {body}")));
        }
        let asset_mode = match extract_json_str(&body, "asset_mode").as_deref() {
            None | Some("l1_btc") => SwapAssetMode::L1Btc,
            Some("l1_omni") => {
                let pid = extract_json_u64(&body, "omni_property_id")
                    .ok_or_else(|| SwapError::Rpc("missing omni_property_id".into()))?;
                let property_id = u32::try_from(pid)
                    .map_err(|_| SwapError::Rpc("omni_property_id overflow".into()))?;
                let property_amount = extract_json_u64(&body, "omni_property_amount")
                    .ok_or_else(|| SwapError::Rpc("missing omni_property_amount".into()))?;
                SwapAssetMode::L1Omni {
                    property_id,
                    property_amount,
                }
            }
            Some("shielded") => {
                let pool_addr = extract_json_str(&body, "shielded_pool_addr")
                    .ok_or_else(|| SwapError::Rpc("missing shielded_pool_addr".into()))?;
                let aid = extract_json_u64(&body, "shielded_asset_id")
                    .ok_or_else(|| SwapError::Rpc("missing shielded_asset_id".into()))?;
                let asset_id = u32::try_from(aid)
                    .map_err(|_| SwapError::Rpc("shielded_asset_id overflow".into()))?;
                let shielded_amount = extract_json_u64(&body, "shielded_amount")
                    .ok_or_else(|| SwapError::Rpc("missing shielded_amount".into()))?;
                let rdelta = extract_json_u64(&body, "shielded_refund_epoch_delta").unwrap_or(4);
                let refund_epoch_delta = u32::try_from(rdelta)
                    .map_err(|_| SwapError::Rpc("shielded_refund_epoch_delta overflow".into()))?;
                SwapAssetMode::ShieldedPool {
                    pool_addr,
                    asset_id,
                    shielded_amount,
                    refund_epoch_delta,
                }
            }
            Some(other) => {
                return Err(SwapError::Rpc(format!("unknown asset_mode '{other}'")));
            }
        };
        let btc_net_s = extract_json_str(&body, "btc_network")
            .ok_or_else(|| SwapError::Rpc("missing btc_network".to_string()))?;
        let xmr_net_s = extract_json_str(&body, "xmr_network")
            .ok_or_else(|| SwapError::Rpc("missing xmr_network".to_string()))?;
        let csv_raw = extract_json_u64(&body, "csv_refund_blocks")
            .ok_or_else(|| SwapError::Rpc("missing csv_refund_blocks".to_string()))?;
        let csv_refund_blocks = u32::try_from(csv_raw)
            .map_err(|_| SwapError::Rpc("csv_refund_blocks exceeds u32::MAX".to_string()))?;
        Ok(MakerQuote {
            asset_mode,
            maker_internal_xonly: parse_json_hex32(&body, "maker_internal_xonly")?,
            maker_refund_xonly: parse_json_hex32(&body, "maker_refund_xonly")?,
            maker_xmr_spend_pk: parse_json_hex32(&body, "maker_xmr_spend_pk")?,
            maker_xmr_view_pk: parse_json_hex32(&body, "maker_xmr_view_pk")?,
            btc_network: parse_btc_net_str(&btc_net_s)?,
            xmr_network: parse_xmr_net_str(&xmr_net_s)?,
            btc_amount_sats: extract_json_u64(&body, "btc_amount_sats")
                .ok_or_else(|| SwapError::Rpc("missing btc_amount_sats".to_string()))?,
            xmr_amount_piconero: extract_json_u64(&body, "xmr_amount_piconero")
                .ok_or_else(|| SwapError::Rpc("missing xmr_amount_piconero".to_string()))?,
            csv_refund_blocks,
            context: extract_json_str(&body, "context")
                .ok_or_else(|| SwapError::Rpc("missing context".to_string()))?,
        })
    }

    /// Submit `(T_secp, T_ed, dleq_proof, claim_sighash, taker_refund_xonly)`
    /// to `POST /swap/propose`. `swap_id` here is the taker proposal
    /// commitment ([`compute_swap_id`]); the response carries the
    /// authoritative nonce-bound `swap_id` (742-F3) plus the maker
    /// spend-share DLEQ conveyance (742-F2), both verified by the caller
    /// (nonce binding here, DLEQ via [`verify_maker_share_conveyance`]).
    /// The taker refund x-only key is bound into
    /// the dual-key CSV refund leaf of the lock descriptor the maker
    /// derives in response (737-F2).
    pub fn propose_swap(
        &self,
        swap_id: &[u8; 32],
        t_secp: &[u8; 33],
        t_ed: &[u8; 32],
        proof: &CrossCurveDLEQProof,
        claim_sighash: &[u8; 32],
        taker_refund_xonly: &[u8; 32],
    ) -> Result<SwapProposalResponse, SwapError> {
        let dleq_bytes = encode_dleq_proof(proof)?;
        let req_body = format!(
            r#"{{"swap_id":"{}","t_secp":"{}","t_ed":"{}","dleq_hex":"{}","claim_sighash":"{}","taker_refund_xonly":"{}"}}"#,
            hex::encode(swap_id),
            hex::encode(t_secp),
            hex::encode(t_ed),
            hex::encode(&dleq_bytes),
            hex::encode(claim_sighash),
            hex::encode(taker_refund_xonly)
        );
        let (code, mut body) = self.http_call("POST", "/swap/propose", Some(&req_body))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("propose HTTP {code}: {body}")));
        }
        // The 200 body carries the lock view secret: parse it (required — a
        // maker that does not convey it leaves the taker unable to sweep an
        // XMR refund after an abort), then scrub the raw body.
        let parsed = (|| -> Result<SwapProposalResponse, SwapError> {
            let r_hex = extract_json_str(&body, "presig_r")
                .ok_or_else(|| SwapError::Rpc("missing presig_r".to_string()))?;
            let r_v = hex::decode(&r_hex).map_err(|e| SwapError::Rpc(e.to_string()))?;
            if r_v.len() != 33 {
                return Err(SwapError::Rpc("presig_r must be 33 bytes".to_string()));
            }
            let s_hat = parse_json_hex32(&body, "presig_s_hat")?;
            let negated_t = extract_json_bool(&body, "presig_negated_t").ok_or_else(|| {
                SwapError::Rpc("missing or invalid presig_negated_t".to_string())
            })?;
            // 742-F2/F3: the maker nonce and spend-share DLEQ conveyance
            // are required — a maker that omits them leaves the taker
            // unable to verify the authoritative swap_id or to build its
            // refund pre-signature without the maker's secret config.
            let maker_nonce = parse_json_hex32(&body, "maker_nonce").map_err(|_| {
                SwapError::Rpc(
                    "maker did not convey maker_nonce in propose response".to_string(),
                )
            })?;
            let share_secp_hex = extract_json_str(&body, "maker_share_secp").ok_or_else(|| {
                SwapError::Rpc(
                    "maker did not convey maker_share_secp in propose response".to_string(),
                )
            })?;
            let share_secp_v =
                hex::decode(&share_secp_hex).map_err(|e| SwapError::Rpc(e.to_string()))?;
            if share_secp_v.len() != 33 {
                return Err(SwapError::Rpc(
                    "maker_share_secp must be 33 bytes".to_string(),
                ));
            }
            let maker_share_secp: [u8; 33] = share_secp_v.try_into().unwrap();
            let share_dleq_hex = extract_json_str(&body, "maker_share_dleq").ok_or_else(|| {
                SwapError::Rpc(
                    "maker did not convey maker_share_dleq in propose response".to_string(),
                )
            })?;
            let share_dleq_v =
                hex::decode(&share_dleq_hex).map_err(|e| SwapError::Rpc(e.to_string()))?;
            let maker_share_dleq = decode_dleq_proof(&share_dleq_v).map_err(|e| {
                SwapError::Rpc(format!("maker conveyed invalid maker_share_dleq: {e}"))
            })?;
            let resp_swap_id = parse_json_hex32(&body, "swap_id")?;
            // The authoritative id must bind to exactly the commitment
            // this taker submitted, under the conveyed maker nonce.
            if resp_swap_id != compute_swap_id_with_maker_nonce(swap_id, &maker_nonce) {
                return Err(SwapError::Rpc(
                    "maker returned swap_id not bound to the submitted proposal commitment by maker_nonce"
                        .to_string(),
                ));
            }
            Ok(SwapProposalResponse {
                swap_id: resp_swap_id,
                maker_nonce,
                maker_share_secp,
                maker_share_dleq,
                btc_p2tr_address: extract_json_str(&body, "btc_p2tr_address")
                    .ok_or_else(|| SwapError::Rpc("missing btc_p2tr_address".to_string()))?,
                btc_output_xonly: parse_json_hex32(&body, "btc_output_xonly")?,
                maker_xmr_spend_pk: parse_json_hex32(&body, "maker_xmr_spend_pk").map_err(
                    |_| {
                        SwapError::Rpc(
                            "maker did not convey per-swap maker_xmr_spend_pk in propose response"
                                .to_string(),
                        )
                    },
                )?,
                xmr_lock_address: extract_json_str(&body, "xmr_lock_address")
                    .ok_or_else(|| SwapError::Rpc("missing xmr_lock_address".to_string()))?,
                xmr_lock_view_pk: parse_json_hex32(&body, "xmr_lock_view_pk").map_err(|_| {
                    SwapError::Rpc(
                        "maker did not convey per-swap xmr_lock_view_pk in propose response"
                            .to_string(),
                    )
                })?,
                xmr_lock_view_sk_le: parse_json_hex32(&body, "xmr_lock_view_sk_le")
                    .map_err(|_| {
                        SwapError::Rpc(
                            "maker did not convey xmr_lock_view_sk_le in propose response"
                                .to_string(),
                        )
                    })?,
                presig: Bip340AdaptorPreSig {
                    r_compressed: r_v.try_into().unwrap(),
                    s_hat,
                    negated_t,
                },
                participant_token: extract_json_str(&body, "participant_token")
                    .filter(|t| token_bytes_from_hex(t).is_some())
                    .ok_or_else(|| {
                        SwapError::Rpc(
                            "maker did not convey a valid participant_token in propose response"
                                .to_string(),
                        )
                    })?,
            })
        })();
        // SAFETY: scrubbing the response body (it carries the view secret).
        unsafe {
            zeroize_bytes(body.as_bytes_mut());
        }
        if let Ok(resp) = &parsed {
            self.set_participant_token(resp.swap_id, resp.participant_token.clone());
        }
        parsed
    }

    /// Register the refund adaptor pre-signature for the refund key bound
    /// at propose via `POST /swap/refund_presig` (required before the
    /// maker accepts XMR funding for the swap, 712-F2). The maker
    /// recomputes the canonical dual-refund sighash and pre-verifies the
    /// pre-signature before storing it (737-F3), so BTC funding must be
    /// registered first and `taker_refund_xonly` must be the exact key
    /// passed to [`Self::propose_swap`].
    pub fn submit_refund_presig(
        &self,
        swap_id: &[u8; 32],
        taker_refund_xonly: &[u8; 32],
        refund_presig: &Bip340AdaptorPreSig,
    ) -> Result<(), SwapError> {
        let req_body = format!(
            r#"{{"swap_id":"{}","taker_refund_xonly":"{}","refund_presig_r":"{}","refund_presig_s_hat":"{}","refund_presig_negated_t":{}}}"#,
            hex::encode(swap_id),
            hex::encode(taker_refund_xonly),
            hex::encode(&refund_presig.r_compressed),
            hex::encode(&refund_presig.s_hat),
            refund_presig.negated_t
        );
        let (code, body) = self.http_call_auth("POST", "/swap/refund_presig", Some(&req_body), MakerHttpAuth::Participant(*swap_id))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("refund_presig HTTP {code}: {body}")));
        }
        Ok(())
    }

    /// Ask Maker to prepare (build, fund with lockUnspents, and sign WITHOUT broadcasting)
    /// a non-malleable SegWit BTC funding transaction via `POST /swap/prepare_btc_funding`.
    pub fn prepare_btc_funding(&self, swap_id: &[u8; 32]) -> Result<BtcFundingReceipt, SwapError> {
        let req_body = format!(r#"{{"swap_id":"{}"}}"#, hex::encode(swap_id));
        let (code, body) = self.http_call_auth("POST", "/swap/prepare_btc_funding", Some(&req_body), MakerHttpAuth::Operator)?;
        if code != 200 {
            return Err(SwapError::Rpc(format!(
                "prepare_btc_funding HTTP {code}: {body}"
            )));
        }
        let txid = extract_json_str(&body, "btc_funding_txid")
            .ok_or_else(|| SwapError::Rpc("missing btc_funding_txid".to_string()))?;
        let txid = validate_txid_hex(&txid).map_err(|m| SwapError::Rpc(m.to_string()))?;
        let vout_u64 = extract_json_u64(&body, "btc_funding_vout")
            .ok_or_else(|| SwapError::Rpc("missing btc_funding_vout".to_string()))?;
        let vout = u32::try_from(vout_u64)
            .map_err(|_| SwapError::Rpc("btc_funding_vout overflow".to_string()))?;
        let sats = extract_json_u64(&body, "btc_funding_sats")
            .ok_or_else(|| SwapError::Rpc("missing btc_funding_sats".to_string()))?;
        let height = extract_json_u64(&body, "btc_funding_height");
        Ok(BtcFundingReceipt {
            txid,
            vout,
            amount_sats: sats,
            start_height: height,
        })
    }

    /// Request Maker to broadcast the prepared Taproot P2TR funding tx via `POST /swap/fund_btc`
    /// (succeeds only after `POST /swap/refund_presig` has verified Taker's refund adaptor).
    pub fn request_btc_funding(&self, swap_id: &[u8; 32]) -> Result<BtcFundingReceipt, SwapError> {
        let req_body = format!(r#"{{"swap_id":"{}"}}"#, hex::encode(swap_id));
        let (code, body) = self.http_call_auth("POST", "/swap/fund_btc", Some(&req_body), MakerHttpAuth::Operator)?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("fund_btc HTTP {code}: {body}")));
        }
        let txid = extract_json_str(&body, "btc_funding_txid")
            .ok_or_else(|| SwapError::Rpc("missing btc_funding_txid".to_string()))?;
        let txid = validate_txid_hex(&txid).map_err(|m| SwapError::Rpc(m.to_string()))?;
        let vout_u64 = extract_json_u64(&body, "btc_funding_vout")
            .ok_or_else(|| SwapError::Rpc("missing btc_funding_vout".to_string()))?;
        let vout = u32::try_from(vout_u64)
            .map_err(|_| SwapError::Rpc("btc_funding_vout overflow".to_string()))?;
        let sats = extract_json_u64(&body, "btc_funding_sats")
            .ok_or_else(|| SwapError::Rpc("missing btc_funding_sats".to_string()))?;
        let height = extract_json_u64(&body, "btc_funding_height");
        Ok(BtcFundingReceipt {
            txid,
            vout,
            amount_sats: sats,
            start_height: height,
        })
    }

    /// Notify Maker of on-chain BTC and/or XMR lock funding via `POST /swap/fund`.
    pub fn notify_funding(
        &self,
        swap_id: &[u8; 32],
        btc_funding: Option<(&str, u32, Option<u64>)>,
        xmr_funding: Option<(&str, Option<u64>)>,
    ) -> Result<String, SwapError> {
        let mut fields = vec![format!(r#""swap_id":"{}""#, hex::encode(swap_id))];
        if let Some((txid, vout, bh)) = btc_funding {
            let txid = validate_txid_hex(txid).map_err(|m| SwapError::Rpc(m.to_string()))?;
            fields.push(format!(r#""btc_funding_txid":"{txid}""#));
            fields.push(format!(r#""btc_funding_vout":{vout}"#));
            if let Some(h) = bh {
                fields.push(format!(r#""btc_funding_height":{h}"#));
            }
        }
        if let Some((txid, rh)) = xmr_funding {
            let txid = validate_txid_hex(txid).map_err(|m| SwapError::Rpc(m.to_string()))?;
            fields.push(format!(r#""xmr_lock_txid":"{txid}""#));
            if let Some(h) = rh {
                fields.push(format!(r#""xmr_restore_height":{h}"#));
            }
        }
        let req_body = format!("{{{}}}", fields.join(","));
        let (code, body) = self.http_call_auth("POST", "/swap/fund", Some(&req_body), MakerHttpAuth::Participant(*swap_id))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("fund HTTP {code}: {body}")));
        }
        Ok(extract_json_str(&body, "phase").unwrap_or_else(|| "funded".to_string()))
    }

    /// Request the live Taproot key-path claim adaptor pre-signature bound to the actual
    /// on-chain `(btc_funding_txid, btc_funding_vout)` and Taker's `btc_claim_dest_spk`
    /// via `POST /swap/claim_presig`.
    pub fn request_claim_presig(
        &self,
        swap_id: &[u8; 32],
        btc_claim_dest_spk: &[u8],
        btc_fee_sats: u64,
    ) -> Result<([u8; 32], Bip340AdaptorPreSig), SwapError> {
        let req_body = format!(
            r#"{{"swap_id":"{}","btc_claim_dest_spk":"{}","btc_fee_sats":{}}}"#,
            hex::encode(swap_id),
            hex::encode(btc_claim_dest_spk),
            btc_fee_sats
        );
        let (code, body) = self.http_call_auth("POST", "/swap/claim_presig", Some(&req_body), MakerHttpAuth::Participant(*swap_id))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("claim_presig HTTP {code}: {body}")));
        }
        let claim_sighash = parse_json_hex32(&body, "claim_sighash")?;
        let r_hex = extract_json_str(&body, "presig_r")
            .ok_or_else(|| SwapError::Rpc("missing presig_r".to_string()))?;
        let r_v = hex::decode(&r_hex).map_err(|e| SwapError::Rpc(e.to_string()))?;
        if r_v.len() != 33 {
            return Err(SwapError::Rpc("presig_r must be 33 bytes".to_string()));
        }
        let s_hat = parse_json_hex32(&body, "presig_s_hat")?;
        let negated_t = extract_json_bool(&body, "presig_negated_t")
            .ok_or_else(|| SwapError::Rpc("missing presig_negated_t".to_string()))?;
        Ok((
            claim_sighash,
            Bip340AdaptorPreSig {
                r_compressed: r_v.try_into().unwrap(),
                s_hat,
                negated_t,
            },
        ))
    }

    /// Submit completed 64-byte BIP-340 claim signature (with optional broadcast `btc_claim_txid`
    /// and `btc_claim_block_hash`) to `POST /swap/settle`.
    pub fn settle_swap_with_txid(
        &self,
        swap_id: &[u8; 32],
        bip340_sig: &[u8; 64],
        btc_claim_txid: Option<&str>,
        btc_claim_block_hash: Option<&str>,
    ) -> Result<SwapSettlementResponse, SwapError> {
        let mut extra = String::new();
        if let Some(txid) = btc_claim_txid {
            let txid = validate_txid_hex(txid).map_err(|m| SwapError::Rpc(m.to_string()))?;
            extra.push_str(&format!(r#","btc_claim_txid":"{txid}""#));
        }
        if let Some(bh) = btc_claim_block_hash {
            let bh = validate_txid_hex(bh).map_err(|m| SwapError::Rpc(m.to_string()))?;
            extra.push_str(&format!(r#","btc_claim_block_hash":"{bh}""#));
        }
        let req_body = format!(
            r#"{{"swap_id":"{}","bip340_sig":"{}"{extra}}}"#,
            hex::encode(swap_id),
            hex::encode(bip340_sig)
        );
        let (code, body) = self.http_call_auth("POST", "/swap/settle", Some(&req_body), MakerHttpAuth::Participant(*swap_id))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!("settle HTTP {code}: {body}")));
        }
        let verified = extract_json_bool(&body, "cross_curve_secret_verified").ok_or_else(|| {
            SwapError::Rpc("missing or invalid cross_curve_secret_verified".to_string())
        })?;
        Ok(SwapSettlementResponse {
            swap_id: parse_json_hex32(&body, "swap_id")?,
            status: extract_json_str(&body, "status").unwrap_or_default(),
            cross_curve_secret_verified: verified,
        })
    }

    /// Submit completed 64-byte BIP-340 claim signature to `POST /swap/settle`.
    pub fn settle_swap(
        &self,
        swap_id: &[u8; 32],
        bip340_sig: &[u8; 64],
    ) -> Result<SwapSettlementResponse, SwapError> {
        self.settle_swap_with_txid(swap_id, bip340_sig, None, None)
    }

    /// Execute a complete, crash-safe, on-chain live **BTC Taproot <-> Monero** atomic swap as Taker:
    /// 1. Fetch `GET /swap/quote`, verify `L1Btc` mode and Poisson timeout ordering.
    /// 2. Generate 192-bit adaptor secret `(t, T_secp, T_ed)` + 128-round cross-curve DLEQ +
    ///    taker refund key, call `POST /swap/propose`, and independently verify every cryptographic
    ///    binding (aggregate internal key, dual-key refund Taproot address, per-swap maker Monero
    ///    spend share DLEQ, 2-of-2 Monero lock address, fresh per-swap view key).
    /// 3. Request Maker BTC lock funding (`POST /swap/fund_btc`) and verify on-chain confirmation
    ///    via `verify_btc_lock_confirmed` (F2 safe funding order).
    /// 4. Sign and register the dual-key refund adaptor pre-signature (`POST /swap/refund_presig`),
    ///    then durably persist `SwapPhase::BtcFunded` to `SwapJournal` BEFORE moving any XMR.
    /// 5. Fund the verified 2-of-2 Monero lock (`fund_monero_lock_after_btc_lock`), immediately
    ///    persist `SwapPhase::XmrFunded` to `SwapJournal`, and notify `POST /swap/fund`.
    /// 6. Poll `POST /swap/claim_presig` until Maker confirms XMR and issues the real BIP-341
    ///    claim adaptor pre-signature bound to `(funding_outpoint, btc_claim_dest_spk, fee_sats)`.
    /// 7. Independently verify the real claim sighash & pre-signature, broadcast the Taproot
    ///    key-path claim transaction (`broadcast_taproot_claim`), persist `SwapPhase::BtcClaimed`,
    ///    and notify `POST /swap/settle` with the broadcast `btc_claim_txid`.
    pub fn execute_live_btc_xmr_swap(
        &self,
        params: &LiveBtcXmrTakerParams,
    ) -> Result<LiveBtcXmrSwapOutcome, SwapError> {
        if classify_omni_dest_script(&params.btc_claim_dest_spk) == OmniDestKind::Other {
            return Err(SwapError::InvalidProof(
                "btc_claim_dest_spk must be a standard P2PKH/P2SH/P2WPKH/P2WSH/P2TR scriptPubKey"
                    .to_string(),
            ));
        }

        let quote = self.fetch_quote()?;
        if !matches!(quote.asset_mode, SwapAssetMode::L1Btc) {
            return Err(SwapError::InvalidState(
                "maker quote is not in l1_btc swap mode".to_string(),
            ));
        }
        validate_timeout_ordering(quote.csv_refund_blocks, params.xmr_min_confs)?;
        if params.btc_fee_sats < 141
            || quote.btc_amount_sats.saturating_sub(params.btc_fee_sats) < 546
        {
            return Err(SwapError::InvalidProof(
                "btc_fee_sats must be >= 141 sats and leave >= 546 sats claim output".to_string(),
            ));
        }

        let (secret, t_secp, t_ed) = generate_adaptor_secret();
        let (p_secp, p_ed, proof) =
            prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS)
                .map_err(|e| SwapError::Crypto(e.to_string()))?;
        assert_eq!(p_secp, t_secp);
        assert_eq!(p_ed, t_ed);

        let mut placeholder_preimage = Vec::with_capacity(91);
        placeholder_preimage.extend_from_slice(b"Mastercoin:LivePropose:v1");
        placeholder_preimage.extend_from_slice(&t_secp);
        placeholder_preimage.extend_from_slice(&t_ed);
        let placeholder_sighash = sha256(&placeholder_preimage);
        let commitment = compute_swap_id(&t_secp, &t_ed, &placeholder_sighash);

        let mut refund_seed = [0u8; 32];
        fill_os_random(&mut refund_seed);
        let mut taker_refund_sk = Scalar::from_be_bytes_mod_n(&refund_seed);
        zeroize_bytes(&mut refund_seed);
        let taker_refund_xonly = mul_g_ct(taker_refund_sk).x_only_bytes();

        let proposal = self.propose_swap(
            &commitment,
            &t_secp,
            &t_ed,
            &proof,
            &placeholder_sighash,
            &taker_refund_xonly,
        )?;

        if proposal.swap_id != compute_swap_id_with_maker_nonce(&commitment, &proposal.maker_nonce)
        {
            taker_refund_sk.zeroize();
            return Err(SwapError::Crypto(
                "maker returned swap_id not bound to proposal commitment by maker_nonce"
                    .to_string(),
            ));
        }
        let t_secp_pt = parse_secp_compressed(&t_secp)
            .ok_or_else(|| SwapError::Crypto("invalid local t_secp".to_string()))?;
        // Mandatory mastercoin-preflight (#891) fail-closed gate before signing or locking funds.
        let preflight = crate::safety_receipt::verify_btc_xmr_preflight(
            quote.btc_network,
            quote.xmr_network,
            quote.btc_amount_sats,
            params.btc_fee_sats,
            quote.csv_refund_blocks,
            &quote.maker_internal_xonly,
            &quote.maker_refund_xonly,
            t_secp_pt,
        );
        if let Err(e) = preflight.enforce_safe_to_sign() {
            taker_refund_sk.zeroize();
            return Err(e);
        }
        let agg_internal_x = agg_internal_xonly(&quote.maker_internal_xonly, t_secp_pt)
            .ok_or_else(|| SwapError::Crypto("degenerate aggregate internal key".to_string()))?;
        if agg_internal_x == quote.maker_internal_xonly
            || agg_internal_x == t_secp_pt.x_only_bytes()
        {
            taker_refund_sk.zeroize();
            return Err(SwapError::Crypto(
                "aggregate internal key collapsed to a single-party key; refusing".to_string(),
            ));
        }
        let expected_desc = TaprootLockDescriptor::derive_dual_refund(
            quote.btc_network,
            agg_internal_x,
            quote.maker_refund_xonly,
            taker_refund_xonly,
            quote.csv_refund_blocks,
        )?;
        if proposal.btc_output_xonly != expected_desc.output_xonly
            || proposal.btc_p2tr_address != expected_desc.address
        {
            taker_refund_sk.zeroize();
            return Err(SwapError::Crypto(
                "maker P2TR lock descriptor does not match quoted Taproot parameters".to_string(),
            ));
        }
        if proposal.maker_xmr_spend_pk == quote.maker_xmr_spend_pk {
            taker_refund_sk.zeroize();
            return Err(SwapError::Crypto(
                "maker reused static Monero spend share; refusing".to_string(),
            ));
        }
        let verified_maker_share =
            verify_maker_share_conveyance(&proposal, quote.context.as_bytes())?;
        let expected_xmr_spend_pk =
            derive_2of2_monero_lock_spend_pk(&proposal.maker_xmr_spend_pk, &t_ed)?;
        let expected_xmr_addr = encode_monero_standard_address(
            quote.xmr_network,
            &expected_xmr_spend_pk,
            &proposal.xmr_lock_view_pk,
        );
        if proposal.xmr_lock_address != expected_xmr_addr {
            taker_refund_sk.zeroize();
            return Err(SwapError::Crypto(
                "maker Monero lock address does not match verified 2-of-2 lock".to_string(),
            ));
        }
        if monero_public_from_secret_le(&proposal.xmr_lock_view_sk_le) != proposal.xmr_lock_view_pk
            || proposal.xmr_lock_view_pk == quote.maker_xmr_view_pk
        {
            taker_refund_sk.zeroize();
            return Err(SwapError::Crypto(
                "maker conveyed lock view key/secret is not a fresh per-swap pair".to_string(),
            ));
        }

        // Safe 2-phase funding order:
        // 1. Maker builds & signs a non-malleable SegWit BTC funding tx WITHOUT broadcasting.
        // 2. Taker signs & registers the dual-key CSV refund adaptor pre-signature over that
        //    exact staged (txid, vout) so Maker can never have BTC permanently burned.
        // 3. Maker broadcasts the exact staged funding tx via `POST /swap/fund_btc`.
        // 4. Taker verifies on-chain BTC confirmation BEFORE moving any XMR (F2).
        let staged_btc = self.prepare_btc_funding(&proposal.swap_id)?;
        let funding_outpoint = OutPoint::from_display_hex(&staged_btc.txid, staged_btc.vout)
            .map_err(|e| SwapError::InvalidState(format!("invalid staged btc_funding_txid: {e}")))?;
        let maker_refund_dest_spk = p2tr_spk_from_xonly(&quote.maker_refund_xonly);
        let mut leg_for_refund = BitcoinTaprootLeg {
            descriptor: expected_desc.clone(),
            funding_outpoint,
            funding_amount_sats: quote.btc_amount_sats,
            funding_confirmations: 0,
            min_confs: params.btc_min_confs.max(1),
            claim_dest_script_pubkey: params.btc_claim_dest_spk.clone(),
            refund_dest_script_pubkey: maker_refund_dest_spk.clone(),
            fee_sats: params.maker_refund_fee_sats,
            adaptor_point: t_secp_pt,
            adaptor_presig: proposal.presig.clone(),
            maker_refund_sk: None,
            agg_internal_claim: true,
        };
        let refund_sighash = leg_for_refund.refund_sighash()?;
        let mut ref_nonce = [0u8; 32];
        fill_os_random(&mut ref_nonce);
        let refund_presig = presign_refund_adaptor(
            taker_refund_sk,
            verified_maker_share,
            &refund_sighash,
            &ref_nonce,
        );
        zeroize_bytes(&mut ref_nonce);
        taker_refund_sk.zeroize();
        let refund_presig = refund_presig?;
        self.submit_refund_presig(&proposal.swap_id, &taker_refund_xonly, &refund_presig)?;

        let btc_funding = self.request_btc_funding(&proposal.swap_id)?;
        if btc_funding.txid != staged_btc.txid || btc_funding.vout != staged_btc.vout {
            return Err(SwapError::InvalidProof(format!(
                "maker broadcast btc funding {}:{} != prepared {}:{}",
                btc_funding.txid, btc_funding.vout, staged_btc.txid, staged_btc.vout
            )));
        }
        let verified_btc = verify_btc_lock_confirmed(
            &params.btc_rpc,
            &btc_funding.txid,
            btc_funding.vout,
            &expected_desc.script_pubkey,
            quote.btc_amount_sats,
            params.btc_min_confs.max(1),
            params.poll_interval,
            params.timeout,
        )?;
        leg_for_refund.funding_confirmations = verified_btc.confirmations;

        let mut t_be = secret.to_secp_scalar().to_be_bytes();

        // Persist SwapPhase::BtcFunded BEFORE sending any XMR so crashes never lose recovery state!
        let mut journal_rec = SwapJournalRecord {
            version: crate::journal::JOURNAL_SCHEMA_VERSION,
            role: SwapRole::Taker,
            swap_id: proposal.swap_id,
            phase: SwapPhase::BtcFunded,
            btc_network: quote.btc_network,
            xmr_network: quote.xmr_network,
            btc_amount_sats: quote.btc_amount_sats,
            xmr_amount_piconero: quote.xmr_amount_piconero,
            csv_refund_blocks: quote.csv_refund_blocks,
            btc_min_confs: params.btc_min_confs.max(1),
            xmr_min_confs: params.xmr_min_confs,
            btc_internal_xonly: agg_internal_x,
            btc_refund_xonly: quote.maker_refund_xonly,
            btc_p2tr_address: expected_desc.address.clone(),
            btc_output_xonly: expected_desc.output_xonly,
            xmr_lock_spend_pk: expected_xmr_spend_pk,
            xmr_lock_view_pk: proposal.xmr_lock_view_pk,
            xmr_lock_address: proposal.xmr_lock_address.clone(),
            t_secp,
            t_ed,
            claim_sighash: placeholder_sighash,
            presig: None,
            btc_funding_txid: Some(btc_funding.txid.clone()),
            btc_funding_raw_hex: None,
            btc_funding_vout: Some(btc_funding.vout),
            btc_funding_sats: Some(btc_funding.amount_sats),
            btc_funding_height: btc_funding.start_height,
            btc_fee_sats: params.btc_fee_sats,
            btc_claim_dest_spk: Some(params.btc_claim_dest_spk.clone()),
            btc_refund_dest_spk: Some(maker_refund_dest_spk),
            btc_claim_txid: None,
            btc_refund_txid: None,
            xmr_lock_txid: None,
            xmr_restore_height: None,
            xmr_claim_dest_address: None,
            xmr_sweep_txid: None,
            taker_refund_xonly: Some(taker_refund_xonly),
            refund_presig: Some(refund_presig),
            maker_share_secp: Some(proposal.maker_share_secp),
            maker_xmr_spend_pk: Some(proposal.maker_xmr_spend_pk),
            agg_internal_claim: true,
            xmr_refund_sweep_txid: None,
            xmr_refund_dest_address: params.xmr_refund_dest_address.clone(),
            omni_property: None,
            shielded_swap: None,
            participant_token_hash: None,
            secrets: SwapJournalSecrets {
                adaptor_secret_be: Some(t_be),
                btc_internal_sk_be: None,
                btc_refund_sk_be: None,
                xmr_view_sk_le: Some(proposal.xmr_lock_view_sk_le),
                xmr_spend_share_le: None,
            },
        };
        params.journal.save(&journal_rec)?;

        // Fund the verified 2-of-2 Monero lock gated on VerifiedBtcLock (F2).
        let xmr_funding = fund_monero_lock_after_btc_lock(
            &params.xmr_rpc,
            &proposal.xmr_lock_address,
            quote.xmr_amount_piconero,
            &verified_btc,
        )?;
        journal_rec.xmr_lock_txid = Some(xmr_funding.txid.clone());
        journal_rec.xmr_restore_height = Some(xmr_funding.restore_height);
        journal_rec.apply_transition(SwapPhase::XmrFunded)?;
        params.journal.save(&journal_rec)?;

        self.notify_funding(
            &proposal.swap_id,
            None,
            Some((&xmr_funding.txid, Some(xmr_funding.restore_height))),
        )?;

        // Poll Maker for the live claim adaptor pre-signature (Maker waits for XMR confirmations).
        let deadline = Instant::now() + params.timeout;
        let (real_claim_sighash, real_presig) = loop {
            match self.request_claim_presig(
                &proposal.swap_id,
                &params.btc_claim_dest_spk,
                params.btc_fee_sats,
            ) {
                Ok(res) => break res,
                Err(e) => {
                    let msg = e.to_string();
                    let retryable = msg.contains("unconfirmed")
                        || msg.contains("claim_presig HTTP 400")
                        || msg.contains("claim_presig HTTP 502");
                    if !retryable || Instant::now() >= deadline {
                        zeroize_bytes(&mut t_be);
                        return Err(e);
                    }
                    thread::sleep(params.poll_interval);
                }
            }
        };

        // Independently verify Maker's real claim sighash & BIP-340 adaptor pre-signature!
        leg_for_refund.fee_sats = params.btc_fee_sats;
        leg_for_refund.adaptor_presig = real_presig.clone();
        let expected_claim_sighash = leg_for_refund.claim_sighash()?;
        if real_claim_sighash != expected_claim_sighash {
            zeroize_bytes(&mut t_be);
            return Err(SwapError::InvalidProof(
                "maker returned claim_sighash that does not match taker Taproot claim template"
                    .to_string(),
            ));
        }
        if !bip340_adaptor_preverify_agg_internal(
            &expected_desc.output_xonly,
            t_secp_pt,
            &expected_claim_sighash,
            &real_presig,
        ) {
            zeroize_bytes(&mut t_be);
            return Err(SwapError::Crypto(
                "maker live claim BIP-340 adaptor pre-signature failed verification".to_string(),
            ));
        }

        journal_rec.claim_sighash = expected_claim_sighash;
        journal_rec.presig = Some(real_presig.clone());
        params.journal.save(&journal_rec)?;

        // Complete the BIP-340 adaptor signature and broadcast the live Taproot claim transaction!
        let completed_sig = bip340_adaptor_complete_agg_internal(
            &real_presig,
            secret.to_secp_scalar(),
            t_secp_pt,
            &expected_desc.output_xonly,
            &expected_claim_sighash,
        )
        .map_err(SwapError::Crypto)?;
        let claim_broadcast = broadcast_taproot_claim(&params.btc_rpc, &leg_for_refund, &t_be);
        zeroize_bytes(&mut t_be);
        let claim_broadcast = claim_broadcast?;

        journal_rec.btc_claim_txid = Some(claim_broadcast.txid.clone());
        journal_rec.apply_transition(SwapPhase::BtcClaimed)?;
        // SWAP-C3: keep recovery secrets until the claim reaches the confirmation
        // floor. A 0-conf eviction or maker CSV refund race still needs `t`.
        if let Ok(Some(proof)) = crate::live::observe_confirmed_spend(
            &params.btc_rpc,
            &claim_broadcast.txid,
            None,
            crate::live::effective_btc_sweep_min_confs(journal_rec.btc_min_confs),
        ) {
            journal_rec.scrub_after_confirmed_spend(&proof)?;
        }
        params.journal.save(&journal_rec)?;

        // Notify Maker of the broadcast claim txid (Maker verifies confs on-chain & sweeps XMR).
        let maker_notified = self
            .settle_swap_with_txid(
                &proposal.swap_id,
                &completed_sig,
                Some(&claim_broadcast.txid),
                None,
            )
            .is_ok();

        Ok(LiveBtcXmrSwapOutcome {
            swap_id: proposal.swap_id,
            btc_network: quote.btc_network,
            xmr_network: quote.xmr_network,
            btc_amount_sats: quote.btc_amount_sats,
            xmr_amount_piconero: quote.xmr_amount_piconero,
            btc_p2tr_address: expected_desc.address,
            xmr_lock_address: proposal.xmr_lock_address.clone(),
            btc_funding_txid: btc_funding.txid,
            btc_funding_vout: btc_funding.vout,
            xmr_lock_txid: xmr_funding.txid,
            xmr_restore_height: xmr_funding.restore_height,
            btc_claim_txid: claim_broadcast.txid,
            maker_notified,
        })
    }

    /// Step 1: Propose a confidential **Shielded Asset (`0` = sBTC, `1` = sMSC, `31` = sUSDT, `#N` = Smart Property) <-> XMR**
    /// atomic swap via `POST /swap/propose_shielded` to obtain the 2-of-2 Monero lock address `S_maker + T_ed`.
    pub fn propose_shielded_swap(
        &self,
        t_secp: &[u8; 33],
        t_ed: &[u8; 32],
        proof: &CrossCurveDLEQProof,
        taker_msc1_address: &str,
    ) -> Result<ShieldedSwapProposalResponse, SwapError> {
        let dleq_bytes = encode_dleq_proof(proof)?;
        let req_body = format!(
            r#"{{"t_secp":"{}","t_ed":"{}","dleq_hex":"{}","taker_msc1_address":"{}"}}"#,
            hex::encode(t_secp),
            hex::encode(t_ed),
            hex::encode(&dleq_bytes),
            json_escape(taker_msc1_address)
        );
        let (code, mut body) = self.http_call("POST", "/swap/propose_shielded", Some(&req_body))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!(
                "propose_shielded HTTP {code}: {body}"
            )));
        }
        // Same required lock-view-secret conveyance as `/swap/propose`.
        let parsed = (|| -> Result<ShieldedSwapProposalResponse, SwapError> {
            let aid = extract_json_u64(&body, "shielded_asset_id")
                .ok_or_else(|| SwapError::Rpc("missing shielded_asset_id".into()))?;
            let shielded_asset_id = u32::try_from(aid)
                .map_err(|_| SwapError::Rpc("shielded_asset_id overflow".into()))?;
            Ok(ShieldedSwapProposalResponse {
                proposal_id: parse_json_hex32(&body, "proposal_id")?,
                shielded_pool_addr: extract_json_str(&body, "shielded_pool_addr")
                    .ok_or_else(|| SwapError::Rpc("missing shielded_pool_addr".into()))?,
                shielded_asset_id,
                shielded_amount: extract_json_u64(&body, "shielded_amount")
                    .ok_or_else(|| SwapError::Rpc("missing shielded_amount".into()))?,
                maker_xmr_spend_pk: parse_json_hex32(&body, "maker_xmr_spend_pk").map_err(
                    |_| {
                        SwapError::Rpc(
                            "maker did not convey per-swap maker_xmr_spend_pk in propose_shielded response"
                                .to_string(),
                        )
                    },
                )?,
                xmr_lock_address: extract_json_str(&body, "xmr_lock_address")
                    .ok_or_else(|| SwapError::Rpc("missing xmr_lock_address".into()))?,
                xmr_lock_view_pk: parse_json_hex32(&body, "xmr_lock_view_pk").map_err(|_| {
                    SwapError::Rpc(
                        "maker did not convey per-swap xmr_lock_view_pk in propose_shielded response"
                            .to_string(),
                    )
                })?,
                xmr_lock_view_sk_le: parse_json_hex32(&body, "xmr_lock_view_sk_le")
                    .map_err(|_| {
                        SwapError::Rpc(
                            "maker did not convey xmr_lock_view_sk_le in propose_shielded response"
                                .to_string(),
                        )
                    })?,
                participant_token: extract_json_str(&body, "participant_token")
                    .filter(|t| token_bytes_from_hex(t).is_some())
                    .ok_or_else(|| {
                        SwapError::Rpc(
                            "maker did not convey a valid participant_token in propose_shielded response"
                                .to_string(),
                        )
                    })?,
            })
        })();
        // SAFETY: scrubbing the response body (it carries the view secret).
        unsafe {
            zeroize_bytes(body.as_bytes_mut());
        }
        if let Ok(resp) = &parsed {
            self.set_participant_token(resp.proposal_id, resp.participant_token.clone());
        }
        parsed
    }

    /// Step 2: Request Maker to verify Taker's confirmed Monero funding and lock the dual-branch
    /// `ShieldedAdaptorLockM2` on `ShieldedPoolServer` via `POST /swap/lock_shielded`.
    pub fn lock_shielded_swap(
        &self,
        proposal_id: &[u8; 32],
        xmr_restore_height: Option<u64>,
    ) -> Result<ShieldedSwapLockResponse, SwapError> {
        let height_field = match xmr_restore_height {
            Some(h) => format!(r#","xmr_restore_height":{h}"#),
            None => String::new(),
        };
        let req_body = format!(
            r#"{{"proposal_id":"{}"{height_field}}}"#,
            hex::encode(proposal_id)
        );
        let (code, body) = self.http_call_auth("POST", "/swap/lock_shielded", Some(&req_body), MakerHttpAuth::Participant(*proposal_id))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!(
                "lock_shielded HTTP {code}: {body}"
            )));
        }
        let rep = extract_json_u64(&body, "refund_epoch")
            .ok_or_else(|| SwapError::Rpc("missing refund_epoch".into()))?;
        let refund_epoch = u32::try_from(rep)
            .map_err(|_| SwapError::Rpc("refund_epoch overflow".into()))?;
        let lock_resp = ShieldedSwapLockResponse {
            proposal_id: parse_json_hex32(&body, "proposal_id")?,
            shielded_swap_id: parse_json_hex32(&body, "shielded_swap_id")?,
            expected_pool_id: parse_json_hex32(&body, "expected_pool_id")?,
            refund_epoch,
        };
        // The shielded swap id aliases the proposal as a status/settle
        // identifier; remember the same participant token under it.
        if let Some(tok) = self.participant_token_for(&lock_resp.proposal_id) {
            self.set_participant_token(lock_resp.shielded_swap_id, tok);
        }
        Ok(lock_resp)
    }

    /// Step 4: Notify Maker via `POST /swap/settle_shielded` after claiming the shielded lock on
    /// `ShieldedPoolServer` so Maker verifies cross-curve `secp256k1 <-> Ed25519` extraction and sweeps Monero.
    pub fn settle_shielded_swap(
        &self,
        proposal_id_or_swap_id: &[u8; 32],
    ) -> Result<SwapSettlementResponse, SwapError> {
        let req_body = format!(
            r#"{{"proposal_id":"{}"}}"#,
            hex::encode(proposal_id_or_swap_id)
        );
        let (code, body) = self.http_call_auth("POST", "/swap/settle_shielded", Some(&req_body), MakerHttpAuth::Participant(*proposal_id_or_swap_id))?;
        if code != 200 {
            return Err(SwapError::Rpc(format!(
                "settle_shielded HTTP {code}: {body}"
            )));
        }
        let verified = extract_json_bool(&body, "cross_curve_secret_verified").ok_or_else(|| {
            SwapError::Rpc("missing or invalid cross_curve_secret_verified".into())
        })?;
        Ok(SwapSettlementResponse {
            swap_id: parse_json_hex32(&body, "swap_id")?,
            status: extract_json_str(&body, "status").unwrap_or_default(),
            cross_curve_secret_verified: verified,
        })
    }

    /// Execute a full end-to-end confidential **Shielded Asset (`sBTC` / `sMSC` / `sUSDT` / Smart Property) <-> XMR**
    /// negotiation against `MakerSwapServer` and Taker's trusted `ShieldedPoolServer`:
    /// 1. Fetch `GET /swap/quote` and enforce `quote.pool_addr == taker_wallet.pool_addr` + `expected_pool_id`
    ///    pinning (never connecting to an untrusted Maker-supplied pool URL or unbacked fake `pool_id`).
    /// 2. Generate `(t, T_secp, T_ed)` + 128-round `Mastercoin:CrossCurveDLEQ:v2` proof, call
    ///    `POST /swap/propose_shielded`, and independently verify the 2-of-2 Monero lock address `S_maker + T_ed`.
    /// 3. Fund `xmr_lock_address` via `taker_xmr_rpc` (if supplied) and call `POST /swap/lock_shielded`
    ///    (where Maker verifies confirmed XMR funding before locking shielded notes).
    /// 4. Zero-trust verify `ShieldedAdaptorLockM2` (Triptych + Bulletproof + Surjection + Hybrid-PQ decryption),
    ///    claim Taker's shielded note (`POST /v2/swap/claim`), and call `POST /swap/settle_shielded`!
    pub fn execute_shielded_negotiation(
        &self,
        taker_wallet: Arc<Mutex<ShieldedWallet>>,
        expected_pool_id: [u8; 32],
        taker_xmr_rpc: Option<&MoneroWalletRpcClient>,
        subaddress_account: Option<u32>,
    ) -> Result<
        (
            MakerQuote,
            ShieldedSwapProposalResponse,
            ShieldedSwapLockResponse,
            SwapSettlementResponse,
        ),
        SwapError,
    > {
        let quote = self.fetch_quote()?;
        let SwapAssetMode::ShieldedPool {
            ref pool_addr,
            asset_id,
            shielded_amount,
            ..
        } = quote.asset_mode
        else {
            return Err(SwapError::InvalidState(
                "maker quote is not in shielded swap mode".into(),
            ));
        };

        let (trusted_pool_addr, trusted_socks5, taker_msc1) = {
            let mut w = taker_wallet.lock().unwrap_or_else(|e| e.into_inner());
            if &w.pool_addr != pool_addr {
                return Err(SwapError::InvalidProof(format!(
                    "maker quoted untrusted shielded_pool_addr '{}'; taker wallet is pinned to '{}'",
                    pool_addr, w.pool_addr
                )));
            }
            let addr = match subaddress_account {
                Some(acct) => {
                    let (_idx, sub) = w
                        .next_receiving_subaddress(acct)
                        .map_err(SwapError::Crypto)?;
                    sub.encode_unified().map_err(SwapError::Crypto)?
                }
                None => w.address().encode_unified().map_err(SwapError::Crypto)?,
            };
            (w.pool_addr.clone(), w.socks5_proxy.clone(), addr)
        };

        // Verify Taker's trusted pool reports the exact pinned `expected_pool_id` BEFORE proposing!
        let live_pool_id =
            ShieldedPoolLeg::fetch_trusted_pool_id(&trusted_pool_addr, trusted_socks5.as_deref())?;
        if live_pool_id != expected_pool_id {
            return Err(SwapError::InvalidProof(format!(
                "trusted pool {} reported pool_id {}, expected {}",
                trusted_pool_addr,
                hex::encode(&live_pool_id),
                hex::encode(&expected_pool_id)
            )));
        }

        let (secret, t_secp, t_ed) = generate_adaptor_secret();
        let (p_secp, p_ed, proof) =
            prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS)
                .map_err(|e| SwapError::Crypto(e.to_string()))?;
        assert_eq!(p_secp, t_secp);
        assert_eq!(p_ed, t_ed);

        let proposal = self.propose_shielded_swap(&t_secp, &t_ed, &proof, &taker_msc1)?;
        if proposal.shielded_pool_addr != trusted_pool_addr
            || proposal.shielded_asset_id != asset_id
            || proposal.shielded_amount != shielded_amount
        {
            return Err(SwapError::InvalidProof(
                "maker proposal shielded asset terms do not match quote".into(),
            ));
        }

        // CP-10a: the lock must use the fresh per-swap spend-share point
        // conveyed in the proposal; a maker still using its static quote
        // identity point would leak that share across swaps on one refund.
        if proposal.maker_xmr_spend_pk == quote.maker_xmr_spend_pk {
            return Err(SwapError::Crypto(
                "maker reused its static Monero spend share for this swap; refusing".into(),
            ));
        }
        let expected_xmr_spend_pk =
            derive_2of2_monero_lock_spend_pk(&proposal.maker_xmr_spend_pk, &t_ed)?;
        let expected_xmr_addr = encode_monero_standard_address(
            quote.xmr_network,
            &expected_xmr_spend_pk,
            &proposal.xmr_lock_view_pk,
        );
        // CP-10b: mint the pre-funding verification token (re-derived lock
        // address + per-swap view secret opening the conveyed per-swap
        // view key). XMR funding below goes through the token-gated path only.
        let verified_funding = crate::live::verify_shielded_xmr_funding_target(
            proposal.proposal_id,
            &expected_xmr_addr,
            &proposal.xmr_lock_address,
            &proposal.xmr_lock_view_sk_le,
            &proposal.xmr_lock_view_pk,
            quote.xmr_amount_piconero,
        )?;

        // Fund the verified 2-of-2 Monero lock before requesting Maker to lock shielded funds
        let restore_height = match taker_xmr_rpc {
            Some(xmr_rpc) => {
                let fund = crate::live::fund_monero_lock_after_shielded_verification(
                    xmr_rpc,
                    &verified_funding,
                    &proposal.xmr_lock_address,
                    quote.xmr_amount_piconero,
                )?;
                Some(fund.restore_height)
            }
            None => None,
        };

        let lock_resp = self.lock_shielded_swap(&proposal.proposal_id, restore_height)?;
        if lock_resp.proposal_id != proposal.proposal_id {
            return Err(SwapError::InvalidProof(
                "maker returned mismatched proposal_id in lock_shielded".into(),
            ));
        }
        if lock_resp.expected_pool_id != expected_pool_id {
            return Err(SwapError::InvalidProof(
                "maker locked swap on unexpected shielded pool_id".into(),
            ));
        }

        let leg = ShieldedPoolLeg {
            pool_addr: trusted_pool_addr,
            expected_pool_id,
            socks5_proxy: trusted_socks5.or_else(|| self.socks5_proxy.clone()),
            swap_id: lock_resp.shielded_swap_id,
            asset_id,
            expected_amount: shielded_amount,
            t_secp,
            expected_t_ed: Some(t_ed),
            taker_msc1_address: taker_msc1,
            taker_wallet: Some(taker_wallet),
            maker_wallet: None,
        };

        // Zero-trust verify all ZK proofs + decrypt Taker's Hybrid-PQ output commitment BEFORE revealing `t`!
        leg.verify_lock(shielded_amount)?;

        let mut t_be = secret.to_secp_scalar().to_be_bytes();
        let claim_res = leg.claim_with_secret(&t_be);
        zeroize_bytes(&mut t_be);
        claim_res?;

        let settlement = self.settle_shielded_swap(&proposal.proposal_id)?;
        Ok((quote, proposal, lock_resp, settlement))
    }

    /// Execute a full Stage D atomic swap negotiation against the Maker:
    /// `GET /swap/quote` -> 128-round DLEQ prove -> `POST /swap/propose` ->
    /// independent Taproot + 2-of-2 Monero lock descriptor re-derivation ->
    /// BIP-340 adaptor pre-signature verification -> adaptor completion -> `POST /swap/settle`.
    pub fn execute_full_negotiation(
        &self,
        claim_sighash: [u8; 32],
    ) -> Result<(MakerQuote, SwapProposalResponse, SwapSettlementResponse), SwapError> {
        let quote = self.fetch_quote()?;
        let (secret, t_secp, t_ed) = generate_adaptor_secret();
        let (p_secp, p_ed, proof) =
            prove_cross_curve_dleq(&secret, quote.context.as_bytes(), DEFAULT_DLEQ_ROUNDS)
                .map_err(|e| SwapError::Crypto(e.to_string()))?;
        assert_eq!(p_secp, t_secp);
        assert_eq!(p_ed, t_ed);

        let swap_id = compute_swap_id(&t_secp, &t_ed, &claim_sighash);
        // 737-F2: this convenience flow settles by claim immediately, so
        // it binds a fresh ephemeral taker refund key into the dual-key
        // refund leaf and drops the secret. Takers that must survive to
        // the refund path drive `propose_swap` themselves with a refund
        // key whose secret they retain.
        let mut refund_seed = [0u8; 32];
        fill_os_random(&mut refund_seed);
        let mut ephemeral_refund_sk = Scalar::from_be_bytes_mod_n(&refund_seed);
        zeroize_bytes(&mut refund_seed);
        let taker_refund_xonly = mul_g_ct(ephemeral_refund_sk).x_only_bytes();
        ephemeral_refund_sk.zeroize();
        let proposal = self.propose_swap(
            &swap_id,
            &t_secp,
            &t_ed,
            &proof,
            &claim_sighash,
            &taker_refund_xonly,
        )?;

        // Taker MUST independently re-derive BOTH lock descriptors from `quote` + `t_ed`
        // before verifying the pre-signature or revealing `t`!
        if proposal.swap_id != compute_swap_id_with_maker_nonce(&swap_id, &proposal.maker_nonce) {
            return Err(SwapError::Crypto(
                "maker returned swap_id not bound to the proposal commitment by maker_nonce"
                    .to_string(),
            ));
        }
        // 712-F2: re-derive the aggregate internal key; a maker still
        // offering its solo key path produces a different descriptor and
        // is refused below.
        let t_secp_pt_early = parse_secp_compressed(&t_secp)
            .ok_or_else(|| SwapError::Crypto("invalid local t_secp".to_string()))?;
        let agg_internal_x = agg_internal_xonly(&quote.maker_internal_xonly, t_secp_pt_early)
            .ok_or_else(|| SwapError::Crypto("degenerate aggregate internal key".to_string()))?;
        if agg_internal_x == quote.maker_internal_xonly {
            return Err(SwapError::Crypto(
                "aggregate internal key equals maker solo key; refusing".to_string(),
            ));
        }
        // 737-F2: re-derive the DUAL-key refund descriptor. A maker still
        // offering the 1-key maker refund leaf produces a different
        // descriptor and is refused below.
        let expected_desc = TaprootLockDescriptor::derive_dual_refund(
            quote.btc_network,
            agg_internal_x,
            quote.maker_refund_xonly,
            taker_refund_xonly,
            quote.csv_refund_blocks,
        )?;
        if proposal.btc_output_xonly != expected_desc.output_xonly
            || proposal.btc_p2tr_address != expected_desc.address
        {
            return Err(SwapError::Crypto(
                "maker P2TR lock descriptor does not match quoted Taproot parameters".to_string(),
            ));
        }
        // CP-10a: refuse a maker still using its static quote identity point
        // as the lock spend share (see shielded path).
        if proposal.maker_xmr_spend_pk == quote.maker_xmr_spend_pk {
            return Err(SwapError::Crypto(
                "maker reused its static Monero spend share for this swap; refusing".to_string(),
            ));
        }
        // 742-F2: the conveyed secp spend-share point must DLEQ-bind to
        // the Ed25519 share inside the 2-of-2 lock, under the quote
        // context, before any funding or pre-signature handling. This
        // is the point a refund-path taker encrypts its refund
        // pre-signature under; an unbound point is refused here.
        let _verified_maker_share =
            verify_maker_share_conveyance(&proposal, quote.context.as_bytes())?;
        let expected_xmr_spend_pk =
            derive_2of2_monero_lock_spend_pk(&proposal.maker_xmr_spend_pk, &t_ed)?;
        let expected_xmr_addr = encode_monero_standard_address(
            quote.xmr_network,
            &expected_xmr_spend_pk,
            &proposal.xmr_lock_view_pk,
        );
        if proposal.xmr_lock_address != expected_xmr_addr {
            return Err(SwapError::Crypto(
                "maker Monero lock address does not match quoted 2-of-2 (S_maker + T_ed) + view key"
                    .to_string(),
            ));
        }
        // The conveyed per-swap lock view secret must open the conveyed
        // per-swap lock view key (712-F4), or the taker could never
        // scan/sweep this lock after a maker abort. It must never be the
        // secret opening the daemon-wide quoted master view key.
        if monero_public_from_secret_le(&proposal.xmr_lock_view_sk_le) != proposal.xmr_lock_view_pk
            || proposal.xmr_lock_view_pk == quote.maker_xmr_view_pk
        {
            return Err(SwapError::Crypto(
                "maker conveyed lock view secret/key is not a fresh per-swap pair".to_string(),
            ));
        }

        // Taker MUST independently verify Maker's BIP-340 adaptor pre-signature before completing!
        let t_secp_pt = t_secp_pt_early;
        if !bip340_adaptor_preverify_agg_internal(
            &expected_desc.output_xonly,
            t_secp_pt,
            &claim_sighash,
            &proposal.presig,
        ) {
            return Err(SwapError::Crypto(
                "maker BIP-340 adaptor pre-signature failed verification".to_string(),
            ));
        }

        let completed_sig = bip340_adaptor_complete_agg_internal(
            &proposal.presig,
            secret.to_secp_scalar(),
            t_secp_pt,
            &expected_desc.output_xonly,
            &claim_sighash,
        )
        .map_err(SwapError::Crypto)?;
        let settlement = self.settle_swap(&proposal.swap_id, &completed_sig)?;
        Ok((quote, proposal, settlement))
    }
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                let esc = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            }
            other => out.push(other),
        }
    }
    None
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let after = after_colon.trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    if let Some(next_ch) = after[digits.len()..].chars().next() {
        if !matches!(next_ch, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n') {
            return None;
        }
    }
    digits.parse::<u64>().ok()
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let after_colon = rest.trim_start().strip_prefix(':')?;
    let val = after_colon.trim_start();
    if val.starts_with("true") {
        let next = val[4..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(true);
        }
    } else if val.starts_with("false") {
        let next = val[5..].chars().next();
        if next.map_or(true, |c| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n')) {
            return Some(false);
        }
    }
    None
}

fn parse_json_hex32(json: &str, key: &str) -> Result<[u8; 32], SwapError> {
    let h = extract_json_str(json, key)
        .ok_or_else(|| SwapError::Rpc(format!("missing JSON field '{key}'")))?;
    let v = hex::decode(&h).map_err(|e| SwapError::Rpc(format!("invalid hex for '{key}': {e}")))?;
    if v.len() != 32 {
        return Err(SwapError::Rpc(format!(
            "'{key}' must be 32 bytes, got {}",
            v.len()
        )));
    }
    Ok(v.try_into().unwrap())
}

fn validate_txid_hex(s: &str) -> Result<String, &'static str> {
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("txid must be 64-char hex");
    }
    Ok(s.to_ascii_lowercase())
}

#[cfg(test)]
mod auth_and_funding_tests {
    use super::*;

    const UNIT_OPERATOR_TOKEN: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const UNIT_PARTICIPANT_A: &str =
        "1111111111111111111111111111111111111111111111111111111111111111";
    const UNIT_PARTICIPANT_V: &str =
        "2222222222222222222222222222222222222222222222222222222222222222";
    const UNIT_SETTLE_PARTICIPANT: &str =
        "3333333333333333333333333333333333333333333333333333333333333333";

    fn unit_participant_hash(token: &str) -> [u8; 32] {
        maker_participant_token_hash(token)
            .unwrap_or_else(|| token_auth_hash(PARTICIPANT_TOKEN_TAG, &sha256(token.as_bytes())))
    }

    #[test]
    fn loopback_bind_classification() {
        for a in ["127.0.0.1:18800", "127.1.2.3:0", "[::1]:18800", "localhost:18800"] {
            assert!(bind_addr_is_loopback(a), "{a} must be loopback");
        }
        for a in ["0.0.0.0:18800", "[::]:18800", "192.168.1.5:18800", "example.com:18800"] {
            assert!(!bind_addr_is_loopback(a), "{a} must not be loopback");
        }
        // Attack: bracketed loopback with trailing junk.
        assert!(!bind_addr_is_loopback("[::1]junk:18800"));
        assert!(!bind_addr_is_loopback("[127.0.0.1]@evil:18800"));
    }

    #[test]
    fn bearer_and_participant_matching() {
        assert!(ct_bytes_eq(b"s3cret", b"s3cret"));
        assert!(!ct_bytes_eq(b"s3cret", b"other"));
        let hash = unit_participant_hash(UNIT_PARTICIPANT_A);
        assert_eq!(maker_participant_token_hash(UNIT_PARTICIPANT_A), Some(hash));
        assert_ne!(maker_participant_token_hash(UNIT_PARTICIPANT_V), Some(hash));
        assert_ne!(maker_operator_token_hash(UNIT_PARTICIPANT_A).unwrap(), hash);
        let headers = format!(
            "POST /swap/fund HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {UNIT_PARTICIPANT_A}\r\nContent-Length: 2"
        );
        assert!(matches!(
            parse_authorization_token(headers.as_bytes()),
            PresentedToken::Token(_)
        ));
        let lower = format!("POST /x HTTP/1.1\r\nauthorization: bearer {UNIT_PARTICIPANT_A}");
        assert!(matches!(
            parse_authorization_token(lower.as_bytes()),
            PresentedToken::Token(_)
        ));
        assert!(matches!(
            parse_authorization_token(b"POST /x HTTP/1.1\r\nHost: x"),
            PresentedToken::None
        ));
        // Attack: multi-byte UTF-8 straddling byte 7 must not panic.
        let mb = "GET /swap/quote HTTP/1.1\r\nAuthorization: aaaaaa\u{00e9}\r\nHost: x";
        assert!(matches!(
            parse_authorization_token(mb.as_bytes()),
            PresentedToken::Malformed
        ));
        let repl = "GET /swap/quote HTTP/1.1\r\nAuthorization: \u{fffd}\u{fffd}\u{fffd}\r\nHost: x";
        assert!(matches!(
            parse_authorization_token(repl.as_bytes()),
            PresentedToken::Malformed
        ));
        assert!(token_bytes_from_hex("   ").is_none());
        assert!(token_bytes_from_hex("a\r\nInjected: 1").is_none());
        assert!(token_bytes_from_hex(UNIT_PARTICIPANT_A).is_some());
    }

    #[test]
    fn btc_funding_txout_checks_script_amount_and_confs() {
        let spk = p2tr_spk_from_xonly(&[7u8; 32]);
        let good = BitcoinTxOutInfo {
            confirmations: 2,
            value_sats: 100_000,
            script_pubkey_hex: hex::encode(&spk),
        };
        assert!(check_btc_funding_txout(Some(&good), &spk, 100_000, 1).is_ok());
        // Attack: unknown/spent UTXO.
        assert!(check_btc_funding_txout(None, &spk, 100_000, 1).is_err());
        // Attack: pays a different script.
        let wrong = BitcoinTxOutInfo {
            script_pubkey_hex: hex::encode(&p2tr_spk_from_xonly(&[9u8; 32])),
            ..good.clone()
        };
        assert!(check_btc_funding_txout(Some(&wrong), &spk, 100_000, 1).is_err());
        // Attack: underfunded output.
        let short = BitcoinTxOutInfo { value_sats: 99_999, ..good.clone() };
        assert!(check_btc_funding_txout(Some(&short), &spk, 100_000, 1).is_err());
        // Attack: overfunded by 1 sat (BIP-341 amount commitment).
        let over = BitcoinTxOutInfo { value_sats: 100_001, ..good.clone() };
        assert!(check_btc_funding_txout(Some(&over), &spk, 100_000, 1).is_err());
        // Attack: unconfirmed (mempool) output.
        let unconf = BitcoinTxOutInfo { confirmations: 0, ..good.clone() };
        assert!(check_btc_funding_txout(Some(&unconf), &spk, 100_000, 1).is_err());
        // Below the configured confirmation floor.
        assert!(check_btc_funding_txout(Some(&good), &spk, 100_000, 6).is_err());
    }

    fn dummy_record(token: &str) -> MakerSwapRecord {
        MakerSwapRecord {
            created_seq: 0,
            created_at: Instant::now(),
            t_secp: [2u8; 33],
            t_ed: [3u8; 32],
            claim_sighash: [4u8; 32],
            btc_p2tr_address: String::new(),
            btc_output_xonly: [5u8; 32],
            xmr_lock_spend_pk: [6u8; 32],
            maker_xmr_spend_pk: [7u8; 32],
            maker_xmr_spend_share_le: [8u8; 32],
            xmr_lock_address: String::new(),
            xmr_lock_view_pk: [9u8; 32],
            btc_internal_xonly: [10u8; 32],
            agg_internal_claim: true,
            presig: Bip340AdaptorPreSig {
                r_compressed: [2u8; 33],
                s_hat: [1u8; 32],
                negated_t: false,
            },
            taker_refund_xonly: None,
            refund_presig: None,
            refund_presig_btc_outpoint: None,
            taker_msc1_address: None,
            shielded_lock_in_progress: false,
            shielded_swap_id: None,
            shielded_expected_pool_id: None,
            shielded_refund_epoch: None,
            participant_token_hash: Some(unit_participant_hash(token)),
            journal_phase: SwapPhase::Proposed,
            claimed: false,
            extracted_ed_verified: false,
            btc_fund_in_progress: false,
            live_claim_presig_issued: false,
            btc_claim_dest_spk: None,
            btc_claim_fee_sats: None,
            staged_btc_funding_raw_hex: None,
            btc_funding_broadcast: false,
            btc_funding_txid: None,
            btc_funding_vout: None,
            btc_funding_height: None,
            btc_claim_txid: None,
            xmr_lock_txid: None,
            xmr_restore_height: None,
            xmr_sweep_txid: None,
            adaptor_secret_be: None,
        }
    }

    #[test]
    fn cross_swap_authorization_is_route_bound() {
        let cfg = test_cfg();
        let mut st = MakerSwapState::new(cfg);
        let a_id = [0xAAu8; 32];
        let v_id = [0xBBu8; 32];
        st.records.insert(a_id, dummy_record(UNIT_PARTICIPANT_A));
        st.records.insert(v_id, dummy_record(UNIT_PARTICIPANT_V));
        let state = unit_state_arc(st);
        let a_hex = hex::encode(&a_id);
        let v_hex = hex::encode(&v_id);
        let check = |bearer: Option<&str>, req_line: &str, body: &str| -> bool {
            let hdr = match bearer {
                Some(t) => format!("{req_line}\r\nAuthorization: Bearer {t}\r\n"),
                None => format!("{req_line}\r\n"),
            };
            let mut out = Vec::new();
            authorize_maker_request(&mut out, &state, req_line, hdr.as_bytes(), body)
        };

        // Attack: A's token + victim swap_id + own proposal_id.
        let confused = format!(r#"{{"swap_id":"{v_hex}","proposal_id":"{a_hex}"}}"#);
        assert!(!check(Some(UNIT_PARTICIPANT_A), "POST /swap/fund HTTP/1.1", &confused));
        // Attack: A's token directly on victim.
        let direct = format!(r#"{{"swap_id":"{v_hex}"}}"#);
        assert!(!check(Some(UNIT_PARTICIPANT_A), "POST /swap/fund HTTP/1.1", &direct));
        // Legitimate: own token on own swap; operator on non-claim_presig routes.
        let own = format!(r#"{{"swap_id":"{a_hex}"}}"#);
        assert!(check(Some(UNIT_PARTICIPANT_A), "POST /swap/fund HTTP/1.1", &own));
        assert!(check(Some(UNIT_OPERATOR_TOKEN), "POST /swap/fund HTTP/1.1", &direct));
        // claim_presig requires the swap's own participant token specifically;
        // operator token alone is refused and unknown swaps fail closed with 401.
        assert!(!check(Some(UNIT_OPERATOR_TOKEN), "POST /swap/claim_presig HTTP/1.1", &own));
        assert!(!check(Some(UNIT_PARTICIPANT_V), "POST /swap/claim_presig HTTP/1.1", &own));
        assert!(check(Some(UNIT_PARTICIPANT_A), "POST /swap/claim_presig HTTP/1.1", &own));
        let unknown = format!(r#"{{"swap_id":"{}"}}"#, "cc".repeat(32));
        assert!(!check(Some(UNIT_OPERATOR_TOKEN), "POST /swap/claim_presig HTTP/1.1", &unknown));
        // Shielded routes (#1072): same-swap participant or operator passes;
        // cross-swap and ambiguous ids are refused.
        let shielded_confused = format!(r#"{{"swap_id":"{a_hex}","proposal_id":"{v_hex}"}}"#);
        assert!(!check(Some(UNIT_PARTICIPANT_A), "POST /swap/lock_shielded HTTP/1.1", &shielded_confused));
        assert!(!check(Some(UNIT_OPERATOR_TOKEN), "POST /swap/settle_shielded HTTP/1.1", &shielded_confused));
        let shielded_own = format!(r#"{{"proposal_id":"{a_hex}"}}"#);
        assert!(check(Some(UNIT_PARTICIPANT_A), "POST /swap/lock_shielded HTTP/1.1", &shielded_own));
        assert!(!check(Some(UNIT_PARTICIPANT_V), "POST /swap/lock_shielded HTTP/1.1", &shielded_own));
        assert!(check(Some(UNIT_OPERATOR_TOKEN), "POST /swap/lock_shielded HTTP/1.1", &shielded_own));
        assert!(check(Some(UNIT_OPERATOR_TOKEN), "POST /swap/settle_shielded HTTP/1.1", &shielded_own));
    }

    fn test_cfg() -> MakerConfig {
        MakerConfig {
            internal_sk: Scalar::from_be_bytes_mod_n(&sha256(b"unit-token-internal")),
            refund_xonly: [7u8; 32],
            xmr_view_pk: [8u8; 32],
            xmr_lock_view_sk_le: None,
            btc_network: TaprootNetwork::Signet,
            xmr_network: crate::monero_leg::MoneroNetwork::Stagenet,
            btc_amount_sats: 100_000,
            xmr_amount_piconero: 500_000_000_000,
            csv_refund_blocks: 144,
            context: "unit-token".to_string(),
            operator_token_hash: maker_operator_token_hash(UNIT_OPERATOR_TOKEN).ok(),
        }
    }

    #[test]
    fn invalid_operator_token_is_never_coerced_to_unset() {
        for bad in ["operator-secret\n", "bad token", "bad\"token", "tökén", "", &"0".repeat(64)] {
            assert!(
                maker_operator_token_hash(bad).is_err(),
                "invalid operator token {bad:?} must fail closed"
            );
        }
        assert!(maker_operator_token_hash(UNIT_OPERATOR_TOKEN).is_ok());
    }

    #[test]
    fn invalid_operator_token_refuses_startup_before_bind() {
        for bind in ["127.0.0.1:0", "0.0.0.0:0"] {
            let mut cfg = test_cfg();
            cfg.operator_token_hash = None;
            let err = match MakerSwapServer::start_from_state(bind, MakerSwapState::new(cfg)) {
                Ok(_) => panic!("missing operator token must refuse startup on {bind}"),
                Err(e) => e.to_string(),
            };
            assert!(
                err.contains("operator authentication is not configured"),
                "startup on {bind} must fail for missing operator auth, got: {err}"
            );
            let mut cfg = test_cfg();
            cfg.operator_token_hash = Some([0u8; 32]);
            let err = match MakerSwapServer::start_from_state(bind, MakerSwapState::new(cfg)) {
                Ok(_) => panic!("all-zero operator token must refuse startup on {bind}"),
                Err(e) => e.to_string(),
            };
            assert!(
                err.contains("operator authentication is not configured"),
                "startup on {bind} must fail for zero operator auth, got: {err}"
            );
        }
        let err = match MakerSwapServer::start_with_mode_and_token(
            "127.0.0.1:0",
            test_cfg(),
            SwapAssetMode::L1Btc,
            None,
            None,
            Some("bad\"token".to_string()),
        ) {
            Ok(_) => panic!("start_with_mode_and_token must refuse an invalid token"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("64 ASCII hex"), "got: {err}");
    }

    #[test]
    fn btc_funding_outpoint_registry_is_single_use() {
        let a = [0xAAu8; 32];
        let b = [0xBBu8; 32];
        let txid = "cd".repeat(32);
        let mut used = UsedBtcFundingOutpoints::new();
        // First claim wins; txid case does not matter.
        assert!(claim_btc_funding_outpoint(&mut used, &a, &txid.to_uppercase(), Some(0)));
        // Attack: second swap claims the same outpoint.
        assert!(!claim_btc_funding_outpoint(&mut used, &b, &txid, Some(0)));
        assert!(btc_outpoint_claimed_by_other(&used, &b, &txid, Some(0)));
        // Attack: second swap hides behind an unknown vout.
        assert!(!claim_btc_funding_outpoint(&mut used, &b, &txid, None));
        // The owner re-claiming its own outpoint is idempotent,
        // including with the vout not restated.
        assert!(claim_btc_funding_outpoint(&mut used, &a, &txid, Some(0)));
        assert!(claim_btc_funding_outpoint(&mut used, &a, &txid, None));
        // A different vout of the same tx is a distinct outpoint.
        assert!(claim_btc_funding_outpoint(&mut used, &b, &txid, Some(1)));
        // Once another swap holds a vout of this tx, an unknown-vout
        // claim is ambiguous for everyone, the first owner included.
        assert!(!claim_btc_funding_outpoint(&mut used, &a, &txid, None));

        // Unknown-vout-first claims refine, never widen to others.
        let txid2 = "ef".repeat(32);
        let c = [0xCCu8; 32];
        let d = [0xDDu8; 32];
        assert!(claim_btc_funding_outpoint(&mut used, &c, &txid2, None));
        assert!(!claim_btc_funding_outpoint(&mut used, &d, &txid2, Some(5)));
        assert!(claim_btc_funding_outpoint(&mut used, &c, &txid2, Some(5)));
        assert!(!claim_btc_funding_outpoint(&mut used, &d, &txid2, Some(5)));
        assert!(claim_btc_funding_outpoint(&mut used, &d, &txid2, Some(6)));
    }

    #[test]
    fn central_transition_table_is_forward_only_and_exhaustive() {
        use crate::journal::swap_phase_transition;
        // The full lifecycle edges the handlers and recovery use.
        let forward = [
            (SwapPhase::Proposed, SwapPhase::BtcBroadcastPending),
            (SwapPhase::Proposed, SwapPhase::BtcFunded),
            (SwapPhase::Proposed, SwapPhase::XmrFunded),
            (SwapPhase::BtcBroadcastPending, SwapPhase::BtcFunded),
            (SwapPhase::BtcBroadcastPending, SwapPhase::XmrFunded),
            (SwapPhase::BtcFunded, SwapPhase::XmrFunded),
            (SwapPhase::BtcFunded, SwapPhase::BtcClaimed),
            (SwapPhase::XmrFunded, SwapPhase::BtcClaimed),
            (SwapPhase::BtcClaimed, SwapPhase::XmrSwept),
            (SwapPhase::BtcClaimed, SwapPhase::BtcRefundBroadcast),
            (SwapPhase::BtcRefundBroadcast, SwapPhase::BtcRefunded),
            (SwapPhase::BtcFunded, SwapPhase::XmrRefunded),
            (SwapPhase::Proposed, SwapPhase::Aborted),
        ];
        for (from, to) in forward {
            assert_eq!(
                swap_phase_transition(from, to),
                Ok(to),
                "{from:?} -> {to:?} must be allowed"
            );
        }
        // Attack: every downgrade is refused, including the exact
        // journal-downgrade shapes of both FAIL reports.
        let downgrades = [
            (SwapPhase::XmrFunded, SwapPhase::Proposed),
            (SwapPhase::BtcClaimed, SwapPhase::XmrFunded),
            (SwapPhase::BtcClaimed, SwapPhase::BtcFunded),
            (SwapPhase::BtcClaimed, SwapPhase::Proposed),
            (SwapPhase::BtcFunded, SwapPhase::Proposed),
            (SwapPhase::BtcBroadcastPending, SwapPhase::Proposed),
            (SwapPhase::BtcRefundBroadcast, SwapPhase::BtcFunded),
        ];
        for (from, to) in downgrades {
            assert!(
                swap_phase_transition(from, to).is_err(),
                "{from:?} -> {to:?} downgrade must be refused"
            );
        }
        // Terminal phases have no outgoing edges; same-phase
        // re-persistence is always allowed; and no allowed
        // non-abort transition may skip backward across the table
        // (checked exhaustively over every phase pair).
        for from in SwapPhase::ALL {
            assert_eq!(swap_phase_transition(from, from), Ok(from));
            if from.is_terminal() {
                for to in SwapPhase::ALL {
                    if to != from {
                        assert!(
                            swap_phase_transition(from, to).is_err(),
                            "terminal {from:?} -> {to:?} must be refused"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn funding_updates_freeze_once_phase_reaches_claim_settlement() {
        // The daemon-side precondition derived from the transition
        // table: funding routes accept exactly the funding phases.
        for phase in SwapPhase::ALL {
            let expected = matches!(
                phase,
                SwapPhase::Proposed
                    | SwapPhase::BtcBroadcastPending
                    | SwapPhase::BtcFunded
                    | SwapPhase::XmrFunded
            );
            assert_eq!(accepts_funding_updates(phase), expected, "{phase:?}");
        }
    }

    #[test]
    fn btc_funding_outpoints_reload_from_journal() {
        // Attack (B-2) at the registry level: a journaled claim by
        // swap 1 must be present in a freshly constructed state
        // (daemon restart) before any proposal is served.
        use crate::journal::{
            SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapRole,
            JOURNAL_SCHEMA_VERSION,
        };
        let dir = std::env::temp_dir().join(format!(
            "mc-daemon-outpoint-reload-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let first = [0x11u8; 32];
        let second = [0x22u8; 32];
        let txid = "cd".repeat(32);
        {
            let journal = SwapJournal::open(&dir).expect("open journal");
            let rec = SwapJournalRecord {
                version: JOURNAL_SCHEMA_VERSION,
                role: SwapRole::Maker,
                swap_id: first,
                phase: SwapPhase::BtcFunded,
                btc_network: TaprootNetwork::Regtest,
                xmr_network: crate::monero_leg::MoneroNetwork::Stagenet,
                btc_amount_sats: 100_000,
                xmr_amount_piconero: 500_000_000_000,
                csv_refund_blocks: 144,
                btc_min_confs: 1,
                xmr_min_confs: 10,
                btc_internal_xonly: [0x11; 32],
                btc_refund_xonly: [0x22; 32],
                btc_p2tr_address: "bcrt1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq5z0q4k".to_string(),
                btc_output_xonly: [0x33; 32],
                xmr_lock_spend_pk: [0x44; 32],
                xmr_lock_view_pk: [0x55; 32],
                xmr_lock_address: "5".repeat(95),
                t_secp: [0x02; 33],
                t_ed: [0x66; 32],
                claim_sighash: [0x77; 32],
                presig: None,
                btc_funding_txid: Some(txid.clone()),
                btc_funding_raw_hex: None,
                btc_funding_vout: Some(0),
                btc_funding_sats: Some(100_000),
                btc_funding_height: Some(150),
                btc_fee_sats: 500,
                btc_claim_dest_spk: None,
                btc_refund_dest_spk: None,
                btc_claim_txid: None,
                btc_refund_txid: None,
                xmr_lock_txid: None,
                xmr_restore_height: None,
                xmr_claim_dest_address: None,
                xmr_sweep_txid: None,
                taker_refund_xonly: Some([0x24; 32]),
                refund_presig: None,
                maker_share_secp: None,
                maker_xmr_spend_pk: Some([0x45; 32]),
                agg_internal_claim: true,
                xmr_refund_sweep_txid: None,
                xmr_refund_dest_address: None,
                omni_property: None,
                shielded_swap: None,
                participant_token_hash: None,
                secrets: SwapJournalSecrets::default(),
            };
            journal.save(&rec).expect("save journal record");
        }
        let live = MakerLiveBackend {
            journal: Some(SwapJournal::open(&dir).expect("reopen journal")),
            btc_rpc: None,
            xmr_rpc: None,
            refund_sk: None,
            xmr_view_sk_le: None,
            xmr_claim_dest_address: None,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        };
        let mut restarted = MakerSwapState::new_with_live(test_cfg(), live);
        assert!(
            btc_outpoint_claimed_by_other(
                &restarted.used_btc_funding_outpoints,
                &second,
                &txid,
                Some(0)
            ),
            "journaled outpoint must be claimed after restart"
        );
        assert!(!claim_btc_funding_outpoint(
            &mut restarted.used_btc_funding_outpoints,
            &second,
            &txid,
            Some(0)
        ));
        assert!(claim_btc_funding_outpoint(
            &mut restarted.used_btc_funding_outpoints,
            &second,
            &txid,
            Some(1)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Regression tests: journal-downgrade / funding-race / height ---
    // Each test below drives the live HTTP surface with a concrete
    // attack and asserts the refusal plus unchanged durable state.

    fn unit_post_raw(bind: &str, path: &str, body: &str) -> String {
        let mut s = TcpStream::connect(bind).expect("connect maker");
        s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {UNIT_OPERATOR_TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).expect("write request");
        let mut raw = String::new();
        s.read_to_string(&mut raw).expect("read response");
        raw
    }

    fn unit_temp_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "mc-daemon-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    fn unit_live(dir: &std::path::Path, btc_rpc: Option<BitcoinRpcClient>) -> MakerLiveBackend {
        MakerLiveBackend {
            journal: Some(SwapJournal::open(dir).expect("open journal")),
            btc_rpc,
            xmr_rpc: None,
            refund_sk: None,
            xmr_view_sk_le: None,
            xmr_claim_dest_address: None,
            btc_min_confs: 1,
            xmr_min_confs: 10,
            btc_fee_sats: 500,
        }
    }

    fn unit_journal_load(dir: &std::path::Path, id: &[u8; 32]) -> SwapJournalRecord {
        SwapJournal::open(dir).expect("reopen journal").load(id).expect("load journal record")
    }

    /// Concurrent mock bitcoind: one thread per connection so a
    /// handler that blocks (funding-preparation gate) cannot starve
    /// concurrent RPCs from other daemon workers.
    fn unit_mock_rpc<F>(handler: F) -> String
    where
        F: Fn(&str) -> String + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock rpc");
        let addr = listener.local_addr().unwrap().to_string();
        let handler = Arc::new(handler);
        thread::spawn(move || loop {
            let Ok((mut stream, _)) = listener.accept() else { break };
            let h = handler.clone();
            thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
                let mut raw: Vec<u8> = Vec::new();
                let mut buf = [0u8; 8192];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            raw.extend_from_slice(&buf[..n]);
                            let text = String::from_utf8_lossy(&raw);
                            if let Some(pos) = text.find("\r\n\r\n") {
                                let cl: usize = text[..pos]
                                    .lines()
                                    .find_map(|l| {
                                        l.to_ascii_lowercase()
                                            .strip_prefix("content-length:")
                                            .and_then(|v| v.trim().parse().ok())
                                    })
                                    .unwrap_or(0);
                                if raw.len() >= pos + 4 + cl {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let req = String::from_utf8_lossy(&raw).to_string();
                let body = h(&req);
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(http.as_bytes());
                let _ = stream.flush();
                let _ = stream.shutdown(std::net::Shutdown::Write);
            });
        });
        addr
    }

    #[test]
    fn attack_fund_must_not_downgrade_locked_shielded_swap_in_journal() {
        let dir = unit_temp_dir("shielded-downgrade");
        let mut st = MakerSwapState::new_with_live(test_cfg(), unit_live(&dir, None));
        st.asset_mode = SwapAssetMode::ShieldedPool {
            pool_addr: "127.0.0.1:9".to_string(),
            asset_id: 0,
            shielded_amount: 1_000,
            refund_epoch_delta: 10,
        };
        let id = [0x51u8; 32];
        let sh_id = [0x52u8; 32];
        let xmr_txid = "aa".repeat(32);
        let mut rec = dummy_record("token-shielded");
        rec.agg_internal_claim = false;
        rec.shielded_swap_id = Some(sh_id);
        rec.btc_funding_txid = Some(hex::encode(&sh_id));
        rec.btc_funding_vout = Some(0);
        rec.btc_funding_broadcast = false;
        rec.xmr_lock_txid = Some(xmr_txid.clone());
        st.persist_record(&id, &rec, SwapPhase::XmrFunded).expect("persist locked shielded swap");
        rec.journal_phase = SwapPhase::XmrFunded;
        st.records.insert(id, rec);
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");

        // Attack: the L1 funding endpoint must not touch a shielded
        // swap whose notes are already locked on the pool.
        let resp = unit_post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(r#"{{"swap_id":"{}","xmr_lock_txid":"{xmr_txid}"}}"#, hex::encode(&id)),
        );
        assert!(
            resp.starts_with("HTTP/1.1 409") && resp.contains("shielded"),
            "fund on a locked shielded swap must be 409, got: {resp}"
        );
        maker.stop();
        assert_eq!(
            unit_journal_load(&dir, &id).phase,
            SwapPhase::XmrFunded,
            "journal phase of a locked shielded swap must not be downgraded"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_fund_and_refund_presig_must_not_downgrade_btc_claimed_swap() {
        let dir = unit_temp_dir("btcclaimed-downgrade");
        let st = MakerSwapState::new_with_live(test_cfg(), unit_live(&dir, None));
        let id = [0x61u8; 32];
        let taker_refund_xonly =
            mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"unit-claimed-taker-refund"))).x_only_bytes();
        let mut rec = dummy_record("token-claimed");
        rec.extracted_ed_verified = true;
        rec.adaptor_secret_be = Some([9u8; 32]);
        rec.claimed = false; // mid-sweep window: BtcClaimed journaled, sweep pending
        rec.btc_funding_broadcast = true;
        rec.btc_funding_txid = Some("bb".repeat(32));
        rec.btc_funding_vout = Some(0);
        rec.xmr_lock_txid = Some("cc".repeat(32));
        rec.taker_refund_xonly = Some(taker_refund_xonly);
        st.persist_record(&id, &rec, SwapPhase::BtcClaimed).expect("persist claimed swap");
        rec.journal_phase = SwapPhase::BtcClaimed;
        let mut st = st;
        st.records.insert(id, rec);
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");

        let fund = unit_post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(
                r#"{{"swap_id":"{}","xmr_lock_txid":"{}"}}"#,
                hex::encode(&id),
                "cc".repeat(32)
            ),
        );
        assert!(
            fund.starts_with("HTTP/1.1 409") && fund.contains("claim settlement"),
            "fund on a swap in claim settlement must be 409, got: {fund}"
        );
        let presig = unit_post_raw(
            &maker.bind_addr,
            "/swap/refund_presig",
            &format!(
                r#"{{"swap_id":"{}","taker_refund_xonly":"{}","refund_presig_r":"{}","refund_presig_s_hat":"{}","refund_presig_negated_t":false}}"#,
                hex::encode(&id),
                hex::encode(&taker_refund_xonly),
                hex::encode(&[2u8; 33]),
                hex::encode(&[1u8; 32])
            ),
        );
        assert!(
            presig.starts_with("HTTP/1.1 409") && presig.contains("claim settlement"),
            "refund_presig on a swap in claim settlement must be 409, got: {presig}"
        );
        maker.stop();
        assert_eq!(
            unit_journal_load(&dir, &id).phase,
            SwapPhase::BtcClaimed,
            "journal phase of a BtcClaimed swap must not be downgraded"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_fund_must_be_refused_while_btc_funding_in_progress() {
        let dir = unit_temp_dir("fund-in-progress");
        let mut st = MakerSwapState::new_with_live(test_cfg(), unit_live(&dir, None));
        let id = [0x71u8; 32];
        let mut rec = dummy_record("token-progress");
        rec.btc_fund_in_progress = true; // prepare_btc_funding is in flight
        st.records.insert(id, rec);
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");

        let resp = unit_post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(
                r#"{{"swap_id":"{}","btc_funding_txid":"{}","btc_funding_vout":0}}"#,
                hex::encode(&id),
                "dd".repeat(32)
            ),
        );
        assert!(
            resp.starts_with("HTTP/1.1 409") && resp.contains("in progress"),
            "fund during funding preparation must be 409, got: {resp}"
        );
        {
            let st = maker.state.lock().unwrap();
            let rec = st.records.get(&id).expect("record");
            assert!(rec.btc_funding_txid.is_none(), "refused fund must pin no txid");
            assert!(st.used_btc_funding_outpoints.is_empty(), "refused fund must claim no outpoint");
        }
        maker.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_prepare_must_not_overwrite_funding_registered_in_flight() {
        use mastercoin_wire::tx::{Transaction, TxIn, TxOut};
        let mut cfg = test_cfg();
        cfg.refund_xonly =
            mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"unit-race-maker-refund"))).x_only_bytes();
        let internal_x =
            mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"unit-race-internal"))).x_only_bytes();
        let taker_x =
            mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"unit-race-taker-refund"))).x_only_bytes();
        let desc = TaprootLockDescriptor::derive_dual_refund(
            TaprootNetwork::Signet,
            internal_x,
            cfg.refund_xonly,
            taker_x,
            144,
        )
        .expect("derive descriptor");
        let spk_hex = hex::encode(&desc.script_pubkey);
        let tx_a = "a1".repeat(32);

        let entered_sign = Arc::new(AtomicBool::new(false));
        let release_sign = Arc::new(AtomicBool::new(false));
        let send_count = Arc::new(AtomicUsize::new(0));
        let prepared_txids = Arc::new(Mutex::new(Vec::<String>::new()));
        let unsigned_hex = Arc::new(Mutex::new(String::new()));
        let mock_addr = {
            let entered = entered_sign.clone();
            let release = release_sign.clone();
            let sends = send_count.clone();
            let prepared = prepared_txids.clone();
            let unsigned = unsigned_hex.clone();
            let spk = desc.script_pubkey;
            let spk_hex = spk_hex.clone();
            let tx_a = tx_a.clone();
            unit_mock_rpc(move |req| {
                if req.contains("getblockcount") {
                    return r#"{"result":850000,"error":null,"id":"x"}"#.to_string();
                }
                if req.contains("createrawtransaction") {
                    let tx = Transaction {
                        version: 2,
                        inputs: vec![TxIn {
                            previous_output: OutPoint { txid: sha256(b"unit-race-prev"), vout: 0 },
                            script_sig: Vec::new(),
                            sequence: 0xffff_fffe,
                            witness: Vec::new(),
                        }],
                        outputs: vec![TxOut { value: 100_000, script_pubkey: spk.to_vec() }],
                        lock_time: 0,
                    };
                    let raw = hex::encode(&tx.serialize_legacy());
                    *unsigned.lock().unwrap() = raw.clone();
                    return format!(r#"{{"result":"{raw}","error":null,"id":"x"}}"#);
                }
                if req.contains("fundrawtransaction") {
                    let raw = unsigned.lock().unwrap().clone();
                    return format!(
                        r#"{{"result":{{"hex":"{raw}","fee":0.00000500,"changepos":-1}},"error":null,"id":"x"}}"#
                    );
                }
                if req.contains("signrawtransactionwithwallet") {
                    // Hold preparation in flight until the test has
                    // run the concurrent fund attack.
                    entered.store(true, Ordering::SeqCst);
                    for _ in 0..2000 {
                        if release.load(Ordering::SeqCst) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(5));
                    }
                    let raw = unsigned.lock().unwrap().clone();
                    let bytes = hex::decode(&raw).expect("unsigned hex");
                    let mut tx = Transaction::deserialize(&bytes).expect("unsigned tx");
                    for inp in &mut tx.inputs {
                        inp.witness = vec![vec![0x30u8; 64]];
                    }
                    prepared.lock().unwrap().push(tx.txid_hex());
                    let signed = hex::encode(&tx.serialize());
                    return format!(
                        r#"{{"result":{{"hex":"{signed}","complete":true}},"error":null,"id":"x"}}"#
                    );
                }
                if req.contains("gettxout") && req.contains(&tx_a) {
                    return format!(
                        r#"{{"result":{{"confirmations":2,"value":0.00100000,"scriptPubKey":{{"hex":"{spk_hex}"}}}},"error":null,"id":"x"}}"#
                    );
                }
                if req.contains("sendrawtransaction") {
                    sends.fetch_add(1, Ordering::SeqCst);
                    let txid = prepared.lock().unwrap().first().cloned().unwrap_or_default();
                    return format!(r#"{{"result":"{txid}","error":null,"id":"x"}}"#);
                }
                r#"{"result":null,"error":null,"id":"x"}"#.to_string()
            })
        };

        let dir = unit_temp_dir("prepare-race");
        let live = unit_live(&dir, Some(BitcoinRpcClient::new(mock_addr)));
        let mut st = MakerSwapState::new_with_live(cfg, live);
        let id = [0x81u8; 32];
        let mut rec = dummy_record("token-race");
        rec.btc_internal_xonly = internal_x;
        rec.btc_output_xonly = desc.output_xonly;
        rec.btc_p2tr_address = desc.address.clone();
        rec.taker_refund_xonly = Some(taker_x);
        st.records.insert(id, rec);
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");
        let bind = maker.bind_addr.clone();
        let id_hex = hex::encode(&id);

        let prep = thread::spawn(move || {
            unit_post_raw(&bind, "/swap/prepare_btc_funding", &format!(r#"{{"swap_id":"{id_hex}"}}"#))
        });
        for _ in 0..2000 {
            if entered_sign.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(entered_sign.load(Ordering::SeqCst), "prepare must reach the signing RPC");

        // Attack: register a different confirmed funding outpoint
        // while preparation is in flight.
        let fund = unit_post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(r#"{{"swap_id":"{}","btc_funding_txid":"{tx_a}","btc_funding_vout":0}}"#, hex::encode(&id)),
        );
        // Simulate the refund presig for TX_A landing in the same window.
        {
            let mut st = maker.state.lock().unwrap();
            let rec = st.records.get_mut(&id).expect("record");
            rec.btc_funding_txid = Some(tx_a.clone());
            rec.btc_funding_vout = Some(0);
            rec.btc_funding_broadcast = true;
            rec.refund_presig = Some(Bip340AdaptorPreSig {
                r_compressed: [2u8; 33],
                s_hat: [1u8; 32],
                negated_t: false,
            });
        }
        release_sign.store(true, Ordering::SeqCst);
        let prep_resp = prep.join().expect("prepare thread");

        assert!(
            fund.starts_with("HTTP/1.1 409") && fund.contains("in progress"),
            "concurrent fund must be 409, got: {fund}"
        );
        assert!(
            prep_resp.starts_with("HTTP/1.1 409") && prep_resp.contains("state changed"),
            "prepare must abort when funding state changed in flight, got: {prep_resp}"
        );
        {
            let st = maker.state.lock().unwrap();
            let rec = st.records.get(&id).expect("record");
            assert_eq!(rec.btc_funding_txid.as_deref(), Some(tx_a.as_str()), "funding txid must not be overwritten");
            assert!(rec.staged_btc_funding_raw_hex.is_none(), "aborted prepare must stage nothing");
            assert!(rec.btc_funding_broadcast, "broadcast flag must not be reset");
            for tx_b in prepared_txids.lock().unwrap().iter() {
                assert!(
                    !st.used_btc_funding_outpoints.contains_key(&(tx_b.clone(), Some(0))),
                    "aborted prepare must not claim its staged outpoint"
                );
            }
        }
        // And no broadcast may follow from the mismatched state.
        let fund_btc = unit_post_raw(
            &maker.bind_addr,
            "/swap/fund_btc",
            &format!(r#"{{"swap_id":"{}"}}"#, hex::encode(&id)),
        );
        // TX_A is already broadcast, so fund_btc short-circuits
        // without broadcasting anything new.
        assert!(
            fund_btc.starts_with("HTTP/1.1 200"),
            "fund_btc on already-broadcast TX_A must short-circuit, got: {fund_btc}"
        );
        assert_eq!(send_count.load(Ordering::SeqCst), 0, "no BTC may be broadcast for the mismatched presig");
        maker.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_fund_btc_must_not_broadcast_with_unbound_refund_presig() {
        let tx_b = "b1".repeat(32);
        let send_count = Arc::new(AtomicUsize::new(0));
        let mock_addr = {
            let sends = send_count.clone();
            let tx_b = tx_b.clone();
            unit_mock_rpc(move |req| {
                if req.contains("sendrawtransaction") {
                    sends.fetch_add(1, Ordering::SeqCst);
                    return format!(r#"{{"result":"{tx_b}","error":null,"id":"x"}}"#);
                }
                r#"{"result":null,"error":null,"id":"x"}"#.to_string()
            })
        };
        let dir = unit_temp_dir("fund-btc-unbound");
        let live = unit_live(&dir, Some(BitcoinRpcClient::new(mock_addr)));
        let mut st = MakerSwapState::new_with_live(test_cfg(), live);
        let id = [0x91u8; 32];
        let mut rec = dummy_record("token-unbound");
        // A presig is present, but it was never verified against the
        // staged outpoint through the refund_presig handler.
        rec.refund_presig = Some(Bip340AdaptorPreSig {
            r_compressed: [2u8; 33],
            s_hat: [1u8; 32],
            negated_t: false,
        });
        rec.staged_btc_funding_raw_hex = Some("00".to_string());
        rec.btc_funding_txid = Some(tx_b.clone());
        rec.btc_funding_vout = Some(0);
        rec.btc_funding_broadcast = false;
        st.records.insert(id, rec);
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");

        let resp = unit_post_raw(
            &maker.bind_addr,
            "/swap/fund_btc",
            &format!(r#"{{"swap_id":"{}"}}"#, hex::encode(&id)),
        );
        assert!(
            resp.starts_with("HTTP/1.1 409") && resp.contains("not bound"),
            "fund_btc with an unbound refund presig must be 409, got: {resp}"
        );
        assert_eq!(send_count.load(Ordering::SeqCst), 0, "unbound presig must never broadcast");
        {
            let st = maker.state.lock().unwrap();
            assert!(!st.records.get(&id).expect("record").btc_funding_broadcast);
        }
        maker.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_verified_fund_must_pin_chain_derived_height_not_caller_height() {
        let spk_hex = hex::encode(&p2tr_spk_from_xonly(&[5u8; 32]));
        let good_txid = "a1".repeat(32);
        let mock_addr = {
            let spk_hex = spk_hex.clone();
            let good_txid = good_txid.clone();
            unit_mock_rpc(move |req| {
                if req.contains("getblockcount") {
                    return r#"{"result":500,"error":null,"id":"x"}"#.to_string();
                }
                if req.contains("gettxout") && req.contains(&good_txid) {
                    return format!(
                        r#"{{"result":{{"confirmations":2,"value":0.00100000,"scriptPubKey":{{"hex":"{spk_hex}"}}}},"error":null,"id":"x"}}"#
                    );
                }
                r#"{"result":null,"error":null,"id":"x"}"#.to_string()
            })
        };
        let dir = unit_temp_dir("derived-height");
        let live = unit_live(&dir, Some(BitcoinRpcClient::new(mock_addr)));
        let mut st = MakerSwapState::new_with_live(test_cfg(), live);
        let id = [0xA1u8; 32];
        st.records.insert(id, dummy_record("token-height"));
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");

        // Attack: pin btc_funding_height = 18446744073709551615 so
        // CSV refunds never mature and claim scans start past the claim.
        let resp = unit_post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(
                r#"{{"swap_id":"{}","btc_funding_txid":"{good_txid}","btc_funding_vout":0,"btc_funding_height":18446744073709551615}}"#,
                hex::encode(&id)
            ),
        );
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains(r#""phase":"btc_funded""#),
            "verified funding must succeed, got: {resp}"
        );
        // Authoritative height: tip 500 with 2 confirmations -> 499.
        assert_eq!(unit_journal_load(&dir, &id).btc_funding_height, Some(499));
        // A later caller height must not move the pinned height.
        let again = unit_post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(
                r#"{{"swap_id":"{}","btc_funding_txid":"{good_txid}","btc_funding_vout":0,"btc_funding_height":123}}"#,
                hex::encode(&id)
            ),
        );
        assert!(again.starts_with("HTTP/1.1 200"), "re-funding with a stray height must stay harmless, got: {again}");
        assert_eq!(unit_journal_load(&dir, &id).btc_funding_height, Some(499));
        maker.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_unverified_fund_must_not_pin_caller_height() {
        let dir = unit_temp_dir("unverified-height");
        let mut st = MakerSwapState::new_with_live(test_cfg(), unit_live(&dir, None));
        let id = [0xB1u8; 32];
        st.records.insert(id, dummy_record("token-unverified-height"));
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");

        let resp = unit_post_raw(
            &maker.bind_addr,
            "/swap/fund",
            &format!(
                r#"{{"swap_id":"{}","btc_funding_txid":"{}","btc_funding_vout":0,"btc_funding_height":18446744073709551615}}"#,
                hex::encode(&id),
                "e1".repeat(32)
            ),
        );
        assert!(
            resp.starts_with("HTTP/1.1 200") && resp.contains(r#""phase":"proposed""#),
            "unverified registration stays proposed, got: {resp}"
        );
        assert_eq!(
            unit_journal_load(&dir, &id).btc_funding_height, None,
            "an unverified caller height must never be journaled"
        );
        maker.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    // --- Regression tests: c95f60e2 FAIL report (B-1..B-4) ---
    // Identifiers below name the c95f60e2 report's findings; the
    // earlier b46823fc4e findings keep their existing tests above
    // (shielded/BtcClaimed downgrade, prepare/fund race, height).

    /// Drive the real request handlers in-process (no socket
    /// bind): same auth pre-check, same handlers, same response
    /// bytes as the socket path.
    fn unit_dispatch(
        state: &Arc<Mutex<MakerSwapState>>,
        req_line: &str,
        body: &str,
        bearer: Option<&str>,
    ) -> String {
        let header_bytes = match bearer {
            Some(t) => format!("{req_line}\r\nAuthorization: Bearer {t}\r\n").into_bytes(),
            None => format!("{req_line}\r\n").into_bytes(),
        };
        let mut out: Vec<u8> = Vec::new();
        dispatch_maker_http(&mut out, state, req_line, &header_bytes, body);
        String::from_utf8_lossy(&out).to_string()
    }

    fn unit_state_arc(st: MakerSwapState) -> Arc<Mutex<MakerSwapState>> {
        Arc::new(Mutex::new(st))
    }

    /// Crypto-consistent settle fixture: a record whose presig,
    /// descriptor and sighash line up, plus the completed claim
    /// signature a taker holding `t` would submit. This is the
    /// exact completed-placeholder signature of c95f60e2 B-1 when
    /// `live_claim_presig_issued` stays false.
    fn unit_settle_setup() -> (MakerConfig, MakerSwapRecord, [u8; 64]) {
        let mut cfg = test_cfg();
        cfg.refund_xonly =
            mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"unit-settle-refund"))).x_only_bytes();
        let taker_refund_xonly =
            mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"unit-settle-taker-refund")))
                .x_only_bytes();
        let (secret, t_secp, t_ed) = generate_adaptor_secret();
        let t_secp_pt = parse_secp_compressed(&t_secp).expect("t_secp point");
        let internal_x =
            agg_internal_xonly(&cfg.internal_xonly(), t_secp_pt).expect("aggregate internal key");
        let desc = TaprootLockDescriptor::derive_dual_refund(
            cfg.btc_network,
            internal_x,
            cfg.refund_xonly,
            taker_refund_xonly,
            cfg.csv_refund_blocks,
        )
        .expect("descriptor");
        let sighash = sha256(b"unit-settle-sighash");
        let nonce_seed = [7u8; 32];
        let presig = bip340_adaptor_presign_agg_internal(
            cfg.internal_sk,
            t_secp_pt,
            Some(&desc.merkle_root),
            &sighash,
            &nonce_seed,
        )
        .expect("presign");
        let sig = bip340_adaptor_complete_agg_internal(
            &presig,
            secret.to_secp_scalar(),
            t_secp_pt,
            &desc.output_xonly,
            &sighash,
        )
        .expect("complete presig");
        let mut rec = dummy_record(UNIT_SETTLE_PARTICIPANT);
        rec.t_secp = t_secp;
        rec.t_ed = t_ed;
        rec.claim_sighash = sighash;
        rec.btc_output_xonly = desc.output_xonly;
        rec.btc_internal_xonly = internal_x;
        rec.btc_p2tr_address = desc.address;
        rec.presig = presig;
        rec.taker_refund_xonly = Some(taker_refund_xonly);
        (cfg, rec, sig)
    }

    fn unit_live_funded_record(rec: &mut MakerSwapRecord) {
        rec.btc_funding_broadcast = true;
        rec.btc_funding_txid = Some("f1".repeat(32));
        rec.btc_funding_vout = Some(0);
        rec.btc_funding_height = Some(500);
        rec.xmr_lock_txid = Some("f2".repeat(32));
    }

    #[test]
    fn attack_c95_b1_settle_live_swap_without_live_claim_presig_refused() {
        // c95f60e2 B-1: after real BTC funding, a participant
        // completing the propose-time placeholder presig and
        // calling settle (skipping claim_presig) must not move
        // the journal to BtcClaimed/XmrSwept or touch secrets.
        let (cfg, mut rec, sig) = unit_settle_setup();
        unit_live_funded_record(&mut rec);
        rec.live_claim_presig_issued = false;
        let dir = unit_temp_dir("c95-b1-placeholder-settle");
        let st = MakerSwapState::new_with_live(cfg, unit_live(&dir, None));
        let id = [0xC1u8; 32];
        st.persist_record(&id, &rec, SwapPhase::XmrFunded).expect("persist funded swap");
        rec.journal_phase = SwapPhase::XmrFunded;
        let mut st = st;
        st.records.insert(id, rec);
        let state = unit_state_arc(st);

        let resp = unit_dispatch(
            &state,
            "POST /swap/settle HTTP/1.1",
            &format!(
                r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
                hex::encode(&id),
                hex::encode(&sig)
            ),
            Some(UNIT_OPERATOR_TOKEN),
        );
        assert!(
            resp.starts_with("HTTP/1.1 409") && resp.contains("live claim presig"),
            "placeholder settle on a funded swap must be 409, got: {resp}"
        );
        let loaded = unit_journal_load(&dir, &id);
        assert_eq!(loaded.phase, SwapPhase::XmrFunded, "journal must not advance to BtcClaimed");
        assert!(
            loaded.secrets.xmr_spend_share_le.is_some(),
            "recovery secrets must remain journaled"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_c95_b1_settle_live_swap_without_onchain_claim_refused() {
        // c95f60e2 B-1: even with a live claim presig issued,
        // settle on a funded swap with no claim txid and no
        // on-chain spend of the funding outpoint must refuse
        // before journaling BtcClaimed (the zero-XMR watchtower
        // blinding shape).
        let (cfg, mut rec, sig) = unit_settle_setup();
        unit_live_funded_record(&mut rec);
        rec.live_claim_presig_issued = true;
        let mock_addr = unit_mock_rpc(move |req| {
            if req.contains("getrawmempool") {
                return r#"{"result":[],"error":null,"id":"x"}"#.to_string();
            }
            if req.contains("getblockcount") {
                return r#"{"result":500,"error":null,"id":"x"}"#.to_string();
            }
            if req.contains("getblockhash") {
                return format!(r#"{{"result":"{}","error":null,"id":"x"}}"#, "00".repeat(32));
            }
            if req.contains("getblock") {
                return r#"{"result":{"tx":[]},"error":null,"id":"x"}"#.to_string();
            }
            r#"{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction"},"id":"x"}"#.to_string()
        });
        let dir = unit_temp_dir("c95-b1-no-claim-settle");
        let live = unit_live(&dir, Some(BitcoinRpcClient::new(mock_addr)));
        let st = MakerSwapState::new_with_live(cfg, live);
        let id = [0xC2u8; 32];
        st.persist_record(&id, &rec, SwapPhase::XmrFunded).expect("persist funded swap");
        rec.journal_phase = SwapPhase::XmrFunded;
        let mut st = st;
        st.records.insert(id, rec);
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");

        let resp = unit_post_raw(
            &maker.bind_addr,
            "/swap/settle",
            &format!(
                r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
                hex::encode(&id),
                hex::encode(&sig)
            ),
        );
        assert!(
            resp.starts_with("HTTP/1.1 409") && resp.contains("btc claim txid required"),
            "settle with no on-chain claim must be 409, got: {resp}"
        );
        maker.stop();
        let loaded = unit_journal_load(&dir, &id);
        assert_eq!(loaded.phase, SwapPhase::XmrFunded, "journal must not advance to BtcClaimed");
        assert!(loaded.secrets.xmr_spend_share_le.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_btcclaimed_settle_retry_is_not_treated_as_funded() {
        // Regression: an offline (never-funded) settle journals
        // BtcClaimed before the Monero sweep so a sweep failure can
        // be retried. That phase alone is not funding evidence, so
        // the retry must not demand a live claim presig or an
        // on-chain claim for BTC that was never broadcast.
        let (cfg, mut rec, sig) = unit_settle_setup();
        rec.journal_phase = SwapPhase::BtcClaimed;
        let dir = unit_temp_dir("offline-btcclaimed-retry");
        let mut st = MakerSwapState::new_with_live(cfg, unit_live(&dir, None));
        let id = [0xC5u8; 32];
        st.persist_record(&id, &rec, SwapPhase::BtcClaimed)
            .expect("persist claimed");
        st.records.insert(id, rec);
        let state = unit_state_arc(st);
        let resp = unit_dispatch(
            &state,
            "POST /swap/settle HTTP/1.1",
            &format!(
                r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
                hex::encode(&id),
                hex::encode(&sig)
            ),
            Some(UNIT_OPERATOR_TOKEN),
        );
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "offline settle retry must not demand a live claim, got: {resp}"
        );
        assert_eq!(unit_journal_load(&dir, &id).phase, SwapPhase::BtcClaimed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_funded_btcclaimed_settle_retry_still_requires_live_claim() {
        // Attack counterpart: a BtcClaimed record that entered
        // claim settlement from real funding (broadcast flag set,
        // live claim presig issued) must stay behind the live
        // on-chain claim gate on every retry, and its recovery
        // secrets must remain journaled when that gate refuses.
        let (cfg, mut rec, sig) = unit_settle_setup();
        unit_live_funded_record(&mut rec);
        rec.live_claim_presig_issued = true;
        rec.journal_phase = SwapPhase::BtcClaimed;
        let dir = unit_temp_dir("funded-btcclaimed-retry");
        let mut st = MakerSwapState::new_with_live(cfg, unit_live(&dir, None));
        let id = [0xC6u8; 32];
        st.persist_record(&id, &rec, SwapPhase::BtcClaimed)
            .expect("persist claimed");
        st.records.insert(id, rec);
        let state = unit_state_arc(st);
        let resp = unit_dispatch(
            &state,
            "POST /swap/settle HTTP/1.1",
            &format!(
                r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
                hex::encode(&id),
                hex::encode(&sig)
            ),
            Some(UNIT_OPERATOR_TOKEN),
        );
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("live bitcoind RPC"),
            "funded settle retry without a live claim check must refuse, got: {resp}"
        );
        let loaded = unit_journal_load(&dir, &id);
        assert_eq!(loaded.phase, SwapPhase::BtcClaimed);
        assert!(
            loaded.secrets.xmr_spend_share_le.is_some(),
            "recovery secrets must remain journaled"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn settle_requires_live_claim_classification() {
        // Mutation pin for every funding-evidence arm of the
        // settle gate (SECURITY-CHECKLIST B.12): dropping any arm
        // must fail here.
        let mut rec = dummy_record("token-classify");
        assert!(!settle_requires_live_claim(&rec), "proposed offline swap");
        rec.journal_phase = SwapPhase::BtcClaimed;
        assert!(!settle_requires_live_claim(&rec), "offline BtcClaimed");
        rec.live_claim_presig_issued = true;
        assert!(settle_requires_live_claim(&rec), "funded BtcClaimed via presig");
        rec.live_claim_presig_issued = false;
        rec.btc_funding_broadcast = true;
        assert!(settle_requires_live_claim(&rec), "funded BtcClaimed via broadcast");
        rec.btc_funding_broadcast = false;
        for phase in [
            SwapPhase::BtcBroadcastPending,
            SwapPhase::BtcFunded,
            SwapPhase::XmrFunded,
        ] {
            rec.journal_phase = phase;
            assert!(settle_requires_live_claim(&rec), "funded phase {phase:?}");
        }
        rec.journal_phase = SwapPhase::Proposed;
        rec.btc_funding_broadcast = true;
        assert!(settle_requires_live_claim(&rec), "broadcast before phase advance");
        rec.btc_funding_broadcast = false;
        rec.journal_phase = SwapPhase::XmrSwept;
        assert!(!settle_requires_live_claim(&rec), "offline swept duplicate");
    }

    #[test]
    fn terminal_persist_keeps_recovery_secrets_without_confirmed_spend_proof() {
        // c95f60e2 B-1 / wipe invariant: reaching a terminal phase
        // alone never wipes journaled recovery secrets; only a
        // ConfirmedSpendProof carried into the persist does.
        let dir = unit_temp_dir("secret-wipe-proof");
        let mut st = MakerSwapState::new_with_live(test_cfg(), unit_live(&dir, None));
        let kept_id = [0xC3u8; 32];
        let wiped_id = [0xC4u8; 32];
        let offline_id = [0xC7u8; 32];
        for id in [kept_id, wiped_id, offline_id] {
            let mut rec = dummy_record("token-wipe");
            st.persist_record(&id, &rec, SwapPhase::BtcClaimed).expect("persist claimed");
            rec.journal_phase = SwapPhase::BtcClaimed;
            st.records.insert(id, rec);
        }
        st.transition_and_persist(&kept_id, SwapPhase::XmrSwept, PersistScrub::Keep)
            .expect("terminal persist without proof");
        let kept = unit_journal_load(&dir, &kept_id);
        assert_eq!(kept.phase, SwapPhase::XmrSwept);
        assert!(
            kept.secrets.xmr_spend_share_le.is_some() && kept.secrets.btc_internal_sk_be.is_some(),
            "secrets must survive a terminal persist with no confirmed spend proof"
        );
        let proof =
            ConfirmedSpendProof::from_observed("ab".repeat(32), 6, 6).expect("floor proof");
        st.transition_and_persist(
            &wiped_id,
            SwapPhase::XmrSwept,
            PersistScrub::ConfirmedSpend(&proof),
        )
        .expect("terminal persist with proof");
        let wiped = unit_journal_load(&dir, &wiped_id);
        assert_eq!(wiped.phase, SwapPhase::XmrSwept);
        assert!(wiped.secrets.is_empty(), "confirmed spend proof must wipe recovery secrets");
        // A completed sweep of a swap that never had live BTC
        // funding has no spend to prove, so its terminal persist
        // wipes too; the settle handler selects this only when
        // `settle_requires_live_claim` is false.
        st.transition_and_persist(
            &offline_id,
            SwapPhase::XmrSwept,
            PersistScrub::SweptWithoutLiveFunding,
        )
        .expect("terminal persist after offline sweep");
        let offline = unit_journal_load(&dir, &offline_id);
        assert_eq!(offline.phase, SwapPhase::XmrSwept);
        assert!(offline.secrets.is_empty(), "offline swept persist must wipe recovery secrets");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn unit_staged_fund_btc_record(txid: &str) -> MakerSwapRecord {
        let mut rec = dummy_record("token-wal");
        rec.refund_presig = Some(Bip340AdaptorPreSig {
            r_compressed: [2u8; 33],
            s_hat: [1u8; 32],
            negated_t: false,
        });
        rec.refund_presig_btc_outpoint = Some((txid.to_string(), 0));
        rec.staged_btc_funding_raw_hex = Some("aabbcc".to_string());
        rec.btc_funding_txid = Some(txid.to_string());
        rec.btc_funding_vout = Some(0);
        rec.btc_funding_height = Some(850_000);
        rec
    }

    #[test]
    fn crash_c95_b2_write_ahead_failure_refuses_broadcast() {
        // Crash point BEFORE broadcast, at the write-ahead write:
        // if the journal write fails, fund_btc must not broadcast.
        let send_count = Arc::new(AtomicUsize::new(0));
        let mock_addr = {
            let sends = send_count.clone();
            unit_mock_rpc(move |req| {
                if req.contains("sendrawtransaction") {
                    sends.fetch_add(1, Ordering::SeqCst);
                }
                r#"{"result":null,"error":null,"id":"x"}"#.to_string()
            })
        };
        let dir = unit_temp_dir("c95-b2-wal-fails");
        let live = unit_live(&dir, Some(BitcoinRpcClient::new(mock_addr)));
        let mut st = MakerSwapState::new_with_live(test_cfg(), live);
        let id = [0xD1u8; 32];
        let txid = "d1".repeat(32);
        st.records.insert(id, unit_staged_fund_btc_record(&txid));
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");
        // Break the journal after startup so the write-ahead fails.
        std::fs::remove_dir_all(&dir).expect("remove journal dir");
        let resp = unit_post_raw(
            &maker.bind_addr,
            "/swap/fund_btc",
            &format!(r#"{{"swap_id":"{}"}}"#, hex::encode(&id)),
        );
        assert!(
            resp.starts_with("HTTP/1.1 500") && resp.contains("write-ahead"),
            "failed write-ahead must be 500 before broadcast, got: {resp}"
        );
        assert_eq!(send_count.load(Ordering::SeqCst), 0, "nothing may broadcast on WAL failure");
        {
            let st = maker.state.lock().unwrap();
            let rec = st.records.get(&id).expect("record");
            assert!(!rec.btc_funding_broadcast);
            assert!(!rec.btc_fund_in_progress, "in-progress flag must clear so retry is possible");
        }
        maker.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_c95_b2_broadcast_unknown_then_minus27_retry_recovers() {
        // Crash points AFTER the write-ahead write:
        // 1) sendrawtransaction errors (RPC timeout shape) and the
        //    chain probe cannot see the tx yet: the swap stays
        //    journaled in BtcBroadcastPending with the signed tx.
        // 2) The retry hits bitcoind -27 because the first
        //    broadcast actually landed: the probe finds the txid
        //    on chain and the swap finalizes to BtcFunded.
        let landed = Arc::new(AtomicBool::new(false));
        let send_count = Arc::new(AtomicUsize::new(0));
        let txid = "d2".repeat(32);
        let mock_addr = {
            let landed = landed.clone();
            let sends = send_count.clone();
            let spk_hex = hex::encode(&p2tr_spk_from_xonly(&[5u8; 32]));
            unit_mock_rpc(move |req| {
                if req.contains("sendrawtransaction") {
                    sends.fetch_add(1, Ordering::SeqCst);
                    return if landed.load(Ordering::SeqCst) {
                        r#"{"result":null,"error":{"code":-27,"message":"Transaction already in block chain"},"id":"x"}"#.to_string()
                    } else {
                        r#"{"result":null,"error":{"code":-1,"message":"read timed out"},"id":"x"}"#.to_string()
                    };
                }
                if req.contains("gettxout") {
                    return if landed.load(Ordering::SeqCst) {
                        format!(r#"{{"result":{{"confirmations":2,"value":0.00100000,"scriptPubKey":{{"hex":"{spk_hex}"}}}},"error":null,"id":"x"}}"#)
                    } else {
                        r#"{"result":null,"error":null,"id":"x"}"#.to_string()
                    };
                }
                if req.contains("getrawtransaction") {
                    return r#"{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction"},"id":"x"}"#.to_string();
                }
                r#"{"result":null,"error":null,"id":"x"}"#.to_string()
            })
        };
        let dir = unit_temp_dir("c95-b2-crash-points");
        let live = unit_live(&dir, Some(BitcoinRpcClient::new(mock_addr)));
        let mut st = MakerSwapState::new_with_live(test_cfg(), live);
        let id = [0xD2u8; 32];
        st.records.insert(id, unit_staged_fund_btc_record(&txid));
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");
        let body = format!(r#"{{"swap_id":"{}"}}"#, hex::encode(&id));

        // 1) Unknown outcome: 502, WAL record durable and guarded.
        let first = unit_post_raw(&maker.bind_addr, "/swap/fund_btc", &body);
        assert!(
            first.starts_with("HTTP/1.1 502"),
            "unknown broadcast outcome must be 502, got: {first}"
        );
        let journaled = unit_journal_load(&dir, &id);
        assert_eq!(
            journaled.phase,
            SwapPhase::BtcBroadcastPending,
            "broadcast intent must be journaled write-ahead, never stranded in Proposed"
        );
        assert_eq!(journaled.btc_funding_txid.as_deref(), Some(txid.as_str()));
        assert_eq!(
            journaled.btc_funding_raw_hex.as_deref(),
            Some("aabbcc"),
            "signed funding tx must be journaled before broadcast"
        );
        // After a restart the watchtower must guard the pending
        // record, not idle in AwaitingFunding.
        let decision = crate::watchtower::evaluate_record(
            &journaled,
            850_050,
            &crate::watchtower::WatchtowerPolicy::default(),
        );
        assert!(
            matches!(decision, crate::watchtower::WatchtowerDecision::AttemptClaimSweep { .. }),
            "pending broadcast must be actively resolved by recovery, got: {decision:?}"
        );
        {
            let st = maker.state.lock().unwrap();
            let rec = st.records.get(&id).expect("record");
            assert_eq!(rec.journal_phase, SwapPhase::BtcBroadcastPending);
            assert!(!rec.btc_funding_broadcast);
            assert!(!rec.btc_fund_in_progress);
        }

        // 2) Broadcast actually landed; retry sees -27 and finalizes.
        landed.store(true, Ordering::SeqCst);
        let second = unit_post_raw(&maker.bind_addr, "/swap/fund_btc", &body);
        assert!(
            second.starts_with("HTTP/1.1 200") && second.contains(r#""phase":"btc_funded""#),
            "-27 retry with on-chain txid must finalize funded, got: {second}"
        );
        let journaled = unit_journal_load(&dir, &id);
        assert_eq!(journaled.phase, SwapPhase::BtcFunded);
        assert_eq!(journaled.btc_funding_raw_hex, None, "staged tx clears once funded is recorded");
        assert_eq!(send_count.load(Ordering::SeqCst), 2, "exactly the two fund_btc attempts broadcast");
        maker.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_c95_b3_l1omni_fund_requires_omni_property_on_chain() {
        // c95f60e2 B-3: in L1Omni mode, POST /swap/fund must
        // verify the Omni property id/amount via Omni RPC; plain
        // carrier-dust BTC with zero tokens must never fund.
        let omni_calls = Arc::new(AtomicUsize::new(0));
        let omni_funded = Arc::new(AtomicBool::new(false));
        let txid = "e3".repeat(32);
        let mock_addr = {
            let calls = omni_calls.clone();
            let funded = omni_funded.clone();
            let spk_hex = hex::encode(&p2tr_spk_from_xonly(&[5u8; 32]));
            unit_mock_rpc(move |req| {
                if req.contains("getblockcount") {
                    return r#"{"result":500,"error":null,"id":"x"}"#.to_string();
                }
                if req.contains("gettxout") {
                    return format!(r#"{{"result":{{"confirmations":2,"value":0.00100000,"scriptPubKey":{{"hex":"{spk_hex}"}}}},"error":null,"id":"x"}}"#);
                }
                if req.contains("omni_getbalance") {
                    calls.fetch_add(1, Ordering::SeqCst);
                    return if funded.load(Ordering::SeqCst) {
                        r#"{"result":{"balance":"1000.00000000","reserved":"0.00000000"},"error":null,"id":"x"}"#.to_string()
                    } else {
                        r#"{"result":{"balance":"0.00000000","reserved":"0.00000000"},"error":null,"id":"x"}"#.to_string()
                    };
                }
                if req.contains("omni_gettransaction") {
                    calls.fetch_add(1, Ordering::SeqCst);
                    return if funded.load(Ordering::SeqCst) {
                        r#"{"result":{"valid":true,"propertyid":31,"amount":"1000.00000000","confirmations":2},"error":null,"id":"x"}"#.to_string()
                    } else {
                        r#"{"result":null,"error":{"code":-5,"message":"No Omni transaction"},"id":"x"}"#.to_string()
                    };
                }
                r#"{"result":null,"error":null,"id":"x"}"#.to_string()
            })
        };
        let dir = unit_temp_dir("c95-b3-l1omni");
        let live = unit_live(&dir, Some(BitcoinRpcClient::new(mock_addr)));
        let mut st = MakerSwapState::new_with_live(test_cfg(), live);
        st.asset_mode = SwapAssetMode::L1Omni {
            property_id: 31,
            property_amount: 100_000_000_000,
        };
        let id = [0xE3u8; 32];
        st.records.insert(id, dummy_record("token-omni"));
        let mut maker = MakerSwapServer::start_from_state("127.0.0.1:0", st).expect("start maker");
        let body = format!(
            r#"{{"swap_id":"{}","btc_funding_txid":"{txid}","btc_funding_vout":0}}"#,
            hex::encode(&id)
        );

        // Attack: exact carrier dust, zero Omni tokens.
        let dust = unit_post_raw(&maker.bind_addr, "/swap/fund", &body);
        assert!(
            dust.starts_with("HTTP/1.1 400") && dust.contains("omni funding verification failed"),
            "zero-token L1Omni funding must be refused, got: {dust}"
        );
        assert!(omni_calls.load(Ordering::SeqCst) > 0, "Omni RPC must actually be consulted");
        {
            let st = maker.state.lock().unwrap();
            let rec = st.records.get(&id).expect("record");
            assert!(!rec.btc_funding_broadcast, "refused funding must not mark broadcast");
            assert_eq!(rec.journal_phase, SwapPhase::Proposed);
        }

        // Control: the lock address holds the quoted property in a
        // valid confirmed Omni transfer; funding succeeds.
        omni_funded.store(true, Ordering::SeqCst);
        let ok = unit_post_raw(&maker.bind_addr, "/swap/fund", &body);
        assert!(
            ok.starts_with("HTTP/1.1 200") && ok.contains(r#""phase":"btc_funded""#),
            "verified Omni funding must succeed, got: {ok}"
        );
        maker.stop();
        let loaded = unit_journal_load(&dir, &id);
        assert_eq!(loaded.phase, SwapPhase::BtcFunded);
        assert_eq!(
            loaded.omni_property.map(|m| (m.property_id, m.property_amount)),
            Some((31, 100_000_000_000))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_c95_b3_l1omni_fund_without_rpc_rejected() {
        // c95f60e2 B-3 fallback: with no omnicored backend the
        // property cannot be verified, so the route refuses.
        let dir = unit_temp_dir("c95-b3-l1omni-norpc");
        let mut st = MakerSwapState::new_with_live(test_cfg(), unit_live(&dir, None));
        st.asset_mode = SwapAssetMode::L1Omni {
            property_id: 31,
            property_amount: 100_000_000_000,
        };
        let id = [0xE4u8; 32];
        st.records.insert(id, dummy_record("token-omni-norpc"));
        let state = unit_state_arc(st);
        let resp = unit_dispatch(
            &state,
            "POST /swap/fund HTTP/1.1",
            &format!(
                r#"{{"swap_id":"{}","btc_funding_txid":"{}","btc_funding_vout":0}}"#,
                hex::encode(&id),
                "e4".repeat(32)
            ),
            Some(UNIT_OPERATOR_TOKEN),
        );
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("omnicored RPC"),
            "L1Omni funding without an Omni backend must be refused, got: {resp}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn attack_c95_b4_shielded_routes_require_participant_or_operator_over_http() {
        // Under #1072 (merged on main), shielded proposals issue a
        // per-swap participant token: lock_shielded/settle_shielded
        // refuse missing, wrong, and cross-swap tokens with 401, and
        // allow the swap's own participant token or the operator token.
        let mut st = MakerSwapState::new(test_cfg());
        st.asset_mode = SwapAssetMode::ShieldedPool {
            pool_addr: "127.0.0.1:9".to_string(),
            asset_id: 0,
            shielded_amount: 1_000,
            refund_epoch_delta: 10,
        };
        let id = [0xE5u8; 32];
        st.records.insert(id, dummy_record(UNIT_PARTICIPANT_A));
        let state = unit_state_arc(st);
        let body = format!(r#"{{"proposal_id":"{}"}}"#, hex::encode(&id));
        for path in ["/swap/lock_shielded", "/swap/settle_shielded"] {
            let req_line = format!("POST {path} HTTP/1.1");
            let missing = unit_dispatch(&state, &req_line, &body, None);
            assert!(
                missing.starts_with("HTTP/1.1 401"),
                "POST {path} without token must be 401, got: {missing}"
            );
            let wrong = unit_dispatch(&state, &req_line, &body, Some(UNIT_PARTICIPANT_V));
            assert!(
                wrong.starts_with("HTTP/1.1 401"),
                "POST {path} with another swap's participant token must be 401, got: {wrong}"
            );
            let participant = unit_dispatch(&state, &req_line, &body, Some(UNIT_PARTICIPANT_A));
            assert!(
                !participant.starts_with("HTTP/1.1 401"),
                "POST {path} with its own participant token must pass auth, got: {participant}"
            );
            let operator = unit_dispatch(&state, &req_line, &body, Some(UNIT_OPERATOR_TOKEN));
            assert!(
                !operator.starts_with("HTTP/1.1 401"),
                "POST {path} with the operator token must pass auth, got: {operator}"
            );
        }
    }

    #[test]
    fn watchtower_guards_btc_claimed_funded_output_past_csv_maturity() {
        // Invariant: a funded output with no confirmed spend
        // stays guarded — a BtcClaimed journal past CSV maturity
        // must trigger the timeout refund path (recovery checks
        // the outpoint first), while before maturity it attempts
        // the claim sweep.
        let dir = unit_temp_dir("wt-claimed-guard");
        let st = MakerSwapState::new_with_live(test_cfg(), unit_live(&dir, None));
        let id = [0xE6u8; 32];
        let mut rec = dummy_record("token-wt");
        unit_live_funded_record(&mut rec);
        rec.btc_funding_height = Some(100);
        st.persist_record(&id, &rec, SwapPhase::BtcClaimed).expect("persist claimed");
        let journaled = unit_journal_load(&dir, &id);
        assert_eq!(journaled.csv_refund_blocks, 144);
        let policy = crate::watchtower::WatchtowerPolicy::default();
        let before = crate::watchtower::evaluate_record(&journaled, 150, &policy);
        assert!(
            matches!(before, crate::watchtower::WatchtowerDecision::AttemptClaimSweep { .. }),
            "before maturity BtcClaimed attempts the sweep, got: {before:?}"
        );
        let after = crate::watchtower::evaluate_record(&journaled, 300, &policy);
        assert!(
            matches!(after, crate::watchtower::WatchtowerDecision::TriggerTimeoutRefund { .. }),
            "past maturity BtcClaimed must guard the funded output with the CSV refund, got: {after:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_pr1050_b1_claim_presig_rolls_back_on_journal_failure() {
        let (mut cfg, mut rec, _sig) = unit_settle_setup();
        cfg.xmr_view_pk = monero_public_from_secret_le(&[0x11u8; 32]);
        unit_live_funded_record(&mut rec);
        rec.live_claim_presig_issued = false;
        rec.refund_presig = Some(rec.presig.clone());
        let orig_sighash = rec.claim_sighash;
        let mock_xmr = unit_mock_rpc(|req| {
            if req.contains("get_transfers") {
                return r#"{"result":{"in":[{"txid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","amount":2000000000000,"confirmations":10,"unlock_time":0,"double_spend_seen":false,"locked":false,"subaddr_index":{"major":0,"minor":0}}]},"error":null,"id":"0"}"#.to_string();
            }
            if req.contains("get_balance") {
                return r#"{"result":{"balance":2000000000000,"unlocked_balance":2000000000000},"error":null,"id":"0"}"#.to_string();
            }
            r#"{"result":{},"error":null,"id":"0"}"#.to_string()
        });
        let dir = unit_temp_dir("pr1050-b1-rollback");
        let mut live = unit_live(&dir, None);
        std::fs::remove_dir_all(&dir).expect("remove journal dir");
        std::fs::write(&dir, b"block").expect("write blocker file");
        live.xmr_rpc = Some(crate::monero_leg::MoneroWalletRpcClient::new(mock_xmr));
        live.xmr_view_sk_le = Some([0x11u8; 32]);
        let mut st = MakerSwapState::new_with_live(cfg, live);
        let id = [0xB1u8; 32];
        rec.journal_phase = SwapPhase::BtcFunded;
        st.records.insert(id, rec);
        let state = unit_state_arc(st);

        let dest_spk = format!("5120{}", "33".repeat(32));
        let body = format!(
            r#"{{"swap_id":"{}","btc_claim_dest_spk":"{}","btc_fee_sats":1000}}"#,
            hex::encode(&id),
            dest_spk
        );
        let first = unit_dispatch(
            &state,
            "POST /swap/claim_presig HTTP/1.1",
            &body,
            Some(UNIT_SETTLE_PARTICIPANT),
        );
        assert!(
            first.starts_with("HTTP/1.1 500") && first.contains("journal save failed"),
            "journal failure must return 500, got: {first}"
        );
        {
            let st = state.lock().unwrap();
            let rec = st.records.get(&id).expect("record");
            assert!(
                !rec.live_claim_presig_issued,
                "live_claim_presig_issued must roll back on journal failure"
            );
            assert_eq!(rec.claim_sighash, orig_sighash);
            assert_eq!(rec.btc_claim_dest_spk, None);
            assert_eq!(rec.btc_claim_fee_sats, None);
        }
        // Retry with the same destination/fee must NOT hit the idempotent 200 OK branch.
        let retry = unit_dispatch(
            &state,
            "POST /swap/claim_presig HTTP/1.1",
            &body,
            Some(UNIT_SETTLE_PARTICIPANT),
        );
        assert!(
            retry.starts_with("HTTP/1.1 500") && retry.contains("journal save failed"),
            "retry after failed journal save must still fail with 500, got: {retry}"
        );
        let _ = std::fs::remove_file(&dir);
    }

    #[test]
    fn regression_pr1050_b2_settle_rejects_unrelated_btc_claim_txid() {
        use mastercoin_wire::tx::{Transaction, TxIn, TxOut};
        let (cfg, mut rec, sig) = unit_settle_setup();
        unit_live_funded_record(&mut rec);
        rec.live_claim_presig_issued = true;
        // Build a Taproot transaction that spends an UNRELATED outpoint
        // (aa..aa:7 instead of f1..f1:0), carrying the valid signature in its witness.
        let unrelated_tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint::from_display_hex(&"aa".repeat(32), 7).unwrap(),
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: vec![sig.to_vec()],
            }],
            outputs: vec![TxOut {
                value: 99_000,
                script_pubkey: p2tr_spk_from_xonly(&[9u8; 32]),
            }],
            lock_time: 0,
        };
        let unrelated_hex = hex::encode(&unrelated_tx.serialize());
        let mock_btc = unit_mock_rpc(move |req| {
            if req.contains("getrawtransaction") {
                if req.contains(",true") {
                    return r#"{"result":{"confirmations":6,"blockhash":"1111111111111111111111111111111111111111111111111111111111111111"},"error":null,"id":"x"}"#.to_string();
                }
                return format!(r#"{{"result":"{unrelated_hex}","error":null,"id":"x"}}"#);
            }
            r#"{"result":null,"error":null,"id":"x"}"#.to_string()
        });
        let dir = unit_temp_dir("pr1050-b2-unrelated-claim");
        let live = unit_live(&dir, Some(BitcoinRpcClient::new(mock_btc)));
        let mut st = MakerSwapState::new_with_live(cfg, live);
        let id = [0xB2u8; 32];
        rec.journal_phase = SwapPhase::XmrFunded;
        st.records.insert(id, rec);
        let state = unit_state_arc(st);

        let resp = unit_dispatch(
            &state,
            "POST /swap/settle HTTP/1.1",
            &format!(
                r#"{{"swap_id":"{}","bip340_sig":"{}","btc_claim_txid":"{}"}}"#,
                hex::encode(&id),
                hex::encode(&sig),
                "bb".repeat(32)
            ),
            Some(UNIT_OPERATOR_TOKEN),
        );
        assert!(
            resp.starts_with("HTTP/1.1 400")
                && resp.contains("btc_claim_txid does not spend this swap's funding outpoint"),
            "unrelated btc_claim_txid must be rejected with 400, got: {resp}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_pr1050_b3_funded_l1omni_settle_not_deadlocked_by_claim_presig_gate() {
        let (cfg, mut rec, sig) = unit_settle_setup();
        unit_live_funded_record(&mut rec);
        rec.live_claim_presig_issued = false;
        let dir = unit_temp_dir("pr1050-b3-l1omni-settle");
        let mut st = MakerSwapState::new_with_live(cfg, unit_live(&dir, None));
        st.asset_mode = SwapAssetMode::L1Omni {
            property_id: 31,
            property_amount: 100_000_000_000,
        };
        let id = [0xB3u8; 32];
        rec.journal_phase = SwapPhase::XmrFunded;
        st.records.insert(id, rec);
        let state = unit_state_arc(st);

        let resp = unit_dispatch(
            &state,
            "POST /swap/settle HTTP/1.1",
            &format!(
                r#"{{"swap_id":"{}","bip340_sig":"{}"}}"#,
                hex::encode(&id),
                hex::encode(&sig)
            ),
            Some(UNIT_OPERATOR_TOKEN),
        );
        assert!(
            resp.starts_with("HTTP/1.1 503") && resp.contains("live bitcoind RPC"),
            "funded L1Omni settle must pass the L1Btc-only claim_presig gate and reach live verification, got: {resp}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod auth_gate_tests {
    use super::*;

    const TOK: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn headers(lines: &[&str]) -> Vec<u8> {
        let mut h = b"POST /swap/fund HTTP/1.1\r\n".to_vec();
        for l in lines {
            h.extend_from_slice(l.as_bytes());
            h.extend_from_slice(b"\r\n");
        }
        h
    }

    #[test]
    fn authorization_header_parsing_rejects_bad_forms() {
        assert!(matches!(
            parse_authorization_token(&headers(&[])),
            PresentedToken::None
        ));
        let good = format!("Authorization: Bearer {TOK}");
        assert!(matches!(
            parse_authorization_token(&headers(&[&good])),
            PresentedToken::Token(_)
        ));
        let lower = format!("authorization: bearer {TOK}");
        assert!(matches!(
            parse_authorization_token(&headers(&[&lower])),
            PresentedToken::Token(_)
        ));
        assert!(matches!(
            parse_authorization_token(&headers(&[&good, &good])),
            PresentedToken::Malformed
        ));
        assert!(matches!(
            parse_authorization_token(&headers(&["Authorization: Bearer [REDACTED]"])),
            PresentedToken::Malformed
        ));
        assert!(matches!(
            parse_authorization_token(&headers(&[&format!("Authorization: Basic {TOK}")])),
            PresentedToken::Malformed
        ));
        let mut non_ascii = headers(&[&good]);
        let pos = non_ascii.windows(7).position(|w| w == b"Bearer ").unwrap() + 7;
        non_ascii[pos] = 0x80;
        assert!(matches!(
            parse_authorization_token(&non_ascii),
            PresentedToken::Malformed
        ));
    }

    #[test]
    fn route_classification_covers_known_routes_and_fails_closed_on_unknown() {
        assert!(matches!(
            classify_maker_route("GET /swap/quote HTTP/1.1"),
            Some(MakerRouteClass::Public)
        ));
        assert!(matches!(
            classify_maker_route("POST /swap/propose HTTP/1.1"),
            Some(MakerRouteClass::CreateParticipant)
        ));
        assert!(matches!(
            classify_maker_route("POST /swap/fund_btc HTTP/1.1"),
            Some(MakerRouteClass::OperatorOnly)
        ));
        assert!(matches!(
            classify_maker_route("POST /swap/settle_shielded HTTP/1.1"),
            Some(MakerRouteClass::Participant(_))
        ));
        assert!(matches!(
            classify_maker_route("GET /swap/status/ab HTTP/1.1"),
            Some(MakerRouteClass::ParticipantStatus)
        ));
        assert!(classify_maker_route("POST /swap/new_route HTTP/1.1").is_none());
        assert!(classify_maker_route("DELETE /swap/fund HTTP/1.1").is_none());
    }

    #[test]
    fn bound_swap_id_rejects_duplicates_and_conflicting_aliases() {
        let a = "aa".repeat(32);
        let b = "bb".repeat(32);
        let dup = format!(r#"{{"swap_id":"{a}","swap_id":"{b}"}}"#);
        assert!(extract_bound_swap_id(&dup, &["swap_id"]).is_err());
        let conflict = format!(r#"{{"proposal_id":"{a}","swap_id":"{b}"}}"#);
        assert!(extract_bound_swap_id(&conflict, &["proposal_id", "swap_id"]).is_err());
        let agree = format!(r#"{{"proposal_id":"{a}","swap_id":"{a}"}}"#);
        assert_eq!(
            extract_bound_swap_id(&agree, &["proposal_id", "swap_id"]),
            Ok(Some([0xaa; 32]))
        );
        assert_eq!(
            extract_bound_swap_id("{}", &["swap_id"]),
            Ok(None)
        );
        let bad_hex = format!(r#"{{"swap_id":"{}"}}"#, "zz".repeat(32));
        assert!(extract_bound_swap_id(&bad_hex, &["swap_id"]).is_err());
    }

    #[test]
    fn token_hashes_are_domain_separated_and_validated() {
        let (token_hex, stored) = generate_participant_token();
        assert_eq!(maker_participant_token_hash(&token_hex), Some(stored));
        assert_ne!(maker_operator_token_hash(&token_hex).unwrap(), stored);
        assert!(maker_operator_token_hash(&"0".repeat(64)).is_err());
        assert!(maker_participant_token_hash("short").is_none());
        assert!(ct_eq_32(&stored, &stored));
        let mut other = stored;
        other[0] ^= 1;
        assert!(!ct_eq_32(&stored, &other));
    }

    #[test]
    fn loopback_bind_detection_is_fail_closed() {
        assert!(bind_addr_is_loopback("127.0.0.1:0"));
        assert!(bind_addr_is_loopback("[::1]:18800"));
        assert!(bind_addr_is_loopback("localhost:18800"));
        assert!(!bind_addr_is_loopback("0.0.0.0:0"));
        assert!(!bind_addr_is_loopback("192.168.1.5:18800"));
        assert!(!bind_addr_is_loopback("maker.example:18800"));
        assert!(!bind_addr_is_loopback("[::1]junk:18800"));
        assert!(!bind_addr_is_loopback("[127.0.0.1]@evil:18800"));
    }
}
