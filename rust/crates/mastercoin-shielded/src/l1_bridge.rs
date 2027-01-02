//! Rust L1 Bridge Watcher, Reorg-Safe `MSC1` Anchor Verifier, and Automated
//! Peg-In / Freeze-Safe Peg-Out Coordinator (`l1_bridge.rs`).
//!
//! Zero external dependencies. Bridges unmodified `omnicored` L1 (standard Type-0
//! SimpleSend + 48-byte `MSC1` `OP_RETURN` anchors) with `ShieldedPoolServer`:
//! - Watches confirmed L1 Omni SimpleSend deposits to `peg_address` (with `min_confirmations`
//!   finality and automatic Bitcoin L1 reorg rollback).
//! - Mints Hybrid PQ (`ML-KEM-768 + X25519`) shielded notes into `ShieldedPoolServer` via
//!   `POST /v2/pegin` (idempotent per L1 `txid`).
//! - Dispatches batched L1 peg-out sends while enforcing issuer freeze lists (blocking frozen
//!   exit addresses without freezing the 2-of-3 bridge reserve).
//! - Verifies 48-byte `MSC1` L1 `OP_RETURN` checkpoints with reorg rollback and equivocation detection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Instant;

use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der, SecretKey};
use mastercoin_tx::sighash::{bip143_p2wsh_sighash, SIGHASH_ALL};
use mastercoin_wire::{hex, Address, AddressKind, Network, OutPoint, Transaction, TxIn, TxOut};

use crate::sha256::sha256;
use crate::timing::{BridgeTimingPolicy, ResponsePacer};
use crate::wal::decode_checkpoint_opreturn;
use crate::wallet_daemon::{
    build_hybrid_pegin_note, connect_tcp_or_socks5, http_request_via, HybridShieldedAddress,
};
use crate::zeroize::ct_eq_bytes;

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Canonical shielded asset ID for native Bitcoin / Signet sBTC (matches `OMNI_PROPERTY_BTC = 0`).
pub const BTC_ASSET_ID: u32 = 0;

/// Default L1 confirmation depth before a peg-in deposit may mint a shielded
/// note. Six confirmations (~1 hour) is the conventional Bitcoin finality
/// threshold and matches this repo's mainnet floor for BTC value transfer
/// (`doc/mastercoin/SWAP-PREFLIGHT-SPEC.md`, `MAINNET_BTC_MIN_CONFS` in
/// `contrib/mastercoin/tools/verify_swap_safety.py`). A minted shielded note
/// cannot be clawed back, so minting at the old default of 1 confirmation let
/// a routine 1-2 block reorg create an unbacked note. Operators may still set
/// a lower depth explicitly (e.g. regtest), and the orphaned-mint halt below
/// covers reorgs deeper than any chosen depth.
pub const DEFAULT_MIN_CONFIRMATIONS: u64 = 6;

/// Maximum valid Bitcoin supply in satoshis (21,000,000 BTC).
const MAX_BTC_SATS: u64 = 2_100_000_000_000_000;

/// Parsed native Bitcoin / Signet sBTC deposit output (including QSB Config A spends)
/// discovered in a confirmed block via `getblock <hash> 2` (works on pruned nodes without `-txindex`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeBtcDeposit {
    pub txid: String,
    pub vout: u32,
    pub deposit_address: String,
    pub amount_sat: u64,
    pub block_height: u64,
}

/// Parsed Omni Type-0 SimpleSend transaction returned by `omni_gettransaction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmniSimpleSendTx {
    pub txid: String,
    pub sending_address: String,
    pub reference_address: String,
    pub property_id: u32,
    pub amount_atomic: u64,
    pub valid: bool,
    pub confirmations: u64,
    pub block_height: u64,
}

/// Zero-dependency HTTP/1.1 JSON-RPC client for `omnicored` (with optional SOCKS5/Tor).
#[derive(Clone, Debug)]
pub struct OmniRpcClient {
    pub endpoint: String,
    pub basic_auth: Option<(String, String)>,
    pub socks5_proxy: Option<String>,
    pub timeout_secs: u64,
}

impl OmniRpcClient {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            basic_auth: None,
            socks5_proxy: None,
            timeout_secs: 15,
        }
    }

    pub fn with_basic_auth(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.basic_auth = Some((user.into(), pass.into()));
        self
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    pub fn call_raw(&self, method: &str, params_json: &str) -> Result<String, String> {
        let body = format!(
            r#"{{"jsonrpc":"1.0","id":"mc-bridge","method":"{method}","params":{params_json}}}"#
        );
        let mut req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            self.endpoint,
            body.len()
        );
        if let Some((u, p)) = &self.basic_auth {
            let creds = base64_encode(format!("{u}:{p}").as_bytes());
            req.push_str(&format!("Authorization: Basic {creds}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(&body);

        let mut stream = connect_tcp_or_socks5(
            &self.endpoint,
            self.socks5_proxy.as_deref(),
            self.timeout_secs,
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("omni rpc write: {e}"))?;
        let mut resp = Vec::new();
        stream
            .read_to_end(&mut resp)
            .map_err(|e| format!("omni rpc read: {e}"))?;
        let resp_str = String::from_utf8(resp).map_err(|e| format!("omni rpc utf8: {e}"))?;
        let (headers, resp_body) = resp_str
            .split_once("\r\n\r\n")
            .ok_or_else(|| "malformed omni rpc http response".to_string())?;
        let status = headers.lines().next().unwrap_or("");
        if !status.contains(" 200 ") {
            return Err(format!("omni rpc HTTP {status}: {resp_body}"));
        }
        if resp_body.contains(r#""error""#) && !resp_body.contains(r#""error":null"#) {
            return Err(format!("omni rpc error: {resp_body}"));
        }
        Ok(resp_body.to_string())
    }

    pub fn get_block_count(&self) -> Result<u64, String> {
        let resp = self.call_raw("getblockcount", "[]")?;
        extract_json_u64(&resp, "result").ok_or_else(|| format!("missing getblockcount: {resp}"))
    }

    pub fn get_block_hash(&self, height: u64) -> Result<String, String> {
        let resp = self.call_raw("getblockhash", &format!("[{height}]"))?;
        extract_json_str(&resp, "result").ok_or_else(|| format!("missing getblockhash: {resp}"))
    }

    /// Fetch a confirmed block with full decoded transactions (`getblock <hash> 2`).
    /// Works on pruned nodes (`-prune=550`) without requiring `-txindex=1`.
    pub fn get_block_verbose_tx(&self, block_hash: &str) -> Result<String, String> {
        if block_hash.len() != 64 || !block_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid 64-hex block hash".to_string());
        }
        self.call_raw("getblock", &format!(r#"["{block_hash}",2]"#))
    }

    pub fn omni_list_block_transactions(&self, height: u64) -> Result<Vec<String>, String> {
        let resp = self.call_raw("omni_listblocktransactions", &format!("[{height}]"))?;
        Ok(extract_json_string_array(&resp, "result"))
    }

    pub fn omni_get_transaction(&self, txid: &str) -> Result<OmniSimpleSendTx, String> {
        let resp = self.call_raw("omni_gettransaction", &format!(r#"["{txid}"]"#))?;
        let sending_address = extract_json_str(&resp, "sendingaddress").unwrap_or_default();
        let reference_address = extract_json_str(&resp, "referenceaddress").unwrap_or_default();
        let property_id = extract_json_u64(&resp, "propertyid").unwrap_or(0) as u32;
        let amount_atomic = extract_decimal_8_atomic(&resp, "amount").unwrap_or(0);
        // Unconfirmed Omni transactions omit `valid` (`rpctxobject.cpp`). The peg-in
        // scan treats a missing flag as not valid and keeps scanning.
        // Only Type-0 SimpleSend commits to a fixed asset and amount. Other
        // Omni types can transfer a different amount on another fork.
        let simple_send = extract_json_u64(&resp, "type_int") == Some(0);
        let valid = simple_send
            && (resp.contains(r#""valid":true"#) || resp.contains(r#""valid": true"#));
        let confirmations = extract_json_u64(&resp, "confirmations").unwrap_or(0);
        let block_height = extract_json_u64(&resp, "block").unwrap_or(0);
        Ok(OmniSimpleSendTx {
            txid: txid.to_string(),
            sending_address,
            reference_address,
            property_id,
            amount_atomic,
            valid,
            confirmations,
            block_height,
        })
    }

    /// Broadcast an L1 Omni Type-0 SimpleSend peg-out from `from_address` to `to_address`.
    pub fn omni_send(
        &self,
        from_address: &str,
        to_address: &str,
        property_id: u32,
        amount_atomic: u64,
    ) -> Result<String, String> {
        validate_safe_rpc_str(from_address, "from_address")?;
        validate_safe_rpc_str(to_address, "to_address")?;
        let whole = amount_atomic / 100_000_000;
        let frac = amount_atomic % 100_000_000;
        let amt_str = format!("{whole}.{frac:08}");
        let params = format!(r#"["{from_address}","{to_address}",{property_id},"{amt_str}"]"#);
        let resp = self.call_raw("omni_send", &params)?;
        extract_json_str(&resp, "result").ok_or_else(|| format!("missing omni_send txid: {resp}"))
    }

    /// Broadcast a native Bitcoin / Signet sBTC (`BTC_ASSET_ID = 0`) peg-out via `sendtoaddress`.
    /// Classify a wallet `gettransaction` lookup for a bound payout txid.
    ///
    /// `Ok(None)` means the wallet does not know the txid. `Ok(Some(()))` means
    /// the payout is live (`confirmations >= 0`, not abandoned, no wallet
    /// conflicts). Conflicted, abandoned, or malformed responses are errors so
    /// the caller keeps the journal.
    pub fn wallet_payout_is_live(&self, txid: &str) -> Result<bool, String> {
        if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid txid for gettransaction".to_string());
        }
        match self.call_raw("gettransaction", &format!(r#"["{txid}"]"#)) {
            Ok(resp) => {
                prove_wallet_tx_live(&resp)?;
                let confirmations = extract_json_i64(&resp, "confirmations").unwrap_or(0);
                if confirmations > 0 {
                    return Ok(true);
                }
                // confirmations == 0 also covers a wallet tx evicted from the mempool.
                match self.call_raw("getmempoolentry", &format!(r#"["{txid}"]"#)) {
                    Ok(_) => Ok(true),
                    Err(e) => {
                        let lower = e.to_ascii_lowercase();
                        if lower.contains("transaction not in mempool") {
                            Ok(false)
                        } else {
                            Err(e)
                        }
                    }
                }
            }
            Err(e) => {
                let lower = e.to_ascii_lowercase();
                if lower.contains("invalid or non-wallet transaction id")
                    || lower.contains("no information available about transaction")
                {
                    Ok(false)
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Available Omni balance for `address` and `property_id`, in atomic units.
    pub fn omni_available_balance(&self, address: &str, property_id: u32) -> Result<u64, String> {
        validate_safe_rpc_str(address, "address")?;
        if property_id == 0 {
            return Err("omni_getbalance property_id must be non-zero".to_string());
        }
        let resp = self.call_raw(
            "omni_getbalance",
            &format!(r#"["{address}",{property_id}]"#),
        )?;
        extract_decimal_8_atomic(&resp, "balance")
            .ok_or_else(|| format!("malformed omni_getbalance response: {resp}"))
    }

    /// Classify an Omni payout. Unconfirmed responses omit `valid` and are Pending.
    /// Any RPC error, including a wallet-disabled node, fails closed.
    pub fn classify_omni_payout(
        &self,
        txid: &str,
        from_address: &str,
        to_address: &str,
        property_id: u32,
        amount_atomic: u64,
    ) -> Result<PayoutProof, String> {
        if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid txid for omni_gettransaction".to_string());
        }
        let resp = self
            .call_raw("omni_gettransaction", &format!(r#"["{txid}"]"#))
            .map_err(|e| format!("omni_gettransaction failed closed for {txid}: {e}"))?;
        let Some(confirmations) = extract_json_u64(&resp, "confirmations") else {
            return Err(format!(
                "omni_gettransaction missing confirmations for {txid}"
            ));
        };
        let sending = extract_json_str(&resp, "sendingaddress").unwrap_or_default();
        let reference = extract_json_str(&resp, "referenceaddress").unwrap_or_default();
        let property = extract_json_u64(&resp, "propertyid").unwrap_or(0) as u32;
        let amount = extract_decimal_8_atomic(&resp, "amount").unwrap_or(0);
        if property != property_id
            || amount != amount_atomic
            || !addresses_equivalent(&sending, from_address)
            || !addresses_equivalent(&reference, to_address)
        {
            return Err(format!(
                "Omni payout {txid} does not match the journaled exit"
            ));
        }
        if confirmations == 0 {
            if resp.contains(r#""valid""#) {
                return Err(format!(
                    "unconfirmed Omni payout {txid} unexpectedly included valid"
                ));
            }
            return Ok(PayoutProof::Pending);
        }
        let valid_true = resp.contains(r#""valid":true"#) || resp.contains(r#""valid": true"#);
        let valid_false = resp.contains(r#""valid":false"#) || resp.contains(r#""valid": false"#);
        if valid_true {
            Ok(PayoutProof::Settled)
        } else if valid_false {
            Err(format!("confirmed Omni payout {txid} is invalid"))
        } else {
            Err(format!(
                "confirmed Omni payout {txid} omitted the valid flag"
            ))
        }
    }

    /// Build and wallet-sign a native BTC peg-out without broadcasting it.
    /// Returns `(txid, raw_tx_hex)` so the caller can persist the identity first.
    pub fn prepare_signed_btc_wallet_pegout(
        &self,
        to_address: &str,
        amount_sat: u64,
    ) -> Result<(String, String), String> {
        validate_safe_rpc_str(to_address, "to_address")?;
        if amount_sat == 0 || amount_sat > MAX_BTC_SATS {
            return Err(format!("invalid BTC peg-out amount_sat: {amount_sat}"));
        }
        let amt = sats_to_btc_decimal(amount_sat);
        let funded = self.call_raw(
            "walletcreatefundedpsbt",
            &format!(r#"[[],[{{"{to_address}":{amt}}}]]"#),
        )?;
        let psbt = extract_json_str(&funded, "psbt")
            .ok_or_else(|| format!("missing walletcreatefundedpsbt psbt: {funded}"))?;
        validate_rpc_blob(&psbt, "psbt")?;
        let processed = self.call_raw("walletprocesspsbt", &format!(r#"["{psbt}"]"#))?;
        let processed_psbt = extract_json_str(&processed, "psbt")
            .ok_or_else(|| format!("missing walletprocesspsbt psbt: {processed}"))?;
        validate_rpc_blob(&processed_psbt, "psbt")?;
        let finalized = self.call_raw("finalizepsbt", &format!(r#"["{processed_psbt}"]"#))?;
        if !json_bool_true(&finalized, "complete") {
            return Err(format!("finalizepsbt did not complete signing: {finalized}"));
        }
        let raw = extract_json_str(&finalized, "hex")
            .ok_or_else(|| format!("missing finalizepsbt hex: {finalized}"))?;
        let txid = txid_from_raw_hex(&raw)?;
        Ok((txid, raw))
    }

    /// Build and wallet-sign an Omni Class C SimpleSend without broadcasting it.
    pub fn prepare_signed_omni_pegout(
        &self,
        from_address: &str,
        to_address: &str,
        property_id: u32,
        amount_atomic: u64,
    ) -> Result<(String, String), String> {
        validate_safe_rpc_str(from_address, "from_address")?;
        validate_safe_rpc_str(to_address, "to_address")?;
        if property_id == 0 || amount_atomic == 0 {
            return Err("invalid Omni peg-out property or amount".to_string());
        }
        let utxos = self.list_unspent_for_address(from_address)?;
        if utxos.is_empty() {
            return Err(format!(
                "no spendable UTXOs at peg address {from_address} for Omni peg-out"
            ));
        }
        let mut selected = Vec::new();
        let mut total = 0u64;
        const OMNI_FEE_SATS: u64 = 10_000;
        const OMNI_REFERENCE_SATS: u64 = 546;
        for utxo in utxos {
            total = total.saturating_add(utxo.amount_sat);
            selected.push(utxo);
            if total >= OMNI_FEE_SATS.saturating_add(OMNI_REFERENCE_SATS) {
                break;
            }
        }
        if total < OMNI_FEE_SATS.saturating_add(OMNI_REFERENCE_SATS) {
            return Err("insufficient BTC UTXOs to fund Omni peg-out fee and reference".to_string());
        }
        let mut inputs = String::from("[");
        for (i, utxo) in selected.iter().enumerate() {
            if i > 0 {
                inputs.push(',');
            }
            inputs.push_str(&format!(
                r#"{{"txid":"{}","vout":{}}}"#,
                utxo.txid, utxo.vout
            ));
        }
        inputs.push(']');
        let created = self.call_raw("createrawtransaction", &format!("[{inputs},{{}}]"))?;
        let mut raw = extract_json_str(&created, "result")
            .ok_or_else(|| format!("missing createrawtransaction result: {created}"))?;
        let whole = amount_atomic / 100_000_000;
        let frac = amount_atomic % 100_000_000;
        let payload_resp = self.call_raw(
            "omni_createpayload_simplesend",
            &format!(r#"[{property_id},"{whole}.{frac:08}"]"#),
        )?;
        let payload = extract_json_str(&payload_resp, "result")
            .ok_or_else(|| format!("missing omni payload: {payload_resp}"))?;
        validate_rpc_hex(&raw, "rawtx")?;
        validate_rpc_hex(&payload, "payload")?;
        let with_payload = self.call_raw(
            "omni_createrawtx_opreturn",
            &format!(r#"["{raw}","{payload}"]"#),
        )?;
        raw = extract_json_str(&with_payload, "result")
            .ok_or_else(|| format!("missing omni_createrawtx_opreturn: {with_payload}"))?;
        validate_rpc_hex(&raw, "rawtx")?;
        let with_ref = self.call_raw(
            "omni_createrawtx_reference",
            &format!(r#"["{raw}","{to_address}"]"#),
        )?;
        raw = extract_json_str(&with_ref, "result")
            .ok_or_else(|| format!("missing omni_createrawtx_reference: {with_ref}"))?;
        let mut prevtxs = String::from("[");
        for (i, utxo) in selected.iter().enumerate() {
            if i > 0 {
                prevtxs.push(',');
            }
            prevtxs.push_str(&format!(
                r#"{{"txid":"{}","vout":{},"scriptPubKey":"{}","value":{}}}"#,
                utxo.txid,
                utxo.vout,
                utxo.script_pubkey,
                sats_to_btc_decimal(utxo.amount_sat)
            ));
        }
        prevtxs.push(']');
        validate_rpc_hex(&raw, "rawtx")?;
        let with_change = self.call_raw(
            "omni_createrawtx_change",
            &format!(
                r#"["{raw}",{prevtxs},"{from_address}",{}]"#,
                sats_to_btc_decimal(OMNI_FEE_SATS)
            ),
        )?;
        raw = extract_json_str(&with_change, "result")
            .ok_or_else(|| format!("missing omni_createrawtx_change: {with_change}"))?;
        validate_rpc_hex(&raw, "rawtx")?;
        let signed = self.call_raw("signrawtransactionwithwallet", &format!(r#"["{raw}"]"#))?;
        if !json_bool_true(&signed, "complete") {
            return Err(format!(
                "signrawtransactionwithwallet did not complete signing: {signed}"
            ));
        }
        let signed_hex = extract_json_str(&signed, "hex")
            .ok_or_else(|| format!("missing signed Omni tx hex: {signed}"))?;
        let txid = txid_from_raw_hex(&signed_hex)?;
        Ok((txid, signed_hex))
    }

    fn list_unspent_for_address(&self, address: &str) -> Result<Vec<WalletUtxo>, String> {
        validate_safe_rpc_str(address, "address")?;
        let resp = self.call_raw("listunspent", &format!(r#"[1,9999999,["{address}"]]"#))?;
        let Some(items) = extract_json_result_array(&resp) else {
            return Err(format!("missing listunspent result: {resp}"));
        };
        let mut out = Vec::new();
        for item in items {
            let txid = extract_json_str(item, "txid").unwrap_or_default();
            if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let vout = extract_json_u64(item, "vout").unwrap_or(u64::MAX);
            if vout > u32::MAX as u64 {
                continue;
            }
            let script = extract_json_str(item, "scriptPubKey").unwrap_or_default();
            if script.is_empty() || !script.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let amount = extract_json_str(item, "amount")
                .or_else(|| extract_json_number_token(item, "amount"))
                .unwrap_or_default();
            let Some(amount_sat) = parse_btc_decimal_to_sats(&amount) else {
                continue;
            };
            out.push(WalletUtxo {
                txid,
                vout: vout as u32,
                script_pubkey: script,
                amount_sat,
            });
        }
        Ok(out)
    }

    pub fn send_to_address_btc(&self, to_address: &str, amount_sat: u64) -> Result<String, String> {
        validate_safe_rpc_str(to_address, "to_address")?;
        if amount_sat == 0 || amount_sat > MAX_BTC_SATS {
            return Err(format!("invalid BTC peg-out amount_sat: {amount_sat}"));
        }
        let whole = amount_sat / 100_000_000;
        let frac = amount_sat % 100_000_000;
        let amt_str = format!("{whole}.{frac:08}");
        let params = format!(r#"["{to_address}","{amt_str}"]"#);
        let resp = self.call_raw("sendtoaddress", &params)?;
        extract_json_str(&resp, "result")
            .ok_or_else(|| format!("missing sendtoaddress txid: {resp}"))
    }

    /// Broadcast a signed raw Bitcoin transaction hex via `sendrawtransaction`
    /// (used for `m-of-n` threshold-signed `BTC_ASSET_ID = 0` peg-outs).
    pub fn send_raw_transaction(&self, raw_tx_hex: &str) -> Result<String, String> {
        let trimmed = raw_tx_hex.trim();
        if trimmed.is_empty()
            || trimmed.len() > 800_000
            || trimmed.len() % 2 != 0
            || !trimmed.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid raw_tx_hex for sendrawtransaction".to_string());
        }
        let params = format!(r#"["{trimmed}"]"#);
        let resp = self.call_raw("sendrawtransaction", &params)?;
        extract_json_str(&resp, "result")
            .ok_or_else(|| format!("missing sendrawtransaction txid: {resp}"))
    }
}

struct WalletUtxo {
    txid: String,
    vout: u32,
    script_pubkey: String,
    amount_sat: u64,
}

fn sats_to_btc_decimal(amount_sat: u64) -> String {
    let whole = amount_sat / 100_000_000;
    let frac = amount_sat % 100_000_000;
    format!("{whole}.{frac:08}")
}

fn txid_from_raw_hex(raw_tx_hex: &str) -> Result<String, String> {
    let bytes = hex::decode(raw_tx_hex.trim())
        .map_err(|_| "signed peg-out raw tx is not valid hex".to_string())?;
    let tx = Transaction::deserialize(&bytes)
        .map_err(|e| format!("signed peg-out raw tx failed to parse: {e}"))?;
    Ok(tx.txid_hex())
}

fn validate_rpc_hex(val: &str, name: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 800_000
        || val.len() % 2 != 0
        || !val.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(format!("invalid hex in {name}"));
    }
    Ok(())
}

fn validate_rpc_blob(val: &str, name: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 800_000
        || val
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || b == b'"' || b == b'\\')
    {
        return Err(format!("invalid characters in {name}"));
    }
    Ok(())
}

fn prove_wallet_tx_live(resp: &str) -> Result<(), String> {
    let confirmations = extract_json_i64(resp, "confirmations").ok_or_else(|| {
        "gettransaction response missing confirmations; operator review required".to_string()
    })?;
    if confirmations < 0 {
        return Err(format!(
            "wallet payout is conflicted (confirmations {confirmations}); operator review required"
        ));
    }
    if wallet_tx_abandoned(resp) {
        return Err("wallet payout is abandoned; operator review required".to_string());
    }
    if wallet_conflicts_present(resp) {
        return Err("wallet payout has walletconflicts; operator review required".to_string());
    }
    Ok(())
}

/// Bitcoin Core puts `abandoned` on send entries inside `gettransaction`'s `details` array.
fn wallet_tx_abandoned(resp: &str) -> bool {
    let Some(idx) = resp.find("\"details\"") else {
        return json_bool_true(resp, "abandoned");
    };
    json_bool_true(&resp[idx..], "abandoned")
}

fn wallet_conflicts_present(resp: &str) -> bool {
    let Some(idx) = resp.find("\"walletconflicts\"") else {
        return false;
    };
    let rest = resp[idx + "\"walletconflicts\"".len()..].trim_start();
    let Some(after) = rest.strip_prefix(':') else {
        return true;
    };
    let after = after.trim_start();
    if after.starts_with("[]") {
        return false;
    }
    true
}

fn extract_json_i64(json: &str, key: &str) -> Option<i64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let mut end = 0usize;
    for (i, ch) in after.char_indices() {
        if i == 0 && ch == '-' {
            end = 1;
            continue;
        }
        if ch.is_ascii_digit() {
            end = i + ch.len_utf8();
        } else {
            break;
        }
    }
    if end == 0 || (end == 1 && after.starts_with('-')) {
        return None;
    }
    after[..end].parse().ok()
}

fn json_bool_true(json: &str, key: &str) -> bool {
    let needle = format!(r#""{key}""#);
    let Some(idx) = json.find(&needle) else {
        return false;
    };
    let rest = json[idx + needle.len()..].trim_start();
    let Some(after) = rest.strip_prefix(':') else {
        return false;
    };
    after.trim_start().starts_with("true")
}

fn validate_safe_rpc_str(val: &str, name: &str) -> Result<(), String> {
    if val.is_empty()
        || val.len() > 256
        || val
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || b == b'"' || b == b'\\')
    {
        return Err(format!("invalid characters in {name}"));
    }
    Ok(())
}

/// Split an arbitrary atomic amount into canonical power-of-10 denominations (up to `max_chunks`
/// outputs, folding any remainder into the final chunk) to reduce L1 exact-amount fingerprinting.
pub fn split_canonical_denominations(amount_atomic: u64, max_chunks: usize) -> Vec<u64> {
    if amount_atomic == 0 {
        return Vec::new();
    }
    let cap = max_chunks.max(1);
    // Power-of-10 canonical denominations from 10,000.0 down to 0.01 (in 10^-8 atomic units)
    const DENOMS: &[u64] = &[
        1_000_000_000_000, // 10,000
        100_000_000_000,   // 1,000
        10_000_000_000,    // 100
        1_000_000_000,     // 10
        100_000_000,       // 1
        10_000_000,        // 0.1
        1_000_000,         // 0.01
    ];
    let mut rem = amount_atomic;
    let mut out = Vec::new();
    for &d in DENOMS {
        while rem >= d && out.len() + 1 < cap {
            out.push(d);
            rem -= d;
        }
    }
    if rem > 0 {
        out.push(rem);
    }
    out
}

/// Bech32 data character set (BIP-173 / BIP-350).
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk: u32 = 1;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
    out.push(0);
    out.extend(hrp.bytes().map(|b| b & 31));
    out
}

/// Convert `from`-bit groups to `to`-bit groups (BIP-173 convertbits). With
/// `pad = false` any excess or non-zero padding is an error, as required for
/// witness programs.
fn convertbits_no_pad(data: &[u8], from: u32, to: u32) -> Result<Vec<u8>, String> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::new();
    let maxv: u32 = (1 << to) - 1;
    for &v in data {
        acc = (acc << from) | v as u32;
        bits += from;
        while bits >= to {
            bits -= to;
            out.push(((acc >> bits) & maxv) as u8);
        }
    }
    if bits >= from {
        return Err("excess padding in bech32 data".to_string());
    }
    if bits > 0 && ((acc << (to - bits)) & maxv) != 0 {
        return Err("non-zero padding in bech32 data".to_string());
    }
    Ok(out)
}

/// Validate a segwit (bech32 / bech32m) exit address: checksum, HRP, witness
/// version and witness-program length, per BIP-173 / BIP-350.
fn validate_segwit_address(address: &str, hrp: &str, data_part: &str) -> Result<(), String> {
    let bad = |why: &str| format!("invalid exit address {address:?}: {why}");
    if address.len() > 90 {
        return Err(bad("exceeds the 90-character bech32 limit"));
    }
    let has_lower = address.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = address.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(bad("mixed-case bech32 string"));
    }
    let lower = address.to_ascii_lowercase();
    let data_str = &lower[hrp.len() + 1..];
    let _ = data_part;
    if data_str.len() < 7 {
        return Err(bad("bech32 data part too short"));
    }
    let mut data: Vec<u8> = Vec::with_capacity(data_str.len());
    for c in data_str.bytes() {
        match BECH32_CHARSET.iter().position(|&x| x == c) {
            Some(p) => data.push(p as u8),
            None => return Err(bad("character outside the bech32 charset")),
        }
    }
    let mut pm_input = bech32_hrp_expand(hrp);
    pm_input.extend_from_slice(&data);
    let polymod = bech32_polymod(&pm_input);
    let encoding = match polymod {
        1 => "bech32",
        0x2bc8_30a3 => "bech32m",
        _ => return Err(bad("bech32 checksum mismatch")),
    };
    let payload = &data[..data.len() - 6];
    let version = payload[0];
    if version > 16 {
        return Err(bad("witness version above 16"));
    }
    let program = convertbits_no_pad(&payload[1..], 5, 8).map_err(|e| bad(&e))?;
    if program.len() < 2 || program.len() > 40 {
        return Err(bad("witness program length outside 2..=40 bytes"));
    }
    if version == 0 {
        if encoding != "bech32" {
            return Err(bad("witness version 0 must use bech32, not bech32m"));
        }
        if program.len() != 20 && program.len() != 32 {
            return Err(bad("witness version 0 program must be 20 or 32 bytes"));
        }
    } else {
        if encoding != "bech32m" {
            return Err(bad("witness version 1+ must use bech32m, not bech32"));
        }
        if version == 1 && program.len() != 32 {
            return Err(bad("taproot (version 1) program must be 32 bytes"));
        }
    }
    Ok(())
}

/// Validate a legacy base58check exit address (P2PKH / P2SH, mainnet or
/// testnet): alphabet, 25-byte length, version byte and the double-SHA256
/// checksum. Omni property exits have historically used base58 addresses, so
/// the queue accepts them only with a fully valid checksum.
fn validate_base58check_address(address: &str) -> Result<(), String> {
    const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let bad = |why: &str| format!("invalid exit address {address:?}: {why}");
    // Little-endian base-256 accumulator.
    let mut le: Vec<u8> = Vec::new();
    for c in address.bytes() {
        let mut carry = match ALPHABET.iter().position(|&x| x == c) {
            Some(p) => p as u32,
            None => return Err(bad("character outside the base58 alphabet")),
        };
        for b in le.iter_mut() {
            let cur = (*b as u32) * 58 + carry;
            *b = (cur & 0xff) as u8;
            carry = cur >> 8;
        }
        while carry > 0 {
            le.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let leading_zeros = address.bytes().take_while(|&b| b == b'1').count();
    let mut payload = vec![0u8; leading_zeros];
    payload.extend(le.iter().rev());
    if payload.len() != 25 {
        return Err(bad("base58check payload must be 25 bytes"));
    }
    match payload[0] {
        0x00 | 0x05 | 0x6f | 0xc4 => {}
        v => return Err(bad(&format!("unknown base58 version byte 0x{v:02x}"))),
    }
    let checksum = sha256(&sha256(&payload[..21]));
    if checksum[..4] != payload[21..] {
        return Err(bad("base58check checksum mismatch"));
    }
    Ok(())
}

/// Fully validate an L1 peg-out destination address at queue time
/// (PR #398 finding 2). Before this check, `queue_pegout` accepted any string
/// (e.g. `bc1qnotarealaddress`): the node only refused it at broadcast time,
/// after the exit had already been counted against the reserve, permanently
/// burning reserve headroom until an operator intervened. A rejected address
/// must never be persisted as a pending exit, so this runs first in every
/// queue/admission path (before any reserve/turnstile accounting, once the
/// turnstile ledger from the #271/#345 stack lands on this branch).
///
/// Accepted forms — exactly what the node will accept for the actual send:
/// segwit bech32 (witness v0) / bech32m (v1+) with HRP `bc` or `tb`, and
/// legacy base58check P2PKH/P2SH (mainnet or testnet version bytes).
pub fn validate_exit_address(address: &str) -> Result<(), String> {
    if address.is_empty() || address.trim() != address {
        return Err(format!(
            "invalid exit address {address:?}: empty or whitespace-padded"
        ));
    }
    if let Some(pos) = address.rfind('1') {
        let (hrp_raw, _) = address.split_at(pos);
        let hrp = hrp_raw.to_ascii_lowercase();
        let data_part = &address[pos + 1..];
        let looks_bech32 = !hrp.is_empty()
            && hrp.bytes().all(|b| b.is_ascii_alphabetic())
            && data_part.len() >= 7
            && data_part
                .bytes()
                .all(|b| BECH32_CHARSET.contains(&b.to_ascii_lowercase()));
        if looks_bech32 {
            if hrp != "bc" && hrp != "tb" && hrp != "bcrt" {
                return Err(format!(
                    "invalid exit address {address:?}: unsupported bech32 HRP {hrp:?} (expected bc, tb, or bcrt)"
                ));
            }
            return validate_segwit_address(address, &hrp, data_part);
        }
    }
    validate_base58check_address(address)
}

/// Settlement proof for a journaled peg-out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayoutProof {
    /// Wallet tx is live and, for Omni, confirmed valid.
    Settled,
    /// Live unconfirmed Omni payout. Keep the journal and retry on a later flush.
    Pending,
}

/// Pending L1 peg-out exit queued from a verified `ShieldedTransferM2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPegout {
    pub asset_id: u32,
    pub amount_atomic: u64,
    pub exit_address: String,
    /// Earliest pool epoch at which this peg-out may be broadcast on L1 (timing decorrelation).
    pub release_after_epoch: u32,
    /// When true, this entry is already a canonical-split chunk and must never be split again.
    pub canonical_split_done: bool,
    /// Unique queue identity. Empty on construction; assigned when the exit is queued or split.
    pub pegout_uid: String,
}

/// Durable settlement record for a threshold-signed BTC peg-out (EXIT-M6).
///
/// Written *before* `sendrawtransaction` so a crash, ambiguous RPC error, or
/// repeat call reuses the same signed transaction instead of paying twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThresholdPegoutSettlement {
    pub pegout_id_hex: String,
    pub exit_address: String,
    pub amount_sat: u64,
    pub txid: String,
    pub raw_tx_hex: String,
    pub vsize: usize,
    pub signers_hex: Vec<String>,
    /// `false` after the intent is persisted and before broadcast is confirmed.
    pub broadcast: bool,
    /// Queued exit claimed by this settlement. Empty when the caller did not queue one.
    pub pegout_uid: String,
    /// True once that queued exit has been removed for this settlement.
    pub pending_dequeued: bool,
}

/// In-flight flush peg-out journal (N4). The signed raw transaction and its
/// txid are persisted *before* `sendrawtransaction`. Recovery rebroadcasts that
/// same transaction or proves the wallet already knows the txid. Address and
/// amount matching is never used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlightPegout {
    pub pegout: PendingPegout,
    pub txid: String,
    pub raw_tx_hex: String,
}

impl ThresholdPegoutSettlement {
    fn to_finalized(&self) -> Result<FinalizedBtcPegout, String> {
        let mut signers = Vec::with_capacity(self.signers_hex.len());
        for hex_pk in &self.signers_hex {
            let bytes = hex::decode(hex_pk)
                .map_err(|_| "threshold settlement signer is not valid hex".to_string())?;
            if bytes.len() != 33 {
                return Err("threshold settlement signer must be 33 bytes".to_string());
            }
            let mut pk = [0u8; 33];
            pk.copy_from_slice(&bytes);
            signers.push(pk);
        }
        Ok(FinalizedBtcPegout {
            txid: self.txid.clone(),
            raw_tx_hex: self.raw_tx_hex.clone(),
            vsize: self.vsize,
            signers,
        })
    }
}

/// Automated Rust L1 Bridge Watcher connecting `omnicored` <-> `ShieldedPoolServer`.
pub struct L1BridgeWatcher {
    pub rpc: OmniRpcClient,
    pub pool_addr: String,
    pub pool_admin_token_hex: String,
    pub peg_address: String,
    pub allowed_assets: BTreeSet<u32>,
    pub min_confirmations: u64,
    /// Minimum epoch delay before a queued peg-out is broadcast on L1 (0 = immediate).
    pub pegout_delay_epochs: u32,
    /// When true, splits mature peg-outs into canonical power-of-10 denominations before broadcast.
    pub canonical_split_enabled: bool,
    /// Map of L1 sender address -> recipient `HybridShieldedAddress` registered for Omni peg-in.
    pub pegin_intents: BTreeMap<String, HybridShieldedAddress>,
    /// Map of L1 native BTC/sBTC deposit address -> recipient `HybridShieldedAddress` for
    /// `BTC_ASSET_ID = 0` peg-ins (works for both classical and QSB Config A L1 spends!).
    pub btc_deposit_intents: BTreeMap<String, HybridShieldedAddress>,
    /// Issuer-frozen L1 exit addresses (blocked at peg-out without freezing the bridge reserve).
    pub frozen_exit_addresses: BTreeSet<String>,
    /// Active-chain block hashes tracked for reorg detection.
    pub block_hashes: BTreeMap<u64, String>,
    pub last_scanned_height: Option<u64>,
    /// Already-minted L1 deposit keys (Omni txids and `btc:<txid>:<vout>`, idempotent).
    pub minted_txids: BTreeSet<String>,
    /// Block height of each minted deposit key, so a reorg can tell which
    /// mints it orphaned. Keys minted before this field existed (legacy
    /// state files) are seeded conservatively at `last_scanned_height` on
    /// load, and `rollback_to_height` treats any key still missing a
    /// height as minted at the scanned tip — both fail closed (halt)
    /// rather than assuming an unattributed mint survived a reorg.
    pub minted_heights: BTreeMap<String, u64>,
    /// Minted deposit keys whose L1 block was orphaned by a reorg. Their
    /// shielded notes are unbacked; while this set is non-empty the bridge
    /// is halted (see `payouts_halted`).
    pub reversed_minted_txids: BTreeSet<String>,
    /// Minted keys an operator explicitly wrote off while reconciling a halt.
    /// They remain in minted_txids forever and are never minted again.
    pub written_off_minted_txids: BTreeSet<String>,
    pub pending_pegouts: Vec<PendingPegout>,
    /// Threshold BTC peg-out settlement intents and completed broadcasts (EXIT-M6).
    pub threshold_pegout_settlements: Vec<ThresholdPegoutSettlement>,
    /// Flush peg-out currently being broadcast (N4).
    pub in_flight_pegout: Option<InFlightPegout>,
    /// Optional durable state file path (`mastercoin-bridge-state-v1` with SHA-256 integrity envelope).
    pub state_path: Option<PathBuf>,
    /// Optional outbound pacing / timing-equalization policy for scans and L1 peg-out broadcasts.
    pub timing: BridgeTimingPolicy,
    timing_origin: Instant,
    /// Optional BIP-67 `m-of-n` (`m >= 2`) P2WSH multisig vault for `BTC_ASSET_ID = 0` peg-outs.
    pub btc_threshold_vault: Option<BtcMultisigVaultConfig>,
    /// When true, `flush_pegouts_for_epoch` refuses single-node `sendtoaddress` for `BTC_ASSET_ID = 0`
    /// and requires threshold-signed peg-outs via `broadcast_btc_threshold_pegout`.
    pub require_threshold_for_btc_pegouts: bool,
    /// Network used to admit peg-out destinations. Inferred from `peg_address` when it parses.
    pub network: Network,
}

const BRIDGE_STATE_SCHEMA: &str = "mastercoin-bridge-state-v1";
const MAX_BRIDGE_STATE_BYTES: usize = 64 * 1024 * 1024;
const MAX_TRACKED_BLOCK_HASHES: usize = 2048;

impl L1BridgeWatcher {
    pub fn new(
        rpc: OmniRpcClient,
        pool_addr: impl Into<String>,
        pool_admin_token_hex: impl Into<String>,
        peg_address: impl Into<String>,
        allowed_assets: &[u32],
        min_confirmations: u64,
    ) -> Self {
        let peg_address = peg_address.into();
        let network = Address::parse(&peg_address)
            .map(|addr| addr.network)
            .unwrap_or(Network::Testnet);
        Self {
            rpc,
            pool_addr: pool_addr.into(),
            pool_admin_token_hex: pool_admin_token_hex.into(),
            peg_address,
            allowed_assets: allowed_assets.iter().copied().collect(),
            min_confirmations,
            pegout_delay_epochs: 0,
            canonical_split_enabled: false,
            pegin_intents: BTreeMap::new(),
            btc_deposit_intents: BTreeMap::new(),
            frozen_exit_addresses: BTreeSet::new(),
            block_hashes: BTreeMap::new(),
            last_scanned_height: None,
            minted_txids: BTreeSet::new(),
            minted_heights: BTreeMap::new(),
            reversed_minted_txids: BTreeSet::new(),
            written_off_minted_txids: BTreeSet::new(),
            pending_pegouts: Vec::new(),
            threshold_pegout_settlements: Vec::new(),
            in_flight_pegout: None,
            state_path: None,
            timing: BridgeTimingPolicy::disabled(),
            timing_origin: Instant::now(),
            btc_threshold_vault: None,
            require_threshold_for_btc_pegouts: false,
            network,
        }
    }

    /// Configure a BIP-67 `m-of-n` (`m >= 2`) P2WSH multisig vault for `BTC_ASSET_ID = 0` peg-outs.
    /// When `require_threshold` is true, `flush_pegouts_for_epoch` fails closed rather than
    /// falling back to single-wallet `sendtoaddress`.
    pub fn with_btc_threshold_vault(
        mut self,
        vault: BtcMultisigVaultConfig,
        require_threshold: bool,
    ) -> Self {
        self.btc_threshold_vault = Some(vault);
        self.require_threshold_for_btc_pegouts = require_threshold;
        self
    }

    /// Configure outbound scan / peg-out timing equalization on this bridge watcher.
    pub fn with_timing_policy(mut self, timing: BridgeTimingPolicy) -> Self {
        self.timing = timing;
        self
    }

    /// Attach a durable crash-proof state file (`mastercoin-bridge-state-v1`).
    /// - If `path` already exists on disk, verifies its SHA-256 integrity envelope and restores
    ///   `last_scanned_height`, `block_hashes`, `minted_txids`, `minted_heights`,
    ///   `reversed_minted_txids`, `pending_pegouts`, `threshold_pegout_settlements`, and
    ///   `in_flight_pegout` (fail-closed on any corruption/tampering so a broken
    ///   file can never silently cause double-minting or double-paying a peg-out).
    /// - If `path` does not exist yet, writes an initial empty checkpoint atomically on disk.
    pub fn with_state_file(mut self, path: impl Into<PathBuf>) -> Result<Self, String> {
        let p = path.into();
        if p.exists() {
            self.load_state_from_path(&p)?;
        }
        self.state_path = Some(p);
        self.save_state()?;
        Ok(self)
    }

    /// Atomically persist watcher state (`fsync` temp file + rename, `0600` on Unix) wrapped
    /// in a SHA-256 integrity envelope so crashes or partial writes can never cause double-mints.
    pub fn save_state(&self) -> Result<(), String> {
        let Some(ref path) = self.state_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| format!("create bridge state dir: {e}"))?;
            }
        }
        let payload = self.serialize_state_payload();
        let digest = hex::encode(&sha256(payload.as_bytes()));
        let envelope = format!("{{\"integrity_sha256\":\"{digest}\",\"state\":{payload}}}\n");

        let mut rand_bytes = [0u8; 8];
        crate::secp256k1::fill_os_random(&mut rand_bytes);
        let nonce = u64::from_le_bytes(rand_bytes);
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(".tmp.{}.{:016x}", std::process::id(), nonce));
        let tmp_path = PathBuf::from(tmp_os);

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("open bridge state temp file: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = f.write_all(envelope.as_bytes()).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("write/fsync bridge state temp file: {e}"));
        }
        drop(f);

        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("atomic rename bridge state file: {e}"));
        }
        #[cfg(unix)]
        {
            let parent = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            if let Ok(dir_file) = fs::File::open(parent) {
                let _ = dir_file.sync_all();
            }
        }
        Ok(())
    }

    /// Fail-closed load of a persisted bridge state file, verifying SHA-256 integrity before
    /// modifying any in-memory state.
    pub fn load_state_from_path(&mut self, path: &Path) -> Result<(), String> {
        let meta = fs::metadata(path).map_err(|e| format!("stat bridge state file: {e}"))?;
        if meta.len() as usize > MAX_BRIDGE_STATE_BYTES {
            return Err("bridge state file exceeds maximum allowed size".to_string());
        }
        let raw = fs::read_to_string(path).map_err(|e| format!("read bridge state file: {e}"))?;
        let (
            last_h,
            hashes,
            minted,
            mut heights,
            mut reversed,
            mut pegouts,
            settlements,
            in_flight,
            written_off,
        ) = parse_and_verify_bridge_state(&raw)?;
        // Fail-closed upgrade path: state files written before minted-height
        // tracking record mints only in `minted_txids`. The old binary saved
        // a mint immediately, but saved `last_scanned_height` only at the end
        // of the block, so a crash in between leaves a mint whose block is
        // one above the persisted cursor. An unattributed mint therefore
        // cannot be placed at or below the cursor. Seed it at
        // `last_scanned_height + 1`, the highest block it can be in, and
        // halt payouts on load: its backing block cannot be verified from
        // the legacy file, so an operator must reconcile it and clear the
        // halt. Seeding above the cursor also keeps a later reorg of that
        // block detectable, because the recorded height is not below it.
        // With no cursor at all there is no block the mint can be safely
        // attributed to, so halt immediately.
        let unattributed: Vec<String> = minted
            .iter()
            .filter(|k| !heights.contains_key(*k) && !written_off.contains(*k))
            .cloned()
            .collect();
        if !unattributed.is_empty() {
            match last_h {
                Some(h) => {
                    for k in unattributed {
                        heights.insert(k.clone(), h.saturating_add(1));
                        reversed.insert(k);
                    }
                }
                None => {
                    for k in unattributed {
                        reversed.insert(k);
                    }
                }
            }
        }
        // B-1 fail-closed (Gemini): a minted height whose block hash is not
        // tracked cannot be checked against the active chain, so a reorg
        // orphaning it would be undetectable. Halt rather than assume it
        // survived. A height is expected to be tracked when it is above the
        // scanned cursor (mid-block mint persisted before the end-of-block
        // cursor write) or within the retained hash window below it;
        // heights pruned with the window (see `prune_old_block_hashes`)
        // are legitimately untracked and do not halt.
        if !written_off.is_subset(&minted)
            || written_off.iter().any(|k| heights.contains_key(k) || reversed.contains(k))
        {
            return Err("inconsistent written-off mint in bridge state".to_string());
        }
        for (k, h) in &heights {
            if hashes.contains_key(h) {
                continue;
            }
            let should_be_tracked = match last_h {
                None => true,
                Some(c) if *h > c => true,
                Some(c) => c.saturating_sub(*h) < MAX_TRACKED_BLOCK_HASHES as u64,
            };
            if should_be_tracked {
                reversed.insert(k.clone());
            }
        }
        for pegout in &mut pegouts {
            if pegout.pegout_uid.is_empty() {
                pegout.pegout_uid = new_pegout_uid();
            }
        }
        validate_loaded_pegout_journal(&pegouts, in_flight.as_ref())?;
        self.last_scanned_height = last_h;
        self.block_hashes = hashes;
        self.minted_txids = minted;
        self.minted_heights = heights;
        self.reversed_minted_txids = reversed;
        self.written_off_minted_txids = written_off;
        self.pending_pegouts = pegouts;
        self.threshold_pegout_settlements = settlements;
        self.in_flight_pegout = in_flight;
        Ok(())
    }

    fn serialize_state_payload(&self) -> String {
        let mut out = String::from("{\"schema\":\"");
        out.push_str(BRIDGE_STATE_SCHEMA);
        out.push_str("\",\"last_scanned_height\":");
        match self.last_scanned_height {
            Some(h) => out.push_str(&h.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"block_hashes\":{");
        for (i, (h, hash)) in self.block_hashes.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(&h.to_string());
            out.push_str("\":\"");
            out.push_str(&escape_json_str(hash));
            out.push('"');
        }
        out.push_str("},\"minted_txids\":[");
        for (i, k) in self.minted_txids.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(&escape_json_str(k));
            out.push('"');
        }
        out.push_str("],\"minted_heights\":{");
        for (i, (k, h)) in self.minted_heights.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(&escape_json_str(k));
            out.push_str("\":");
            out.push_str(&h.to_string());
        }
        out.push_str("},\"reversed_minted_txids\":[");
        for (i, k) in self.reversed_minted_txids.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push('"');
            out.push_str(&escape_json_str(k));
            out.push('"');
        }
        out.push_str("],\"pending_pegouts\":[");
        for (i, p) in self.pending_pegouts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"asset_id\":{},\"amount_atomic\":{},\"exit_address\":\"{}\",\"release_after_epoch\":{},\"canonical_split_done\":{},\"pegout_uid\":\"{}\"}}",
                p.asset_id,
                p.amount_atomic,
                escape_json_str(&p.exit_address),
                p.release_after_epoch,
                if p.canonical_split_done { "true" } else { "false" },
                escape_json_str(&p.pegout_uid)
            ));
        }
        out.push_str("],\"threshold_pegout_settlements\":[");
        for (i, s) in self.threshold_pegout_settlements.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"pegout_id\":\"{}\",\"exit_address\":\"{}\",\"amount_sat\":{},\"txid\":\"{}\",\"raw_tx_hex\":\"{}\",\"vsize\":{},\"signers\":[",
                escape_json_str(&s.pegout_id_hex),
                escape_json_str(&s.exit_address),
                s.amount_sat,
                escape_json_str(&s.txid),
                escape_json_str(&s.raw_tx_hex),
                s.vsize
            ));
            for (j, pk) in s.signers_hex.iter().enumerate() {
                if j > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&escape_json_str(pk));
                out.push('"');
            }
            out.push_str(&format!(
                "],\"broadcast\":{},\"pegout_uid\":\"{}\",\"pending_dequeued\":{}}}",
                if s.broadcast { "true" } else { "false" },
                escape_json_str(&s.pegout_uid),
                if s.pending_dequeued { "true" } else { "false" }
            ));
        }
        out.push_str("],\"in_flight_pegout\":");
        match &self.in_flight_pegout {
            None => out.push_str("null"),
            Some(f) => {
                out.push_str(&format!(
                    "{{\"asset_id\":{},\"amount_atomic\":{},\"exit_address\":\"{}\",\"release_after_epoch\":{},\"canonical_split_done\":{},\"pegout_uid\":\"{}\",\"txid\":\"{}\",\"raw_tx_hex\":\"{}\"}}",
                    f.pegout.asset_id,
                    f.pegout.amount_atomic,
                    escape_json_str(&f.pegout.exit_address),
                    f.pegout.release_after_epoch,
                    if f.pegout.canonical_split_done { "true" } else { "false" },
                    escape_json_str(&f.pegout.pegout_uid),
                    escape_json_str(&f.txid),
                    escape_json_str(&f.raw_tx_hex)
                ));
            }
        }
        if !self.written_off_minted_txids.is_empty() {
            out.push_str(",\x22written_off_minted_txids\x22:[");
            for (i, k) in self.written_off_minted_txids.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('"');
                out.push_str(&escape_json_str(k));
                out.push('"');
            }
            out.push(']');
        }
        out.push('}');
        out
    }

    fn prune_old_block_hashes(&mut self, height: u64) {
        if self.block_hashes.len() <= MAX_TRACKED_BLOCK_HASHES {
            return;
        }
        // While the cursor catches up with deposits re-included far ahead of
        // it, retain hashes that are still required for those deposits.
        let protected: BTreeSet<u64> = self
            .minted_heights
            .values()
            .copied()
            .filter(|&h| h > height || height - h < MAX_TRACKED_BLOCK_HASHES as u64)
            .collect();
        let excess = self.block_hashes.len() - MAX_TRACKED_BLOCK_HASHES;
        let removable: Vec<u64> = self
            .block_hashes
            .keys()
            .copied()
            .filter(|h| *h != height && !protected.contains(h))
            .take(excess)
            .collect();
        for h in removable {
            self.block_hashes.remove(&h);
        }
    }

    /// Register a user's `HybridShieldedAddress` for incoming L1 Omni deposits from `l1_sender_address`.
    pub fn register_pegin_intent(
        &mut self,
        l1_sender_address: impl Into<String>,
        shielded_dest: HybridShieldedAddress,
    ) {
        self.pegin_intents
            .insert(l1_sender_address.into(), shielded_dest);
    }

    /// Register a dedicated L1 Bitcoin / Signet sBTC deposit address (e.g. `tb1q...` or `qsbt1...`)
    /// mapped to a recipient's `HybridShieldedAddress` (`msc1...`) for native `BTC_ASSET_ID = 0` peg-ins.
    /// Any confirmed non-coinbase L1 transaction (including QSB Config A spends!) paying
    /// `l1_deposit_address` automatically mints a Hybrid PQ shielded sBTC note for `shielded_dest`.
    pub fn register_btc_deposit_address(
        &mut self,
        l1_deposit_address: impl Into<String>,
        shielded_dest: HybridShieldedAddress,
    ) {
        self.btc_deposit_intents
            .insert(l1_deposit_address.into(), shielded_dest);
    }

    /// Roll back tracked block hashes strictly above `height` on L1 chain reorganization.
    ///
    /// Any minted deposit whose block is orphaned by the rollback is marked
    /// reversed (`reversed_minted_txids`): its shielded note was already
    /// minted into the pool and cannot be un-minted from here, so the credit
    /// is unbacked. The key stays in `minted_txids` so the deposit can never
    /// be minted a second time, and the bridge halts (see `payouts_halted`)
    /// until an operator reconciles and calls `clear_reorg_halt`.
    /// Minted keys with no recorded height fail closed the same way: they
    /// are treated as minted at the pre-rollback scanned tip.
    pub fn rollback_to_height(&mut self, height: Option<u64>) {
        self.rollback_tracked_height(height);
        self.reversed_minted_txids
            .retain(|k| !self.written_off_minted_txids.contains(k));
    }

    fn rollback_tracked_height(&mut self, height: Option<u64>) {
        match height {
            Some(h) => {
                for (key, &mint_h) in &self.minted_heights {
                    if mint_h > h {
                        self.reversed_minted_txids.insert(key.clone());
                    }
                }
                // Fail closed for minted keys with no recorded height
                // (defense in depth behind the load-time backfill): treat
                // them as minted at the pre-rollback scanned tip, so any
                // rollback that orphans a scanned block reverses them.
                let unattributed_ceiling = self.last_scanned_height.unwrap_or(u64::MAX);
                if unattributed_ceiling > h {
                    for key in &self.minted_txids {
                        if !self.minted_heights.contains_key(key) {
                            self.reversed_minted_txids.insert(key.clone());
                        }
                    }
                }
                self.block_hashes.retain(|&k, _| k <= h);
                // A rollback must never advance past blocks not yet scanned.
                if let Some(cur) = self.last_scanned_height {
                    if cur > h {
                        self.last_scanned_height = Some(h);
                    }
                }
            }
            None => {
                for key in &self.minted_txids {
                    self.reversed_minted_txids.insert(key.clone());
                }
                for key in self.minted_heights.keys() {
                    self.reversed_minted_txids.insert(key.clone());
                }
                self.block_hashes.clear();
                self.last_scanned_height = None;
            }
        }
    }

    /// Record a freshly minted deposit key and the L1 block height that
    /// backed it, so a later reorg can detect if this mint is orphaned.
    pub fn record_minted_deposit(&mut self, mint_key: String, block_height: u64) {
        self.minted_heights.insert(mint_key.clone(), block_height);
        self.minted_txids.insert(mint_key);
    }

    /// True while any minted credit is reversed (orphaned by a reorg).
    /// Shielded exits are unlinkable to their peg-ins, so the bridge cannot
    /// block only the unbacked note: all L1 payouts halt instead.
    pub fn payouts_halted(&self) -> bool {
        !self.reversed_minted_txids.is_empty()
    }

    fn halt_error(&self) -> String {
        format!(
            "bridge halted: {} minted peg-in(s) orphaned by L1 reorg (reversed: {}); \
             payouts refused until an operator reconciles the unbacked credit \
             and clears the halt",
            self.reversed_minted_txids.len(),
            self.reversed_minted_txids
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(",")
        )
    }

    /// Mark every minted credit reversed: fail-closed halt used when the
    /// active chain cannot be verified against tracked hashes (M-1).
    /// True while any minted credit is not written off. Written-off mints
    /// stay in `minted_txids` forever (never re-minted) but back no active
    /// credit, so they alone do not justify failing closed.
    fn has_active_minted_credit(&self) -> bool {
        self.minted_txids
            .iter()
            .chain(self.minted_heights.keys())
            .any(|k| !self.written_off_minted_txids.contains(k))
    }

    fn fail_closed_unverifiable_reorg(&mut self) {
        for k in &self.minted_txids {
            self.reversed_minted_txids.insert(k.clone());
        }
        for k in self.minted_heights.keys() {
            self.reversed_minted_txids.insert(k.clone());
        }
        self.reversed_minted_txids
            .retain(|k| !self.written_off_minted_txids.contains(k));
    }

    /// A Bitcoin transaction can be re-included on a fork while its Omni
    /// operation is no longer valid. Require Omni to confirm the same deposit
    /// at the same height before clearing its halt.
    fn verify_reconciled_omni_deposit(&self, txid: &str, height: u64) -> Result<(), String> {
        let tx = self.rpc.omni_get_transaction(txid).map_err(|e| {
            format!("bridge remains halted: cannot verify Omni deposit {txid}: {e}")
        })?;
        if !tx.valid
            || tx.block_height != height
            || tx.property_id == BTC_ASSET_ID
            || tx.amount_atomic == 0
            || (!self.peg_address.is_empty() && tx.reference_address != self.peg_address)
            || (!self.allowed_assets.is_empty() && !self.allowed_assets.contains(&tx.property_id))
        {
            return Err(format!(
                "bridge remains halted: {txid} is not a valid Omni deposit at height {height};                  write it off only after burning or freezing the corresponding credit"
            ));
        }
        Ok(())
    }

    /// Operator-only: clear the reorg halt only if every reversed deposit is
    /// confirmed on the active chain. Pins each deposit to its actual block
    /// hash and persists that state before payouts resume.
    pub fn clear_reorg_halt(&mut self) -> Result<usize, String> {
        self.reconcile_reorg_halt(&BTreeSet::new(), &BTreeMap::new())
    }

    /// Operator-only reconciliation against L1.
    ///
    /// - write_offs: halted deposits whose shielded credit the operator has
    ///   already burned or frozen. They remain in minted_txids permanently.
    /// - locations: optional heights at which to look for a deposit. The
    ///   active block at that height must contain the deposit.
    ///
    /// Every other halted deposit must be confirmed on the active chain.
    /// Any error leaves the bridge halted and its persisted state unchanged.
    pub fn reconcile_reorg_halt(
        &mut self,
        write_offs: &BTreeSet<String>,
        locations: &BTreeMap<String, u64>,
    ) -> Result<usize, String> {
        if self.reversed_minted_txids.is_empty() {
            if !write_offs.is_empty() || !locations.is_empty() {
                return Err("bridge is not halted; nothing to reconcile".to_string());
            }
            return Ok(0);
        }
        let tip = self.rpc.get_block_count()?;
        let tip_hash = self.rpc.get_block_hash(tip)?;
        let required = self.min_confirmations.max(1);

        let mut common: Option<u64> = None;
        for (&h, stored) in self.block_hashes.iter().rev() {
            if h <= tip && self.rpc.get_block_hash(h)? == *stored {
                common = Some(h);
                break;
            }
        }

        let mut written_off = self.written_off_minted_txids.clone();
        let all: BTreeSet<String> = self
            .minted_txids
            .iter()
            .chain(self.minted_heights.keys())
            .chain(self.reversed_minted_txids.iter())
            .cloned()
            .collect();
        let mut pending = self.reversed_minted_txids.clone();
        for k in &all {
            if written_off.contains(k) {
                continue;
            }
            let stale = match self.minted_heights.get(k).copied() {
                None => true,
                Some(h) if h > tip => true,
                Some(h) if self.block_hashes.contains_key(&h) => {
                    common.map_or(true, |c| h > c)
                }
                Some(h) => match self.last_scanned_height {
                    None => true,
                    Some(c) if h > c => true,
                    Some(c) => c - h < MAX_TRACKED_BLOCK_HASHES as u64,
                },
            };
            if stale {
                pending.insert(k.clone());
            }
        }
        for k in write_offs {
            if !pending.contains(k) {
                return Err(format!("cannot write off {k}: not a halted deposit"));
            }
        }
        for k in locations.keys() {
            if !pending.contains(k) || write_offs.contains(k) {
                return Err(format!(
                    "invalid deposit height for {k}: expected a halted deposit that is not written off"
                ));
            }
        }

        let mut cache: BTreeMap<u64, (String, BTreeSet<String>)> = BTreeMap::new();
        let mut heights = self.minted_heights.clone();
        let mut pinned: BTreeMap<u64, String> = BTreeMap::new();
        let mut unresolved: Vec<String> = Vec::new();

        for k in write_offs {
            written_off.insert(k.clone());
            heights.remove(k);
        }

        for k in pending.difference(write_offs) {
            let txid = bridge_mint_txid(k)?;
            let mut candidates: Vec<u64> = Vec::new();
            if let Some(&h) = locations.get(k) {
                if h > tip {
                    return Err(format!("deposit height {h} for {k} is above L1 tip {tip}"));
                }
                candidates.push(h);
            } else {
                if let Some(&h) = self.minted_heights.get(k) {
                    candidates.push(h);
                }
                if !k.starts_with("btc:") {
                    if let Ok(tx) = self.rpc.omni_get_transaction(txid) {
                        if tx.valid {
                            candidates.push(tx.block_height);
                        }
                    }
                }
                if let Some(c) = self.last_scanned_height {
                    candidates.push(c);
                    candidates.push(c.saturating_add(1));
                }
                let floor = tip.saturating_sub(MAX_TRACKED_BLOCK_HASHES as u64 - 1);
                candidates.extend((floor..=tip).rev());
            }

            let mut seen = BTreeSet::new();
            let mut found: Option<u64> = None;
            for h in candidates {
                if h > tip || !seen.insert(h) {
                    continue;
                }
                if !cache.contains_key(&h) {
                    let hash = self.rpc.get_block_hash(h)?;
                    let body = self.rpc.get_block_verbose_tx(&hash)?;
                    let ids = bridge_block_txids(&body, &hash)?;
                    cache.insert(h, (hash, ids));
                }
                if cache[&h].1.contains(txid) {
                    found = Some(h);
                    break;
                }
            }
            if let Some(h) = found {
                if !k.starts_with("btc:") {
                    self.verify_reconciled_omni_deposit(k, h)?;
                }
            }
            match found {
                Some(h) if tip - h + 1 >= required => {
                    heights.insert(k.clone(), h);
                    pinned.insert(h, cache[&h].0.clone());
                }
                Some(h) => unresolved.push(format!(
                    "{k} (only {} of {required} confirmations at height {h})",
                    tip - h + 1
                )),
                None => unresolved.push(format!("{k} (not found on the active chain)")),
            }
        }
        if !unresolved.is_empty() {
            return Err(format!(
                "bridge remains halted: {}; wait for confirmation, supply the deposit height, \
                 or explicitly write off deposits whose credit was burned or frozen",
                unresolved.join(", ")
            ));
        }

        let mut hashes: BTreeMap<u64, String> = match common {
            Some(c) => self
                .block_hashes
                .range(..=c)
                .map(|(&h, v)| (h, v.clone()))
                .collect(),
            None => BTreeMap::new(),
        };

        let mut cursor = self.last_scanned_height;
        match (cursor, common) {
            (Some(c), Some(a)) => {
                if c > a {
                    cursor = Some(a);
                }
            }
            (Some(c), None) => {
                // No stored block proves that the previous scan still matches
                // the active chain. Rescan from before every unverified block.
                let earliest = if !self.block_hashes.is_empty() {
                    self.block_hashes
                        .keys()
                        .copied()
                        .chain(
                            pending
                                .iter()
                                .filter_map(|k| self.minted_heights.get(k).copied()),
                        )
                        .min()
                } else {
                    self.minted_heights
                        .values()
                        .copied()
                        .chain(pinned.keys().copied())
                        .min()
                };
                cursor = match earliest {
                    Some(h) if h <= c.min(tip) => h.checked_sub(1),
                    Some(_) => Some(c.min(tip)),
                    None => None,
                };
            }
            // A null cursor stays null: it means no block was ever fully
            // scanned, so advancing to just below the lowest reconciled mint
            // would permanently skip unscanned blocks between the caller's
            // start height and that mint. The next scan starts again at
            // `start_if_empty`; pinned mint hashes above keep this loadable.
            (None, _) => {}
        }

        let anchor = cursor
            .into_iter()
            .chain(heights.values().copied())
            .chain(hashes.keys().copied())
            .chain(pinned.keys().copied())
            .max();

        if let Some(anchor) = anchor {
            let window_floor = anchor.saturating_sub(MAX_TRACKED_BLOCK_HASHES as u64 - 1);
            let start = cursor
                .into_iter()
                .chain(pinned.keys().copied())
                .min()
                .unwrap_or(anchor)
                .max(window_floor);
            for h in start..=anchor {
                if let Some(v) = pinned.get(&h) {
                    hashes.insert(h, v.clone());
                } else if !hashes.contains_key(&h) {
                    let v = match cache.get(&h) {
                        Some((v, _)) => v.clone(),
                        None if h == tip => tip_hash.clone(),
                        None => self.rpc.get_block_hash(h)?,
                    };
                    hashes.insert(h, v);
                }
            }
            for (&h, v) in &pinned {
                if h >= window_floor {
                    hashes.insert(h, v.clone());
                }
            }
            hashes.retain(|&h, _| h >= window_floor);
        }

        // A re-included deposit far above the cursor moves the retained
        // window past the cursor. Keep the cursor and every mint hash the
        // loader still requires, so clearing also survives a restart.
        let mut lower_required: BTreeSet<u64> = cursor.into_iter().collect();
        for &h in heights.values() {
            let needed = match cursor {
                None => true,
                Some(c) if h > c => true,
                Some(c) => c - h < MAX_TRACKED_BLOCK_HASHES as u64,
            };
            if needed {
                lower_required.insert(h);
            }
        }
        let mut extra: BTreeMap<u64, String> = BTreeMap::new();
        for h in lower_required {
            if !hashes.contains_key(&h) {
                if h > tip {
                    return Err(format!("bridge remains halted: deposit height {h} is above L1 tip {tip}"));
                }
                let v = match pinned.get(&h).or_else(|| cache.get(&h).map(|c| &c.0)) {
                    Some(v) => v.clone(),
                    None => match common {
                        Some(c) if h <= c && self.block_hashes.contains_key(&h) => {
                            self.block_hashes[&h].clone()
                        }
                        _ => self.rpc.get_block_hash(h)?,
                    },
                };
                hashes.insert(h, v.clone());
                extra.insert(h, v);
            }
        }

        if self.rpc.get_block_hash(tip)? != tip_hash {
            return Err("bridge remains halted: L1 chain changed during reconciliation".to_string());
        }
        for (&h, v) in &extra {
            if self.rpc.get_block_hash(h)? != *v {
                return Err(format!(
                    "bridge remains halted: L1 block {h} changed during reconciliation"
                ));
            }
        }
        for (&h, v) in &pinned {
            if self.rpc.get_block_hash(h)? != *v {
                return Err(format!(
                    "bridge remains halted: L1 block {h} changed during reconciliation"
                ));
            }
        }

        // Re-check Omni validity immediately before committing the clear.
        for k in pending.difference(write_offs) {
            if !k.starts_with("btc:") {
                self.verify_reconciled_omni_deposit(k, heights[k])?;
            }
        }

        let cleared = pending.len();
        let old_cursor = std::mem::replace(&mut self.last_scanned_height, cursor);
        let old_hashes = std::mem::replace(&mut self.block_hashes, hashes);
        let old_heights = std::mem::replace(&mut self.minted_heights, heights);
        let old_reversed = std::mem::take(&mut self.reversed_minted_txids);
        let old_written = std::mem::replace(&mut self.written_off_minted_txids, written_off);
        let old_minted = self.minted_txids.clone();
        self.minted_txids
            .extend(self.written_off_minted_txids.iter().cloned());
        if let Err(e) = self.save_state() {
            self.last_scanned_height = old_cursor;
            self.block_hashes = old_hashes;
            self.minted_heights = old_heights;
            self.reversed_minted_txids = old_reversed;
            self.written_off_minted_txids = old_written;
            self.minted_txids = old_minted;
            return Err(e);
        }
        Ok(cleared)
    }

    /// Reorg-safe incremental scan of `mastercoind`/`omnicored` blocks, minting confirmed
    /// Omni SimpleSend AND native Bitcoin/sBTC (`BTC_ASSET_ID = 0`) peg-in deposits into
    /// `ShieldedPoolServer` via `POST /v2/pegin`. Returns `(newly_minted_count, reorg_detected)`.
    pub fn scan_and_mint_pegins(&mut self, start_if_empty: u64) -> Result<(usize, bool), String> {
        let started_at = Instant::now();
        let res = self.scan_and_mint_pegins_inner(start_if_empty);
        let pacer = ResponsePacer::new(
            self.timing_origin,
            self.timing.scan_pad_ms,
            self.timing.tick_ms,
        );
        pacer.wait_from(started_at);
        res
    }

    fn scan_and_mint_pegins_inner(&mut self, start_if_empty: u64) -> Result<(usize, bool), String> {
        let tip = self.rpc.get_block_count()?;
        let mut reorg_detected = false;

        // Reorg detection must cover every tracked height, not only the
        // scan cursor: a mint persisted mid-block (B-1) sits above
        // `last_scanned_height`, so start from the highest height that
        // has a recorded mint or a stored block hash.
        let tracked_tip = self
            .last_scanned_height
            .into_iter()
            .chain(self.minted_heights.values().copied())
            .chain(self.block_hashes.keys().copied())
            .max();
        if let Some(mut check_h) = tracked_tip {
            if check_h > tip {
                reorg_detected = true;
                check_h = tip;
                self.rollback_to_height(Some(check_h));
            }
            let mut walked = 0usize;
            loop {
                walked += 1;
                // M-1: exhausting the tracked window without finding a
                // common ancestor, or reaching a height with no stored
                // hash, must fail closed instead of assuming no reorg.
                let unverifiable = walked > MAX_TRACKED_BLOCK_HASHES;
                let stored = if unverifiable {
                    None
                } else {
                    self.block_hashes.get(&check_h).cloned()
                };
                let Some(stored) = stored else {
                    reorg_detected = true;
                    if !self.has_active_minted_credit() {
                        // No shielded credit exists to protect. Discard the
                        // unverifiable history and rescan the affected blocks.
                        let mut rescan_from = check_h;
                        if let Some(&oldest) = self.block_hashes.keys().next() {
                            rescan_from = rescan_from.min(oldest);
                        }
                        // If this walk already rolled back orphaned blocks and
                        // check_h was never tracked, the cursor is already just
                        // below the blocks that must be rescanned.
                        let already_rewound = walked > 1
                            && !self.block_hashes.contains_key(&check_h)
                            && self.last_scanned_height == Some(check_h)
                            && rescan_from == check_h;
                        if !already_rewound {
                            let rewound = rescan_from.checked_sub(1);
                            self.last_scanned_height = match (self.last_scanned_height, rewound) {
                                (Some(c), Some(r)) => Some(c.min(r)),
                                (_, None) => None,
                                (None, _) => None,
                            };
                        }
                        self.block_hashes.clear();
                        self.save_state()?;
                        break;
                    }
                    let had_minted =
                        !self.minted_txids.is_empty() || !self.minted_heights.is_empty();
                    self.fail_closed_unverifiable_reorg();
                    self.save_state()?;
                    if !had_minted {
                        return Err(format!(
                            "bridge reorg check failed closed: no verifiable block hash at height {check_h} (tracked window exhausted or hash missing)"
                        ));
                    }
                    break;
                };
                let active = self.rpc.get_block_hash(check_h)?;
                if active == stored {
                    break;
                }
                reorg_detected = true;
                if check_h == 0 {
                    self.rollback_to_height(None);
                    break;
                }
                check_h -= 1;
                self.rollback_to_height(Some(check_h));
            }
            if reorg_detected {
                self.save_state()?;
            }
        }

        // Halted: a reorg orphaned an already-minted deposit. Freeze here —
        // no new mints and no cursor advance — until an operator reconciles
        // the unbacked credit and clears the halt.
        if self.payouts_halted() {
            return Ok((0, reorg_detected));
        }

        let scan_from = match self.last_scanned_height {
            Some(h) => h + 1,
            None => start_if_empty,
        };
        let mut minted = 0usize;
        let scan_omni = self.allowed_assets.iter().any(|&a| a != BTC_ASSET_ID);
        let scan_btc =
            self.allowed_assets.contains(&BTC_ASSET_ID) && !self.btc_deposit_intents.is_empty();
        let btc_deposit_addrs: BTreeSet<String> = if scan_btc {
            self.btc_deposit_intents.keys().cloned().collect()
        } else {
            BTreeSet::new()
        };

        // Only scan blocks that already have `min_confirmations`. The scan cursor
        // (`last_scanned_height`) must never pass a block whose deposits were skipped for
        // lacking confirmations, or they are never looked at again (#375).
        // `min_confirmations` 0 means the same as 1: the tip itself has one confirmation.
        let required_confs = self.min_confirmations.max(1);
        let Some(scan_to) = tip.saturating_add(1).checked_sub(required_confs) else {
            return Ok((minted, reorg_detected));
        };

        for height in scan_from..=scan_to {
            let bhash = self.rpc.get_block_hash(height)?;
            let confs = tip.saturating_sub(height).saturating_add(1);

            if scan_omni {
                let txids = self.rpc.omni_list_block_transactions(height)?;
                for txid in txids {
                    if self.written_off_minted_txids.contains(&txid) {
                        continue;
                    }
                    if self.minted_txids.contains(&txid) {
                        // B-2: an already-minted deposit re-sighted on the
                        // active chain at a new height (re-confirmed after
                        // an orphan + operator halt-clear) refreshes its
                        // recorded height without re-minting, so a second
                        // reorg orphaning the new height halts. Only a
                        // fully valid deposit refreshes; anything else is
                        // ignored exactly as an unminted invalid tx is.
                        let tx = self.rpc.omni_get_transaction(&txid)?;
                        let tx_confs0 = if tip >= height { confs } else { tx.confirmations };
                        if tx.valid
                            && tx.reference_address == self.peg_address
                            && tx.property_id != BTC_ASSET_ID
                            && self.allowed_assets.contains(&tx.property_id)
                            && tx.amount_atomic != 0
                            && tx_confs0 >= self.min_confirmations
                            && self.pegin_intents.contains_key(&tx.sending_address)
                        {
                            // Record this height's active hash even when
                            // the height is unchanged: rollback removed
                            // the stored hash, so a same-height
                            // re-confirmation must re-establish it here.
                            self.block_hashes.insert(height, bhash.clone());
                            self.minted_heights.insert(txid.clone(), height);
                            self.save_state()?;
                        }
                        continue;
                    }
                    let tx = self.rpc.omni_get_transaction(&txid)?;
                    if !tx.valid
                        || tx.reference_address != self.peg_address
                        || tx.property_id == BTC_ASSET_ID
                        || !self.allowed_assets.contains(&tx.property_id)
                        || tx.amount_atomic == 0
                    {
                        continue;
                    }
                    let tx_confs = if tip >= height {
                        confs
                    } else {
                        tx.confirmations
                    };
                    if tx_confs < self.min_confirmations {
                        continue;
                    }
                    let Some(dest) = self.pegin_intents.get(&tx.sending_address) else {
                        continue;
                    };
                    let (c, p, env) = build_hybrid_pegin_note(
                        dest,
                        tx.property_id,
                        tx.amount_atomic,
                        format!("l1-pegin:{}", &tx.txid[..tx.txid.len().min(16)]).as_bytes(),
                    )?;
                    let body = format!(
                        r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
                        hex::encode(&c),
                        hex::encode(&p),
                        hex::encode(&env)
                    );
                    let _ = http_request_via(
                        &self.pool_addr,
                        self.rpc.socks5_proxy.as_deref(),
                        "POST",
                        "/v2/pegin",
                        Some(&self.pool_admin_token_hex),
                        Some(&body),
                    )?;
                    // B-1: record this block's hash before persisting the
                    // mint, so the mint and its backing hash land in the
                    // same save; a later error/crash in this block cannot
                    // leave a minted deposit whose reorg is undetectable.
                    self.block_hashes.insert(height, bhash.clone());
                    self.record_minted_deposit(txid, height);
                    // Persist immediately after each mint so a crash mid-block can never double-mint.
                    self.save_state()?;
                    minted += 1;
                }
            }

            if scan_btc && confs >= self.min_confirmations {
                let block_json = self.rpc.get_block_verbose_tx(&bhash)?;
                let deposits = parse_native_btc_deposits(&block_json, &btc_deposit_addrs, height)?;
                for dep in deposits {
                    let mint_key = format!("btc:{}:{}", dep.txid, dep.vout);
                    if self.written_off_minted_txids.contains(&mint_key) {
                        continue;
                    }
                    if self.minted_txids.contains(&mint_key) {
                        // B-2: refresh the recorded height when an
                        // already-minted deposit is re-sighted on the
                        // active chain at a new height, without
                        // re-minting (see the Omni branch above). The
                        // deposit was parsed from this active block and
                        // pays a registered deposit address, so the
                        // sighting itself is the valid confirmation.
                        // Same-height re-confirmation after a rollback
                        // must also re-record the hash rollback removed,
                        // so there is no height-change precondition here.
                        if self.btc_deposit_intents.contains_key(&dep.deposit_address) {
                            self.block_hashes.insert(height, bhash.clone());
                            self.minted_heights.insert(mint_key.clone(), height);
                            self.save_state()?;
                        }
                        continue;
                    }
                    let Some(dest) = self.btc_deposit_intents.get(&dep.deposit_address) else {
                        continue;
                    };
                    let (c, p, env) = build_hybrid_pegin_note(
                        dest,
                        BTC_ASSET_ID,
                        dep.amount_sat,
                        format!(
                            "btc-pegin:{}:{}",
                            &dep.txid[..dep.txid.len().min(16)],
                            dep.vout
                        )
                        .as_bytes(),
                    )?;
                    let body = format!(
                        r#"{{"commitment":"{}","note_pk":"{}","envelope_hex":"{}"}}"#,
                        hex::encode(&c),
                        hex::encode(&p),
                        hex::encode(&env)
                    );
                    let _ = http_request_via(
                        &self.pool_addr,
                        self.rpc.socks5_proxy.as_deref(),
                        "POST",
                        "/v2/pegin",
                        Some(&self.pool_admin_token_hex),
                        Some(&body),
                    )?;
                    // B-1: same hash-before-mint persistence as Omni.
                    self.block_hashes.insert(height, bhash.clone());
                    self.record_minted_deposit(mint_key, height);
                    // Persist immediately after each mint so a crash mid-block can never double-mint.
                    self.save_state()?;
                    minted += 1;
                }
            }

            self.block_hashes.insert(height, bhash);
            self.prune_old_block_hashes(height);
            self.last_scanned_height = Some(height);
            self.save_state()?;
        }

        Ok((minted, reorg_detected))
    }

    /// Queue a verified peg-out exit for batched L1 dispatch (persisted if `state_path` is
    /// set). FAIL-CLOSED: rejected with `Err` if the exit address is not a fully valid
    /// bech32/bech32m or base58check L1 address (see `validate_exit_address`), or if
    /// `amount_atomic == 0`, or if a BTC peg-out is below Bitcoin Core dust (`546` sats).
    pub fn queue_pegout(&mut self, exit: PendingPegout) -> Result<(), String> {
        const BTC_DUST_LIMIT_SATS: u64 = 546;
        // PR #398 finding 2 (PR #410): validate the destination at queue time,
        // so a malformed address is never persisted as a pending exit and the
        // rejection is logged.
        if let Err(e) = validate_exit_address(&exit.exit_address) {
            eprintln!("l1_bridge: peg-out rejected at queue time: {e}");
            return Err(e);
        }
        if exit.amount_atomic == 0 {
            return Err("peg-out amount_atomic must be > 0".to_string());
        }
        self.validate_pegout_destination(exit.asset_id, &exit.exit_address, exit.amount_atomic)?;
        if exit.asset_id == BTC_ASSET_ID && exit.amount_atomic < BTC_DUST_LIMIT_SATS {
            return Err(format!(
                "BTC peg-out amount {} sats is below L1 dust threshold ({} sats)",
                exit.amount_atomic, BTC_DUST_LIMIT_SATS
            ));
        }
        let mut exit = exit;
        if exit.pegout_uid.is_empty() {
            exit.pegout_uid = new_pegout_uid();
        }
        self.pending_pegouts.push(exit);
        self.save_state()?;
        Ok(())
    }

    fn validate_pegout_destination(
        &self,
        asset_id: u32,
        exit_address: &str,
        amount_atomic: u64,
    ) -> Result<(), String> {
        const MAX_BTC_SATS: u64 = 21_000_000 * 100_000_000;
        if asset_id == BTC_ASSET_ID && amount_atomic > MAX_BTC_SATS {
            return Err("BTC peg-out amount exceeds the Bitcoin supply".to_string());
        }
        if asset_id != BTC_ASSET_ID && amount_atomic > i64::MAX as u64 {
            return Err("Omni peg-out amount exceeds the protocol integer range".to_string());
        }
        if exit_address == "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P"
            || exit_address == "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"
        {
            return Err("peg-out destination cannot be the Exodus address".to_string());
        }
        if addresses_equivalent(exit_address, &self.peg_address) {
            return Err("peg-out destination cannot be the peg address".to_string());
        }
        if let Some(vault) = &self.btc_threshold_vault {
            if let Ok(parsed_exit) = Address::parse(exit_address) {
                if parsed_exit.script_pubkey() == vault.script_pubkey() {
                    return Err("peg-out destination cannot be the BTC vault address".to_string());
                }
            }
        }
        let parsed = Address::parse(exit_address)
            .map_err(|e| format!("invalid exit address {exit_address:?}: {e}"))?;
        if !networks_compatible(self.network, parsed.network) {
            return Err(format!(
                "exit address {exit_address:?} is not on the bridge network"
            ));
        }
        if asset_id != BTC_ASSET_ID && self.network == Network::Mainnet {
            match parsed.kind {
                AddressKind::P2pkh(_) | AddressKind::P2sh(_) => {}
                _ => {
                    return Err(
                        "mainnet Omni peg-out requires a P2PKH or P2SH destination".to_string(),
                    )
                }
            }
        }
        Ok(())
    }

    /// Queue a peg-out exit at `current_epoch`, applying `self.pegout_delay_epochs`.
    /// FAIL-CLOSED: rejected with `Err` on an invalid exit address or zero/dust amount
    /// (see `queue_pegout`).
    pub fn queue_pegout_at_epoch(
        &mut self,
        asset_id: u32,
        amount_atomic: u64,
        exit_address: impl Into<String>,
        current_epoch: u32,
    ) -> Result<(), String> {
        self.queue_pegout(PendingPegout {
            asset_id,
            amount_atomic,
            exit_address: exit_address.into(),
            release_after_epoch: current_epoch.saturating_add(self.pegout_delay_epochs),
            canonical_split_done: false,
            pegout_uid: String::new(),
        })
    }

    /// Dispatch all mature (`release_after_epoch <= current_epoch`), non-frozen peg-outs on L1
    /// via `sendtoaddress` (for `BTC_ASSET_ID = 0`) or `omni_send` (for Mastercoin properties),
    /// applying optional canonical denomination splitting and Fisher-Yates shuffling to
    /// decorrelate L1 broadcast order and amounts from L2 epochs.
    /// Returns true if `addr` matches any entry in `self.frozen_exit_addresses` by exact
    /// string, canonical `Address::encode()`, or identical `script_pubkey` (prevents
    /// uppercase Bech32 `BC1Q...`/`TB1Q...` freeze-list bypasses).
    pub fn is_exit_address_frozen(&self, addr: &str) -> bool {
        let trimmed = addr.trim();
        if self.frozen_exit_addresses.contains(trimmed) {
            return true;
        }
        let Ok(parsed) = Address::parse(trimmed) else {
            return false;
        };
        let canonical = parsed.encode();
        if self.frozen_exit_addresses.contains(&canonical) {
            return true;
        }
        let target_spk = parsed.script_pubkey();
        self.frozen_exit_addresses.iter().any(|frozen| {
            Address::parse(frozen.trim())
                .map(|f| f.script_pubkey() == target_spk)
                .unwrap_or(false)
        })
    }

    pub fn flush_pegouts_for_epoch(
        &mut self,
        current_epoch: u32,
    ) -> Result<(Vec<String>, Vec<PendingPegout>), String> {
        if self.payouts_halted() {
            return Err(self.halt_error());
        }
        const BTC_DUST_LIMIT_SATS: u64 = 546;
        self.reconcile_in_flight_pegout()?;
        if self.in_flight_pegout.is_some() {
            // A live unconfirmed Omni payout is still pending. Do not start another.
            return Ok((Vec::new(), Vec::new()));
        }
        let queued = std::mem::take(&mut self.pending_pegouts);
        let mut mature = Vec::new();
        let mut blocked = Vec::new();
        let mut deferred_threshold_btc: usize = 0;

        for exit in queued {
            if exit.release_after_epoch > current_epoch {
                self.pending_pegouts.push(exit);
            } else if self.is_exit_address_frozen(&exit.exit_address) {
                blocked.push(exit);
            } else if exit.asset_id == BTC_ASSET_ID && self.require_threshold_for_btc_pegouts {
                // Keep threshold-gated BTC peg-outs queued for `broadcast_btc_threshold_pegout`
                // without head-of-line blocking mature Omni/MSC peg-outs.
                deferred_threshold_btc += 1;
                self.pending_pegouts.push(exit);
            } else if exit.canonical_split_done {
                // PRIV-H5: already-split chunks are never re-split.
                mature.push(exit);
            } else if self.canonical_split_enabled {
                let mut chunks = split_canonical_denominations(exit.amount_atomic, 6);
                // Fold any sub-dust remainder into the preceding chunk for native BTC
                // peg-outs so Bitcoin Core never rejects a dust chunk and HoL-blocks the queue.
                if exit.asset_id == BTC_ASSET_ID
                    && chunks.len() >= 2
                    && *chunks.last().unwrap_or(&0) < BTC_DUST_LIMIT_SATS
                {
                    if let Some(dust_rem) = chunks.pop() {
                        if let Some(last) = chunks.last_mut() {
                            *last = last.saturating_add(dust_rem);
                        }
                    }
                }
                if chunks.len() <= 1 {
                    let amount = chunks.first().copied().unwrap_or(exit.amount_atomic);
                    mature.push(PendingPegout {
                        asset_id: exit.asset_id,
                        amount_atomic: amount,
                        exit_address: exit.exit_address.clone(),
                        release_after_epoch: exit.release_after_epoch,
                        canonical_split_done: true,
                        pegout_uid: new_pegout_uid(),
                    });
                } else {
                    // Spread chunks over successive epochs: release only the first chunk
                    // now and durably retain the rest for later epochs.
                    for (i, chunk) in chunks.into_iter().enumerate() {
                        let piece = PendingPegout {
                            asset_id: exit.asset_id,
                            amount_atomic: chunk,
                            exit_address: exit.exit_address.clone(),
                            release_after_epoch: if i == 0 {
                                exit.release_after_epoch
                            } else {
                                current_epoch.saturating_add(i as u32)
                            },
                            canonical_split_done: true,
                            pegout_uid: new_pegout_uid(),
                        };
                        if i == 0 {
                            mature.push(piece);
                        } else {
                            self.pending_pegouts.push(piece);
                        }
                    }
                }
            } else {
                mature.push(exit);
            }
        }

        // PRIV-H5: even if later epochs were skipped, release at most one mature chunk
        // per (asset, exit address) in a single flush so split pieces stay decorrelated.
        if self.canonical_split_enabled && mature.len() > 1 {
            let mut seen = BTreeSet::new();
            let mut kept = Vec::new();
            for exit in mature {
                let key = (exit.asset_id, exit.exit_address.clone());
                if seen.insert(key) {
                    kept.push(exit);
                } else {
                    self.pending_pegouts.push(exit);
                }
            }
            mature = kept;
        }

        if mature.is_empty() && deferred_threshold_btc > 0 {
            self.pending_pegouts.extend(blocked);
            let _ = self.save_state();
            return Err("BTC peg-outs require threshold multisig signing (single-wallet sendtoaddress disabled); use broadcast_btc_threshold_pegout".to_string());
        }

        // Fisher-Yates shuffle mature peg-outs using the OS CSPRNG
        // (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix).
        if mature.len() > 1 {
            let mut rbuf = [0u8; 8];
            for i in (1..mature.len()).rev() {
                crate::secp256k1::fill_os_random(&mut rbuf);
                let j = (u64::from_le_bytes(rbuf) as usize) % (i + 1);
                mature.swap(i, j);
            }
        }

        let pegout_pacer = ResponsePacer::new(
            self.timing_origin,
            self.timing.pegout_pace_ms,
            self.timing.tick_ms,
        );
        let mut sent = Vec::with_capacity(mature.len());
        let mut queue: std::collections::VecDeque<PendingPegout> = mature.into();
        let deferred_base_len = self.pending_pegouts.len();
        while let Some(exit) = queue.front().cloned() {
            // Crash-safe per-item persistence (EXIT-H4): persist ALL deferred, blocked,
            // and remaining unsent peg-outs BEFORE broadcasting ONLY this single `exit`.
            // A SIGKILL mid-broadcast can neither double-pay `exit` nor lose any unsent
            // peg-outs queued behind it (nor drop `blocked` frozen exits).
            //
            // Persistence is transactional: `exit` stays in `queue` until `save_state`
            // succeeds. A transient save failure restores both the in-memory queue and
            // `pending_pegouts` and never broadcasts an unrecorded peg-out.
            let pending_before = self.pending_pegouts.clone();
            self.pending_pegouts.truncate(deferred_base_len);
            self.pending_pegouts.extend(blocked.iter().cloned());
            self.pending_pegouts.extend(queue.iter().skip(1).cloned());
            // N4: persist the in-flight item *before* the RPC so a crash between
            // this save and the broadcast cannot lose it, and a later timeout
            // cannot re-queue a payment the node already accepted.
            // Bind a unique signed transaction before any broadcast. A crash
            // after this point can only rebroadcast the same txid.
            let prepared = self
                .validate_pegout_destination(exit.asset_id, &exit.exit_address, exit.amount_atomic)
                .and_then(|_| {
                    if exit.asset_id == BTC_ASSET_ID {
                        self.rpc
                            .prepare_signed_btc_wallet_pegout(&exit.exit_address, exit.amount_atomic)
                    } else {
                        self.require_omni_peg_balance(exit.asset_id, exit.amount_atomic)
                            .and_then(|_| {
                                self.rpc.prepare_signed_omni_pegout(
                                    &self.peg_address,
                                    &exit.exit_address,
                                    exit.asset_id,
                                    exit.amount_atomic,
                                )
                            })
                    }
                });
            let (txid, raw_tx_hex) = match prepared {
                Ok(prepared) => prepared,
                Err(e) => {
                    self.in_flight_pegout = None;
                    self.pending_pegouts = pending_before;
                    self.pending_pegouts.truncate(deferred_base_len);
                    self.pending_pegouts.extend(blocked.iter().cloned());
                    self.pending_pegouts.extend(queue.iter().cloned());
                    let _ = self.save_state();
                    return Err(e);
                }
            };
            self.in_flight_pegout = Some(InFlightPegout {
                pegout: exit.clone(),
                txid: txid.clone(),
                raw_tx_hex: raw_tx_hex.clone(),
            });
            if let Err(e) = self.save_state() {
                self.in_flight_pegout = None;
                self.pending_pegouts = pending_before;
                self.pending_pegouts.truncate(deferred_base_len);
                self.pending_pegouts.extend(blocked.iter().cloned());
                self.pending_pegouts.extend(queue.iter().cloned());
                return Err(e);
            }
            queue.pop_front();

            let broadcast_start = Instant::now();
            match self.broadcast_persisted_raw_tx(&txid, &raw_tx_hex) {
                Ok(()) => {
                    match self.classify_in_flight_payout() {
                        Ok(PayoutProof::Settled) => {
                            self.in_flight_pegout = None;
                            self.save_state()?;
                            sent.push(txid);
                            pegout_pacer.wait_from(broadcast_start);
                        }
                        Ok(PayoutProof::Pending) => {
                            // Keep the journal. Unsent exits stay queued for a later flush.
                            self.pending_pegouts.truncate(deferred_base_len);
                            self.pending_pegouts.extend(blocked.iter().cloned());
                            self.pending_pegouts.extend(queue.into_iter());
                            self.save_state()?;
                            return Ok((sent, blocked));
                        }
                        Err(e) => {
                            self.pending_pegouts.truncate(deferred_base_len);
                            self.pending_pegouts.extend(blocked);
                            self.pending_pegouts.extend(queue.into_iter());
                            let _ = self.save_state();
                            return Err(e);
                        }
                    }
                }
                Err(e) => {
                    // Keep the in-flight record. Re-queue only the unsent items
                    // behind it and the blocked frozen exits. The next flush
                    // rebroadcasts the same signed transaction or halts.
                    self.pending_pegouts.truncate(deferred_base_len);
                    self.pending_pegouts.extend(blocked);
                    self.pending_pegouts.extend(queue.into_iter());
                    let _ = self.save_state();
                    return Err(e);
                }
            }
        }
        // Final state after all mature peg-outs succeeded: keep deferred
        // (future-epoch / threshold-gated) items and frozen `blocked` exits.
        // `blocked` is also returned to the caller. A save_state() failure here
        // must not drop frozen exits from memory or the next disk write.
        self.pending_pegouts.truncate(deferred_base_len);
        self.pending_pegouts.extend(blocked.iter().cloned());
        self.save_state()?;
        Ok((sent, blocked))
    }

    /// Reconcile a persisted in-flight flush peg-out by its bound txid (N4).
    /// If the wallet already knows that txid, the payout is settled. Otherwise
    /// rebroadcast the same signed transaction. If neither proof is available,
    /// halt for operator review and leave the journal in place.
    fn reconcile_in_flight_pegout(&mut self) -> Result<(), String> {
        let Some(flight) = self.in_flight_pegout.clone() else {
            return Ok(());
        };
        match self.rpc.wallet_payout_is_live(&flight.txid) {
            Ok(true) => return self.finish_reconcile_proof(),
            Ok(false) => {}
            Err(e) => {
                return Err(format!(
                    "in-flight peg-out txid {} outcome is unproven; operator review required: {e}",
                    flight.txid
                ));
            }
        }
        match self.broadcast_persisted_raw_tx(&flight.txid, &flight.raw_tx_hex) {
            Ok(()) => self.finish_reconcile_proof(),
            Err(e) => Err(format!(
                "in-flight peg-out txid {} outcome is unproven; operator review required: {e}",
                flight.txid
            )),
        }
    }

    fn finish_reconcile_proof(&mut self) -> Result<(), String> {
        match self.classify_in_flight_payout()? {
            PayoutProof::Settled => {
                self.in_flight_pegout = None;
                self.save_state()?;
                Ok(())
            }
            PayoutProof::Pending => Ok(()),
        }
    }

    fn require_omni_peg_balance(&self, property_id: u32, amount_atomic: u64) -> Result<(), String> {
        let available = self
            .rpc
            .omni_available_balance(&self.peg_address, property_id)?;
        let needed = amount_atomic;
        if available < needed {
            return Err(format!(
                "peg address {} has Omni balance {available} below required {needed} for property {property_id}",
                self.peg_address
            ));
        }
        Ok(())
    }

    /// Classify the journaled payout. Does not clear the journal.
    fn classify_in_flight_payout(&self) -> Result<PayoutProof, String> {
        let flight = self
            .in_flight_pegout
            .as_ref()
            .ok_or_else(|| "no in-flight peg-out to prove".to_string())?;
        match self.rpc.wallet_payout_is_live(&flight.txid) {
            Ok(true) => {}
            Ok(false) => {
                return Err(format!(
                    "in-flight peg-out txid {} is not known to the wallet; operator review required",
                    flight.txid
                ));
            }
            Err(e) => {
                return Err(format!(
                    "in-flight peg-out txid {} outcome is unproven; operator review required: {e}",
                    flight.txid
                ));
            }
        }
        if flight.pegout.asset_id == BTC_ASSET_ID {
            return Ok(PayoutProof::Settled);
        }
        self.rpc
            .classify_omni_payout(
                &flight.txid,
                &self.peg_address,
                &flight.pegout.exit_address,
                flight.pegout.asset_id,
                flight.pegout.amount_atomic,
            )
            .map_err(|e| format!("operator review required: {e}"))
    }

    fn broadcast_persisted_raw_tx(&self, txid: &str, raw_tx_hex: &str) -> Result<(), String> {
        match self.rpc.send_raw_transaction(raw_tx_hex) {
            Ok(rpc_txid) if rpc_txid == txid => Ok(()),
            Ok(rpc_txid) => Err(format!(
                "sendrawtransaction returned unexpected txid '{rpc_txid}' (expected '{txid}')"
            )),
            Err(e) if rpc_error_means_already_broadcast(&e) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Remove one settled threshold BTC peg-out from `pending_pegouts` (matching by
    /// canonical address / `script_pubkey` and exact `amount_atomic`) and persist state.
    pub fn settle_pending_btc_pegout(
        &mut self,
        exit_address: &str,
        amount_atomic: u64,
    ) -> Result<bool, String> {
        let target_spk = Address::parse(exit_address.trim())
            .map_err(|e| format!("invalid exit_address '{exit_address}': {e}"))?
            .script_pubkey();
        let pos = self.pending_pegouts.iter().position(|p| {
            p.asset_id == BTC_ASSET_ID
                && p.amount_atomic == amount_atomic
                && Address::parse(p.exit_address.trim())
                    .map(|a| a.script_pubkey() == target_spk)
                    .unwrap_or(false)
        });
        if let Some(idx) = pos {
            self.pending_pegouts.remove(idx);
            self.save_state()?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Convenience wrapper flushing all peg-outs immediately (`current_epoch = u32::MAX`).
    ///
    /// When `canonical_split_enabled` is set, this still releases at most one chunk per
    /// exit and durably retains the remaining already-split chunks. Callers drain those
    /// chunks with later flushes; they are never re-split and value is conserved.
    pub fn flush_pegouts(&mut self) -> Result<(Vec<String>, Vec<PendingPegout>), String> {
        self.flush_pegouts_for_epoch(u32::MAX)
    }

    /// Finalize and broadcast a threshold-signed (`m-of-n`, `m >= 2`) native BTC (`BTC_ASSET_ID = 0`)
    /// peg-out via `sendrawtransaction`. Enforces `frozen_exit_addresses` (canonical + scriptPubKey
    /// equivalence), vault validity, and full BIP-143 ECDSA verification across all `m` distinct
    /// vault operators before touching the RPC transport.
    ///
    /// EXIT-M6: the signed transaction and settlement intent are persisted *before* broadcast.
    /// A restart, ambiguous RPC error, or repeat call reuses that same transaction. Persistence
    /// failure fails closed and never broadcasts.
    pub fn broadcast_btc_threshold_pegout(
        &mut self,
        proposal: &BtcThresholdPegoutProposal,
        operator_bundles: &[BtcPegoutOperatorBundle],
    ) -> Result<FinalizedBtcPegout, String> {
        if self.payouts_halted() {
            return Err(self.halt_error());
        }
        let vault = self
            .btc_threshold_vault
            .as_ref()
            .ok_or_else(|| "btc_threshold_vault is not configured on L1BridgeWatcher".to_string())?
            .clone();
        vault.validate()?;
        if self.is_exit_address_frozen(&proposal.exit_address) {
            return Err(format!(
                "exit address '{}' is frozen; refusing threshold BTC peg-out",
                proposal.exit_address
            ));
        }
        self.validate_pegout_destination(
            BTC_ASSET_ID,
            &proposal.exit_address,
            proposal.amount_sat,
        )?;

        if self.state_path.is_none() {
            return Err(
                "threshold BTC peg-out requires a durable state file before broadcast".to_string(),
            );
        }

        let pegout_id_hex = hex::encode(&proposal.pegout_id);
        if let Some(idx) = self.find_reusable_threshold_settlement(proposal, &pegout_id_hex) {
            return self.reconcile_threshold_pegout_settlement(idx);
        }

        let finalized = finalize_btc_pegout_tx(&vault, proposal, operator_bundles)?;
        let pegout_uid = self.claim_threshold_pegout_uid(&proposal.exit_address, proposal.amount_sat);
        let settlement = ThresholdPegoutSettlement {
            pegout_id_hex,
            exit_address: proposal.exit_address.clone(),
            amount_sat: proposal.amount_sat,
            txid: finalized.txid.clone(),
            raw_tx_hex: finalized.raw_tx_hex.clone(),
            vsize: finalized.vsize,
            signers_hex: finalized.signers.iter().map(|pk| hex::encode(pk)).collect(),
            broadcast: false,
            pegout_uid,
            pending_dequeued: false,
        };
        self.threshold_pegout_settlements.push(settlement);
        if let Err(e) = self.save_state() {
            self.threshold_pegout_settlements.pop();
            return Err(e);
        }
        let idx = self.threshold_pegout_settlements.len() - 1;
        self.reconcile_threshold_pegout_settlement(idx)
    }

    fn claim_threshold_pegout_uid(&self, exit_address: &str, amount_sat: u64) -> String {
        let claimed: BTreeSet<&str> = self
            .threshold_pegout_settlements
            .iter()
            .map(|s| s.pegout_uid.as_str())
            .filter(|uid| !uid.is_empty())
            .collect();
        self.pending_pegouts
            .iter()
            .find(|p| {
                p.asset_id == BTC_ASSET_ID
                    && p.amount_atomic == amount_sat
                    && addresses_equivalent(&p.exit_address, exit_address)
                    && !p.pegout_uid.is_empty()
                    && !claimed.contains(p.pegout_uid.as_str())
            })
            .map(|p| p.pegout_uid.clone())
            .unwrap_or_default()
    }

    fn find_reusable_threshold_settlement(
        &self,
        proposal: &BtcThresholdPegoutProposal,
        pegout_id_hex: &str,
    ) -> Option<usize> {
        if let Some(idx) = self
            .threshold_pegout_settlements
            .iter()
            .position(|s| s.pegout_id_hex == pegout_id_hex)
        {
            return Some(idx);
        }
        // A rebuilt proposal may reuse only an unbroadcast settlement whose claimed
        // exit is still queued, and only when that address and amount identify one exit.
        let matches: Vec<usize> = self
            .threshold_pegout_settlements
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                !s.broadcast
                    && s.amount_sat == proposal.amount_sat
                    && addresses_equivalent(&s.exit_address, &proposal.exit_address)
                    && (s.pegout_uid.is_empty()
                        || self
                            .pending_pegouts
                            .iter()
                            .any(|p| p.pegout_uid == s.pegout_uid))
            })
            .map(|(idx, _)| idx)
            .collect();
        if matches.len() == 1 {
            let pending_same = self
                .pending_pegouts
                .iter()
                .filter(|p| {
                    p.asset_id == BTC_ASSET_ID
                        && p.amount_atomic == proposal.amount_sat
                        && addresses_equivalent(&p.exit_address, &proposal.exit_address)
                })
                .count();
            if pending_same <= 1 {
                return Some(matches[0]);
            }
        }
        None
    }

    fn reconcile_threshold_pegout_settlement(
        &mut self,
        idx: usize,
    ) -> Result<FinalizedBtcPegout, String> {
        let recorded = self
            .threshold_pegout_settlements
            .get(idx)
            .cloned()
            .ok_or_else(|| "threshold peg-out settlement index out of range".to_string())?;
        if self.is_exit_address_frozen(&recorded.exit_address) && !recorded.broadcast {
            return Err(format!(
                "exit address '{}' is frozen; refusing threshold BTC peg-out",
                recorded.exit_address
            ));
        }
        if !recorded.broadcast {
            self.validate_pegout_destination(
                BTC_ASSET_ID,
                &recorded.exit_address,
                recorded.amount_sat,
            )?;
        }
        let finalized = recorded.to_finalized()?;
        if recorded.broadcast && recorded.pending_dequeued {
            // A previous post-broadcast save may have failed after memory was updated.
            // Persist again before reporting success so disk cannot stay stale.
            self.save_state()?;
            return Ok(finalized);
        }

        match self.rpc.send_raw_transaction(&recorded.raw_tx_hex) {
            Ok(rpc_txid) => {
                if rpc_txid != recorded.txid {
                    return Err(format!(
                        "sendrawtransaction returned unexpected txid '{}' (expected '{}')",
                        rpc_txid, recorded.txid
                    ));
                }
            }
            Err(e) if rpc_error_means_already_broadcast(&e) => {}
            Err(e) => return Err(e),
        }

        let pending_before = self.pending_pegouts.clone();
        let settlements_before = self.threshold_pegout_settlements.clone();
        self.threshold_pegout_settlements[idx].broadcast = true;
        if !recorded.pegout_uid.is_empty() {
            self.pending_pegouts
                .retain(|p| p.pegout_uid != recorded.pegout_uid);
            self.threshold_pegout_settlements[idx].pending_dequeued = true;
        } else if self.settle_pending_btc_pegout_in_memory(&recorded.exit_address, recorded.amount_sat)
        {
            self.threshold_pegout_settlements[idx].pending_dequeued = true;
        } else {
            self.threshold_pegout_settlements[idx].pending_dequeued = true;
        }
        if let Err(e) = self.save_state() {
            self.pending_pegouts = pending_before;
            self.threshold_pegout_settlements = settlements_before;
            return Err(e);
        }
        Ok(finalized)
    }

    fn settle_pending_btc_pegout_in_memory(&mut self, exit_address: &str, amount_atomic: u64) -> bool {
        let Ok(target) = Address::parse(exit_address.trim()) else {
            return false;
        };
        let target_spk = target.script_pubkey();
        let Some(pos) = self.pending_pegouts.iter().position(|p| {
            p.asset_id == BTC_ASSET_ID
                && p.amount_atomic == amount_atomic
                && Address::parse(p.exit_address.trim())
                    .map(|a| a.script_pubkey() == target_spk)
                    .unwrap_or(false)
        }) else {
            return false;
        };
        self.pending_pegouts.remove(pos);
        true
    }
}

/// Mainnet stays exact. Testnet, signet, and regtest share legacy version bytes,
/// and regtest bech32 uses `bcrt`, so those three are one non-mainnet family.
fn reject_threshold_exit_destination(
    exit_address: &str,
    exit_spk: &[u8],
    vault: &BtcMultisigVaultConfig,
) -> Result<(), String> {
    if exit_address == "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P"
        || exit_address == "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"
    {
        return Err("threshold BTC peg-out cannot pay the Exodus address".to_string());
    }
    if exit_spk == vault.script_pubkey() {
        return Err("threshold BTC peg-out cannot pay the vault address".to_string());
    }
    Ok(())
}

fn networks_compatible(bridge: Network, destination: Network) -> bool {
    match (bridge, destination) {
        (Network::Mainnet, Network::Mainnet) => true,
        (Network::Mainnet, _) | (_, Network::Mainnet) => false,
        _ => true,
    }
}

fn addresses_equivalent(a: &str, b: &str) -> bool {
    if a.trim() == b.trim() {
        return true;
    }
    match (Address::parse(a.trim()), Address::parse(b.trim())) {
        (Ok(left), Ok(right)) => left.script_pubkey() == right.script_pubkey(),
        _ => false,
    }
}

fn rpc_error_means_already_broadcast(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("already in block chain")
        || lower.contains("txn-already-in-mempool")
        || lower.contains("already in mempool")
        || lower.contains("transaction already in block chain")
        || lower.contains("already known")
}

fn escape_json_str(s: &str) -> String {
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

#[allow(clippy::type_complexity)]
fn parse_and_verify_bridge_state(
    raw: &str,
) -> Result<
    (
        Option<u64>,
        BTreeMap<u64, String>,
        BTreeSet<String>,
        BTreeMap<String, u64>,
        BTreeSet<String>,
        Vec<PendingPegout>,
        Vec<ThresholdPegoutSettlement>,
        Option<InFlightPegout>,
        BTreeSet<String>,
    ),
    String,
> {
    let mut cur = JsonScan::new(raw);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("bridge state file must be a JSON object".to_string());
    }
    let mut integrity_hex: Option<String> = None;
    let mut state_slice: Option<&str> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in bridge state envelope".to_string());
        }
        cur.skip_ws();
        match key.as_str() {
            "integrity_sha256" if cur.peek() == Some(b'"') => {
                integrity_hex = Some(cur.parse_string()?);
            }
            "state" if cur.peek() == Some(b'{') => {
                state_slice = Some(cur.capture_value(0)?);
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in bridge state envelope".to_string());
    }
    cur.skip_ws();
    if cur.pos != raw.len() {
        return Err("trailing garbage in bridge state file".to_string());
    }

    let Some(expected_hex) = integrity_hex else {
        return Err("bridge state file missing integrity_sha256".to_string());
    };
    let Some(payload) = state_slice else {
        return Err("bridge state file missing state object".to_string());
    };
    let expected_bytes = hex::decode(&expected_hex)
        .map_err(|_| "bridge state integrity_sha256 is not valid hex".to_string())?;
    if expected_bytes.len() != 32 {
        return Err("bridge state integrity_sha256 must be 32 bytes".to_string());
    }
    let actual = sha256(payload.as_bytes());
    if !ct_eq_bytes(&expected_bytes, &actual) {
        return Err(
            "bridge state integrity_sha256 mismatch (file corrupted or tampered; refusing to start)"
                .to_string(),
        );
    }

    let mut scur = JsonScan::new(payload);
    scur.skip_ws();
    if !scur.consume(b'{') {
        return Err("bridge state payload must be a JSON object".to_string());
    }
    let mut schema = String::new();
    let mut last_scanned_height: Option<u64> = None;
    let mut block_hashes = BTreeMap::new();
    let mut minted_txids = BTreeSet::new();
    // Absent in state files written before minted-height tracking; default
    // empty here and backfilled fail-closed in `load_state_from_path`.
    let mut minted_heights: BTreeMap<String, u64> = BTreeMap::new();
    let mut reversed_minted_txids = BTreeSet::new();
    let mut written_off_minted_txids: BTreeSet<String> = BTreeSet::new();
    let mut pending_pegouts = Vec::new();
    let mut threshold_pegout_settlements = Vec::new();
    let mut in_flight_pegout: Option<InFlightPegout> = None;
    loop {
        scur.skip_ws();
        if scur.consume(b'}') {
            break;
        }
        let key = scur.parse_string()?;
        scur.skip_ws();
        if !scur.consume(b':') {
            return Err("expected ':' in bridge state payload".to_string());
        }
        scur.skip_ws();
        match key.as_str() {
            "schema" if scur.peek() == Some(b'"') => {
                schema = scur.parse_string()?;
            }
            "last_scanned_height" => {
                let v = scur.capture_value(0)?.trim();
                if v == "null" {
                    last_scanned_height = None;
                } else {
                    last_scanned_height =
                        Some(v.parse::<u64>().map_err(|_| {
                            "invalid last_scanned_height in bridge state".to_string()
                        })?);
                }
            }
            "block_hashes" if scur.peek() == Some(b'{') => {
                let obj = scur.capture_value(0)?;
                let mut hcur = JsonScan::new(obj);
                hcur.skip_ws();
                hcur.consume(b'{');
                loop {
                    hcur.skip_ws();
                    if hcur.consume(b'}') {
                        break;
                    }
                    let hk = hcur.parse_string()?;
                    let h: u64 = hk
                        .parse()
                        .map_err(|_| "invalid block height key in bridge state".to_string())?;
                    hcur.skip_ws();
                    if !hcur.consume(b':') {
                        return Err("expected ':' in block_hashes".to_string());
                    }
                    hcur.skip_ws();
                    let hv = hcur.parse_string()?;
                    block_hashes.insert(h, hv);
                    hcur.skip_ws();
                    if hcur.consume(b',') {
                        continue;
                    }
                    if hcur.consume(b'}') {
                        break;
                    }
                    return Err("expected ',' or '}' in block_hashes".to_string());
                }
            }
            "minted_txids" if scur.peek() == Some(b'[') => {
                let arr = scur.capture_value(0)?;
                let mut mcur = JsonScan::new(arr);
                mcur.skip_ws();
                mcur.consume(b'[');
                loop {
                    mcur.skip_ws();
                    if mcur.consume(b']') {
                        break;
                    }
                    let id = mcur.parse_string()?;
                    minted_txids.insert(id);
                    mcur.skip_ws();
                    if mcur.consume(b',') {
                        continue;
                    }
                    if mcur.consume(b']') {
                        break;
                    }
                    return Err("expected ',' or ']' in minted_txids".to_string());
                }
            }
            "minted_heights" if scur.peek() == Some(b'{') => {
                let obj = scur.capture_value(0)?;
                let mut hcur = JsonScan::new(obj);
                hcur.skip_ws();
                hcur.consume(b'{');
                loop {
                    hcur.skip_ws();
                    if hcur.consume(b'}') {
                        break;
                    }
                    let hk = hcur.parse_string()?;
                    hcur.skip_ws();
                    if !hcur.consume(b':') {
                        return Err("expected ':' in minted_heights".to_string());
                    }
                    hcur.skip_ws();
                    let hv: u64 = hcur
                        .capture_value(0)?
                        .trim()
                        .parse()
                        .map_err(|_| "invalid minted height in bridge state".to_string())?;
                    minted_heights.insert(hk, hv);
                    hcur.skip_ws();
                    if hcur.consume(b',') {
                        continue;
                    }
                    if hcur.consume(b'}') {
                        break;
                    }
                    return Err("expected ',' or '}' in minted_heights".to_string());
                }
            }
            "reversed_minted_txids" if scur.peek() == Some(b'[') => {
                let arr = scur.capture_value(0)?;
                let mut mcur = JsonScan::new(arr);
                mcur.skip_ws();
                mcur.consume(b'[');
                loop {
                    mcur.skip_ws();
                    if mcur.consume(b']') {
                        break;
                    }
                    let id = mcur.parse_string()?;
                    reversed_minted_txids.insert(id);
                    mcur.skip_ws();
                    if mcur.consume(b',') {
                        continue;
                    }
                    if mcur.consume(b']') {
                        break;
                    }
                    return Err("expected ',' or ']' in reversed_minted_txids".to_string());
                }
            }
            "written_off_minted_txids" if scur.peek() == Some(b'[') => {
                let arr = scur.capture_value(0)?;
                let mut mcur = JsonScan::new(arr);
                mcur.skip_ws();
                mcur.consume(b'[');
                loop {
                    mcur.skip_ws();
                    if mcur.consume(b']') {
                        break;
                    }
                    let id = mcur.parse_string()?;
                    written_off_minted_txids.insert(id);
                    mcur.skip_ws();
                    if mcur.consume(b',') {
                        continue;
                    }
                    if mcur.consume(b']') {
                        break;
                    }
                    return Err("expected ',' or ']' in written_off_minted_txids".to_string());
                }
            }
            "pending_pegouts" if scur.peek() == Some(b'[') => {
                let arr = scur.capture_value(0)?;
                let mut pcur = JsonScan::new(arr);
                pcur.skip_ws();
                pcur.consume(b'[');
                loop {
                    pcur.skip_ws();
                    if pcur.consume(b']') {
                        break;
                    }
                    let item = pcur.capture_value(0)?;
                    pending_pegouts.push(parse_pending_pegout(item)?);
                    pcur.skip_ws();
                    if pcur.consume(b',') {
                        continue;
                    }
                    if pcur.consume(b']') {
                        break;
                    }
                    return Err("expected ',' or ']' in pending_pegouts".to_string());
                }
            }
            "threshold_pegout_settlements" if scur.peek() == Some(b'[') => {
                let arr = scur.capture_value(0)?;
                let mut scur_set = JsonScan::new(arr);
                scur_set.skip_ws();
                scur_set.consume(b'[');
                loop {
                    scur_set.skip_ws();
                    if scur_set.consume(b']') {
                        break;
                    }
                    let item = scur_set.capture_value(0)?;
                    threshold_pegout_settlements.push(parse_threshold_pegout_settlement(item)?);
                    scur_set.skip_ws();
                    if scur_set.consume(b',') {
                        continue;
                    }
                    if scur_set.consume(b']') {
                        break;
                    }
                    return Err("expected ',' or ']' in threshold_pegout_settlements".to_string());
                }
            }
            "in_flight_pegout" => {
                let v = scur.capture_value(0)?;
                if v.trim() == "null" {
                    in_flight_pegout = None;
                } else {
                    in_flight_pegout = Some(parse_in_flight_pegout(v)?);
                }
            }
            _ => {
                scur.skip_value(0)?;
            }
        }
        scur.skip_ws();
        if scur.consume(b',') {
            continue;
        }
        if scur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in bridge state payload".to_string());
    }

    if schema != BRIDGE_STATE_SCHEMA {
        return Err(format!("unsupported bridge state schema '{schema}'"));
    }
    Ok((
        last_scanned_height,
        block_hashes,
        minted_txids,
        minted_heights,
        reversed_minted_txids,
        pending_pegouts,
        threshold_pegout_settlements,
        in_flight_pegout,
        written_off_minted_txids,
    ))
}

fn parse_in_flight_pegout(item_json: &str) -> Result<InFlightPegout, String> {
    let pegout = parse_pending_pegout(item_json)?;
    let mut cur = JsonScan::new(item_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("in_flight_pegout must be an object".to_string());
    }
    let mut txid: Option<String> = None;
    let mut raw_tx_hex: Option<String> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let k = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in in_flight_pegout".to_string());
        }
        cur.skip_ws();
        if k == "txid" {
            if cur.peek() != Some(b'"') {
                return Err("in_flight_pegout txid must be bound before load".to_string());
            }
            let id = cur.parse_string()?;
            if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("in_flight_pegout txid must be 32-byte hex".to_string());
            }
            txid = Some(id);
        } else if k == "raw_tx_hex" {
            if cur.peek() != Some(b'"') {
                return Err("invalid raw_tx_hex in in_flight_pegout".to_string());
            }
            raw_tx_hex = Some(cur.parse_string()?);
        } else {
            cur.skip_value(0)?;
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in in_flight_pegout".to_string());
    }
    let txid = txid.ok_or_else(|| "missing txid in in_flight_pegout".to_string())?;
    let raw_tx_hex =
        raw_tx_hex.ok_or_else(|| "missing raw_tx_hex in in_flight_pegout".to_string())?;
    Ok(InFlightPegout {
        pegout,
        txid,
        raw_tx_hex,
    })
}

fn new_pegout_uid() -> String {
    let mut bytes = [0u8; 16];
    crate::secp256k1::fill_os_random(&mut bytes);
    hex::encode(&bytes)
}

fn validate_loaded_pegout_journal(
    pending: &[PendingPegout],
    in_flight: Option<&InFlightPegout>,
) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for pegout in pending {
        if pegout.pegout_uid.is_empty() {
            return Err("pending peg-out is missing pegout_uid".to_string());
        }
        if !seen.insert(pegout.pegout_uid.clone()) {
            return Err(format!(
                "duplicate pegout_uid {} in pending_pegouts",
                pegout.pegout_uid
            ));
        }
    }
    let Some(flight) = in_flight else {
        return Ok(());
    };
    if flight.pegout.pegout_uid.is_empty() {
        return Err("in-flight peg-out is missing pegout_uid".to_string());
    }
    if seen.contains(&flight.pegout.pegout_uid) {
        return Err(format!(
            "pegout_uid {} is present in both pending_pegouts and in_flight_pegout",
            flight.pegout.pegout_uid
        ));
    }
    let computed = txid_from_raw_hex(&flight.raw_tx_hex)?;
    if computed != flight.txid {
        return Err(format!(
            "in-flight peg-out txid {} does not match signed raw transaction {computed}",
            flight.txid
        ));
    }
    Ok(())
}

fn extract_json_result_array(resp: &str) -> Option<Vec<&str>> {
    let key = "\"result\"";
    let idx = resp.find(key)?;
    let rest = &resp[idx + key.len()..];
    let start = rest.find('[')?;
    let mut cur = JsonScan::new(&rest[start..]);
    cur.skip_ws();
    if !cur.consume(b'[') {
        return None;
    }
    let mut out = Vec::new();
    loop {
        cur.skip_ws();
        if cur.consume(b']') {
            break;
        }
        let item = cur.capture_value(0).ok()?;
        out.push(item);
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b']') {
            break;
        }
        return None;
    }
    Some(out)
}

fn extract_json_number_token(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\"");
    let idx = json.find(&pat)?;
    let rest = json[idx + pat.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let end = rest
        .find(|c: char| c == ',' || c == '}' || c.is_whitespace())
        .unwrap_or(rest.len());
    Some(rest[..end].to_string())
}

fn parse_threshold_pegout_settlement(item_json: &str) -> Result<ThresholdPegoutSettlement, String> {
    let mut cur = JsonScan::new(item_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("threshold_pegout_settlement entry must be an object".to_string());
    }
    let mut pegout_id_hex: Option<String> = None;
    let mut exit_address: Option<String> = None;
    let mut amount_sat: Option<u64> = None;
    let mut txid: Option<String> = None;
    let mut raw_tx_hex: Option<String> = None;
    let mut vsize: Option<usize> = None;
    let mut signers_hex: Option<Vec<String>> = None;
    let mut broadcast: Option<bool> = None;
    let mut pegout_uid = String::new();
    let mut pending_dequeued: Option<bool> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let k = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in threshold_pegout_settlement".to_string());
        }
        cur.skip_ws();
        match k.as_str() {
            "pegout_id" if cur.peek() == Some(b'"') => {
                pegout_id_hex = Some(cur.parse_string()?);
            }
            "exit_address" if cur.peek() == Some(b'"') => {
                exit_address = Some(cur.parse_string()?);
            }
            "amount_sat" => {
                amount_sat = Some(cur.capture_value(0)?.trim().parse::<u64>().map_err(|_| {
                    "invalid amount_sat in threshold_pegout_settlement".to_string()
                })?);
            }
            "txid" if cur.peek() == Some(b'"') => {
                txid = Some(cur.parse_string()?);
            }
            "raw_tx_hex" if cur.peek() == Some(b'"') => {
                raw_tx_hex = Some(cur.parse_string()?);
            }
            "vsize" => {
                vsize = Some(
                    cur.capture_value(0)?
                        .trim()
                        .parse::<usize>()
                        .map_err(|_| "invalid vsize in threshold_pegout_settlement".to_string())?,
                );
            }
            "signers" if cur.peek() == Some(b'[') => {
                let arr = cur.capture_value(0)?;
                let mut scur = JsonScan::new(arr);
                scur.skip_ws();
                scur.consume(b'[');
                let mut out = Vec::new();
                loop {
                    scur.skip_ws();
                    if scur.consume(b']') {
                        break;
                    }
                    out.push(scur.parse_string()?);
                    scur.skip_ws();
                    if scur.consume(b',') {
                        continue;
                    }
                    if scur.consume(b']') {
                        break;
                    }
                    return Err("expected ',' or ']' in threshold settlement signers".to_string());
                }
                signers_hex = Some(out);
            }
            "pegout_uid" if cur.peek() == Some(b'"') => {
                pegout_uid = cur.parse_string()?;
            }
            "pending_dequeued" => {
                let v = cur.capture_value(0)?.trim().to_string();
                pending_dequeued = Some(match v.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return Err(
                            "invalid pending_dequeued flag in threshold_pegout_settlement"
                                .to_string(),
                        )
                    }
                });
            }
            "broadcast" => {
                let v = cur.capture_value(0)?.trim().to_string();
                broadcast = Some(match v.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => {
                        return Err(
                            "invalid broadcast flag in threshold_pegout_settlement".to_string()
                        )
                    }
                });
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in threshold_pegout_settlement".to_string());
    }
    let pegout_id_hex = pegout_id_hex
        .ok_or_else(|| "missing pegout_id in threshold_pegout_settlement".to_string())?;
    if pegout_id_hex.len() != 64 || !pegout_id_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("threshold settlement pegout_id must be 32-byte hex".to_string());
    }
    let txid = txid.ok_or_else(|| "missing txid in threshold_pegout_settlement".to_string())?;
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("threshold settlement txid must be 32-byte hex".to_string());
    }
    let raw_tx_hex = raw_tx_hex
        .ok_or_else(|| "missing raw_tx_hex in threshold_pegout_settlement".to_string())?;
    if raw_tx_hex.is_empty()
        || raw_tx_hex.len() > 800_000
        || raw_tx_hex.len() % 2 != 0
        || !raw_tx_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("threshold settlement raw_tx_hex is invalid".to_string());
    }
    Ok(ThresholdPegoutSettlement {
        pegout_id_hex,
        exit_address: exit_address
            .ok_or_else(|| "missing exit_address in threshold_pegout_settlement".to_string())?,
        amount_sat: amount_sat
            .ok_or_else(|| "missing amount_sat in threshold_pegout_settlement".to_string())?,
        txid,
        raw_tx_hex,
        vsize: vsize.ok_or_else(|| "missing vsize in threshold_pegout_settlement".to_string())?,
        signers_hex: signers_hex
            .ok_or_else(|| "missing signers in threshold_pegout_settlement".to_string())?,
        broadcast: broadcast
            .ok_or_else(|| "missing broadcast in threshold_pegout_settlement".to_string())?,
        pegout_uid,
        pending_dequeued: pending_dequeued.unwrap_or(broadcast.unwrap_or(false)),
    })
}

fn parse_pending_pegout(item_json: &str) -> Result<PendingPegout, String> {
    let mut cur = JsonScan::new(item_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("pending_pegout entry must be an object".to_string());
    }
    let mut asset_id: Option<u32> = None;
    let mut amount_atomic: Option<u64> = None;
    let mut exit_address: Option<String> = None;
    let mut release_after_epoch: Option<u32> = None;
    let mut canonical_split_done = false;
    let mut pegout_uid = String::new();
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let k = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in pending_pegout".to_string());
        }
        cur.skip_ws();
        match k.as_str() {
            "asset_id" => {
                asset_id = Some(
                    cur.capture_value(0)?
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| "invalid asset_id in pending_pegout".to_string())?,
                );
            }
            "amount_atomic" => {
                amount_atomic = Some(
                    cur.capture_value(0)?
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| "invalid amount_atomic in pending_pegout".to_string())?,
                );
            }
            "exit_address" if cur.peek() == Some(b'"') => {
                exit_address = Some(cur.parse_string()?);
            }
            "release_after_epoch" => {
                release_after_epoch =
                    Some(cur.capture_value(0)?.trim().parse::<u32>().map_err(|_| {
                        "invalid release_after_epoch in pending_pegout".to_string()
                    })?);
            }
            "canonical_split_done" => {
                let v = cur.capture_value(0)?.trim().to_string();
                canonical_split_done = match v.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err("invalid canonical_split_done in pending_pegout".to_string()),
                };
            }
            "pegout_uid" if cur.peek() == Some(b'"') => {
                pegout_uid = cur.parse_string()?;
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in pending_pegout".to_string());
    }
    Ok(PendingPegout {
        asset_id: asset_id.ok_or_else(|| "missing asset_id in pending_pegout".to_string())?,
        amount_atomic: amount_atomic
            .ok_or_else(|| "missing amount_atomic in pending_pegout".to_string())?,
        exit_address: exit_address
            .ok_or_else(|| "missing exit_address in pending_pegout".to_string())?,
        release_after_epoch: release_after_epoch.unwrap_or(0),
        canonical_split_done,
        pegout_uid,
    })
}

/// Exact decimal/scientific BTC amount string parser -> satoshis (`10^-8` BTC).
/// Zero floating-point arithmetic; rejects negatives, NaN, overflow, > 21M BTC, and sub-satoshi fractions.
pub fn parse_btc_decimal_to_sats(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return None;
    }
    let (mantissa, exp10): (&str, i32) = match s.find(['e', 'E']) {
        Some(idx) => {
            let e_str = &s[idx + 1..];
            let e_val: i32 = e_str.parse().ok()?;
            if !(-18..=18).contains(&e_val) {
                return None;
            }
            (&s[..idx], e_val)
        }
        None => (s, 0),
    };
    let (whole_s, frac_s) = match mantissa.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                return None;
            }
            (w, f)
        }
        None => (mantissa, ""),
    };
    if whole_s.is_empty() && frac_s.is_empty() {
        return None;
    }
    if !whole_s.bytes().all(|b| b.is_ascii_digit()) || !frac_s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Strip leading zeros from digits, track decimal point shift: value = digits * 10^(exp10 - frac_s.len())
    let mut digits = String::with_capacity(whole_s.len() + frac_s.len());
    digits.push_str(whole_s);
    digits.push_str(frac_s);
    // Target is satoshis = value * 10^8 => shift = 8 + exp10 - frac_s.len()
    let shift: i32 = 8i32.checked_add(exp10)?.checked_sub(frac_s.len() as i32)?;
    let trimmed = digits.trim_start_matches('0');
    if trimmed.is_empty() {
        return Some(0);
    }
    if shift >= 0 {
        let mut val: u128 = trimmed.parse().ok()?;
        for _ in 0..shift {
            val = val.checked_mul(10)?;
            if val > MAX_BTC_SATS as u128 {
                return None;
            }
        }
        let sat = u64::try_from(val).ok()?;
        if sat > MAX_BTC_SATS {
            return None;
        }
        Some(sat)
    } else {
        let drop = (-shift) as usize;
        if drop > trimmed.len() {
            // Non-zero sub-satoshi remainder (cannot represent fractional satoshis safely)
            return None;
        }
        let (hi, lo) = trimmed.split_at(trimmed.len() - drop);
        if lo.bytes().any(|b| b != b'0') {
            return None;
        }
        if hi.is_empty() {
            return Some(0);
        }
        let sat: u64 = hi.parse().ok()?;
        if sat > MAX_BTC_SATS {
            return None;
        }
        Some(sat)
    }
}

/// Parse native Bitcoin / Signet sBTC deposit outputs matching `deposit_addresses` from a
/// Bitcoin Core `getblock <hash> 2` JSON response.
/// - Skips coinbase transactions (unmatured block subsidy).
/// - Uses a depth-bounded pure-Rust JSON scanner (no external crates, safe against nested keys).
pub fn parse_native_btc_deposits(
    block_json: &str,
    deposit_addresses: &BTreeSet<String>,
    height: u64,
) -> Result<Vec<NativeBtcDeposit>, String> {
    if deposit_addresses.is_empty() {
        return Ok(Vec::new());
    }
    let mut cur = JsonScan::new(block_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("getblock JSON must be an object".to_string());
    }
    let mut tx_array_slice: Option<&str> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in getblock JSON".to_string());
        }
        cur.skip_ws();
        if key == "result" && cur.peek() == Some(b'{') {
            let res_slice = cur.capture_value(0)?;
            tx_array_slice = extract_tx_array_from_block_obj(res_slice)?;
        } else if key == "tx" && cur.peek() == Some(b'[') {
            tx_array_slice = Some(cur.capture_value(0)?);
        } else {
            cur.skip_value(0)?;
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in getblock JSON".to_string());
    }

    let Some(tx_arr) = tx_array_slice else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    let mut tcur = JsonScan::new(tx_arr);
    tcur.skip_ws();
    if !tcur.consume(b'[') {
        return Err("tx field must be a JSON array".to_string());
    }
    loop {
        tcur.skip_ws();
        if tcur.consume(b']') {
            break;
        }
        let tx_slice = tcur.capture_value(0)?;
        parse_single_tx_deposits(tx_slice, deposit_addresses, height, &mut out)?;
        tcur.skip_ws();
        if tcur.consume(b',') {
            continue;
        }
        if tcur.consume(b']') {
            break;
        }
        return Err("expected ',' or ']' in block tx array".to_string());
    }
    Ok(out)
}

fn bridge_mint_txid(key: &str) -> Result<&str, String> {
    let txid = if let Some(rest) = key.strip_prefix("btc:") {
        match rest.rsplit_once(':') {
            Some((txid, vout)) if vout.parse::<u32>().is_ok() => txid,
            _ => return Err(format!("invalid Bitcoin mint key {key}")),
        }
    } else {
        key
    };
    if txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("invalid mint transaction id in {key}"));
    }
    Ok(txid)
}

fn bridge_object_fields(obj: &str) -> Result<BTreeMap<String, &str>, String> {
    let mut cur = JsonScan::new(obj);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("expected JSON object during bridge reconciliation".to_string());
    }
    let mut out = BTreeMap::new();
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let k = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' during bridge reconciliation".to_string());
        }
        cur.skip_ws();
        let v = cur.capture_value(0)?;
        if out.insert(k, v).is_some() {
            return Err("duplicate JSON field during bridge reconciliation".to_string());
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("malformed JSON object during bridge reconciliation".to_string());
    }
    Ok(out)
}

fn bridge_json_string(v: &str) -> Result<String, String> {
    let mut cur = JsonScan::new(v.trim());
    let out = cur.parse_string()?;
    cur.skip_ws();
    if cur.peek().is_some() {
        return Err("expected JSON string during bridge reconciliation".to_string());
    }
    Ok(out)
}

fn bridge_block_txids(body: &str, expected_hash: &str) -> Result<BTreeSet<String>, String> {
    let top = bridge_object_fields(body)?;
    let block = match top.get("result") {
        Some(v) => bridge_object_fields(v)?,
        None => top,
    };
    let hash = bridge_json_string(
        block
            .get("hash")
            .ok_or_else(|| "getblock response has no hash".to_string())?,
    )?;
    if hash != expected_hash {
        return Err("getblock response hash does not match the active chain".to_string());
    }
    let tx = block
        .get("tx")
        .ok_or_else(|| "getblock response has no transactions".to_string())?;
    let mut cur = JsonScan::new(tx);
    cur.skip_ws();
    if !cur.consume(b'[') {
        return Err("getblock tx field is not an array".to_string());
    }
    let mut ids = BTreeSet::new();
    loop {
        cur.skip_ws();
        if cur.consume(b']') {
            break;
        }
        let item = cur.capture_value(0)?.trim();
        if item.starts_with('"') {
            ids.insert(bridge_json_string(item)?);
        } else {
            let fields = bridge_object_fields(item)?;
            if let Some(v) = fields.get("txid") {
                ids.insert(bridge_json_string(v)?);
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b']') {
            break;
        }
        return Err("malformed getblock transaction list".to_string());
    }
    Ok(ids)
}

fn extract_tx_array_from_block_obj(obj_json: &str) -> Result<Option<&str>, String> {
    let mut cur = JsonScan::new(obj_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Err("block result must be a JSON object".to_string());
    }
    let mut found = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in block result".to_string());
        }
        cur.skip_ws();
        if key == "tx" && cur.peek() == Some(b'[') {
            found = Some(cur.capture_value(0)?);
        } else {
            cur.skip_value(0)?;
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in block result".to_string());
    }
    Ok(found)
}

fn parse_single_tx_deposits(
    tx_json: &str,
    deposit_addresses: &BTreeSet<String>,
    height: u64,
    out: &mut Vec<NativeBtcDeposit>,
) -> Result<(), String> {
    let mut cur = JsonScan::new(tx_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Ok(());
    }
    let mut txid = String::new();
    let mut is_coinbase = false;
    let mut vout_slice: Option<&str> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in tx object".to_string());
        }
        cur.skip_ws();
        match key.as_str() {
            "txid" if cur.peek() == Some(b'"') => {
                txid = cur.parse_string()?;
            }
            "vin" if cur.peek() == Some(b'[') => {
                let vin_raw = cur.capture_value(0)?;
                if vin_contains_coinbase(vin_raw)? {
                    is_coinbase = true;
                }
            }
            "vout" if cur.peek() == Some(b'[') => {
                vout_slice = Some(cur.capture_value(0)?);
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in tx object".to_string());
    }

    if is_coinbase || txid.len() != 64 || !txid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(());
    }
    let Some(vouts_raw) = vout_slice else {
        return Ok(());
    };
    let mut vcur = JsonScan::new(vouts_raw);
    vcur.skip_ws();
    if !vcur.consume(b'[') {
        return Err("vout must be an array".to_string());
    }
    loop {
        vcur.skip_ws();
        if vcur.consume(b']') {
            break;
        }
        let vout_obj = vcur.capture_value(0)?;
        if let Some((n, amount_sat, addr)) = parse_single_vout(vout_obj)? {
            if amount_sat > 0 && deposit_addresses.contains(&addr) {
                out.push(NativeBtcDeposit {
                    txid: txid.clone(),
                    vout: n,
                    deposit_address: addr,
                    amount_sat,
                    block_height: height,
                });
            }
        }
        vcur.skip_ws();
        if vcur.consume(b',') {
            continue;
        }
        if vcur.consume(b']') {
            break;
        }
        return Err("expected ',' or ']' in vout array".to_string());
    }
    Ok(())
}

fn vin_contains_coinbase(vin_json: &str) -> Result<bool, String> {
    let mut cur = JsonScan::new(vin_json);
    cur.skip_ws();
    if !cur.consume(b'[') {
        return Ok(false);
    }
    loop {
        cur.skip_ws();
        if cur.consume(b']') {
            break;
        }
        if cur.peek() == Some(b'{') {
            let item = cur.capture_value(0)?;
            let mut icur = JsonScan::new(item);
            icur.skip_ws();
            icur.consume(b'{');
            loop {
                icur.skip_ws();
                if icur.consume(b'}') {
                    break;
                }
                let k = icur.parse_string()?;
                icur.skip_ws();
                if !icur.consume(b':') {
                    return Err("expected ':' in vin object".to_string());
                }
                icur.skip_ws();
                icur.skip_value(0)?;
                if k == "coinbase" {
                    return Ok(true);
                }
                icur.skip_ws();
                if icur.consume(b',') {
                    continue;
                }
                if icur.consume(b'}') {
                    break;
                }
                return Err("expected ',' or '}' in vin object".to_string());
            }
        } else {
            cur.skip_value(0)?;
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b']') {
            break;
        }
        return Err("expected ',' or ']' in vin array".to_string());
    }
    Ok(false)
}

fn parse_single_vout(vout_json: &str) -> Result<Option<(u32, u64, String)>, String> {
    let mut cur = JsonScan::new(vout_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Ok(None);
    }
    let mut n: Option<u32> = None;
    let mut amount_sat: Option<u64> = None;
    let mut addr: Option<String> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in vout object".to_string());
        }
        cur.skip_ws();
        match key.as_str() {
            "n" => {
                let raw = cur.capture_value(0)?;
                n = raw.trim().parse::<u32>().ok();
            }
            "value" => {
                let raw = cur.capture_value(0)?;
                let trimmed = raw.trim().trim_matches('"');
                amount_sat = parse_btc_decimal_to_sats(trimmed);
            }
            "scriptPubKey" if cur.peek() == Some(b'{') => {
                let spk = cur.capture_value(0)?;
                addr = extract_spk_address(spk)?;
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in vout object".to_string());
    }
    match (n, amount_sat, addr) {
        (Some(idx), Some(sats), Some(a)) => Ok(Some((idx, sats, a))),
        _ => Ok(None),
    }
}

fn extract_spk_address(spk_json: &str) -> Result<Option<String>, String> {
    let mut cur = JsonScan::new(spk_json);
    cur.skip_ws();
    if !cur.consume(b'{') {
        return Ok(None);
    }
    let mut addr: Option<String> = None;
    loop {
        cur.skip_ws();
        if cur.consume(b'}') {
            break;
        }
        let key = cur.parse_string()?;
        cur.skip_ws();
        if !cur.consume(b':') {
            return Err("expected ':' in scriptPubKey".to_string());
        }
        cur.skip_ws();
        match key.as_str() {
            "address" if cur.peek() == Some(b'"') => {
                addr = Some(cur.parse_string()?);
            }
            "addresses" if cur.peek() == Some(b'[') => {
                let arr = cur.capture_value(0)?;
                if addr.is_none() {
                    let mut acur = JsonScan::new(arr);
                    acur.skip_ws();
                    acur.consume(b'[');
                    acur.skip_ws();
                    if acur.peek() == Some(b'"') {
                        let first = acur.parse_string()?;
                        acur.skip_ws();
                        if acur.consume(b']') {
                            addr = Some(first);
                        }
                    }
                }
            }
            _ => {
                cur.skip_value(0)?;
            }
        }
        cur.skip_ws();
        if cur.consume(b',') {
            continue;
        }
        if cur.consume(b'}') {
            break;
        }
        return Err("expected ',' or '}' in scriptPubKey".to_string());
    }
    Ok(addr)
}

const MAX_JSON_SCAN_DEPTH: usize = 32;

struct JsonScan<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonScan<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn consume(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if !self.consume(b'"') {
            return Err("expected JSON string".to_string());
        }
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated JSON escape".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\u escape".to_string());
                            }
                            let hex_str = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid \\u escape".to_string())?;
                            let cp = u16::from_str_radix(hex_str, 16)
                                .map_err(|_| "invalid hex in \\u escape".to_string())?;
                            self.pos += 4;
                            if let Some(ch) = char::from_u32(cp as u32) {
                                out.push(ch);
                            }
                        }
                        _ => return Err("invalid JSON escape sequence".to_string()),
                    }
                }
                c if c < 0x20 => return Err("control character in JSON string".to_string()),
                _ => {
                    let start = self.pos - 1;
                    while self.pos < self.bytes.len() {
                        let nb = self.bytes[self.pos];
                        if nb == b'"' || nb == b'\\' || nb < 0x20 {
                            break;
                        }
                        self.pos += 1;
                    }
                    let s = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| "invalid utf8 in JSON string".to_string())?;
                    out.push_str(s);
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn capture_value(&mut self, depth: usize) -> Result<&'a str, String> {
        self.skip_ws();
        let start = self.pos;
        self.skip_value(depth)?;
        Ok(&self.src[start..self.pos])
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), String> {
        if depth > MAX_JSON_SCAN_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.consume(b'}') {
                        return Ok(());
                    }
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    if !self.consume(b':') {
                        return Err("expected ':' in JSON object".to_string());
                    }
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    if self.consume(b',') {
                        continue;
                    }
                    if self.consume(b'}') {
                        return Ok(());
                    }
                    return Err("expected ',' or '}' in JSON object".to_string());
                }
            }
            Some(b'[') => {
                self.pos += 1;
                loop {
                    self.skip_ws();
                    if self.consume(b']') {
                        return Ok(());
                    }
                    self.skip_value(depth + 1)?;
                    self.skip_ws();
                    if self.consume(b',') {
                        continue;
                    }
                    if self.consume(b']') {
                        return Ok(());
                    }
                    return Err("expected ',' or ']' in JSON array".to_string());
                }
            }
            Some(b't') if self.bytes[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'f') if self.bytes[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(())
            }
            Some(b'n') if self.bytes[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'-' | b'0'..=b'9') => {
                while let Some(&b) = self.bytes.get(self.pos) {
                    if b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.' | b'e' | b'E') {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(())
            }
            _ => Err("unexpected token in JSON".to_string()),
        }
    }
}

/// Reorg-safe Rust `MSC1` L1 Checkpoint Anchor Verifier (mirrors `P4-F9` in pure Rust).
///
/// Two ingest paths. [`Self::ingest_quorum_checkpoint`] is the
/// authenticated path: the checkpoint's operator signatures are
/// verified first and an unsigned or invalidly signed checkpoint
/// is refused without touching recorded state, so an attacker
/// cannot poison an epoch slot or trigger equivocation handling
/// with a forged payload. [`Self::ingest_opreturn_payload`] only
/// observes raw confirmed L1 bytes, which carry no signatures;
/// the pool tag is publicly derivable, so anything it records is
/// unauthenticated L1 observation and must not be treated as a
/// quorum checkpoint (P41) — callers that accept or compare
/// checkpoints must use the authenticated path.
#[derive(Default)]
pub struct RustL1AnchorVerifier {
    /// `(pool_tag, epoch) -> (block_height, state_root)`
    pub anchored: BTreeMap<(Option<[u8; 8]>, u32), (u64, [u8; 32])>,
}

impl RustL1AnchorVerifier {
    fn record(
        &mut self,
        block_height: u64,
        tag: Option<[u8; 8]>,
        epoch: u32,
        root: [u8; 32],
    ) -> Result<(), String> {
        if let Some((_prev_h, prev_root)) = self.anchored.get(&(tag, epoch)) {
            if *prev_root != root {
                return Err(format!("L1 equivocation detected at epoch {epoch}"));
            }
        }
        self.anchored.insert((tag, epoch), (block_height, root));
        Ok(())
    }

    /// Observe a raw confirmed L1 `MSC1` payload. Unauthenticated:
    /// see the struct docs.
    pub fn ingest_opreturn_payload(
        &mut self,
        block_height: u64,
        payload: &[u8],
    ) -> Result<(), String> {
        let (tag, epoch, root) = decode_checkpoint_opreturn(payload)?;
        self.record(block_height, tag, epoch, root)
    }

    /// Record a quorum checkpoint only after its operator
    /// signatures verify (`operator::QuorumCheckpoint::verify_quorum`).
    /// An unsigned, below-quorum, or invalidly signed checkpoint is
    /// refused and records nothing; a valid checkpoint conflicting
    /// with a recorded root for the same pool and epoch is reported
    /// as equivocation.
    pub fn ingest_quorum_checkpoint(
        &mut self,
        block_height: u64,
        checkpoint: &crate::operator::QuorumCheckpoint,
        operator_pubkeys: &BTreeMap<String, [u8; 33]>,
        quorum: usize,
    ) -> Result<(), String> {
        if !checkpoint.verify_quorum(operator_pubkeys, quorum) {
            return Err(
                "checkpoint not authenticated: quorum signature verification failed".to_string(),
            );
        }
        let tag = crate::wal::checkpoint_pool_tag(&checkpoint.pool_id);
        self.record(
            block_height,
            Some(tag),
            checkpoint.epoch,
            checkpoint.state_root,
        )
    }

    pub fn rollback_above(&mut self, height: u64) -> usize {
        let before = self.anchored.len();
        self.anchored.retain(|_, (h, _)| *h <= height);
        before - self.anchored.len()
    }
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

fn extract_json_string_array(json: &str, key: &str) -> Vec<String> {
    let needle = format!(r#""{key}""#);
    let Some(idx) = json.find(&needle) else {
        return Vec::new();
    };
    let rest = &json[idx + needle.len()..];
    let Some(lb) = rest.find('[') else {
        return Vec::new();
    };
    let after = &rest[lb + 1..];
    let Some(rb) = after.find(']') else {
        return Vec::new();
    };
    after[..rb]
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn extract_decimal_8_atomic(json: &str, key: &str) -> Option<u64> {
    let s = extract_json_str(json, key)?;
    let (whole_s, frac_s) = match s.split_once('.') {
        Some((w, f)) => (w, f),
        None => (s.as_str(), ""),
    };
    let whole: u64 = if whole_s.is_empty() {
        0
    } else {
        whole_s.parse().ok()?
    };
    let mut frac_pad = String::with_capacity(8);
    for ch in frac_s.chars().take(8) {
        frac_pad.push(ch);
    }
    while frac_pad.len() < 8 {
        frac_pad.push('0');
    }
    let frac: u64 = frac_pad.parse().ok()?;
    whole.checked_mul(100_000_000)?.checked_add(frac)
}

// ===========================================================================
// BIP-67 m-of-n (m >= 2) P2WSH Threshold Signing for Native BTC Peg-Outs
// ===========================================================================

/// Minimum non-dust Bitcoin peg-out / change output (satoshis).
pub const MIN_BTC_PEGOUT_DUST_SAT: u64 = 546;
/// Sanity cap on a single threshold BTC peg-out miner fee (0.01 BTC) so a bug
/// or tampered proposal can never burn vault reserves to miners.
pub const MAX_BTC_PEGOUT_FEE_SAT: u64 = 1_000_000;
/// Maximum UTXO inputs per threshold BTC peg-out transaction.
pub const MAX_BTC_PEGOUT_INPUTS: usize = 64;

/// Canonical BIP-67 `m-of-n` (`2 <= m <= n <= 15`) P2WSH multisig vault
/// holding native Bitcoin (`BTC_ASSET_ID = 0`) L2 reserves on L1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcMultisigVaultConfig {
    pub threshold: u8,
    /// Lexicographically sorted (BIP-67), deduplicated 33-byte compressed SEC1 pubkeys.
    pub pubkeys: Vec<[u8; 33]>,
    pub network: Network,
}

impl BtcMultisigVaultConfig {
    /// Construct and validate a BIP-67 `m-of-n` (`2 <= m <= n <= 15`) P2WSH vault.
    /// Fails closed on `threshold < 2`, `n > 15`, invalid SEC1 prefixes, or duplicate keys.
    pub fn new(
        threshold: u8,
        mut pubkeys: Vec<[u8; 33]>,
        network: Network,
    ) -> Result<Self, String> {
        pubkeys.sort();
        let cfg = Self {
            threshold,
            pubkeys,
            network,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Re-validate vault invariants (`2 <= threshold <= n <= 15`, strict ascending BIP-67
    /// lexicographical order with no duplicates, valid compressed secp256k1 pubkeys).
    /// Guards against direct struct construction or mutation bypassing `new()`.
    pub fn validate(&self) -> Result<(), String> {
        if self.threshold < 2 {
            return Err(
                "BTC threshold vault requires threshold >= 2 (single-key custody refused)".into(),
            );
        }
        if self.pubkeys.len() < self.threshold as usize || self.pubkeys.len() > 15 {
            return Err(format!(
                "BTC threshold vault requires {}..=15 operator pubkeys (got {})",
                self.threshold,
                self.pubkeys.len()
            ));
        }
        for (i, pk) in self.pubkeys.iter().enumerate() {
            validate_compressed_pubkey(pk)
                .map_err(|e| format!("invalid compressed secp256k1 pubkey at index {i}: {e}"))?;
        }
        if self.pubkeys.windows(2).any(|w| w[0] >= w[1]) {
            return Err(
                "BTC threshold vault pubkeys must be strictly ascending (BIP-67 sorted, unique)"
                    .into(),
            );
        }
        Ok(())
    }

    /// Standard BIP-67 witness script: `OP_m <pk_1> ... <pk_n> OP_n OP_CHECKMULTISIG`.
    pub fn witness_script(&self) -> Vec<u8> {
        let n = self.pubkeys.len() as u8;
        let mut script = Vec::with_capacity(3 + self.pubkeys.len() * 34);
        script.push(0x50 + self.threshold); // OP_2 .. OP_15
        for pk in &self.pubkeys {
            script.push(33);
            script.extend_from_slice(pk);
        }
        script.push(0x50 + n); // OP_2 .. OP_15
        script.push(0xae); // OP_CHECKMULTISIG
        script
    }

    /// Witness program (`SHA-256(witness_script)`).
    pub fn witness_program(&self) -> [u8; 32] {
        sha256(&self.witness_script())
    }

    /// Canonical SegWit v0 P2WSH `scriptPubKey` (`OP_0 <32-byte sha256(witness_script)>`).
    pub fn script_pubkey(&self) -> Vec<u8> {
        Address {
            network: self.network,
            kind: AddressKind::P2wsh(self.witness_program()),
        }
        .script_pubkey()
    }

    /// Canonical Bech32 P2WSH deposit address (`bc1q...` / `tb1q...` / `bcrt1q...`).
    pub fn deposit_address(&self) -> String {
        Address {
            network: self.network,
            kind: AddressKind::P2wsh(self.witness_program()),
        }
        .encode()
    }
}

/// One confirmed L1 UTXO locked to `BtcMultisigVaultConfig::script_pubkey()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcVaultUtxo {
    pub outpoint: OutPoint,
    pub amount_sat: u64,
}

/// Unsigned threshold BTC peg-out proposal shared with operators for independent verification & signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcThresholdPegoutProposal {
    pub epoch: u32,
    pub exit_address: String,
    pub amount_sat: u64,
    pub fee_sat: u64,
    pub inputs: Vec<BtcVaultUtxo>,
    pub unsigned_tx: Transaction,
    pub pegout_id: [u8; 32],
}

/// One operator's ECDSA DER + `SIGHASH_ALL` signature bundle covering every input of a proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtcPegoutOperatorBundle {
    pub pubkey: [u8; 33],
    pub input_sigs: Vec<Vec<u8>>,
}

/// Finalized, threshold-signed SegWit P2WSH BTC peg-out ready for `sendrawtransaction`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedBtcPegout {
    pub txid: String,
    pub raw_tx_hex: String,
    pub vsize: usize,
    pub signers: Vec<[u8; 33]>,
}

fn compute_btc_pegout_id(
    unsigned_tx: &Transaction,
    epoch: u32,
    exit_spk: &[u8],
    amount_sat: u64,
) -> [u8; 32] {
    let mut id_pre = Vec::with_capacity(17 + 32 + 4 + exit_spk.len() + 8);
    id_pre.extend_from_slice(b"MSC_BTC_PEGOUT_V1");
    id_pre.extend_from_slice(&unsigned_tx.txid_bytes());
    id_pre.extend_from_slice(&epoch.to_be_bytes());
    id_pre.extend_from_slice(exit_spk);
    id_pre.extend_from_slice(&amount_sat.to_le_bytes());
    sha256(&id_pre)
}

/// Build an unsigned SegWit v0 P2WSH threshold BTC peg-out proposal.
/// Enforces vault validity, network matching, canonical exit address encoding, dust limits,
/// checked arithmetic, fee sanity caps, and routes any non-dust change strictly back to
/// `vault.script_pubkey()`.
pub fn build_btc_threshold_pegout(
    vault: &BtcMultisigVaultConfig,
    inputs: Vec<BtcVaultUtxo>,
    exit_address: &str,
    amount_sat: u64,
    fee_sat: u64,
    epoch: u32,
) -> Result<BtcThresholdPegoutProposal, String> {
    vault.validate()?;
    if inputs.is_empty() || inputs.len() > MAX_BTC_PEGOUT_INPUTS {
        return Err(format!(
            "threshold BTC peg-out requires 1..={MAX_BTC_PEGOUT_INPUTS} inputs (got {})",
            inputs.len()
        ));
    }
    if amount_sat < MIN_BTC_PEGOUT_DUST_SAT || amount_sat > MAX_BTC_SATS {
        return Err(format!(
            "invalid BTC peg-out amount_sat {amount_sat} (must be {MIN_BTC_PEGOUT_DUST_SAT}..={MAX_BTC_SATS})"
        ));
    }
    if fee_sat == 0 || fee_sat > MAX_BTC_PEGOUT_FEE_SAT {
        return Err(format!(
            "invalid BTC peg-out fee_sat {fee_sat} (must be 1..={MAX_BTC_PEGOUT_FEE_SAT})"
        ));
    }

    let parsed_exit = Address::parse(exit_address.trim())
        .map_err(|e| format!("invalid BTC exit_address '{exit_address}': {e}"))?;
    if !networks_compatible(vault.network, parsed_exit.network) {
        return Err(format!(
            "exit_address network {:?} does not match vault network {:?}",
            parsed_exit.network, vault.network
        ));
    }
    let canonical_exit = parsed_exit.encode();
    let exit_spk = parsed_exit.script_pubkey();
    reject_threshold_exit_destination(&canonical_exit, &exit_spk, vault)?;

    let mut seen_outpoints = BTreeSet::new();
    let mut total_in: u64 = 0;
    let mut tx_inputs = Vec::with_capacity(inputs.len());
    for utxo in &inputs {
        if utxo.amount_sat == 0 || utxo.amount_sat > MAX_BTC_SATS {
            return Err(format!("invalid vault UTXO amount_sat {}", utxo.amount_sat));
        }
        let key = (utxo.outpoint.txid, utxo.outpoint.vout);
        if !seen_outpoints.insert(key) {
            return Err("duplicate outpoint in threshold BTC peg-out inputs".into());
        }
        total_in = total_in
            .checked_add(utxo.amount_sat)
            .ok_or_else(|| "vault UTXO sum overflow".to_string())?;
        if total_in > MAX_BTC_SATS {
            return Err("vault UTXO sum exceeds MAX_BTC_SATS".into());
        }
        tx_inputs.push(TxIn {
            previous_output: utxo.outpoint.clone(),
            script_sig: Vec::new(),
            sequence: 0xffff_fffd, // RBF-enabled, no relative timelock
            witness: Vec::new(),
        });
    }

    let required = amount_sat
        .checked_add(fee_sat)
        .ok_or_else(|| "amount_sat + fee_sat overflow".to_string())?;
    if total_in < required {
        return Err(format!(
            "insufficient vault UTXO balance: have {total_in} sat, need {required} sat"
        ));
    }

    let change_sat = total_in - required;
    let mut outputs = Vec::with_capacity(2);
    outputs.push(TxOut {
        value: amount_sat,
        script_pubkey: exit_spk.clone(),
    });
    let effective_fee = if change_sat >= MIN_BTC_PEGOUT_DUST_SAT {
        outputs.push(TxOut {
            value: change_sat,
            script_pubkey: vault.script_pubkey(),
        });
        fee_sat
    } else {
        let folded = fee_sat
            .checked_add(change_sat)
            .ok_or_else(|| "fee overflow".to_string())?;
        if folded > MAX_BTC_PEGOUT_FEE_SAT {
            return Err(format!(
                "effective fee {folded} sat exceeds MAX_BTC_PEGOUT_FEE_SAT ({MAX_BTC_PEGOUT_FEE_SAT})"
            ));
        }
        folded
    };

    let unsigned_tx = Transaction {
        version: 2,
        inputs: tx_inputs,
        outputs,
        lock_time: 0,
    };
    let pegout_id = compute_btc_pegout_id(&unsigned_tx, epoch, &exit_spk, amount_sat);

    Ok(BtcThresholdPegoutProposal {
        epoch,
        exit_address: canonical_exit,
        amount_sat,
        fee_sat: effective_fee,
        inputs,
        unsigned_tx,
        pegout_id,
    })
}

fn verify_btc_pegout_proposal_invariants(
    vault: &BtcMultisigVaultConfig,
    proposal: &BtcThresholdPegoutProposal,
) -> Result<(), String> {
    vault.validate()?;
    if proposal.unsigned_tx.version != 2 {
        return Err(format!(
            "proposal unsigned_tx.version must be 2 (got {})",
            proposal.unsigned_tx.version
        ));
    }
    if proposal.unsigned_tx.lock_time != 0 {
        return Err(format!(
            "proposal unsigned_tx.lock_time must be 0 (got {})",
            proposal.unsigned_tx.lock_time
        ));
    }
    if proposal.inputs.is_empty() || proposal.inputs.len() > MAX_BTC_PEGOUT_INPUTS {
        return Err("invalid proposal input count".into());
    }
    if proposal.unsigned_tx.inputs.len() != proposal.inputs.len() {
        return Err("proposal inputs length does not match unsigned_tx.inputs".into());
    }
    if proposal.unsigned_tx.outputs.is_empty() || proposal.unsigned_tx.outputs.len() > 2 {
        return Err("proposal must have 1 or 2 outputs (exit + optional vault change)".into());
    }
    let parsed_exit = Address::parse(&proposal.exit_address)
        .map_err(|e| format!("invalid proposal exit_address: {e}"))?;
    if proposal.exit_address != parsed_exit.encode() {
        return Err("proposal exit_address must be canonically encoded".into());
    }
    if !networks_compatible(vault.network, parsed_exit.network) {
        return Err("proposal exit_address network mismatch".into());
    }
    let exit_spk = parsed_exit.script_pubkey();
    reject_threshold_exit_destination(&proposal.exit_address, &exit_spk, vault)?;
    let out0 = &proposal.unsigned_tx.outputs[0];
    if out0.script_pubkey != exit_spk || out0.value != proposal.amount_sat {
        return Err("proposal output[0] does not match exit_address and amount_sat".into());
    }
    if proposal.amount_sat < MIN_BTC_PEGOUT_DUST_SAT || proposal.amount_sat > MAX_BTC_SATS {
        return Err("proposal amount_sat out of bounds".into());
    }
    let mut total_out = out0.value;
    if let Some(out1) = proposal.unsigned_tx.outputs.get(1) {
        if out1.script_pubkey != vault.script_pubkey() {
            return Err(
                "proposal change output does not return strictly to vault script_pubkey".into(),
            );
        }
        if out1.value < MIN_BTC_PEGOUT_DUST_SAT {
            return Err("proposal change output is below dust limit".into());
        }
        total_out = total_out
            .checked_add(out1.value)
            .ok_or_else(|| "proposal output sum overflow".to_string())?;
    }
    let mut seen = BTreeSet::new();
    let mut total_in: u64 = 0;
    for (idx, utxo) in proposal.inputs.iter().enumerate() {
        if utxo.amount_sat == 0 || utxo.amount_sat > MAX_BTC_SATS {
            return Err(format!("proposal input[{idx}] amount_sat out of bounds"));
        }
        let tx_in = &proposal.unsigned_tx.inputs[idx];
        if tx_in.previous_output != utxo.outpoint {
            return Err(format!("proposal input[{idx}] outpoint mismatch"));
        }
        if !tx_in.script_sig.is_empty() || !tx_in.witness.is_empty() {
            return Err(format!(
                "proposal input[{idx}] must have empty script_sig and witness"
            ));
        }
        if tx_in.sequence != 0xffff_fffd {
            return Err(format!(
                "proposal input[{idx}] sequence must be 0xfffffffd (got {:#x})",
                tx_in.sequence
            ));
        }
        if !seen.insert((utxo.outpoint.txid, utxo.outpoint.vout)) {
            return Err("duplicate outpoint in proposal".into());
        }
        total_in = total_in
            .checked_add(utxo.amount_sat)
            .ok_or_else(|| "proposal input sum overflow".to_string())?;
        if total_in > MAX_BTC_SATS {
            return Err("proposal input sum exceeds MAX_BTC_SATS".into());
        }
    }
    if total_in <= total_out {
        return Err("proposal has non-positive miner fee".into());
    }
    let actual_fee = total_in - total_out;
    if actual_fee > MAX_BTC_PEGOUT_FEE_SAT {
        return Err(format!(
            "proposal fee {actual_fee} sat exceeds MAX_BTC_PEGOUT_FEE_SAT ({MAX_BTC_PEGOUT_FEE_SAT})"
        ));
    }
    if actual_fee != proposal.fee_sat {
        return Err(format!(
            "proposal fee_sat ({}) does not match actual tx fee ({actual_fee})",
            proposal.fee_sat
        ));
    }
    let expected_id = compute_btc_pegout_id(
        &proposal.unsigned_tx,
        proposal.epoch,
        &exit_spk,
        proposal.amount_sat,
    );
    if proposal.pegout_id != expected_id {
        return Err("proposal pegout_id commitment mismatch".into());
    }
    Ok(())
}

/// Independently verify a threshold BTC peg-out proposal and sign every input
/// with `operator_sk` using BIP-143 P2WSH `SIGHASH_ALL`.
pub fn sign_btc_threshold_pegout(
    vault: &BtcMultisigVaultConfig,
    proposal: &BtcThresholdPegoutProposal,
    operator_sk: &SecretKey,
) -> Result<BtcPegoutOperatorBundle, String> {
    verify_btc_pegout_proposal_invariants(vault, proposal)?;
    let pubkey = operator_sk.compressed_pubkey();
    if !vault.pubkeys.contains(&pubkey) {
        return Err("signing key is not a member of this BTC threshold vault".into());
    }
    let witness_script = vault.witness_script();
    let mut input_sigs = Vec::with_capacity(proposal.inputs.len());
    for (idx, utxo) in proposal.inputs.iter().enumerate() {
        let sighash =
            bip143_p2wsh_sighash(&proposal.unsigned_tx, idx, &witness_script, utxo.amount_sat)?;
        let der = operator_sk.sign_ecdsa_der(&sighash);
        if !verify_ecdsa_der(&pubkey, &sighash, &der)? {
            return Err(format!("self-verification failed for input {idx}"));
        }
        let mut sig_with_hashtype = der;
        sig_with_hashtype.push(SIGHASH_ALL as u8);
        input_sigs.push(sig_with_hashtype);
    }
    Ok(BtcPegoutOperatorBundle { pubkey, input_sigs })
}

/// Cryptographically verify `m` distinct operator signature bundles against the
/// BIP-67 P2WSH vault and assemble the finalized SegWit BTC peg-out transaction.
pub fn finalize_btc_pegout_tx(
    vault: &BtcMultisigVaultConfig,
    proposal: &BtcThresholdPegoutProposal,
    operator_bundles: &[BtcPegoutOperatorBundle],
) -> Result<FinalizedBtcPegout, String> {
    verify_btc_pegout_proposal_invariants(vault, proposal)?;
    let witness_script = vault.witness_script();
    let n_inputs = proposal.inputs.len();
    let sighashes: Vec<[u8; 32]> = proposal
        .inputs
        .iter()
        .enumerate()
        .map(|(idx, utxo)| {
            bip143_p2wsh_sighash(&proposal.unsigned_tx, idx, &witness_script, utxo.amount_sat)
        })
        .collect::<Result<Vec<[u8; 32]>, String>>()?;

    // Map vault pubkey index -> verified operator bundle (rejecting unknown or duplicate keys).
    let mut verified_by_pos: BTreeMap<usize, &BtcPegoutOperatorBundle> = BTreeMap::new();
    for bundle in operator_bundles {
        let pos = vault
            .pubkeys
            .iter()
            .position(|pk| pk == &bundle.pubkey)
            .ok_or_else(|| "signature bundle from unknown operator pubkey".to_string())?;
        if verified_by_pos.contains_key(&pos) {
            return Err("duplicate operator pubkey in threshold signature bundles".into());
        }
        if bundle.input_sigs.len() != n_inputs {
            return Err(format!(
                "operator signature count {} != input count {n_inputs}",
                bundle.input_sigs.len()
            ));
        }
        for (idx, sig) in bundle.input_sigs.iter().enumerate() {
            if sig.len() < 9 || *sig.last().unwrap() != SIGHASH_ALL as u8 {
                return Err(format!(
                    "operator signature for input {idx} missing SIGHASH_ALL (0x01)"
                ));
            }
            let der = &sig[..sig.len() - 1];
            if !verify_ecdsa_der(&bundle.pubkey, &sighashes[idx], der)? {
                return Err(format!(
                    "invalid ECDSA signature from operator pos {pos} on input {idx}"
                ));
            }
        }
        verified_by_pos.insert(pos, bundle);
    }

    let required = vault.threshold as usize;
    if verified_by_pos.len() < required {
        return Err(format!(
            "insufficient valid operator signatures: have {}, need {required}",
            verified_by_pos.len()
        ));
    }

    // BTreeMap iteration yields operators in exact BIP-67 `vault.pubkeys` order.
    let chosen: Vec<&BtcPegoutOperatorBundle> =
        verified_by_pos.values().take(required).copied().collect();
    let signers: Vec<[u8; 33]> = chosen.iter().map(|b| b.pubkey).collect();

    let mut tx = proposal.unsigned_tx.clone();
    for (idx, tx_in) in tx.inputs.iter_mut().enumerate() {
        let mut witness = Vec::with_capacity(required + 2);
        witness.push(Vec::new()); // BIP-147 / OP_CHECKMULTISIG dummy empty stack element
        for bundle in &chosen {
            witness.push(bundle.input_sigs[idx].clone());
        }
        witness.push(witness_script.clone());
        tx_in.witness = witness;
    }

    let raw_bytes = tx.serialize();
    let txid = tx.txid_hex();
    let vsize = tx.vsize();
    Ok(FinalizedBtcPegout {
        txid,
        raw_tx_hex: hex::encode(&raw_bytes),
        vsize,
        signers,
    })
}

#[cfg(test)]
mod exit_address_tests {
    use super::*;

    fn watcher() -> L1BridgeWatcher {
        L1BridgeWatcher::new(
            OmniRpcClient::new("127.0.0.1:1"),
            "127.0.0.1:1",
            "00",
            "tb1qpeg",
            &[0, 1, 31],
            1,
        )
    }

    fn exit(asset: u32, amount: u64) -> PendingPegout {
        PendingPegout {
            asset_id: asset,
            amount_atomic: amount,
            exit_address: "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx".to_string(),
            release_after_epoch: 0,
            canonical_split_done: false,
            pegout_uid: String::new(),
        }
    }

    #[test]
    fn exit_address_validation_accepts_valid_and_rejects_malformed() {
        // Valid segwit addresses (BIP-173 / BIP-350 reference vectors).
        for ok in [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4",
        ] {
            assert!(validate_exit_address(ok).is_ok(), "must accept {ok}");
        }
        // The PR #398 finding-2 examples and other malformed forms.
        for bad in [
            "bc1qnotarealaddress",
            "tb1qnotarealaddress",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kg3g4ty",
            "bc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4P",
            "ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx",
            "tb1qqqqqqqqqqqqqqxcr0ye",
            "tb1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq4fa825",
            "tb1pqqqqqqqqqqqqqnw7mz6",
            "tb1qexit",
            "",
            "not-an-address",
        ] {
            assert!(validate_exit_address(bad).is_err(), "must reject {bad}");
        }
        // Valid legacy base58check (Satoshi-era P2PKH, checksum-verified).
        assert!(validate_exit_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa").is_ok());
        assert!(validate_exit_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb").is_err());
        let bcrt = Address::p2wpkh_from_pubkey(&[3u8; 33], Network::Regtest).encode();
        assert!(validate_exit_address(&bcrt).is_ok(), "must accept {bcrt}");
    }

    #[test]
    fn malformed_exit_address_is_refused_and_never_queued() {
        // Adversarial: an invalid/non-bech32 exit address in a queue path is
        // refused and must never be persisted as a pending exit (PR #410).
        let mut w = watcher();
        let mut bad_exit = exit(1, 500);
        bad_exit.exit_address = "bc1qnotarealaddress".to_string();
        assert!(w.queue_pegout(bad_exit).is_err());
        assert!(
            w.pending_pegouts.is_empty(),
            "rejected exit must not persist"
        );
        assert!(w
            .queue_pegout_at_epoch(1, 500, "tb1qnotarealaddress", 0)
            .is_err());
        assert!(w.pending_pegouts.is_empty());
        assert!(w
            .queue_pegout_at_epoch(1, 500, "not-an-address", 0)
            .is_err());
        assert!(w.pending_pegouts.is_empty());
        // A well-formed exit still queues normally.
        assert!(w.queue_pegout(exit(1, 500)).is_ok());
        assert_eq!(w.pending_pegouts.len(), 1);
    }

    #[test]
    fn failed_flush_preserves_unsent_pegouts_on_disk() {
        // MSC-HIGH-07: the watcher's RPC endpoint is 127.0.0.1:1, so every L1
        // broadcast fails (connection refused). A flush that fails mid-way must
        // re-queue the failed peg-out and every unsent one behind it and persist
        // them, instead of dropping them after the pre-broadcast dequeue save.
        let path = std::env::temp_dir().join(format!(
            "mc-bridge-flush-preserve-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_file(&path);
        let mut w = watcher()
            .with_state_file(&path)
            .expect("attach durable state file");
        for amt in [1000u64, 2000, 3000] {
            w.queue_pegout(exit(0, amt)).expect("queue peg-out");
        }
        assert_eq!(w.pending_pegouts.len(), 3);

        let res = w.flush_pegouts_for_epoch(0);
        assert!(res.is_err(), "flush must fail when the broadcast fails");
        let in_flight_amt = w
            .in_flight_pegout
            .as_ref()
            .map(|f| f.pegout.amount_atomic)
            .unwrap_or(0);
        assert_eq!(
            w.pending_pegouts.len() + usize::from(w.in_flight_pegout.is_some()),
            3,
            "unsent peg-outs and the in-flight item must survive a failed flush"
        );
        let total: u64 = w
            .pending_pegouts
            .iter()
            .map(|p| p.amount_atomic)
            .sum::<u64>()
            + in_flight_amt;
        assert_eq!(
            total, 6000,
            "no peg-out amount may be lost in a failed flush"
        );

        // Persisted: a fresh watcher loading the same state file sees all three.
        let w2 = watcher()
            .with_state_file(&path)
            .expect("reload durable state file");
        assert_eq!(
            w2.pending_pegouts.len() + usize::from(w2.in_flight_pegout.is_some()),
            3,
            "re-queued peg-outs must survive on disk after a failed flush"
        );
        let _ = std::fs::remove_file(&path);
    }

    fn watcher_with_mint_at(height: u64) -> (L1BridgeWatcher, String) {
        let mut w = watcher();
        let key = "btc:".to_string() + &"d".repeat(64) + ":0";
        w.record_minted_deposit(key.clone(), height);
        for h in 95..=105u64 {
            w.block_hashes.insert(h, format!("{h:064x}"));
        }
        w.last_scanned_height = Some(105);
        (w, key)
    }

    #[test]
    fn default_min_confirmations_is_six_not_one() {
        // The old CLI default of 1 let a routine 1-2 block reorg orphan a
        // minted note; the raised default matches the repo mainnet floor.
        assert_eq!(DEFAULT_MIN_CONFIRMATIONS, 6);
        assert!(DEFAULT_MIN_CONFIRMATIONS > 1);
    }

    #[test]
    fn reorg_orphaning_minted_deposit_halts_payouts_and_marks_reversed() {
        // Attack: deposit minted from block 100, then a reorg rolls back to
        // 99. The attacker still holds the (now unbacked) note; its exit —
        // and every payout, since exits are unlinkable — must be refused.
        let (mut w, key) = watcher_with_mint_at(100);
        w.queue_pegout(exit(0, 100_000)).expect("queue peg-out");
        assert!(!w.payouts_halted());

        w.rollback_to_height(Some(99));

        assert!(w.reversed_minted_txids.contains(&key), "mint must be marked reversed");
        assert!(w.minted_txids.contains(&key), "mint key kept so it can never re-mint");
        assert!(w.payouts_halted());
        let err = w
            .flush_pegouts_for_epoch(0)
            .expect_err("payout against an orphaned minted deposit must be refused");
        assert!(err.contains("halt"), "expected halt refusal, got: {err}");
        assert_eq!(w.pending_pegouts.len(), 1, "peg-out must stay queued, not paid or dropped");

        // Without L1 access, clearing fails closed. An explicit operator
        // write-off cannot succeed without knowing the active chain either.
        assert!(w.clear_reorg_halt().is_err());
        assert!(w.payouts_halted());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_c = stop.clone();
        let server = std::thread::spawn(move || {
            while !stop_c.load(std::sync::atomic::Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        continue;
                    }
                    Err(e) => panic!("mock RPC accept failed: {e}"),
                };
                stream.set_nonblocking(false).unwrap();
                let req = crate::timing::read_http_request_with_deadline(
                    &mut stream,
                    std::time::Duration::from_secs(5),
                    std::time::Duration::from_secs(5),
                    65536,
                );
                let body = match req {
                    crate::timing::HttpReadOutcome::Ok { body, .. } => body,
                    _ => panic!("missing RPC request"),
                };
                let response = if body.contains("getblockcount") {
                    r#"{"result":102,"error":null}"#.to_string()
                } else {
                    format!(r#"{{"result":"{}","error":null}}"#, "a".repeat(64))
                };
                crate::timing::write_http_json_graceful(&mut stream, "200 OK", "", &response);
            }
        });
        w.rpc = OmniRpcClient::new(addr);
        let write_offs = std::collections::BTreeSet::from([key.clone()]);
        assert_eq!(
            w.reconcile_reorg_halt(&write_offs, &std::collections::BTreeMap::new())
                .unwrap(),
            1
        );
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        server.join().unwrap();
        assert!(w.minted_txids.contains(&key));
        w.rollback_to_height(Some(98));
        assert!(!w.payouts_halted());
        assert!(w.reversed_minted_txids.is_empty());
    }

    #[test]
    fn reorg_deeper_than_old_default_but_above_minted_block_does_not_halt() {
        // Depth-3 reorg from the scanned tip (105 -> 102) is deeper than the
        // old 1-confirmation default, but the mint at block 100 survives, so
        // payouts must not halt (the flush then fails only on the dead RPC).
        let (mut w, _key) = watcher_with_mint_at(100);
        w.queue_pegout(exit(0, 100_000)).expect("queue peg-out");

        w.rollback_to_height(Some(102));

        assert!(w.reversed_minted_txids.is_empty());
        assert!(!w.payouts_halted());
        let err = w.flush_pegouts_for_epoch(0).expect_err("unreachable RPC must error");
        assert!(!err.contains("halt"), "surviving mint must not halt, got: {err}");
        assert_eq!(w.pending_pegouts.len(), 1);
    }

    #[test]
    fn reorg_halt_survives_state_file_restart() {
        let path = std::env::temp_dir().join(format!(
            "mc-bridge-reorg-halt-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = std::fs::remove_file(&path);
        let (w, key) = watcher_with_mint_at(100);
        // with_state_file on a fresh path writes current in-memory state.
        let mut w = w.with_state_file(&path).expect("attach state file");
        w.rollback_to_height(Some(99));
        w.save_state().expect("persist halted state");
        assert!(w.payouts_halted());

        let w2 = watcher().with_state_file(&path).expect("reload state file");
        assert!(w2.payouts_halted(), "halt must survive restart");
        assert!(w2.reversed_minted_txids.contains(&key));
        assert_eq!(w2.minted_heights.get(&key), Some(&100));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn btc_threshold_2of3_pegout_sign_finalize_and_adversarial_guards() {
        let sk1 = SecretKey::from_bytes([0x11u8; 32], Network::Testnet).unwrap();
        let sk2 = SecretKey::from_bytes([0x22u8; 32], Network::Testnet).unwrap();
        let sk3 = SecretKey::from_bytes([0x33u8; 32], Network::Testnet).unwrap();
        let sk_outsider = SecretKey::from_bytes([0x44u8; 32], Network::Testnet).unwrap();

        let pk1 = sk1.compressed_pubkey();
        let pk2 = sk2.compressed_pubkey();
        let pk3 = sk3.compressed_pubkey();

        // 1-of-3 single-key custody MUST be rejected
        assert!(BtcMultisigVaultConfig::new(1, vec![pk1, pk2, pk3], Network::Testnet).is_err());
        // Duplicate operator pubkey MUST be rejected
        assert!(BtcMultisigVaultConfig::new(2, vec![pk1, pk1, pk3], Network::Testnet).is_err());

        // BIP-67 canonical sorting: different input order yields identical deposit address
        let vault_a =
            BtcMultisigVaultConfig::new(2, vec![pk3, pk1, pk2], Network::Testnet).unwrap();
        let vault_b =
            BtcMultisigVaultConfig::new(2, vec![pk1, pk2, pk3], Network::Testnet).unwrap();
        assert_eq!(vault_a.deposit_address(), vault_b.deposit_address());
        assert!(vault_a.deposit_address().starts_with("tb1q"));

        let exit_addr =
            Address::p2wpkh_from_pubkey(&sk_outsider.compressed_pubkey(), Network::Testnet)
                .encode();
        let mainnet_addr =
            Address::p2wpkh_from_pubkey(&sk_outsider.compressed_pubkey(), Network::Mainnet)
                .encode();

        let utxos = vec![
            BtcVaultUtxo {
                outpoint: OutPoint::from_display_hex(&"aa".repeat(32), 0).unwrap(),
                amount_sat: 60_000,
            },
            BtcVaultUtxo {
                outpoint: OutPoint::from_display_hex(&"bb".repeat(32), 1).unwrap(),
                amount_sat: 50_000,
            },
        ];

        // Cross-network exit address rejected
        assert!(build_btc_threshold_pegout(
            &vault_a,
            utxos.clone(),
            &mainnet_addr,
            70_000,
            1_000,
            5
        )
        .is_err());
        // Dust exit rejected
        assert!(
            build_btc_threshold_pegout(&vault_a, utxos.clone(), &exit_addr, 500, 1_000, 5).is_err()
        );
        // Excessive miner fee rejected
        assert!(build_btc_threshold_pegout(
            &vault_a,
            utxos.clone(),
            &exit_addr,
            10_000,
            MAX_BTC_PEGOUT_FEE_SAT + 1,
            5
        )
        .is_err());
        // Duplicate outpoint rejected
        assert!(build_btc_threshold_pegout(
            &vault_a,
            vec![utxos[0].clone(), utxos[0].clone()],
            &exit_addr,
            70_000,
            1_000,
            5
        )
        .is_err());

        // Valid 2-input proposal with change returning strictly to vault_a.script_pubkey()
        let prop = build_btc_threshold_pegout(&vault_a, utxos, &exit_addr, 70_000, 1_000, 5)
            .expect("build threshold peg-out");
        assert_eq!(prop.unsigned_tx.outputs.len(), 2);
        assert_eq!(prop.unsigned_tx.outputs[0].value, 70_000);
        assert_eq!(prop.unsigned_tx.outputs[1].value, 39_000);
        assert_eq!(
            prop.unsigned_tx.outputs[1].script_pubkey,
            vault_a.script_pubkey()
        );

        // Outsider key refused at signing time
        assert!(sign_btc_threshold_pegout(&vault_a, &prop, &sk_outsider).is_err());

        // Tampered change output refused at signing time
        let mut tampered_prop = prop.clone();
        tampered_prop.unsigned_tx.outputs[1].script_pubkey =
            Address::p2wpkh_from_pubkey(&sk_outsider.compressed_pubkey(), Network::Testnet)
                .script_pubkey();
        assert!(sign_btc_threshold_pegout(&vault_a, &tampered_prop, &sk1).is_err());

        // Operators 3 and 1 sign independently (out of BIP-67 order)
        let b3 = sign_btc_threshold_pegout(&vault_a, &prop, &sk3).expect("op3 sign");
        let b1 = sign_btc_threshold_pegout(&vault_a, &prop, &sk1).expect("op1 sign");

        // 1-of-3 alone MUST fail finalization
        assert!(finalize_btc_pegout_tx(&vault_a, &prop, &[b1.clone()]).is_err());
        // Duplicate operator bundle (b1 twice) MUST fail finalization
        assert!(finalize_btc_pegout_tx(&vault_a, &prop, &[b1.clone(), b1.clone()]).is_err());
        // Tampered signature byte MUST fail finalization
        let mut b3_bad = b3.clone();
        b3_bad.input_sigs[0][5] ^= 0x01;
        assert!(finalize_btc_pegout_tx(&vault_a, &prop, &[b1.clone(), b3_bad]).is_err());

        // Valid 2-of-3 finalization orders signatures in exact BIP-67 pubkey order
        let fin = finalize_btc_pegout_tx(&vault_a, &prop, &[b3, b1]).expect("finalize 2-of-3");
        assert_eq!(fin.txid.len(), 64);
        assert!(fin.vsize > 100);
        assert_eq!(fin.signers.len(), 2);
        assert!(
            fin.signers[0] < fin.signers[1],
            "signers must be in BIP-67 order"
        );

        // Deserialize final SegWit transaction and verify witness stack structure
        let raw = hex::decode(&fin.raw_tx_hex).expect("valid hex");
        let parsed_tx = Transaction::deserialize(&raw).expect("valid SegWit tx");
        assert!(parsed_tx.has_witness());
        assert_eq!(parsed_tx.inputs.len(), 2);
        for tx_in in &parsed_tx.inputs {
            // [empty_dummy, sig_1, sig_2, witness_script]
            assert_eq!(tx_in.witness.len(), 4);
            assert!(tx_in.witness[0].is_empty());
            assert_eq!(tx_in.witness[3], vault_a.witness_script());
        }

        // L1BridgeWatcher with require_threshold=true refuses single-wallet sendtoaddress
        // and preserves the queued BTC peg-out.
        let mut w = watcher().with_btc_threshold_vault(vault_a, true);
        w.queue_pegout(PendingPegout {
            asset_id: BTC_ASSET_ID,
            amount_atomic: 70_000,
            exit_address: exit_addr,
            release_after_epoch: 0,
            canonical_split_done: false,
            pegout_uid: String::new(),
        })
        .expect("queue btc pegout");
        let err = w.flush_pegouts_for_epoch(0).unwrap_err();
        assert!(
            err.contains("threshold multisig"),
            "expected threshold refusal, got: {err}"
        );
        assert_eq!(
            w.pending_pegouts.len(),
            1,
            "refused BTC peg-out must remain queued"
        );
    }

    #[test]
    fn btc_threshold_pegout_qa_blockers_b1_to_b4_regression() {
        let sk1 = SecretKey::from_bytes([0x11u8; 32], Network::Testnet).unwrap();
        let sk2 = SecretKey::from_bytes([0x22u8; 32], Network::Testnet).unwrap();
        let sk3 = SecretKey::from_bytes([0x33u8; 32], Network::Testnet).unwrap();
        let pk1 = sk1.compressed_pubkey();
        let pk2 = sk2.compressed_pubkey();
        let pk3 = sk3.compressed_pubkey();

        let vault = BtcMultisigVaultConfig::new(2, vec![pk1, pk2, pk3], Network::Testnet).unwrap();
        let exit_lower =
            Address::p2wpkh_from_pubkey(&sk3.compressed_pubkey(), Network::Testnet).encode();
        let exit_upper = exit_lower.to_ascii_uppercase();
        assert_ne!(exit_lower, exit_upper);

        let utxos = vec![BtcVaultUtxo {
            outpoint: OutPoint::from_display_hex(&"cc".repeat(32), 0).unwrap(),
            amount_sat: 100_000,
        }];

        // B1: uppercase Bech32 canonicalized in build and blocked by lowercase freeze list
        let prop = build_btc_threshold_pegout(&vault, utxos.clone(), &exit_upper, 50_000, 1_000, 9)
            .expect("valid uppercase Bech32 canonicalized");
        assert_eq!(prop.exit_address, exit_lower);

        let b1 = sign_btc_threshold_pegout(&vault, &prop, &sk1).unwrap();
        let b2 = sign_btc_threshold_pegout(&vault, &prop, &sk2).unwrap();

        let mut w_frozen = watcher().with_btc_threshold_vault(vault.clone(), true);
        w_frozen.frozen_exit_addresses.insert(exit_lower.clone());
        assert!(w_frozen.is_exit_address_frozen(&exit_upper));
        let mut upper_prop = prop.clone();
        upper_prop.exit_address = exit_upper.clone();
        assert!(w_frozen
            .broadcast_btc_threshold_pegout(&upper_prop, &[b1.clone(), b2.clone()])
            .is_err());
        assert!(sign_btc_threshold_pegout(&vault, &upper_prop, &sk1).is_err());

        // B2: directly constructed invalid vault configs MUST be rejected everywhere
        let bad_single = BtcMultisigVaultConfig {
            threshold: 1,
            pubkeys: vault.pubkeys.clone(),
            network: Network::Testnet,
        };
        assert!(build_btc_threshold_pegout(
            &bad_single,
            utxos.clone(),
            &exit_lower,
            50_000,
            1_000,
            9
        )
        .is_err());
        assert!(sign_btc_threshold_pegout(&bad_single, &prop, &sk1).is_err());
        assert!(finalize_btc_pegout_tx(&bad_single, &prop, &[b1.clone(), b2.clone()]).is_err());

        let mut unsorted_pks = vault.pubkeys.clone();
        unsorted_pks.swap(0, 1);
        let bad_unsorted = BtcMultisigVaultConfig {
            threshold: 2,
            pubkeys: unsorted_pks,
            network: Network::Testnet,
        };
        assert!(bad_unsorted.validate().is_err());
        assert!(sign_btc_threshold_pegout(&bad_unsorted, &prop, &sk1).is_err());

        let bad_n16 = BtcMultisigVaultConfig {
            threshold: 2,
            pubkeys: vec![pk1; 16],
            network: Network::Testnet,
        };
        assert!(bad_n16.validate().is_err());

        // B3: all 5 tampered proposal invariants MUST be refused at signing time
        // (1) fee discrepancy (proposal.fee_sat != actual_fee)
        let mut bad_fee = prop.clone();
        bad_fee.fee_sat = 500;
        assert!(sign_btc_threshold_pegout(&vault, &bad_fee, &sk1).is_err());

        // (2) tampered pegout_id commitment
        let mut bad_id = prop.clone();
        bad_id.pegout_id[0] ^= 0xff;
        assert!(sign_btc_threshold_pegout(&vault, &bad_id, &sk1).is_err());

        // (3) non-empty script_sig or witness
        let mut bad_sig = prop.clone();
        bad_sig.unsigned_tx.inputs[0].script_sig = vec![0x00];
        assert!(sign_btc_threshold_pegout(&vault, &bad_sig, &sk1).is_err());

        let mut bad_wit = prop.clone();
        bad_wit.unsigned_tx.inputs[0].witness = vec![vec![0x01]];
        assert!(sign_btc_threshold_pegout(&vault, &bad_wit, &sk1).is_err());

        // (4) arbitrary version / lock_time / sequence
        let mut bad_ver = prop.clone();
        bad_ver.unsigned_tx.version = 1;
        assert!(sign_btc_threshold_pegout(&vault, &bad_ver, &sk1).is_err());

        let mut bad_lt = prop.clone();
        bad_lt.unsigned_tx.lock_time = u32::MAX;
        assert!(sign_btc_threshold_pegout(&vault, &bad_lt, &sk1).is_err());

        let mut bad_seq = prop.clone();
        bad_seq.unsigned_tx.inputs[0].sequence = 0x0000_0100; // BIP-68 relative timelock
        assert!(sign_btc_threshold_pegout(&vault, &bad_seq, &sk1).is_err());

        // (5) zero or over-MAX_BTC_SATS input amount
        let mut bad_utxo_zero = prop.clone();
        bad_utxo_zero.inputs[0].amount_sat = 0;
        assert!(sign_btc_threshold_pegout(&vault, &bad_utxo_zero, &sk1).is_err());

        let mut bad_utxo_huge = prop.clone();
        bad_utxo_huge.inputs[0].amount_sat = MAX_BTC_SATS + 1;
        assert!(sign_btc_threshold_pegout(&vault, &bad_utxo_huge, &sk1).is_err());

        // B4: mixed BTC + Omni peg-outs when require_threshold=true MUST NOT stall Omni peg-outs
        // behind queued BTC exits, and settle_pending_btc_pegout cleanly dequeues settled BTC exits.
        let mut w_mix = watcher().with_btc_threshold_vault(vault, true);
        w_mix.frozen_exit_addresses.insert(exit_lower.clone());
        w_mix
            .queue_pegout(PendingPegout {
                asset_id: BTC_ASSET_ID,
                amount_atomic: 50_000,
                exit_address: exit_upper.clone(), // frozen via uppercase Bech32 -> blocked
                release_after_epoch: 0,
                canonical_split_done: false,
                pegout_uid: String::new(),
            })
            .unwrap();
        let other_btc_addr =
            Address::p2wpkh_from_pubkey(&sk2.compressed_pubkey(), Network::Testnet).encode();
        w_mix
            .queue_pegout(PendingPegout {
                asset_id: BTC_ASSET_ID,
                amount_atomic: 60_000,
                exit_address: other_btc_addr.clone(), // kept queued for threshold broadcast
                release_after_epoch: 0,
                canonical_split_done: false,
                pegout_uid: String::new(),
            })
            .unwrap();
        // Queue an Omni exit that will attempt RPC (proving it wasn't head-of-line blocked by BTC);
        // our test watcher uses an unreachable RPC port, so attempting omni_send returns an RPC error
        // (NOT the BTC threshold error), while keeping the BTC exit queued in pending_pegouts.
        w_mix
            .queue_pegout(PendingPegout {
                asset_id: 1,
                amount_atomic: 100_000_000,
                exit_address: other_btc_addr.clone(),
                release_after_epoch: 0,
                canonical_split_done: false,
                pegout_uid: String::new(),
            })
            .unwrap();
        let mix_err = w_mix.flush_pegouts_for_epoch(0).unwrap_err();
        assert!(
            !mix_err.contains("threshold multisig"),
            "Omni peg-out was head-of-line blocked by BTC peg-out: {mix_err}"
        );
        // Settle the pending BTC peg-out via uppercase address match
        assert!(w_mix
            .settle_pending_btc_pegout(&other_btc_addr.to_ascii_uppercase(), 60_000)
            .unwrap());
        assert!(!w_mix
            .settle_pending_btc_pegout(&other_btc_addr, 60_000)
            .unwrap());
    }

    /// Write a bridge state file in the literal pre-fix format (as written by
    /// binaries before minted-height tracking existed: no `minted_heights`,
    /// no `reversed_minted_txids`), with one minted key and cursor at 105.
    fn write_legacy_prefix_state_file(path: &Path, mint_key: &str) {
        let payload = format!(
            "{{\"schema\":\"mastercoin-bridge-state-v1\",\"last_scanned_height\":105,\
             \"block_hashes\":{{\"100\":\"{h100:064x}\",\"105\":\"{h105:064x}\"}},\
             \"minted_txids\":[\"{mint_key}\"],\"pending_pegouts\":[]}}",
            h100 = 100u64,
            h105 = 105u64
        );
        let digest = hex::encode(&sha256(payload.as_bytes()));
        let envelope =
            format!("{{\"integrity_sha256\":\"{digest}\",\"state\":{payload}}}\n");
        std::fs::write(path, envelope).expect("write legacy state file");
    }

    fn legacy_state_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "mc-bridge-legacy-{tag}-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    #[test]
    fn legacy_preupgrade_mint_halts_when_rollback_orphans_scanned_tip() {
        // Attack (BF1): an operator upgrades with a shallow mint recorded by
        // the old binary only in `minted_txids` (no block height). A short
        // reorg right after the upgrade must fail closed and halt payouts,
        // not silently keep paying against a possibly unbacked note.
        let key = "btc:".to_string() + &"d".repeat(64) + ":0";
        let path = legacy_state_path("orphan");
        let _ = std::fs::remove_file(&path);
        write_legacy_prefix_state_file(&path, &key);

        let mut w = watcher()
            .with_state_file(&path)
            .expect("legacy pre-fix state file must load");
        assert!(w.minted_txids.contains(&key));
        assert_eq!(
            w.minted_heights.get(&key),
            Some(&106),
            "unattributed legacy mint must be seeded one above last_scanned_height on load"
        );
        assert!(
            w.payouts_halted(),
            "an unattributed legacy mint cannot be verified on load, so payouts halt"
        );

        w.queue_pegout(exit(0, 100_000)).expect("queue peg-out");
        // One-block reorg past the seeded cursor height.
        w.rollback_to_height(Some(104));
        assert!(w.reversed_minted_txids.contains(&key), "legacy mint must be marked reversed");
        assert!(w.minted_txids.contains(&key), "mint key kept so it can never re-mint");
        assert!(w.payouts_halted(), "legacy mint rollback must fail closed");
        let err = w
            .flush_pegouts_for_epoch(0)
            .expect_err("payout after a legacy-mint rollback must be refused");
        assert!(err.contains("halt"), "expected halt refusal, got: {err}");
        assert_eq!(w.pending_pegouts.len(), 1, "peg-out must stay queued, not paid or dropped");

        // The halt and the seeded height survive a restart.
        w.save_state().expect("persist halted state");
        let w2 = watcher().with_state_file(&path).expect("reload state file");
        assert!(w2.payouts_halted(), "legacy halt must survive restart");
        assert_eq!(w2.minted_heights.get(&key), Some(&106));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_preupgrade_mint_halts_on_load_even_without_rollback() {
        // Boundary (BF1): a legacy mint may sit one block above the persisted
        // cursor, so even a rollback to the cursor itself cannot prove the
        // mint survived. Loading the legacy file halts payouts until an
        // operator reconciles and clears the halt.
        let key = "btc:".to_string() + &"e".repeat(64) + ":1";
        let path = legacy_state_path("survives");
        let _ = std::fs::remove_file(&path);
        write_legacy_prefix_state_file(&path, &key);

        let mut w = watcher()
            .with_state_file(&path)
            .expect("legacy pre-fix state file must load");
        assert!(w.reversed_minted_txids.contains(&key));
        assert!(w.payouts_halted(), "legacy unattributed mint must halt on load");
        w.rollback_to_height(Some(105));
        assert!(w.reversed_minted_txids.contains(&key));
        assert!(w.payouts_halted(), "rollback to the cursor must not clear the legacy halt");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn legacy_mint_above_cursor_halts_when_reorg_orphans_only_that_block() {
        // The old binary persisted a mint right after /v2/pegin, but persisted
        // the cursor at end of block. A crash in between leaves cursor N with
        // a mint in block N+1. A reorg that orphans only N+1 must halt payouts.
        let key = "btc:".to_string() + &"a".repeat(64) + ":0";
        let path = legacy_state_path("above-cursor");
        let _ = std::fs::remove_file(&path);
        write_legacy_prefix_state_file(&path, &key);

        let mut w = watcher()
            .with_state_file(&path)
            .expect("legacy pre-fix state file must load");
        assert_eq!(w.last_scanned_height, Some(105));
        assert_eq!(w.minted_heights.get(&key), Some(&106));
        w.queue_pegout(exit(0, 100_000)).expect("queue peg-out");
        // Reorg orphans block 106 only; the cursor block 105 stays canonical.
        w.rollback_to_height(Some(105));
        assert!(w.reversed_minted_txids.contains(&key), "above-cursor legacy mint must be reversed");
        assert!(w.payouts_halted(), "orphaning the above-cursor block must halt payouts");
        let err = w
            .flush_pegouts_for_epoch(0)
            .expect_err("payout after orphaning an above-cursor legacy mint must be refused");
        assert!(err.contains("halt"), "expected halt refusal, got: {err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unattributed_minted_key_fails_closed_on_rollback_without_state_file() {
        // Defense in depth (BF1): even without the load-time backfill (e.g.
        // state assembled in memory), a minted key with no recorded height
        // must be treated as sitting at the scanned tip, so any rollback
        // that orphans a scanned block — or a full reset — halts payouts.
        let mut w = watcher();
        let key = "btc:".to_string() + &"f".repeat(64) + ":0";
        w.minted_txids.insert(key.clone());
        w.last_scanned_height = Some(105);
        w.rollback_to_height(Some(104));
        assert!(w.reversed_minted_txids.contains(&key));
        assert!(w.payouts_halted());

        let mut w2 = watcher();
        w2.minted_txids.insert(key.clone());
        w2.rollback_to_height(None);
        assert!(w2.reversed_minted_txids.contains(&key));
        assert!(w2.payouts_halted(), "full reset must reverse unattributed mints too");
    }

    #[test]
    fn threshold_btc_broadcast_is_refused_while_reorg_halted() {
        // Attack (BF2): the mainnet BTC payout path is the threshold
        // broadcast, not the single-wallet flush. After a reorg orphans a
        // minted peg-in, `broadcast_btc_threshold_pegout` must return the
        // halt error before any vault/finalize/RPC work.
        let sk1 = SecretKey::from_bytes([0x11u8; 32], Network::Testnet).unwrap();
        let sk2 = SecretKey::from_bytes([0x22u8; 32], Network::Testnet).unwrap();
        let sk3 = SecretKey::from_bytes([0x33u8; 32], Network::Testnet).unwrap();
        let vault = BtcMultisigVaultConfig::new(
            2,
            vec![
                sk1.compressed_pubkey(),
                sk2.compressed_pubkey(),
                sk3.compressed_pubkey(),
            ],
            Network::Testnet,
        )
        .unwrap();
        let exit_addr =
            Address::p2wpkh_from_pubkey(&sk3.compressed_pubkey(), Network::Testnet).encode();
        let utxos = vec![BtcVaultUtxo {
            outpoint: OutPoint::from_display_hex(&"dd".repeat(32), 0).unwrap(),
            amount_sat: 100_000,
        }];
        let prop = build_btc_threshold_pegout(&vault, utxos, &exit_addr, 50_000, 1_000, 7)
            .expect("build threshold peg-out");
        let b1 = sign_btc_threshold_pegout(&vault, &prop, &sk1).unwrap();
        let b2 = sign_btc_threshold_pegout(&vault, &prop, &sk2).unwrap();

        // Halted watcher with a fully valid vault, proposal, and signatures:
        // the only reason to refuse is the halt.
        let mut w = watcher().with_btc_threshold_vault(vault.clone(), true);
        let key = "btc:".to_string() + &"a".repeat(64) + ":0";
        w.record_minted_deposit(key, 100);
        w.rollback_to_height(Some(99));
        assert!(w.payouts_halted());
        let err = w
            .broadcast_btc_threshold_pegout(&prop, &[b1.clone(), b2.clone()])
            .expect_err("threshold BTC broadcast must be refused while halted");
        assert!(err.contains("halt"), "expected halt refusal, got: {err}");

        // Halt precedes vault lookup: a halted watcher with no vault at all
        // still gets the halt error, proving the gate runs before any
        // vault/finalize/RPC work.
        let mut w_no_vault = watcher();
        let key2 = "btc:".to_string() + &"b".repeat(64) + ":0";
        w_no_vault.record_minted_deposit(key2, 100);
        w_no_vault.rollback_to_height(Some(99));
        let err = w_no_vault
            .broadcast_btc_threshold_pegout(&prop, &[b1.clone(), b2.clone()])
            .expect_err("halted watcher must refuse before vault lookup");
        assert!(err.contains("halt"), "halt must precede vault lookup, got: {err}");

        // Control: the same call on an unhalted watcher is not refused as
        // halted (it proceeds and fails only on the unreachable test RPC).
        let mut w_ok = watcher().with_btc_threshold_vault(vault, true);
        let err = w_ok
            .broadcast_btc_threshold_pegout(&prop, &[b1, b2])
            .expect_err("unreachable RPC must error");
        assert!(!err.contains("halt"), "unhalted broadcast must not be halt-refused, got: {err}");
    }
}
