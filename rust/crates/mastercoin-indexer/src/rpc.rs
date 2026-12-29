//! Zero-dependency HTTP/1.1 Bitcoin Core JSON-RPC client for `mastercoin-indexer`.
//!
//! Uses `getblock(hash, 3)` (Core 23.0+, including Core 24.1 `omnicored` and unmodified
//! upstream `bitcoind`) so every transaction's raw hex AND `vin[0].prevout.scriptPubKey.hex`
//! arrive in a single RPC roundtrip per block.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use mastercoin_wire::{hex, Network, Transaction};

use crate::dex::{crowdsale_address, exodus_address};
use crate::parse::{
    is_allowed_input_type, omni_output_address, parse_class_c_tx,
    script_pubkey_to_address, BlockEvent, ParsedOmniTx,
};

const MAX_RPC_RESPONSE_BYTES: usize = 32 * 1024 * 1024; // 32 MiB cap for full 4MB blocks in JSON

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed mutable reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

#[derive(Clone)]
pub struct BitcoinRpcClient {
    pub addr: SocketAddr,
    auth_header: String,
    timeout: Duration,
}

impl fmt::Debug for BitcoinRpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BitcoinRpcClient")
            .field("addr", &self.addr)
            .field("auth_header", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Drop for BitcoinRpcClient {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.auth_header).into_bytes();
        zeroize_bytes(&mut bytes);
    }
}

impl BitcoinRpcClient {
    pub fn new(addr: SocketAddr, rpc_user: &str, rpc_pass: &str) -> Self {
        let creds = format!("{}:{}", rpc_user, rpc_pass);
        let b64 = base64_encode(creds.as_bytes());
        let mut creds_bytes = creds.into_bytes();
        zeroize_bytes(&mut creds_bytes);
        let auth_header = format!("Basic {}", b64);
        let mut b64_bytes = b64.into_bytes();
        zeroize_bytes(&mut b64_bytes);
        Self {
            addr,
            auth_header,
            timeout: Duration::from_secs(30),
        }
    }

    pub fn call(&self, method: &str, params_json: &str) -> Result<String, String> {
        if method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(format!("invalid JSON-RPC method name '{}'", method));
        }
        if self.auth_header.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("RPC auth header contains invalid control characters".to_string());
        }
        let t0 = Instant::now();
        let body = format!(
            "{{\"jsonrpc\":\"1.0\",\"id\":\"mc-idx\",\"method\":\"{}\",\"params\":{}}}",
            method, params_json
        );
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.addr,
            self.auth_header,
            body.len(),
            body
        );
        let mut stream = TcpStream::connect_timeout(&self.addr, self.timeout)
            .map_err(|e| format!("RPC connect {} failed: {}", self.addr, e))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let write_res = stream.write_all(req.as_bytes()).and_then(|_| stream.flush());
        let mut req_bytes = req.into_bytes();
        zeroize_bytes(&mut req_bytes);
        write_res.map_err(|e| format!("RPC write failed: {}", e))?;

        let mut raw = Vec::with_capacity(8192);
        let mut chunk = [0u8; 8192];
        loop {
            let remaining = self.timeout.saturating_sub(t0.elapsed());
            if remaining.is_zero() {
                return Err("RPC response exceeded wall-clock timeout".to_string());
            }
            let _ = stream.set_read_timeout(Some(remaining));
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("RPC read failed: {}", e))?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > MAX_RPC_RESPONSE_BYTES {
                return Err("RPC response exceeded 32 MiB cap".to_string());
            }
            raw.extend_from_slice(&chunk[..n]);
        }

        let (status_code, decoded_body) = parse_rpc_http_response(&raw, MAX_RPC_RESPONSE_BYTES)?;

        if status_code != 200 {
            return Err(format!(
                "RPC {} returned HTTP {}: {}",
                method,
                status_code,
                decoded_body.trim()
            ));
        }
        if let Some(err_val) = extract_top_level_json_raw(&decoded_body, "error") {
            if !is_exact_json_null(err_val.as_bytes()) {
                return Err(format!("RPC {} error: {}", method, decoded_body.trim()));
            }
        }
        Ok(decoded_body)
    }

    /// Forward a raw JSON-RPC request body to the upstream Bitcoin Core node and return
    /// `(http_status_code, decoded_json_body)` without re-encoding.
    pub fn forward_raw(&self, body: &[u8]) -> Result<(u16, String), String> {
        if self.auth_header.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("RPC auth header contains invalid control characters".to_string());
        }
        let t0 = Instant::now();
        let header = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.addr,
            self.auth_header,
            body.len(),
        );
        let mut stream = TcpStream::connect_timeout(&self.addr, self.timeout)
            .map_err(|e| format!("RPC connect {} failed: {}", self.addr, e))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        let write_res = stream
            .write_all(header.as_bytes())
            .and_then(|_| stream.write_all(body))
            .and_then(|_| stream.flush());
        let mut hdr_bytes = header.into_bytes();
        zeroize_bytes(&mut hdr_bytes);
        write_res.map_err(|e| format!("RPC forward write failed: {}", e))?;

        let mut raw = Vec::with_capacity(4096);
        let mut chunk = [0u8; 8192];
        loop {
            let remaining = self.timeout.saturating_sub(t0.elapsed());
            if remaining.is_zero() {
                return Err("RPC forward response exceeded wall-clock timeout".to_string());
            }
            let _ = stream.set_read_timeout(Some(remaining));
            let n = stream
                .read(&mut chunk)
                .map_err(|e| format!("RPC forward read failed: {}", e))?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > MAX_RPC_RESPONSE_BYTES {
                return Err("RPC response exceeded 32 MiB cap".to_string());
            }
            raw.extend_from_slice(&chunk[..n]);
        }

        parse_rpc_http_response(&raw, MAX_RPC_RESPONSE_BYTES)
    }

    pub fn get_block_count(&self) -> Result<u32, String> {
        let resp = self.call("getblockcount", "[]")?;
        let raw = extract_json_raw(&resp, "result").ok_or("missing result in getblockcount")?;
        let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
        digits
            .parse::<u32>()
            .map_err(|_| format!("invalid getblockcount result '{}'", digits))
    }

    pub fn get_block_hash(&self, height: u32) -> Result<String, String> {
        let resp = self.call("getblockhash", &format!("[{}]", height))?;
        extract_json_str(&resp, "result").ok_or_else(|| "missing result in getblockhash".to_string())
    }

    /// Fetch block `block_hash` at verbosity 3 (`prevout` included) and extract all
    /// Omni Class C transactions in block order.
    pub fn fetch_block_omni_txs(
        &self,
        block_hash: &str,
        network: Network,
        block_height: u32,
    ) -> Result<Vec<ParsedOmniTx>, String> {
        let (_prev, txs) = self.fetch_block_omni_txs_with_prev(block_hash, network, block_height)?;
        Ok(txs)
    }

    /// Fetch block `block_hash` at verbosity 3 and return `(previousblockhash, txs)` so
    /// callers can verify strict parent-hash continuity before connecting the block.
    pub fn fetch_block_omni_txs_with_prev(
        &self,
        block_hash: &str,
        network: Network,
        block_height: u32,
    ) -> Result<(Option<String>, Vec<ParsedOmniTx>), String> {
        let (prev, _time, events) =
            self.fetch_block_omni_txs_with_meta(block_hash, network, block_height)?;
        let txs = events
            .into_iter()
            .filter_map(|e| match e {
                BlockEvent::Omni(tx) => Some(tx),
                _ => None,
            })
            .collect();
        Ok((prev, txs))
    }

    /// Fetch block `block_hash` at verbosity 3 and return `(previousblockhash, block_time, txs)`.
    pub fn fetch_block_omni_txs_with_meta(
        &self,
        block_hash: &str,
        network: Network,
        block_height: u32,
    ) -> Result<(Option<String>, u64, Vec<BlockEvent>), String> {
        let resp = self.call("getblock", &format!("[\"{}\",3]", block_hash))?;
        let res_obj = extract_top_level_json_raw(&resp, "result")
            .ok_or("missing result object in getblock response")?;
        let prev = extract_top_level_json_str(res_obj, "previousblockhash");
        let raw_time = extract_top_level_json_raw(res_obj, "time")
            .ok_or("missing 'time' field in getblock response")?;
        let token_end = raw_time
            .find(|c: char| matches!(c, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n'))
            .unwrap_or(raw_time.len());
        let time_token = &raw_time[..token_end];
        if time_token.is_empty() || !time_token.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("malformed block 'time' scalar '{}'", time_token));
        }
        let block_time = time_token
            .parse::<u64>()
            .map_err(|_| format!("block 'time' integer overflow '{}'", time_token))?;
        if block_time == 0 {
            return Err("block 'time' must be non-zero".to_string());
        }
        let events = parse_getblock_v3_block_events(&resp, network, block_height)?;
        Ok((prev, block_time, events))
    }

    /// Kept so older call sites can still pass a Class C flag. Live sync resolves
    /// `FEATURE_CLASS_C` per transaction, so the flag is ignored.
    pub fn fetch_block_omni_txs_with_meta_class_c(
        &self,
        block_hash: &str,
        network: Network,
        block_height: u32,
        _class_c_enabled: bool,
    ) -> Result<(Option<String>, u64, Vec<BlockEvent>), String> {
        self.fetch_block_omni_txs_with_meta(block_hash, network, block_height)
    }

    /// Query `omnicored`'s `omni_getbalance(address, property_id)` for differential verification.
    pub fn omni_get_balance(&self, address: &str, property_id: u32) -> Result<(String, String), String> {
        let (bal, res, _frz) = self.omni_get_balance_full(address, property_id)?;
        Ok((bal, res))
    }

    /// Query `omnicored`'s `omni_getbalance(address, property_id)` returning `(balance, reserved, frozen)`.
    pub fn omni_get_balance_full(
        &self,
        address: &str,
        property_id: u32,
    ) -> Result<(String, String, String), String> {
        let resp = self.call(
            "omni_getbalance",
            &format!("[\"{}\",{}]", address, property_id),
        )?;
        let res_obj = extract_top_level_json_raw(&resp, "result")
            .ok_or("missing result in omni_getbalance")?;
        let bal = extract_top_level_json_str(res_obj, "balance")
            .ok_or("missing balance in omni_getbalance")?;
        let reserved =
            extract_top_level_json_str(res_obj, "reserved").unwrap_or_else(|| "0".to_string());
        let frozen =
            extract_top_level_json_str(res_obj, "frozen").unwrap_or_else(|| "0".to_string());
        Ok((bal, reserved, frozen))
    }

    /// Query `omnicored`'s `omni_getallbalancesforid(property_id)` for bidirectional parity verification.
    pub fn omni_get_all_balances_for_id(
        &self,
        property_id: u32,
    ) -> Result<Vec<(String, String, String)>, String> {
        let resp = self.call("omni_getallbalancesforid", &format!("[{}]", property_id))?;
        let arr_rest = extract_top_level_json_raw(&resp, "result")
            .ok_or("missing result in omni_getallbalancesforid")?
            .strip_prefix('[')
            .ok_or("omni_getallbalancesforid result is not an array")?;
        let mut out = Vec::new();
        for obj in iter_json_array_objects(arr_rest)? {
            let addr = extract_top_level_json_str(obj, "address")
                .ok_or("missing address in omni_getallbalancesforid")?;
            let bal = extract_top_level_json_str(obj, "balance")
                .ok_or("missing balance in omni_getallbalancesforid")?;
            let res =
                extract_top_level_json_str(obj, "reserved").unwrap_or_else(|| "0".to_string());
            out.push((addr, bal, res));
        }
        Ok(out)
    }
}

/// Parse a Bitcoin Core `getblock(hash, 3)` JSON response into `Vec<ParsedOmniTx>`
/// for the block at `block_height` (used for the allow-list gates in
/// [`parse_class_c_tx`]).
pub fn parse_getblock_v3_omni_txs(
    block_json: &str,
    network: Network,
    block_height: u32,
) -> Result<Vec<ParsedOmniTx>, String> {
    let class_c_enabled = default_class_c_enabled(network, block_height);
    Ok(parse_getblock_v3_block_events(block_json, network, block_height)?
        .into_iter()
        .filter_map(|e| match e {
            BlockEvent::Omni(tx) => Some(tx),
            BlockEvent::Candidate(tx) if class_c_enabled => tx.class_c,
            _ => None,
        })
        .collect())
}

fn json_btc_to_sats(raw: &str) -> Option<u64> {
    let token_end = raw
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(raw.len());
    let raw = &raw[..token_end];
    let (whole, frac) = match raw.split_once('.') {
        Some((w, f)) => (w, f),
        None => (raw, ""),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !frac.bytes().all(|b| b.is_ascii_digit()) || frac.len() > 8 {
        return None;
    }
    let mut frac_pad = frac.to_string();
    while frac_pad.len() < 8 {
        frac_pad.push('0');
    }
    let w: u64 = whole.parse().ok()?;
    let f: u64 = frac_pad.parse().ok()?;
    w.checked_mul(100_000_000)?.checked_add(f)
}

/// Parse every non-coinbase transaction in a `getblock(..., 3)` result into
/// Class C payloads, Exodus purchases, and Class A DEx payments.
fn default_class_c_enabled(network: Network, block_height: u32) -> bool {
    crate::state::OmniState::new(network).feature_active(crate::dex::FEATURE_CLASS_C, block_height)
}

pub fn parse_getblock_v3_block_events(
    block_json: &str,
    network: Network,
    block_height: u32,
) -> Result<Vec<BlockEvent>, String> {
    let tx_arr_rest = extract_json_raw(block_json, "tx")
        .ok_or("missing tx array in getblock response")?
        .strip_prefix('[')
        .ok_or("tx field is not a JSON array")?;

    let mut out = Vec::new();
    for tx_obj in iter_json_array_objects(tx_arr_rest)? {
        let vin_rest =
            match extract_top_level_json_raw(tx_obj, "vin").and_then(|r| r.strip_prefix('[')) {
                Some(r) => r,
                None => continue,
            };
        let vin_objs = iter_json_array_objects(vin_rest)?;
        let Some(vin0) = vin_objs.first() else {
            continue;
        };
        if extract_top_level_json_raw(vin0, "coinbase").is_some() {
            continue;
        }
        let Some(tx_hex) = extract_top_level_json_str(tx_obj, "hex") else {
            continue;
        };
        let raw_tx = hex::decode(&tx_hex).map_err(|e| format!("invalid tx hex: {}", e))?;
        let tx = Transaction::deserialize(&raw_tx)
            .map_err(|e| format!("Transaction::deserialize failed: {}", e))?;

        let has_class_c_marker =
            mastercoin_wire::script::extract_tx_omni_class_c_payload(&tx).is_some();
        let mut vin_prevouts = Vec::with_capacity(vin_objs.len());
        for vin in &vin_objs {
            vin_prevouts.push(vin_prevout_spk(vin)?);
        }
        let class_c_sender = if has_class_c_marker {
            class_c_sender_from_prevouts(&vin_prevouts, tx.outputs.len(), network, block_height)
        } else {
            None
        };
        let class_ab_sender = class_ab_sender(&vin_objs, network, block_height)?;
        if class_c_sender.is_none() && class_ab_sender.is_none() {
            continue;
        }

        let mut fee_paid = 0u64;
        let mut in_sum = 0u64;
        for vin in &vin_objs {
            if let Some(prev) = extract_top_level_json_raw(vin, "prevout") {
                if let Some(val) = extract_top_level_json_raw(prev, "value") {
                    if let Some(sats) = json_btc_to_sats(val.trim()) {
                        in_sum = in_sum.saturating_add(sats);
                    }
                }
            }
        }
        let out_sum: u64 = tx.outputs.iter().map(|o| o.value).sum();
        if in_sum >= out_sum {
            fee_paid = in_sum - out_sum;
        }

        let mut class_c = None;
        if let Some(sender) = class_c_sender.clone() {
            if let Ok(Some(mut parsed)) = parse_class_c_tx(&tx, sender, network, block_height) {
                parsed.fee_paid = fee_paid;
                class_c = Some(parsed);
            }
        }

        let sale = crowdsale_address(network, block_height);
        let exo = exodus_address(network);
        let invested = first_crowdsale_investment(&tx, sale, network);
        let mut payments = Vec::new();
        let mut has_exodus = false;
        let has_money = invested.is_some();
        let invested = invested.unwrap_or(0);
        let mut has_multisig = false;
        for (vout, outp) in tx.outputs.iter().enumerate() {
            if is_multisig_script(&outp.script_pubkey) {
                has_multisig = true;
            }
            if let Some(addr) = script_pubkey_to_address(&outp.script_pubkey, network) {
                if addr.encode() == exo {
                    has_exodus = true;
                    continue;
                }
            }
            // `HandleDExPayments` pays every `ExtractOmniDestination` output
            // except Exodus (`omnicore.cpp:1356-1366`), including QSB where allowed.
            let Some(encoded) =
                crate::parse::omni_output_address(&outp.script_pubkey, network, block_height)
            else {
                continue;
            };
            payments.push((vout as u32, encoded, outp.value));
        }

        // `parseTransaction` returns 1 only for Class A with an empty packet
        // (`omnicore.cpp`). Class B and Class A data packets do not settle DEx.
        let class_a = (has_exodus || has_money) && !(has_exodus && has_multisig);
        let class_a_empty_packet =
            class_a && !class_a_has_packet(&tx, network, block_height, exo) && !payments.is_empty();
        out.push(BlockEvent::Candidate(crate::parse::ParsedBlockTx {
            has_class_c_marker,
            class_c_sender,
            class_c,
            class_ab_sender,
            invested_sats: invested,
            dex_payment_txid: tx.txid_hex(),
            dex_outputs: payments,
            class_a_empty_packet,
        }));
    }
    Ok(out)
}

/// First output paying the crowdsale address, matching `HandleExodusPurchase`
/// (`omnicore.cpp:1385-1391`): `ExtractDestination` and then `break`, even if
/// that output's value is zero. A later non-zero payment to the same address
/// is ignored.
fn first_crowdsale_investment(tx: &Transaction, sale: &str, network: Network) -> Option<u64> {
    for outp in &tx.outputs {
        let Some(addr) = script_pubkey_to_address(&outp.script_pubkey, network) else {
            continue;
        };
        if addr.encode() == sale {
            return Some(outp.value);
        }
    }
    None
}

fn vin_prevout_spk(vin: &str) -> Result<Vec<u8>, String> {
    let prevout_obj = extract_top_level_json_raw(vin, "prevout")
        .ok_or("missing vin.prevout (requires bitcoind/omnicored verbosity=3)")?;
    let spk_obj = extract_top_level_json_raw(prevout_obj, "scriptPubKey")
        .ok_or("missing vin.prevout.scriptPubKey")?;
    let spk_hex = extract_top_level_json_str(spk_obj, "hex")
        .ok_or("missing vin.prevout.scriptPubKey.hex")?;
    hex::decode(&spk_hex).map_err(|e| format!("invalid prevout spk hex: {}", e))
}

/// QSB inputs are allowed on testnet/regtest from height 0 and never on mainnet
/// (`rules.cpp` `QSB_BLOCK`).
fn qsb_inputs_allowed(network: Network, _block_height: u32) -> bool {
    network != Network::Mainnet
}

fn input_sender_address(spk: &[u8], network: Network, block_height: u32) -> Option<String> {
    if let Some(addr) = script_pubkey_to_address(spk, network) {
        if is_allowed_input_type(&addr.kind, network, block_height) {
            return Some(addr.encode());
        }
        return None;
    }
    if !qsb_inputs_allowed(network, block_height) {
        return None;
    }
    let rec = mastercoin_wire::recognize_qsb_bare(spk)?;
    mastercoin_wire::encode_qsb_address(&rec.qsb_id, network).ok()
}

/// Class C sender selection from `parseTransaction` (`omnicore.cpp:940-993`).
/// Default is `vin[0]`. When QSB inputs are allowed, exactly one `QSB_BARE`
/// input becomes the sender if its index is `>= vout` count; two or more QSB
/// inputs, or a QSB input inside the output range, fail closed.
fn class_c_sender_from_prevouts(
    prevouts: &[Vec<u8>],
    vout_count: usize,
    network: Network,
    block_height: u32,
) -> Option<String> {
    let mut vin_n = 0usize;
    if qsb_inputs_allowed(network, block_height) {
        let mut qsb_count = 0usize;
        let mut qsb_vin_idx = 0usize;
        for (i, spk) in prevouts.iter().enumerate() {
            if mastercoin_wire::recognize_qsb_bare(spk).is_some() {
                qsb_count += 1;
                qsb_vin_idx = i;
            }
        }
        if qsb_count > 1 {
            return None;
        }
        if qsb_count == 1 {
            if qsb_vin_idx < vout_count {
                return None;
            }
            vin_n = qsb_vin_idx;
        }
    }
    let spk = prevouts.get(vin_n)?;
    input_sender_address(spk, network, block_height)
}

fn class_ab_sender(
    vin_objs: &[&str],
    network: Network,
    block_height: u32,
) -> Result<Option<String>, String> {
    let mut sums: BTreeMap<String, u64> = BTreeMap::new();
    for vin in vin_objs {
        let prevout_obj = extract_top_level_json_raw(vin, "prevout")
            .ok_or("missing vin.prevout (requires bitcoind/omnicored verbosity=3)")?;
        let spk_obj = extract_top_level_json_raw(prevout_obj, "scriptPubKey")
            .ok_or("missing vin.prevout.scriptPubKey")?;
        let spk_hex = extract_top_level_json_str(spk_obj, "hex")
            .ok_or("missing vin.prevout.scriptPubKey.hex")?;
        let spk_bytes =
            hex::decode(&spk_hex).map_err(|e| format!("invalid prevout spk hex: {}", e))?;
        let Some(sender) = input_sender_address(&spk_bytes, network, block_height) else {
            return Ok(None);
        };
        let sats = extract_top_level_json_raw(prevout_obj, "value")
            .and_then(|v| json_btc_to_sats(v.trim()))
            .unwrap_or(0);
        let entry = sums.entry(sender).or_insert(0);
        *entry = entry.saturating_add(sats);
    }
    let mut best: Option<(String, u64)> = None;
    for (addr, sum) in sums {
        match &best {
            Some((_, best_sum)) if sum <= *best_sum => {}
            _ => best = Some((addr, sum)),
        }
    }
    // C++ leaves the sender empty and returns -5 when no input sum is positive
    // (`omnicore.cpp:928-936,1002-1007`).
    Ok(best.and_then(|(addr, sum)| if sum > 0 { Some(addr) } else { None }))
}

fn read_script_push(spk: &[u8], pos: usize) -> Option<(usize, usize)> {
    let op = *spk.get(pos)?;
    if (1..=75).contains(&op) {
        let len = op as usize;
        let start = pos + 1;
        let end = start.checked_add(len)?;
        if end > spk.len() {
            return None;
        }
        return Some((len, end));
    }
    if op == 0x4c {
        let len = *spk.get(pos + 1)? as usize;
        let start = pos + 2;
        let end = start.checked_add(len)?;
        if end > spk.len() {
            return None;
        }
        return Some((len, end));
    }
    if op == 0x4d {
        let len = u16::from_le_bytes([*spk.get(pos + 1)?, *spk.get(pos + 2)?]) as usize;
        let start = pos + 3;
        let end = start.checked_add(len)?;
        if end > spk.len() {
            return None;
        }
        return Some((len, end));
    }
    if op == 0x4e {
        let len = u32::from_le_bytes([
            *spk.get(pos + 1)?,
            *spk.get(pos + 2)?,
            *spk.get(pos + 3)?,
            *spk.get(pos + 4)?,
        ]) as usize;
        let start = pos + 5;
        let end = start.checked_add(len)?;
        if end > spk.len() {
            return None;
        }
        return Some((len, end));
    }
    None
}

fn is_multisig_script(spk: &[u8]) -> bool {
    // `omnicored` `SafeSolver` MULTISIG: `OP_M <33..=65-byte pushes...> OP_N OP_CHECKMULTISIG`.
    // Pushes may use direct opcodes or `OP_PUSHDATA1/2/4`. Counts are `OP_1..=OP_16`.
    if spk.len() < 4 || spk[spk.len() - 1] != 0xae {
        return false;
    }
    let m = spk[0];
    if !(0x51..=0x60).contains(&m) {
        return false;
    }
    let mut pos = 1usize;
    let mut keys = 0u8;
    while let Some((len, next)) = read_script_push(spk, pos) {
        if !(33..=65).contains(&len) {
            break;
        }
        pos = next;
        keys = keys.saturating_add(1);
        if keys > 16 {
            return false;
        }
    }
    if pos + 1 >= spk.len() {
        return false;
    }
    let n = spk[pos];
    pos + 2 == spk.len()
        && (0x51..=0x60).contains(&n)
        && keys == n - 0x50
        && m - 0x50 <= keys
}

/// `GetScriptPushes` (`script.cpp:69-98`) with `fSkipFirst = false`.
/// Witness programs contribute the program bytes; other scripts contribute
/// each pushed data element as hex.
fn get_script_pushes(spk: &[u8]) -> Vec<String> {
    if let Some(program) = witness_program(spk) {
        return vec![hex::encode(program)];
    }
    let mut pushes = Vec::new();
    let mut pc = 0usize;
    while pc < spk.len() {
        let op = spk[pc];
        pc += 1;
        let data: &[u8] = if op == 0x00 {
            &[]
        } else if (0x01..=0x4b).contains(&op) {
            let len = op as usize;
            if pc + len > spk.len() {
                break;
            }
            let data = &spk[pc..pc + len];
            pc += len;
            data
        } else if op == 0x4c {
            if pc >= spk.len() {
                break;
            }
            let len = spk[pc] as usize;
            pc += 1;
            if pc + len > spk.len() {
                break;
            }
            let data = &spk[pc..pc + len];
            pc += len;
            data
        } else if op == 0x4d {
            if pc + 2 > spk.len() {
                break;
            }
            let len = u16::from_le_bytes([spk[pc], spk[pc + 1]]) as usize;
            pc += 2;
            if pc + len > spk.len() {
                break;
            }
            let data = &spk[pc..pc + len];
            pc += len;
            data
        } else if op == 0x4e {
            if pc + 4 > spk.len() {
                break;
            }
            let len = u32::from_le_bytes([spk[pc], spk[pc + 1], spk[pc + 2], spk[pc + 3]]) as usize;
            pc += 4;
            if pc + len > spk.len() {
                break;
            }
            let data = &spk[pc..pc + len];
            pc += len;
            data
        } else {
            continue;
        };
        pushes.push(hex::encode(data));
    }
    pushes
}

fn witness_program(spk: &[u8]) -> Option<&[u8]> {
    if spk.len() < 4 || spk.len() > 42 {
        return None;
    }
    let version_ok = spk[0] == 0x00 || (0x51..=0x60).contains(&spk[0]);
    if !version_ok {
        return None;
    }
    let len = spk[1] as usize;
    if !(2..=40).contains(&len) || spk.len() != len + 2 {
        return None;
    }
    let program = &spk[2..];
    let version = if spk[0] == 0x00 { 0 } else { spk[0] - 0x50 };
    if (version == 0 && (program.len() == 20 || program.len() == 32))
        || (version == 1 && program.len() == 32)
    {
        Some(program)
    } else {
        None
    }
}

fn script_push_seq(script_hex: &str) -> u8 {
    if script_hex.len() < 2 {
        return 0;
    }
    u8::from_str_radix(&script_hex[0..2], 16).unwrap_or(0)
}

/// Class A packet detection ported from `parseTransaction`
/// (`omnicore.cpp:1010-1133`). `parseTransaction` returns 1 only when this
/// sequence leaves `packet_size == 0` (`omnicore.cpp:1328-1330`).
fn class_a_has_packet(
    tx: &Transaction,
    network: Network,
    block_height: u32,
    exo: &str,
) -> bool {
    let mut script_data = Vec::new();
    let mut address_data = Vec::new();
    let mut value_data = Vec::new();

    for outp in &tx.outputs {
        let Some(encoded) = omni_output_address(&outp.script_pubkey, network, block_height) else {
            continue;
        };
        if encoded == exo {
            continue;
        }
        if script_pubkey_to_address(&outp.script_pubkey, network).is_none() {
            // QSB_BARE: empty placeholder keeps the three vectors aligned.
            script_data.push(String::new());
        } else {
            script_data.extend(get_script_pushes(&outp.script_pubkey));
        }
        address_data.push(encoded);
        value_data.push(outp.value);
    }

    let mut data_address = String::new();
    let mut data_seq = 0xffu8;
    let mut data_value = 0u64;
    let class_a_count = script_data
        .len()
        .min(address_data.len())
        .min(value_data.len());

    // Step 1: locate the data packet.
    for k in 0..class_a_count {
        if script_data[k].len() < 18 {
            continue;
        }
        let peek = &script_data[k][2..18];
        let seq = script_push_seq(&script_data[k]);
        if peek == "0000000000000001" || peek == "0000000000000002" {
            if data_address.is_empty() {
                data_address = address_data[k].clone();
                data_seq = seq;
                data_value = value_data[k];
            } else {
                data_address.clear();
                break;
            }
        }
    }

    let mut ref_address = String::new();
    if !data_address.is_empty() {
        // Step 2: reference whose sequence number is data seq + 1.
        let expected = data_seq.wrapping_add(1);
        for k in 0..class_a_count {
            if script_data[k].len() < 2 {
                continue;
            }
            let seq = script_push_seq(&script_data[k]);
            if address_data[k] != data_address && address_data[k] != exo && seq == expected {
                if ref_address.is_empty() {
                    ref_address = address_data[k].clone();
                } else {
                    ref_address.clear();
                    break;
                }
            }
        }

        let mut exodus_values = Vec::new();
        for outp in &tx.outputs {
            if let Some(addr) = script_pubkey_to_address(&outp.script_pubkey, network) {
                if addr.encode() == exo {
                    exodus_values.push(outp.value);
                }
            }
        }

        // Step 3: matching output amounts. The inner `break` leaves only the
        // ExodusValues loop (`omnicore.cpp:1098-1114`).
        if ref_address.is_empty() {
            for k in 0..class_a_count {
                if address_data[k] != data_address
                    && address_data[k] != exo
                    && data_value == value_data[k]
                {
                    for exodus_val in &exodus_values {
                        if value_data[k] == *exodus_val {
                            if ref_address.is_empty() {
                                ref_address = address_data[k].clone();
                            } else {
                                ref_address.clear();
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if ref_address.is_empty() {
        data_address.clear();
    }
    !data_address.is_empty()
}

fn iter_json_array_objects<'a>(arr_after_bracket: &'a str) -> Result<Vec<&'a str>, String> {
    let mut objs = Vec::new();
    let mut in_str = false;
    let mut escape = false;
    let mut depth: usize = 0;
    let mut start: Option<usize> = None;

    for (idx, ch) in arr_after_bracket.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => {
                if depth == 0 {
                    start = Some(idx);
                }
                depth += 1;
            }
            '}' => {
                if depth == 0 {
                    return Err("malformed JSON object in array".to_string());
                }
                depth -= 1;
                if depth == 0 {
                    if let Some(s) = start.take() {
                        objs.push(&arr_after_bracket[s..=idx]);
                    }
                }
            }
            ']' if depth == 0 => return Ok(objs),
            _ => {}
        }
    }
    Err("unterminated JSON array".to_string())
}

fn extract_json_raw<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{}\"", key);
    let mut search_from = 0usize;
    while let Some(rel) = json[search_from..].find(&needle) {
        let abs = search_from + rel;
        let after = &json[abs + needle.len()..];
        let trimmed = after.trim_start();
        if let Some(rest) = trimmed.strip_prefix(':') {
            return Some(rest.trim_start());
        }
        search_from = abs + needle.len();
    }
    None
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let rest = extract_json_raw(json, key)?;
    parse_json_str_prefix(rest)
}

fn parse_json_str_prefix(rest: &str) -> Option<String> {
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => {
                if let Some(esc) = chars.next() {
                    out.push(esc);
                }
            }
            other => out.push(other),
        }
    }
    None
}

/// Extract the value slice for `key` ONLY at the top level (depth 1) of a JSON object `{...}`,
/// avoiding accidental matches against nested fields with the same key (e.g. `vin[].scriptSig.hex`
/// vs top-level `tx.hex`).
pub(crate) fn extract_top_level_json_raw<'a>(obj: &'a str, key: &str) -> Option<&'a str> {
    let mut depth: usize = 0;
    let mut in_str = false;
    let mut escape = false;
    let mut str_start: Option<usize> = None;

    for (idx, ch) in obj.char_indices() {
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
                if depth == 1 {
                    if let Some(start) = str_start.take() {
                        let candidate = &obj[start..idx];
                        if candidate == key {
                            let after = obj[idx + 1..].trim_start();
                            if let Some(rest) = after.strip_prefix(':') {
                                return Some(rest.trim_start());
                            }
                        }
                    }
                } else {
                    str_start = None;
                }
            }
            continue;
        }
        match ch {
            '"' => {
                in_str = true;
                if depth == 1 {
                    str_start = Some(idx + 1);
                }
            }
            '{' | '[' => depth += 1,
            '}' | ']' => {
                if depth == 0 {
                    break;
                }
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    None
}

pub(crate) fn extract_top_level_json_str(obj: &str, key: &str) -> Option<String> {
    let rest = extract_top_level_json_raw(obj, key)?;
    parse_json_str_prefix(rest)
}

pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn is_exact_json_null(rest: &[u8]) -> bool {
    if !rest.starts_with(b"null") {
        return false;
    }
    match rest.get(4) {
        None => true,
        Some(b) => matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'),
    }
}

pub(crate) fn parse_rpc_http_response(
    raw: &[u8],
    max_body_bytes: usize,
) -> Result<(u16, String), String> {
    let header_end = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from RPC".to_string())?;
    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "non-UTF8 HTTP headers from RPC".to_string())?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    if status_line.contains('\r') || status_line.contains('\n') {
        return Err("bare CR/LF in RPC HTTP status line".to_string());
    }
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| "invalid HTTP status line from RPC".to_string())?;

    let mut is_chunked = false;
    let mut has_content_length = false;
    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err("bare CR/LF in RPC HTTP header".to_string());
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            }
        }
    }
    if is_chunked && has_content_length {
        return Err("ambiguous RPC response: both transfer-encoding and content-length".to_string());
    }

    let body_bytes = &raw[header_end + 4..];
    let assembled_bytes = if is_chunked {
        decode_chunked_bytes(body_bytes)?
    } else {
        if body_bytes.len() > max_body_bytes {
            return Err("RPC response body exceeded safety cap".to_string());
        }
        body_bytes.to_vec()
    };
    let decoded_body = String::from_utf8(assembled_bytes)
        .map_err(|_| "non-UTF8 JSON body from RPC".to_string())?;
    Ok((status_code, decoded_body))
}

/// Decode an HTTP/1.1 `Transfer-Encoding: chunked` body on raw bytes (RFC 9112 §7.1),
/// stripping optional `;ext=val` chunk extensions, requiring a clean terminal `0\r\n\r\n`
/// without trailing smuggled data, and preserving multi-byte UTF-8 sequences split across chunks.
pub fn decode_chunked_bytes(body: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = body;
    loop {
        let Some(crlf) = find_subslice(rest, b"\r\n") else {
            return Err("unterminated chunked size line".to_string());
        };
        let size_line = std::str::from_utf8(&rest[..crlf])
            .map_err(|_| "non-UTF8 chunk size line".to_string())?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_size, 16)
            .map_err(|_| format!("invalid chunked encoding size '{}'", hex_size))?;
        let after = &rest[crlf + 2..];
        if size == 0 {
            if after != b"\r\n" {
                return Err("malformed or trailing data after terminal chunk".to_string());
            }
            break;
        }
        if out.len().saturating_add(size) > MAX_RPC_RESPONSE_BYTES {
            return Err("chunked RPC response exceeded 32 MiB cap".to_string());
        }
        let Some(need) = size.checked_add(2) else {
            return Err("chunked size overflow".to_string());
        };
        if after.len() < need || &after[size..need] != b"\r\n" {
            return Err("truncated or malformed chunked response".to_string());
        }
        out.extend_from_slice(&after[..size]);
        rest = &after[need..];
    }
    Ok(out)
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexer_sec1_rpc_client_debug_redacts_auth_and_blocks_smuggling() {
        let client = BitcoinRpcClient::new(
            "127.0.0.1:18332".parse().unwrap(),
            "omniuser",
            "super-secret-rpc-pass",
        );
        let dbg = format!("{:?}", client);
        assert!(!dbg.contains("super-secret-rpc-pass"));
        assert!(!dbg.contains("b21uaXVzZXI")); // base64("omniuser")
        assert!(dbg.contains("<redacted>"));

        // Method injection rejected before connecting
        assert!(client.call("getblockcount\",\"injected\":1", "[]").is_err());

        // Smuggled / ambiguous upstream responses rejected
        let te_cl = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert!(parse_rpc_http_response(te_cl, 4096).is_err());

        let bare_lf = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\nContent-Length: 2\r\n\r\n{}";
        assert!(parse_rpc_http_response(bare_lf, 4096).is_err());

        assert!(decode_chunked_bytes(b"2\r\n{}\r\n0\r\n\r\nSMUGGLED").is_err());
        assert!(decode_chunked_bytes(b"2\r\n{}\r\n0\r\n").is_err());
        assert_eq!(decode_chunked_bytes(b"2\r\n{}\r\n0\r\n\r\n").unwrap(), b"{}");

        // Exact null token boundary check
        assert!(is_exact_json_null(b"null}"));
        assert!(is_exact_json_null(b"null,"));
        assert!(!is_exact_json_null(b"nullify}"));
    }

    #[test]
    fn op_return_ending_in_checkmultisig_is_not_class_b() {
        let mut op_return = vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xae];
        assert!(!is_multisig_script(&op_return));
        op_return.clear();
        // 1-of-1 bare multisig: OP_1 <33-byte key> OP_1 OP_CHECKMULTISIG
        let mut ms = vec![0x51, 33];
        ms.extend_from_slice(&[0x02; 33]);
        ms.extend_from_slice(&[0x51, 0xae]);
        assert!(is_multisig_script(&ms));
        // SafeSolver accepts OP_PUSHDATA1 key pushes and 34-byte slots.
        let mut pushdata = vec![0x51, 0x4c, 33];
        pushdata.extend_from_slice(&[0x02; 33]);
        pushdata.extend_from_slice(&[0x51, 0xae]);
        assert!(is_multisig_script(&pushdata));
        let mut slot34 = vec![0x51, 34];
        slot34.extend_from_slice(&[0x11; 34]);
        slot34.extend_from_slice(&[0x51, 0xae]);
        assert!(is_multisig_script(&slot34));
    }

    fn p2pkh_script(tag: u8, network: Network) -> Vec<u8> {
        mastercoin_wire::Address::p2pkh_from_pubkey(&[tag; 33], network).script_pubkey()
    }

    fn synthetic_qsb_script() -> Vec<u8> {
        let mut s = Vec::new();
        s.push(71);
        s.extend_from_slice(&[0x00u8; 71]);
        s.extend_from_slice(&[0x78, 0xad, 0xa6, 0x7c, 0xad]);
        for i in 0..40 {
            s.push(20);
            for j in 0..20 {
                s.push(((i * 20 + j) & 0xff) as u8);
            }
        }
        while s.len() < 6000 {
            s.push(64);
            s.extend_from_slice(&[0x01u8; 64]);
        }
        s
    }

    #[test]
    fn first_zero_value_crowdsale_output_blocks_later_payment() {
        let network = Network::Regtest;
        let sale = crate::dex::crowdsale_address(network, 200);
        let sale_spk = mastercoin_wire::Address::parse(sale)
            .unwrap()
            .script_pubkey();
        let tx = Transaction {
            version: 2,
            inputs: Vec::new(),
            outputs: vec![
                mastercoin_wire::TxOut {
                    value: 0,
                    script_pubkey: sale_spk.clone(),
                },
                mastercoin_wire::TxOut {
                    value: 100_000,
                    script_pubkey: sale_spk,
                },
            ],
            lock_time: 0,
        };
        assert_eq!(first_crowdsale_investment(&tx, sale, network), Some(0));
    }

    #[test]
    fn class_c_qsb_sender_follows_parse_transaction_rules() {
        let network = Network::Regtest;
        let p2pkh = p2pkh_script(1, network);
        let qsb = synthetic_qsb_script();
        let qsb_addr = mastercoin_wire::encode_qsb_address(
            &mastercoin_wire::recognize_qsb_bare(&qsb).unwrap().qsb_id,
            network,
        )
        .unwrap();

        // One QSB input at index >= vout count becomes the Class C sender.
        assert_eq!(
            class_c_sender_from_prevouts(&[p2pkh.clone(), qsb.clone()], 1, network, 200),
            Some(qsb_addr)
        );
        // QSB input index inside the output range fails closed (`-112`).
        assert_eq!(
            class_c_sender_from_prevouts(&[p2pkh.clone(), qsb.clone()], 2, network, 200),
            None
        );
        // Two QSB inputs fail closed (`-111`).
        assert_eq!(
            class_c_sender_from_prevouts(&[qsb.clone(), qsb.clone()], 1, network, 200),
            None
        );
        // Mainnet never allows QSB inputs (`QSB_BLOCK = NEVER_ACTIVATED_BLOCK`).
        assert_eq!(
            class_c_sender_from_prevouts(&[qsb], 0, Network::Mainnet, 500_000),
            None
        );
        // No QSB input: sender is vin[0].
        assert_eq!(
            class_c_sender_from_prevouts(&[p2pkh.clone()], 1, network, 200),
            input_sender_address(&p2pkh, network, 200)
        );
    }

    fn p2pkh_from_hash(hash: [u8; 20]) -> Vec<u8> {
        let mut spk = vec![0x76, 0xa9, 20];
        spk.extend_from_slice(&hash);
        spk.extend_from_slice(&[0x88, 0xac]);
        spk
    }

    fn class_a_header_hash(seq: u8) -> [u8; 20] {
        let mut hash = [0x11u8; 20];
        hash[0] = seq;
        hash[1..9].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        hash
    }

    fn tx_with_outputs(outputs: Vec<mastercoin_wire::TxOut>) -> Transaction {
        Transaction {
            version: 2,
            inputs: Vec::new(),
            outputs,
            lock_time: 0,
        }
    }

    #[test]
    fn class_a_qsb_step3_collision_clears_packet_and_allows_dex_payment() {
        let network = Network::Regtest;
        let exo = exodus_address(network);
        let exo_spk = mastercoin_wire::Address::parse(exo).unwrap().script_pubkey();
        let value = 10_000u64;
        let tx = tx_with_outputs(vec![
            mastercoin_wire::TxOut {
                value,
                script_pubkey: exo_spk,
            },
            mastercoin_wire::TxOut {
                value,
                script_pubkey: p2pkh_from_hash(class_a_header_hash(1)),
            },
            mastercoin_wire::TxOut {
                value,
                // seq 9 does not match data seq 1 + 1, so Step 2 finds no reference.
                script_pubkey: p2pkh_from_hash({
                    let mut h = [0x22u8; 20];
                    h[0] = 9;
                    h
                }),
            },
            mastercoin_wire::TxOut {
                value,
                script_pubkey: synthetic_qsb_script(),
            },
        ]);
        // Seller and QSB both match the data and Exodus amounts, so Step 3
        // collides (`omnicore.cpp:1100-1109`) and the Class A packet is dropped.
        assert!(!class_a_has_packet(&tx, network, 200, exo));
    }

    #[test]
    fn class_a_qsb_step3_reference_keeps_packet_and_blocks_dex_payment() {
        let network = Network::Regtest;
        let exo = exodus_address(network);
        let exo_spk = mastercoin_wire::Address::parse(exo).unwrap().script_pubkey();
        let dust = 10_000u64;
        let tx = tx_with_outputs(vec![
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: exo_spk,
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(class_a_header_hash(1)),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: synthetic_qsb_script(),
            },
            mastercoin_wire::TxOut {
                value: 5_000_000,
                script_pubkey: p2pkh_from_hash({
                    let mut h = [0x33u8; 20];
                    h[0] = 9;
                    h
                }),
            },
        ]);
        // Only the QSB output matches the data and Exodus amounts, so Step 3
        // selects it as the reference (`omnicore.cpp:1100-1106`) and the packet stays valid.
        assert!(class_a_has_packet(&tx, network, 200, exo));
        // Mainnet never allows QSB outputs, so the same QSB script is invisible
        // and Step 3 finds no reference.
        let main_exo = exodus_address(Network::Mainnet);
        let main_exo_spk = mastercoin_wire::Address::parse(main_exo)
            .unwrap()
            .script_pubkey();
        let main_tx = tx_with_outputs(vec![
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: main_exo_spk,
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(class_a_header_hash(1)),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: synthetic_qsb_script(),
            },
        ]);
        assert!(!class_a_has_packet(
            &main_tx,
            Network::Mainnet,
            500_000,
            main_exo
        ));
    }

    fn synthetic_qsb_script_tagged(tag: u8) -> Vec<u8> {
        let mut s = synthetic_qsb_script();
        // Flip one commitment byte so the full-script QSB id differs.
        if let Some(b) = s.last_mut() {
            *b = tag;
        }
        s
    }

    fn step3_candidate_hash(tag: u8) -> [u8; 20] {
        let mut h = [tag; 20];
        h[0] = 9;
        h
    }

    #[test]
    fn class_a_step3_three_candidates_keep_packet_after_inner_break() {
        let dust = 10_000u64;
        // Regtest: one P2PKH candidate plus two QSB candidates. C++ Step 3
        // clears on the second match, then the third match sets the reference
        // again because `break` leaves only the inner ExodusValues loop.
        let exo = exodus_address(Network::Regtest);
        let exo_spk = mastercoin_wire::Address::parse(exo).unwrap().script_pubkey();
        let tx = tx_with_outputs(vec![
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: exo_spk,
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(class_a_header_hash(1)),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(step3_candidate_hash(0x44)),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: synthetic_qsb_script(),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: synthetic_qsb_script_tagged(0x02),
            },
        ]);
        assert!(class_a_has_packet(&tx, Network::Regtest, 200, exo));

        // Same three-candidate shape with P2PKH only, including mainnet.
        let main_exo = exodus_address(Network::Mainnet);
        let main_exo_spk = mastercoin_wire::Address::parse(main_exo)
            .unwrap()
            .script_pubkey();
        let main_tx = tx_with_outputs(vec![
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: main_exo_spk,
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(class_a_header_hash(1)),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(step3_candidate_hash(0x51)),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(step3_candidate_hash(0x52)),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(step3_candidate_hash(0x53)),
            },
        ]);
        assert!(class_a_has_packet(
            &main_tx,
            Network::Mainnet,
            500_000,
            main_exo
        ));
    }

    #[test]
    fn class_a_step3_duplicate_exodus_values_clear_single_candidate() {
        let dust = 10_000u64;
        let exo = exodus_address(Network::Regtest);
        let exo_spk = mastercoin_wire::Address::parse(exo).unwrap().script_pubkey();
        let tx = tx_with_outputs(vec![
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: exo_spk.clone(),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: exo_spk,
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(class_a_header_hash(1)),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: synthetic_qsb_script(),
            },
        ]);
        // Two equal Exodus values make the single QSB candidate collide with
        // itself on the second inner-loop hit, so the packet is dropped.
        assert!(!class_a_has_packet(&tx, Network::Regtest, 200, exo));

        let main_exo = exodus_address(Network::Mainnet);
        let main_exo_spk = mastercoin_wire::Address::parse(main_exo)
            .unwrap()
            .script_pubkey();
        let main_tx = tx_with_outputs(vec![
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: main_exo_spk.clone(),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: main_exo_spk,
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(class_a_header_hash(1)),
            },
            mastercoin_wire::TxOut {
                value: dust,
                script_pubkey: p2pkh_from_hash(step3_candidate_hash(0x61)),
            },
        ]);
        assert!(!class_a_has_packet(
            &main_tx,
            Network::Mainnet,
            500_000,
            main_exo
        ));
    }
}
