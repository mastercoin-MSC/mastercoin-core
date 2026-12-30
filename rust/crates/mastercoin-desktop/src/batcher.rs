//! Desktop Zero-Fee STARK Batcher & `MCPM2` Privacy Envelope bridge.
//!
//! Routes `/api/v1/batcher/*` from the loopback Desktop UI to:
//! - Local loopback `mastercoin-batcher` daemon (`GET /v1/status`, `POST /v1/submit`,
//!   `GET /v1/receipt/<digest>`, `GET /v1/escape/<digest>`, `POST /v1/sponsor/fund`,
//!   `POST /v1/settle-now`) while keeping `batcher_admin_token` strictly server-side.
//! - Local zero-fee micro-PoW solver (`mastercoin_batcher::solve_pow`) so users can
//!   submit Plonky3 `PrivateTransfer` payloads at **0 satoshis** without manual nonce mining.
//! - `MCPM2` 121-byte view-tag / Janus-proof envelope sealing, fast-path view-tag scanning,
//!   and per-transaction selective disclosure `TxViewKey` verification.
//! - Zero-fee auto-split note hygiene planner (`plan_zero_fee_auto_split`).

use std::net::TcpStream;

use mastercoin_shielded::batcher_envelope::{
    encrypt_envelope_v2, plan_zero_fee_auto_split, scan_envelope_v2_verified,
    solve_pow, verify_tx_view_key, LedgerNetwork, OutputNoteWitness, StarkDigest, TxViewKey,
    ENVELOPE_V2_LEN, MAX_SENDER_TAG_LEN,
};
use mastercoin_shielded::zeroize::zeroize_bytes;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::ux::{escape_json, extract_json_str};
use crate::{http_forward, write_http, write_json_error, DesktopConfig};

/// Maximum HTTP body accepted on `/api/v1/batcher/*` (matches `mastercoin-batcher` 768 KiB cap
/// so max-cap 262,144 B Plonky3 STARK `wire_hex` transfers pass through cleanly).
pub const MAX_BATCHER_BODY_BYTES: usize = 768 * 1024;

/// Maximum micro-PoW iterations performed synchronously on Desktop submit (covers up to ~18 bits).
const DESKTOP_POW_MAX_ITERS: u64 = 16_000_000;

/// Dispatch all `/api/v1/batcher/*` routes.
pub(crate) fn handle_batcher_route(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    method: &str,
    path: &str,
    body: &str,
) -> Result<(), String> {
    match (method, path) {
        ("GET", "/api/v1/batcher/status") => {
            proxy_batcher(stream, cfg, "GET", "/v1/status", &[], None)
        }
        ("POST", "/api/v1/batcher/sponsor/fund") => {
            let Some(sats) = extract_json_u64(body, "sats") else {
                return write_json_error(stream, 400, "missing integer sats");
            };
            let payload = format!(r#"{{"sats":{sats}}}"#);
            proxy_batcher_admin(stream, cfg, "POST", "/v1/sponsor/fund", Some(&payload))
        }
        ("POST", "/api/v1/batcher/l1-deposit/approve") => {
            let Some(dep_raw) = extract_json_str(body, "funding_deposit_id_hex") else {
                return write_json_error(stream, 400, "missing funding_deposit_id_hex");
            };
            let dep_hex = dep_raw.trim();
            match hex::decode(dep_hex) {
                Ok(v) if v.len() == 36 => {}
                _ => {
                    return write_json_error(
                        stream,
                        400,
                        "funding_deposit_id_hex must be 72 hex chars (36 bytes)",
                    );
                }
            }
            let Some(acct_raw) = extract_json_str(body, "account_pubkey_hex") else {
                return write_json_error(stream, 400, "missing account_pubkey_hex");
            };
            let acct_hex = acct_raw.trim();
            match hex::decode(acct_hex) {
                Ok(v) if v.len() == 33 => {}
                _ => {
                    return write_json_error(
                        stream,
                        400,
                        "account_pubkey_hex must be 66 hex chars (33 bytes compressed pubkey)",
                    );
                }
            }
            let Some(asset_u64) = extract_json_u64(body, "asset") else {
                return write_json_error(stream, 400, "missing integer asset");
            };
            let Ok(asset) = u32::try_from(asset_u64) else {
                return write_json_error(stream, 400, "asset exceeds u32::MAX");
            };
            let Some(amount) = extract_json_u64(body, "amount") else {
                return write_json_error(stream, 400, "missing integer amount");
            };
            let payload = format!(
                r#"{{"funding_deposit_id_hex":"{}","account_pubkey_hex":"{}","asset":{},"amount":{}}}"#,
                escape_json(dep_hex),
                escape_json(acct_hex),
                asset,
                amount
            );
            proxy_batcher_admin(stream, cfg, "POST", "/v1/l1-deposit/approve", Some(&payload))
        }
        ("POST", "/api/v1/batcher/submit-zero-fee") => handle_submit_zero_fee(stream, cfg, body),
        ("POST", "/api/v1/batcher/settle-now") => handle_settle_now(stream, cfg, body),
        ("GET", p) if p.starts_with("/api/v1/batcher/receipt/") => {
            let digest_hex = p.trim_start_matches("/api/v1/batcher/receipt/");
            if !is_valid_digest_hex(digest_hex) {
                return write_json_error(stream, 400, "receipt digest must be 64 hex chars");
            }
            let target = format!("/v1/receipt/{digest_hex}");
            proxy_batcher(stream, cfg, "GET", &target, &[], None)
        }
        ("GET", p) if p.starts_with("/api/v1/batcher/escape/") => {
            let digest_hex = p.trim_start_matches("/api/v1/batcher/escape/");
            if !is_valid_digest_hex(digest_hex) {
                return write_json_error(stream, 400, "escape digest must be 64 hex chars");
            }
            let target = format!("/v1/escape/{digest_hex}");
            proxy_batcher(stream, cfg, "GET", &target, &[], None)
        }
        ("POST", "/api/v1/batcher/envelope/seal") => handle_envelope_seal(stream, cfg, body),
        ("POST", "/api/v1/batcher/envelope/scan") => handle_envelope_scan(stream, body),
        ("POST", "/api/v1/batcher/envelope/verify-tvk") => handle_envelope_verify_tvk(stream, body),
        ("POST", "/api/v1/batcher/auto-split/plan") => handle_auto_split_plan(stream, body),
        _ => write_json_error(stream, 404, "unknown batcher endpoint"),
    }
}

fn proxy_batcher(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(), String> {
    match http_forward(cfg.batcher_addr, method, path, extra_headers, body) {
        Ok((status, resp_body)) => {
            write_http(stream, status, "application/json", resp_body.as_bytes())
        }
        Err(e) => write_json_error(stream, 502, &format!("zero-fee batcher unavailable: {e}")),
    }
}

fn proxy_batcher_admin(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<(), String> {
    if let Some(ref tok) = cfg.batcher_admin_token {
        let headers = [("X-Batcher-Admin", tok.as_str())];
        proxy_batcher(stream, cfg, method, path, &headers, body)
    } else {
        proxy_batcher(stream, cfg, method, path, &[], body)
    }
}

fn handle_submit_zero_fee(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let Some(wire_hex_raw) = extract_json_str(body, "wire_hex") else {
        return write_json_error(stream, 400, "missing wire_hex");
    };
    let wire_hex = wire_hex_raw.trim();
    let Ok(wire_bytes) = hex::decode(wire_hex) else {
        return write_json_error(stream, 400, "wire_hex must be valid hex");
    };
    if wire_bytes.is_empty() {
        return write_json_error(stream, 400, "wire_hex must not be empty");
    }

    let sender_tag = extract_json_str(body, "sender_tag")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "desktop-wallet".to_string());
    if sender_tag.len() > MAX_SENDER_TAG_LEN {
        return write_json_error(stream, 400, "sender_tag exceeds maximum length");
    }

    let funding_hex = extract_json_str(body, "funding_deposit_id_hex")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref fhex) = funding_hex {
        match hex::decode(fhex) {
            Ok(v) if v.len() == 36 => {}
            _ => {
                return write_json_error(
                    stream,
                    400,
                    "funding_deposit_id_hex must be 72 hex chars (36 bytes)",
                )
            }
        }
    }

    let pow_nonce = match extract_json_u64(body, "pow_nonce") {
        Some(n) => n,
        None => {
            // Auto-solve client micro-PoW using live batcher status (`network_tag`, `pow_difficulty_bits`).
            let (st_code, st_body) = match http_forward(cfg.batcher_addr, "GET", "/v1/status", &[], None) {
                Ok(v) => v,
                Err(e) => {
                    return write_json_error(
                        stream,
                        502,
                        &format!("zero-fee batcher unavailable while fetching PoW params: {e}"),
                    )
                }
            };
            if st_code != 200 {
                return write_json_error(
                    stream,
                    502,
                    &format!("batcher /v1/status returned HTTP {st_code}"),
                );
            }
            let net_tag = extract_json_u64(&st_body, "network_tag")
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or_else(|| desktop_network_to_ledger(&cfg.network).tag_byte());
            let pow_bits = extract_json_u64(&st_body, "pow_difficulty_bits")
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(12);
            let digest = sha256(&wire_bytes);
            match solve_pow(net_tag, &digest, pow_bits, DESKTOP_POW_MAX_ITERS) {
                Some(n) => n,
                None => {
                    return write_json_error(
                        stream,
                        500,
                        &format!("failed to solve {pow_bits}-bit micro-PoW within iteration cap"),
                    )
                }
            }
        }
    };

    let forward_payload = if let Some(ref fhex) = funding_hex {
        format!(
            r#"{{"wire_hex":"{}","sender_tag":"{}","pow_nonce":{},"funding_deposit_id_hex":"{}"}}"#,
            escape_json(wire_hex),
            escape_json(&sender_tag),
            pow_nonce,
            escape_json(fhex)
        )
    } else {
        format!(
            r#"{{"wire_hex":"{}","sender_tag":"{}","pow_nonce":{}}}"#,
            escape_json(wire_hex),
            escape_json(&sender_tag),
            pow_nonce
        )
    };

    match http_forward(
        cfg.batcher_addr,
        "POST",
        "/v1/submit",
        &[],
        Some(&forward_payload),
    ) {
        Ok((200, resp_body)) => {
            // Attach solved_pow_nonce cleanly before closing brace for UI display.
            let enriched = if let Some(prefix) = resp_body.trim_end().strip_suffix('}') {
                format!(r#"{prefix},"solved_pow_nonce":{pow_nonce}}}"#)
            } else {
                resp_body
            };
            write_http(stream, 200, "application/json", enriched.as_bytes())
        }
        Ok((status, resp_body)) => {
            write_http(stream, status, "application/json", resp_body.as_bytes())
        }
        Err(e) => write_json_error(stream, 502, &format!("zero-fee batcher unavailable: {e}")),
    }
}

fn handle_settle_now(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let Some(txid) = extract_json_str(body, "sponsor_txid") else {
        return write_json_error(stream, 400, "missing sponsor_txid");
    };
    if !is_valid_digest_hex(txid.trim()) {
        return write_json_error(stream, 400, "sponsor_txid must be 64 hex chars");
    }
    let vout = extract_json_u64(body, "sponsor_vout").unwrap_or(0);
    let Some(val_sats) = extract_json_u64(body, "sponsor_value_sats") else {
        return write_json_error(stream, 400, "missing sponsor_value_sats");
    };
    let fee_sats = extract_json_u64(body, "fee_sats").unwrap_or(500);
    let change_spk = extract_json_str(body, "sponsor_change_spk_hex").unwrap_or_default();
    if !change_spk.trim().is_empty() && hex::decode(change_spk.trim()).is_err() {
        return write_json_error(stream, 400, "sponsor_change_spk_hex must be valid hex");
    }

    let forward_payload = format!(
        r#"{{"sponsor_txid":"{}","sponsor_vout":{},"sponsor_value_sats":{},"sponsor_change_spk_hex":"{}","fee_sats":{}}}"#,
        escape_json(txid.trim()),
        vout,
        val_sats,
        escape_json(change_spk.trim()),
        fee_sats
    );

    if let Some(ref tok) = cfg.batcher_admin_token {
        let headers = [("X-Batcher-Admin", tok.as_str())];
        proxy_batcher(
            stream,
            cfg,
            "POST",
            "/v1/settle-now",
            &headers,
            Some(&forward_payload),
        )
    } else {
        proxy_batcher(
            stream,
            cfg,
            "POST",
            "/v1/settle-now",
            &[],
            Some(&forward_payload),
        )
    }
}

fn handle_envelope_seal(
    stream: &mut TcpStream,
    cfg: &DesktopConfig,
    body: &str,
) -> Result<(), String> {
    let network = extract_json_str(body, "network")
        .map(|s| desktop_network_to_ledger(&s))
        .unwrap_or_else(|| desktop_network_to_ledger(&cfg.network));
    let recipient_vpk = match parse_hex_32(body, "recipient_vpk_hex") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let Some(asset_u64) = extract_json_u64(body, "asset") else {
        return write_json_error(stream, 400, "missing integer asset");
    };
    let Ok(asset) = u32::try_from(asset_u64) else {
        return write_json_error(stream, 400, "asset exceeds u32");
    };
    let Some(amount) = extract_json_u64(body, "amount") else {
        return write_json_error(stream, 400, "missing integer amount");
    };
    let salt_bytes = match parse_hex_32(body, "salt_hex") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let Ok(salt) = StarkDigest::from_bytes(&salt_bytes) else {
        return write_json_error(
            stream,
            400,
            "salt_hex must be canonical BabyBear field elements (32 bytes)",
        );
    };

    // Either caller supplies explicit `commitment_hex`, or `recipient_pk_hash_hex` to derive
    // the canonical Poseidon2 OutputNoteWitness commitment automatically.
    let commitment = if extract_json_str(body, "commitment_hex").is_some() {
        match parse_hex_32(body, "commitment_hex") {
            Ok(v) => v,
            Err(e) => return write_json_error(stream, 400, &e),
        }
    } else if extract_json_str(body, "recipient_pk_hash_hex").is_some() {
        let pk_bytes = match parse_hex_32(body, "recipient_pk_hash_hex") {
            Ok(v) => v,
            Err(e) => return write_json_error(stream, 400, &e),
        };
        let Ok(pk_hash) = StarkDigest::from_bytes(&pk_bytes) else {
            return write_json_error(
                stream,
                400,
                "recipient_pk_hash_hex must be canonical BabyBear field elements",
            );
        };
        OutputNoteWitness {
            amount,
            pk_hash,
            salt,
        }
        .commitment(network, asset)
        .to_bytes()
    } else {
        return write_json_error(
            stream,
            400,
            "provide either commitment_hex or recipient_pk_hash_hex",
        );
    };

    let (env, tvk) =
        match encrypt_envelope_v2(network, &recipient_vpk, asset, amount, &salt, &commitment) {
            Ok(v) => v,
            Err(e) => return write_json_error(stream, 400, &e),
        };
    let mut tvk_bytes = tvk.to_bytes();
    let tvk_hex = hex::encode(&tvk_bytes);
    zeroize_bytes(&mut tvk_bytes);

    let json = format!(
        r#"{{"ok":true,"format":"MCPM2","envelope_bytes":{},"envelope_hex":"{}","view_tag_hex":"{}","commitment_hex":"{}","tvk_hex":"{}"}}"#,
        ENVELOPE_V2_LEN,
        hex::encode(&env),
        hex::encode(&env[5..7]),
        hex::encode(&commitment),
        tvk_hex
    );
    write_http(stream, 200, "application/json", json.as_bytes())
}

fn handle_envelope_scan(stream: &mut TcpStream, body: &str) -> Result<(), String> {
    let mut view_sk = match parse_hex_32(body, "view_sk_hex") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let recipient_vpk = match parse_hex_32(body, "recipient_vpk_hex") {
        Ok(v) => v,
        Err(e) => {
            zeroize_bytes(&mut view_sk);
            return write_json_error(stream, 400, &e);
        }
    };
    let commitment = match parse_hex_32(body, "commitment_hex") {
        Ok(v) => v,
        Err(e) => {
            zeroize_bytes(&mut view_sk);
            return write_json_error(stream, 400, &e);
        }
    };
    let Some(env_hex) = extract_json_str(body, "envelope_hex") else {
        zeroize_bytes(&mut view_sk);
        return write_json_error(stream, 400, "missing envelope_hex");
    };
    let Ok(env_bytes) = hex::decode(env_hex.trim()) else {
        zeroize_bytes(&mut view_sk);
        return write_json_error(stream, 400, "invalid envelope_hex");
    };

    // Fail closed: without a recipient pk_hash the decrypted opening cannot
    // be verified against the on-chain commitment, so never fall back to
    // the unverified scanner (a spoofed amount would be credited).
    if extract_json_str(body, "recipient_pk_hash_hex").is_none() {
        zeroize_bytes(&mut view_sk);
        return write_json_error(
            stream,
            400,
            "recipient_pk_hash_hex required to verify envelope commitment opening",
        );
    }
    let pk_bytes = match parse_hex_32(body, "recipient_pk_hash_hex") {
        Ok(v) => v,
        Err(e) => {
            zeroize_bytes(&mut view_sk);
            return write_json_error(stream, 400, &e);
        }
    };
    let pk_hash = match StarkDigest::from_bytes(&pk_bytes) {
        Ok(d) => d,
        Err(_) => {
            zeroize_bytes(&mut view_sk);
            return write_json_error(
                stream,
                400,
                "recipient_pk_hash_hex must be canonical BabyBear field elements",
            );
        }
    };

    let res =
        scan_envelope_v2_verified(&view_sk, &recipient_vpk, &pk_hash, &env_bytes, &commitment);
    zeroize_bytes(&mut view_sk);

    match res {
        Ok(Some(p)) => {
            let json = format!(
                r#"{{"ok":true,"matched":true,"payment":{{"network":"{}","asset":{},"amount":{},"salt_hex":"{}","commitment_hex":"{}"}}}}"#,
                ledger_network_name(p.network),
                p.asset,
                p.amount,
                hex::encode(&p.salt.to_bytes()),
                hex::encode(&p.commitment)
            );
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        Ok(None) => write_http(
            stream,
            200,
            "application/json",
            br#"{"ok":true,"matched":false}"#,
        ),
        Err(e) => write_json_error(stream, 400, &e),
    }
}

fn handle_envelope_verify_tvk(stream: &mut TcpStream, body: &str) -> Result<(), String> {
    let Some(env_hex) = extract_json_str(body, "envelope_hex") else {
        return write_json_error(stream, 400, "missing envelope_hex");
    };
    let Ok(env_bytes) = hex::decode(env_hex.trim()) else {
        return write_json_error(stream, 400, "invalid envelope_hex");
    };
    let Some(tvk_hex) = extract_json_str(body, "tvk_hex") else {
        return write_json_error(stream, 400, "missing tvk_hex");
    };
    let Ok(mut tvk_raw) = hex::decode(tvk_hex.trim()) else {
        return write_json_error(stream, 400, "invalid tvk_hex");
    };
    if tvk_raw.len() != 96 {
        zeroize_bytes(&mut tvk_raw);
        return write_json_error(stream, 400, "tvk_hex must be 192 hex chars (96 bytes)");
    }
    let mut tvk_arr = [0u8; 96];
    tvk_arr.copy_from_slice(&tvk_raw);
    zeroize_bytes(&mut tvk_raw);
    let tvk = TxViewKey::from_bytes(&tvk_arr);
    zeroize_bytes(&mut tvk_arr);

    let commitment = match parse_hex_32(body, "commitment_hex") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let pk_bytes = match parse_hex_32(body, "recipient_pk_hash_hex") {
        Ok(v) => v,
        Err(e) => return write_json_error(stream, 400, &e),
    };
    let Ok(pk_hash) = StarkDigest::from_bytes(&pk_bytes) else {
        return write_json_error(
            stream,
            400,
            "recipient_pk_hash_hex must be canonical BabyBear field elements",
        );
    };

    match verify_tx_view_key(&env_bytes, &tvk, &commitment, &pk_hash) {
        Ok(p) => {
            let json = format!(
                r#"{{"ok":true,"verified":true,"payment":{{"network":"{}","asset":{},"amount":{},"salt_hex":"{}","commitment_hex":"{}"}}}}"#,
                ledger_network_name(p.network),
                p.asset,
                p.amount,
                hex::encode(&p.salt.to_bytes()),
                hex::encode(&p.commitment)
            );
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        Err(e) => write_json_error(stream, 400, &e),
    }
}

fn handle_auto_split_plan(stream: &mut TcpStream, body: &str) -> Result<(), String> {
    let notes_csv = extract_json_str(body, "note_amounts_csv").unwrap_or_default();
    let mut notes = Vec::new();
    for part in notes_csv.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        match t.parse::<u64>() {
            Ok(v) => notes.push(v),
            Err(_) => return write_json_error(stream, 400, "invalid integer in note_amounts_csv"),
        }
    }
    let target = extract_json_u64(body, "target_ready_notes").unwrap_or(3) as usize;
    let min_amt = extract_json_u64(body, "min_note_amount").unwrap_or(1_000_000);
    match plan_zero_fee_auto_split(&notes, target, min_amt) {
        Some(plan) => {
            let json = format!(
                r#"{{"ok":true,"should_split":true,"source_note_index":{},"split_outputs":[{},{}],"user_fee_sats":0}}"#,
                plan.source_note_index, plan.split_outputs[0], plan.split_outputs[1]
            );
            write_http(stream, 200, "application/json", json.as_bytes())
        }
        None => write_http(
            stream,
            200,
            "application/json",
            br#"{"ok":true,"should_split":false,"user_fee_sats":0}"#,
        ),
    }
}

fn desktop_network_to_ledger(net: &str) -> LedgerNetwork {
    match net.trim().to_ascii_lowercase().as_str() {
        "mainnet" => LedgerNetwork::Mainnet,
        "regtest" => LedgerNetwork::Regtest,
        "testnet" => LedgerNetwork::Testnet,
        _ => LedgerNetwork::Signet,
    }
}

fn ledger_network_name(net: LedgerNetwork) -> &'static str {
    match net {
        LedgerNetwork::Mainnet => "mainnet",
        LedgerNetwork::Testnet => "testnet",
        LedgerNetwork::Signet => "signet",
        LedgerNetwork::Regtest => "regtest",
    }
}

fn is_valid_digest_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_hex_32(body: &str, key: &str) -> Result<[u8; 32], String> {
    let raw_hex = extract_json_str(body, key).ok_or_else(|| format!("missing {key}"))?;
    let bytes = hex::decode(raw_hex.trim()).map_err(|_| format!("invalid hex for {key}"))?;
    if bytes.len() != 32 {
        return Err(format!("{key} must be 64 hex chars (32 bytes)"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u64>().ok()
}
