//! Mobile FFI bridge for `mastercoin-batcher` (Zero-Fee STARK Sequencer +
//! "Settle to Bitcoin Now" + `MCPM2` 2-byte view-tag / Janus-proof / `TxViewKey`
//! selective disclosure + zero-fee auto-split note hygiene).
//!
//! Security & privacy invariants:
//! - Any `.onion` (including trailing-dot `.onion.`) `batcher_addr` fails closed unless
//!   a valid loopback `socks5_proxy` is supplied, matching MSC-MED-09 Tor isolation.
//! - Secret material (`view_sk`, `tvk` raw bytes) is volatile-zeroized across every
//!   success and error path.
//! - Zero external `crates.io` dependencies (pure `std::net::TcpStream` + SOCKS5).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use mastercoin_shielded::batcher_envelope::{
    encrypt_envelope_v2, plan_zero_fee_auto_split, scan_envelope_v2_verified,
    solve_pow, verify_tx_view_key, LedgerNetwork, OutputNoteWitness, StarkDigest, TxViewKey,
    ENVELOPE_V2_LEN, MAX_SENDER_TAG_LEN,
};
use mastercoin_shielded::zeroize::zeroize_bytes;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::{json_escape, json_str, json_u64};

const BATCHER_HTTP_TIMEOUT_SECS: u64 = 15;
const MAX_BATCHER_RESP_BYTES: usize = 768 * 1024;
const MOBILE_POW_MAX_ITERS: u64 = 16_000_000;

fn parse_host_port(raw: &str) -> Result<(String, u16), String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= b' ' || b >= 0x7f || b == b'/') {
        return Err("invalid batcher_addr format (expected host:port)".into());
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_s) = rest
            .split_once("]:")
            .ok_or_else(|| "invalid IPv6 batcher_addr (expected [host]:port)".to_string())?;
        let port = port_s
            .parse::<u16>()
            .map_err(|_| "invalid port in batcher_addr".to_string())?;
        if host.is_empty() || port == 0 {
            return Err("empty host or zero port in batcher_addr".into());
        }
        return Ok((host.to_string(), port));
    }
    let (host, port_s) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| "batcher_addr must include :port".to_string())?;
    let port = port_s
        .parse::<u16>()
        .map_err(|_| "invalid port in batcher_addr".to_string())?;
    if host.is_empty() || port == 0 {
        return Err("empty host or zero port in batcher_addr".into());
    }
    Ok((host.to_string(), port))
}

fn is_onion_host(host: &str) -> bool {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    normalized == "onion" || normalized.ends_with(".onion")
}

fn connect_batcher(batcher_addr: &str, socks5_proxy: Option<&str>) -> Result<(TcpStream, String), String> {
    let (host, port) = parse_host_port(batcher_addr)?;
    let proxy_clean = socks5_proxy.map(str::trim).filter(|s| !s.is_empty());

    if is_onion_host(&host) && proxy_clean.is_none() {
        return Err(
            "refusing to connect to .onion batcher without a local socks5_proxy (Tor isolation)"
                .into(),
        );
    }

    let timeout = Duration::from_secs(BATCHER_HTTP_TIMEOUT_SECS);
    let stream = if let Some(proxy_str) = proxy_clean {
        let proxy_sa: SocketAddr = proxy_str
            .parse()
            .map_err(|_| format!("invalid socks5_proxy '{proxy_str}'"))?;
        if !proxy_sa.ip().is_loopback() {
            return Err(format!(
                "refusing non-loopback socks5_proxy '{proxy_str}'"
            ));
        }
        let mut s = TcpStream::connect_timeout(&proxy_sa, Duration::from_secs(5))
            .map_err(|e| format!("failed to connect socks5_proxy {proxy_sa}: {e}"))?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        socks5_connect(&mut s, &host, port)?;
        s
    } else {
        let sa: SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|_| format!("batcher_addr '{host}:{port}' must be IP:port when socks5_proxy is unset"))?;
        let s = TcpStream::connect_timeout(&sa, Duration::from_secs(5))
            .map_err(|e| format!("failed to connect batcher {sa}: {e}"))?;
        let _ = s.set_read_timeout(Some(timeout));
        let _ = s.set_write_timeout(Some(timeout));
        s
    };

    let host_header = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    Ok((stream, host_header))
}

fn socks5_connect(stream: &mut TcpStream, host: &str, port: u16) -> Result<(), String> {
    let host_bytes = host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err("SOCKS5 hostname length must be 1..=255".into());
    }
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("SOCKS5 greeting write failed: {e}"))?;
    let mut g = [0u8; 2];
    stream
        .read_exact(&mut g)
        .map_err(|e| format!("SOCKS5 greeting read failed: {e}"))?;
    if g != [0x05, 0x00] {
        return Err("SOCKS5 proxy rejected no-auth method".into());
    }

    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| format!("SOCKS5 connect write failed: {e}"))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("SOCKS5 reply header read failed: {e}"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("SOCKS5 connect failed (code {})", hdr[1]));
    }
    let skip = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .map_err(|e| format!("SOCKS5 domain len read failed: {e}"))?;
            usize::from(l[0]) + 2
        }
        other => return Err(format!("SOCKS5 unknown ATYP {other}")),
    };
    let mut discard = vec![0u8; skip];
    stream
        .read_exact(&mut discard)
        .map_err(|e| format!("SOCKS5 bound addr read failed: {e}"))?;
    Ok(())
}

fn batcher_http(
    batcher_addr: &str,
    socks5_proxy: Option<&str>,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let (mut stream, host_hdr) = connect_batcher(batcher_addr, socks5_proxy)?;
    let payload = body.unwrap_or("");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(payload);

    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("batcher HTTP write failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("batcher HTTP flush failed: {e}"))?;

    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream
            .read(&mut buf)
            .map_err(|e| format!("batcher HTTP read failed: {e}"))?;
        if n == 0 {
            break;
        }
        if resp.len() + n > MAX_BATCHER_RESP_BYTES {
            return Err("batcher HTTP response exceeds 512 KiB cap".into());
        }
        resp.extend_from_slice(&buf[..n]);
    }

    let resp_str = String::from_utf8(resp).map_err(|_| "batcher returned non-UTF8 response")?;
    let (head, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed batcher HTTP response".to_string())?;
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(502);
    Ok((status, resp_body.to_string()))
}

fn ensure_http_ok(status: u16, resp_body: String) -> Result<String, String> {
    if status == 200 {
        Ok(resp_body)
    } else {
        let err_msg = json_str(&resp_body, "error")
            .unwrap_or_else(|| format!("batcher returned HTTP {status}"));
        Err(err_msg)
    }
}

pub(crate) fn batcher_status_impl(params_json: &str) -> Result<String, String> {
    let addr = json_str(params_json, "batcher_addr").unwrap_or_else(|| "127.0.0.1:18900".into());
    let socks5 = json_str(params_json, "socks5_proxy");
    let (code, body) = batcher_http(&addr, socks5.as_deref(), "GET", "/v1/status", &[], None)?;
    ensure_http_ok(code, body)
}

pub(crate) fn batcher_submit_zero_fee_impl(params_json: &str) -> Result<String, String> {
    let addr = json_str(params_json, "batcher_addr").unwrap_or_else(|| "127.0.0.1:18900".into());
    let socks5 = json_str(params_json, "socks5_proxy");
    let wire_hex = json_str(params_json, "wire_hex")
        .ok_or_else(|| "missing wire_hex".to_string())?;
    let wire_trimmed = wire_hex.trim();
    let wire_bytes = hex::decode(wire_trimmed).map_err(|_| "invalid wire_hex".to_string())?;
    if wire_bytes.is_empty() {
        return Err("wire_hex must not be empty".into());
    }

    let sender_tag = json_str(params_json, "sender_tag")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "mobile-wallet".to_string());
    if sender_tag.len() > MAX_SENDER_TAG_LEN {
        return Err(format!("sender_tag exceeds {MAX_SENDER_TAG_LEN} bytes"));
    }

    let funding_hex = json_str(params_json, "funding_deposit_id_hex")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref fh) = funding_hex {
        match hex::decode(fh) {
            Ok(v) if v.len() == 36 => {}
            _ => return Err("funding_deposit_id_hex must be 72 hex chars (36 bytes)".into()),
        }
    }

    let pow_nonce = match json_u64(params_json, "pow_nonce") {
        Some(n) => n,
        None => {
            let (st_code, st_body) =
                batcher_http(&addr, socks5.as_deref(), "GET", "/v1/status", &[], None)?;
            let st_ok = ensure_http_ok(st_code, st_body)?;
            let net_tag = json_u64(&st_ok, "network_tag")
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(LedgerNetwork::Signet.tag_byte());
            let pow_bits = json_u64(&st_ok, "pow_difficulty_bits")
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(12);
            let digest = sha256(&wire_bytes);
            solve_pow(net_tag, &digest, pow_bits, MOBILE_POW_MAX_ITERS)
                .ok_or_else(|| format!("failed to solve {pow_bits}-bit micro-PoW"))?
        }
    };

    let payload = if let Some(ref fh) = funding_hex {
        format!(
            r#"{{"wire_hex":"{}","sender_tag":"{}","pow_nonce":{},"funding_deposit_id_hex":"{}"}}"#,
            json_escape(wire_trimmed),
            json_escape(&sender_tag),
            pow_nonce,
            json_escape(fh)
        )
    } else {
        format!(
            r#"{{"wire_hex":"{}","sender_tag":"{}","pow_nonce":{}}}"#,
            json_escape(wire_trimmed),
            json_escape(&sender_tag),
            pow_nonce
        )
    };

    let (code, body) = batcher_http(
        &addr,
        socks5.as_deref(),
        "POST",
        "/v1/submit",
        &[],
        Some(&payload),
    )?;
    let ok_body = ensure_http_ok(code, body)?;
    if let Some(prefix) = ok_body.trim_end().strip_suffix('}') {
        Ok(format!(r#"{prefix},"solved_pow_nonce":{pow_nonce}}}"#))
    } else {
        Ok(ok_body)
    }
}

pub(crate) fn batcher_settle_now_impl(params_json: &str) -> Result<String, String> {
    let addr = json_str(params_json, "batcher_addr").unwrap_or_else(|| "127.0.0.1:18900".into());
    let socks5 = json_str(params_json, "socks5_proxy");
    let txid = json_str(params_json, "sponsor_txid")
        .ok_or_else(|| "missing sponsor_txid".to_string())?;
    if !is_valid_digest_hex(txid.trim()) {
        return Err("sponsor_txid must be 64 hex chars".into());
    }
    let vout = json_u64(params_json, "sponsor_vout").unwrap_or(0);
    let val_sats = json_u64(params_json, "sponsor_value_sats")
        .ok_or_else(|| "missing sponsor_value_sats".to_string())?;
    let fee_sats = json_u64(params_json, "fee_sats").unwrap_or(500);
    let change_spk = json_str(params_json, "sponsor_change_spk_hex").unwrap_or_default();
    if !change_spk.trim().is_empty() && hex::decode(change_spk.trim()).is_err() {
        return Err("sponsor_change_spk_hex must be valid hex".into());
    }
    let admin_tok = json_str(params_json, "admin_token").filter(|s| !s.is_empty());

    let payload = format!(
        r#"{{"sponsor_txid":"{}","sponsor_vout":{},"sponsor_value_sats":{},"sponsor_change_spk_hex":"{}","fee_sats":{}}}"#,
        json_escape(txid.trim()),
        vout,
        val_sats,
        json_escape(change_spk.trim()),
        fee_sats
    );

    let (code, body) = if let Some(ref tok) = admin_tok {
        let headers = [("X-Batcher-Admin", tok.as_str())];
        batcher_http(
            &addr,
            socks5.as_deref(),
            "POST",
            "/v1/settle-now",
            &headers,
            Some(&payload),
        )?
    } else {
        batcher_http(
            &addr,
            socks5.as_deref(),
            "POST",
            "/v1/settle-now",
            &[],
            Some(&payload),
        )?
    };
    ensure_http_ok(code, body)
}

pub(crate) fn batcher_receipt_impl(params_json: &str) -> Result<String, String> {
    let addr = json_str(params_json, "batcher_addr").unwrap_or_else(|| "127.0.0.1:18900".into());
    let socks5 = json_str(params_json, "socks5_proxy");
    let digest = json_str(params_json, "transfer_digest")
        .ok_or_else(|| "missing transfer_digest".to_string())?;
    let d = digest.trim();
    if !is_valid_digest_hex(d) {
        return Err("transfer_digest must be 64 hex chars".into());
    }
    let path = format!("/v1/receipt/{d}");
    let (code, body) = batcher_http(&addr, socks5.as_deref(), "GET", &path, &[], None)?;
    ensure_http_ok(code, body)
}

pub(crate) fn batcher_escape_impl(params_json: &str) -> Result<String, String> {
    let addr = json_str(params_json, "batcher_addr").unwrap_or_else(|| "127.0.0.1:18900".into());
    let socks5 = json_str(params_json, "socks5_proxy");
    let digest = json_str(params_json, "transfer_digest")
        .ok_or_else(|| "missing transfer_digest".to_string())?;
    let d = digest.trim();
    if !is_valid_digest_hex(d) {
        return Err("transfer_digest must be 64 hex chars".into());
    }
    let path = format!("/v1/escape/{d}");
    let (code, body) = batcher_http(&addr, socks5.as_deref(), "GET", &path, &[], None)?;
    ensure_http_ok(code, body)
}

pub(crate) fn mcpm2_seal_impl(params_json: &str) -> Result<String, String> {
    let network = parse_ledger_network(json_str(params_json, "network").as_deref());
    let recipient_vpk = parse_hex_32(params_json, "recipient_vpk_hex")?;
    let asset_u64 = json_u64(params_json, "asset").ok_or_else(|| "missing asset".to_string())?;
    let asset = u32::try_from(asset_u64).map_err(|_| "asset exceeds u32".to_string())?;
    let amount = json_u64(params_json, "amount").ok_or_else(|| "missing amount".to_string())?;
    let salt_bytes = parse_hex_32(params_json, "salt_hex")?;
    let salt = StarkDigest::from_bytes(&salt_bytes)
        .map_err(|_| "salt_hex must be canonical BabyBear field elements".to_string())?;

    let commitment = if json_str(params_json, "commitment_hex").is_some() {
        parse_hex_32(params_json, "commitment_hex")?
    } else if json_str(params_json, "recipient_pk_hash_hex").is_some() {
        let pk_bytes = parse_hex_32(params_json, "recipient_pk_hash_hex")?;
        let pk_hash = StarkDigest::from_bytes(&pk_bytes)
            .map_err(|_| "recipient_pk_hash_hex must be canonical BabyBear field elements".to_string())?;
        OutputNoteWitness {
            amount,
            pk_hash,
            salt,
        }
        .commitment(network, asset)
        .to_bytes()
    } else {
        return Err("provide either commitment_hex or recipient_pk_hash_hex".into());
    };

    let (env, tvk) =
        encrypt_envelope_v2(network, &recipient_vpk, asset, amount, &salt, &commitment)?;
    let mut tvk_raw = tvk.to_bytes();
    let tvk_hex = hex::encode(&tvk_raw);
    zeroize_bytes(&mut tvk_raw);

    Ok(format!(
        r#"{{"ok":true,"format":"MCPM2","envelope_bytes":{},"envelope_hex":"{}","view_tag_hex":"{}","commitment_hex":"{}","tvk_hex":"{}"}}"#,
        ENVELOPE_V2_LEN,
        hex::encode(&env),
        hex::encode(&env[5..7]),
        hex::encode(&commitment),
        tvk_hex
    ))
}

pub(crate) fn mcpm2_scan_impl(params_json: &str) -> Result<String, String> {
    let mut view_sk = parse_hex_32(params_json, "view_sk_hex")?;
    let recipient_vpk = match parse_hex_32(params_json, "recipient_vpk_hex") {
        Ok(v) => v,
        Err(e) => {
            zeroize_bytes(&mut view_sk);
            return Err(e);
        }
    };
    let commitment = match parse_hex_32(params_json, "commitment_hex") {
        Ok(v) => v,
        Err(e) => {
            zeroize_bytes(&mut view_sk);
            return Err(e);
        }
    };
    let env_hex = match json_str(params_json, "envelope_hex") {
        Some(h) => h,
        None => {
            zeroize_bytes(&mut view_sk);
            return Err("missing envelope_hex".into());
        }
    };
    let env_bytes = match hex::decode(env_hex.trim()) {
        Ok(b) => b,
        Err(_) => {
            zeroize_bytes(&mut view_sk);
            return Err("invalid envelope_hex".into());
        }
    };

    // Fail closed: without a recipient pk_hash the decrypted opening cannot
    // be verified against the on-chain commitment, so never fall back to
    // the unverified scanner (a spoofed amount would be credited).
    if json_str(params_json, "recipient_pk_hash_hex").is_none() {
        zeroize_bytes(&mut view_sk);
        return Err(
            "recipient_pk_hash_hex required to verify envelope commitment opening".into(),
        );
    }
    let pk_bytes = match parse_hex_32(params_json, "recipient_pk_hash_hex") {
        Ok(v) => v,
        Err(e) => {
            zeroize_bytes(&mut view_sk);
            return Err(e);
        }
    };
    let pk_hash = match StarkDigest::from_bytes(&pk_bytes) {
        Ok(d) => d,
        Err(_) => {
            zeroize_bytes(&mut view_sk);
            return Err(
                "recipient_pk_hash_hex must be canonical BabyBear field elements".into(),
            );
        }
    };

    let res =
        scan_envelope_v2_verified(&view_sk, &recipient_vpk, &pk_hash, &env_bytes, &commitment);
    zeroize_bytes(&mut view_sk);

    match res? {
        Some(p) => Ok(format!(
            r#"{{"ok":true,"matched":true,"payment":{{"network":"{}","asset":{},"amount":{},"salt_hex":"{}","commitment_hex":"{}"}}}}"#,
            ledger_network_name(p.network),
            p.asset,
            p.amount,
            hex::encode(&p.salt.to_bytes()),
            hex::encode(&p.commitment)
        )),
        None => Ok(r#"{"ok":true,"matched":false}"#.to_string()),
    }
}

pub(crate) fn mcpm2_verify_tvk_impl(params_json: &str) -> Result<String, String> {
    let env_hex = json_str(params_json, "envelope_hex")
        .ok_or_else(|| "missing envelope_hex".to_string())?;
    let env_bytes = hex::decode(env_hex.trim()).map_err(|_| "invalid envelope_hex".to_string())?;

    let tvk_hex =
        json_str(params_json, "tvk_hex").ok_or_else(|| "missing tvk_hex".to_string())?;
    let mut tvk_raw = hex::decode(tvk_hex.trim()).map_err(|_| "invalid tvk_hex".to_string())?;
    if tvk_raw.len() != 96 {
        zeroize_bytes(&mut tvk_raw);
        return Err("tvk_hex must be 192 hex chars (96 bytes)".into());
    }
    let mut tvk_arr = [0u8; 96];
    tvk_arr.copy_from_slice(&tvk_raw);
    zeroize_bytes(&mut tvk_raw);
    let tvk = TxViewKey::from_bytes(&tvk_arr);
    zeroize_bytes(&mut tvk_arr);

    let commitment = parse_hex_32(params_json, "commitment_hex")?;
    let pk_bytes = parse_hex_32(params_json, "recipient_pk_hash_hex")?;
    let pk_hash = StarkDigest::from_bytes(&pk_bytes)
        .map_err(|_| "recipient_pk_hash_hex must be canonical BabyBear field elements".to_string())?;

    let p = verify_tx_view_key(&env_bytes, &tvk, &commitment, &pk_hash)?;
    Ok(format!(
        r#"{{"ok":true,"verified":true,"payment":{{"network":"{}","asset":{},"amount":{},"salt_hex":"{}","commitment_hex":"{}"}}}}"#,
        ledger_network_name(p.network),
        p.asset,
        p.amount,
        hex::encode(&p.salt.to_bytes()),
        hex::encode(&p.commitment)
    ))
}

pub(crate) fn batcher_auto_split_plan_impl(params_json: &str) -> Result<String, String> {
    let notes_csv = json_str(params_json, "note_amounts_csv").unwrap_or_default();
    let mut notes = Vec::new();
    for part in notes_csv.split(',') {
        let t = part.trim();
        if t.is_empty() {
            continue;
        }
        notes.push(
            t.parse::<u64>()
                .map_err(|_| "invalid integer in note_amounts_csv".to_string())?,
        );
    }
    let target = json_u64(params_json, "target_ready_notes").unwrap_or(3) as usize;
    let min_amt = json_u64(params_json, "min_note_amount").unwrap_or(1_000_000);
    match plan_zero_fee_auto_split(&notes, target, min_amt) {
        Some(plan) => Ok(format!(
            r#"{{"ok":true,"should_split":true,"source_note_index":{},"split_outputs":[{},{}],"user_fee_sats":0}}"#,
            plan.source_note_index, plan.split_outputs[0], plan.split_outputs[1]
        )),
        None => Ok(r#"{"ok":true,"should_split":false,"user_fee_sats":0}"#.to_string()),
    }
}

fn is_valid_digest_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_hex_32(json: &str, key: &str) -> Result<[u8; 32], String> {
    let h = json_str(json, key).ok_or_else(|| format!("missing {key}"))?;
    let bytes = hex::decode(h.trim()).map_err(|_| format!("invalid hex for {key}"))?;
    if bytes.len() != 32 {
        return Err(format!("{key} must be 64 hex chars (32 bytes)"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_ledger_network(raw: Option<&str>) -> LedgerNetwork {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("mainnet") => LedgerNetwork::Mainnet,
        Some("regtest") => LedgerNetwork::Regtest,
        Some("testnet") => LedgerNetwork::Testnet,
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
