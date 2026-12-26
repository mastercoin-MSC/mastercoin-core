//! Zero-dependency HTTP/1.1 Server for the Zero-Fee Mastercoin Batch Sequencer.
//!
//! Endpoints:
//! - `GET  /v1/status`             — live batcher metrics (`user_fee_sats: 0`, pot balance, pending count)
//! - `POST /v1/submit`             — submit zero-fee `PrivateTransfer` (`wire_hex`, `sender_tag`, `pow_nonce`)
//! - `GET  /v1/receipt/<digest>`   — fetch instant receipt + Merkle inclusion proof + Bitcoin anchor txid
//! - `GET  /v1/escape/<digest>`    — export raw `wire_hex` for unilateral Bitcoin L1 escape-hatch broadcast
//! - `POST /v1/sponsor/fund`       — top up sponsor fee pot (`sats`)
//! - `POST /v1/settle-now`         — flush pending zero-fee batch into 1 sponsored Bitcoin L1 anchor tx

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

use crate::aggregator::{BatchProofBackend, Plonky3IndividualBackend};
use crate::sequencer::{ReceiptStatus, ZeroFeeSequencer};

const MAX_HTTP_BODY_BYTES: usize = 512 * 1024;
const MAX_CONCURRENT_CONNS: usize = 64;
const POISONED_JSON: &str = r#"{"error":"internal sequencer state lock poisoned"}"#;

pub struct RunningBatcherServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RunningBatcherServer {
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningBatcherServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Spawn the zero-fee batcher HTTP server on `bind_addr` (e.g. `"127.0.0.1:0"`).
pub fn spawn_batcher_server(
    bind_addr: &str,
    sequencer: Arc<Mutex<ZeroFeeSequencer>>,
    admin_token: Option<String>,
) -> Result<RunningBatcherServer, String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind batcher on {bind_addr}: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read batcher local_addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set nonblocking listener: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let active_conns = Arc::new(AtomicUsize::new(0));
    let admin = Arc::new(admin_token);
    let backend: Arc<dyn BatchProofBackend> = Arc::new(Plonky3IndividualBackend);

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_CONCURRENT_CONNS {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        let mut s = stream;
                        let _ = s.set_nonblocking(false);
                        write_json(
                            &mut s,
                            "503 Service Unavailable",
                            r#"{"error":"batcher connection cap reached"}"#,
                        );
                        continue;
                    }
                    let seq_c = sequencer.clone();
                    let admin_c = admin.clone();
                    let backend_c = backend.clone();
                    let conns_c = active_conns.clone();
                    thread::spawn(move || {
                        handle_connection(stream, &seq_c, admin_c.as_deref(), backend_c.as_ref());
                        conns_c.fetch_sub(1, Ordering::AcqRel);
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    Ok(RunningBatcherServer {
        addr,
        stop,
        handle: Some(handle),
    })
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn handle_connection(
    mut stream: TcpStream,
    sequencer: &Arc<Mutex<ZeroFeeSequencer>>,
    admin_token: Option<&str>,
    backend: &dyn BatchProofBackend,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let Some((req_line, headers, body)) = read_http_request(&mut stream) else {
        write_json(
            &mut stream,
            "400 Bad Request",
            r#"{"error":"malformed or oversized HTTP request"}"#,
        );
        return;
    };

    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");

    match (method, path) {
        ("GET", "/v1/status") => {
            let Ok(seq) = sequencer.lock() else {
                write_json(&mut stream, "500 Internal Server Error", POISONED_JSON);
                return;
            };
            let st = seq.status();
            let resp = format!(
                r#"{{"ok":true,"network_tag":{},"current_batch_id":{},"pending_count":{},"target_batch_size":{},"ready_to_settle":{},"settled_batches":{},"total_zero_fee_txs":{},"user_fee_sats":{},"pow_difficulty_bits":{},"sponsor_pot_sats":{},"target_l1_fee_sats":{},"wal_checkpoint":{}}}"#,
                st.network_tag,
                st.current_batch_id,
                st.pending_count,
                st.target_batch_size,
                st.ready_to_settle,
                st.settled_batches,
                st.total_zero_fee_txs,
                st.user_fee_sats,
                st.pow_difficulty_bits,
                st.sponsor_pot_sats,
                st.target_l1_fee_sats,
                st.wal_checkpoint
            );
            write_json(&mut stream, "200 OK", &resp);
        }
        ("POST", "/v1/submit") => {
            let Some(wire_hex) = extract_json_str(&body, "wire_hex") else {
                write_json(&mut stream, "400 Bad Request", r#"{"error":"missing wire_hex"}"#);
                return;
            };
            let Ok(wire_bytes) = hex::decode(&wire_hex) else {
                write_json(&mut stream, "400 Bad Request", r#"{"error":"invalid wire_hex"}"#);
                return;
            };
            let sender_tag = extract_json_str(&body, "sender_tag")
                .unwrap_or_else(|| "anonymous".to_string());
            let pow_nonce = extract_json_u64(&body, "pow_nonce").unwrap_or(0);
            let funding_id = match extract_json_str(&body, "funding_deposit_id_hex") {
                Some(h) if !h.is_empty() => match hex::decode(&h) {
                    Ok(v) if v.len() == 36 => {
                        let mut arr = [0u8; 36];
                        arr.copy_from_slice(&v);
                        Some(arr)
                    }
                    _ => {
                        write_json(
                            &mut stream,
                            "400 Bad Request",
                            r#"{"error":"funding_deposit_id_hex must be 36 bytes hex"}"#,
                        );
                        return;
                    }
                },
                _ => None,
            };

            let Ok(mut seq) = sequencer.lock() else {
                write_json(&mut stream, "500 Internal Server Error", POISONED_JSON);
                return;
            };
            match seq.submit_zero_fee(&wire_bytes, funding_id, &sender_tag, pow_nonce, now_unix_secs()) {
                Ok(rec) => {
                    let resp = format!(
                        r#"{{"ok":true,"transfer_digest":"{}","batch_id":{},"seq_index":{},"asset":{},"user_fee_sats":{},"status":"sequenced_off_chain"}}"#,
                        hex::encode(&rec.transfer_digest),
                        rec.batch_id,
                        rec.seq_index,
                        rec.asset,
                        rec.user_fee_sats
                    );
                    write_json(&mut stream, "200 OK", &resp);
                }
                Err(e) => write_json(
                    &mut stream,
                    "400 Bad Request",
                    &format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                ),
            }
        }
        ("POST", "/v1/sponsor/fund") => {
            let Some(sats) = extract_json_u64(&body, "sats") else {
                write_json(&mut stream, "400 Bad Request", r#"{"error":"missing sats"}"#);
                return;
            };
            let Ok(mut seq) = sequencer.lock() else {
                write_json(&mut stream, "500 Internal Server Error", POISONED_JSON);
                return;
            };
            match seq.fund_sponsor_pot(sats) {
                Ok(new_bal) => write_json(
                    &mut stream,
                    "200 OK",
                    &format!(r#"{{"ok":true,"sponsor_pot_sats":{new_bal}}}"#),
                ),
                Err(e) => write_json(
                    &mut stream,
                    "400 Bad Request",
                    &format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                ),
            }
        }
        ("POST", "/v1/settle-now") => {
            if let Some(expected) = admin_token {
                let supplied = header_value(&headers, "x-batcher-admin").unwrap_or("");
                if !ct_eq_str(supplied, expected) {
                    write_json(&mut stream, "401 Unauthorized", r#"{"error":"invalid admin token"}"#);
                    return;
                }
            }
            let Some(txid_hex) = extract_json_str(&body, "sponsor_txid") else {
                write_json(&mut stream, "400 Bad Request", r#"{"error":"missing sponsor_txid"}"#);
                return;
            };
            let vout = extract_json_u64(&body, "sponsor_vout").unwrap_or(0) as u32;
            let Some(val_sats) = extract_json_u64(&body, "sponsor_value_sats") else {
                write_json(
                    &mut stream,
                    "400 Bad Request",
                    r#"{"error":"missing sponsor_value_sats"}"#,
                );
                return;
            };
            let fee_sats = extract_json_u64(&body, "fee_sats").unwrap_or(500);
            let change_spk = match extract_json_str(&body, "sponsor_change_spk_hex") {
                Some(h) => match hex::decode(&h) {
                    Ok(b) => b,
                    Err(_) => {
                        write_json(
                            &mut stream,
                            "400 Bad Request",
                            r#"{"error":"invalid sponsor_change_spk_hex"}"#,
                        );
                        return;
                    }
                },
                None => Vec::new(),
            };
            let Ok(outpoint) = OutPoint::from_display_hex(&txid_hex, vout) else {
                write_json(&mut stream, "400 Bad Request", r#"{"error":"invalid sponsor_txid"}"#);
                return;
            };

            let Ok(mut seq) = sequencer.lock() else {
                write_json(&mut stream, "500 Internal Server Error", POISONED_JSON);
                return;
            };
            match seq.settle_batch(backend, outpoint, val_sats, change_spk, fee_sats, now_unix_secs()) {
                Ok(batch) => {
                    let resp = format!(
                        r#"{{"ok":true,"batch_id":{},"tx_count":{},"backend":"{}","batch_root":"{}","l1_anchor_commitment":"{}","anchor_txid":"{}","sponsor_fee_sats":{},"user_fee_sats":0,"unsigned_anchor_tx_hex":"{}"}}"#,
                        batch.batch_id,
                        batch.tx_count,
                        batch.backend_name,
                        hex::encode(&batch.batch_root),
                        hex::encode(&batch.anchor_tx.l1_anchor_commitment),
                        batch.anchor_tx.anchor_txid_hex,
                        batch.anchor_tx.sponsor_fee_sats,
                        hex::encode(&batch.anchor_tx.unsigned_tx_bytes)
                    );
                    write_json(&mut stream, "200 OK", &resp);
                }
                Err(e) => write_json(
                    &mut stream,
                    "400 Bad Request",
                    &format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                ),
            }
        }
        ("GET", p) if p.starts_with("/v1/receipt/") => {
            let digest_hex = p.trim_start_matches("/v1/receipt/");
            let Ok(raw) = hex::decode(digest_hex) else {
                write_json(&mut stream, "400 Bad Request", r#"{"error":"invalid digest hex"}"#);
                return;
            };
            if raw.len() != 32 {
                write_json(&mut stream, "400 Bad Request", r#"{"error":"digest must be 32 bytes"}"#);
                return;
            }
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&raw);
            let Ok(seq) = sequencer.lock() else {
                write_json(&mut stream, "500 Internal Server Error", POISONED_JSON);
                return;
            };
            let Some(rec) = seq.receipt(&digest) else {
                write_json(&mut stream, "404 Not Found", r#"{"error":"receipt not found"}"#);
                return;
            };
            let resp = match &rec.status {
                ReceiptStatus::SequencedOffChain => format!(
                    r#"{{"ok":true,"transfer_digest":"{}","batch_id":{},"seq_index":{},"user_fee_sats":0,"status":"sequenced_off_chain"}}"#,
                    hex::encode(&rec.transfer_digest),
                    rec.batch_id,
                    rec.seq_index
                ),
                ReceiptStatus::SettledOnBitcoin {
                    batch_id,
                    anchor_txid_hex,
                    l1_anchor_commitment,
                } => format!(
                    r#"{{"ok":true,"transfer_digest":"{}","batch_id":{},"seq_index":{},"user_fee_sats":0,"status":"settled_on_bitcoin","anchor_txid":"{}","l1_anchor_commitment":"{}","has_inclusion_proof":{}}}"#,
                    hex::encode(&rec.transfer_digest),
                    batch_id,
                    rec.seq_index,
                    anchor_txid_hex,
                    hex::encode(l1_anchor_commitment),
                    rec.inclusion_proof.is_some()
                ),
            };
            write_json(&mut stream, "200 OK", &resp);
        }
        ("GET", p) if p.starts_with("/v1/escape/") => {
            let digest_hex = p.trim_start_matches("/v1/escape/");
            let Ok(raw) = hex::decode(digest_hex) else {
                write_json(&mut stream, "400 Bad Request", r#"{"error":"invalid digest hex"}"#);
                return;
            };
            if raw.len() != 32 {
                write_json(&mut stream, "400 Bad Request", r#"{"error":"digest must be 32 bytes"}"#);
                return;
            }
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&raw);
            let Ok(seq) = sequencer.lock() else {
                write_json(&mut stream, "500 Internal Server Error", POISONED_JSON);
                return;
            };
            let Some(wire_bytes) = seq.export_unilateral_escape_carrier(&digest) else {
                write_json(&mut stream, "404 Not Found", r#"{"error":"escape carrier not found"}"#);
                return;
            };
            let resp = format!(
                r#"{{"ok":true,"transfer_digest":"{}","wire_hex":"{}"}}"#,
                hex::encode(&digest),
                hex::encode(wire_bytes)
            );
            write_json(&mut stream, "200 OK", &resp);
        }
        _ => write_json(&mut stream, "404 Not Found", r#"{"error":"not found"}"#),
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, Vec<(String, String)>, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        if buf.len() + n > MAX_HTTP_BODY_BYTES + 16 * 1024 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let head_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?.to_string();
    let mut headers = Vec::new();
    let mut content_len = 0usize;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim().to_string();
            let v_trim = v.trim().to_string();
            if k_trim.eq_ignore_ascii_case("content-length") {
                content_len = v_trim.parse::<usize>().ok()?;
                if content_len > MAX_HTTP_BODY_BYTES {
                    return None;
                }
            }
            headers.push((k_trim, v_trim));
        }
    }

    while buf.len() < header_end + content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        if buf.len() + n > header_end + content_len + 1024 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body_end = (header_end + content_len).min(buf.len());
    let body = String::from_utf8(buf[header_end..body_end].to_vec()).ok()?;
    Some((req_line, headers, body))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn write_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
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

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{}""#, key);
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
    let needle = format!(r#""{}""#, key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}
