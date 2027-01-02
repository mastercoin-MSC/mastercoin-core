//! Zero-dependency HTTP/1.1 Server for the Zero-Fee Mastercoin Batch Sequencer.
//!
//! Endpoints:
//! - `GET  /v1/status`             — live batcher metrics (`user_fee_sats: 0`, pot balance, pending count)
//! - `POST /v1/submit`             — submit zero-fee `PrivateTransfer` (`wire_hex`, `pow_nonce`)
//! - `GET  /v1/receipt/<digest>`   — fetch instant receipt + Merkle inclusion proof + Bitcoin anchor txid
//! - `GET  /v1/escape/<digest>`    — export raw `wire_hex` for unilateral Bitcoin L1 escape-hatch broadcast
//! - `POST /v1/sponsor/fund`       — [ADMIN] top up sponsor fee pot (`sats`)
//! - `POST /v1/l1-deposit/approve` — [ADMIN] register confirmed L1 Shield deposit ID (`funding_deposit_id_hex`)
//! - `POST /v1/l1/sync-nullifiers` — [ADMIN] ingest confirmed L1 spent nullifiers (`nullifiers_hex` or `wal_hex`)
//! - `POST /v1/settle-now`         — [ADMIN] flush pending zero-fee batch into 1 sponsored Bitcoin L1 anchor tx
//! - `GET  /v1/settled-batch/<id>/anchor` — [ADMIN] recover a persisted unsigned L1 anchor after restart (never signs/broadcasts)
//!
//! Security hardening:
//! - Fail-closed admin auth: `/v1/sponsor/fund`, `/v1/settle-now`, `/v1/l1-deposit/approve`,
//!   `/v1/l1/sync-nullifiers`, and `/v1/settled-batch/<id>/anchor` require constant-time
//!   `x-batcher-admin` match and return `403 Forbidden` when no admin token is configured.
//! - Peer-IP keyed rate limiting on `/v1/submit` (never keyed by attacker-supplied JSON tags).
//! - Off-lock Plonky3 STARK verification on BOTH `/v1/submit` and `/v1/settle-now`.
//! - Single total read deadline (slowloris-resistant), strict premature-EOF rejection,
//!   768 KiB body cap (holds max-cap hex STARK proofs), and strict top-level JSON parsing.
//! - Response-timing equalization (`ResponsePacer`) on every dispatched HTTP endpoint so
//!   success and error paths release on the same slot schedule. Padding runs on the
//!   per-connection worker after the sequencer mutex is released, so one client's slot
//!   sleep cannot stall accept or another request.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mastercoin_ledger_core::PrivateTransfer;
use mastercoin_shielded::timing::ResponsePacer;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

use crate::aggregator::{BatchProofBackend, Plonky3IndividualBackend};
use crate::l1_sync::{extract_nullifiers_from_l1_wal, peek_wire_nullifiers, MAX_L1_INGEST_BATCH};
use crate::sequencer::{verify_zero_fee_submission_offlock, ReceiptStatus, ZeroFeeSequencer};

/// 768 KiB body cap: comfortably holds a max-cap 262,144 B STARK proof hex-encoded (~524 KiB)
/// plus JSON framing while bounding attacker memory.
const MAX_HTTP_BODY_BYTES: usize = 768 * 1024;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
const MAX_CONCURRENT_CONNS: usize = 64;
const TOTAL_READ_TIMEOUT: Duration = Duration::from_secs(10);
const POISONED_JSON: &str = r#"{"error":"internal sequencer state lock poisoned"}"#;

/// Default minimum response duration (ms) for fast batcher endpoints
/// (`GET /v1/status`, `GET /v1/receipt/*`, `GET /v1/escape/*`, admin routes, `404`).
pub const DEFAULT_BATCHER_FAST_PAD_MS: u64 = 20;
/// Default minimum response duration (ms) for STARK-bearing endpoints
/// (`POST /v1/submit`, `POST /v1/settle-now`), sized with headroom above typical
/// release Plonky3 verify/aggregate latency so success and failure stay in slot 1.
pub const DEFAULT_BATCHER_WORK_PAD_MS: u64 = 1_500;

/// HTTP response-timing settings for the batcher daemon.
///
/// Named without a `Policy`/`Config` suffix so operator-config inventory stays
/// unchanged unless a CLI/config surface is added later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatcherHttpTiming {
    /// Minimum duration for fast endpoints and their error paths. `0` disables.
    pub fast_pad_ms: u64,
    /// Minimum duration for `/v1/submit` and `/v1/settle-now` and their error paths. `0` disables.
    pub work_pad_ms: u64,
    /// Optional fixed-tick release grid (ms). `0` = fixed-minimum only.
    pub tick_ms: u64,
}

impl Default for BatcherHttpTiming {
    fn default() -> Self {
        Self {
            fast_pad_ms: DEFAULT_BATCHER_FAST_PAD_MS,
            work_pad_ms: DEFAULT_BATCHER_WORK_PAD_MS,
            tick_ms: 0,
        }
    }
}

impl BatcherHttpTiming {
    /// Disable response-timing equalization (tests / benchmarks).
    pub fn disabled() -> Self {
        Self {
            fast_pad_ms: 0,
            work_pad_ms: 0,
            tick_ms: 0,
        }
    }
}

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
///
/// When `admin_token` is `None` (or empty), all admin endpoints (`/v1/sponsor/fund`,
/// `/v1/settle-now`, `/v1/l1-deposit/approve`) fail closed with `403 Forbidden`.
///
/// Uses [`BatcherHttpTiming::default`] response pacing.
pub fn spawn_batcher_server(
    bind_addr: &str,
    sequencer: Arc<Mutex<ZeroFeeSequencer>>,
    admin_token: Option<String>,
) -> Result<RunningBatcherServer, String> {
    spawn_batcher_server_with_timing(
        bind_addr,
        sequencer,
        admin_token,
        BatcherHttpTiming::default(),
    )
}

/// Spawn the batcher HTTP server with explicit response-timing settings.
pub fn spawn_batcher_server_with_timing(
    bind_addr: &str,
    sequencer: Arc<Mutex<ZeroFeeSequencer>>,
    admin_token: Option<String>,
    timing: BatcherHttpTiming,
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
    let admin = Arc::new(admin_token.filter(|t| !t.is_empty()));
    let backend: Arc<dyn BatchProofBackend> = Arc::new(Plonky3IndividualBackend);
    let server_origin = Instant::now();

    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, peer_addr)) => {
                    let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                    if prev >= MAX_CONCURRENT_CONNS {
                        active_conns.fetch_sub(1, Ordering::AcqRel);
                        // Cap rejection stays on the accept loop and is unpadded so a
                        // flood of refused sockets cannot stall unrelated accepts.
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
                    let stop_c = stop_bg.clone();
                    let peer_ip = peer_addr.ip().to_string();
                    thread::spawn(move || {
                        handle_connection(
                            stream,
                            &peer_ip,
                            &seq_c,
                            admin_c.as_deref(),
                            backend_c.as_ref(),
                            timing,
                            server_origin,
                            &stop_c,
                        );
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
    // Constant-time: fold the length difference into the accumulator and
    // compare over the longer input, so a length mismatch never
    // short-circuits the comparison and leaks the expected length via timing.
    let mut diff: usize = ab.len() ^ bb.len();
    for i in 0..ab.len().max(bb.len()) {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    diff == 0
}

/// Fail-closed admin authentication check used by every admin route.
fn require_admin_auth(
    admin_token: Option<&str>,
    headers: &[(String, String)],
) -> Result<(), (&'static str, &'static str)> {
    let Some(expected) = admin_token else {
        return Err((
            "403 Forbidden",
            r#"{"error":"admin routes disabled: batcher started without admin token"}"#,
        ));
    };
    let supplied = header_value(headers, "x-batcher-admin").unwrap_or("");
    if !ct_eq_str(supplied, expected) {
        return Err(("401 Unauthorized", r#"{"error":"invalid admin token"}"#));
    }
    Ok(())
}

fn pacer_for_path(path: &str, timing: BatcherHttpTiming, origin: Instant) -> ResponsePacer {
    let pad_ms = if path == "/v1/submit" || path == "/v1/settle-now" {
        timing.work_pad_ms
    } else {
        timing.fast_pad_ms
    };
    ResponsePacer::new(origin, pad_ms, timing.tick_ms)
}

fn handle_connection(
    mut stream: TcpStream,
    peer_ip: &str,
    sequencer: &Arc<Mutex<ZeroFeeSequencer>>,
    admin_token: Option<&str>,
    backend: &dyn BatchProofBackend,
    timing: BatcherHttpTiming,
    server_origin: Instant,
    stop: &AtomicBool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(TOTAL_READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let Some((req_line, headers, body)) = read_http_request(&mut stream) else {
        // Clock starts after the read attempt so a slowloris timeout does not
        // consume the equalization slot; the 400 still pads like other fast errors.
        let started_at = Instant::now();
        let pacer = ResponsePacer::new(server_origin, timing.fast_pad_ms, timing.tick_ms);
        pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_json(
            &mut stream,
            "400 Bad Request",
            r#"{"error":"malformed, truncated, timed-out, or oversized HTTP request"}"#,
        );
        return;
    };

    // Start the equalization clock after the request is fully read so slowloris
    // read time cannot leak into the paced slot, matching shielded HTTP daemons.
    let started_at = Instant::now();
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let pacer = pacer_for_path(path, timing, server_origin);

    let (status, resp) = dispatch_request(
        method,
        path,
        &headers,
        &body,
        peer_ip,
        sequencer,
        admin_token,
        backend,
    );
    // Wait with no sequencer lock held. Each connection has its own worker thread,
    // so this sleep cannot block accept or unrelated requests.
    pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
    write_json(&mut stream, status, &resp);
}

fn dispatch_request(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &str,
    peer_ip: &str,
    sequencer: &Arc<Mutex<ZeroFeeSequencer>>,
    admin_token: Option<&str>,
    backend: &dyn BatchProofBackend,
) -> (&'static str, String) {
    match (method, path) {
        ("GET", "/v1/status") => {
            let Ok(seq) = sequencer.lock() else {
                return ("500 Internal Server Error", POISONED_JSON.to_string());
            };
            let st = seq.status();
            let resp = format!(
                r#"{{"ok":true,"network_tag":{},"current_batch_id":{},"pending_count":{},"target_batch_size":{},"ready_to_settle":{},"settled_batches":{},"total_zero_fee_txs":{},"user_fee_sats":{},"pow_difficulty_bits":{},"sponsor_pot_sats":{},"target_l1_fee_sats":{},"wal_checkpoint":{},"poisoned":{},"l1_synced_height":{},"l1_nullifiers_tracked":{},"l1_conflict_count":{}}}"#,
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
                st.wal_checkpoint,
                st.poisoned,
                st.l1_synced_height,
                st.l1_nullifiers_tracked,
                st.l1_conflict_count
            );
            ("200 OK", resp)
        }
        ("POST", "/v1/submit") => {
            let Some(wire_hex) = extract_json_str(body, "wire_hex") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing wire_hex"}"#.to_string(),
                );
            };
            let Ok(wire_bytes) = hex::decode(&wire_hex) else {
                return (
                    "400 Bad Request",
                    r#"{"error":"invalid wire_hex"}"#.to_string(),
                );
            };
            let pow_nonce = match extract_json_u64_optional(body, "pow_nonce") {
                Ok(v) => v.unwrap_or(0),
                Err(_) => {
                    return (
                        "400 Bad Request",
                        r#"{"error":"invalid pow_nonce"}"#.to_string(),
                    );
                }
            };
            let funding_id = match extract_json_str(body, "funding_deposit_id_hex") {
                Some(h) if !h.is_empty() => match hex::decode(&h) {
                    Ok(v) if v.len() == 36 => {
                        let mut arr = [0u8; 36];
                        arr.copy_from_slice(&v);
                        Some(arr)
                    }
                    _ => {
                        return (
                            "400 Bad Request",
                            r#"{"error":"funding_deposit_id_hex must be 36 bytes hex"}"#
                                .to_string(),
                        );
                    }
                },
                _ => None,
            };

            let transfer_digest = sha256(&wire_bytes);
            let peeked_nfs = peek_wire_nullifiers(&wire_bytes);
            let now = now_unix_secs();

            // Phase 1 (brief lock): rate-limit strictly by `peer_ip` (never attacker JSON),
            // check capacity, duplicate, & L1 spent nullifiers, then RELEASE lock before STARK!
            let (expected_net, pow_bits) = {
                let Ok(mut seq) = sequencer.lock() else {
                    return ("500 Internal Server Error", POISONED_JSON.to_string());
                };
                match seq.precheck_submit_intake(
                    &transfer_digest,
                    peeked_nfs.as_ref(),
                    peer_ip,
                    now,
                ) {
                    Ok(v) => v,
                    Err(e) => {
                        return (
                            "400 Bad Request",
                            format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                        );
                    }
                }
            };

            // Phase 2 (OFF-LOCK): micro-PoW + wire decode + Plonky3 STARK verification!
            let preverified = match verify_zero_fee_submission_offlock(
                expected_net,
                pow_bits,
                &wire_bytes,
                pow_nonce,
            ) {
                Ok(v) => v,
                Err(e) => {
                    return (
                        "400 Bad Request",
                        format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                    );
                }
            };

            // Phase 3 (brief lock): re-verify TOCTOU & Shield funding allowlist, commit to Pool.
            let Ok(mut seq) = sequencer.lock() else {
                return ("500 Internal Server Error", POISONED_JSON.to_string());
            };
            match seq.commit_preverified_zero_fee(preverified, funding_id, now) {
                Ok(rec) => {
                    let resp = format!(
                        r#"{{"ok":true,"transfer_digest":"{}","batch_id":{},"seq_index":{},"asset":{},"user_fee_sats":{},"status":"sequenced_off_chain"}}"#,
                        hex::encode(&rec.transfer_digest),
                        rec.batch_id,
                        rec.seq_index,
                        rec.asset,
                        rec.user_fee_sats
                    );
                    ("200 OK", resp)
                }
                Err(e) => (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                ),
            }
        }
        ("POST", "/v1/sponsor/fund") => {
            if let Err((status, msg)) = require_admin_auth(admin_token, headers) {
                return (status, msg.to_string());
            }
            let Some(sats) = extract_json_u64(body, "sats") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing or invalid sats"}"#.to_string(),
                );
            };
            let Ok(mut seq) = sequencer.lock() else {
                return ("500 Internal Server Error", POISONED_JSON.to_string());
            };
            match seq.fund_sponsor_pot(sats) {
                Ok(new_bal) => (
                    "200 OK",
                    format!(r#"{{"ok":true,"sponsor_pot_sats":{new_bal}}}"#),
                ),
                Err(e) => (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                ),
            }
        }
        ("POST", "/v1/l1-deposit/approve") => {
            if let Err((status, msg)) = require_admin_auth(admin_token, headers) {
                return (status, msg.to_string());
            }
            let Some(dep_hex) = extract_json_str(body, "funding_deposit_id_hex") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing funding_deposit_id_hex"}"#.to_string(),
                );
            };
            let Ok(dep_raw) = hex::decode(&dep_hex) else {
                return (
                    "400 Bad Request",
                    r#"{"error":"invalid funding_deposit_id_hex"}"#.to_string(),
                );
            };
            if dep_raw.len() != 36 {
                return (
                    "400 Bad Request",
                    r#"{"error":"funding_deposit_id_hex must be 36 bytes hex"}"#.to_string(),
                );
            }
            let Some(acct_hex) = extract_json_str(body, "account_pubkey_hex") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing account_pubkey_hex"}"#.to_string(),
                );
            };
            let Ok(acct_raw) = hex::decode(&acct_hex) else {
                return (
                    "400 Bad Request",
                    r#"{"error":"invalid account_pubkey_hex"}"#.to_string(),
                );
            };
            if acct_raw.len() != 33 {
                return (
                    "400 Bad Request",
                    r#"{"error":"account_pubkey_hex must be 33 bytes compressed secp256k1 pubkey hex"}"#
                        .to_string(),
                );
            }
            let Some(asset_u64) = extract_json_u64(body, "asset") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing or invalid asset"}"#.to_string(),
                );
            };
            let Ok(asset) = u32::try_from(asset_u64) else {
                return (
                    "400 Bad Request",
                    r#"{"error":"asset exceeds u32::MAX"}"#.to_string(),
                );
            };
            let Some(amount) = extract_json_u64(body, "amount") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing or invalid amount"}"#.to_string(),
                );
            };
            let mut dep_id = [0u8; 36];
            dep_id.copy_from_slice(&dep_raw);
            let mut account = [0u8; 33];
            account.copy_from_slice(&acct_raw);
            let deposit = crate::sequencer::ApprovedL1Deposit {
                account,
                asset,
                amount,
            };
            let Ok(mut seq) = sequencer.lock() else {
                return ("500 Internal Server Error", POISONED_JSON.to_string());
            };
            match seq.approve_l1_shield_deposit(dep_id, deposit) {
                Ok(()) => (
                    "200 OK",
                    format!(
                        r#"{{"ok":true,"approved_deposit_id":"{}","account_pubkey_hex":"{}","asset":{},"amount":{}}}"#,
                        hex::encode(&dep_id),
                        hex::encode(&account),
                        asset,
                        amount
                    ),
                ),
                Err(e) => (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                ),
            }
        }
        ("POST", "/v1/l1/sync-nullifiers") => {
            if let Err((status, msg)) = require_admin_auth(admin_token, headers) {
                return (status, msg.to_string());
            }
            let Some(block_height) = extract_json_u64(body, "block_height") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing or invalid block_height"}"#.to_string(),
                );
            };
            let nullifiers_hex =
                match extract_json_str_array_optional(body, "nullifiers_hex", MAX_L1_INGEST_BATCH) {
                    Ok(v) => v,
                    Err(()) => {
                        return (
                            "400 Bad Request",
                            r#"{"error":"invalid or oversized nullifiers_hex array"}"#.to_string(),
                        );
                    }
                };
            let wal_hex = match extract_json_str_optional(body, "wal_hex") {
                Ok(v) => v,
                Err(()) => {
                    return (
                        "400 Bad Request",
                        r#"{"error":"invalid wal_hex"}"#.to_string(),
                    );
                }
            };

            let nullifiers = match (nullifiers_hex, wal_hex) {
                (Some(_), Some(_)) => {
                    return (
                        "400 Bad Request",
                        r#"{"error":"provide either nullifiers_hex or wal_hex, not both"}"#
                            .to_string(),
                    );
                }
                (None, None) => {
                    return (
                        "400 Bad Request",
                        r#"{"error":"missing nullifiers_hex or wal_hex"}"#.to_string(),
                    );
                }
                (Some(hex_items), None) => {
                    let mut parsed = Vec::with_capacity(hex_items.len());
                    for item in hex_items {
                        let Ok(raw) = hex::decode(&item) else {
                            return (
                                "400 Bad Request",
                                r#"{"error":"invalid hex in nullifiers_hex"}"#.to_string(),
                            );
                        };
                        if raw.len() != 32 {
                            return (
                                "400 Bad Request",
                                r#"{"error":"each nullifier in nullifiers_hex must be 32 bytes hex"}"#
                                    .to_string(),
                            );
                        }
                        let mut arr = [0u8; 32];
                        arr.copy_from_slice(&raw);
                        parsed.push(arr);
                    }
                    parsed
                }
                (None, Some(wh)) => {
                    let Ok(wal_bytes) = hex::decode(&wh) else {
                        return (
                            "400 Bad Request",
                            r#"{"error":"invalid wal_hex"}"#.to_string(),
                        );
                    };
                    let expected_net = {
                        let Ok(seq) = sequencer.lock() else {
                            return ("500 Internal Server Error", POISONED_JSON.to_string());
                        };
                        if let Some(reason) = seq.poisoned_reason() {
                            return (
                                "400 Bad Request",
                                format!(
                                    r#"{{"error":"sequencer halted after snapshot durability failure (restart required): {}"}}"#,
                                    json_escape(reason)
                                ),
                            );
                        }
                        if block_height < seq.l1_sync().last_l1_sync_height() {
                            return (
                                "400 Bad Request",
                                format!(
                                    r#"{{"error":"L1 sync block_height regression: got {}, current synced height is {}"}}"#,
                                    block_height,
                                    seq.l1_sync().last_l1_sync_height()
                                ),
                            );
                        }
                        seq.config().network
                    };
                    match extract_nullifiers_from_l1_wal(expected_net, &wal_bytes) {
                        Ok(nfs) => nfs,
                        Err(e) => {
                            return (
                                "400 Bad Request",
                                format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                            );
                        }
                    }
                }
            };

            let Ok(mut seq) = sequencer.lock() else {
                return ("500 Internal Server Error", POISONED_JSON.to_string());
            };
            match seq.ingest_l1_confirmed_nullifiers(block_height, &nullifiers) {
                Ok(rep) => {
                    let resp = format!(
                        r#"{{"ok":true,"block_height":{},"added_nullifiers":{},"duplicate_nullifiers":{},"evicted_pending_transfers":{},"settled_conflict_alerts":{},"total_tracked_nullifiers":{}}}"#,
                        rep.block_height,
                        rep.added_nullifiers,
                        rep.duplicate_nullifiers,
                        rep.evicted_pending_transfers,
                        rep.settled_conflict_alerts,
                        rep.total_tracked_nullifiers
                    );
                    ("200 OK", resp)
                }
                Err(e) => (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                ),
            }
        }
        ("POST", "/v1/settle-now") => {
            if let Err((status, msg)) = require_admin_auth(admin_token, headers) {
                return (status, msg.to_string());
            }
            let Some(txid_hex) = extract_json_str(body, "sponsor_txid") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing sponsor_txid"}"#.to_string(),
                );
            };
            let vout_u64 = match extract_json_u64_optional(body, "sponsor_vout") {
                Ok(v) => v.unwrap_or(0),
                Err(_) => {
                    return (
                        "400 Bad Request",
                        r#"{"error":"invalid sponsor_vout"}"#.to_string(),
                    );
                }
            };
            let Ok(vout) = u32::try_from(vout_u64) else {
                return (
                    "400 Bad Request",
                    r#"{"error":"sponsor_vout exceeds u32::MAX"}"#.to_string(),
                );
            };
            let Some(val_sats) = extract_json_u64(body, "sponsor_value_sats") else {
                return (
                    "400 Bad Request",
                    r#"{"error":"missing or invalid sponsor_value_sats"}"#.to_string(),
                );
            };
            let fee_sats = match extract_json_u64_optional(body, "fee_sats") {
                Ok(v) => v.unwrap_or(500),
                Err(_) => {
                    return (
                        "400 Bad Request",
                        r#"{"error":"invalid fee_sats"}"#.to_string(),
                    );
                }
            };
            let change_spk = match extract_json_str(body, "sponsor_change_spk_hex") {
                Some(h) => match hex::decode(&h) {
                    Ok(b) => b,
                    Err(_) => {
                        return (
                            "400 Bad Request",
                            r#"{"error":"invalid sponsor_change_spk_hex"}"#.to_string(),
                        );
                    }
                },
                None => Vec::new(),
            };
            let Ok(outpoint) = OutPoint::from_display_hex(&txid_hex, vout) else {
                return (
                    "400 Bad Request",
                    r#"{"error":"invalid sponsor_txid"}"#.to_string(),
                );
            };

            // Phase 1 (brief lock): snapshot pending batch & release mutex!
            let snap = {
                let Ok(seq) = sequencer.lock() else {
                    return ("500 Internal Server Error", POISONED_JSON.to_string());
                };
                match seq.prepare_settlement_snapshot(fee_sats) {
                    Ok(s) => s,
                    Err(e) => {
                        return (
                            "400 Bad Request",
                            format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                        );
                    }
                }
            };

            // Phase 2 (OFF-LOCK): run backend STARK batch verification/aggregation!
            let pt_refs: Vec<&PrivateTransfer> = snap.transfers.iter().collect();
            let agg_proof =
                match backend.aggregate_and_verify(snap.network, &pt_refs, &snap.batch_root) {
                    Ok(p) => p,
                    Err(e) => {
                        return (
                            "400 Bad Request",
                            format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                        );
                    }
                };

            // Phase 3 (brief lock): re-verify TOCTOU & commit sponsored anchor atomically.
            let Ok(mut seq) = sequencer.lock() else {
                return ("500 Internal Server Error", POISONED_JSON.to_string());
            };
            match seq.commit_prepared_settlement(
                snap,
                backend.backend_name(),
                agg_proof,
                outpoint,
                val_sats,
                change_spk,
                fee_sats,
                now_unix_secs(),
            ) {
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
                    ("200 OK", resp)
                }
                Err(e) => (
                    "400 Bad Request",
                    format!(r#"{{"error":"{}"}}"#, json_escape(&e)),
                ),
            }
        }
        ("GET", p) if p.starts_with("/v1/settled-batch/") => {
            // Same authorization as POST /v1/settle-now, checked before any
            // existence oracle. Read-only: returns the persisted unsigned
            // anchor bytes so an admin can sign/broadcast externally after
            // a crash/restart; this route never signs or broadcasts.
            if let Err((status, msg)) = require_admin_auth(admin_token, headers) {
                return (status, msg.to_string());
            }
            let Some(id_str) = p
                .strip_prefix("/v1/settled-batch/")
                .and_then(|rest| rest.strip_suffix("/anchor"))
            else {
                return (
                    "404 Not Found",
                    r#"{"error":"not found"}"#.to_string(),
                );
            };
            let Ok(batch_id) = id_str.parse::<u64>() else {
                return (
                    "400 Bad Request",
                    r#"{"error":"invalid batch_id"}"#.to_string(),
                );
            };
            if batch_id == 0 {
                return (
                    "400 Bad Request",
                    r#"{"error":"invalid batch_id"}"#.to_string(),
                );
            }
            let Ok(seq) = sequencer.lock() else {
                return ("500 Internal Server Error", POISONED_JSON.to_string());
            };
            let Some(batch) = seq.settled_batch(batch_id) else {
                return (
                    "404 Not Found",
                    r#"{"error":"settled batch not found"}"#.to_string(),
                );
            };
            let resp = format!(
                r#"{{"ok":true,"batch_id":{},"tx_count":{},"backend":"{}","batch_root":"{}","l1_anchor_commitment":"{}","anchor_txid":"{}","sponsor_fee_sats":{},"user_fee_sats":0,"settled_at_secs":{},"unsigned_anchor_tx_hex":"{}"}}"#,
                batch.batch_id,
                batch.tx_count,
                batch.backend_name,
                hex::encode(&batch.batch_root),
                hex::encode(&batch.anchor_tx.l1_anchor_commitment),
                batch.anchor_tx.anchor_txid_hex,
                batch.anchor_tx.sponsor_fee_sats,
                batch.settled_at_secs,
                hex::encode(&batch.anchor_tx.unsigned_tx_bytes)
            );
            ("200 OK", resp)
        }
        ("GET", p) if p.starts_with("/v1/receipt/") => {
            let digest_hex = p.trim_start_matches("/v1/receipt/");
            let Ok(raw) = hex::decode(digest_hex) else {
                return (
                    "400 Bad Request",
                    r#"{"error":"invalid digest hex"}"#.to_string(),
                );
            };
            if raw.len() != 32 {
                return (
                    "400 Bad Request",
                    r#"{"error":"digest must be 32 bytes"}"#.to_string(),
                );
            }
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&raw);
            let Ok(seq) = sequencer.lock() else {
                return ("500 Internal Server Error", POISONED_JSON.to_string());
            };
            let Some(rec) = seq.receipt(&digest) else {
                return (
                    "404 Not Found",
                    r#"{"error":"receipt not found"}"#.to_string(),
                );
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
                ReceiptStatus::EvictedL1Conflict { l1_block_height } => format!(
                    r#"{{"ok":true,"transfer_digest":"{}","batch_id":{},"seq_index":{},"user_fee_sats":0,"status":"evicted_l1_conflict","l1_block_height":{}}}"#,
                    hex::encode(&rec.transfer_digest),
                    rec.batch_id,
                    rec.seq_index,
                    l1_block_height
                ),
            };
            ("200 OK", resp)
        }
        ("GET", p) if p.starts_with("/v1/escape/") => {
            let digest_hex = p.trim_start_matches("/v1/escape/");
            let Ok(raw) = hex::decode(digest_hex) else {
                return (
                    "400 Bad Request",
                    r#"{"error":"invalid digest hex"}"#.to_string(),
                );
            };
            if raw.len() != 32 {
                return (
                    "400 Bad Request",
                    r#"{"error":"digest must be 32 bytes"}"#.to_string(),
                );
            }
            let mut digest = [0u8; 32];
            digest.copy_from_slice(&raw);
            let Ok(seq) = sequencer.lock() else {
                return ("500 Internal Server Error", POISONED_JSON.to_string());
            };
            let Some(wire_bytes) = seq.export_unilateral_escape_carrier(&digest) else {
                return (
                    "404 Not Found",
                    r#"{"error":"escape carrier not found"}"#.to_string(),
                );
            };
            let resp = format!(
                r#"{{"ok":true,"transfer_digest":"{}","wire_hex":"{}"}}"#,
                hex::encode(&digest),
                hex::encode(wire_bytes)
            );
            ("200 OK", resp)
        }
        _ => ("404 Not Found", r#"{"error":"not found"}"#.to_string()),
    }
}

/// Read an HTTP/1.1 request with a single total deadline (slowloris-resistant) and strict
/// premature-EOF rejection (never forwards truncated bodies).
fn read_http_request(stream: &mut TcpStream) -> Option<(String, Vec<(String, String)>, String)> {
    let deadline = Instant::now() + TOTAL_READ_TIMEOUT;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end;
    loop {
        let rem = deadline.checked_duration_since(Instant::now())?;
        if rem.is_zero() {
            return None;
        }
        let _ = stream.set_read_timeout(Some(rem));
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        if buf.len() + n > MAX_HTTP_BODY_BYTES + MAX_HTTP_HEADER_BYTES {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos + 4 > MAX_HTTP_HEADER_BYTES {
                return None;
            }
            header_end = pos + 4;
            break;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return None;
        }
    }

    let head_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?.to_string();
    let mut headers = Vec::new();
    let mut content_len = 0usize;
    let mut saw_content_len = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_trim = k.trim().to_string();
            let v_trim = v.trim().to_string();
            if k_trim.eq_ignore_ascii_case("content-length") {
                if saw_content_len {
                    // Refuse duplicate Content-Length headers (HTTP smuggling defense).
                    return None;
                }
                saw_content_len = true;
                content_len = v_trim.parse::<usize>().ok()?;
                if content_len > MAX_HTTP_BODY_BYTES {
                    return None;
                }
            }
            headers.push((k_trim, v_trim));
        }
    }

    let target_len = header_end.checked_add(content_len)?;
    while buf.len() < target_len {
        let rem = deadline.checked_duration_since(Instant::now())?;
        if rem.is_zero() {
            return None;
        }
        let _ = stream.set_read_timeout(Some(rem));
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            // Strict premature-EOF rejection: never process a truncated request body!
            return None;
        }
        if buf.len() + n > target_len + 1024 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8(buf[header_end..target_len].to_vec()).ok()?;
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

/// Minimal zero-dep strict top-level JSON object scanner: skips string literals with escapes
/// and nested `{}`/`[]` values cleanly, preventing key-spoofing inside string values and
/// rejecting trailing garbage on numbers (e.g. `123abc`).
enum JsonVal {
    Str(String),
    U64(u64),
    Other,
}

fn parse_top_level_json_field(json: &str, target_key: &str) -> Result<Option<JsonVal>, ()> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    let skip_ws = |b: &[u8], idx: &mut usize| {
        while *idx < b.len() && matches!(b[*idx], b' ' | b'\t' | b'\r' | b'\n') {
            *idx += 1;
        }
    };
    skip_ws(bytes, &mut i);
    if i >= bytes.len() || bytes[i] != b'{' {
        return Err(());
    }
    i += 1;
    skip_ws(bytes, &mut i);
    if i < bytes.len() && bytes[i] == b'}' {
        return Ok(None);
    }

    loop {
        skip_ws(bytes, &mut i);
        let key = parse_json_string(bytes, &mut i)?;
        skip_ws(bytes, &mut i);
        if i >= bytes.len() || bytes[i] != b':' {
            return Err(());
        }
        i += 1;
        skip_ws(bytes, &mut i);
        if i >= bytes.len() {
            return Err(());
        }

        let val = if bytes[i] == b'"' {
            JsonVal::Str(parse_json_string(bytes, &mut i)?)
        } else if bytes[i].is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            // Reject trailing non-delimiter garbage like `123abc` or `12.34`.
            if i < bytes.len() && !matches!(bytes[i], b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n') {
                return Err(());
            }
            let s = std::str::from_utf8(&bytes[start..i]).map_err(|_| ())?;
            let n = s.parse::<u64>().map_err(|_| ())?;
            JsonVal::U64(n)
        } else {
            skip_json_value(bytes, &mut i)?;
            JsonVal::Other
        };

        if key == target_key {
            return Ok(Some(val));
        }
        skip_ws(bytes, &mut i);
        if i >= bytes.len() {
            return Err(());
        }
        match bytes[i] {
            b',' => i += 1,
            b'}' => return Ok(None),
            _ => return Err(()),
        }
    }
}

fn parse_json_string(bytes: &[u8], i: &mut usize) -> Result<String, ()> {
    if *i >= bytes.len() || bytes[*i] != b'"' {
        return Err(());
    }
    *i += 1;
    let mut out = String::new();
    while *i < bytes.len() {
        let b = bytes[*i];
        *i += 1;
        match b {
            b'"' => return Ok(out),
            b'\\' => {
                if *i >= bytes.len() {
                    return Err(());
                }
                let esc = bytes[*i];
                *i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => return Err(()),
                }
            }
            c if c < 0x20 => return Err(()),
            c => out.push(c as char),
        }
    }
    Err(())
}

fn skip_json_value(bytes: &[u8], i: &mut usize) -> Result<(), ()> {
    let mut depth = 0usize;
    while *i < bytes.len() {
        match bytes[*i] {
            b'"' => {
                let _ = parse_json_string(bytes, i)?;
            }
            b'{' | b'[' => {
                depth += 1;
                *i += 1;
            }
            b'}' | b']' => {
                if depth == 0 {
                    return Ok(());
                }
                depth -= 1;
                *i += 1;
                if depth == 0 {
                    return Ok(());
                }
            }
            b',' if depth == 0 => return Ok(()),
            _ => *i += 1,
        }
    }
    if depth == 0 {
        Ok(())
    } else {
        Err(())
    }
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    match parse_top_level_json_field(json, key).ok()? {
        Some(JsonVal::Str(s)) => Some(s),
        _ => None,
    }
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    match parse_top_level_json_field(json, key).ok()? {
        Some(JsonVal::U64(n)) => Some(n),
        _ => None,
    }
}

/// Returns `Ok(None)` if field is absent, `Ok(Some(n))` if valid u64, `Err(())` if present
/// with malformed value (e.g. `"123abc"` or non-number).
fn extract_json_u64_optional(json: &str, key: &str) -> Result<Option<u64>, ()> {
    match parse_top_level_json_field(json, key)? {
        None => Ok(None),
        Some(JsonVal::U64(n)) => Ok(Some(n)),
        Some(_) => Err(()),
    }
}

/// Returns `Ok(None)` if field is absent, `Ok(Some(s))` if valid JSON string, `Err(())`
/// if JSON is malformed or the field is present with a non-string value.
fn extract_json_str_optional(json: &str, key: &str) -> Result<Option<String>, ()> {
    match parse_top_level_json_field(json, key)? {
        None => Ok(None),
        Some(JsonVal::Str(s)) => Ok(Some(s)),
        Some(_) => Err(()),
    }
}

/// Strictly extract a top-level JSON array of strings with a hard item cap.
/// Returns `Ok(None)` if `target_key` is absent, `Ok(Some(items))` if valid, and `Err(())`
/// on malformed JSON, non-array value, non-string element, trailing comma, or `> max_items`.
fn extract_json_str_array_optional(
    json: &str,
    target_key: &str,
    max_items: usize,
) -> Result<Option<Vec<String>>, ()> {
    let bytes = json.as_bytes();
    let mut i = 0usize;
    let skip_ws = |b: &[u8], idx: &mut usize| {
        while *idx < b.len() && matches!(b[*idx], b' ' | b'\t' | b'\r' | b'\n') {
            *idx += 1;
        }
    };
    skip_ws(bytes, &mut i);
    if i >= bytes.len() || bytes[i] != b'{' {
        return Err(());
    }
    i += 1;
    skip_ws(bytes, &mut i);
    if i < bytes.len() && bytes[i] == b'}' {
        return Ok(None);
    }

    loop {
        skip_ws(bytes, &mut i);
        let key = parse_json_string(bytes, &mut i)?;
        skip_ws(bytes, &mut i);
        if i >= bytes.len() || bytes[i] != b':' {
            return Err(());
        }
        i += 1;
        skip_ws(bytes, &mut i);
        if i >= bytes.len() {
            return Err(());
        }

        if key == target_key {
            if bytes[i] != b'[' {
                return Err(());
            }
            i += 1;
            skip_ws(bytes, &mut i);
            let mut items = Vec::new();
            if i < bytes.len() && bytes[i] == b']' {
                return Ok(Some(items));
            }
            loop {
                skip_ws(bytes, &mut i);
                if items.len() >= max_items {
                    return Err(());
                }
                let s = parse_json_string(bytes, &mut i)?;
                items.push(s);
                skip_ws(bytes, &mut i);
                if i >= bytes.len() {
                    return Err(());
                }
                match bytes[i] {
                    b',' => i += 1,
                    b']' => return Ok(Some(items)),
                    _ => return Err(()),
                }
            }
        }

        if bytes[i] == b'"' {
            let _ = parse_json_string(bytes, &mut i)?;
        } else {
            skip_json_value(bytes, &mut i)?;
        }
        skip_ws(bytes, &mut i);
        if i >= bytes.len() {
            return Err(());
        }
        match bytes[i] {
            b',' => i += 1,
            b'}' => return Ok(None),
            _ => return Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_json_parser_defeats_key_spoofing_and_malformed_numbers() {
        // Key name embedded inside another string value must NOT spoof `sats`.
        let spoof = r#"{"sender_tag":"\"sats\":999999","sats":42}"#;
        assert_eq!(extract_json_u64(spoof, "sats"), Some(42));

        // Malformed numeric suffix `123abc` must be rejected (not silently parsed as 123).
        let bad_num = r#"{"pow_nonce":123abc}"#;
        assert!(extract_json_u64_optional(bad_num, "pow_nonce").is_err());

        // Missing optional field returns Ok(None).
        let missing = r#"{"wire_hex":"abcd"}"#;
        assert_eq!(extract_json_u64_optional(missing, "pow_nonce"), Ok(None));
    }

    #[test]
    fn require_admin_auth_fails_closed_when_unset_and_enforces_exact_token() {
        let headers = vec![("X-Batcher-Admin".to_string(), "secret".to_string())];
        // Admin token None -> 403 Forbidden even if header supplied.
        assert_eq!(
            require_admin_auth(None, &headers).unwrap_err().0,
            "403 Forbidden"
        );
        // Wrong or missing token -> 401 Unauthorized.
        assert_eq!(
            require_admin_auth(Some("secret"), &[]).unwrap_err().0,
            "401 Unauthorized"
        );
        assert_eq!(
            require_admin_auth(Some("other"), &headers).unwrap_err().0,
            "401 Unauthorized"
        );
        // Exact match -> Ok.
        assert!(require_admin_auth(Some("secret"), &headers).is_ok());
    }

    #[test]
    fn ct_eq_str_handles_length_mismatch_without_matching() {
        assert!(ct_eq_str("token", "token"));
        assert!(!ct_eq_str("token", "toke"));
        assert!(!ct_eq_str("toke", "token"));
        assert!(!ct_eq_str("token", "tokem"));
        assert!(!ct_eq_str("", "token"));
        assert!(ct_eq_str("", ""));
    }

    fn http_call(addr: std::net::SocketAddr, req: &str) -> String {
        let mut stream = TcpStream::connect(addr).expect("connect batcher HTTP");
        stream.write_all(req.as_bytes()).expect("write request");
        stream.flush().expect("flush");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read response");
        resp
    }

    fn test_seq() -> Arc<Mutex<ZeroFeeSequencer>> {
        let cfg = crate::sequencer::BatcherConfig {
            network: mastercoin_ledger_core::LedgerNetwork::Regtest,
            pow_difficulty_bits: 0,
            ..crate::sequencer::BatcherConfig::default()
        };
        Arc::new(Mutex::new(ZeroFeeSequencer::new(cfg).expect("sequencer")))
    }

    #[test]
    fn response_pacer_deadlines_match_for_fast_error_and_slower_success() {
        // Deterministic: both a 1ms error and a 12ms success finish inside a 40ms slot,
        // so they share the same release deadline.
        let origin = Instant::now();
        let start = origin + Duration::from_millis(7);
        let pacer = ResponsePacer::new(origin, 40, 0);
        let err_deadline = pacer
            .deadline_for_completion(start, start + Duration::from_millis(1), Duration::ZERO)
            .expect("enabled pacer");
        let ok_deadline = pacer
            .deadline_for_completion(start, start + Duration::from_millis(12), Duration::ZERO)
            .expect("enabled pacer");
        assert_eq!(err_deadline, ok_deadline);
        assert_eq!(
            err_deadline.duration_since(start),
            Duration::from_millis(40)
        );
    }

    #[test]
    fn http_success_and_error_share_fast_pad_and_do_not_block_peers() {
        let timing = BatcherHttpTiming {
            fast_pad_ms: 40,
            work_pad_ms: 40,
            tick_ms: 0,
        };
        let seq = test_seq();
        let mut srv = spawn_batcher_server_with_timing(
            "127.0.0.1:0",
            seq.clone(),
            Some("timing-admin".to_string()),
            timing,
        )
        .expect("spawn");

        let t_ok = Instant::now();
        let status = http_call(
            srv.addr,
            "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        let ok_elapsed = t_ok.elapsed();
        assert!(status.contains("200 OK"), "status: {status}");
        assert!(
            ok_elapsed >= Duration::from_millis(38),
            "success must hold the fast pad, got {ok_elapsed:?}"
        );

        let t_err = Instant::now();
        let missing = http_call(
            srv.addr,
            "GET /v1/receipt/00 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        let err_elapsed = t_err.elapsed();
        assert!(missing.contains("400 Bad Request"), "got: {missing}");
        assert!(
            err_elapsed >= Duration::from_millis(38),
            "error must hold the same fast pad, got {err_elapsed:?}"
        );

        let t_404 = Instant::now();
        let not_found = http_call(
            srv.addr,
            "GET /v1/nope HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
        );
        assert!(not_found.contains("404 Not Found"), "got: {not_found}");
        assert!(t_404.elapsed() >= Duration::from_millis(38));

        let t_401 = Instant::now();
        let unauth = http_call(
            srv.addr,
            "POST /v1/sponsor/fund HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 12\r\nConnection: close\r\n\r\n{\"sats\":1000}",
        );
        assert!(unauth.contains("401 Unauthorized"), "got: {unauth}");
        assert!(t_401.elapsed() >= Duration::from_millis(38));

        srv.stop();

        // Concurrent padded requests must overlap. A wall-clock bound on two
        // 40ms pads flakes on loaded CI runners (macOS observed 107ms against
        // a 75ms limit), so prove overlap by event ordering instead, on a
        // second server whose pad is long enough to stage the proof:
        //
        // 1. Peer A funds the sponsor pot by 11. Dispatch mutates the pot
        //    before the response pads, so observing baseline+11 proves A has
        //    dispatched and is now inside its pad with its response pending.
        // 2. Only then launch peer B (funds 7 more) and peer C (404). If B's
        //    dispatch (baseline+18) is observed while A's response is still
        //    pending, B dispatched during A's pad: the pads overlap. A
        //    serialized server cannot dispatch B until A's full pad expires,
        //    so also requiring B's dispatch within half the pad of its launch
        //    cleanly separates the two cases with seconds of slack, instead
        //    of racing scheduler jitter against a 75ms total bound.
        const SLOW_PAD_MS: u64 = 2_000;
        let slow_timing = BatcherHttpTiming {
            fast_pad_ms: SLOW_PAD_MS,
            work_pad_ms: SLOW_PAD_MS,
            tick_ms: 0,
        };
        let mut slow_srv = spawn_batcher_server_with_timing(
            "127.0.0.1:0",
            seq.clone(),
            Some("timing-admin".to_string()),
            slow_timing,
        )
        .expect("spawn slow");
        let addr = slow_srv.addr;

        let pot = |seq: &Arc<Mutex<ZeroFeeSequencer>>| {
            seq.lock().expect("sequencer lock").status().sponsor_pot_sats
        };
        let fund_req = |sats: u64| {
            let body = format!("{{\"sats\":{sats}}}");
            format!(
                "POST /v1/sponsor/fund HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Batcher-Admin: timing-admin\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            )
        };
        let baseline = pot(&seq);

        let a_done = Arc::new(AtomicBool::new(false));
        let a_done_c = a_done.clone();
        let req_a = fund_req(11);
        let ha = thread::spawn(move || {
            let resp = http_call(addr, &req_a);
            a_done_c.store(true, Ordering::SeqCst);
            resp
        });

        // Stage 1: wait until A's dispatch is visible (A is padding now).
        // The 10s bound is only a hang guard, not the overlap assertion.
        let stage1_deadline = Instant::now() + Duration::from_secs(10);
        while pot(&seq) != baseline + 11 {
            assert!(
                Instant::now() < stage1_deadline,
                "first padded request was never dispatched (pot {}, want {})",
                pot(&seq),
                baseline + 11
            );
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            !a_done.load(Ordering::SeqCst),
            "first padded response returned before its pad could stage the proof"
        );

        // Stage 2: B and C launch while A is provably inside its pad.
        let req_b = fund_req(7);
        let hb = thread::spawn(move || http_call(addr, &req_b));
        let hc = thread::spawn(move || {
            http_call(
                addr,
                "GET /v1/nope HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
        });
        let b_deadline = Instant::now() + Duration::from_millis(SLOW_PAD_MS / 2);
        let mut b_dispatched_while_a_padding = false;
        while Instant::now() < b_deadline {
            if pot(&seq) == baseline + 18 {
                b_dispatched_while_a_padding = !a_done.load(Ordering::SeqCst);
                break;
            }
            if a_done.load(Ordering::SeqCst) {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        assert!(
            b_dispatched_while_a_padding,
            "padded requests must not serialize: peer B was not dispatched \
             while peer A was still padding (pot {}, want {}, a_done {})",
            pot(&seq),
            baseline + 18,
            a_done.load(Ordering::SeqCst)
        );

        let ra = ha.join().expect("fund A thread");
        let rb = hb.join().expect("fund B thread");
        let rc = hc.join().expect("404 thread");
        assert!(ra.contains("200 OK"), "got: {ra}");
        assert!(rb.contains("200 OK"), "got: {rb}");
        assert!(rc.contains("404 Not Found"), "got: {rc}");

        slow_srv.stop();
    }

    #[test]
    fn http_work_endpoint_pads_submit_errors() {
        let timing = BatcherHttpTiming {
            fast_pad_ms: 15,
            work_pad_ms: 45,
            tick_ms: 0,
        };
        let mut srv = spawn_batcher_server_with_timing(
            "127.0.0.1:0",
            test_seq(),
            Some("timing-admin".to_string()),
            timing,
        )
        .expect("spawn");

        let body = r#"{"pow_nonce":1}"#;
        let t0 = Instant::now();
        let resp = http_call(
            srv.addr,
            &format!(
                "POST /v1/submit HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
        );
        assert!(resp.contains("400 Bad Request"), "got: {resp}");
        assert!(
            t0.elapsed() >= Duration::from_millis(43),
            "submit error must use work pad, got {:?}",
            t0.elapsed()
        );

        srv.stop();
    }

    #[test]
    fn padded_wait_does_not_hold_sequencer_lock() {
        let timing = BatcherHttpTiming {
            fast_pad_ms: 80,
            work_pad_ms: 80,
            tick_ms: 0,
        };
        let seq = test_seq();
        let mut srv = spawn_batcher_server_with_timing("127.0.0.1:0", seq.clone(), None, timing)
            .expect("spawn");

        let addr = srv.addr;
        let waiter = thread::spawn(move || {
            http_call(
                addr,
                "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            )
        });
        // Dispatch may hold the mutex briefly; padding must not. If the mutex stayed
        // locked across the 80ms slot, try_lock would still fail at 40ms.
        let deadline = Instant::now() + Duration::from_millis(40);
        loop {
            if seq.try_lock().is_ok() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "sequencer mutex must be free while a response is padding"
            );
            thread::sleep(Duration::from_millis(1));
        }
        let status = waiter.join().expect("status waiter");
        assert!(status.contains("200 OK"), "got: {status}");
        srv.stop();
    }

    #[test]
    fn settled_anchor_recovery_requires_admin_auth_and_returns_unsigned_bytes() {
        use mastercoin_consensus_ffi::wire;
        use mastercoin_ledger_core::LedgerNetwork;
        use mastercoin_private_sender::{Wallet, ASSET_MSC};

        let cfg = crate::sequencer::BatcherConfig {
            network: LedgerNetwork::Regtest,
            pow_difficulty_bits: 0,
            rate_limit_window_secs: 60,
            max_txs_per_window: 10,
            target_batch_size: 1,
            max_pending_batch: 32,
            target_l1_fee_sats: 500,
        };
        let mut seq = ZeroFeeSequencer::new(cfg).expect("sequencer");
        seq.fund_sponsor_pot(5_000).unwrap();
        let alice = Wallet::generate(LedgerNetwork::Regtest);
        let shield = alice.prepare_shield(ASSET_MSC, 25_000_000, None).unwrap();
        let wire_bytes = wire::encode(LedgerNetwork::Regtest, &shield.pt);
        let digest = sha256(&wire_bytes);
        let dep = [0xAB; 36];
        seq.approve_l1_shield_deposit(
            dep,
            crate::sequencer::ApprovedL1Deposit {
                account: shield.pt.statement.bound_account.unwrap(),
                asset: shield.pt.statement.asset,
                amount: shield.pt.statement.delta_amount,
            },
        )
        .unwrap();
        seq.submit_zero_fee(&wire_bytes, Some(dep), "127.0.0.1", 0, 8_000)
            .unwrap();
        let settled = seq
            .settle_batch(
                &Plonky3IndividualBackend,
                OutPoint::from_display_hex(&"ee".repeat(32), 0).unwrap(),
                50_000,
                vec![0x51, 0x20, 0x01],
                500,
                8_010,
            )
            .unwrap();
        let anchor_hex = hex::encode(&settled.anchor_tx.unsigned_tx_bytes);
        let anchor_txid = settled.anchor_tx.anchor_txid_hex.clone();
        let seq = Arc::new(Mutex::new(seq));
        let backend = Plonky3IndividualBackend;
        let path = "/v1/settled-batch/1/anchor";

        // No admin token configured: fail closed (403), as settle-now does.
        let (status, _) = dispatch_request(
            "GET", path, &[], "", "127.0.0.1", &seq, None, &backend,
        );
        assert_eq!(status, "403 Forbidden");

        // Missing or wrong token: 401, and no anchor bytes leak.
        for headers in [
            Vec::new(),
            vec![("X-Batcher-Admin".to_string(), "wrong".to_string())],
        ] {
            let (status, body) = dispatch_request(
                "GET",
                path,
                &headers,
                "",
                "127.0.0.1",
                &seq,
                Some("admin-secret"),
                &backend,
            );
            assert_eq!(status, "401 Unauthorized");
            assert!(!body.contains(&anchor_hex), "anchor leaked: {body}");
        }

        // Authorized admin recovers the identical unsigned anchor.
        let admin = vec![("X-Batcher-Admin".to_string(), "admin-secret".to_string())];
        let (status, body) = dispatch_request(
            "GET",
            path,
            &admin,
            "",
            "127.0.0.1",
            &seq,
            Some("admin-secret"),
            &backend,
        );
        assert_eq!(status, "200 OK", "{body}");
        assert!(body.contains(&anchor_hex), "{body}");
        assert!(body.contains(&anchor_txid), "{body}");

        // Unknown batch with valid admin auth: 404.
        let (status, _) = dispatch_request(
            "GET",
            "/v1/settled-batch/99/anchor",
            &admin,
            "",
            "127.0.0.1",
            &seq,
            Some("admin-secret"),
            &backend,
        );
        assert_eq!(status, "404 Not Found");

        // The unauthenticated receipt route must not expose the anchor.
        let receipt_path = format!("/v1/receipt/{}", hex::encode(&digest));
        let (status, body) = dispatch_request(
            "GET",
            &receipt_path,
            &[],
            "",
            "127.0.0.1",
            &seq,
            Some("admin-secret"),
            &backend,
        );
        assert_eq!(status, "200 OK", "{body}");
        assert!(!body.contains("unsigned_anchor_tx_hex"), "{body}");
        assert!(!body.contains(&anchor_hex), "{body}");
    }
}
