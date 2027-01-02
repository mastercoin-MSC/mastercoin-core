//! Issue #779 PR 3 — LightningSwapLeg (BOLT-11 + LND/CLN) E2E & adversarial tests.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use mastercoin_swap::ln_leg::{
    build_bolt11_invoice, parse_bolt11_invoice, LightningNetwork, LightningRpcClient,
    LightningSwapLeg,
};
use mastercoin_swap::swap_leg::{SwapError, SwapLeg};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// RFC 4648 Base64 encode (test-local, mirrors the LND wire format).
fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((triple >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(triple & 0x3f) as usize] as char } else { '=' });
    }
    out
}

/// Strict Base64 decode used by the mock to validate LND settle/cancel
/// bodies the way the real gRPC-gateway would: hex input decodes to the
/// wrong length and is rejected.
fn b64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let pad = if s.ends_with("==") { 2 } else if s.ends_with('=') { 1 } else { 0 };
    let mut out = Vec::new();
    for (i, chunk) in bytes.chunks(4).enumerate() {
        let is_last = (i + 1) * 4 == bytes.len();
        let mut acc: u32 = 0;
        for &b in chunk {
            acc = (acc << 6) | if b == b'=' { 0 } else { val(b)? };
        }
        out.push((acc >> 16) as u8);
        if !(is_last && pad == 2) {
            out.push((acc >> 8) as u8);
        }
        if !(is_last && pad >= 1) {
            out.push(acc as u8);
        }
    }
    Some(out)
}

/// Pull the string value of `"key":"value"` out of a flat mock request body.
fn body_str_field(body: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}":""#);
    let start = body.find(&needle)? + needle.len();
    let rest = &body[start..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

/// Read a whole HTTP/1.1 request (headers + Content-Length body)
/// before answering. A single short read can leave unread request
/// bytes in the socket when it closes, which Winsock turns into an
/// RST (os error 10053 WSAECONNABORTED) inside the client's later
/// reads — deterministic under Windows debug runs.
fn read_framed_http_request(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let mut raw: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut want_total: Option<usize> = None;
    while want_total.map(|w| raw.len() < w).unwrap_or(true) {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if want_total.is_none() {
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let mut body_len = 0usize;
                        for line in String::from_utf8_lossy(&raw[..hdr_end]).lines() {
                            if let Some(v) =
                                line.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                body_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                        want_total = Some(hdr_end + 4 + body_len);
                    }
                }
            }
            Err(_) => break,
        }
    }
    raw
}

/// Half-close after responding and drain, so the client sees a
/// clean FIN after the response, never an RST.
fn finish_mock_response(stream: &mut std::net::TcpStream) {
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
    let mut sink = [0u8; 1024];
    while matches!(stream.read(&mut sink), Ok(n) if n > 0) {}
}

struct MockLndState {
    state: String, // "OPEN" | "ACCEPTED" | "SETTLED" | "CANCELED"
    amt_sat: u64,
    settled_preimage: Option<String>,
    canceled: bool,
    raw_override: Option<String>,
    bolt11: String,
    htlc_expiry_height: u64,
    block_height: u64,
}

impl MockLndState {
    fn new(state: &str, amt_sat: u64, bolt11: String) -> Self {
        Self {
            state: state.to_string(),
            amt_sat,
            settled_preimage: None,
            canceled: false,
            raw_override: None,
            bolt11,
            htlc_expiry_height: 800_100,
            block_height: 800_000,
        }
    }
}

struct MockLndServer {
    addr: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockLndServer {
    fn start(state: Arc<Mutex<MockLndState>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let raw = read_framed_http_request(&mut stream);
                        let req = String::from_utf8_lossy(&raw).to_string();
                        let (hdrs, body) = req.split_once("\r\n\r\n").unwrap_or((&req, ""));
                        let req_line = hdrs.lines().next().unwrap_or("");
                        let mut st = state.lock().unwrap();
                        let mut status_line = "HTTP/1.1 200 OK";
                        let resp_body = if req_line.starts_with("GET /v1/invoice/") {
                            if let Some(raw) = &st.raw_override {
                                raw.clone()
                            } else {
                                // Bind the response to the hash in the path,
                                // like real LND: r_hash is Base64 of the bytes.
                                let hash_hex = req_line
                                    .trim_start_matches("GET /v1/invoice/")
                                    .split_whitespace()
                                    .next()
                                    .unwrap_or("");
                                let hash_bytes = hex::decode(hash_hex).unwrap_or_default();
                                format!(
                                    r#"{{"r_hash":"{}","payment_request":"{}","state":"{}","amt_paid_sat":"{}","htlcs":[{{"state":"ACCEPTED","amt_msat":"{}","expiry_height":{}}}]}}"#,
                                    b64_encode(&hash_bytes),
                                    st.bolt11,
                                    st.state,
                                    st.amt_sat,
                                    st.amt_sat.saturating_mul(1000),
                                    st.htlc_expiry_height
                                )
                            }
                        } else if req_line.starts_with("GET /v1/getinfo") {
                            // A signet node: lock-opening verification
                            // reads the node's own network from here.
                            format!(r#"{{"block_height":{},"chains":[{{"chain":"bitcoin","network":"signet"}}]}}"#, st.block_height)
                        } else if req_line.starts_with("POST /v1/getinfo") {
                            format!(r#"{{"blockheight":{},"network":"signet"}}"#, st.block_height)
                        } else if req_line.starts_with("POST /v1/listinvoices") {
                            // CLN lookup path; tests drive it via raw_override.
                            st.raw_override.clone().unwrap_or_else(|| "{}".to_string())
                        } else if req_line.starts_with("POST /v2/invoices/settle") {
                            // Validate like LND's gRPC-gateway: `preimage`
                            // must be Base64 decoding to exactly 32 bytes.
                            let ok = body_str_field(body, "preimage")
                                .and_then(|s| b64_decode(&s))
                                .is_some_and(|v| v.len() == 32);
                            if ok {
                                st.state = "SETTLED".to_string();
                                st.settled_preimage = Some(body.to_string());
                                "{}".to_string()
                            } else {
                                status_line = "HTTP/1.1 400 Bad Request";
                                r#"{"error":"invalid base64 preimage"}"#.to_string()
                            }
                        } else if req_line.starts_with("POST /v2/invoices/cancel") {
                            let ok = body_str_field(body, "payment_hash")
                                .and_then(|s| b64_decode(&s))
                                .is_some_and(|v| v.len() == 32);
                            if ok {
                                st.state = "CANCELED".to_string();
                                st.canceled = true;
                                "{}".to_string()
                            } else {
                                status_line = "HTTP/1.1 400 Bad Request";
                                r#"{"error":"invalid base64 payment_hash"}"#.to_string()
                            }
                        } else {
                            "{}".to_string()
                        };
                        let resp = format!(
                            "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                        let _ = stream.flush();
                        finish_mock_response(&mut stream);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for MockLndServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn test_bolt11_roundtrip_and_tamper_rejection() {
    let preimage = sha256(b"ln-submarine-preimage-v1");
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(LightningNetwork::Signet, 50_000, 1_750_000_000, &payment_hash, 1800);
    assert!(inv.starts_with("lntbs500000n1"));

    let parsed = parse_bolt11_invoice(&inv).expect("parse valid bolt11");
    assert_eq!(parsed.network, LightningNetwork::Signet);
    assert_eq!(parsed.amount_msat, Some(50_000_000));
    assert_eq!(parsed.payment_hash, payment_hash);
    assert_eq!(parsed.expiry_secs, 1800);

    // Flipping a character must fail Bech32 checksum
    let mut bad = inv.clone().into_bytes();
    let idx = bad.len() - 2;
    bad[idx] = if bad[idx] == b'q' { b'p' } else { b'q' };
    let bad_s = String::from_utf8(bad).unwrap();
    assert!(matches!(parse_bolt11_invoice(&bad_s), Err(SwapError::InvalidProof(_))));
}

#[test]
fn test_lightning_swap_leg_submarine_claim_and_cancel_refund() {
    let preimage = sha256(b"ln-submarine-secret");
    let payment_hash = sha256(&preimage);
    // Signet: lock-opening paths refuse mainnet (new mainnet swaps
    // are refused until external audit); claim/cancel below are
    // network-agnostic and keep their assertions unchanged.
    let inv = build_bolt11_invoice(LightningNetwork::Signet, 100_000, now_unix(), &payment_hash, 3600);

    let st = Arc::new(Mutex::new(MockLndState::new("OPEN", 0, inv.clone())));
    let srv = MockLndServer::start(st.clone());

    let leg = LightningSwapLeg {
        network: LightningNetwork::Signet,
        bolt11_invoice: inv.clone(),
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()).with_macaroon_hex("deadbeef"),
        min_htlc_expiry_margin_blocks: 40,
    };

    assert_eq!(leg.lock_address().unwrap(), inv);

    // OPEN (unpaid) invoice MUST be rejected
    assert!(matches!(leg.verify_lock(100_000), Err(SwapError::InvalidState(_))));

    // Mark ACCEPTED (HTLC locked in-flight)
    {
        let mut s = st.lock().unwrap();
        s.state = "ACCEPTED".to_string();
        s.amt_sat = 100_000;
    }
    let receipt = leg.verify_lock(100_000).expect("verify accepted hold invoice");
    assert_eq!(receipt.amount_atomic, 100_000);

    // Wrong preimage MUST fail before touching LND
    let mut bad_pre = preimage;
    bad_pre[0] ^= 1;
    assert!(matches!(leg.claim_with_secret(&bad_pre), Err(SwapError::InvalidProof(_))));

    // Valid preimage settles hold invoice & allows extraction. The mock
    // rejects anything but Base64-of-32-bytes, and the recorded body must
    // carry the Base64 preimage, never its 64-char hex form.
    let claim = leg.claim_with_secret(&preimage).expect("settle hold invoice");
    assert_eq!(leg.extract_secret_from_claim(&claim).unwrap(), preimage);
    let recorded = st.lock().unwrap().settled_preimage.clone().expect("settle recorded");
    assert_eq!(recorded, format!(r#"{{"preimage":"{}"}}"#, b64_encode(&preimage)));
    assert!(!recorded.contains(&hex::encode(&preimage)));

    // Refund cancels hold invoice cleanly
    let _refund = leg.build_refund().expect("cancel hold invoice");
    assert!(st.lock().unwrap().canceled);
}

#[test]
fn test_verify_lock_rejects_underpayment_despite_full_invoice_amount() {
    // B-1 regression: invoice face amount (100_000) >= expected, but the
    // amount actually paid (50_000) is below expected. The old
    // paid.max(invoice) logic verified this as locked; it must fail closed.
    let preimage = sha256(b"ln-underpayment-secret");
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(LightningNetwork::Signet, 100_000, now_unix(), &payment_hash, 3600);
    let st = Arc::new(Mutex::new(MockLndState::new("ACCEPTED", 50_000, inv.clone())));
    let srv = MockLndServer::start(st.clone());
    let leg = LightningSwapLeg {
        network: LightningNetwork::Signet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()),
        min_htlc_expiry_margin_blocks: 40,
    };
    assert!(
        matches!(leg.verify_lock(100_000), Err(SwapError::InvalidProof(_))),
        "underpaid hold invoice must not verify as locked"
    );
}

#[test]
fn test_lookup_invoice_memo_cannot_spoof_settled_state() {
    // B-2 regression: an OPEN invoice whose memo says "SETTLED" must parse
    // as Open (exact `state` field only), and verify_lock must refuse it.
    let preimage = sha256(b"ln-memo-spoof-secret");
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(LightningNetwork::Signet, 100_000, now_unix(), &payment_hash, 3600);
    let mut state = MockLndState::new("OPEN", 100_000, inv.clone());
    state.raw_override = Some(format!(
        r#"{{"r_hash":"{}","payment_request":"{}","memo":"SETTLED","state":"OPEN","amt_paid_sat":"100000"}}"#,
        b64_encode(&payment_hash),
        inv
    ));
    let st = Arc::new(Mutex::new(state));
    let srv = MockLndServer::start(st.clone());
    let leg = LightningSwapLeg {
        network: LightningNetwork::Signet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()),
        min_htlc_expiry_margin_blocks: 40,
    };
    let (state, _paid) = leg.rpc.lookup_invoice(&payment_hash).expect("lookup");
    assert_eq!(format!("{state:?}"), "Open");
    assert!(matches!(leg.verify_lock(100_000), Err(SwapError::InvalidState(_))));
}

/// Build a CLN leg whose mock `listinvoices` reply is `raw`, with the
/// placeholders `{HASH}` (payment_hash hex) and `{INV}` (bolt11 string)
/// substituted so fixtures stay bound to the leg's invoice.
fn cln_leg_with_raw(raw: String, secret: &[u8]) -> (LightningSwapLeg, MockLndServer) {
    let preimage = sha256(secret);
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(LightningNetwork::Signet, 100_000, now_unix(), &payment_hash, 3600);
    let raw = raw
        .replace("{HASH}", &hex::encode(&payment_hash))
        .replace("{INV}", &inv);
    let mut state = MockLndState::new("ACCEPTED", 0, inv.clone());
    state.raw_override = Some(raw);
    let st = Arc::new(Mutex::new(state));
    let srv = MockLndServer::start(st);
    let leg = LightningSwapLeg {
        network: LightningNetwork::Signet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::cln(srv.addr.clone()),
        min_htlc_expiry_margin_blocks: 40,
    };
    (leg, srv)
}

#[test]
fn test_cln_verify_lock_rejects_underpayment_despite_face_amount() {
    // Attack: CLN invoice face is 100_000 sats (amount_msat 100000000) but
    // only 50_000 sats were received. Old code read the face as sats and
    // verified; verify_lock must fail closed on the received amount.
    let (leg, _srv) = cln_leg_with_raw(
        r#"{"invoices":[{"payment_hash":"{HASH}","bolt11":"{INV}","amount_msat":100000000,"amount_received_msat":50000000,"status":"accepted","htlcs":[{"expiry_height":800100}]}]}"#.to_string(),
        b"cln-underpayment-secret",
    );
    assert!(
        matches!(leg.verify_lock(100_000), Err(SwapError::InvalidProof(_))),
        "CLN underpaid hold invoice must not verify as locked"
    );
}

#[test]
fn test_cln_verify_lock_full_payment_receipt_is_received_sats() {
    let (leg, _srv) = cln_leg_with_raw(
        r#"{"invoices":[{"payment_hash":"{HASH}","bolt11":"{INV}","amount_msat":100000000,"amount_received_msat":100000000,"status":"accepted","htlcs":[{"expiry_height":800100}]}]}"#.to_string(),
        b"cln-full-payment-secret",
    );
    let receipt = leg.verify_lock(100_000).expect("verify CLN accepted hold invoice");
    assert_eq!(receipt.amount_atomic, 100_000, "receipt must be received sats, not msat face");
}

#[test]
fn test_cln_verify_lock_missing_amount_received_fails_closed() {
    let (leg, _srv) = cln_leg_with_raw(
        r#"{"invoices":[{"payment_hash":"{HASH}","bolt11":"{INV}","amount_msat":100000000,"status":"accepted"}]}"#.to_string(),
        b"cln-missing-received-secret",
    );
    assert!(
        matches!(leg.verify_lock(100_000), Err(SwapError::Rpc(_))),
        "CLN response without amount_received_msat must fail closed with an RPC parse error"
    );
}

#[test]
fn test_lnd_verify_lock_missing_amt_paid_fails_closed_despite_value() {
    // Attack: LND omits amt_paid_sat (zero-omission) but carries the face
    // `value`. The face amount must not substitute for payment.
    let preimage = sha256(b"lnd-missing-amt-paid-secret");
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(LightningNetwork::Signet, 100_000, now_unix(), &payment_hash, 3600);
    let mut state = MockLndState::new("ACCEPTED", 100_000, inv.clone());
    state.raw_override = Some(format!(
        r#"{{"r_hash":"{}","payment_request":"{}","state":"ACCEPTED","value":"100000"}}"#,
        b64_encode(&payment_hash),
        inv
    ));
    let st = Arc::new(Mutex::new(state));
    let srv = MockLndServer::start(st);
    let leg = LightningSwapLeg {
        network: LightningNetwork::Signet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()),
        min_htlc_expiry_margin_blocks: 40,
    };
    assert!(
        matches!(leg.verify_lock(100_000), Err(SwapError::Rpc(_))),
        "LND response without amt_paid_sat must fail closed with an RPC parse error"
    );
}

#[test]
fn test_verify_lock_rejects_already_settled_invoice_replay() {
    // A settled invoice's preimage is already revealed and it can no
    // longer be cancelled; crediting it as a fresh lock is a replay.
    let preimage = sha256(b"ln-settled-replay-secret");
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(LightningNetwork::Signet, 100_000, now_unix(), &payment_hash, 3600);
    let st = Arc::new(Mutex::new(MockLndState::new("SETTLED", 100_000, inv.clone())));
    let srv = MockLndServer::start(st);
    let leg = LightningSwapLeg {
        network: LightningNetwork::Signet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()),
        min_htlc_expiry_margin_blocks: 40,
    };
    assert!(
        matches!(leg.verify_lock(100_000), Err(SwapError::InvalidState(_))),
        "already-settled invoice must not verify as a fresh lock"
    );
}

#[test]
fn test_verify_lock_rejects_htlc_expiring_inside_safety_margin() {
    // Tip 800_000 (mock), margin 40, HTLC expiry 800_010: only 10 blocks
    // remain, so the HTLC could time out and refund the payer after the
    // counterparty leg locks. Must fail closed.
    let preimage = sha256(b"ln-low-htlc-expiry-secret");
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(LightningNetwork::Signet, 100_000, now_unix(), &payment_hash, 3600);
    let mut state = MockLndState::new("ACCEPTED", 100_000, inv.clone());
    state.htlc_expiry_height = 800_010;
    let st = Arc::new(Mutex::new(state));
    let srv = MockLndServer::start(st);
    let leg = LightningSwapLeg {
        network: LightningNetwork::Signet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()),
        min_htlc_expiry_margin_blocks: 40,
    };
    assert!(
        matches!(leg.verify_lock(100_000), Err(SwapError::InvalidProof(_))),
        "HTLC expiring inside the safety margin must not verify"
    );
}

#[test]
fn test_verify_lock_rejects_expired_bolt11_and_zero_expected() {
    let preimage = sha256(b"ln-expired-invoice-secret");
    let payment_hash = sha256(&preimage);
    // Timestamp long past with a 60-second expiry.
    let inv = build_bolt11_invoice(LightningNetwork::Signet, 100_000, 1_600_000_000, &payment_hash, 60);
    let st = Arc::new(Mutex::new(MockLndState::new("ACCEPTED", 100_000, inv.clone())));
    let srv = MockLndServer::start(st);
    let leg = LightningSwapLeg {
        network: LightningNetwork::Signet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()),
        min_htlc_expiry_margin_blocks: 40,
    };
    assert!(matches!(leg.lock_address(), Err(SwapError::InvalidProof(_))));
    assert!(matches!(leg.verify_lock(100_000), Err(SwapError::InvalidProof(_))));
    assert!(matches!(leg.verify_lock(0), Err(SwapError::InvalidProof(_))));
}

#[test]
fn test_verify_lock_rejects_node_invoice_mismatch() {
    // The node reports a different BOLT-11 string (same hash) than the
    // leg's invoice: without signature verification in the framing
    // parser, this binding is what authenticates the invoice.
    let preimage = sha256(b"ln-invoice-mismatch-secret");
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(LightningNetwork::Signet, 100_000, now_unix(), &payment_hash, 3600);
    let other_inv =
        build_bolt11_invoice(LightningNetwork::Signet, 100_000, now_unix() - 10, &payment_hash, 7200);
    assert_ne!(inv, other_inv);
    let st = Arc::new(Mutex::new(MockLndState::new("ACCEPTED", 100_000, other_inv)));
    let srv = MockLndServer::start(st);
    let leg = LightningSwapLeg {
        network: LightningNetwork::Signet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()),
        min_htlc_expiry_margin_blocks: 40,
    };
    assert!(
        matches!(leg.verify_lock(100_000), Err(SwapError::InvalidProof(_))),
        "node-returned invoice differing from the leg invoice must fail closed"
    );
}

#[test]
fn test_cln_verify_lock_confusion_attack_end_to_end() {
    // Full-stack version of the description key-confusion exploit: only
    // 1 sat received, expires_at would inflate it to 1_750_003 sats
    // under substring parsing. verify_lock must refuse the lock.
    let (leg, _srv) = cln_leg_with_raw(
        r#"{"invoices":[{"payment_hash":"{HASH}","bolt11":"{INV}","label":"swap-1","status":"accepted","description":"amount_received_msat","expires_at":1750003600,"amount_msat":100000000,"amount_received_msat":1000,"htlcs":[{"expiry_height":800100}]}]}"#.to_string(),
        b"cln-confusion-attack-secret",
    );
    assert!(
        matches!(leg.verify_lock(100_000), Err(SwapError::InvalidProof(_))),
        "1-sat payment dressed up by key confusion must not verify as 100_000 sats"
    );
}
