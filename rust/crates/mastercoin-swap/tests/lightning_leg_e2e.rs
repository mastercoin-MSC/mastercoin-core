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

struct MockLndState {
    state: String, // "OPEN" | "ACCEPTED" | "SETTLED" | "CANCELED"
    amt_sat: u64,
    settled_preimage: Option<String>,
    canceled: bool,
    raw_override: Option<String>,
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
                        let mut buf = vec![0u8; 16384];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let (hdrs, body) = req.split_once("\r\n\r\n").unwrap_or((&req, ""));
                        let req_line = hdrs.lines().next().unwrap_or("");
                        let mut st = state.lock().unwrap();
                        let resp_body = if req_line.starts_with("GET /v1/invoice/") {
                            if let Some(raw) = &st.raw_override {
                                raw.clone()
                            } else {
                                format!(r#"{{"state":"{}","amt_paid_sat":"{}"}}"#, st.state, st.amt_sat)
                            }
                        } else if req_line.starts_with("POST /v1/listinvoices") {
                            // CLN lookup path; tests drive it via raw_override.
                            st.raw_override.clone().unwrap_or_else(|| "{}".to_string())
                        } else if req_line.starts_with("POST /v2/invoices/settle") {
                            st.state = "SETTLED".to_string();
                            st.settled_preimage = Some(body.to_string());
                            "{}".to_string()
                        } else if req_line.starts_with("POST /v2/invoices/cancel") {
                            st.state = "CANCELED".to_string();
                            st.canceled = true;
                            "{}".to_string()
                        } else {
                            "{}".to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = stream.write_all(resp.as_bytes());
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
    let inv = build_bolt11_invoice(LightningNetwork::Mainnet, 100_000, 1_750_000_100, &payment_hash, 3600);

    let st = Arc::new(Mutex::new(MockLndState {
        state: "OPEN".to_string(),
        amt_sat: 0,
        settled_preimage: None,
        canceled: false,
        raw_override: None,
    }));
    let srv = MockLndServer::start(st.clone());

    let leg = LightningSwapLeg {
        network: LightningNetwork::Mainnet,
        bolt11_invoice: inv.clone(),
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()).with_macaroon_hex("deadbeef"),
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

    // Valid preimage settles hold invoice & allows extraction
    let claim = leg.claim_with_secret(&preimage).expect("settle hold invoice");
    assert_eq!(leg.extract_secret_from_claim(&claim).unwrap(), preimage);
    assert!(st.lock().unwrap().settled_preimage.is_some());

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
    let inv = build_bolt11_invoice(LightningNetwork::Mainnet, 100_000, 1_750_000_200, &payment_hash, 3600);
    let st = Arc::new(Mutex::new(MockLndState {
        state: "ACCEPTED".to_string(),
        amt_sat: 50_000,
        settled_preimage: None,
        canceled: false,
        raw_override: None,
    }));
    let srv = MockLndServer::start(st.clone());
    let leg = LightningSwapLeg {
        network: LightningNetwork::Mainnet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()),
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
    let inv = build_bolt11_invoice(LightningNetwork::Mainnet, 100_000, 1_750_000_300, &payment_hash, 3600);
    let st = Arc::new(Mutex::new(MockLndState {
        state: "OPEN".to_string(),
        amt_sat: 100_000,
        settled_preimage: None,
        canceled: false,
        raw_override: Some(
            r#"{"memo":"SETTLED","state":"OPEN","amt_paid_sat":"100000"}"#.to_string(),
        ),
    }));
    let srv = MockLndServer::start(st.clone());
    let leg = LightningSwapLeg {
        network: LightningNetwork::Mainnet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()),
    };
    let (state, _paid) = leg.rpc.lookup_invoice(&payment_hash).expect("lookup");
    assert_eq!(format!("{state:?}"), "Open");
    assert!(matches!(leg.verify_lock(100_000), Err(SwapError::InvalidState(_))));
}

fn cln_leg_with_raw(raw: String, secret: &[u8]) -> (LightningSwapLeg, MockLndServer) {
    let preimage = sha256(secret);
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(LightningNetwork::Mainnet, 100_000, 1_750_000_400, &payment_hash, 3600);
    let st = Arc::new(Mutex::new(MockLndState {
        state: "ACCEPTED".to_string(),
        amt_sat: 0,
        settled_preimage: None,
        canceled: false,
        raw_override: Some(raw),
    }));
    let srv = MockLndServer::start(st);
    let leg = LightningSwapLeg {
        network: LightningNetwork::Mainnet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::cln(srv.addr.clone()),
    };
    (leg, srv)
}

#[test]
fn test_cln_verify_lock_rejects_underpayment_despite_face_amount() {
    // Attack: CLN invoice face is 100_000 sats (amount_msat 100000000) but
    // only 50_000 sats were received. Old code read the face as sats and
    // verified; verify_lock must fail closed on the received amount.
    let (leg, _srv) = cln_leg_with_raw(
        r#"{"invoices":[{"amount_msat":100000000,"amount_received_msat":50000000,"status":"accepted"}]}"#.to_string(),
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
        r#"{"invoices":[{"amount_msat":100000000,"amount_received_msat":100000000,"status":"accepted"}]}"#.to_string(),
        b"cln-full-payment-secret",
    );
    let receipt = leg.verify_lock(100_000).expect("verify CLN accepted hold invoice");
    assert_eq!(receipt.amount_atomic, 100_000, "receipt must be received sats, not msat face");
}

#[test]
fn test_cln_verify_lock_missing_amount_received_fails_closed() {
    let (leg, _srv) = cln_leg_with_raw(
        r#"{"invoices":[{"amount_msat":100000000,"status":"accepted"}]}"#.to_string(),
        b"cln-missing-received-secret",
    );
    assert!(
        leg.verify_lock(100_000).is_err(),
        "CLN response without amount_received_msat must fail closed"
    );
}

#[test]
fn test_lnd_verify_lock_missing_amt_paid_fails_closed_despite_value() {
    // Attack: LND omits amt_paid_sat (zero-omission) but carries the face
    // `value`. The face amount must not substitute for payment.
    let preimage = sha256(b"lnd-missing-amt-paid-secret");
    let payment_hash = sha256(&preimage);
    let inv = build_bolt11_invoice(LightningNetwork::Mainnet, 100_000, 1_750_000_500, &payment_hash, 3600);
    let st = Arc::new(Mutex::new(MockLndState {
        state: "ACCEPTED".to_string(),
        amt_sat: 100_000,
        settled_preimage: None,
        canceled: false,
        raw_override: Some(r#"{"state":"ACCEPTED","value":"100000"}"#.to_string()),
    }));
    let srv = MockLndServer::start(st);
    let leg = LightningSwapLeg {
        network: LightningNetwork::Mainnet,
        bolt11_invoice: inv,
        expected_payment_hash: payment_hash,
        rpc: LightningRpcClient::lnd(srv.addr.clone()),
    };
    assert!(
        leg.verify_lock(100_000).is_err(),
        "LND response without amt_paid_sat must fail closed"
    );
}
