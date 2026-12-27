//! Adversarial security regression tests for `mastercoin-sponsor` (SPONSOR-SEC-1).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use mastercoin_sponsor::policy::SponsorPolicy;
use mastercoin_sponsor::relay::GaslessRelay;
use mastercoin_sponsor::server::spawn_sponsor_server;
use mastercoin_tx::{SecretKey, SpendingKind};
use mastercoin_wire::Network;

fn raw_http(addr: std::net::SocketAddr, req: &[u8]) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(req).unwrap();
    let _ = s.flush();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    String::from_utf8_lossy(&out).to_string()
}

#[test]
fn sponsor_sec1_rejects_unknown_json_fields_and_emits_no_store_on_api_json() {
    let sk = SecretKey::from_bytes([0x55; 32], Network::Regtest).unwrap();
    let relay = Arc::new(
        GaslessRelay::new(
            Network::Regtest,
            sk,
            SpendingKind::P2wpkh,
            vec![],
            SponsorPolicy::default(),
            None,
        )
        .unwrap(),
    );
    let mut srv = spawn_sponsor_server("127.0.0.1:0".parse().unwrap(), relay).unwrap();

    // 1. Typo/unknown field in /api/v1/sponsor/finalize ("broadcats": false) must be rejected (400),
    //    never silently ignored!
    let body = r#"{"lease_id":"L1","user_signed_tx_hex":"00","broadcats":false}"#;
    let req = format!(
        "POST /api/v1/sponsor/finalize HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let resp = raw_http(srv.listen_addr, req.as_bytes());
    assert!(resp.starts_with("HTTP/1.1 400"), "unknown field must fail 400, got: {resp}");
    assert!(resp.contains("unknown field 'broadcats'"), "got: {resp}");
    assert!(resp.contains("Cache-Control: no-store"), "API JSON must set no-store: {resp}");
    assert!(resp.contains("X-Content-Type-Options: nosniff"));

    // 2. Unknown field in /api/v1/sponsor/prepare must fail 400.
    let body2 = r#"{"sender_address":"a","sender_txid":"00","sender_vout":0,"sender_value_sats":1000,"property_id":1,"amount":1,"recipient_address":"b","evil":true}"#;
    let req2 = format!(
        "POST /api/v1/sponsor/prepare HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
        body2.len(),
        body2
    );
    let resp2 = raw_http(srv.listen_addr, req2.as_bytes());
    assert!(resp2.starts_with("HTTP/1.1 400"), "got: {resp2}");
    assert!(resp2.contains("unknown field 'evil'"), "got: {resp2}");

    // 3. Unknown field in /api/v1/escrow/draft must fail 400.
    let body3 = r#"{"amount":1000,"buyer_pubkey":"aa","seller_pubkey":"bb","agent_pubkey":"cc","unexpected":1}"#;
    let req3 = format!(
        "POST /api/v1/escrow/draft HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
        body3.len(),
        body3
    );
    let resp3 = raw_http(srv.listen_addr, req3.as_bytes());
    assert!(resp3.starts_with("HTTP/1.1 400"), "got: {resp3}");
    assert!(resp3.contains("unknown field 'unexpected'"), "got: {resp3}");

    srv.stop();
}
