//! Wave 7A Adversarial Security Audit Regression Suite (`mastercoin-sponsor`).
//!
//! Covers:
//! 1. CRITICAL #1: `/api/v1/escrow/draft` `3of5` rejects missing/hardcoded/duplicate agent pubkeys.
//! 2. CRITICAL #2: Direct BTC dust theft blocked in both `prepare` (P2WPKH->P2PKH) and `prepare_batch`.
//! 3. CRITICAL #3: Class C self-send (`recipient == sender`) refused unconditionally.
//! 4. MEDIUM #14: `sender_kind` mismatch and Mainnet native-witness senders refused fail-closed.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

use mastercoin_sponsor::{
    policy::SponsorPolicy,
    pool::SponsorUtxo,
    relay::{BatchRecipientSpec, GaslessRelay, PrepareBatchRequest, PrepareRequest},
    server::spawn_sponsor_server,
};
use mastercoin_tx::{SecretKey, SpendingKind};
use mastercoin_wire::{hex, Address, Network, OutPoint};

fn key_from_byte(b: u8, net: Network) -> SecretKey {
    SecretKey::from_bytes([b; 32], net).unwrap()
}

fn make_relay(net: Network) -> GaslessRelay {
    let sponsor_sk = key_from_byte(0x55, net);
    GaslessRelay::new(
        net,
        sponsor_sk,
        SpendingKind::P2pkh,
        vec![SponsorUtxo {
            outpoint: OutPoint {
                txid: [0x99; 32],
                vout: 0,
            },
            value_sats: 100_000,
            kind: SpendingKind::P2pkh,
        }],
        SponsorPolicy {
            allowed_properties: vec![1, 3],
            fee_rate_sat_vb: 5,
            max_sponsor_cost_sats: 10_000,
            max_txs_per_sender: 10,
            window_secs: 3600,
            lease_ttl_secs: 120,
            ..SponsorPolicy::default()
        },
        None,
    )
    .unwrap()
}

fn post_json(addr: std::net::SocketAddr, path: &str, body: &str) -> String {
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    resp
}

#[test]
fn wave7a_3of5_escrow_draft_rejects_missing_or_duplicate_agent_pubkeys() {
    let relay = Arc::new(make_relay(Network::Regtest));
    let mut srv = spawn_sponsor_server("127.0.0.1:0".parse().unwrap(), relay).unwrap();

    let buyer = hex::encode(&key_from_byte(11, Network::Regtest).compressed_pubkey());
    let seller = hex::encode(&key_from_byte(12, Network::Regtest).compressed_pubkey());
    let agent1 = hex::encode(&key_from_byte(13, Network::Regtest).compressed_pubkey());
    let agent2 = hex::encode(&key_from_byte(14, Network::Regtest).compressed_pubkey());
    let agent3 = hex::encode(&key_from_byte(15, Network::Regtest).compressed_pubkey());

    // 1. Omitting agent2_pubkey / agent3_pubkey must fail closed (no compromised hardcoded fallback keys!)
    let missing_body = format!(
        r#"{{"topology":"3of5","property_id":1,"amount":1000,"buyer_pubkey":"{buyer}","seller_pubkey":"{seller}","agent_pubkey":"{agent1}"}}"#
    );
    let resp_missing = post_json(srv.listen_addr, "/api/v1/escrow/draft", &missing_body);
    assert!(
        resp_missing.starts_with("HTTP/1.1 400") || resp_missing.starts_with("HTTP/1.1 422"),
        "missing 3of5 agent keys must fail closed, got: {resp_missing}"
    );

    // 2. Duplicate agent keys must be rejected
    let dup_body = format!(
        r#"{{"topology":"3of5","property_id":1,"amount":1000,"buyer_pubkey":"{buyer}","seller_pubkey":"{seller}","agent_pubkey":"{agent1}","agent2_pubkey":"{agent1}","agent3_pubkey":"{agent3}"}}"#
    );
    let resp_dup = post_json(srv.listen_addr, "/api/v1/escrow/draft", &dup_body);
    assert!(
        resp_dup.contains("pairwise distinct"),
        "duplicate 3of5 keys must fail closed, got: {resp_dup}"
    );

    // 3. Five distinct valid pubkeys succeed cleanly
    let ok_body = format!(
        r#"{{"topology":"3of5","property_id":1,"amount":1000,"buyer_pubkey":"{buyer}","seller_pubkey":"{seller}","agent_pubkey":"{agent1}","agent2_pubkey":"{agent2}","agent3_pubkey":"{agent3}"}}"#
    );
    let resp_ok = post_json(srv.listen_addr, "/api/v1/escrow/draft", &ok_body);
    assert!(
        resp_ok.starts_with("HTTP/1.1 200 OK"),
        "distinct 3of5 keys must succeed, got: {resp_ok}"
    );

    srv.stop();
}

#[test]
fn wave7a_blocks_self_send_misrouting_dust_theft_sender_kind_mismatch_and_mainnet_witness() {
    let relay = make_relay(Network::Regtest);
    let sender_p2wpkh = Address::p2wpkh_from_pubkey(
        &key_from_byte(21, Network::Regtest).compressed_pubkey(),
        Network::Regtest,
    );
    let recip_p2pkh = Address::p2pkh_from_pubkey(
        &key_from_byte(22, Network::Regtest).compressed_pubkey(),
        Network::Regtest,
    );
    let recip2_p2pkh = Address::p2pkh_from_pubkey(
        &key_from_byte(23, Network::Regtest).compressed_pubkey(),
        Network::Regtest,
    );

    // 1. CRITICAL #3: Self-send (recipient == sender) must fail closed
    let self_err = relay
        .prepare(
            &PrepareRequest {
                sender_address: sender_p2wpkh.encode(),
                sender_txid: "11".repeat(32),
                sender_vout: 0,
                sender_value_sats: 882,
                sender_kind: SpendingKind::P2wpkh,
                property_id: 1,
                amount: 100,
                recipient_address: sender_p2wpkh.encode(),
            },
            1_700_000_000,
        )
        .unwrap_err();
    assert!(
        self_err.contains("self-send"),
        "self-send must be refused, got: {self_err}"
    );

    // 2. CRITICAL #2a: P2WPKH (882 sat) -> P2PKH (1638 sat) BTC dust siphon must fail closed
    let siphon_err = relay
        .prepare(
            &PrepareRequest {
                sender_address: sender_p2wpkh.encode(),
                sender_txid: "22".repeat(32),
                sender_vout: 0,
                sender_value_sats: 882,
                sender_kind: SpendingKind::P2wpkh,
                property_id: 1,
                amount: 100,
                recipient_address: recip_p2pkh.encode(),
            },
            1_700_000_001,
        )
        .unwrap_err();
    assert!(
        siphon_err.contains("below required Omni dust anchor"),
        "P2WPKH->P2PKH dust siphon must be refused, got: {siphon_err}"
    );

    // 3. CRITICAL #2b: Multi-recipient batch BTC theft (1638 sat funding 2 x 1638 sat = 3276 sat) must fail closed
    let batch_err = relay
        .prepare_batch(
            &PrepareBatchRequest {
                sender_address: sender_p2wpkh.encode(),
                sender_txid: "33".repeat(32),
                sender_vout: 0,
                sender_value_sats: 1_638,
                sender_kind: SpendingKind::P2wpkh,
                property_id: 1,
                recipients: vec![
                    BatchRecipientSpec {
                        address: recip_p2pkh.encode(),
                        amount: 50,
                    },
                    BatchRecipientSpec {
                        address: recip2_p2pkh.encode(),
                        amount: 50,
                    },
                ],
            },
            1_700_000_002,
        )
        .unwrap_err();
    assert!(
        batch_err.contains("below required batch recipient dust anchor"),
        "multi-recipient BTC dust drain must be refused, got: {batch_err}"
    );

    // 4. MEDIUM #14a: sender_kind mismatch must fail closed
    let kind_err = relay
        .prepare(
            &PrepareRequest {
                sender_address: sender_p2wpkh.encode(),
                sender_txid: "44".repeat(32),
                sender_vout: 0,
                sender_value_sats: 1_638,
                sender_kind: SpendingKind::P2pkh,
                property_id: 1,
                amount: 100,
                recipient_address: recip_p2pkh.encode(),
            },
            1_700_000_003,
        )
        .unwrap_err();
    assert!(
        kind_err.contains("does not match sender_address script type"),
        "sender_kind mismatch must fail closed, got: {kind_err}"
    );

    // 5. MEDIUM #14b: Mainnet native witness sender refused (NEVER_ACTIVATED_BLOCK)
    let mainnet_relay = make_relay(Network::Mainnet);
    let main_p2wpkh = Address::p2wpkh_from_pubkey(
        &key_from_byte(31, Network::Mainnet).compressed_pubkey(),
        Network::Mainnet,
    );
    let main_p2pkh = Address::p2pkh_from_pubkey(
        &key_from_byte(32, Network::Mainnet).compressed_pubkey(),
        Network::Mainnet,
    );
    let main_err = mainnet_relay
        .prepare(
            &PrepareRequest {
                sender_address: main_p2wpkh.encode(),
                sender_txid: "55".repeat(32),
                sender_vout: 0,
                sender_value_sats: 1_638,
                sender_kind: SpendingKind::P2wpkh,
                property_id: 1,
                amount: 100,
                recipient_address: main_p2pkh.encode(),
            },
            1_700_000_004,
        )
        .unwrap_err();
    assert!(
        main_err.contains("not activated on Mainnet"),
        "Mainnet witness sender must fail closed, got: {main_err}"
    );
}
