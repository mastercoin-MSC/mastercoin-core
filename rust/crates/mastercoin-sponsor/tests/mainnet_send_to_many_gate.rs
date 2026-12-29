//! Adversarial gate: Mainnet gasless Send-to-Many (Type 7) must fail closed.
//!
//! `MSC_SEND_TO_MANY_BLOCK` is `NEVER_ACTIVATED_BLOCK` on mainnet
//! (`src/omnicore/rules.cpp`, `doc/mastercoin/FEATURE-GATES.md`, `doc/mastercoin/FEES.md`).
//! Sponsoring Type 7 there would spend sponsor BTC on a Bitcoin-valid transaction that
//! Omni consensus rejects. Testnet and regtest keep Type 7 active from genesis.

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
use mastercoin_wire::{Address, Network, OutPoint};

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

fn p2pkh(seed: u8, net: Network) -> Address {
    Address::p2pkh_from_pubkey(&key_from_byte(seed, net).compressed_pubkey(), net)
}

fn batch_req(net: Network, sender_sats: u64) -> PrepareBatchRequest {
    PrepareBatchRequest {
        sender_address: p2pkh(21, net).encode(),
        sender_txid: "11".repeat(32),
        sender_vout: 0,
        sender_value_sats: sender_sats,
        sender_kind: SpendingKind::P2pkh,
        property_id: 1,
        recipients: vec![
            BatchRecipientSpec {
                address: p2pkh(22, net).encode(),
                amount: 50,
            },
            BatchRecipientSpec {
                address: p2pkh(23, net).encode(),
                amount: 50,
            },
        ],
    }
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
fn mainnet_prepare_batch_refuses_type7_without_locking_sponsor_utxo() {
    let relay = make_relay(Network::Mainnet);
    let before = relay.pool_snapshot_at(1_700_000_000);
    assert_eq!(before.0, 1, "fixture starts with one sponsor UTXO");
    assert_eq!(before.1, 0, "fixture starts with zero leases");

    let err = relay
        .prepare_batch(&batch_req(Network::Mainnet, 3_276), 1_700_000_000)
        .unwrap_err();
    assert!(
        err.contains("Send-to-Many (Type 7) is not activated on Mainnet"),
        "mainnet Type 7 must fail closed, got: {err}"
    );
    assert!(
        err.contains("NEVER_ACTIVATED_BLOCK"),
        "refusal must name the parked gate, got: {err}"
    );

    let after = relay.pool_snapshot_at(1_700_000_001);
    assert_eq!(after.0, 1, "refused Type 7 must not consume the sponsor UTXO");
    assert_eq!(after.1, 0, "refused Type 7 must not create a lease");
    assert_eq!(after.2, before.2, "available sponsor sats must be unchanged");
}

#[test]
fn mainnet_prepare_batch_refusal_does_not_consume_sender_quota_or_block_simple_send() {
    let relay = make_relay(Network::Mainnet);
    let sender = p2pkh(21, Network::Mainnet);
    let recipient = p2pkh(24, Network::Mainnet);

    for i in 0..12 {
        let err = relay
            .prepare_batch(&batch_req(Network::Mainnet, 3_276), 1_700_000_100 + i)
            .unwrap_err();
        assert!(
            err.contains("not activated on Mainnet"),
            "repeated Type 7 probes must keep failing closed, got: {err}"
        );
    }

    let prep = relay
        .prepare(
            &PrepareRequest {
                sender_address: sender.encode(),
                sender_txid: "22".repeat(32),
                sender_vout: 1,
                sender_value_sats: 1_638,
                sender_kind: SpendingKind::P2pkh,
                property_id: 1,
                amount: 100,
                recipient_address: recipient.encode(),
            },
            1_700_000_200,
        )
        .expect("mainnet Type 0 simple send of MSC (#1) must still sponsor after Type 7 refusals");
    assert!(!prep.lease_id.is_empty());
    assert!(!prep.unsigned_tx_hex.is_empty());
}

#[test]
fn mainnet_http_prepare_batch_returns_422_and_leaves_pool_intact() {
    let relay = Arc::new(make_relay(Network::Mainnet));
    let mut srv = spawn_sponsor_server("127.0.0.1:0".parse().unwrap(), relay.clone()).unwrap();

    let sender = p2pkh(21, Network::Mainnet).encode();
    let r1 = p2pkh(22, Network::Mainnet).encode();
    let r2 = p2pkh(23, Network::Mainnet).encode();
    let body = format!(
        r#"{{"sender_address":"{sender}","sender_txid":"{}","sender_vout":0,"sender_value_sats":3276,"sender_kind":"p2pkh","property_id":1,"recipients":[{{"address":"{r1}","amount":50}},{{"address":"{r2}","amount":50}}]}}"#,
        "11".repeat(32)
    );
    let resp = post_json(srv.listen_addr, "/api/v1/sponsor/prepare-batch", &body);
    assert!(
        resp.starts_with("HTTP/1.1 422"),
        "HTTP prepare-batch on mainnet must 422, got: {resp}"
    );
    assert!(
        resp.contains("Send-to-Many (Type 7) is not activated on Mainnet"),
        "HTTP body must name the Type 7 gate, got: {resp}"
    );
    assert!(
        !resp.contains("lease_id"),
        "refused prepare-batch must not mint a lease, got: {resp}"
    );

    let snap = relay.pool_snapshot();
    assert_eq!(snap.0, 1);
    assert_eq!(snap.1, 0);

    srv.stop();
}

#[test]
fn testnet_and_regtest_prepare_batch_still_issue_type7_leases() {
    for net in [Network::Testnet, Network::Regtest] {
        let relay = make_relay(net);
        let prep = relay
            .prepare_batch(&batch_req(net, 3_276), 1_700_000_300)
            .unwrap_or_else(|e| panic!("{net:?} Type 7 sponsorship must remain available: {e}"));
        assert!(!prep.lease_id.is_empty());
        let tx = mastercoin_wire::Transaction::deserialize(
            &mastercoin_wire::hex::decode(&prep.unsigned_tx_hex).unwrap(),
        )
        .unwrap();
        let (_, payload) =
            mastercoin_wire::script::extract_tx_omni_class_c_payload(&tx).expect("Class C payload");
        match mastercoin_wire::OmniPayload::decode(&payload).unwrap() {
            mastercoin_wire::OmniPayload::SendToMany { property_id, outputs } => {
                assert_eq!(property_id, 1, "batch must move MSC (#1)");
                assert_eq!(outputs.len(), 2);
            }
            other => panic!("expected Type 7 SendToMany, got {other:?}"),
        }
        let snap = relay.pool_snapshot_at(1_700_000_301);
        assert_eq!(snap.1, 1, "{net:?} prepare_batch must lease the sponsor UTXO");
    }
}

#[test]
fn mainnet_prepare_batch_refuses_even_when_fee_quote_is_unavailable() {
    let relay = make_relay(Network::Mainnet);
    relay.set_fee_quote_override(Some(Err("oracle down".to_string())));
    let err = relay
        .prepare_batch_with_cancellation_receipt(&batch_req(Network::Mainnet, 3_276), 1_700_000_400)
        .unwrap_err();
    match err {
        mastercoin_sponsor::relay::PrepareError::Rejected(msg) => {
            assert!(
                msg.contains("not activated on Mainnet"),
                "activation gate must win over fee-quote cancellation, got: {msg}"
            );
        }
        mastercoin_sponsor::relay::PrepareError::Cancelled { message, .. } => {
            panic!("mainnet Type 7 must be a structural rejection, not a fee-quote cancellation: {message}");
        }
    }
    let snap = relay.pool_snapshot_at(1_700_000_401);
    assert_eq!(snap.0, 1);
    assert_eq!(snap.1, 0);
}
