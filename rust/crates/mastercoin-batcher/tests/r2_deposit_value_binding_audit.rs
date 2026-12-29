//! Adversarial audit suite for Issue #483 / Settlement R2:
//! L1 Shield Deposit Value, Asset, and Depositor Binding in `mastercoin-batcher`.
//!
//! Proves that an approved L1 deposit (`deposit_id = txid || vout_le`) cannot be abused to:
//! 1. Inflate shielded supply above the confirmed L1 deposit amount (value mismatch).
//! 2. Substitute a different Omni property/asset ID (asset mismatch).
//! 3. Hijack another depositor's credit using an attacker's account/signature (account mismatch).
//! 4. Grief/consume a victim's approved deposit via a rejected mismatched Shield attempt.
//! 5. Rebind an already-approved `deposit_id` to different `(account, asset, amount)`.
//! 6. Bypass binding through HTTP `/v1/l1-deposit/approve` or Snapshot v2 persistence.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use mastercoin_batcher::{
    spawn_batcher_server, ApprovedL1Deposit, BatcherConfig, ZeroFeeSequencer,
};
use mastercoin_consensus_ffi::wire;
use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_private_sender::Wallet;

const ASSET_MSC: u32 = 1;
const ASSET_USDT: u32 = 31;

fn http_call(addr: std::net::SocketAddr, raw: &str) -> String {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.write_all(raw.as_bytes()).expect("write");
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read");
    out
}

fn regtest_cfg() -> BatcherConfig {
    BatcherConfig {
        network: LedgerNetwork::Regtest,
        pow_difficulty_bits: 0,
        rate_limit_window_secs: 60,
        max_txs_per_window: 32,
        target_batch_size: 4,
        max_pending_batch: 16,
        target_l1_fee_sats: 500,
    }
}

#[test]
fn r2_rejects_value_inflation_asset_substitution_and_account_hijack_without_burning_deposit() {
    let net = LedgerNetwork::Regtest;
    let mut seq = ZeroFeeSequencer::new(regtest_cfg()).unwrap();

    let alice = Wallet::generate(net);
    let mallory = Wallet::generate(net);

    // Legitimate Shield: Alice shields 100 units of ASSET_MSC.
    let alice_honest = alice.prepare_shield(ASSET_MSC, 100, None).unwrap();
    let alice_acct = alice_honest.pt.statement.bound_account.unwrap();
    let dep_id = [0xA1u8; 36];

    // L1 watcher approves Alice's exact confirmed L1 deposit (100 units of MSC).
    let approved = ApprovedL1Deposit {
        account: alice_acct,
        asset: ASSET_MSC,
        amount: 100,
    };
    seq.approve_l1_shield_deposit(dep_id, approved).unwrap();

    // Attack 1 (Value inflation): Alice (or attacker) claims 1,000,000 units against the 100-unit L1 deposit!
    let alice_inflated = alice.prepare_shield(ASSET_MSC, 1_000_000, None).unwrap();
    let inflated_wire = wire::encode(net, &alice_inflated.pt);
    let err = seq
        .submit_zero_fee(&inflated_wire, Some(dep_id), "127.0.0.1", 0, 1_000)
        .unwrap_err();
    assert!(
        err.contains("value mismatch"),
        "expected value mismatch rejection, got: {err}"
    );
    assert_eq!(seq.pool().shielded_supply(ASSET_MSC), 0);

    // Attack 2 (Asset substitution): Claim 100 units of USDT (asset 31) against an MSC (asset 1) L1 deposit!
    let alice_wrong_asset = alice.prepare_shield(ASSET_USDT, 100, None).unwrap();
    let wrong_asset_wire = wire::encode(net, &alice_wrong_asset.pt);
    let err = seq
        .submit_zero_fee(&wrong_asset_wire, Some(dep_id), "127.0.0.1", 0, 1_001)
        .unwrap_err();
    assert!(
        err.contains("asset mismatch"),
        "expected asset mismatch rejection, got: {err}"
    );
    assert_eq!(seq.pool().shielded_supply(ASSET_USDT), 0);

    // Attack 3 (Account hijacking): Mallory tries to claim Alice's approved deposit_id with Mallory's pubkey!
    let mallory_hijack = mallory.prepare_shield(ASSET_MSC, 100, None).unwrap();
    let hijack_wire = wire::encode(net, &mallory_hijack.pt);
    let err = seq
        .submit_zero_fee(&hijack_wire, Some(dep_id), "127.0.0.1", 0, 1_002)
        .unwrap_err();
    assert!(
        err.contains("account mismatch"),
        "expected account mismatch rejection, got: {err}"
    );
    assert_eq!(seq.pool().shielded_supply(ASSET_MSC), 0);

    // Attack 4 (Rebind existing deposit_id): Attempting to mutate approved metadata must fail closed!
    let mut mutated = approved;
    mutated.amount = 999_999;
    assert!(seq.approve_l1_shield_deposit(dep_id, mutated).is_err());
    // Idempotent re-approval with identical metadata is allowed.
    assert!(seq.approve_l1_shield_deposit(dep_id, approved).is_ok());

    // Anti-griefing guarantee: All failed attack attempts above MUST NOT consume Alice's deposit!
    assert_eq!(seq.approved_l1_shield_deposit(&dep_id), Some(approved));

    // Honest Shield matching exact (account, asset, amount) succeeds cleanly!
    let honest_wire = wire::encode(net, &alice_honest.pt);
    seq.submit_zero_fee(&honest_wire, Some(dep_id), "127.0.0.1", 0, 1_003)
        .expect("honest Shield matching confirmed L1 deposit must succeed");
    assert_eq!(seq.pool().shielded_supply(ASSET_MSC), 100);
    assert_eq!(seq.approved_l1_shield_deposit(&dep_id), None);
}

#[test]
fn r2_rejects_invalid_deposit_metadata_and_preserves_binding_across_snapshot_v2() {
    let net = LedgerNetwork::Regtest;
    let cfg = regtest_cfg();
    let mut seq = ZeroFeeSequencer::new(cfg.clone()).unwrap();

    let alice = Wallet::generate(net);
    let shield = alice.prepare_shield(ASSET_MSC, 5_000, None).unwrap();
    let alice_acct = shield.pt.statement.bound_account.unwrap();

    // Zero asset, zero amount, > i64::MAX amount, and off-curve pubkey must all fail closed.
    assert!(seq
        .approve_l1_shield_deposit(
            [0x01; 36],
            ApprovedL1Deposit {
                account: alice_acct,
                asset: 0,
                amount: 100,
            }
        )
        .is_err());
    assert!(seq
        .approve_l1_shield_deposit(
            [0x02; 36],
            ApprovedL1Deposit {
                account: alice_acct,
                asset: ASSET_MSC,
                amount: 0,
            }
        )
        .is_err());
    assert!(seq
        .approve_l1_shield_deposit(
            [0x03; 36],
            ApprovedL1Deposit {
                account: alice_acct,
                asset: ASSET_MSC,
                amount: (i64::MAX as u64) + 1,
            }
        )
        .is_err());
    assert!(seq
        .approve_l1_shield_deposit(
            [0x04; 36],
            ApprovedL1Deposit {
                account: [0x00; 33],
                asset: ASSET_MSC,
                amount: 100,
            }
        )
        .is_err());

    // Persist an unconsumed approved deposit in Snapshot v2 and verify binding survives reload!
    let dep_id = [0xB2u8; 36];
    let approved = ApprovedL1Deposit {
        account: alice_acct,
        asset: ASSET_MSC,
        amount: 5_000,
    };
    seq.approve_l1_shield_deposit(dep_id, approved).unwrap();

    let snap_path = std::env::temp_dir().join(format!(
        "mastercoin_batcher_r2_snap_{}.bin",
        std::process::id()
    ));
    seq.save_snapshot_atomic(&snap_path).unwrap();

    let mut reloaded = ZeroFeeSequencer::load_snapshot(&snap_path, cfg.clone()).unwrap();
    assert_eq!(reloaded.approved_l1_shield_deposit(&dep_id), Some(approved));

    // Inflated amount after reload is still rejected.
    let inflated = alice.prepare_shield(ASSET_MSC, 5_001, None).unwrap();
    let inflated_wire = wire::encode(net, &inflated.pt);
    assert!(reloaded
        .submit_zero_fee(&inflated_wire, Some(dep_id), "127.0.0.1", 0, 2_000)
        .is_err());

    // Exact match after reload succeeds.
    let honest_wire = wire::encode(net, &shield.pt);
    reloaded
        .submit_zero_fee(&honest_wire, Some(dep_id), "127.0.0.1", 0, 2_001)
        .unwrap();
    assert_eq!(reloaded.pool().shielded_supply(ASSET_MSC), 5_000);

    // Downgraded v1 snapshot (lacking value binding) must be refused on load.
    let mut raw = std::fs::read(&snap_path).unwrap();
    raw[4] = 1; // force version = 1
    let body_len = raw.len() - 32;
    let sum = mastercoin_wire::hash::sha256(&raw[..body_len]);
    raw[body_len..].copy_from_slice(&sum);
    std::fs::write(&snap_path, &raw).unwrap();
    let Err(v1_err) = ZeroFeeSequencer::load_snapshot(&snap_path, cfg) else {
        panic!("expected downgraded v1 snapshot to fail closed");
    };
    assert!(
        v1_err.contains("unsupported snapshot version"),
        "expected v1 rejection, got: {v1_err}"
    );
    let _ = std::fs::remove_file(&snap_path);
}

#[test]
fn r2_http_approve_endpoint_fails_closed_without_bound_metadata() {
    let cfg = regtest_cfg();
    let seq = Arc::new(Mutex::new(ZeroFeeSequencer::new(cfg).unwrap()));
    let mut srv =
        spawn_batcher_server("127.0.0.1:0", seq, Some("r2-admin-tok".to_string())).unwrap();

    let dep_hex = "55".repeat(36);
    for (desc, body) in [
        ("missing account/asset/amount", format!(r#"{{"funding_deposit_id_hex":"{dep_hex}"}}"#)),
        (
            "invalid off-curve pubkey",
            format!(
                r#"{{"funding_deposit_id_hex":"{dep_hex}","account_pubkey_hex":"{}","asset":1,"amount":100}}"#,
                "00".repeat(33)
            ),
        ),
        (
            "zero amount",
            format!(
                r#"{{"funding_deposit_id_hex":"{dep_hex}","account_pubkey_hex":"02{}","asset":1,"amount":0}}"#,
                "01".repeat(32)
            ),
        ),
        (
            "asset > u32::MAX",
            format!(
                r#"{{"funding_deposit_id_hex":"{dep_hex}","account_pubkey_hex":"02{}","asset":4294967296,"amount":100}}"#,
                "01".repeat(32)
            ),
        ),
    ] {
        let resp = http_call(
            srv.addr,
            &format!(
                "POST /v1/l1-deposit/approve HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Batcher-Admin: r2-admin-tok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        );
        assert!(
            resp.contains("400 Bad Request"),
            "{desc} must return 400 Bad Request, got: {resp}"
        );
    }

    srv.stop();
}
