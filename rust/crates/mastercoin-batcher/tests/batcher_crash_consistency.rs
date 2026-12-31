//! Crash-consistency regression tests:
//! 1. Restart after settle keeps settled escape carriers and receipts.
//! 2. Crash after a receipt is issued never loses the accepted submit
//!    (the sequencer fsyncs before issuing the receipt), and a persistence
//!    failure issues no receipt and rolls the submit back.
//! 3. Tampered/spoofed envelope (plaintext does not open the commitment)
//!    must be rejected on the mobile scan path even without a pk_hash
//!    fallback to the unverified scanner.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::path::PathBuf;

use mastercoin_batcher::{
    BatcherConfig, Plonky3IndividualBackend, ReceiptStatus, ZeroFeeSequencer,
};
use mastercoin_consensus_ffi::wire;
use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_mobile::{
    mastercoin_mobile_free_string, mastercoin_mobile_mcpm2_scan,
};
use mastercoin_private_sender::{Wallet, ASSET_MSC};
use mastercoin_shielded::pq_kem::x25519_base;
use mastercoin_shielded::secp256k1::fill_os_random;
use mastercoin_stark::{OutputNoteWitness, StarkDigest};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::OutPoint;

fn call_c(f: extern "C" fn(*const c_char) -> *mut c_char, body: &str) -> String {
    let c = CString::new(body).unwrap();
    let ptr = f(c.as_ptr());
    assert!(!ptr.is_null());
    let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
    mastercoin_mobile_free_string(ptr);
    s
}

fn snap_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "mastercoin_batcher_crash_{}_{}.bin",
        name,
        std::process::id()
    ))
}

#[test]
fn restart_after_settle_keeps_escape_carriers_and_receipts() {
    let net = LedgerNetwork::Regtest;
    let cfg = BatcherConfig {
        network: net,
        pow_difficulty_bits: 0,
        rate_limit_window_secs: 60,
        max_txs_per_window: 10,
        target_batch_size: 1,
        max_pending_batch: 32,
        target_l1_fee_sats: 500,
    };
    let mut seq = ZeroFeeSequencer::new(cfg.clone()).unwrap();
    seq.fund_sponsor_pot(5_000).unwrap();

    let alice = Wallet::generate(net);
    let shield = alice.prepare_shield(ASSET_MSC, 25_000_000, None).unwrap();
    let shield_wire = wire::encode(net, &shield.pt);
    let digest = sha256(&shield_wire);
    let dep = [0x77u8; 36];
    seq.approve_l1_shield_deposit(
        dep,
        mastercoin_batcher::ApprovedL1Deposit {
            account: shield.pt.statement.bound_account.unwrap(),
            asset: shield.pt.statement.asset,
            amount: shield.pt.statement.delta_amount,
        },
    )
    .unwrap();
    seq.submit_zero_fee(&shield_wire, Some(dep), "127.0.0.1", 0, 2_000)
        .unwrap();

    let sponsor_utxo = OutPoint::from_display_hex(&"aa".repeat(32), 0).unwrap();
    let settled = seq
        .settle_batch(
            &Plonky3IndividualBackend,
            sponsor_utxo,
            50_000,
            vec![0x51, 0x20, 0x01],
            500,
            2_010,
        )
        .unwrap();
    assert_eq!(seq.status().pending_count, 0);

    let path = snap_path("settled");
    seq.save_snapshot_atomic(&path).unwrap();
    drop(seq);

    let reloaded = ZeroFeeSequencer::load_snapshot(&path, cfg).unwrap();
    assert!(
        reloaded.export_unilateral_escape_carrier(&digest) == Some(shield_wire.as_slice()),
        "settled escape carrier must survive restart"
    );
    let rec = reloaded
        .receipt(&digest)
        .expect("settled receipt must survive restart");
    assert!(matches!(
        rec.status,
        ReceiptStatus::SettledOnBitcoin { batch_id: 1, .. }
    ));
    let proof = rec
        .inclusion_proof
        .as_ref()
        .expect("settled inclusion proof must survive restart");
    assert!(proof.verify(&settled.batch_root));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn crash_after_receipt_never_loses_accepted_submit() {
    let net = LedgerNetwork::Regtest;
    let cfg = BatcherConfig {
        network: net,
        pow_difficulty_bits: 0,
        rate_limit_window_secs: 60,
        max_txs_per_window: 10,
        target_batch_size: 1,
        max_pending_batch: 32,
        target_l1_fee_sats: 500,
    };
    let path = snap_path("accepted");
    let _ = std::fs::remove_file(&path);

    let alice = Wallet::generate(net);
    let shield = alice.prepare_shield(ASSET_MSC, 25_000_000, None).unwrap();
    let shield_wire = wire::encode(net, &shield.pt);
    let digest = sha256(&shield_wire);
    let dep = [0x88u8; 36];
    let approved = mastercoin_batcher::ApprovedL1Deposit {
        account: shield.pt.statement.bound_account.unwrap(),
        asset: shield.pt.statement.asset,
        amount: shield.pt.statement.delta_amount,
    };

    // Persistence failure -> no receipt, submit rolled back, deposit not consumed.
    let blocker = snap_path("blocker_file");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let bad_path = blocker.join("sub").join("snap.bin");
    {
        let mut seq = ZeroFeeSequencer::new(cfg.clone()).unwrap();
        seq.set_state_path(Some(bad_path));
        seq.approve_l1_shield_deposit(dep, approved).unwrap();
        let err = seq
            .submit_zero_fee(&shield_wire, Some(dep), "127.0.0.1", 0, 3_000)
            .unwrap_err();
        assert!(
            err.contains("failed to persist accepted submit"),
            "unexpected err: {err}"
        );
        assert!(seq.receipt(&digest).is_none());
        assert!(seq.export_unilateral_escape_carrier(&digest).is_none());
        assert_eq!(seq.status().pending_count, 0);
        assert_eq!(seq.pool().shielded_supply(ASSET_MSC), 0);
        assert_eq!(seq.approved_l1_shield_deposit(&dep), Some(approved));
    }
    let _ = std::fs::remove_file(&blocker);

    // Accepted submit -> receipt returned only after fsync; simulated crash
    // (drop without any explicit save) must not lose it.
    {
        let mut seq = ZeroFeeSequencer::new(cfg.clone()).unwrap();
        seq.set_state_path(Some(path.clone()));
        seq.approve_l1_shield_deposit(dep, approved).unwrap();
        // Approve is not itself receipt-critical; persist it so the submit's
        // pre-receipt snapshot carries the same starting state a daemon
        // restart would have written via its backstop loop.
        seq.save_snapshot_atomic(&path).unwrap();
        let rec = seq
            .submit_zero_fee(&shield_wire, Some(dep), "127.0.0.1", 0, 3_001)
            .unwrap();
        assert_eq!(rec.transfer_digest, digest);
        // No explicit save after submit: the receipt above already fsynced.
    }
    let reloaded = ZeroFeeSequencer::load_snapshot(&path, cfg).unwrap();
    assert_eq!(reloaded.status().pending_count, 1);
    assert_eq!(reloaded.pool().shielded_supply(ASSET_MSC), 25_000_000);
    assert!(reloaded.receipt(&digest).is_some());
    assert!(
        reloaded.export_unilateral_escape_carrier(&digest) == Some(shield_wire.as_slice()),
        "accepted submit escape carrier must survive crash after receipt"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn spoofed_envelope_commitment_rejected_on_mobile_scan_without_pk_hash() {
    let mut bob_vsk = [0u8; 32];
    fill_os_random(&mut bob_vsk);
    let bob_vpk = x25519_base(&bob_vsk);
    let bob_pk_hash = StarkDigest([11, 22, 33, 44, 55, 66, 77, 88]);
    let salt = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
    // Real commitment opens (42_000_000, bob_pk_hash, salt).
    let cm = OutputNoteWitness {
        amount: 42_000_000,
        pk_hash: bob_pk_hash,
        salt,
    }
    .commitment(LedgerNetwork::Signet, 1)
    .to_bytes();
    // Attacker seals a spoofed amount bound (by MAC) to the real cm; the
    // plaintext does NOT open cm. The unverified scan accepts it.
    let (spoofed_env, _) = mastercoin_batcher::encrypt_envelope_v2(
        LedgerNetwork::Signet,
        &bob_vpk,
        1,
        999_999_999,
        &salt,
        &cm,
    )
    .unwrap();

    // Mobile scan WITHOUT recipient_pk_hash_hex must not credit the spoof:
    // it must refuse (error) rather than fall back to the unverified scan.
    let resp = call_c(
        mastercoin_mobile_mcpm2_scan,
        &format!(
            r#"{{"view_sk_hex":"{}","recipient_vpk_hex":"{}","commitment_hex":"{}","envelope_hex":"{}"}}"#,
            hex::encode(&bob_vsk),
            hex::encode(&bob_vpk),
            hex::encode(&cm),
            hex::encode(&spoofed_env)
        ),
    );
    assert!(
        !resp.contains("\"matched\":true") && !resp.contains("999999999"),
        "spoofed envelope must be rejected without pk_hash, got: {resp}"
    );
    assert!(
        resp.contains("\"ok\":false") || resp.contains("\"matched\":false"),
        "spoofed envelope scan must fail closed, got: {resp}"
    );

    // Tampered commitment (flipped byte) with the correct pk_hash is also rejected.
    let (genuine_env, _) = mastercoin_batcher::encrypt_envelope_v2(
        LedgerNetwork::Signet,
        &bob_vpk,
        1,
        42_000_000,
        &salt,
        &cm,
    )
    .unwrap();
    let mut tampered_cm = cm;
    tampered_cm[0] ^= 0x01;
    let resp2 = call_c(
        mastercoin_mobile_mcpm2_scan,
        &format!(
            r#"{{"view_sk_hex":"{}","recipient_vpk_hex":"{}","recipient_pk_hash_hex":"{}","commitment_hex":"{}","envelope_hex":"{}"}}"#,
            hex::encode(&bob_vsk),
            hex::encode(&bob_vpk),
            hex::encode(&bob_pk_hash.to_bytes()),
            hex::encode(&tampered_cm),
            hex::encode(&genuine_env)
        ),
    );
    assert!(
        resp2.contains("\"matched\":false"),
        "tampered commitment must be rejected, got: {resp2}"
    );
}
