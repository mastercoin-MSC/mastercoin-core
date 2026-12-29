//! Live E2E test for `mastercoin-mobile-ffi` C-ABI integration with `mastercoin-batcher`:
//! 1. Zero-fee Plonky3 `PrivateTransfer` submission with automatic client micro-PoW.
//! 2. Unilateral Bitcoin L1 escape-hatch export + "Settle to Bitcoin Now" + Merkle receipt.
//! 3. `MCPM2` 121-byte 2-byte view-tag envelope seal, fast scan, Janus defense, and per-tx `TxViewKey` verify.
//! 4. Tor fail-closed enforcement on `.onion` and `.onion.` batcher hosts without `socks5_proxy`.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::{Arc, Mutex};

use mastercoin_batcher::{spawn_batcher_server, BatcherConfig, ZeroFeeSequencer};
use mastercoin_consensus_ffi::wire;
use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_mobile::{
    mastercoin_mobile_batcher_auto_split_plan, mastercoin_mobile_batcher_escape,
    mastercoin_mobile_batcher_receipt, mastercoin_mobile_batcher_settle_now,
    mastercoin_mobile_batcher_status, mastercoin_mobile_batcher_submit_zero_fee,
    mastercoin_mobile_free_string, mastercoin_mobile_mcpm2_scan, mastercoin_mobile_mcpm2_seal,
    mastercoin_mobile_mcpm2_verify_tvk,
};
use mastercoin_private_sender::{Wallet, ASSET_MSC};
use mastercoin_shielded::pq_kem::x25519_base;
use mastercoin_shielded::secp256k1::fill_os_random;
use mastercoin_stark::StarkDigest;
use mastercoin_wire::hex;

fn call_c(f: extern "C" fn(*const c_char) -> *mut c_char, body: &str) -> String {
    let c = CString::new(body).unwrap();
    let ptr = f(c.as_ptr());
    assert!(!ptr.is_null());
    let s = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
    mastercoin_mobile_free_string(ptr);
    s
}

fn json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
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

#[test]
fn mobile_ffi_zero_fee_batcher_settle_now_mcpm2_and_tor_isolation() {
    // 1. Adversarial: .onion and trailing-dot .onion. without socks5_proxy fail closed
    for onion in [
        "mastercoinbatcher123456.onion:18900",
        "mastercoinbatcher123456.onion.:18900",
    ] {
        let resp = call_c(
            mastercoin_mobile_batcher_status,
            &format!(r#"{{"batcher_addr":"{onion}"}}"#),
        );
        assert!(resp.contains("\"ok\":false"), "onion must fail closed: {resp}");
        assert!(resp.contains("socks5_proxy"), "resp: {resp}");
    }

    // 2. Spawn live batcher server & fund sponsor pot
    let net = LedgerNetwork::Regtest;
    let cfg = BatcherConfig {
        network: net,
        pow_difficulty_bits: 6,
        target_batch_size: 1,
        ..BatcherConfig::default()
    };
    let alice = Wallet::generate(net);
    let shield = alice.prepare_shield(ASSET_MSC, 25_000_000, None).unwrap();
    let seq = Arc::new(Mutex::new(ZeroFeeSequencer::new(cfg).unwrap()));
    {
        let mut s = seq.lock().unwrap();
        s.fund_sponsor_pot(5_000).unwrap();
        s.approve_l1_shield_deposit(
            [0x44u8; 36],
            mastercoin_batcher::ApprovedL1Deposit {
                account: shield.pt.statement.bound_account.unwrap(),
                asset: shield.pt.statement.asset,
                amount: shield.pt.statement.delta_amount,
            },
        )
        .unwrap();
    }
    let mut srv =
        spawn_batcher_server("127.0.0.1:0", seq, Some("mobile-admin-tok".to_string())).unwrap();
    let addr = srv.addr.to_string();

    // 3. C-ABI batcher status reports 0 satoshi user fee
    let st = call_c(
        mastercoin_mobile_batcher_status,
        &format!(r#"{{"batcher_addr":"{addr}"}}"#),
    );
    assert!(st.contains("\"ok\":true"), "st: {st}");
    assert!(st.contains("\"user_fee_sats\":0"), "st: {st}");

    // 4. Submit real Plonky3 PrivateTransfer at 0 satoshis (auto micro-PoW!)
    let wire_hex = hex::encode(&wire::encode(net, &shield.pt));
    let sub = call_c(
        mastercoin_mobile_batcher_submit_zero_fee,
        &format!(
            r#"{{"batcher_addr":"{addr}","wire_hex":"{wire_hex}","sender_tag":"alice-mobile","funding_deposit_id_hex":"{}"}}"#,
            "44".repeat(36)
        ),
    );
    assert!(sub.contains("\"ok\":true"), "sub: {sub}");
    assert!(sub.contains("\"user_fee_sats\":0"), "sub: {sub}");
    assert!(sub.contains("\"solved_pow_nonce\":"), "sub: {sub}");
    let digest = json_str(&sub, "transfer_digest").unwrap();

    // 5. Unilateral escape hatch returns exact wire_hex
    let esc = call_c(
        mastercoin_mobile_batcher_escape,
        &format!(r#"{{"batcher_addr":"{addr}","transfer_digest":"{digest}"}}"#),
    );
    assert!(esc.contains("\"ok\":true"), "esc: {esc}");
    assert!(esc.contains(&wire_hex), "esc: {esc}");

    // 6. "Settle to Bitcoin Now" fails with wrong admin token and succeeds with valid token
    let bad_settle = call_c(
        mastercoin_mobile_batcher_settle_now,
        &format!(
            r#"{{"batcher_addr":"{addr}","sponsor_txid":"{}","sponsor_vout":0,"sponsor_value_sats":20000,"sponsor_change_spk_hex":"5120010203","fee_sats":500,"admin_token":"wrong"}}"#,
            "dd".repeat(32)
        ),
    );
    assert!(bad_settle.contains("\"ok\":false"), "bad_settle: {bad_settle}");

    let settled = call_c(
        mastercoin_mobile_batcher_settle_now,
        &format!(
            r#"{{"batcher_addr":"{addr}","sponsor_txid":"{}","sponsor_vout":0,"sponsor_value_sats":20000,"sponsor_change_spk_hex":"5120010203","fee_sats":500,"admin_token":"mobile-admin-tok"}}"#,
            "dd".repeat(32)
        ),
    );
    assert!(settled.contains("\"ok\":true"), "settled: {settled}");
    assert!(settled.contains("\"batch_id\":1"), "settled: {settled}");
    assert!(settled.contains("\"user_fee_sats\":0"), "settled: {settled}");

    // 7. Receipt upgraded to settled_on_bitcoin
    let rcpt = call_c(
        mastercoin_mobile_batcher_receipt,
        &format!(r#"{{"batcher_addr":"{addr}","transfer_digest":"{digest}"}}"#),
    );
    assert!(rcpt.contains("\"status\":\"settled_on_bitcoin\""), "rcpt: {rcpt}");
    assert!(rcpt.contains("\"has_inclusion_proof\":true"), "rcpt: {rcpt}");

    // 8. MCPM2 121-byte envelope seal -> fast view-tag scan -> Janus reject -> TxViewKey verify
    let mut bob_vsk = [0u8; 32];
    fill_os_random(&mut bob_vsk);
    let bob_vpk = x25519_base(&bob_vsk);
    let mut carol_vsk = [0u8; 32];
    fill_os_random(&mut carol_vsk);
    let carol_vpk = x25519_base(&carol_vsk);

    let bob_pk_hash = StarkDigest([10, 20, 30, 40, 50, 60, 70, 80]);
    let salt = StarkDigest([5, 6, 7, 8, 9, 10, 11, 12]);
    let sealed = call_c(
        mastercoin_mobile_mcpm2_seal,
        &format!(
            r#"{{"network":"signet","recipient_vpk_hex":"{}","recipient_pk_hash_hex":"{}","asset":1,"amount":77000000,"salt_hex":"{}"}}"#,
            hex::encode(&bob_vpk),
            hex::encode(&bob_pk_hash.to_bytes()),
            hex::encode(&salt.to_bytes())
        ),
    );
    assert!(sealed.contains("\"ok\":true"), "sealed: {sealed}");
    assert!(sealed.contains("\"envelope_bytes\":121"), "sealed: {sealed}");
    let env_hex = json_str(&sealed, "envelope_hex").unwrap();
    let cm_hex = json_str(&sealed, "commitment_hex").unwrap();
    let tvk_hex = json_str(&sealed, "tvk_hex").unwrap();

    // Bob scans with verified commitment opening -> matched
    let bob_scan = call_c(
        mastercoin_mobile_mcpm2_scan,
        &format!(
            r#"{{"view_sk_hex":"{}","recipient_vpk_hex":"{}","recipient_pk_hash_hex":"{}","commitment_hex":"{}","envelope_hex":"{}"}}"#,
            hex::encode(&bob_vsk),
            hex::encode(&bob_vpk),
            hex::encode(&bob_pk_hash.to_bytes()),
            cm_hex,
            env_hex
        ),
    );
    assert!(bob_scan.contains("\"matched\":true"), "bob_scan: {bob_scan}");
    assert!(bob_scan.contains("\"amount\":77000000"), "bob_scan: {bob_scan}");

    // Verified scan rejects wrong recipient_pk_hash even with Bob's valid view_sk
    let wrong_pk_scan = call_c(
        mastercoin_mobile_mcpm2_scan,
        &format!(
            r#"{{"view_sk_hex":"{}","recipient_vpk_hex":"{}","recipient_pk_hash_hex":"{}","commitment_hex":"{}","envelope_hex":"{}"}}"#,
            hex::encode(&bob_vsk),
            hex::encode(&bob_vpk),
            hex::encode(&StarkDigest([9, 9, 9, 9, 9, 9, 9, 9]).to_bytes()),
            cm_hex,
            env_hex
        ),
    );
    assert!(
        wrong_pk_scan.contains("\"matched\":false"),
        "verified scan must reject mismatched commitment opening: {wrong_pk_scan}"
    );

    // Janus replay with Carol's vpk fails even with Bob's view_sk
    let janus_scan = call_c(
        mastercoin_mobile_mcpm2_scan,
        &format!(
            r#"{{"view_sk_hex":"{}","recipient_vpk_hex":"{}","recipient_pk_hash_hex":"{}","commitment_hex":"{}","envelope_hex":"{}"}}"#,
            hex::encode(&bob_vsk),
            hex::encode(&carol_vpk),
            hex::encode(&bob_pk_hash.to_bytes()),
            cm_hex,
            env_hex
        ),
    );
    assert!(
        janus_scan.contains("\"matched\":false"),
        "janus_scan: {janus_scan}"
    );

    // Carol fast-rejected
    let carol_scan = call_c(
        mastercoin_mobile_mcpm2_scan,
        &format!(
            r#"{{"view_sk_hex":"{}","recipient_vpk_hex":"{}","recipient_pk_hash_hex":"{}","commitment_hex":"{}","envelope_hex":"{}"}}"#,
            hex::encode(&carol_vsk),
            hex::encode(&carol_vpk),
            hex::encode(&bob_pk_hash.to_bytes()),
            cm_hex,
            env_hex
        ),
    );
    assert!(
        carol_scan.contains("\"matched\":false"),
        "carol_scan: {carol_scan}"
    );

    // Auditor verifies single-tx TxViewKey
    let tvk_ok = call_c(
        mastercoin_mobile_mcpm2_verify_tvk,
        &format!(
            r#"{{"envelope_hex":"{env_hex}","tvk_hex":"{tvk_hex}","commitment_hex":"{cm_hex}","recipient_pk_hash_hex":"{}"}}"#,
            hex::encode(&bob_pk_hash.to_bytes())
        ),
    );
    assert!(tvk_ok.contains("\"verified\":true"), "tvk_ok: {tvk_ok}");

    // 9. Auto-split planner
    let split = call_c(
        mastercoin_mobile_batcher_auto_split_plan,
        r#"{"note_amounts_csv":"100000000","target_ready_notes":3,"min_note_amount":1000000}"#,
    );
    assert!(split.contains("\"should_split\":true"), "split: {split}");

    srv.stop();
}

#[test]
fn zero_dep_shielded_poseidon2_and_mcpm2_match_stark_and_batcher_bit_for_bit() {
    use mastercoin_shielded::batcher_envelope as zero_dep;

    let pk_words = [111, 222, 333, 444, 555, 666, 777, 888];
    let salt_words = [1001, 2002, 3003, 4004, 5005, 6006, 7007, 8008];
    let stark_pk = StarkDigest(pk_words);
    let stark_salt = StarkDigest(salt_words);
    let zd_pk = zero_dep::StarkDigest(pk_words);
    let zd_salt = zero_dep::StarkDigest(salt_words);

    let networks = [
        (LedgerNetwork::Mainnet, zero_dep::LedgerNetwork::Mainnet),
        (LedgerNetwork::Testnet, zero_dep::LedgerNetwork::Testnet),
        (LedgerNetwork::Signet, zero_dep::LedgerNetwork::Signet),
        (LedgerNetwork::Regtest, zero_dep::LedgerNetwork::Regtest),
    ];

    let mut vsk = [0u8; 32];
    fill_os_random(&mut vsk);
    let vpk = x25519_base(&vsk);

    for (l_net, z_net) in networks {
        let cm_stark = mastercoin_stark::OutputNoteWitness {
            amount: 123_456_789_012,
            pk_hash: stark_pk,
            salt: stark_salt,
        }
        .commitment(l_net, 31)
        .to_bytes();

        let cm_zd = zero_dep::OutputNoteWitness {
            amount: 123_456_789_012,
            pk_hash: zd_pk,
            salt: zd_salt,
        }
        .commitment(z_net, 31)
        .to_bytes();

        assert_eq!(
            cm_zd, cm_stark,
            "zero-dep Poseidon2 commitment diverged from mastercoin-stark on {l_net:?}"
        );

        // Seal with zero-dep client -> verify with mastercoin-batcher (Plonky3 side)
        let (env, tvk_zd) = zero_dep::encrypt_envelope_v2(
            z_net,
            &vpk,
            31,
            123_456_789_012,
            &zd_salt,
            &cm_zd,
        )
        .expect("zero-dep seal");

        let scanned = mastercoin_batcher::scan_envelope_v2_verified(
            &vsk, &vpk, &stark_pk, &env, &cm_stark,
        )
        .expect("batcher scan")
        .expect("batcher must match zero-dep envelope");
        assert_eq!(scanned.network, l_net);
        assert_eq!(scanned.asset, 31);
        assert_eq!(scanned.amount, 123_456_789_012);

        let tvk_batcher = mastercoin_batcher::TxViewKey::from_bytes(&tvk_zd.to_bytes());
        let verified = mastercoin_batcher::verify_tx_view_key(
            &env,
            &tvk_batcher,
            &cm_stark,
            &stark_pk,
        )
        .expect("batcher must verify zero-dep TxViewKey");
        assert_eq!(verified.amount, 123_456_789_012);

        // Micro-PoW digest parity
        let digest = [0x42u8; 32];
        let nonce = zero_dep::solve_pow(z_net.tag_byte(), &digest, 8, 1_000_000).unwrap();
        assert!(mastercoin_batcher::verify_pow(
            l_net.tag_byte(),
            &digest,
            nonce,
            8
        ));
    }
}
