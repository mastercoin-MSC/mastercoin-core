//! Wave 3B Adversarial Regression Suite — Atomic Swap Hardening
//!
//! Verifies concrete exploit regressions from the Pass 1 hostile audit:
//! - **SWAP-H1**: `musig2_generate_nonce` MUST mix OS CSPRNG entropy so two calls
//!   with the exact same `nonce_seed` never reuse `(k1, k2)` and leak signing keys.
//! - **SWAP-M1**: `evm_depositor_verify_and_claim_btc` MUST reject an overfunded
//!   Taproot funding UTXO (`value_sats != funding_amount_sats`) BEFORE broadcasting
//!   a sighash-mismatched claim transaction that would leak adaptor secret `t`.
//! - **RT-C1**: `resume_swap_from_journal` (Taker recovery) MUST accept consensus-valid
//!   65-byte `SIGHASH_ALL` (`0x01`) Schnorr signatures in dual-key CSV refund witnesses.
//! - **SWAP-C3**: Maker CSV refund at 0-conf MUST NOT zeroize recovery secrets on disk
//!   before the refund transaction reaches >= 1 confirmation — both when the Maker
//!   broadcasts the refund and when a previously broadcast refund is only discovered
//!   (mempool-first scan, `block_hash == None`) during `resume_swap_from_journal`.
//! - **SWAP-H4**: On `-txindex=0` nodes, a recorded claim/refund txid whose lookup
//!   without `block_hash` fails MUST fall back to a block scan that resolves the
//!   spending txid + `block_hash` (Taker confirmations loop and Maker recorded-claim path).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::thread;
use std::time::Duration;

use mastercoin_swap::btc_evm_swap::{
    derive_btc_evm_lock_bundle, evm_depositor_verify_and_claim_btc, musig2_generate_nonce,
    BtcEvmSwapTerms,
};
use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::dleq::{ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, U256};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::live::resume_swap_from_journal;
use mastercoin_swap::monero_leg::{
    combine_monero_spend_keys_from_shares_be, monero_public_from_secret_le, MoneroNetwork,
};
use mastercoin_swap::secp340::{
    bip340_adaptor_complete, bip340_adaptor_presign, mul_g_ct, taproot_tweak_seckey,
    Bip340AdaptorPreSig, Scalar,
};
use mastercoin_swap::taproot_leg::{
    BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::{hex, OutPoint, Transaction, TxIn, TxOut};

fn start_mock_btc_rpc<F>(handler: F) -> (String, Arc<AtomicBool>)
where
    F: Fn(&str) -> String + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock btc rpc");
    let addr = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let handler = Arc::new(handler);
    thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0u8; 8192];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    let resp_body = handler(body);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (addr, stop)
}

#[test]
fn swap_h1_musig2_generate_nonce_mixes_os_csprng_on_repeated_seed() {
    let sk = Scalar::from_be_bytes_mod_n(&sha256(b"swap-h1-sk"));
    let output_xonly = sha256(b"swap-h1-xonly");
    let msg = sha256(b"swap-h1-msg");
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"swap-h1-t")));
    let fixed_seed = sha256(b"reused-deterministic-nonce-seed");

    let n1 = musig2_generate_nonce(sk, &output_xonly, &msg, t_pt, &fixed_seed).expect("nonce 1");
    let n2 = musig2_generate_nonce(sk, &output_xonly, &msg, t_pt, &fixed_seed).expect("nonce 2");

    assert_ne!(
        n1.public.r1, n2.public.r1,
        "reusing nonce_seed MUST NOT produce identical R1 (nonce reuse leaks MuSig2 secret key)"
    );
    assert_ne!(
        n1.public.r2, n2.public.r2,
        "reusing nonce_seed MUST NOT produce identical R2"
    );
}

#[test]
fn swap_m1_evm_depositor_claim_rejects_overfunded_taproot_utxo_before_broadcast() {
    let bob_sk = Scalar::from_be_bytes_mod_n(&sha256(b"swap-m1-bob"));
    let alice_sk = Scalar::from_be_bytes_mod_n(&sha256(b"swap-m1-alice"));
    let bob_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"swap-m1-bob-ref"));
    let t_scalar = Scalar::from_be_bytes_mod_n(&sha256(b"swap-m1-t"));
    let t_pt = mul_g_ct(t_scalar);
    let r_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&sha256(b"swap-m1-r")));

    let now = 1_999_000_000u64;
    let terms = BtcEvmSwapTerms {
        btc_network: TaprootNetwork::Regtest,
        evm_chain_id: 421614,
        escrow: [0x11u8; 20],
        evm_asset: [0x22u8; 20],
        btc_amount_sats: 50_000,
        evm_amount_atomic: 100_000_000,
        csv_btc_blocks: 144,
        evm_depositor: [0x33u8; 20],
        evm_recipient: [0x44u8; 20],
        btc_locker_internal_pubkey: mul_g_ct(bob_sk).to_compressed_bytes(),
        btc_taker_claim_pubkey: mul_g_ct(alice_sk).to_compressed_bytes(),
        btc_locker_refund_xonly: mul_g_ct(bob_refund_sk).x_only_bytes(),
        t0_unix: now + 3_600,
        t1_unix: now + 200_000,
        quote_nonce: sha256(b"swap-m1-nonce"),
    };
    let bundle = derive_btc_evm_lock_bundle(&terms, t_pt, r_pt, now).expect("derive bundle");

    let expected_spk = hex::encode(&bundle.taproot_descriptor.script_pubkey);
    let broadcast_count = Arc::new(AtomicUsize::new(0));
    let bc = broadcast_count.clone();

    let (rpc_url, stop) = start_mock_btc_rpc(move |body| {
        if body.contains(r#""method":"gettxout""#) {
            // Overfunded by 1,000 sats: 0.00051000 BTC (51,000 sats vs expected 50,000 sats)!
            format!(
                r#"{{"result":{{"bestblock":"00","confirmations":6,"value":0.00051000,"scriptPubKey":{{"hex":"{expected_spk}"}}}},"error":null,"id":"m"}}"#
            )
        } else if body.contains(r#""method":"sendrawtransaction""#) {
            bc.fetch_add(1, Ordering::SeqCst);
            r#"{"result":"deadbeef","error":null,"id":"m"}"#.to_string()
        } else {
            r#"{"result":null,"error":{"code":-1,"message":"unexpected"},"id":"m"}"#.to_string()
        }
    });

    let leg = BitcoinTaprootLeg {
        descriptor: bundle.taproot_descriptor,
        funding_outpoint: OutPoint {
            txid: sha256(b"swap-m1-funding"),
            vout: 0,
        },
        funding_amount_sats: 50_000,
        funding_confirmations: 6,
        claim_dest_script_pubkey: vec![0x51, 0x20].into_iter().chain([0xAAu8; 32]).collect(),
        refund_dest_script_pubkey: vec![0x51, 0x20].into_iter().chain([0xBBu8; 32]).collect(),
        fee_sats: 500,
        min_confs: 1,
        adaptor_point: t_pt,
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02u8; 33],
            s_hat: [0x01u8; 32],
            negated_t: false,
        },
        maker_refund_sk: None,
        agg_internal_claim: false,
    };

    let btc_rpc = BitcoinRpcClient::new(&rpc_url);
    let err = evm_depositor_verify_and_claim_btc(&btc_rpc, &leg, &t_scalar.to_be_bytes(), 12)
        .expect_err("overfunded Taproot UTXO MUST be rejected before broadcast");
    stop.store(true, Ordering::Relaxed);

    assert!(
        err.to_string().contains("51000") && err.to_string().contains("50000"),
        "expected exact-value mismatch error, got: {err}"
    );
    assert_eq!(
        broadcast_count.load(Ordering::SeqCst),
        0,
        "must NEVER broadcast claim tx on overfunded UTXO (would leak adaptor secret t)"
    );
}

#[test]
fn rt_c1_taker_recovery_accepts_65_byte_sighash_all_taproot_csv_refund_witness() {
    let maker_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-c1-maker-int"));
    let maker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-c1-maker-ref"));
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-c1-taker-ref"));
    let maker_share_sk = Scalar::from_be_bytes_mod_n(&sha256(b"rt-c1-maker-share"));

    let mut t_bytes = [0u8; 32];
    t_bytes[8..32].copy_from_slice(&sha256(b"rt-c1-t-secret")[..24]);
    let t_secp_scalar = Scalar::from_be_bytes_mod_n(&t_bytes);
    let t_secp_pt = mul_g_ct(t_secp_scalar);
    let mut t_le = t_secp_scalar.to_be_bytes();
    t_le.reverse();
    let t_ed_scalar = ed_reduce_mod_l(U256::from_le_bytes(&t_le));
    let t_ed_bytes = ed_point_to_bytes(ed_mul_g_ct(t_ed_scalar));

    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Regtest,
        mul_g_ct(maker_internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        2,
    )
    .expect("descriptor");

    let funding_outpoint = OutPoint {
        txid: sha256(b"rt-c1-funding"),
        vout: 0,
    };
    let refund_dest_spk: Vec<u8> = vec![0x51, 0x20].into_iter().chain([0xCCu8; 32]).collect();
    let leg = BitcoinTaprootLeg {
        descriptor: desc.clone(),
        funding_outpoint: funding_outpoint.clone(),
        funding_amount_sats: 100_000,
        funding_confirmations: 6,
        claim_dest_script_pubkey: refund_dest_spk.clone(),
        refund_dest_script_pubkey: refund_dest_spk.clone(),
        fee_sats: 500,
        min_confs: 1,
        adaptor_point: t_secp_pt,
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02u8; 33],
            s_hat: [0x01u8; 32],
            negated_t: false,
        },
        maker_refund_sk: None,
        agg_internal_claim: false,
    };
    let refund_sighash = leg.refund_sighash().unwrap();
    let maker_share_pt = mul_g_ct(maker_share_sk);
    let refund_presig = bip340_adaptor_presign(
        taker_refund_sk,
        maker_share_pt,
        &refund_sighash,
        &sha256(b"rt-c1-aux"),
    )
    .unwrap();
    let completed_taker_sig =
        bip340_adaptor_complete(&refund_presig, maker_share_sk, maker_share_pt).unwrap();

    // Construct a consensus-valid Taproot dual-key CSV refund tx with 65-byte explicit SIGHASH_ALL (0x01)!
    let mut w0_65 = completed_taker_sig.to_vec();
    w0_65.push(0x01); // SIGHASH_ALL
    let mut w1_65 = vec![0x42u8; 64];
    w1_65.push(0x01); // SIGHASH_ALL (the exact RT-C1 break!)

    let refund_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: funding_outpoint.clone(),
            script_sig: Vec::new(),
            sequence: 2,
            witness: vec![
                w0_65,
                w1_65,
                desc.refund_script.clone(),
                desc.control_block.to_vec(),
            ],
        }],
        outputs: vec![TxOut {
            value: 99_500,
            script_pubkey: refund_dest_spk.clone(),
        }],
        lock_time: 0,
    };
    let refund_tx_hex = hex::encode(&refund_tx.serialize());
    let refund_txid = hex::encode(&sha256(b"rt-c1-refund-txid"));

    let (rpc_url, stop) = start_mock_btc_rpc(move |body| {
        if body.contains(r#""method":"getrawtransaction""#) && body.contains("true") {
            format!(
                r#"{{"result":{{"txid":"{refund_txid}","hex":"{refund_tx_hex}","confirmations":6}},"error":null,"id":"m"}}"#
            )
        } else if body.contains(r#""method":"getrawtransaction""#) {
            format!(r#"{{"result":"{refund_tx_hex}","error":null,"id":"m"}}"#)
        } else {
            r#"{"result":null,"error":{"code":-1,"message":"unexpected"},"id":"m"}"#.to_string()
        }
    });

    let combined_sk_le = combine_monero_spend_keys_from_shares_be(
        &t_secp_scalar.to_be_bytes(),
        &maker_share_sk.to_be_bytes(),
    )
    .unwrap();
    let xmr_lock_spend_pk = monero_public_from_secret_le(&combined_sk_le);

    let tmp_dir = std::env::temp_dir().join(format!("mc-swap-rtc1-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let journal = SwapJournal::open(&tmp_dir).unwrap();
    let swap_id = sha256(b"rt-c1-swap-id");
    let rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        swap_id,
        role: SwapRole::Taker,
        phase: SwapPhase::BtcFunded,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        btc_fee_sats: 500,
        btc_min_confs: 1,
        csv_refund_blocks: 2,
        xmr_amount_piconero: 1_000_000_000,
        xmr_min_confs: 1,
        btc_internal_xonly: mul_g_ct(maker_internal_sk).x_only_bytes(),
        btc_refund_xonly: mul_g_ct(maker_refund_sk).x_only_bytes(),
        taker_refund_xonly: Some(mul_g_ct(taker_refund_sk).x_only_bytes()),
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        t_secp: t_secp_pt.to_compressed_bytes(),
        t_ed: t_ed_bytes,
        claim_sighash: [0u8; 32],
        presig: None,
        refund_presig: Some(refund_presig),
        maker_share_secp: Some(maker_share_pt.to_compressed_bytes()),
        maker_xmr_spend_pk: None,
        agg_internal_claim: false,
        btc_funding_txid: Some(funding_outpoint.display_txid()),
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(100),
        btc_claim_txid: None,
        btc_refund_txid: Some(hex::encode(&sha256(b"rt-c1-refund-txid"))),
        btc_claim_dest_spk: Some(refund_dest_spk.clone()),
        btc_refund_dest_spk: Some(refund_dest_spk),
        xmr_lock_address: "55".repeat(47),
        xmr_lock_spend_pk,
        xmr_lock_view_pk: [0x11u8; 32],
        xmr_lock_txid: None,
        xmr_restore_height: Some(1),
        xmr_claim_dest_address: None,
        xmr_refund_dest_address: None,
        xmr_sweep_txid: None,
        xmr_refund_sweep_txid: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: Some(t_secp_scalar.to_be_bytes()),
            xmr_view_sk_le: Some([0x22u8; 32]),
            xmr_spend_share_le: None,
            btc_internal_sk_be: None,
            btc_refund_sk_be: None,
        },
    };
    journal.save(&rec).unwrap();

    let btc_rpc = BitcoinRpcClient::new(&rpc_url);
    // Without XMR RPC, resume_swap_from_journal validates the 65-byte witness,
    // extracts `s_maker`, verifies `combine(t, s_maker) == xmr_lock_spend_pk`, and returns Ok!
    let recovered = resume_swap_from_journal(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        false,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("Taker recovery MUST accept consensus-valid 65-byte SIGHASH_ALL CSV refund witness");
    stop.store(true, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&tmp_dir);

    assert!(recovered.btc_refund_txid.is_some());
}

#[test]
fn swap_c3_maker_zero_conf_csv_refund_retains_recovery_secrets_in_journal() {
    let maker_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3-maker-int"));
    let maker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3-maker-ref"));
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3-taker-ref"));
    let maker_share_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3-maker-share"));

    let mut t_bytes = [0u8; 32];
    t_bytes[8..32].copy_from_slice(&sha256(b"c3-t-secret")[..24]);
    let t_secp_scalar = Scalar::from_be_bytes_mod_n(&t_bytes);
    let t_secp_pt = mul_g_ct(t_secp_scalar);
    let mut t_le = t_secp_scalar.to_be_bytes();
    t_le.reverse();
    let t_ed_bytes = ed_point_to_bytes(ed_mul_g_ct(ed_reduce_mod_l(U256::from_le_bytes(&t_le))));

    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Regtest,
        mul_g_ct(maker_internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        2,
    )
    .expect("descriptor");

    let funding_outpoint = OutPoint {
        txid: sha256(b"c3-funding"),
        vout: 0,
    };
    let refund_dest_spk: Vec<u8> = vec![0x51, 0x20].into_iter().chain([0xDDu8; 32]).collect();
    let leg = BitcoinTaprootLeg {
        descriptor: desc.clone(),
        funding_outpoint: funding_outpoint.clone(),
        funding_amount_sats: 100_000,
        funding_confirmations: 6,
        claim_dest_script_pubkey: refund_dest_spk.clone(),
        refund_dest_script_pubkey: refund_dest_spk.clone(),
        fee_sats: 500,
        min_confs: 1,
        adaptor_point: t_secp_pt,
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02u8; 33],
            s_hat: [0x01u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(maker_refund_sk),
        agg_internal_claim: false,
    };
    let refund_sighash = leg.refund_sighash().unwrap();
    let maker_share_pt = mul_g_ct(maker_share_sk);
    let refund_presig = bip340_adaptor_presign(
        taker_refund_sk,
        maker_share_pt,
        &refund_sighash,
        &sha256(b"c3-aux"),
    )
    .unwrap();

    let expected_spk = hex::encode(&desc.script_pubkey);
    let broadcast_txid = hex::encode(&sha256(b"c3-zero-conf-refund-txid"));
    let btx = broadcast_txid.clone();

    let (rpc_url, stop) = start_mock_btc_rpc(move |body| {
        if body.contains(r#""method":"gettxout""#) {
            // Unspent funding UTXO with CSV already matured (confirmations = 6 >= csv 2)
            format!(
                r#"{{"result":{{"bestblock":"00","confirmations":6,"value":0.00100000,"scriptPubKey":{{"hex":"{expected_spk}"}}}},"error":null,"id":"m"}}"#
            )
        } else if body.contains(r#""method":"sendrawtransaction""#) {
            format!(r#"{{"result":"{btx}","error":null,"id":"m"}}"#)
        } else if body.contains(r#""method":"getrawtransaction""#) {
            // Simulate realistic mempool broadcast: 0 confirmations!
            format!(
                r#"{{"result":{{"txid":"{btx}","hex":"00","confirmations":0}},"error":null,"id":"m"}}"#
            )
        } else {
            r#"{"result":null,"error":{"code":-1,"message":"unexpected"},"id":"m"}"#.to_string()
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!("mc-swap-c3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let journal = SwapJournal::open(&tmp_dir).unwrap();
    let swap_id = sha256(b"c3-swap-id");
    let rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        swap_id,
        role: SwapRole::Maker,
        phase: SwapPhase::BtcFunded,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        btc_fee_sats: 500,
        btc_min_confs: 1,
        csv_refund_blocks: 2,
        xmr_amount_piconero: 1_000_000_000,
        xmr_min_confs: 1,
        btc_internal_xonly: mul_g_ct(maker_internal_sk).x_only_bytes(),
        btc_refund_xonly: mul_g_ct(maker_refund_sk).x_only_bytes(),
        taker_refund_xonly: Some(mul_g_ct(taker_refund_sk).x_only_bytes()),
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        t_secp: t_secp_pt.to_compressed_bytes(),
        t_ed: t_ed_bytes,
        claim_sighash: [0u8; 32],
        presig: None,
        refund_presig: Some(refund_presig),
        maker_share_secp: Some(maker_share_pt.to_compressed_bytes()),
        maker_xmr_spend_pk: None,
        agg_internal_claim: false,
        btc_funding_txid: Some(funding_outpoint.display_txid()),
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(100),
        btc_claim_txid: None,
        btc_refund_txid: None,
        btc_claim_dest_spk: Some(refund_dest_spk.clone()),
        btc_refund_dest_spk: Some(refund_dest_spk),
        xmr_lock_address: "55".repeat(47),
        xmr_lock_spend_pk: [0x33u8; 32],
        xmr_lock_view_pk: [0x11u8; 32],
        xmr_lock_txid: None,
        xmr_restore_height: Some(1),
        xmr_claim_dest_address: None,
        xmr_refund_dest_address: None,
        xmr_sweep_txid: None,
        xmr_refund_sweep_txid: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: None,
            xmr_view_sk_le: Some([0x22u8; 32]),
            xmr_spend_share_le: Some({
                let mut le = maker_share_sk.to_be_bytes();
                le.reverse();
                le
            }),
            btc_internal_sk_be: Some(maker_internal_sk.to_be_bytes()),
            btc_refund_sk_be: Some(maker_refund_sk.to_be_bytes()),
        },
    };
    journal.save(&rec).unwrap();

    let btc_rpc = BitcoinRpcClient::new(&rpc_url);
    let after = resume_swap_from_journal(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        true, // force_refund = true
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("Maker CSV refund broadcast must succeed");
    stop.store(true, Ordering::Relaxed);

    assert_eq!(after.btc_refund_txid.as_deref(), Some(broadcast_txid.as_str()));
    let reloaded = journal.load(&swap_id).expect("reload journal");
    assert!(
        !reloaded.secrets.is_empty(),
        "SWAP-C3: Maker secrets MUST NOT be scrubbed at 0-conf before refund confirms on-chain"
    );
    assert!(reloaded.secrets.xmr_spend_share_le.is_some());
    assert!(reloaded.secrets.xmr_view_sk_le.is_some());
    assert!(reloaded.secrets.btc_refund_sk_be.is_some());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// Build a cross-curve-valid adaptor secret `t` (< 2^192, so the same scalar
/// is canonical on both secp256k1 and Ed25519) plus its two public points.
fn test_adaptor_t(seed: &[u8]) -> (Scalar, [u8; 33], [u8; 32]) {
    let mut t_bytes = [0u8; 32];
    t_bytes[8..32].copy_from_slice(&sha256(seed)[..24]);
    let scalar = Scalar::from_be_bytes_mod_n(&t_bytes);
    let pt = mul_g_ct(scalar);
    let mut le = scalar.to_be_bytes();
    le.reverse();
    let ed = ed_point_to_bytes(ed_mul_g_ct(ed_reduce_mod_l(U256::from_le_bytes(&le))));
    (scalar, pt.to_compressed_bytes(), ed)
}

/// Minimal dual-refund journal record; callers override secrets/presigs/txids.
#[allow(clippy::too_many_arguments)]
fn base_journal_record(
    role: SwapRole,
    swap_id: [u8; 32],
    desc: &TaprootLockDescriptor,
    internal_xonly: [u8; 32],
    refund_xonly: [u8; 32],
    taker_xonly: [u8; 32],
    t_secp: [u8; 33],
    t_ed: [u8; 32],
    funding: &OutPoint,
    dest_spk: Vec<u8>,
) -> SwapJournalRecord {
    SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        swap_id,
        role,
        phase: SwapPhase::BtcFunded,
        btc_network: TaprootNetwork::Regtest,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        btc_fee_sats: 500,
        btc_min_confs: 1,
        csv_refund_blocks: 2,
        xmr_amount_piconero: 1_000_000_000,
        xmr_min_confs: 1,
        btc_internal_xonly: internal_xonly,
        btc_refund_xonly: refund_xonly,
        taker_refund_xonly: Some(taker_xonly),
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        t_secp,
        t_ed,
        claim_sighash: [0u8; 32],
        presig: None,
        refund_presig: None,
        maker_share_secp: None,
        maker_xmr_spend_pk: None,
        agg_internal_claim: false,
        btc_funding_txid: Some(funding.display_txid()),
        btc_funding_vout: Some(funding.vout),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(500),
        btc_claim_txid: None,
        btc_refund_txid: None,
        btc_claim_dest_spk: Some(dest_spk.clone()),
        btc_refund_dest_spk: Some(dest_spk),
        xmr_lock_address: "55".repeat(47),
        xmr_lock_spend_pk: [0x33u8; 32],
        xmr_lock_view_pk: [0x11u8; 32],
        xmr_lock_txid: None,
        xmr_restore_height: Some(1),
        xmr_claim_dest_address: None,
        xmr_refund_dest_address: None,
        xmr_sweep_txid: None,
        xmr_refund_sweep_txid: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets::default(),
    }
}

/// SWAP-C3 discovery-path fixture: the Maker broadcast its CSV refund, then
/// crashed before journaling it. On resume with `force_refund=true`,
/// `gettxout` (mempool-aware) reports the funding UTXO spent and
/// `find_spending_txid_with_block` discovers the refund — from the mempool
/// (`confirmed == false`, `block_hash == None`) or from a block
/// (`confirmed == true`, exactly 1 confirmation). Returns the reloaded
/// journal record and the discovered refund txid.
fn run_discovered_csv_refund(confirmed: bool) -> (SwapJournalRecord, String) {
    let maker_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3disc-maker-int"));
    let maker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3disc-maker-ref"));
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3disc-taker-ref"));
    let maker_share_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3disc-maker-share"));
    let (_t_scalar, t_secp, t_ed) = test_adaptor_t(b"c3disc-t-secret");

    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Regtest,
        mul_g_ct(maker_internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        2,
    )
    .expect("descriptor");

    let funding_outpoint = OutPoint {
        txid: sha256(b"c3disc-funding"),
        vout: 0,
    };
    let dest_spk: Vec<u8> = vec![0x51, 0x20].into_iter().chain([0xEEu8; 32]).collect();

    // The Maker's own dual-key CSV refund, as broadcast before the crash.
    let refund_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: funding_outpoint.clone(),
            script_sig: Vec::new(),
            sequence: 2,
            witness: vec![
                vec![0x11u8; 64],
                vec![0x22u8; 64],
                desc.refund_script.clone(),
                desc.control_block.to_vec(),
            ],
        }],
        outputs: vec![TxOut {
            value: 99_500,
            script_pubkey: dest_spk.clone(),
        }],
        lock_time: 0,
    };
    let refund_tx_hex = hex::encode(&refund_tx.serialize());
    let refund_txid = hex::encode(&sha256(b"c3disc-refund-txid"));
    let block_hash = "ab".repeat(32);

    let rtx = refund_txid.clone();
    let bhash_bg = block_hash.clone();
    let (rpc_url, stop) = start_mock_btc_rpc(move |body| {
        if body.contains(r#""method":"gettxout""#) {
            // Mempool-aware UTXO lookup: spent (even at 0-conf) reads as null.
            r#"{"result":null,"error":null,"id":"m"}"#.to_string()
        } else if body.contains(r#""method":"getrawmempool""#) {
            if confirmed {
                r#"{"result":[],"error":null,"id":"m"}"#.to_string()
            } else {
                format!(r#"{{"result":["{rtx}"],"error":null,"id":"m"}}"#)
            }
        } else if body.contains(r#""method":"getblockcount""#) {
            r#"{"result":500,"error":null,"id":"m"}"#.to_string()
        } else if body.contains(r#""method":"getblockhash""#) {
            format!(r#"{{"result":"{bhash_bg}","error":null,"id":"m"}}"#)
        } else if body.contains(r#""method":"getblock""#) {
            format!(r#"{{"result":{{"tx":["{rtx}"]}},"error":null,"id":"m"}}"#)
        } else if body.contains(r#""method":"getrawtransaction""#) {
            if body.contains(",true") {
                // Confirmed case sits exactly on the >= 1 confirmation boundary.
                let confs = if confirmed { 1 } else { 0 };
                format!(
                    r#"{{"result":{{"txid":"{rtx}","confirmations":{confs}}},"error":null,"id":"m"}}"#
                )
            } else {
                format!(r#"{{"result":"{refund_tx_hex}","error":null,"id":"m"}}"#)
            }
        } else {
            r#"{"result":null,"error":{"code":-1,"message":"unexpected"},"id":"m"}"#.to_string()
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!(
        "mc-swap-c3disc{}-{}",
        confirmed as u8,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let journal = SwapJournal::open(&tmp_dir).unwrap();
    let swap_id = sha256(if confirmed {
        b"c3disc-conf-swap-id".as_slice()
    } else {
        b"c3disc-mempool-swap-id".as_slice()
    });
    let mut rec = base_journal_record(
        SwapRole::Maker,
        swap_id,
        &desc,
        mul_g_ct(maker_internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        t_secp,
        t_ed,
        &funding_outpoint,
        dest_spk,
    );
    rec.secrets = SwapJournalSecrets {
        adaptor_secret_be: None,
        xmr_view_sk_le: Some([0x22u8; 32]),
        xmr_spend_share_le: Some({
            let mut le = maker_share_sk.to_be_bytes();
            le.reverse();
            le
        }),
        btc_internal_sk_be: Some(maker_internal_sk.to_be_bytes()),
        btc_refund_sk_be: Some(maker_refund_sk.to_be_bytes()),
    };
    journal.save(&rec).unwrap();

    let btc_rpc = BitcoinRpcClient::new(&rpc_url);
    let resumed = resume_swap_from_journal(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        true, // force_refund = true (post-crash watchtower resume)
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("resume must discover the previously broadcast CSV refund");
    stop.store(true, Ordering::Relaxed);
    assert_eq!(resumed.btc_refund_txid.as_deref(), Some(refund_txid.as_str()));

    let reloaded = journal.load(&swap_id).expect("reload journal");
    let _ = std::fs::remove_dir_all(&tmp_dir);
    (reloaded, refund_txid)
}

#[test]
fn swap_c3_discovered_mempool_csv_refund_retains_recovery_secrets_in_journal() {
    let (reloaded, refund_txid) = run_discovered_csv_refund(false);
    assert_eq!(reloaded.btc_refund_txid.as_deref(), Some(refund_txid.as_str()));
    assert_ne!(
        reloaded.phase,
        SwapPhase::BtcRefunded,
        "SWAP-C3: a 0-conf mempool refund must not be marked terminally refunded"
    );
    assert!(
        !reloaded.secrets.is_empty(),
        "SWAP-C3: Maker secrets MUST NOT be scrubbed when the discovered refund is still 0-conf"
    );
    assert!(reloaded.secrets.xmr_spend_share_le.is_some());
    assert!(reloaded.secrets.xmr_view_sk_le.is_some());
    assert!(reloaded.secrets.btc_refund_sk_be.is_some());
}

#[test]
fn swap_c3_discovered_confirmed_csv_refund_zeroizes_recovery_secrets_in_journal() {
    let (reloaded, refund_txid) = run_discovered_csv_refund(true);
    assert_eq!(reloaded.btc_refund_txid.as_deref(), Some(refund_txid.as_str()));
    assert_eq!(reloaded.phase, SwapPhase::BtcRefunded);
    assert!(
        reloaded.secrets.is_empty(),
        "SWAP-C3: once the discovered refund has >= 1 confirmation, secrets must be scrubbed"
    );
}

#[test]
fn swap_h4_taker_recorded_txid_lookup_error_rescans_to_confirmed_claim() {
    let maker_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"h4t-maker-int"));
    let maker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"h4t-maker-ref"));
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"h4t-taker-ref"));
    let (t_scalar, t_secp, t_ed) = test_adaptor_t(b"h4t-t-secret");

    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Regtest,
        mul_g_ct(maker_internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        2,
    )
    .expect("descriptor");

    let funding_outpoint = OutPoint {
        txid: sha256(b"h4t-funding"),
        vout: 0,
    };
    let dest_spk: Vec<u8> = vec![0x51, 0x20].into_iter().chain([0xAAu8; 32]).collect();

    // The confirmed spend the rescan must find: Taker's own key-path claim
    // (single 64-byte witness; the Taker branch classifies it as its claim).
    let claim_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: funding_outpoint.clone(),
            script_sig: Vec::new(),
            sequence: 0xffff_ffff,
            witness: vec![vec![0x42u8; 64]],
        }],
        outputs: vec![TxOut {
            value: 99_500,
            script_pubkey: dest_spk.clone(),
        }],
        lock_time: 0,
    };
    let claim_tx_hex = hex::encode(&claim_tx.serialize());
    let recorded_txid = hex::encode(&sha256(b"h4t-recorded-stale-txid"));
    let found_txid = hex::encode(&sha256(b"h4t-found-claim-txid"));
    let block_hash = "cd".repeat(32);

    let getblockhash_calls = Arc::new(AtomicUsize::new(0));
    let gbh = getblockhash_calls.clone();
    let ftx = found_txid.clone();
    let bhash_bg = block_hash.clone();
    // Strict `-txindex=0` mock: `getrawtransaction` without the block hash fails.
    let (rpc_url, stop) = start_mock_btc_rpc(move |body| {
        if body.contains(r#""method":"getrawmempool""#) {
            r#"{"result":[],"error":null,"id":"m"}"#.to_string()
        } else if body.contains(r#""method":"getblockcount""#) {
            r#"{"result":500,"error":null,"id":"m"}"#.to_string()
        } else if body.contains(r#""method":"getblockhash""#) {
            gbh.fetch_add(1, Ordering::SeqCst);
            format!(r#"{{"result":"{bhash_bg}","error":null,"id":"m"}}"#)
        } else if body.contains(r#""method":"getblock""#) {
            format!(r#"{{"result":{{"tx":["{ftx}"]}},"error":null,"id":"m"}}"#)
        } else if body.contains(r#""method":"getrawtransaction""#) {
            if !body.contains(&bhash_bg) {
                r#"{"result":null,"error":{"code":-5,"message":"No such mempool transaction. Use -txindex or provide a block hash."},"id":"m"}"#
                    .to_string()
            } else if body.contains(",true") {
                format!(
                    r#"{{"result":{{"txid":"{ftx}","confirmations":12}},"error":null,"id":"m"}}"#
                )
            } else {
                format!(r#"{{"result":"{claim_tx_hex}","error":null,"id":"m"}}"#)
            }
        } else {
            r#"{"result":null,"error":{"code":-1,"message":"unexpected"},"id":"m"}"#.to_string()
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!("mc-swap-h4t-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let journal = SwapJournal::open(&tmp_dir).unwrap();
    let swap_id = sha256(b"h4t-swap-id");
    let mut rec = base_journal_record(
        SwapRole::Taker,
        swap_id,
        &desc,
        mul_g_ct(maker_internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        t_secp,
        t_ed,
        &funding_outpoint,
        dest_spk,
    );
    // Recorded (stale) claim txid is what drives the loop into the H4 fallback:
    // its bare lookup errors on `-txindex=0`, so only the rescan can proceed.
    rec.btc_claim_txid = Some(recorded_txid.clone());
    rec.secrets = SwapJournalSecrets {
        adaptor_secret_be: Some(t_scalar.to_be_bytes()),
        xmr_view_sk_le: Some([0x22u8; 32]),
        xmr_spend_share_le: None,
        btc_internal_sk_be: None,
        btc_refund_sk_be: None,
    };
    journal.save(&rec).unwrap();

    let btc_rpc = BitcoinRpcClient::new(&rpc_url);
    let recovered = resume_swap_from_journal(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        false,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("SWAP-H4: Taker loop must rescan after the recorded-txid lookup errors");
    stop.store(true, Ordering::Relaxed);

    assert!(
        getblockhash_calls.load(Ordering::SeqCst) >= 1,
        "SWAP-H4: fallback must scan blocks (getblockhash) after the lookup error"
    );
    assert_eq!(recovered.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        recovered.btc_claim_txid.as_deref(),
        Some(found_txid.as_str()),
        "SWAP-H4: the rescanned spend txid replaces the stale recorded txid"
    );
    assert_ne!(recovered.btc_claim_txid.as_deref(), Some(recorded_txid.as_str()));
    let reloaded = journal.load(&swap_id).expect("reload journal");
    assert!(reloaded.secrets.is_empty(), "confirmed claim scrubs secrets");
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn swap_h4_maker_recorded_claim_txid_lookup_error_rescans_and_extracts_secret() {
    use mastercoin_swap::swap_leg::SwapLeg;

    let maker_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"h4m-maker-int"));
    let maker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"h4m-maker-ref"));
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"h4m-taker-ref"));
    let maker_share_sk = Scalar::from_be_bytes_mod_n(&sha256(b"h4m-maker-share"));
    let (t_scalar, t_secp, t_ed) = test_adaptor_t(b"h4m-t-secret");
    let t_pt = mul_g_ct(t_scalar);

    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Regtest,
        mul_g_ct(maker_internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        2,
    )
    .expect("descriptor");

    let funding_outpoint = OutPoint {
        txid: sha256(b"h4m-funding"),
        vout: 0,
    };
    let dest_spk: Vec<u8> = vec![0x51, 0x20].into_iter().chain([0xBBu8; 32]).collect();

    // Real adaptor claim so secret extraction + cross-curve checks succeed.
    let mut leg = BitcoinTaprootLeg {
        descriptor: desc.clone(),
        funding_outpoint: funding_outpoint.clone(),
        funding_amount_sats: 100_000,
        funding_confirmations: 1,
        claim_dest_script_pubkey: dest_spk.clone(),
        refund_dest_script_pubkey: dest_spk.clone(),
        fee_sats: 500,
        min_confs: 1,
        adaptor_point: t_pt,
        adaptor_presig: Bip340AdaptorPreSig {
            r_compressed: [0x02u8; 33],
            s_hat: [0x01u8; 32],
            negated_t: false,
        },
        maker_refund_sk: Some(maker_refund_sk),
        agg_internal_claim: false,
    };
    let real_sighash = leg.claim_sighash().unwrap();
    let (tweaked_sk, _) = taproot_tweak_seckey(maker_internal_sk, Some(&desc.merkle_root)).unwrap();
    let real_presig =
        bip340_adaptor_presign(tweaked_sk, t_pt, &real_sighash, &sha256(b"h4m-nonce")).unwrap();
    leg.adaptor_presig = real_presig.clone();
    let claim_artifact = leg.claim_with_secret(&t_scalar.to_be_bytes()).unwrap();
    let claim_hex = claim_artifact.txid_or_hex;
    let claim_tx = Transaction::deserialize(&hex::decode(&claim_hex).unwrap()).unwrap();
    let actual_txid = claim_tx.txid_hex();
    let recorded_txid = hex::encode(&sha256(b"h4m-recorded-stale-txid"));
    let block_hash = "ef".repeat(32);

    let getblockhash_calls = Arc::new(AtomicUsize::new(0));
    let gbh = getblockhash_calls.clone();
    let atx = actual_txid.clone();
    let bhash_bg = block_hash.clone();
    let claim_hex_bg = claim_hex.clone();
    // Strict `-txindex=0` mock: `getrawtransaction` without the block hash fails,
    // so extraction can only succeed via the H4-rescanned (txid, block_hash).
    let (rpc_url, stop) = start_mock_btc_rpc(move |body| {
        if body.contains(r#""method":"getrawmempool""#) {
            r#"{"result":[],"error":null,"id":"m"}"#.to_string()
        } else if body.contains(r#""method":"getblockcount""#) {
            r#"{"result":500,"error":null,"id":"m"}"#.to_string()
        } else if body.contains(r#""method":"getblockhash""#) {
            gbh.fetch_add(1, Ordering::SeqCst);
            format!(r#"{{"result":"{bhash_bg}","error":null,"id":"m"}}"#)
        } else if body.contains(r#""method":"getblock""#) {
            format!(r#"{{"result":{{"tx":["{atx}"]}},"error":null,"id":"m"}}"#)
        } else if body.contains(r#""method":"getrawtransaction""#) {
            if !body.contains(&bhash_bg) {
                r#"{"result":null,"error":{"code":-5,"message":"No such mempool transaction. Use -txindex or provide a block hash."},"id":"m"}"#
                    .to_string()
            } else if body.contains(",true") {
                format!(
                    r#"{{"result":{{"txid":"{atx}","confirmations":12}},"error":null,"id":"m"}}"#
                )
            } else {
                format!(r#"{{"result":"{claim_hex_bg}","error":null,"id":"m"}}"#)
            }
        } else {
            r#"{"result":null,"error":{"code":-1,"message":"unexpected"},"id":"m"}"#.to_string()
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!("mc-swap-h4m-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let journal = SwapJournal::open(&tmp_dir).unwrap();
    let swap_id = sha256(b"h4m-swap-id");
    let mut rec = base_journal_record(
        SwapRole::Maker,
        swap_id,
        &desc,
        mul_g_ct(maker_internal_sk).x_only_bytes(),
        mul_g_ct(maker_refund_sk).x_only_bytes(),
        mul_g_ct(taker_refund_sk).x_only_bytes(),
        t_secp,
        t_ed,
        &funding_outpoint,
        dest_spk,
    );
    rec.claim_sighash = real_sighash;
    rec.presig = Some(real_presig);
    // Recorded claim txid present (unlike the pre-existing scan-discovery test):
    // its bare `-txindex=0` lookup errors, forcing the Maker H4 fallback.
    rec.btc_claim_txid = Some(recorded_txid.clone());
    rec.secrets = SwapJournalSecrets {
        adaptor_secret_be: None,
        xmr_view_sk_le: Some([0x22u8; 32]),
        xmr_spend_share_le: Some({
            let mut le = maker_share_sk.to_be_bytes();
            le.reverse();
            le
        }),
        btc_internal_sk_be: Some(maker_internal_sk.to_be_bytes()),
        btc_refund_sk_be: Some(maker_refund_sk.to_be_bytes()),
    };
    journal.save(&rec).unwrap();

    let btc_rpc = BitcoinRpcClient::new(&rpc_url);
    // No XMR RPC: resume stops after persisting the extracted secret.
    let recovered = resume_swap_from_journal(
        &journal,
        &swap_id,
        &btc_rpc,
        None,
        false,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("SWAP-H4: Maker must rescan for block_hash after the recorded-txid lookup errors");
    stop.store(true, Ordering::Relaxed);

    assert!(
        getblockhash_calls.load(Ordering::SeqCst) >= 1,
        "SWAP-H4: fallback must scan blocks (getblockhash) after the lookup error"
    );
    assert_eq!(recovered.phase, SwapPhase::BtcClaimed);
    assert_eq!(
        recovered.btc_claim_txid.as_deref(),
        Some(actual_txid.as_str()),
        "SWAP-H4: the rescanned claim txid replaces the stale recorded txid"
    );
    assert_ne!(recovered.btc_claim_txid.as_deref(), Some(recorded_txid.as_str()));
    assert_eq!(
        recovered.secrets.adaptor_secret_be,
        Some(t_scalar.to_be_bytes()),
        "SWAP-H4: extracted adaptor secret must be persisted for the XMR sweep"
    );
    let reloaded = journal.load(&swap_id).expect("reload journal");
    assert_eq!(reloaded.secrets.adaptor_secret_be, Some(t_scalar.to_be_bytes()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
