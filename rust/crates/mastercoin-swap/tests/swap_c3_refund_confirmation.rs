//! SWAP-C3: recovery secrets stay on disk until a CSV refund reaches the
//! confirmation floor. Settlement and scrub happen only at that floor.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use mastercoin_swap::btc_rpc::BitcoinRpcClient;
use mastercoin_swap::dleq::{ed_mul_g_ct, ed_point_to_bytes, ed_reduce_mod_l, U256};
use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole, JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::live::{effective_btc_sweep_min_confs, resume_swap_from_journal};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::secp340::{bip340_adaptor_presign, mul_g_ct, Bip340AdaptorPreSig, Scalar};
use mastercoin_swap::taproot_leg::{BitcoinTaprootLeg, TaprootLockDescriptor, TaprootNetwork};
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

fn adaptor_t(seed: &[u8]) -> ([u8; 33], [u8; 32]) {
    let mut t_bytes = [0u8; 32];
    t_bytes[8..32].copy_from_slice(&sha256(seed)[..24]);
    let scalar = Scalar::from_be_bytes_mod_n(&t_bytes);
    let pt = mul_g_ct(scalar);
    let mut le = scalar.to_be_bytes();
    le.reverse();
    let ed = ed_point_to_bytes(ed_mul_g_ct(ed_reduce_mod_l(U256::from_le_bytes(&le))));
    (pt.to_compressed_bytes(), ed)
}

struct RefundFixture {
    journal: SwapJournal,
    swap_id: [u8; 32],
    tmp_dir: std::path::PathBuf,
    rpc_url: String,
    stop: Arc<AtomicBool>,
    refund_txid: String,
}

fn maker_refund_fixture(confirmations: u64, discover: bool) -> RefundFixture {
    let maker_internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3-maker-int"));
    let maker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3-maker-ref"));
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3-taker-ref"));
    let maker_share_sk = Scalar::from_be_bytes_mod_n(&sha256(b"c3-maker-share"));
    let (t_secp, t_ed) = adaptor_t(b"c3-t-secret");
    let t_pt = mul_g_ct(Scalar::from_be_bytes_mod_n(&{
        let mut t_bytes = [0u8; 32];
        t_bytes[8..32].copy_from_slice(&sha256(b"c3-t-secret")[..24]);
        t_bytes
    }));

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
    let dest_spk: Vec<u8> = vec![0x51, 0x20].into_iter().chain([0xDDu8; 32]).collect();
    let leg = BitcoinTaprootLeg {
        descriptor: desc.clone(),
        funding_outpoint: funding_outpoint.clone(),
        funding_amount_sats: 100_000,
        funding_confirmations: 6,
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
    let refund_sighash = leg.refund_sighash().unwrap();
    let maker_share_pt = mul_g_ct(maker_share_sk);
    let refund_presig = bip340_adaptor_presign(
        taker_refund_sk,
        maker_share_pt,
        &refund_sighash,
        &sha256(b"c3-aux"),
    )
    .unwrap();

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
    let refund_txid = hex::encode(&sha256(b"c3-refund-txid"));
    let expected_spk = hex::encode(&desc.script_pubkey);
    let block_hash = "ab".repeat(32);
    let rtx = refund_txid.clone();
    let bhash = block_hash.clone();

    let (rpc_url, stop) = start_mock_btc_rpc(move |body| {
        if body.contains(r#""method":"gettxout""#) {
            if discover {
                r#"{"result":null,"error":null,"id":"m"}"#.to_string()
            } else {
                format!(
                    r#"{{"result":{{"bestblock":"00","confirmations":6,"value":0.00100000,"scriptPubKey":{{"hex":"{expected_spk}"}}}},"error":null,"id":"m"}}"#
                )
            }
        } else if body.contains(r#""method":"sendrawtransaction""#) {
            format!(r#"{{"result":"{rtx}","error":null,"id":"m"}}"#)
        } else if body.contains(r#""method":"getrawmempool""#) {
            if discover && confirmations == 0 {
                format!(r#"{{"result":["{rtx}"],"error":null,"id":"m"}}"#)
            } else {
                r#"{"result":[],"error":null,"id":"m"}"#.to_string()
            }
        } else if body.contains(r#""method":"getblockcount""#) {
            r#"{"result":500,"error":null,"id":"m"}"#.to_string()
        } else if body.contains(r#""method":"getblockhash""#) {
            format!(r#"{{"result":"{bhash}","error":null,"id":"m"}}"#)
        } else if body.contains(r#""method":"getblock""#) {
            format!(r#"{{"result":{{"tx":["{rtx}"]}},"error":null,"id":"m"}}"#)
        } else if body.contains(r#""method":"getrawtransaction""#) {
            if body.contains(",true") {
                format!(
                    r#"{{"result":{{"txid":"{rtx}","confirmations":{confirmations}}},"error":null,"id":"m"}}"#
                )
            } else {
                format!(r#"{{"result":"{refund_tx_hex}","error":null,"id":"m"}}"#)
            }
        } else {
            r#"{"result":null,"error":{"code":-1,"message":"unexpected"},"id":"m"}"#.to_string()
        }
    });

    let tmp_dir = std::env::temp_dir().join(format!(
        "mc-swap-c3-{}-{}-{}",
        confirmations,
        discover as u8,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let journal = SwapJournal::open(&tmp_dir).unwrap();
    let swap_id = sha256(format!("c3-swap-{confirmations}-{discover}").as_bytes());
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
        t_secp,
        t_ed,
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
        btc_claim_block_hash: None,
        btc_refund_block_hash: None,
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

    RefundFixture {
        journal,
        swap_id,
        tmp_dir,
        rpc_url,
        stop,
        refund_txid,
    }
}

fn resume_refund(fx: &RefundFixture) -> SwapJournalRecord {
    let btc_rpc = BitcoinRpcClient::new(&fx.rpc_url);
    resume_swap_from_journal(
        &fx.journal,
        &fx.swap_id,
        &btc_rpc,
        None,
        true,
        Duration::from_millis(10),
        Duration::from_secs(5),
    )
    .expect("maker CSV refund resume")
}

fn assert_secrets_retained(rec: &SwapJournalRecord) {
    assert!(
        !rec.secrets.is_empty(),
        "SWAP-C3: recovery secrets must remain below the confirmation floor"
    );
    assert!(rec.secrets.xmr_spend_share_le.is_some());
    assert!(rec.secrets.xmr_view_sk_le.is_some());
    assert!(rec.secrets.btc_refund_sk_be.is_some());
    assert_ne!(rec.phase, SwapPhase::BtcRefunded);
}

fn cleanup(fx: RefundFixture) {
    fx.stop.store(true, Ordering::Relaxed);
    let _ = std::fs::remove_dir_all(&fx.tmp_dir);
}

#[test]
fn refund_confirmation_floor_is_six() {
    assert_eq!(effective_btc_sweep_min_confs(1), 6);
}

#[test]
fn maker_broadcast_refund_at_0_conf_retains_secrets() {
    let fx = maker_refund_fixture(0, false);
    let after = resume_refund(&fx);
    assert_eq!(after.btc_refund_txid.as_deref(), Some(fx.refund_txid.as_str()));
    assert_eq!(after.phase, SwapPhase::BtcRefundBroadcast);
    let reloaded = fx.journal.load(&fx.swap_id).unwrap();
    assert_secrets_retained(&reloaded);
    cleanup(fx);
}

#[test]
fn maker_broadcast_refund_at_1_conf_retains_secrets() {
    let fx = maker_refund_fixture(1, false);
    let after = resume_refund(&fx);
    assert_eq!(after.phase, SwapPhase::BtcRefundBroadcast);
    assert_secrets_retained(&fx.journal.load(&fx.swap_id).unwrap());
    cleanup(fx);
}

#[test]
fn maker_broadcast_refund_at_5_conf_retains_secrets() {
    let fx = maker_refund_fixture(5, false);
    let after = resume_refund(&fx);
    assert_eq!(after.phase, SwapPhase::BtcRefundBroadcast);
    assert_secrets_retained(&fx.journal.load(&fx.swap_id).unwrap());
    cleanup(fx);
}

#[test]
fn maker_broadcast_refund_settles_only_at_confirmation_floor() {
    let fx = maker_refund_fixture(6, false);
    let after = resume_refund(&fx);
    assert_eq!(after.phase, SwapPhase::BtcRefunded);
    let reloaded = fx.journal.load(&fx.swap_id).unwrap();
    assert!(reloaded.secrets.is_empty());
    cleanup(fx);
}

#[test]
fn discovered_mempool_refund_at_0_conf_retains_secrets() {
    let fx = maker_refund_fixture(0, true);
    let after = resume_refund(&fx);
    assert_eq!(after.btc_refund_txid.as_deref(), Some(fx.refund_txid.as_str()));
    assert_eq!(after.phase, SwapPhase::BtcRefundBroadcast);
    assert_secrets_retained(&fx.journal.load(&fx.swap_id).unwrap());
    cleanup(fx);
}

#[test]
fn discovered_refund_at_1_and_5_conf_retains_secrets() {
    for confs in [1_u64, 5] {
        let fx = maker_refund_fixture(confs, true);
        let after = resume_refund(&fx);
        assert_eq!(after.phase, SwapPhase::BtcRefundBroadcast);
        assert_secrets_retained(&fx.journal.load(&fx.swap_id).unwrap());
        cleanup(fx);
    }
}

#[test]
fn discovered_refund_settles_only_at_confirmation_floor() {
    let fx = maker_refund_fixture(6, true);
    let after = resume_refund(&fx);
    assert_eq!(after.phase, SwapPhase::BtcRefunded);
    assert!(fx.journal.load(&fx.swap_id).unwrap().secrets.is_empty());
    cleanup(fx);
}
