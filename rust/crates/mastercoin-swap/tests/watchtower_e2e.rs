//! E2E & fault-isolation tests for the Autonomous Swap Watchtower (`watchtower`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mastercoin_swap::journal::{
    SwapJournal, SwapJournalRecord, SwapJournalSecrets, SwapPhase, SwapRole,
    JOURNAL_SCHEMA_VERSION,
};
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::swap_leg::SwapError;
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_swap::watchtower::{
    evaluate_record, SwapWatchtower, WatchtowerActionBackend, WatchtowerDecision, WatchtowerPolicy,
};
use mastercoin_wire::hash::sha256;

fn sample_record(
    tag: &[u8],
    role: SwapRole,
    phase: SwapPhase,
    funding_height: Option<u64>,
    csv_blocks: u32,
) -> SwapJournalRecord {
    let id = sha256(tag);
    SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role,
        swap_id: id,
        phase,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: csv_blocks,
        btc_min_confs: 6,
        xmr_min_confs: 10,
        btc_internal_xonly: [1u8; 32],
        btc_refund_xonly: [2u8; 32],
        btc_p2tr_address: "tb1p3uygclnky8qzu8rwvghts5525fg3y8areer5sc6h90l2e3zhjcnqpd86cu".into(),
        btc_output_xonly: [3u8; 32],
        xmr_lock_spend_pk: [4u8; 32],
        xmr_lock_view_pk: [5u8; 32],
        xmr_lock_address: "56DSbb3txTCUHK2TBWZJZaKYBRUy7dw6U67DDYm6JxEf6Bpb3teXUdwizfujUUyhub73kAGFCtEi3N8FaTvaUgbr74oD1sv".into(),
        t_secp: [2u8; 33],
        t_ed: [6u8; 32],
        claim_sighash: [7u8; 32],
        presig: None,
        btc_funding_txid: Some("aa".repeat(32)),
        btc_funding_raw_hex: None,
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: funding_height,
        btc_fee_sats: 500,
        btc_claim_dest_spk: None,
        btc_refund_dest_spk: None,
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: None,
        xmr_restore_height: None,
        xmr_claim_dest_address: None,
        xmr_sweep_txid: None,
        taker_refund_xonly: Some([8u8; 32]),
        refund_presig: None,
        maker_share_secp: None,
        maker_xmr_spend_pk: None,
        agg_internal_claim: false,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: Some([0xAB; 32]),
            ..Default::default()
        },
        participant_token_hash: None,
    }
}

struct MockWatchtowerBackend {
    height: Arc<AtomicU64>,
    fail_swap_id: [u8; 32],
    calls: Arc<Mutex<Vec<([u8; 32], bool)>>>,
}

impl WatchtowerActionBackend for MockWatchtowerBackend {
    fn current_btc_height(&self) -> Result<u64, SwapError> {
        Ok(self.height.load(Ordering::Relaxed))
    }

    fn execute_resume(
        &self,
        journal: &SwapJournal,
        swap_id: &[u8; 32],
        force_refund: bool,
        _timeout: Duration,
    ) -> Result<SwapPhase, SwapError> {
        self.calls.lock().unwrap().push((*swap_id, force_refund));
        if *swap_id == self.fail_swap_id {
            return Err(SwapError::Rpc("simulated transient RPC timeout".into()));
        }
        let mut rec = journal.load(swap_id)?;
        // Route the mock's phase change through the one central
        // transition table, exactly as real recovery must.
        rec.apply_transition(if force_refund {
            SwapPhase::BtcRefunded
        } else {
            SwapPhase::XmrSwept
        })?;
        rec.secrets = SwapJournalSecrets::default();
        journal.save(&rec)?;
        Ok(rec.phase)
    }
}

#[test]
fn test_watchtower_decision_matrix_auto_claim_auto_refund_warning_and_fault_isolation() {
    let dir = std::env::temp_dir().join(format!("mc_watchtower_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let journal = SwapJournal::open(&dir).expect("open journal");

    // 1. Terminal swap (must be skipped cleanly)
    let terminal = sample_record(b"swap-terminal", SwapRole::Maker, SwapPhase::XmrSwept, Some(100), 144);
    // 2. Claimed BTC swap awaiting automatic XMR sweep. The journaled
    //    claim txid is the record's evidence of a real on-chain claim
    //    (only written after the spend is observed), so this swap
    //    keeps sweeping at height 250 even though CSV maturity (244)
    //    has passed; the funding output is already spent.
    let mut claim_ready = sample_record(b"swap-claim", SwapRole::Maker, SwapPhase::BtcClaimed, Some(100), 144);
    claim_ready.btc_claim_txid = Some("22".repeat(32));
    // 3. Expired Maker lock (funding_height=100, csv=144 -> matured at height 244; current height 250)
    let expired_maker = sample_record(b"swap-expired", SwapRole::Maker, SwapPhase::BtcFunded, Some(100), 144);
    // 4. Warning-zone Maker lock (funding_height=115, csv=144 -> matures at 259; 9 blocks left <= 12)
    let warning_maker = sample_record(b"swap-warning", SwapRole::Maker, SwapPhase::BtcFunded, Some(115), 144);
    // 5. Failing swap (proves fault isolation: must NOT block expired_maker or claim_ready!)
    let failing_claim = sample_record(b"swap-failing", SwapRole::Taker, SwapPhase::BtcClaimed, Some(100), 144);

    for r in [&terminal, &claim_ready, &expired_maker, &warning_maker, &failing_claim] {
        journal.save(r).unwrap();
    }

    let policy = WatchtowerPolicy {
        poll_interval: Duration::from_millis(20),
        per_swap_resume_timeout: Duration::from_secs(2),
        warning_lead_blocks: 12,
        auto_claim_sweep: true,
        auto_refund_on_expiry: true,
    };

    assert_eq!(
        evaluate_record(&warning_maker, 250, &policy),
        WatchtowerDecision::MonitorWithWarning {
            blocks_until_maturity: 9
        }
    );

    let calls = Arc::new(Mutex::new(Vec::new()));
    let backend = MockWatchtowerBackend {
        height: Arc::new(AtomicU64::new(250)),
        fail_swap_id: failing_claim.swap_id,
        calls: calls.clone(),
    };
    let tower = SwapWatchtower::new(SwapJournal::open(&dir).unwrap(), backend, policy);
    let report = tower.sweep_once().expect("sweep_once");

    assert_eq!(report.total_records, 5);
    assert_eq!(report.terminal_skipped, 1);
    assert_eq!(report.claims_attempted, 2); // claim_ready + failing_claim
    assert_eq!(report.refunds_triggered, 1); // expired_maker
    assert_eq!(report.warnings_emitted, 1); // warning_maker
    assert_eq!(report.errors, 1); // only failing_claim errored!

    // Verify claim_ready transitioned to XmrSwept and expired_maker transitioned to BtcRefunded!
    assert_eq!(journal.load(&claim_ready.swap_id).unwrap().phase, SwapPhase::XmrSwept);
    assert_eq!(journal.load(&expired_maker.swap_id).unwrap().phase, SwapPhase::BtcRefunded);
    // Secrets were zeroized upon terminal transition
    assert!(journal.load(&claim_ready.swap_id).unwrap().secrets.is_empty());
    // Events never leak raw secret bytes ("abababab...")
    let debug_dump = format!("{:?}", report.events);
    assert!(!debug_dump.contains("abababab"));

    // Verify background thread starts, runs sweeps, and stops cleanly on drop
    let handle = tower.spawn_background();
    std::thread::sleep(Duration::from_millis(60));
    let bg_rep = handle.latest_report().expect("background sweep ran");
    // Now 3 records are terminal (terminal + claim_ready + expired_maker)!
    assert_eq!(bg_rep.terminal_skipped, 3);
    drop(handle);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_btc_claimed_past_csv_maturity_journaled_claim_decides_sweep_vs_refund_guard() {
    let policy = WatchtowerPolicy::default();
    // Funding height 100 + CSV 144 matures at 244; evaluate at 250.

    // No journaled claim txid: no confirmed spend is recorded, so
    // the funded output stays guarded by the timeout refund.
    let unspent_claimed =
        sample_record(b"claimed-no-spend", SwapRole::Maker, SwapPhase::BtcClaimed, Some(100), 144);
    assert_eq!(unspent_claimed.btc_claim_txid, None);
    assert_eq!(
        evaluate_record(&unspent_claimed, 250, &policy),
        WatchtowerDecision::TriggerTimeoutRefund {
            current_height: 250,
            refund_maturity_height: 244,
        }
    );
    // The same record before maturity still attempts the sweep.
    assert_eq!(
        evaluate_record(&unspent_claimed, 200, &policy),
        WatchtowerDecision::AttemptClaimSweep {
            phase: SwapPhase::BtcClaimed
        }
    );

    // Journaled claim txid: a real on-chain claim was observed, so
    // the swap keeps sweeping its XMR past maturity instead of
    // attempting a refund of an already-spent output.
    let mut real_claim =
        sample_record(b"claimed-real-spend", SwapRole::Maker, SwapPhase::BtcClaimed, Some(100), 144);
    real_claim.btc_claim_txid = Some("22".repeat(32));
    assert_eq!(
        evaluate_record(&real_claim, 250, &policy),
        WatchtowerDecision::AttemptClaimSweep {
            phase: SwapPhase::BtcClaimed
        }
    );

    // Both outcomes are legal forward edges from BtcClaimed in the
    // central transition table; the spend evidence picks between
    // them, never a downgrade.
    assert!(SwapPhase::BtcClaimed.can_transition_to(SwapPhase::XmrSwept));
    assert!(SwapPhase::BtcClaimed.can_transition_to(SwapPhase::BtcRefunded));
    assert!(!SwapPhase::BtcClaimed.can_transition_to(SwapPhase::BtcFunded));
}

#[test]
fn test_msc_high_01_xmr_funded_and_unindexed_btc_funded_trigger_claim_sweep() {
    let policy = WatchtowerPolicy::default();

    // XmrFunded before CSV maturity with btc_claim_txid == None MUST poll via AttemptClaimSweep
    // so an on-chain Taker BTC claim is detected immediately.
    let xmr_funded_maker =
        sample_record(b"xmr-funded-maker", SwapRole::Maker, SwapPhase::XmrFunded, Some(150), 144);
    assert_eq!(
        evaluate_record(&xmr_funded_maker, 200, &policy),
        WatchtowerDecision::AttemptClaimSweep {
            phase: SwapPhase::XmrFunded
        }
    );

    // Broadcast-but-unconfirmed refunds stay non-terminal so the watchtower
    // does not skip a 0-conf CSV refund that could still be evicted.
    let refund_broadcast = sample_record(
        b"swap-refund-broadcast",
        SwapRole::Maker,
        SwapPhase::BtcRefundBroadcast,
        Some(100),
        144,
    );
    assert_eq!(
        evaluate_record(&refund_broadcast, 250, &policy),
        WatchtowerDecision::TriggerTimeoutRefund {
            current_height: 250,
            refund_maturity_height: 244,
        }
    );

    // BtcFunded with missing btc_funding_height MUST trigger AttemptClaimSweep to backfill height.
    let unindexed_maker =
        sample_record(b"unindexed-maker", SwapRole::Maker, SwapPhase::BtcFunded, None, 144);
    assert_eq!(
        evaluate_record(&unindexed_maker, 200, &policy),
        WatchtowerDecision::AttemptClaimSweep {
            phase: SwapPhase::BtcFunded
        }
    );
}

#[test]
fn test_msc_high_01_maker_force_refund_falls_back_to_claim_sweep_and_msc_high_02_taker_csv_recovery()
{
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    use mastercoin_swap::btc_rpc::BitcoinRpcClient;
    use mastercoin_swap::daemon::derive_2of2_monero_lock_spend_pk;
    use mastercoin_swap::dleq::generate_adaptor_secret;
    use mastercoin_swap::live::resume_swap_from_journal;
    use mastercoin_swap::monero_leg::{
        combine_monero_spend_keys_from_shares_be, encode_monero_standard_address,
        monero_public_from_secret_le, MoneroWalletRpcClient,
    };
    use mastercoin_swap::secp340::{bip340_adaptor_presign, mul_g_ct, taproot_tweak_seckey, Scalar};
    use mastercoin_swap::swap_leg::SwapLeg;
    use mastercoin_swap::taproot_leg::{
        complete_refund_adaptor, presign_refund_adaptor, BitcoinTaprootLeg, TaprootLockDescriptor,
    };
    use mastercoin_swap::watchtower::LiveWatchtowerBackend;
    use mastercoin_wire::hex;
    use mastercoin_wire::tx::OutPoint;

    // 1. Build a real 2-of-2 Monero lock + dual-key CSV Taproot lock
    let (t_secret, t_secp, t_ed) = generate_adaptor_secret();
    let t_be = t_secret.to_secp_scalar().to_be_bytes();
    let (maker_secret, maker_share_secp, maker_share_ed) = generate_adaptor_secret();
    let maker_share_be = maker_secret.to_secp_scalar().to_be_bytes();
    let maker_share_le = maker_secret.to_u256().to_le_bytes();

    let lock_spend_pk = derive_2of2_monero_lock_spend_pk(&maker_share_ed, &t_ed).unwrap();
    let expected_combined_sk_le =
        combine_monero_spend_keys_from_shares_be(&t_be, &maker_share_be).unwrap();
    assert_eq!(monero_public_from_secret_le(&expected_combined_sk_le), lock_spend_pk);

    let view_secret = generate_adaptor_secret().0;
    let view_sk_le = view_secret.to_u256().to_le_bytes();
    let view_pk = monero_public_from_secret_le(&view_sk_le);
    let lock_addr =
        encode_monero_standard_address(MoneroNetwork::Stagenet, &lock_spend_pk, &view_pk);

    let internal_sk = Scalar::from_be_bytes_mod_n(&sha256(b"wave1a-internal-sk"));
    let maker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"wave1a-maker-refund-sk"));
    let taker_refund_sk = Scalar::from_be_bytes_mod_n(&sha256(b"wave1a-taker-refund-sk"));
    let internal_xonly = mul_g_ct(internal_sk).x_only_bytes();
    let maker_refund_xonly = mul_g_ct(maker_refund_sk).x_only_bytes();
    let taker_refund_xonly = mul_g_ct(taker_refund_sk).x_only_bytes();

    let desc = TaprootLockDescriptor::derive_dual_refund(
        TaprootNetwork::Signet,
        internal_xonly,
        maker_refund_xonly,
        taker_refund_xonly,
        144,
    )
    .unwrap();
    let (tweaked_sk, _) = taproot_tweak_seckey(internal_sk, Some(&desc.merkle_root)).unwrap();
    let adaptor_point = mul_g_ct(t_secret.to_secp_scalar());

    let funding_txid = "11".repeat(32);
    let funding_outpoint = OutPoint::from_display_hex(&funding_txid, 0).unwrap();
    let claim_dest_spk = [vec![0x51, 0x20], sha256(b"wave1a-claim-dest").to_vec()].concat();
    let refund_dest_spk = [vec![0x51, 0x20], sha256(b"wave1a-refund-dest").to_vec()].concat();

    let dummy_presig =
        bip340_adaptor_presign(tweaked_sk, adaptor_point, &[0u8; 32], &sha256(b"dummy")).unwrap();
    let mut leg = BitcoinTaprootLeg {
        descriptor: desc.clone(),
        funding_outpoint,
        funding_amount_sats: 100_000,
        funding_confirmations: 150,
        min_confs: 6,
        claim_dest_script_pubkey: claim_dest_spk.clone(),
        refund_dest_script_pubkey: refund_dest_spk.clone(),
        fee_sats: 500,
        adaptor_point,
        adaptor_presig: dummy_presig,
        maker_refund_sk: Some(maker_refund_sk),
        agg_internal_claim: false,
    };
    let claim_sighash = leg.claim_sighash().unwrap();
    let claim_presig = bip340_adaptor_presign(
        tweaked_sk,
        adaptor_point,
        &claim_sighash,
        &sha256(b"wave1a-claim-nonce"),
    )
    .unwrap();
    leg.adaptor_presig = claim_presig.clone();

    let refund_sighash = leg.refund_sighash().unwrap();
    let maker_share_point = mul_g_ct(maker_secret.to_secp_scalar());
    let refund_presig = presign_refund_adaptor(
        taker_refund_sk,
        maker_share_point,
        &refund_sighash,
        &sha256(b"wave1a-refund-nonce"),
    )
    .unwrap();

    // Real on-chain Taproot key-path claim tx (Taker claimed BTC)
    let claim_artifact = leg.claim_with_secret(&t_be).unwrap();
    let claim_tx_hex = claim_artifact.txid_or_hex;
    let claim_txid = "22".repeat(32);

    // Real on-chain dual-key CSV Tapscript refund tx (Maker refunded BTC, revealing maker_share)
    let taker_completed_refund_sig = complete_refund_adaptor(
        &refund_presig,
        maker_secret.to_secp_scalar(),
        maker_share_point,
    )
    .unwrap();
    let refund_artifact = leg
        .build_refund_dual(&taker_refund_xonly, &taker_completed_refund_sig)
        .unwrap();
    let refund_tx_hex = refund_artifact.txid_or_hex;
    let refund_txid = "33".repeat(32);

    // Helper to spawn a minimal mock Bitcoin RPC serving a single confirmed spending tx
    let spawn_mock_btc = |spend_txid: String, spend_hex: String, tip_height: u64| {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let block_hash = "aa".repeat(32);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        let body = if req.contains(r#""getblockcount""#) {
                            format!(r#"{{"result":{tip_height},"error":null,"id":"1"}}"#)
                        } else if req.contains(r#""gettxout""#) {
                            // UTXO is already spent!
                            r#"{"result":null,"error":null,"id":"1"}"#.to_string()
                        } else if req.contains(r#""getblockhash""#) {
                            format!(r#"{{"result":"{block_hash}","error":null,"id":"1"}}"#)
                        } else if req.contains(r#""getblock""#) {
                            format!(
                                r#"{{"result":{{"hash":"{block_hash}","height":{tip_height},"tx":["{spend_txid}"]}},"error":null,"id":"1"}}"#
                            )
                        } else if req.contains(r#""getrawtransaction""#) {
                            if req.contains("true") {
                                format!(
                                    r#"{{"result":{{"txid":"{spend_txid}","hex":"{spend_hex}","confirmations":6}},"error":null,"id":"1"}}"#
                                )
                            } else {
                                format!(r#"{{"result":"{spend_hex}","error":null,"id":"1"}}"#)
                            }
                        } else {
                            r#"{"result":null,"error":{"code":-32601,"message":"unexpected method"},"id":"1"}"#.to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (endpoint, stop, handle)
    };

    // Helper to spawn a minimal mock Monero RPC recording generated spend key & sweep destination
    let spawn_mock_xmr = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_bg = reqs.clone();
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        reqs_bg.lock().unwrap().push(req.clone());
                        let body = if req.contains(r#""generate_from_keys""#) {
                            r#"{"id":"0","jsonrpc":"2.0","result":{"address":"","info":"ok"}}"#
                        } else if req.contains(r#""refresh""#) {
                            r#"{"id":"0","jsonrpc":"2.0","result":{"blocks_fetched":1,"received_money":true}}"#
                        } else if req.contains(r#""get_balance""#) {
                            r#"{"id":"0","jsonrpc":"2.0","result":{"balance":500000000000,"unlocked_balance":500000000000}}"#
                        } else if req.contains(r#""sweep_all""#) {
                            r#"{"id":"0","jsonrpc":"2.0","result":{"tx_hash_list":["eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"]}}"#
                        } else {
                            r#"{"id":"0","jsonrpc":"2.0","result":{}}"#
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (endpoint, reqs, stop, handle)
    };

    // --- PART A (MSC-HIGH-01): Maker offline past CSV maturity while Taker already claimed BTC ---
    let (btc_claim_ep, btc_claim_stop, btc_claim_h) =
        spawn_mock_btc(claim_txid.clone(), claim_tx_hex, 260);
    let (xmr_ep_a, xmr_reqs_a, xmr_stop_a, xmr_h_a) = spawn_mock_xmr();

    let dir_a = std::env::temp_dir().join(format!("mc_wave1a_maker_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_a);
    let journal_a = SwapJournal::open(&dir_a).unwrap();
    let maker_swap_id = sha256(b"wave1a-maker-post-maturity-claimed");
    let maker_rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Maker,
        swap_id: maker_swap_id,
        phase: SwapPhase::XmrFunded,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        btc_min_confs: 6,
        xmr_min_confs: 10,
        btc_internal_xonly: internal_xonly,
        btc_refund_xonly: maker_refund_xonly,
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        xmr_lock_spend_pk: lock_spend_pk,
        xmr_lock_view_pk: view_pk,
        xmr_lock_address: lock_addr.clone(),
        t_secp,
        t_ed,
        claim_sighash,
        presig: Some(claim_presig),
        btc_funding_txid: Some(funding_txid.clone()),
        btc_funding_raw_hex: None,
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(100), // maturity = 244, tip = 260 (post-maturity!)
        btc_fee_sats: 500,
        btc_claim_dest_spk: Some(claim_dest_spk.clone()),
        btc_refund_dest_spk: Some(refund_dest_spk.clone()),
        btc_claim_txid: None, // Watchtower doesn't know claim txid yet!
        btc_refund_txid: None,
        xmr_lock_txid: Some("44".repeat(32)),
        xmr_restore_height: Some(1000),
        xmr_claim_dest_address: Some("5MakerClaimDestAddress".into()),
        xmr_sweep_txid: None,
        taker_refund_xonly: Some(taker_refund_xonly),
        refund_presig: Some(refund_presig.clone()),
        maker_share_secp: Some(maker_share_secp),
        maker_xmr_spend_pk: Some(maker_share_ed),
        agg_internal_claim: false,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            xmr_spend_share_le: Some(maker_share_le),
            xmr_view_sk_le: Some(view_sk_le),
            btc_refund_sk_be: Some(maker_refund_sk.to_be_bytes()),
            ..Default::default()
        },
        participant_token_hash: None,
    };
    journal_a.save(&maker_rec).unwrap();

    // Even under `force_refund = true` (what Watchtower calls post-maturity), Maker detects the
    // funding UTXO is already spent, extracts `t` from Taker's claim witness, and sweeps XMR!
    let maker_resumed = resume_swap_from_journal(
        &journal_a,
        &maker_swap_id,
        &BitcoinRpcClient::new(&btc_claim_ep),
        Some(&MoneroWalletRpcClient::new(&xmr_ep_a)),
        true,
        Duration::from_millis(5),
        Duration::from_secs(2),
    )
    .expect("maker post-maturity fallback to claim sweep must succeed");
    assert_eq!(maker_resumed.phase, SwapPhase::XmrSwept);
    assert_eq!(maker_resumed.btc_claim_txid.as_deref(), Some(claim_txid.as_str()));
    assert!(maker_resumed.xmr_sweep_txid.is_some());
    assert!(maker_resumed.secrets.is_empty());
    let xmr_log_a = xmr_reqs_a.lock().unwrap().join("\n");
    assert!(xmr_log_a.contains(&hex::encode(&expected_combined_sk_le)));
    assert!(xmr_log_a.contains("5MakerClaimDestAddress"));

    btc_claim_stop.store(true, Ordering::Relaxed);
    xmr_stop_a.store(true, Ordering::Relaxed);
    let _ = btc_claim_h.join();
    let _ = xmr_h_a.join();
    let _ = std::fs::remove_dir_all(&dir_a);

    // --- PART C: BtcClaimed Maker past CSV maturity, no claim txid
    // journaled yet, but the funding output was really spent by the
    // Taker's claim. The watchtower decision guards the output with
    // the timeout refund; real recovery checks the outpoint first,
    // recognizes the claim, journals its txid, and sweeps the XMR
    // through the persisted-secret fast path instead of refunding.
    let claim_tx_hex_c = leg.claim_with_secret(&t_be).unwrap().txid_or_hex;
    let (btc_ep_c, btc_stop_c, btc_h_c) = spawn_mock_btc(claim_txid.clone(), claim_tx_hex_c, 260);
    let (xmr_ep_c, xmr_reqs_c, xmr_stop_c, xmr_h_c) = spawn_mock_xmr();

    let dir_c = std::env::temp_dir().join(format!("mc_wave1a_claimed_claim_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_c);
    let journal_c = SwapJournal::open(&dir_c).unwrap();
    let claimed_swap_id = sha256(b"wave1a-btcclaimed-post-maturity-real-claim");
    let claimed_rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Maker,
        swap_id: claimed_swap_id,
        phase: SwapPhase::BtcClaimed,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        btc_min_confs: 6,
        xmr_min_confs: 10,
        btc_internal_xonly: internal_xonly,
        btc_refund_xonly: maker_refund_xonly,
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        xmr_lock_spend_pk: lock_spend_pk,
        xmr_lock_view_pk: view_pk,
        xmr_lock_address: lock_addr.clone(),
        t_secp,
        t_ed,
        claim_sighash,
        presig: Some(leg.adaptor_presig.clone()),
        btc_funding_txid: Some(funding_txid.clone()),
        btc_funding_raw_hex: None,
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(100), // maturity = 244, tip = 260 (post-maturity!)
        btc_fee_sats: 500,
        btc_claim_dest_spk: Some(claim_dest_spk.clone()),
        btc_refund_dest_spk: Some(refund_dest_spk.clone()),
        btc_claim_txid: None, // not journaled yet; recovery must discover it
        btc_refund_txid: None,
        xmr_lock_txid: Some("44".repeat(32)),
        xmr_restore_height: Some(1000),
        xmr_claim_dest_address: Some("5MakerClaimDestAddress".into()),
        xmr_sweep_txid: None,
        taker_refund_xonly: Some(taker_refund_xonly),
        refund_presig: Some(refund_presig.clone()),
        maker_share_secp: Some(maker_share_secp),
        maker_xmr_spend_pk: Some(maker_share_ed),
        agg_internal_claim: false,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: None,
        omni_property: None,
        shielded_swap: None,
        participant_token_hash: None,
        secrets: SwapJournalSecrets {
            // Extracted `t` was durably journaled with BtcClaimed
            // before the sweep (the persisted-secret fast path).
            adaptor_secret_be: Some(t_be),
            xmr_spend_share_le: Some(maker_share_le),
            xmr_view_sk_le: Some(view_sk_le),
            btc_refund_sk_be: Some(maker_refund_sk.to_be_bytes()),
            ..Default::default()
        },
    };
    journal_c.save(&claimed_rec).unwrap();
    assert_eq!(
        evaluate_record(&claimed_rec, 260, &WatchtowerPolicy::default()),
        WatchtowerDecision::TriggerTimeoutRefund {
            current_height: 260,
            refund_maturity_height: 244,
        },
        "no journaled claim txid past maturity must guard the funded output"
    );

    let tower_c = SwapWatchtower::new(
        SwapJournal::open(&dir_c).unwrap(),
        LiveWatchtowerBackend {
            btc_rpc: BitcoinRpcClient::new(&btc_ep_c),
            xmr_rpc: Some(MoneroWalletRpcClient::new(&xmr_ep_c)),
        },
        WatchtowerPolicy::default(),
    );
    let rep_c = tower_c.sweep_once().expect("btcclaimed real-claim sweep");
    assert_eq!(rep_c.errors, 0, "events: {:?}", rep_c.events);
    assert_eq!(rep_c.refunds_triggered, 1); // guard decision...
    assert_eq!(
        rep_c.events[0].resulting_phase,
        Some(SwapPhase::XmrSwept),
        "...but recovery recognized the on-chain claim and swept"
    );
    let claimed_after = journal_c.load(&claimed_swap_id).unwrap();
    assert_eq!(claimed_after.phase, SwapPhase::XmrSwept);
    assert_eq!(claimed_after.btc_claim_txid.as_deref(), Some(claim_txid.as_str()));
    assert!(claimed_after.xmr_sweep_txid.is_some());
    assert!(claimed_after.secrets.is_empty(), "secrets scrubbed only after the confirmed claim");
    let xmr_log_c = xmr_reqs_c.lock().unwrap().join("\n");
    assert!(xmr_log_c.contains(&hex::encode(&expected_combined_sk_le)));
    assert!(xmr_log_c.contains("5MakerClaimDestAddress"));

    btc_stop_c.store(true, Ordering::Relaxed);
    xmr_stop_c.store(true, Ordering::Relaxed);
    let _ = btc_h_c.join();
    let _ = xmr_h_c.join();
    let _ = std::fs::remove_dir_all(&dir_c);

    // --- PART D: BtcClaimed Maker past CSV maturity with NO
    // confirmed spend (funding UTXO still unspent). The watchtower
    // guards it, real recovery broadcasts the dual-key CSV refund,
    // and only its confirmation at the floor settles BtcRefunded
    // and scrubs the recovery secrets.
    let refund_broadcast_txid = "66".repeat(32);
    let (btc_ep_d, btc_reqs_d, btc_stop_d, btc_h_d) = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let reqs = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_bg = reqs.clone();
        let spk_hex = hex::encode(&desc.script_pubkey);
        let refund_txid_bg = refund_broadcast_txid.clone();
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let mut buf = [0u8; 16384];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]).to_string();
                        reqs_bg.lock().unwrap().push(req.clone());
                        let body = if req.contains(r#""getblockcount""#) {
                            r#"{"result":260,"error":null,"id":"1"}"#.to_string()
                        } else if req.contains(r#""gettxout""#) {
                            // Funding UTXO still unspent, well past CSV maturity.
                            format!(
                                r#"{{"result":{{"confirmations":160,"value":0.00100000,"scriptPubKey":{{"hex":"{spk_hex}"}}}},"error":null,"id":"1"}}"#
                            )
                        } else if req.contains(r#""sendrawtransaction""#) {
                            format!(r#"{{"result":"{refund_txid_bg}","error":null,"id":"1"}}"#)
                        } else if req.contains(r#""getrawtransaction""#)
                            && req.contains(&refund_txid_bg)
                        {
                            format!(
                                r#"{{"result":{{"txid":"{refund_txid_bg}","hex":"00","confirmations":6}},"error":null,"id":"1"}}"#
                            )
                        } else {
                            r#"{"result":null,"error":{"code":-32601,"message":"unexpected method"},"id":"1"}"#.to_string()
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        (endpoint, reqs, stop, handle)
    };

    let dir_d = std::env::temp_dir().join(format!("mc_wave1a_claimed_refund_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_d);
    let journal_d = SwapJournal::open(&dir_d).unwrap();
    let unspent_swap_id = sha256(b"wave1a-btcclaimed-post-maturity-no-spend");
    let unspent_rec = SwapJournalRecord {
        swap_id: unspent_swap_id,
        btc_claim_txid: None,
        xmr_claim_dest_address: None,
        secrets: SwapJournalSecrets {
            xmr_spend_share_le: Some(maker_share_le),
            xmr_view_sk_le: Some(view_sk_le),
            btc_refund_sk_be: Some(maker_refund_sk.to_be_bytes()),
            ..Default::default()
        },
        ..claimed_rec.clone()
    };
    journal_d.save(&unspent_rec).unwrap();
    assert_eq!(
        evaluate_record(&unspent_rec, 260, &WatchtowerPolicy::default()),
        WatchtowerDecision::TriggerTimeoutRefund {
            current_height: 260,
            refund_maturity_height: 244,
        }
    );

    let tower_d = SwapWatchtower::new(
        SwapJournal::open(&dir_d).unwrap(),
        LiveWatchtowerBackend {
            btc_rpc: BitcoinRpcClient::new(&btc_ep_d),
            xmr_rpc: None,
        },
        WatchtowerPolicy::default(),
    );
    let rep_d = tower_d.sweep_once().expect("btcclaimed no-spend sweep");
    assert_eq!(rep_d.errors, 0, "events: {:?}", rep_d.events);
    assert_eq!(rep_d.refunds_triggered, 1);
    assert_eq!(rep_d.claims_attempted, 0);
    let unspent_after = journal_d.load(&unspent_swap_id).unwrap();
    assert_eq!(unspent_after.phase, SwapPhase::BtcRefunded);
    assert_eq!(
        unspent_after.btc_refund_txid.as_deref(),
        Some(refund_broadcast_txid.as_str())
    );
    assert!(unspent_after.secrets.is_empty(), "secrets scrubbed only after the confirmed refund");
    let btc_log_d = btc_reqs_d.lock().unwrap().join("\n");
    assert!(btc_log_d.contains("sendrawtransaction"), "real CSV refund must be broadcast");

    btc_stop_d.store(true, Ordering::Relaxed);
    let _ = btc_h_d.join();
    let _ = std::fs::remove_dir_all(&dir_d);

    // --- PART B (MSC-HIGH-02): Taker recovers XMR via Watchtower after Maker's CSV refund ---
    let (btc_ref_ep, btc_ref_stop, btc_ref_h) =
        spawn_mock_btc(refund_txid.clone(), refund_tx_hex, 260);
    let (xmr_ep_b, xmr_reqs_b, xmr_stop_b, xmr_h_b) = spawn_mock_xmr();

    let dir_b = std::env::temp_dir().join(format!("mc_wave1a_taker_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir_b);
    let journal_b = SwapJournal::open(&dir_b).unwrap();
    let taker_swap_id = sha256(b"wave1a-taker-csv-refund-recovery");
    let taker_rec = SwapJournalRecord {
        version: JOURNAL_SCHEMA_VERSION,
        role: SwapRole::Taker,
        swap_id: taker_swap_id,
        phase: SwapPhase::XmrFunded,
        btc_network: TaprootNetwork::Signet,
        xmr_network: MoneroNetwork::Stagenet,
        btc_amount_sats: 100_000,
        xmr_amount_piconero: 500_000_000_000,
        csv_refund_blocks: 144,
        btc_min_confs: 6,
        xmr_min_confs: 10,
        btc_internal_xonly: internal_xonly,
        btc_refund_xonly: maker_refund_xonly,
        btc_p2tr_address: desc.address.clone(),
        btc_output_xonly: desc.output_xonly,
        xmr_lock_spend_pk: lock_spend_pk,
        xmr_lock_view_pk: view_pk,
        xmr_lock_address: lock_addr,
        t_secp,
        t_ed,
        claim_sighash,
        presig: None,
        btc_funding_txid: Some(funding_txid),
        btc_funding_raw_hex: None,
        btc_funding_vout: Some(0),
        btc_funding_sats: Some(100_000),
        btc_funding_height: Some(100),
        btc_fee_sats: 500,
        btc_claim_dest_spk: Some(claim_dest_spk),
        btc_refund_dest_spk: Some(refund_dest_spk),
        btc_claim_txid: None,
        btc_refund_txid: None,
        xmr_lock_txid: Some("55".repeat(32)),
        xmr_restore_height: Some(1000),
        xmr_claim_dest_address: None,
        xmr_sweep_txid: None,
        taker_refund_xonly: Some(taker_refund_xonly),
        refund_presig: Some(refund_presig),
        maker_share_secp: Some(maker_share_secp),
        maker_xmr_spend_pk: Some(maker_share_ed),
        agg_internal_claim: false,
        xmr_refund_sweep_txid: None,
        xmr_refund_dest_address: Some("5TakerRefundDestAddress".into()),
        omni_property: None,
        shielded_swap: None,
        secrets: SwapJournalSecrets {
            adaptor_secret_be: Some(t_be),
            xmr_view_sk_le: Some(view_sk_le),
            ..Default::default()
        },
        participant_token_hash: None,
    };
    journal_b.save(&taker_rec).unwrap();

    let tower = SwapWatchtower::new(
        SwapJournal::open(&dir_b).unwrap(),
        LiveWatchtowerBackend {
            btc_rpc: BitcoinRpcClient::new(&btc_ref_ep),
            xmr_rpc: Some(MoneroWalletRpcClient::new(&xmr_ep_b)),
        },
        WatchtowerPolicy::default(),
    );
    let rep = tower.sweep_once().expect("taker watchtower sweep");
    assert_eq!(rep.errors, 0, "events: {:?}", rep.events);
    assert_eq!(rep.claims_attempted, 1);

    let taker_after = journal_b.load(&taker_swap_id).unwrap();
    assert_eq!(taker_after.phase, SwapPhase::XmrRefunded);
    assert_eq!(taker_after.btc_refund_txid.as_deref(), Some(refund_txid.as_str()));
    assert!(taker_after.xmr_refund_sweep_txid.is_some());
    assert!(taker_after.secrets.is_empty());

    let xmr_log_b = xmr_reqs_b.lock().unwrap().join("\n");
    assert!(xmr_log_b.contains(&hex::encode(&expected_combined_sk_le)));
    assert!(xmr_log_b.contains("5TakerRefundDestAddress"));

    btc_ref_stop.store(true, Ordering::Relaxed);
    xmr_stop_b.store(true, Ordering::Relaxed);
    let _ = btc_ref_h.join();
    let _ = xmr_h_b.join();
    let _ = std::fs::remove_dir_all(&dir_b);
}

