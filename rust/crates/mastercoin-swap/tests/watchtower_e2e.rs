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
        rec.phase = if force_refund {
            SwapPhase::BtcRefunded
        } else {
            SwapPhase::XmrSwept
        };
        rec.secrets.zeroize_all();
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
    // 2. Claimed BTC swap awaiting automatic XMR sweep
    let claim_ready = sample_record(b"swap-claim", SwapRole::Maker, SwapPhase::BtcClaimed, Some(100), 144);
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
