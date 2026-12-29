//! Comprehensive E2E & adversarial test suite for `mastercoin-bitvm-watcher`:
//! covers BITVM-WATCHER-DESIGN.md §§1–8 and BITVM-BRIDGE.md §§3–4 (both BitVM2
//! 1-of-N watcher/challenger and Federation m-of-n `mBTC` backing).

use mastercoin_bitvm_watcher::{
    destination_script, evaluate_step_budget, honest_assert_bundle, BridgeInstanceId, BudgetAlert,
    BundleHash, BundleProvenance, BundleStore, CapitalLedger, ClaimFormatAdapter, ClaimId,
    ClaimLedger, ClaimPublicInputs, ClaimState, ClaimVerdict, ClementineBitVm2Adapter,
    ClementineClaimPayload, DataEscalationStage, DeadlineScheduler, FederationMbtcController,
    FeeRelayPolicy, KeyDomainConfig, MbtcBackingMode, MbtcPropertyProfile, MinerRelayPath,
    NonStandardRelay, OperatorId, PegOutRecord, PipelineStep, WatcherEngine, WatcherError,
    BUMP_INTERVAL_BLOCKS, CLEMENTINE_CHALLENGE_WINDOW_SECS, CLEMENTINE_DEFAULT_TRANCHE_SATS,
    CLEMENTINE_FIXED_CHUNK_COUNT, DEAD_MAN_SILENCE_SECS, DEFAULT_DISPUTE_BUDGET_SATS,
    GRACEFUL_EXIT_MIN_WINDOWS, MAX_BUNDLE_BYTES, RETENTION_VERIFIED_EXTRA_SECS,
    TOTAL_WORST_CASE_BUDGET_SECS,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::{Address, AddressKind};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::Network;

const DEST: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

struct MockRelay {
    fail_names: Vec<&'static str>,
    submitted_to: Vec<String>,
}

impl NonStandardRelay for MockRelay {
    fn submit(&mut self, path: &MinerRelayPath, raw_tx: &[u8]) -> Result<[u8; 32], String> {
        self.submitted_to.push(path.name.clone());
        if self.fail_names.iter().any(|&n| n == path.name) {
            Err(format!("{} rejected non-standard tx", path.name))
        } else {
            Ok(sha256(raw_tx))
        }
    }
}

fn default_policy() -> FeeRelayPolicy {
    FeeRelayPolicy {
        initial_fee_sats: 5_000_000,
        bump_step_sats: 3_000_000,
        per_dispute_fee_ceiling_sats: DEFAULT_DISPUTE_BUDGET_SATS,
        bump_interval_blocks: BUMP_INTERVAL_BLOCKS,
        relay_paths: vec![
            MinerRelayPath {
                name: "antpool".into(),
                endpoint: "https://antpool.example/submit".into(),
            },
            MinerRelayPath {
                name: "f2pool".into(),
                endpoint: "https://f2pool.example/submit".into(),
            },
            MinerRelayPath {
                name: "spiderpool".into(),
                endpoint: "https://spiderpool.example/submit".into(),
            },
        ],
    }
}

fn distinct_keys() -> (SecretKey, SecretKey, SecretKey, KeyDomainConfig) {
    let dispute_sk = SecretKey::from_bytes([0x11; 32], Network::Regtest).unwrap();
    let attest_sk = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
    let issuer_sk = SecretKey::from_bytes([0x33; 32], Network::Regtest).unwrap();
    let cfg = KeyDomainConfig {
        network: Network::Regtest,
        dispute_pubkey: dispute_sk.xonly_pubkey(),
        attestation_pubkey: attest_sk.xonly_pubkey(),
        issuer_of_record_pubkey: issuer_sk.xonly_pubkey(),
    };
    (dispute_sk, attest_sk, issuer_sk, cfg)
}

fn public_inputs(instance_id: BridgeInstanceId, burn_txid: [u8; 32]) -> ClaimPublicInputs {
    ClaimPublicInputs {
        network: Network::Regtest,
        property_id: 100,
        instance_id,
        burn_txid,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        dest_script: destination_script(DEST, Network::Regtest).unwrap(),
    }
}

fn sample_clean_bundle(
    instance_id: BridgeInstanceId,
    burn_txid: [u8; 32],
) -> mastercoin_bitvm_watcher::ClementineAssertBundle {
    honest_assert_bundle(
        &public_inputs(instance_id, burn_txid),
        CLEMENTINE_FIXED_CHUNK_COUNT,
    )
    .unwrap()
}

fn sample_claim(
    instance_id: BridgeInstanceId,
    operator: OperatorId,
    burn_txid: [u8; 32],
    assert_root: [u8; 32],
) -> ClementineClaimPayload {
    ClementineClaimPayload {
        network: Network::Regtest,
        instance_id,
        operator,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        asserted_burn_txid: burn_txid,
        asserted_btc_destination: DEST.into(),
        assert_root,
    }
}

fn vault_p2wsh(network: Network, script_hash: [u8; 32]) -> String {
    Address {
        network,
        kind: AddressKind::P2wsh(script_hash),
    }
    .encode()
}

#[test]
fn honest_and_fraudulent_bitvm2_claims_full_lifecycle_with_signed_status_and_anchor() {
    let (_, attest_sk, _, keys) = distinct_keys();
    let adapter = ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100);
    let mut engine = WatcherEngine::new(
        adapter,
        keys,
        default_policy(),
        CapitalLedger::bitvm2_default(50_000_000),
        true,
        10_000,
    )
    .expect("engine init");

    let instance_id = BridgeInstanceId([0xA1; 32]);
    let operator = OperatorId([0xB2; 32]);
    let burn_txid = [0xC3; 32];
    let fraud_burn = [0xC4; 32];
    engine
        .record_l1_peg_out(PegOutRecord {
            burn_txid,
            instance_id,
            property_id: 100,
            amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            btc_destination: DEST.into(),
            l1_height: 880_000,
            confirmations: 6,
        })
        .unwrap();
    engine
        .record_l1_peg_out(PegOutRecord {
            burn_txid: fraud_burn,
            instance_id,
            property_id: 100,
            amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            btc_destination: DEST.into(),
            l1_height: 880_001,
            confirmations: 6,
        })
        .unwrap();

    let clean_bundle = sample_clean_bundle(instance_id, burn_txid);
    let clean_claim = sample_claim(
        instance_id,
        operator,
        burn_txid,
        clean_bundle.compute_assert_root(),
    );
    let clean_id = ClaimId([0x01; 32]);
    engine
        .observe_claim(
            clean_id,
            &clean_claim.encode().unwrap(),
            880_010,
            1_700_000_000,
        )
        .unwrap();
    engine
        .pin_claim_bundle(
            clean_id,
            clean_bundle.encode().unwrap(),
            None,
            BundleProvenance::IndependentSource,
            1_700_000_300,
            true,
        )
        .unwrap();
    let (verdict, alert) = engine
        .verify_and_prepare_disproof(clean_id, 1_700_000_900)
        .unwrap();
    assert!(matches!(verdict, ClaimVerdict::Clean { .. }));
    assert_eq!(alert, BudgetAlert::WithinBudget);
    assert!(matches!(
        engine.claim(clean_id).unwrap().state,
        ClaimState::VerifiedClean { .. }
    ));

    let mut bad_bundle = sample_clean_bundle(instance_id, fraud_burn);
    bad_bundle.chunks[1].output_state = [0xEE; 32];
    let bad_claim = sample_claim(
        instance_id,
        operator,
        fraud_burn,
        bad_bundle.compute_assert_root(),
    );
    let bad_id = ClaimId([0x02; 32]);
    engine
        .observe_claim(bad_id, &bad_claim.encode().unwrap(), 880_020, 1_700_010_000)
        .unwrap();
    let (bad_bh, _) = engine
        .pin_claim_bundle(
            bad_id,
            bad_bundle.encode().unwrap(),
            None,
            BundleProvenance::ClaimantOnly,
            1_700_010_500,
            false,
        )
        .unwrap();
    let (bad_verdict, _) = engine
        .verify_and_prepare_disproof(bad_id, 1_700_011_000)
        .unwrap();
    assert!(matches!(
        bad_verdict,
        ClaimVerdict::Fraudulent {
            first_false_chunk: 1,
            ..
        }
    ));

    assert!(matches!(
        engine
            .bundles()
            .clone()
            .delete_if_expired(bad_bh, u64::MAX - 1),
        Err(WatcherError::RetentionLockActive { .. })
    ));

    let mut relay = MockRelay {
        fail_names: vec!["antpool", "f2pool"],
        submitted_to: Vec::new(),
    };
    assert!(matches!(
        engine.broadcast_disproof(bad_id, false, 0, &mut relay, 1_700_012_000),
        Err(WatcherError::HumanConfirmationRequired(_))
    ));

    let report = engine
        .broadcast_disproof(bad_id, true, 12, &mut relay, 1_700_012_000)
        .expect("3rd independent relay path succeeds");
    assert_eq!(relay.submitted_to.len(), 3);
    assert_eq!(report.accepted_paths, vec!["spiderpool".to_string()]);
    assert_eq!(report.failed_paths.len(), 2);

    engine
        .resolve_dispute(bad_id, true, 14_900_000, 100_000_000, 1_700_030_000)
        .unwrap();
    let cap = engine.capital().snapshot();
    assert_eq!(
        cap.float_balance_sats,
        100_000_000 - 14_900_000 + 100_000_000
    );
    assert_eq!(cap.total_verification_fees_sats, 20_000);

    let status = engine
        .sign_epoch_status(&attest_sk, 1_700_031_000)
        .expect("sign status");
    status.verify().expect("BIP-340 verify");
    let json = status
        .payload
        .to_json(&status.attestation_pubkey, &status.signature);
    assert!(json.contains("3-of-5 security council"));
    assert!(!status.is_dead_man_triggered(1_700_031_000 + DEAD_MAN_SILENCE_SECS));
    assert!(status.is_dead_man_triggered(1_700_031_000 + DEAD_MAN_SILENCE_SECS + 1));

    let mut tampered = status.clone();
    tampered.payload.disputes_won_count = 999;
    assert!(tampered.verify().is_err());

    let mut tampered_alert = status.clone();
    tampered_alert.payload.capital.low_float_alert_active =
        !tampered_alert.payload.capital.low_float_alert_active;
    assert!(tampered_alert.verify().is_err());

    let anchor = engine.ledger().encode_l1_anchor(880_020);
    let (net, h, seq, head) = ClaimLedger::decode_l1_anchor(&anchor).unwrap();
    assert_eq!(net, Network::Regtest);
    assert_eq!(h, 880_020);
    assert_eq!(seq, engine.ledger().len() as u64);
    assert_eq!(head, engine.ledger().head_hash());
}

#[test]
fn withheld_data_never_treated_as_verified_and_emits_public_flag() {
    let (_, attest_sk, _, keys) = distinct_keys();
    let adapter = ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100);
    let mut engine = WatcherEngine::new(
        adapter,
        keys,
        default_policy(),
        CapitalLedger::bitvm2_default(50_000_000),
        false,
        10_000,
    )
    .unwrap();

    let instance_id = BridgeInstanceId([0x55; 32]);
    let claim = sample_claim(instance_id, OperatorId([0x66; 32]), [0x77; 32], [0x88; 32]);
    let cid = ClaimId([0xDD; 32]);
    engine
        .observe_claim(cid, &claim.encode().unwrap(), 900_000, 1_700_000_000)
        .unwrap();

    let (verdict, alert) = engine
        .verify_and_prepare_disproof(cid, 1_700_014_400)
        .unwrap();
    assert!(matches!(verdict, ClaimVerdict::Unverifiable { .. }));
    assert_eq!(alert, BudgetAlert::FullBudgetExceeded);
    assert!(matches!(
        engine.claim(cid).unwrap().state,
        ClaimState::DataUnavailable { .. }
    ));

    engine
        .escalate_missing_data(
            cid,
            DataEscalationStage::MaintainerBridgeStalenessAlert,
            "operator withheld Groth16 assert chunks",
            1_700_015_000,
        )
        .unwrap();

    let status = engine.sign_epoch_status(&attest_sk, 1_700_015_100).unwrap();
    assert_eq!(status.payload.data_unavailable_flags.len(), 1);
    assert_eq!(
        status.payload.data_unavailable_flags[0].stage,
        DataEscalationStage::MaintainerBridgeStalenessAlert
    );
}

#[test]
fn deadline_scheduler_prioritizes_earliest_window_close_and_enforces_21h_36h_budgets() {
    assert_eq!(TOTAL_WORST_CASE_BUDGET_SECS, 21 * 3600);
    assert_eq!(
        DeadlineScheduler::safety_margin_secs(CLEMENTINE_CHALLENGE_WINDOW_SECS),
        15 * 3600
    );
    assert_eq!(
        evaluate_step_budget(PipelineStep::Detection, 1800),
        BudgetAlert::WithinBudget
    );
    assert_eq!(
        evaluate_step_budget(PipelineStep::Detection, 1801),
        BudgetAlert::HalfBudgetWarning
    );
    assert_eq!(
        evaluate_step_budget(PipelineStep::Detection, 3600),
        BudgetAlert::FullBudgetExceeded
    );

    let mut sched = DeadlineScheduler::new();
    let later = ClaimId([0x01; 32]);
    let earlier = ClaimId([0x02; 32]);
    sched.track_claim(later, 1_000_000, 14 * 86_400).unwrap();
    sched
        .track_claim(earlier, 1_000_500, CLEMENTINE_CHALLENGE_WINDOW_SECS)
        .unwrap();
    let order: Vec<ClaimId> = sched
        .prioritized_claims()
        .into_iter()
        .map(|e| e.claim_id)
        .collect();
    assert_eq!(order, vec![earlier, later]);

    assert!(sched
        .track_claim(ClaimId([0x03; 32]), 1_000_000, 20 * 3600)
        .is_err());
}

#[test]
fn key_separation_float_alert_all_relay_failure_and_graceful_exit_rules() {
    let (dispute_sk, attest_sk, _, mut bad_keys) = distinct_keys();
    bad_keys.issuer_of_record_pubkey = bad_keys.attestation_pubkey;
    assert!(matches!(
        bad_keys.validate(),
        Err(WatcherError::KeySeparationViolation(_))
    ));
    let _ = dispute_sk;

    let mut bad_policy = default_policy();
    bad_policy.relay_paths.pop();
    assert!(matches!(
        bad_policy.validate(),
        Err(WatcherError::InsufficientRelayPaths {
            have: 2,
            required: 3
        })
    ));

    let pol = default_policy();
    assert_eq!(pol.fee_for_unconfirmed_blocks(0), (5_000_000, 0));
    assert_eq!(pol.fee_for_unconfirmed_blocks(6), (8_000_000, 1));
    assert_eq!(
        pol.fee_for_unconfirmed_blocks(600),
        (DEFAULT_DISPUTE_BUDGET_SATS, 100)
    );

    let mut cap = CapitalLedger::bitvm2_default(50_000_000);
    for i in 0..4u8 {
        cap.reserve_for_dispute(ClaimId([i; 32])).unwrap();
    }
    assert!(cap.is_low_float_alert());
    cap.reserve_for_dispute(ClaimId([4; 32])).unwrap();
    assert!(matches!(
        cap.reserve_for_dispute(ClaimId([5; 32])),
        Err(WatcherError::InsufficientFloat { .. })
    ));

    let (_, _, _, good_keys) = distinct_keys();
    let adapter = ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100);
    let mut engine = WatcherEngine::new(
        adapter,
        good_keys,
        default_policy(),
        CapitalLedger::bitvm2_default(50_000_000),
        false,
        0,
    )
    .unwrap();
    let instance_id = BridgeInstanceId([0x21; 32]);
    let burn = [0x23; 32];
    engine
        .record_l1_peg_out(PegOutRecord {
            burn_txid: burn,
            instance_id,
            property_id: 100,
            amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            btc_destination: DEST.into(),
            l1_height: 900_000,
            confirmations: 6,
        })
        .unwrap();
    let mut bad_bundle = sample_clean_bundle(instance_id, burn);
    bad_bundle.chunks[0].output_state = [0xFA; 32];
    let bad_claim = sample_claim(
        instance_id,
        OperatorId([0x22; 32]),
        burn,
        bad_bundle.compute_assert_root(),
    );
    let cid = ClaimId([0x24; 32]);
    engine
        .observe_claim(cid, &bad_claim.encode().unwrap(), 900_000, 1_700_000_000)
        .unwrap();
    engine
        .pin_claim_bundle(
            cid,
            bad_bundle.encode().unwrap(),
            None,
            BundleProvenance::IndependentSource,
            1_700_000_100,
            true,
        )
        .unwrap();
    engine
        .verify_and_prepare_disproof(cid, 1_700_000_200)
        .unwrap();

    let mut all_fail = MockRelay {
        fail_names: vec!["antpool", "f2pool", "spiderpool"],
        submitted_to: Vec::new(),
    };
    assert!(matches!(
        engine.broadcast_disproof(cid, true, 0, &mut all_fail, 1_700_000_300),
        Err(WatcherError::AllRelayPathsFailed(_))
    ));

    engine.announce_graceful_exit(1_700_000_400).unwrap();
    // Claim window still open: bond stays locked even after the notice clock.
    assert!(matches!(
        engine.complete_graceful_exit(1_700_000_400 + 3600),
        Err(WatcherError::GracefulExitViolation(_))
    ));

    let mut ok_relay = MockRelay {
        fail_names: vec![],
        submitted_to: Vec::new(),
    };
    engine
        .broadcast_disproof(cid, true, 0, &mut ok_relay, 1_700_000_500)
        .unwrap();
    engine
        .resolve_dispute(cid, true, 10_000_000, 10_000_000, 1_700_005_000)
        .unwrap();
    assert!(matches!(
        engine.complete_graceful_exit(1_700_005_100),
        Err(WatcherError::GracefulExitViolation(_))
    ));
    let released = engine
        .complete_graceful_exit(
            1_700_000_400 + GRACEFUL_EXIT_MIN_WINDOWS * CLEMENTINE_CHALLENGE_WINDOW_SECS,
        )
        .unwrap();
    assert_eq!(released, 50_000_000);
    let final_status = engine
        .sign_epoch_status(
            &attest_sk,
            1_700_000_400 + GRACEFUL_EXIT_MIN_WINDOWS * CLEMENTINE_CHALLENGE_WINDOW_SECS + 1,
        )
        .unwrap();
    assert!(final_status.payload.is_final_status);
    assert_eq!(final_status.payload.capital.watcher_bond_sats, 0);
}

#[test]
fn bundle_store_bounds_retention_and_peer_sharing() {
    let mut store = BundleStore::new();
    let oversized = vec![0u8; MAX_BUNDLE_BYTES + 1];
    assert!(matches!(
        store.pin_bundle(
            oversized,
            None,
            BundleProvenance::ClaimantOnly,
            100,
            1000,
            false
        ),
        Err(WatcherError::BundleTooLarge { .. })
    ));

    let data = b"assert-bundle-payload".to_vec();
    assert!(matches!(
        store.pin_bundle(
            data.clone(),
            Some(BundleHash([0xFF; 32])),
            BundleProvenance::IndependentSource,
            100,
            1000,
            true
        ),
        Err(WatcherError::BundleHashMismatch { .. })
    ));

    let bh = store
        .pin_bundle(
            data.clone(),
            None,
            BundleProvenance::IndependentSource,
            100,
            1000,
            true,
        )
        .unwrap();
    assert!(store.has_dual_store_redundancy(bh));
    assert_eq!(store.serve_to_peer_watcher(bh).unwrap(), data);

    assert!(matches!(
        store.delete_if_expired(bh, 1000 + RETENTION_VERIFIED_EXTRA_SECS - 1),
        Err(WatcherError::RetentionLockActive { .. })
    ));
    store
        .delete_if_expired(bh, 1000 + RETENTION_VERIFIED_EXTRA_SECS)
        .unwrap();
    assert_eq!(store.count(), 0);
}

#[test]
fn false_positive_disproof_recheck_refuses_clean_chunk() {
    let adapter = ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100);
    let instance_id = BridgeInstanceId([0x41; 32]);
    let burn = [0x44; 32];
    let bundle = sample_clean_bundle(instance_id, burn);
    let bundle_bytes = bundle.encode().unwrap();
    let claim = adapter
        .parse_claim(
            ClaimId([0x42; 32]),
            &sample_claim(
                instance_id,
                OperatorId([0x43; 32]),
                burn,
                bundle.compute_assert_root(),
            )
            .encode()
            .unwrap(),
            900_000,
            1_700_000_000,
        )
        .unwrap();
    let pegs = [PegOutRecord {
        burn_txid: burn,
        instance_id,
        property_id: 100,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        btc_destination: DEST.into(),
        l1_height: 900_000,
        confirmations: 6,
    }];

    let bogus_disproof = adapter
        .construct_disproof(&claim, &bundle_bytes, 1)
        .unwrap();
    assert!(matches!(
        adapter.recheck_disproof(
            &claim,
            &bundle_bytes,
            &bogus_disproof,
            &pegs,
            &Default::default()
        ),
        Err(WatcherError::DisproofRecheckFailed(_))
    ));
    let bogus_chunk0 = adapter
        .construct_disproof(&claim, &bundle_bytes, 0)
        .unwrap();
    assert!(matches!(
        adapter.recheck_disproof(
            &claim,
            &bundle_bytes,
            &bogus_chunk0,
            &pegs,
            &Default::default()
        ),
        Err(WatcherError::DisproofRecheckFailed(_))
    ));
}

#[test]
fn mbtc_federation_and_bitvm2_eligibility_solvency_and_all_btc_exit_address_types() {
    let script_hash = [0x88; 32];
    let vault_addr = vault_p2wsh(Network::Mainnet, script_hash);
    let mut fed = FederationMbtcController::new(
        Network::Mainnet,
        200,
        "Mastercoin-Fed-mBTC",
        2,
        3,
        script_hash,
        vault_addr,
        6,
    )
    .unwrap();

    assert!(fed
        .register_pegin_deposit(
            [0x01; 32],
            0,
            100_000_000,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            6,
        )
        .is_err());

    assert!(fed
        .register_pegin_deposit(
            [0x01; 32],
            0,
            100_000_000,
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            5,
        )
        .is_err());

    let grant = fed
        .register_pegin_deposit(
            [0x01; 32],
            0,
            100_000_000,
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            6,
        )
        .unwrap();
    assert_eq!(grant.amount_sats, 100_000_000);
    assert!(matches!(
        fed.register_pegin_deposit(
            [0x01; 32],
            0,
            100_000_000,
            "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            6,
        ),
        Err(WatcherError::DuplicateReplay(_))
    ));

    let exits: [([u8; 32], &str, fn(&AddressKind) -> bool); 4] = [
        ([0xA1; 32], "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", |k| {
            matches!(k, AddressKind::P2pkh(_))
        }),
        ([0xA2; 32], "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", |k| {
            matches!(k, AddressKind::P2sh(_))
        }),
        (
            [0xA3; 32],
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            |k| matches!(k, AddressKind::P2wpkh(_)),
        ),
        (
            [0xA4; 32],
            "bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297",
            |k| matches!(k, AddressKind::P2tr(_)),
        ),
    ];
    for (burn_id, addr, check_kind) in exits {
        let order = fed
            .register_pegout_burn(burn_id, 20_000_000, addr, 6)
            .unwrap();
        assert!(check_kind(&order.exit_address_kind));
    }
    assert!(matches!(
        fed.mark_pegout_broadcast([0xA1; 32], [0xF1; 32], 20_000_001),
        Err(WatcherError::SolvencyViolation { .. })
    ));
    fed.mark_pegout_broadcast([0xA1; 32], [0xF1; 32], 20_000_000)
        .unwrap();

    let por = fed.export_por_snapshot(910_000);
    assert_eq!(por.vault_btc_sats, 80_000_000);
    assert_eq!(por.circulating_supply_sats, 20_000_000);
    assert_eq!(por.pending_pegouts_sats, 60_000_000);
    assert_eq!(por.reserve_ratio_bps, 10_000);

    let mut profile = fed.to_property_profile([0x11; 32], [0x22; 32], 2, 12);
    assert!(profile.verify().safe_for_mscp1);
    assert_eq!(profile.pending_pegouts_sats, 60_000_000);

    profile.freezing_enabled = true;
    let r_freeze = profile.verify();
    assert!(!r_freeze.safe_for_mscp1);
    assert!(r_freeze
        .failure_reasons
        .iter()
        .any(|s| s.contains("freezing_enabled")));
    profile.freezing_enabled = false;

    let saved_supply = profile.total_mbtc_supply_sats;
    profile.total_mbtc_supply_sats = profile.verified_vault_btc_sats + 1;
    assert!(!profile.verify().safe_for_mscp1);
    profile.total_mbtc_supply_sats = saved_supply;

    profile.blocks_since_last_attestation = 13;
    assert!(!profile.verify().safe_for_mscp1);

    let mut bitvm_profile = MbtcPropertyProfile {
        network: Network::Mainnet,
        property_id: 201,
        divisible: true,
        freezing_enabled: false,
        issuer_of_record_pubkey: [0x11; 32],
        peg_issuer_pubkey: Some([0x33; 32]),
        watcher_attestation_pubkey: [0x22; 32],
        verified_vault_btc_sats: 2_000_000_000,
        total_mbtc_supply_sats: 2_000_000_000,
        pending_pegouts_sats: 0,
        blocks_since_last_attestation: 1,
        backing: MbtcBackingMode::BitVm2 {
            bridge_name: "Clementine-BitVM2".into(),
            instance_id: BridgeInstanceId([0x99; 32]),
            setup_signer_count: 10,
            tranche_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            challenge_window_secs: CLEMENTINE_CHALLENGE_WINDOW_SECS,
            active_watcher_count: 1,
            security_council_note: Some("3-of-5 council disclosed".into()),
            watcher_max_stale_blocks: 6,
        },
    };
    let ok_rec = bitvm_profile.verify();
    assert!(ok_rec.safe_for_mscp1);
    assert!(ok_rec
        .trust_disclosure
        .summary_line()
        .contains("trust-minimized 1-of-N"));

    if let MbtcBackingMode::BitVm2 {
        ref mut active_watcher_count,
        ..
    } = bitvm_profile.backing
    {
        *active_watcher_count = 0;
    }
    assert!(!bitvm_profile.verify().safe_for_mscp1);
}
