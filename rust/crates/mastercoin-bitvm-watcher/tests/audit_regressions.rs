//! Regression tests for the Gemini audit of PR #925.
//! Each test names the finding it closes and asserts observable refusal or
//! accounting, not internal helper order.

use mastercoin_bitvm_watcher::{
    destination_script, honest_assert_bundle, parse_address_for_network, BridgeInstanceId,
    BudgetAlert, BundleProvenance, CapitalLedger, ClaimFormatAdapter, ClaimId, ClaimPublicInputs,
    ClaimState, ClaimVerdict, ClementineAssertBundle, ClementineBitVm2Adapter,
    ClementineClaimPayload, FederationMbtcController, FeeRelayPolicy, KeyDomainConfig,
    MbtcBackingMode, MbtcPropertyProfile, MinerRelayPath, OperatorId, PegOutRecord,
    PublicStatusPayload, WatcherEngine, CLEMENTINE_CHALLENGE_WINDOW_SECS,
    CLEMENTINE_DEFAULT_TRANCHE_SATS, CLEMENTINE_FIXED_CHUNK_COUNT, DEFAULT_DISPUTE_BUDGET_SATS,
    GRACEFUL_EXIT_MIN_WINDOWS,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::{Address, AddressKind};
use mastercoin_wire::Network;
use std::collections::BTreeSet;

const DEST: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";

fn keys() -> (SecretKey, KeyDomainConfig) {
    let dispute_sk = SecretKey::from_bytes([0x11; 32], Network::Regtest).unwrap();
    let attest_sk = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
    let issuer_sk = SecretKey::from_bytes([0x33; 32], Network::Regtest).unwrap();
    (
        attest_sk,
        KeyDomainConfig {
            network: Network::Regtest,
            dispute_pubkey: dispute_sk.xonly_pubkey(),
            attestation_pubkey: SecretKey::from_bytes([0x22; 32], Network::Regtest)
                .unwrap()
                .xonly_pubkey(),
            issuer_of_record_pubkey: issuer_sk.xonly_pubkey(),
        },
    )
}

fn policy() -> FeeRelayPolicy {
    FeeRelayPolicy {
        initial_fee_sats: 5_000_000,
        bump_step_sats: 3_000_000,
        per_dispute_fee_ceiling_sats: DEFAULT_DISPUTE_BUDGET_SATS,
        bump_interval_blocks: 6,
        relay_paths: vec![
            MinerRelayPath {
                name: "a".into(),
                endpoint: "https://a.example".into(),
            },
            MinerRelayPath {
                name: "b".into(),
                endpoint: "https://b.example".into(),
            },
            MinerRelayPath {
                name: "c".into(),
                endpoint: "https://c.example".into(),
            },
        ],
    }
}

fn engine() -> WatcherEngine<ClementineBitVm2Adapter> {
    let (_, keys) = keys();
    WatcherEngine::new(
        ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100),
        keys,
        policy(),
        CapitalLedger::bitvm2_default(50_000_000),
        false,
        10_000,
    )
    .unwrap()
}

fn public(instance: BridgeInstanceId, burn: [u8; 32]) -> ClaimPublicInputs {
    ClaimPublicInputs {
        network: Network::Regtest,
        property_id: 100,
        instance_id: instance,
        burn_txid: burn,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        dest_script: destination_script(DEST, Network::Regtest).unwrap(),
    }
}

fn honest_bundle(instance: BridgeInstanceId, burn: [u8; 32]) -> ClementineAssertBundle {
    honest_assert_bundle(&public(instance, burn), CLEMENTINE_FIXED_CHUNK_COUNT).unwrap()
}

fn claim_payload(
    instance: BridgeInstanceId,
    burn: [u8; 32],
    root: [u8; 32],
) -> ClementineClaimPayload {
    ClementineClaimPayload {
        network: Network::Regtest,
        instance_id: instance,
        operator: OperatorId([0xB2; 32]),
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        asserted_burn_txid: burn,
        asserted_btc_destination: DEST.into(),
        assert_root: root,
    }
}

fn record_burn(engine: &mut WatcherEngine<ClementineBitVm2Adapter>, burn: [u8; 32]) {
    record_burn_for(engine, burn, BridgeInstanceId([0xA1; 32]));
}

fn record_burn_for(
    engine: &mut WatcherEngine<ClementineBitVm2Adapter>,
    burn: [u8; 32],
    instance_id: BridgeInstanceId,
) {
    engine
        .record_l1_peg_out(PegOutRecord {
            burn_txid: burn,
            instance_id,
            property_id: 100,
            amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            btc_destination: DEST.into(),
            l1_height: 100,
            confirmations: 6,
        })
        .unwrap();
}

fn drive_verify(
    engine: &mut WatcherEngine<ClementineBitVm2Adapter>,
    id: ClaimId,
    claim: &ClementineClaimPayload,
    bundle: &ClementineAssertBundle,
) -> ClaimVerdict {
    engine
        .observe_claim(id, &claim.encode().unwrap(), 200, 1_700_000_000)
        .unwrap();
    engine
        .pin_claim_bundle(
            id,
            bundle.encode().unwrap(),
            None,
            BundleProvenance::IndependentSource,
            1_700_000_100,
            true,
        )
        .unwrap();
    engine
        .verify_and_prepare_disproof(id, 1_700_000_200)
        .unwrap()
        .0
}

#[test]
fn c1_self_attested_equal_states_are_not_clean() {
    let adapter = ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100);
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    // Forged chain: arbitrary states that would have passed the old
    // output_state == expected_output_state check.
    let forged = ClementineAssertBundle {
        network: Network::Regtest,
        instance_id: instance,
        chunks: vec![
            mastercoin_bitvm_watcher::BitVm2AssertChunk {
                chunk_index: 0,
                input_state: [0x01; 32],
                output_state: [0x02; 32],
            },
            mastercoin_bitvm_watcher::BitVm2AssertChunk {
                chunk_index: 1,
                input_state: [0x02; 32],
                output_state: [0x03; 32],
            },
        ],
    };
    let claim = adapter
        .parse_claim(
            ClaimId([0x01; 32]),
            &claim_payload(instance, burn, forged.compute_assert_root())
                .encode()
                .unwrap(),
            200,
            1_700_000_000,
        )
        .unwrap();
    let pegs = [PegOutRecord {
        burn_txid: burn,
        instance_id: instance,
        property_id: 100,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        btc_destination: DEST.into(),
        l1_height: 100,
        confirmations: 6,
    }];
    let verdict = adapter
        .verify_claim(&claim, &forged.encode().unwrap(), &pegs, &BTreeSet::new())
        .unwrap();
    assert!(
        matches!(verdict, ClaimVerdict::Fraudulent { .. }),
        "self-attested forged states must not verify clean, got {verdict:?}"
    );
}

#[test]
fn c2_one_burn_cannot_clean_verify_two_claims() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());

    let v1 = drive_verify(&mut engine, ClaimId([0x01; 32]), &claim, &bundle);
    assert!(matches!(v1, ClaimVerdict::Clean { .. }));
    assert_eq!(engine.consumed_burn(&burn), Some(ClaimId([0x01; 32])));

    let v2 = drive_verify(&mut engine, ClaimId([0x02; 32]), &claim, &bundle);
    assert!(
        matches!(v2, ClaimVerdict::Fraudulent { .. }),
        "replay of one burn must be fraudulent, got {v2:?}"
    );
    let v3 = drive_verify(&mut engine, ClaimId([0x03; 32]), &claim, &bundle);
    assert!(matches!(v3, ClaimVerdict::Fraudulent { .. }));
}

#[test]
fn c3_pending_pegouts_keep_insolvent_vault_from_safe() {
    let script_hash = [0x88; 32];
    let vault = Address {
        network: Network::Mainnet,
        kind: AddressKind::P2wsh(script_hash),
    }
    .encode();
    let mut fed =
        FederationMbtcController::new(Network::Mainnet, 200, "fed", 2, 3, script_hash, vault, 6)
            .unwrap();
    fed.register_pegin_deposit(
        [0x01; 32],
        0,
        100_000_000,
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        6,
    )
    .unwrap();
    fed.register_pegout_burn(
        [0xA1; 32],
        80_000_000,
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        6,
    )
    .unwrap();
    let profile = fed.to_property_profile([0x11; 32], [0x22; 32], 1, 12);
    assert_eq!(profile.pending_pegouts_sats, 80_000_000);
    assert_eq!(profile.total_mbtc_supply_sats, 20_000_000);
    let ok = profile.verify();
    assert!(ok.safe_for_mscp1);
    assert_eq!(ok.reserve_ratio_bps, 10_000);

    let mut stolen = profile.clone();
    stolen.verified_vault_btc_sats = 20_000_000;
    let bad = stolen.verify();
    assert!(
        !bad.safe_for_mscp1,
        "vault covering only circulating supply while 80M peg-outs remain unpaid must refuse"
    );
}

#[test]
fn c4_zero_debit_and_unbound_vault_script_are_refused() {
    let script_hash = [0x88; 32];
    let vault = Address {
        network: Network::Mainnet,
        kind: AddressKind::P2wsh(script_hash),
    }
    .encode();
    assert!(FederationMbtcController::new(
        Network::Mainnet,
        200,
        "fed",
        2,
        3,
        [0x88; 32],
        "bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3",
        6,
    )
    .is_err());

    let mut fed =
        FederationMbtcController::new(Network::Mainnet, 200, "fed", 2, 3, script_hash, vault, 6)
            .unwrap();
    fed.register_pegin_deposit(
        [0x01; 32],
        0,
        100_000_000,
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        6,
    )
    .unwrap();
    fed.register_pegout_burn(
        [0xA1; 32],
        20_000_000,
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        6,
    )
    .unwrap();
    assert!(fed
        .mark_pegout_broadcast([0xA1; 32], [0xF1; 32], 0)
        .is_err());
    assert!(fed
        .mark_pegout_broadcast([0xA1; 32], [0u8; 32], 20_000_000)
        .is_err());
    assert_eq!(fed.vault_btc_sats(), 100_000_000);
    assert!(fed.pegout(&[0xA1; 32]).unwrap().broadcast_txid.is_none());
}

#[test]
fn h1_malformed_and_missing_bundles_escalate() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());

    let missing = ClaimId([0x11; 32]);
    engine
        .observe_claim(missing, &claim.encode().unwrap(), 200, 1_700_000_000)
        .unwrap();
    let (verdict, _) = engine
        .verify_and_prepare_disproof(missing, 1_700_000_100)
        .unwrap();
    assert!(matches!(verdict, ClaimVerdict::Unverifiable { .. }));
    assert!(matches!(
        engine.claim(missing).unwrap().state,
        ClaimState::DataUnavailable { .. }
    ));

    let malformed = ClaimId([0x12; 32]);
    engine
        .observe_claim(malformed, &claim.encode().unwrap(), 201, 1_700_000_000)
        .unwrap();
    engine
        .pin_claim_bundle(
            malformed,
            b"not-an-assert-bundle".to_vec(),
            None,
            BundleProvenance::ClaimantOnly,
            1_700_000_100,
            false,
        )
        .unwrap();
    let (verdict, _) = engine
        .verify_and_prepare_disproof(malformed, 1_700_000_200)
        .unwrap();
    assert!(matches!(verdict, ClaimVerdict::Unverifiable { .. }));
    assert!(matches!(
        engine.claim(malformed).unwrap().state,
        ClaimState::DataUnavailable { .. }
    ));
}

#[test]
fn h2_recheck_refuses_clean_chunk_zero_and_corrupt_index() {
    let adapter = ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100);
    let instance = BridgeInstanceId([0x41; 32]);
    let burn = [0x44; 32];
    let bundle = honest_bundle(instance, burn);
    let bytes = bundle.encode().unwrap();
    let claim = adapter
        .parse_claim(
            ClaimId([0x42; 32]),
            &claim_payload(instance, burn, bundle.compute_assert_root())
                .encode()
                .unwrap(),
            200,
            1_700_000_000,
        )
        .unwrap();
    let pegs = [PegOutRecord {
        burn_txid: burn,
        instance_id: instance,
        property_id: 100,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        btc_destination: DEST.into(),
        l1_height: 100,
        confirmations: 6,
    }];
    let empty = BTreeSet::new();
    let d0 = adapter.construct_disproof(&claim, &bytes, 0).unwrap();
    assert!(adapter
        .recheck_disproof(&claim, &bytes, &d0, &pegs, &empty)
        .is_err());

    let mut bad_bundle = honest_bundle(instance, burn);
    bad_bundle.chunks[1].output_state = [0xEE; 32];
    let bad_bytes = bad_bundle.encode().unwrap();
    let bad_claim = adapter
        .parse_claim(
            ClaimId([0x43; 32]),
            &claim_payload(instance, burn, bad_bundle.compute_assert_root())
                .encode()
                .unwrap(),
            200,
            1_700_000_000,
        )
        .unwrap();
    let mut disproof = adapter
        .construct_disproof(&bad_claim, &bad_bytes, 1)
        .unwrap();
    disproof.disproof_bytes[36..40].copy_from_slice(&0u32.to_be_bytes());
    disproof.disproof_hash = mastercoin_wire::hash::sha256(&disproof.disproof_bytes);
    assert!(adapter
        .recheck_disproof(&bad_claim, &bad_bytes, &disproof, &pegs, &empty)
        .is_err());
}

#[test]
fn h3_fee_bump_does_not_wrap_to_initial_fee() {
    let pol = policy();
    let huge = 6u64.saturating_mul(1u64 << 32);
    let (fee, bumps) = pol.fee_for_unconfirmed_blocks(huge);
    assert_eq!(fee, DEFAULT_DISPUTE_BUDGET_SATS);
    assert_eq!(bumps, u32::MAX);
    let (fee_prev, _) = pol.fee_for_unconfirmed_blocks(huge - 6);
    assert!(fee >= fee_prev);
}

#[test]
fn h4_notice_period_claims_hold_bond_and_expired_windows_release_it() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());

    engine.announce_graceful_exit(1_700_000_000).unwrap();
    let late = ClaimId([0x21; 32]);
    engine
        .observe_claim(late, &claim.encode().unwrap(), 200, 1_700_000_100)
        .unwrap();
    // Notice-period claim is still inside its challenge window: bond stays locked.
    let still_open = 1_700_000_100 + 3600;
    assert!(engine.complete_graceful_exit(still_open).is_err());
    let after_notice =
        1_700_000_000 + GRACEFUL_EXIT_MIN_WINDOWS * CLEMENTINE_CHALLENGE_WINDOW_SECS + 10;

    engine
        .pin_claim_bundle(
            late,
            bundle.encode().unwrap(),
            None,
            BundleProvenance::IndependentSource,
            1_700_000_200,
            true,
        )
        .unwrap();
    engine
        .verify_and_prepare_disproof(late, 1_700_000_300)
        .unwrap();
    let released = engine.complete_graceful_exit(after_notice).unwrap();
    assert_eq!(released, 50_000_000);
}

#[test]
fn h4_withheld_data_window_expiry_unblocks_exit() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let claim = claim_payload(instance, [0xC3; 32], [0x88; 32]);
    let id = ClaimId([0x31; 32]);
    engine
        .observe_claim(id, &claim.encode().unwrap(), 200, 1_700_000_000)
        .unwrap();
    engine
        .verify_and_prepare_disproof(id, 1_700_000_100)
        .unwrap();
    engine.announce_graceful_exit(1_700_000_200).unwrap();
    let after_window = 1_700_000_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 1;
    let after_notice = 1_700_000_200 + GRACEFUL_EXIT_MIN_WINDOWS * CLEMENTINE_CHALLENGE_WINDOW_SECS;
    let t = after_window.max(after_notice);
    let released = engine.complete_graceful_exit(t).unwrap();
    assert_eq!(released, 50_000_000);
    assert!(matches!(
        engine.claim(id).unwrap().state,
        ClaimState::WindowExpiredUnchallenged
    ));
}

#[test]
fn h5_status_digest_covers_exit_notice_and_low_float() {
    let (attest, keys) = keys();
    let mut engine = WatcherEngine::new(
        ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100),
        keys,
        policy(),
        CapitalLedger::bitvm2_default(50_000_000),
        false,
        0,
    )
    .unwrap();
    engine.announce_graceful_exit(1_700_000_000).unwrap();
    let status = engine.sign_epoch_status(&attest, 1_700_000_100).unwrap();
    status.verify().unwrap();

    let mut stripped = status.clone();
    stripped.payload.exit_notice = None;
    assert!(stripped.verify().is_err());

    let mut flipped = status.clone();
    flipped.payload.capital.low_float_alert_active =
        !flipped.payload.capital.low_float_alert_active;
    assert!(flipped.verify().is_err());

    let mut moved = status.clone();
    moved.payload.capital.available_float_sats = 1;
    assert!(moved.verify().is_err());
}

#[test]
fn h6_state_machine_and_settle_overflow_keep_reservation() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0x21; 32]);
    let burn = [0x23; 32];
    record_burn_for(&mut engine, burn, instance);
    let mut bad = honest_bundle(instance, burn);
    bad.chunks[1].output_state = [0xEE; 32];
    let claim = claim_payload(instance, burn, bad.compute_assert_root());
    let id = ClaimId([0x24; 32]);
    let v = drive_verify(&mut engine, id, &claim, &bad);
    assert!(matches!(v, ClaimVerdict::Fraudulent { .. }));
    assert!(engine
        .verify_and_prepare_disproof(id, 1_700_000_300)
        .is_err());
    assert_eq!(
        engine.capital().snapshot().total_verification_fees_sats,
        10_000
    );

    struct OkRelay;
    impl mastercoin_bitvm_watcher::NonStandardRelay for OkRelay {
        fn submit(&mut self, _path: &MinerRelayPath, raw_tx: &[u8]) -> Result<[u8; 32], String> {
            Ok(mastercoin_wire::hash::sha256(raw_tx))
        }
    }
    let mut relay = OkRelay;
    engine
        .broadcast_disproof(id, true, 0, &mut relay, 1_700_000_400)
        .unwrap();
    assert!(engine
        .pin_claim_bundle(
            id,
            bad.encode().unwrap(),
            None,
            BundleProvenance::IndependentSource,
            1_700_000_500,
            true,
        )
        .is_err());
    engine
        .resolve_dispute(id, true, 1_000_000, 0, 1_700_000_600)
        .unwrap();
    assert!(engine
        .broadcast_disproof(id, true, 0, &mut relay, 1_700_000_700)
        .is_err());

    let mut cap = CapitalLedger::bitvm2_default(50_000_000);
    let cid = ClaimId([0x55; 32]);
    cap.reserve_for_dispute(cid).unwrap();
    let reserved_before = cap.snapshot().reserved_dispute_sats;
    // Force slash overflow: recover u64::MAX against a healthy float.
    assert!(cap.settle_dispute(cid, 1_000, u64::MAX).is_err());
    assert_eq!(cap.snapshot().reserved_dispute_sats, reserved_before);
}

#[test]
fn h6_pin_after_two_hours_stays_inside_fetch_budget() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let id = ClaimId([0x01; 32]);
    engine
        .observe_claim(id, &claim.encode().unwrap(), 200, 1_700_000_000)
        .unwrap();
    let (_, alert) = engine
        .pin_claim_bundle(
            id,
            bundle.encode().unwrap(),
            None,
            BundleProvenance::IndependentSource,
            1_700_000_000 + 2 * 3600,
            true,
        )
        .unwrap();
    assert_ne!(alert, BudgetAlert::FullBudgetExceeded);
}

#[test]
fn h7_exodus_rejected_and_regtest_p2pkh_accepted() {
    let script_hash = [0x88; 32];
    let vault = Address {
        network: Network::Regtest,
        kind: AddressKind::P2wsh(script_hash),
    }
    .encode();
    let mut fed =
        FederationMbtcController::new(Network::Regtest, 200, "fed", 2, 3, script_hash, vault, 1)
            .unwrap();
    assert!(fed
        .register_pegin_deposit(
            [0x01; 32],
            0,
            50_000_000,
            "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P",
            1,
        )
        .is_err());
    assert!(fed
        .register_pegin_deposit(
            [0x02; 32],
            0,
            50_000_000,
            "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv",
            1,
        )
        .is_err());
    assert!(fed
        .register_pegin_deposit([0x03; 32], 0, 50_000_000, "1111111111111111111114oLvT2", 1,)
        .is_err());

    let parsed = parse_address_for_network("mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn", Network::Regtest)
        .expect("regtest P2PKH uses the same Base58 version as testnet");
    assert_eq!(parsed.network, Network::Regtest);
    fed.register_pegin_deposit(
        [0x04; 32],
        0,
        50_000_000,
        "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn",
        1,
    )
    .unwrap();
}

#[test]
fn m1_bech32_case_does_not_false_flag_honest_claim() {
    let adapter = ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100);
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    let bundle = honest_bundle(instance, burn);
    let mut payload = claim_payload(instance, burn, bundle.compute_assert_root());
    payload.asserted_btc_destination = DEST.to_ascii_uppercase();
    let claim = adapter
        .parse_claim(
            ClaimId([0x01; 32]),
            &payload.encode().unwrap(),
            200,
            1_700_000_000,
        )
        .unwrap();
    let pegs = [PegOutRecord {
        burn_txid: burn,
        instance_id: instance,
        property_id: 100,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        btc_destination: DEST.into(),
        l1_height: 100,
        confirmations: 6,
    }];
    let verdict = adapter
        .verify_claim(&claim, &bundle.encode().unwrap(), &pegs, &BTreeSet::new())
        .unwrap();
    assert!(
        matches!(verdict, ClaimVerdict::Clean { .. }),
        "uppercase vs lowercase bech32 must compare by scriptPubKey, got {verdict:?}"
    );
}

#[test]
fn m4_zero_or_overlapping_peg_issuer_is_refused() {
    let mut profile = MbtcPropertyProfile {
        network: Network::Mainnet,
        property_id: 201,
        divisible: true,
        freezing_enabled: false,
        issuer_of_record_pubkey: [0x11; 32],
        peg_issuer_pubkey: Some([0u8; 32]),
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
            security_council_note: None,
            watcher_max_stale_blocks: 6,
        },
    };
    assert!(!profile.verify().safe_for_mscp1);
    profile.peg_issuer_pubkey = Some([0x22; 32]);
    assert!(!profile.verify().safe_for_mscp1);
}

#[test]
fn honest_claim_still_verifies_clean() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let v = drive_verify(&mut engine, ClaimId([0x01; 32]), &claim, &bundle);
    assert!(matches!(v, ClaimVerdict::Clean { .. }));
}

#[test]
fn qa_honest_chunks_missing_burn_are_not_broadcastable_disproofs() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let id = ClaimId([0x71; 32]);
    let v = drive_verify(&mut engine, id, &claim, &bundle);
    assert!(matches!(v, ClaimVerdict::Fraudulent { .. }));
    assert!(matches!(
        engine.claim(id).unwrap().state,
        ClaimState::ClaimFraudNoChunkDisproof { .. }
    ));
    assert!(engine.claim(id).unwrap().disproof.is_none());

    let adapter = ClementineBitVm2Adapter::clementine_reference(Network::Regtest, 100);
    let parsed = adapter
        .parse_claim(id, &claim.encode().unwrap(), 200, 1_700_000_000)
        .unwrap();
    let disproof = adapter
        .construct_disproof(&parsed, &bundle.encode().unwrap(), 0)
        .unwrap();
    assert!(adapter
        .recheck_disproof(
            &parsed,
            &bundle.encode().unwrap(),
            &disproof,
            &[],
            &BTreeSet::new()
        )
        .is_err());

    // Unsolved on-chain: window expiry must not relabel this as a handled claim,
    // and broadcast must stay refused because there is no chunk disproof.
    let after_window = 1_700_000_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 1;
    engine.expire_closed_windows(after_window);
    assert!(matches!(
        engine.claim(id).unwrap().state,
        ClaimState::ClaimFraudNoChunkDisproof { .. }
    ));
    struct DeadRelay;
    impl mastercoin_bitvm_watcher::NonStandardRelay for DeadRelay {
        fn submit(&mut self, _path: &MinerRelayPath, _raw_tx: &[u8]) -> Result<[u8; 32], String> {
            panic!("missing-burn fraud must not be broadcast");
        }
    }
    let mut relay = DeadRelay;
    assert!(engine
        .broadcast_disproof(id, true, 0, &mut relay, after_window)
        .is_err());
}

#[test]
fn qa_reorg_cannot_clean_verify_the_same_burn_twice() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let first = ClaimId([0x81; 32]);
    let v1 = drive_verify(&mut engine, first, &claim, &bundle);
    assert!(matches!(v1, ClaimVerdict::Clean { .. }));

    // Drop the burn record while the clean claim survives, then reconfirm the burn.
    engine.reorg_drop_burns_above(50);
    assert!(
        engine.consumed_burn(&burn).is_none(),
        "dropping the burn must free a VerifiedClean consumption"
    );
    assert!(
        !matches!(
            engine.claim(first).unwrap().state,
            ClaimState::VerifiedClean { .. }
        ),
        "VerifiedClean must not stand after its burn is reorged away"
    );
    record_burn(&mut engine, burn);
    let v_again = engine
        .verify_and_prepare_disproof(first, 1_700_000_300)
        .unwrap()
        .0;
    assert!(matches!(v_again, ClaimVerdict::Clean { .. }));

    let second = ClaimId([0x82; 32]);
    let v2 = drive_verify(&mut engine, second, &claim, &bundle);
    assert!(
        matches!(v2, ClaimVerdict::Fraudulent { .. }),
        "reconfirmed burn must stay consumed by the re-verified clean claim, got {v2:?}"
    );
}

#[test]
fn qa_burn_confirmed_after_claim_cannot_verify_clean() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    engine
        .record_l1_peg_out(PegOutRecord {
            burn_txid: burn,
            instance_id: instance,
            property_id: 100,
            amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            btc_destination: DEST.into(),
            l1_height: 250,
            confirmations: 6,
        })
        .unwrap();
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let v = drive_verify(&mut engine, ClaimId([0x85; 32]), &claim, &bundle);
    assert!(matches!(v, ClaimVerdict::Fraudulent { .. }));
}

#[test]
fn qa_window_expiry_does_not_relabel_broadcast_disputes() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0x21; 32]);
    let burn = [0x23; 32];
    record_burn_for(&mut engine, burn, instance);
    let mut bad = honest_bundle(instance, burn);
    bad.chunks[1].output_state = [0xEE; 32];
    let claim = claim_payload(instance, burn, bad.compute_assert_root());
    let id = ClaimId([0x91; 32]);
    let v = drive_verify(&mut engine, id, &claim, &bad);
    assert!(matches!(v, ClaimVerdict::Fraudulent { .. }));

    struct OkRelay;
    impl mastercoin_bitvm_watcher::NonStandardRelay for OkRelay {
        fn submit(&mut self, _path: &MinerRelayPath, raw_tx: &[u8]) -> Result<[u8; 32], String> {
            Ok(mastercoin_wire::hash::sha256(raw_tx))
        }
    }
    let mut relay = OkRelay;
    engine
        .broadcast_disproof(id, true, 0, &mut relay, 1_700_000_400)
        .unwrap();
    let reserved = engine.capital().snapshot().reserved_dispute_sats;
    assert!(reserved > 0);

    let after_window = 1_700_000_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 10;
    engine.expire_closed_windows(after_window);
    assert!(matches!(
        engine.claim(id).unwrap().state,
        ClaimState::DisputeBroadcast { .. }
    ));
    engine
        .resolve_dispute(id, true, 1_000_000, 0, after_window + 1)
        .unwrap();
    assert_eq!(engine.capital().snapshot().reserved_dispute_sats, 0);
}

struct OkRelay;
impl mastercoin_bitvm_watcher::NonStandardRelay for OkRelay {
    fn submit(&mut self, _path: &MinerRelayPath, raw_tx: &[u8]) -> Result<[u8; 32], String> {
        Ok(mastercoin_wire::hash::sha256(raw_tx))
    }
}

#[test]
fn expired_unchallenged_claim_consumes_burn_when_caller_reloads_snapshot() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let first = ClaimId([0xA1; 32]);
    engine
        .observe_claim(first, &claim.encode().unwrap(), 200, 1_700_000_000)
        .unwrap();
    let after_window = 1_700_000_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 1;
    engine.expire_closed_windows(after_window);
    assert!(matches!(
        engine.claim(first).unwrap().state,
        ClaimState::WindowExpiredUnchallenged
    ));
    assert_eq!(engine.consumed_burn(&burn), Some(first));

    let path = std::env::temp_dir().join(format!(
        "mcbc-expire-{}-{}.bin",
        std::process::id(),
        after_window
    ));
    engine.save_consumed_burns(&path).unwrap();

    let mut fresh = self::engine();
    assert!(
        fresh.consumed_burn(&burn).is_none(),
        "a new engine starts empty; snapshot load is the caller's job"
    );
    fresh.load_consumed_burns(&path).unwrap();
    record_burn(&mut fresh, burn);
    let v = drive_verify(&mut fresh, ClaimId([0xA2; 32]), &claim, &bundle);
    assert!(
        matches!(v, ClaimVerdict::Fraudulent { .. }),
        "caller that reloads the snapshot must reject a second claim of an expired burn, got {v:?}"
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn lost_dispute_consumes_burn_and_won_dispute_does_not() {
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    let mut bad = honest_bundle(instance, burn);
    bad.chunks[1].output_state = [0xEE; 32];
    let bad_claim = claim_payload(instance, burn, bad.compute_assert_root());

    let mut lost = engine();
    record_burn(&mut lost, burn);
    let lost_id = ClaimId([0xB1; 32]);
    let v = drive_verify(&mut lost, lost_id, &bad_claim, &bad);
    assert!(matches!(v, ClaimVerdict::Fraudulent { .. }));
    let mut relay = OkRelay;
    lost.broadcast_disproof(lost_id, true, 0, &mut relay, 1_700_000_400)
        .unwrap();
    lost.resolve_dispute(lost_id, false, 1_000_000, 0, 1_700_000_500)
        .unwrap();
    assert_eq!(lost.consumed_burn(&burn), Some(lost_id));

    let path = std::env::temp_dir().join(format!("mcbc-lost-{}-{}.bin", std::process::id(), 1));
    lost.save_consumed_burns(&path).unwrap();
    let mut restarted = self::engine();
    restarted.load_consumed_burns(&path).unwrap();
    record_burn(&mut restarted, burn);
    let honest = honest_bundle(instance, burn);
    let honest_claim = claim_payload(instance, burn, honest.compute_assert_root());
    let v2 = drive_verify(&mut restarted, ClaimId([0xB2; 32]), &honest_claim, &honest);
    assert!(
        matches!(v2, ClaimVerdict::Fraudulent { .. }),
        "caller that reloads the snapshot must keep a lost-dispute burn consumed, got {v2:?}"
    );
    let _ = std::fs::remove_file(&path);

    let mut won = engine();
    record_burn(&mut won, burn);
    let won_id = ClaimId([0xB3; 32]);
    let v = drive_verify(&mut won, won_id, &bad_claim, &bad);
    assert!(matches!(v, ClaimVerdict::Fraudulent { .. }));
    let mut relay = OkRelay;
    won.broadcast_disproof(won_id, true, 0, &mut relay, 1_700_000_400)
        .unwrap();
    won.resolve_dispute(won_id, true, 1_000_000, 0, 1_700_000_500)
        .unwrap();
    assert!(
        won.consumed_burn(&burn).is_none(),
        "won dispute must leave the burn available"
    );
    let v_clean = drive_verify(&mut won, ClaimId([0xB4; 32]), &honest_claim, &honest);
    assert!(matches!(v_clean, ClaimVerdict::Clean { .. }));
}

#[test]
fn peg_out_conflicts_and_wrong_instance_are_rejected() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let other = BridgeInstanceId([0xA2; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let conflict = engine.record_l1_peg_out(PegOutRecord {
        burn_txid: burn,
        instance_id: instance,
        property_id: 100,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS + 1,
        btc_destination: DEST.into(),
        l1_height: 100,
        confirmations: 7,
    });
    assert!(conflict.is_err(), "conflicting amount must be rejected");
    let dest_conflict = engine.record_l1_peg_out(PegOutRecord {
        burn_txid: burn,
        instance_id: instance,
        property_id: 100,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        btc_destination: "mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn".into(),
        l1_height: 100,
        confirmations: 7,
    });
    assert!(
        dest_conflict.is_err(),
        "conflicting destination must be rejected"
    );

    let bundle = honest_bundle(other, burn);
    let claim = claim_payload(other, burn, bundle.compute_assert_root());
    let v = drive_verify(&mut engine, ClaimId([0xC1; 32]), &claim, &bundle);
    assert!(
        matches!(v, ClaimVerdict::Fraudulent { .. }),
        "burn bound to another instance must not clean-verify, got {v:?}"
    );
}

#[test]
fn rollback_of_nonowner_must_not_free_consumed_burn() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let owner = ClaimId([0xD1; 32]);
    let v = drive_verify(&mut engine, owner, &claim, &bundle);
    assert!(matches!(v, ClaimVerdict::Clean { .. }));
    assert_eq!(engine.consumed_burn(&burn), Some(owner));

    let later = ClaimId([0xD2; 32]);
    engine
        .observe_claim(later, &claim.encode().unwrap(), 300, 1_700_010_000)
        .unwrap();
    let after_window = 1_700_010_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 1;
    engine.expire_closed_windows(after_window);
    assert!(matches!(
        engine.claim(later).unwrap().state,
        ClaimState::WindowExpiredUnchallenged
    ));
    assert_eq!(
        engine.consumed_burn(&burn),
        Some(owner),
        "expiry of a later claim must not steal the owner's marker"
    );

    engine.rollback_to_height(250);
    assert!(engine.claim(later).is_none(), "later claim must be dropped");
    assert!(
        matches!(
            engine.claim(owner).unwrap().state,
            ClaimState::VerifiedClean { .. }
        ),
        "owner claim must survive the partial rollback"
    );
    assert_eq!(
        engine.consumed_burn(&burn),
        Some(owner),
        "rollback of a non-owner must not free the owner's burn"
    );

    let third = drive_verify(&mut engine, ClaimId([0xD3; 32]), &claim, &bundle);
    assert!(
        matches!(third, ClaimVerdict::Fraudulent { .. }),
        "third claim of the still-consumed burn must stay fraudulent, got {third:?}"
    );
}

#[test]
fn reorg_drop_of_nonowner_must_not_free_consumed_burn() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let owner = ClaimId([0xE1; 32]);
    assert!(matches!(
        drive_verify(&mut engine, owner, &claim, &bundle),
        ClaimVerdict::Clean { .. }
    ));

    let later = ClaimId([0xE2; 32]);
    engine
        .observe_claim(later, &claim.encode().unwrap(), 300, 1_700_010_000)
        .unwrap();
    engine.expire_closed_windows(1_700_010_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 1);
    assert_eq!(engine.consumed_burn(&burn), Some(owner));

    // Burn stays; dropping unrelated later state must not release the owner.
    engine.reorg_drop_burns_above(150);
    assert_eq!(
        engine.consumed_burn(&burn),
        Some(owner),
        "reorg_drop must not free a burn whose owner still stands"
    );

    // If the burn record itself is reorged away, the VerifiedClean owner is
    // reverted, but a surviving expired duplicate still stands on the burn.
    engine.reorg_drop_burns_above(50);
    assert!(
        engine.consumed_burn(&burn).is_some(),
        "reorg_drop must not free a burn while a surviving consuming claim stands"
    );
    assert!(!matches!(
        engine.claim(owner).unwrap().state,
        ClaimState::VerifiedClean { .. }
    ));
    assert!(matches!(
        engine.claim(later).unwrap().state,
        ClaimState::WindowExpiredUnchallenged
    ));
}

#[test]
fn owner_rollback_must_not_free_burn_while_expired_duplicate_survives() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());

    let owner = ClaimId([0x11; 32]);
    assert!(matches!(
        drive_verify(&mut engine, owner, &claim, &bundle),
        ClaimVerdict::Clean { .. }
    ));
    assert_eq!(engine.consumed_burn(&burn), Some(owner));

    let duplicate = ClaimId([0x22; 32]);
    engine
        .observe_claim(duplicate, &claim.encode().unwrap(), 150, 1_700_010_000)
        .unwrap();
    engine.expire_closed_windows(1_700_010_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 1);
    assert!(matches!(
        engine.claim(duplicate).unwrap().state,
        ClaimState::WindowExpiredUnchallenged
    ));

    // Owner confirmed at 200; duplicate at 150. Drop only the owner.
    engine.rollback_to_height(175);
    assert!(engine.claim(owner).is_none(), "owner claim must be dropped");
    assert!(matches!(
        engine.claim(duplicate).unwrap().state,
        ClaimState::WindowExpiredUnchallenged
    ));
    assert_eq!(
        engine.consumed_burn(&burn),
        Some(duplicate),
        "burn freed although a surviving window-expired claim stands on it"
    );

    let third = drive_verify(&mut engine, ClaimId([0x33; 32]), &claim, &bundle);
    assert!(
        matches!(third, ClaimVerdict::Fraudulent { .. }),
        "third claim must not clean-verify a burn whose expired duplicate still stands, got {third:?}"
    );
}

#[test]
fn owner_reorg_drop_must_not_free_burn_while_expired_duplicate_survives() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());

    let owner = ClaimId([0x44; 32]);
    assert!(matches!(
        drive_verify(&mut engine, owner, &claim, &bundle),
        ClaimVerdict::Clean { .. }
    ));
    let duplicate = ClaimId([0x55; 32]);
    engine
        .observe_claim(duplicate, &claim.encode().unwrap(), 150, 1_700_010_000)
        .unwrap();
    engine.expire_closed_windows(1_700_010_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 1);

    engine.reorg_drop_burns_above(50);
    assert!(!matches!(
        engine.claim(owner).unwrap().state,
        ClaimState::VerifiedClean { .. }
    ));
    assert_eq!(
        engine.consumed_burn(&burn),
        Some(duplicate),
        "reorg_drop freed the burn while the expired duplicate still stands"
    );
}

#[test]
fn owner_rollback_frees_burn_when_no_consuming_claim_survives() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let owner = ClaimId([0x66; 32]);
    assert!(matches!(
        drive_verify(&mut engine, owner, &claim, &bundle),
        ClaimVerdict::Clean { .. }
    ));
    engine.rollback_to_height(150);
    assert!(engine.claim(owner).is_none());
    assert!(
        engine.consumed_burn(&burn).is_none(),
        "burn may be freed only when no consuming claim survives"
    );
}

#[test]
fn expired_no_chunk_disproof_must_consume_standing_burn() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    engine
        .record_l1_peg_out(PegOutRecord {
            burn_txid: burn,
            instance_id: instance,
            property_id: 100,
            amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            btc_destination: DEST.into(),
            l1_height: 100,
            confirmations: 5,
        })
        .unwrap();
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let first = ClaimId([0x91; 32]);
    let v1 = drive_verify(&mut engine, first, &claim, &bundle);
    assert!(matches!(v1, ClaimVerdict::Fraudulent { .. }));
    assert!(matches!(
        engine.claim(first).unwrap().state,
        ClaimState::ClaimFraudNoChunkDisproof { .. }
    ));

    let after_window = 1_700_000_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 1;
    engine.expire_closed_windows(after_window);
    assert!(matches!(
        engine.claim(first).unwrap().state,
        ClaimState::ClaimFraudNoChunkDisproof {
            window_closed: true,
            ..
        }
    ));
    assert_eq!(
        engine.consumed_burn(&burn),
        Some(first),
        "window-closed no-chunk fraud must consume the standing burn"
    );

    engine
        .record_l1_peg_out(PegOutRecord {
            burn_txid: burn,
            instance_id: instance,
            property_id: 100,
            amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            btc_destination: DEST.into(),
            l1_height: 100,
            confirmations: 6,
        })
        .unwrap();
    let second = drive_verify(&mut engine, ClaimId([0x92; 32]), &claim, &bundle);
    assert!(
        matches!(second, ClaimVerdict::Fraudulent { .. }),
        "second claim clean-verified a burn whose no-chunk withdrawal stood: {second:?}"
    );
}

#[test]
fn no_chunk_disproof_window_close_unblocks_graceful_exit() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0x99; 32];
    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let id = ClaimId([0x93; 32]);
    let v = drive_verify(&mut engine, id, &claim, &bundle);
    assert!(matches!(v, ClaimVerdict::Fraudulent { .. }));
    engine.announce_graceful_exit(1_700_000_300).unwrap();
    let after_window = 1_700_000_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 1;
    let after_notice =
        1_700_000_300 + GRACEFUL_EXIT_MIN_WINDOWS * CLEMENTINE_CHALLENGE_WINDOW_SECS;
    let released = engine
        .complete_graceful_exit(after_window.max(after_notice))
        .expect("window-closed no-chunk fraud must not lock the watcher bond");
    assert_eq!(released, 50_000_000);
}

#[test]
fn expired_unbroadcast_disproof_must_consume_standing_burn() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    record_burn(&mut engine, burn);
    let mut bad = honest_bundle(instance, burn);
    bad.chunks[1].output_state = [0xEE; 32];
    let claim = claim_payload(instance, burn, bad.compute_assert_root());
    let id = ClaimId([0x94; 32]);
    let v = drive_verify(&mut engine, id, &claim, &bad);
    assert!(matches!(v, ClaimVerdict::Fraudulent { .. }));
    assert!(matches!(
        engine.claim(id).unwrap().state,
        ClaimState::DisproofReadyAwaitingHumanConfirm { .. }
    ));

    let after_window = 1_700_000_000 + CLEMENTINE_CHALLENGE_WINDOW_SECS + 1;
    engine.expire_closed_windows(after_window);
    assert_eq!(
        engine.consumed_burn(&burn),
        Some(id),
        "unbroadcast disproof whose window closed must consume the standing burn"
    );

    let honest = honest_bundle(instance, burn);
    let honest_claim = claim_payload(instance, burn, honest.compute_assert_root());
    let second = drive_verify(&mut engine, ClaimId([0x95; 32]), &honest_claim, &honest);
    assert!(
        matches!(second, ClaimVerdict::Fraudulent { .. }),
        "second claim clean-verified a burn whose unbroadcast challenge window closed: {second:?}"
    );
}

#[test]
fn conflicting_l1_height_and_confirmations_must_be_rejected() {
    let mut engine = engine();
    let instance = BridgeInstanceId([0xA1; 32]);
    let burn = [0xC3; 32];
    engine
        .record_l1_peg_out(PegOutRecord {
            burn_txid: burn,
            instance_id: instance,
            property_id: 100,
            amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            btc_destination: DEST.into(),
            l1_height: 500,
            confirmations: 6,
        })
        .unwrap();

    let lowered = engine.record_l1_peg_out(PegOutRecord {
        burn_txid: burn,
        instance_id: instance,
        property_id: 100,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        btc_destination: DEST.into(),
        l1_height: 100,
        confirmations: 6,
    });
    assert!(
        lowered.is_err(),
        "conflicting l1_height for same burn was accepted: {lowered:?}"
    );

    let fewer_confs = engine.record_l1_peg_out(PegOutRecord {
        burn_txid: burn,
        instance_id: instance,
        property_id: 100,
        amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
        btc_destination: DEST.into(),
        l1_height: 500,
        confirmations: 3,
    });
    assert!(
        fewer_confs.is_err(),
        "lower confirmation count must be rejected: {fewer_confs:?}"
    );

    engine
        .record_l1_peg_out(PegOutRecord {
            burn_txid: burn,
            instance_id: instance,
            property_id: 100,
            amount_sats: CLEMENTINE_DEFAULT_TRANCHE_SATS,
            btc_destination: DEST.into(),
            l1_height: 500,
            confirmations: 8,
        })
        .expect("identical record with more confirmations is chain progress");

    let bundle = honest_bundle(instance, burn);
    let claim = claim_payload(instance, burn, bundle.compute_assert_root());
    let v = drive_verify(&mut engine, ClaimId([0xF1; 32]), &claim, &bundle);
    assert!(
        matches!(v, ClaimVerdict::Fraudulent { .. }),
        "burn confirmed after the claim must stay unmatched, got {v:?}"
    );
}

#[test]
fn corrupt_consumed_burn_snapshot_is_refused() {
    let mut engine = engine();
    let path = std::env::temp_dir().join(format!("mcbc-bad-{}.bin", std::process::id()));
    std::fs::write(&path, b"not-a-snapshot").unwrap();
    assert!(engine.load_consumed_burns(&path).is_err());
    let _ = std::fs::remove_file(&path);
}

// Silence unused import if PublicStatusPayload is only used through engine.
#[allow(dead_code)]
fn _payload_ty(_: PublicStatusPayload) {}
