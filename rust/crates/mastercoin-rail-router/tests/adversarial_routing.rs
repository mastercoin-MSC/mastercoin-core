//! End-to-end and adversarial coverage for the trustless multi-rail router.

use mastercoin_rail_router::hash::hex_encode;
use mastercoin_rail_router::{
    required_bond, select_best_quote, AssetId, InboundEvent, IntentDirection, MultiRailKeyDeriver,
    OutboundRequest, PolicyEngine, PolicyRule, ProfileRailEntry, QuoteBook, QuoteRequest, Rail,
    RailAddress, ReceivePolicy, ReferenceKeyDeriver, RoutingDecision, SettlementBook,
    SettlementIntent, SettlementMode, SettlementOpen, SettlementState, SolverQuote,
    UniversalPaymentProfile,
};

fn seed() -> [u8; 32] {
    [0x42u8; 32]
}

fn deriver() -> ReferenceKeyDeriver {
    ReferenceKeyDeriver::new(&seed()).expect("seed")
}

fn modes_all() -> Vec<SettlementMode> {
    vec![
        SettlementMode::DirectAtomic,
        SettlementMode::TwoHopAtomic,
        SettlementMode::BondedSolverRfq,
    ]
}

fn rule(rail: Rail, receive: ReceivePolicy) -> PolicyRule {
    PolicyRule {
        rail,
        receive,
        min_amount: 1,
        max_amount: u128::MAX / 4,
        max_fee_bps: 75,
        max_quote_ttl_secs: 180,
        allowed_modes: modes_all(),
    }
}

fn xmr_subaddr(_d: &ReferenceKeyDeriver) -> RailAddress {
    RailAddress::parse(
        Rail::Monero,
        mastercoin_rail_router::addr::encode_monero_address(0x2a, &[0x11; 32], &[0x22; 32]),
        true,
    )
    .expect("xmr addr")
}

fn msc1_addr(_d: &ReferenceKeyDeriver) -> RailAddress {
    let mut pk = [0u8; 32];
    pk[0] = 1;
    let value = mastercoin_wire::unified_addr::encode_unified_address(
        mastercoin_wire::unified_addr::UnifiedNetwork::Mainnet,
        &mastercoin_wire::unified_addr::UnifiedReceiver::ShieldedStarkV0 { pk_hash: pk },
    )
    .expect("msc1");
    RailAddress::parse(Rail::MastercoinShielded, value, true).expect("msc addr")
}

fn btc_addr(_d: &ReferenceKeyDeriver) -> RailAddress {
    RailAddress::parse(
        Rail::BitcoinL1,
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        true,
    )
    .expect("btc addr")
}

fn eth_addr(_d: &ReferenceKeyDeriver) -> RailAddress {
    RailAddress::parse(
        Rail::EthereumErc20,
        "0x1111111111111111111111111111111111111111",
        true,
    )
    .expect("eth addr")
}

fn make_request(
    source_rail: Rail,
    source_sym: &str,
    target_rail: Rail,
    target_sym: &str,
    output: u128,
    dest: RailAddress,
    modes: Vec<SettlementMode>,
) -> QuoteRequest {
    let trustless_only = AssetId::new(source_rail.clone(), source_sym, true).is_ok()
        && AssetId::new(target_rail.clone(), target_sym, true).is_ok();
    let mut req = QuoteRequest {
        request_id: [0u8; 32],
        source_asset: AssetId::new(source_rail, source_sym, trustless_only).expect("src"),
        target_asset: AssetId::new(target_rail, target_sym, trustless_only).expect("dst"),
        output_amount: output,
        destination: dest,
        max_fee_bps: 75,
        max_quote_ttl_secs: 180,
        allowed_modes: modes,
        created_at: 1_000,
        trustless_only,
    };
    req.request_id = req.compute_request_id();
    req
}

fn make_quote(
    req: &QuoteRequest,
    solver: &str,
    input: u128,
    mode: SettlementMode,
    nonce: u8,
    bond: u128,
) -> SolverQuote {
    let mut q = SolverQuote {
        quote_id: [0u8; 32],
        request_id: req.request_id,
        solver_id: solver.to_string(),
        input_amount: input,
        output_amount: req.output_amount,
        fee_bps: 20,
        created_at: 1_000,
        expires_at: 1_120,
        settlement_mode: mode,
        solver_bond_amount: bond,
        nonce: [nonce; 32],
    };
    q.quote_id = q.compute_quote_id();
    q
}

fn settle(
    direction: IntentDirection,
    quote: SolverQuote,
    source: AssetId,
    target: AssetId,
    dest: RailAddress,
    preimage: &[u8],
) -> SettlementIntent {
    let trustless_only = source.validate(true).is_ok() && target.validate(true).is_ok();
    SettlementIntent::open(SettlementOpen {
        direction,
        quote,
        source_asset: source,
        target_asset: target,
        destination: dest,
        preimage: preimage.to_vec(),
        delivery_timeout_secs: 60,
        trustless_only,
        now_unix: 1_010,
    })
    .expect("open")
}

#[test]
fn scenario_xmr_to_msc1_three_receive_modes() {
    let d = deriver();
    let inbound = InboundEvent {
        rail: Rail::Monero,
        asset: AssetId::new(Rail::Monero, "XMR", true).unwrap(),
        amount: 5_000,
        now_unix: 1_000,
    };

    let hold =
        PolicyEngine::new(true, vec![rule(Rail::Monero, ReceivePolicy::HoldNative)]).unwrap();
    match hold.evaluate_inbound(&inbound) {
        RoutingDecision::HoldNative {
            rail,
            asset,
            amount,
        } => {
            assert_eq!(rail, Rail::Monero);
            assert_eq!(asset.symbol, "XMR");
            assert_eq!(amount, 5_000);
        }
        other => panic!("expected HoldNative, got {other:?}"),
    }

    let auto = PolicyEngine::new(
        true,
        vec![rule(
            Rail::Monero,
            ReceivePolicy::AutoConvert {
                target_rail: Rail::MastercoinShielded,
                target_asset: AssetId::new(Rail::MastercoinShielded, "MSC", true).unwrap(),
            },
        )],
    )
    .unwrap();
    match auto.evaluate_inbound(&inbound) {
        RoutingDecision::AutoConvert {
            target_rail,
            target_asset,
            ..
        } => {
            assert_eq!(target_rail, Rail::MastercoinShielded);
            assert_eq!(target_asset.symbol, "MSC");
        }
        other => panic!("expected AutoConvert, got {other:?}"),
    }

    let req = make_request(
        Rail::Monero,
        "XMR",
        Rail::MastercoinShielded,
        "MSC",
        4_900,
        msc1_addr(&d),
        modes_all(),
    );
    let bond = required_bond(req.output_amount).unwrap();
    let mut book = QuoteBook::new();
    book.insert(make_quote(
        &req,
        "solver-msc",
        5_000,
        SettlementMode::BondedSolverRfq,
        1,
        bond,
    ))
    .unwrap();
    let best = select_best_quote(&book, &req, 1_010).unwrap();
    let mut intent = settle(
        IntentDirection::Inbound,
        best,
        req.source_asset.clone(),
        req.target_asset.clone(),
        req.destination.clone(),
        b"xmr-to-msc",
    );
    intent.lock_input(1_010).unwrap();
    intent.deliver_output(b"xmr-to-msc", 1_020).unwrap();
    intent.finalize().unwrap();
    assert_eq!(intent.state, SettlementState::Finalized);

    let od = PolicyEngine::new(true, vec![rule(Rail::Monero, ReceivePolicy::OnDemand)]).unwrap();
    match od.evaluate_inbound(&inbound) {
        RoutingDecision::OnDemandHold { asset, .. } => assert_eq!(asset.symbol, "XMR"),
        other => panic!("expected OnDemandHold, got {other:?}"),
    }
}

#[test]
fn scenario_aleo_usdcx_to_native_xmr() {
    let d = deriver();
    let dest = xmr_subaddr(&d);
    assert!(dest.value.starts_with('8'));

    let engine = PolicyEngine::new(
        false,
        vec![rule(
            Rail::Aleo,
            ReceivePolicy::AutoConvert {
                target_rail: Rail::Monero,
                target_asset: AssetId::new(Rail::Monero, "XMR", true).unwrap(),
            },
        )],
    )
    .unwrap();
    let inbound = InboundEvent {
        rail: Rail::Aleo,
        asset: AssetId::new(Rail::Aleo, "USDCx", false).unwrap(),
        amount: 25_000_000,
        now_unix: 1_000,
    };
    assert!(matches!(
        engine.evaluate_inbound(&inbound),
        RoutingDecision::AutoConvert { .. }
    ));

    let req = make_request(
        Rail::Aleo,
        "USDCx",
        Rail::Monero,
        "XMR",
        10_000_000_000,
        dest.clone(),
        vec![
            SettlementMode::TwoHopAtomic,
            SettlementMode::BondedSolverRfq,
        ],
    );
    let bond = required_bond(req.output_amount).unwrap();
    let mut book = QuoteBook::new();
    book.insert(make_quote(
        &req,
        "solver-xmr",
        25_100_000,
        SettlementMode::BondedSolverRfq,
        7,
        bond,
    ))
    .unwrap();
    let best = select_best_quote(&book, &req, 1_005).unwrap();
    let mut intent = settle(
        IntentDirection::Inbound,
        best,
        req.source_asset.clone(),
        req.target_asset.clone(),
        dest,
        b"usdcx-to-xmr",
    );
    intent.lock_input(1_005).unwrap();
    intent.deliver_output(b"usdcx-to-xmr", 1_010).unwrap();
    intent.finalize().unwrap();
    assert_eq!(intent.destination.rail, Rail::Monero);
}

#[test]
fn scenario_outbound_xmr_to_btc_direct_and_xmr_to_usdt() {
    let d = deriver();
    let engine =
        PolicyEngine::new(true, vec![rule(Rail::Monero, ReceivePolicy::OnDemand)]).unwrap();

    let out_btc = OutboundRequest {
        source_rail: Rail::Monero,
        source_asset: AssetId::new(Rail::Monero, "XMR", true).unwrap(),
        source_amount: 2_000,
        target_rail: Rail::BitcoinL1,
        target_asset: AssetId::new(Rail::BitcoinL1, "BTC", true).unwrap(),
        exact_output: 50_000,
        preferred_mode: Some(SettlementMode::DirectAtomic),
        now_unix: 1_000,
    };
    match engine.evaluate_outbound(&out_btc) {
        RoutingDecision::RequestQuotes { allowed_modes, .. } => {
            assert_eq!(allowed_modes, vec![SettlementMode::DirectAtomic]);
        }
        other => panic!("expected RequestQuotes, got {other:?}"),
    }

    let req_btc = make_request(
        Rail::Monero,
        "XMR",
        Rail::BitcoinL1,
        "BTC",
        50_000,
        btc_addr(&d),
        vec![SettlementMode::DirectAtomic],
    );
    let mut book = QuoteBook::new();
    book.insert(make_quote(
        &req_btc,
        "adaptor-maker",
        2_000,
        SettlementMode::DirectAtomic,
        3,
        0,
    ))
    .unwrap();
    let best = select_best_quote(&book, &req_btc, 1_010).unwrap();
    let mut intent = settle(
        IntentDirection::Outbound,
        best,
        req_btc.source_asset.clone(),
        req_btc.target_asset.clone(),
        req_btc.destination.clone(),
        b"xmr-btc-adaptor",
    );
    intent.lock_input(1_010).unwrap();
    intent.deliver_output(b"xmr-btc-adaptor", 1_015).unwrap();
    intent.finalize().unwrap();

    let out_usdt = OutboundRequest {
        source_rail: Rail::Monero,
        source_asset: AssetId::new(Rail::Monero, "XMR", true).unwrap(),
        source_amount: 3_000,
        target_rail: Rail::EthereumErc20,
        target_asset: AssetId::new(Rail::EthereumErc20, "USDT", false).unwrap(),
        exact_output: 400_000_000,
        preferred_mode: None,
        now_unix: 1_000,
    };
    assert!(matches!(
        engine.evaluate_outbound(&out_usdt),
        RoutingDecision::Reject { .. }
    ));
    let issuer_engine =
        PolicyEngine::new(false, vec![rule(Rail::Monero, ReceivePolicy::OnDemand)]).unwrap();
    assert!(matches!(
        issuer_engine.evaluate_outbound(&out_usdt),
        RoutingDecision::RequestQuotes { .. }
    ));

    let req_two = make_request(
        Rail::Monero,
        "XMR",
        Rail::EthereumErc20,
        "USDT",
        400_000_000,
        eth_addr(&d),
        vec![SettlementMode::TwoHopAtomic],
    );
    let mut book2 = QuoteBook::new();
    book2
        .insert(make_quote(
            &req_two,
            "two-hop",
            3_000,
            SettlementMode::TwoHopAtomic,
            4,
            0,
        ))
        .unwrap();
    let q2 = select_best_quote(&book2, &req_two, 1_010).unwrap();
    let mut intent2 = settle(
        IntentDirection::Outbound,
        q2,
        req_two.source_asset.clone(),
        req_two.target_asset.clone(),
        req_two.destination.clone(),
        b"xmr-usdt-2hop",
    );
    intent2.lock_input(1_010).unwrap();
    intent2.deliver_output(b"xmr-usdt-2hop", 1_020).unwrap();
    intent2.finalize().unwrap();

    let req_rfq = make_request(
        Rail::Monero,
        "XMR",
        Rail::EthereumErc20,
        "USDT",
        400_000_000,
        eth_addr(&d),
        vec![SettlementMode::BondedSolverRfq],
    );
    let bond = required_bond(req_rfq.output_amount).unwrap();
    let mut book3 = QuoteBook::new();
    book3
        .insert(make_quote(
            &req_rfq,
            "bonded",
            3_050,
            SettlementMode::BondedSolverRfq,
            5,
            bond,
        ))
        .unwrap();
    let q3 = select_best_quote(&book3, &req_rfq, 1_010).unwrap();
    let mut intent3 = settle(
        IntentDirection::Outbound,
        q3,
        req_rfq.source_asset.clone(),
        req_rfq.target_asset.clone(),
        req_rfq.destination.clone(),
        b"xmr-usdt-rfq",
    );
    intent3.lock_input(1_010).unwrap();
    intent3.deliver_output(b"xmr-usdt-rfq", 1_020).unwrap();
    intent3.finalize().unwrap();
}

#[test]
fn adversarial_expired_underbond_replay_overflow_addresses_proof_state_unlinkability() {
    let d = deriver();

    // Expired quote acceptance.
    let req = make_request(
        Rail::Aleo,
        "USDCx",
        Rail::Monero,
        "XMR",
        1_000,
        xmr_subaddr(&d),
        vec![SettlementMode::BondedSolverRfq],
    );
    let bond = required_bond(1_000).unwrap();
    let live = make_quote(&req, "s", 1_100, SettlementMode::BondedSolverRfq, 11, bond);
    assert!(live.validate_against(&req, 1_120).is_err());
    let mut intent = settle(
        IntentDirection::Inbound,
        live.clone(),
        req.source_asset.clone(),
        req.target_asset.clone(),
        req.destination.clone(),
        b"p",
    );
    assert!(intent.lock_input(1_120).is_err());

    // Under-collateralized solver bond.
    let under = make_quote(
        &req,
        "cheap",
        1_050,
        SettlementMode::BondedSolverRfq,
        12,
        bond - 1,
    );
    assert!(under.validate_against(&req, 1_010).is_err());
    let mut book = QuoteBook::new();
    book.insert(under).unwrap();
    assert!(select_best_quote(&book, &req, 1_010).is_err());

    // Replay of spent quote / intent id.
    let mut book = QuoteBook::new();
    book.insert(live.clone()).unwrap();
    assert!(book.insert(live.clone()).is_err());
    book.mark_spent(&live.quote_id, &live.nonce).unwrap();
    assert!(select_best_quote(&book, &req, 1_010).is_err());

    let mut sbook = SettlementBook::new();
    let intent_ok = settle(
        IntentDirection::Inbound,
        live.clone(),
        req.source_asset.clone(),
        req.target_asset.clone(),
        req.destination.clone(),
        b"p",
    );
    let id = sbook.insert(intent_ok.clone()).unwrap();
    assert!(sbook.insert(intent_ok).is_err());
    {
        let i = sbook.get_mut(&id).unwrap();
        i.lock_input(1_010).unwrap();
        i.deliver_output(b"p", 1_011).unwrap();
        i.finalize().unwrap();
    }
    sbook.close_if_terminal(&id).unwrap();
    assert!(sbook.close_if_terminal(&id).is_err());

    // u128 overflow in fee/bond math.
    assert!(required_bond(u128::MAX).is_err());
    assert!(mastercoin_rail_router::fee_amount(u128::MAX, 10_000).is_err());
    let overflow_quote = make_quote(
        &req,
        "ovf",
        u128::MAX,
        SettlementMode::BondedSolverRfq,
        13,
        bond,
    );
    assert!(overflow_quote.validate_against(&req, 1_010).is_err());

    // Invalid / malformed rail addresses.
    assert!(RailAddress::parse(Rail::MastercoinShielded, "msc1short", true).is_err());
    assert!(RailAddress::parse(Rail::Monero, "9notxmr", true).is_err());
    assert!(RailAddress::parse(Rail::BitcoinL1, "bc1!!!", true).is_err());
    assert!(RailAddress::parse(Rail::EthereumErc20, "0xzz", true).is_err());
    assert!(RailAddress::parse(Rail::Aleo, "aleo0abc", true).is_err());
    assert!(AssetId::new(Rail::Monero, "wXMR", true).is_err());

    // Wrong preimage / proof hash.
    let mut bad_proof = settle(
        IntentDirection::Inbound,
        live.clone(),
        req.source_asset.clone(),
        req.target_asset.clone(),
        req.destination.clone(),
        b"correct",
    );
    bad_proof.lock_input(1_010).unwrap();
    assert!(bad_proof.deliver_output(b"incorrect", 1_011).is_err());
    assert_eq!(bad_proof.state, SettlementState::InputLocked);

    // State-machine skip / double-finalize / double-slash.
    let mut skip = settle(
        IntentDirection::Inbound,
        live.clone(),
        req.source_asset.clone(),
        req.target_asset.clone(),
        req.destination.clone(),
        b"correct",
    );
    assert!(skip.deliver_output(b"correct", 1_011).is_err());
    skip.lock_input(1_010).unwrap();
    skip.deliver_output(b"correct", 1_011).unwrap();
    skip.finalize().unwrap();
    assert!(skip.finalize().is_err());

    let slash_quote = make_quote(
        &req,
        "slashme",
        1_100,
        SettlementMode::BondedSolverRfq,
        14,
        bond,
    );
    let mut slash = settle(
        IntentDirection::Inbound,
        slash_quote,
        req.source_asset.clone(),
        req.target_asset.clone(),
        req.destination.clone(),
        b"correct",
    );
    slash.lock_input(1_010).unwrap();
    slash.mark_default(1_010 + 60).unwrap();
    assert_eq!(slash.slash_solver().unwrap(), bond);
    assert!(slash.slash_solver().is_err());
    slash.refund().unwrap();
    assert_eq!(slash.state, SettlementState::Refunded);

    // Cross-rail subaddress unlinkability.
    let xmr0 = d.derive_rail_material(&Rail::Monero, 0).unwrap();
    let xmr1 = d.derive_rail_material(&Rail::Monero, 1).unwrap();
    let btc = d.derive_rail_material(&Rail::BitcoinL1, 0).unwrap();
    let eth = d.derive_rail_material(&Rail::EthereumErc20, 0).unwrap();
    let aleo = d.derive_rail_material(&Rail::Aleo, 0).unwrap();
    let msc = d
        .derive_rail_material(&Rail::MastercoinShielded, 0)
        .unwrap();
    assert_ne!(xmr0.public_descriptor, xmr1.public_descriptor);
    assert_ne!(xmr0.spend_secret, btc.spend_secret);
    assert_ne!(btc.spend_secret, eth.spend_secret);
    assert_ne!(eth.spend_secret, aleo.spend_secret);
    assert_ne!(aleo.spend_secret, msc.spend_secret);
    assert_ne!(xmr1.public_descriptor, btc.spend_secret);
    assert_ne!(msc.public_descriptor, xmr0.view_secret);

    let profile = UniversalPaymentProfile::new(
        d.identity_fingerprint(),
        Some(msc1_addr(&d).value),
        true,
        vec![ProfileRailEntry {
            address: xmr_subaddr(&d),
            policy: ReceivePolicy::HoldNative,
            descriptor_hex: hex_encode(&xmr1.public_descriptor),
        }],
    )
    .unwrap();
    let card = profile.to_contact_card();
    assert!(card.starts_with("mscprofile1"));
    assert!(!profile.to_canonical_json().contains("42424242"));
}

#[test]
fn qa_blockers_placeholder_refund_single_use_allowlist_checksums() {
    let d = deriver();
    let material = d.derive_rail_material(&Rail::EthereumErc20, 0).unwrap();
    assert!(mastercoin_rail_router::descriptor_receive_address(&material).is_err());
    let dbg = format!("{material:?}");
    assert!(dbg.contains("[redacted]"));

    let req = make_request(
        Rail::Aleo,
        "USDCx",
        Rail::Monero,
        "XMR",
        1_000,
        xmr_subaddr(&d),
        vec![SettlementMode::BondedSolverRfq],
    );
    let bond = required_bond(1_000).unwrap();
    let live = make_quote(&req, "s", 1_100, SettlementMode::BondedSolverRfq, 21, bond);
    let intent_a = settle(
        IntentDirection::Inbound,
        live.clone(),
        req.source_asset.clone(),
        req.target_asset.clone(),
        req.destination.clone(),
        b"p",
    );
    let mut intent_b = intent_a.clone();
    intent_b.destination = RailAddress::parse(
        Rail::Monero,
        mastercoin_rail_router::addr::encode_monero_address(0x2a, &[0x33; 32], &[0x44; 32]),
        true,
    )
    .unwrap();
    intent_b.intent_id = [0x55u8; 32];
    let mut book = SettlementBook::new();
    book.insert(intent_a.clone()).unwrap();
    assert!(book.insert(intent_b).is_err());

    let mut early = intent_a;
    assert!(early.lock_input(999).is_err());

    let req_btc = make_request(
        Rail::Monero,
        "XMR",
        Rail::BitcoinL1,
        "BTC",
        50_000,
        btc_addr(&d),
        vec![SettlementMode::DirectAtomic],
    );
    let q = make_quote(
        &req_btc,
        "adaptor",
        2_000,
        SettlementMode::DirectAtomic,
        22,
        0,
    );
    let mut atomic = settle(
        IntentDirection::Outbound,
        q,
        req_btc.source_asset.clone(),
        req_btc.target_asset.clone(),
        req_btc.destination.clone(),
        b"atomic",
    );
    atomic.lock_input(1_010).unwrap();
    atomic.mark_default(1_070).unwrap();
    atomic.refund().unwrap();
    assert_eq!(atomic.state, SettlementState::Refunded);

    assert!(AssetId::new(Rail::EthereumErc20, "wUSDC", true).is_err());
    assert!(RailAddress::parse(
        Rail::BitcoinLightning,
        format!("lnbc{}", "!".repeat(40)),
        true
    )
    .is_err());
    assert!(RailAddress::parse(Rail::Monero, format!("8{}", "A".repeat(105)), true).is_err());
    assert!(RailAddress::parse(
        Rail::MastercoinShielded,
        format!("msc1{}", "q".repeat(58)),
        true
    )
    .is_err());
}
