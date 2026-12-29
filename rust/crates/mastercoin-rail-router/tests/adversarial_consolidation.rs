//! Adversarial coverage for the consolidation planner and tracker.
//! The planner never broadcasts, signs, or marks a leg done without evidence.

use mastercoin_rail_router::{
    plan_consolidation, required_bond, AssetId, ConsolidationLimits, ConsolidationQuote,
    ConsolidationTarget, DestinationBinding, Holding, HoldingAccess, IntentDirection, LegAction,
    LegEvidence, LegExecState, Network, PlanExecution, PlanRequest, PolicyEngine, PolicyRule,
    QuoteRequest, Rail, RailAddress, ReceivePolicy, SettlementIntent, SettlementMode,
    SettlementOpen, SkipReason, SolverQuote, MSC_PROPERTY_ID,
};

fn owner() -> [u8; 32] {
    [0x11u8; 32]
}

fn msc1_with(pk0: u8) -> RailAddress {
    let mut pk = [0u8; 32];
    pk[0] = pk0;
    let value = mastercoin_wire::unified_addr::encode_unified_address(
        mastercoin_wire::unified_addr::UnifiedNetwork::Mainnet,
        &mastercoin_wire::unified_addr::UnifiedReceiver::ShieldedStarkV0 { pk_hash: pk },
    )
    .expect("msc1");
    RailAddress::parse(Rail::MastercoinShielded, value, false).unwrap()
}

fn msc1() -> RailAddress {
    msc1_with(1)
}

fn xmr_addr() -> RailAddress {
    RailAddress::parse(
        Rail::Monero,
        mastercoin_rail_router::addr::encode_monero_address(0x12, &[0x11; 32], &[0x22; 32]),
        false,
    )
    .unwrap()
}

fn susd_target() -> ConsolidationTarget {
    ConsolidationTarget {
        rail: Rail::MastercoinShielded,
        network: Network::Mainnet,
        asset: AssetId::new(Rail::MastercoinShielded, "SUSD", false).unwrap(),
        destination: msc1(),
        owner_id: owner(),
        destination_wallet_id: Some("dest".into()),
        property_id: Some(9001),
    }
}

fn xmr_target() -> ConsolidationTarget {
    ConsolidationTarget {
        rail: Rail::Monero,
        network: Network::Mainnet,
        asset: AssetId::new(Rail::Monero, "XMR", true).unwrap(),
        destination: xmr_addr(),
        owner_id: owner(),
        destination_wallet_id: Some("dest".into()),
        property_id: None,
    }
}

fn binding() -> DestinationBinding {
    DestinationBinding {
        owner_id: owner(),
        addresses: vec![msc1(), xmr_addr()],
    }
}

fn limits() -> ConsolidationLimits {
    ConsolidationLimits {
        min_received: 1,
        max_total_fee: 50_000,
        max_slippage_bps: 150,
        expiry_unix: 5_000,
        dust_threshold: 100,
        now_unix: 1_000,
    }
}

fn holding(
    wallet: &str,
    rail: Rail,
    symbol: &str,
    amount: u128,
    property_id: Option<u32>,
) -> Holding {
    Holding {
        wallet_id: wallet.into(),
        rail: rail.clone(),
        network: Network::Mainnet,
        asset: AssetId::new(rail, symbol, false).unwrap(),
        amount,
        access: HoldingAccess::Spendable,
        frozen: false,
        property_id,
        move_fee: 1,
    }
}

struct QuoteSpec<'a> {
    source_rail: Rail,
    source_sym: &'a str,
    target_rail: Rail,
    target_sym: &'a str,
    dest: RailAddress,
    input: u128,
    output: u128,
    nonce: u8,
    wallet: &'a str,
}

fn quote_to_susd(
    source_rail: Rail,
    source_sym: &str,
    input: u128,
    output: u128,
    nonce: u8,
    wallet: &str,
) -> ConsolidationQuote {
    quote_from(QuoteSpec {
        source_rail,
        source_sym,
        target_rail: Rail::MastercoinShielded,
        target_sym: "SUSD",
        dest: msc1(),
        input,
        output,
        nonce,
        wallet,
    })
}

fn quote_from(spec: QuoteSpec<'_>) -> ConsolidationQuote {
    let mut req = QuoteRequest {
        request_id: [0u8; 32],
        source_asset: AssetId::new(spec.source_rail, spec.source_sym, false).unwrap(),
        target_asset: AssetId::new(spec.target_rail, spec.target_sym, false).unwrap(),
        output_amount: spec.output,
        destination: spec.dest,
        max_fee_bps: 75,
        max_quote_ttl_secs: 180,
        allowed_modes: vec![SettlementMode::BondedSolverRfq],
        created_at: 1_000,
        trustless_only: false,
    };
    req.request_id = req.compute_request_id();
    let mut q = SolverQuote {
        quote_id: [0u8; 32],
        request_id: req.request_id,
        solver_id: format!("solver-{}", spec.nonce),
        input_amount: spec.input,
        output_amount: spec.output,
        fee_bps: 10,
        created_at: 1_000,
        expires_at: 1_150,
        settlement_mode: SettlementMode::BondedSolverRfq,
        solver_bond_amount: required_bond(spec.output).unwrap(),
        nonce: [spec.nonce; 32],
    };
    q.quote_id = q.compute_quote_id();
    ConsolidationQuote {
        request: req,
        quote: q,
        network: Network::Mainnet,
        source_wallet_id: spec.wallet.into(),
        source_property_id: if spec.source_sym.eq_ignore_ascii_case("MSC") {
            Some(mastercoin_rail_router::MSC_PROPERTY_ID)
        } else {
            None
        },
        reference_output: spec.output,
    }
}

fn plan_susd(
    holdings: &[Holding],
    quotes: &[ConsolidationQuote],
) -> Result<mastercoin_rail_router::ConsolidationPlan, mastercoin_rail_router::RouterError> {
    plan_consolidation(&PlanRequest {
        holdings,
        target: &susd_target(),
        quotes,
        limits: &limits(),
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
}

fn finalized_intent(
    quote: &ConsolidationQuote,
    source: AssetId,
    target: AssetId,
    dest: RailAddress,
    preimage: &[u8],
) -> SettlementIntent {
    let mut intent = SettlementIntent::open(SettlementOpen {
        direction: IntentDirection::Outbound,
        quote: quote.quote.clone(),
        request: quote.request.clone(),
        source_asset: source,
        target_asset: target,
        destination: dest,
        preimage: preimage.to_vec(),
        delivery_timeout_secs: 30,
        trustless_only: false,
        now_unix: 1_010,
    })
    .unwrap();
    intent.lock_input(1_010).unwrap();
    intent.deliver_output(preimage, 1_011).unwrap();
    intent.finalize().unwrap();
    intent
}

#[test]
fn mixed_example_btc_msc_usdt_xmr_to_caller_supplied_susd() {
    let holdings = vec![
        holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None),
        holding(
            "w-msc",
            Rail::MastercoinShielded,
            "MSC",
            8_000,
            Some(MSC_PROPERTY_ID),
        ),
        holding("w-usdt", Rail::EthereumErc20, "USDT", 5_000_000, None),
        holding("w-xmr", Rail::Monero, "XMR", 3_000_000, None),
    ];
    let quotes = vec![
        quote_to_susd(Rail::BitcoinL1, "BTC", 250_000, 90_000, 1, "w-btc"),
        quote_to_susd(Rail::MastercoinShielded, "MSC", 8_000, 7_000, 2, "w-msc"),
        quote_to_susd(Rail::EthereumErc20, "USDT", 5_000_000, 50_000, 3, "w-usdt"),
        quote_to_susd(Rail::Monero, "XMR", 3_000_000, 40_000, 4, "w-xmr"),
    ];
    let planned = plan_susd(&holdings, &quotes).unwrap();
    let symbols: Vec<_> = planned
        .legs
        .iter()
        .map(|l| l.asset.symbol.as_str())
        .collect();
    let msc = symbols.iter().position(|s| *s == "MSC").unwrap();
    let btc = symbols.iter().position(|s| *s == "BTC").unwrap();
    assert!(msc < btc, "MSC must be planned before the BTC fee sweep");
    assert!(planned
        .legs
        .iter()
        .all(|l| matches!(l.action, LegAction::Convert { .. })));
    assert_eq!(planned.target.property_id, Some(9001));
    assert_eq!(planned.total_fee, 187);
}

#[test]
fn native_xmr_target_keeps_xmr_and_moves_other_xmr_wallet() {
    let holdings = vec![
        holding("dest", Rail::Monero, "XMR", 1_000, None),
        holding("w-xmr-2", Rail::Monero, "XMR", 2_000, None),
        holding("w-btc", Rail::BitcoinL1, "BTC", 80_000, None),
    ];
    let quotes = vec![quote_from(QuoteSpec {
        source_rail: Rail::BitcoinL1,
        source_sym: "BTC",
        target_rail: Rail::Monero,
        target_sym: "XMR",
        dest: xmr_addr(),
        input: 80_000,
        output: 1_500,
        nonce: 8,
        wallet: "w-btc",
    })];
    let planned = plan_consolidation(&PlanRequest {
        holdings: &holdings,
        target: &xmr_target(),
        quotes: &quotes,
        limits: &limits(),
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .unwrap();
    let dest_leg = planned.legs.iter().find(|l| l.wallet_id == "dest").unwrap();
    let other = planned
        .legs
        .iter()
        .find(|l| l.wallet_id == "w-xmr-2")
        .unwrap();
    assert!(matches!(dest_leg.action, LegAction::Keep));
    assert!(matches!(other.action, LegAction::Move { .. }));
}

#[test]
fn adversarial_rejects_cross_network_expired_duplicate_quote_reuse_and_unbound_dest() {
    let mut foreign = holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None);
    foreign.network = Network::Signet;
    let quotes = vec![quote_to_susd(
        Rail::BitcoinL1,
        "BTC",
        250_000,
        90_000,
        1,
        "w-btc",
    )];
    assert!(plan_susd(&[foreign], &quotes).is_err());

    let h = holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None);
    let mut expired = quotes.clone();
    expired[0].quote.expires_at = 999;
    expired[0].quote.quote_id = expired[0].quote.compute_quote_id();
    assert!(plan_susd(std::slice::from_ref(&h), &expired).is_err());

    assert!(plan_susd(&[h.clone(), h.clone()], &quotes).is_err());

    let dup_quotes = vec![quotes[0].clone(), quotes[0].clone()];
    assert!(plan_susd(std::slice::from_ref(&h), &dup_quotes).is_err());

    let mut unbound = susd_target();
    unbound.destination = msc1_with(2);
    assert!(plan_consolidation(&PlanRequest {
        holdings: std::slice::from_ref(&h),
        target: &unbound,
        quotes: &quotes,
        limits: &limits(),
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .is_err());

    let mut attacker_owner = susd_target();
    attacker_owner.owner_id = [0x22u8; 32];
    assert!(plan_consolidation(&PlanRequest {
        holdings: &[h],
        target: &attacker_owner,
        quotes: &quotes,
        limits: &limits(),
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .is_err());
}

#[test]
fn adversarial_slippage_fee_cap_overflow_and_wrapped_asset() {
    let h = holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None);
    let mut slipped = quote_to_susd(Rail::BitcoinL1, "BTC", 250_000, 90_000, 1, "w-btc");
    slipped.reference_output = 120_000;
    let planned = plan_susd(std::slice::from_ref(&h), &[slipped]).unwrap();
    assert!(matches!(
        planned.legs[0].action,
        LegAction::Skip {
            reason: SkipReason::NoRoute
        }
    ));

    let mut tight = limits();
    tight.max_total_fee = 1;
    let quotes = vec![quote_to_susd(
        Rail::BitcoinL1,
        "BTC",
        250_000,
        90_000,
        2,
        "w-btc",
    )];
    assert!(plan_consolidation(&PlanRequest {
        holdings: std::slice::from_ref(&h),
        target: &susd_target(),
        quotes: &quotes,
        limits: &tight,
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .is_err());

    let huge_out = u128::MAX / 2 + 100;
    let h1 = holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None);
    let h2 = holding("w-xmr", Rail::Monero, "XMR", 3_000_000, None);
    let mut q1 = quote_to_susd(Rail::BitcoinL1, "BTC", 250_000, 90_000, 21, "w-btc");
    q1.request.output_amount = huge_out;
    q1.request.allowed_modes = vec![SettlementMode::DirectAtomic];
    q1.request.request_id = q1.request.compute_request_id();
    q1.quote.request_id = q1.request.request_id;
    q1.quote.output_amount = huge_out;
    q1.quote.settlement_mode = SettlementMode::DirectAtomic;
    q1.quote.solver_bond_amount = 0;
    q1.quote.quote_id = q1.quote.compute_quote_id();
    q1.reference_output = huge_out;
    let mut q2 = quote_to_susd(Rail::Monero, "XMR", 3_000_000, 90_000, 22, "w-xmr");
    q2.request.output_amount = huge_out;
    q2.request.allowed_modes = vec![SettlementMode::DirectAtomic];
    q2.request.request_id = q2.request.compute_request_id();
    q2.quote.request_id = q2.request.request_id;
    q2.quote.output_amount = huge_out;
    q2.quote.settlement_mode = SettlementMode::DirectAtomic;
    q2.quote.solver_bond_amount = 0;
    q2.quote.quote_id = q2.quote.compute_quote_id();
    q2.reference_output = huge_out;
    let mut wide = limits();
    wide.max_total_fee = u128::MAX;
    wide.min_received = 1;
    assert!(plan_consolidation(&PlanRequest {
        holdings: &[h1, h2],
        target: &susd_target(),
        quotes: &[q1, q2],
        limits: &wide,
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .is_err());

    assert!(AssetId::new(Rail::Monero, "wXMR", true).is_err());
    let wrapped = Holding {
        wallet_id: "w-wrap".into(),
        rail: Rail::Monero,
        network: Network::Mainnet,
        asset: AssetId {
            rail: Rail::Monero,
            symbol: "wXMR".into(),
        },
        amount: 5_000,
        access: HoldingAccess::Spendable,
        frozen: false,
        property_id: None,
        move_fee: 0,
    };
    assert!(plan_susd(&[wrapped], &[]).is_err());
}

#[test]
fn tracker_rejects_unfinalized_wrong_dest_and_tampered_plan_hash() {
    let holdings = vec![holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let quotes = vec![quote_to_susd(
        Rail::BitcoinL1,
        "BTC",
        250_000,
        90_000,
        5,
        "w-btc",
    )];
    let planned = plan_susd(&holdings, &quotes).unwrap();
    let mut exec = PlanExecution::start(&planned).unwrap();

    let mut quoted = SettlementIntent::open(SettlementOpen {
        direction: IntentDirection::Outbound,
        quote: quotes[0].quote.clone(),
        request: quotes[0].request.clone(),
        source_asset: holdings[0].asset.clone(),
        target_asset: planned.target.asset.clone(),
        destination: planned.target.destination.clone(),
        preimage: b"p".to_vec(),
        delivery_timeout_secs: 30,
        trustless_only: false,
        now_unix: 1_010,
    })
    .unwrap();
    assert!(exec
        .record_evidence(
            &planned,
            0,
            &LegEvidence::Settlement {
                intent: Box::new(quoted.clone()),
                delivered_amount: 89_997,
                preimage: b"p".to_vec(),
            },
            1_010,
        )
        .is_err());

    quoted.lock_input(1_010).unwrap();
    quoted.deliver_output(b"p", 1_011).unwrap();
    assert!(exec
        .record_evidence(
            &planned,
            0,
            &LegEvidence::Settlement {
                intent: Box::new(quoted.clone()),
                delivered_amount: 89_997,
                preimage: b"p".to_vec(),
            },
            1_012,
        )
        .is_err());

    let mut wrong_dest = planned.clone();
    wrong_dest.plan_hash[0] ^= 0xff;
    assert!(PlanExecution::start(&wrong_dest).is_err());

    let intent = finalized_intent(
        &quotes[0],
        holdings[0].asset.clone(),
        planned.target.asset.clone(),
        planned.target.destination.clone(),
        b"p",
    );
    assert!(exec
        .record_evidence(
            &planned,
            0,
            &LegEvidence::Settlement {
                intent: Box::new(intent.clone()),
                delivered_amount: 89_997,
                preimage: b"p".to_vec(),
            },
            1_013,
        )
        .is_err());
    assert!(matches!(exec.states()[0], LegExecState::Pending));
}

#[test]
fn resume_and_partial_failure_keep_completed_work() {
    let holdings = vec![
        holding("w-a", Rail::MastercoinShielded, "SUSD", 5_000, Some(9001)),
        holding("w-b", Rail::MastercoinShielded, "SUSD", 6_000, Some(9001)),
    ];
    let planned = plan_susd(&holdings, &[]).unwrap();
    let mut exec = PlanExecution::start(&planned).unwrap();
    let done_idx = planned.legs[0].index;
    let fail_idx = planned.legs[1].index;
    let evidence = LegEvidence::SameRailTransfer {
        txid: [3u8; 32],
        delivered_amount: planned.legs[0].amount - 1,
        destination: msc1(),
        confirmations: 1,
    };
    exec.record_evidence(&planned, done_idx, &evidence, 1_020)
        .unwrap();
    let snapshot = exec.states().to_vec();
    let mut resumed =
        PlanExecution::resume(&planned, snapshot, &[(done_idx, evidence)], 1_020).unwrap();
    let partial = resumed
        .fail_leg(&planned, fail_idx, "no delivery proof")
        .unwrap();
    assert_eq!(partial.completed, vec![done_idx]);
    assert_eq!(partial.failed, vec![fail_idx]);
    assert!(partial.pending.is_empty());
}

#[test]
fn one_unbound_quote_cannot_spend_two_holdings() {
    let holdings = vec![
        holding("w-a", Rail::BitcoinL1, "BTC", 250_000, None),
        holding("w-b", Rail::BitcoinL1, "BTC", 250_000, None),
    ];
    let mut quote = quote_to_susd(Rail::BitcoinL1, "BTC", 250_000, 90_000, 11, "");
    quote.source_wallet_id.clear();
    let planned = plan_susd(&holdings, &[quote]).unwrap();
    let converts = planned
        .legs
        .iter()
        .filter(|l| matches!(l.action, LegAction::Convert { .. }))
        .count();
    let skipped = planned
        .legs
        .iter()
        .filter(|l| {
            matches!(
                l.action,
                LegAction::Skip {
                    reason: SkipReason::NoRoute
                }
            )
        })
        .count();
    assert_eq!(converts, 1);
    assert_eq!(skipped, 1);
}

#[test]
fn move_requires_confirmed_same_rail_evidence() {
    let holdings = vec![holding(
        "w-other",
        Rail::MastercoinShielded,
        "SUSD",
        5_000,
        Some(9001),
    )];
    let planned = plan_susd(&holdings, &[]).unwrap();
    assert!(matches!(planned.legs[0].action, LegAction::Move { .. }));
    let mut exec = PlanExecution::start(&planned).unwrap();
    assert!(exec
        .record_evidence(
            &planned,
            0,
            &LegEvidence::SameRailTransfer {
                txid: [0u8; 32],
                delivered_amount: 4_999,
                destination: msc1(),
                confirmations: 1,
            },
            1_010,
        )
        .is_err());
    assert!(exec
        .record_evidence(
            &planned,
            0,
            &LegEvidence::SameRailTransfer {
                txid: [9u8; 32],
                delivered_amount: 4_999,
                destination: msc1(),
                confirmations: 0,
            },
            1_010,
        )
        .is_err());
    exec.record_evidence(
        &planned,
        0,
        &LegEvidence::SameRailTransfer {
            txid: [9u8; 32],
            delivered_amount: 4_999,
            destination: msc1(),
            confirmations: 1,
        },
        1_011,
    )
    .unwrap();
}

#[test]
fn msc_property_id_none_and_some_one_are_the_same_holding() {
    let mut bare = holding("w-msc", Rail::MastercoinShielded, "MSC", 8_000, None);
    let tagged = holding(
        "w-msc",
        Rail::MastercoinShielded,
        "MSC",
        8_000,
        Some(MSC_PROPERTY_ID),
    );
    let quotes = vec![quote_to_susd(
        Rail::MastercoinShielded,
        "MSC",
        8_000,
        7_000,
        2,
        "w-msc",
    )];
    assert!(plan_susd(&[bare.clone(), tagged.clone()], &quotes).is_err());

    let mut msc_target = susd_target();
    msc_target.asset = AssetId::new(Rail::MastercoinShielded, "MSC", false).unwrap();
    msc_target.property_id = Some(MSC_PROPERTY_ID);
    bare.wallet_id = "dest".into();
    let planned = plan_consolidation(&PlanRequest {
        holdings: std::slice::from_ref(&bare),
        target: &msc_target,
        quotes: &[],
        limits: &limits(),
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .unwrap();
    assert_eq!(planned.legs[0].property_id, Some(MSC_PROPERTY_ID));
    assert!(matches!(planned.legs[0].action, LegAction::Keep));
}

#[test]
fn convert_rejects_forged_finalized_intent_and_mismatched_quote_terms() {
    let holdings = vec![holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let quotes = vec![quote_to_susd(
        Rail::BitcoinL1,
        "BTC",
        250_000,
        90_000,
        5,
        "w-btc",
    )];
    let planned = plan_susd(&holdings, &quotes).unwrap();
    let mut exec = PlanExecution::start(&planned).unwrap();

    let forged = SettlementIntent {
        intent_id: [0u8; 32],
        direction: IntentDirection::Outbound,
        quote: quotes[0].quote.clone(),
        source_asset: holdings[0].asset.clone(),
        target_asset: planned.target.asset.clone(),
        destination: planned.target.destination.clone(),
        expected_proof_hash: [0u8; 32],
        state: mastercoin_rail_router::SettlementState::Finalized,
        input_locked_at: None,
        delivery_timeout_secs: 30,
        slashed_amount: 0,
    };
    assert!(exec
        .record_evidence(
            &planned,
            0,
            &LegEvidence::Settlement {
                intent: Box::new(forged),
                delivered_amount: 89_997,
                preimage: Vec::new(),
            },
            1_010,
        )
        .is_err());

    let mut intent = finalized_intent(
        &quotes[0],
        holdings[0].asset.clone(),
        planned.target.asset.clone(),
        planned.target.destination.clone(),
        b"p",
    );
    intent.source_asset = AssetId::new(Rail::Monero, "XMR", false).unwrap();
    assert!(exec
        .record_evidence(
            &planned,
            0,
            &LegEvidence::Settlement {
                intent: Box::new(intent.clone()),
                delivered_amount: 89_997,
                preimage: b"p".to_vec(),
            },
            1_011,
        )
        .is_err());

    intent.source_asset = holdings[0].asset.clone();
    intent.quote.input_amount = 1;
    intent.quote.quote_id = intent.quote.compute_quote_id();
    assert!(exec
        .record_evidence(
            &planned,
            0,
            &LegEvidence::Settlement {
                intent: Box::new(intent),
                delivered_amount: 89_997,
                preimage: b"p".to_vec(),
            },
            1_012,
        )
        .is_err());
}

#[test]
fn one_txid_cannot_complete_two_move_legs() {
    let holdings = vec![
        holding("w-a", Rail::MastercoinShielded, "SUSD", 5_000, Some(9001)),
        holding("w-b", Rail::MastercoinShielded, "SUSD", 5_000, Some(9001)),
    ];
    let planned = plan_susd(&holdings, &[]).unwrap();
    assert_eq!(planned.legs.len(), 2);
    let mut exec = PlanExecution::start(&planned).unwrap();
    let evidence = LegEvidence::SameRailTransfer {
        txid: [7u8; 32],
        delivered_amount: 4_999,
        destination: msc1(),
        confirmations: 1,
    };
    exec.record_evidence(&planned, planned.legs[0].index, &evidence, 1_010)
        .unwrap();
    assert!(exec
        .record_evidence(&planned, planned.legs[1].index, &evidence, 1_011)
        .is_err());
}

#[test]
fn min_received_uses_net_of_target_fee() {
    let holdings = vec![holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let quote = quote_to_susd(Rail::BitcoinL1, "BTC", 250_000, 90_000, 5, "w-btc");
    let mut lim = limits();
    // 10 bps on 250_000 input is 250 source units; at 90_000/250_000 that is 90 target units.
    lim.min_received = 89_911;
    assert!(plan_consolidation(&PlanRequest {
        holdings: &holdings,
        target: &susd_target(),
        quotes: &[quote],
        limits: &lim,
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .is_err());
}

#[test]
fn zero_fee_target_units_cannot_hide_quote_fee_bps() {
    let holdings = vec![holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let mut quote = quote_to_susd(Rail::BitcoinL1, "BTC", 250_000, 90_000, 5, "w-btc");
    quote.quote.fee_bps = 75;
    quote.quote.quote_id = quote.quote.compute_quote_id();
    let mut lim = limits();
    lim.max_total_fee = 0;
    assert!(plan_consolidation(&PlanRequest {
        holdings: &holdings,
        target: &susd_target(),
        quotes: &[quote],
        limits: &lim,
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .is_err());
}

#[test]
fn self_consistent_forged_finalized_intent_cannot_complete_convert() {
    let holdings = vec![holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let quotes = vec![quote_to_susd(
        Rail::BitcoinL1,
        "BTC",
        250_000,
        90_000,
        5,
        "w-btc",
    )];
    let planned = plan_susd(&holdings, &quotes).unwrap();
    let mut exec = PlanExecution::start(&planned).unwrap();

    // Open a real intent, then mark it Finalized without lock/deliver/finalize.
    let mut forged = SettlementIntent::open(SettlementOpen {
        direction: IntentDirection::Outbound,
        quote: quotes[0].quote.clone(),
        request: quotes[0].request.clone(),
        source_asset: holdings[0].asset.clone(),
        target_asset: planned.target.asset.clone(),
        destination: planned.target.destination.clone(),
        preimage: b"forged-preimage".to_vec(),
        delivery_timeout_secs: 30,
        trustless_only: false,
        now_unix: 1_010,
    })
    .unwrap();
    forged.state = mastercoin_rail_router::SettlementState::Finalized;
    forged.input_locked_at = Some(1_010);
    let net = match planned.legs[0].action {
        LegAction::Convert {
            expected_received, ..
        } => expected_received,
        _ => panic!("expected convert"),
    };
    assert!(exec
        .record_evidence(
            &planned,
            0,
            &LegEvidence::Settlement {
                intent: Box::new(forged),
                delivered_amount: net,
                preimage: b"forged-preimage".to_vec(),
            },
            1_011,
        )
        .is_err());
    assert!(matches!(exec.states()[0], LegExecState::Pending));
}

#[test]
fn under_declared_nonzero_fee_cannot_bypass_fee_cap() {
    let holdings = vec![holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let mut quote = quote_to_susd(Rail::BitcoinL1, "BTC", 250_000, 90_000, 5, "w-btc");
    quote.quote.fee_bps = 75;
    quote.quote.quote_id = quote.quote.compute_quote_id();
    assert_eq!(
        mastercoin_rail_router::quote_target_fee(&quote.quote).unwrap(),
        675
    );
    let mut lim = limits();
    lim.max_total_fee = 10;
    assert!(plan_consolidation(&PlanRequest {
        holdings: &holdings,
        target: &susd_target(),
        quotes: &[quote],
        limits: &lim,
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .is_err());
}

#[test]
fn resume_rejects_done_without_evidence() {
    let holdings = vec![holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let quotes = vec![quote_to_susd(
        Rail::BitcoinL1,
        "BTC",
        250_000,
        90_000,
        5,
        "w-btc",
    )];
    let planned = plan_susd(&holdings, &quotes).unwrap();
    let forged = vec![LegExecState::Done {
        evidence_hash: [0u8; 32],
    }];
    assert!(PlanExecution::resume(&planned, forged, &[], 1_010).is_err());
}

fn quote_with_fee(output: u128, fee_bps: u32, max_fee_bps: u32, nonce: u8) -> ConsolidationQuote {
    let mut quote = quote_to_susd(Rail::BitcoinL1, "BTC", 250_000, output, nonce, "w-btc");
    quote.request.max_fee_bps = max_fee_bps;
    quote.request.output_amount = output;
    quote.request.request_id = quote.request.compute_request_id();
    quote.quote.request_id = quote.request.request_id;
    quote.quote.output_amount = output;
    quote.quote.fee_bps = fee_bps;
    quote.quote.solver_bond_amount = required_bond(output).unwrap();
    quote.quote.quote_id = quote.quote.compute_quote_id();
    quote.reference_output = output;
    quote
}

#[test]
fn quote_selection_ranks_net_not_gross() {
    let holdings = vec![holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let better_net = quote_with_fee(90_000, 10, 75, 31);
    let higher_gross = quote_with_fee(90_100, 75, 75, 32);
    assert_eq!(
        mastercoin_rail_router::quote_target_fee(&better_net.quote).unwrap(),
        90
    );
    assert_eq!(
        mastercoin_rail_router::quote_target_fee(&higher_gross.quote).unwrap(),
        676
    );
    let planned = plan_susd(&holdings, &[better_net.clone(), higher_gross]).unwrap();
    match &planned.legs[0].action {
        LegAction::Convert {
            quote_id,
            expected_received,
            ..
        } => {
            assert_eq!(*quote_id, better_net.quote.quote_id);
            assert_eq!(*expected_received, 89_910);
        }
        other => panic!("expected convert, got {other:?}"),
    }
}

#[test]
fn high_fee_gross_quote_cannot_mask_viable_quote() {
    let holdings = vec![holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let viable = quote_with_fee(90_000, 10, 75, 41);
    let consuming = quote_with_fee(90_100, 10_000, 10_000, 42);
    let planned = plan_susd(&holdings, &[viable.clone(), consuming]).unwrap();
    match &planned.legs[0].action {
        LegAction::Convert { quote_id, .. } => {
            assert_eq!(*quote_id, viable.quote.quote_id);
        }
        other => panic!("viable quote was masked: {other:?}"),
    }
}

#[test]
fn mainnet_plan_rejects_regtest_destination() {
    let mut pk = [0u8; 32];
    pk[0] = 9;
    let regtest = RailAddress::parse(
        Rail::MastercoinShielded,
        mastercoin_wire::unified_addr::encode_unified_address(
            mastercoin_wire::unified_addr::UnifiedNetwork::Regtest,
            &mastercoin_wire::unified_addr::UnifiedReceiver::ShieldedStarkV0 { pk_hash: pk },
        )
        .unwrap(),
        false,
    )
    .unwrap();
    assert!(regtest.value.starts_with("rmsc1"));
    let mut target = susd_target();
    target.destination = regtest.clone();
    let binding = DestinationBinding {
        owner_id: owner(),
        addresses: vec![regtest],
    };
    let holdings = [holding(
        "w-msc",
        Rail::MastercoinShielded,
        "SUSD",
        5_000,
        Some(9001),
    )];
    let err = plan_consolidation(&PlanRequest {
        holdings: &holdings,
        target: &target,
        quotes: &[],
        limits: &limits(),
        binding: &binding,
        policy: None,
        trustless_only: false,
    });
    assert!(err.is_err());
}

#[test]
fn policy_limits_reject_disallowed_mode_fee_and_ttl() {
    let holdings = [holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let mut quote = quote_to_susd(Rail::BitcoinL1, "BTC", 250_000, 90_000, 61, "w-btc");
    quote.request.max_fee_bps = 1_000;
    quote.request.max_quote_ttl_secs = 7_200;
    quote.request.allowed_modes = vec![SettlementMode::BondedSolverRfq];
    quote.request.request_id = quote.request.compute_request_id();
    quote.quote.request_id = quote.request.request_id;
    quote.quote.fee_bps = 500;
    quote.quote.expires_at = quote.quote.created_at + 3_600;
    quote.quote.quote_id = quote.quote.compute_quote_id();
    let policy = PolicyEngine::new(
        false,
        vec![PolicyRule {
            rail: Rail::BitcoinL1,
            receive: ReceivePolicy::OnDemand,
            min_amount: 1,
            max_amount: 1_000_000_000,
            max_fee_bps: 10,
            max_quote_ttl_secs: 30,
            allowed_modes: vec![SettlementMode::DirectAtomic],
        }],
    )
    .unwrap();
    let planned = plan_consolidation(&PlanRequest {
        holdings: &holdings,
        target: &susd_target(),
        quotes: &[quote],
        limits: &limits(),
        binding: &binding(),
        policy: Some(&policy),
        trustless_only: false,
    })
    .unwrap();
    assert!(matches!(planned.legs[0].action, LegAction::Skip { .. }));

    let strict = PolicyEngine::new(
        true,
        vec![PolicyRule {
            rail: Rail::BitcoinL1,
            receive: ReceivePolicy::OnDemand,
            min_amount: 1,
            max_amount: 1_000_000_000,
            max_fee_bps: 10,
            max_quote_ttl_secs: 30,
            allowed_modes: vec![SettlementMode::DirectAtomic],
        }],
    )
    .unwrap();
    assert!(plan_consolidation(&PlanRequest {
        holdings: &holdings,
        target: &susd_target(),
        quotes: &[],
        limits: &limits(),
        binding: &binding(),
        policy: Some(&strict),
        trustless_only: false,
    })
    .is_err());
}

#[test]
fn lowercase_symbols_do_not_bypass_duplicates_msc_id_or_btc_order() {
    let upper = holding("w-same", Rail::BitcoinL1, "BTC", 50_000, None);
    let lower = holding("w-same", Rail::BitcoinL1, "btc", 50_000, None);
    assert!(plan_susd(&[upper, lower], &[]).is_err());

    let bad_msc = holding("w-msc", Rail::MastercoinShielded, "msc", 1_000, Some(999));
    assert!(plan_susd(&[bad_msc], &[]).is_err());

    let holdings = [
        holding("z-xmr", Rail::Monero, "XMR", 1_000, None),
        holding("w-btc", Rail::BitcoinL1, "btc", 50_000, None),
        holding("w-msc", Rail::MastercoinShielded, "MSC", 1_000, Some(1)),
    ];
    let planned = plan_susd(&holdings, &[]).unwrap();
    let btc = planned
        .legs
        .iter()
        .position(|leg| leg.asset.symbol == "BTC")
        .unwrap();
    let xmr = planned
        .legs
        .iter()
        .position(|leg| leg.asset.symbol == "XMR")
        .unwrap();
    let msc = planned
        .legs
        .iter()
        .position(|leg| leg.asset.symbol == "MSC")
        .unwrap();
    assert!(msc < btc);
    assert!(xmr < btc);
}

#[test]
fn slippage_ceiling_rejects_shortfall_inside_the_cap() {
    let holdings = [holding("w-btc", Rail::BitcoinL1, "BTC", 250_000, None)];
    let mut quote = quote_to_susd(Rail::BitcoinL1, "BTC", 250_000, 98_991, 71, "w-btc");
    quote.reference_output = 100_000;
    let mut lim = limits();
    lim.max_slippage_bps = 100;
    let planned = plan_consolidation(&PlanRequest {
        holdings: &holdings,
        target: &susd_target(),
        quotes: &[quote],
        limits: &lim,
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .unwrap();
    assert!(matches!(planned.legs[0].action, LegAction::Skip { .. }));
}

#[test]
fn punctuated_symbols_cannot_bypass_duplicates_msc_id_or_btc_order() {
    let (msc_target, msc_binding, _) = msc_mainnet_target();
    let upper = holding("w-same", Rail::BitcoinL1, "BTC", 50_000, None);
    let punctuated = holding("w-same", Rail::BitcoinL1, "BTC_", 50_000, None);
    assert!(plan_consolidation(&PlanRequest {
        holdings: &[upper, punctuated],
        target: &msc_target,
        quotes: &[],
        limits: &limits(),
        binding: &msc_binding,
        policy: None,
        trustless_only: true,
    })
    .is_err());

    let bad_msc = holding("w-msc", Rail::MastercoinShielded, "MSC_", 1_000, Some(999));
    assert!(plan_consolidation(&PlanRequest {
        holdings: &[bad_msc],
        target: &msc_target,
        quotes: &[],
        limits: &limits(),
        binding: &msc_binding,
        policy: None,
        trustless_only: true,
    })
    .is_err());

    let holdings = [
        holding("z-xmr", Rail::Monero, "XMR", 1_000, None),
        holding("w-btc", Rail::BitcoinL1, "BTC_", 50_000, None),
    ];
    let planned = plan_consolidation(&PlanRequest {
        holdings: &holdings,
        target: &msc_target,
        quotes: &[],
        limits: &limits(),
        binding: &msc_binding,
        policy: None,
        trustless_only: true,
    })
    .unwrap();
    let btc = planned
        .legs
        .iter()
        .position(|leg| leg.asset.symbol == "BTC")
        .unwrap();
    let xmr = planned
        .legs
        .iter()
        .position(|leg| leg.asset.symbol == "XMR")
        .unwrap();
    assert!(xmr < btc);

    let mut missing = susd_target();
    missing.property_id = None;
    let dest_holding = holding("dest", Rail::MastercoinShielded, "SUSD", 5_000, Some(9001));
    assert!(plan_consolidation(&PlanRequest {
        holdings: &[dest_holding],
        target: &missing,
        quotes: &[],
        limits: &limits(),
        binding: &binding(),
        policy: None,
        trustless_only: false,
    })
    .is_err());
}

#[test]
fn mixed_case_usdcx_quote_request_still_plans() {
    let dest = xmr_addr();
    let binding = DestinationBinding {
        owner_id: owner(),
        addresses: vec![dest.clone()],
    };
    let target = xmr_target();
    let holding = Holding {
        wallet_id: "w-aleo".into(),
        rail: Rail::Aleo,
        network: Network::Mainnet,
        asset: AssetId::new(Rail::Aleo, "USDCx", false).unwrap(),
        amount: 25_100_000,
        access: HoldingAccess::Spendable,
        frozen: false,
        property_id: None,
        move_fee: 0,
    };
    let mut req = QuoteRequest {
        request_id: [0u8; 32],
        source_asset: AssetId::new(Rail::Aleo, "USDCx", false).unwrap(),
        target_asset: AssetId::new(Rail::Monero, "XMR", false).unwrap(),
        output_amount: 10_000,
        destination: dest,
        max_fee_bps: 50,
        max_quote_ttl_secs: 120,
        allowed_modes: vec![SettlementMode::BondedSolverRfq],
        created_at: 1_000,
        trustless_only: false,
    };
    req.request_id = req.compute_request_id();
    let mut quote = SolverQuote {
        quote_id: [0u8; 32],
        request_id: req.request_id,
        solver_id: "solver-xmr".into(),
        input_amount: 25_100_000,
        output_amount: 10_000,
        fee_bps: 10,
        created_at: 1_000,
        expires_at: 1_120,
        settlement_mode: SettlementMode::BondedSolverRfq,
        solver_bond_amount: required_bond(10_000).unwrap(),
        nonce: [0x51; 32],
    };
    quote.quote_id = quote.compute_quote_id();
    let cq = ConsolidationQuote {
        request: req,
        quote,
        network: Network::Mainnet,
        source_wallet_id: "w-aleo".into(),
        source_property_id: None,
        reference_output: 10_000,
    };
    let planned = plan_consolidation(&PlanRequest {
        holdings: &[holding],
        target: &target,
        quotes: &[cq],
        limits: &limits(),
        binding: &binding,
        policy: None,
        trustless_only: false,
    })
    .unwrap();
    assert!(matches!(planned.legs[0].action, LegAction::Convert { .. }));
}

fn msc_mainnet_target() -> (ConsolidationTarget, DestinationBinding, RailAddress) {
    let dest = msc1();
    let binding = DestinationBinding {
        owner_id: owner(),
        addresses: vec![dest.clone()],
    };
    let target = ConsolidationTarget {
        rail: Rail::MastercoinShielded,
        network: Network::Mainnet,
        asset: AssetId::new(Rail::MastercoinShielded, "MSC", true).unwrap(),
        destination: dest.clone(),
        owner_id: owner(),
        destination_wallet_id: None,
        property_id: Some(MSC_PROPERTY_ID),
    };
    (target, binding, dest)
}

struct RouteQuote {
    output: u128,
    fee_bps: u32,
    max_fee_bps: u32,
    ttl_secs: u64,
    mode: SettlementMode,
    reference_output: u128,
    nonce: u8,
}

fn route_quote(dest: &RailAddress, target_asset: &AssetId, spec: RouteQuote) -> ConsolidationQuote {
    let RouteQuote {
        output,
        fee_bps,
        max_fee_bps,
        ttl_secs,
        mode,
        reference_output,
        nonce,
    } = spec;
    let mut req = QuoteRequest {
        request_id: [0u8; 32],
        source_asset: AssetId::new(Rail::BitcoinL1, "BTC", true).unwrap(),
        target_asset: target_asset.clone(),
        output_amount: output,
        destination: dest.clone(),
        max_fee_bps,
        max_quote_ttl_secs: ttl_secs.max(120),
        allowed_modes: vec![mode],
        created_at: 1_000,
        trustless_only: true,
    };
    req.request_id = req.compute_request_id();
    let bond = if mode == SettlementMode::BondedSolverRfq {
        required_bond(output).unwrap()
    } else {
        0
    };
    let mut quote = SolverQuote {
        quote_id: [0u8; 32],
        request_id: req.request_id,
        solver_id: format!("solver-{nonce}"),
        input_amount: 250_000,
        output_amount: output,
        fee_bps,
        created_at: 1_000,
        expires_at: 1_000 + ttl_secs,
        settlement_mode: mode,
        solver_bond_amount: bond,
        nonce: [nonce; 32],
    };
    quote.quote_id = quote.compute_quote_id();
    ConsolidationQuote {
        request: req,
        quote,
        network: Network::Mainnet,
        source_wallet_id: "w-btc".into(),
        source_property_id: None,
        reference_output,
    }
}

#[test]
fn ineligible_quotes_cannot_poison_the_slippage_baseline() {
    let (target, binding, dest) = msc_mainnet_target();
    let btc = Holding {
        wallet_id: "w-btc".into(),
        rail: Rail::BitcoinL1,
        network: Network::Mainnet,
        asset: AssetId::new(Rail::BitcoinL1, "BTC", true).unwrap(),
        amount: 250_000,
        access: HoldingAccess::Spendable,
        frozen: false,
        property_id: None,
        move_fee: 0,
    };
    let viable = route_quote(
        &dest,
        &target.asset,
        RouteQuote {
            output: 90_000,
            fee_bps: 10,
            max_fee_bps: 75,
            ttl_secs: 30,
            mode: SettlementMode::DirectAtomic,
            reference_output: 90_000,
            nonce: 1,
        },
    );
    let mut lim = limits();
    lim.max_slippage_bps = 150;
    lim.max_total_fee = 100_000;

    let consuming = route_quote(
        &dest,
        &target.asset,
        RouteQuote {
            output: 92_000,
            fee_bps: 10_000,
            max_fee_bps: 10_000,
            ttl_secs: 30,
            mode: SettlementMode::DirectAtomic,
            reference_output: 92_000,
            nonce: 2,
        },
    );
    let planned = plan_consolidation(&PlanRequest {
        holdings: std::slice::from_ref(&btc),
        target: &target,
        quotes: &[viable.clone(), consuming],
        limits: &lim,
        binding: &binding,
        policy: None,
        trustless_only: true,
    })
    .unwrap();
    match &planned.legs[0].action {
        LegAction::Convert { quote_id, .. } => assert_eq!(*quote_id, viable.quote.quote_id),
        other => panic!("viable quote was masked: {other:?}"),
    }

    let mut min_lim = lim.clone();
    min_lim.min_received = 80_000;
    let sub_min = route_quote(
        &dest,
        &target.asset,
        RouteQuote {
            output: 92_000,
            fee_bps: 5_000,
            max_fee_bps: 5_000,
            ttl_secs: 30,
            mode: SettlementMode::DirectAtomic,
            reference_output: 92_000,
            nonce: 3,
        },
    );
    let planned = plan_consolidation(&PlanRequest {
        holdings: std::slice::from_ref(&btc),
        target: &target,
        quotes: &[viable.clone(), sub_min],
        limits: &min_lim,
        binding: &binding,
        policy: None,
        trustless_only: true,
    })
    .unwrap();
    match &planned.legs[0].action {
        LegAction::Convert { quote_id, .. } => assert_eq!(*quote_id, viable.quote.quote_id),
        other => panic!("sub-min quote aborted the plan: {other:?}"),
    }

    let policy = PolicyEngine::new(
        true,
        vec![PolicyRule {
            rail: Rail::BitcoinL1,
            receive: ReceivePolicy::OnDemand,
            min_amount: 1,
            max_amount: 1_000_000_000,
            max_fee_bps: 10,
            max_quote_ttl_secs: 30,
            allowed_modes: vec![SettlementMode::DirectAtomic],
        }],
    )
    .unwrap();
    let disallowed = route_quote(
        &dest,
        &target.asset,
        RouteQuote {
            output: 92_000,
            fee_bps: 500,
            max_fee_bps: 1_000,
            ttl_secs: 3_600,
            mode: SettlementMode::BondedSolverRfq,
            reference_output: 92_000,
            nonce: 4,
        },
    );
    let planned = plan_consolidation(&PlanRequest {
        holdings: std::slice::from_ref(&btc),
        target: &target,
        quotes: &[viable.clone(), disallowed],
        limits: &lim,
        binding: &binding,
        policy: Some(&policy),
        trustless_only: true,
    })
    .unwrap();
    match &planned.legs[0].action {
        LegAction::Convert { quote_id, .. } => assert_eq!(*quote_id, viable.quote.quote_id),
        other => panic!("policy-disallowed quote censored the route: {other:?}"),
    }

    let bait = route_quote(
        &dest,
        &target.asset,
        RouteQuote {
            output: 1,
            fee_bps: 0,
            max_fee_bps: 10,
            ttl_secs: 30,
            mode: SettlementMode::DirectAtomic,
            reference_output: 1_000_000,
            nonce: 5,
        },
    );
    let planned = plan_consolidation(&PlanRequest {
        holdings: &[btc],
        target: &target,
        quotes: &[viable.clone(), bait],
        limits: &lim,
        binding: &binding,
        policy: None,
        trustless_only: true,
    })
    .unwrap();
    match &planned.legs[0].action {
        LegAction::Convert { quote_id, .. } => assert_eq!(*quote_id, viable.quote.quote_id),
        other => panic!("self-slipped quote censored the route: {other:?}"),
    }
}
