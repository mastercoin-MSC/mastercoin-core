//! Regression coverage for the Gemini QA blockers on the multi-rail router.

use mastercoin_rail_router::addr::{
    encode_bech32, encode_bech32m, encode_monero_address, validate_aleo, validate_lightning,
    validate_xmr,
};
use mastercoin_rail_router::hash::{hex_encode, keccak256};
use mastercoin_rail_router::{
    required_bond, select_best_quote, AssetId, IntentDirection, QuoteBook, QuoteRequest, Rail,
    RailAddress, ReceivePolicy, SettlementIntent, SettlementMode, SettlementOpen, SettlementState,
    SolverQuote,
};

fn xmr_addr() -> RailAddress {
    RailAddress::parse(
        Rail::Monero,
        encode_monero_address(0x12, &[0x11; 32], &[0x22; 32]),
        true,
    )
    .expect("mainnet xmr")
}

fn btc_addr() -> RailAddress {
    RailAddress::parse(
        Rail::BitcoinL1,
        "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
        true,
    )
    .expect("btc")
}

fn request(
    source: AssetId,
    target: AssetId,
    dest: RailAddress,
    modes: Vec<SettlementMode>,
    trustless_only: bool,
) -> QuoteRequest {
    let mut req = QuoteRequest {
        request_id: [0u8; 32],
        source_asset: source,
        target_asset: target,
        output_amount: 100,
        destination: dest,
        max_fee_bps: 50,
        max_quote_ttl_secs: 120,
        allowed_modes: modes,
        created_at: 1_000,
        trustless_only,
    };
    req.request_id = req.compute_request_id();
    req
}

fn quote(req: &QuoteRequest, mode: SettlementMode, bond: u128, nonce: u8) -> SolverQuote {
    let mut q = SolverQuote {
        quote_id: [0u8; 32],
        request_id: req.request_id,
        solver_id: "solver-a".to_string(),
        input_amount: 200,
        output_amount: req.output_amount,
        fee_bps: 10,
        created_at: 1_000,
        expires_at: 1_100,
        settlement_mode: mode,
        solver_bond_amount: bond,
        nonce: [nonce; 32],
    };
    q.quote_id = q.compute_quote_id();
    q
}

fn open(
    req: &QuoteRequest,
    q: SolverQuote,
    source: AssetId,
    target: AssetId,
    dest: RailAddress,
    now: u64,
) -> Result<SettlementIntent, mastercoin_rail_router::RouterError> {
    SettlementIntent::open(SettlementOpen {
        direction: IntentDirection::Outbound,
        quote: q,
        request: req.clone(),
        source_asset: source,
        target_asset: target,
        destination: dest,
        preimage: b"preimage".to_vec(),
        delivery_timeout_secs: 30,
        trustless_only: req.trustless_only,
        now_unix: now,
    })
}

#[test]
fn keccak256_and_real_monero_checksums() {
    assert_eq!(
        hex_encode(&keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        hex_encode(&keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );
    // Independently published mainnet standard address (checksum uses Keccak-256).
    let published = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
    validate_xmr(published).expect("published Monero address must pass Keccak checksum");
    let encoded = encode_monero_address(0x12, &[0x11; 32], &[0x22; 32]);
    validate_xmr(&encoded).expect("encoder checksum");
}

#[test]
fn open_binds_quote_to_request_terms() {
    let source = AssetId::new(Rail::Monero, "XMR", true).unwrap();
    let target = AssetId::new(Rail::BitcoinL1, "BTC", true).unwrap();
    let dest = btc_addr();
    let req = request(
        source.clone(),
        target.clone(),
        dest.clone(),
        vec![SettlementMode::DirectAtomic],
        true,
    );
    let q = quote(&req, SettlementMode::DirectAtomic, 0, 1);
    open(&req, q.clone(), source.clone(), target.clone(), dest.clone(), 1_010).unwrap();

    let other_source = AssetId::new(Rail::BitcoinL1, "BTC", true).unwrap();
    let other_target = AssetId::new(Rail::MastercoinShielded, "MSC", true).unwrap();
    assert!(open(
        &req,
        q.clone(),
        other_source,
        other_target,
        dest.clone(),
        1_010
    )
    .is_err());

    let other_dest = RailAddress::parse(
        Rail::BitcoinL1,
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        true,
    )
    .unwrap();
    assert!(open(&req, q.clone(), source.clone(), target.clone(), other_dest, 1_010).is_err());

    let mut high_fee = q.clone();
    high_fee.fee_bps = 80;
    high_fee.quote_id = high_fee.compute_quote_id();
    assert!(open(&req, high_fee, source.clone(), target.clone(), dest.clone(), 1_010).is_err());

    let mut long_ttl = q.clone();
    long_ttl.expires_at = 1_000 + 200;
    long_ttl.quote_id = long_ttl.compute_quote_id();
    assert!(open(&req, long_ttl, source.clone(), target.clone(), dest.clone(), 1_010).is_err());

    let mut wrong_mode = q;
    wrong_mode.settlement_mode = SettlementMode::BondedSolverRfq;
    wrong_mode.solver_bond_amount = required_bond(100).unwrap();
    wrong_mode.quote_id = wrong_mode.compute_quote_id();
    assert!(open(&req, wrong_mode, source, target, dest, 1_010).is_err());
}

#[test]
fn quote_id_commits_created_at_and_noncanonical_ids_are_rejected() {
    let source = AssetId::new(Rail::Monero, "XMR", true).unwrap();
    let target = AssetId::new(Rail::BitcoinL1, "BTC", true).unwrap();
    let dest = btc_addr();
    let req = request(
        source,
        target,
        dest,
        vec![SettlementMode::DirectAtomic],
        true,
    );
    let mut q = quote(&req, SettlementMode::DirectAtomic, 0, 2);
    let original = q.quote_id;
    q.created_at = 0;
    assert_ne!(q.compute_quote_id(), original);
    assert!(q.validate_against(&req, 1_010).is_err());

    let mut book = QuoteBook::new();
    let mut forged = quote(&req, SettlementMode::DirectAtomic, 0, 3);
    forged.quote_id = [0xabu8; 32];
    assert!(book.insert(forged.clone()).is_err());
    assert!(forged.validate_against(&req, 1_010).is_err());

    let mut bad_req = req.clone();
    bad_req.request_id = [0x11u8; 32];
    assert!(bad_req.validate().is_err());
    let good = quote(&req, SettlementMode::DirectAtomic, 0, 4);
    book.insert(good).unwrap();
    assert!(select_best_quote(&book, &bad_req, 1_010).is_err());
}

#[test]
fn bonded_default_cannot_refund_before_slash() {
    let source = AssetId::new(Rail::Aleo, "USDCx", false).unwrap();
    let target = AssetId::new(Rail::Monero, "XMR", false).unwrap();
    let dest = xmr_addr();
    let req = request(
        source.clone(),
        target.clone(),
        dest.clone(),
        vec![SettlementMode::BondedSolverRfq],
        false,
    );
    let bond = required_bond(100).unwrap();
    let q = quote(&req, SettlementMode::BondedSolverRfq, bond, 5);
    let mut intent = open(&req, q, source, target, dest, 1_010).unwrap();
    intent.lock_input(1_010).unwrap();
    intent.mark_default(1_040).unwrap();
    assert!(intent.refund().is_err());
    assert_eq!(intent.state, SettlementState::Defaulted);
    assert_eq!(intent.slash_solver().unwrap(), bond);
    intent.refund().unwrap();
    assert_eq!(intent.state, SettlementState::Refunded);
}

#[test]
fn empty_and_malformed_bech32_destinations_fail_closed() {
    let empty_aleo = encode_bech32m("aleo", &[]);
    assert!(validate_aleo(&empty_aleo).is_err());
    let short_aleo = encode_bech32m("aleo", &[0x11; 8]);
    assert!(validate_aleo(&short_aleo).is_err());
    let good_aleo = encode_bech32m("aleo", &[0x11; 32]);
    validate_aleo(&good_aleo).expect("32-byte aleo");
    validate_aleo(&good_aleo.to_ascii_uppercase()).expect("uppercase aleo");

    let empty_ln = encode_bech32("lnbc", &[]);
    assert!(validate_lightning(&empty_ln).is_err());
    let garbage = encode_bech32("lnurlgarbage", &[0x22; 8]);
    assert!(validate_lightning(&garbage).is_err());
    let testnet = encode_bech32("lntb", &[0x22; 20]);
    assert!(validate_lightning(&testnet).is_err());
    let mainnet = encode_bech32("lnbc", &[0x22; 20]);
    validate_lightning(&mainnet).expect("mainnet lnbc payload");
}

#[test]
fn trustless_addresses_are_not_rejected_for_wxmr_substrings() {
    let mut found = None;
    'search: for a in 0u16..4096 {
        let mut spend = [0u8; 32];
        let mut view = [0u8; 32];
        spend[0] = (a & 0xff) as u8;
        spend[1] = (a >> 8) as u8;
        view[0] = a.wrapping_mul(17) as u8;
        view[1] = a.wrapping_mul(31) as u8;
        let addr = encode_monero_address(0x12, &spend, &view);
        if addr.to_ascii_uppercase().contains("WXMR") {
            found = Some(addr);
            break 'search;
        }
    }
    let addr = found.expect("need a checksum-valid Monero address containing WXMR");
    RailAddress::parse(Rail::Monero, &addr, true)
        .expect("native address must not be treated as wrapped");

    let mut custom_a = request(
        AssetId::new(Rail::Custom(1), "AAA", false).unwrap(),
        AssetId::new(Rail::Custom(1), "BBB", false).unwrap(),
        RailAddress::parse(Rail::Custom(1), "custom-dest-1", false).unwrap(),
        vec![SettlementMode::DirectAtomic],
        false,
    );
    let mut custom_b = custom_a.clone();
    custom_b.source_asset.rail = Rail::Custom(2);
    custom_b.target_asset.rail = Rail::Custom(2);
    custom_b.destination.rail = Rail::Custom(2);
    custom_a.request_id = custom_a.compute_request_id();
    custom_b.request_id = custom_b.compute_request_id();
    assert_ne!(custom_a.request_id, custom_b.request_id);

    let json_a = ReceivePolicy::AutoConvert {
        target_rail: Rail::Custom(1),
        target_asset: AssetId::new(Rail::Custom(1), "BBB", false).unwrap(),
    }
    .to_canonical_json();
    let json_b = ReceivePolicy::AutoConvert {
        target_rail: Rail::Custom(2),
        target_asset: AssetId::new(Rail::Custom(2), "BBB", false).unwrap(),
    }
    .to_canonical_json();
    assert_ne!(json_a, json_b);
    assert!(json_a.contains("\"target_rail_id\":1"));
    assert!(json_b.contains("\"target_rail_id\":2"));
    assert_eq!(
        json_a,
        ReceivePolicy::AutoConvert {
            target_rail: Rail::Custom(1),
            target_asset: AssetId::new(Rail::Custom(1), "BBB", false).unwrap(),
        }
        .to_canonical_json_with_rail_id()
    );
}

#[test]
fn aleo_hrp_must_be_exactly_aleo() {
    let good = encode_bech32m("aleo", &[0x42; 32]);
    validate_aleo(&good).expect("canonical aleo");
    validate_aleo(&good.to_ascii_uppercase()).expect("uppercase aleo");

    let garbage_hrp = encode_bech32m("aleo1garbage", &[0x42; 32]);
    assert!(garbage_hrp.to_ascii_lowercase().starts_with("aleo1"));
    assert!(validate_aleo(&garbage_hrp).is_err());
    assert!(RailAddress::parse(Rail::Aleo, &garbage_hrp, true).is_err());

    let embedded_sep = encode_bech32m("aleo1", &[0x42; 32]);
    assert!(validate_aleo(&embedded_sep).is_err());
    assert!(RailAddress::parse(Rail::Aleo, embedded_sep.to_ascii_uppercase(), true).is_err());
}
