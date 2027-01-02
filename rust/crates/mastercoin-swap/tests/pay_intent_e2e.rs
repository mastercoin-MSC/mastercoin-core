//! E2E & adversarial tests for Universal Pay-by-Intent (`pay_intent`).

use mastercoin_swap::pay_intent::{
    classify_destination, plan_pay_intent, GasSponsorshipMode, NetworkClass, PayIntentRequest,
    PaymentRail, PrivacyLevel, RouteStrategy,
};

#[test]
fn test_auto_rail_classifier_across_all_major_chains_and_uris() {
    // 1. Mastercoin Plonky3 private & Shielded & QSB
    let mscp =
        classify_destination("msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6")
            .unwrap();
    assert_eq!(mscp.rail, PaymentRail::MastercoinPlonky3Private);
    assert_eq!(mscp.network, NetworkClass::Mainnet);
    assert!(mscp.is_privacy_native);

    let smscp =
        classify_destination("smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu")
            .unwrap();
    assert_eq!(smscp.rail, PaymentRail::MastercoinPlonky3Private);
    assert_eq!(smscp.network, NetworkClass::Testnet);

    assert!(classify_destination("mscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq").is_err());
    assert!(classify_destination("msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq").is_err());

    let qsb = classify_destination("qs1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq").unwrap();
    assert_eq!(qsb.rail, PaymentRail::MastercoinQsb);

    // 2. Bitcoin L1 (Bech32m + BIP-21 URI)
    let btc = classify_destination(
        "bitcoin:bc1pug8q2ceda7f3p30ezptg2mnz4khg9d5v9fd6p454qqs20zdyzw8qnuf8cx?amount=0.05",
    )
    .unwrap();
    assert_eq!(btc.rail, PaymentRail::BitcoinL1);
    assert_eq!(btc.network, NetworkClass::Mainnet);
    assert_eq!(btc.uri_amount_hint.as_deref(), Some("0.05"));

    let signet =
        classify_destination("tb1p3uygclnky8qzu8rwvghts5525fg3y8areer5sc6h90l2e3zhjcnqpd86cu")
            .unwrap();
    assert_eq!(signet.rail, PaymentRail::BitcoinL1);
    assert_eq!(signet.network, NetworkClass::Testnet);

    // 3. Bitcoin Lightning BOLT-11 with inline amount hint
    let ln_inv = format!("lightning:lnbc250u1{}", "q".repeat(70));
    let ln = classify_destination(&ln_inv).unwrap();
    assert_eq!(ln.rail, PaymentRail::BitcoinLightning);
    assert_eq!(ln.network, NetworkClass::Mainnet);
    assert_eq!(ln.uri_amount_hint.as_deref(), Some("250uBTC"));

    // 4. Monero Mainnet & Stagenet
    let xmr_main = classify_destination(
        "84iCefzmu82Ha9eHPyRpsKPLcuEkBxBRxZm1FSx72T5S1CULgQkabtf9K8Lwxf6NFaLvUoJPqAqvL1EgaSvR7rMbJhKupfr",
    )
    .unwrap();
    assert_eq!(xmr_main.rail, PaymentRail::Monero);
    assert_eq!(xmr_main.network, NetworkClass::Mainnet);
    assert!(xmr_main.is_privacy_native);

    let xmr_stage = classify_destination(
        "monero:56DSbb3txTCUHK2TBWZJZaKYBRUy7dw6U67DDYm6JxEf6Bpb3teXUdwizfujUUyhub73kAGFCtEi3N8FaTvaUgbr74oD1sv?tx_amount=0.5",
    )
    .unwrap();
    assert_eq!(xmr_stage.rail, PaymentRail::Monero);
    assert_eq!(xmr_stage.network, NetworkClass::Testnet);
    assert_eq!(xmr_stage.uri_amount_hint.as_deref(), Some("0.5"));

    // 5. EVM & EIP-681
    let arb = classify_destination(
        "ethereum:0xA97e902FC5152d40dA7d8d019A6c68fB7B120eD0@42161?value=1000000",
    )
    .unwrap();
    assert_eq!(arb.rail, PaymentRail::Evm);
    assert_eq!(arb.network, NetworkClass::Mainnet);
    assert_eq!(arb.evm_chain_id, Some(42161));
    assert_eq!(arb.uri_amount_hint.as_deref(), Some("1000000"));

    let sep = classify_destination("ethereum:0xA97e902FC5152d40dA7d8d019A6c68fB7B120eD0@11155111")
        .unwrap();
    assert_eq!(sep.network, NetworkClass::Testnet);

    // 6. Solana, DOGE, BCH, DASH, ZEC-t
    let sol = classify_destination("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v").unwrap();
    assert_eq!(sol.rail, PaymentRail::Solana);

    let doge = classify_destination("D8vFz4p1L37jdg47HXKtSujChhP9f3doTK").unwrap();
    assert_eq!(doge.rail, PaymentRail::Dogecoin);

    let bch =
        classify_destination("bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a").unwrap();
    assert_eq!(bch.rail, PaymentRail::BitcoinCash);

    let dash = classify_destination("XpFTzZmxmMpqfuh81STWrBRKXVBUAsi3KG").unwrap();
    assert_eq!(dash.rail, PaymentRail::Dash);

    let zec = classify_destination("t1J5Pw6QaKRLgFmWEVfHFAtZeaVVT6hFG61").unwrap();
    assert_eq!(zec.rail, PaymentRail::ZcashTransparent);
}

#[test]
fn test_pay_intent_gasless_stealth_routing_and_adversarial_guards() {
    // 1. User holds USDT on Arbitrum with ZERO ETH gas and pays a Bitcoin Lightning invoice in StealthMax!
    let ln_inv = format!("lnbc100u1{}", "p".repeat(70));
    let plan = plan_pay_intent(&PayIntentRequest {
        source_rail: PaymentRail::Evm,
        source_network: NetworkClass::Mainnet,
        source_asset_symbol: "USDT".into(),
        amount_atomic: 1_000_000_000,
        destination_input: ln_inv,
        privacy_level: PrivacyLevel::StealthMax,
        user_has_zero_native_gas: true,
        tor_socks5_ready: true,
        preferred_privacy_hub: PaymentRail::Monero,
    })
    .expect("StealthMax 2-hop gasless plan");

    assert_eq!(
        plan.strategy,
        RouteStrategy::TwoHopPrivacyHub {
            source_rail: PaymentRail::Evm,
            privacy_hub: PaymentRail::Monero,
            dest_rail: PaymentRail::BitcoinLightning,
        }
    );
    assert_eq!(plan.estimated_hops, 2);
    assert!(plan.require_tor_strict);
    assert!(plan.require_stealth_bucket_split);
    assert!(matches!(
        plan.gas_mode,
        GasSponsorshipMode::EvmGaslessPaymaster { .. }
    ));

    // 2. User holds MSC on Bitcoin L1 with ZERO BTC for fees and pays a Mastercoin Plonky3 private recipient
    let msc_plan = plan_pay_intent(&PayIntentRequest {
        source_rail: PaymentRail::BitcoinL1,
        source_network: NetworkClass::Mainnet,
        source_asset_symbol: "MSC".into(),
        amount_atomic: 500_000_000,
        destination_input: "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6".into(),
        privacy_level: PrivacyLevel::PrivateHub,
        user_has_zero_native_gas: true,
        tor_socks5_ready: true,
        preferred_privacy_hub: PaymentRail::MastercoinShieldedPool,
    })
    .expect("gasless Mastercoin sponsor plan");
    assert_eq!(
        msc_plan.gas_mode,
        GasSponsorshipMode::MastercoinSponsorPsbt {
            fee_asset: "MSC".into()
        }
    );
    assert_eq!(
        msc_plan.strategy,
        RouteStrategy::OneHopAtomicSwap {
            source_rail: PaymentRail::BitcoinL1,
            dest_rail: PaymentRail::MastercoinPlonky3Private,
        }
    );

    // 3. Adversarial: StealthMax MUST fail closed when Tor SOCKS5 is NOT ready!
    assert!(plan_pay_intent(&PayIntentRequest {
        source_rail: PaymentRail::BitcoinL1,
        source_network: NetworkClass::Mainnet,
        source_asset_symbol: "BTC".into(),
        amount_atomic: 100_000,
        destination_input: "0xA97e902FC5152d40dA7d8d019A6c68fB7B120eD0".into(),
        privacy_level: PrivacyLevel::StealthMax,
        user_has_zero_native_gas: false,
        tor_socks5_ready: false,
        preferred_privacy_hub: PaymentRail::Monero,
    })
    .is_err());

    // 4. Adversarial: cross-network safety block (Mainnet source -> Testnet/Signet dest)
    assert!(plan_pay_intent(&PayIntentRequest {
        source_rail: PaymentRail::BitcoinL1,
        source_network: NetworkClass::Mainnet,
        source_asset_symbol: "BTC".into(),
        amount_atomic: 100_000,
        destination_input: "tb1p3uygclnky8qzu8rwvghts5525fg3y8areer5sc6h90l2e3zhjcnqpd86cu".into(),
        privacy_level: PrivacyLevel::Standard,
        user_has_zero_native_gas: false,
        tor_socks5_ready: true,
        preferred_privacy_hub: PaymentRail::Monero,
    })
    .is_err());

    // 5. Adversarial: CRLF / XSS / malformed addresses rejected
    assert!(classify_destination("0x1234").is_err());
    assert!(classify_destination("bc1qfoo\r\nbar").is_err());
    assert!(classify_destination("<script>alert(1)</script>").is_err());
}
