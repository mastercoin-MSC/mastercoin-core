//! E2E & adversarial tests for Easy, Lowest-Cost, Private-by-Default Exchange (`easy_exchange`).

use mastercoin_swap::easy_exchange::{
    compute_amortized_batch_fee_sats, plan_easy_exchange, EasyExchangeRequest,
    ExchangeCandidateQuote, ExchangePreset,
};
use mastercoin_swap::pay_intent::{NetworkClass, PaymentRail};

#[test]
fn test_lowest_cost_private_batched_crowd_saves_96pct_and_enforces_zero_fee() {
    // At 10 sat/vB, solo L1 = 2,000 sats; 256-user batch pot = 8 sats!
    assert_eq!(compute_amortized_batch_fee_sats(10, 256), 8);

    // End user holds USDT on Arbitrum (0 ETH gas) and sends privately to a Mastercoin Plonky3 address
    let plan = plan_easy_exchange(
        &EasyExchangeRequest {
            from_rail: PaymentRail::Evm,
            from_asset: "USDT".into(),
            amount_atomic: 100_000_000, // 100 USDT
            destination_input: "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6"
                .into(),
            source_network: NetworkClass::Mainnet,
            preset: ExchangePreset::LowestCostPrivate,
            user_has_zero_native_gas: true,
            tor_socks5_ready: true,
            l1_fee_rate_sat_vb: 10,
            batch_participants: 256,
            max_privacy_overhead_bps: 50,
        },
        &[],
    )
    .expect("lowest-cost private exchange plan");

    assert_eq!(plan.protocol_fee_bps, 0);
    assert!(plan.uses_batched_crowd);
    assert!(plan.gasless_enabled);
    assert!(plan.watchtower_protected);
    assert!(plan.estimated_network_fee_sats <= 50);
    assert!(
        plan.savings_pct >= 95,
        "expected >=95% savings vs solo L1, got {}%",
        plan.savings_pct
    );
    assert!(plan.to_json().contains("\"protocol_fee_bps\":0"));
}

#[test]
fn test_candidate_ranking_zero_protocol_fee_guard_and_small_user_fee_aware_privacy() {
    // 1. Adversarial: any Maker quote sneaking a non-zero protocol fee MUST be rejected fail-closed!
    let evil_quote = ExchangeCandidateQuote {
        quote_id: "q-toll".into(),
        label: "Rent-seeking quote".into(),
        maker_endpoint: format!("{}.onion:18900", "a".repeat(56)),
        output_atomic: 99_900_000,
        network_fee_sats: 10,
        protocol_fee_bps: 5, // FORBIDDEN!
        estimated_secs: 20,
        privacy_preserving: true,
        uses_batch_crowd: true,
        is_tor_v3: true,
    };
    let req = EasyExchangeRequest {
        from_rail: PaymentRail::BitcoinL1,
        from_asset: "MSC".into(),
        amount_atomic: 50_000, // Small trade (~50k sats)
        destination_input: "bc1pug8q2ceda7f3p30ezptg2mnz4khg9d5v9fd6p454qqs20zdyzw8qnuf8cx".into(),
        source_network: NetworkClass::Mainnet,
        preset: ExchangePreset::LowestCostPrivate,
        user_has_zero_native_gas: true,
        tor_socks5_ready: true,
        l1_fee_rate_sat_vb: 15,
        batch_participants: 128,
        max_privacy_overhead_bps: 50,
    };
    assert!(plan_easy_exchange(&req, &[evil_quote]).is_err());

    // 2. Honest competition: batched low-fee higher-output quote beats expensive solo quote
    let solo_quote = ExchangeCandidateQuote {
        quote_id: "q-solo".into(),
        label: "Solo L1 Maker".into(),
        maker_endpoint: format!("{}.onion:18900", "b".repeat(56)),
        output_atomic: 49_000,
        network_fee_sats: 3_000,
        protocol_fee_bps: 0,
        estimated_secs: 600,
        privacy_preserving: true,
        uses_batch_crowd: false,
        is_tor_v3: true,
    };
    let batched_quote = ExchangeCandidateQuote {
        quote_id: "q-batch".into(),
        label: "Batched Shielded Crowd".into(),
        maker_endpoint: format!("{}.onion:18900", "c".repeat(56)),
        output_atomic: 49_950,
        network_fee_sats: 24,
        protocol_fee_bps: 0,
        estimated_secs: 360,
        privacy_preserving: true,
        uses_batch_crowd: true,
        is_tor_v3: true,
    };
    let winner = plan_easy_exchange(&req, &[solo_quote, batched_quote]).unwrap();
    assert_eq!(winner.selected_quote_id.as_deref(), Some("q-batch"));
    assert_eq!(winner.selected_output_atomic, Some(49_950));
    assert_eq!(winner.estimated_network_fee_sats, 24);

    // 3. Fee-aware small-user protection under MaxStealth:
    //    50,000 sat L1 swap at 20 sat/vB (4,000 sat/hop) must NOT burn 20,000 sats splitting into 5 hops!
    let mut small_stealth = req.clone();
    small_stealth.preset = ExchangePreset::MaxStealth;
    small_stealth.l1_fee_rate_sat_vb = 20;
    let small_plan = plan_easy_exchange(&small_stealth, &[]).unwrap();
    assert_eq!(small_plan.recommended_split_tranches, 1);
    assert!(small_plan.warnings.iter().any(|w| w.contains("fee budget")));
    assert!(
        small_plan
            .warnings
            .iter()
            .any(|w| w.contains("EXPERIMENTAL / UNAUDITED")),
        "every exchange plan must include the experimental unaudited disclaimer"
    );

    // 4. MaxStealth fails closed if Tor is NOT ready!
    small_stealth.tor_socks5_ready = false;
    assert!(plan_easy_exchange(&small_stealth, &[]).is_err());

    // 5. Adversarial: spoofed `is_tor_v3: true` on a clearnet IP endpoint MUST be rejected under MaxStealth!
    small_stealth.tor_socks5_ready = true;
    let spoofed_tor = ExchangeCandidateQuote {
        quote_id: "q-spoof".into(),
        label: "Spoofed clearnet".into(),
        maker_endpoint: "93.184.216.34:18900".into(),
        output_atomic: 49_999,
        network_fee_sats: 1,
        protocol_fee_bps: 0,
        estimated_secs: 10,
        privacy_preserving: true,
        uses_batch_crowd: true,
        is_tor_v3: true, // LIE!
    };
    assert!(
        plan_easy_exchange(&small_stealth, &[spoofed_tor]).is_err(),
        "clearnet endpoint claiming is_tor_v3=true must be rejected under MaxStealth"
    );
}
