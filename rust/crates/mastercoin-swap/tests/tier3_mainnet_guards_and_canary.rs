//! Adversarial tests for Tier 3 mainnet hard-blocks and per-swap mainnet canary caps.

use mastercoin_swap::canary_policy::{
    check_clearinghouse_route_allowed_for_live_swap,
    check_legacy_htlc_chain_allowed_for_live_swap, check_lightning_network_allowed_for_live_swap,
    check_utxo_chain_allowed_for_live_swap, evaluate_mainnet_swap_safety, MainnetCanaryCaps,
    MainnetSwapGateRequest, SwapRailTier, HARD_CEILING_BTC_SATS, HARD_CEILING_EVM_ETH_WEI,
    HARD_CEILING_EVM_STABLECOIN_6DEC, HARD_CEILING_OMNI_UNITS, HARD_CEILING_XMR_PICONERO,
    KECCAK256_EMPTY_CODE_HASH,
};
use mastercoin_swap::clearinghouse::{AssetRef, AtomicRoute, RailKind, RouteHop, SignedMakerQuote};
use mastercoin_swap::ln_leg::LightningNetwork;
use mastercoin_swap::utxo_htlc_leg::LegacyUtxoChain;
use mastercoin_swap::utxo_leg::UtxoChainParams;

fn valid_tier1_req() -> MainnetSwapGateRequest {
    MainnetSwapGateRequest {
        tier: SwapRailTier::Tier1BtcOmniShieldedXmr,
        is_mainnet: true,
        hop_count: 1,
        protocol_fee_bps: 0,
        has_disk_journal: true,
        watchtower_active: true,
        escrow_code_hash: None,
        btc_amount_sats: Some(1_000_000),
        xmr_amount_piconero: Some(5_000_000_000_000),
        evm_stablecoin_atomic_6dec: None,
        evm_eth_wei: None,
        omni_property_units: None,
        btc_confs: Some(6),
        xmr_confs: Some(10),
    }
}

fn dummy_hop(from: RailKind, to: RailKind, fee_bps: u16) -> RouteHop {
    RouteHop {
        quote: SignedMakerQuote {
            quote_id: [1u8; 32],
            maker_xonly: [2u8; 32],
            endpoint: "127.0.0.1:8080".into(),
            from_asset: AssetRef::new(from, "mainnet", "A"),
            to_asset: AssetRef::new(to, "mainnet", "B"),
            min_from_atomic: 1,
            max_from_atomic: 1000,
            rate_num: 1,
            rate_den: 1,
            protocol_fee_bps: fee_bps,
            reputation_score: 100,
            valid_until_unix: 2_000_000_000,
            bip340_sig: [0u8; 64],
        },
        input_atomic: 100,
        output_atomic: 100,
        timelock_secs: 7_200,
    }
}

#[test]
fn tier3_rails_are_unconditionally_blocked_on_mainnet_and_allowed_on_testnets() {
    let caps = MainnetCanaryCaps::default();
    for tier in [
        SwapRailTier::Tier3Solana,
        SwapRailTier::Tier3LitecoinTaproot,
        SwapRailTier::Tier3LegacyUtxoHtlc,
        SwapRailTier::Tier3Lightning,
        SwapRailTier::Tier3TwoHopClearinghouse,
    ] {
        assert!(tier.is_tier3_blocked_on_mainnet());
        let mut req = valid_tier1_req();
        req.tier = tier;
        let err = evaluate_mainnet_swap_safety(&req, &caps)
            .expect_err("tier 3 must be blocked on mainnet")
            .to_string();
        assert!(err.contains("hard-blocked"), "{tier:?}: {err}");

        req.is_mainnet = false;
        assert!(
            evaluate_mainnet_swap_safety(&req, &caps).is_ok(),
            "{tier:?} must remain testable on testnets"
        );
    }
}

#[test]
fn typed_tier3_guards_block_every_unhardened_mainnet() {
    assert!(check_utxo_chain_allowed_for_live_swap(&UtxoChainParams::LITECOIN_MAINNET).is_err());
    assert!(check_utxo_chain_allowed_for_live_swap(&UtxoChainParams::BITCOIN_MAINNET).is_err());
    assert!(check_utxo_chain_allowed_for_live_swap(&UtxoChainParams::LITECOIN_TESTNET).is_ok());
    assert!(check_utxo_chain_allowed_for_live_swap(&UtxoChainParams::LITECOIN_REGTEST).is_ok());
    assert!(check_utxo_chain_allowed_for_live_swap(&UtxoChainParams::BITCOIN_SIGNET).is_ok());

    for net in [
        LegacyUtxoChain::DogecoinMainnet,
        LegacyUtxoChain::BitcoinCashMainnet,
        LegacyUtxoChain::DashMainnet,
        LegacyUtxoChain::ZcashTransparentMainnet,
    ] {
        assert!(check_legacy_htlc_chain_allowed_for_live_swap(net).is_err());
    }
    for net in [
        LegacyUtxoChain::DogecoinTestnet,
        LegacyUtxoChain::BitcoinCashTestnet,
        LegacyUtxoChain::DashTestnet,
        LegacyUtxoChain::ZcashTransparentTestnet,
    ] {
        assert!(check_legacy_htlc_chain_allowed_for_live_swap(net).is_ok());
    }

    assert!(check_lightning_network_allowed_for_live_swap(LightningNetwork::Mainnet).is_err());
    assert!(check_lightning_network_allowed_for_live_swap(LightningNetwork::Testnet).is_ok());
    assert!(check_lightning_network_allowed_for_live_swap(LightningNetwork::Signet).is_ok());
    assert!(check_lightning_network_allowed_for_live_swap(LightningNetwork::Regtest).is_ok());
}

#[test]
fn clearinghouse_route_guard_blocks_multihop_and_tier3_hops_on_mainnet() {
    let route_2hop = AtomicRoute {
        route_id: [0u8; 32],
        hops: vec![
            dummy_hop(RailKind::BitcoinTaproot, RailKind::Monero, 0),
            dummy_hop(RailKind::Monero, RailKind::Evm { chain_id: 42161 }, 0),
        ],
        input_atomic: 100,
        output_atomic: 100,
        privacy_preserving: true,
        min_reputation: 100,
    };
    assert!(check_clearinghouse_route_allowed_for_live_swap(&route_2hop, true).is_err());
    assert!(check_clearinghouse_route_allowed_for_live_swap(&route_2hop, false).is_ok());

    for tier3 in [
        RailKind::Solana,
        RailKind::UtxoTaproot,
        RailKind::LegacyUtxoHtlc,
        RailKind::Lightning,
    ] {
        let route_t3 = AtomicRoute {
            route_id: [0u8; 32],
            hops: vec![dummy_hop(RailKind::Monero, tier3.clone(), 0)],
            input_atomic: 100,
            output_atomic: 100,
            privacy_preserving: true,
            min_reputation: 100,
        };
        assert!(
            check_clearinghouse_route_allowed_for_live_swap(&route_t3, true).is_err(),
            "{tier3:?} must be refused on mainnet"
        );
    }

    let route_t1_ok = AtomicRoute {
        route_id: [0u8; 32],
        hops: vec![dummy_hop(RailKind::BitcoinTaproot, RailKind::Monero, 0)],
        input_atomic: 100,
        output_atomic: 100,
        privacy_preserving: true,
        min_reputation: 100,
    };
    assert!(check_clearinghouse_route_allowed_for_live_swap(&route_t1_ok, true).is_ok());
}

#[test]
fn canary_caps_enforce_exact_boundaries_and_hard_ceilings() {
    let caps = MainnetCanaryCaps::default();
    assert!(caps.validate().is_ok());
    assert!(evaluate_mainnet_swap_safety(&valid_tier1_req(), &caps).is_ok());

    // Exact +1 over each canary cap must fail closed.
    let mut over_btc = valid_tier1_req();
    over_btc.btc_amount_sats = Some(caps.max_btc_sats + 1);
    assert!(evaluate_mainnet_swap_safety(&over_btc, &caps).is_err());

    let mut over_xmr = valid_tier1_req();
    over_xmr.xmr_amount_piconero = Some(caps.max_xmr_piconero + 1);
    assert!(evaluate_mainnet_swap_safety(&over_xmr, &caps).is_err());

    let mut over_omni = valid_tier1_req();
    over_omni.omni_property_units = Some(caps.max_omni_property_units + 1);
    assert!(evaluate_mainnet_swap_safety(&over_omni, &caps).is_err());

    let mut over_stable = valid_tier1_req();
    over_stable.tier = SwapRailTier::Tier2EvmStablecoinEth;
    over_stable.escrow_code_hash = Some([0xaa; 32]);
    over_stable.evm_stablecoin_atomic_6dec = Some(caps.max_evm_stablecoin_atomic_6dec + 1);
    assert!(evaluate_mainnet_swap_safety(&over_stable, &caps).is_err());

    let mut over_eth = valid_tier1_req();
    over_eth.tier = SwapRailTier::Tier2EvmStablecoinEth;
    over_eth.escrow_code_hash = Some([0xaa; 32]);
    over_eth.evm_eth_wei = Some(caps.max_evm_eth_wei + 1);
    assert!(evaluate_mainnet_swap_safety(&over_eth, &caps).is_err());

    // Hard ceilings cannot be bypassed by raising caps.
    let mut c = caps.clone();
    c.max_btc_sats = HARD_CEILING_BTC_SATS + 1;
    assert!(c.validate().is_err());
    let mut c = caps.clone();
    c.max_xmr_piconero = HARD_CEILING_XMR_PICONERO + 1;
    assert!(c.validate().is_err());
    let mut c = caps.clone();
    c.max_evm_stablecoin_atomic_6dec = HARD_CEILING_EVM_STABLECOIN_6DEC + 1;
    assert!(c.validate().is_err());
    let mut c = caps.clone();
    c.max_evm_eth_wei = HARD_CEILING_EVM_ETH_WEI + 1;
    assert!(c.validate().is_err());
    let mut c = caps.clone();
    c.max_omni_property_units = HARD_CEILING_OMNI_UNITS + 1;
    assert!(c.validate().is_err());
    let mut c = caps.clone();
    c.min_btc_confs = 5;
    assert!(c.validate().is_err());
    let mut c = caps;
    c.min_xmr_confs = 9;
    assert!(c.validate().is_err());
}

#[test]
fn mainnet_gate_enforces_journal_watchtower_bytecode_pin_fee_and_confs() {
    let caps = MainnetCanaryCaps::default();

    let mut no_journal = valid_tier1_req();
    no_journal.has_disk_journal = false;
    assert!(evaluate_mainnet_swap_safety(&no_journal, &caps).is_err());

    let mut no_wt = valid_tier1_req();
    no_wt.watchtower_active = false;
    assert!(evaluate_mainnet_swap_safety(&no_wt, &caps).is_err());

    let mut with_fee = valid_tier1_req();
    with_fee.protocol_fee_bps = 1;
    assert!(evaluate_mainnet_swap_safety(&with_fee, &caps).is_err());
    with_fee.is_mainnet = false;
    assert!(evaluate_mainnet_swap_safety(&with_fee, &caps).is_err());

    let mut low_btc_confs = valid_tier1_req();
    low_btc_confs.btc_confs = Some(5);
    assert!(evaluate_mainnet_swap_safety(&low_btc_confs, &caps).is_err());

    let mut low_xmr_confs = valid_tier1_req();
    low_xmr_confs.xmr_confs = Some(9);
    assert!(evaluate_mainnet_swap_safety(&low_xmr_confs, &caps).is_err());

    let mut tier2_no_pin = valid_tier1_req();
    tier2_no_pin.tier = SwapRailTier::Tier2EvmStablecoinEth;
    tier2_no_pin.escrow_code_hash = None;
    assert!(evaluate_mainnet_swap_safety(&tier2_no_pin, &caps).is_err());

    tier2_no_pin.escrow_code_hash = Some([0u8; 32]);
    assert!(evaluate_mainnet_swap_safety(&tier2_no_pin, &caps).is_err());

    tier2_no_pin.escrow_code_hash = Some(KECCAK256_EMPTY_CODE_HASH);
    assert!(evaluate_mainnet_swap_safety(&tier2_no_pin, &caps).is_err());

    tier2_no_pin.escrow_code_hash = Some([0x42u8; 32]);
    assert!(evaluate_mainnet_swap_safety(&tier2_no_pin, &caps).is_ok());

    let mut two_hop = valid_tier1_req();
    two_hop.hop_count = 2;
    assert!(evaluate_mainnet_swap_safety(&two_hop, &caps).is_err());
}
