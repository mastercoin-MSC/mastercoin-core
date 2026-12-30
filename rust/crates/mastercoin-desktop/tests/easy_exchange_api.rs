//! Integration tests for `mastercoin-desktop` `POST /api/v1/exchange/quote` (Easy Private Exchange).

use mastercoin_desktop::{handle_easy_exchange_quote, DesktopConfig};

#[test]
fn test_desktop_easy_exchange_quote_api_and_adversarial_guards() {
    let mut cfg = DesktopConfig::default();
    cfg.network = "mainnet".to_string();
    cfg.socks5_proxy = Some("127.0.0.1:9050".parse().unwrap());

    // 1. Lowest-Cost Private quote: Arbitrum USDT (0 ETH gas) -> Mastercoin Plonky3 private
    let body = r#"{
        "from_rail": "evm",
        "from_asset": "USDT",
        "amount_atomic": "100000000",
        "destination_input": "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6",
        "preset": "lowest_cost_private",
        "user_has_zero_native_gas": true,
        "l1_fee_rate_sat_vb": 10,
        "batch_participants": 256
    }"#;
    let resp = handle_easy_exchange_quote(body, &cfg).expect("lowest-cost private quote");
    assert!(resp.contains("\"ok\":true"));
    assert!(resp.contains("\"protocol_fee_bps\":0"));
    assert!(resp.contains("\"uses_batched_crowd\":true"));
    assert!(resp.contains("\"gasless_enabled\":true"));
    assert!(resp.contains("\"watchtower_protected\":true"));

    // 2. Adversarial: MaxStealth MUST fail closed when desktop has no Tor socks5_proxy configured!
    let mut no_tor_cfg = cfg.clone();
    no_tor_cfg.socks5_proxy = None;
    let stealth_body = r#"{
        "from_rail": "evm",
        "from_asset": "USDT",
        "amount_atomic": "100000000",
        "destination_input": "bc1pug8q2ceda7f3p30ezptg2mnz4khg9d5v9fd6p454qqs20zdyzw8qnuf8cx",
        "preset": "max_stealth"
    }"#;
    assert!(handle_easy_exchange_quote(stealth_body, &no_tor_cfg).is_err());

    // 3. Adversarial: mainnet desktop refuses Signet/testnet destination!
    let cross_net = r#"{
        "from_rail": "bitcoin-l1",
        "from_asset": "BTC",
        "amount_atomic": "100000",
        "destination_input": "tb1p3uygclnky8qzu8rwvghts5525fg3y8areer5sc6h90l2e3zhjcnqpd86cu",
        "preset": "lowest_cost_private"
    }"#;
    assert!(handle_easy_exchange_quote(cross_net, &cfg).is_err());

    // 4. Adversarial: duplicate JSON keys rejected fail-closed!
    let dup = r#"{"from_rail":"evm","from_rail":"btc","amount_atomic":100,"destination_input":"mscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"}"#;
    assert!(handle_easy_exchange_quote(dup, &cfg).is_err());

    // 5. Adversarial: out-of-range l1_fee_rate_sat_vb and batch_participants rejected fail-closed!
    let bad_fee = r#"{"from_rail":"evm","from_asset":"USDT","amount_atomic":100,"destination_input":"mscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq","l1_fee_rate_sat_vb":0}"#;
    assert!(handle_easy_exchange_quote(bad_fee, &cfg).is_err());
    let bad_batch = r#"{"from_rail":"evm","from_asset":"USDT","amount_atomic":100,"destination_input":"mscp1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq","batch_participants":999999}"#;
    assert!(handle_easy_exchange_quote(bad_batch, &cfg).is_err());
}
