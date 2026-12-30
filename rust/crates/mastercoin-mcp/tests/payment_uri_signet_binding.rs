//! B-1 regression: wallet_parse_payment_uri must bind Signet and Testnet
//! as distinct networks for canonical StarkPrivate recipients.

use mastercoin_mcp::{handle_mcp_line, McpConfig};

const V0_MAINNET: &str = "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6";
const V0_SIGNET: &str = "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu";
const V0_TESTNET: &str = "tmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sgclhu0";
const V0_REGTEST: &str = "rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8";

fn parse_call(id: u32, uri: &str, expected_network: &str) -> String {
    handle_mcp_line(
        &format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"wallet_parse_payment_uri","arguments":{{"uri":"{uri}","expected_network":"{expected_network}"}}}}}}"#
        ),
        &McpConfig::default(),
    )
    .expect("mcp response")
}

#[test]
fn b1_mcp_signet_and_testnet_stark_private_are_not_interchangeable() {
    let valid_signet = parse_call(
        1,
        &format!("mastercoin:{V0_SIGNET}?asset=1&amount=100"),
        "signet",
    );
    assert!(
        valid_signet.contains("\"isError\":false"),
        "valid Signet StarkPrivate URI must parse on Signet: {valid_signet}"
    );
    assert!(valid_signet.contains("StarkPrivate"), "{valid_signet}");
    assert!(valid_signet.contains("Signet"), "{valid_signet}");

    let testnet_on_signet = parse_call(
        2,
        &format!("mastercoin:{V0_TESTNET}?asset=1&amount=100"),
        "signet",
    );
    assert!(
        testnet_on_signet.contains("\"isError\":true"),
        "Testnet StarkPrivate URI must be refused when expected_network is signet: {testnet_on_signet}"
    );

    let signet_on_testnet = parse_call(
        3,
        &format!("mastercoin:{V0_SIGNET}?asset=1&amount=100"),
        "testnet",
    );
    assert!(
        signet_on_testnet.contains("\"isError\":true"),
        "Signet StarkPrivate URI must be refused when expected_network is testnet: {signet_on_testnet}"
    );
}

#[test]
fn b1_mcp_stark_private_cross_network_matrix() {
    let cases = [
        (V0_MAINNET, "mainnet"),
        (V0_SIGNET, "signet"),
        (V0_TESTNET, "testnet"),
        (V0_REGTEST, "regtest"),
    ];
    let mut mismatches = 0usize;
    let mut id = 10u32;
    for (addr, minted) in cases {
        let uri = format!("mastercoin:{addr}?asset=1&amount=42");
        for (_, expected) in cases {
            id += 1;
            let resp = parse_call(id, &uri, expected);
            if minted == expected {
                assert!(
                    resp.contains("\"isError\":false"),
                    "{minted} URI must parse on {expected}: {resp}"
                );
            } else {
                assert!(
                    resp.contains("\"isError\":true"),
                    "{minted} URI must fail on {expected}: {resp}"
                );
                mismatches += 1;
            }
        }
    }
    assert_eq!(mismatches, 12);
}
