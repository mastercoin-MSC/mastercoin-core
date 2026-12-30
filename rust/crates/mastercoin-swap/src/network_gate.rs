//! Refuse new mainnet swaps until external audit.
//!
//! Shared gate for every path that opens a new live swap: configured BTC
//! or XMR mainnet networks are refused, the connected node's actual chain
//! must verify as the configured test network, and verification failure
//! is fail-closed. Recovery of existing swaps does not pass through this
//! gate. There is no override.

use crate::btc_rpc::BitcoinRpcClient;
use crate::monero_leg::{monero_network_from_address, MoneroNetwork, MoneroWalletRpcClient};
use crate::swap_leg::SwapError;
use crate::taproot_leg::TaprootNetwork;

/// Neutral refusal wording for new mainnet swaps.
pub const NEW_MAINNET_SWAP_REFUSAL: &str = "refuse new mainnet swaps until external audit";

fn refusal(detail: String) -> SwapError {
    SwapError::InvalidState(format!("{NEW_MAINNET_SWAP_REFUSAL}: {detail}"))
}

/// Refuse when either configured network for a new swap is mainnet.
pub fn ensure_new_swap_networks_allowed(
    btc_network: TaprootNetwork,
    xmr_network: MoneroNetwork,
) -> Result<(), SwapError> {
    if btc_network == TaprootNetwork::Mainnet {
        return Err(refusal("BTC network is mainnet".to_string()));
    }
    if xmr_network == MoneroNetwork::Mainnet {
        return Err(refusal("XMR network is mainnet".to_string()));
    }
    Ok(())
}

/// Strict `--network` parsing: unknown values are an error, never a
/// silent fallback. Accepts the values the CLI has always accepted.
pub fn parse_btc_network(s: &str) -> Result<TaprootNetwork, SwapError> {
    match s {
        "mainnet" | "main" => Ok(TaprootNetwork::Mainnet),
        "testnet" | "test" => Ok(TaprootNetwork::Testnet),
        "signet" => Ok(TaprootNetwork::Signet),
        "regtest" => Ok(TaprootNetwork::Regtest),
        other => Err(SwapError::InvalidState(format!(
            "unknown --network value '{other}' (expected signet|mainnet|testnet|regtest)"
        ))),
    }
}

/// Strict `--xmr-network` parsing: unknown values are an error, never a
/// silent fallback. Accepts the values the CLI has always accepted.
pub fn parse_xmr_network(s: &str) -> Result<MoneroNetwork, SwapError> {
    match s {
        "mainnet" | "main" => Ok(MoneroNetwork::Mainnet),
        "testnet" | "test" => Ok(MoneroNetwork::Testnet),
        "stagenet" => Ok(MoneroNetwork::Stagenet),
        other => Err(SwapError::InvalidState(format!(
            "unknown --xmr-network value '{other}' (expected stagenet|mainnet|testnet)"
        ))),
    }
}

/// Map a `bitcoind` `getblockchaininfo` `"chain"` value to a network.
pub fn btc_network_from_chain_name(chain: &str) -> Option<TaprootNetwork> {
    match chain {
        "main" => Some(TaprootNetwork::Mainnet),
        "test" => Some(TaprootNetwork::Testnet),
        "signet" => Some(TaprootNetwork::Signet),
        "regtest" => Some(TaprootNetwork::Regtest),
        _ => None,
    }
}

/// Verify the connected Bitcoin node's actual chain for a new live swap:
/// a mainnet node is refused, a chain that differs from `expected` is
/// refused, and any failure to verify is fail-closed.
pub fn verify_btc_rpc_chain(
    client: &BitcoinRpcClient,
    expected: TaprootNetwork,
) -> Result<(), SwapError> {
    let chain = client.get_blockchain_chain_name().map_err(|e| {
        refusal(format!(
            "cannot verify connected BTC node chain at {}: {e}",
            client.endpoint
        ))
    })?;
    let actual = btc_network_from_chain_name(&chain).ok_or_else(|| {
        refusal(format!(
            "connected BTC node at {} reported unknown chain '{chain}'",
            client.endpoint
        ))
    })?;
    if actual == TaprootNetwork::Mainnet {
        return Err(refusal(format!(
            "connected BTC node at {} is on mainnet",
            client.endpoint
        )));
    }
    if actual != expected {
        return Err(SwapError::InvalidState(format!(
            "connected BTC node at {} is on chain '{chain}', which does not match the configured BTC network",
            client.endpoint
        )));
    }
    Ok(())
}

/// Verify the connected Monero wallet's actual network for a new live
/// swap, from the network prefix of its primary address: a mainnet
/// wallet is refused, a network that differs from `expected` is refused,
/// and any failure to verify is fail-closed.
pub fn verify_xmr_rpc_network(
    client: &MoneroWalletRpcClient,
    expected: MoneroNetwork,
) -> Result<(), SwapError> {
    let address = client.get_address().map_err(|e| {
        refusal(format!(
            "cannot verify connected XMR node network at {}: {e}",
            client.endpoint
        ))
    })?;
    let actual = monero_network_from_address(&address).ok_or_else(|| {
        refusal(format!(
            "connected XMR node at {} reported an address on an unknown network",
            client.endpoint
        ))
    })?;
    if actual == MoneroNetwork::Mainnet {
        return Err(refusal(format!(
            "connected XMR node at {} is on mainnet",
            client.endpoint
        )));
    }
    if actual != expected {
        return Err(SwapError::InvalidState(format!(
            "connected XMR node at {} is on a network that does not match the configured XMR network",
            client.endpoint
        )));
    }
    Ok(())
}

/// Verify every connected node supplied for a new live swap. Nodes that
/// are not configured impose no chain to verify; configured networks are
/// refused outright when mainnet (see
/// [`ensure_new_swap_networks_allowed`], which callers run first).
pub fn verify_new_live_swap_nodes(
    btc_rpc: Option<&BitcoinRpcClient>,
    btc_network: TaprootNetwork,
    xmr_rpc: Option<&MoneroWalletRpcClient>,
    xmr_network: MoneroNetwork,
) -> Result<(), SwapError> {
    if let Some(client) = btc_rpc {
        verify_btc_rpc_chain(client, btc_network)?;
    }
    if let Some(client) = xmr_rpc {
        verify_xmr_rpc_network(client, xmr_network)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_refuses_mainnet_networks_and_allows_test_networks() {
        assert!(ensure_new_swap_networks_allowed(
            TaprootNetwork::Mainnet,
            MoneroNetwork::Stagenet
        )
        .is_err());
        assert!(ensure_new_swap_networks_allowed(
            TaprootNetwork::Signet,
            MoneroNetwork::Mainnet
        )
        .is_err());
        for (btc, xmr) in [
            (TaprootNetwork::Signet, MoneroNetwork::Stagenet),
            (TaprootNetwork::Regtest, MoneroNetwork::Stagenet),
            (TaprootNetwork::Testnet, MoneroNetwork::Testnet),
            (TaprootNetwork::Signet, MoneroNetwork::Testnet),
        ] {
            assert!(ensure_new_swap_networks_allowed(btc, xmr).is_ok());
        }
    }

    #[test]
    fn strict_network_parsing_keeps_valid_values_and_rejects_unknown() {
        assert_eq!(parse_btc_network("mainnet").unwrap(), TaprootNetwork::Mainnet);
        assert_eq!(parse_btc_network("main").unwrap(), TaprootNetwork::Mainnet);
        assert_eq!(parse_btc_network("testnet").unwrap(), TaprootNetwork::Testnet);
        assert_eq!(parse_btc_network("test").unwrap(), TaprootNetwork::Testnet);
        assert_eq!(parse_btc_network("signet").unwrap(), TaprootNetwork::Signet);
        assert_eq!(parse_btc_network("regtest").unwrap(), TaprootNetwork::Regtest);
        assert!(parse_btc_network("bogusnet").is_err());
        assert!(parse_btc_network("").is_err());

        assert_eq!(parse_xmr_network("mainnet").unwrap(), MoneroNetwork::Mainnet);
        assert_eq!(parse_xmr_network("main").unwrap(), MoneroNetwork::Mainnet);
        assert_eq!(parse_xmr_network("testnet").unwrap(), MoneroNetwork::Testnet);
        assert_eq!(parse_xmr_network("test").unwrap(), MoneroNetwork::Testnet);
        assert_eq!(parse_xmr_network("stagenet").unwrap(), MoneroNetwork::Stagenet);
        assert!(parse_xmr_network("signet").is_err());
        assert!(parse_xmr_network("bogusnet").is_err());
    }

    #[test]
    fn chain_name_mapping_covers_bitcoind_values() {
        assert_eq!(btc_network_from_chain_name("main"), Some(TaprootNetwork::Mainnet));
        assert_eq!(btc_network_from_chain_name("test"), Some(TaprootNetwork::Testnet));
        assert_eq!(btc_network_from_chain_name("signet"), Some(TaprootNetwork::Signet));
        assert_eq!(btc_network_from_chain_name("regtest"), Some(TaprootNetwork::Regtest));
        assert_eq!(btc_network_from_chain_name("bogus"), None);
    }

    #[test]
    fn monero_address_network_roundtrips_encoder_prefixes() {
        use crate::monero_leg::encode_monero_standard_address;
        for net in [
            MoneroNetwork::Mainnet,
            MoneroNetwork::Stagenet,
            MoneroNetwork::Testnet,
        ] {
            let addr = encode_monero_standard_address(net, &[0x11; 32], &[0x22; 32]);
            assert_eq!(monero_network_from_address(&addr), Some(net));
        }
        assert_eq!(monero_network_from_address("not-an-address"), None);
        assert_eq!(monero_network_from_address(""), None);
    }
}
