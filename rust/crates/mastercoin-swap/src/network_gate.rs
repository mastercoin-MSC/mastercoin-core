//! Refuse new mainnet swaps until external audit.
//!
//! Shared gate for every path that opens a new live swap: configured BTC
//! or XMR mainnet networks are refused, the connected node's actual chain
//! must verify as the configured test network, and verification failure
//! is fail-closed. Recovery of existing swaps does not pass through this
//! gate. There is no override.

use mastercoin_shielded::subaddress::ShieldedNetwork;

use crate::adapter::evm::chain_by_id;
use crate::adapter::evm_rpc::EvmRpcClient;
use crate::adapter::solana::SolanaCluster;
use crate::btc_rpc::BitcoinRpcClient;
use crate::ln_leg::{LightningNetwork, LightningRpcClient};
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
    ensure_btc_network_allowed_for_new_swap(btc_network)?;
    ensure_xmr_network_allowed_for_new_swap(xmr_network)
}

/// Refuse a new live Bitcoin-side funding/opening step on mainnet. Placed
/// inside the low-level funding primitives so every higher-level engine
/// (daemon, BTC<->EVM, direct library callers) inherits the gate.
/// Claim/refund of existing swaps does not pass through here.
pub fn ensure_btc_network_allowed_for_new_swap(
    btc_network: TaprootNetwork,
) -> Result<(), SwapError> {
    if btc_network == TaprootNetwork::Mainnet {
        return Err(refusal("BTC network is mainnet".to_string()));
    }
    Ok(())
}

/// Refuse a new live Monero-side funding/opening step on mainnet.
pub fn ensure_xmr_network_allowed_for_new_swap(
    xmr_network: MoneroNetwork,
) -> Result<(), SwapError> {
    if xmr_network == MoneroNetwork::Mainnet {
        return Err(refusal("XMR network is mainnet".to_string()));
    }
    Ok(())
}

/// Refuse to fund a Monero lock address for a new swap when the address
/// is on mainnet, or when its network cannot be determined at all
/// (fail closed: an address whose network is unknowable must never
/// receive new-swap funds). Returns the verified non-mainnet network.
pub fn ensure_xmr_address_allowed_for_new_swap(
    lock_address: &str,
) -> Result<MoneroNetwork, SwapError> {
    let network = monero_network_from_address(lock_address).ok_or_else(|| {
        refusal(
            "Monero lock address is on an unknown network, so it cannot be verified as a test network"
                .to_string(),
        )
    })?;
    ensure_xmr_network_allowed_for_new_swap(network)?;
    Ok(network)
}

/// Refuse to fund a new EVM escrow lock on a mainnet chain (or a chain
/// this build does not know, fail closed).
pub fn ensure_evm_chain_allowed_for_new_swap(chain_id: u64) -> Result<(), SwapError> {
    let chain = chain_by_id(chain_id).ok_or_else(|| {
        refusal(format!(
            "EVM chain_id {chain_id} is unknown, so it cannot be verified as a test network"
        ))
    })?;
    if chain.mainnet {
        return Err(refusal(format!(
            "EVM chain {} (chain_id {chain_id}) is mainnet",
            chain.name
        )));
    }
    Ok(())
}

/// Verify the connected EVM node's actual chain for a new swap via
/// `eth_chainId`: a mainnet (or unknown) chain is refused, a chain
/// that differs from `expected_chain_id` is refused, and any failure
/// to verify is fail-closed. Signed EVM transactions bind the
/// chain id they were built for, so without this check an adapter
/// configured for a testnet could be pointed at a mainnet node and
/// broadcast there.
pub fn verify_evm_rpc_chain_id(
    client: &EvmRpcClient,
    expected_chain_id: u64,
) -> Result<(), SwapError> {
    ensure_evm_chain_allowed_for_new_swap(expected_chain_id)?;
    let actual = client.eth_chain_id().map_err(|e| {
        refusal(format!(
            "cannot verify connected EVM node chain at {}: {e}",
            client.url
        ))
    })?;
    let actual_chain = chain_by_id(actual).ok_or_else(|| {
        refusal(format!(
            "connected EVM node at {} reported unknown chain_id {actual}",
            client.url
        ))
    })?;
    if actual_chain.mainnet {
        return Err(refusal(format!(
            "connected EVM node at {} is on mainnet chain {} (chain_id {actual})",
            client.url, actual_chain.name
        )));
    }
    if actual != expected_chain_id {
        return Err(SwapError::InvalidState(format!(
            "connected EVM node at {} is on chain_id {actual}, which does not match the configured EVM chain_id {expected_chain_id}",
            client.url
        )));
    }
    Ok(())
}

/// Refuse a new Lightning lock on mainnet.
pub fn ensure_ln_network_allowed_for_new_swap(
    network: LightningNetwork,
) -> Result<(), SwapError> {
    if network == LightningNetwork::Mainnet {
        return Err(refusal("Lightning network is mainnet".to_string()));
    }
    Ok(())
}

/// Verify the connected Lightning node's actual network for a new
/// swap via `getinfo`: a mainnet node is refused, a network that
/// differs from `expected` is refused, and any failure to verify
/// (including a node that reports no recognizable network) is
/// fail-closed.
pub fn verify_ln_rpc_network(
    client: &LightningRpcClient,
    expected: LightningNetwork,
) -> Result<(), SwapError> {
    ensure_ln_network_allowed_for_new_swap(expected)?;
    let actual = client.node_network().map_err(|e| {
        refusal(format!(
            "cannot verify connected LN node network at {}: {e}",
            client.endpoint
        ))
    })?;
    if actual == LightningNetwork::Mainnet {
        return Err(refusal(format!(
            "connected LN node at {} is on mainnet",
            client.endpoint
        )));
    }
    if actual != expected {
        return Err(SwapError::InvalidState(format!(
            "connected LN node at {} is on network {actual:?}, which does not match the configured Lightning network {expected:?}",
            client.endpoint
        )));
    }
    Ok(())
}

/// Refuse to fund a new Solana escrow lock on mainnet-beta.
pub fn ensure_solana_cluster_allowed_for_new_swap(
    cluster: SolanaCluster,
) -> Result<(), SwapError> {
    if cluster == SolanaCluster::MainnetBeta {
        return Err(refusal("Solana cluster is mainnet-beta".to_string()));
    }
    Ok(())
}

/// Well-known `getGenesisHash` values for the public Solana clusters.
pub const SOLANA_MAINNET_GENESIS_HASH: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
pub const SOLANA_DEVNET_GENESIS_HASH: &str = "EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG";
pub const SOLANA_TESTNET_GENESIS_HASH: &str = "4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY";

/// Map a Solana `getGenesisHash` result to its cluster.
pub fn solana_cluster_from_genesis_hash(hash: &str) -> Option<SolanaCluster> {
    match hash {
        SOLANA_MAINNET_GENESIS_HASH => Some(SolanaCluster::MainnetBeta),
        SOLANA_DEVNET_GENESIS_HASH => Some(SolanaCluster::Devnet),
        SOLANA_TESTNET_GENESIS_HASH => Some(SolanaCluster::Testnet),
        _ => None,
    }
}

/// Verify the connected Solana node's actual cluster for a new swap via
/// `getGenesisHash`: Solana transactions carry no chain id, so the
/// cluster is whatever node supplies the recent blockhash. A mainnet
/// node is refused, a cluster that differs from `expected` is refused,
/// and any failure to verify is fail-closed.
pub fn verify_solana_rpc_genesis(
    client: &crate::adapter::solana::SolanaRpcClient,
    expected: SolanaCluster,
) -> Result<(), SwapError> {
    ensure_solana_cluster_allowed_for_new_swap(expected)?;
    let hash = client.get_genesis_hash().map_err(|e| {
        refusal(format!(
            "cannot verify connected Solana node cluster at {}: {e}",
            client.url
        ))
    })?;
    let actual = solana_cluster_from_genesis_hash(&hash).ok_or_else(|| {
        refusal(format!(
            "connected Solana node at {} reported unknown genesis hash '{hash}'",
            client.url
        ))
    })?;
    if actual == SolanaCluster::MainnetBeta {
        return Err(refusal(format!(
            "connected Solana node at {} is on mainnet-beta",
            client.url
        )));
    }
    if actual != expected {
        return Err(SwapError::InvalidState(format!(
            "connected Solana node at {} is on cluster {}, which does not match the configured Solana cluster",
            client.url,
            actual.domain_id()
        )));
    }
    Ok(())
}

/// Refuse a new shielded-pool swap from a wallet bound to the mainnet
/// shielded network (`msc1` HRP). The wallet's network is the only
/// binding between a shielded pool and an L1 network, so callers must
/// also check it matches their configured L1 network.
pub fn ensure_shielded_network_allowed_for_new_swap(
    network: ShieldedNetwork,
) -> Result<(), SwapError> {
    if network == ShieldedNetwork::Mainnet {
        return Err(refusal("shielded wallet network is mainnet".to_string()));
    }
    Ok(())
}

/// Refusal for a shielded address whose network prefix cannot be
/// recognized at all (fail closed).
pub fn refusal_for_unknown_shielded_address() -> SwapError {
    refusal(
        "shielded address is on an unknown network, so it cannot be verified as a test network"
            .to_string(),
    )
}

/// Shielded address network that corresponds to an L1 Bitcoin network.
pub fn shielded_network_for_btc(network: TaprootNetwork) -> ShieldedNetwork {
    match network {
        TaprootNetwork::Mainnet => ShieldedNetwork::Mainnet,
        TaprootNetwork::Testnet => ShieldedNetwork::Testnet,
        TaprootNetwork::Signet => ShieldedNetwork::Signet,
        TaprootNetwork::Regtest => ShieldedNetwork::Regtest,
    }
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

/// True when a `monero-wallet-rpc` error only means that no wallet file
/// is currently open (JSON-RPC `-13: No wallet file`). A daemon started
/// with `--wallet-dir` and no `--wallet-file` sits in exactly this state
/// at startup, and returns to it after every `close_wallet`, so the
/// open-wallet address probe cannot be the only network signal.
pub fn xmr_rpc_error_means_no_wallet_open(err: &SwapError) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("no wallet file") || msg.contains("no wallet open") || msg.contains("-13")
}

/// Verify the connected Monero wallet's actual network for a new live
/// swap, from the network prefix of its primary address: a mainnet
/// wallet is refused, a network that differs from `expected` is refused,
/// and any other failure to verify is fail-closed.
///
/// When no wallet is open yet there is no primary address to read and
/// also nothing that can move funds: the endpoint must still answer as
/// a live `monero-wallet-rpc` (`get_languages` needs no open wallet),
/// and verification is deferred to the first point where a wallet
/// exists. Every later funding step re-checks the destination lock
/// address's own network ([`ensure_xmr_address_allowed_for_new_swap`]
/// inside `fund_monero_lock`), and a wallet generated on the wrong
/// network derives a different address than the quoted lock, so a
/// mismatched daemon can never sweep or fund a mainnet lock through
/// this deferral.
pub fn verify_xmr_rpc_network(
    client: &MoneroWalletRpcClient,
    expected: MoneroNetwork,
) -> Result<(), SwapError> {
    let address = match client.get_address() {
        Ok(address) => address,
        Err(e) if xmr_rpc_error_means_no_wallet_open(&e) => {
            client.call_raw("get_languages", "{}").map_err(|probe| {
                refusal(format!(
                    "cannot verify connected XMR node network at {}: no wallet is open and the wallet-less probe failed: {probe}",
                    client.endpoint
                ))
            })?;
            return Ok(());
        }
        Err(e) => {
            return Err(refusal(format!(
                "cannot verify connected XMR node network at {}: {e}",
                client.endpoint
            )));
        }
    };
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

    #[test]
    fn low_level_funding_gates_refuse_mainnet_and_unknown_networks() {
        use crate::monero_leg::encode_monero_standard_address;

        // EVM: every pinned mainnet chain refuses, testnets pass, and an
        // unknown chain_id fails closed instead of passing unverified.
        for mainnet_id in [42161u64, 8453, 10, 137, 1] {
            let err = ensure_evm_chain_allowed_for_new_swap(mainnet_id)
                .expect_err("mainnet EVM chain must refuse new swaps")
                .to_string();
            assert!(err.contains(NEW_MAINNET_SWAP_REFUSAL), "{err}");
            assert!(err.contains("is mainnet"), "{err}");
        }
        for testnet_id in [421614u64, 11155111] {
            assert!(ensure_evm_chain_allowed_for_new_swap(testnet_id).is_ok());
        }
        assert!(ensure_evm_chain_allowed_for_new_swap(999_999).is_err());

        // Solana: mainnet-beta refuses, devnet/testnet pass.
        assert!(
            ensure_solana_cluster_allowed_for_new_swap(SolanaCluster::MainnetBeta).is_err()
        );
        assert!(ensure_solana_cluster_allowed_for_new_swap(SolanaCluster::Devnet).is_ok());
        assert!(ensure_solana_cluster_allowed_for_new_swap(SolanaCluster::Testnet).is_ok());

        // Shielded: mainnet HRP binding refuses, test networks pass.
        assert!(
            ensure_shielded_network_allowed_for_new_swap(ShieldedNetwork::Mainnet).is_err()
        );
        for net in [
            ShieldedNetwork::Signet,
            ShieldedNetwork::Testnet,
            ShieldedNetwork::Regtest,
        ] {
            assert!(ensure_shielded_network_allowed_for_new_swap(net).is_ok());
        }
        assert_eq!(
            shielded_network_for_btc(TaprootNetwork::Regtest),
            ShieldedNetwork::Regtest
        );

        // XMR lock address: mainnet refuses, stagenet passes, and an
        // address whose network cannot be decoded fails closed.
        let mainnet_addr =
            encode_monero_standard_address(MoneroNetwork::Mainnet, &[0x11; 32], &[0x22; 32]);
        let err = ensure_xmr_address_allowed_for_new_swap(&mainnet_addr)
            .expect_err("mainnet lock address must refuse")
            .to_string();
        assert!(err.contains(NEW_MAINNET_SWAP_REFUSAL), "{err}");
        let stagenet_addr =
            encode_monero_standard_address(MoneroNetwork::Stagenet, &[0x11; 32], &[0x22; 32]);
        assert_eq!(
            ensure_xmr_address_allowed_for_new_swap(&stagenet_addr).unwrap(),
            MoneroNetwork::Stagenet
        );
        assert!(ensure_xmr_address_allowed_for_new_swap("not-an-address").is_err());
    }

    #[test]
    fn ln_gate_and_node_network_names() {
        use crate::ln_leg::ln_network_from_node_name;

        let err = ensure_ln_network_allowed_for_new_swap(LightningNetwork::Mainnet)
            .expect_err("mainnet LN must refuse new swaps")
            .to_string();
        assert!(err.contains(NEW_MAINNET_SWAP_REFUSAL), "{err}");
        for net in [
            LightningNetwork::Testnet,
            LightningNetwork::Signet,
            LightningNetwork::Regtest,
        ] {
            assert!(ensure_ln_network_allowed_for_new_swap(net).is_ok());
        }
        // LND names and CLN's `bitcoin` mainnet both map; anything
        // else is unrecognized and fails closed at verification.
        assert_eq!(
            ln_network_from_node_name("mainnet"),
            Some(LightningNetwork::Mainnet)
        );
        assert_eq!(
            ln_network_from_node_name("bitcoin"),
            Some(LightningNetwork::Mainnet)
        );
        assert_eq!(
            ln_network_from_node_name("signet"),
            Some(LightningNetwork::Signet)
        );
        assert_eq!(ln_network_from_node_name("bogusnet"), None);
        assert_eq!(ln_network_from_node_name(""), None);
    }

    #[test]
    fn no_wallet_open_error_is_recognized_exactly() {
        assert!(xmr_rpc_error_means_no_wallet_open(&SwapError::Rpc(
            r#"JSON-RPC error: {"error":{"code":-13,"message":"No wallet file"}}"#.to_string()
        )));
        assert!(!xmr_rpc_error_means_no_wallet_open(&SwapError::Rpc(
            "connection refused".to_string()
        )));
        assert!(!xmr_rpc_error_means_no_wallet_open(
            &SwapError::InvalidState("daemon is busy".to_string())
        ));
    }
}
