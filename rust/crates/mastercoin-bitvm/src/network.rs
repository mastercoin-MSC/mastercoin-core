//! Mainnet refusal is exact: `RoleKeys::from_seeds` and `require_test_network`
//! refuse `Network::Mainnet`. Transaction builders do not take a network.

use mastercoin_wire::Network;

use crate::error::BitvmError;

/// `mastercoin-wire` maps the name `signet` onto [`Network::Testnet`].
/// This function refuses mainnet. It does not, by itself, stop a caller who
/// builds keys without going through `RoleKeys::from_seeds`.
pub fn require_test_network(network: Network) -> Result<(), BitvmError> {
    match network {
        Network::Regtest | Network::Testnet => Ok(()),
        Network::Mainnet => Err(BitvmError::Network(
            "mastercoin-bitvm refuses mainnet: dispute-slice transactions are regtest/signet only"
                .into(),
        )),
    }
}

/// RPC URL gate for the local-node harness. Only loopback HTTP is accepted.
pub fn require_local_rpc(url: &str) -> Result<(), BitvmError> {
    let lower = url.to_ascii_lowercase();
    let ok = lower.starts_with("http://127.0.0.1:")
        || lower.starts_with("http://localhost:")
        || lower.starts_with("http://[::1]:");
    if !ok {
        return Err(BitvmError::Network(format!(
            "RPC must be loopback http://127.0.0.1:<port>, got {url}"
        )));
    }
    Ok(())
}
