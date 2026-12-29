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
    let rest = lower
        .strip_prefix("http://127.0.0.1:")
        .or_else(|| lower.strip_prefix("http://localhost:"))
        .or_else(|| lower.strip_prefix("http://[::1]:"));
    let ok = rest.is_some_and(|tail| {
        let port = tail.split('/').next().unwrap_or("");
        !tail.contains('@')
            && !port.is_empty()
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u16>().is_ok()
    });
    if !ok {
        return Err(BitvmError::Network(format!(
            "RPC must be loopback http://127.0.0.1:<port>, got {url}"
        )));
    }
    Ok(())
}
