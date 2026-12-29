//! Network-aware address parsing and forbidden-destination checks.
//!
//! `mastercoin_wire::Address::parse` maps Base58 `0x6f` / `0xc4` to
//! `Network::Testnet` only. Regtest uses the same version bytes, so this
//! helper re-labels those addresses when the caller is on Regtest.
//! Brief scope keeps the wire crate unchanged.

use crate::types::WatcherError;
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::hash::hash160;

/// Mastercoin Exodus (mainnet / testnet-regtest).
const EXODUS_MAINNET: &str = "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P";
const EXODUS_TESTNET: &str = "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv";
/// Unspendable lock / burn address used by Omni.
const LOCK_ADDRESS: &str = "1111111111111111111114oLvT2";

pub fn network_byte(network: Network) -> u8 {
    match network {
        Network::Mainnet => 0,
        Network::Testnet => 1,
        Network::Regtest => 2,
    }
}

pub fn network_from_byte(b: u8) -> Result<Network, WatcherError> {
    match b {
        0 => Ok(Network::Mainnet),
        1 => Ok(Network::Testnet),
        2 => Ok(Network::Regtest),
        other => Err(WatcherError::InvalidInput(format!(
            "unknown network byte {other}"
        ))),
    }
}

/// Parse `s` and require it to belong to `network`.
///
/// Bech32 is case-insensitive (BIP-173). Mixed-case is rejected by the
/// wire decoder. Base58 Testnet/Regtest version bytes are accepted on
/// either of those two networks.
pub fn parse_address_for_network(s: &str, network: Network) -> Result<Address, WatcherError> {
    let parsed = Address::parse(s)
        .map_err(|e| WatcherError::InvalidInput(format!("invalid Bitcoin address {s:?}: {e}")))?;
    if address_matches_network(&parsed, network) {
        let mut out = parsed;
        out.network = network;
        return Ok(out);
    }
    Err(WatcherError::InvalidInput(format!(
        "address network {:?} does not match required {:?}",
        parsed.network, network
    )))
}

fn address_matches_network(parsed: &Address, network: Network) -> bool {
    if parsed.network == network {
        return true;
    }
    matches!(
        (parsed.network, network, &parsed.kind),
        (
            Network::Testnet,
            Network::Regtest,
            AddressKind::P2pkh(_) | AddressKind::P2sh(_)
        ) | (
            Network::Regtest,
            Network::Testnet,
            AddressKind::P2pkh(_) | AddressKind::P2sh(_)
        )
    )
}

pub fn is_forbidden_destination(address: &str, parsed: &Address) -> bool {
    if address == EXODUS_MAINNET || address == EXODUS_TESTNET || address == LOCK_ADDRESS {
        return true;
    }
    match &parsed.kind {
        AddressKind::P2pkh(h) | AddressKind::P2sh(h) | AddressKind::P2wpkh(h) => *h == [0u8; 20],
        AddressKind::P2wsh(h) | AddressKind::P2tr(h) => *h == [0u8; 32],
    }
}

pub fn reject_forbidden_destination(
    address: &str,
    network: Network,
) -> Result<Address, WatcherError> {
    let parsed = parse_address_for_network(address, network)?;
    if is_forbidden_destination(address, &parsed) {
        return Err(WatcherError::InvalidInput(format!(
            "forbidden destination address {address}"
        )));
    }
    Ok(parsed)
}

/// Canonical scriptPubKey bytes for destination comparison (M-1).
pub fn destination_script(address: &str, network: Network) -> Result<Vec<u8>, WatcherError> {
    Ok(reject_forbidden_destination(address, network)?.script_pubkey())
}

/// Federation vault address must commit to `bip67_vault_script_hash`.
///
/// Accepted forms:
/// - P2WSH whose 32-byte witness program equals the script hash
/// - P2SH-P2WSH whose hash160 equals `hash160(OP_0 || 0x20 || script_hash)`
///
/// P2TR is refused: a taproot output key does not commit to a BIP-67
/// script hash in a form this verifier can check from the hash alone.
pub fn vault_address_commits_to_script_hash(
    vault_address: &str,
    network: Network,
    script_hash: &[u8; 32],
) -> Result<(), WatcherError> {
    let parsed = parse_address_for_network(vault_address, network)?;
    match parsed.kind {
        AddressKind::P2wsh(h) if h == *script_hash => Ok(()),
        AddressKind::P2sh(h) => {
            let mut redeem = Vec::with_capacity(34);
            redeem.push(0x00);
            redeem.push(0x20);
            redeem.extend_from_slice(script_hash);
            if hash160(&redeem) == h {
                Ok(())
            } else {
                Err(WatcherError::InvalidInput(
                    "P2SH vault_address does not commit to bip67_vault_script_hash".into(),
                ))
            }
        }
        AddressKind::P2wsh(_) => Err(WatcherError::InvalidInput(
            "P2WSH vault_address witness program does not match bip67_vault_script_hash".into(),
        )),
        other => Err(WatcherError::InvalidInput(format!(
            "federation vault_address must be P2WSH or P2SH-P2WSH committing to the script hash, got {other:?}"
        ))),
    }
}
