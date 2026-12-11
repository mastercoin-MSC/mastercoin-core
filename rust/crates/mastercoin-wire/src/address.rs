//! Bitcoin P2PKH / P2SH address encoding, decoding, and scriptPubKey conversion.

use crate::base58;
use crate::error::WireError;
use crate::hash::hash160;
use crate::script;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
}

impl Network {
    pub fn from_str_name(s: &str) -> Result<Self, WireError> {
        match s.to_ascii_lowercase().as_str() {
            "main" | "mainnet" => Ok(Network::Mainnet),
            "test" | "testnet" | "signet" => Ok(Network::Testnet),
            "regtest" => Ok(Network::Regtest),
            other => Err(WireError::UnsupportedNetwork(other.to_string())),
        }
    }

    pub fn p2pkh_version(self) -> u8 {
        match self {
            Network::Mainnet => 0x00,
            Network::Testnet | Network::Regtest => 0x6f,
        }
    }

    pub fn p2sh_version(self) -> u8 {
        match self {
            Network::Mainnet => 0x05,
            Network::Testnet | Network::Regtest => 0xc4,
        }
    }

    pub fn wif_version(self) -> u8 {
        match self {
            Network::Mainnet => 0x80,
            Network::Testnet | Network::Regtest => 0xef,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressKind {
    P2pkh([u8; 20]),
    P2sh([u8; 20]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub network: Network,
    pub kind: AddressKind,
}

impl Address {
    pub fn parse(s: &str) -> Result<Self, WireError> {
        let payload = base58::decode_check(s)?;
        if payload.len() != 21 {
            return Err(WireError::InvalidAddress(format!(
                "expected 21 decoded bytes, got {}",
                payload.len()
            )));
        }
        let ver = payload[0];
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&payload[1..21]);
        match ver {
            0x00 => Ok(Address {
                network: Network::Mainnet,
                kind: AddressKind::P2pkh(hash),
            }),
            0x05 => Ok(Address {
                network: Network::Mainnet,
                kind: AddressKind::P2sh(hash),
            }),
            0x6f => Ok(Address {
                network: Network::Testnet,
                kind: AddressKind::P2pkh(hash),
            }),
            0xc4 => Ok(Address {
                network: Network::Testnet,
                kind: AddressKind::P2sh(hash),
            }),
            _ => Err(WireError::InvalidAddress(format!(
                "unsupported base58 version byte 0x{:02x}",
                ver
            ))),
        }
    }

    /// Encode a P2PKH address from a compressed 33-byte public key.
    pub fn p2pkh_from_pubkey(pubkey: &[u8; 33], network: Network) -> Self {
        Address {
            network,
            kind: AddressKind::P2pkh(hash160(pubkey)),
        }
    }

    /// Encode a P2SH-P2WPKH (`3...` / `2...`) address from a compressed 33-byte public key.
    pub fn p2sh_p2wpkh_from_pubkey(pubkey: &[u8; 33], network: Network) -> Self {
        let redeem = script::p2sh_p2wpkh_redeem_script(&hash160(pubkey));
        Address {
            network,
            kind: AddressKind::P2sh(hash160(&redeem)),
        }
    }

    pub fn to_base58(&self) -> String {
        let mut payload = [0u8; 21];
        match self.kind {
            AddressKind::P2pkh(h) => {
                payload[0] = self.network.p2pkh_version();
                payload[1..].copy_from_slice(&h);
            }
            AddressKind::P2sh(h) => {
                payload[0] = self.network.p2sh_version();
                payload[1..].copy_from_slice(&h);
            }
        }
        base58::encode_check(&payload)
    }

    /// Returns the 21-byte `[version || hash160]` encoding used by Omni payloads
    /// (e.g. `CreatePayload_FreezeTokens` / `AddressToBytes` in `createpayload.cpp`).
    pub fn to_omni_address_bytes(&self) -> [u8; 21] {
        let mut out = [0u8; 21];
        match self.kind {
            AddressKind::P2pkh(h) => {
                out[0] = self.network.p2pkh_version();
                out[1..].copy_from_slice(&h);
            }
            AddressKind::P2sh(h) => {
                out[0] = self.network.p2sh_version();
                out[1..].copy_from_slice(&h);
            }
        }
        out
    }

    pub fn script_pubkey(&self) -> Vec<u8> {
        match self.kind {
            AddressKind::P2pkh(h) => script::p2pkh_script_pubkey(&h),
            AddressKind::P2sh(h) => script::p2sh_script_pubkey(&h),
        }
    }

    pub fn is_p2sh(&self) -> bool {
        matches!(self.kind, AddressKind::P2sh(_))
    }
}
