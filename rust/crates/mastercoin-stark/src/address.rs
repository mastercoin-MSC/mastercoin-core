//! Bech32m private addresses (STARK-PRIVATE-TRANSFER-SPEC §5,
//! refined by #751): `mscp1...` on mainnet, `tmscp1...` on
//! signet/testnet/regtest. Payload is `version(0x00) || pk_hash(32)`
//! — 33 bytes, 53 Bech32 data words, 64/65 characters total.
//!
//! Decoding is strict BIP-350: single case only, characters in
//! `[33, 126]`, separator is the last `1`, HRP must be exactly
//! `mscp` or `tmscp`, Bech32m checksum constant `0x2bc830a3`
//! (plain Bech32 strings refuse), no padding in the 5-to-8 bit
//! conversion, version byte must be `0`, and the recovered
//! `pk_hash` must be a canonical `StarkDigest`. Cross-network use
//! refuses in `decode_private_address_for`.

use crate::digest::StarkDigest;
use mastercoin_ledger_core::LedgerNetwork;
use std::fmt;

pub const HRP_MAINNET: &str = "mscp";
pub const HRP_TEST_NETWORKS: &str = "tmscp";
pub const ADDRESS_VERSION: u8 = 0x00;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateAddressClass {
    Mainnet,
    TestNetworks,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressError {
    Empty,
    InvalidLength,
    MixedCase,
    InvalidCharacter,
    MissingSeparator,
    InvalidHrp,
    WrongNetworkClass,
    InvalidChecksum,
    InvalidPadding,
    UnsupportedVersion(u8),
    NonCanonicalDigest,
}

impl fmt::Display for AddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for AddressError {}

pub fn hrp_for_network(network: LedgerNetwork) -> &'static str {
    match network {
        LedgerNetwork::Mainnet => HRP_MAINNET,
        LedgerNetwork::Testnet | LedgerNetwork::Signet | LedgerNetwork::Regtest => {
            HRP_TEST_NETWORKS
        }
    }
}

fn class_of(network: LedgerNetwork) -> PrivateAddressClass {
    match network {
        LedgerNetwork::Mainnet => PrivateAddressClass::Mainnet,
        _ => PrivateAddressClass::TestNetworks,
    }
}

fn hrp_expand(hrp: &str) -> Vec<u32> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(u32::from(b >> 5));
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(u32::from(b & 31));
    }
    out
}

fn polymod(values: &[u32]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ v;
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn create_checksum(hrp: &str, data: &[u32]) -> [u32; 6] {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data);
    values.extend_from_slice(&[0; 6]);
    let pm = polymod(&values) ^ BECH32M_CONST;
    let mut out = [0u32; 6];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (pm >> (5 * (5 - i))) & 31;
    }
    out
}

fn convert_bits(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u32>> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to) - 1;
    let mut out = Vec::new();
    for value in data {
        acc = (acc << from) | u32::from(*value);
        bits += from;
        while bits >= to {
            bits -= to;
            out.push((acc >> bits) & maxv);
        }
    }
    if pad {
        if bits > 0 {
            out.push((acc << (to - bits)) & maxv);
        }
    } else if bits >= from || ((acc << (to - bits)) & maxv) != 0 {
        return None;
    }
    Some(out)
}

/// Encode a public-key hash as a private address for `network`.
pub fn encode_private_address(network: LedgerNetwork, pk_hash: &StarkDigest) -> String {
    let hrp = hrp_for_network(network);
    let mut payload = Vec::with_capacity(33);
    payload.push(ADDRESS_VERSION);
    payload.extend_from_slice(&pk_hash.to_bytes());
    let data = convert_bits(&payload, 8, 5, true).expect("fixed-size payload converts");
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for d in data.iter().chain(create_checksum(hrp, &data).iter()) {
        out.push(CHARSET[*d as usize] as char);
    }
    out
}

/// Decode any private address, reporting its network class.
pub fn decode_private_address(addr: &str) -> Result<(PrivateAddressClass, StarkDigest), AddressError> {
    if addr.is_empty() {
        return Err(AddressError::Empty);
    }
    if addr.len() < 8 || addr.len() > 90 {
        return Err(AddressError::InvalidLength);
    }
    let has_lower = addr.chars().any(|c| c.is_ascii_lowercase());
    let has_upper = addr.chars().any(|c| c.is_ascii_uppercase());
    if has_lower && has_upper {
        return Err(AddressError::MixedCase);
    }
    if addr.bytes().any(|b| b < 33 || b > 126) {
        return Err(AddressError::InvalidCharacter);
    }
    let lower = addr.to_ascii_lowercase();
    let pos = lower.rfind('1').ok_or(AddressError::MissingSeparator)?;
    if pos == 0 || pos + 7 > lower.len() {
        return Err(AddressError::MissingSeparator);
    }
    let hrp = &lower[..pos];
    let class = match hrp {
        HRP_MAINNET => PrivateAddressClass::Mainnet,
        HRP_TEST_NETWORKS => PrivateAddressClass::TestNetworks,
        _ => return Err(AddressError::InvalidHrp),
    };
    let mut data: Vec<u32> = Vec::with_capacity(lower.len() - pos - 1);
    for b in lower[pos + 1..].bytes() {
        match CHARSET.iter().position(|c| *c == b) {
            Some(i) => data.push(i as u32),
            None => return Err(AddressError::InvalidCharacter),
        }
    }
    let mut check = hrp_expand(hrp);
    check.extend_from_slice(&data);
    if polymod(&check) != BECH32M_CONST {
        return Err(AddressError::InvalidChecksum);
    }
    let payload_words = &data[..data.len() - 6];
    let payload_u8: Vec<u8> = payload_words.iter().map(|w| *w as u8).collect();
    let payload: Vec<u8> = convert_bits(&payload_u8, 5, 8, false)
        .ok_or(AddressError::InvalidPadding)?
        .into_iter()
        .map(|v| v as u8)
        .collect();
    if payload.len() != 33 {
        return Err(AddressError::InvalidLength);
    }
    if payload[0] != ADDRESS_VERSION {
        return Err(AddressError::UnsupportedVersion(payload[0] as u8));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&payload[1..33]);
    let digest = StarkDigest::from_bytes(&bytes).map_err(|_| AddressError::NonCanonicalDigest)?;
    Ok((class, digest))
}

/// Decode an address that must belong to `network`; a mainnet
/// address presented on signet (or vice versa) always refuses.
pub fn decode_private_address_for(
    network: LedgerNetwork,
    addr: &str,
) -> Result<StarkDigest, AddressError> {
    let (class, digest) = decode_private_address(addr)?;
    if class != class_of(network) {
        return Err(AddressError::WrongNetworkClass);
    }
    Ok(digest)
}
