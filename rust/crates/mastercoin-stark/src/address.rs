//! Bech32m private addresses (STARK-PRIVATE-TRANSFER-SPEC §5,
//! refined by #751): one distinct HRP per `LedgerNetwork` —
//! `mscp1...` mainnet, `tmscp1...` testnet, `smscp1...` signet,
//! `rmscp1...` regtest. Payload is `version(0x00) || pk_hash(32)`
//! — 33 bytes, 53 Bech32 data words, 64/65 characters total.
//!
//! The HRP must distinguish every network, not just mainnet from
//! the rest: `H_pk` domain-separates on `network_tag` and
//! `chain_id` (`poseidon2::safe_header`), so a `pk_hash` minted
//! on one network has no matching secret key on any other. An
//! earlier revision folded testnet/signet/regtest onto the one
//! HRP `tmscp`, which let a regtest (or testnet) address decode
//! cleanly on signet and silently burn the funds sent to it
//! (Gemini red-team B-2 on PR #757). Pre-fix `tmscp1...` strings
//! that encoded signet or regtest key hashes therefore no longer
//! decode for those networks; that is the intended fail-closed
//! break, and the same key material re-encodes under the
//! network's own HRP.
//!
//! Decoding is strict BIP-350: single case only, characters in
//! `[33, 126]`, separator is the last `1`, HRP must be exactly
//! one of the four network HRPs, Bech32m checksum constant
//! `0x2bc830a3` (plain Bech32 strings refuse), no padding in the
//! 5-to-8 bit conversion, version byte must be `0`, and the
//! recovered `pk_hash` must be a canonical `StarkDigest`. Any
//! cross-network use refuses in `decode_private_address_for`.

use crate::digest::StarkDigest;
use mastercoin_ledger_core::LedgerNetwork;
use std::fmt;

pub const HRP_MAINNET: &str = "mscp";
pub const HRP_TESTNET: &str = "tmscp";
pub const HRP_SIGNET: &str = "smscp";
pub const HRP_REGTEST: &str = "rmscp";
pub const ADDRESS_VERSION: u8 = 0x00;

const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32M_CONST: u32 = 0x2bc8_30a3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddressError {
    Empty,
    InvalidLength,
    MixedCase,
    InvalidCharacter,
    MissingSeparator,
    InvalidHrp,
    WrongNetwork,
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
        LedgerNetwork::Testnet => HRP_TESTNET,
        LedgerNetwork::Signet => HRP_SIGNET,
        LedgerNetwork::Regtest => HRP_REGTEST,
    }
}

fn network_of_hrp(hrp: &str) -> Option<LedgerNetwork> {
    match hrp {
        HRP_MAINNET => Some(LedgerNetwork::Mainnet),
        HRP_TESTNET => Some(LedgerNetwork::Testnet),
        HRP_SIGNET => Some(LedgerNetwork::Signet),
        HRP_REGTEST => Some(LedgerNetwork::Regtest),
        _ => None,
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

/// Decode any private address, reporting the exact network its
/// HRP names.
pub fn decode_private_address(addr: &str) -> Result<(LedgerNetwork, StarkDigest), AddressError> {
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
    let decoded_network = network_of_hrp(hrp).ok_or(AddressError::InvalidHrp)?;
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
    Ok((decoded_network, digest))
}

/// Decode an address that must belong to exactly `network`; an
/// address minted for any other network — including another
/// test network — always refuses, so funds can never be sent to
/// a `pk_hash` that has no spendable key on this network.
pub fn decode_private_address_for(
    network: LedgerNetwork,
    addr: &str,
) -> Result<StarkDigest, AddressError> {
    let (decoded_network, digest) = decode_private_address(addr)?;
    if decoded_network != network {
        return Err(AddressError::WrongNetwork);
    }
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poseidon2::hash_pk;

    const ALL_NETWORKS: [LedgerNetwork; 4] = [
        LedgerNetwork::Mainnet,
        LedgerNetwork::Testnet,
        LedgerNetwork::Signet,
        LedgerNetwork::Regtest,
    ];

    fn pk() -> StarkDigest {
        StarkDigest([11, 22, 33, 44, 55, 66, 77, 88])
    }

    /// Bech32-family encode with a caller-chosen checksum
    /// constant, so tests can mint plain-Bech32 (const `1`) and
    /// bad-version / non-canonical payloads with otherwise valid
    /// checksums.
    fn encode_raw(hrp: &str, payload: &[u8], checksum_const: u32) -> String {
        let data = convert_bits(payload, 8, 5, true).expect("convert");
        let mut values = hrp_expand(hrp);
        values.extend_from_slice(&data);
        values.extend_from_slice(&[0; 6]);
        let pm = polymod(&values) ^ checksum_const;
        let mut out = String::new();
        out.push_str(hrp);
        out.push('1');
        for d in data.iter() {
            out.push(CHARSET[*d as usize] as char);
        }
        for i in 0..6 {
            out.push(CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
        }
        out
    }

    fn payload(version: u8, digest: &StarkDigest) -> Vec<u8> {
        let mut p = vec![version];
        p.extend_from_slice(&digest.to_bytes());
        p
    }

    #[test]
    fn roundtrip_every_network_with_distinct_hrp() {
        let expected = [
            (LedgerNetwork::Mainnet, "mscp1", 64usize),
            (LedgerNetwork::Testnet, "tmscp1", 65usize),
            (LedgerNetwork::Signet, "smscp1", 65usize),
            (LedgerNetwork::Regtest, "rmscp1", 65usize),
        ];
        for (network, prefix, len) in expected {
            let addr = encode_private_address(network, &pk());
            assert!(addr.starts_with(prefix), "{network:?} address {addr} must start {prefix}");
            assert_eq!(addr.len(), len, "{network:?} address length");
            assert_eq!(decode_private_address(&addr), Ok((network, pk())));
            assert_eq!(decode_private_address_for(network, &addr), Ok(pk()));
            // BIP-350: the all-uppercase form decodes identically.
            assert_eq!(decode_private_address_for(network, &addr.to_ascii_uppercase()), Ok(pk()));
        }
    }

    /// B-2 regression (Gemini red-team, PR #757): every ordered
    /// cross-network pair must refuse. Folding the three test
    /// networks onto one HRP again — the pre-fix behaviour —
    /// makes the six test-network pairs below decode and fails
    /// this test.
    #[test]
    fn attack_cross_network_address_every_pair_refused() {
        for minted in ALL_NETWORKS {
            // Each network's address encodes that network's own
            // `H_pk`, exactly what a recipient would publish.
            let sk = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
            let addr = encode_private_address(minted, &hash_pk(minted, &sk));
            for presented in ALL_NETWORKS {
                if presented == minted {
                    assert!(decode_private_address_for(presented, &addr).is_ok());
                } else {
                    assert_eq!(
                        decode_private_address_for(presented, &addr),
                        Err(AddressError::WrongNetwork),
                        "{minted:?} address presented on {presented:?} must refuse"
                    );
                }
            }
        }
        // The burn premise itself: one secret key hashes to a
        // different `pk_hash` per network, so a note committed
        // to a foreign network's `pk_hash` is unspendable here.
        let sk = StarkDigest([9; 8]);
        let pks: Vec<StarkDigest> = ALL_NETWORKS.iter().map(|n| hash_pk(*n, &sk)).collect();
        for i in 0..4 {
            for j in (i + 1)..4 {
                assert_ne!(pks[i], pks[j], "H_pk must separate every network pair");
            }
        }
    }

    #[test]
    fn malformed_addresses_refused() {
        let addr = encode_private_address(LedgerNetwork::Signet, &pk());
        assert_eq!(decode_private_address(""), Err(AddressError::Empty));
        assert_eq!(decode_private_address("smscp1"), Err(AddressError::InvalidLength));
        // Mixed case.
        let mut mixed = addr.clone();
        mixed.replace_range(0..1, "S");
        assert_eq!(decode_private_address(&mixed), Err(AddressError::MixedCase));
        // Unknown HRP with an otherwise valid Bech32m checksum.
        let bad_hrp = encode_raw("xmscp", &payload(ADDRESS_VERSION, &pk()), BECH32M_CONST);
        assert_eq!(decode_private_address(&bad_hrp), Err(AddressError::InvalidHrp));
        // Missing separator.
        assert_eq!(
            decode_private_address("smscpqqqqqqqqq"),
            Err(AddressError::MissingSeparator)
        );
        // Character outside the Bech32 charset (`b` is excluded).
        let mut bad_char = addr.clone();
        let at = bad_char.rfind('1').expect("separator") + 1;
        bad_char.replace_range(at..at + 1, "b");
        assert_eq!(decode_private_address(&bad_char), Err(AddressError::InvalidCharacter));
        // One flipped checksum character.
        let mut bad_checksum = addr.clone();
        let last = bad_checksum.pop().expect("last char");
        bad_checksum.push(if last == 'q' { 'p' } else { 'q' });
        assert_eq!(
            decode_private_address(&bad_checksum),
            Err(AddressError::InvalidChecksum)
        );
        // Plain Bech32 (checksum constant 1) is not Bech32m.
        let bech32 = encode_raw(HRP_SIGNET, &payload(ADDRESS_VERSION, &pk()), 1);
        assert_eq!(decode_private_address(&bech32), Err(AddressError::InvalidChecksum));
        // Unsupported payload version under a valid checksum.
        let v1 = encode_raw(HRP_SIGNET, &payload(1, &pk()), BECH32M_CONST);
        assert_eq!(decode_private_address(&v1), Err(AddressError::UnsupportedVersion(1)));
        // Non-canonical digest: first word == BABY_BEAR_P.
        let mut raw = vec![ADDRESS_VERSION];
        raw.extend_from_slice(&mastercoin_ledger_core::BABY_BEAR_P.to_be_bytes());
        raw.extend_from_slice(&pk().to_bytes()[4..]);
        let noncanonical = encode_raw(HRP_SIGNET, &raw, BECH32M_CONST);
        assert_eq!(
            decode_private_address(&noncanonical),
            Err(AddressError::NonCanonicalDigest)
        );
        // Non-zero padding bit in the final 5-bit word (33 payload
        // bytes are 264 bits in 53 words, leaving one pad bit).
        let mut words = convert_bits(&payload(ADDRESS_VERSION, &pk()), 8, 5, true).expect("words");
        let last = words.len() - 1;
        assert_eq!(words[last] & 1, 0, "honest pad bit is zero");
        words[last] |= 1;
        let mut padded = String::from("smscp1");
        for d in words.iter().chain(create_checksum(HRP_SIGNET, &words).iter()) {
            padded.push(CHARSET[*d as usize] as char);
        }
        assert_eq!(decode_private_address(&padded), Err(AddressError::InvalidPadding));
    }
}
