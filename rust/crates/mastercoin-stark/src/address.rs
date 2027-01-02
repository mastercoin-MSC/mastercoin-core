//! Unified `msc1...` BIP-350 Bech32m private addresses
//! (`UNIFIED-MSC1-ADDRESS-SPEC.md` §3.1, §3.2, §6; Group B of #943),
//! delegating to [`mastercoin_wire::unified_addr`].
//!
//! Strict 1-to-1 bijection between `LedgerNetwork` and Bech32m HRP:
//! - `Mainnet` → `msc1...` (63 chars `v0`, 116 chars `v1`)
//! - `Signet`  → `smsc1...` (64 chars `v0`, 117 chars `v1`)
//! - `Testnet` → `tmsc1...` (64 chars `v0`, 117 chars `v1`)
//! - `Regtest` → `rmsc1...` (64 chars `v0`, 117 chars `v1`)
//!
//! Payload layouts:
//! - `v0` (`0x00`, 33 bytes): `0x00 || pk_hash(32)` — compact pool-less
//!   Plonky3 STARK shielded receiver.
//! - `v1` (`0x01`, 66 bytes): `0x01 || pk_hash(32) || mcqr_scheme(1) || mcqr_pq_root(32)` —
//!   unified Shielded STARK + hash-only post-quantum `MCQR` receiver.
//!
//! The HRP must distinguish every network, not just mainnet from the rest:
//! `H_pk` domain-separates on `network_tag` and `chain_id`
//! (`poseidon2::safe_header`), so a `pk_hash` minted on one network has no
//! matching secret key on any other (Gemini red-team B-2 on PR #757). All 12
//! ordered cross-network pairs fail closed in [`decode_private_address_for`].
//! Legacy prefixes (`mscp1`, `smscp1`, `tmscp1`, `rmscp1`, `mscq1`) and
//! internal pool prototype prefixes (`mscpool1`, `smscpool1`, `tmscpool1`,
//! `rmscpool1`) are unconditionally refused.

use crate::digest::StarkDigest;
use mastercoin_ledger_core::LedgerNetwork;

pub use mastercoin_wire::unified_addr::{
    decode_unified_address, decode_unified_address_for, encode_unified_address, UnifiedAddress,
    UnifiedAddressError, UnifiedNetwork, UnifiedReceiver, HRP_MAINNET, HRP_REGTEST, HRP_SIGNET,
    HRP_TESTNET, UNIFIED_VERSION_SHIELDED_MCQR_V1, UNIFIED_VERSION_SHIELDED_V0,
};
pub use mastercoin_wire::McqrScheme;

/// Wire version byte for compact `v0` STARK shielded receivers (`0x00`).
pub const ADDRESS_VERSION: u8 = UNIFIED_VERSION_SHIELDED_V0;
/// Wire version byte for unified `v1` STARK + `MCQR` receivers (`0x01`).
pub const ADDRESS_VERSION_MCQR: u8 = UNIFIED_VERSION_SHIELDED_MCQR_V1;

/// Canonical fail-closed error type for unified private addresses.
pub type AddressError = UnifiedAddressError;

/// Convert a [`LedgerNetwork`] into its canonical [`UnifiedNetwork`].
pub const fn to_unified_network(network: LedgerNetwork) -> UnifiedNetwork {
    match network {
        LedgerNetwork::Mainnet => UnifiedNetwork::Mainnet,
        LedgerNetwork::Signet => UnifiedNetwork::Signet,
        LedgerNetwork::Testnet => UnifiedNetwork::Testnet,
        LedgerNetwork::Regtest => UnifiedNetwork::Regtest,
    }
}

/// Convert a [`UnifiedNetwork`] back into its canonical [`LedgerNetwork`].
pub const fn from_unified_network(network: UnifiedNetwork) -> LedgerNetwork {
    match network {
        UnifiedNetwork::Mainnet => LedgerNetwork::Mainnet,
        UnifiedNetwork::Signet => LedgerNetwork::Signet,
        UnifiedNetwork::Testnet => LedgerNetwork::Testnet,
        UnifiedNetwork::Regtest => LedgerNetwork::Regtest,
    }
}

/// Canonical Bech32m HRP for `network` (`msc`, `smsc`, `tmsc`, or `rmsc`).
pub fn hrp_for_network(network: LedgerNetwork) -> &'static str {
    to_unified_network(network).hrp()
}

/// Encode a canonical non-zero public-key hash as a compact `v0` unified
/// private address (`msc1...` / `smsc1...` / `tmsc1...` / `rmsc1...`,
/// 63 chars on Mainnet, 64 chars on Signet/Testnet/Regtest).
///
/// # Panics
/// Panics if `pk_hash` is non-canonical (any limb `>= BABY_BEAR_P`) or all-zero.
pub fn encode_private_address(network: LedgerNetwork, pk_hash: &StarkDigest) -> String {
    let receiver = UnifiedReceiver::ShieldedStarkV0 {
        pk_hash: pk_hash.to_bytes(),
    };
    encode_unified_address(to_unified_network(network), &receiver)
        .expect("pk_hash must be a canonical non-zero BabyBear StarkDigest")
}

/// Encode a unified `v1` Shielded STARK + Post-Quantum `MCQR` address
/// (`msc1...` 116 chars on Mainnet, `smsc1...`/`tmsc1...`/`rmsc1...` 117 chars
/// on Signet/Testnet/Regtest).
///
/// Fails closed if `pk_hash` is non-canonical or all-zero, or if `mcqr_pq_root`
/// is all-zero.
pub fn encode_private_mcqr_address(
    network: LedgerNetwork,
    pk_hash: &StarkDigest,
    mcqr_scheme: McqrScheme,
    mcqr_pq_root: &[u8; 32],
) -> Result<String, AddressError> {
    let receiver = UnifiedReceiver::ShieldedMcqrV1 {
        pk_hash: pk_hash.to_bytes(),
        mcqr_scheme,
        mcqr_pq_root: *mcqr_pq_root,
    };
    encode_unified_address(to_unified_network(network), &receiver)
}

/// Decode any canonical unified private address (`v0` or `v1`), reporting the
/// exact [`LedgerNetwork`] its HRP names and extracting its canonical `pk_hash`.
///
/// Refuses legacy (`mscp1`/`smscp1`/`tmscp1`/`rmscp1`/`mscq1`) and internal
/// pool (`mscpool1`/`smscpool1`/`tmscpool1`/`rmscpool1`) prefixes fail-closed.
pub fn decode_private_address(addr: &str) -> Result<(LedgerNetwork, StarkDigest), AddressError> {
    let decoded = decode_unified_address(addr)?;
    let digest =
        StarkDigest::from_bytes(decoded.pk_hash()).map_err(|_| AddressError::NonCanonicalDigest)?;
    Ok((from_unified_network(decoded.network), digest))
}

/// Decode a unified private address (`v0` or `v1`) that must belong to exactly
/// `network`; an address minted for any other network — including another test
/// network — always refuses with [`AddressError::WrongNetwork`], so funds can
/// never be sent to a `pk_hash` that has no spendable key on this network.
pub fn decode_private_address_for(
    network: LedgerNetwork,
    addr: &str,
) -> Result<StarkDigest, AddressError> {
    let decoded = decode_unified_address_for(to_unified_network(network), addr)?;
    StarkDigest::from_bytes(decoded.pk_hash()).map_err(|_| AddressError::NonCanonicalDigest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poseidon2::hash_pk;
    use mastercoin_wire::unified_addr::BECH32M_CONST;

    const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

    const ALL_NETWORKS: [LedgerNetwork; 4] = [
        LedgerNetwork::Mainnet,
        LedgerNetwork::Testnet,
        LedgerNetwork::Signet,
        LedgerNetwork::Regtest,
    ];

    fn pk() -> StarkDigest {
        StarkDigest([11, 22, 33, 44, 55, 66, 77, 88])
    }

    fn mcqr_root() -> [u8; 32] {
        [0xa5u8; 32]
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

    fn convert_bits_8_to_5(data: &[u8]) -> Vec<u32> {
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        let mut out = Vec::new();
        for value in data {
            acc = (acc << 8) | u32::from(*value);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push((acc >> bits) & 31);
            }
        }
        if bits > 0 {
            out.push((acc << (5 - bits)) & 31);
        }
        out
    }

    /// Bech32-family encode with a caller-chosen checksum constant, so tests can
    /// mint legacy HRPs, plain-Bech32 (const `1`), and bad-version / non-canonical
    /// payloads with otherwise valid checksums.
    fn encode_raw(hrp: &str, payload: &[u8], checksum_const: u32) -> String {
        let data = convert_bits_8_to_5(payload);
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

    fn v0_payload(version: u8, digest: &StarkDigest) -> Vec<u8> {
        let mut p = vec![version];
        p.extend_from_slice(&digest.to_bytes());
        p
    }

    fn v1_payload(digest: &StarkDigest, scheme: u8, root: &[u8; 32]) -> Vec<u8> {
        let mut p = Vec::with_capacity(66);
        p.push(ADDRESS_VERSION_MCQR);
        p.extend_from_slice(&digest.to_bytes());
        p.push(scheme);
        p.extend_from_slice(root);
        p
    }

    #[test]
    fn roundtrip_every_network_with_distinct_hrp_v0_and_v1() {
        let expected = [
            (LedgerNetwork::Mainnet, "msc1", 63usize, 116usize),
            (LedgerNetwork::Signet, "smsc1", 64usize, 117usize),
            (LedgerNetwork::Testnet, "tmsc1", 64usize, 117usize),
            (LedgerNetwork::Regtest, "rmsc1", 64usize, 117usize),
        ];
        for (network, prefix, v0_len, v1_len) in expected {
            // Compact v0 (ShieldedStarkV0)
            let v0 = encode_private_address(network, &pk());
            assert!(v0.starts_with(prefix), "{network:?} v0 {v0} must start with {prefix}");
            assert_eq!(v0.len(), v0_len, "{network:?} v0 address length");
            assert_eq!(decode_private_address(&v0), Ok((network, pk())));
            assert_eq!(decode_private_address_for(network, &v0), Ok(pk()));
            assert_eq!(
                decode_private_address_for(network, &v0.to_ascii_uppercase()),
                Ok(pk())
            );

            // Unified v1 (ShieldedMcqrV1)
            let v1 = encode_private_mcqr_address(
                network,
                &pk(),
                McqrScheme::HashMerkleWotsSha256,
                &mcqr_root(),
            )
            .expect("encode v1");
            assert!(v1.starts_with(prefix), "{network:?} v1 {v1} must start with {prefix}");
            assert_eq!(v1.len(), v1_len, "{network:?} v1 address length");
            assert_eq!(decode_private_address(&v1), Ok((network, pk())));
            assert_eq!(decode_private_address_for(network, &v1), Ok(pk()));
            assert_eq!(
                decode_private_address_for(network, &v1.to_ascii_uppercase()),
                Ok(pk())
            );
        }
    }

    /// B-2 regression (Gemini red-team, PR #757): every ordered cross-network
    /// pair (all 12 pairs) must refuse with `WrongNetwork` for both `v0` and `v1`.
    #[test]
    fn attack_cross_network_address_every_pair_refused() {
        for minted in ALL_NETWORKS {
            let sk = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
            let pk_hash = hash_pk(minted, &sk);
            let addr_v0 = encode_private_address(minted, &pk_hash);
            let addr_v1 = encode_private_mcqr_address(
                minted,
                &pk_hash,
                McqrScheme::SlhDsaSha2_128s,
                &mcqr_root(),
            )
            .expect("encode v1");

            for presented in ALL_NETWORKS {
                if presented == minted {
                    assert_eq!(decode_private_address_for(presented, &addr_v0), Ok(pk_hash));
                    assert_eq!(decode_private_address_for(presented, &addr_v1), Ok(pk_hash));
                } else {
                    assert_eq!(
                        decode_private_address_for(presented, &addr_v0),
                        Err(AddressError::WrongNetwork),
                        "{minted:?} v0 address presented on {presented:?} must refuse"
                    );
                    assert_eq!(
                        decode_private_address_for(presented, &addr_v1),
                        Err(AddressError::WrongNetwork),
                        "{minted:?} v1 address presented on {presented:?} must refuse"
                    );
                }
            }
        }
        // The burn premise itself: one secret key hashes to a different
        // `pk_hash` per network, so a note committed to a foreign network's
        // `pk_hash` is unspendable here.
        let sk = StarkDigest([9; 8]);
        let pks: Vec<StarkDigest> = ALL_NETWORKS.iter().map(|n| hash_pk(*n, &sk)).collect();
        for i in 0..4 {
            for j in (i + 1)..4 {
                assert_ne!(pks[i], pks[j], "H_pk must separate every network pair");
            }
        }
    }

    /// Legacy prefixes (`mscp1`, `smscp1`, `tmscp1`, `rmscp1`, `mscq1`) and
    /// internal pool prototype prefixes (`mscpool1`, `smscpool1`, `tmscpool1`,
    /// `rmscpool1`) must unconditionally fail closed even with valid Bech32m checksums.
    #[test]
    fn legacy_and_pool_prefixes_refused() {
        let p0 = v0_payload(ADDRESS_VERSION, &pk());
        for legacy_hrp in [
            "mscp", "smscp", "tmscp", "rmscp", "mscq", "mscpool", "smscpool", "tmscpool",
            "rmscpool",
        ] {
            let forged = encode_raw(legacy_hrp, &p0, BECH32M_CONST);
            assert_eq!(
                decode_private_address(&forged),
                Err(AddressError::InvalidHrp),
                "legacy/pool HRP {legacy_hrp} must refuse"
            );
            assert_eq!(
                decode_private_address_for(LedgerNetwork::Signet, &forged),
                Err(AddressError::InvalidHrp),
                "legacy/pool HRP {legacy_hrp} must refuse on Signet"
            );
        }
        // Realistic ~2,015-char mscpool1 address fails length bounds immediately.
        let long_pool = format!("mscpool1{}", "q".repeat(2007));
        assert_eq!(
            decode_private_address(&long_pool),
            Err(AddressError::InvalidLength)
        );
    }

    #[test]
    fn malformed_addresses_refused() {
        let addr = encode_private_address(LedgerNetwork::Signet, &pk());
        assert_eq!(decode_private_address(""), Err(AddressError::Empty));
        assert_eq!(decode_private_address("smsc1"), Err(AddressError::InvalidLength));

        // Mixed case.
        let mut mixed = addr.clone();
        mixed.replace_range(0..1, "S");
        assert_eq!(decode_private_address(&mixed), Err(AddressError::MixedCase));

        // Unknown HRP with an otherwise valid Bech32m checksum.
        let bad_hrp = encode_raw("xmsc", &v0_payload(ADDRESS_VERSION, &pk()), BECH32M_CONST);
        assert_eq!(decode_private_address(&bad_hrp), Err(AddressError::InvalidHrp));

        // Missing separator (valid length, no '1').
        let no_sep = format!("smsc{}", "q".repeat(60));
        assert_eq!(
            decode_private_address(&no_sep),
            Err(AddressError::MissingSeparator)
        );

        // Character outside the Bech32 charset (`b` is excluded).
        let mut bad_char = addr.clone();
        let at = bad_char.rfind('1').expect("separator") + 1;
        bad_char.replace_range(at..at + 1, "b");
        assert_eq!(
            decode_private_address(&bad_char),
            Err(AddressError::InvalidCharacter)
        );

        // One flipped checksum character.
        let mut bad_checksum = addr.clone();
        let last = bad_checksum.pop().expect("last char");
        bad_checksum.push(if last == 'q' { 'p' } else { 'q' });
        assert_eq!(
            decode_private_address(&bad_checksum),
            Err(AddressError::InvalidChecksum)
        );

        // Plain Bech32 (checksum constant 1) is not Bech32m.
        let bech32 = encode_raw(HRP_SIGNET, &v0_payload(ADDRESS_VERSION, &pk()), 1);
        assert_eq!(decode_private_address(&bech32), Err(AddressError::InvalidChecksum));

        // Version 1 tag with v0 length (33 bytes) -> InvalidPayloadLength.
        let v1_short = encode_raw(HRP_SIGNET, &v0_payload(ADDRESS_VERSION_MCQR, &pk()), BECH32M_CONST);
        assert_eq!(
            decode_private_address(&v1_short),
            Err(AddressError::InvalidPayloadLength)
        );

        // Unsupported payload version (0x02) under a valid checksum.
        let v2 = encode_raw(HRP_SIGNET, &v0_payload(0x02, &pk()), BECH32M_CONST);
        assert_eq!(
            decode_private_address(&v2),
            Err(AddressError::UnsupportedVersion(0x02))
        );

        // Non-canonical digest: first word == BABY_BEAR_P.
        let mut raw = vec![ADDRESS_VERSION];
        raw.extend_from_slice(&mastercoin_ledger_core::BABY_BEAR_P.to_be_bytes());
        raw.extend_from_slice(&pk().to_bytes()[4..]);
        let noncanonical = encode_raw(HRP_SIGNET, &raw, BECH32M_CONST);
        assert_eq!(
            decode_private_address(&noncanonical),
            Err(AddressError::NonCanonicalDigest)
        );

        // All-zero pk_hash refused.
        let zero_pk = encode_raw(HRP_SIGNET, &v0_payload(ADDRESS_VERSION, &StarkDigest::zero()), BECH32M_CONST);
        assert_eq!(decode_private_address(&zero_pk), Err(AddressError::ZeroPkHash));

        // v1 invalid MCQR scheme & all-zero MCQR root refused.
        let bad_scheme = encode_raw(HRP_SIGNET, &v1_payload(&pk(), 0x7f, &mcqr_root()), BECH32M_CONST);
        assert_eq!(
            decode_private_address(&bad_scheme),
            Err(AddressError::UnsupportedMcqrScheme(0x7f))
        );
        let zero_root = encode_raw(
            HRP_SIGNET,
            &v1_payload(&pk(), McqrScheme::HashMerkleWotsSha256 as u8, &[0u8; 32]),
            BECH32M_CONST,
        );
        assert_eq!(decode_private_address(&zero_root), Err(AddressError::ZeroMcqrRoot));
        assert_eq!(
            encode_private_mcqr_address(
                LedgerNetwork::Signet,
                &pk(),
                McqrScheme::HashMerkleWotsSha256,
                &[0u8; 32],
            ),
            Err(AddressError::ZeroMcqrRoot)
        );
        assert_eq!(
            encode_private_mcqr_address(
                LedgerNetwork::Signet,
                &StarkDigest::zero(),
                McqrScheme::HashMerkleWotsSha256,
                &mcqr_root(),
            ),
            Err(AddressError::ZeroPkHash)
        );

        // Non-zero padding bit in the final 5-bit word (33 payload bytes are
        // 264 bits in 53 words, leaving one pad bit).
        let mut words = convert_bits_8_to_5(&v0_payload(ADDRESS_VERSION, &pk()));
        let last = words.len() - 1;
        assert_eq!(words[last] & 1, 0, "honest pad bit is zero");
        words[last] |= 1;
        let mut padded = String::from("smsc1");
        for d in words.iter().chain(create_checksum(HRP_SIGNET, &words).iter()) {
            padded.push(CHARSET[*d as usize] as char);
        }
        assert_eq!(decode_private_address(&padded), Err(AddressError::InvalidPadding));
    }
}
