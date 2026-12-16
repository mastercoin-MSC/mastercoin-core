//! Legacy P2SH HTLC lock descriptor for the **Omni / Mastercoin property** swap leg.
//!
//! The Taproot P2TR Omni leg ([`crate::omni_leg::OmniPropertyLeg`]) cannot work on
//! mainnet today: `omnicored` never activates witness outputs there
//! (`WITNESS_V0_BLOCK` / `WITNESS_V1_BLOCK` are `NEVER_ACTIVATED_BLOCK` on mainnet
//! in `src/omnicore/rules.cpp`), while P2SH (`SCRIPTHASH_BLOCK = 0`) is accepted.
//! This module therefore locks the Omni property at a legacy P2SH address whose
//! redeem script is a hash-/time-locked contract (HTLC):
//!
//! ```text
//! OP_IF
//!     OP_SHA256 <sha256(preimage)> OP_EQUALVERIFY <taker_pubkey> OP_CHECKSIG
//! OP_ELSE
//!     <csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <maker_pubkey> OP_CHECKSIG
//! OP_ENDIF
//! ```
//!
//! Part (a): redeem script, P2SH address, and lock descriptor only. Part (b) adds
//! the claim/refund spends.

use mastercoin_wire::address::{Address, AddressKind, Network as WireNetwork};
use mastercoin_wire::hash::hash160;
use mastercoin_wire::script::{p2sh_script_pubkey, push_data};

use crate::swap_leg::SwapError;
use crate::taproot_leg::push_script_num;

/// Bitcoin network selector for the Base58Check P2SH address version byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OmniP2shNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl OmniP2shNetwork {
    fn wire_network(self) -> WireNetwork {
        match self {
            OmniP2shNetwork::Mainnet => WireNetwork::Mainnet,
            // Testnet and signet share the 0xc4 P2SH version byte.
            OmniP2shNetwork::Testnet | OmniP2shNetwork::Signet => WireNetwork::Testnet,
            OmniP2shNetwork::Regtest => WireNetwork::Regtest,
        }
    }
}

/// Maximum BIP-68 block-based CSV delay accepted by the HTLC refund path.
pub const MAX_CSV_BLOCKS: u32 = 65535;

/// Consensus `MAX_SCRIPT_ELEMENT_SIZE`: redeem scripts must stay below this.
const MAX_REDEEM_SCRIPT_BYTES: usize = 520;

fn check_compressed_pubkey(role: &str, pubkey: &[u8; 33]) -> Result<(), SwapError> {
    match pubkey[0] {
        0x02 | 0x03 => Ok(()),
        prefix => Err(SwapError::InvalidProof(format!(
            "{role} pubkey must be compressed (0x02/0x03 prefix), got 0x{prefix:02x}"
        ))),
    }
}

/// Build the legacy P2SH HTLC redeem script for the Omni lock:
///
/// `OP_IF OP_SHA256 <preimage_hash> OP_EQUALVERIFY <taker> OP_CHECKSIG
///  OP_ELSE <csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <maker> OP_CHECKSIG OP_ENDIF`
///
/// Data pushes use [`push_data`]; `csv_blocks` uses minimal script-number
/// encoding. Both pubkeys must be compressed 33-byte keys and `csv_blocks`
/// must be in `1..=65535`.
pub fn build_htlc_redeem_script(
    preimage_hash: &[u8; 32],
    taker_pubkey: &[u8; 33],
    maker_pubkey: &[u8; 33],
    csv_blocks: u32,
) -> Result<Vec<u8>, SwapError> {
    check_compressed_pubkey("taker", taker_pubkey)?;
    check_compressed_pubkey("maker", maker_pubkey)?;
    if csv_blocks == 0 || csv_blocks > MAX_CSV_BLOCKS {
        return Err(SwapError::InvalidProof(format!(
            "csv_blocks must be in 1..=65535 for BIP-68 block CSV, got {csv_blocks}"
        )));
    }
    let mut s = Vec::with_capacity(140);
    s.push(0x63); // OP_IF
    s.push(0xa8); // OP_SHA256
    push_data(&mut s, preimage_hash)
        .map_err(|e| SwapError::InvalidProof(format!("push preimage_hash: {e}")))?;
    s.push(0x88); // OP_EQUALVERIFY
    push_data(&mut s, taker_pubkey)
        .map_err(|e| SwapError::InvalidProof(format!("push taker_pubkey: {e}")))?;
    s.push(0xac); // OP_CHECKSIG
    s.push(0x67); // OP_ELSE
    s.extend_from_slice(&push_script_num(csv_blocks));
    s.push(0xb2); // OP_CHECKSEQUENCEVERIFY
    s.push(0x75); // OP_DROP
    push_data(&mut s, maker_pubkey)
        .map_err(|e| SwapError::InvalidProof(format!("push maker_pubkey: {e}")))?;
    s.push(0xac); // OP_CHECKSIG
    s.push(0x68); // OP_ENDIF
    if s.len() >= MAX_REDEEM_SCRIPT_BYTES {
        return Err(SwapError::InvalidProof(format!(
            "redeem script {} bytes exceeds {}-byte limit",
            s.len(),
            MAX_REDEEM_SCRIPT_BYTES
        )));
    }
    Ok(s)
}

/// Deterministic legacy P2SH HTLC lock descriptor for an Omni property amount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OmniP2shLockDescriptor {
    pub network: OmniP2shNetwork,
    pub preimage_hash: [u8; 32],
    pub taker_pubkey: [u8; 33],
    pub maker_pubkey: [u8; 33],
    pub csv_blocks: u32,
    pub property_id: u32,
    pub property_amount: u64,
    pub redeem_script: Vec<u8>,
    pub script_hash: [u8; 20],
    pub script_pubkey: Vec<u8>,
    pub address: String,
}

impl OmniP2shLockDescriptor {
    /// Derive the P2SH HTLC lock descriptor from the swap parameters.
    pub fn derive(
        network: OmniP2shNetwork,
        preimage_hash: &[u8; 32],
        taker_pubkey: &[u8; 33],
        maker_pubkey: &[u8; 33],
        csv_blocks: u32,
        property_id: u32,
        property_amount: u64,
    ) -> Result<Self, SwapError> {
        let redeem_script =
            build_htlc_redeem_script(preimage_hash, taker_pubkey, maker_pubkey, csv_blocks)?;
        let script_hash = hash160(&redeem_script);
        let script_pubkey = p2sh_script_pubkey(&script_hash);
        let address = Address {
            network: network.wire_network(),
            kind: AddressKind::P2sh(script_hash),
        }
        .encode();
        Ok(Self {
            network,
            preimage_hash: *preimage_hash,
            taker_pubkey: *taker_pubkey,
            maker_pubkey: *maker_pubkey,
            csv_blocks,
            property_id,
            property_amount,
            redeem_script,
            script_hash,
            script_pubkey,
            address,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_params() -> ([u8; 32], [u8; 33], [u8; 33], u32) {
        let mut hash = [0u8; 32];
        for (i, b) in hash.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let mut taker = [0x11u8; 33];
        taker[0] = 0x02;
        let mut maker = [0x22u8; 33];
        maker[0] = 0x03;
        (hash, taker, maker, 144)
    }

    #[test]
    fn test_redeem_script_matches_hand_built_vector() {
        let (hash, taker, maker, csv) = fixed_params();
        let script = build_htlc_redeem_script(&hash, &taker, &maker, csv).unwrap();

        // Hand-built expected bytes: OP_IF OP_SHA256 <32B hash> OP_EQUALVERIFY
        // <33B taker> OP_CHECKSIG OP_ELSE <144 = 0x02 0x90 0x00>
        // OP_CHECKSEQUENCEVERIFY OP_DROP <33B maker> OP_CHECKSIG OP_ENDIF.
        let mut expected = vec![0x63, 0xa8, 0x20];
        expected.extend_from_slice(&hash);
        expected.push(0x88);
        expected.push(0x21);
        expected.extend_from_slice(&taker);
        expected.push(0xac);
        expected.push(0x67);
        expected.extend_from_slice(&[0x02, 0x90, 0x00]);
        expected.push(0xb2);
        expected.push(0x75);
        expected.push(0x21);
        expected.extend_from_slice(&maker);
        expected.push(0xac);
        expected.push(0x68);

        assert_eq!(script, expected);
        assert!(script.len() < MAX_REDEEM_SCRIPT_BYTES);
    }

    #[test]
    fn test_csv_blocks_minimal_encoding_edges() {
        let (hash, taker, maker, _) = fixed_params();
        // csv 1 -> OP_1; csv 16 -> OP_16; csv 17 -> single-byte push.
        for (csv, num_bytes) in [(1u32, vec![0x51]), (16, vec![0x60]), (17, vec![0x01, 0x11])] {
            let script = build_htlc_redeem_script(&hash, &taker, &maker, csv).unwrap();
            let else_pos = script
                .iter()
                .position(|&b| b == 0x67)
                .expect("OP_ELSE present");
            assert_eq!(&script[else_pos + 1..else_pos + 1 + num_bytes.len()], &num_bytes);
        }
        // Upper bound accepted.
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, MAX_CSV_BLOCKS).is_ok());
    }

    #[test]
    fn test_p2sh_address_hash160_and_base58check() {
        let (hash, taker, maker, csv) = fixed_params();
        let desc = OmniP2shLockDescriptor::derive(
            OmniP2shNetwork::Mainnet,
            &hash,
            &taker,
            &maker,
            csv,
            1,
            100_000_000,
        )
        .unwrap();

        // Cross-check hash160 and scriptPubKey against mastercoin-wire directly.
        assert_eq!(desc.script_hash, hash160(&desc.redeem_script));
        assert_eq!(desc.script_pubkey, p2sh_script_pubkey(&desc.script_hash));
        assert_eq!(desc.script_pubkey.len(), 23);
        assert_eq!(desc.script_pubkey[0], 0xa9); // OP_HASH160
        assert_eq!(desc.script_pubkey[1], 20);
        assert_eq!(desc.script_pubkey[22], 0x87); // OP_EQUAL

        // Cross-check the address against an independently built wire address.
        let wire_addr = Address {
            network: WireNetwork::Mainnet,
            kind: AddressKind::P2sh(desc.script_hash),
        }
        .encode();
        assert_eq!(desc.address, wire_addr);
        assert!(desc.address.starts_with('3'));
        // Known-answer values independently verified with Python hashlib + base58check.
        let expected_hash =
            mastercoin_wire::hex::decode("1168ceea9ff75b130def629e6fcb6250c155033a").unwrap();
        assert_eq!(desc.script_hash.as_slice(), expected_hash.as_slice());
        assert_eq!(desc.address, "33H4y1b9ow13xCUHHwKvwc2AfNjHxBWeSL");
        // Round-trip through the address parser.
        assert_eq!(Address::parse(&desc.address).unwrap().encode(), desc.address);
    }

    #[test]
    fn test_p2sh_addresses_all_networks() {
        let (hash, taker, maker, csv) = fixed_params();
        for network in [
            OmniP2shNetwork::Testnet,
            OmniP2shNetwork::Signet,
            OmniP2shNetwork::Regtest,
        ] {
            let desc = OmniP2shLockDescriptor::derive(network, &hash, &taker, &maker, csv, 1, 1)
                .unwrap();
            // Testnet / signet / regtest P2SH (version 0xc4) addresses start with '2'.
            assert!(
                desc.address.starts_with('2'),
                "unexpected {network:?} address {}",
                desc.address
            );
            let parsed = Address::parse(&desc.address).unwrap();
            assert!(parsed.is_p2sh());
            assert_eq!(parsed.script_pubkey(), desc.script_pubkey);
        }
    }

    #[test]
    fn test_rejects_uncompressed_pubkeys_and_bad_csv() {
        let (hash, taker, maker, csv) = fixed_params();
        let mut uncompressed = [0x11u8; 33];
        uncompressed[0] = 0x04;
        assert!(build_htlc_redeem_script(&hash, &uncompressed, &maker, csv).is_err());
        assert!(build_htlc_redeem_script(&hash, &taker, &uncompressed, csv).is_err());
        let mut zero_prefix = taker;
        zero_prefix[0] = 0x00;
        assert!(build_htlc_redeem_script(&hash, &zero_prefix, &maker, csv).is_err());

        assert!(build_htlc_redeem_script(&hash, &taker, &maker, 0).is_err());
        assert!(build_htlc_redeem_script(&hash, &taker, &maker, MAX_CSV_BLOCKS + 1).is_err());
    }
}
