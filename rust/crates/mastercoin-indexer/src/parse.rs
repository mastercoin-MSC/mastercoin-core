//! Bitcoin transaction & Omni Class C extraction matching `src/omnicore/omnicore.cpp`.

use std::collections::BTreeMap;

use mastercoin_wire::address::{OMNI_WITNESS_V0_BYTE, OMNI_WITNESS_V1_BYTE};
use mastercoin_wire::script::{
    extract_tx_omni_class_c_payload, OP_0, OP_1, OP_CHECKSIG, OP_DUP, OP_EQUAL, OP_EQUALVERIFY,
    OP_HASH160,
};
use mastercoin_wire::{Address, AddressKind, Network, OmniPayload, Transaction};

/// Mainnet Exodus HASH160 (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`).
const EXODUS_MAINNET_PKH: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];

/// Testnet/regtest Exodus HASH160 (`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
const EXODUS_TESTNET_PKH: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

pub fn is_exodus_address(addr: &Address) -> bool {
    match addr.kind {
        AddressKind::P2pkh(h) => h == EXODUS_MAINNET_PKH || h == EXODUS_TESTNET_PKH,
        _ => false,
    }
}

/// Activation height for an address type on `network`, mirroring
/// `src/omnicore/rules.cpp` consensus params (`None` = `NEVER_ACTIVATED_BLOCK`).
/// Mainnet: PUBKEYHASH 0, SCRIPTHASH 322000, WITNESS_V0/V1 never; every other
/// network in `Network` (testnet/signet, regtest): all 0.
fn activation_block(kind: &AddressKind, network: Network) -> Option<u32> {
    match kind {
        AddressKind::P2pkh(_) => Some(0),
        AddressKind::P2sh(_) => Some(if network == Network::Mainnet { 322_000 } else { 0 }),
        AddressKind::P2wpkh(_) | AddressKind::P2wsh(_) | AddressKind::P2tr(_) => {
            if network == Network::Mainnet { None } else { Some(0) }
        }
    }
}

/// Mirror of `IsAllowedOutputType` (`rules.cpp`) for the address-bearing
/// output types [`script_pubkey_to_address`] can produce.
pub fn is_allowed_output_type(kind: &AddressKind, network: Network, block_height: u32) -> bool {
    activation_block(kind, network).map_or(false, |h| h <= block_height)
}

/// Mirror of `IsAllowedInputType` (`rules.cpp`) for the same types; the
/// activation heights coincide with the output side for these types.
pub fn is_allowed_input_type(kind: &AddressKind, network: Network, block_height: u32) -> bool {
    activation_block(kind, network).map_or(false, |h| h <= block_height)
}

/// QSB inputs and outputs are allowed on testnet/regtest from height 0 and never
/// on mainnet (`rules.cpp` `QSB_BLOCK`).
pub fn qsb_allowed(network: Network, _block_height: u32) -> bool {
    network != Network::Mainnet
}

/// Destination string for an allowed Omni output, matching `ExtractOmniDestination`
/// (`script.cpp:534-547`) plus `IsAllowedOutputType` (`rules.cpp:583-615`).
/// Standard address types use [`script_pubkey_to_address`]. On networks where
/// QSB is allowed, a recognized `QSB_BARE` script encodes as `qs1`/`qst1`/`qsrt1`.
pub fn omni_output_address(spk: &[u8], network: Network, block_height: u32) -> Option<String> {
    if let Some(addr) = script_pubkey_to_address(spk, network) {
        if is_allowed_output_type(&addr.kind, network, block_height) {
            return Some(addr.encode());
        }
        return None;
    }
    if !qsb_allowed(network, block_height) {
        return None;
    }
    let rec = mastercoin_wire::recognize_qsb_bare(spk)?;
    mastercoin_wire::encode_qsb_address(&rec.qsb_id, network).ok()
}

/// Convert a standard Bitcoin `scriptPubKey` (`P2PKH`, `P2SH`, `P2WPKH`, `P2WSH`, `P2TR`)
/// into its canonical `Address` for `network`.
pub fn script_pubkey_to_address(spk: &[u8], network: Network) -> Option<Address> {
    if spk.len() == 25
        && spk[0] == OP_DUP
        && spk[1] == OP_HASH160
        && spk[2] == 20
        && spk[23] == OP_EQUALVERIFY
        && spk[24] == OP_CHECKSIG
    {
        let mut h = [0u8; 20];
        h.copy_from_slice(&spk[3..23]);
        return Some(Address {
            network,
            kind: AddressKind::P2pkh(h),
        });
    }
    if spk.len() == 23 && spk[0] == OP_HASH160 && spk[1] == 20 && spk[22] == OP_EQUAL {
        let mut h = [0u8; 20];
        h.copy_from_slice(&spk[2..22]);
        return Some(Address {
            network,
            kind: AddressKind::P2sh(h),
        });
    }
    if spk.len() == 22 && spk[0] == OP_0 && spk[1] == 20 {
        let mut h = [0u8; 20];
        h.copy_from_slice(&spk[2..22]);
        return Some(Address {
            network,
            kind: AddressKind::P2wpkh(h),
        });
    }
    if spk.len() == 34 && spk[0] == OP_0 && spk[1] == 32 {
        let mut h = [0u8; 32];
        h.copy_from_slice(&spk[2..34]);
        return Some(Address {
            network,
            kind: AddressKind::P2wsh(h),
        });
    }
    if spk.len() == 34 && spk[0] == OP_1 && spk[1] == 32 {
        let mut x = [0u8; 32];
        x.copy_from_slice(&spk[2..34]);
        return Some(Address {
            network,
            kind: AddressKind::P2tr(x),
        });
    }
    None
}

fn trailing_bytes_are_zero(bytes: &[u8], from: usize) -> bool {
    bytes.len() >= from && bytes[from..].iter().all(|b| *b == 0)
}

fn legacy_address(bytes: &[u8], network: Network) -> Option<Address> {
    if bytes.len() < 21 {
        return None;
    }
    let mut h = [0u8; 20];
    h.copy_from_slice(&bytes[1..21]);
    let kind = match (bytes[0], network) {
        (0x00, Network::Mainnet) | (0x6f, Network::Testnet) | (0x6f, Network::Regtest) => {
            AddressKind::P2pkh(h)
        }
        (0x05, Network::Mainnet) | (0xc4, Network::Testnet) | (0xc4, Network::Regtest) => {
            AddressKind::P2sh(h)
        }
        // v0.12.0.1 HashToAddress does not accept 0xFF. This fork's HashToAddress
        // maps that byte to P2WPKH only where witness is active.
        (v, Network::Testnet) | (v, Network::Regtest) if v == OMNI_WITNESS_V0_BYTE => {
            AddressKind::P2wpkh(h)
        }
        _ => return None,
    };
    Some(Address { network, kind })
}

/// Decode the Type 185/186 address field.
///
/// Mainnet keeps witness inactive, so this matches Omni Core v0.12.0.1: any
/// field of at least 21 bytes uses the first version byte and hash160, and
/// trailing bytes are ignored. Only version `0x00` and `0x05` are valid.
///
/// Testnet and regtest have witness active. An exact 33-byte field with a
/// witness version is the witness form, including when the last 12 program
/// bytes are zero. Otherwise zero padding after 21 bytes selects the legacy
/// form, including version `0xFF` as P2WPKH. A witness-version field longer
/// than 33 bytes is the witness form only when the bytes after those 33 bytes
/// are zero and the bytes after 21 bytes are not all zero. Non-zero trailing
/// bytes are rejected.
pub fn decode_omni_address_bytes(bytes: &[u8], network: Network) -> Option<Address> {
    if network == Network::Mainnet {
        return legacy_address(bytes, network);
    }
    let version = *bytes.first()?;
    let witness_version = version == OMNI_WITNESS_V0_BYTE || version == OMNI_WITNESS_V1_BYTE;
    if witness_version && bytes.len() == 33 {
        return witness_address(bytes, network);
    }
    if trailing_bytes_are_zero(bytes, 21) {
        return legacy_address(bytes, network);
    }
    if witness_version && bytes.len() > 33 && trailing_bytes_are_zero(bytes, 33) {
        return witness_address(bytes, network);
    }
    None
}

fn witness_address(bytes: &[u8], network: Network) -> Option<Address> {
    if bytes.len() < 33 {
        return None;
    }
    let version = bytes[0];
    if version == OMNI_WITNESS_V0_BYTE {
        let mut h = [0u8; 32];
        h.copy_from_slice(&bytes[1..33]);
        return Some(Address {
            network,
            kind: AddressKind::P2wsh(h),
        });
    }
    if version == OMNI_WITNESS_V1_BYTE {
        let mut x = [0u8; 32];
        x.copy_from_slice(&bytes[1..33]);
        return Some(Address {
            network,
            kind: AddressKind::P2tr(x),
        });
    }
    None
}

/// Extracted Omni Class C transaction ready for state-machine application.
#[derive(Debug, Clone)]
pub struct ParsedOmniTx {
    pub txid: String,
    pub sender: String,
    /// Highest-vout spendable non-Exodus output address (`strReference` in `omnicore.cpp`).
    /// Types 185 and 186 replace this with the decoded payload target.
    pub reference: Option<String>,
    /// Map of `vout_idx -> address` for `SendToMany` (`addValidStmAddress` in `omnicore.cpp:986`).
    pub stm_outputs: BTreeMap<u8, String>,
    pub payload: OmniPayload,
    /// Raw Class C payload bytes exactly as they appeared on chain (without the 4-byte
    /// `"omni"` marker). Decode+re-encode does not round-trip for every historical
    /// payload (e.g. version 0 DEx sells gain a `sub_action` byte, trailing bytes are
    /// dropped), so `omni_getpayload` serves these bytes, matching `omnicored`.
    pub raw_payload: Vec<u8>,
    /// Bitcoin fee paid by this transaction, in satoshis. Used by DEx accepts.
    pub fee_paid: u64,
}

/// One non-coinbase transaction's consensus-relevant Mastercoin effects, in block order.
#[derive(Debug, Clone)]
pub enum BlockEvent {
    /// Class C Omni payload.
    Omni(ParsedOmniTx),
    /// Exodus crowdsale purchase (Class A payment to the fundraiser address).
    ExodusPurchase { sender: String, invested_sats: u64 },
    /// Class A BTC payment that may settle a pending DEx accept.
    DexPayment {
        txid: String,
        sender: String,
        outputs: Vec<(u32, String, u64)>,
    },
    /// One chain transaction whose Class C vs Class A/B interpretation depends on
    /// live `FEATURE_CLASS_C` at apply time, so a same-block activation or
    /// deactivation is visible to later transactions.
    Candidate(ParsedBlockTx),
}

/// Both encoding-class interpretations of one non-coinbase transaction.
#[derive(Debug, Clone)]
pub struct ParsedBlockTx {
    /// True when the transaction carries an `"omni"` OP_RETURN, even if Class C is
    /// currently inactive. While Class C is live this suppresses Class A/B handling.
    pub has_class_c_marker: bool,
    /// Class C `vin[0]` sender when that input type is allowed. `parseTransaction`
    /// succeeds (`pop_ret >= 0`) whenever this is set and the marker is present,
    /// even if the payload itself fails to decode.
    pub class_c_sender: Option<String>,
    pub class_c: Option<ParsedOmniTx>,
    pub class_ab_sender: Option<String>,
    pub invested_sats: u64,
    pub dex_payment_txid: String,
    pub dex_outputs: Vec<(u32, String, u64)>,
    pub class_a_empty_packet: bool,
}

/// Extract an Omni Class C transaction from a decoded Bitcoin `Transaction`
/// at `block_height`, applying the same input/output allow-list gates as
/// `omnicored` (`IsAllowedInputType` / `IsAllowedOutputType`, `rules.cpp`).
///
/// Returns `Ok(None)` if the transaction does not carry an `"omni"` Class C
/// `OP_RETURN`, or if the sender's input type is not allowed at this height
/// (`omnicore.cpp` -109: not an Omni transaction).
pub fn parse_class_c_tx(
    tx: &Transaction,
    sender: String,
    network: Network,
    block_height: u32,
) -> Result<Option<ParsedOmniTx>, String> {
    let Some((_opret_vout, raw_payload)) = extract_tx_omni_class_c_payload(tx) else {
        return Ok(None);
    };
    // F-3: sender input-type gate. Standard addresses must be allowed input
    // types. A QSB sender is allowed only where `QSB_BLOCK` is live. Any other
    // sender string fails closed (`omnicore.cpp` -109/-110).
    if let Ok(sender_addr) = Address::parse(&sender) {
        if !is_allowed_input_type(&sender_addr.kind, network, block_height) {
            return Ok(None);
        }
    } else if !(qsb_allowed(network, block_height)
        && mastercoin_wire::decode_qsb_address(&sender)
            .map(|(net, _)| net == network)
            .unwrap_or(false))
    {
        return Ok(None);
    }
    let payload = OmniPayload::decode(&raw_payload).map_err(|e| e.to_string())?;
    // Types 185 and 186 are virtual-reference transactions. C++
    // `interpret_Transaction` fails (`PKT_ERROR - 2`) when the payload address
    // does not decode, and `omnicored` does not record the packet. A successful
    // decode replaces the Bitcoin reference output with the payload target.
    let virtual_reference = match &payload {
        OmniPayload::FreezeTokens { address_bytes, .. }
        | OmniPayload::UnfreezeTokens { address_bytes, .. } => Some(
            decode_omni_address_bytes(address_bytes, network)
                .ok_or_else(|| "invalid freeze/unfreeze payload address".to_string())?
                .encode(),
        ),
        _ => None,
    };

    let mut non_exodus_outputs: Vec<String> = Vec::new();
    let mut stm_outputs = BTreeMap::new();
    for (vout_idx, txo) in tx.outputs.iter().enumerate() {
        let Some(encoded) = omni_output_address(&txo.script_pubkey, network, block_height) else {
            continue;
        };
        if let Ok(addr) = Address::parse(&encoded) {
            if is_exodus_address(&addr) {
                continue;
            }
        }
        if vout_idx <= u8::MAX as usize {
            stm_outputs.insert(vout_idx as u8, encoded.clone());
        }
        non_exodus_outputs.push(encoded);
    }

    // Exact parity with `src/omnicore/omnicore.cpp:1096-1126`:
    // If there are >= 2 non-Exodus spendable outputs, ignore the first output paying `sender`
    // as BTC change (`changeRemoved = true`), then pick the highest-vout remaining output.
    let reference = match virtual_reference {
        Some(target) => Some(target),
        None if non_exodus_outputs.len() <= 1 => non_exodus_outputs.into_iter().next(),
        None => {
            let mut change_removed = false;
            let mut selected: Option<String> = None;
            for addr in non_exodus_outputs {
                if !change_removed && addr == sender {
                    change_removed = true;
                    continue;
                }
                selected = Some(addr);
            }
            selected
        }
    };

    Ok(Some(ParsedOmniTx {
        txid: tx.txid_hex(),
        sender,
        reference,
        stm_outputs,
        payload,
        raw_payload,
        fee_paid: 0,
    }))
}

#[cfg(test)]
mod freeze_address_tests {
    use super::*;

    fn field(version: u8, tail: &[u8]) -> Vec<u8> {
        let mut bytes = vec![version];
        bytes.extend_from_slice(&[0x11; 20]);
        bytes.extend_from_slice(tail);
        bytes
    }

    #[test]
    fn mainnet_matches_v012_for_every_version_byte() {
        for version in 0u8..=255 {
            let plain = field(version, &[]);
            let padded = field(version, &[0x5a, 0x00, 0x7f]);
            let decoded = decode_omni_address_bytes(&plain, Network::Mainnet);
            let decoded_padded = decode_omni_address_bytes(&padded, Network::Mainnet);
            if version == 0x00 || version == 0x05 {
                assert!(decoded.is_some(), "version {version} should decode");
                assert_eq!(decoded, decoded_padded);
            } else {
                assert!(decoded.is_none(), "version {version} should be rejected");
                assert!(decoded_padded.is_none());
            }
        }
    }

    #[test]
    fn regtest_keeps_p2wpkh_and_padded_witness_forms() {
        let p2wpkh = field(OMNI_WITNESS_V0_BYTE, &[]);
        assert!(matches!(
            decode_omni_address_bytes(&p2wpkh, Network::Regtest).map(|a| a.kind),
            Some(AddressKind::P2wpkh(_))
        ));
        let mut class_b = p2wpkh.clone();
        class_b.resize(44, 0); // 60-byte Class B packet minus the 16-byte header
        assert!(matches!(
            decode_omni_address_bytes(&class_b, Network::Regtest).map(|a| a.kind),
            Some(AddressKind::P2wpkh(_))
        ));

        let mut witness = vec![OMNI_WITNESS_V0_BYTE];
        witness.extend_from_slice(&[0x22; 32]);
        assert!(matches!(
            decode_omni_address_bytes(&witness, Network::Regtest).map(|a| a.kind),
            Some(AddressKind::P2wsh(_))
        ));
        witness.resize(44, 0);
        assert!(matches!(
            decode_omni_address_bytes(&witness, Network::Regtest).map(|a| a.kind),
            Some(AddressKind::P2wsh(_))
        ));

        let mut zero_tail_witness = vec![OMNI_WITNESS_V0_BYTE];
        zero_tail_witness.extend_from_slice(&[0x33; 20]);
        zero_tail_witness.extend_from_slice(&[0u8; 12]);
        assert!(matches!(
            decode_omni_address_bytes(&zero_tail_witness, Network::Regtest).map(|a| a.kind),
            Some(AddressKind::P2wsh(_))
        ));

        let mut junk = field(0x6f, &[]);
        junk.push(0x01);
        assert!(decode_omni_address_bytes(&junk, Network::Regtest).is_none());
    }

    #[test]
    fn short_address_fields_are_rejected() {
        for len in [0usize, 1, 20] {
            let bytes = vec![0x6f; len];
            assert!(decode_omni_address_bytes(&bytes, Network::Regtest).is_none());
            assert!(decode_omni_address_bytes(&bytes, Network::Mainnet).is_none());
        }
    }

    #[test]
    fn witness_active_p2tr_forms_and_rejections() {
        for network in [Network::Testnet, Network::Regtest] {
            let mut program = vec![OMNI_WITNESS_V1_BYTE];
            program.extend_from_slice(&[0x44; 32]);
            assert!(matches!(
                decode_omni_address_bytes(&program, network).map(|a| a.kind),
                Some(AddressKind::P2tr(_))
            ));

            let mut zero_tail = vec![OMNI_WITNESS_V1_BYTE];
            zero_tail.extend_from_slice(&[0x55; 20]);
            zero_tail.extend_from_slice(&[0u8; 12]);
            assert!(matches!(
                decode_omni_address_bytes(&zero_tail, network).map(|a| a.kind),
                Some(AddressKind::P2tr(_))
            ));

            let mut padded = program.clone();
            padded.resize(44, 0);
            assert!(matches!(
                decode_omni_address_bytes(&padded, network).map(|a| a.kind),
                Some(AddressKind::P2tr(_))
            ));

            let short = field(OMNI_WITNESS_V1_BYTE, &[]);
            assert!(decode_omni_address_bytes(&short, network).is_none());

            let mut zero_after_21 = short.clone();
            zero_after_21.resize(44, 0);
            assert!(decode_omni_address_bytes(&zero_after_21, network).is_none());

            let mut junk_38 = program.clone();
            junk_38.truncate(22);
            junk_38.push(0x01);
            assert!(decode_omni_address_bytes(&junk_38, network).is_none());

            let mut junk_60 = padded.clone();
            junk_60[43] = 0x01;
            assert!(decode_omni_address_bytes(&junk_60, network).is_none());
        }
    }

    #[test]
    fn witness_version_non_zero_tails_are_rejected() {
        let mut p2wpkh_junk = field(OMNI_WITNESS_V0_BYTE, &[]);
        p2wpkh_junk.push(0x01);
        assert!(decode_omni_address_bytes(&p2wpkh_junk, Network::Regtest).is_none());

        let mut p2wsh = vec![OMNI_WITNESS_V0_BYTE];
        p2wsh.extend_from_slice(&[0x22; 32]);
        p2wsh.resize(44, 0);
        p2wsh[43] = 0x01;
        assert!(decode_omni_address_bytes(&p2wsh, Network::Regtest).is_none());
    }

    fn class_c_tx(payload: &[u8], outputs: Vec<mastercoin_wire::TxOut>) -> Transaction {
        let mut all = vec![mastercoin_wire::TxOut {
            value: 0,
            script_pubkey: mastercoin_wire::script::omni_class_c_script(payload, true).unwrap(),
        }];
        all.extend(outputs);
        Transaction {
            version: 2,
            inputs: vec![mastercoin_wire::TxIn {
                previous_output: mastercoin_wire::OutPoint {
                    txid: [0x42; 32],
                    vout: 0,
                },
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            }],
            outputs: all,
            lock_time: 0,
        }
    }

    #[test]
    fn class_c_freeze_uses_payload_target_and_skips_bad_addresses() {
        let issuer = Address {
            network: Network::Regtest,
            kind: AddressKind::P2pkh([0x11; 20]),
        };
        let holder = Address {
            network: Network::Regtest,
            kind: AddressKind::P2pkh([0x22; 20]),
        };
        let issuer_out = mastercoin_wire::TxOut {
            value: 50_000,
            script_pubkey: issuer.script_pubkey(),
        };

        let good = OmniPayload::freeze_tokens_for_address(3, 1, &holder.encode())
            .unwrap()
            .encode();
        let parsed = parse_class_c_tx(
            &class_c_tx(&good, vec![issuer_out.clone()]),
            issuer.encode(),
            Network::Regtest,
            200,
        )
        .unwrap()
        .unwrap();
        assert_eq!(parsed.reference.as_deref(), Some(holder.encode().as_str()));
        assert_ne!(parsed.reference.as_deref(), Some(issuer.encode().as_str()));

        let unfreeze = OmniPayload::unfreeze_tokens_for_address(3, 1, &holder.encode())
            .unwrap()
            .encode();
        let parsed_unfreeze = parse_class_c_tx(
            &class_c_tx(&unfreeze, vec![issuer_out.clone()]),
            issuer.encode(),
            Network::Regtest,
            200,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            parsed_unfreeze.reference.as_deref(),
            Some(holder.encode().as_str())
        );

        let mut bad_tail = good.clone();
        bad_tail.push(0x99);
        assert!(parse_class_c_tx(
            &class_c_tx(&bad_tail, vec![issuer_out.clone()]),
            issuer.encode(),
            Network::Regtest,
            200,
        )
        .is_err());

        let mut mainnet_witness = good.clone();
        mainnet_witness[16] = OMNI_WITNESS_V0_BYTE;
        let mainnet_issuer = Address {
            network: Network::Mainnet,
            kind: AddressKind::P2pkh([0x11; 20]),
        };
        assert!(parse_class_c_tx(
            &class_c_tx(
                &mainnet_witness,
                vec![mastercoin_wire::TxOut {
                    value: 50_000,
                    script_pubkey: mainnet_issuer.script_pubkey(),
                }],
            ),
            mainnet_issuer.encode(),
            Network::Mainnet,
            500_000,
        )
        .is_err());

        let short = good[..36].to_vec();
        assert!(parse_class_c_tx(
            &class_c_tx(&short, vec![issuer_out]),
            issuer.encode(),
            Network::Regtest,
            200,
        )
        .is_err());
    }
}
