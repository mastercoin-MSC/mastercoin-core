//! Unsigned BIP-174 / BIP-371 PSBT builder. Never inserts signatures.

use mastercoin_wire::tx::{
    write_compact_size, OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE,
};

use crate::codec::encode_b64_standard;
use crate::error::{ChannelEscrowError, Result};
use crate::taproot::{TapLeafKind, TaprootEscrowLock, TAPROOT_NUMS_INTERNAL_XONLY};

const PSBT_MAGIC: &[u8; 5] = b"psbt\xff";
const PSBT_GLOBAL_UNSIGNED_TX: u8 = 0x00;
const PSBT_IN_WITNESS_UTXO: u8 = 0x01;
const PSBT_IN_TAP_LEAF_SCRIPT: u8 = 0x15;
const PSBT_IN_TAP_INTERNAL_KEY: u8 = 0x17;
const PSBT_IN_TAP_MERKLE_ROOT: u8 = 0x18;
const MAX_PSBT_BYTES: usize = 65_536;

/// Unsigned channel-escrow PSBT plus convenience encodings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedEscrowPsbt {
    pub bytes: Vec<u8>,
    pub base64: String,
    pub unsigned_tx: Transaction,
}

fn write_kv(out: &mut Vec<u8>, key: &[u8], val: &[u8]) {
    write_compact_size(out, key.len());
    out.extend_from_slice(key);
    write_compact_size(out, val.len());
    out.extend_from_slice(val);
}

fn serialize_witness_utxo(value_sats: u64, script_pubkey: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 9 + script_pubkey.len());
    out.extend_from_slice(&value_sats.to_le_bytes());
    write_compact_size(&mut out, script_pubkey.len());
    out.extend_from_slice(script_pubkey);
    out
}

/// Build an unsigned spend of a Taproot escrow outpoint to `outputs`.
/// Crate-private: public settlement PSBTs go through the gated escrow methods.
pub(crate) fn build_unsigned_escrow_psbt(
    lock: &TaprootEscrowLock,
    funding: OutPoint,
    funding_value_sats: u64,
    outputs: Vec<TxOut>,
    leaf: TapLeafKind,
    lock_time: u32,
) -> Result<UnsignedEscrowPsbt> {
    if funding_value_sats == 0 {
        return Err(ChannelEscrowError::InvalidPsbt(
            "funding_value_sats must be > 0".into(),
        ));
    }
    if outputs.is_empty() {
        return Err(ChannelEscrowError::InvalidPsbt(
            "unsigned spend must have at least one output".into(),
        ));
    }
    let mut output_sum = 0u64;
    for out in &outputs {
        if out.script_pubkey == lock.script_pubkey {
            return Err(ChannelEscrowError::InvalidPsbt(
                "settlement must not pay the escrow lock".into(),
            ));
        }
        output_sum = output_sum
            .checked_add(out.value)
            .ok_or_else(|| ChannelEscrowError::InvalidPsbt("output value sum overflow".into()))?;
    }
    if output_sum > funding_value_sats {
        return Err(ChannelEscrowError::InvalidPsbt(
            "output values exceed funding_value_sats".into(),
        ));
    }
    let unsigned_tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: funding,
            script_sig: Vec::new(),
            sequence: DEFAULT_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs,
        lock_time,
    };
    if unsigned_tx.inputs.iter().any(|i| !i.witness.is_empty()) {
        return Err(ChannelEscrowError::InvalidPsbt(
            "coordinator refused to emit a signed witness".into(),
        ));
    }

    let mut bytes = Vec::new();
    bytes.extend_from_slice(PSBT_MAGIC);
    write_kv(
        &mut bytes,
        &[PSBT_GLOBAL_UNSIGNED_TX],
        &unsigned_tx.serialize_legacy(),
    );
    bytes.push(0x00); // global map terminator

    // Input map
    write_kv(
        &mut bytes,
        &[PSBT_IN_WITNESS_UTXO],
        &serialize_witness_utxo(funding_value_sats, &lock.script_pubkey),
    );
    write_kv(
        &mut bytes,
        &[PSBT_IN_TAP_INTERNAL_KEY],
        &TAPROOT_NUMS_INTERNAL_XONLY,
    );
    write_kv(&mut bytes, &[PSBT_IN_TAP_MERKLE_ROOT], &lock.merkle_root);
    let mut leaf_key = Vec::with_capacity(34);
    leaf_key.push(PSBT_IN_TAP_LEAF_SCRIPT);
    leaf_key.extend_from_slice(&lock.control_block(leaf));
    let mut leaf_val = lock.leaf_script(leaf).to_vec();
    leaf_val.push(0xc0);
    write_kv(&mut bytes, &leaf_key, &leaf_val);
    bytes.push(0x00); // input map terminator

    for _ in &unsigned_tx.outputs {
        bytes.push(0x00); // empty output map
    }

    if bytes.len() > MAX_PSBT_BYTES {
        return Err(ChannelEscrowError::InvalidPsbt(
            "PSBT exceeds MAX_PSBT_BYTES".into(),
        ));
    }
    if bytes.windows(5).any(|w| w == b"xprv\0") {
        return Err(ChannelEscrowError::InvalidPsbt(
            "refusing PSBT that appears to embed secret material".into(),
        ));
    }

    Ok(UnsignedEscrowPsbt {
        base64: encode_b64_standard(&bytes),
        bytes,
        unsigned_tx,
    })
}

/// True when a PSBT blob contains the magic and no obvious secret labels.
pub fn psbt_is_unsigned_and_secret_free(bytes: &[u8]) -> bool {
    bytes.starts_with(PSBT_MAGIC)
        && !bytes.windows(4).any(|w| w == b"xprv")
        && !bytes.windows(3).any(|w| w == b"wif")
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::address::Network;

    fn sk(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Regtest).expect("valid key")
    }

    fn sample_lock() -> TaprootEscrowLock {
        TaprootEscrowLock::build(
            sk(11).compressed_pubkey(),
            sk(22).compressed_pubkey(),
            sk(33).compressed_pubkey(),
        )
        .expect("lock")
    }

    fn funding() -> OutPoint {
        OutPoint {
            txid: [0xab; 32],
            vout: 1,
        }
    }

    #[test]
    fn builder_rejects_output_paying_lock_script() {
        let lock = sample_lock();
        let err = build_unsigned_escrow_psbt(
            &lock,
            funding(),
            25_000,
            vec![TxOut {
                value: 24_500,
                script_pubkey: lock.script_pubkey.clone(),
            }],
            TapLeafKind::HappyPath,
            0,
        )
        .unwrap_err();
        assert!(matches!(err, ChannelEscrowError::InvalidPsbt(_)));
    }

    #[test]
    fn builder_rejects_outputs_exceeding_funding() {
        let lock = sample_lock();
        let err = build_unsigned_escrow_psbt(
            &lock,
            funding(),
            25_000,
            vec![TxOut {
                value: 25_001,
                script_pubkey: vec![0x51, 0x20],
            }],
            TapLeafKind::HappyPath,
            0,
        )
        .unwrap_err();
        assert!(matches!(err, ChannelEscrowError::InvalidPsbt(_)));
    }
}
