//! BIP 143 (P2WPKH / P2SH-P2WPKH), BIP 341 (Taproot key-path P2TR), and legacy (P2PKH)
//! sighash computation and input signing.

use mastercoin_wire::hash::{hash160, sha256, sha256d};
use mastercoin_wire::script::{p2pkh_script_pubkey, p2sh_p2wpkh_script_sig};
use mastercoin_wire::tx::{write_compact_size, Transaction};

use crate::crypto::{tagged_hash, verify_bip340_schnorr, verify_ecdsa_der, verify_ecdsa_der_sec1, SecretKey};

pub const SIGHASH_ALL: u32 = 0x01;
pub const SIGHASH_DEFAULT: u8 = 0x00;

/// Previous output commitment required by BIP-341 Taproot sighash (commits to all inputs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrevOut {
    pub value_sats: u64,
    pub script_pubkey: Vec<u8>,
}

/// Compute BIP 143 `SIGHASH_ALL` digest for a P2WSH / P2SH-P2WSH input (`input_index`)
/// using `witness_script` verbatim as `scriptCode`.
///
/// Note: callers executing scripts containing `OP_CODESEPARATOR` must pass the post-separator
/// subscript as `witness_script` per BIP-143. Standard BIP-67 `OP_CHECKMULTISIG` scripts contain
/// no `OP_CODESEPARATOR` and pass the full `witness_script` verbatim.
pub fn bip143_p2wsh_sighash(
    tx: &Transaction,
    input_index: usize,
    witness_script: &[u8],
    amount_sats: u64,
) -> Result<[u8; 32], String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input_index {} out of bounds (len {})",
            input_index,
            tx.inputs.len()
        ));
    }
    if witness_script.is_empty() {
        return Err("witness_script must not be empty".to_string());
    }
    let mut prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    let mut sequences = Vec::with_capacity(tx.inputs.len() * 4);
    for inp in &tx.inputs {
        prevouts.extend_from_slice(&inp.previous_output.txid);
        prevouts.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
        sequences.extend_from_slice(&inp.sequence.to_le_bytes());
    }
    let hash_prevouts = sha256d(&prevouts);
    let hash_sequence = sha256d(&sequences);

    let mut outputs = Vec::new();
    for txo in &tx.outputs {
        outputs.extend_from_slice(&txo.value.to_le_bytes());
        write_compact_size(&mut outputs, txo.script_pubkey.len());
        outputs.extend_from_slice(&txo.script_pubkey);
    }
    let hash_outputs = sha256d(&outputs);

    let inp = &tx.inputs[input_index];
    let mut preimage = Vec::with_capacity(160 + witness_script.len());
    preimage.extend_from_slice(&tx.version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&inp.previous_output.txid);
    preimage.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
    write_compact_size(&mut preimage, witness_script.len());
    preimage.extend_from_slice(witness_script);
    preimage.extend_from_slice(&amount_sats.to_le_bytes());
    preimage.extend_from_slice(&inp.sequence.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&tx.lock_time.to_le_bytes());
    preimage.extend_from_slice(&SIGHASH_ALL.to_le_bytes());

    Ok(sha256d(&preimage))
}

/// Compute BIP 143 `SIGHASH_ALL` digest for a P2SH-P2WPKH input (`input_index`),
/// returning `Err` on an out-of-bounds index instead of panicking.
pub fn try_bip143_p2wpkh_sighash(
    tx: &Transaction,
    input_index: usize,
    pubkey_hash: &[u8; 20],
    amount_sats: u64,
) -> Result<[u8; 32], String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input_index {} out of bounds (len {})",
            input_index,
            tx.inputs.len()
        ));
    }
    let mut prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    let mut sequences = Vec::with_capacity(tx.inputs.len() * 4);
    for inp in &tx.inputs {
        prevouts.extend_from_slice(&inp.previous_output.txid);
        prevouts.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
        sequences.extend_from_slice(&inp.sequence.to_le_bytes());
    }
    let hash_prevouts = sha256d(&prevouts);
    let hash_sequence = sha256d(&sequences);

    let mut outputs = Vec::new();
    for txo in &tx.outputs {
        outputs.extend_from_slice(&txo.value.to_le_bytes());
        write_compact_size(&mut outputs, txo.script_pubkey.len());
        outputs.extend_from_slice(&txo.script_pubkey);
    }
    let hash_outputs = sha256d(&outputs);

    let script_code = p2pkh_script_pubkey(pubkey_hash);
    let inp = &tx.inputs[input_index];

    let mut preimage = Vec::with_capacity(180);
    preimage.extend_from_slice(&tx.version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(&inp.previous_output.txid);
    preimage.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
    write_compact_size(&mut preimage, script_code.len());
    preimage.extend_from_slice(&script_code);
    preimage.extend_from_slice(&amount_sats.to_le_bytes());
    preimage.extend_from_slice(&inp.sequence.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&tx.lock_time.to_le_bytes());
    preimage.extend_from_slice(&SIGHASH_ALL.to_le_bytes());

    Ok(sha256d(&preimage))
}

/// Backwards-compatible wrapper over [`try_bip143_p2wpkh_sighash`]; kept
/// for existing callers that pass a checked in-bounds index. New code
/// should use the `try_` form so bad indices fail as errors, not panics.
pub fn bip143_p2wpkh_sighash(
    tx: &Transaction,
    input_index: usize,
    pubkey_hash: &[u8; 20],
    amount_sats: u64,
) -> [u8; 32] {
    try_bip143_p2wpkh_sighash(tx, input_index, pubkey_hash, amount_sats)
        .expect("bip143_p2wpkh_sighash: input_index out of bounds")
}

/// Compute legacy `SIGHASH_ALL` digest for a P2PKH input (`input_index`),
/// returning `Err` on an out-of-bounds index instead of panicking.
pub fn try_legacy_p2pkh_sighash(
    tx: &Transaction,
    input_index: usize,
    pubkey_hash: &[u8; 20],
) -> Result<[u8; 32], String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input_index {} out of bounds (len {})",
            input_index,
            tx.inputs.len()
        ));
    }
    let mut tx_copy = tx.clone();
    let script_code = p2pkh_script_pubkey(pubkey_hash);
    for (idx, inp) in tx_copy.inputs.iter_mut().enumerate() {
        inp.witness.clear();
        if idx == input_index {
            inp.script_sig = script_code.clone();
        } else {
            inp.script_sig.clear();
        }
    }
    let mut preimage = tx_copy.serialize_legacy();
    preimage.extend_from_slice(&SIGHASH_ALL.to_le_bytes());
    Ok(sha256d(&preimage))
}

/// Backwards-compatible wrapper over [`try_legacy_p2pkh_sighash`]; kept
/// for existing callers that pass a checked in-bounds index. New code
/// should use the `try_` form so bad indices fail as errors, not panics.
pub fn legacy_p2pkh_sighash(tx: &Transaction, input_index: usize, pubkey_hash: &[u8; 20]) -> [u8; 32] {
    try_legacy_p2pkh_sighash(tx, input_index, pubkey_hash)
        .expect("legacy_p2pkh_sighash: input_index out of bounds")
}

/// Sign a P2SH-P2WPKH input in-place and self-verify the produced signature.
pub fn sign_p2sh_p2wpkh_input(
    tx: &mut Transaction,
    input_index: usize,
    amount_sats: u64,
    sk: &SecretKey,
) -> Result<(), String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input index {} out of bounds (tx has {} inputs)",
            input_index,
            tx.inputs.len()
        ));
    }
    if !sk.compressed {
        return Err(
            "BIP-141 witness v0 (P2SH-P2WPKH) requires a compressed public key".to_string(),
        );
    }
    let pubkey = sk.compressed_pubkey();
    let pkh = hash160(&pubkey);
    let sighash = try_bip143_p2wpkh_sighash(tx, input_index, &pkh, amount_sats)?;
    let der = sk.sign_ecdsa_der(&sighash);
    if !verify_ecdsa_der(&pubkey, &sighash, &der)? {
        return Err("internal self-verify failed for P2SH-P2WPKH signature".to_string());
    }
    let mut sig_with_hashtype = der;
    sig_with_hashtype.push(SIGHASH_ALL as u8);

    tx.inputs[input_index].script_sig = p2sh_p2wpkh_script_sig(&pkh);
    tx.inputs[input_index].witness = vec![sig_with_hashtype, pubkey.to_vec()];
    Ok(())
}

/// Sign a native SegWit v0 P2WPKH (`bc1q` / `tb1q` / `bcrt1q`) input in-place and self-verify.
pub fn sign_p2wpkh_input(
    tx: &mut Transaction,
    input_index: usize,
    amount_sats: u64,
    sk: &SecretKey,
) -> Result<(), String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input index {} out of bounds (tx has {} inputs)",
            input_index,
            tx.inputs.len()
        ));
    }
    if !sk.compressed {
        return Err(
            "BIP-141 witness v0 (P2WPKH) requires a compressed public key".to_string(),
        );
    }
    let pubkey = sk.compressed_pubkey();
    let pkh = hash160(&pubkey);
    let sighash = try_bip143_p2wpkh_sighash(tx, input_index, &pkh, amount_sats)?;
    let der = sk.sign_ecdsa_der(&sighash);
    if !verify_ecdsa_der(&pubkey, &sighash, &der)? {
        return Err("internal self-verify failed for P2WPKH signature".to_string());
    }
    let mut sig_with_hashtype = der;
    sig_with_hashtype.push(SIGHASH_ALL as u8);

    tx.inputs[input_index].script_sig.clear();
    tx.inputs[input_index].witness = vec![sig_with_hashtype, pubkey.to_vec()];
    Ok(())
}

/// Sign a legacy P2PKH input in-place (supporting both compressed 33-byte and uncompressed 65-byte WIF keys)
/// and self-verify the produced signature.
pub fn sign_p2pkh_input(
    tx: &mut Transaction,
    input_index: usize,
    sk: &SecretKey,
) -> Result<(), String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input index {} out of bounds (tx has {} inputs)",
            input_index,
            tx.inputs.len()
        ));
    }
    let pubkey = sk.sec1_pubkey_bytes();
    let pkh = hash160(&pubkey);
    let sighash = try_legacy_p2pkh_sighash(tx, input_index, &pkh)?;
    let der = sk.sign_ecdsa_der(&sighash);
    if !verify_ecdsa_der_sec1(&pubkey, &sighash, &der)? {
        return Err("internal self-verify failed for P2PKH signature".to_string());
    }
    let mut sig_with_hashtype = der;
    sig_with_hashtype.push(SIGHASH_ALL as u8);

    let mut script_sig = Vec::with_capacity(1 + sig_with_hashtype.len() + 1 + pubkey.len());
    script_sig.push(sig_with_hashtype.len() as u8);
    script_sig.extend_from_slice(&sig_with_hashtype);
    script_sig.push(pubkey.len() as u8);
    script_sig.extend_from_slice(&pubkey);

    tx.inputs[input_index].script_sig = script_sig;
    tx.inputs[input_index].witness.clear();
    Ok(())
}

/// Compute BIP-341 Taproot key-path `SIGHASH_DEFAULT` (0x00) digest for `input_index`.
///
/// `prevouts` must have length `tx.inputs.len()` and supply `(value_sats, script_pubkey)`
/// for every input in the transaction (BIP-341 commits to all input amounts and scriptPubKeys).
pub fn bip341_keypath_sighash(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[PrevOut],
) -> Result<[u8; 32], String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input_index {} out of bounds (len {})",
            input_index,
            tx.inputs.len()
        ));
    }
    if prevouts.len() != tx.inputs.len() {
        return Err(format!(
            "BIP-341 sighash requires prevouts for all {} inputs (got {})",
            tx.inputs.len(),
            prevouts.len()
        ));
    }

    let mut ser_prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    let mut ser_amounts = Vec::with_capacity(tx.inputs.len() * 8);
    let mut ser_spks = Vec::with_capacity(tx.inputs.len() * 35);
    let mut ser_seqs = Vec::with_capacity(tx.inputs.len() * 4);
    for (inp, prev) in tx.inputs.iter().zip(prevouts.iter()) {
        ser_prevouts.extend_from_slice(&inp.previous_output.txid);
        ser_prevouts.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
        ser_amounts.extend_from_slice(&prev.value_sats.to_le_bytes());
        write_compact_size(&mut ser_spks, prev.script_pubkey.len());
        ser_spks.extend_from_slice(&prev.script_pubkey);
        ser_seqs.extend_from_slice(&inp.sequence.to_le_bytes());
    }
    let sha_prevouts = sha256(&ser_prevouts);
    let sha_amounts = sha256(&ser_amounts);
    let sha_scriptpubkeys = sha256(&ser_spks);
    let sha_sequences = sha256(&ser_seqs);

    let mut ser_outputs = Vec::new();
    for txo in &tx.outputs {
        ser_outputs.extend_from_slice(&txo.value.to_le_bytes());
        write_compact_size(&mut ser_outputs, txo.script_pubkey.len());
        ser_outputs.extend_from_slice(&txo.script_pubkey);
    }
    let sha_outputs = sha256(&ser_outputs);

    let mut sig_msg = Vec::with_capacity(1 + 1 + 4 + 4 + 32 * 5 + 1 + 4);
    sig_msg.push(0x00); // epoch = 0
    sig_msg.push(SIGHASH_DEFAULT); // hash_type = 0x00 (SIGHASH_DEFAULT)
    sig_msg.extend_from_slice(&tx.version.to_le_bytes());
    sig_msg.extend_from_slice(&tx.lock_time.to_le_bytes());
    sig_msg.extend_from_slice(&sha_prevouts);
    sig_msg.extend_from_slice(&sha_amounts);
    sig_msg.extend_from_slice(&sha_scriptpubkeys);
    sig_msg.extend_from_slice(&sha_sequences);
    sig_msg.extend_from_slice(&sha_outputs);
    sig_msg.push(0x00); // spend_type = 0 (key-path, no annex)
    sig_msg.extend_from_slice(&(input_index as u32).to_le_bytes());

    Ok(tagged_hash("TapSighash", &sig_msg))
}

/// BIP-341 tapleaf hash for a tapscript (leaf version `0xc0`) leaf:
/// `tagged_hash("TapLeaf", 0xc0 || compact_size(script.len) || script)`.
pub fn tapleaf_hash(leaf_script: &[u8]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(1 + 3 + leaf_script.len());
    pre.push(0xc0);
    write_compact_size(&mut pre, leaf_script.len());
    pre.extend_from_slice(leaf_script);
    tagged_hash("TapLeaf", &pre)
}

/// Compute BIP-341 Taproot script-path `SIGHASH_DEFAULT` (0x00) digest
/// for `input_index` spending the leaf with hash `leaf_hash` (from
/// [`tapleaf_hash`]), no annex, no `OP_CODESEPARATOR` executed.
pub fn bip341_scriptpath_sighash(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[PrevOut],
    leaf_hash: &[u8; 32],
) -> Result<[u8; 32], String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input_index {} out of bounds (len {})",
            input_index,
            tx.inputs.len()
        ));
    }
    if prevouts.len() != tx.inputs.len() {
        return Err(format!(
            "BIP-341 sighash requires prevouts for all {} inputs (got {})",
            tx.inputs.len(),
            prevouts.len()
        ));
    }

    let mut ser_prevouts = Vec::with_capacity(tx.inputs.len() * 36);
    let mut ser_amounts = Vec::with_capacity(tx.inputs.len() * 8);
    let mut ser_spks = Vec::with_capacity(tx.inputs.len() * 35);
    let mut ser_seqs = Vec::with_capacity(tx.inputs.len() * 4);
    for (inp, prev) in tx.inputs.iter().zip(prevouts.iter()) {
        ser_prevouts.extend_from_slice(&inp.previous_output.txid);
        ser_prevouts.extend_from_slice(&inp.previous_output.vout.to_le_bytes());
        ser_amounts.extend_from_slice(&prev.value_sats.to_le_bytes());
        write_compact_size(&mut ser_spks, prev.script_pubkey.len());
        ser_spks.extend_from_slice(&prev.script_pubkey);
        ser_seqs.extend_from_slice(&inp.sequence.to_le_bytes());
    }
    let sha_prevouts = sha256(&ser_prevouts);
    let sha_amounts = sha256(&ser_amounts);
    let sha_scriptpubkeys = sha256(&ser_spks);
    let sha_sequences = sha256(&ser_seqs);

    let mut ser_outputs = Vec::new();
    for txo in &tx.outputs {
        ser_outputs.extend_from_slice(&txo.value.to_le_bytes());
        write_compact_size(&mut ser_outputs, txo.script_pubkey.len());
        ser_outputs.extend_from_slice(&txo.script_pubkey);
    }
    let sha_outputs = sha256(&ser_outputs);

    let mut sig_msg = Vec::with_capacity(1 + 1 + 4 + 4 + 32 * 5 + 1 + 4 + 32 + 1 + 4);
    sig_msg.push(0x00); // epoch = 0
    sig_msg.push(SIGHASH_DEFAULT); // hash_type = 0x00 (SIGHASH_DEFAULT)
    sig_msg.extend_from_slice(&tx.version.to_le_bytes());
    sig_msg.extend_from_slice(&tx.lock_time.to_le_bytes());
    sig_msg.extend_from_slice(&sha_prevouts);
    sig_msg.extend_from_slice(&sha_amounts);
    sig_msg.extend_from_slice(&sha_scriptpubkeys);
    sig_msg.extend_from_slice(&sha_sequences);
    sig_msg.extend_from_slice(&sha_outputs);
    sig_msg.push(0x02); // spend_type = 2 (script-path ext_flag 1, no annex)
    sig_msg.extend_from_slice(&(input_index as u32).to_le_bytes());
    // Extension (BIP-341 script path): leaf hash || key version 0 ||
    // codeseparator position (0xffffffff: none executed).
    sig_msg.extend_from_slice(leaf_hash);
    sig_msg.push(0x00);
    sig_msg.extend_from_slice(&0xffff_ffffu32.to_le_bytes());

    Ok(tagged_hash("TapSighash", &sig_msg))
}

/// Sign a Taproot script-path input in-place: witness becomes
/// `[schnorr_sig(64), leaf_script, control_block]` with a plain
/// BIP-340 signature under the leaf's x-only key, self-verified.
/// `control_block` must be the caller-built 33-byte single-leaf
/// control block naming `sk`'s x-only key as the internal key.
pub fn sign_p2tr_scriptpath_input(
    tx: &mut Transaction,
    input_index: usize,
    prevouts: &[PrevOut],
    leaf_script: &[u8],
    control_block: &[u8],
    sk: &SecretKey,
) -> Result<(), String> {
    if input_index >= tx.inputs.len() {
        return Err(format!(
            "input index {} out of bounds (tx has {} inputs)",
            input_index,
            tx.inputs.len()
        ));
    }
    if !sk.compressed {
        return Err("BIP-341 Taproot (P2TR) requires a compressed secret key".to_string());
    }
    let leaf_hash = tapleaf_hash(leaf_script);
    let sighash = bip341_scriptpath_sighash(tx, input_index, prevouts, &leaf_hash)?;
    let sig = sk.sign_bip340(&sighash)?;
    let xonly = sk.xonly_pubkey();
    if !verify_bip340_schnorr(&xonly, &sighash, &sig)? {
        return Err("internal self-verify failed for P2TR script-path Schnorr signature".to_string());
    }
    tx.inputs[input_index].script_sig.clear();
    tx.inputs[input_index].witness = vec![sig.to_vec(), leaf_script.to_vec(), control_block.to_vec()];
    Ok(())
}

/// Sign a Taproot (BIP-341 key-path P2TR, `bc1p` / `tb1p` / `bcrt1p`) input in-place
/// with `SIGHASH_DEFAULT` (64-byte Schnorr signature witness) and self-verify.
pub fn sign_p2tr_keypath_input(
    tx: &mut Transaction,
    input_index: usize,
    prevouts: &[PrevOut],
    sk: &SecretKey,
) -> Result<(), String> {
    if !sk.compressed {
        return Err("BIP-341 Taproot (P2TR) requires a compressed secret key".to_string());
    }
    let sighash = bip341_keypath_sighash(tx, input_index, prevouts)?;
    let sig = sk.sign_bip340_taproot_keypath(&sighash)?;
    let xonly = sk.taproot_output_xonly();
    if !verify_bip340_schnorr(&xonly, &sighash, &sig)? {
        return Err("internal self-verify failed for P2TR key-path Schnorr signature".to_string());
    }
    tx.inputs[input_index].script_sig.clear();
    tx.inputs[input_index].witness = vec![sig.to_vec()];
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::taproot_output_key;
    use mastercoin_wire::tx::{OutPoint, TxIn, TxOut};
    use mastercoin_wire::Network;

    fn test_key() -> SecretKey {
        SecretKey::from_bytes([7u8; 32], Network::Regtest).expect("key")
    }

    #[test]
    fn taproot_output_key_matches_bip86_keypath() {
        let sk = test_key();
        let (out, _odd) = taproot_output_key(&sk.xonly_pubkey(), None).expect("output key");
        assert_eq!(out, sk.taproot_output_xonly());
        // A script-tree root must change the output key.
        let (out2, _) = taproot_output_key(&sk.xonly_pubkey(), Some(&[9u8; 32])).expect("output key");
        assert_ne!(out2, out);
    }

    #[test]
    fn scriptpath_sign_and_verify() {
        let sk = test_key();
        let xonly = sk.xonly_pubkey();
        let mut leaf = vec![0x20];
        leaf.extend_from_slice(&xonly);
        leaf.push(0xac);
        let mut tx = Transaction {
            version: 2,
            lock_time: 0,
            inputs: vec![TxIn {
                previous_output: OutPoint::from_display_hex(&"11".repeat(32), 0).unwrap(),
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut { value: 1000, script_pubkey: vec![0x51, 0x20] }],
        };
        let prevouts = vec![PrevOut { value_sats: 2000, script_pubkey: vec![0x51, 0x20] }];
        let mut control = vec![0xc0];
        control.extend_from_slice(&xonly);
        sign_p2tr_scriptpath_input(&mut tx, 0, &prevouts, &leaf, &control, &sk).expect("sign");
        assert_eq!(tx.inputs[0].witness.len(), 3);
        assert_eq!(tx.inputs[0].witness[0].len(), 64);
        // Script-path and key-path sighashes over the same tx differ.
        let sp = bip341_scriptpath_sighash(&tx, 0, &prevouts, &tapleaf_hash(&leaf)).unwrap();
        let kp = bip341_keypath_sighash(&tx, 0, &prevouts).unwrap();
        assert_ne!(sp, kp);
        let sig: [u8; 64] = tx.inputs[0].witness[0].clone().try_into().unwrap();
        assert!(verify_bip340_schnorr(&xonly, &sp, &sig).unwrap());
        assert!(!verify_bip340_schnorr(&xonly, &kp, &sig).unwrap());
    }

    #[test]
    fn try_sighash_oob_returns_err_not_panic() {
        let tx = Transaction {
            version: 2,
            lock_time: 0,
            inputs: vec![TxIn {
                previous_output: OutPoint::from_display_hex(&"11".repeat(32), 0).unwrap(),
                script_sig: Vec::new(),
                sequence: 0xffff_fffe,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut { value: 1000, script_pubkey: vec![0x51, 0x20] }],
        };
        let pkh = [0u8; 20];
        assert!(try_bip143_p2wpkh_sighash(&tx, 1, &pkh, 1000).is_err());
        assert!(try_bip143_p2wpkh_sighash(&tx, usize::MAX, &pkh, 1000).is_err());
        assert!(try_legacy_p2pkh_sighash(&tx, 1, &pkh).is_err());
        assert!(try_legacy_p2pkh_sighash(&tx, usize::MAX, &pkh).is_err());
        assert!(try_bip143_p2wpkh_sighash(&tx, 0, &pkh, 1000).is_ok());
    }
}
