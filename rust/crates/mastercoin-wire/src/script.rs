//! Bitcoin script builders and Omni Class C OP_RETURN framing.

use crate::error::WireError;

/// Bitcoin Core `MAX_OP_RETURN_RELAY` (`src/script/standard.h:39`).
pub const MAX_OP_RETURN_RELAY: usize = 83;

/// 4-byte Omni Class C marker (`"omni"` = `6f6d6e69`).
pub const OMNI_MARKER: [u8; 4] = *b"omni";

/// 4-byte Mastercoin L2 checkpoint marker (`"MSC1"`).
pub const MSC1_CHECKPOINT_MARKER: [u8; 4] = *b"MSC1";

pub const OP_0: u8 = 0x00;
pub const OP_PUSHDATA1: u8 = 0x4c;
pub const OP_PUSHDATA2: u8 = 0x4d;
pub const OP_RETURN: u8 = 0x6a;
pub const OP_DUP: u8 = 0x76;
pub const OP_HASH160: u8 = 0xa9;
pub const OP_EQUAL: u8 = 0x87;
pub const OP_EQUALVERIFY: u8 = 0x88;
pub const OP_CHECKSIG: u8 = 0xac;

/// Standard P2PKH scriptPubKey: `OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG` (25 bytes).
pub fn p2pkh_script_pubkey(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(25);
    s.push(OP_DUP);
    s.push(OP_HASH160);
    s.push(20);
    s.extend_from_slice(pubkey_hash);
    s.push(OP_EQUALVERIFY);
    s.push(OP_CHECKSIG);
    s
}

/// Standard P2SH scriptPubKey: `OP_HASH160 <20> OP_EQUAL` (23 bytes).
pub fn p2sh_script_pubkey(script_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(23);
    s.push(OP_HASH160);
    s.push(20);
    s.extend_from_slice(script_hash);
    s.push(OP_EQUAL);
    s
}

/// Standard P2WPKH scriptPubKey / P2SH-P2WPKH redeemScript: `OP_0 <20>` (22 bytes).
pub fn p2sh_p2wpkh_redeem_script(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(22);
    s.push(OP_0);
    s.push(20);
    s.extend_from_slice(pubkey_hash);
    s
}

/// scriptSig for spending a P2SH-P2WPKH input: `<22-byte redeemScript>` (23 bytes).
pub fn p2sh_p2wpkh_script_sig(pubkey_hash: &[u8; 20]) -> Vec<u8> {
    let mut s = Vec::with_capacity(23);
    s.push(22);
    s.push(OP_0);
    s.push(20);
    s.extend_from_slice(pubkey_hash);
    s
}

/// Append a canonical Bitcoin script push for `data`.
pub fn push_data(out: &mut Vec<u8>, data: &[u8]) -> Result<(), WireError> {
    let len = data.len();
    if len <= 75 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(OP_PUSHDATA1);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(OP_PUSHDATA2);
        out.extend_from_slice(&(len as u16).to_le_bytes());
    } else {
        return Err(WireError::InvalidScript(format!(
            "push data too large: {} bytes",
            len
        )));
    }
    out.extend_from_slice(data);
    Ok(())
}

/// Build an `OP_RETURN <data>` scriptPubKey, enforcing `MAX_OP_RETURN_RELAY` (83 bytes)
/// when `enforce_relay_limit` is true.
pub fn op_return_script(data: &[u8], enforce_relay_limit: bool) -> Result<Vec<u8>, WireError> {
    let mut s = Vec::with_capacity(data.len() + 3);
    s.push(OP_RETURN);
    push_data(&mut s, data)?;
    if enforce_relay_limit && s.len() > MAX_OP_RETURN_RELAY {
        return Err(WireError::PayloadTooLarge {
            size: s.len(),
            max: MAX_OP_RETURN_RELAY,
        });
    }
    Ok(s)
}

/// Build an Omni Class C `OP_RETURN` scriptPubKey: `OP_RETURN <"omni" || payload>`.
pub fn omni_class_c_script(payload: &[u8], enforce_relay_limit: bool) -> Result<Vec<u8>, WireError> {
    let mut data = Vec::with_capacity(4 + payload.len());
    data.extend_from_slice(&OMNI_MARKER);
    data.extend_from_slice(payload);
    op_return_script(&data, enforce_relay_limit)
}

/// Extract the raw data pushed in a single-push `OP_RETURN` scriptPubKey.
pub fn parse_op_return_data(script: &[u8]) -> Option<&[u8]> {
    if script.len() < 2 || script[0] != OP_RETURN {
        return None;
    }
    let op = script[1];
    if op <= 75 {
        let len = op as usize;
        if script.len() == 2 + len {
            return Some(&script[2..]);
        }
    } else if op == OP_PUSHDATA1 && script.len() >= 3 {
        let len = script[2] as usize;
        if script.len() == 3 + len {
            return Some(&script[3..]);
        }
    } else if op == OP_PUSHDATA2 && script.len() >= 4 {
        let len = u16::from_le_bytes([script[2], script[3]]) as usize;
        if script.len() == 4 + len {
            return Some(&script[4..]);
        }
    }
    None
}

/// Extract the Omni payload (without the 4-byte `"omni"` marker) from a Class C `OP_RETURN` script.
pub fn parse_omni_class_c_script(script: &[u8]) -> Option<&[u8]> {
    let data = parse_op_return_data(script)?;
    if data.len() >= 4 && data[..4] == OMNI_MARKER {
        Some(&data[4..])
    } else {
        None
    }
}

/// Build the 40-byte Mastercoin Privacy Foundation L1 `OP_RETURN` checkpoint script:
/// `"MSC1" (4 B) || epoch (u32 BE, 4 B) || state_root (32 B)`.
pub fn msc1_checkpoint_script(epoch: u32, state_root: &[u8; 32]) -> Result<Vec<u8>, WireError> {
    let mut data = [0u8; 40];
    data[0..4].copy_from_slice(&MSC1_CHECKPOINT_MARKER);
    data[4..8].copy_from_slice(&epoch.to_be_bytes());
    data[8..40].copy_from_slice(state_root);
    op_return_script(&data, true)
}

/// Parse an `MSC1` L1 checkpoint `OP_RETURN` script.
pub fn parse_msc1_checkpoint_script(script: &[u8]) -> Option<(u32, [u8; 32])> {
    let data = parse_op_return_data(script)?;
    if data.len() != 40 || data[..4] != MSC1_CHECKPOINT_MARKER {
        return None;
    }
    let epoch = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let mut root = [0u8; 32];
    root.copy_from_slice(&data[8..40]);
    Some((epoch, root))
}

/// Matches Bitcoin Core `CScript::IsUnspendable()`.
pub fn is_unspendable(script: &[u8]) -> bool {
    (!script.is_empty() && script[0] == OP_RETURN) || script.len() > 10_000
}

/// Matches Bitcoin Core `CScript::IsWitnessProgram()`.
pub fn is_witness_program(script: &[u8]) -> bool {
    if script.len() < 4 || script.len() > 42 {
        return false;
    }
    let version = script[0];
    if version != OP_0 && !(0x51..=0x60).contains(&version) {
        return false;
    }
    (script[1] as usize) + 2 == script.len()
}
