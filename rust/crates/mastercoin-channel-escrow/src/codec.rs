//! Small std-only helpers: hex, tagged digests, base64.

use mastercoin_tx::crypto::validate_compressed_pubkey;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::error::{ChannelEscrowError, Result};

pub fn sha256_domain(domain: &[u8], payload: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(domain.len() + payload.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(payload);
    sha256(&buf)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

pub fn hex_decode_exact<const N: usize>(label: &str, s: &str) -> Result<[u8; N]> {
    let raw = hex::decode(s.trim()).map_err(|e| {
        ChannelEscrowError::InvalidCommand(format!("{label} hex decode failed: {e}"))
    })?;
    if raw.len() != N {
        return Err(ChannelEscrowError::InvalidCommand(format!(
            "{label} must be {N} bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn encode_b64_standard(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_STD[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_STD[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_STD[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_STD[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn compressed_to_xonly(pk: &[u8; 33]) -> [u8; 32] {
    let mut x = [0u8; 32];
    x.copy_from_slice(&pk[1..]);
    x
}

/// Canonical key-holder identity: the 32-byte x-only key.
/// `0x02||X` and `0x03||X` are the same holder.
pub fn canonical_key_id(pk: &[u8; 33]) -> Result<[u8; 32]> {
    validate_compressed_pubkey(pk).map_err(ChannelEscrowError::InvalidPubkey)?;
    Ok(compressed_to_xonly(pk))
}

pub fn same_key_identity(a: &[u8; 33], b: &[u8; 33]) -> Result<bool> {
    Ok(canonical_key_id(a)? == canonical_key_id(b)?)
}
