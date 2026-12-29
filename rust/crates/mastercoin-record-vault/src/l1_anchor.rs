//! 72-byte Bitcoin L1 Class C `MCCV1` coverage-state anchor.

use mastercoin_tx::crypto::tagged_hash;
use mastercoin_wire::hash::sha256;
use mastercoin_wire::script::omni_class_c_script;

/// 5-byte protocol magic `"MCCV1"`.
pub const MCCV1_MAGIC: [u8; 5] = *b"MCCV1";
/// Protocol version (`1`).
pub const MCCV1_VERSION: u8 = 1;
/// Exact encoded body length.
pub const MCCV1_WIRE_BYTES: usize = 72;
/// Domain tag for the L1 `state_root`.
pub const COVERAGE_STATE_TAG: &str = "MC_COVERAGE_STATE_V1";

const MAX_U48: u64 = (1u64 << 48) - 1;

/// Parsed `MCCV1` coverage-state anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageL1Anchor {
    pub epoch: u64,
    pub state_root: [u8; 32],
    pub expiry_unix: u64,
    pub underwriter_id: [u8; 20],
}

fn is_zero32(b: &[u8; 32]) -> bool {
    b.iter().all(|&x| x == 0)
}

/// First 20 bytes of `SHA256(underwriter_pubkey)`.
pub fn underwriter_id(underwriter_pubkey: &[u8; 33]) -> [u8; 20] {
    let h = sha256(underwriter_pubkey);
    let mut id = [0u8; 20];
    id.copy_from_slice(&h[..20]);
    id
}

/// Bind reserve commitment, revocation Merkle root, and attestation digest.
pub fn coverage_state_root(
    reserve_commitment: &[u8; 32],
    revocation_merkle_root: &[u8; 32],
    attestation_digest: &[u8; 32],
) -> [u8; 32] {
    let mut data = Vec::with_capacity(96);
    data.extend_from_slice(reserve_commitment);
    data.extend_from_slice(revocation_merkle_root);
    data.extend_from_slice(attestation_digest);
    tagged_hash(COVERAGE_STATE_TAG, &data)
}

/// Encode a 72-byte `MCCV1` body.
pub fn encode_mccv1(anchor: &CoverageL1Anchor) -> Result<[u8; MCCV1_WIRE_BYTES], String> {
    if anchor.epoch == 0 {
        return Err("MCCV1 epoch must be >= 1".to_string());
    }
    if is_zero32(&anchor.state_root) {
        return Err("MCCV1 state_root must not be all-zero".to_string());
    }
    if anchor.expiry_unix == 0 || anchor.expiry_unix > MAX_U48 {
        return Err("MCCV1 expiry_unix out of u48 range".to_string());
    }
    if anchor.underwriter_id.iter().all(|&b| b == 0) {
        return Err("MCCV1 underwriter_id must not be all-zero".to_string());
    }
    let mut out = [0u8; MCCV1_WIRE_BYTES];
    out[0..5].copy_from_slice(&MCCV1_MAGIC);
    out[5] = MCCV1_VERSION;
    out[6..14].copy_from_slice(&anchor.epoch.to_be_bytes());
    out[14..46].copy_from_slice(&anchor.state_root);
    let exp = anchor.expiry_unix.to_be_bytes();
    out[46..52].copy_from_slice(&exp[2..8]);
    out[52..72].copy_from_slice(&anchor.underwriter_id);
    Ok(out)
}

/// Decode and validate a 72-byte `MCCV1` body. Fail-closed on expiry.
pub fn decode_mccv1(bytes: &[u8], now_unix: u64) -> Result<CoverageL1Anchor, String> {
    if now_unix == 0 {
        return Err("MCCV1 now_unix must be >= 1".to_string());
    }
    if bytes.len() != MCCV1_WIRE_BYTES {
        return Err("MCCV1 body must be exactly 72 bytes".to_string());
    }
    if bytes[0..5] != MCCV1_MAGIC {
        return Err("MCCV1 magic mismatch".to_string());
    }
    if bytes[5] != MCCV1_VERSION {
        return Err("MCCV1 version mismatch".to_string());
    }
    let mut epoch_b = [0u8; 8];
    epoch_b.copy_from_slice(&bytes[6..14]);
    let epoch = u64::from_be_bytes(epoch_b);
    if epoch == 0 {
        return Err("MCCV1 epoch must be >= 1".to_string());
    }
    let mut state_root = [0u8; 32];
    state_root.copy_from_slice(&bytes[14..46]);
    if is_zero32(&state_root) {
        return Err("MCCV1 state_root must not be all-zero".to_string());
    }
    let mut exp = [0u8; 8];
    exp[2..8].copy_from_slice(&bytes[46..52]);
    let expiry_unix = u64::from_be_bytes(exp);
    if expiry_unix == 0 {
        return Err("MCCV1 expiry_unix must be >= 1".to_string());
    }
    if now_unix > expiry_unix {
        return Err("MCCV1 anchor expired".to_string());
    }
    let mut underwriter_id = [0u8; 20];
    underwriter_id.copy_from_slice(&bytes[52..72]);
    if underwriter_id.iter().all(|&b| b == 0) {
        return Err("MCCV1 underwriter_id must not be all-zero".to_string());
    }
    Ok(CoverageL1Anchor {
        epoch,
        state_root,
        expiry_unix,
        underwriter_id,
    })
}

/// Wrap a 72-byte body in a standard Class C `OP_RETURN` script (`<= 83` bytes).
pub fn mccv1_class_c_script(anchor: &CoverageL1Anchor) -> Result<Vec<u8>, String> {
    let body = encode_mccv1(anchor)?;
    let mut payload = Vec::with_capacity(4 + MCCV1_WIRE_BYTES);
    payload.extend_from_slice(&[0x00, 0x00]); // ver = 0
    payload.extend_from_slice(&[0x00, 0xc8]); // type = 200
    payload.extend_from_slice(&body);
    omni_class_c_script(&payload, true).map_err(|e| e.to_string())
}
