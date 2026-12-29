//! Domain-separated hashing, HMAC-SHA256 counter AEAD, and DEK wrap.

use mastercoin_tx::crypto::{tagged_hash, SecretKey};
use mastercoin_tx::validate_compressed_pubkey;
use mastercoin_wire::hash::{hmac_sha256, sha256};
use mastercoin_wire::hex;

use crate::error::{RecordVaultError, Result};

pub const DOMAIN: &str = "mastercoin-record-vault/v1";
pub const TAG_BUNDLE_ID: &str = "mastercoin-record-vault/v1/bundle-id";
pub const TAG_RECORD_COMMIT: &str = "mastercoin-record-vault/v1/record-commit";
pub const TAG_DEK_WRAP: &str = "mastercoin-record-vault/v1/dek-wrap";
pub const TAG_TRANSFER: &str = "mastercoin-record-vault/v1/transfer";
pub const TAG_ACCEPT: &str = "mastercoin-record-vault/v1/accept";
pub const TAG_LEGAL_HOLD: &str = "mastercoin-record-vault/v1/legal-hold";
pub const TAG_LEGAL_RELEASE: &str = "mastercoin-record-vault/v1/legal-release";
pub const TAG_DELETE: &str = "mastercoin-record-vault/v1/delete";
pub const TAG_AGENT_GRANT: &str = "mastercoin-record-vault/v1/agent-grant";
pub const TAG_AGENT_REVOKE: &str = "mastercoin-record-vault/v1/agent-revoke";
pub const TAG_LOYALTY_PASS: &str = "mastercoin-record-vault/v1/loyalty-pass";
pub const TAG_PERK_REDEEM: &str = "mastercoin-record-vault/v1/perk-redeem";
pub const TAG_DCAN_LEAF: &str = "mastercoin-record-vault/v1/dcan-leaf";
pub const TAG_BUNDLE_HEADER: &str = "mastercoin-record-vault/v1/bundle-header";
pub const DCAN_PROFILE: &str = "mastercoin-record-vault/v1";

pub const MAX_TEXT: usize = 4_096;
pub const MAX_CIPHERTEXT: usize = 64 * 1024;
pub const MAX_RECORDS: usize = 64;
pub const MAX_FIELDS_PER_RECORD: usize = 32;
pub const MAX_SCOPE_ITEMS: usize = 32;
pub const MAX_CHAIN: usize = 4_096;
pub const MAX_LOYALTY_QUOTA: u32 = 10_000;

pub fn checked_u32(value: u64, name: &str) -> Result<u32> {
    u32::try_from(value)
        .map_err(|_| RecordVaultError::InvalidInput(format!("{name} exceeds u32 range")))
}

pub fn checked_u8(value: u64, name: &str) -> Result<u8> {
    u8::try_from(value)
        .map_err(|_| RecordVaultError::InvalidInput(format!("{name} exceeds u8 range")))
}

pub fn push_lp(buf: &mut Vec<u8>, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("length-prefixed field exceeds u32");
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(data);
}

pub fn push_lp_str(buf: &mut Vec<u8>, s: &str) {
    push_lp(buf, s.as_bytes());
}

pub fn vault_tagged_hash(tag: &str, data: &[u8]) -> [u8; 32] {
    tagged_hash(tag, data)
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    sha256(data)
}

pub fn hex_encode(data: &[u8]) -> String {
    hex::encode(data)
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|e| RecordVaultError::InvalidInput(format!("invalid hex: {e}")))
}

pub fn parse_hex_fixed<const N: usize>(s: &str, label: &str) -> Result<[u8; N]> {
    let raw = hex_decode(s.trim())?;
    if raw.len() != N {
        return Err(RecordVaultError::InvalidInput(format!(
            "{label} must be {N} bytes, got {}",
            raw.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn require_nonzero(bytes: &[u8], label: &str) -> Result<()> {
    if bytes.iter().all(|&b| b == 0) {
        return Err(RecordVaultError::InvalidInput(format!(
            "{label} must not be all zero"
        )));
    }
    Ok(())
}

pub fn validate_id(label: &str, value: &str, max: usize) -> Result<()> {
    if value.is_empty() || value.len() > max {
        return Err(RecordVaultError::InvalidInput(format!(
            "{label} must be 1..={max} bytes"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
    {
        return Err(RecordVaultError::InvalidInput(format!(
            "{label} contains illegal characters"
        )));
    }
    Ok(())
}

pub fn validate_pubkey(pk: &[u8; 33], label: &str) -> Result<()> {
    validate_compressed_pubkey(pk)
        .map_err(|e| RecordVaultError::InvalidInput(format!("{label}: {e}")))
}

pub fn secret_from_hex(sk_hex: &str) -> Result<SecretKey> {
    let bytes = parse_hex_fixed::<32>(sk_hex, "secret_key")?;
    require_nonzero(&bytes, "secret_key")?;
    SecretKey::from_bytes(bytes, mastercoin_wire::Network::Mainnet)
        .map_err(RecordVaultError::InvalidInput)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn aead_keys(key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (hmac_sha256(key, b"enc"), hmac_sha256(key, b"mac"))
}

/// HMAC-SHA256 counter-mode AEAD seal. Returns `(ciphertext, tag)`.
pub fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16])> {
    require_nonzero(key, "aead key")?;
    require_nonzero(nonce, "aead nonce")?;
    if plaintext.len() > MAX_CIPHERTEXT {
        return Err(RecordVaultError::InvalidInput(
            "plaintext exceeds MAX_CIPHERTEXT".into(),
        ));
    }
    let (enc_key, mac_key) = aead_keys(key);
    let mut ciphertext = plaintext.to_vec();
    let mut offset = 0usize;
    let mut counter = 0u32;
    while offset < ciphertext.len() {
        let mut block_in = Vec::with_capacity(16);
        block_in.extend_from_slice(nonce);
        block_in.extend_from_slice(&counter.to_be_bytes());
        let stream = hmac_sha256(&enc_key, &block_in);
        let take = (ciphertext.len() - offset).min(32);
        for i in 0..take {
            ciphertext[offset + i] ^= stream[i];
        }
        offset += take;
        counter = counter.saturating_add(1);
    }
    let tag = aead_tag(&mac_key, aad, nonce, &ciphertext);
    Ok((ciphertext, tag))
}

fn aead_tag(mac_key: &[u8; 32], aad: &[u8], nonce: &[u8; 12], ciphertext: &[u8]) -> [u8; 16] {
    let mut mac_in = Vec::with_capacity(4 + aad.len() + 12 + ciphertext.len());
    mac_in.extend_from_slice(&(aad.len() as u32).to_be_bytes());
    mac_in.extend_from_slice(aad);
    mac_in.extend_from_slice(nonce);
    mac_in.extend_from_slice(ciphertext);
    let full = hmac_sha256(mac_key, &mac_in);
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&full[..16]);
    tag
}

/// HMAC-SHA256 counter-mode AEAD open. Verifies the tag before decrypting.
pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>> {
    require_nonzero(key, "aead key")?;
    require_nonzero(nonce, "aead nonce")?;
    if ciphertext.len() > MAX_CIPHERTEXT {
        return Err(RecordVaultError::InvalidInput(
            "ciphertext exceeds MAX_CIPHERTEXT".into(),
        ));
    }
    let (enc_key, mac_key) = aead_keys(key);
    let expected = aead_tag(&mac_key, aad, nonce, ciphertext);
    if !ct_eq(&expected, tag) {
        return Err(RecordVaultError::Crypto(
            "AEAD authentication tag mismatch".into(),
        ));
    }
    let mut plaintext = ciphertext.to_vec();
    let mut offset = 0usize;
    let mut counter = 0u32;
    while offset < plaintext.len() {
        let mut block_in = Vec::with_capacity(16);
        block_in.extend_from_slice(nonce);
        block_in.extend_from_slice(&counter.to_be_bytes());
        let stream = hmac_sha256(&enc_key, &block_in);
        let take = (plaintext.len() - offset).min(32);
        for i in 0..take {
            plaintext[offset + i] ^= stream[i];
        }
        offset += take;
        counter = counter.saturating_add(1);
    }
    Ok(plaintext)
}

pub fn derive_nonce(entropy: &[u8; 32], purpose: &str) -> [u8; 12] {
    let mut buf = Vec::with_capacity(32 + purpose.len());
    buf.extend_from_slice(entropy);
    buf.extend_from_slice(purpose.as_bytes());
    let h = vault_tagged_hash(DOMAIN, &buf);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&h[..12]);
    if nonce.iter().all(|&b| b == 0) {
        nonce[0] = 1;
    }
    nonce
}

pub fn derive_ephemeral_sk(entropy: &[u8; 32], purpose: &str) -> Result<SecretKey> {
    let mut buf = Vec::new();
    buf.extend_from_slice(entropy);
    buf.extend_from_slice(purpose.as_bytes());
    let mut scalar = vault_tagged_hash(TAG_DEK_WRAP, &buf);
    if scalar.iter().all(|&b| b == 0) {
        scalar[31] = 1;
    }
    SecretKey::from_bytes(scalar, mastercoin_wire::Network::Mainnet)
        .map_err(RecordVaultError::Crypto)
}

pub fn wrap_dek(
    dek: &[u8; 32],
    recipient_pk: &[u8; 33],
    bundle_id: &[u8; 32],
    entropy: &[u8; 32],
) -> Result<WrappedDek> {
    validate_pubkey(recipient_pk, "recipient_pubkey")?;
    require_nonzero(dek, "dek")?;
    require_nonzero(entropy, "entropy")?;
    let eph = derive_ephemeral_sk(entropy, "dek-wrap-eph")?;
    let shared = eph
        .ecdh_shared_secret(recipient_pk)
        .map_err(RecordVaultError::Crypto)?;
    let mut kdf = Vec::new();
    kdf.extend_from_slice(&shared);
    kdf.extend_from_slice(recipient_pk);
    kdf.extend_from_slice(bundle_id);
    let wrap_key = vault_tagged_hash(TAG_DEK_WRAP, &kdf);
    let nonce = derive_nonce(entropy, "dek-wrap-nonce");
    let (wrapped, tag) = aead_seal(&wrap_key, &nonce, bundle_id, dek)?;
    Ok(WrappedDek {
        ephemeral_pubkey: eph.compressed_pubkey(),
        nonce,
        ciphertext: wrapped,
        tag,
    })
}

pub fn unwrap_dek(
    recipient_sk: &SecretKey,
    wrapped: &WrappedDek,
    bundle_id: &[u8; 32],
) -> Result<[u8; 32]> {
    validate_pubkey(&wrapped.ephemeral_pubkey, "wrap_ephemeral_pubkey")?;
    let shared = recipient_sk
        .ecdh_shared_secret(&wrapped.ephemeral_pubkey)
        .map_err(RecordVaultError::Crypto)?;
    let recipient_pk = recipient_sk.compressed_pubkey();
    let mut kdf = Vec::new();
    kdf.extend_from_slice(&shared);
    kdf.extend_from_slice(&recipient_pk);
    kdf.extend_from_slice(bundle_id);
    let wrap_key = vault_tagged_hash(TAG_DEK_WRAP, &kdf);
    let opened = aead_open(
        &wrap_key,
        &wrapped.nonce,
        bundle_id,
        &wrapped.ciphertext,
        &wrapped.tag,
    )?;
    if opened.len() != 32 {
        return Err(RecordVaultError::Crypto(
            "unwrapped DEK length mismatch".into(),
        ));
    }
    let mut dek = [0u8; 32];
    dek.copy_from_slice(&opened);
    require_nonzero(&dek, "dek")?;
    Ok(dek)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WrappedDek {
    pub ephemeral_pubkey: [u8; 33],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub tag: [u8; 16],
}

pub fn field_commitment(record_id: &str, field: &str, value: &str) -> [u8; 32] {
    let mut buf = Vec::new();
    push_lp_str(&mut buf, record_id);
    push_lp_str(&mut buf, field);
    push_lp_str(&mut buf, value);
    vault_tagged_hash(TAG_RECORD_COMMIT, &buf)
}

pub fn dcan_leaf_hex(event_bytes: &[u8]) -> String {
    hex_encode(&vault_tagged_hash(TAG_DCAN_LEAF, event_bytes))
}

pub fn sign_digest(sk: &SecretKey, tag: &str, payload: &[u8]) -> Vec<u8> {
    let digest = vault_tagged_hash(tag, payload);
    sk.sign_ecdsa_der(&digest)
}

pub fn verify_digest(pk: &[u8; 33], tag: &str, payload: &[u8], sig: &[u8]) -> Result<()> {
    validate_pubkey(pk, "signer_pubkey")?;
    let digest = vault_tagged_hash(tag, payload);
    match mastercoin_tx::verify_ecdsa_der(pk, &digest, sig) {
        Ok(true) => Ok(()),
        Ok(false) => Err(RecordVaultError::InvalidSignature(
            "ECDSA verification failed".into(),
        )),
        Err(e) => Err(RecordVaultError::InvalidSignature(e)),
    }
}
