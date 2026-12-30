//! `MCPM2` Unified Privacy Note Envelope:
//! Combines the best ideas from Monero Carrot (2-byte view tags + Janus-attack resistance)
//! and Aleo (per-transaction `TxViewKey` selective disclosure) in one compact 121-byte
//! envelope with **zero TEE trust** and `#![forbid(unsafe_code)]`.
//!
//! Wire layout (121 bytes, so 2 envelopes = 242 B <= 512 B `MAX_ENCRYPTED_MEMO_BYTES`):
//! - `magic`      (4 B): `"MCP2"`
//! - `version`    (1 B): `2`
//! - `view_tag`   (2 B): `SHA3-256("MSC_VIEW_TAG_V2" || shared_secret)[0..2]`
//!                       Skips 99.9985% (65,535/65,536) of non-matching notes in 1 hash!
//! - `eph_pk`     (32 B): ephemeral X25519 public key
//! - `ciphertext` (50 B): `net_tag(1) || asset(4) || amount(8) || salt(32) || padding(5)` XOR SHAKE256
//! - `mac`        (32 B): `SHA3-256("MSC_ENV_MAC_V2" || mac_key || commitment || eph_pk || view_tag || ciphertext)`
//!
//! Janus resistance: both `enc_key` and `mac_key` bind `recipient_vpk`, `eph_pk`, AND
//! the on-chain `note_commitment`, so a sender cannot tweak keys or replay an envelope
//! across two subaddresses to probe whether they belong to the same wallet.

use mastercoin_ledger_core::LedgerNetwork;
use mastercoin_shielded::keccak::{sha3_256, shake256};
use mastercoin_shielded::pq_kem::{x25519, x25519_base};
use mastercoin_shielded::secp256k1::fill_os_random;
use mastercoin_shielded::zeroize::{ct_eq_bytes, zeroize_bytes, SecretBytes};
use mastercoin_stark::{OutputNoteWitness, StarkDigest};

pub const ENVELOPE_V2_MAGIC: [u8; 4] = *b"MCP2";
pub const ENVELOPE_V2_VERSION: u8 = 2;
pub const ENVELOPE_V2_PLAINTEXT_LEN: usize = 50;
pub const ENVELOPE_V2_LEN: usize = 4 + 1 + 2 + 32 + ENVELOPE_V2_PLAINTEXT_LEN + 32; // 121 bytes

/// Decrypted note payload verified against an on-chain commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisclosedPayment {
    pub network: LedgerNetwork,
    pub asset: u32,
    pub amount: u64,
    pub salt: StarkDigest,
    pub commitment: [u8; 32],
}

/// Per-transaction selective disclosure key (`tvk`, inspired by Aleo).
///
/// Handing this key to a merchant, accountant, or auditor proves the exact
/// `(network, asset, amount, recipient_pk_hash, salt)` opening of ONE specific
/// on-chain note commitment without revealing the account view key or any other
/// transaction in the wallet.
#[derive(Clone)]
pub struct TxViewKey {
    shared_secret: SecretBytes<32>,
    pub recipient_vpk: [u8; 32],
    pub commitment: [u8; 32],
}

impl std::fmt::Debug for TxViewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxViewKey")
            .field("shared_secret", &"[redacted]")
            .field("recipient_vpk", &self.recipient_vpk)
            .field("commitment", &self.commitment)
            .finish()
    }
}

impl TxViewKey {
    /// Export the 96-byte binary proof `(shared_secret || recipient_vpk || commitment)`.
    pub fn to_bytes(&self) -> [u8; 96] {
        let mut out = [0u8; 96];
        out[0..32].copy_from_slice(self.shared_secret.as_bytes());
        out[32..64].copy_from_slice(&self.recipient_vpk);
        out[64..96].copy_from_slice(&self.commitment);
        out
    }

    pub fn from_bytes(raw: &[u8; 96]) -> Self {
        let mut ss = [0u8; 32];
        let mut vpk = [0u8; 32];
        let mut cm = [0u8; 32];
        ss.copy_from_slice(&raw[0..32]);
        vpk.copy_from_slice(&raw[32..64]);
        cm.copy_from_slice(&raw[64..96]);
        let secret = SecretBytes::new(ss);
        zeroize_bytes(&mut ss);
        Self {
            shared_secret: secret,
            recipient_vpk: vpk,
            commitment: cm,
        }
    }
}

fn derive_view_tag(shared_secret: &[u8; 32]) -> [u8; 2] {
    let mut pre = Vec::with_capacity(15 + 32);
    pre.extend_from_slice(b"MSC_VIEW_TAG_V2");
    pre.extend_from_slice(shared_secret);
    let h = sha3_256(&pre);
    [h[0], h[1]]
}

fn derive_janus_keys(
    shared_secret: &[u8; 32],
    recipient_vpk: &[u8; 32],
    eph_pk: &[u8; 32],
    commitment: &[u8; 32],
) -> (SecretBytes<32>, SecretBytes<32>) {
    let mut pre_enc = Vec::with_capacity(15 + 128);
    pre_enc.extend_from_slice(b"MSC_ENV_ENC_V2_");
    pre_enc.extend_from_slice(shared_secret);
    pre_enc.extend_from_slice(recipient_vpk);
    pre_enc.extend_from_slice(eph_pk);
    pre_enc.extend_from_slice(commitment);
    let mut enc_raw = sha3_256(&pre_enc);
    let enc_key = SecretBytes::new(enc_raw);
    zeroize_bytes(&mut enc_raw);
    zeroize_bytes(&mut pre_enc);

    let mut pre_mac = Vec::with_capacity(15 + 128);
    pre_mac.extend_from_slice(b"MSC_ENV_MAC_V2_");
    pre_mac.extend_from_slice(shared_secret);
    pre_mac.extend_from_slice(recipient_vpk);
    pre_mac.extend_from_slice(eph_pk);
    pre_mac.extend_from_slice(commitment);
    let mut mac_raw = sha3_256(&pre_mac);
    let mac_key = SecretBytes::new(mac_raw);
    zeroize_bytes(&mut mac_raw);
    zeroize_bytes(&mut pre_mac);

    (enc_key, mac_key)
}

fn compute_envelope_mac(
    mac_key: &[u8; 32],
    commitment: &[u8; 32],
    eph_pk: &[u8; 32],
    view_tag: &[u8; 2],
    ciphertext: &[u8; ENVELOPE_V2_PLAINTEXT_LEN],
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(15 + 32 + 32 + 32 + 2 + ENVELOPE_V2_PLAINTEXT_LEN);
    pre.extend_from_slice(b"MSC_ENV_TAG_V2_");
    pre.extend_from_slice(mac_key);
    pre.extend_from_slice(commitment);
    pre.extend_from_slice(eph_pk);
    pre.extend_from_slice(view_tag);
    pre.extend_from_slice(ciphertext);
    sha3_256(&pre)
}

/// Encrypt a `MCPM2` note envelope bound to `(recipient_vpk, commitment)` and return
/// both the 121-byte envelope and the per-transaction selective disclosure [`TxViewKey`].
pub fn encrypt_envelope_v2(
    network: LedgerNetwork,
    recipient_vpk: &[u8; 32],
    asset: u32,
    amount: u64,
    salt: &StarkDigest,
    commitment: &[u8; 32],
) -> Result<([u8; ENVELOPE_V2_LEN], TxViewKey), String> {
    if recipient_vpk.iter().all(|&b| b == 0) {
        return Err("recipient viewing pubkey is all-zero".into());
    }
    let mut eph_sk = [0u8; 32];
    fill_os_random(&mut eph_sk);
    let eph_pk = x25519_base(&eph_sk);
    let mut shared_raw = x25519(&eph_sk, recipient_vpk);
    zeroize_bytes(&mut eph_sk);
    if shared_raw.iter().all(|&b| b == 0) {
        return Err("low-order X25519 recipient viewing pubkey rejected".into());
    }

    let view_tag = derive_view_tag(&shared_raw);
    let (enc_key, mac_key) = derive_janus_keys(&shared_raw, recipient_vpk, &eph_pk, commitment);

    let mut plain = [0u8; ENVELOPE_V2_PLAINTEXT_LEN];
    plain[0] = network.tag_byte();
    plain[1..5].copy_from_slice(&asset.to_le_bytes());
    plain[5..13].copy_from_slice(&amount.to_le_bytes());
    plain[13..45].copy_from_slice(&salt.to_bytes());
    // plain[45..50] reserved zero padding

    let mut stream = shake256(enc_key.as_bytes(), ENVELOPE_V2_PLAINTEXT_LEN);
    let mut ct = [0u8; ENVELOPE_V2_PLAINTEXT_LEN];
    for i in 0..ENVELOPE_V2_PLAINTEXT_LEN {
        ct[i] = plain[i] ^ stream[i];
    }
    zeroize_bytes(&mut plain);
    zeroize_bytes(&mut stream);

    let mac = compute_envelope_mac(mac_key.as_bytes(), commitment, &eph_pk, &view_tag, &ct);

    let mut out = [0u8; ENVELOPE_V2_LEN];
    out[0..4].copy_from_slice(&ENVELOPE_V2_MAGIC);
    out[4] = ENVELOPE_V2_VERSION;
    out[5..7].copy_from_slice(&view_tag);
    out[7..39].copy_from_slice(&eph_pk);
    out[39..89].copy_from_slice(&ct);
    out[89..121].copy_from_slice(&mac);

    let tvk = TxViewKey {
        shared_secret: SecretBytes::new(shared_raw),
        recipient_vpk: *recipient_vpk,
        commitment: *commitment,
    };
    zeroize_bytes(&mut shared_raw);
    Ok((out, tvk))
}

/// Fast-path scan of a `MCPM2` envelope using the wallet's viewing secret key.
///
/// 1. Checks magic/version.
/// 2. Computes X25519 shared secret and checks the **2-byte view tag** — returning
///    `Ok(None)` immediately on 99.9985% of non-matching envelopes without deriving
///    Janus keys, computing MACs, or decrypting!
/// 3. On view-tag match, verifies the Janus-bound MAC against `(recipient_vpk, commitment)`
///    and decrypts the note opening.
///
/// **Unverified opening:** this does NOT check that the decrypted
/// `(amount, salt)` opens `commitment` (that needs the recipient pk_hash).
/// Wallet code must not credit funds from this result; use
/// [`scan_envelope_v2_verified`] instead.
pub fn scan_envelope_v2(
    view_sk: &[u8; 32],
    recipient_vpk: &[u8; 32],
    envelope: &[u8],
    commitment: &[u8; 32],
) -> Result<Option<DisclosedPayment>, String> {
    if envelope.len() != ENVELOPE_V2_LEN
        || envelope[0..4] != ENVELOPE_V2_MAGIC
        || envelope[4] != ENVELOPE_V2_VERSION
    {
        return Ok(None);
    }
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&envelope[7..39]);
    let mut shared_raw = x25519(view_sk, &eph_pk);
    if shared_raw.iter().all(|&b| b == 0) {
        return Ok(None);
    }
    let shared = SecretBytes::new(shared_raw);
    zeroize_bytes(&mut shared_raw);

    // 2-byte view tag fast reject (skips 65,535 / 65,536 unrelated envelopes).
    let expected_tag = derive_view_tag(shared.as_bytes());
    if envelope[5] != expected_tag[0] || envelope[6] != expected_tag[1] {
        return Ok(None);
    }

    decrypt_with_shared_secret(shared.as_bytes(), recipient_vpk, envelope, commitment)
}

/// Recommended wallet-side scanner: performs [`scan_envelope_v2`] AND cryptographically
/// verifies that the decrypted `(network, asset, amount, recipient_pk_hash, salt)` opens
/// the on-chain Poseidon2 `commitment`. Rejects envelopes with spoofed amounts or salts
/// even when the sender holds the valid view key and MAC key.
pub fn scan_envelope_v2_verified(
    view_sk: &[u8; 32],
    recipient_vpk: &[u8; 32],
    recipient_pk_hash: &StarkDigest,
    envelope: &[u8],
    commitment: &[u8; 32],
) -> Result<Option<DisclosedPayment>, String> {
    let Some(payment) = scan_envelope_v2(view_sk, recipient_vpk, envelope, commitment)? else {
        return Ok(None);
    };
    let recomputed = OutputNoteWitness {
        amount: payment.amount,
        pk_hash: *recipient_pk_hash,
        salt: payment.salt,
    }
    .commitment(payment.network, payment.asset)
    .to_bytes();
    if !ct_eq_bytes(&recomputed, commitment) {
        return Ok(None);
    }
    Ok(Some(payment))
}

/// Verify a per-transaction selective disclosure key ([`TxViewKey`]) against an on-chain
/// `MCPM2` envelope, `on_chain_commitment`, and `expected_recipient_pk_hash` — proving
/// exact payment details for THIS transaction alone without exposing the account view key.
pub fn verify_tx_view_key(
    envelope: &[u8],
    tvk: &TxViewKey,
    on_chain_commitment: &[u8; 32],
    expected_recipient_pk_hash: &StarkDigest,
) -> Result<DisclosedPayment, String> {
    if on_chain_commitment != &tvk.commitment {
        return Err("TxViewKey commitment does not match on-chain commitment".into());
    }
    let payment = decrypt_with_shared_secret(
        tvk.shared_secret.as_bytes(),
        &tvk.recipient_vpk,
        envelope,
        on_chain_commitment,
    )?
    .ok_or_else(|| "TxViewKey failed to authenticate envelope".to_string())?;

    // Cryptographically verify that the decrypted `(amount, recipient_pk_hash, salt)`
    // actually opens the on-chain Poseidon2 note commitment!
    let recomputed = OutputNoteWitness {
        amount: payment.amount,
        pk_hash: *expected_recipient_pk_hash,
        salt: payment.salt,
    }
    .commitment(payment.network, payment.asset)
    .to_bytes();

    if !ct_eq_bytes(&recomputed, on_chain_commitment) {
        return Err("disclosed payment does not open the on-chain note commitment".into());
    }
    Ok(payment)
}

fn decrypt_with_shared_secret(
    shared_secret: &[u8; 32],
    recipient_vpk: &[u8; 32],
    envelope: &[u8],
    commitment: &[u8; 32],
) -> Result<Option<DisclosedPayment>, String> {
    if envelope.len() != ENVELOPE_V2_LEN
        || envelope[0..4] != ENVELOPE_V2_MAGIC
        || envelope[4] != ENVELOPE_V2_VERSION
    {
        return Ok(None);
    }
    let view_tag = [envelope[5], envelope[6]];
    let mut eph_pk = [0u8; 32];
    eph_pk.copy_from_slice(&envelope[7..39]);
    let mut ct = [0u8; ENVELOPE_V2_PLAINTEXT_LEN];
    ct.copy_from_slice(&envelope[39..89]);
    let mut mac = [0u8; 32];
    mac.copy_from_slice(&envelope[89..121]);

    let (enc_key, mac_key) = derive_janus_keys(shared_secret, recipient_vpk, &eph_pk, commitment);
    let expected_mac = compute_envelope_mac(mac_key.as_bytes(), commitment, &eph_pk, &view_tag, &ct);
    if !ct_eq_bytes(&mac, &expected_mac) {
        return Ok(None);
    }

    let mut stream = shake256(enc_key.as_bytes(), ENVELOPE_V2_PLAINTEXT_LEN);
    let mut plain = [0u8; ENVELOPE_V2_PLAINTEXT_LEN];
    for i in 0..ENVELOPE_V2_PLAINTEXT_LEN {
        plain[i] = ct[i] ^ stream[i];
    }
    zeroize_bytes(&mut stream);

    let Some(network) = LedgerNetwork::from_tag_byte(plain[0]) else {
        zeroize_bytes(&mut plain);
        return Ok(None);
    };
    // Enforce zero reserved padding bytes (plain[45..50] == 0).
    if plain[45..50].iter().any(|&b| b != 0) {
        zeroize_bytes(&mut plain);
        return Ok(None);
    }
    let asset = u32::from_le_bytes(plain[1..5].try_into().unwrap());
    let amount = u64::from_le_bytes(plain[5..13].try_into().unwrap());
    let mut salt_bytes = [0u8; 32];
    salt_bytes.copy_from_slice(&plain[13..45]);
    zeroize_bytes(&mut plain);

    let Ok(salt) = StarkDigest::from_bytes(&salt_bytes) else {
        return Ok(None);
    };
    Ok(Some(DisclosedPayment {
        network,
        asset,
        amount,
        salt,
        commitment: *commitment,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcpm2_view_tag_janus_binding_and_per_tx_tvk_disclosure() {
        let mut bob_vsk = [0u8; 32];
        fill_os_random(&mut bob_vsk);
        let bob_vpk = x25519_base(&bob_vsk);

        let mut carol_vsk = [0u8; 32];
        fill_os_random(&mut carol_vsk);
        let carol_vpk = x25519_base(&carol_vsk);

        let bob_pk_hash = StarkDigest([11, 22, 33, 44, 55, 66, 77, 88]);
        let salt = StarkDigest([1, 2, 3, 4, 5, 6, 7, 8]);
        let cm = OutputNoteWitness {
            amount: 42_000_000,
            pk_hash: bob_pk_hash,
            salt,
        }
        .commitment(LedgerNetwork::Signet, 1)
        .to_bytes();

        let (env, tvk) =
            encrypt_envelope_v2(LedgerNetwork::Signet, &bob_vpk, 1, 42_000_000, &salt, &cm)
                .expect("encrypt v2");

        // Bob scans and recovers exact payment
        let found = scan_envelope_v2(&bob_vsk, &bob_vpk, &env, &cm)
            .unwrap()
            .expect("Bob must match view tag + MAC");
        assert_eq!(found.amount, 42_000_000);
        assert_eq!(found.asset, 1);

        // Carol is rejected at the 2-byte view tag fast path
        assert!(scan_envelope_v2(&carol_vsk, &carol_vpk, &env, &cm)
            .unwrap()
            .is_none());

        // Janus attack defense: replaying the same envelope under a different recipient_vpk
        // or different commitment fails MAC even if view_sk matches!
        assert!(scan_envelope_v2(&bob_vsk, &carol_vpk, &env, &cm)
            .unwrap()
            .is_none());
        let mut wrong_cm = cm;
        wrong_cm[0] ^= 0x01;
        assert!(scan_envelope_v2(&bob_vsk, &bob_vpk, &env, &wrong_cm)
            .unwrap()
            .is_none());

        // Per-transaction selective disclosure (`TxViewKey`) proves THIS payment to an auditor
        // without exposing `bob_vsk`!
        let tvk_roundtrip = TxViewKey::from_bytes(&tvk.to_bytes());
        let disclosed = verify_tx_view_key(&env, &tvk_roundtrip, &cm, &bob_pk_hash)
            .expect("auditor verifies single payment");
        assert_eq!(disclosed.amount, 42_000_000);
        assert!(format!("{tvk:?}").contains("[redacted]"));

        // Wrong recipient pk_hash fails commitment opening check
        let wrong_pk = StarkDigest([9, 9, 9, 9, 9, 9, 9, 9]);
        assert!(verify_tx_view_key(&env, &tvk_roundtrip, &cm, &wrong_pk).is_err());

        // Verified scanner accepts genuine note opening and rejects spoofed amount/salt envelopes
        let verified = scan_envelope_v2_verified(&bob_vsk, &bob_vpk, &bob_pk_hash, &env, &cm)
            .unwrap()
            .expect("genuine opening must pass verified scan");
        assert_eq!(verified.amount, 42_000_000);

        let (spoofed_env, _) = encrypt_envelope_v2(
            LedgerNetwork::Signet,
            &bob_vpk,
            1,
            999_999_999, // fake amount that does NOT open `cm`
            &salt,
            &cm,
        )
        .unwrap();
        assert!(
            scan_envelope_v2_verified(&bob_vsk, &bob_vpk, &bob_pk_hash, &spoofed_env, &cm)
                .unwrap()
                .is_none(),
            "scan_envelope_v2_verified must reject spoofed amount that fails commitment opening"
        );
    }
}
