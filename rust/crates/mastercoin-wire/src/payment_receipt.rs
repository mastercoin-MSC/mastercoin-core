//! ZIP 311-style Single-Payment Selective-Disclosure Receipt (`msc-receipt`)
//! and Domain-Separated Outgoing Viewing Key (`OVK`) module (`std`-only).
//!
//! Provides two composable privacy & auditability primitives built strictly on
//! `mastercoin-wire`'s pure-`std` `SHA-256`, `HMAC-SHA256`, `pq_hash` pure-hash
//! commitments & signatures, and BIP-350 Bech32m primitives (zero external
//! `crates.io` dependencies):
//!
//! 1. **Domain-Separated Outgoing Viewing Key (`OutgoingViewingKey`) & Nonce-Unique
//!    Outgoing Ciphertext (`seal_outgoing_record` / `open_outgoing_record`):**
//!    - Derives a 32-byte network- and account-scoped `OVK` from a wallet root seed
//!      using `HMAC-SHA256` with volatile zeroization on `Drop` and redacted `Debug`.
//!    - Viewing and authorizing are strictly separated: an `OVK` may decrypt outgoing
//!      payment history, **never** sign or authorize payment receipts.
//!    - Every seal draws a fresh 32-byte (256-bit) random nonce from the OS CSPRNG
//!      (`BCryptGenRandom` on Windows, `/dev/urandom` on Unix), stores the nonce in
//!      the envelope (`version || nonce || ciphertext || mac_tag`), and derives
//!      per-record `Enc` and `Mac` subkeys from `(ovk, domain_tag, network, nonce, txid, output_index)`,
//!      eliminating CTR keystream reuse across reseals and cross-network envelope replay.
//!
//! 2. **Single-Payment Selective-Disclosure Receipt (`PaymentReceiptV1` / `msc-receipt`):**
//!    - Allows a sender to prove **one single outgoing payment** (`network`, `txid`,
//!      `output_index`, `property_id`, `amount`, `recipient_tag`, optional
//!      `recipient_address`, `note_commitment`, `memo_hash`, optional `disclosed_memo`,
//!      and optional merchant `invoice_id`) to an auditor, merchant, or tax authority
//!      **without revealing any other transaction, balance, viewing key (`OVK`), or
//!      private signing key**.
//!    - Reuses [`crate::pq_hash::hash_commit_256`] (`"Mastercoin:NoteCommit:v3"`) as
//!      the sole note commitment (no separate receipt `NoteCommit` domain).
//!    - Signed behind [`ReceiptSigner`] / [`ReceiptVerifier`] traits using asymmetric
//!      pure-hash signatures (`ReceiptSigScheme::HashMerkleWotsSha256` in-tree via
//!      [`crate::pq_hash::HashMerkleKeypair`]; `ReceiptSigScheme::BonsaiSha256` wired to
//!      match PR #1059's `40`-byte `BonsaiPublicKey` + `7,812`-byte `BonsaiSignature`
//!      API and explicitly gated fail-closed in [`DefaultReceiptVerifier`] until PR #1059
//!      lands on `main`).
//!    - [`verify_payment_receipt`] mandatorily binds `expected_network`, `expected_txid`,
//!      `expected_output_index`, `expected_note_commitment`, and `expected_signer_pubkey`.
//!    - Portable BIP-350 Bech32m string encoding with strict per-network HRPs
//!      (`mscreceipt1...`, `tmscreceipt1...`, `smscreceipt1...`, `rmscreceipt1...`).
//!      Note: Bech32m's 30-bit polymod checksum provides ASCII transport framing
//!      (its 4-error BCH distance bound applies only below 1,023 chars); full 256-bit
//!      cryptographic authenticity and integrity across all receipt fields come from
//!      the sender's pure-hash digital signature and [`hash_commit_256`] opening check.

use std::fmt;

use crate::address::Network;
use crate::error::WireError;
use crate::hash::{hmac_sha256, Sha256};
use crate::pq_hash::{
    ct_eq_32, hash_commit_256, verify_hash_commit_256, verify_hash_merkle_signature, zeroize_bytes,
    HashMerkleKeypair, HashMerkleSignature, MAX_HASH_MERKLE_HEIGHT, MIN_HASH_MERKLE_HEIGHT,
    WOTS_SIG_BYTES,
};
use crate::unified_addr::{
    bech32_polymod, convert_bits_5_to_8, convert_bits_8_to_5, create_bech32m_checksum,
    decode_bech32_char, decode_unified_address_for, hrp_expand, UnifiedNetwork, BECH32M_CONST,
    BECH32_CHARSET,
};

/// Wire format version for `PaymentReceiptV1` (`0x01`).
pub const RECEIPT_VERSION_V1: u8 = 1;

/// Wire format version for encrypted `OutgoingEnvelope` (`0x01`).
pub const OUTGOING_ENVELOPE_VERSION_V1: u8 = 1;

/// Random per-seal nonce byte length stored in `OutgoingEnvelope` (`32` bytes = 256 bits).
pub const OUTGOING_NONCE_BYTES: usize = 32;

/// Mainnet Bech32m HRP for payment receipts (`mscreceipt1...`).
pub const RECEIPT_HRP_MAINNET: &str = "mscreceipt";
/// Testnet Bech32m HRP for payment receipts (`tmscreceipt1...`).
pub const RECEIPT_HRP_TESTNET: &str = "tmscreceipt";
/// Signet Bech32m HRP for payment receipts (`smscreceipt1...`).
pub const RECEIPT_HRP_SIGNET: &str = "smscreceipt";
/// Regtest Bech32m HRP for payment receipts (`rmscreceipt1...`).
pub const RECEIPT_HRP_REGTEST: &str = "rmscreceipt";

/// Strict maximum UTF-8 byte length for `recipient_address`, `memo`, and `invoice_id`.
pub const MAX_RECEIPT_FIELD_BYTES: usize = 256;

/// Public key byte length for [`ReceiptSigScheme::HashMerkleWotsSha256`] (`pq_root`, `32` bytes).
pub const HASH_MERKLE_PK_BYTES: usize = 32;

/// Public key byte length for [`ReceiptSigScheme::BonsaiSha256`] (`pk_seed[20] || root[20]`, `40` bytes, PR #1059).
pub const RECEIPT_BONSAI_PK_BYTES: usize = 40;

/// Signature byte length for [`ReceiptSigScheme::BonsaiSha256`] (`7,812` bytes, PR #1059 `ZIP 274` / `ZPQ-SHA2-160`).
pub const RECEIPT_BONSAI_SIG_BYTES: usize = 7_812;

/// Domain-separated Bonsai signature context (`<= 255` bytes) for PR #1059 `BonsaiKeypair::sign` / `verify_bonsai_signature`.
pub const RECEIPT_BONSAI_CTX: &[u8] = b"Mastercoin:ReceiptSig:Bonsai:v1";

/// Strict maximum binary size (bytes) of a serialized `PaymentReceiptV1`
/// (comfortably accommodates full-field `BonsaiSha256` receipts at `8,811` B while bounding allocations).
pub const MAX_RECEIPT_BINARY_BYTES: usize = 10_240;

/// Strict maximum Bech32m string length (bytes) accepted for `PaymentReceiptV1::from_bech32m`.
pub const MAX_RECEIPT_BECH32M_LEN: usize = 20_480;

/// Strict maximum wire size (bytes) of an encrypted outgoing payment envelope.
pub const MAX_OUTGOING_ENVELOPE_BYTES: usize = 2_048;

/// Maximum legal Omni/Mastercoin indivisible token amount (`i64::MAX`).
pub const MAX_RECEIPT_AMOUNT: u64 = i64::MAX as u64;

/// Minimum seed length (bytes) enforced by `OutgoingViewingKey::try_derive_from_root`.
pub const MIN_ROOT_SEED_BYTES: usize = 16;

/// Minimum serialized `HashMerkleSignature` length (`height = 1`: `1 + 4 + 32 + 2,144 + 32 = 2,213` B).
const MIN_HASH_MERKLE_SIG_BYTES: usize =
    1 + 4 + 32 + WOTS_SIG_BYTES + (MIN_HASH_MERKLE_HEIGHT as usize) * 32;

/// Maximum serialized `HashMerkleSignature` length (`height = 10`: `1 + 4 + 32 + 2,144 + 320 = 2,501` B).
const MAX_HASH_MERKLE_SIG_BYTES: usize =
    1 + 4 + 32 + WOTS_SIG_BYTES + (MAX_HASH_MERKLE_HEIGHT as usize) * 32;

/// Fixed unsigned prefix length with empty optional fields before `signer_pubkey` and `signature` bytes:
/// `version(1) + network(1) + txid(32) + output_index(4) + property_id(4) + amount(8)
///  + recipient_tag(32) + note_rseed(32) + note_commitment(32) + memo_hash(32)
///  + recipient_address_len(2) + disclosed_memo_tag(1) + invoice_id_tag(1)
///  + sig_scheme(1) + signer_pubkey_len(2) = 185 bytes`.
const MIN_RECEIPT_UNSIGNED_HEADER_BYTES: usize = 185;

/// Minimum binary length of a valid `PaymentReceiptV1`:
/// `185 + HASH_MERKLE_PK_BYTES(32) + sig_len(2) + MIN_HASH_MERKLE_SIG_BYTES(2,213) = 2,432 bytes`.
const MIN_RECEIPT_BINARY_BYTES: usize =
    MIN_RECEIPT_UNSIGNED_HEADER_BYTES + HASH_MERKLE_PK_BYTES + 2 + MIN_HASH_MERKLE_SIG_BYTES;

/// Minimum plaintext length of a serialized `OutgoingPaymentRecord`:
/// `network(1) + property_id(4) + amount(8) + recipient_tag(32) + note_rseed(32)
///  + note_commitment(32) + recipient_len(2) + min_recipient(1) + memo_len(2) + invoice_tag(1) = 115`.
const MIN_OUTGOING_PLAINTEXT_BYTES: usize = 115;

/// Minimum encrypted envelope length:
/// `version(1) + nonce(32) + min_plaintext(115) + mac(32) = 180`.
const MIN_OUTGOING_ENVELOPE_BYTES: usize =
    1 + OUTGOING_NONCE_BYTES + MIN_OUTGOING_PLAINTEXT_BYTES + 32;

const DOMAIN_OVK_DERIVE: &[u8] = b"Mastercoin:OVK:v1";
const DOMAIN_OVK_ENC: &[u8] = b"Mastercoin:OVK:Enc:v2";
const DOMAIN_OVK_MAC: &[u8] = b"Mastercoin:OVK:Mac:v2";
const DOMAIN_OVK_STREAM: &[u8] = b"Mastercoin:OVK:Stream:v2";
const DOMAIN_OVK_TAG: &[u8] = b"Mastercoin:OVK:Tag:v2";
const DOMAIN_MEMO_HASH: &[u8] = b"Mastercoin:MemoHash:v1";
const DOMAIN_RECIPIENT_TAG: &[u8] = b"Mastercoin:RecipientTag:v1";
const DOMAIN_RECEIPT_SIGN: &[u8] = b"Mastercoin:ReceiptSign:v2";

const ZERO_32: [u8; 32] = [0u8; 32];

/// Internal RAII 32-byte secret key wrapper scrubbed on `Drop`.
struct ZeroizingKey32([u8; 32]);

impl Drop for ZeroizingKey32 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Internal RAII byte vector scrubbed on `Drop` so decrypted plaintext never lingers.
struct ZeroizingVec(Vec<u8>);

impl Drop for ZeroizingVec {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

/// Constant-time equality comparison for equal-length byte slices.
#[inline(never)]
fn ct_eq_slice(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

fn validate_non_zero_slice(field: &str, bytes: &[u8]) -> Result<(), WireError> {
    let non_zero = bytes.iter().fold(0u8, |acc, &b| acc | b);
    if std::hint::black_box(non_zero) == 0 {
        return Err(WireError::InvalidPayload(format!(
            "{field} must not be all-zero"
        )));
    }
    Ok(())
}

/// Fill `buf` from the platform OS CSPRNG (`BCryptGenRandom` on Windows,
/// `/dev/urandom` on Unix) without external crate dependencies.
fn fill_os_random(buf: &mut [u8]) -> Result<(), WireError> {
    if buf.is_empty() {
        return Ok(());
    }

    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        for chunk in buf.chunks_mut(u32::MAX as usize) {
            // SAFETY: `chunk` is a valid mutable byte slice whose length fits in `u32`,
            // and `h_algorithm` is NULL as required with `BCRYPT_USE_SYSTEM_PREFERRED_RNG`.
            let status = unsafe {
                BCryptGenRandom(
                    core::ptr::null_mut(),
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG,
                )
            };
            if status < 0 {
                return Err(WireError::InvalidPayload(format!(
                    "OS CSPRNG BCryptGenRandom failed with NTSTATUS 0x{:08x}",
                    status as u32
                )));
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        use std::fs::File;
        use std::io::Read;
        let mut f = File::open("/dev/urandom").map_err(|e| {
            WireError::InvalidPayload(format!("failed to open /dev/urandom: {e}"))
        })?;
        f.read_exact(buf).map_err(|e| {
            WireError::InvalidPayload(format!("failed to read /dev/urandom: {e}"))
        })
    }
}

/// Sample a fresh non-zero 32-byte envelope nonce from the OS CSPRNG.
fn generate_outgoing_nonce() -> Result<[u8; OUTGOING_NONCE_BYTES], WireError> {
    for _ in 0..8 {
        let mut nonce = [0u8; OUTGOING_NONCE_BYTES];
        fill_os_random(&mut nonce)?;
        if !ct_eq_32(&nonce, &ZERO_32) {
            return Ok(nonce);
        }
    }
    Err(WireError::InvalidPayload(
        "OS CSPRNG returned all-zero outgoing envelope nonce".to_string(),
    ))
}

/// Map a 3-variant L1 [`Network`] onto its corresponding [`UnifiedNetwork`].
pub const fn wire_network_to_unified(network: Network) -> UnifiedNetwork {
    match network {
        Network::Mainnet => UnifiedNetwork::Mainnet,
        Network::Testnet => UnifiedNetwork::Testnet,
        Network::Regtest => UnifiedNetwork::Regtest,
    }
}

/// Canonical Bech32m human-readable part (HRP) for a receipt on `network`.
pub const fn receipt_hrp(network: UnifiedNetwork) -> &'static str {
    match network {
        UnifiedNetwork::Mainnet => RECEIPT_HRP_MAINNET,
        UnifiedNetwork::Testnet => RECEIPT_HRP_TESTNET,
        UnifiedNetwork::Signet => RECEIPT_HRP_SIGNET,
        UnifiedNetwork::Regtest => RECEIPT_HRP_REGTEST,
    }
}

/// Strict bijection from lowercase Bech32m receipt HRP to [`UnifiedNetwork`].
pub fn receipt_network_from_hrp(hrp: &str) -> Option<UnifiedNetwork> {
    match hrp {
        RECEIPT_HRP_MAINNET => Some(UnifiedNetwork::Mainnet),
        RECEIPT_HRP_TESTNET => Some(UnifiedNetwork::Testnet),
        RECEIPT_HRP_SIGNET => Some(UnifiedNetwork::Signet),
        RECEIPT_HRP_REGTEST => Some(UnifiedNetwork::Regtest),
        _ => None,
    }
}

const fn network_to_byte(network: UnifiedNetwork) -> u8 {
    match network {
        UnifiedNetwork::Mainnet => 0x00,
        UnifiedNetwork::Testnet => 0x01,
        UnifiedNetwork::Signet => 0x02,
        UnifiedNetwork::Regtest => 0x03,
    }
}

fn network_from_byte(b: u8) -> Result<UnifiedNetwork, WireError> {
    match b {
        0x00 => Ok(UnifiedNetwork::Mainnet),
        0x01 => Ok(UnifiedNetwork::Testnet),
        0x02 => Ok(UnifiedNetwork::Signet),
        0x03 => Ok(UnifiedNetwork::Regtest),
        other => Err(WireError::UnsupportedNetwork(format!(
            "unknown receipt network byte 0x{other:02x}"
        ))),
    }
}

/// Validate a printable ASCII field (no whitespace, no ASCII control characters, no non-ASCII).
fn validate_ascii_token(field: &str, value: &str, allow_empty: bool) -> Result<(), WireError> {
    if !allow_empty && value.is_empty() {
        return Err(WireError::InvalidPayload(format!(
            "{field} must not be empty"
        )));
    }
    if value.len() > MAX_RECEIPT_FIELD_BYTES {
        return Err(WireError::PayloadTooLarge {
            size: value.len(),
            max: MAX_RECEIPT_FIELD_BYTES,
        });
    }
    if !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(WireError::InvalidPayload(format!(
            "{field} must contain only printable non-whitespace ASCII"
        )));
    }
    Ok(())
}

/// Validate a UTF-8 memo field (`<= MAX_RECEIPT_FIELD_BYTES`, no ASCII/Unicode
/// control characters or BiDi override characters).
fn validate_memo_text(value: &str) -> Result<(), WireError> {
    if value.len() > MAX_RECEIPT_FIELD_BYTES {
        return Err(WireError::PayloadTooLarge {
            size: value.len(),
            max: MAX_RECEIPT_FIELD_BYTES,
        });
    }
    if value.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    }) {
        return Err(WireError::InvalidPayload(
            "memo must not contain control or BiDi override characters".to_string(),
        ));
    }
    Ok(())
}

fn validate_amount_and_property(property_id: u32, amount: u64) -> Result<(), WireError> {
    if property_id == 0 {
        return Err(WireError::InvalidPayload(
            "property_id must be >= 1".to_string(),
        ));
    }
    if amount == 0 || amount > MAX_RECEIPT_AMOUNT {
        return Err(WireError::InvalidPayload(format!(
            "amount {amount} out of valid range 1..={MAX_RECEIPT_AMOUNT}"
        )));
    }
    Ok(())
}

fn validate_non_zero_32(field: &str, bytes: &[u8; 32]) -> Result<(), WireError> {
    if ct_eq_32(bytes, &ZERO_32) {
        return Err(WireError::InvalidPayload(format!(
            "{field} must not be all-zero"
        )));
    }
    Ok(())
}

/// Validate that a non-empty `recipient_address` is consistent with `recipient_tag`:
/// either `recipient_tag == recipient_tag_from_address(recipient_address)` or
/// `recipient_address` decodes as a valid [`crate::unified_addr::UnifiedAddress`] on `network` whose
/// `pk_hash()` equals `recipient_tag`.
fn validate_recipient_binding(
    network: UnifiedNetwork,
    recipient_address: &str,
    recipient_tag: &[u8; 32],
) -> Result<(), WireError> {
    if recipient_address.is_empty() {
        return Ok(());
    }
    let derived_tag = recipient_tag_from_address(recipient_address);
    let matches_derived = ct_eq_32(recipient_tag, &derived_tag);
    let matches_unified = decode_unified_address_for(network, recipient_address)
        .map(|ua| ct_eq_32(recipient_tag, ua.pk_hash()))
        .unwrap_or(false);
    if !matches_derived && !matches_unified {
        return Err(WireError::InvalidPayload(
            "recipient_address does not match recipient_tag".to_string(),
        ));
    }
    Ok(())
}

/// Domain-separated 32-byte Outgoing Viewing Key (`OVK`).
///
/// Strictly for **viewing** (`seal_outgoing_record` / `open_outgoing_record`), never
/// for signing or authorizing receipts. Non-`Copy`, volatile-zeroized on [`Drop`],
/// constant-time equality, and redacted in [`fmt::Debug`].
#[derive(Clone)]
pub struct OutgoingViewingKey {
    key: [u8; 32],
    bound_network: Option<UnifiedNetwork>,
}

impl Drop for OutgoingViewingKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key);
    }
}

impl fmt::Debug for OutgoingViewingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OutgoingViewingKey([redacted])")
    }
}

impl PartialEq for OutgoingViewingKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_32(&self.key, &other.key) && self.bound_network == other.bound_network
    }
}

impl Eq for OutgoingViewingKey {}

impl OutgoingViewingKey {
    /// Deterministically derive a network- and account-scoped 32-byte `OVK`
    /// from `root_seed` for a wire [`Network`]:
    ///
    /// `HMAC-SHA256(key = root_seed, data = "Mastercoin:OVK:v1" || len_u8(net_tag) || net_tag || account_index_be)`
    ///
    /// Production callers accepting untrusted or user-supplied seeds should prefer
    /// [`Self::try_derive_from_root`], which rejects short or all-zero seeds.
    pub fn derive_from_root(root_seed: &[u8], network: Network, account_index: u32) -> Self {
        Self::derive_from_root_unified(root_seed, wire_network_to_unified(network), account_index)
    }

    /// Deterministically derive a network- and account-scoped 32-byte `OVK`
    /// from `root_seed` for any of the four [`UnifiedNetwork`] chains
    /// (`Mainnet`, `Testnet`, `Signet`, `Regtest`).
    pub fn derive_from_root_unified(
        root_seed: &[u8],
        network: UnifiedNetwork,
        account_index: u32,
    ) -> Self {
        let tag = network.as_str().as_bytes();
        let mut msg = Vec::with_capacity(DOMAIN_OVK_DERIVE.len() + 1 + tag.len() + 4);
        msg.extend_from_slice(DOMAIN_OVK_DERIVE);
        msg.push(tag.len() as u8);
        msg.extend_from_slice(tag);
        msg.extend_from_slice(&account_index.to_be_bytes());
        Self {
            key: hmac_sha256(root_seed, &msg),
            bound_network: Some(network),
        }
    }

    /// Fail-closed root derivation that rejects seeds shorter than
    /// [`MIN_ROOT_SEED_BYTES`] (16 bytes) or all-zero seeds.
    pub fn try_derive_from_root(
        root_seed: &[u8],
        network: Network,
        account_index: u32,
    ) -> Result<Self, WireError> {
        Self::try_derive_from_root_unified(
            root_seed,
            wire_network_to_unified(network),
            account_index,
        )
    }

    /// Fail-closed root derivation for all four [`UnifiedNetwork`] chains.
    pub fn try_derive_from_root_unified(
        root_seed: &[u8],
        network: UnifiedNetwork,
        account_index: u32,
    ) -> Result<Self, WireError> {
        if root_seed.len() < MIN_ROOT_SEED_BYTES {
            return Err(WireError::InvalidPayload(format!(
                "root seed must be at least {MIN_ROOT_SEED_BYTES} bytes, got {}",
                root_seed.len()
            )));
        }
        let non_zero = root_seed.iter().fold(0u8, |acc, &b| acc | b);
        if std::hint::black_box(non_zero) == 0 {
            return Err(WireError::InvalidPayload(
                "root seed must not be all-zero".to_string(),
            ));
        }
        Ok(Self::derive_from_root_unified(
            root_seed,
            network,
            account_index,
        ))
    }

    /// Construct an `OutgoingViewingKey` from raw 32-byte key material without an
    /// attached network provenance tag, rejecting the all-zero key.
    ///
    /// Even for raw imported keys, [`seal_outgoing_record`] and [`open_outgoing_record`]
    /// domain-separate all subkeys and MAC tags by [`UnifiedNetwork`].
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, WireError> {
        validate_non_zero_32("ovk", &bytes)?;
        Ok(Self {
            key: bytes,
            bound_network: None,
        })
    }

    /// Construct a network-pinned `OutgoingViewingKey` from raw 32-byte key material,
    /// rejecting the all-zero key and refusing cross-network seal/open calls.
    pub fn from_bytes_for_network(
        network: UnifiedNetwork,
        bytes: [u8; 32],
    ) -> Result<Self, WireError> {
        validate_non_zero_32("ovk", &bytes)?;
        Ok(Self {
            key: bytes,
            bound_network: Some(network),
        })
    }

    /// Optional network provenance bound to this `OVK`.
    pub const fn bound_network(&self) -> Option<UnifiedNetwork> {
        self.bound_network
    }

    fn ensure_network(&self, expected: UnifiedNetwork) -> Result<(), WireError> {
        if let Some(bound) = self.bound_network {
            if bound != expected {
                return Err(WireError::UnsupportedNetwork(format!(
                    "OVK bound to network {bound} cannot be used for {expected}"
                )));
            }
        }
        Ok(())
    }

    /// Access the raw 32-byte secret key material.
    /// Callers must avoid logging or copying this slice unnecessarily.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.key
    }
}

/// Compute the domain-separated 32-byte memo digest committed inside receipts:
/// `SHA-256("Mastercoin:MemoHash:v1" || memo)`.
pub fn hash_memo(memo: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_MEMO_HASH);
    h.update(memo);
    h.finalize()
}

/// Derive a canonical 32-byte recipient tag from a string recipient address:
/// `SHA-256("Mastercoin:RecipientTag:v1" || address)`.
///
/// Unified `msc1...` callers may alternatively supply `*unified.pk_hash()` directly.
pub fn recipient_tag_from_address(address: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_RECIPIENT_TAG);
    h.update(address.as_bytes());
    h.finalize()
}

/// Compute the canonical shielded note commitment by reusing
/// [`crate::pq_hash::hash_commit_256`] (`"Mastercoin:NoteCommit:v3"` over
/// `(property_id, amount, note_rseed)`).
///
/// No separate receipt-specific `NoteCommit` domain exists, so third-party auditors
/// verify receipts directly against the crate's existing hash-only note commitment.
pub fn payment_commitment(property_id: u32, amount: u64, note_rseed: &[u8; 32]) -> [u8; 32] {
    hash_commit_256(property_id, amount, note_rseed)
}

fn derive_outgoing_subkey(
    ovk: &OutgoingViewingKey,
    domain: &[u8],
    network: UnifiedNetwork,
    nonce: &[u8; OUTGOING_NONCE_BYTES],
    txid: &[u8; 32],
    output_index: u32,
) -> ZeroizingKey32 {
    let net_tag = network.as_str().as_bytes();
    let mut msg =
        Vec::with_capacity(domain.len() + 1 + net_tag.len() + OUTGOING_NONCE_BYTES + 32 + 4);
    msg.extend_from_slice(domain);
    msg.push(net_tag.len() as u8);
    msg.extend_from_slice(net_tag);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(txid);
    msg.extend_from_slice(&output_index.to_be_bytes());
    ZeroizingKey32(hmac_sha256(ovk.expose_secret(), &msg))
}

fn sha256_ctr_xor_in_place(
    enc_key: &ZeroizingKey32,
    nonce: &[u8; OUTGOING_NONCE_BYTES],
    buf: &mut [u8],
) {
    let mut block_index: u32 = 0;
    for chunk in buf.chunks_mut(32) {
        let mut h = Sha256::new();
        h.update(DOMAIN_OVK_STREAM);
        h.update(&enc_key.0);
        h.update(nonce);
        h.update(&block_index.to_be_bytes());
        let mut ks = h.finalize();
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }
        zeroize_bytes(&mut ks);
        block_index = block_index
            .checked_add(1)
            .expect("outgoing envelope size cap prevents u32 counter overflow");
    }
}

fn compute_outgoing_mac(
    mac_key: &ZeroizingKey32,
    version: u8,
    network: UnifiedNetwork,
    nonce: &[u8; OUTGOING_NONCE_BYTES],
    txid: &[u8; 32],
    output_index: u32,
    ciphertext: &[u8],
) -> [u8; 32] {
    let net_tag = network.as_str().as_bytes();
    let mut msg = Vec::with_capacity(
        DOMAIN_OVK_TAG.len()
            + 1
            + 1
            + 1
            + net_tag.len()
            + OUTGOING_NONCE_BYTES
            + 32
            + 4
            + 4
            + ciphertext.len(),
    );
    msg.extend_from_slice(DOMAIN_OVK_TAG);
    msg.push(version);
    msg.push(network_to_byte(network));
    msg.push(net_tag.len() as u8);
    msg.extend_from_slice(net_tag);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(txid);
    msg.extend_from_slice(&output_index.to_be_bytes());
    msg.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    msg.extend_from_slice(ciphertext);
    hmac_sha256(&mac_key.0, &msg)
}

/// Pure-hash asymmetric signature scheme authenticating a [`PaymentReceiptV1`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ReceiptSigScheme {
    /// In-tree `HashMerkleKeypair` (`WOTS+-SHA256` Merkle tree in [`crate::pq_hash`]):
    /// 32-byte public Merkle root (`pq_root`) and `2,181 + 32*h`-byte signature (`h in 1..=10`).
    HashMerkleWotsSha256 = 0x01,
    /// Stateless `ZIP 274` / `ZPQ-SHA2-160` Bonsai-SHA256 signature from PR #1059:
    /// 40-byte `BonsaiPublicKey` (`pk_seed[20] || root[20]`) and 7,812-byte `BonsaiSignature`
    /// under context [`RECEIPT_BONSAI_CTX`]. Explicitly gated fail-closed in
    /// [`DefaultReceiptVerifier`] until PR #1059 merges to `main`.
    BonsaiSha256 = 0x02,
}

impl ReceiptSigScheme {
    /// Wire byte tag for this signature scheme.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decode a wire byte tag into a [`ReceiptSigScheme`], failing closed on unknown values.
    pub fn from_u8(b: u8) -> Result<Self, WireError> {
        match b {
            0x01 => Ok(Self::HashMerkleWotsSha256),
            0x02 => Ok(Self::BonsaiSha256),
            other => Err(WireError::InvalidPayload(format!(
                "unsupported receipt signature scheme 0x{other:02x}"
            ))),
        }
    }

    /// Exact expected public key length (bytes) for this scheme.
    pub const fn expected_pubkey_len(self) -> usize {
        match self {
            Self::HashMerkleWotsSha256 => HASH_MERKLE_PK_BYTES,
            Self::BonsaiSha256 => RECEIPT_BONSAI_PK_BYTES,
        }
    }

    fn validate_key_and_sig_bounds(
        self,
        signer_pubkey: &[u8],
        signature: &[u8],
    ) -> Result<(), WireError> {
        let expected_pk = self.expected_pubkey_len();
        if signer_pubkey.len() != expected_pk {
            return Err(WireError::InvalidPayload(format!(
                "invalid signer_pubkey length for {:?}: expected {expected_pk}, got {}",
                self,
                signer_pubkey.len()
            )));
        }
        validate_non_zero_slice("signer_pubkey", signer_pubkey)?;

        match self {
            Self::HashMerkleWotsSha256 => {
                if !(MIN_HASH_MERKLE_SIG_BYTES..=MAX_HASH_MERKLE_SIG_BYTES)
                    .contains(&signature.len())
                {
                    return Err(WireError::InvalidPayload(format!(
                        "invalid HashMerkle receipt signature length {}",
                        signature.len()
                    )));
                }
                let _ = HashMerkleSignature::from_bytes(signature)?;
            }
            Self::BonsaiSha256 => {
                if signature.len() != RECEIPT_BONSAI_SIG_BYTES {
                    return Err(WireError::InvalidPayload(format!(
                        "invalid Bonsai receipt signature length: expected {RECEIPT_BONSAI_SIG_BYTES}, got {}",
                        signature.len()
                    )));
                }
                validate_non_zero_slice("signature", signature)?;
            }
        }
        Ok(())
    }
}

/// Authorizing pure-hash receipt signer trait (strictly separated from [`OutgoingViewingKey`]).
///
/// Implemented in-tree for [`HashMerkleKeypair`] (`ReceiptSigScheme::HashMerkleWotsSha256`),
/// and shaped directly for PR #1059's `BonsaiKeypair` (`ReceiptSigScheme::BonsaiSha256`,
/// `public_key().to_bytes()` = `40` B, `sign(RECEIPT_BONSAI_CTX, signing_digest, &opt_rand)` = `7,812` B)
/// once PR #1059 merges to `main`.
pub trait ReceiptSigner {
    /// Wire signature scheme identifier written into [`PaymentReceiptV1::sig_scheme`].
    fn scheme(&self) -> ReceiptSigScheme;

    /// Canonical serialized public verification key bytes (`32` B for `HashMerkleWotsSha256`,
    /// `40` B for `BonsaiSha256`).
    fn public_key_bytes(&self) -> Vec<u8>;

    /// Sign the canonical 32-byte receipt digest `signing_digest`.
    fn sign_receipt_digest(&mut self, signing_digest: &[u8; 32]) -> Result<Vec<u8>, WireError>;
}

impl ReceiptSigner for HashMerkleKeypair {
    fn scheme(&self) -> ReceiptSigScheme {
        ReceiptSigScheme::HashMerkleWotsSha256
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        self.root().to_vec()
    }

    fn sign_receipt_digest(&mut self, signing_digest: &[u8; 32]) -> Result<Vec<u8>, WireError> {
        Ok(self.sign_next(signing_digest)?.to_bytes())
    }
}

/// Pure-hash receipt signature verifier trait.
///
/// [`DefaultReceiptVerifier`] verifies `HashMerkleWotsSha256` directly via
/// [`verify_hash_merkle_signature`] and explicitly gates `BonsaiSha256` fail-closed
/// until PR #1059 (`bonsai_sig`) merges to `main`. Callers integrating `bonsai_sig`
/// (or testing `BonsaiSha256` wire handling) may supply an explicit `ReceiptVerifier`
/// via [`verify_payment_receipt_with_verifier`] and [`PaymentReceiptV1::from_bytes_with_verifier`].
pub trait ReceiptVerifier {
    /// Verify `signature` over `signing_digest` under `(scheme, signer_pubkey)`.
    fn verify_receipt_digest(
        &self,
        scheme: ReceiptSigScheme,
        signer_pubkey: &[u8],
        signing_digest: &[u8; 32],
        signature: &[u8],
    ) -> Result<(), WireError>;
}

/// Default in-tree pure-hash [`ReceiptVerifier`].
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultReceiptVerifier;

impl ReceiptVerifier for DefaultReceiptVerifier {
    fn verify_receipt_digest(
        &self,
        scheme: ReceiptSigScheme,
        signer_pubkey: &[u8],
        signing_digest: &[u8; 32],
        signature: &[u8],
    ) -> Result<(), WireError> {
        scheme.validate_key_and_sig_bounds(signer_pubkey, signature)?;
        match scheme {
            ReceiptSigScheme::HashMerkleWotsSha256 => {
                let mut expected_root = [0u8; HASH_MERKLE_PK_BYTES];
                expected_root.copy_from_slice(signer_pubkey);
                let sig = HashMerkleSignature::from_bytes(signature)?;
                if !verify_hash_merkle_signature(&expected_root, signing_digest, &sig) {
                    return Err(WireError::InvalidChecksum);
                }
                Ok(())
            }
            ReceiptSigScheme::BonsaiSha256 => Err(WireError::InvalidPayload(
                "BonsaiSha256 receipt verification is gated pending PR #1059 (bonsai_sig) on main; supply an explicit Bonsai ReceiptVerifier or use HashMerkleWotsSha256".to_string(),
            )),
        }
    }
}

/// Sender-side outgoing payment metadata stored inside an `OVK`-encrypted envelope.
///
/// Volatile-zeroizes `note_rseed` on [`Drop`] and redacts `note_rseed` in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct OutgoingPaymentRecord {
    /// Target network for this outgoing payment.
    pub network: UnifiedNetwork,
    /// Omni/Mastercoin property ID (`>= 1`).
    pub property_id: u32,
    /// Payment amount in indivisible units (`1..=i64::MAX`).
    pub amount: u64,
    /// Recipient address string (non-empty printable ASCII, `<= 256` bytes).
    pub recipient_address: String,
    /// 32-byte non-zero recipient commitment / `pk_hash`.
    pub recipient_tag: [u8; 32],
    /// 32-byte non-zero note opening randomness (`rseed` / blinding). Redacted in `Debug`.
    pub note_rseed: [u8; 32],
    /// 32-byte note commitment equal to [`hash_commit_256`]`(property_id, amount, &note_rseed)`.
    pub note_commitment: [u8; 32],
    /// Human-readable UTF-8 memo (`<= 256` bytes, no control or BiDi override characters).
    pub memo: String,
    /// Optional merchant invoice identifier (non-empty printable ASCII, `<= 256` bytes).
    pub invoice_id: Option<String>,
}

impl Drop for OutgoingPaymentRecord {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.note_rseed);
    }
}

impl fmt::Debug for OutgoingPaymentRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutgoingPaymentRecord")
            .field("network", &self.network)
            .field("property_id", &self.property_id)
            .field("amount", &self.amount)
            .field("recipient_address", &self.recipient_address)
            .field("recipient_tag", &crate::hex::encode(&self.recipient_tag))
            .field("note_rseed", &"[redacted]")
            .field("note_commitment", &crate::hex::encode(&self.note_commitment))
            .field("memo", &self.memo)
            .field("invoice_id", &self.invoice_id)
            .finish()
    }
}

impl OutgoingPaymentRecord {
    /// Construct and validate a new `OutgoingPaymentRecord`, computing `note_commitment`
    /// canonically via [`hash_commit_256`]`(property_id, amount, &note_rseed)`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network: UnifiedNetwork,
        property_id: u32,
        amount: u64,
        recipient_address: String,
        recipient_tag: [u8; 32],
        note_rseed: [u8; 32],
        memo: String,
        invoice_id: Option<String>,
    ) -> Result<Self, WireError> {
        let note_commitment = hash_commit_256(property_id, amount, &note_rseed);
        let record = Self {
            network,
            property_id,
            amount,
            recipient_address,
            recipient_tag,
            note_rseed,
            note_commitment,
            memo,
            invoice_id,
        };
        record.validate()?;
        Ok(record)
    }

    /// Validate all static field bounds, `recipient_address` <-> `recipient_tag` consistency,
    /// and [`hash_commit_256`] `note_commitment` consistency.
    pub fn validate(&self) -> Result<(), WireError> {
        validate_amount_and_property(self.property_id, self.amount)?;
        validate_ascii_token("recipient_address", &self.recipient_address, false)?;
        validate_non_zero_32("recipient_tag", &self.recipient_tag)?;
        validate_recipient_binding(self.network, &self.recipient_address, &self.recipient_tag)?;
        validate_non_zero_32("note_rseed", &self.note_rseed)?;
        validate_non_zero_32("note_commitment", &self.note_commitment)?;
        validate_memo_text(&self.memo)?;
        if let Some(ref inv) = self.invoice_id {
            validate_ascii_token("invoice_id", inv, false)?;
        }
        if !verify_hash_commit_256(
            &self.note_commitment,
            self.property_id,
            self.amount,
            &self.note_rseed,
        ) {
            return Err(WireError::InvalidPayload(
                "outgoing record note_commitment does not match hash_commit_256".to_string(),
            ));
        }
        Ok(())
    }

    /// Build and sign a single-payment selective-disclosure [`PaymentReceiptV1`] from this
    /// outgoing payment record using an authorizing [`ReceiptSigner`] (never an `OVK`).
    ///
    /// Set `disclose_memo = false` to omit plaintext memo while keeping `memo_hash`.
    pub fn to_payment_receipt<S: ReceiptSigner + ?Sized>(
        &self,
        signer: &mut S,
        txid: [u8; 32],
        output_index: u32,
        disclose_memo: bool,
    ) -> Result<PaymentReceiptV1, WireError> {
        self.validate()?;
        let memo_hash = hash_memo(self.memo.as_bytes());
        let disclosed_memo = if disclose_memo {
            Some(self.memo.clone())
        } else {
            None
        };
        PaymentReceiptV1::create(
            signer,
            self.network,
            txid,
            output_index,
            self.property_id,
            self.amount,
            self.recipient_address.clone(),
            self.recipient_tag,
            self.note_rseed,
            memo_hash,
            disclosed_memo,
            self.invoice_id.clone(),
        )
    }

    fn encode_plaintext(&self) -> Result<ZeroizingVec, WireError> {
        self.validate()?;
        let mut out = Vec::with_capacity(
            MIN_OUTGOING_PLAINTEXT_BYTES
                + self.recipient_address.len()
                + self.memo.len()
                + self.invoice_id.as_ref().map_or(0, |s| 2 + s.len()),
        );
        out.push(network_to_byte(self.network));
        out.extend_from_slice(&self.property_id.to_be_bytes());
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&self.recipient_tag);
        out.extend_from_slice(&self.note_rseed);
        out.extend_from_slice(&self.note_commitment);
        out.extend_from_slice(&(self.recipient_address.len() as u16).to_be_bytes());
        out.extend_from_slice(self.recipient_address.as_bytes());
        out.extend_from_slice(&(self.memo.len() as u16).to_be_bytes());
        out.extend_from_slice(self.memo.as_bytes());
        match &self.invoice_id {
            None => out.push(0x00),
            Some(inv) => {
                out.push(0x01);
                out.extend_from_slice(&(inv.len() as u16).to_be_bytes());
                out.extend_from_slice(inv.as_bytes());
            }
        }
        Ok(ZeroizingVec(out))
    }

    fn decode_plaintext(data: &[u8]) -> Result<Self, WireError> {
        let mut cur = Reader::new(data);
        let network = network_from_byte(cur.read_u8()?)?;
        let property_id = cur.read_u32_be()?;
        let amount = cur.read_u64_be()?;
        let recipient_tag = cur.read_32()?;
        let note_rseed = cur.read_32()?;
        let note_commitment = cur.read_32()?;
        let recipient_address = cur.read_len_prefixed_utf8(MAX_RECEIPT_FIELD_BYTES)?;
        let memo = cur.read_len_prefixed_utf8(MAX_RECEIPT_FIELD_BYTES)?;
        let invoice_id = match cur.read_u8()? {
            0x00 => None,
            0x01 => Some(cur.read_len_prefixed_utf8(MAX_RECEIPT_FIELD_BYTES)?),
            other => {
                return Err(WireError::InvalidPayload(format!(
                    "invalid outgoing record invoice_id tag 0x{other:02x}"
                )));
            }
        };
        cur.expect_eof("outgoing payment record")?;

        let record = Self {
            network,
            property_id,
            amount,
            recipient_address,
            recipient_tag,
            note_rseed,
            note_commitment,
            memo,
            invoice_id,
        };
        record.validate()?;
        Ok(record)
    }
}

/// Encrypt and authenticate an [`OutgoingPaymentRecord`] under `ovk` with a fresh
/// 32-byte OS-CSPRNG random nonce and per-network domain separation
/// (`SHA-256` CTR + Encrypt-then-MAC `HMAC-SHA256`).
///
/// Wire layout: `version(1B = 0x01) || nonce(32B) || ciphertext(N) || mac_tag(32B)`.
pub fn seal_outgoing_record(
    ovk: &OutgoingViewingKey,
    txid: &[u8; 32],
    output_index: u32,
    record: &OutgoingPaymentRecord,
) -> Result<Vec<u8>, WireError> {
    validate_non_zero_32("txid", txid)?;
    ovk.ensure_network(record.network)?;
    let mut pt = record.encode_plaintext()?;
    let total_len = 1 + OUTGOING_NONCE_BYTES + pt.0.len() + 32;
    if total_len > MAX_OUTGOING_ENVELOPE_BYTES {
        return Err(WireError::PayloadTooLarge {
            size: total_len,
            max: MAX_OUTGOING_ENVELOPE_BYTES,
        });
    }

    let nonce = generate_outgoing_nonce()?;
    let enc_key = derive_outgoing_subkey(
        ovk,
        DOMAIN_OVK_ENC,
        record.network,
        &nonce,
        txid,
        output_index,
    );
    let mac_key = derive_outgoing_subkey(
        ovk,
        DOMAIN_OVK_MAC,
        record.network,
        &nonce,
        txid,
        output_index,
    );

    sha256_ctr_xor_in_place(&enc_key, &nonce, &mut pt.0);
    let tag = compute_outgoing_mac(
        &mac_key,
        OUTGOING_ENVELOPE_VERSION_V1,
        record.network,
        &nonce,
        txid,
        output_index,
        &pt.0,
    );

    let mut out = Vec::with_capacity(total_len);
    out.push(OUTGOING_ENVELOPE_VERSION_V1);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&pt.0);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Authenticate (constant-time Encrypt-then-MAC bound to `expected_network`) and decrypt
/// an outgoing payment envelope sealed by [`seal_outgoing_record`].
///
/// Fails closed if any byte of `envelope`, `expected_network`, `txid`, `output_index`,
/// or `ovk` is altered or mismatched.
pub fn open_outgoing_record(
    ovk: &OutgoingViewingKey,
    expected_network: UnifiedNetwork,
    txid: &[u8; 32],
    output_index: u32,
    envelope: &[u8],
) -> Result<OutgoingPaymentRecord, WireError> {
    validate_non_zero_32("txid", txid)?;
    ovk.ensure_network(expected_network)?;
    if envelope.len() > MAX_OUTGOING_ENVELOPE_BYTES {
        return Err(WireError::PayloadTooLarge {
            size: envelope.len(),
            max: MAX_OUTGOING_ENVELOPE_BYTES,
        });
    }
    if envelope.len() < MIN_OUTGOING_ENVELOPE_BYTES {
        return Err(WireError::UnexpectedEof);
    }

    let version = envelope[0];
    if version != OUTGOING_ENVELOPE_VERSION_V1 {
        return Err(WireError::InvalidPayload(format!(
            "unsupported outgoing envelope version {version}"
        )));
    }

    let mut nonce = [0u8; OUTGOING_NONCE_BYTES];
    nonce.copy_from_slice(&envelope[1..1 + OUTGOING_NONCE_BYTES]);
    validate_non_zero_32("outgoing envelope nonce", &nonce)?;

    let tag_start = envelope.len() - 32;
    let enc_payload = &envelope[1 + OUTGOING_NONCE_BYTES..tag_start];
    let mut provided_tag = [0u8; 32];
    provided_tag.copy_from_slice(&envelope[tag_start..]);

    let mac_key = derive_outgoing_subkey(
        ovk,
        DOMAIN_OVK_MAC,
        expected_network,
        &nonce,
        txid,
        output_index,
    );
    let expected_tag = compute_outgoing_mac(
        &mac_key,
        version,
        expected_network,
        &nonce,
        txid,
        output_index,
        enc_payload,
    );
    if !ct_eq_32(&expected_tag, &provided_tag) {
        return Err(WireError::InvalidChecksum);
    }

    let enc_key = derive_outgoing_subkey(
        ovk,
        DOMAIN_OVK_ENC,
        expected_network,
        &nonce,
        txid,
        output_index,
    );
    let mut pt = ZeroizingVec(enc_payload.to_vec());
    sha256_ctr_xor_in_place(&enc_key, &nonce, &mut pt.0);
    let record = OutgoingPaymentRecord::decode_plaintext(&pt.0)?;
    if record.network != expected_network {
        return Err(WireError::UnsupportedNetwork(format!(
            "decrypted outgoing record network {} does not match expected network {}",
            record.network, expected_network
        )));
    }
    Ok(record)
}

/// ZIP 311-style single-payment selective-disclosure receipt (`msc-receipt` v1).
///
/// Proves a single outgoing payment (`network`, `txid`, `output_index`) to an auditor,
/// merchant, or tax authority using an asymmetric pure-hash [`ReceiptSigner`] signature
/// and [`hash_commit_256`] note commitment opening — without revealing any other
/// transaction, wallet balance, viewing key (`OVK`), or private signing key.
///
/// Volatile-zeroizes `note_rseed` on [`Drop`] and redacts `note_rseed` in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentReceiptV1 {
    /// Receipt format version (MUST be [`RECEIPT_VERSION_V1`] = `1`).
    pub version: u8,
    /// Network on which this payment settled.
    pub network: UnifiedNetwork,
    /// 32-byte display-order transaction ID (non-zero).
    pub txid: [u8; 32],
    /// Output index (`vout`) within the transaction.
    pub output_index: u32,
    /// Omni/Mastercoin property ID (`>= 1`).
    pub property_id: u32,
    /// Payment amount in indivisible units (`1..=i64::MAX`).
    pub amount: u64,
    /// 32-byte non-zero recipient tag / `pk_hash`.
    pub recipient_tag: [u8; 32],
    /// 32-byte non-zero note opening randomness (`rseed` / blinding). Redacted in `Debug`.
    pub note_rseed: [u8; 32],
    /// 32-byte shielded note commitment equal to [`hash_commit_256`]`(property_id, amount, &note_rseed)`.
    pub note_commitment: [u8; 32],
    /// 32-byte memo digest `hash_memo(memo)`.
    pub memo_hash: [u8; 32],
    /// Optional human-readable recipient address string (`""` if omitted, else printable ASCII `<= 256 B`).
    pub recipient_address: String,
    /// Optional disclosed plaintext memo (`None` to withhold memo while keeping `memo_hash`).
    pub disclosed_memo: Option<String>,
    /// Optional merchant invoice identifier (`None` if omitted, else non-empty printable ASCII `<= 256 B`).
    pub invoice_id: Option<String>,
    /// Pure-hash asymmetric signature scheme identifier (`HashMerkleWotsSha256` or `BonsaiSha256`).
    pub sig_scheme: ReceiptSigScheme,
    /// Sender's public verification key (`32` B for `HashMerkleWotsSha256`, `40` B for `BonsaiSha256`).
    pub signer_pubkey: Vec<u8>,
    /// Asymmetric pure-hash signature over [`Self::signing_digest`].
    pub signature: Vec<u8>,
}

impl Drop for PaymentReceiptV1 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.note_rseed);
    }
}

impl fmt::Debug for PaymentReceiptV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaymentReceiptV1")
            .field("version", &self.version)
            .field("network", &self.network)
            .field("txid", &crate::hex::encode(&self.txid))
            .field("output_index", &self.output_index)
            .field("property_id", &self.property_id)
            .field("amount", &self.amount)
            .field("recipient_tag", &crate::hex::encode(&self.recipient_tag))
            .field("note_rseed", &"[redacted]")
            .field("note_commitment", &crate::hex::encode(&self.note_commitment))
            .field("memo_hash", &crate::hex::encode(&self.memo_hash))
            .field("recipient_address", &self.recipient_address)
            .field("disclosed_memo", &self.disclosed_memo)
            .field("invoice_id", &self.invoice_id)
            .field("sig_scheme", &self.sig_scheme)
            .field("signer_pubkey", &crate::hex::encode(&self.signer_pubkey))
            .field("signature_bytes", &self.signature.len())
            .finish()
    }
}

impl PaymentReceiptV1 {
    /// Construct and sign a new canonical `PaymentReceiptV1` using an authorizing
    /// [`ReceiptSigner`] (never an [`OutgoingViewingKey`]).
    #[allow(clippy::too_many_arguments)]
    pub fn create<S: ReceiptSigner + ?Sized>(
        signer: &mut S,
        network: UnifiedNetwork,
        txid: [u8; 32],
        output_index: u32,
        property_id: u32,
        amount: u64,
        recipient_address: String,
        recipient_tag: [u8; 32],
        note_rseed: [u8; 32],
        memo_hash: [u8; 32],
        disclosed_memo: Option<String>,
        invoice_id: Option<String>,
    ) -> Result<Self, WireError> {
        let note_commitment = hash_commit_256(property_id, amount, &note_rseed);
        let sig_scheme = signer.scheme();
        let signer_pubkey = signer.public_key_bytes();
        if signer_pubkey.len() != sig_scheme.expected_pubkey_len() {
            return Err(WireError::InvalidPayload(format!(
                "signer returned {}-byte pubkey for {:?} (expected {})",
                signer_pubkey.len(),
                sig_scheme,
                sig_scheme.expected_pubkey_len()
            )));
        }
        validate_non_zero_slice("signer_pubkey", &signer_pubkey)?;

        let placeholder_sig = match sig_scheme {
            ReceiptSigScheme::HashMerkleWotsSha256 => {
                // Dummy structurally valid placeholder only for pre-sign bounds check;
                // replaced immediately below by `signer.sign_receipt_digest`.
                Vec::new()
            }
            ReceiptSigScheme::BonsaiSha256 => Vec::new(),
        };

        let mut receipt = Self {
            version: RECEIPT_VERSION_V1,
            network,
            txid,
            output_index,
            property_id,
            amount,
            recipient_tag,
            note_rseed,
            note_commitment,
            memo_hash,
            recipient_address,
            disclosed_memo,
            invoice_id,
            sig_scheme,
            signer_pubkey,
            signature: placeholder_sig,
        };
        receipt.validate_unsigned_bounds()?;
        receipt.validate_commitments_and_memo()?;
        let digest = receipt.signing_digest()?;
        receipt.signature = signer.sign_receipt_digest(&digest)?;
        receipt
            .sig_scheme
            .validate_key_and_sig_bounds(&receipt.signer_pubkey, &receipt.signature)?;
        Ok(receipt)
    }

    fn validate_unsigned_bounds(&self) -> Result<(), WireError> {
        if self.version != RECEIPT_VERSION_V1 {
            return Err(WireError::InvalidPayload(format!(
                "unsupported payment receipt version {}",
                self.version
            )));
        }
        validate_non_zero_32("txid", &self.txid)?;
        validate_amount_and_property(self.property_id, self.amount)?;
        validate_non_zero_32("recipient_tag", &self.recipient_tag)?;
        validate_ascii_token("recipient_address", &self.recipient_address, true)?;
        validate_recipient_binding(self.network, &self.recipient_address, &self.recipient_tag)?;
        validate_non_zero_32("note_rseed", &self.note_rseed)?;
        validate_non_zero_32("note_commitment", &self.note_commitment)?;
        if let Some(ref m) = self.disclosed_memo {
            validate_memo_text(m)?;
        }
        if let Some(ref inv) = self.invoice_id {
            validate_ascii_token("invoice_id", inv, false)?;
        }
        let expected_pk = self.sig_scheme.expected_pubkey_len();
        if self.signer_pubkey.len() != expected_pk {
            return Err(WireError::InvalidPayload(format!(
                "invalid signer_pubkey length for {:?}: expected {expected_pk}, got {}",
                self.sig_scheme,
                self.signer_pubkey.len()
            )));
        }
        validate_non_zero_slice("signer_pubkey", &self.signer_pubkey)?;
        Ok(())
    }

    /// Validate all structural and semantic field bounds (without checking external
    /// on-chain outpoint, commitment, or expected signer public key).
    pub fn validate_bounds(&self) -> Result<(), WireError> {
        self.validate_unsigned_bounds()?;
        self.sig_scheme
            .validate_key_and_sig_bounds(&self.signer_pubkey, &self.signature)
    }

    fn validate_commitments_and_memo(&self) -> Result<(), WireError> {
        if let Some(ref m) = self.disclosed_memo {
            let computed_memo_hash = hash_memo(m.as_bytes());
            if !ct_eq_32(&computed_memo_hash, &self.memo_hash) {
                return Err(WireError::InvalidChecksum);
            }
        }
        if !verify_hash_commit_256(
            &self.note_commitment,
            self.property_id,
            self.amount,
            &self.note_rseed,
        ) {
            return Err(WireError::InvalidChecksum);
        }
        Ok(())
    }

    fn encode_unsigned_fields(&self) -> Result<ZeroizingVec, WireError> {
        self.validate_unsigned_bounds()?;
        let mut out = Vec::with_capacity(
            MIN_RECEIPT_UNSIGNED_HEADER_BYTES
                + self.signer_pubkey.len()
                + self.recipient_address.len()
                + self.disclosed_memo.as_ref().map_or(0, |s| 2 + s.len())
                + self.invoice_id.as_ref().map_or(0, |s| 2 + s.len()),
        );
        out.push(self.version);
        out.push(network_to_byte(self.network));
        out.extend_from_slice(&self.txid);
        out.extend_from_slice(&self.output_index.to_be_bytes());
        out.extend_from_slice(&self.property_id.to_be_bytes());
        out.extend_from_slice(&self.amount.to_be_bytes());
        out.extend_from_slice(&self.recipient_tag);
        out.extend_from_slice(&self.note_rseed);
        out.extend_from_slice(&self.note_commitment);
        out.extend_from_slice(&self.memo_hash);
        out.extend_from_slice(&(self.recipient_address.len() as u16).to_be_bytes());
        out.extend_from_slice(self.recipient_address.as_bytes());
        match &self.disclosed_memo {
            None => out.push(0x00),
            Some(m) => {
                out.push(0x01);
                out.extend_from_slice(&(m.len() as u16).to_be_bytes());
                out.extend_from_slice(m.as_bytes());
            }
        }
        match &self.invoice_id {
            None => out.push(0x00),
            Some(inv) => {
                out.push(0x01);
                out.extend_from_slice(&(inv.len() as u16).to_be_bytes());
                out.extend_from_slice(inv.as_bytes());
            }
        }
        out.push(self.sig_scheme.as_u8());
        out.extend_from_slice(&(self.signer_pubkey.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.signer_pubkey);
        Ok(ZeroizingVec(out))
    }

    /// Compute the canonical 32-byte domain-separated receipt signing digest binding
    /// every receipt field (`version`, `network`, `txid`, `output_index`, `property_id`,
    /// `amount`, `recipient_tag`, `note_rseed`, `note_commitment`, `memo_hash`,
    /// `recipient_address`, `disclosed_memo`, `invoice_id`, `sig_scheme`, `signer_pubkey`).
    pub fn signing_digest(&self) -> Result<[u8; 32], WireError> {
        let unsigned = self.encode_unsigned_fields()?;
        let mut h = Sha256::new();
        h.update(DOMAIN_RECEIPT_SIGN);
        h.update(&unsigned.0);
        Ok(h.finalize())
    }

    fn verify_wire_self_consistency(
        &self,
        verifier: &dyn ReceiptVerifier,
    ) -> Result<(), WireError> {
        self.validate_bounds()?;
        self.validate_commitments_and_memo()?;
        let digest = self.signing_digest()?;
        verifier.verify_receipt_digest(
            self.sig_scheme,
            &self.signer_pubkey,
            &digest,
            &self.signature,
        )
    }

    /// Serialize this receipt into its canonical binary representation after checking
    /// internal bounds, [`hash_commit_256`] opening consistency, `memo_hash`, and
    /// in-tree signature validity.
    pub fn to_bytes(&self) -> Result<Vec<u8>, WireError> {
        self.validate_bounds()?;
        self.validate_commitments_and_memo()?;
        if self.sig_scheme == ReceiptSigScheme::HashMerkleWotsSha256 {
            let digest = self.signing_digest()?;
            DefaultReceiptVerifier.verify_receipt_digest(
                self.sig_scheme,
                &self.signer_pubkey,
                &digest,
                &self.signature,
            )?;
        }
        let unsigned = self.encode_unsigned_fields()?;
        let total_len = unsigned.0.len() + 2 + self.signature.len();
        if total_len > MAX_RECEIPT_BINARY_BYTES {
            return Err(WireError::PayloadTooLarge {
                size: total_len,
                max: MAX_RECEIPT_BINARY_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&unsigned.0);
        out.extend_from_slice(&(self.signature.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.signature);
        Ok(out)
    }

    /// Strictly decode a `PaymentReceiptV1` from canonical binary bytes using
    /// [`DefaultReceiptVerifier`].
    ///
    /// **Important:** Deserialization checks wire framing and internal self-consistency
    /// only. To verify a receipt as proof of a real payment, callers **must** call
    /// [`verify_payment_receipt`] with the expected `network`, `txid`, `output_index`,
    /// on-chain `expected_note_commitment`, and sender `expected_signer_pubkey`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        Self::from_bytes_with_verifier(bytes, &DefaultReceiptVerifier)
    }

    /// Strictly decode a `PaymentReceiptV1` from canonical binary bytes using an
    /// explicit [`ReceiptVerifier`] (e.g., for PR #1059 `BonsaiSha256` verification).
    pub fn from_bytes_with_verifier(
        bytes: &[u8],
        verifier: &dyn ReceiptVerifier,
    ) -> Result<Self, WireError> {
        if bytes.len() > MAX_RECEIPT_BINARY_BYTES {
            return Err(WireError::PayloadTooLarge {
                size: bytes.len(),
                max: MAX_RECEIPT_BINARY_BYTES,
            });
        }
        if bytes.len() < MIN_RECEIPT_BINARY_BYTES {
            return Err(WireError::UnexpectedEof);
        }

        let mut cur = Reader::new(bytes);
        let version = cur.read_u8()?;
        if version != RECEIPT_VERSION_V1 {
            return Err(WireError::InvalidPayload(format!(
                "unsupported payment receipt version {version}"
            )));
        }
        let network = network_from_byte(cur.read_u8()?)?;
        let txid = cur.read_32()?;
        let output_index = cur.read_u32_be()?;
        let property_id = cur.read_u32_be()?;
        let amount = cur.read_u64_be()?;
        let recipient_tag = cur.read_32()?;
        let note_rseed = cur.read_32()?;
        let note_commitment = cur.read_32()?;
        let memo_hash = cur.read_32()?;
        let recipient_address = cur.read_len_prefixed_utf8(MAX_RECEIPT_FIELD_BYTES)?;
        let disclosed_memo = match cur.read_u8()? {
            0x00 => None,
            0x01 => Some(cur.read_len_prefixed_utf8(MAX_RECEIPT_FIELD_BYTES)?),
            other => {
                return Err(WireError::InvalidPayload(format!(
                    "invalid payment receipt disclosed_memo tag 0x{other:02x}"
                )));
            }
        };
        let invoice_id = match cur.read_u8()? {
            0x00 => None,
            0x01 => Some(cur.read_len_prefixed_utf8(MAX_RECEIPT_FIELD_BYTES)?),
            other => {
                return Err(WireError::InvalidPayload(format!(
                    "invalid payment receipt invoice_id tag 0x{other:02x}"
                )));
            }
        };
        let sig_scheme = ReceiptSigScheme::from_u8(cur.read_u8()?)?;
        let signer_pubkey = cur.read_len_prefixed_bytes(sig_scheme.expected_pubkey_len())?;
        let signature = cur.read_len_prefixed_bytes(RECEIPT_BONSAI_SIG_BYTES)?;
        cur.expect_eof("payment receipt")?;

        let receipt = Self {
            version,
            network,
            txid,
            output_index,
            property_id,
            amount,
            recipient_tag,
            note_rseed,
            note_commitment,
            memo_hash,
            recipient_address,
            disclosed_memo,
            invoice_id,
            sig_scheme,
            signer_pubkey,
            signature,
        };
        receipt.verify_wire_self_consistency(verifier)?;
        Ok(receipt)
    }

    /// Encode this receipt into its canonical lowercase BIP-350 Bech32m string
    /// (`mscreceipt1...`, `tmscreceipt1...`, `smscreceipt1...`, or `rmscreceipt1...`).
    pub fn to_bech32m(&self) -> Result<String, WireError> {
        let payload = ZeroizingVec(self.to_bytes()?);
        let hrp = receipt_hrp(self.network);
        let data_words = ZeroizingVec(convert_bits_8_to_5(&payload.0));
        let checksum = create_bech32m_checksum(hrp, &data_words.0);
        let total_len = hrp.len() + 1 + data_words.0.len() + checksum.len();
        if total_len > MAX_RECEIPT_BECH32M_LEN {
            return Err(WireError::PayloadTooLarge {
                size: total_len,
                max: MAX_RECEIPT_BECH32M_LEN,
            });
        }
        let mut out = String::with_capacity(total_len);
        out.push_str(hrp);
        out.push('1');
        for &w in data_words.0.iter().chain(checksum.iter()) {
            out.push(BECH32_CHARSET[usize::from(w)] as char);
        }
        Ok(out)
    }

    /// Strictly decode a BIP-350 Bech32m `PaymentReceiptV1` string using
    /// [`DefaultReceiptVerifier`].
    ///
    /// Callers **must** still invoke [`verify_payment_receipt`] against the expected
    /// `(network, txid, output_index, expected_note_commitment, expected_signer_pubkey)`.
    pub fn from_bech32m(s: &str) -> Result<Self, WireError> {
        Self::from_bech32m_with_verifier(s, &DefaultReceiptVerifier)
    }

    /// Strictly decode a BIP-350 Bech32m `PaymentReceiptV1` string using an explicit
    /// [`ReceiptVerifier`].
    pub fn from_bech32m_with_verifier(
        s: &str,
        verifier: &dyn ReceiptVerifier,
    ) -> Result<Self, WireError> {
        if s.is_empty() {
            return Err(WireError::InvalidPayload(
                "payment receipt string is empty".to_string(),
            ));
        }
        if s.len() > MAX_RECEIPT_BECH32M_LEN {
            return Err(WireError::PayloadTooLarge {
                size: s.len(),
                max: MAX_RECEIPT_BECH32M_LEN,
            });
        }

        let mut has_lower = false;
        let mut has_upper = false;
        for b in s.bytes() {
            if !(0x21..=0x7e).contains(&b) {
                return Err(WireError::InvalidPayload(
                    "payment receipt contains whitespace, control, or non-ASCII characters"
                        .to_string(),
                ));
            }
            if b.is_ascii_lowercase() {
                has_lower = true;
            } else if b.is_ascii_uppercase() {
                has_upper = true;
            }
        }
        if has_lower && has_upper {
            return Err(WireError::InvalidPayload(
                "mixed-case Bech32m payment receipt".to_string(),
            ));
        }

        let lower = s.to_ascii_lowercase();
        let sep = lower.rfind('1').ok_or_else(|| {
            WireError::InvalidPayload("missing Bech32m '1' separator in payment receipt".into())
        })?;
        if sep == 0 || sep + 7 > lower.len() {
            return Err(WireError::InvalidPayload(
                "invalid Bech32m separator position in payment receipt".to_string(),
            ));
        }

        let hrp = &lower[..sep];
        let hrp_network = receipt_network_from_hrp(hrp).ok_or_else(|| {
            WireError::UnsupportedNetwork(format!("unsupported payment receipt HRP '{hrp}'"))
        })?;

        let data_str = &lower[sep + 1..];
        let mut words = ZeroizingVec(Vec::with_capacity(data_str.len()));
        for b in data_str.bytes() {
            let w = decode_bech32_char(b).ok_or_else(|| {
                WireError::InvalidPayload(format!(
                    "invalid Bech32m character '{}' in payment receipt",
                    b as char
                ))
            })?;
            words.0.push(w);
        }

        let mut check = hrp_expand(hrp);
        check.extend(words.0.iter().map(|&w| u32::from(w)));
        if bech32_polymod(&check) != BECH32M_CONST {
            return Err(WireError::InvalidChecksum);
        }

        let payload_words = &words.0[..words.0.len() - 6];
        let payload = ZeroizingVec(convert_bits_5_to_8(payload_words).map_err(|e| {
            WireError::InvalidPayload(format!("invalid Bech32m bit padding in receipt: {e}"))
        })?);

        let receipt = Self::from_bytes_with_verifier(&payload.0, verifier)?;
        if receipt.network != hrp_network {
            return Err(WireError::UnsupportedNetwork(format!(
                "payment receipt HRP network {} does not match payload network {}",
                hrp_network, receipt.network
            )));
        }
        Ok(receipt)
    }

    /// Strictly decode a Bech32m receipt and require that its network matches `expected`.
    pub fn from_bech32m_for(expected: UnifiedNetwork, s: &str) -> Result<Self, WireError> {
        Self::from_bech32m_for_with_verifier(expected, s, &DefaultReceiptVerifier)
    }

    /// Strictly decode a Bech32m receipt with an explicit [`ReceiptVerifier`] and require
    /// that its network matches `expected`.
    pub fn from_bech32m_for_with_verifier(
        expected: UnifiedNetwork,
        s: &str,
        verifier: &dyn ReceiptVerifier,
    ) -> Result<Self, WireError> {
        let receipt = Self::from_bech32m_with_verifier(s, verifier)?;
        if receipt.network != expected {
            return Err(WireError::UnsupportedNetwork(format!(
                "payment receipt network {} does not match expected network {}",
                receipt.network, expected
            )));
        }
        Ok(receipt)
    }
}

/// Verify a [`PaymentReceiptV1`] against a pinned payment outpoint
/// `(expected_network, expected_txid, expected_output_index)`, the independently fetched
/// on-chain `expected_note_commitment` ([`hash_commit_256`]), and the sender's
/// `expected_signer_pubkey` using [`DefaultReceiptVerifier`].
///
/// Checks performed (cryptographic comparisons in constant time):
/// 1. Canonical wire and field bounds (`version == 1`, `property_id >= 1`,
///    `1 <= amount <= i64::MAX`, non-zero 32-byte identifiers, strict UTF-8 / ASCII / BiDi
///    and `<= 256 B` limits, `recipient_address` <-> `recipient_tag` consistency, and
///    scheme-specific key/signature bounds).
/// 2. Exact binding to `(expected_network, expected_txid, expected_output_index)`.
/// 3. If `disclosed_memo` is `Some(m)`, `hash_memo(m.as_bytes()) == receipt.memo_hash`.
/// 4. [`verify_hash_commit_256`]`(&receipt.note_commitment, receipt.property_id, receipt.amount, &receipt.note_rseed)`
///    holds and `receipt.note_commitment == expected_note_commitment`.
/// 5. Constant-time match between `receipt.signer_pubkey` and `expected_signer_pubkey`,
///    followed by asymmetric pure-hash signature verification over [`PaymentReceiptV1::signing_digest`].
pub fn verify_payment_receipt(
    receipt: &PaymentReceiptV1,
    expected_network: UnifiedNetwork,
    expected_txid: &[u8; 32],
    expected_output_index: u32,
    expected_note_commitment: &[u8; 32],
    expected_signer_pubkey: &[u8],
) -> Result<(), WireError> {
    verify_payment_receipt_with_verifier(
        receipt,
        expected_network,
        expected_txid,
        expected_output_index,
        expected_note_commitment,
        expected_signer_pubkey,
        &DefaultReceiptVerifier,
    )
}

/// Verify a [`PaymentReceiptV1`] against `(expected_network, expected_txid, expected_output_index,
/// expected_note_commitment, expected_signer_pubkey)` using an explicit [`ReceiptVerifier`].
pub fn verify_payment_receipt_with_verifier(
    receipt: &PaymentReceiptV1,
    expected_network: UnifiedNetwork,
    expected_txid: &[u8; 32],
    expected_output_index: u32,
    expected_note_commitment: &[u8; 32],
    expected_signer_pubkey: &[u8],
    verifier: &dyn ReceiptVerifier,
) -> Result<(), WireError> {
    receipt.validate_bounds()?;
    validate_non_zero_32("expected_txid", expected_txid)?;
    validate_non_zero_32("expected_note_commitment", expected_note_commitment)?;
    if expected_signer_pubkey.len() != receipt.sig_scheme.expected_pubkey_len() {
        return Err(WireError::InvalidPayload(format!(
            "expected_signer_pubkey length {} does not match {:?} length {}",
            expected_signer_pubkey.len(),
            receipt.sig_scheme,
            receipt.sig_scheme.expected_pubkey_len()
        )));
    }
    validate_non_zero_slice("expected_signer_pubkey", expected_signer_pubkey)?;

    if receipt.network != expected_network {
        return Err(WireError::UnsupportedNetwork(format!(
            "payment receipt network {} does not match expected network {}",
            receipt.network, expected_network
        )));
    }
    if !ct_eq_32(&receipt.txid, expected_txid) || receipt.output_index != expected_output_index {
        return Err(WireError::InvalidPayload(
            "payment receipt outpoint (txid, output_index) does not match expected outpoint"
                .to_string(),
        ));
    }

    receipt.validate_commitments_and_memo()?;
    if !ct_eq_32(&receipt.note_commitment, expected_note_commitment) {
        return Err(WireError::InvalidChecksum);
    }

    if !ct_eq_slice(&receipt.signer_pubkey, expected_signer_pubkey) {
        return Err(WireError::InvalidChecksum);
    }

    let digest = receipt.signing_digest()?;
    verifier.verify_receipt_digest(
        receipt.sig_scheme,
        expected_signer_pubkey,
        &digest,
        &receipt.signature,
    )
}

/// Alias for [`verify_payment_receipt`], pinning `(expected_network, expected_txid,
/// expected_output_index, expected_note_commitment, expected_signer_pubkey)`.
pub fn verify_payment_receipt_for_outpoint(
    receipt: &PaymentReceiptV1,
    expected_network: UnifiedNetwork,
    expected_txid: &[u8; 32],
    expected_output_index: u32,
    expected_note_commitment: &[u8; 32],
    expected_signer_pubkey: &[u8],
) -> Result<(), WireError> {
    verify_payment_receipt(
        receipt,
        expected_network,
        expected_txid,
        expected_output_index,
        expected_note_commitment,
        expected_signer_pubkey,
    )
}

/// Minimal bounds-checked binary cursor for strict canonical parsing.
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], WireError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or(WireError::UnexpectedEof)?;
        if end > self.data.len() {
            return Err(WireError::UnexpectedEof);
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, WireError> {
        Ok(self.read_slice(1)?[0])
    }

    fn read_u16_be(&mut self) -> Result<u16, WireError> {
        let b = self.read_slice(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32_be(&mut self) -> Result<u32, WireError> {
        let b = self.read_slice(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64_be(&mut self) -> Result<u64, WireError> {
        let b = self.read_slice(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_32(&mut self) -> Result<[u8; 32], WireError> {
        let b = self.read_slice(32)?;
        let mut out = [0u8; 32];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn read_len_prefixed_bytes(&mut self, max_len: usize) -> Result<Vec<u8>, WireError> {
        let len = usize::from(self.read_u16_be()?);
        if len > max_len {
            return Err(WireError::PayloadTooLarge {
                size: len,
                max: max_len,
            });
        }
        Ok(self.read_slice(len)?.to_vec())
    }

    fn read_len_prefixed_utf8(&mut self, max_len: usize) -> Result<String, WireError> {
        let bytes = self.read_len_prefixed_bytes(max_len)?;
        std::str::from_utf8(&bytes)
            .map(str::to_string)
            .map_err(|_| WireError::InvalidPayload("invalid UTF-8 string field".to_string()))
    }

    fn expect_eof(&self, context: &str) -> Result<(), WireError> {
        if self.pos != self.data.len() {
            return Err(WireError::InvalidPayload(format!(
                "trailing {} byte(s) in {context}",
                self.data.len() - self.pos
            )));
        }
        Ok(())
    }
}
