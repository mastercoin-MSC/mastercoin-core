//! ZIP 311-style Single-Payment Selective-Disclosure Receipt (`msc-receipt`)
//! and Domain-Separated Outgoing Viewing Key (`OVK`) module (`std`-only).
//!
//! Provides two composable privacy & auditability primitives built strictly on
//! `mastercoin-wire`'s existing pure-`std` `SHA-256`, `HMAC-SHA256`, and BIP-350
//! Bech32m primitives (zero external `crates.io` dependencies):
//!
//! 1. **Domain-Separated Outgoing Viewing Key (`OutgoingViewingKey`) & Deterministic
//!    Outgoing Ciphertext (`seal_outgoing_record` / `open_outgoing_record`):**
//!    - Derives a 32-byte network- and account-scoped `OVK` from a wallet root seed
//!      using `HMAC-SHA256` with volatile zeroization on `Drop` and redacted `Debug`.
//!    - Seals an [`OutgoingPaymentRecord`] deterministically per `(ovk, txid, output_index)`
//!      via a domain-separated `SHA-256` CTR stream cipher + Encrypt-then-MAC
//!      (`HMAC-SHA256`, constant-time verified before decryption).
//!    - Enables a sender restoring from seed to recover recipient, `property_id`,
//!      `amount`, `memo`, `invoice_id`, `note_rseed`, and `note_commitment` for every
//!      outgoing shielded payment without trusting a server.
//!
//! 2. **Single-Payment Selective-Disclosure Receipt (`PaymentReceiptV1` / `msc-receipt`):**
//!    - Allows a sender to prove **one single outgoing payment** (txid, output index,
//!      network, property_id, amount, recipient address/commitment, note commitment,
//!      memo hash, optional disclosed memo, and optional merchant `invoice_id`) to a
//!      third-party auditor, merchant, or tax authority **without revealing any other
//!      transaction, balance, viewing key (`OVK`), or spending key**.
//!    - Portable BIP-350 Bech32m string encoding with strict per-network HRPs:
//!      - Mainnet: `mscreceipt1...`
//!      - Testnet: `tmscreceipt1...`
//!      - Signet:  `smscreceipt1...`
//!      - Regtest: `rmscreceipt1...`
//!    - For typical receipts (`< 1,023` chars), BIP-350 Bech32m guarantees detection of
//!      up to 4 substitution errors; for all receipt sizes up to [`MAX_RECEIPT_BECH32M_LEN`],
//!      the 256-bit `receipt_mac` provides full cryptographic integrity.

use std::fmt;

use crate::address::Network;
use crate::error::WireError;
use crate::hash::{hmac_sha256, Sha256};
use crate::pq_hash::{ct_eq_32, zeroize_bytes};
use crate::unified_addr::{
    bech32_polymod, convert_bits_5_to_8, convert_bits_8_to_5, create_bech32m_checksum,
    decode_bech32_char, hrp_expand, UnifiedNetwork, BECH32M_CONST, BECH32_CHARSET,
};

/// Wire format version for `PaymentReceiptV1` (`0x01`).
pub const RECEIPT_VERSION_V1: u8 = 1;

/// Wire format version for encrypted `OutgoingEnvelope` (`0x01`).
pub const OUTGOING_ENVELOPE_VERSION_V1: u8 = 1;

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

/// Strict maximum binary size (bytes) of a serialized `PaymentReceiptV1`.
pub const MAX_RECEIPT_BINARY_BYTES: usize = 2_048;

/// Strict maximum Bech32m string length (bytes) accepted for `PaymentReceiptV1::from_bech32m`.
pub const MAX_RECEIPT_BECH32M_LEN: usize = 4_096;

/// Strict maximum wire size (bytes) of an encrypted outgoing payment envelope.
pub const MAX_OUTGOING_ENVELOPE_BYTES: usize = 2_048;

/// Maximum legal Omni/Mastercoin indivisible token amount (`i64::MAX`).
pub const MAX_RECEIPT_AMOUNT: u64 = i64::MAX as u64;

/// Minimum seed length (bytes) enforced by `OutgoingViewingKey::try_derive_from_root`.
pub const MIN_ROOT_SEED_BYTES: usize = 16;

/// Minimum binary length of a valid `PaymentReceiptV1` (all fixed fields + empty optional fields).
/// `version(1) + network(1) + txid(32) + output_index(4) + property_id(4) + amount(8)
///  + recipient_tag(32) + note_rseed(32) + note_commitment(32) + memo_hash(32)
///  + recipient_address_len(2) + disclosed_memo_tag(1) + invoice_id_tag(1)
///  + receipt_proof_key(32) + receipt_mac(32) = 246 bytes`.
const MIN_RECEIPT_BINARY_BYTES: usize = 246;

/// Minimum plaintext length of a serialized `OutgoingPaymentRecord`:
/// `network(1) + property_id(4) + amount(8) + recipient_tag(32) + note_rseed(32)
///  + note_commitment(32) + recipient_len(2) + min_recipient(1) + memo_len(2) + invoice_tag(1) = 115`.
const MIN_OUTGOING_PLAINTEXT_BYTES: usize = 115;

/// Minimum encrypted envelope length: `version(1) + min_plaintext(115) + mac(32)`.
const MIN_OUTGOING_ENVELOPE_BYTES: usize = 1 + MIN_OUTGOING_PLAINTEXT_BYTES + 32;

const DOMAIN_OVK_DERIVE: &[u8] = b"Mastercoin:OVK:v1";
const DOMAIN_OVK_ENC: &[u8] = b"Mastercoin:OVK:Enc:v1";
const DOMAIN_OVK_MAC: &[u8] = b"Mastercoin:OVK:Mac:v1";
const DOMAIN_OVK_STREAM: &[u8] = b"Mastercoin:OVK:Stream:v1";
const DOMAIN_OVK_TAG: &[u8] = b"Mastercoin:OVK:Tag:v1";
const DOMAIN_NOTE_COMMIT: &[u8] = b"Mastercoin:NoteCommit:v1";
const DOMAIN_MEMO_HASH: &[u8] = b"Mastercoin:MemoHash:v1";
const DOMAIN_RECIPIENT_TAG: &[u8] = b"Mastercoin:RecipientTag:v1";
const DOMAIN_RECEIPT_KEY: &[u8] = b"Mastercoin:ReceiptKey:v1";
const DOMAIN_RECEIPT_MAC: &[u8] = b"Mastercoin:ReceiptMAC:v1";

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

/// Domain-separated 32-byte Outgoing Viewing Key (`OVK`).
///
/// Non-`Copy`, volatile-zeroized on [`Drop`], constant-time equality, and
/// redacted in [`fmt::Debug`] so raw key bytes never leak into logs.
#[derive(Clone)]
pub struct OutgoingViewingKey([u8; 32]);

impl Drop for OutgoingViewingKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl fmt::Debug for OutgoingViewingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OutgoingViewingKey([redacted])")
    }
}

impl PartialEq for OutgoingViewingKey {
    fn eq(&self, other: &Self) -> bool {
        ct_eq_32(&self.0, &other.0)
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
        Self(hmac_sha256(root_seed, &msg))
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

    /// Construct an `OutgoingViewingKey` from raw 32-byte key material,
    /// rejecting the all-zero key.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, WireError> {
        validate_non_zero_32("ovk", &bytes)?;
        Ok(Self(bytes))
    }

    /// Access the raw 32-byte secret key material.
    /// Callers must avoid logging or copying this slice unnecessarily.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Compute the domain-separated 32-byte memo digest committed inside notes and receipts:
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

/// Compute the domain-separated shielded payment note commitment:
///
/// ```text
/// SHA-256(
///     "Mastercoin:NoteCommit:v1" ||
///     property_id_be (4B) ||
///     amount_be (8B) ||
///     recipient_tag (32B) ||
///     note_rseed (32B) ||
///     memo_hash (32B)
/// )
/// ```
pub fn payment_commitment(
    property_id: u32,
    amount: u64,
    recipient_tag: &[u8; 32],
    note_rseed: &[u8; 32],
    memo_hash: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(DOMAIN_NOTE_COMMIT);
    h.update(&property_id.to_be_bytes());
    h.update(&amount.to_be_bytes());
    h.update(recipient_tag);
    h.update(note_rseed);
    h.update(memo_hash);
    h.finalize()
}

/// Derive the single-transaction receipt proof key from `ovk`, `network`, `txid`, and `output_index`:
///
/// ```text
/// HMAC-SHA256(
///     key = ovk,
///     data = "Mastercoin:ReceiptKey:v1" || len_u8(net_tag) || net_tag || txid (32B) || output_index_be (4B)
/// )
/// ```
///
/// Revealing this key inside a single [`PaymentReceiptV1`] binds that receipt to
/// `(network, txid, output_index)` without exposing `ovk` or any other transaction's
/// receipt key or outgoing encryption subkeys.
pub fn derive_receipt_proof_key(
    ovk: &OutgoingViewingKey,
    network: UnifiedNetwork,
    txid: &[u8; 32],
    output_index: u32,
) -> [u8; 32] {
    let tag = network.as_str().as_bytes();
    let mut msg = Vec::with_capacity(DOMAIN_RECEIPT_KEY.len() + 1 + tag.len() + 32 + 4);
    msg.extend_from_slice(DOMAIN_RECEIPT_KEY);
    msg.push(tag.len() as u8);
    msg.extend_from_slice(tag);
    msg.extend_from_slice(txid);
    msg.extend_from_slice(&output_index.to_be_bytes());
    hmac_sha256(ovk.expose_secret(), &msg)
}

fn derive_outgoing_subkey(
    ovk: &OutgoingViewingKey,
    domain: &[u8],
    txid: &[u8; 32],
    output_index: u32,
) -> ZeroizingKey32 {
    let mut msg = Vec::with_capacity(domain.len() + 32 + 4);
    msg.extend_from_slice(domain);
    msg.extend_from_slice(txid);
    msg.extend_from_slice(&output_index.to_be_bytes());
    ZeroizingKey32(hmac_sha256(ovk.expose_secret(), &msg))
}

fn sha256_ctr_xor_in_place(enc_key: &ZeroizingKey32, buf: &mut [u8]) {
    let mut block_index: u32 = 0;
    for chunk in buf.chunks_mut(32) {
        let mut h = Sha256::new();
        h.update(DOMAIN_OVK_STREAM);
        h.update(&enc_key.0);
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
    txid: &[u8; 32],
    output_index: u32,
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut msg = Vec::with_capacity(DOMAIN_OVK_TAG.len() + 1 + 32 + 4 + 4 + ciphertext.len());
    msg.extend_from_slice(DOMAIN_OVK_TAG);
    msg.push(version);
    msg.extend_from_slice(txid);
    msg.extend_from_slice(&output_index.to_be_bytes());
    msg.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    msg.extend_from_slice(ciphertext);
    hmac_sha256(&mac_key.0, &msg)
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
    /// 32-byte non-zero note opening randomness (`rseed`). Redacted in `Debug`.
    pub note_rseed: [u8; 32],
    /// 32-byte note commitment equal to `payment_commitment(...)`.
    pub note_commitment: [u8; 32],
    /// Human-readable UTF-8 memo (`<= 256` bytes, no ASCII control characters).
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
    /// canonically from `(property_id, amount, recipient_tag, note_rseed, hash_memo(memo))`.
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
        let memo_hash = hash_memo(memo.as_bytes());
        let note_commitment = payment_commitment(
            property_id,
            amount,
            &recipient_tag,
            &note_rseed,
            &memo_hash,
        );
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

    /// Validate all static field bounds and `note_commitment` consistency.
    pub fn validate(&self) -> Result<(), WireError> {
        validate_amount_and_property(self.property_id, self.amount)?;
        validate_ascii_token("recipient_address", &self.recipient_address, false)?;
        validate_non_zero_32("recipient_tag", &self.recipient_tag)?;
        validate_non_zero_32("note_rseed", &self.note_rseed)?;
        validate_non_zero_32("note_commitment", &self.note_commitment)?;
        validate_memo_text(&self.memo)?;
        if let Some(ref inv) = self.invoice_id {
            validate_ascii_token("invoice_id", inv, false)?;
        }
        let expected_cm = payment_commitment(
            self.property_id,
            self.amount,
            &self.recipient_tag,
            &self.note_rseed,
            &hash_memo(self.memo.as_bytes()),
        );
        if !ct_eq_32(&expected_cm, &self.note_commitment) {
            return Err(WireError::InvalidPayload(
                "outgoing record note_commitment does not match payment_commitment".to_string(),
            ));
        }
        Ok(())
    }

    /// Build a single-payment selective-disclosure [`PaymentReceiptV1`] from this
    /// outgoing payment record.
    ///
    /// Set `disclose_memo = false` to omit plaintext memo while keeping `memo_hash`
    /// so third-party auditors can verify `payment_commitment` without reading the memo.
    pub fn to_payment_receipt(
        &self,
        ovk: &OutgoingViewingKey,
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
            ovk,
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

/// Deterministically encrypt and authenticate an [`OutgoingPaymentRecord`] under `ovk`
/// scoped to `(txid, output_index)` using `SHA-256` CTR + Encrypt-then-MAC (`HMAC-SHA256`).
///
/// Wire layout: `version(1B = 0x01) || ciphertext(N) || mac_tag(32B)`.
pub fn seal_outgoing_record(
    ovk: &OutgoingViewingKey,
    txid: &[u8; 32],
    output_index: u32,
    record: &OutgoingPaymentRecord,
) -> Result<Vec<u8>, WireError> {
    validate_non_zero_32("txid", txid)?;
    let mut pt = record.encode_plaintext()?;
    let total_len = 1 + pt.0.len() + 32;
    if total_len > MAX_OUTGOING_ENVELOPE_BYTES {
        return Err(WireError::PayloadTooLarge {
            size: total_len,
            max: MAX_OUTGOING_ENVELOPE_BYTES,
        });
    }

    let enc_key = derive_outgoing_subkey(ovk, DOMAIN_OVK_ENC, txid, output_index);
    let mac_key = derive_outgoing_subkey(ovk, DOMAIN_OVK_MAC, txid, output_index);

    sha256_ctr_xor_in_place(&enc_key, &mut pt.0);
    let tag = compute_outgoing_mac(
        &mac_key,
        OUTGOING_ENVELOPE_VERSION_V1,
        txid,
        output_index,
        &pt.0,
    );

    let mut out = Vec::with_capacity(total_len);
    out.push(OUTGOING_ENVELOPE_VERSION_V1);
    out.extend_from_slice(&pt.0);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Authenticate (constant-time Encrypt-then-MAC) and decrypt an outgoing payment envelope
/// sealed by [`seal_outgoing_record`].
///
/// Fails closed if any byte of `ciphertext`, `txid`, `output_index`, or `ovk` is altered.
pub fn open_outgoing_record(
    ovk: &OutgoingViewingKey,
    txid: &[u8; 32],
    output_index: u32,
    ciphertext: &[u8],
) -> Result<OutgoingPaymentRecord, WireError> {
    validate_non_zero_32("txid", txid)?;
    if ciphertext.len() > MAX_OUTGOING_ENVELOPE_BYTES {
        return Err(WireError::PayloadTooLarge {
            size: ciphertext.len(),
            max: MAX_OUTGOING_ENVELOPE_BYTES,
        });
    }
    if ciphertext.len() < MIN_OUTGOING_ENVELOPE_BYTES {
        return Err(WireError::UnexpectedEof);
    }

    let version = ciphertext[0];
    if version != OUTGOING_ENVELOPE_VERSION_V1 {
        return Err(WireError::InvalidPayload(format!(
            "unsupported outgoing envelope version {version}"
        )));
    }

    let tag_start = ciphertext.len() - 32;
    let enc_payload = &ciphertext[1..tag_start];
    let mut provided_tag = [0u8; 32];
    provided_tag.copy_from_slice(&ciphertext[tag_start..]);

    let mac_key = derive_outgoing_subkey(ovk, DOMAIN_OVK_MAC, txid, output_index);
    let expected_tag = compute_outgoing_mac(&mac_key, version, txid, output_index, enc_payload);
    if !ct_eq_32(&expected_tag, &provided_tag) {
        return Err(WireError::InvalidChecksum);
    }

    let enc_key = derive_outgoing_subkey(ovk, DOMAIN_OVK_ENC, txid, output_index);
    let mut pt = ZeroizingVec(enc_payload.to_vec());
    sha256_ctr_xor_in_place(&enc_key, &mut pt.0);
    OutgoingPaymentRecord::decode_plaintext(&pt.0)
}

/// ZIP 311-style single-payment selective-disclosure receipt (`msc-receipt` v1).
///
/// Proves a single outgoing payment to an auditor, merchant, or tax authority
/// without revealing any other transaction, wallet balance, viewing key (`OVK`),
/// or spending key.
///
/// Volatile-zeroizes `note_rseed` and `receipt_proof_key` on [`Drop`] and redacts
/// both in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct PaymentReceiptV1 {
    /// Receipt format version (MUST be [`RECEIPT_VERSION_V1`] = `1`).
    pub version: u8,
    /// Network on which this payment settled.
    pub network: UnifiedNetwork,
    /// 32-byte display-order transaction ID (non-zero).
    pub txid: [u8; 32],
    /// Output index within the transaction.
    pub output_index: u32,
    /// Omni/Mastercoin property ID (`>= 1`).
    pub property_id: u32,
    /// Payment amount in indivisible units (`1..=i64::MAX`).
    pub amount: u64,
    /// 32-byte non-zero recipient tag / `pk_hash`.
    pub recipient_tag: [u8; 32],
    /// 32-byte non-zero note opening randomness (`rseed`). Redacted in `Debug`.
    pub note_rseed: [u8; 32],
    /// 32-byte shielded note commitment bound to `payment_commitment(...)`.
    pub note_commitment: [u8; 32],
    /// 32-byte memo digest `hash_memo(memo)`.
    pub memo_hash: [u8; 32],
    /// Optional human-readable recipient address string (`""` if omitted, else printable ASCII `<= 256 B`).
    pub recipient_address: String,
    /// Optional disclosed plaintext memo (`None` to withhold memo while keeping `memo_hash`).
    pub disclosed_memo: Option<String>,
    /// Optional merchant invoice identifier (`None` if omitted, else non-empty printable ASCII `<= 256 B`).
    pub invoice_id: Option<String>,
    /// 32-byte single-tx derived receipt proof key. Redacted in `Debug`.
    pub receipt_proof_key: [u8; 32],
    /// 32-byte `HMAC-SHA256` tag binding all canonical receipt fields under `receipt_proof_key`.
    pub receipt_mac: [u8; 32],
}

impl Drop for PaymentReceiptV1 {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.note_rseed);
        zeroize_bytes(&mut self.receipt_proof_key);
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
            .field("receipt_proof_key", &"[redacted]")
            .field("receipt_mac", &crate::hex::encode(&self.receipt_mac))
            .finish()
    }
}

impl PaymentReceiptV1 {
    /// Construct and sign a new canonical `PaymentReceiptV1` using `ovk`.
    ///
    /// Computes `note_commitment`, derives the single-tx `receipt_proof_key`, and
    /// computes `receipt_mac` over all canonical receipt fields.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        ovk: &OutgoingViewingKey,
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
        let note_commitment = payment_commitment(
            property_id,
            amount,
            &recipient_tag,
            &note_rseed,
            &memo_hash,
        );
        let receipt_proof_key = derive_receipt_proof_key(ovk, network, &txid, output_index);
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
            receipt_proof_key,
            receipt_mac: ZERO_32,
        };
        receipt.validate_bounds()?;
        if let Some(ref m) = receipt.disclosed_memo {
            let expected_memo_hash = hash_memo(m.as_bytes());
            if !ct_eq_32(&receipt.memo_hash, &expected_memo_hash) {
                return Err(WireError::InvalidPayload(
                    "disclosed_memo does not match memo_hash".to_string(),
                ));
            }
        }
        receipt.receipt_mac = compute_receipt_mac(&receipt)?;
        Ok(receipt)
    }

    /// Validate all structural and semantic field bounds (without checking external
    /// on-chain commitment or optional `OVK`).
    pub fn validate_bounds(&self) -> Result<(), WireError> {
        if self.version != RECEIPT_VERSION_V1 {
            return Err(WireError::InvalidPayload(format!(
                "unsupported payment receipt version {}",
                self.version
            )));
        }
        validate_non_zero_32("txid", &self.txid)?;
        validate_amount_and_property(self.property_id, self.amount)?;
        validate_non_zero_32("recipient_tag", &self.recipient_tag)?;
        validate_non_zero_32("note_rseed", &self.note_rseed)?;
        validate_non_zero_32("note_commitment", &self.note_commitment)?;
        validate_non_zero_32("receipt_proof_key", &self.receipt_proof_key)?;
        validate_ascii_token("recipient_address", &self.recipient_address, true)?;
        if let Some(ref m) = self.disclosed_memo {
            validate_memo_text(m)?;
        }
        if let Some(ref inv) = self.invoice_id {
            validate_ascii_token("invoice_id", inv, false)?;
        }
        Ok(())
    }

    fn encode_unsigned_fields(&self) -> Result<ZeroizingVec, WireError> {
        self.validate_bounds()?;
        let mut out = Vec::with_capacity(
            MIN_RECEIPT_BINARY_BYTES - 64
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
        Ok(ZeroizingVec(out))
    }

    /// Serialize this receipt into its canonical binary representation after
    /// verifying internal self-consistency (bounds, `payment_commitment`, `memo_hash`,
    /// and `receipt_mac`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, WireError> {
        verify_payment_receipt(self, &self.note_commitment, None)?;
        let unsigned = self.encode_unsigned_fields()?;
        let total_len = unsigned.0.len() + 64;
        if total_len > MAX_RECEIPT_BINARY_BYTES {
            return Err(WireError::PayloadTooLarge {
                size: total_len,
                max: MAX_RECEIPT_BINARY_BYTES,
            });
        }
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(&unsigned.0);
        out.extend_from_slice(&self.receipt_proof_key);
        out.extend_from_slice(&self.receipt_mac);
        Ok(out)
    }

    /// Strictly decode a `PaymentReceiptV1` from canonical binary bytes.
    ///
    /// Rejects oversized payloads, truncated inputs, trailing bytes, unknown versions,
    /// invalid UTF-8 / field bounds, inconsistent `payment_commitment`, mismatched
    /// `disclosed_memo`, and invalid `receipt_mac`.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WireError> {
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
        let receipt_proof_key = cur.read_32()?;
        let receipt_mac = cur.read_32()?;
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
            receipt_proof_key,
            receipt_mac,
        };
        verify_payment_receipt(&receipt, &receipt.note_commitment, None)?;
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

    /// Strictly decode a BIP-350 Bech32m `PaymentReceiptV1` string.
    ///
    /// Rejects empty or `> 4 KiB` inputs, whitespace/control/non-ASCII chars,
    /// mixed case, unknown HRPs, plain BIP-173 Bech32 or corrupted checksums,
    /// non-canonical padding, cross-network HRP vs payload mismatches, unknown
    /// versions, trailing garbage bytes, and cryptographic integrity failures.
    pub fn from_bech32m(s: &str) -> Result<Self, WireError> {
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

        let receipt = Self::from_bytes(&payload.0)?;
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
        let receipt = Self::from_bech32m(s)?;
        if receipt.network != expected {
            return Err(WireError::UnsupportedNetwork(format!(
                "payment receipt network {} does not match expected network {}",
                receipt.network, expected
            )));
        }
        Ok(receipt)
    }
}

fn compute_receipt_mac(receipt: &PaymentReceiptV1) -> Result<[u8; 32], WireError> {
    let unsigned = receipt.encode_unsigned_fields()?;
    let mut msg = ZeroizingVec(Vec::with_capacity(DOMAIN_RECEIPT_MAC.len() + unsigned.0.len()));
    msg.0.extend_from_slice(DOMAIN_RECEIPT_MAC);
    msg.0.extend_from_slice(&unsigned.0);
    Ok(hmac_sha256(&receipt.receipt_proof_key, &msg.0))
}

/// Verify a [`PaymentReceiptV1`] against an expected on-chain `expected_note_commitment`
/// and an optional sender/self-audit [`OutgoingViewingKey`].
///
/// Checks performed (all cryptographic comparisons in constant time):
/// 1. Canonical wire and field bounds (`version == 1`, `property_id >= 1`,
///    `1 <= amount <= i64::MAX`, non-zero 32-byte identifiers, strict UTF-8 / ASCII
///    and `<= 256 B` limits).
/// 2. If `disclosed_memo` is `Some(m)`, `hash_memo(m.as_bytes()) == receipt.memo_hash`.
/// 3. Recomputed `payment_commitment(property_id, amount, recipient_tag, note_rseed, memo_hash)`
///    equals both `receipt.note_commitment` and `expected_note_commitment`.
/// 4. Recomputed `receipt_mac` under `receipt.receipt_proof_key` equals `receipt.receipt_mac`.
/// 5. If `optional_ovk_check` is `Some(ovk)`, recomputed
///    `derive_receipt_proof_key(ovk, receipt.network, &receipt.txid, receipt.output_index)`
///    equals `receipt.receipt_proof_key`.
pub fn verify_payment_receipt(
    receipt: &PaymentReceiptV1,
    expected_note_commitment: &[u8; 32],
    optional_ovk_check: Option<&OutgoingViewingKey>,
) -> Result<(), WireError> {
    receipt.validate_bounds()?;
    validate_non_zero_32("expected_note_commitment", expected_note_commitment)?;

    if let Some(ref m) = receipt.disclosed_memo {
        let computed_memo_hash = hash_memo(m.as_bytes());
        if !ct_eq_32(&computed_memo_hash, &receipt.memo_hash) {
            return Err(WireError::InvalidChecksum);
        }
    }

    let computed_cm = payment_commitment(
        receipt.property_id,
        receipt.amount,
        &receipt.recipient_tag,
        &receipt.note_rseed,
        &receipt.memo_hash,
    );
    if !ct_eq_32(&computed_cm, &receipt.note_commitment)
        || !ct_eq_32(&computed_cm, expected_note_commitment)
    {
        return Err(WireError::InvalidChecksum);
    }

    let expected_mac = compute_receipt_mac(receipt)?;
    if !ct_eq_32(&expected_mac, &receipt.receipt_mac) {
        return Err(WireError::InvalidChecksum);
    }

    if let Some(ovk) = optional_ovk_check {
        let expected_rpk = ZeroizingKey32(derive_receipt_proof_key(
            ovk,
            receipt.network,
            &receipt.txid,
            receipt.output_index,
        ));
        if !ct_eq_32(&expected_rpk.0, &receipt.receipt_proof_key) {
            return Err(WireError::InvalidChecksum);
        }
    }

    Ok(())
}

/// Verify a [`PaymentReceiptV1`] against a specific on-chain outpoint
/// `(expected_network, expected_txid, expected_output_index, expected_note_commitment)`
/// and optional `OVK`.
pub fn verify_payment_receipt_for_outpoint(
    receipt: &PaymentReceiptV1,
    expected_network: UnifiedNetwork,
    expected_txid: &[u8; 32],
    expected_output_index: u32,
    expected_note_commitment: &[u8; 32],
    optional_ovk_check: Option<&OutgoingViewingKey>,
) -> Result<(), WireError> {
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
    verify_payment_receipt(receipt, expected_note_commitment, optional_ovk_check)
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

    fn read_len_prefixed_utf8(&mut self, max_len: usize) -> Result<String, WireError> {
        let len = usize::from(self.read_u16_be()?);
        if len > max_len {
            return Err(WireError::PayloadTooLarge {
                size: len,
                max: max_len,
            });
        }
        let bytes = self.read_slice(len)?;
        std::str::from_utf8(bytes)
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
