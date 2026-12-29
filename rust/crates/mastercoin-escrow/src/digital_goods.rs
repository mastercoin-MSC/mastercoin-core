//! Track 2: Atomic Digital-Goods Fair Exchange (Zero Escrow Needed).
//!
//! Enables 1-transaction non-custodial purchase of digital goods over Mastercoin Class C
//! Type-0 `SimpleSend` using multiplicative `secp256k1` ECDSA adaptor signatures (`T = t * G`)
//! with Chaum-Pedersen DLEQ proofs — requiring **zero 2-of-3 multisig escrow**, **zero human
//! arbiters**, and **1 L1 transaction instead of 2**:
//!
//! 1. **`DigitalGoodKind::VerifiableScalarLicense`** — *Zero-trust mathematical fair exchange*:
//!    The digital good IS the discrete-log activation scalar `t` (`T = t * G`) bound to a
//!    seller-signed [`LicenseGrantTerms`]. Before signing the adaptor payment, the buyer verifies
//!    [`DigitalGoodsOffer::verify_before_payment`], which proves mathematically that *any* scalar
//!    `t` satisfying `t * G == adaptor_point_t` yields an offline-verifiable
//!    [`ActivatedDigitalLicense`] ([`verify_activated_license`]). Neither buyer nor seller can
//!    cheat even on trade #1 with zero reputation.
//! 2. **`DigitalGoodKind::KeyCommittedPayload`** — *Key-committed AEAD payload with objective
//!    non-interactive fraud proofs*:
//!    Arbitrary encrypted digital payload (`1..=65_536` bytes) encrypted under `t` via
//!    domain-separated `HMAC-SHA256` counter-mode stream + Encrypt-then-MAC (`HMAC-SHA256`), with
//!    both `ciphertext_sha256` (full envelope commitment) and `plaintext_sha256` signed inside
//!    [`DigitalGoodsOffer`]. When the seller settles on-chain and reveals `t`, [`unlock_digital_good`]
//!    either recovers the exact hash-verified plaintext or emits an irrefutable, third-party
//!    verifiable [`DigitalGoodFraudProof`] ([`verify_digital_good_fraud_proof`]) for automatic
//!    Web-of-Trust slashing/banning — while making it cryptographically impossible for a malicious
//!    buyer to frame an honest seller.

use std::collections::HashSet;

use mastercoin_tx::builder::{SpendingKind, UtxoInput};
use mastercoin_tx::crypto::{
    ecdsa_adaptor_decrypt, ecdsa_adaptor_extract, ecdsa_adaptor_sign, ecdsa_adaptor_verify,
    secp_point_from_scalar, tagged_hash, validate_compressed_pubkey, verify_ecdsa_der,
    EcdsaAdaptorSig, SecretKey,
};
use mastercoin_tx::sighash::{
    bip143_p2wpkh_sighash, sign_p2pkh_input, sign_p2sh_p2wpkh_input, sign_p2tr_keypath_input,
    sign_p2wpkh_input, try_legacy_p2pkh_sighash, PrevOut, SIGHASH_ALL,
};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::dust::{
    get_dust_threshold, omni_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
};
use mastercoin_wire::hash::{hash160, hmac_sha256, sha256};
use mastercoin_wire::hex;
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::pq_hash::ct_eq_32;
use mastercoin_wire::script::{
    omni_class_c_script, p2pkh_script_pubkey, p2sh_p2wpkh_redeem_script, p2sh_p2wpkh_script_sig,
    p2sh_script_pubkey, p2tr_script_pubkey, p2wpkh_script_pubkey, parse_omni_class_c_script, OP_0,
    OP_PUSHDATA1, OP_PUSHDATA2, OP_PUSHDATA4, OP_RETURN,
};
use mastercoin_wire::tx::{Transaction, TxIn, TxOut, DEFAULT_SEQUENCE, MAX_MONEY_SATS};
use mastercoin_wire::vsize::{estimate_vsize, output_size_for_script};

/// Domain separator for seller-signed [`DigitalGoodsOffer`] preimages.
pub const DIGITAL_GOODS_OFFER_DOMAIN: &[u8] = b"Mastercoin:DigitalGoodsOffer:v1\0";

/// Domain separator for injective [`DigitalGoodCiphertext::sha256`] envelope commitments.
pub const DIGITAL_GOOD_CIPHERTEXT_HASH_DOMAIN: &[u8] = b"Mastercoin:DigitalGoodCiphertext:v1\0";

/// Domain separator for Encrypt-then-MAC authentication tags over [`DigitalGoodCiphertext`].
pub const DIGITAL_GOOD_CIPHERTEXT_MAC_DOMAIN: &[u8] = b"Mastercoin:DigitalGoodAEAD:MAC:v1\0";

const DIGITAL_GOOD_ENC_KEY_DOMAIN: &[u8] = b"Mastercoin:DigitalGoodAEAD:EncKey:v1\0";
const DIGITAL_GOOD_MAC_KEY_DOMAIN: &[u8] = b"Mastercoin:DigitalGoodAEAD:MacKey:v1\0";
const DIGITAL_GOOD_STREAM_DOMAIN: &[u8] = b"Mastercoin:DigitalGoodAEAD:Stream:v1\0";
const DIGITAL_GOOD_LISTING_ID_TAG: &str = "Mastercoin:DigitalGoodsListingId:v1";

/// Supported wire version for [`DigitalGoodCiphertext`].
pub const DIGITAL_GOOD_CIPHERTEXT_VERSION: u8 = 1;

/// Maximum plaintext / ciphertext payload size (`64 KiB`) for [`DigitalGoodKind::KeyCommittedPayload`].
pub const MAX_DIGITAL_GOOD_PLAINTEXT_BYTES: usize = 65_536;

/// Maximum UTF-8 byte length of [`LicenseGrantTerms::product_id`].
pub const MAX_LICENSE_PRODUCT_ID_BYTES: usize = 256;

/// Maximum UTF-8 byte length of [`LicenseGrantTerms::tier`].
pub const MAX_LICENSE_TIER_BYTES: usize = 128;

/// Maximum number of auxiliary fee-payer UTXOs (`vin[1..]`) accepted per purchase transaction.
pub const MAX_EXTRA_FEE_INPUTS: usize = 64;

/// Bitcoin consensus maximum script byte length (`MAX_SCRIPT_SIZE` in `src/script/script.h`).
pub const MAX_SCRIPT_SIZE: usize = 10_000;

/// Omni consensus signed 64-bit token amount ceiling (`MAX_INT_8_BYTES`).
const MAX_INT_8_BYTES: u64 = i64::MAX as u64;

/// Mainnet Exodus HASH160 (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`).
const EXODUS_MAINNET_PKH: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];

/// Testnet / regtest Exodus HASH160 (`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
const EXODUS_TESTNET_PKH: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| b == 0)
}

fn network_tag_byte(network: Network) -> u8 {
    match network {
        Network::Mainnet => 0x00,
        Network::Testnet => 0x01,
        Network::Regtest => 0x02,
    }
}

fn encode_address_injective(out: &mut Vec<u8>, addr: &Address) {
    out.push(network_tag_byte(addr.network));
    match addr.kind {
        AddressKind::P2pkh(ref h) => {
            out.push(0x01);
            out.extend_from_slice(h);
        }
        AddressKind::P2sh(ref h) => {
            out.push(0x02);
            out.extend_from_slice(h);
        }
        AddressKind::P2wpkh(ref h) => {
            out.push(0x03);
            out.extend_from_slice(h);
        }
        AddressKind::P2wsh(ref h) => {
            out.push(0x04);
            out.extend_from_slice(h);
        }
        AddressKind::P2tr(ref x) => {
            out.push(0x05);
            out.extend_from_slice(x);
        }
    }
}

fn is_exodus_address(addr: &Address) -> bool {
    match addr.kind {
        AddressKind::P2pkh(h) => h == EXODUS_MAINNET_PKH || h == EXODUS_TESTNET_PKH,
        AddressKind::P2sh(_)
        | AddressKind::P2wpkh(_)
        | AddressKind::P2wsh(_)
        | AddressKind::P2tr(_) => false,
    }
}

fn validate_address_for_network(
    addr: &Address,
    network: Network,
    label: &str,
) -> Result<(), String> {
    let net_ok = if addr.is_witness() {
        addr.network == network
    } else {
        (addr.network == Network::Mainnet) == (network == Network::Mainnet)
    };
    if !net_ok {
        return Err(format!(
            "{} network {:?} is incompatible with offer network {:?}",
            label, addr.network, network
        ));
    }
    Ok(())
}

fn validate_class_c_recipient_address(
    addr: &Address,
    network: Network,
    label: &str,
) -> Result<(), String> {
    validate_address_for_network(addr, network, label)?;
    if is_exodus_address(addr) {
        return Err(format!(
            "{} must not be the Omni Exodus address (omnicored skips Exodus outputs during Class C reference selection)",
            label
        ));
    }
    if network == Network::Mainnet && addr.is_witness() {
        return Err(format!(
            "{} {} uses native SegWit/Taproot on Mainnet, which Omni v0.12.0.1 ignores during Class C reference selection (require P2PKH or P2SH)",
            label,
            addr.encode()
        ));
    }
    Ok(())
}

/// Deterministically derives a 32-byte `listing_id` from `(seller_pubkey, adaptor_point_t, nonce_salt)`
/// using `tagged_hash("Mastercoin:DigitalGoodsListingId:v1", ...)` for callers seeking collision-resistant IDs.
pub fn derive_digital_good_listing_id(
    seller_pubkey: &[u8; 33],
    adaptor_point_t: &[u8; 33],
    salt: &[u8; 32],
) -> Result<[u8; 32], String> {
    validate_compressed_pubkey(seller_pubkey)
        .map_err(|e| format!("invalid seller_pubkey: {}", e))?;
    validate_compressed_pubkey(adaptor_point_t)
        .map_err(|e| format!("invalid adaptor_point_t: {}", e))?;
    if is_all_zero(salt) {
        return Err("listing_id salt must be non-zero".to_string());
    }
    let mut pre = [0u8; 33 + 33 + 32];
    pre[0..33].copy_from_slice(seller_pubkey);
    pre[33..66].copy_from_slice(adaptor_point_t);
    pre[66..98].copy_from_slice(salt);
    Ok(tagged_hash(DIGITAL_GOOD_LISTING_ID_TAG, &pre))
}

/// Seller-signed entitlement terms for a zero-trust [`DigitalGoodKind::VerifiableScalarLicense`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseGrantTerms {
    /// Canonical product or entitlement identifier (`1..=MAX_LICENSE_PRODUCT_ID_BYTES` UTF-8 bytes).
    pub product_id: String,
    /// License tier / SKU name (`1..=MAX_LICENSE_TIER_BYTES` UTF-8 bytes).
    pub tier: String,
    /// Unix timestamp until which the activated license remains valid (`> 0`).
    pub valid_until_unix: u64,
    /// Optional compressed 33-byte `secp256k1` buyer identity key to bind the license non-transferably.
    pub buyer_binding_pubkey: Option<[u8; 33]>,
}

impl LicenseGrantTerms {
    /// Validates string bounds, control-character hygiene, expiration nonzero invariant, and
    /// optional compressed `secp256k1` buyer binding public key.
    pub fn validate(&self) -> Result<(), String> {
        if self.product_id.is_empty() || self.product_id.len() > MAX_LICENSE_PRODUCT_ID_BYTES {
            return Err(format!(
                "LicenseGrantTerms product_id length {} out of range 1..={}",
                self.product_id.len(),
                MAX_LICENSE_PRODUCT_ID_BYTES
            ));
        }
        if self.product_id.chars().any(|c| c.is_control()) {
            return Err(
                "LicenseGrantTerms product_id must not contain control characters".to_string(),
            );
        }
        if self.tier.is_empty() || self.tier.len() > MAX_LICENSE_TIER_BYTES {
            return Err(format!(
                "LicenseGrantTerms tier length {} out of range 1..={}",
                self.tier.len(),
                MAX_LICENSE_TIER_BYTES
            ));
        }
        if self.tier.chars().any(|c| c.is_control()) {
            return Err("LicenseGrantTerms tier must not contain control characters".to_string());
        }
        if self.valid_until_unix == 0 {
            return Err("LicenseGrantTerms valid_until_unix must be > 0".to_string());
        }
        if let Some(ref pk) = self.buyer_binding_pubkey {
            validate_compressed_pubkey(pk)
                .map_err(|e| format!("invalid buyer_binding_pubkey: {}", e))?;
        }
        Ok(())
    }

    fn encode_injective(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.product_id.len() as u32).to_be_bytes());
        out.extend_from_slice(self.product_id.as_bytes());
        out.extend_from_slice(&(self.tier.len() as u32).to_be_bytes());
        out.extend_from_slice(self.tier.as_bytes());
        out.extend_from_slice(&self.valid_until_unix.to_be_bytes());
        match self.buyer_binding_pubkey {
            None => out.push(0x00),
            Some(ref pk) => {
                out.push(0x01);
                out.extend_from_slice(pk);
            }
        }
    }
}

/// Fair-exchange mode for an atomic digital-goods listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigitalGoodKind {
    /// Zero-trust mathematical fair exchange: the discrete-log scalar `t` (`T = t * G`) IS the
    /// license activation key bound to seller-signed [`LicenseGrantTerms`].
    VerifiableScalarLicense(LicenseGrantTerms),
    /// Arbitrary encrypted digital file, software key, API token, or ticket committed by
    /// `(ciphertext_sha256, plaintext_sha256)` with objective [`DigitalGoodFraudProof`] accountability.
    KeyCommittedPayload {
        ciphertext_sha256: [u8; 32],
        plaintext_sha256: [u8; 32],
    },
}

/// Authenticated encrypted digital-good payload envelope (`Encrypt-then-MAC` over `HMAC-SHA256`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigitalGoodCiphertext {
    pub version: u8,
    pub listing_id: [u8; 32],
    pub adaptor_point_t: [u8; 33],
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

impl DigitalGoodCiphertext {
    /// Computes the injective domain-separated SHA-256 commitment over the entire ciphertext
    /// envelope (`version`, `listing_id`, `adaptor_point_t`, `nonce`, `ciphertext`, and `mac`),
    /// preventing any third party or buyer from mutating the MAC or header without changing
    /// `ciphertext_sha256`.
    pub fn sha256(&self) -> [u8; 32] {
        let mut buf =
            Vec::with_capacity(DIGITAL_GOOD_CIPHERTEXT_HASH_DOMAIN.len() + 1 + 32 + 33 + 16 + 8 + self.ciphertext.len() + 32);
        buf.extend_from_slice(DIGITAL_GOOD_CIPHERTEXT_HASH_DOMAIN);
        buf.push(self.version);
        buf.extend_from_slice(&self.listing_id);
        buf.extend_from_slice(&self.adaptor_point_t);
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(&(self.ciphertext.len() as u64).to_be_bytes());
        buf.extend_from_slice(&self.ciphertext);
        buf.extend_from_slice(&self.mac);
        sha256(&buf)
    }
}

fn derive_digital_good_aead_keys(
    adaptor_secret_t: &[u8; 32],
    listing_id: &[u8; 32],
    adaptor_point_t: &[u8; 33],
    nonce_16: &[u8; 16],
) -> ([u8; 32], [u8; 32]) {
    let mut enc_info =
        Vec::with_capacity(DIGITAL_GOOD_ENC_KEY_DOMAIN.len() + 32 + 33 + 16);
    enc_info.extend_from_slice(DIGITAL_GOOD_ENC_KEY_DOMAIN);
    enc_info.extend_from_slice(listing_id);
    enc_info.extend_from_slice(adaptor_point_t);
    enc_info.extend_from_slice(nonce_16);
    let k_enc = hmac_sha256(adaptor_secret_t, &enc_info);
    zeroize_bytes(&mut enc_info);

    let mut mac_info =
        Vec::with_capacity(DIGITAL_GOOD_MAC_KEY_DOMAIN.len() + 32 + 33 + 16);
    mac_info.extend_from_slice(DIGITAL_GOOD_MAC_KEY_DOMAIN);
    mac_info.extend_from_slice(listing_id);
    mac_info.extend_from_slice(adaptor_point_t);
    mac_info.extend_from_slice(nonce_16);
    let k_mac = hmac_sha256(adaptor_secret_t, &mac_info);
    zeroize_bytes(&mut mac_info);

    (k_enc, k_mac)
}

fn xor_digital_good_keystream(
    k_enc: &[u8; 32],
    listing_id: &[u8; 32],
    adaptor_point_t: &[u8; 33],
    nonce_16: &[u8; 16],
    input: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let prefix_len = DIGITAL_GOOD_STREAM_DOMAIN.len() + 32 + 33 + 16;
    let mut block_in = vec![0u8; prefix_len + 4];
    let dom_len = DIGITAL_GOOD_STREAM_DOMAIN.len();
    block_in[0..dom_len].copy_from_slice(DIGITAL_GOOD_STREAM_DOMAIN);
    block_in[dom_len..dom_len + 32].copy_from_slice(listing_id);
    block_in[dom_len + 32..dom_len + 65].copy_from_slice(adaptor_point_t);
    block_in[dom_len + 65..prefix_len].copy_from_slice(nonce_16);

    for (chunk_idx, chunk) in input.chunks(32).enumerate() {
        block_in[prefix_len..prefix_len + 4]
            .copy_from_slice(&(chunk_idx as u32).to_be_bytes());
        let mut ks = hmac_sha256(k_enc, &block_in);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        zeroize_bytes(&mut ks);
    }
    zeroize_bytes(&mut block_in);
    out
}

fn compute_digital_good_mac(
    k_mac: &[u8; 32],
    version: u8,
    listing_id: &[u8; 32],
    adaptor_point_t: &[u8; 33],
    nonce_16: &[u8; 16],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(
        DIGITAL_GOOD_CIPHERTEXT_MAC_DOMAIN.len() + 1 + 32 + 33 + 16 + 4 + ciphertext.len(),
    );
    pre.extend_from_slice(DIGITAL_GOOD_CIPHERTEXT_MAC_DOMAIN);
    pre.push(version);
    pre.extend_from_slice(listing_id);
    pre.extend_from_slice(adaptor_point_t);
    pre.extend_from_slice(nonce_16);
    pre.extend_from_slice(&(ciphertext.len() as u32).to_be_bytes());
    pre.extend_from_slice(ciphertext);
    hmac_sha256(k_mac, &pre)
}

/// Encrypts a digital-good payload (`1..=MAX_DIGITAL_GOOD_PLAINTEXT_BYTES`) under the one-time
/// adaptor scalar `adaptor_secret_t` (`T = t * G`) using domain-separated `HMAC-SHA256`
/// key derivation, counter-mode stream encryption, and Encrypt-then-MAC authentication.
///
/// Returns `(DigitalGoodCiphertext, adaptor_point_t)` and zeroizes temporary key material.
pub fn encrypt_digital_good_payload(
    adaptor_secret_t: &[u8; 32],
    listing_id: &[u8; 32],
    nonce_16: &[u8; 16],
    plaintext: &[u8],
) -> Result<(DigitalGoodCiphertext, [u8; 33]), String> {
    if is_all_zero(listing_id) {
        return Err("listing_id must be non-zero".to_string());
    }
    if is_all_zero(nonce_16) {
        return Err("nonce_16 must be non-zero".to_string());
    }
    if plaintext.is_empty() || plaintext.len() > MAX_DIGITAL_GOOD_PLAINTEXT_BYTES {
        return Err(format!(
            "digital good plaintext length {} out of range 1..={}",
            plaintext.len(),
            MAX_DIGITAL_GOOD_PLAINTEXT_BYTES
        ));
    }
    let adaptor_point_t = secp_point_from_scalar(adaptor_secret_t)
        .map_err(|e| format!("invalid adaptor_secret_t: {}", e))?;

    let (mut k_enc, mut k_mac) =
        derive_digital_good_aead_keys(adaptor_secret_t, listing_id, &adaptor_point_t, nonce_16);
    let ciphertext =
        xor_digital_good_keystream(&k_enc, listing_id, &adaptor_point_t, nonce_16, plaintext);
    let mac = compute_digital_good_mac(
        &k_mac,
        DIGITAL_GOOD_CIPHERTEXT_VERSION,
        listing_id,
        &adaptor_point_t,
        nonce_16,
        &ciphertext,
    );
    zeroize_bytes(&mut k_enc);
    zeroize_bytes(&mut k_mac);

    Ok((
        DigitalGoodCiphertext {
            version: DIGITAL_GOOD_CIPHERTEXT_VERSION,
            listing_id: *listing_id,
            adaptor_point_t,
            nonce: *nonce_16,
            ciphertext,
            mac,
        },
        adaptor_point_t,
    ))
}

/// Seller-signed atomic digital-goods offer committing to price, recipient, one-time adaptor
/// point `T = t * G`, and either [`LicenseGrantTerms`] or `(ciphertext_sha256, plaintext_sha256)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigitalGoodsOffer {
    pub listing_id: [u8; 32],
    pub seller_pubkey: [u8; 33],
    pub seller_receive_address: Address,
    pub network: Network,
    pub property_id: u32,
    pub price_atomic: u64,
    pub adaptor_point_t: [u8; 33],
    pub kind: DigitalGoodKind,
    pub expires_at_unix: u64,
    /// Strict BIP-66 low-S DER ECDSA signature by `seller_pubkey` over [`Self::signing_digest`].
    pub seller_signature: Vec<u8>,
}

impl DigitalGoodsOffer {
    /// Validates structural bounds, curve points, Class C recipient rules, and price bounds
    /// (independent of wall-clock time and signature bytes).
    pub fn validate_structure(&self) -> Result<(), String> {
        if is_all_zero(&self.listing_id) {
            return Err("DigitalGoodsOffer listing_id must be non-zero".to_string());
        }
        validate_compressed_pubkey(&self.seller_pubkey)
            .map_err(|e| format!("invalid seller_pubkey: {}", e))?;
        validate_compressed_pubkey(&self.adaptor_point_t)
            .map_err(|e| format!("invalid adaptor_point_t: {}", e))?;
        if self.adaptor_point_t == self.seller_pubkey {
            return Err(
                "adaptor_point_t must not equal seller_pubkey (would leak seller identity key upon settlement)"
                    .to_string(),
            );
        }
        validate_class_c_recipient_address(
            &self.seller_receive_address,
            self.network,
            "seller_receive_address",
        )?;
        if self.property_id == 0 {
            return Err("DigitalGoodsOffer property_id must be >= 1".to_string());
        }
        if self.price_atomic == 0 || self.price_atomic > MAX_INT_8_BYTES {
            return Err(format!(
                "DigitalGoodsOffer price_atomic {} out of Omni consensus range 1..={}",
                self.price_atomic, MAX_INT_8_BYTES
            ));
        }
        if self.expires_at_unix == 0 {
            return Err("DigitalGoodsOffer expires_at_unix must be > 0".to_string());
        }
        match self.kind {
            DigitalGoodKind::VerifiableScalarLicense(ref terms) => {
                terms.validate()?;
                if let Some(ref buyer_pk) = terms.buyer_binding_pubkey {
                    if *buyer_pk == self.seller_pubkey {
                        return Err(
                            "LicenseGrantTerms buyer_binding_pubkey must not equal seller_pubkey"
                                .to_string(),
                        );
                    }
                }
                if terms.valid_until_unix < self.expires_at_unix {
                    return Err(format!(
                        "LicenseGrantTerms valid_until_unix ({}) must be >= offer expires_at_unix ({})",
                        terms.valid_until_unix, self.expires_at_unix
                    ));
                }
            }
            DigitalGoodKind::KeyCommittedPayload {
                ref ciphertext_sha256,
                ref plaintext_sha256,
            } => {
                if is_all_zero(ciphertext_sha256) || is_all_zero(plaintext_sha256) {
                    return Err(
                        "KeyCommittedPayload ciphertext_sha256 and plaintext_sha256 must be non-zero"
                            .to_string(),
                    );
                }
            }
        }
        Ok(())
    }

    /// Computes the canonical, 1-to-1 injective signing digest under
    /// `b"Mastercoin:DigitalGoodsOffer:v1\0"`.
    pub fn signing_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(DIGITAL_GOODS_OFFER_DOMAIN);
        buf.extend_from_slice(&self.listing_id);
        buf.extend_from_slice(&self.seller_pubkey);
        buf.push(network_tag_byte(self.network));
        encode_address_injective(&mut buf, &self.seller_receive_address);
        buf.extend_from_slice(&self.property_id.to_be_bytes());
        buf.extend_from_slice(&self.price_atomic.to_be_bytes());
        buf.extend_from_slice(&self.adaptor_point_t);
        match self.kind {
            DigitalGoodKind::VerifiableScalarLicense(ref terms) => {
                buf.push(0x01);
                terms.encode_injective(&mut buf);
            }
            DigitalGoodKind::KeyCommittedPayload {
                ref ciphertext_sha256,
                ref plaintext_sha256,
            } => {
                buf.push(0x02);
                buf.extend_from_slice(ciphertext_sha256);
                buf.extend_from_slice(plaintext_sha256);
            }
        }
        buf.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        sha256(&buf)
    }

    /// Constructs and signs a [`DigitalGoodsOffer`] using `seller_sk`, self-verifying the
    /// resulting signature and all structural invariants before returning.
    #[allow(clippy::too_many_arguments)]
    pub fn create_signed(
        seller_sk: &SecretKey,
        listing_id: [u8; 32],
        seller_receive_address: Address,
        network: Network,
        property_id: u32,
        price_atomic: u64,
        adaptor_point_t: [u8; 33],
        kind: DigitalGoodKind,
        expires_at_unix: u64,
    ) -> Result<Self, String> {
        if !seller_sk.compressed {
            return Err("DigitalGoodsOffer requires a compressed seller SecretKey".to_string());
        }
        if (seller_sk.network == Network::Mainnet) != (network == Network::Mainnet) {
            return Err(format!(
                "seller_sk network {:?} is incompatible with offer network {:?}",
                seller_sk.network, network
            ));
        }
        let mut offer = Self {
            listing_id,
            seller_pubkey: seller_sk.compressed_pubkey(),
            seller_receive_address,
            network,
            property_id,
            price_atomic,
            adaptor_point_t,
            kind,
            expires_at_unix,
            seller_signature: Vec::new(),
        };
        offer.validate_structure()?;
        let digest = offer.signing_digest();
        offer.seller_signature = seller_sk.sign_ecdsa_der(&digest);
        if !offer.verify_signature()? {
            return Err("internal self-verify failed for DigitalGoodsOffer".to_string());
        }
        Ok(offer)
    }

    /// Validates structural bounds and verifies `seller_signature` against `seller_pubkey`
    /// without enforcing the wall-clock `expires_at_unix` purchase cutoff.
    pub fn verify_signature(&self) -> Result<bool, String> {
        self.validate_structure()?;
        let digest = self.signing_digest();
        verify_ecdsa_der(&self.seller_pubkey, &digest, &self.seller_signature)
    }

    /// Buyer pre-payment verification: validates all structural/Class-C rules, checks
    /// `now_unix < self.expires_at_unix` (and `now_unix < terms.valid_until_unix` for
    /// [`DigitalGoodKind::VerifiableScalarLicense`]), verifies `adaptor_point_t` is on-curve,
    /// and verifies `seller_signature`.
    pub fn verify_before_payment(&self, now_unix: u64) -> Result<(), String> {
        if !self.verify_signature()? {
            return Err("DigitalGoodsOffer seller ECDSA signature verification failed".to_string());
        }
        if now_unix >= self.expires_at_unix {
            return Err(format!(
                "DigitalGoodsOffer expired at {} (now_unix={})",
                self.expires_at_unix, now_unix
            ));
        }
        if let DigitalGoodKind::VerifiableScalarLicense(ref terms) = self.kind {
            if now_unix >= terms.valid_until_unix {
                return Err(format!(
                    "LicenseGrantTerms valid_until_unix ({}) has already passed (now_unix={})",
                    terms.valid_until_unix, now_unix
                ));
            }
        }
        Ok(())
    }

    /// Buyer pre-payment check for [`DigitalGoodKind::KeyCommittedPayload`] (enforced automatically
    /// by [`build_digital_good_purchase_tx`]): verifies [`Self::verify_before_payment`] AND confirms
    /// the downloaded [`DigitalGoodCiphertext`] matches `offer.ciphertext_sha256` and carries
    /// well-formed bounded header/payload fields before the buyer signs an adaptor payment.
    pub fn verify_ciphertext_before_payment(
        &self,
        ciphertext: &DigitalGoodCiphertext,
        now_unix: u64,
    ) -> Result<(), String> {
        self.verify_before_payment(now_unix)?;
        let DigitalGoodKind::KeyCommittedPayload {
            ref ciphertext_sha256,
            ..
        } = self.kind
        else {
            return Err(
                "verify_ciphertext_before_payment requires a KeyCommittedPayload offer".to_string(),
            );
        };
        if ciphertext.version != DIGITAL_GOOD_CIPHERTEXT_VERSION {
            return Err(format!(
                "unsupported DigitalGoodCiphertext version {}",
                ciphertext.version
            ));
        }
        if ciphertext.ciphertext.is_empty()
            || ciphertext.ciphertext.len() > MAX_DIGITAL_GOOD_PLAINTEXT_BYTES
        {
            return Err(format!(
                "DigitalGoodCiphertext payload length {} out of range 1..={}",
                ciphertext.ciphertext.len(),
                MAX_DIGITAL_GOOD_PLAINTEXT_BYTES
            ));
        }
        if is_all_zero(&ciphertext.nonce) {
            return Err("DigitalGoodCiphertext nonce must be non-zero".to_string());
        }
        if ciphertext.listing_id != self.listing_id {
            return Err("DigitalGoodCiphertext listing_id does not match offer".to_string());
        }
        if ciphertext.adaptor_point_t != self.adaptor_point_t {
            return Err("DigitalGoodCiphertext adaptor_point_t does not match offer".to_string());
        }
        if !ct_eq_32(&ciphertext.sha256(), ciphertext_sha256) {
            return Err(
                "DigitalGoodCiphertext SHA-256 does not match offer.ciphertext_sha256".to_string(),
            );
        }
        Ok(())
    }
}

/// Offline-verifiable software/API/media license activated atomically when the seller reveals
/// `activation_scalar_t` (`t * G == offer.adaptor_point_t`) on Bitcoin L1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivatedDigitalLicense {
    pub offer: DigitalGoodsOffer,
    pub activation_scalar_t: [u8; 32],
}

impl ActivatedDigitalLicense {
    /// Returns the seller's compressed 33-byte `secp256k1` public key.
    pub fn seller_pubkey(&self) -> &[u8; 33] {
        &self.offer.seller_pubkey
    }

    /// Returns the [`LicenseGrantTerms`] bound to this license.
    pub fn terms(&self) -> Result<&LicenseGrantTerms, String> {
        match self.offer.kind {
            DigitalGoodKind::VerifiableScalarLicense(ref terms) => Ok(terms),
            DigitalGoodKind::KeyCommittedPayload { .. } => {
                Err("ActivatedDigitalLicense wraps a non-license offer kind".to_string())
            }
        }
    }
}

/// Offline verifier for an [`ActivatedDigitalLicense`]: checks seller's ECDSA signature on the
/// underlying [`DigitalGoodsOffer`], verifies `activation_scalar_t * G == offer.adaptor_point_t`,
/// and checks `now_unix < terms.valid_until_unix` (note that an activated license remains valid
/// until `terms.valid_until_unix` even after the short purchase window `offer.expires_at_unix`
/// has closed).
pub fn verify_activated_license(
    license: &ActivatedDigitalLicense,
    now_unix: u64,
) -> Result<bool, String> {
    let DigitalGoodKind::VerifiableScalarLicense(ref terms) = license.offer.kind else {
        return Err(
            "verify_activated_license requires DigitalGoodKind::VerifiableScalarLicense"
                .to_string(),
        );
    };
    if !license.offer.verify_signature()? {
        return Ok(false);
    }
    let derived_point = secp_point_from_scalar(&license.activation_scalar_t)?;
    if derived_point != license.offer.adaptor_point_t {
        return Ok(false);
    }
    if now_unix >= terms.valid_until_unix {
        return Ok(false);
    }
    Ok(true)
}

/// Non-custodial 1-transaction Class C Type-0 `SimpleSend` purchase draft whose `vin[0]` is locked
/// for ECDSA adaptor signing under `adaptor_point_t` (`T = t * G`) while any auxiliary fee inputs
/// (`vin[1..]`) are already signed.
///
/// Contains **no secret keys** so it can be shared directly with the seller alongside the buyer's
/// [`EcdsaAdaptorSig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigitalGoodPurchaseDraft {
    pub listing_id: [u8; 32],
    pub network: Network,
    pub property_id: u32,
    pub price_atomic: u64,
    pub seller_receive_address: Address,
    pub adaptor_point_t: [u8; 33],
    pub buyer_pubkey: [u8; 33],
    pub vin0_kind: SpendingKind,
    pub vin0_value_sats: u64,
    pub vin0_sighash: [u8; 32],
    pub tx: Transaction,
    pub payload_hex: String,
    pub reference_sats: u64,
    pub change_sats: u64,
    pub fee_sats: u64,
    pub modeled_vsize: usize,
}

fn validate_vin0_kind_for_network(kind: SpendingKind, network: Network) -> Result<(), String> {
    match kind {
        SpendingKind::P2shP2wpkh | SpendingKind::P2pkh => Ok(()),
        SpendingKind::P2wpkh => {
            if network == Network::Mainnet {
                Err(
                    "SpendingKind::P2wpkh on vin[0] is rejected on Network::Mainnet (Omni Core v0.12.0.1 WITNESS_V0_BLOCK is unactivated on Mainnet and rejects native witness vin[0] with -109 while Bitcoin L1 would still reveal t; require P2shP2wpkh or P2pkh)"
                        .to_string(),
                )
            } else {
                Ok(())
            }
        }
        SpendingKind::P2tr => Err(
            "SpendingKind::P2tr is not supported on vin[0] for ECDSA adaptor digital-good purchases (use P2shP2wpkh, P2wpkh on Testnet/Regtest, or P2pkh)"
                .to_string(),
        ),
    }
}

fn derive_vin0_script_pubkey(
    kind: SpendingKind,
    buyer_pubkey: &[u8; 33],
) -> Result<Vec<u8>, String> {
    let pkh = hash160(buyer_pubkey);
    match kind {
        SpendingKind::P2shP2wpkh => {
            let redeem = p2sh_p2wpkh_redeem_script(&pkh);
            Ok(p2sh_script_pubkey(&hash160(&redeem)))
        }
        SpendingKind::P2wpkh => Ok(p2wpkh_script_pubkey(&pkh)),
        SpendingKind::P2pkh => Ok(p2pkh_script_pubkey(&pkh)),
        SpendingKind::P2tr => Err(
            "SpendingKind::P2tr is not supported on vin[0] for ECDSA adaptor digital-good purchases (use P2shP2wpkh, P2wpkh, or P2pkh)"
                .to_string(),
        ),
    }
}

fn derive_utxo_script_pubkey(u: &UtxoInput, idx: usize) -> Result<Vec<u8>, String> {
    let sk = u
        .secret_key
        .as_ref()
        .ok_or_else(|| format!("input[{}] is missing required secret_key", idx))?;
    match u.kind {
        SpendingKind::P2pkh => Ok(p2pkh_script_pubkey(&hash160(&sk.sec1_pubkey_bytes()))),
        SpendingKind::P2shP2wpkh => {
            if !sk.compressed {
                return Err(format!(
                    "input[{}] P2SH-P2WPKH requires a compressed secret key",
                    idx
                ));
            }
            let redeem = p2sh_p2wpkh_redeem_script(&hash160(&sk.compressed_pubkey()));
            Ok(p2sh_script_pubkey(&hash160(&redeem)))
        }
        SpendingKind::P2wpkh => {
            if !sk.compressed {
                return Err(format!(
                    "input[{}] P2WPKH requires a compressed secret key",
                    idx
                ));
            }
            Ok(p2wpkh_script_pubkey(&hash160(&sk.compressed_pubkey())))
        }
        SpendingKind::P2tr => {
            if !sk.compressed {
                return Err(format!(
                    "input[{}] P2TR requires a compressed secret key",
                    idx
                ));
            }
            Ok(p2tr_script_pubkey(&sk.taproot_output_xonly()))
        }
    }
}

fn compute_vin0_sighash(
    tx: &Transaction,
    vin0_kind: SpendingKind,
    buyer_pubkey: &[u8; 33],
    vin0_value_sats: u64,
) -> Result<[u8; 32], String> {
    if tx.inputs.is_empty() {
        return Err("purchase transaction has no inputs".to_string());
    }
    let pkh = hash160(buyer_pubkey);
    match vin0_kind {
        SpendingKind::P2shP2wpkh | SpendingKind::P2wpkh => {
            Ok(bip143_p2wpkh_sighash(tx, 0, &pkh, vin0_value_sats))
        }
        SpendingKind::P2pkh => try_legacy_p2pkh_sighash(tx, 0, &pkh),
        SpendingKind::P2tr => Err(
            "SpendingKind::P2tr is not supported on vin[0] for ECDSA adaptor settlement"
                .to_string(),
        ),
    }
}

impl DigitalGoodPurchaseDraft {
    /// Verifies internal structural, finality (`tx.version == 2`, `tx.lock_time == 0`,
    /// `DEFAULT_SEQUENCE`), Class-C output-layout, conservation, and `vin0_sighash` consistency so
    /// a seller can never be tricked by a spoofed `draft.vin0_sighash`, a non-final future
    /// `lock_time`, a Mainnet `-109` native-witness `vin[0]`, or a misrouted Class C output.
    pub fn validate_integrity(&self) -> Result<(), String> {
        if is_all_zero(&self.listing_id) {
            return Err("draft listing_id must be non-zero".to_string());
        }
        validate_compressed_pubkey(&self.buyer_pubkey)
            .map_err(|e| format!("invalid draft buyer_pubkey: {}", e))?;
        validate_compressed_pubkey(&self.adaptor_point_t)
            .map_err(|e| format!("invalid draft adaptor_point_t: {}", e))?;
        validate_vin0_kind_for_network(self.vin0_kind, self.network)?;
        validate_class_c_recipient_address(
            &self.seller_receive_address,
            self.network,
            "draft.seller_receive_address",
        )?;
        if self.property_id == 0 {
            return Err("draft property_id must be >= 1".to_string());
        }
        if self.price_atomic == 0 || self.price_atomic > MAX_INT_8_BYTES {
            return Err(format!(
                "draft price_atomic {} out of Omni consensus range 1..={}",
                self.price_atomic, MAX_INT_8_BYTES
            ));
        }
        if self.vin0_value_sats == 0 || self.vin0_value_sats > MAX_MONEY_SATS {
            return Err("draft vin0_value_sats out of range 1..=MAX_MONEY_SATS".to_string());
        }
        if self.fee_sats == 0 || self.fee_sats > MAX_MONEY_SATS {
            return Err(format!(
                "draft fee_sats {} out of range 1..={}",
                self.fee_sats, MAX_MONEY_SATS
            ));
        }
        if self.modeled_vsize == 0 {
            return Err("draft modeled_vsize must be > 0".to_string());
        }
        if self.tx.version != 2 {
            return Err(format!(
                "draft tx.version must be 2 (got {})",
                self.tx.version
            ));
        }
        if self.tx.lock_time != 0 {
            return Err(format!(
                "draft tx.lock_time must be 0 to prevent non-final future-locktime secret-leak attacks (got {})",
                self.tx.lock_time
            ));
        }
        if self.tx.inputs.is_empty() || self.tx.inputs.len() > 1 + MAX_EXTRA_FEE_INPUTS {
            return Err(format!(
                "draft input count {} out of range 1..={}",
                self.tx.inputs.len(),
                1 + MAX_EXTRA_FEE_INPUTS
            ));
        }
        if !self.tx.inputs.iter().all(|i| i.sequence == DEFAULT_SEQUENCE) {
            return Err(
                "all draft tx inputs must use DEFAULT_SEQUENCE (0xfffffffe) for immediate finality"
                    .to_string(),
            );
        }

        let mut seen = HashSet::with_capacity(self.tx.inputs.len());
        for (idx, inp) in self.tx.inputs.iter().enumerate() {
            if !seen.insert((inp.previous_output.txid, inp.previous_output.vout)) {
                return Err(format!("duplicate input outpoint at vin[{}]", idx));
            }
            if idx > 0 && inp.script_sig.is_empty() && inp.witness.is_empty() {
                return Err(format!(
                    "extra fee input vin[{}] must be pre-signed in purchase draft",
                    idx
                ));
            }
        }

        let vin0_spk = derive_vin0_script_pubkey(self.vin0_kind, &self.buyer_pubkey)?;
        let seller_spk = self.seller_receive_address.script_pubkey();
        if vin0_spk == seller_spk {
            return Err(
                "self-send rejected: buyer vin[0] scriptPubKey equals seller_receive_address"
                    .to_string(),
            );
        }

        match self.vin0_kind {
            SpendingKind::P2shP2wpkh => {
                let expected_ss = p2sh_p2wpkh_script_sig(&hash160(&self.buyer_pubkey));
                if self.tx.inputs[0].script_sig != expected_ss {
                    return Err(
                        "P2SH-P2WPKH vin[0] script_sig does not match buyer_pubkey redeemScript"
                            .to_string(),
                    );
                }
            }
            SpendingKind::P2wpkh | SpendingKind::P2pkh => {
                if !self.tx.inputs[0].script_sig.is_empty() {
                    return Err("unsigned vin[0] script_sig must be empty in draft".to_string());
                }
            }
            SpendingKind::P2tr => {
                return Err("SpendingKind::P2tr is not supported on vin[0]".to_string());
            }
        }
        if !self.tx.inputs[0].witness.is_empty() {
            return Err("unsigned vin[0] witness must be empty in draft".to_string());
        }

        if self.tx.outputs.len() != 2 && self.tx.outputs.len() != 3 {
            return Err(format!(
                "draft must have 2 or 3 outputs (got {})",
                self.tx.outputs.len()
            ));
        }
        if self.tx.outputs[0].value != 0 {
            return Err("draft vout[0] OP_RETURN value must be 0 sat".to_string());
        }
        let raw_payload = parse_omni_class_c_script(&self.tx.outputs[0].script_pubkey)
            .ok_or_else(|| "draft vout[0] is not a valid Omni Class C OP_RETURN".to_string())?;
        let canonical_op_ret =
            omni_class_c_script(raw_payload, true).map_err(|e| e.to_string())?;
        if self.tx.outputs[0].script_pubkey != canonical_op_ret {
            return Err(
                "draft vout[0] OP_RETURN scriptPubKey is not canonically push-encoded".to_string(),
            );
        }
        let expected_payload_hex = hex::encode(raw_payload);
        if self.payload_hex != expected_payload_hex {
            return Err(format!(
                "draft payload_hex ({}) does not match canonical lowercase Class C payload hex ({})",
                self.payload_hex, expected_payload_hex
            ));
        }
        let decoded = OmniPayload::decode(raw_payload)
            .map_err(|e| format!("invalid Omni payload in draft vout[0]: {}", e))?;
        if decoded
            != (OmniPayload::SimpleSend {
                property_id: self.property_id,
                amount: self.price_atomic,
            })
        {
            return Err("draft vout[0] Omni SimpleSend payload does not match draft terms".to_string());
        }

        let last_out = self.tx.outputs.last().expect("checked outputs len");
        let min_ref_dust =
            omni_dust_threshold(&seller_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
        if last_out.script_pubkey != seller_spk {
            return Err(
                "highest vout does not pay seller_receive_address (violates Omni Class C reference rule)"
                    .to_string(),
            );
        }
        if last_out.value < min_ref_dust || last_out.value > MAX_MONEY_SATS {
            return Err(format!(
                "highest vout value {} sat is below Omni dust threshold {} sat",
                last_out.value, min_ref_dust
            ));
        }
        if self.reference_sats != last_out.value {
            return Err(format!(
                "draft reference_sats ({}) does not match highest vout value ({})",
                self.reference_sats, last_out.value
            ));
        }

        if self.tx.outputs.len() == 3 {
            let change_out = &self.tx.outputs[1];
            if change_out.script_pubkey.is_empty()
                || change_out.script_pubkey[0] == OP_RETURN
                || change_out.script_pubkey.len() > MAX_SCRIPT_SIZE
            {
                return Err(
                    "buyer change output vout[1] must be a spendable non-OP_RETURN scriptPubKey"
                        .to_string(),
                );
            }
            if change_out.script_pubkey == seller_spk {
                return Err(
                    "buyer change output vout[1] must not equal seller_receive_address".to_string(),
                );
            }
            let min_change_dust = get_dust_threshold(
                &change_out.script_pubkey,
                DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB,
            );
            if change_out.value < min_change_dust || change_out.value > MAX_MONEY_SATS {
                return Err(format!(
                    "buyer change output vout[1] value {} sat is below relay dust {} sat",
                    change_out.value, min_change_dust
                ));
            }
            if self.change_sats != change_out.value {
                return Err(format!(
                    "draft change_sats ({}) does not match vout[1] value ({})",
                    self.change_sats, change_out.value
                ));
            }
        } else if self.change_sats != 0 {
            return Err(format!(
                "draft change_sats must be 0 when draft has 2 outputs (got {})",
                self.change_sats
            ));
        }

        let total_out: u64 = self
            .tx
            .outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.value))
            .ok_or_else(|| "draft output satoshi total overflow".to_string())?;
        if total_out > MAX_MONEY_SATS {
            return Err("draft output satoshi total exceeds MAX_MONEY_SATS".to_string());
        }
        let total_out_plus_fee = total_out
            .checked_add(self.fee_sats)
            .ok_or_else(|| "draft output + fee satoshi total overflow".to_string())?;
        if total_out_plus_fee > MAX_MONEY_SATS {
            return Err("draft output + fee satoshi total exceeds MAX_MONEY_SATS".to_string());
        }
        if self.tx.inputs.len() == 1 {
            if total_out_plus_fee != self.vin0_value_sats {
                return Err(format!(
                    "draft 1-input satoshi conservation mismatch: outputs ({}) + fee_sats ({}) != vin0_value_sats ({})",
                    total_out, self.fee_sats, self.vin0_value_sats
                ));
            }
        } else if total_out_plus_fee <= self.vin0_value_sats {
            return Err(format!(
                "draft multi-input satoshi total ({}) must exceed vin0_value_sats ({})",
                total_out_plus_fee, self.vin0_value_sats
            ));
        }

        let expected_sighash = compute_vin0_sighash(
            &self.tx,
            self.vin0_kind,
            &self.buyer_pubkey,
            self.vin0_value_sats,
        )?;
        if expected_sighash != self.vin0_sighash {
            return Err(
                "draft.vin0_sighash does not match recomputed vin[0] SIGHASH_ALL digest"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Verifies that a buyer-constructed [`DigitalGoodPurchaseDraft`] matches every commercial and
    /// cryptographic parameter of the seller's [`DigitalGoodsOffer`].
    pub fn verify_matches_offer(&self, offer: &DigitalGoodsOffer) -> Result<(), String> {
        if !offer.verify_signature()? {
            return Err("offer seller signature is invalid".to_string());
        }
        self.validate_integrity()?;
        if self.listing_id != offer.listing_id
            || self.network != offer.network
            || self.property_id != offer.property_id
            || self.price_atomic != offer.price_atomic
            || self.seller_receive_address != offer.seller_receive_address
            || self.adaptor_point_t != offer.adaptor_point_t
        {
            return Err("purchase draft terms do not match DigitalGoodsOffer".to_string());
        }
        if self.buyer_pubkey == offer.seller_pubkey {
            return Err("buyer_pubkey must not equal offer.seller_pubkey".to_string());
        }
        Ok(())
    }
}

/// Constructs a 1-transaction Omni Class C Type-0 `SimpleSend` purchase draft for `offer`.
///
/// - Enforces pre-payment offer & ciphertext commitment verification (`now_unix < offer.expires_at_unix`):
///   - When `offer.kind` is [`DigitalGoodKind::KeyCommittedPayload`], requires `ciphertext_opt = Some(ct)`
///     and verifies `offer.verify_ciphertext_before_payment(ct, now_unix)` (preventing seller
///     ciphertext-withholding or oversized ciphertext griefing before the buyer locks funds).
///   - When `offer.kind` is [`DigitalGoodKind::VerifiableScalarLicense`], requires `ciphertext_opt = None`
///     and verifies `offer.verify_before_payment(now_unix)`.
/// - Supports `SpendingKind::P2shP2wpkh` and `SpendingKind::P2pkh` on `vin[0]` on all networks, plus
///   `SpendingKind::P2wpkh` on `Network::Testnet` / `Network::Regtest` (explicitly rejecting
///   `SpendingKind::P2wpkh` on `Network::Mainnet` where Omni v0.12.0.1 rejects native witness `vin[0]`
///   with `-109`).
/// - Places `offer.seller_receive_address` at the **highest `vout`** (`vout[0] = OP_RETURN`,
///   optional `vout[1] = buyer_change_address`, `vout[last] = offer.seller_receive_address` with
///   `omni_dust_threshold`), rejects `ExodusAddress`, rejects native witness recipients on
///   `Network::Mainnet`, and rejects self-send collisions.
/// - Signs any `extra_fee_inputs` (`vin[1..]`), populates the deterministic `P2shP2wpkh`
///   redeemScript `script_sig` (`0x16 0x00 0x14 <20B hash160>`) on `vin[0]` when `P2shP2wpkh`,
///   and computes `vin0_sighash`.
pub fn build_digital_good_purchase_tx(
    offer: &DigitalGoodsOffer,
    ciphertext_opt: Option<&DigitalGoodCiphertext>,
    buyer_input: UtxoInput,
    extra_fee_inputs: Vec<UtxoInput>,
    buyer_change_address: Address,
    fee_rate_sat_vb: u64,
    now_unix: u64,
) -> Result<DigitalGoodPurchaseDraft, String> {
    match offer.kind {
        DigitalGoodKind::VerifiableScalarLicense(_) => {
            if ciphertext_opt.is_some() {
                return Err(
                    "VerifiableScalarLicense purchase must be called with ciphertext_opt = None"
                        .to_string(),
                );
            }
            offer.verify_before_payment(now_unix)?;
        }
        DigitalGoodKind::KeyCommittedPayload { .. } => {
            let ct = ciphertext_opt.ok_or_else(|| {
                "KeyCommittedPayload purchase requires ciphertext_opt = Some(&DigitalGoodCiphertext) before payment"
                    .to_string()
            })?;
            offer.verify_ciphertext_before_payment(ct, now_unix)?;
        }
    }
    if fee_rate_sat_vb == 0 {
        return Err("fee_rate_sat_vb must be >= 1".to_string());
    }
    if extra_fee_inputs.len() > MAX_EXTRA_FEE_INPUTS {
        return Err(format!(
            "extra_fee_inputs count {} exceeds MAX_EXTRA_FEE_INPUTS ({})",
            extra_fee_inputs.len(),
            MAX_EXTRA_FEE_INPUTS
        ));
    }

    validate_vin0_kind_for_network(buyer_input.kind, offer.network)?;
    validate_address_for_network(&buyer_change_address, offer.network, "buyer_change_address")?;

    let buyer_sk = buyer_input.secret_key.as_ref().ok_or_else(|| {
        "buyer_input requires secret_key (compressed pubkey derivation for vin[0])".to_string()
    })?;
    if !buyer_sk.compressed {
        return Err(
            "buyer_input secret_key must be compressed for ECDSA adaptor settlement".to_string(),
        );
    }
    if (buyer_sk.network == Network::Mainnet) != (offer.network == Network::Mainnet) {
        return Err(format!(
            "buyer_input key network {:?} is incompatible with offer network {:?}",
            buyer_sk.network, offer.network
        ));
    }
    let buyer_pubkey = buyer_sk.compressed_pubkey();
    if buyer_pubkey == offer.seller_pubkey {
        return Err("self-purchase rejected: buyer_pubkey equals offer.seller_pubkey".to_string());
    }
    if buyer_input.value_sats == 0 || buyer_input.value_sats > MAX_MONEY_SATS {
        return Err(format!(
            "buyer_input value_sats {} out of range 1..={}",
            buyer_input.value_sats, MAX_MONEY_SATS
        ));
    }

    let buyer_vin0_spk = derive_vin0_script_pubkey(buyer_input.kind, &buyer_pubkey)?;
    let seller_spk = offer.seller_receive_address.script_pubkey();
    let change_spk = buyer_change_address.script_pubkey();
    if buyer_vin0_spk == seller_spk {
        return Err(
            "self-send rejected: buyer_input address equals offer.seller_receive_address"
                .to_string(),
        );
    }
    if change_spk == seller_spk {
        return Err(
            "self-send rejected: buyer_change_address equals offer.seller_receive_address"
                .to_string(),
        );
    }

    let mut seen_outpoints = HashSet::with_capacity(1 + extra_fee_inputs.len());
    seen_outpoints.insert((buyer_input.outpoint.txid, buyer_input.outpoint.vout));
    let mut total_in = buyer_input.value_sats;
    let mut uncompressed_extra_vb = 0usize;

    for (i, fu) in extra_fee_inputs.iter().enumerate() {
        let idx = i + 1;
        if !seen_outpoints.insert((fu.outpoint.txid, fu.outpoint.vout)) {
            return Err(format!(
                "duplicate input outpoint {}:{} at vin[{}]",
                fu.outpoint.display_txid(),
                fu.outpoint.vout,
                idx
            ));
        }
        if fu.value_sats == 0 || fu.value_sats > MAX_MONEY_SATS {
            return Err(format!(
                "extra_fee_inputs[{}] value_sats {} out of range 1..={}",
                i, fu.value_sats, MAX_MONEY_SATS
            ));
        }
        let fee_sk = fu.secret_key.as_ref().ok_or_else(|| {
            format!(
                "extra_fee_inputs[{}] (vin[{}]) must carry secret_key for pre-signing",
                i, idx
            )
        })?;
        if (fee_sk.network == Network::Mainnet) != (offer.network == Network::Mainnet) {
            return Err(format!(
                "extra_fee_inputs[{}] key network {:?} is incompatible with offer network {:?}",
                i, fee_sk.network, offer.network
            ));
        }
        if fu.kind == SpendingKind::P2pkh && !fee_sk.compressed {
            uncompressed_extra_vb += 32;
        }
        let _ = derive_utxo_script_pubkey(fu, idx)?;
        total_in = total_in
            .checked_add(fu.value_sats)
            .ok_or_else(|| "input satoshi total overflow".to_string())?;
    }
    if total_in > MAX_MONEY_SATS {
        return Err(format!(
            "total input value {} sat exceeds MAX_MONEY_SATS ({})",
            total_in, MAX_MONEY_SATS
        ));
    }

    let payload = OmniPayload::SimpleSend {
        property_id: offer.property_id,
        amount: offer.price_atomic,
    };
    let payload_bytes = payload.encode();
    let payload_hex = hex::encode(&payload_bytes);
    let op_return_script =
        omni_class_c_script(&payload_bytes, true).map_err(|e| e.to_string())?;

    let reference_sats =
        omni_dust_threshold(&seller_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);
    let min_change_dust =
        get_dust_threshold(&change_spk, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB);

    let mut input_types = Vec::with_capacity(1 + extra_fee_inputs.len());
    input_types.push(buyer_input.kind.to_vsize_input_type());
    for fu in &extra_fee_inputs {
        input_types.push(fu.kind.to_vsize_input_type());
    }

    let op_ret_size = output_size_for_script(op_return_script.len());
    let change_size = output_size_for_script(change_spk.len());
    let ref_size = output_size_for_script(seller_spk.len());

    let with_change_sizes = [op_ret_size, change_size, ref_size];
    let vsize_with_change = estimate_vsize(&input_types, &with_change_sizes)
        .map_err(|e| e.to_string())?
        .checked_add(uncompressed_extra_vb)
        .ok_or_else(|| "vsize overflow".to_string())?;
    let fee_with_change = (vsize_with_change as u64)
        .checked_mul(fee_rate_sat_vb)
        .ok_or_else(|| "fee calculation overflow".to_string())?;
    let required_with_change = reference_sats
        .checked_add(fee_with_change)
        .and_then(|v| v.checked_add(min_change_dust))
        .ok_or_else(|| "required satoshi total overflow".to_string())?;

    let (outputs, change_sats, actual_fee, modeled_vsize) = if total_in >= required_with_change {
        let change = total_in
            .checked_sub(reference_sats)
            .and_then(|v| v.checked_sub(fee_with_change))
            .ok_or_else(|| "change calculation underflow".to_string())?;
        // vout[0] = OP_RETURN, vout[1] = buyer_change_address, vout[2] = seller_receive_address (highest vout)
        let outs = vec![
            TxOut {
                value: 0,
                script_pubkey: op_return_script,
            },
            TxOut {
                value: change,
                script_pubkey: change_spk,
            },
            TxOut {
                value: reference_sats,
                script_pubkey: seller_spk,
            },
        ];
        (outs, change, fee_with_change, vsize_with_change)
    } else {
        let no_change_sizes = [op_ret_size, ref_size];
        let vsize_no_change = estimate_vsize(&input_types, &no_change_sizes)
            .map_err(|e| e.to_string())?
            .checked_add(uncompressed_extra_vb)
            .ok_or_else(|| "vsize overflow".to_string())?;
        let min_fee_no_change = (vsize_no_change as u64)
            .checked_mul(fee_rate_sat_vb)
            .ok_or_else(|| "fee calculation overflow".to_string())?;
        let required_no_change = reference_sats
            .checked_add(min_fee_no_change)
            .ok_or_else(|| "required satoshi total overflow".to_string())?;
        if total_in < required_no_change {
            return Err(format!(
                "insufficient funds for digital-good purchase: total_in={} sat, required={} sat (ref={} + fee={} at {} sat/vB for {} vB)",
                total_in, required_no_change, reference_sats, min_fee_no_change, fee_rate_sat_vb, vsize_no_change
            ));
        }
        let fee = total_in
            .checked_sub(reference_sats)
            .ok_or_else(|| "fee calculation underflow".to_string())?;
        let outs = vec![
            TxOut {
                value: 0,
                script_pubkey: op_return_script,
            },
            TxOut {
                value: reference_sats,
                script_pubkey: seller_spk,
            },
        ];
        (outs, 0, fee, vsize_no_change)
    };

    let mut inputs = Vec::with_capacity(1 + extra_fee_inputs.len());
    inputs.push(TxIn {
        previous_output: buyer_input.outpoint.clone(),
        script_sig: Vec::new(),
        sequence: DEFAULT_SEQUENCE,
        witness: Vec::new(),
    });
    for fu in &extra_fee_inputs {
        inputs.push(TxIn {
            previous_output: fu.outpoint.clone(),
            script_sig: Vec::new(),
            sequence: DEFAULT_SEQUENCE,
            witness: Vec::new(),
        });
    }

    let mut tx = Transaction {
        version: 2,
        inputs,
        outputs,
        lock_time: 0,
    };

    let has_p2tr_fee_input = extra_fee_inputs
        .iter()
        .any(|u| u.kind == SpendingKind::P2tr);
    let prevouts = if has_p2tr_fee_input {
        let mut p = Vec::with_capacity(1 + extra_fee_inputs.len());
        p.push(PrevOut {
            value_sats: buyer_input.value_sats,
            script_pubkey: buyer_vin0_spk,
        });
        for (i, fu) in extra_fee_inputs.iter().enumerate() {
            p.push(PrevOut {
                value_sats: fu.value_sats,
                script_pubkey: derive_utxo_script_pubkey(fu, i + 1)?,
            });
        }
        Some(p)
    } else {
        None
    };

    for (i, fu) in extra_fee_inputs.iter().enumerate() {
        let idx = i + 1;
        let sk = fu.secret_key.as_ref().expect("checked secret_key");
        match fu.kind {
            SpendingKind::P2shP2wpkh => sign_p2sh_p2wpkh_input(&mut tx, idx, fu.value_sats, sk)?,
            SpendingKind::P2wpkh => sign_p2wpkh_input(&mut tx, idx, fu.value_sats, sk)?,
            SpendingKind::P2pkh => sign_p2pkh_input(&mut tx, idx, sk)?,
            SpendingKind::P2tr => {
                sign_p2tr_keypath_input(&mut tx, idx, prevouts.as_ref().unwrap(), sk)?
            }
        }
    }

    if buyer_input.kind == SpendingKind::P2shP2wpkh {
        tx.inputs[0].script_sig = p2sh_p2wpkh_script_sig(&hash160(&buyer_pubkey));
    }

    let vin0_sighash =
        compute_vin0_sighash(&tx, buyer_input.kind, &buyer_pubkey, buyer_input.value_sats)?;

    let draft = DigitalGoodPurchaseDraft {
        listing_id: offer.listing_id,
        network: offer.network,
        property_id: offer.property_id,
        price_atomic: offer.price_atomic,
        seller_receive_address: offer.seller_receive_address.clone(),
        adaptor_point_t: offer.adaptor_point_t,
        buyer_pubkey,
        vin0_kind: buyer_input.kind,
        vin0_value_sats: buyer_input.value_sats,
        vin0_sighash,
        tx,
        payload_hex,
        reference_sats,
        change_sats,
        fee_sats: actual_fee,
        modeled_vsize,
    };
    draft.validate_integrity()?;
    Ok(draft)
}

/// Produces the buyer's deterministic `secp256k1` ECDSA adaptor pre-signature + DLEQ proof over
/// `draft.vin0_sighash` encrypted under `draft.adaptor_point_t`.
pub fn buyer_sign_purchase_adaptor(
    draft: &DigitalGoodPurchaseDraft,
    buyer_sk: &SecretKey,
) -> Result<EcdsaAdaptorSig, String> {
    if !buyer_sk.compressed {
        return Err("buyer_sk must be compressed".to_string());
    }
    draft.validate_integrity()?;
    if buyer_sk.compressed_pubkey() != draft.buyer_pubkey {
        return Err("buyer_sk public key does not match draft.buyer_pubkey".to_string());
    }
    ecdsa_adaptor_sign(buyer_sk, &draft.vin0_sighash, &draft.adaptor_point_t)
}

/// Seller settlement step: verifies `offer.verify_before_payment(now_unix)` and
/// `draft.verify_matches_offer(offer)`, verifies the buyer's [`EcdsaAdaptorSig`] + Chaum-Pedersen
/// DLEQ proof, decrypts it with `adaptor_secret_t` into a strict BIP-66 low-S DER signature +
/// `SIGHASH_ALL`, attaches `vin[0]` witness/`script_sig`, and returns the immediately-final
/// broadcast-ready [`Transaction`].
///
/// Broadcasting this transaction on Bitcoin L1 atomically pays the seller AND reveals `t` to the
/// buyer via [`buyer_extract_secret_from_settled_tx`].
pub fn seller_verify_and_settle_purchase(
    offer: &DigitalGoodsOffer,
    draft: &DigitalGoodPurchaseDraft,
    adaptor_sig: &EcdsaAdaptorSig,
    adaptor_secret_t: &[u8; 32],
    now_unix: u64,
) -> Result<Transaction, String> {
    offer.verify_before_payment(now_unix)?;
    draft.verify_matches_offer(offer)?;
    if !ecdsa_adaptor_verify(
        &draft.buyer_pubkey,
        &draft.vin0_sighash,
        &draft.adaptor_point_t,
        adaptor_sig,
    )? {
        return Err("buyer ECDSA adaptor signature failed verification".to_string());
    }

    let der = ecdsa_adaptor_decrypt(
        &draft.buyer_pubkey,
        &draft.vin0_sighash,
        &draft.adaptor_point_t,
        adaptor_sig,
        adaptor_secret_t,
    )?;
    if !verify_ecdsa_der(&draft.buyer_pubkey, &draft.vin0_sighash, &der)? {
        return Err("decrypted ECDSA DER signature failed self-verification".to_string());
    }

    let mut sig_with_hashtype = Vec::with_capacity(der.len() + 1);
    sig_with_hashtype.extend_from_slice(&der);
    sig_with_hashtype.push(SIGHASH_ALL as u8);

    let mut settled_tx = draft.tx.clone();
    match draft.vin0_kind {
        SpendingKind::P2shP2wpkh => {
            settled_tx.inputs[0].script_sig =
                p2sh_p2wpkh_script_sig(&hash160(&draft.buyer_pubkey));
            settled_tx.inputs[0].witness = vec![sig_with_hashtype, draft.buyer_pubkey.to_vec()];
        }
        SpendingKind::P2wpkh => {
            settled_tx.inputs[0].script_sig.clear();
            settled_tx.inputs[0].witness = vec![sig_with_hashtype, draft.buyer_pubkey.to_vec()];
        }
        SpendingKind::P2pkh => {
            let mut script_sig = Vec::with_capacity(1 + sig_with_hashtype.len() + 1 + 33);
            script_sig.push(sig_with_hashtype.len() as u8);
            script_sig.extend_from_slice(&sig_with_hashtype);
            script_sig.push(33u8);
            script_sig.extend_from_slice(&draft.buyer_pubkey);
            settled_tx.inputs[0].script_sig = script_sig;
            settled_tx.inputs[0].witness.clear();
        }
        SpendingKind::P2tr => {
            return Err("SpendingKind::P2tr is not supported on vin[0]".to_string());
        }
    }

    Ok(settled_tx)
}

/// Parses all data push operands from a legacy Bitcoin `scriptSig` (`<= MAX_SCRIPT_SIZE`),
/// tolerating non-minimal `OP_PUSHDATA1/2/4` encodings and interspersed single-byte non-push
/// opcodes (`0x4f..=0xff`, e.g. `<dummy> OP_DROP` or `OP_NOP`) that are valid under Bitcoin
/// block consensus on legacy `P2PKH` inputs.
fn parse_script_pushes_allow_opcodes(script: &[u8]) -> Result<Vec<&[u8]>, String> {
    if script.len() > MAX_SCRIPT_SIZE {
        return Err(format!(
            "settled_tx vin[0] script_sig length {} exceeds MAX_SCRIPT_SIZE ({})",
            script.len(),
            MAX_SCRIPT_SIZE
        ));
    }
    let mut pos = 0usize;
    let mut pushes = Vec::new();
    while pos < script.len() {
        let op = script[pos];
        pos += 1;
        match op {
            OP_0 => {
                pushes.push(&[][..]);
            }
            0x01..=0x4b => {
                let len = op as usize;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| "script_sig direct push length overflow".to_string())?;
                if end > script.len() {
                    return Err("script_sig direct push truncated past end of script".to_string());
                }
                pushes.push(&script[pos..end]);
                pos = end;
            }
            OP_PUSHDATA1 => {
                if pos + 1 > script.len() {
                    return Err("script_sig OP_PUSHDATA1 missing 1-byte length".to_string());
                }
                let len = script[pos] as usize;
                pos += 1;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| "script_sig OP_PUSHDATA1 length overflow".to_string())?;
                if end > script.len() {
                    return Err("script_sig OP_PUSHDATA1 payload truncated".to_string());
                }
                pushes.push(&script[pos..end]);
                pos = end;
            }
            OP_PUSHDATA2 => {
                if pos + 2 > script.len() {
                    return Err("script_sig OP_PUSHDATA2 missing 2-byte length".to_string());
                }
                let len = u16::from_le_bytes([script[pos], script[pos + 1]]) as usize;
                pos += 2;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| "script_sig OP_PUSHDATA2 length overflow".to_string())?;
                if end > script.len() {
                    return Err("script_sig OP_PUSHDATA2 payload truncated".to_string());
                }
                pushes.push(&script[pos..end]);
                pos = end;
            }
            OP_PUSHDATA4 => {
                if pos + 4 > script.len() {
                    return Err("script_sig OP_PUSHDATA4 missing 4-byte length".to_string());
                }
                let len = u32::from_le_bytes([
                    script[pos],
                    script[pos + 1],
                    script[pos + 2],
                    script[pos + 3],
                ]) as usize;
                pos += 4;
                let end = pos
                    .checked_add(len)
                    .ok_or_else(|| "script_sig OP_PUSHDATA4 length overflow".to_string())?;
                if end > script.len() {
                    return Err("script_sig OP_PUSHDATA4 payload truncated".to_string());
                }
                pushes.push(&script[pos..end]);
                pos = end;
            }
            0x4f..=0xff => {
                // Single-byte non-data opcodes (OP_1NEGATE, OP_1..OP_16, OP_NOP, OP_DROP, ...).
            }
        }
    }
    Ok(pushes)
}

/// Extracts the seller's discrete-log secret `t` (`T = t * G`) from a settled on-chain/mempool
/// purchase transaction by matching `settled_tx` against `draft`, parsing the published `vin[0]`
/// BIP-66 DER signature (`SIGHASH_ALL`), and running [`ecdsa_adaptor_extract`].
///
/// Survives both:
/// - **High-S `(r, n - s)` ECDSA block-consensus malleability** on witness and legacy inputs
///   (extracting directly via [`ecdsa_adaptor_extract`], which decodes strict BIP-66 DER, checks
///   `r == expected_r` and `0 < s < n`, tests both `±t_cand mod n`, and verifies
///   `extracted_t * G == draft.adaptor_point_t`), and
/// - **Legacy `P2PKH` `scriptSig` block-consensus malleability** (non-minimal `OP_PUSHDATA1/2/4`
///   pushes and extra opcodes such as `<dummy> OP_DROP`).
pub fn buyer_extract_secret_from_settled_tx(
    draft: &DigitalGoodPurchaseDraft,
    adaptor_sig: &EcdsaAdaptorSig,
    settled_tx: &Transaction,
) -> Result<[u8; 32], String> {
    draft.validate_integrity()?;
    if !ecdsa_adaptor_verify(
        &draft.buyer_pubkey,
        &draft.vin0_sighash,
        &draft.adaptor_point_t,
        adaptor_sig,
    )? {
        return Err("adaptor_sig failed verification against draft".to_string());
    }
    if settled_tx.version != draft.tx.version || settled_tx.lock_time != draft.tx.lock_time {
        return Err("settled_tx version or lock_time does not match draft".to_string());
    }
    if settled_tx.inputs.len() != draft.tx.inputs.len() {
        return Err("settled_tx input count does not match draft".to_string());
    }
    for (i, (s_in, d_in)) in settled_tx
        .inputs
        .iter()
        .zip(draft.tx.inputs.iter())
        .enumerate()
    {
        if s_in.previous_output != d_in.previous_output || s_in.sequence != d_in.sequence {
            return Err(format!(
                "settled_tx input[{}] outpoint or sequence does not match draft",
                i
            ));
        }
    }
    if settled_tx.outputs != draft.tx.outputs {
        return Err("settled_tx outputs do not match draft.tx outputs".to_string());
    }

    let vin0 = &settled_tx.inputs[0];
    match draft.vin0_kind {
        SpendingKind::P2shP2wpkh | SpendingKind::P2wpkh => {
            if draft.vin0_kind == SpendingKind::P2shP2wpkh {
                let expected_ss = p2sh_p2wpkh_script_sig(&hash160(&draft.buyer_pubkey));
                if vin0.script_sig != expected_ss {
                    return Err("settled_tx P2SH-P2WPKH vin[0] script_sig mismatch".to_string());
                }
            } else if !vin0.script_sig.is_empty() {
                return Err("settled_tx P2WPKH vin[0] script_sig must be empty".to_string());
            }
            if vin0.witness.len() != 2 || vin0.witness[1].as_slice() != draft.buyer_pubkey {
                return Err("settled_tx witness vin[0] stack malformed".to_string());
            }
            let sig_with_hashtype = &vin0.witness[0];
            if !(9..=73).contains(&sig_with_hashtype.len()) {
                return Err(format!(
                    "vin[0] witness signature length {} out of BIP-66 + hashtype range 9..=73",
                    sig_with_hashtype.len()
                ));
            }
            if sig_with_hashtype.last() != Some(&(SIGHASH_ALL as u8)) {
                return Err(format!(
                    "unexpected vin[0] witness sighash byte 0x{:02x} (expected SIGHASH_ALL 0x01)",
                    sig_with_hashtype[sig_with_hashtype.len() - 1]
                ));
            }
            let der_sig = &sig_with_hashtype[..sig_with_hashtype.len() - 1];
            ecdsa_adaptor_extract(adaptor_sig, der_sig, &draft.adaptor_point_t)
        }
        SpendingKind::P2pkh => {
            if !vin0.witness.is_empty() {
                return Err("settled_tx P2PKH vin[0] witness must be empty".to_string());
            }
            let pushes = parse_script_pushes_allow_opcodes(&vin0.script_sig)?;
            if !pushes.contains(&draft.buyer_pubkey.as_slice()) {
                return Err(
                    "settled_tx P2PKH vin[0] script_sig does not push draft.buyer_pubkey"
                        .to_string(),
                );
            }
            let mut last_err: Option<String> = None;
            for push in pushes {
                if (9..=73).contains(&push.len()) && push.last() == Some(&(SIGHASH_ALL as u8)) {
                    match ecdsa_adaptor_extract(
                        adaptor_sig,
                        &push[..push.len() - 1],
                        &draft.adaptor_point_t,
                    ) {
                        Ok(secret_t) => return Ok(secret_t),
                        Err(e) => last_err = Some(e),
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| {
                "settled_tx P2PKH vin[0] script_sig contained no SIGHASH_ALL DER signature matching adaptor_point_t"
                    .to_string()
            }))
        }
        SpendingKind::P2tr => {
            Err("SpendingKind::P2tr is not supported on vin[0]".to_string())
        }
    }
}

/// Non-interactive, third-party-verifiable proof that a seller settled a
/// [`DigitalGoodKind::KeyCommittedPayload`] purchase (revealing `t` such that
/// `t * G == offer.adaptor_point_t`) while their signed ciphertext envelope either failed AEAD
/// authentication or decrypted to a plaintext whose SHA-256 differs from `offer.plaintext_sha256`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigitalGoodFraudProof {
    pub offer: DigitalGoodsOffer,
    pub ciphertext: DigitalGoodCiphertext,
    pub revealed_secret_t: [u8; 32],
}

/// Result of unlocking an atomic digital good once `t` has been extracted from the settlement tx.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigitalGoodUnlockOutcome {
    /// Mode 1 (`VerifiableScalarLicense`): self-verified [`ActivatedDigitalLicense`].
    ActivatedLicense(ActivatedDigitalLicense),
    /// Mode 2 (`KeyCommittedPayload`): AEAD-verified and SHA-256-verified plaintext payload.
    DecryptedPayload(Vec<u8>),
    /// Mode 2 (`KeyCommittedPayload`): objective, non-interactive [`DigitalGoodFraudProof`].
    SellerFraudProof(DigitalGoodFraudProof),
}

/// Deterministic trial decryption of a seller-committed `ciphertext` under a verified
/// `revealed_secret_t` (`t * G == offer.adaptor_point_t`).
///
/// Assumes caller has already verified `offer.verify_signature()`, `t * G == offer.adaptor_point_t`,
/// `ciphertext.ciphertext.len() <= MAX_DIGITAL_GOOD_PLAINTEXT_BYTES`, and
/// `ct_eq_32(&ciphertext.sha256(), &expected_ciphertext_sha256)`.
///
/// Returns `Some(plaintext)` iff header fields, constant-time AEAD MAC, and `plaintext_sha256`
/// all match; returns `None` if seller committed to a fraudulent/undecryptable payload.
fn try_decrypt_committed_payload(
    offer: &DigitalGoodsOffer,
    revealed_secret_t: &[u8; 32],
    ciphertext: &DigitalGoodCiphertext,
    expected_plaintext_sha256: &[u8; 32],
) -> Option<Vec<u8>> {
    if ciphertext.version != DIGITAL_GOOD_CIPHERTEXT_VERSION
        || ciphertext.ciphertext.is_empty()
        || ciphertext.ciphertext.len() > MAX_DIGITAL_GOOD_PLAINTEXT_BYTES
        || is_all_zero(&ciphertext.nonce)
        || ciphertext.listing_id != offer.listing_id
        || ciphertext.adaptor_point_t != offer.adaptor_point_t
    {
        return None;
    }

    let (mut k_enc, mut k_mac) = derive_digital_good_aead_keys(
        revealed_secret_t,
        &offer.listing_id,
        &offer.adaptor_point_t,
        &ciphertext.nonce,
    );
    let expected_mac = compute_digital_good_mac(
        &k_mac,
        ciphertext.version,
        &offer.listing_id,
        &offer.adaptor_point_t,
        &ciphertext.nonce,
        &ciphertext.ciphertext,
    );
    let mac_ok = ct_eq_32(&expected_mac, &ciphertext.mac);
    zeroize_bytes(&mut k_mac);

    if !mac_ok {
        zeroize_bytes(&mut k_enc);
        return None;
    }

    let plaintext = xor_digital_good_keystream(
        &k_enc,
        &offer.listing_id,
        &offer.adaptor_point_t,
        &ciphertext.nonce,
        &ciphertext.ciphertext,
    );
    zeroize_bytes(&mut k_enc);

    let pt_hash = sha256(&plaintext);
    if !ct_eq_32(&pt_hash, expected_plaintext_sha256) {
        return None;
    }
    Some(plaintext)
}

/// Unlocks a purchased digital good using the discrete-log secret `extracted_secret_t` recovered
/// from the seller's on-chain settlement signature:
///
/// - Verifies `offer.verify_signature()` and `secp_point_from_scalar(extracted_secret_t) == offer.adaptor_point_t`.
/// - **`VerifiableScalarLicense`**: produces and self-verifies [`DigitalGoodUnlockOutcome::ActivatedLicense`].
/// - **`KeyCommittedPayload`**: verifies `ciphertext.sha256() == offer.ciphertext_sha256` first
///   (returning `Err` if the caller supplied the wrong ciphertext blob rather than falsely accusing
///   the seller!). Once both `ciphertext.sha256()` and `t * G == adaptor_point_t` match, performs
///   constant-time AEAD MAC verification + decryption + `sha256(plaintext) == offer.plaintext_sha256`,
///   returning [`DigitalGoodUnlockOutcome::DecryptedPayload`] when valid or a self-verified
///   [`DigitalGoodUnlockOutcome::SellerFraudProof`] if the seller committed a bad MAC or wrong
///   plaintext hash.
pub fn unlock_digital_good(
    offer: &DigitalGoodsOffer,
    extracted_secret_t: &[u8; 32],
    ciphertext_opt: Option<&DigitalGoodCiphertext>,
) -> Result<DigitalGoodUnlockOutcome, String> {
    if !offer.verify_signature()? {
        return Err("DigitalGoodsOffer seller signature is invalid".to_string());
    }
    let derived_point = secp_point_from_scalar(extracted_secret_t)
        .map_err(|e| format!("invalid extracted_secret_t: {}", e))?;
    if derived_point != offer.adaptor_point_t {
        return Err(
            "extracted_secret_t * G does not match offer.adaptor_point_t".to_string(),
        );
    }

    match offer.kind {
        DigitalGoodKind::VerifiableScalarLicense(_) => {
            if ciphertext_opt.is_some() {
                return Err(
                    "VerifiableScalarLicense unlock must be called with ciphertext_opt = None"
                        .to_string(),
                );
            }
            let license = ActivatedDigitalLicense {
                offer: offer.clone(),
                activation_scalar_t: *extracted_secret_t,
            };
            if !verify_activated_license(&license, 0)? {
                return Err(
                    "internal self-verify failed for ActivatedDigitalLicense".to_string(),
                );
            }
            Ok(DigitalGoodUnlockOutcome::ActivatedLicense(license))
        }
        DigitalGoodKind::KeyCommittedPayload {
            ref ciphertext_sha256,
            ref plaintext_sha256,
        } => {
            let ciphertext = ciphertext_opt.ok_or_else(|| {
                "KeyCommittedPayload unlock requires Some(&DigitalGoodCiphertext)".to_string()
            })?;
            if ciphertext.ciphertext.len() > MAX_DIGITAL_GOOD_PLAINTEXT_BYTES {
                return Err(format!(
                    "DigitalGoodCiphertext payload length {} exceeds {} byte cap",
                    ciphertext.ciphertext.len(),
                    MAX_DIGITAL_GOOD_PLAINTEXT_BYTES
                ));
            }
            if !ct_eq_32(&ciphertext.sha256(), ciphertext_sha256) {
                return Err(
                    "supplied DigitalGoodCiphertext SHA-256 does not match offer.ciphertext_sha256 (wrong ciphertext blob)"
                        .to_string(),
                );
            }

            if let Some(plaintext) = try_decrypt_committed_payload(
                offer,
                extracted_secret_t,
                ciphertext,
                plaintext_sha256,
            ) {
                Ok(DigitalGoodUnlockOutcome::DecryptedPayload(plaintext))
            } else {
                let proof = DigitalGoodFraudProof {
                    offer: offer.clone(),
                    ciphertext: ciphertext.clone(),
                    revealed_secret_t: *extracted_secret_t,
                };
                if !verify_digital_good_fraud_proof(&proof)? {
                    return Err(
                        "internal self-verify failed for DigitalGoodFraudProof".to_string(),
                    );
                }
                Ok(DigitalGoodUnlockOutcome::SellerFraudProof(proof))
            }
        }
    }
}

/// Third-party Web-of-Trust verifier for a [`DigitalGoodFraudProof`].
///
/// Returns `Ok(true)` iff ALL four objective conditions hold:
/// 1. `proof.offer` carries a valid BIP-66 low-S DER ECDSA signature from `offer.seller_pubkey`,
/// 2. `secp_point_from_scalar(&proof.revealed_secret_t) == offer.adaptor_point_t` (proving the
///    seller settled and revealed `t`),
/// 3. `proof.ciphertext.sha256() == offer.ciphertext_sha256` (proving `proof.ciphertext` is the
///    exact unmodified envelope committed by the seller), and
/// 4. deterministic AEAD decryption under `proof.revealed_secret_t` either fails authentication/header
///    binding or yields `sha256(plaintext) != offer.plaintext_sha256`.
///
/// An honest seller's delivery **cannot be framed**: submitting the honest delivery (or any
/// buyer-mutated ciphertext, offer, or scalar) returns `Ok(false)`.
pub fn verify_digital_good_fraud_proof(proof: &DigitalGoodFraudProof) -> Result<bool, String> {
    let DigitalGoodKind::KeyCommittedPayload {
        ref ciphertext_sha256,
        ref plaintext_sha256,
    } = proof.offer.kind
    else {
        return Err(
            "DigitalGoodFraudProof applies only to DigitalGoodKind::KeyCommittedPayload"
                .to_string(),
        );
    };
    if proof.ciphertext.ciphertext.len() > MAX_DIGITAL_GOOD_PLAINTEXT_BYTES {
        return Err(format!(
            "proof ciphertext length {} exceeds {} byte cap",
            proof.ciphertext.ciphertext.len(),
            MAX_DIGITAL_GOOD_PLAINTEXT_BYTES
        ));
    }
    if !proof.offer.verify_signature()? {
        return Ok(false);
    }
    let derived_point = secp_point_from_scalar(&proof.revealed_secret_t)?;
    if derived_point != proof.offer.adaptor_point_t {
        return Ok(false);
    }
    if !ct_eq_32(&proof.ciphertext.sha256(), ciphertext_sha256) {
        return Ok(false);
    }

    Ok(try_decrypt_committed_payload(
        &proof.offer,
        &proof.revealed_secret_t,
        &proof.ciphertext,
        plaintext_sha256,
    )
    .is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::txid_of;
    use mastercoin_tx::crypto::encode_der_sig;
    use mastercoin_wire::tx::OutPoint;

    const SECP256K1_N_BE: [u8; 32] = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36,
        0x41, 0x41,
    ];

    fn test_sk(seed: u8, net: Network) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x10 ^ seed;
        bytes[31] = seed.max(1);
        SecretKey::from_bytes(bytes, net).expect("valid test SecretKey")
    }

    fn test_scalar(seed: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = 0x55 ^ seed;
        s[15] = seed;
        s[31] = seed.wrapping_add(1).max(1);
        s
    }

    fn malleate_der_to_high_s(low_s_der: &[u8]) -> Vec<u8> {
        assert_eq!(low_s_der[0], 0x30);
        assert_eq!((low_s_der[1] as usize) + 2, low_s_der.len());
        let mut pos = 2usize;
        let read_32 = |pos: &mut usize| -> [u8; 32] {
            assert_eq!(low_s_der[*pos], 0x02);
            let len = low_s_der[*pos + 1] as usize;
            *pos += 2;
            let raw = &low_s_der[*pos..*pos + len];
            *pos += len;
            let trimmed = if raw[0] == 0x00 { &raw[1..] } else { raw };
            let mut out = [0u8; 32];
            out[32 - trimmed.len()..].copy_from_slice(trimmed);
            out
        };
        let r_be = read_32(&mut pos);
        let s_be = read_32(&mut pos);
        assert_eq!(pos, low_s_der.len());

        // Compute high_s = N - s in 256-bit big-endian arithmetic
        let mut high_s = [0u8; 32];
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let diff = (SECP256K1_N_BE[i] as i16) - (s_be[i] as i16) - borrow;
            if diff < 0 {
                high_s[i] = (diff + 256) as u8;
                borrow = 1;
            } else {
                high_s[i] = diff as u8;
                borrow = 0;
            }
        }
        assert_eq!(borrow, 0);
        encode_der_sig(&r_be, &high_s)
    }

    fn run_verifiable_scalar_license_e2e_for_kind(vin0_kind: SpendingKind, net: Network) {
        let seller_sk = test_sk(0x11, net);
        let buyer_sk = test_sk(0x22, net);
        let buyer_app_sk = test_sk(0x33, net);

        let secret_t = test_scalar(0x44);
        let adaptor_point_t = secp_point_from_scalar(&secret_t).unwrap();
        let listing_id = derive_digital_good_listing_id(
            &seller_sk.compressed_pubkey(),
            &adaptor_point_t,
            &[0x99; 32],
        )
        .unwrap();

        let seller_addr = Address::p2sh_p2wpkh_from_pubkey(&seller_sk.compressed_pubkey(), net);
        let buyer_change = Address::p2sh_p2wpkh_from_pubkey(&buyer_sk.compressed_pubkey(), net);

        let now_unix = 1_750_000_000u64;
        let terms = LicenseGrantTerms {
            product_id: "mastercoin-pro-indexer-v2".to_string(),
            tier: "enterprise-annual".to_string(),
            valid_until_unix: now_unix + 365 * 86_400,
            buyer_binding_pubkey: Some(buyer_app_sk.compressed_pubkey()),
        };

        let offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            seller_addr.clone(),
            net,
            1,           // MSC
            250_000_000, // 2.50000000 MSC
            adaptor_point_t,
            DigitalGoodKind::VerifiableScalarLicense(terms.clone()),
            now_unix + 3600,
        )
        .expect("signed VerifiableScalarLicense offer");

        // 1. Buyer pre-payment mathematical verification
        offer
            .verify_before_payment(now_unix)
            .expect("pre-payment verification must pass");

        // 2. Buyer builds 1-tx Omni Class C Type-0 SimpleSend purchase draft
        let buyer_utxo = UtxoInput {
            outpoint: OutPoint {
                txid: [0xa1; 32],
                vout: 1,
            },
            value_sats: 40_000,
            kind: vin0_kind,
            secret_key: Some(buyer_sk.clone()),
        };
        let draft = build_digital_good_purchase_tx(
            &offer,
            None,
            buyer_utxo,
            vec![],
            buyer_change.clone(),
            5,
            now_unix,
        )
        .expect("purchase draft");

        draft
            .verify_matches_offer(&offer)
            .expect("draft matches offer");
        assert_eq!(draft.tx.outputs.len(), 3);
        assert_eq!(draft.tx.outputs[1].script_pubkey, buyer_change.script_pubkey());
        assert_eq!(
            draft.tx.outputs.last().unwrap().script_pubkey,
            seller_addr.script_pubkey()
        );

        // 3. Buyer produces ECDSA adaptor signature + Chaum-Pedersen DLEQ proof
        let adaptor_sig =
            buyer_sign_purchase_adaptor(&draft, &buyer_sk).expect("buyer adaptor signature");

        // 4. Seller verifies offer + draft + adaptor sig, decrypts with t, and finalizes broadcast-ready tx
        let draft_txid = txid_of(&draft.tx);
        let settled_tx =
            seller_verify_and_settle_purchase(&offer, &draft, &adaptor_sig, &secret_t, now_unix)
                .expect("seller settle tx");

        if matches!(vin0_kind, SpendingKind::P2shP2wpkh | SpendingKind::P2wpkh) {
            // SegWit / wrapped-SegWit keeps witness out of txid -> zero txid malleability!
            assert_eq!(txid_of(&settled_tx), draft_txid);
        }

        // 5. Buyer extracts secret t directly from the on-chain settled transaction
        let extracted_t =
            buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &settled_tx)
                .expect("buyer extract t");
        assert_eq!(extracted_t, secret_t);

        // 6. Unlock -> self-verifying ActivatedDigitalLicense
        let outcome = unlock_digital_good(&offer, &extracted_t, None).expect("unlock license");
        let DigitalGoodUnlockOutcome::ActivatedLicense(license) = outcome else {
            panic!("expected ActivatedLicense outcome");
        };
        assert_eq!(license.seller_pubkey(), &seller_sk.compressed_pubkey());
        assert_eq!(license.terms().unwrap(), &terms);
        assert!(verify_activated_license(&license, now_unix).unwrap());
        // Still valid months later after offer.expires_at_unix has passed, before valid_until_unix:
        assert!(verify_activated_license(&license, now_unix + 30 * 86_400).unwrap());
        // Expired at/after valid_until_unix:
        assert!(!verify_activated_license(&license, terms.valid_until_unix).unwrap());
    }

    #[test]
    fn e2e_verifiable_scalar_license_p2sh_p2wpkh_p2wpkh_and_p2pkh() {
        run_verifiable_scalar_license_e2e_for_kind(SpendingKind::P2shP2wpkh, Network::Mainnet);
        run_verifiable_scalar_license_e2e_for_kind(SpendingKind::P2wpkh, Network::Regtest);
        run_verifiable_scalar_license_e2e_for_kind(SpendingKind::P2pkh, Network::Mainnet);
    }

    #[test]
    fn e2e_key_committed_payload_4kib_with_extra_fee_input_and_class_c_highest_vout() {
        let net = Network::Mainnet;
        let seller_sk = test_sk(0x21, net);
        let buyer_sk = test_sk(0x22, net);
        let fee_sponsor_sk = test_sk(0x23, net);

        let secret_t = test_scalar(0x7a);
        let listing_id = [0x42u8; 32];
        let nonce_16 = [0x37u8; 16];

        // Deterministic 4 KiB software bundle / license payload
        let mut plaintext = Vec::with_capacity(4096);
        for i in 0..4096usize {
            plaintext.push(((i * 73 + 19) & 0xff) as u8);
        }
        let plaintext_sha256 = sha256(&plaintext);

        let (ciphertext_env, adaptor_point_t) =
            encrypt_digital_good_payload(&secret_t, &listing_id, &nonce_16, &plaintext)
                .expect("encrypt 4 KiB payload");
        assert_eq!(ciphertext_env.ciphertext.len(), 4096);
        assert_ne!(ciphertext_env.ciphertext, plaintext);

        let seller_addr = Address::p2pkh_from_pubkey(&seller_sk.compressed_pubkey(), net);
        let fee_change_addr =
            Address::p2sh_p2wpkh_from_pubkey(&fee_sponsor_sk.compressed_pubkey(), net);
        let now_unix = 1_800_000_000u64;

        let offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            seller_addr.clone(),
            net,
            31,            // USDT / token property 31
            1_500_000_000, // 15.00000000
            adaptor_point_t,
            DigitalGoodKind::KeyCommittedPayload {
                ciphertext_sha256: ciphertext_env.sha256(),
                plaintext_sha256,
            },
            now_unix + 1800,
        )
        .expect("signed KeyCommittedPayload offer");

        // Buyer verifies both offer signature and downloaded ciphertext commitment pre-payment
        offer
            .verify_ciphertext_before_payment(&ciphertext_env, now_unix)
            .expect("pre-payment ciphertext verification");

        // Buyer vin[0] holds small dust (600 sat) while extra_fee_inputs[0] sponsors miner fee + ref dust
        let buyer_input = UtxoInput {
            outpoint: OutPoint {
                txid: [0xb1; 32],
                vout: 0,
            },
            value_sats: 600,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(buyer_sk.clone()),
        };
        let extra_fee = UtxoInput {
            outpoint: OutPoint {
                txid: [0xb2; 32],
                vout: 2,
            },
            value_sats: 25_000,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(fee_sponsor_sk),
        };

        let draft = build_digital_good_purchase_tx(
            &offer,
            Some(&ciphertext_env),
            buyer_input,
            vec![extra_fee],
            fee_change_addr.clone(),
            6,
            now_unix,
        )
        .expect("purchase draft with extra_fee_input");

        // vin[1] is pre-signed; vin[0] has P2SH-P2WPKH redeemScript scriptSig and empty witness
        assert_eq!(draft.tx.inputs.len(), 2);
        assert!(draft.tx.inputs[0].witness.is_empty());
        assert_eq!(draft.tx.inputs[0].script_sig.len(), 23);
        assert_eq!(draft.tx.inputs[1].witness.len(), 2);

        // Verify Omni Class C OP_RETURN at vout[0], change at vout[1], seller at highest vout[2]
        let raw_omni = parse_omni_class_c_script(&draft.tx.outputs[0].script_pubkey).unwrap();
        assert_eq!(
            OmniPayload::decode(raw_omni).unwrap(),
            OmniPayload::SimpleSend {
                property_id: 31,
                amount: 1_500_000_000,
            }
        );
        assert_eq!(
            draft.tx.outputs[1].script_pubkey,
            fee_change_addr.script_pubkey()
        );
        assert_eq!(
            draft.tx.outputs[2].script_pubkey,
            seller_addr.script_pubkey()
        );
        assert_eq!(
            draft.tx.outputs[2].value,
            omni_dust_threshold(
                &seller_addr.script_pubkey(),
                DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB
            )
        );

        let adaptor_sig = buyer_sign_purchase_adaptor(&draft, &buyer_sk).unwrap();
        let settled_tx =
            seller_verify_and_settle_purchase(&offer, &draft, &adaptor_sig, &secret_t, now_unix)
                .unwrap();
        assert_eq!(txid_of(&settled_tx), txid_of(&draft.tx));

        let extracted_t =
            buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &settled_tx).unwrap();
        assert_eq!(extracted_t, secret_t);

        let outcome = unlock_digital_good(&offer, &extracted_t, Some(&ciphertext_env)).unwrap();
        assert_eq!(
            outcome,
            DigitalGoodUnlockOutcome::DecryptedPayload(plaintext)
        );
    }

    #[test]
    fn objective_seller_fraud_proof_e2e_and_honest_seller_unframeability() {
        let net = Network::Regtest;
        let seller_sk = test_sk(0x51, net);
        let buyer_sk = test_sk(0x52, net);
        let seller_addr = Address::p2pkh_from_pubkey(&seller_sk.compressed_pubkey(), net);
        let buyer_change = Address::p2wpkh_from_pubkey(&buyer_sk.compressed_pubkey(), net);
        let now_unix = 1_900_000_000u64;

        // --- Case 1: Dishonest seller commits wrong plaintext_sha256 (sends garbage bytes) ---
        let secret_t1 = test_scalar(0x61);
        let listing_1 = [0x11u8; 32];
        let (garbage_ct, point_t1) =
            encrypt_digital_good_payload(&secret_t1, &listing_1, &[0xaa; 16], b"GARBAGE_BYTES")
                .unwrap();
        let promised_hash = sha256(b"REAL_LICENSE_KEY_2026_PRO");

        let dishonest_offer_1 = DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_1,
            seller_addr.clone(),
            net,
            1,
            50_000_000,
            point_t1,
            DigitalGoodKind::KeyCommittedPayload {
                ciphertext_sha256: garbage_ct.sha256(),
                plaintext_sha256: promised_hash,
            },
            now_unix + 600,
        )
        .unwrap();

        let draft_1 = build_digital_good_purchase_tx(
            &dishonest_offer_1,
            Some(&garbage_ct),
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xc1; 32],
                    vout: 0,
                },
                value_sats: 20_000,
                kind: SpendingKind::P2wpkh,
                secret_key: Some(buyer_sk.clone()),
            },
            vec![],
            buyer_change.clone(),
            3,
            now_unix,
        )
        .unwrap();
        let ad_sig_1 = buyer_sign_purchase_adaptor(&draft_1, &buyer_sk).unwrap();
        let settled_1 = seller_verify_and_settle_purchase(
            &dishonest_offer_1,
            &draft_1,
            &ad_sig_1,
            &secret_t1,
            now_unix,
        )
        .unwrap();
        let extracted_1 =
            buyer_extract_secret_from_settled_tx(&draft_1, &ad_sig_1, &settled_1).unwrap();

        let outcome_1 =
            unlock_digital_good(&dishonest_offer_1, &extracted_1, Some(&garbage_ct)).unwrap();
        let DigitalGoodUnlockOutcome::SellerFraudProof(fraud_proof_1) = outcome_1 else {
            panic!("expected SellerFraudProof for wrong plaintext_sha256");
        };
        assert!(verify_digital_good_fraud_proof(&fraud_proof_1).unwrap());

        // --- Case 2: Dishonest seller commits corrupted AEAD MAC under T = t * G ---
        let secret_t2 = test_scalar(0x62);
        let listing_2 = [0x22u8; 32];
        let (mut bad_mac_ct, point_t2) =
            encrypt_digital_good_payload(&secret_t2, &listing_2, &[0xbb; 16], b"SECRET_PAYLOAD")
                .unwrap();
        bad_mac_ct.mac[0] ^= 0xff; // Seller corrupts MAC BEFORE signing offer.ciphertext_sha256

        let dishonest_offer_2 = DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_2,
            seller_addr.clone(),
            net,
            1,
            50_000_000,
            point_t2,
            DigitalGoodKind::KeyCommittedPayload {
                ciphertext_sha256: bad_mac_ct.sha256(),
                plaintext_sha256: sha256(b"SECRET_PAYLOAD"),
            },
            now_unix + 600,
        )
        .unwrap();

        let outcome_2 =
            unlock_digital_good(&dishonest_offer_2, &secret_t2, Some(&bad_mac_ct)).unwrap();
        let DigitalGoodUnlockOutcome::SellerFraudProof(fraud_proof_2) = outcome_2 else {
            panic!("expected SellerFraudProof for bad seller-committed MAC");
        };
        assert!(verify_digital_good_fraud_proof(&fraud_proof_2).unwrap());

        // --- Case 3: Honest seller CANNOT be framed by an adversarial buyer! ---
        let secret_t3 = test_scalar(0x63);
        let listing_3 = [0x33u8; 32];
        let honest_pt = b"HONEST_API_TOKEN_987654321";
        let (honest_ct, point_t3) =
            encrypt_digital_good_payload(&secret_t3, &listing_3, &[0xcc; 16], honest_pt).unwrap();
        let honest_offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_3,
            seller_addr,
            net,
            1,
            50_000_000,
            point_t3,
            DigitalGoodKind::KeyCommittedPayload {
                ciphertext_sha256: honest_ct.sha256(),
                plaintext_sha256: sha256(honest_pt),
            },
            now_unix + 600,
        )
        .unwrap();

        // 3a) Submitting the unmodified honest delivery as a fraud proof -> Ok(false)
        let bogus_proof_honest = DigitalGoodFraudProof {
            offer: honest_offer.clone(),
            ciphertext: honest_ct.clone(),
            revealed_secret_t: secret_t3,
        };
        assert!(!verify_digital_good_fraud_proof(&bogus_proof_honest).unwrap());

        // 3b) Buyer flips a bit in ciphertext or MAC to fake decryption failure -> ciphertext.sha256() mismatches -> Ok(false)
        let mut buyer_tampered_ct = honest_ct.clone();
        buyer_tampered_ct.mac[31] ^= 0x01;
        let bogus_proof_tampered_mac = DigitalGoodFraudProof {
            offer: honest_offer.clone(),
            ciphertext: buyer_tampered_ct,
            revealed_secret_t: secret_t3,
        };
        assert!(!verify_digital_good_fraud_proof(&bogus_proof_tampered_mac).unwrap());

        // 3c) Buyer substitutes a different scalar t' != t -> t'*G != adaptor_point_t -> Ok(false)
        let bogus_proof_wrong_t = DigitalGoodFraudProof {
            offer: honest_offer.clone(),
            ciphertext: honest_ct.clone(),
            revealed_secret_t: test_scalar(0x64),
        };
        assert!(!verify_digital_good_fraud_proof(&bogus_proof_wrong_t).unwrap());

        // 3d) Buyer mutates offer.plaintext_sha256 -> seller ECDSA signature fails -> Ok(false)
        let mut buyer_tampered_offer = honest_offer.clone();
        buyer_tampered_offer.kind = DigitalGoodKind::KeyCommittedPayload {
            ciphertext_sha256: honest_ct.sha256(),
            plaintext_sha256: [0xee; 32],
        };
        let bogus_proof_tampered_offer = DigitalGoodFraudProof {
            offer: buyer_tampered_offer,
            ciphertext: honest_ct,
            revealed_secret_t: secret_t3,
        };
        assert!(!verify_digital_good_fraud_proof(&bogus_proof_tampered_offer).unwrap());
    }

    #[test]
    fn negative_validation_security_and_protocol_gotcha_rejections() {
        let net_main = Network::Mainnet;
        let seller_sk = test_sk(0x71, net_main);
        let buyer_sk = test_sk(0x72, net_main);
        let secret_t = test_scalar(0x73);
        let point_t = secp_point_from_scalar(&secret_t).unwrap();
        let listing_id = [0x88u8; 32];
        let seller_addr = Address::p2pkh_from_pubkey(&seller_sk.compressed_pubkey(), net_main);
        let buyer_change = Address::p2pkh_from_pubkey(&buyer_sk.compressed_pubkey(), net_main);
        let now = 2_000_000_000u64;

        let (ct, _) =
            encrypt_digital_good_payload(&secret_t, &listing_id, &[0x12; 16], b"hello").unwrap();
        let valid_kind = DigitalGoodKind::KeyCommittedPayload {
            ciphertext_sha256: ct.sha256(),
            plaintext_sha256: sha256(b"hello"),
        };
        let valid_offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            seller_addr.clone(),
            net_main,
            1,
            10_000_000,
            point_t,
            valid_kind.clone(),
            now + 600,
        )
        .unwrap();

        // 1. Expired offer rejected (both at exact expiry and after expiry)
        assert!(valid_offer.verify_before_payment(now + 600).is_err());
        assert!(valid_offer.verify_before_payment(now + 601).is_err());
        assert!(build_digital_good_purchase_tx(
            &valid_offer,
            Some(&ct),
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xd1; 32],
                    vout: 0
                },
                value_sats: 30_000,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: Some(buyer_sk.clone()),
            },
            vec![],
            buyer_change.clone(),
            5,
            now + 600,
        )
        .is_err());

        // 2. Tampered offer signature / mutated price rejected
        let mut tampered_offer = valid_offer.clone();
        tampered_offer.price_atomic += 1;
        assert!(!tampered_offer.verify_signature().unwrap());
        assert!(tampered_offer.verify_before_payment(now).is_err());

        // 3. Exodus recipient rejected on both Mainnet and Testnet/Regtest
        let exodus_main = Address::parse("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P").unwrap();
        assert!(DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            exodus_main,
            Network::Mainnet,
            1,
            10_000_000,
            point_t,
            valid_kind.clone(),
            now + 600,
        )
        .is_err());

        let seller_sk_reg = test_sk(0x71, Network::Regtest);
        let exodus_test = Address::parse("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv").unwrap();
        assert!(DigitalGoodsOffer::create_signed(
            &seller_sk_reg,
            listing_id,
            exodus_test,
            Network::Regtest,
            1,
            10_000_000,
            point_t,
            valid_kind.clone(),
            now + 600,
        )
        .is_err());

        // 4. Mainnet native SegWit P2WPKH & Taproot P2TR recipients rejected per Omni v0.12.0.1 Class C rules
        let mainnet_p2wpkh =
            Address::p2wpkh_from_pubkey(&seller_sk.compressed_pubkey(), Network::Mainnet);
        assert!(DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            mainnet_p2wpkh,
            Network::Mainnet,
            1,
            10_000_000,
            point_t,
            valid_kind.clone(),
            now + 600,
        )
        .is_err());

        let mainnet_p2tr =
            Address::p2tr_from_xonly(&seller_sk.taproot_output_xonly(), Network::Mainnet);
        assert!(DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            mainnet_p2tr,
            Network::Mainnet,
            1,
            10_000_000,
            point_t,
            valid_kind.clone(),
            now + 600,
        )
        .is_err());

        // 5. Payload size == 0 and > MAX_DIGITAL_GOOD_PLAINTEXT_BYTES (65_536) rejected; 65_536 accepted
        assert!(encrypt_digital_good_payload(&secret_t, &listing_id, &[0x12; 16], b"").is_err());
        let max_pt = vec![0x5au8; MAX_DIGITAL_GOOD_PLAINTEXT_BYTES];
        assert!(
            encrypt_digital_good_payload(&secret_t, &listing_id, &[0x12; 16], &max_pt).is_ok()
        );
        let over_pt = vec![0x5au8; MAX_DIGITAL_GOOD_PLAINTEXT_BYTES + 1];
        assert!(
            encrypt_digital_good_payload(&secret_t, &listing_id, &[0x12; 16], &over_pt).is_err()
        );

        // 6. Price == 0, price > MAX_INT_8_BYTES (i64::MAX as u64), and property_id == 0 rejected
        assert!(DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            seller_addr.clone(),
            net_main,
            0,
            10_000_000,
            point_t,
            valid_kind.clone(),
            now + 600,
        )
        .is_err());
        assert!(DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            seller_addr.clone(),
            net_main,
            1,
            0,
            point_t,
            valid_kind.clone(),
            now + 600,
        )
        .is_err());
        assert!(DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            seller_addr.clone(),
            net_main,
            1,
            (i64::MAX as u64) + 1,
            point_t,
            valid_kind,
            now + 600,
        )
        .is_err());

        // 7. Wrong adaptor secret / wrong adaptor point rejected during settlement & unlock
        let draft = build_digital_good_purchase_tx(
            &valid_offer,
            Some(&ct),
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xd2; 32],
                    vout: 0,
                },
                value_sats: 30_000,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: Some(buyer_sk.clone()),
            },
            vec![],
            buyer_change.clone(),
            5,
            now,
        )
        .unwrap();
        let adaptor_sig = buyer_sign_purchase_adaptor(&draft, &buyer_sk).unwrap();
        let wrong_t = test_scalar(0x74);
        assert!(
            seller_verify_and_settle_purchase(&valid_offer, &draft, &adaptor_sig, &wrong_t, now)
                .is_err()
        );
        assert!(unlock_digital_good(&valid_offer, &wrong_t, Some(&ct)).is_err());

        // Spoofed draft.vin0_sighash rejected by seller_verify_and_settle_purchase
        let mut spoofed_draft = draft.clone();
        spoofed_draft.vin0_sighash = [0xfe; 32];
        assert!(seller_verify_and_settle_purchase(
            &valid_offer,
            &spoofed_draft,
            &adaptor_sig,
            &secret_t,
            now,
        )
        .is_err());

        // 8. Wrong ciphertext blob handed to unlock_digital_good returns Err (NOT a false SellerFraudProof!)
        let (other_ct, _) =
            encrypt_digital_good_payload(&secret_t, &listing_id, &[0x99; 16], b"other").unwrap();
        let wrong_blob_res = unlock_digital_good(&valid_offer, &secret_t, Some(&other_ct));
        assert!(wrong_blob_res.is_err());

        // 9. Self-send where buyer_change_address == seller_receive_address rejected
        assert!(build_digital_good_purchase_tx(
            &valid_offer,
            Some(&ct),
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xd3; 32],
                    vout: 0,
                },
                value_sats: 30_000,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: Some(buyer_sk),
            },
            vec![],
            seller_addr,
            5,
            now,
        )
        .is_err());

        // 10. Injective Option<pubkey> encoding in LicenseGrantTerms: None vs Some(pk) produce distinct digests
        let mut o_none = valid_offer.clone();
        o_none.kind = DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
            product_id: "prod".to_string(),
            tier: "pro".to_string(),
            valid_until_unix: now + 3600,
            buyer_binding_pubkey: None,
        });
        let mut o_some = valid_offer;
        o_some.kind = DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
            product_id: "prod".to_string(),
            tier: "pro".to_string(),
            valid_until_unix: now + 3600,
            buyer_binding_pubkey: Some(point_t),
        });
        assert_ne!(o_none.signing_digest(), o_some.signing_digest());
    }

    #[test]
    fn exact_funding_no_change_places_seller_at_vout_1_highest_vout() {
        let net = Network::Regtest;
        let seller_sk = test_sk(0x81, net);
        let buyer_sk = test_sk(0x82, net);
        let secret_t = test_scalar(0x83);
        let point_t = secp_point_from_scalar(&secret_t).unwrap();
        let seller_addr = Address::p2pkh_from_pubkey(&seller_sk.compressed_pubkey(), net);
        let buyer_change = Address::p2wpkh_from_pubkey(&buyer_sk.compressed_pubkey(), net);
        let now = 2_100_000_000u64;

        let offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            [0x77; 32],
            seller_addr.clone(),
            net,
            1,
            1_000_000,
            point_t,
            DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
                product_id: "cli-tool".to_string(),
                tier: "solo".to_string(),
                valid_until_unix: now + 86_400,
                buyer_binding_pubkey: None,
            }),
            now + 600,
        )
        .unwrap();

        // 1638 sat Omni P2PKH dust + ~600 sat fee = ~2238 sat; 2400 sat leaves < 294 sat change dust -> 2 outputs!
        let draft = build_digital_good_purchase_tx(
            &offer,
            None,
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xe1; 32],
                    vout: 0,
                },
                value_sats: 2_400,
                kind: SpendingKind::P2wpkh,
                secret_key: Some(buyer_sk.clone()),
            },
            vec![],
            buyer_change,
            4,
            now,
        )
        .unwrap();
        assert_eq!(draft.tx.outputs.len(), 2);
        assert_eq!(draft.change_sats, 0);
        assert_eq!(
            draft.tx.outputs[1].script_pubkey,
            seller_addr.script_pubkey()
        );

        let adaptor_sig = buyer_sign_purchase_adaptor(&draft, &buyer_sk).unwrap();
        let settled =
            seller_verify_and_settle_purchase(&offer, &draft, &adaptor_sig, &secret_t, now)
                .unwrap();
        let extracted =
            buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &settled).unwrap();
        assert_eq!(extracted, secret_t);
    }

    #[test]
    fn adversarial_extraction_field_shift_license_and_taproot_fee_sponsor_checks() {
        let net = Network::Regtest;
        let seller_sk = test_sk(0x91, net);
        let buyer_sk = test_sk(0x92, net);
        let sponsor_sk = test_sk(0x93, net);
        let secret_t = test_scalar(0x94);
        let point_t = secp_point_from_scalar(&secret_t).unwrap();
        let seller_addr = Address::p2pkh_from_pubkey(&seller_sk.compressed_pubkey(), net);
        let sponsor_change = Address::p2tr_from_xonly(&sponsor_sk.taproot_output_xonly(), net);
        let now = 2_200_000_000u64;

        let offer_ab_c = DigitalGoodsOffer::create_signed(
            &seller_sk,
            [0x95; 32],
            seller_addr.clone(),
            net,
            1,
            5_000_000,
            point_t,
            DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
                product_id: "ab".to_string(),
                tier: "c".to_string(),
                valid_until_unix: now + 7200,
                buyer_binding_pubkey: None,
            }),
            now + 1200,
        )
        .unwrap();

        let offer_a_bc = DigitalGoodsOffer::create_signed(
            &seller_sk,
            [0x95; 32],
            seller_addr,
            net,
            1,
            5_000_000,
            point_t,
            DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
                product_id: "a".to_string(),
                tier: "bc".to_string(),
                valid_until_unix: now + 7200,
                buyer_binding_pubkey: None,
            }),
            now + 1200,
        )
        .unwrap();

        // u32 BE length prefixes guarantee zero field-shift ambiguity between ("ab", "c") and ("a", "bc")
        assert_ne!(offer_ab_c.signing_digest(), offer_a_bc.signing_digest());

        // P2TR on vin[0] is rejected (requires ECDSA input), whereas P2TR as extra_fee_inputs[0] works
        assert!(build_digital_good_purchase_tx(
            &offer_ab_c,
            None,
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xf0; 32],
                    vout: 0,
                },
                value_sats: 30_000,
                kind: SpendingKind::P2tr,
                secret_key: Some(buyer_sk.clone()),
            },
            vec![],
            sponsor_change.clone(),
            5,
            now,
        )
        .is_err());

        let draft = build_digital_good_purchase_tx(
            &offer_ab_c,
            None,
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xf1; 32],
                    vout: 0,
                },
                value_sats: 1_000,
                kind: SpendingKind::P2wpkh,
                secret_key: Some(buyer_sk.clone()),
            },
            vec![UtxoInput {
                outpoint: OutPoint {
                    txid: [0xf2; 32],
                    vout: 1,
                },
                value_sats: 25_000,
                kind: SpendingKind::P2tr,
                secret_key: Some(sponsor_sk),
            }],
            sponsor_change,
            5,
            now,
        )
        .unwrap();

        let adaptor_sig = buyer_sign_purchase_adaptor(&draft, &buyer_sk).unwrap();
        let settled =
            seller_verify_and_settle_purchase(&offer_ab_c, &draft, &adaptor_sig, &secret_t, now)
                .unwrap();

        // Settled tx tamper checks: wrong SIGHASH byte, mutated output value, wrong outpoint, bad adaptor_sig
        let mut bad_hashtype_tx = settled.clone();
        *bad_hashtype_tx.inputs[0].witness[0].last_mut().unwrap() = 0x81;
        assert!(
            buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &bad_hashtype_tx).is_err()
        );

        let mut bad_out_tx = settled.clone();
        bad_out_tx.outputs[1].value += 1;
        assert!(buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &bad_out_tx).is_err());

        let mut bad_prev_tx = settled.clone();
        bad_prev_tx.inputs[0].previous_output.vout = 9;
        assert!(buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &bad_prev_tx).is_err());

        let mut bad_adaptor = adaptor_sig.clone();
        bad_adaptor.dleq_c[0] ^= 0x01;
        assert!(buyer_extract_secret_from_settled_tx(&draft, &bad_adaptor, &settled).is_err());

        // ActivatedDigitalLicense tamper checks
        let extracted =
            buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &settled).unwrap();
        let DigitalGoodUnlockOutcome::ActivatedLicense(lic) =
            unlock_digital_good(&offer_ab_c, &extracted, None).unwrap()
        else {
            panic!("expected ActivatedLicense");
        };
        let mut wrong_scalar_lic = lic.clone();
        wrong_scalar_lic.activation_scalar_t = test_scalar(0x99);
        assert!(!verify_activated_license(&wrong_scalar_lic, now).unwrap());

        let mut zero_scalar_lic = lic.clone();
        zero_scalar_lic.activation_scalar_t = [0u8; 32];
        assert!(verify_activated_license(&zero_scalar_lic, now).is_err());

        let mut tampered_tier_lic = lic;
        tampered_tier_lic.offer.kind = DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
            product_id: "ab".to_string(),
            tier: "enterprise-forged".to_string(),
            valid_until_unix: now + 7200,
            buyer_binding_pubkey: None,
        });
        assert!(!verify_activated_license(&tampered_tier_lic, now).unwrap());
    }

    #[test]
    fn regression_mainnet_p2wpkh_vin0_rejected_while_p2sh_p2wpkh_and_p2pkh_succeed() {
        let net = Network::Mainnet;
        let seller_sk = test_sk(0xa1, net);
        let buyer_sk = test_sk(0xa2, net);
        let secret_t = test_scalar(0xa3);
        let point_t = secp_point_from_scalar(&secret_t).unwrap();
        let seller_addr = Address::p2sh_p2wpkh_from_pubkey(&seller_sk.compressed_pubkey(), net);
        let buyer_change = Address::p2sh_p2wpkh_from_pubkey(&buyer_sk.compressed_pubkey(), net);
        let now = 2_300_000_000u64;

        let offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            [0xa4; 32],
            seller_addr,
            net,
            1,
            25_000_000,
            point_t,
            DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
                product_id: "mainnet-guard".to_string(),
                tier: "pro".to_string(),
                valid_until_unix: now + 86_400,
                buyer_binding_pubkey: None,
            }),
            now + 600,
        )
        .unwrap();

        // 1. Mainnet native P2wpkh vin[0] MUST be rejected by build_digital_good_purchase_tx (-109 guard)
        let err = build_digital_good_purchase_tx(
            &offer,
            None,
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xa5; 32],
                    vout: 0,
                },
                value_sats: 30_000,
                kind: SpendingKind::P2wpkh,
                secret_key: Some(buyer_sk.clone()),
            },
            vec![],
            buyer_change.clone(),
            5,
            now,
        )
        .expect_err("Mainnet P2WPKH vin[0] must be rejected");
        assert!(err.contains("P2wpkh") && err.contains("Mainnet"));

        // 2. Mainnet P2shP2wpkh & P2pkh vin[0] both succeed end-to-end
        for kind in [SpendingKind::P2shP2wpkh, SpendingKind::P2pkh] {
            let draft = build_digital_good_purchase_tx(
                &offer,
                None,
                UtxoInput {
                    outpoint: OutPoint {
                        txid: [0xa6; 32],
                        vout: 0,
                    },
                    value_sats: 30_000,
                    kind,
                    secret_key: Some(buyer_sk.clone()),
                },
                vec![],
                buyer_change.clone(),
                5,
                now,
            )
            .expect("Mainnet P2shP2wpkh / P2pkh vin[0] must succeed");
            let adaptor_sig = buyer_sign_purchase_adaptor(&draft, &buyer_sk).unwrap();
            let settled =
                seller_verify_and_settle_purchase(&offer, &draft, &adaptor_sig, &secret_t, now)
                    .unwrap();
            let extracted =
                buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &settled).unwrap();
            assert_eq!(extracted, secret_t);

            // Forging a Mainnet draft into vin0_kind = P2wpkh is also rejected by validate_integrity & seller settle
            if kind == SpendingKind::P2shP2wpkh {
                let mut forged = draft.clone();
                forged.vin0_kind = SpendingKind::P2wpkh;
                forged.tx.inputs[0].script_sig.clear();
                forged.vin0_sighash = compute_vin0_sighash(
                    &forged.tx,
                    SpendingKind::P2wpkh,
                    &forged.buyer_pubkey,
                    forged.vin0_value_sats,
                )
                .unwrap();
                let forged_sig =
                    ecdsa_adaptor_sign(&buyer_sk, &forged.vin0_sighash, &forged.adaptor_point_t)
                        .unwrap();
                assert!(forged.validate_integrity().is_err());
                assert!(seller_verify_and_settle_purchase(
                    &offer,
                    &forged,
                    &forged_sig,
                    &secret_t,
                    now,
                )
                .is_err());
            }
        }

        // 3. Testnet P2wpkh vin[0] remains allowed
        run_verifiable_scalar_license_e2e_for_kind(SpendingKind::P2wpkh, Network::Testnet);
    }

    #[test]
    fn regression_high_s_malleated_der_signature_extracts_secret_across_all_vin0_kinds() {
        let cases = [
            (SpendingKind::P2shP2wpkh, Network::Mainnet),
            (SpendingKind::P2wpkh, Network::Regtest),
            (SpendingKind::P2pkh, Network::Mainnet),
        ];

        for (idx, (vin0_kind, net)) in cases.into_iter().enumerate() {
            let seller_sk = test_sk(0xb0 + (idx as u8) * 3, net);
            let buyer_sk = test_sk(0xb1 + (idx as u8) * 3, net);
            let secret_t = test_scalar(0xb2 + (idx as u8) * 3);
            let point_t = secp_point_from_scalar(&secret_t).unwrap();
            let seller_addr = Address::p2pkh_from_pubkey(&seller_sk.compressed_pubkey(), net);
            let buyer_change =
                Address::p2sh_p2wpkh_from_pubkey(&buyer_sk.compressed_pubkey(), net);
            let now = 2_400_000_000u64;

            let offer = DigitalGoodsOffer::create_signed(
                &seller_sk,
                [0xb9 + (idx as u8); 32],
                seller_addr,
                net,
                1,
                12_000_000,
                point_t,
                DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
                    product_id: "high-s-test".to_string(),
                    tier: "std".to_string(),
                    valid_until_unix: now + 86_400,
                    buyer_binding_pubkey: None,
                }),
                now + 600,
            )
            .unwrap();

            let draft = build_digital_good_purchase_tx(
                &offer,
                None,
                UtxoInput {
                    outpoint: OutPoint {
                        txid: [0xba + (idx as u8); 32],
                        vout: 0,
                    },
                    value_sats: 30_000,
                    kind: vin0_kind,
                    secret_key: Some(buyer_sk.clone()),
                },
                vec![],
                buyer_change,
                5,
                now,
            )
            .unwrap();
            let adaptor_sig = buyer_sign_purchase_adaptor(&draft, &buyer_sk).unwrap();
            let mut settled =
                seller_verify_and_settle_purchase(&offer, &draft, &adaptor_sig, &secret_t, now)
                    .unwrap();

            // Malleate the low-S DER signature in settled_tx into its consensus-valid High-S (r, n - s) twin
            match vin0_kind {
                SpendingKind::P2shP2wpkh | SpendingKind::P2wpkh => {
                    let orig = &settled.inputs[0].witness[0];
                    let high_s_der = malleate_der_to_high_s(&orig[..orig.len() - 1]);
                    // Prove low-S-only verify_ecdsa_der rejects high_s_der!
                    assert!(
                        !verify_ecdsa_der(&draft.buyer_pubkey, &draft.vin0_sighash, &high_s_der)
                            .unwrap()
                    );
                    let mut high_sig = high_s_der;
                    high_sig.push(SIGHASH_ALL as u8);
                    settled.inputs[0].witness[0] = high_sig;
                }
                SpendingKind::P2pkh => {
                    let ss = &settled.inputs[0].script_sig;
                    let sig_len = ss[0] as usize;
                    let orig_sig = &ss[1..1 + sig_len];
                    let high_s_der = malleate_der_to_high_s(&orig_sig[..orig_sig.len() - 1]);
                    assert!(
                        !verify_ecdsa_der(&draft.buyer_pubkey, &draft.vin0_sighash, &high_s_der)
                            .unwrap()
                    );
                    let mut new_ss = Vec::new();
                    new_ss.push((high_s_der.len() + 1) as u8);
                    new_ss.extend_from_slice(&high_s_der);
                    new_ss.push(SIGHASH_ALL as u8);
                    new_ss.push(33u8);
                    new_ss.extend_from_slice(&draft.buyer_pubkey);
                    settled.inputs[0].script_sig = new_ss;
                }
                SpendingKind::P2tr => unreachable!(),
            }

            let extracted =
                buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &settled)
                    .expect("High-S malleated settled_tx must still extract secret_t");
            assert_eq!(extracted, secret_t);
        }
    }

    #[test]
    fn regression_malleated_p2pkh_scriptsig_nonminimal_pushdata_and_extra_opcodes() {
        let net = Network::Mainnet;
        let seller_sk = test_sk(0xc1, net);
        let buyer_sk = test_sk(0xc2, net);
        let secret_t = test_scalar(0xc3);
        let point_t = secp_point_from_scalar(&secret_t).unwrap();
        let seller_addr = Address::p2pkh_from_pubkey(&seller_sk.compressed_pubkey(), net);
        let buyer_change = Address::p2pkh_from_pubkey(&buyer_sk.compressed_pubkey(), net);
        let now = 2_500_000_000u64;

        let offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            [0xc4; 32],
            seller_addr,
            net,
            1,
            30_000_000,
            point_t,
            DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
                product_id: "legacy-malleability".to_string(),
                tier: "pro".to_string(),
                valid_until_unix: now + 86_400,
                buyer_binding_pubkey: None,
            }),
            now + 600,
        )
        .unwrap();

        let draft = build_digital_good_purchase_tx(
            &offer,
            None,
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xc5; 32],
                    vout: 0,
                },
                value_sats: 35_000,
                kind: SpendingKind::P2pkh,
                secret_key: Some(buyer_sk.clone()),
            },
            vec![],
            buyer_change,
            5,
            now,
        )
        .unwrap();
        let adaptor_sig = buyer_sign_purchase_adaptor(&draft, &buyer_sk).unwrap();
        let settled =
            seller_verify_and_settle_purchase(&offer, &draft, &adaptor_sig, &secret_t, now)
                .unwrap();

        let orig_ss = &settled.inputs[0].script_sig;
        let orig_sig_len = orig_ss[0] as usize;
        let orig_sig_with_ht = &orig_ss[1..1 + orig_sig_len];
        let high_s_der = malleate_der_to_high_s(&orig_sig_with_ht[..orig_sig_with_ht.len() - 1]);
        let mut high_s_with_ht = high_s_der;
        high_s_with_ht.push(SIGHASH_ALL as u8);

        // Build block-consensus-valid malleated scriptSig:
        // OP_0 OP_DROP <4B dummy> OP_DROP <35B decoy ending in 0x01> OP_DROP OP_NOP
        // OP_PUSHDATA1 <len> <high_s_sig||0x01> OP_PUSHDATA2 <33 LE> <33B buyer_pubkey>
        const OP_DROP: u8 = 0x75;
        const OP_NOP: u8 = 0x61;
        let mut malleated_ss = Vec::new();
        malleated_ss.push(OP_0);
        malleated_ss.push(OP_DROP);
        malleated_ss.extend_from_slice(&[0x04, 0xde, 0xad, 0xbe, 0xef, OP_DROP]);
        let mut decoy_sig = vec![0x30u8; 35];
        *decoy_sig.last_mut().unwrap() = SIGHASH_ALL as u8;
        malleated_ss.push(decoy_sig.len() as u8);
        malleated_ss.extend_from_slice(&decoy_sig);
        malleated_ss.push(OP_DROP);
        malleated_ss.push(OP_NOP);

        // Non-minimal OP_PUSHDATA1 for signature
        malleated_ss.push(OP_PUSHDATA1);
        malleated_ss.push(high_s_with_ht.len() as u8);
        malleated_ss.extend_from_slice(&high_s_with_ht);

        // Non-minimal OP_PUSHDATA2 for 33-byte buyer_pubkey
        malleated_ss.push(OP_PUSHDATA2);
        malleated_ss.extend_from_slice(&(33u16).to_le_bytes());
        malleated_ss.extend_from_slice(&draft.buyer_pubkey);

        let mut malleated_tx = settled.clone();
        malleated_tx.inputs[0].script_sig = malleated_ss;
        let extracted =
            buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &malleated_tx)
                .expect("OP_PUSHDATA1/2 + <dummy> OP_DROP malleated P2PKH scriptSig must extract t");
        assert_eq!(extracted, secret_t);

        // Also test non-minimal OP_PUSHDATA4 for buyer_pubkey
        let mut pd4_ss = Vec::new();
        pd4_ss.push(OP_PUSHDATA1);
        pd4_ss.push(orig_sig_with_ht.len() as u8);
        pd4_ss.extend_from_slice(orig_sig_with_ht);
        pd4_ss.push(OP_PUSHDATA4);
        pd4_ss.extend_from_slice(&(33u32).to_le_bytes());
        pd4_ss.extend_from_slice(&draft.buyer_pubkey);
        let mut pd4_tx = settled.clone();
        pd4_tx.inputs[0].script_sig = pd4_ss;
        assert_eq!(
            buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &pd4_tx).unwrap(),
            secret_t
        );

        // Negative: > MAX_SCRIPT_SIZE (10_001 NOPs + valid scriptSig) rejected
        let mut oversized_tx = settled.clone();
        let mut huge_ss = vec![OP_NOP; MAX_SCRIPT_SIZE];
        huge_ss.extend_from_slice(orig_ss);
        oversized_tx.inputs[0].script_sig = huge_ss;
        assert!(buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &oversized_tx).is_err());

        // Negative: missing buyer_pubkey push rejected
        let mut no_pk_tx = settled.clone();
        let mut only_sig_ss = Vec::new();
        only_sig_ss.push(orig_sig_with_ht.len() as u8);
        only_sig_ss.extend_from_slice(orig_sig_with_ht);
        no_pk_tx.inputs[0].script_sig = only_sig_ss;
        assert!(buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &no_pk_tx).is_err());

        // Negative: truncated OP_PUSHDATA1 / OP_PUSHDATA2 / OP_PUSHDATA4 rejected cleanly
        for bad_ss in [
            vec![OP_PUSHDATA1],
            vec![OP_PUSHDATA1, 5, 1, 2],
            vec![OP_PUSHDATA2, 0x05],
            vec![OP_PUSHDATA2, 0x05, 0x00, 1],
            vec![OP_PUSHDATA4, 0x01, 0x00],
            vec![OP_PUSHDATA4, 0xff, 0xff, 0xff, 0xff],
        ] {
            let mut trunc_tx = settled.clone();
            trunc_tx.inputs[0].script_sig = bad_ss;
            assert!(buyer_extract_secret_from_settled_tx(&draft, &adaptor_sig, &trunc_tx).is_err());
        }
    }

    #[test]
    fn regression_nonfinal_locktime_sequence_conservation_and_mismatched_offer_rejected() {
        let net = Network::Mainnet;
        let seller_sk = test_sk(0xd1, net);
        let buyer_sk = test_sk(0xd2, net);
        let secret_t = test_scalar(0xd3);
        let point_t = secp_point_from_scalar(&secret_t).unwrap();
        let seller_addr = Address::p2sh_p2wpkh_from_pubkey(&seller_sk.compressed_pubkey(), net);
        let buyer_change = Address::p2sh_p2wpkh_from_pubkey(&buyer_sk.compressed_pubkey(), net);
        let now = 2_600_000_000u64;

        let offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            [0xd4; 32],
            seller_addr.clone(),
            net,
            1,
            100_000_000, // 1.00000000 MSC
            point_t,
            DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
                product_id: "finality-guard".to_string(),
                tier: "enterprise".to_string(),
                valid_until_unix: now + 86_400,
                buyer_binding_pubkey: None,
            }),
            now + 600,
        )
        .unwrap();

        let draft = build_digital_good_purchase_tx(
            &offer,
            None,
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xd5; 32],
                    vout: 0,
                },
                value_sats: 30_000,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: Some(buyer_sk.clone()),
            },
            vec![],
            buyer_change.clone(),
            5,
            now,
        )
        .unwrap();
        let adaptor_sig = buyer_sign_purchase_adaptor(&draft, &buyer_sk).unwrap();

        // 1. Future tx.lock_time != 0 trap (even with recomputed sighash + valid adaptor_sig!) rejected
        let mut locktime_draft = draft.clone();
        locktime_draft.tx.lock_time = 900_000;
        locktime_draft.vin0_sighash = compute_vin0_sighash(
            &locktime_draft.tx,
            locktime_draft.vin0_kind,
            &locktime_draft.buyer_pubkey,
            locktime_draft.vin0_value_sats,
        )
        .unwrap();
        let locktime_sig = ecdsa_adaptor_sign(
            &buyer_sk,
            &locktime_draft.vin0_sighash,
            &locktime_draft.adaptor_point_t,
        )
        .unwrap();
        assert!(locktime_draft.validate_integrity().is_err());
        assert!(seller_verify_and_settle_purchase(
            &offer,
            &locktime_draft,
            &locktime_sig,
            &secret_t,
            now,
        )
        .is_err());

        // 2. Non-DEFAULT_SEQUENCE (both BIP-125 RBF 0xfffffffd and BIP-68 relative locktime 0x00000010) rejected
        for bad_seq in [0xffff_fffdu32, 0x0000_0010u32, 0xffff_ffffu32] {
            let mut seq_draft = draft.clone();
            seq_draft.tx.inputs[0].sequence = bad_seq;
            seq_draft.vin0_sighash = compute_vin0_sighash(
                &seq_draft.tx,
                seq_draft.vin0_kind,
                &seq_draft.buyer_pubkey,
                seq_draft.vin0_value_sats,
            )
            .unwrap();
            let seq_sig = ecdsa_adaptor_sign(
                &buyer_sk,
                &seq_draft.vin0_sighash,
                &seq_draft.adaptor_point_t,
            )
            .unwrap();
            assert!(seq_draft.validate_integrity().is_err());
            assert!(seller_verify_and_settle_purchase(
                &offer,
                &seq_draft,
                &seq_sig,
                &secret_t,
                now,
            )
            .is_err());
        }

        // 3. tx.version != 2, conservation mismatch, reference_sats/change_sats/payload_hex mismatch rejected
        let mut ver_draft = draft.clone();
        ver_draft.tx.version = 1;
        assert!(ver_draft.validate_integrity().is_err());

        let mut fee_zero_draft = draft.clone();
        fee_zero_draft.fee_sats = 0;
        assert!(fee_zero_draft.validate_integrity().is_err());

        let mut conservation_draft = draft.clone();
        conservation_draft.fee_sats += 1;
        assert!(conservation_draft.validate_integrity().is_err());

        let mut ref_mismatch_draft = draft.clone();
        ref_mismatch_draft.reference_sats += 1;
        assert!(ref_mismatch_draft.validate_integrity().is_err());

        let mut change_mismatch_draft = draft.clone();
        change_mismatch_draft.change_sats += 1;
        assert!(change_mismatch_draft.validate_integrity().is_err());

        let mut hex_mismatch_draft = draft.clone();
        hex_mismatch_draft.payload_hex = "00000000000000010000000000000001".to_string();
        assert!(hex_mismatch_draft.validate_integrity().is_err());

        // 4. Mismatched offer (underpayment draft paying 1 atomic unit under same adaptor_point_t) rejected by seller_verify_and_settle_purchase!
        let cheap_offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            [0xd4; 32],
            seller_addr,
            net,
            1,
            1, // 0.00000001 MSC instead of 1.00000000 MSC!
            point_t,
            DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
                product_id: "finality-guard".to_string(),
                tier: "enterprise".to_string(),
                valid_until_unix: now + 86_400,
                buyer_binding_pubkey: None,
            }),
            now + 600,
        )
        .unwrap();
        let underpaid_draft = build_digital_good_purchase_tx(
            &cheap_offer,
            None,
            UtxoInput {
                outpoint: OutPoint {
                    txid: [0xd6; 32],
                    vout: 0,
                },
                value_sats: 30_000,
                kind: SpendingKind::P2shP2wpkh,
                secret_key: Some(buyer_sk.clone()),
            },
            vec![],
            buyer_change,
            5,
            now,
        )
        .unwrap();
        let underpaid_sig = buyer_sign_purchase_adaptor(&underpaid_draft, &buyer_sk).unwrap();
        assert!(seller_verify_and_settle_purchase(
            &offer,
            &underpaid_draft,
            &underpaid_sig,
            &secret_t,
            now,
        )
        .is_err());

        // 5. Expired offer at settlement time rejected by seller_verify_and_settle_purchase
        assert!(seller_verify_and_settle_purchase(
            &offer,
            &draft,
            &adaptor_sig,
            &secret_t,
            now + 600,
        )
        .is_err());
    }

    #[test]
    fn regression_key_committed_payload_requires_verified_ciphertext_before_payment() {
        let net = Network::Mainnet;
        let seller_sk = test_sk(0xe1, net);
        let buyer_sk = test_sk(0xe2, net);
        let secret_t = test_scalar(0xe3);
        let listing_id = [0xe4; 32];
        let seller_addr = Address::p2pkh_from_pubkey(&seller_sk.compressed_pubkey(), net);
        let buyer_change = Address::p2sh_p2wpkh_from_pubkey(&buyer_sk.compressed_pubkey(), net);
        let now = 2_700_000_000u64;

        let (valid_ct, point_t) = encrypt_digital_good_payload(
            &secret_t,
            &listing_id,
            &[0x45; 16],
            b"VERIFIED_PAYLOAD_DATA",
        )
        .unwrap();

        let payload_offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            seller_addr.clone(),
            net,
            1,
            15_000_000,
            point_t,
            DigitalGoodKind::KeyCommittedPayload {
                ciphertext_sha256: valid_ct.sha256(),
                plaintext_sha256: sha256(b"VERIFIED_PAYLOAD_DATA"),
            },
            now + 600,
        )
        .unwrap();

        let make_utxo = || UtxoInput {
            outpoint: OutPoint {
                txid: [0xe5; 32],
                vout: 0,
            },
            value_sats: 30_000,
            kind: SpendingKind::P2shP2wpkh,
            secret_key: Some(buyer_sk.clone()),
        };

        // 1. Missing ciphertext_opt (None) on KeyCommittedPayload MUST be rejected (prevents ciphertext withholding!)
        assert!(build_digital_good_purchase_tx(
            &payload_offer,
            None,
            make_utxo(),
            vec![],
            buyer_change.clone(),
            5,
            now,
        )
        .is_err());

        // 2. Wrong / tampered ciphertext_opt on KeyCommittedPayload MUST be rejected
        let mut wrong_ct = valid_ct.clone();
        wrong_ct.ciphertext[0] ^= 0x01;
        assert!(build_digital_good_purchase_tx(
            &payload_offer,
            Some(&wrong_ct),
            make_utxo(),
            vec![],
            buyer_change.clone(),
            5,
            now,
        )
        .is_err());

        // 3. Seller-signed oversized ciphertext (> MAX_DIGITAL_GOOD_PLAINTEXT_BYTES) rejected BEFORE payment
        let mut oversized_ct = valid_ct.clone();
        oversized_ct.ciphertext = vec![0xaa; MAX_DIGITAL_GOOD_PLAINTEXT_BYTES + 1];
        let oversized_offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            seller_addr.clone(),
            net,
            1,
            15_000_000,
            point_t,
            DigitalGoodKind::KeyCommittedPayload {
                ciphertext_sha256: oversized_ct.sha256(),
                plaintext_sha256: sha256(b"OVERSIZED"),
            },
            now + 600,
        )
        .unwrap();
        assert!(build_digital_good_purchase_tx(
            &oversized_offer,
            Some(&oversized_ct),
            make_utxo(),
            vec![],
            buyer_change.clone(),
            5,
            now,
        )
        .is_err());

        // 4. Matching valid_ct on KeyCommittedPayload succeeds
        assert!(build_digital_good_purchase_tx(
            &payload_offer,
            Some(&valid_ct),
            make_utxo(),
            vec![],
            buyer_change.clone(),
            5,
            now,
        )
        .is_ok());

        // 5. Passing Some(&valid_ct) on VerifiableScalarLicense MUST be rejected; None succeeds
        let license_offer = DigitalGoodsOffer::create_signed(
            &seller_sk,
            listing_id,
            seller_addr,
            net,
            1,
            15_000_000,
            point_t,
            DigitalGoodKind::VerifiableScalarLicense(LicenseGrantTerms {
                product_id: "scalar-only".to_string(),
                tier: "pro".to_string(),
                valid_until_unix: now + 86_400,
                buyer_binding_pubkey: None,
            }),
            now + 600,
        )
        .unwrap();
        assert!(build_digital_good_purchase_tx(
            &license_offer,
            Some(&valid_ct),
            make_utxo(),
            vec![],
            buyer_change.clone(),
            5,
            now,
        )
        .is_err());
        assert!(build_digital_good_purchase_tx(
            &license_offer,
            None,
            make_utxo(),
            vec![],
            buyer_change,
            5,
            now,
        )
        .is_ok());
    }
}
