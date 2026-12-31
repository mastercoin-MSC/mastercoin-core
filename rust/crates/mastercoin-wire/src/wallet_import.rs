//! Universal Wallet Importer (`std`-only, zero external dependencies).
//!
//! Auto-detects and normalizes imports from virtually any Bitcoin, Omni/Mastercoin,
//! or hardware wallet format into a single Mastercoin encrypted `MCW1` vault or
//! watch-only store, shared identically across Desktop (macOS/Linux/Windows),
//! Mobile (iOS/Android via `mastercoin-mobile-ffi`), Webapp (WASM), and MCP.
//!
//! Supported formats:
//! - **BIP-39 Mnemonics** (12/15/18/21/24 English words + optional passphrase via
//!   standard PBKDF2-HMAC-SHA512, 2048 rounds)
//! - **WIF Private Keys** (mainnet `K`/`L`/`5`, testnet/signet/regtest `c`/`9`)
//! - **BIP-32 / SLIP-132 Extended Private Keys** (`xprv`, `yprv`, `zprv`, `tprv`, `uprv`, `vprv`)
//! - **BIP-32 / SLIP-132 Extended Public Keys (Watch-Only)** (`xpub`, `ypub`, `zpub`, `tpub`, `upub`, `vpub`)
//! - **BIP-380 Output Descriptors** (`pkh(...)`, `wpkh(...)`, `sh(wpkh(...))`, `tr(...)`, `wsh(...)`)
//! - **Bitcoin Core / Omni Core `dumpwallet` exports** (extracts master `xprv` or WIF keys)
//! - **Mastercoin Native** (`MCW1` encrypted base64 backup, `mscseed1...` recovery code)
//! - **Raw 64-character hex seed** (32 bytes)

use crate::address::Network;
use crate::base58;
use crate::bip39;
use crate::hash::sha256;
use crate::hex;

/// Maximum raw import payload accepted (256 KiB — covers multi-thousand-key `dumpwallet` files).
pub const MAX_WALLET_IMPORT_BYTES: usize = 256 * 1024;

/// secp256k1 group order `n` (big-endian) for strict private scalar range checking (`1 <= k < n`).
const SECP256K1_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B,
    0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// secp256k1 field prime `p` (big-endian); a compressed public key's
/// x-coordinate must satisfy `x < p` to name a field element at all.
const SECP256K1_FIELD_P: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFE, 0xFF, 0xFF, 0xFC, 0x2F,
];

fn zeroize_slice(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Overwrites a `String`'s bytes with zeros in place, then clears it, so
/// secret text (recovery codes, descriptors carrying keys) does not linger
/// in the heap allocation after the owning value is dropped.
fn zeroize_string(s: &mut String) {
    if s.is_empty() {
        return;
    }
    // SAFETY: Overwriting every byte with ASCII NUL (0x00) preserves UTF-8 validity.
    unsafe { zeroize_slice(s.as_bytes_mut()) };
    s.clear();
}

fn is_valid_secp256k1_scalar(bytes: &[u8; 32]) -> bool {
    let all_zero = bytes.iter().all(|&b| b == 0);
    if all_zero {
        return false;
    }
    bytes < &SECP256K1_ORDER
}

// ---------------------------------------------------------------------------
// FIPS 180-4 SHA-512, HMAC-SHA512, and PBKDF2-HMAC-SHA512 (for standard BIP-39)
// ---------------------------------------------------------------------------

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
];

/// Compute FIPS 180-4 SHA-512 digest.
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h: [u64; 8] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
    ];

    let bit_len = (data.len() as u128) * 8;
    let mut padded = Vec::with_capacity(((data.len() + 17 + 127) / 128) * 128);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 128) != 112 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u64; 80];
    for chunk in padded.chunks_exact(128) {
        for i in 0..16 {
            let off = i * 8;
            w[i] = u64::from_be_bytes([
                chunk[off],
                chunk[off + 1],
                chunk[off + 2],
                chunk[off + 3],
                chunk[off + 4],
                chunk[off + 5],
                chunk[off + 6],
                chunk[off + 7],
            ]);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA512_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 64];
    for (i, word) in h.iter().enumerate() {
        out[i * 8..(i + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    zeroize_slice(&mut padded);
    out
}

/// Compute RFC 2104 HMAC-SHA512.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut key_block = [0u8; 128];
    if key.len() > 128 {
        let digest = sha512(key);
        key_block[..64].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    for i in 0..128 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Vec::with_capacity(128 + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = sha512(&inner);
    zeroize_slice(&mut inner);

    let mut outer = [0u8; 128 + 64];
    outer[..128].copy_from_slice(&opad);
    outer[128..].copy_from_slice(&inner_hash);
    let result = sha512(&outer);

    zeroize_slice(&mut key_block);
    zeroize_slice(&mut ipad);
    zeroize_slice(&mut opad);
    zeroize_slice(&mut outer);
    result
}

/// Derive standard 64-byte BIP-39 seed via PBKDF2-HMAC-SHA512 (2048 rounds, salt = `"mnemonic" || passphrase`).
pub fn bip39_mnemonic_to_seed64(normalized_mnemonic: &str, passphrase: &str) -> [u8; 64] {
    let mut salt = Vec::with_capacity(8 + passphrase.len() + 4);
    salt.extend_from_slice(b"mnemonic");
    salt.extend_from_slice(passphrase.as_bytes());
    salt.extend_from_slice(&1u32.to_be_bytes());

    let mut u = hmac_sha512(normalized_mnemonic.as_bytes(), &salt);
    let mut out = u;
    for _ in 1..2048 {
        u = hmac_sha512(normalized_mnemonic.as_bytes(), &u);
        for i in 0..64 {
            out[i] ^= u[i];
        }
    }
    zeroize_slice(&mut salt);
    zeroize_slice(&mut u);
    out
}

// ---------------------------------------------------------------------------
// Extended key (BIP-32 / SLIP-132) & WIF metadata
// ---------------------------------------------------------------------------

struct ExtKeyVersion {
    bytes: [u8; 4],
    prefix: &'static str,
    is_private: bool,
    network: Network,
    script_hint: &'static str,
}

const EXT_KEY_VERSIONS: &[ExtKeyVersion] = &[
    // Mainnet
    ExtKeyVersion { bytes: [0x04, 0x88, 0xAD, 0xE4], prefix: "xprv", is_private: true, network: Network::Mainnet, script_hint: "bip44_legacy_or_multi" },
    ExtKeyVersion { bytes: [0x04, 0x88, 0xB2, 0x1E], prefix: "xpub", is_private: false, network: Network::Mainnet, script_hint: "bip44_legacy_or_multi" },
    ExtKeyVersion { bytes: [0x04, 0x9D, 0x78, 0x78], prefix: "yprv", is_private: true, network: Network::Mainnet, script_hint: "bip49_p2sh_p2wpkh" },
    ExtKeyVersion { bytes: [0x04, 0x9D, 0x7C, 0xB2], prefix: "ypub", is_private: false, network: Network::Mainnet, script_hint: "bip49_p2sh_p2wpkh" },
    ExtKeyVersion { bytes: [0x04, 0xB2, 0x43, 0x0C], prefix: "zprv", is_private: true, network: Network::Mainnet, script_hint: "bip84_p2wpkh" },
    ExtKeyVersion { bytes: [0x04, 0xB2, 0x47, 0x46], prefix: "zpub", is_private: false, network: Network::Mainnet, script_hint: "bip84_p2wpkh" },
    // Testnet / Signet / Regtest
    ExtKeyVersion { bytes: [0x04, 0x35, 0x83, 0x94], prefix: "tprv", is_private: true, network: Network::Testnet, script_hint: "bip44_legacy_or_multi" },
    ExtKeyVersion { bytes: [0x04, 0x35, 0x87, 0xCF], prefix: "tpub", is_private: false, network: Network::Testnet, script_hint: "bip44_legacy_or_multi" },
    ExtKeyVersion { bytes: [0x04, 0x4A, 0x4E, 0x28], prefix: "uprv", is_private: true, network: Network::Testnet, script_hint: "bip49_p2sh_p2wpkh" },
    ExtKeyVersion { bytes: [0x04, 0x4A, 0x52, 0x62], prefix: "upub", is_private: false, network: Network::Testnet, script_hint: "bip49_p2sh_p2wpkh" },
    ExtKeyVersion { bytes: [0x04, 0x5F, 0x18, 0xBC], prefix: "vprv", is_private: true, network: Network::Testnet, script_hint: "bip84_p2wpkh" },
    ExtKeyVersion { bytes: [0x04, 0x5F, 0x1C, 0xF6], prefix: "vpub", is_private: false, network: Network::Testnet, script_hint: "bip84_p2wpkh" },
];

/// Classified format of an imported wallet payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportedWalletFormat {
    Bip39Mnemonic { word_count: usize },
    WifPrivateKey { network: Network, compressed: bool },
    ExtendedPrivateKey { prefix: String, network: Network, script_hint: String },
    ExtendedPublicKey { prefix: String, network: Network, script_hint: String },
    OutputDescriptor { kind: String, watch_only: bool },
    BitcoinCoreDumpWallet { key_count: usize, has_hd_master: bool },
    MastercoinRecoveryCode,
    MastercoinMcwBackup,
    RawHexSeed,
}

impl ImportedWalletFormat {
    pub fn kind_name(&self) -> &'static str {
        match self {
            ImportedWalletFormat::Bip39Mnemonic { .. } => "bip39_mnemonic",
            ImportedWalletFormat::WifPrivateKey { .. } => "wif_private_key",
            ImportedWalletFormat::ExtendedPrivateKey { .. } => "extended_private_key",
            ImportedWalletFormat::ExtendedPublicKey { .. } => "extended_public_key",
            ImportedWalletFormat::OutputDescriptor { .. } => "output_descriptor",
            ImportedWalletFormat::BitcoinCoreDumpWallet { .. } => "bitcoin_core_dumpwallet",
            ImportedWalletFormat::MastercoinRecoveryCode => "mastercoin_recovery_code",
            ImportedWalletFormat::MastercoinMcwBackup => "mastercoin_mcw1_backup",
            ImportedWalletFormat::RawHexSeed => "raw_hex_seed",
        }
    }
}

/// Zero-secret inspection metadata returned by [`inspect_wallet_import`].
/// Safe to log or return to AI/MCP clients because it never echoes secret material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletImportInspection {
    pub format: ImportedWalletFormat,
    pub can_spend: bool,
    pub watch_only: bool,
    pub network_hint: Option<Network>,
    pub script_hint: String,
    pub requires_passphrase: bool,
    pub supports_optional_passphrase: bool,
    pub summary: String,
}

/// Normalized wallet import ready to seal into an encrypted `MCW1` vault or watch-only store.
pub enum NormalizedWalletImport {
    Spendable {
        inspection: WalletImportInspection,
        root_seed_32: [u8; 32],
        bip39_seed_64: Option<[u8; 64]>,
        wif_privkey: Option<([u8; 32], Network, bool)>,
        extended_privkey: Option<[u8; 78]>,
    },
    WatchOnly {
        inspection: WalletImportInspection,
        descriptor_or_xpub: String,
    },
    EncryptedMcw {
        inspection: WalletImportInspection,
        mcw_base64: String,
    },
    MastercoinRecovery {
        inspection: WalletImportInspection,
        recovery_code: String,
    },
}

impl Drop for NormalizedWalletImport {
    fn drop(&mut self) {
        match self {
            NormalizedWalletImport::Spendable {
                root_seed_32,
                bip39_seed_64,
                wif_privkey,
                extended_privkey,
                ..
            } => {
                zeroize_slice(root_seed_32);
                if let Some(ref mut s64) = bip39_seed_64 {
                    zeroize_slice(s64);
                }
                if let Some((ref mut k, _, _)) = wif_privkey {
                    zeroize_slice(k);
                }
                if let Some(ref mut x) = extended_privkey {
                    zeroize_slice(x);
                }
            }
            // A recovery code is seed-equivalent and an MCW blob's ciphertext
            // container must still not sit in freed heap; descriptors are
            // wiped too so a key-bearing descriptor can never linger.
            NormalizedWalletImport::EncryptedMcw { mcw_base64, .. } => {
                zeroize_string(mcw_base64);
            }
            NormalizedWalletImport::MastercoinRecovery { recovery_code, .. } => {
                zeroize_string(recovery_code);
            }
            NormalizedWalletImport::WatchOnly {
                descriptor_or_xpub, ..
            } => {
                zeroize_string(descriptor_or_xpub);
            }
        }
    }
}

fn domain_seed_32(tag: &[u8], material: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(tag.len() + 1 + material.len());
    buf.extend_from_slice(tag);
    buf.push(0x00);
    buf.extend_from_slice(material);
    let out = sha256(&buf);
    zeroize_slice(&mut buf);
    out
}

fn try_decode_wif(s: &str) -> Option<([u8; 32], Network, bool)> {
    if s.len() < 50 || s.len() > 54 || s.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    let mut payload = base58::decode_check(s).ok()?;
    let network = match *payload.first()? {
        0x80 => Network::Mainnet,
        0xEF => Network::Testnet,
        _ => {
            zeroize_slice(&mut payload);
            return None;
        }
    };
    let compressed = match payload.len() {
        33 => false,
        34 if payload[33] == 0x01 => true,
        _ => {
            zeroize_slice(&mut payload);
            return None;
        }
    };
    let mut key = [0u8; 32];
    key.copy_from_slice(&payload[1..33]);
    zeroize_slice(&mut payload);
    if !is_valid_secp256k1_scalar(&key) {
        zeroize_slice(&mut key);
        return None;
    }
    Some((key, network, compressed))
}

fn try_decode_ext_key(s: &str) -> Option<([u8; 78], &'static ExtKeyVersion)> {
    if s.len() < 100 || s.len() > 120 || s.chars().any(|c| c.is_whitespace()) {
        return None;
    }
    let mut payload = base58::decode_check(s).ok()?;
    if payload.len() != 78 {
        zeroize_slice(&mut payload);
        return None;
    }
    let Some(ver) = EXT_KEY_VERSIONS.iter().find(|v| v.bytes == payload[0..4]) else {
        zeroize_slice(&mut payload);
        return None;
    };
    if ver.is_private {
        if payload[45] != 0x00 {
            zeroize_slice(&mut payload);
            return None;
        }
        let mut scalar = [0u8; 32];
        scalar.copy_from_slice(&payload[46..78]);
        let valid = is_valid_secp256k1_scalar(&scalar);
        zeroize_slice(&mut scalar);
        if !valid {
            zeroize_slice(&mut payload);
            return None;
        }
    } else if payload[45] != 0x02 && payload[45] != 0x03 {
        zeroize_slice(&mut payload);
        return None;
    } else {
        // A compressed public key must at least name a field element:
        // reject x-coordinates >= p instead of importing a garbage xpub.
        let mut x = [0u8; 32];
        x.copy_from_slice(&payload[46..78]);
        let in_field = x < SECP256K1_FIELD_P;
        zeroize_slice(&mut x);
        if !in_field {
            zeroize_slice(&mut payload);
            return None;
        }
    }
    let mut arr = [0u8; 78];
    arr.copy_from_slice(&payload);
    zeroize_slice(&mut payload);
    Some((arr, ver))
}

fn try_classify_descriptor(s: &str) -> Option<(String, bool, Option<Network>)> {
    if s.contains('\n') || s.contains('\r') || s.len() > 4096 {
        return None;
    }
    const PREFIXES: &[(&str, &str)] = &[
        ("sh(wpkh(", "sh_wpkh"),
        ("sh(wsh(", "sh_wsh"),
        ("wpkh(", "wpkh"),
        ("wsh(", "wsh"),
        ("pkh(", "pkh"),
        ("tr(", "tr"),
        ("multi(", "multi"),
        ("sortedmulti(", "sortedmulti"),
        ("combo(", "combo"),
    ];
    let matched = PREFIXES.iter().find(|(p, _)| s.starts_with(p))?;
    let body = match s.rsplit_once('#') {
        Some((b, csum)) => {
            if csum.len() != 8 || !csum.bytes().all(|c| c.is_ascii_alphanumeric()) {
                return None;
            }
            b
        }
        None => s,
    };
    if !body.ends_with(')') {
        return None;
    }
    let mut depth = 0i32;
    for b in body.bytes() {
        match b {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth < 0 {
                    return None;
                }
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }

    // BIP-380 descriptors may embed WIF private keys directly
    // (`wpkh(L5...)`, `multi(2,L5...,Kx...)`). Scan every base58 token
    // against the strict WIF decoder and capture its network hint.
    let mut has_priv = body.contains("xprv")
        || body.contains("yprv")
        || body.contains("zprv")
        || body.contains("tprv")
        || body.contains("uprv")
        || body.contains("vprv");
    let mut wif_net: Option<Network> = None;
    for tok in body.split(|c: char| !c.is_ascii_alphanumeric()) {
        if tok.len() >= 50 && tok.len() <= 54 {
            if let Some((mut k, net, _)) = try_decode_wif(tok) {
                zeroize_slice(&mut k);
                has_priv = true;
                if wif_net.is_none() {
                    wif_net = Some(net);
                }
            }
        }
    }
    let net = if let Some(n) = wif_net {
        Some(n)
    } else if body.contains("tpub")
        || body.contains("tprv")
        || body.contains("upub")
        || body.contains("uprv")
        || body.contains("vpub")
        || body.contains("vprv")
        || body.contains("/1'/")
        || body.contains("/1h/")
    {
        Some(Network::Testnet)
    } else if body.contains("xpub")
        || body.contains("xprv")
        || body.contains("ypub")
        || body.contains("yprv")
        || body.contains("zpub")
        || body.contains("zprv")
        || body.contains("/0'/")
        || body.contains("/0h/")
    {
        Some(Network::Mainnet)
    } else {
        None
    };

    Some((matched.1.to_string(), !has_priv, net))
}

struct DumpWalletParsed {
    key_count: usize,
    hd_master: Option<([u8; 78], &'static ExtKeyVersion)>,
    first_wif: Option<([u8; 32], Network, bool)>,
}

impl Drop for DumpWalletParsed {
    fn drop(&mut self) {
        if let Some((ref mut xprv, _)) = self.hd_master {
            zeroize_slice(xprv);
        }
        if let Some((ref mut key, _, _)) = self.first_wif {
            zeroize_slice(key);
        }
    }
}

fn try_parse_dumpwallet(s: &str) -> Option<DumpWalletParsed> {
    if !s.contains('\n') {
        return None;
    }
    let mut key_count = 0usize;
    let mut hd_master: Option<([u8; 78], &'static ExtKeyVersion)> = None;
    let mut first_wif: Option<([u8; 32], Network, bool)> = None;
    let mut saw_dump_header = false;

    for line in s.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("wallet dump created by")
                || lower.contains("extended private masterkey:")
            {
                saw_dump_header = true;
            }
            if let Some(idx) = lower.find("extended private masterkey:") {
                let rest = trimmed[idx + "extended private masterkey:".len()..].trim();
                if let Some(tok) = rest.split_whitespace().next() {
                    if let Some((mut arr, ver)) = try_decode_ext_key(tok) {
                        if ver.is_private {
                            if let Some((ref mut old, _)) = hd_master {
                                zeroize_slice(old);
                            }
                            hd_master = Some((arr, ver));
                        } else {
                            zeroize_slice(&mut arr);
                        }
                    }
                }
            }
            continue;
        }
        let Some(first_tok) = trimmed.split_whitespace().next() else {
            continue;
        };
        if let Some((mut key, net, comp)) = try_decode_wif(first_tok) {
            key_count += 1;
            if first_wif.is_none() {
                first_wif = Some((key, net, comp));
            } else {
                zeroize_slice(&mut key);
            }
        }
    }

    let parsed = DumpWalletParsed {
        key_count,
        hd_master,
        first_wif,
    };
    if (saw_dump_header || parsed.key_count >= 2)
        && (parsed.hd_master.is_some() || parsed.first_wif.is_some())
    {
        Some(parsed)
    } else {
        // `parsed` drops here and zeroizes any decoded `hd_master` / `first_wif`.
        None
    }
}

/// Strict RFC 4648 base64 decoder: whitespace between groups is tolerated
/// (wrapped backups), but length, alphabet, padding placement, and canonical
/// trailing bits are all enforced.
fn decode_base64_strict(s: &str) -> Option<Vec<u8>> {
    let mut cleaned: Vec<u8> = Vec::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b' ' | b'\t' | b'\r' | b'\n' => {}
            _ => cleaned.push(b),
        }
    }
    if cleaned.len() < 4 || cleaned.len() % 4 != 0 {
        return None;
    }
    let pad = if cleaned.ends_with(b"==") {
        2
    } else if cleaned.ends_with(b"=") {
        1
    } else {
        0
    };
    if cleaned[..cleaned.len() - pad].contains(&b'=') {
        return None;
    }
    let val = |b: u8| -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    // Canonical encoding: unused trailing bits in the final group must be 0.
    if pad == 1 && val(cleaned[cleaned.len() - 2])? & 0x03 != 0 {
        return None;
    }
    if pad == 2 && val(cleaned[cleaned.len() - 3])? & 0x0f != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned.len() / 4 * 3);
    for chunk in cleaned.chunks_exact(4) {
        let mut n: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            let v = if c == b'=' { 0 } else { val(c)? };
            n |= v << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk[2] != b'=' {
            out.push((n >> 8) as u8);
        }
        if chunk[3] != b'=' {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// Accepts only a structurally valid MCW1 backup (mirrors the header checks
/// in `mastercoin-shielded` `wallet_store::decrypt_wallet_bytes`): correct
/// base64, `MCW1` magic, version 1, 2 or 3 (v2/v3 plaintext additionally
/// carries persisted subaddress state — expanded list in v2, compact
/// ranges in v3), KDF rounds in `1..=5_000_000`, and at least a minimal
/// ciphertext. A bare `TUNXMQ` prefix proves nothing.
fn is_valid_mcw1_base64(s: &str) -> bool {
    let Some(mut data) = decode_base64_strict(s.trim()) else {
        return false;
    };
    let rounds = if data.len() >= 9 {
        u32::from_be_bytes(data[5..9].try_into().expect("4-byte slice"))
    } else {
        0
    };
    let ok = data.len() >= 4 + 1 + 4 + 16 + 32 + 34
        && data.len() <= 64 * 1024
        && data[0..4] == *b"MCW1"
        && matches!(data[4], 1 | 2 | 3)
        && (1..=5_000_000).contains(&rounds);
    zeroize_slice(&mut data);
    ok
}

const MSCSEED_BECH32_ALPHABET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const MSCSEED_DOMAIN: &[u8] = b"Mastercoin:ShieldedSeed:v1:";

/// Fully validates an `mscseed1...` recovery code (mirrors
/// `mastercoin-shielded` `wallet_store::decode_recovery_code`): Bech32 data
/// alphabet, no mixed case, canonical padding, 37-byte wire payload,
/// version 1, and the 4-byte double-SHA-256 domain checksum. The checksum
/// covers the seed itself, so it is verified without exposing it.
fn is_valid_mscseed1(s: &str) -> bool {
    let trimmed = s.trim();
    let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
    let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
    if has_lower && has_upper {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some(data) = lower.strip_prefix("mscseed1") else {
        return false;
    };
    if data.is_empty() || data.len() > 64 {
        return false;
    }
    let mut rev = [-1i16; 128];
    for (i, &c) in MSCSEED_BECH32_ALPHABET.iter().enumerate() {
        rev[c as usize] = i as i16;
    }
    let mut wire: Vec<u8> = Vec::with_capacity(37);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in data.bytes() {
        if b >= 128 || rev[b as usize] < 0 {
            zeroize_slice(&mut wire);
            return false;
        }
        acc = (acc << 5) | (rev[b as usize] as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            wire.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (acc & ((1u32 << bits) - 1)) != 0 {
        zeroize_slice(&mut wire);
        return false;
    }
    if wire.len() != 37 || wire[0] != 1 {
        zeroize_slice(&mut wire);
        return false;
    }
    let mut pre = Vec::with_capacity(MSCSEED_DOMAIN.len() + 33);
    pre.extend_from_slice(MSCSEED_DOMAIN);
    pre.extend_from_slice(&wire[..33]);
    let h1 = sha256(&pre);
    zeroize_slice(&mut pre);
    let h2 = sha256(&h1);
    let ok = wire[33..37] == h2[..4];
    zeroize_slice(&mut wire);
    ok
}

/// Auto-detect wallet format and return **zero-secret** inspection metadata.
pub fn inspect_wallet_import(raw: &str) -> Result<WalletImportInspection, String> {
    if raw.len() > MAX_WALLET_IMPORT_BYTES {
        return Err(format!(
            "import payload exceeds maximum size ({MAX_WALLET_IMPORT_BYTES} bytes)"
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty wallet import input".to_string());
    }

    // 1. Mastercoin encrypted MCW1 backup (base64)
    if is_valid_mcw1_base64(trimmed) {
        return Ok(WalletImportInspection {
            format: ImportedWalletFormat::MastercoinMcwBackup,
            can_spend: true,
            watch_only: false,
            network_hint: None,
            script_hint: "mastercoin_shielded_mcw1".to_string(),
            requires_passphrase: true,
            supports_optional_passphrase: false,
            summary: "Mastercoin MCW1 encrypted backup (passphrase required to unlock)".to_string(),
        });
    }

    // 2. Mastercoin mscseed1... recovery code
    if is_valid_mscseed1(trimmed) {
        return Ok(WalletImportInspection {
            format: ImportedWalletFormat::MastercoinRecoveryCode,
            can_spend: true,
            watch_only: false,
            network_hint: None,
            script_hint: "mastercoin_shielded_v1".to_string(),
            requires_passphrase: false,
            supports_optional_passphrase: false,
            summary: "Mastercoin checksummed mscseed1... recovery code".to_string(),
        });
    }

    // 3. Bitcoin Core / Omni Core dumpwallet export (multi-line)
    if let Some(parsed) = try_parse_dumpwallet(trimmed) {
        let net = parsed
            .hd_master
            .as_ref()
            .map(|(_, v)| v.network)
            .or_else(|| parsed.first_wif.map(|(_, n, _)| n));
        let has_hd = parsed.hd_master.is_some();
        return Ok(WalletImportInspection {
            format: ImportedWalletFormat::BitcoinCoreDumpWallet {
                key_count: parsed.key_count,
                has_hd_master: has_hd,
            },
            can_spend: true,
            watch_only: false,
            network_hint: net,
            script_hint: if has_hd {
                "bitcoin_core_hd_master".to_string()
            } else {
                "bitcoin_core_wif_keys".to_string()
            },
            requires_passphrase: false,
            supports_optional_passphrase: false,
            summary: format!(
                "Bitcoin Core / Omni Core dumpwallet ({} WIF key(s), HD master: {})",
                parsed.key_count,
                if has_hd { "yes" } else { "no" }
            ),
        });
    }

    // 4. BIP-39 mnemonic (12 / 15 / 18 / 21 / 24 English words)
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if matches!(words.len(), 12 | 15 | 18 | 21 | 24) {
        if let Ok(mut ent) = bip39::mnemonic_to_entropy(trimmed) {
            zeroize_slice(&mut ent);
            return Ok(WalletImportInspection {
                format: ImportedWalletFormat::Bip39Mnemonic {
                    word_count: words.len(),
                },
                can_spend: true,
                watch_only: false,
                network_hint: None,
                script_hint: "bip39_hd_bip44_49_84_86_and_msc1".to_string(),
                requires_passphrase: false,
                supports_optional_passphrase: true,
                summary: format!(
                    "BIP-39 {}-word mnemonic (supports optional BIP-39 passphrase; derives Bitcoin BIP-44/49/84/86 + Mastercoin msc1)",
                    words.len()
                ),
            });
        }
    }

    // 5. BIP-32 / SLIP-132 Extended Key (xprv/yprv/zprv/tprv/uprv/vprv or xpub/ypub/zpub/tpub/upub/vpub)
    if let Some((mut raw_ext, ver)) = try_decode_ext_key(trimmed) {
        zeroize_slice(&mut raw_ext);
        let format = if ver.is_private {
            ImportedWalletFormat::ExtendedPrivateKey {
                prefix: ver.prefix.to_string(),
                network: ver.network,
                script_hint: ver.script_hint.to_string(),
            }
        } else {
            ImportedWalletFormat::ExtendedPublicKey {
                prefix: ver.prefix.to_string(),
                network: ver.network,
                script_hint: ver.script_hint.to_string(),
            }
        };
        return Ok(WalletImportInspection {
            format,
            can_spend: ver.is_private,
            watch_only: !ver.is_private,
            network_hint: Some(ver.network),
            script_hint: ver.script_hint.to_string(),
            requires_passphrase: false,
            supports_optional_passphrase: false,
            summary: if ver.is_private {
                format!(
                    "Extended private key ({}, {:?}, {})",
                    ver.prefix, ver.network, ver.script_hint
                )
            } else {
                format!(
                    "Watch-only extended public key ({}, {:?}, {})",
                    ver.prefix, ver.network, ver.script_hint
                )
            },
        });
    }

    // 6. WIF single private key
    if let Some((mut key, net, compressed)) = try_decode_wif(trimmed) {
        zeroize_slice(&mut key);
        return Ok(WalletImportInspection {
            format: ImportedWalletFormat::WifPrivateKey {
                network: net,
                compressed,
            },
            can_spend: true,
            watch_only: false,
            network_hint: Some(net),
            script_hint: if compressed {
                "p2wpkh_or_p2pkh_compressed".to_string()
            } else {
                "p2pkh_uncompressed".to_string()
            },
            requires_passphrase: false,
            supports_optional_passphrase: false,
            summary: format!(
                "WIF private key ({:?}, {})",
                net,
                if compressed { "compressed" } else { "uncompressed" }
            ),
        });
    }

    // 7. BIP-380 Output Descriptor (hardware wallet / watch-only or private descriptor)
    if let Some((kind, watch_only, net)) = try_classify_descriptor(trimmed) {
        return Ok(WalletImportInspection {
            format: ImportedWalletFormat::OutputDescriptor {
                kind: kind.clone(),
                watch_only,
            },
            can_spend: !watch_only,
            watch_only,
            network_hint: net,
            script_hint: kind.clone(),
            requires_passphrase: false,
            supports_optional_passphrase: false,
            summary: if watch_only {
                format!("Watch-only BIP-380 output descriptor ({kind})")
            } else {
                format!("Private BIP-380 output descriptor ({kind})")
            },
        });
    }

    // 8. Raw 64-character hex seed (32 non-zero bytes). The all-zero seed is
    // refused just like a zero private scalar: it would derive a publicly known vault.
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        if trimmed.bytes().all(|b| b == b'0') {
            return Err("raw hex seed must not be all zeros".to_string());
        }
        return Ok(WalletImportInspection {
            format: ImportedWalletFormat::RawHexSeed,
            can_spend: true,
            watch_only: false,
            network_hint: None,
            script_hint: "raw_32byte_seed".to_string(),
            requires_passphrase: false,
            supports_optional_passphrase: false,
            summary: "Raw 32-byte hexadecimal seed".to_string(),
        });
    }

    Err("unrecognized wallet format (supported: BIP-39 12/24-word mnemonic, WIF, xprv/yprv/zprv, xpub/ypub/zpub, BIP-380 descriptor, dumpwallet, MCW1, mscseed1, or 64-hex seed)".to_string())
}

/// Normalize any supported wallet import into a deterministic Mastercoin vault seed
/// (or watch-only descriptor / `MCW1` / `mscseed1` passthrough).
pub fn normalize_wallet_import(
    raw: &str,
    optional_bip39_passphrase: Option<&str>,
) -> Result<NormalizedWalletImport, String> {
    let inspection = inspect_wallet_import(raw)?;
    let trimmed = raw.trim();

    match &inspection.format {
        ImportedWalletFormat::MastercoinMcwBackup => Ok(NormalizedWalletImport::EncryptedMcw {
            inspection,
            mcw_base64: trimmed.to_string(),
        }),
        ImportedWalletFormat::MastercoinRecoveryCode => {
            Ok(NormalizedWalletImport::MastercoinRecovery {
                inspection,
                recovery_code: trimmed.to_string(),
            })
        }
        ImportedWalletFormat::Bip39Mnemonic { word_count } => {
            let mut normalized_words = trimmed
                .split_whitespace()
                .map(|w| w.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ");
            let pass = optional_bip39_passphrase.unwrap_or("");
            let mut bip39_seed = bip39_mnemonic_to_seed64(&normalized_words, pass);

            // Preserve exact compatibility with existing `bip39::mnemonic_to_seed32` when
            // no optional BIP-39 passphrase is provided; domain-separate with the PBKDF2
            // 64-byte seed when a BIP-39 passphrase is set.
            let root_seed_result = if pass.is_empty() && (*word_count == 24 || *word_count == 12) {
                bip39::mnemonic_to_seed32(&normalized_words)
            } else {
                Ok(domain_seed_32(b"mastercoin-universal-bip39-v1", &bip39_seed))
            };
            // The normalized mnemonic is a fresh owned copy of the secret
            // phrase; scrub it before it drops, on success and error alike.
            zeroize_string(&mut normalized_words);
            let root_seed_32 = match root_seed_result {
                Ok(s) => s,
                Err(e) => {
                    zeroize_slice(&mut bip39_seed);
                    return Err(e);
                }
            };

            Ok(NormalizedWalletImport::Spendable {
                inspection,
                root_seed_32,
                bip39_seed_64: Some(bip39_seed),
                wif_privkey: None,
                extended_privkey: None,
            })
        }
        ImportedWalletFormat::WifPrivateKey { .. } => {
            let (key, net, compressed) =
                try_decode_wif(trimmed).ok_or_else(|| "invalid WIF private key".to_string())?;
            let root_seed_32 = domain_seed_32(b"mastercoin-universal-wif-v1", &key);
            Ok(NormalizedWalletImport::Spendable {
                inspection,
                root_seed_32,
                bip39_seed_64: None,
                wif_privkey: Some((key, net, compressed)),
                extended_privkey: None,
            })
        }
        ImportedWalletFormat::ExtendedPrivateKey { .. } => {
            let (xprv, _) = try_decode_ext_key(trimmed)
                .ok_or_else(|| "invalid extended private key".to_string())?;
            let root_seed_32 = domain_seed_32(b"mastercoin-universal-xprv-v1", &xprv);
            Ok(NormalizedWalletImport::Spendable {
                inspection,
                root_seed_32,
                bip39_seed_64: None,
                wif_privkey: None,
                extended_privkey: Some(xprv),
            })
        }
        ImportedWalletFormat::BitcoinCoreDumpWallet { .. } => {
            let parsed = try_parse_dumpwallet(trimmed)
                .ok_or_else(|| "failed to parse dumpwallet export".to_string())?;
            // Fail closed on a dump that mixes networks (e.g. a mainnet HD
            // master with testnet WIF keys) instead of silently combining
            // keys that belong to different wallets/chains.
            if let (Some((_, master_ver)), Some((_, wif_net, _))) =
                (parsed.hd_master.as_ref(), parsed.first_wif.as_ref())
            {
                if master_ver.network != *wif_net {
                    return Err(
                        "dumpwallet mixes mainnet and testnet keys; refusing to normalize"
                            .to_string(),
                    );
                }
            }
            if let Some((xprv, _)) = parsed.hd_master {
                let root_seed_32 = domain_seed_32(b"mastercoin-universal-xprv-v1", &xprv);
                Ok(NormalizedWalletImport::Spendable {
                    inspection,
                    root_seed_32,
                    bip39_seed_64: None,
                    wif_privkey: parsed.first_wif,
                    extended_privkey: Some(xprv),
                })
            } else if let Some((key, net, compressed)) = parsed.first_wif {
                let root_seed_32 = domain_seed_32(b"mastercoin-universal-wif-v1", &key);
                Ok(NormalizedWalletImport::Spendable {
                    inspection,
                    root_seed_32,
                    bip39_seed_64: None,
                    wif_privkey: Some((key, net, compressed)),
                    extended_privkey: None,
                })
            } else {
                Err("dumpwallet contained no spendable keys".to_string())
            }
        }
        ImportedWalletFormat::ExtendedPublicKey { .. } => Ok(NormalizedWalletImport::WatchOnly {
            inspection,
            descriptor_or_xpub: trimmed.to_string(),
        }),
        ImportedWalletFormat::OutputDescriptor { watch_only, .. } => {
            if *watch_only {
                Ok(NormalizedWalletImport::WatchOnly {
                    inspection,
                    descriptor_or_xpub: trimmed.to_string(),
                })
            } else {
                let root_seed_32 =
                    domain_seed_32(b"mastercoin-universal-descriptor-v1", trimmed.as_bytes());
                Ok(NormalizedWalletImport::Spendable {
                    inspection,
                    root_seed_32,
                    bip39_seed_64: None,
                    wif_privkey: None,
                    extended_privkey: None,
                })
            }
        }
        ImportedWalletFormat::RawHexSeed => {
            let mut raw_bytes = hex::decode(trimmed).map_err(|_| "invalid hex seed".to_string())?;
            if raw_bytes.len() != 32 {
                zeroize_slice(&mut raw_bytes);
                return Err("raw hex seed must be 32 bytes".to_string());
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw_bytes);
            zeroize_slice(&mut raw_bytes);
            Ok(NormalizedWalletImport::Spendable {
                inspection,
                root_seed_32: arr,
                bip39_seed_64: None,
                wif_privkey: None,
                extended_privkey: None,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bip39_pbkdf2_official_trezor_vector() {
        // Official BIP-39 test vector (entropy = 0000...0000, passphrase = "TREZOR")
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let seed = bip39_mnemonic_to_seed64(mnemonic, "TREZOR");
        assert_eq!(
            hex::encode(&seed),
            "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
        );
    }

    #[test]
    fn test_inspect_and_normalize_bip39_12_and_24() {
        let m12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let insp = inspect_wallet_import(m12).unwrap();
        assert_eq!(insp.format, ImportedWalletFormat::Bip39Mnemonic { word_count: 12 });
        assert!(insp.can_spend && !insp.watch_only && insp.supports_optional_passphrase);

        let n_no_pass = normalize_wallet_import(m12, None).unwrap();
        let n_with_pass = normalize_wallet_import(m12, Some("my-secret-25th")).unwrap();
        match (n_no_pass, n_with_pass) {
            (
                NormalizedWalletImport::Spendable { root_seed_32: s1, bip39_seed_64: b1, .. },
                NormalizedWalletImport::Spendable { root_seed_32: s2, bip39_seed_64: b2, .. },
            ) => {
                assert_eq!(s1, bip39::mnemonic_to_seed32(m12).unwrap());
                assert_ne!(s1, s2, "BIP-39 passphrase must change derived root seed");
                assert_ne!(b1.unwrap(), b2.unwrap());
            }
            _ => panic!("expected Spendable"),
        }
    }

    #[test]
    fn test_inspect_and_normalize_wif_mainnet_and_testnet() {
        // Construct compressed mainnet WIF for scalar 0x01..01
        let mut payload = Vec::with_capacity(34);
        payload.push(0x80);
        payload.extend_from_slice(&[0x01u8; 32]);
        payload.push(0x01);
        let wif = base58::encode_check(&payload);

        let insp = inspect_wallet_import(&wif).unwrap();
        assert_eq!(
            insp.format,
            ImportedWalletFormat::WifPrivateKey {
                network: Network::Mainnet,
                compressed: true,
            }
        );
        assert!(insp.can_spend);

        match normalize_wallet_import(&wif, None).unwrap() {
            NormalizedWalletImport::Spendable { wif_privkey, .. } => {
                let (k, net, comp) = wif_privkey.unwrap();
                assert_eq!(k, [0x01u8; 32]);
                assert_eq!(net, Network::Mainnet);
                assert!(comp);
            }
            _ => panic!("expected Spendable"),
        }

        // Zero scalar WIF must be rejected
        let mut zero_payload = vec![0x80u8];
        zero_payload.extend_from_slice(&[0u8; 32]);
        zero_payload.push(0x01);
        let bad_wif = base58::encode_check(&zero_payload);
        assert!(inspect_wallet_import(&bad_wif).is_err());
    }

    #[test]
    fn test_inspect_and_normalize_xprv_zpub_and_descriptor() {
        // BIP-32 test vector 1 master xprv/xpub
        let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";

        let i_prv = inspect_wallet_import(xprv).unwrap();
        assert!(i_prv.can_spend && !i_prv.watch_only);
        assert_eq!(i_prv.format.kind_name(), "extended_private_key");
        assert!(matches!(
            normalize_wallet_import(xprv, None).unwrap(),
            NormalizedWalletImport::Spendable { extended_privkey: Some(_), .. }
        ));

        let i_pub = inspect_wallet_import(xpub).unwrap();
        assert!(!i_pub.can_spend && i_pub.watch_only);
        assert_eq!(i_pub.format.kind_name(), "extended_public_key");
        assert!(matches!(
            normalize_wallet_import(xpub, None).unwrap(),
            NormalizedWalletImport::WatchOnly { .. }
        ));

        let desc = format!("wpkh([73c5da0a/84h/0h/0h]{xpub}/0/*)");
        let i_desc = inspect_wallet_import(&desc).unwrap();
        assert!(i_desc.watch_only && !i_desc.can_spend);
        assert_eq!(i_desc.format.kind_name(), "output_descriptor");
    }

    #[test]
    fn test_inspect_and_normalize_dumpwallet_and_native_formats() {
        let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
        let mut payload = vec![0x80u8];
        payload.extend_from_slice(&[0x02u8; 32]);
        payload.push(0x01);
        let wif = base58::encode_check(&payload);

        let dump = format!(
            "# Wallet dump created by Mastercoin Core v24.1\n# extended private masterkey: {xprv}\n{wif} 2026-01-01T00:00:00Z reserve=1 # addr=1abc\n"
        );
        let insp = inspect_wallet_import(&dump).unwrap();
        assert_eq!(
            insp.format,
            ImportedWalletFormat::BitcoinCoreDumpWallet {
                key_count: 1,
                has_hd_master: true,
            }
        );
        assert!(matches!(
            normalize_wallet_import(&dump, None).unwrap(),
            NormalizedWalletImport::Spendable { extended_privkey: Some(_), wif_privkey: Some(_), .. }
        ));

        // Raw 64-hex seed
        let raw_hex = "ab".repeat(32);
        let i_hex = inspect_wallet_import(&raw_hex).unwrap();
        assert_eq!(i_hex.format, ImportedWalletFormat::RawHexSeed);

        // Garbage & all-zero raw hex seed rejected fail-closed
        assert!(inspect_wallet_import(&"00".repeat(32)).is_err());
        assert!(inspect_wallet_import("not a wallet at all").is_err());
        assert!(inspect_wallet_import("").is_err());
    }

    #[test]
    fn test_zeroize_string_scrubs_and_clears() {
        let mut s = "L5-secret-wif-material".to_string();
        zeroize_string(&mut s);
        assert!(s.is_empty());
        let mut empty = String::new();
        zeroize_string(&mut empty);
        assert!(empty.is_empty());
    }

    #[test]
    fn test_wif_bearing_bip380_descriptor_classified_as_private_not_watch_only() {
        // Mainnet compressed WIF embedded in wpkh(...) descriptor MUST be classified as private
        // spendable material, NEVER WatchOnly (which would echo raw WIF keys unencrypted!).
        let mut main_payload = vec![0x80u8];
        main_payload.extend_from_slice(&[0x11u8; 32]);
        main_payload.push(0x01);
        let main_wif = base58::encode_check(&main_payload);
        let main_desc = format!("wpkh({main_wif})");

        let insp = inspect_wallet_import(&main_desc).unwrap();
        assert!(!insp.watch_only, "WIF descriptor must NOT be watch_only");
        assert!(insp.can_spend, "WIF descriptor must be spendable");
        assert_eq!(insp.network_hint, Some(Network::Mainnet));
        assert!(!insp.summary.contains(&main_wif), "summary must never echo WIF");
        assert!(matches!(
            normalize_wallet_import(&main_desc, None).unwrap(),
            NormalizedWalletImport::Spendable { .. }
        ));

        // Testnet WIF embedded in sh(wpkh(...)) MUST also be private with Testnet hint
        let mut test_payload = vec![0xEFu8];
        test_payload.extend_from_slice(&[0x22u8; 32]);
        test_payload.push(0x01);
        let test_wif = base58::encode_check(&test_payload);
        let test_desc = format!("sh(wpkh([deadbeef/49h/1h/0h]{test_wif}))");

        let t_insp = inspect_wallet_import(&test_desc).unwrap();
        assert!(!t_insp.watch_only && t_insp.can_spend);
        assert_eq!(t_insp.network_hint, Some(Network::Testnet));
        assert!(!t_insp.summary.contains(&test_wif));
        assert!(matches!(
            normalize_wallet_import(&test_desc, None).unwrap(),
            NormalizedWalletImport::Spendable { .. }
        ));
    }
}
