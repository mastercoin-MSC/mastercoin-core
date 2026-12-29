//! Versioned encrypted multi-wallet catalog (`MCWS`).
//!
//! Holds many named wallets side by side. Each entry keeps the original key
//! material (never a domain-hash substitute). Entry secrets are sealed with
//! RFC 8439 ChaCha20-Poly1305; `id`, `kind`, `network`, and `rail` are
//! associated data so ciphertexts cannot be swapped. The catalog KDF is
//! PBKDF2-HMAC-SHA512 (workspace `hmac_sha512`), not the legacy MCW1 iterated
//! SHA3 construction.
//!
//! AEAD code is the same RFC 8439 implementation already vetted in
//! `mastercoin-swap` `private_link.rs` (copied here because `mastercoin-swap`
//! depends on this crate).

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use mastercoin_tx::{
    secp_point_from_scalar, secp_scalar_add_mod_n, verify_ecdsa_der, verify_ecdsa_der_sec1,
    SecretKey,
};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::{
    bip39, bip39_mnemonic_to_seed64, hmac_sha512, inspect_wallet_import, Address, AddressKind,
    ImportedWalletFormat, Network,
};

use crate::secp256k1::fill_os_random;
use crate::wallet_store::{decrypt_wallet_bytes, load_encrypted_wallet, MAX_WALLET_FILE_BYTES};
use crate::zeroize::{ct_eq_bytes, zeroize_bytes};

pub const CATALOG_MAGIC: [u8; 4] = *b"MCWS";
pub const CATALOG_VERSION: u8 = 1;
pub const KDF_ID_PBKDF2_HMAC_SHA512: u8 = 1;
pub const DEFAULT_CATALOG_KDF_ROUNDS: u32 = 210_000;
pub const MAX_CATALOG_KDF_ROUNDS: u32 = 2_000_000;
pub const MIN_CATALOG_KDF_ROUNDS: u32 = 1;
pub const MAX_CATALOG_FILE_BYTES: usize = 1024 * 1024;
pub const MAX_CATALOG_ENTRIES: usize = 256;
pub const MAX_LABEL_BYTES: usize = 64;
pub const MAX_IMPORT_BYTES: usize = 256 * 1024;
pub const MIN_CATALOG_PASSPHRASE_LEN: usize = 8;
pub const WALLET_ID_LEN: usize = 16;

const ID_DOMAIN: &[u8] = b"Mastercoin:WalletCatalogId:v1:";
const OUTER_AAD_DOMAIN: &[u8] = b"Mastercoin:WalletCatalogOuter:v1:";
const INNER_AAD_DOMAIN: &[u8] = b"Mastercoin:WalletCatalogInner:v1:";
const HARDENED: u32 = 0x8000_0000;

/// Bound chain network stored with every entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundNetwork {
    BitcoinMainnet,
    BitcoinTestnet,
    BitcoinRegtest,
    MoneroMainnet,
    MoneroStagenet,
    MoneroTestnet,
}

impl BoundNetwork {
    pub fn as_str(self) -> &'static str {
        match self {
            BoundNetwork::BitcoinMainnet => "mainnet",
            BoundNetwork::BitcoinTestnet => "testnet",
            BoundNetwork::BitcoinRegtest => "regtest",
            BoundNetwork::MoneroMainnet => "xmr-mainnet",
            BoundNetwork::MoneroStagenet => "xmr-stagenet",
            BoundNetwork::MoneroTestnet => "xmr-testnet",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "main" | "mainnet" | "bitcoin" | "btc" => Ok(BoundNetwork::BitcoinMainnet),
            "test" | "testnet" | "signet" => Ok(BoundNetwork::BitcoinTestnet),
            "regtest" => Ok(BoundNetwork::BitcoinRegtest),
            "xmr" | "xmr-mainnet" | "monero" => Ok(BoundNetwork::MoneroMainnet),
            "xmr-stagenet" | "stagenet" => Ok(BoundNetwork::MoneroStagenet),
            "xmr-testnet" => Ok(BoundNetwork::MoneroTestnet),
            other => Err(format!("unsupported bound network '{other}'")),
        }
    }

    fn to_btc(self) -> Result<Network, String> {
        match self {
            BoundNetwork::BitcoinMainnet => Ok(Network::Mainnet),
            BoundNetwork::BitcoinTestnet => Ok(Network::Testnet),
            BoundNetwork::BitcoinRegtest => Ok(Network::Regtest),
            _ => Err("entry is not bound to a Bitcoin network".to_string()),
        }
    }

    fn from_btc(n: Network) -> Self {
        match n {
            Network::Mainnet => BoundNetwork::BitcoinMainnet,
            Network::Testnet => BoundNetwork::BitcoinTestnet,
            Network::Regtest => BoundNetwork::BitcoinRegtest,
        }
    }

    fn tag(self) -> u8 {
        match self {
            BoundNetwork::BitcoinMainnet => 1,
            BoundNetwork::BitcoinTestnet => 2,
            BoundNetwork::BitcoinRegtest => 3,
            BoundNetwork::MoneroMainnet => 4,
            BoundNetwork::MoneroStagenet => 5,
            BoundNetwork::MoneroTestnet => 6,
        }
    }

    fn from_tag(t: u8) -> Result<Self, String> {
        match t {
            1 => Ok(BoundNetwork::BitcoinMainnet),
            2 => Ok(BoundNetwork::BitcoinTestnet),
            3 => Ok(BoundNetwork::BitcoinRegtest),
            4 => Ok(BoundNetwork::MoneroMainnet),
            5 => Ok(BoundNetwork::MoneroStagenet),
            6 => Ok(BoundNetwork::MoneroTestnet),
            _ => Err("unknown bound network tag".to_string()),
        }
    }

    fn is_bitcoin(self) -> bool {
        matches!(
            self,
            BoundNetwork::BitcoinMainnet
                | BoundNetwork::BitcoinTestnet
                | BoundNetwork::BitcoinRegtest
        )
    }

    fn is_monero(self) -> bool {
        matches!(
            self,
            BoundNetwork::MoneroMainnet
                | BoundNetwork::MoneroStagenet
                | BoundNetwork::MoneroTestnet
        )
    }
}

/// Payment rail / chain family for an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletRail {
    Mastercoin,
    Bitcoin,
    Monero,
}

impl WalletRail {
    pub fn as_str(self) -> &'static str {
        match self {
            WalletRail::Mastercoin => "mastercoin",
            WalletRail::Bitcoin => "bitcoin",
            WalletRail::Monero => "monero",
        }
    }

    fn tag(self) -> u8 {
        match self {
            WalletRail::Mastercoin => 1,
            WalletRail::Bitcoin => 2,
            WalletRail::Monero => 3,
        }
    }

    fn from_tag(t: u8) -> Result<Self, String> {
        match t {
            1 => Ok(WalletRail::Mastercoin),
            2 => Ok(WalletRail::Bitcoin),
            3 => Ok(WalletRail::Monero),
            _ => Err("unknown rail tag".to_string()),
        }
    }
}

/// Custody kind. Formats this slice cannot truly hold are refused at add time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletKind {
    NativeMastercoinSeed,
    ImportedBip39,
    Wif,
    Xprv,
    DumpWallet,
    WatchOnly,
    Monero,
}

impl WalletKind {
    pub fn as_str(self) -> &'static str {
        match self {
            WalletKind::NativeMastercoinSeed => "native_mastercoin_seed",
            WalletKind::ImportedBip39 => "imported_bip39",
            WalletKind::Wif => "wif",
            WalletKind::Xprv => "xprv",
            WalletKind::DumpWallet => "dumpwallet",
            WalletKind::WatchOnly => "watch_only",
            WalletKind::Monero => "monero",
        }
    }

    fn tag(self) -> u8 {
        match self {
            WalletKind::NativeMastercoinSeed => 1,
            WalletKind::ImportedBip39 => 2,
            WalletKind::Wif => 3,
            WalletKind::Xprv => 4,
            WalletKind::DumpWallet => 5,
            WalletKind::WatchOnly => 6,
            WalletKind::Monero => 7,
        }
    }

    fn from_tag(t: u8) -> Result<Self, String> {
        match t {
            1 => Ok(WalletKind::NativeMastercoinSeed),
            2 => Ok(WalletKind::ImportedBip39),
            3 => Ok(WalletKind::Wif),
            4 => Ok(WalletKind::Xprv),
            5 => Ok(WalletKind::DumpWallet),
            6 => Ok(WalletKind::WatchOnly),
            7 => Ok(WalletKind::Monero),
            _ => Err("unknown wallet kind tag".to_string()),
        }
    }
}

/// Public metadata for one catalog entry. Never contains secret material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPublicMeta {
    pub id: String,
    pub label: String,
    pub network: BoundNetwork,
    pub rail: WalletRail,
    pub kind: WalletKind,
    pub address: String,
    pub watch_only: bool,
}

/// Handle the next rollover/consolidation slice can consume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletHandle {
    pub id: String,
    pub rail: WalletRail,
    pub network: BoundNetwork,
    pub address: String,
}

enum SecretPayload {
    NativeSeed {
        seed: [u8; 32],
        pool_addr: String,
    },
    Bip39 {
        phrase: String,
        passphrase: String,
        seed64: [u8; 64],
    },
    Wif {
        key: [u8; 32],
        compressed: bool,
    },
    Xprv {
        ext: [u8; 78],
    },
    DumpWallet {
        hd_master: Option<[u8; 78]>,
        keys: Vec<([u8; 32], bool)>,
    },
    WatchOnly {
        descriptor_or_xpub: String,
    },
    Monero {
        spend: [u8; 32],
        view: [u8; 32],
        restore_height: u64,
    },
}

impl Drop for SecretPayload {
    fn drop(&mut self) {
        match self {
            SecretPayload::NativeSeed { seed, .. } => zeroize_bytes(seed),
            SecretPayload::Bip39 {
                phrase,
                passphrase,
                seed64,
            } => {
                zeroize_string(phrase);
                zeroize_string(passphrase);
                zeroize_bytes(seed64);
            }
            SecretPayload::Wif { key, .. } => zeroize_bytes(key),
            SecretPayload::Xprv { ext } => zeroize_bytes(ext),
            SecretPayload::DumpWallet { hd_master, keys } => {
                if let Some(ext) = hd_master {
                    zeroize_bytes(ext);
                }
                for (k, _) in keys.iter_mut() {
                    zeroize_bytes(k);
                }
            }
            SecretPayload::WatchOnly {
                descriptor_or_xpub, ..
            } => zeroize_string(descriptor_or_xpub),
            SecretPayload::Monero { spend, view, .. } => {
                zeroize_bytes(spend);
                zeroize_bytes(view);
            }
        }
    }
}

struct CatalogEntry {
    id: [u8; WALLET_ID_LEN],
    label: String,
    network: BoundNetwork,
    rail: WalletRail,
    kind: WalletKind,
    address: String,
    secret: SecretPayload,
}

impl CatalogEntry {
    fn public_meta(&self) -> WalletPublicMeta {
        WalletPublicMeta {
            id: hex_id(&self.id),
            label: self.label.clone(),
            network: self.network,
            rail: self.rail,
            kind: self.kind,
            address: self.address.clone(),
            watch_only: matches!(self.kind, WalletKind::WatchOnly),
        }
    }
}

/// Unlocked in-memory catalog. Secrets stay in this struct until drop.
pub struct WalletCatalog {
    entries: Vec<CatalogEntry>,
    active_id: Option<[u8; WALLET_ID_LEN]>,
    kdf_rounds: u32,
}

impl std::fmt::Debug for WalletCatalog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalletCatalog")
            .field("entry_count", &self.entries.len())
            .field("active_id", &self.active_id.map(|id| hex_id(&id)))
            .field("kdf_rounds", &self.kdf_rounds)
            .finish()
    }
}

/// Parameters for [`WalletCatalog::add`]. Secrets are taken from `secret`.
pub struct AddWalletRequest<'a> {
    pub label: &'a str,
    pub network: BoundNetwork,
    pub secret: &'a str,
    pub bip39_passphrase: Option<&'a str>,
    /// Required when `secret` is ambiguous 64-hex (`mastercoin` or `bitcoin`).
    pub explicit_chain: Option<&'a str>,
    /// Required for Monero imports.
    pub restore_height: Option<u64>,
    /// Optional Monero view key hex; if omitted, `secret` must carry spend+view.
    pub monero_view_hex: Option<&'a str>,
}

fn zeroize_string(s: &mut String) {
    if s.is_empty() {
        return;
    }
    // SAFETY: Overwriting UTF-8 bytes with zeros preserves validity until `clear`.
    unsafe { zeroize_bytes(s.as_bytes_mut()) };
    s.clear();
}

fn hex_id(id: &[u8; WALLET_ID_LEN]) -> String {
    let mut out = String::with_capacity(WALLET_ID_LEN * 2);
    for b in id {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn parse_hex_id(s: &str) -> Result<[u8; WALLET_ID_LEN], String> {
    let t = s.trim();
    if t.len() != WALLET_ID_LEN * 2 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("wallet id must be 32 hex characters".to_string());
    }
    let raw = mastercoin_wire::hex::decode(t).map_err(|_| "invalid wallet id hex".to_string())?;
    let mut id = [0u8; WALLET_ID_LEN];
    id.copy_from_slice(&raw);
    Ok(id)
}

fn derive_id(
    kind: WalletKind,
    network: BoundNetwork,
    rail: WalletRail,
    material: &[u8],
) -> [u8; WALLET_ID_LEN] {
    let mut pre = Vec::with_capacity(ID_DOMAIN.len() + 3 + material.len());
    pre.extend_from_slice(ID_DOMAIN);
    pre.push(kind.tag());
    pre.push(network.tag());
    pre.push(rail.tag());
    pre.extend_from_slice(material);
    let h = sha256(&pre);
    zeroize_bytes(&mut pre);
    let mut id = [0u8; WALLET_ID_LEN];
    id.copy_from_slice(&h[..WALLET_ID_LEN]);
    id
}

fn read_os_random(buf: &mut [u8]) {
    fill_os_random(buf);
}

fn pbkdf2_hmac_sha512(password: &[u8], salt: &[u8], rounds: u32) -> [u8; 64] {
    let mut block = Vec::with_capacity(salt.len() + 4);
    block.extend_from_slice(salt);
    block.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha512(password, &block);
    let mut out = u;
    for _ in 1..rounds {
        u = hmac_sha512(password, &u);
        for i in 0..64 {
            out[i] ^= u[i];
        }
    }
    zeroize_bytes(&mut block);
    zeroize_bytes(&mut u);
    out
}

fn derive_aead_key(passphrase: &str, salt: &[u8; 16], rounds: u32) -> [u8; 32] {
    let mut dk = pbkdf2_hmac_sha512(passphrase.as_bytes(), salt, rounds);
    let mut key = [0u8; 32];
    key.copy_from_slice(&dk[..32]);
    zeroize_bytes(&mut dk);
    key
}

// ---------------------------------------------------------------------------
// RFC 8439 ChaCha20-Poly1305 (same construction as mastercoin-swap private_link)
// ---------------------------------------------------------------------------

#[inline(always)]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..(i + 1) * 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..(i + 1) * 4].try_into().unwrap());
    }
    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let w = working[i].wrapping_add(state[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], data: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in data.chunks_mut(64) {
        let mut block = chacha20_block(key, counter, nonce);
        for (d, k) in chunk.iter_mut().zip(block.iter()) {
            *d ^= *k;
        }
        zeroize_bytes(&mut block);
        counter = counter.wrapping_add(1);
    }
}

fn poly1305_mac(otk: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&otk[0..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let t0 = u32::from_le_bytes(r_bytes[0..4].try_into().unwrap()) as u64;
    let t1 = u32::from_le_bytes(r_bytes[4..8].try_into().unwrap()) as u64;
    let t2 = u32::from_le_bytes(r_bytes[8..12].try_into().unwrap()) as u64;
    let t3 = u32::from_le_bytes(r_bytes[12..16].try_into().unwrap()) as u64;

    let r0 = t0 & 0x03ff_ffff;
    let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff;
    let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff;
    let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff;
    let r4 = t3 >> 8;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0: u64 = 0;
    let mut h1: u64 = 0;
    let mut h2: u64 = 0;
    let mut h3: u64 = 0;
    let mut h4: u64 = 0;

    for chunk in msg.chunks(16) {
        let mut block = [0u8; 17];
        block[..chunk.len()].copy_from_slice(chunk);
        block[chunk.len()] = 1;

        let b0 = u32::from_le_bytes(block[0..4].try_into().unwrap()) as u64;
        let b1 = u32::from_le_bytes(block[4..8].try_into().unwrap()) as u64;
        let b2 = u32::from_le_bytes(block[8..12].try_into().unwrap()) as u64;
        let b3 = u32::from_le_bytes(block[12..16].try_into().unwrap()) as u64;
        let b4 = block[16] as u64;

        h0 += b0 & 0x03ff_ffff;
        h1 += ((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff;
        h2 += ((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff;
        h3 += ((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff;
        h4 += (b3 >> 8) | (b4 << 24);

        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut c: u128;
        c = d0 >> 26;
        h0 = (d0 as u64) & 0x03ff_ffff;
        let d1 = d1 + c;
        c = d1 >> 26;
        h1 = (d1 as u64) & 0x03ff_ffff;
        let d2 = d2 + c;
        c = d2 >> 26;
        h2 = (d2 as u64) & 0x03ff_ffff;
        let d3 = d3 + c;
        c = d3 >> 26;
        h3 = (d3 as u64) & 0x03ff_ffff;
        let d4 = d4 + c;
        c = d4 >> 26;
        h4 = (d4 as u64) & 0x03ff_ffff;
        h0 += (c as u64) * 5;
        let c0 = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c0;
    }

    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    let nmask = !mask;
    h0 = (h0 & nmask) | (g0 & mask);
    h1 = (h1 & nmask) | (g1 & mask);
    h2 = (h2 & nmask) | (g2 & mask);
    h3 = (h3 & nmask) | (g3 & mask);
    h4 = (h4 & nmask) | (g4 & mask);

    let f0 = ((h0) | (h1 << 26)) as u32 as u64;
    let f1 = ((h1 >> 6) | (h2 << 20)) as u32 as u64;
    let f2 = ((h2 >> 12) | (h3 << 14)) as u32 as u64;
    let f3 = ((h3 >> 18) | (h4 << 8)) as u32 as u64;

    let mut acc = f0 + (u32::from_le_bytes(otk[16..20].try_into().unwrap()) as u64);
    let w0 = acc as u32;
    acc = f1 + (u32::from_le_bytes(otk[20..24].try_into().unwrap()) as u64) + (acc >> 32);
    let w1 = acc as u32;
    acc = f2 + (u32::from_le_bytes(otk[24..28].try_into().unwrap()) as u64) + (acc >> 32);
    let w2 = acc as u32;
    acc = f3 + (u32::from_le_bytes(otk[28..32].try_into().unwrap()) as u64) + (acc >> 32);
    let w3 = acc as u32;

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&w0.to_le_bytes());
    tag[4..8].copy_from_slice(&w1.to_le_bytes());
    tag[8..12].copy_from_slice(&w2.to_le_bytes());
    tag[12..16].copy_from_slice(&w3.to_le_bytes());
    tag
}

fn poly1305_aead_input(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let aad_pad = (16 - (aad.len() % 16)) % 16;
    let ct_pad = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + aad_pad + ciphertext.len() + ct_pad + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + aad_pad, 0);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(mac_data.len() + ct_pad, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac_data
}

fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[0..32]);
    zeroize_bytes(&mut block0);
    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, 1, nonce, &mut ciphertext);
    let mac_input = poly1305_aead_input(aad, &ciphertext);
    let tag = poly1305_mac(&otk, &mac_input);
    zeroize_bytes(&mut otk);
    (ciphertext, tag)
}

fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block0[0..32]);
    zeroize_bytes(&mut block0);
    let mac_input = poly1305_aead_input(aad, ciphertext);
    let expected = poly1305_mac(&otk, &mac_input);
    zeroize_bytes(&mut otk);
    if !ct_eq_bytes(&expected, tag) {
        return Err("catalog authentication failed".to_string());
    }
    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, 1, nonce, &mut plaintext);
    Ok(plaintext)
}

fn inner_aad(
    id: &[u8; WALLET_ID_LEN],
    kind: WalletKind,
    network: BoundNetwork,
    rail: WalletRail,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(INNER_AAD_DOMAIN.len() + WALLET_ID_LEN + 3);
    aad.extend_from_slice(INNER_AAD_DOMAIN);
    aad.extend_from_slice(id);
    aad.push(kind.tag());
    aad.push(network.tag());
    aad.push(rail.tag());
    aad
}

fn put_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}
fn put_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}
fn put_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn take<'a>(data: &'a [u8], off: &mut usize, n: usize) -> Result<&'a [u8], String> {
    if *off + n > data.len() {
        return Err("truncated catalog payload".to_string());
    }
    let s = &data[*off..*off + n];
    *off += n;
    Ok(s)
}

fn encode_secret(secret: &SecretPayload) -> Vec<u8> {
    let mut out = Vec::new();
    match secret {
        SecretPayload::NativeSeed { seed, pool_addr } => {
            out.push(1);
            out.extend_from_slice(seed);
            put_u16(&mut out, pool_addr.len() as u16);
            out.extend_from_slice(pool_addr.as_bytes());
        }
        SecretPayload::Bip39 {
            phrase,
            passphrase,
            seed64,
        } => {
            out.push(2);
            put_u16(&mut out, phrase.len() as u16);
            out.extend_from_slice(phrase.as_bytes());
            put_u16(&mut out, passphrase.len() as u16);
            out.extend_from_slice(passphrase.as_bytes());
            out.extend_from_slice(seed64);
        }
        SecretPayload::Wif { key, compressed } => {
            out.push(3);
            out.extend_from_slice(key);
            out.push(u8::from(*compressed));
        }
        SecretPayload::Xprv { ext } => {
            out.push(4);
            out.extend_from_slice(ext);
        }
        SecretPayload::DumpWallet { hd_master, keys } => {
            out.push(5);
            match hd_master {
                Some(ext) => {
                    out.push(1);
                    out.extend_from_slice(ext);
                }
                None => out.push(0),
            }
            put_u16(&mut out, keys.len() as u16);
            for (k, comp) in keys {
                out.extend_from_slice(k);
                out.push(u8::from(*comp));
            }
        }
        SecretPayload::WatchOnly { descriptor_or_xpub } => {
            out.push(6);
            put_u16(&mut out, descriptor_or_xpub.len() as u16);
            out.extend_from_slice(descriptor_or_xpub.as_bytes());
        }
        SecretPayload::Monero {
            spend,
            view,
            restore_height,
        } => {
            out.push(7);
            out.extend_from_slice(spend);
            out.extend_from_slice(view);
            put_u64(&mut out, *restore_height);
        }
    }
    out
}

fn decode_secret(kind: WalletKind, data: &[u8]) -> Result<SecretPayload, String> {
    if data.is_empty() {
        return Err("empty secret payload".to_string());
    }
    let tag = data[0];
    let mut off = 1usize;
    match (kind, tag) {
        (WalletKind::NativeMastercoinSeed, 1) => {
            let seed_b = take(data, &mut off, 32)?;
            let mut seed = [0u8; 32];
            seed.copy_from_slice(seed_b);
            let len = u16::from_be_bytes(take(data, &mut off, 2)?.try_into().unwrap()) as usize;
            let pool = std::str::from_utf8(take(data, &mut off, len)?)
                .map_err(|_| "invalid pool_addr utf8".to_string())?
                .to_string();
            if off != data.len() {
                zeroize_bytes(&mut seed);
                return Err("trailing native seed bytes".to_string());
            }
            Ok(SecretPayload::NativeSeed {
                seed,
                pool_addr: pool,
            })
        }
        (WalletKind::ImportedBip39, 2) => {
            let plen = u16::from_be_bytes(take(data, &mut off, 2)?.try_into().unwrap()) as usize;
            let phrase = std::str::from_utf8(take(data, &mut off, plen)?)
                .map_err(|_| "invalid bip39 phrase utf8".to_string())?
                .to_string();
            let pplen = u16::from_be_bytes(take(data, &mut off, 2)?.try_into().unwrap()) as usize;
            let passphrase = std::str::from_utf8(take(data, &mut off, pplen)?)
                .map_err(|_| "invalid bip39 passphrase utf8".to_string())?
                .to_string();
            let mut seed64 = [0u8; 64];
            seed64.copy_from_slice(take(data, &mut off, 64)?);
            if off != data.len() {
                zeroize_bytes(&mut seed64);
                return Err("trailing bip39 bytes".to_string());
            }
            Ok(SecretPayload::Bip39 {
                phrase,
                passphrase,
                seed64,
            })
        }
        (WalletKind::Wif, 3) => {
            let mut key = [0u8; 32];
            key.copy_from_slice(take(data, &mut off, 32)?);
            let compressed = match take(data, &mut off, 1)?[0] {
                0 => false,
                1 => true,
                _ => {
                    zeroize_bytes(&mut key);
                    return Err("invalid WIF compression flag".to_string());
                }
            };
            if off != data.len() {
                zeroize_bytes(&mut key);
                return Err("trailing WIF bytes".to_string());
            }
            Ok(SecretPayload::Wif { key, compressed })
        }
        (WalletKind::Xprv, 4) => {
            let mut ext = [0u8; 78];
            ext.copy_from_slice(take(data, &mut off, 78)?);
            if off != data.len() {
                zeroize_bytes(&mut ext);
                return Err("trailing xprv bytes".to_string());
            }
            Ok(SecretPayload::Xprv { ext })
        }
        (WalletKind::DumpWallet, 5) => {
            let has = take(data, &mut off, 1)?[0];
            let hd_master = if has == 1 {
                let mut ext = [0u8; 78];
                ext.copy_from_slice(take(data, &mut off, 78)?);
                Some(ext)
            } else if has == 0 {
                None
            } else {
                return Err("invalid dumpwallet master flag".to_string());
            };
            let n = u16::from_be_bytes(take(data, &mut off, 2)?.try_into().unwrap()) as usize;
            if n > 4096 {
                return Err("dumpwallet key count too large".to_string());
            }
            let mut keys = Vec::with_capacity(n);
            for _ in 0..n {
                let mut k = [0u8; 32];
                k.copy_from_slice(take(data, &mut off, 32)?);
                let comp = take(data, &mut off, 1)?[0] == 1;
                keys.push((k, comp));
            }
            if off != data.len() {
                return Err("trailing dumpwallet bytes".to_string());
            }
            Ok(SecretPayload::DumpWallet { hd_master, keys })
        }
        (WalletKind::WatchOnly, 6) => {
            let len = u16::from_be_bytes(take(data, &mut off, 2)?.try_into().unwrap()) as usize;
            let descriptor = std::str::from_utf8(take(data, &mut off, len)?)
                .map_err(|_| "invalid watch-only utf8".to_string())?
                .to_string();
            if off != data.len() {
                return Err("trailing watch-only bytes".to_string());
            }
            Ok(SecretPayload::WatchOnly {
                descriptor_or_xpub: descriptor,
            })
        }
        (WalletKind::Monero, 7) => {
            let mut spend = [0u8; 32];
            let mut view = [0u8; 32];
            spend.copy_from_slice(take(data, &mut off, 32)?);
            view.copy_from_slice(take(data, &mut off, 32)?);
            let restore_height = u64::from_be_bytes(take(data, &mut off, 8)?.try_into().unwrap());
            if off != data.len() {
                zeroize_bytes(&mut spend);
                zeroize_bytes(&mut view);
                return Err("trailing monero bytes".to_string());
            }
            Ok(SecretPayload::Monero {
                spend,
                view,
                restore_height,
            })
        }
        _ => Err("secret payload kind mismatch".to_string()),
    }
}

fn serialize_plain(catalog: &WalletCatalog, key: &[u8; 32]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    match catalog.active_id {
        Some(id) => {
            out.push(1);
            out.extend_from_slice(&id);
        }
        None => {
            out.push(0);
            out.extend_from_slice(&[0u8; WALLET_ID_LEN]);
        }
    }
    put_u16(&mut out, catalog.entries.len() as u16);
    for e in &catalog.entries {
        out.extend_from_slice(&e.id);
        out.push(e.kind.tag());
        out.push(e.network.tag());
        out.push(e.rail.tag());
        put_u16(&mut out, e.label.len() as u16);
        out.extend_from_slice(e.label.as_bytes());
        put_u16(&mut out, e.address.len() as u16);
        out.extend_from_slice(e.address.as_bytes());
        let mut nonce = [0u8; 12];
        read_os_random(&mut nonce);
        let mut pt = encode_secret(&e.secret);
        let aad = inner_aad(&e.id, e.kind, e.network, e.rail);
        let (ct, tag) = aead_seal(key, &nonce, &aad, &pt);
        zeroize_bytes(&mut pt);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&tag);
        put_u32(&mut out, ct.len() as u32);
        out.extend_from_slice(&ct);
    }
    Ok(out)
}

fn deserialize_plain(
    data: &[u8],
    key: &[u8; 32],
    kdf_rounds: u32,
) -> Result<WalletCatalog, String> {
    let mut off = 0usize;
    let has_active = take(data, &mut off, 1)?[0];
    let mut active_raw = [0u8; WALLET_ID_LEN];
    active_raw.copy_from_slice(take(data, &mut off, WALLET_ID_LEN)?);
    let active_id = if has_active == 1 {
        Some(active_raw)
    } else if has_active == 0 {
        None
    } else {
        return Err("invalid active-id flag".to_string());
    };
    let n = u16::from_be_bytes(take(data, &mut off, 2)?.try_into().unwrap()) as usize;
    if n > MAX_CATALOG_ENTRIES {
        return Err("catalog entry count exceeds limit".to_string());
    }
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        let mut id = [0u8; WALLET_ID_LEN];
        id.copy_from_slice(take(data, &mut off, WALLET_ID_LEN)?);
        let kind = WalletKind::from_tag(take(data, &mut off, 1)?[0])?;
        let network = BoundNetwork::from_tag(take(data, &mut off, 1)?[0])?;
        let rail = WalletRail::from_tag(take(data, &mut off, 1)?[0])?;
        let llen = u16::from_be_bytes(take(data, &mut off, 2)?.try_into().unwrap()) as usize;
        if llen == 0 || llen > MAX_LABEL_BYTES {
            return Err("invalid label length".to_string());
        }
        let label = std::str::from_utf8(take(data, &mut off, llen)?)
            .map_err(|_| "invalid label utf8".to_string())?
            .to_string();
        let alen = u16::from_be_bytes(take(data, &mut off, 2)?.try_into().unwrap()) as usize;
        if alen > 256 {
            return Err("address too long".to_string());
        }
        let address = std::str::from_utf8(take(data, &mut off, alen)?)
            .map_err(|_| "invalid address utf8".to_string())?
            .to_string();
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(take(data, &mut off, 12)?);
        let mut tag = [0u8; 16];
        tag.copy_from_slice(take(data, &mut off, 16)?);
        let ct_len = u32::from_be_bytes(take(data, &mut off, 4)?.try_into().unwrap()) as usize;
        if ct_len > MAX_CATALOG_FILE_BYTES {
            return Err("entry ciphertext too large".to_string());
        }
        let ct = take(data, &mut off, ct_len)?;
        let aad = inner_aad(&id, kind, network, rail);
        let mut pt = aead_open(key, &nonce, &aad, ct, &tag)?;
        let secret = decode_secret(kind, &pt)?;
        zeroize_bytes(&mut pt);
        entries.push(CatalogEntry {
            id,
            label,
            network,
            rail,
            kind,
            address,
            secret,
        });
    }
    if off != data.len() {
        return Err("trailing catalog plaintext".to_string());
    }
    if let Some(aid) = active_id {
        if !entries.iter().any(|e| e.id == aid) {
            return Err("active wallet id is not in the catalog".to_string());
        }
    }
    Ok(WalletCatalog {
        entries,
        active_id,
        kdf_rounds,
    })
}

fn header_bytes(rounds: u32, salt: &[u8; 16], nonce: &[u8; 12], entry_count: u16) -> Vec<u8> {
    let mut h = Vec::with_capacity(4 + 1 + 1 + 4 + 16 + 12 + 2);
    h.extend_from_slice(&CATALOG_MAGIC);
    h.push(CATALOG_VERSION);
    h.push(KDF_ID_PBKDF2_HMAC_SHA512);
    h.extend_from_slice(&rounds.to_be_bytes());
    h.extend_from_slice(salt);
    h.extend_from_slice(nonce);
    h.extend_from_slice(&entry_count.to_be_bytes());
    h
}

fn outer_aad(header: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(OUTER_AAD_DOMAIN.len() + header.len());
    aad.extend_from_slice(OUTER_AAD_DOMAIN);
    aad.extend_from_slice(header);
    aad
}

/// Encrypt a catalog to `MCWS` bytes.
pub fn encrypt_catalog_bytes(
    catalog: &WalletCatalog,
    passphrase: &str,
    kdf_rounds: u32,
) -> Result<Vec<u8>, String> {
    if passphrase.len() < MIN_CATALOG_PASSPHRASE_LEN {
        return Err(format!(
            "passphrase must be at least {MIN_CATALOG_PASSPHRASE_LEN} characters"
        ));
    }
    if kdf_rounds < MIN_CATALOG_KDF_ROUNDS || kdf_rounds > MAX_CATALOG_KDF_ROUNDS {
        return Err(format!(
            "kdf_rounds must be in {MIN_CATALOG_KDF_ROUNDS}..={MAX_CATALOG_KDF_ROUNDS}"
        ));
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    read_os_random(&mut salt);
    read_os_random(&mut nonce);
    let mut key = derive_aead_key(passphrase, &salt, kdf_rounds);
    let mut plain = serialize_plain(catalog, &key)?;
    let header = header_bytes(kdf_rounds, &salt, &nonce, catalog.entries.len() as u16);
    let aad = outer_aad(&header);
    let (ct, tag) = aead_seal(&key, &nonce, &aad, &plain);
    zeroize_bytes(&mut key);
    zeroize_bytes(&mut plain);
    let mut file = header;
    file.extend_from_slice(&tag);
    file.extend_from_slice(&ct);
    if file.len() > MAX_CATALOG_FILE_BYTES {
        return Err("encrypted catalog exceeds maximum size".to_string());
    }
    Ok(file)
}

/// Decrypt `MCWS` bytes.
pub fn decrypt_catalog_bytes(data: &[u8], passphrase: &str) -> Result<WalletCatalog, String> {
    if data.len() > MAX_CATALOG_FILE_BYTES {
        return Err(format!(
            "catalog file exceeds maximum size ({MAX_CATALOG_FILE_BYTES} bytes)"
        ));
    }
    if data.len() < 4 + 1 + 1 + 4 + 16 + 12 + 2 + 16 {
        return Err("catalog file too short".to_string());
    }
    if data[0..4] != CATALOG_MAGIC {
        return Err("invalid catalog magic (expected MCWS)".to_string());
    }
    if data[4] != CATALOG_VERSION {
        return Err(format!("unsupported catalog version {}", data[4]));
    }
    if data[5] != KDF_ID_PBKDF2_HMAC_SHA512 {
        return Err("unsupported catalog KDF".to_string());
    }
    let rounds = u32::from_be_bytes(data[6..10].try_into().unwrap());
    if rounds < MIN_CATALOG_KDF_ROUNDS || rounds > MAX_CATALOG_KDF_ROUNDS {
        return Err(format!("unsupported catalog KDF rounds {rounds}"));
    }
    let salt: [u8; 16] = data[10..26].try_into().unwrap();
    let nonce: [u8; 12] = data[26..38].try_into().unwrap();
    let entry_count = u16::from_be_bytes(data[38..40].try_into().unwrap());
    let tag: [u8; 16] = data[40..56].try_into().unwrap();
    let ct = &data[56..];
    let header = header_bytes(rounds, &salt, &nonce, entry_count);
    let mut key = derive_aead_key(passphrase, &salt, rounds);
    let aad = outer_aad(&header);
    let mut plain = match aead_open(&key, &nonce, &aad, ct, &tag) {
        Ok(p) => p,
        Err(_) => {
            zeroize_bytes(&mut key);
            return Err("wrong passphrase or corrupted catalog file".to_string());
        }
    };
    let catalog = deserialize_plain(&plain, &key, rounds);
    zeroize_bytes(&mut key);
    zeroize_bytes(&mut plain);
    let catalog = catalog?;
    if catalog.entries.len() as u16 != entry_count {
        return Err("catalog entry count mismatch".to_string());
    }
    Ok(catalog)
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        if let Ok(dir_file) = fs::File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn atomic_write_0600(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create catalog dir {}: {e}", parent.display()))?;
        }
    }
    let mut nonce = [0u8; 8];
    read_os_random(&mut nonce);
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(
        ".tmp.{}.{:016x}",
        std::process::id(),
        u64::from_le_bytes(nonce)
    ));
    let tmp_path = std::path::PathBuf::from(tmp_os);
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(&tmp_path)
        .map_err(|e| format!("open {}: {e}", tmp_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("chmod 0600 {}: {e}", tmp_path.display()));
        }
    }
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write {}: {e}", tmp_path.display()));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("rename catalog file: {e}"));
    }
    sync_parent_dir(path);
    Ok(())
}

/// Save catalog atomically with `0600` permissions.
pub fn save_catalog(path: &Path, catalog: &WalletCatalog, passphrase: &str) -> Result<(), String> {
    let bytes = encrypt_catalog_bytes(catalog, passphrase, catalog.kdf_rounds)?;
    atomic_write_0600(path, &bytes)
}

/// Load catalog from disk with a bounded read.
pub fn load_catalog(path: &Path, passphrase: &str) -> Result<WalletCatalog, String> {
    let file = fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut data = Vec::new();
    file.take(MAX_CATALOG_FILE_BYTES as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if data.len() > MAX_CATALOG_FILE_BYTES {
        return Err(format!(
            "catalog file exceeds maximum size ({MAX_CATALOG_FILE_BYTES} bytes)"
        ));
    }
    decrypt_catalog_bytes(&data, passphrase)
}

fn coin_type(network: BoundNetwork) -> Result<u32, String> {
    match network {
        BoundNetwork::BitcoinMainnet => Ok(HARDENED | 0),
        BoundNetwork::BitcoinTestnet | BoundNetwork::BitcoinRegtest => Ok(HARDENED | 1),
        _ => Err("BIP-32 derivation requires a Bitcoin network".to_string()),
    }
}

fn scalar_ok(bytes: &[u8; 32]) -> bool {
    SecretKey::from_bytes(*bytes, Network::Mainnet).is_ok()
}

fn ckd_priv(key: &[u8; 32], chain: &[u8; 32], index: u32) -> Result<([u8; 32], [u8; 32]), String> {
    let mut data = Vec::with_capacity(37);
    if index & HARDENED != 0 {
        data.push(0x00);
        data.extend_from_slice(key);
    } else {
        let pk = secp_point_from_scalar(key)?;
        data.extend_from_slice(&pk);
    }
    data.extend_from_slice(&index.to_be_bytes());
    let mut i = hmac_sha512(chain, &data);
    zeroize_bytes(&mut data);
    let mut il = [0u8; 32];
    il.copy_from_slice(&i[..32]);
    let mut child_chain = [0u8; 32];
    child_chain.copy_from_slice(&i[32..]);
    zeroize_bytes(&mut i);
    if !scalar_ok(&il) {
        zeroize_bytes(&mut il);
        zeroize_bytes(&mut child_chain);
        return Err("invalid BIP-32 child scalar".to_string());
    }
    let child = secp_scalar_add_mod_n(&[il, *key]).map_err(|_| {
        zeroize_bytes(&mut il);
        "BIP-32 child key is invalid".to_string()
    })?;
    zeroize_bytes(&mut il);
    if !scalar_ok(&child) {
        zeroize_bytes(&mut child_chain);
        return Err("BIP-32 child key is invalid".to_string());
    }
    Ok((child, child_chain))
}

fn master_from_seed64(seed64: &[u8; 64]) -> Result<([u8; 32], [u8; 32]), String> {
    let mut i = hmac_sha512(b"Bitcoin seed", seed64);
    let mut key = [0u8; 32];
    let mut chain = [0u8; 32];
    key.copy_from_slice(&i[..32]);
    chain.copy_from_slice(&i[32..]);
    zeroize_bytes(&mut i);
    if !scalar_ok(&key) {
        zeroize_bytes(&mut key);
        zeroize_bytes(&mut chain);
        return Err("invalid BIP-32 master key".to_string());
    }
    Ok((key, chain))
}

fn derive_path(seed64: &[u8; 64], path: &[u32]) -> Result<[u8; 32], String> {
    let (mut key, mut chain) = master_from_seed64(seed64)?;
    for &idx in path {
        let (nk, nc) = ckd_priv(&key, &chain, idx)?;
        zeroize_bytes(&mut key);
        zeroize_bytes(&mut chain);
        key = nk;
        chain = nc;
    }
    zeroize_bytes(&mut chain);
    Ok(key)
}

fn bip_path(purpose: u32, network: BoundNetwork) -> Result<[u32; 5], String> {
    Ok([HARDENED | purpose, coin_type(network)?, HARDENED | 0, 0, 0])
}

fn address_for_privkey(
    key: &[u8; 32],
    compressed: bool,
    network: Network,
    purpose: u32,
) -> Result<String, String> {
    let mut sk = SecretKey::from_bytes(*key, network)?;
    sk.compressed = compressed;
    if !compressed {
        let addr = Address {
            network,
            kind: AddressKind::P2pkh(hash160(&sk.uncompressed_pubkey())),
        };
        return Ok(addr.encode());
    }
    let pk = sk.compressed_pubkey();
    let addr = match purpose {
        49 => Address::p2sh_p2wpkh_from_pubkey(&pk, network),
        84 => Address::p2wpkh_from_pubkey(&pk, network),
        _ => Address::p2pkh_from_pubkey(&pk, network),
    };
    Ok(addr.encode())
}

fn xprv_key_and_chain(ext: &[u8; 78]) -> Result<([u8; 32], [u8; 32], Network), String> {
    let network = match &ext[0..4] {
        [0x04, 0x88, 0xAD, 0xE4] | [0x04, 0x9D, 0x78, 0x78] | [0x04, 0xB2, 0x43, 0x0C] => {
            Network::Mainnet
        }
        [0x04, 0x35, 0x83, 0x94] | [0x04, 0x4A, 0x4E, 0x28] | [0x04, 0x5F, 0x18, 0xBC] => {
            Network::Testnet
        }
        _ => return Err("unsupported extended private key version".to_string()),
    };
    if ext[45] != 0x00 {
        return Err("extended key is not private".to_string());
    }
    let mut key = [0u8; 32];
    let mut chain = [0u8; 32];
    chain.copy_from_slice(&ext[13..45]);
    key.copy_from_slice(&ext[46..78]);
    if !scalar_ok(&key) {
        zeroize_bytes(&mut key);
        zeroize_bytes(&mut chain);
        return Err("extended private key scalar out of range".to_string());
    }
    Ok((key, chain, network))
}

fn decode_ext_key(s: &str) -> Result<[u8; 78], String> {
    let payload = mastercoin_wire::base58::decode_check(s.trim())
        .map_err(|_| "invalid extended key encoding".to_string())?;
    if payload.len() != 78 {
        return Err("extended key payload must be 78 bytes".to_string());
    }
    let mut arr = [0u8; 78];
    arr.copy_from_slice(&payload);
    Ok(arr)
}

fn parse_dumpwallet_keys(
    raw: &str,
) -> Result<(Option<[u8; 78]>, Vec<([u8; 32], bool)>, Network), String> {
    let mut hd_master = None;
    let mut keys = Vec::new();
    let mut network: Option<Network> = None;
    let mut saw = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            let lower = trimmed.to_ascii_lowercase();
            if lower.contains("wallet dump created by")
                || lower.contains("extended private masterkey:")
            {
                saw = true;
            }
            if let Some(idx) = lower.find("extended private masterkey:") {
                let rest = trimmed[idx + "extended private masterkey:".len()..].trim();
                if let Some(tok) = rest.split_whitespace().next() {
                    let ext = decode_ext_key(tok)?;
                    let (_, _, net) = xprv_key_and_chain(&ext)?;
                    if let Some(prev) = network {
                        if prev != net {
                            return Err("dumpwallet mixes networks".to_string());
                        }
                    }
                    network = Some(net);
                    hd_master = Some(ext);
                }
            }
            continue;
        }
        let Some(first) = trimmed.split_whitespace().next() else {
            continue;
        };
        if let Ok(sk) = SecretKey::from_wif(first) {
            saw = true;
            if let Some(prev) = network {
                if prev != sk.network
                    && !(prev == Network::Testnet && sk.network == Network::Testnet)
                {
                    // Testnet and... WIF uses Testnet for test/regtest. Treat mismatch strictly.
                    if BoundNetwork::from_btc(prev) != BoundNetwork::from_btc(sk.network) {
                        return Err("dumpwallet mixes networks".to_string());
                    }
                }
            }
            network = Some(sk.network);
            // Recover the 32-byte scalar from WIF again.
            let mut payload = mastercoin_wire::base58::decode_check(first)
                .map_err(|_| "invalid dumpwallet WIF".to_string())?;
            let mut key = [0u8; 32];
            key.copy_from_slice(&payload[1..33]);
            zeroize_bytes(&mut payload);
            keys.push((key, sk.compressed));
        }
    }
    if !saw || (hd_master.is_none() && keys.is_empty()) {
        return Err("dumpwallet contained no spendable keys".to_string());
    }
    let net = network.ok_or_else(|| "dumpwallet network missing".to_string())?;
    Ok((hd_master, keys, net))
}

fn looks_like_raw_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_hex32(s: &str) -> Result<[u8; 32], String> {
    let t = s.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected 64 hex characters".to_string());
    }
    let raw = mastercoin_wire::hex::decode(t).map_err(|_| "invalid hex".to_string())?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn validate_label(label: &str) -> Result<String, String> {
    let t = label.trim();
    if t.is_empty() || t.len() > MAX_LABEL_BYTES {
        return Err(format!("label must be 1..={MAX_LABEL_BYTES} bytes"));
    }
    if t.chars().any(|c| c.is_control()) {
        return Err("label must not contain control characters".to_string());
    }
    Ok(t.to_string())
}

fn watch_only_contains_secret(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.contains("xprv")
        || lower.contains("yprv")
        || lower.contains("zprv")
        || lower.contains("tprv")
        || lower.contains("uprv")
        || lower.contains("vprv")
    {
        return true;
    }
    for tok in s.split(|c: char| !c.is_ascii_alphanumeric()) {
        if SecretKey::from_wif(tok).is_ok() {
            return true;
        }
    }
    let words: Vec<&str> = s.split_whitespace().collect();
    if matches!(words.len(), 12 | 15 | 18 | 21 | 24) && bip39::mnemonic_to_entropy(s).is_ok() {
        return true;
    }
    false
}

impl WalletCatalog {
    pub fn new(kdf_rounds: u32) -> Result<Self, String> {
        if kdf_rounds < MIN_CATALOG_KDF_ROUNDS || kdf_rounds > MAX_CATALOG_KDF_ROUNDS {
            return Err("invalid catalog KDF rounds".to_string());
        }
        Ok(Self {
            entries: Vec::new(),
            active_id: None,
            kdf_rounds,
        })
    }

    pub fn list(&self) -> Vec<WalletPublicMeta> {
        self.entries.iter().map(CatalogEntry::public_meta).collect()
    }

    pub fn active_id_hex(&self) -> Option<String> {
        self.active_id.map(|id| hex_id(&id))
    }

    fn find_index(&self, id_hex: &str) -> Result<usize, String> {
        let id = parse_hex_id(id_hex)?;
        self.entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| "wallet id not found".to_string())
    }

    /// Add a wallet. Never overwrites an existing id; duplicate keys and labels fail.
    pub fn add(&mut self, req: AddWalletRequest<'_>) -> Result<WalletPublicMeta, String> {
        if self.entries.len() >= MAX_CATALOG_ENTRIES {
            return Err("catalog is full".to_string());
        }
        if req.secret.len() > MAX_IMPORT_BYTES {
            return Err(format!(
                "import payload exceeds maximum size ({MAX_IMPORT_BYTES} bytes)"
            ));
        }
        let label = validate_label(req.label)?;
        if self.entries.iter().any(|e| e.label == label) {
            return Err("label already exists; refusing to overwrite".to_string());
        }
        let entry = build_entry(label, req)?;
        if self.entries.iter().any(|e| e.id == entry.id) {
            return Err(
                "duplicate key material; refusing to overwrite existing wallet".to_string(),
            );
        }
        let meta = entry.public_meta();
        if self.active_id.is_none() {
            self.active_id = Some(entry.id);
        }
        self.entries.push(entry);
        Ok(meta)
    }

    pub fn rename(&mut self, id_hex: &str, new_label: &str) -> Result<(), String> {
        let label = validate_label(new_label)?;
        let idx = self.find_index(id_hex)?;
        if self
            .entries
            .iter()
            .enumerate()
            .any(|(i, e)| i != idx && e.label == label)
        {
            return Err("label already exists; refusing to overwrite".to_string());
        }
        self.entries[idx].label = label;
        Ok(())
    }

    pub fn select(&mut self, id_hex: &str) -> Result<WalletPublicMeta, String> {
        let idx = self.find_index(id_hex)?;
        self.active_id = Some(self.entries[idx].id);
        Ok(self.entries[idx].public_meta())
    }

    /// Remove an entry. `confirm_id` must equal `id_hex`.
    pub fn remove(&mut self, id_hex: &str, confirm_id: &str) -> Result<(), String> {
        if id_hex.trim() != confirm_id.trim() {
            return Err("remove requires explicit matching id confirmation".to_string());
        }
        let idx = self.find_index(id_hex)?;
        let removed = self.entries.remove(idx);
        if self.active_id == Some(removed.id) {
            self.active_id = self.entries.first().map(|e| e.id);
        }
        Ok(())
    }

    pub fn handle(&self, id_hex: &str) -> Result<WalletHandle, String> {
        let idx = self.find_index(id_hex)?;
        let e = &self.entries[idx];
        Ok(WalletHandle {
            id: hex_id(&e.id),
            rail: e.rail,
            network: e.network,
            address: e.address.clone(),
        })
    }

    /// Sign a 32-byte digest with the entry's primary spend key.
    pub fn sign_digest(
        &self,
        id_hex: &str,
        digest: &[u8; 32],
    ) -> Result<(Vec<u8>, Vec<u8>), String> {
        let idx = self.find_index(id_hex)?;
        let e = &self.entries[idx];
        let (key, compressed, network) = primary_secp_key(e)?;
        let mut sk = SecretKey::from_bytes(key, network)?;
        sk.compressed = compressed;
        let der = sk.sign_ecdsa_der(digest);
        let pk = if compressed {
            sk.compressed_pubkey().to_vec()
        } else {
            sk.uncompressed_pubkey().to_vec()
        };
        let ok = if compressed {
            verify_ecdsa_der(&sk.compressed_pubkey(), digest, &der)?
        } else {
            verify_ecdsa_der_sec1(&sk.uncompressed_pubkey(), digest, &der)?
        };
        if !ok {
            return Err("signature failed verification against original public key".to_string());
        }
        Ok((der, pk))
    }

    /// BIP-44/49/84 account-0 receive address (index 0) for HD entries.
    pub fn derive_bip_address(&self, id_hex: &str, purpose: u32) -> Result<String, String> {
        if !matches!(purpose, 44 | 49 | 84) {
            return Err("purpose must be 44, 49, or 84".to_string());
        }
        let idx = self.find_index(id_hex)?;
        let e = &self.entries[idx];
        let network = e.network.to_btc()?;
        let seed64 = match &e.secret {
            SecretPayload::Bip39 { seed64, .. } => *seed64,
            _ => return Err("BIP derivation requires an imported BIP-39 wallet".to_string()),
        };
        let path = bip_path(purpose, e.network)?;
        let mut key = derive_path(&seed64, &path)?;
        let addr = address_for_privkey(&key, true, network, purpose)?;
        zeroize_bytes(&mut key);
        Ok(addr)
    }

    pub fn monero_keys(&self, id_hex: &str) -> Result<([u8; 32], [u8; 32], u64), String> {
        let idx = self.find_index(id_hex)?;
        match &self.entries[idx].secret {
            SecretPayload::Monero {
                spend,
                view,
                restore_height,
            } => Ok((*spend, *view, *restore_height)),
            _ => Err("entry is not a Monero wallet".to_string()),
        }
    }

    pub fn dumpwallet_key_count(&self, id_hex: &str) -> Result<usize, String> {
        let idx = self.find_index(id_hex)?;
        match &self.entries[idx].secret {
            SecretPayload::DumpWallet { keys, hd_master } => {
                Ok(keys.len() + usize::from(hd_master.is_some()))
            }
            _ => Err("entry is not a dumpwallet".to_string()),
        }
    }

    pub fn recovered_wif_key(&self, id_hex: &str) -> Result<([u8; 32], bool), String> {
        let idx = self.find_index(id_hex)?;
        match &self.entries[idx].secret {
            SecretPayload::Wif { key, compressed } => Ok((*key, *compressed)),
            _ => Err("entry is not a WIF wallet".to_string()),
        }
    }
}

fn primary_secp_key(e: &CatalogEntry) -> Result<([u8; 32], bool, Network), String> {
    let network = e.network.to_btc()?;
    match &e.secret {
        SecretPayload::Wif { key, compressed } => Ok((*key, *compressed, network)),
        SecretPayload::Xprv { ext } => {
            let (key, _, net) = xprv_key_and_chain(ext)?;
            Ok((key, true, net))
        }
        SecretPayload::Bip39 { seed64, .. } => {
            let path = bip_path(84, e.network)?;
            let key = derive_path(seed64, &path)?;
            Ok((key, true, network))
        }
        SecretPayload::DumpWallet { keys, hd_master } => {
            if let Some((k, c)) = keys.first() {
                Ok((*k, *c, network))
            } else if let Some(ext) = hd_master {
                let (key, _, net) = xprv_key_and_chain(ext)?;
                Ok((key, true, net))
            } else {
                Err("dumpwallet has no spend key".to_string())
            }
        }
        SecretPayload::NativeSeed { .. } => {
            Err("native Mastercoin seeds do not expose a secp256k1 signing key".to_string())
        }
        SecretPayload::WatchOnly { .. } => Err("watch-only wallet cannot sign".to_string()),
        SecretPayload::Monero { .. } => {
            Err("Monero entries do not expose a secp256k1 signing key".to_string())
        }
    }
}

fn build_entry(label: String, req: AddWalletRequest<'_>) -> Result<CatalogEntry, String> {
    let raw = req.secret.trim();
    if raw.is_empty() {
        return Err("empty wallet secret".to_string());
    }

    // Explicit Monero spend/view import: "spendhex viewhex" or spend + monero_view_hex.
    if req.network.is_monero() {
        return build_monero_entry(label, req);
    }
    if !req.network.is_bitcoin() {
        return Err("Bitcoin/Mastercoin imports require a Bitcoin bound network".to_string());
    }

    if looks_like_raw_hex(raw) {
        let chain = req.explicit_chain.ok_or_else(|| {
            "ambiguous raw hex requires an explicit chain (mastercoin or bitcoin)".to_string()
        })?;
        let mut seed = parse_hex32(raw)?;
        if seed.iter().all(|&b| b == 0) {
            zeroize_bytes(&mut seed);
            return Err("raw hex seed must not be all zeros".to_string());
        }
        return match chain.trim().to_ascii_lowercase().as_str() {
            "mastercoin" | "msc" => {
                let rail = WalletRail::Mastercoin;
                let kind = WalletKind::NativeMastercoinSeed;
                let id = derive_id(kind, req.network, rail, &seed);
                let address = crate::wallet_store::seed_fingerprint_hex(&seed);
                Ok(CatalogEntry {
                    id,
                    label,
                    network: req.network,
                    rail,
                    kind,
                    address,
                    secret: SecretPayload::NativeSeed {
                        seed,
                        pool_addr: String::new(),
                    },
                })
            }
            "bitcoin" | "btc" => {
                if !scalar_ok(&seed) {
                    zeroize_bytes(&mut seed);
                    return Err("bitcoin raw hex is not a valid secp256k1 scalar".to_string());
                }
                let rail = WalletRail::Bitcoin;
                let kind = WalletKind::Wif;
                let id = derive_id(kind, req.network, rail, &seed);
                let address = address_for_privkey(&seed, true, req.network.to_btc()?, 44)?;
                Ok(CatalogEntry {
                    id,
                    label,
                    network: req.network,
                    rail,
                    kind,
                    address,
                    secret: SecretPayload::Wif {
                        key: seed,
                        compressed: true,
                    },
                })
            }
            other => {
                zeroize_bytes(&mut seed);
                Err(format!(
                    "unsupported explicit chain '{other}' (use mastercoin or bitcoin)"
                ))
            }
        };
    }

    // Native Mastercoin recovery code.
    if raw.to_ascii_lowercase().starts_with("mscseed1") {
        let decoded = crate::wallet_store::decode_recovery_code(raw)?;
        let mut seed = [0u8; 32];
        seed.copy_from_slice(decoded.as_bytes());
        let rail = WalletRail::Mastercoin;
        let kind = WalletKind::NativeMastercoinSeed;
        let id = derive_id(kind, req.network, rail, &seed);
        let address = crate::wallet_store::seed_fingerprint_hex(&seed);
        return Ok(CatalogEntry {
            id,
            label,
            network: req.network,
            rail,
            kind,
            address,
            secret: SecretPayload::NativeSeed {
                seed,
                pool_addr: String::new(),
            },
        });
    }

    // dumpwallet (multi-line)
    if raw.contains('\n') {
        let (hd_master, keys, net) = parse_dumpwallet_keys(raw)?;
        if BoundNetwork::from_btc(net) != req.network
            && !(req.network == BoundNetwork::BitcoinRegtest && net == Network::Testnet)
        {
            return Err("network mismatch: dumpwallet keys do not match bound network".to_string());
        }
        let mut material = Vec::new();
        if let Some(ext) = hd_master {
            material.extend_from_slice(&ext);
        }
        for (k, c) in &keys {
            material.extend_from_slice(k);
            material.push(u8::from(*c));
        }
        let rail = WalletRail::Bitcoin;
        let kind = WalletKind::DumpWallet;
        let id = derive_id(kind, req.network, rail, &material);
        zeroize_bytes(&mut material);
        let address = if let Some((k, c)) = keys.first() {
            address_for_privkey(k, *c, req.network.to_btc()?, 44)?
        } else if let Some(ext) = hd_master {
            let (k, _, _) = xprv_key_and_chain(&ext)?;
            address_for_privkey(&k, true, req.network.to_btc()?, 44)?
        } else {
            return Err("dumpwallet contained no spendable keys".to_string());
        };
        return Ok(CatalogEntry {
            id,
            label,
            network: req.network,
            rail,
            kind,
            address,
            secret: SecretPayload::DumpWallet { hd_master, keys },
        });
    }

    let inspection = inspect_wallet_import(raw)?;
    match inspection.format {
        ImportedWalletFormat::Bip39Mnemonic { .. } => {
            let mut phrase = raw
                .split_whitespace()
                .map(|w| w.to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(" ");
            if let Err(e) = bip39::mnemonic_to_entropy(&phrase) {
                zeroize_string(&mut phrase);
                return Err(e);
            }
            let pass = req.bip39_passphrase.unwrap_or("").to_string();
            let seed64 = bip39_mnemonic_to_seed64(&phrase, &pass);
            let rail = WalletRail::Bitcoin;
            let kind = WalletKind::ImportedBip39;
            let id = derive_id(kind, req.network, rail, &seed64);
            let path = bip_path(84, req.network)?;
            let mut key = derive_path(&seed64, &path)?;
            let address = address_for_privkey(&key, true, req.network.to_btc()?, 84)?;
            zeroize_bytes(&mut key);
            Ok(CatalogEntry {
                id,
                label,
                network: req.network,
                rail,
                kind,
                address,
                secret: SecretPayload::Bip39 {
                    phrase,
                    passphrase: pass,
                    seed64,
                },
            })
        }
        ImportedWalletFormat::WifPrivateKey {
            network,
            compressed,
        } => {
            if BoundNetwork::from_btc(network) != req.network
                && !(req.network == BoundNetwork::BitcoinRegtest && network == Network::Testnet)
            {
                return Err(
                    "network mismatch: WIF network does not match bound network".to_string()
                );
            }
            let sk = SecretKey::from_wif(raw)?;
            let mut payload = mastercoin_wire::base58::decode_check(raw)
                .map_err(|_| "invalid WIF".to_string())?;
            let mut key = [0u8; 32];
            key.copy_from_slice(&payload[1..33]);
            zeroize_bytes(&mut payload);
            let rail = WalletRail::Bitcoin;
            let kind = WalletKind::Wif;
            let mut material = [0u8; 33];
            material[..32].copy_from_slice(&key);
            material[32] = u8::from(compressed);
            let id = derive_id(kind, req.network, rail, &material);
            zeroize_bytes(&mut material);
            let address = address_for_privkey(&key, compressed, req.network.to_btc()?, 44)?;
            let _ = sk;
            Ok(CatalogEntry {
                id,
                label,
                network: req.network,
                rail,
                kind,
                address,
                secret: SecretPayload::Wif { key, compressed },
            })
        }
        ImportedWalletFormat::ExtendedPrivateKey { network, .. } => {
            if BoundNetwork::from_btc(network) != req.network
                && !(req.network == BoundNetwork::BitcoinRegtest && network == Network::Testnet)
            {
                return Err(
                    "network mismatch: xprv network does not match bound network".to_string(),
                );
            }
            let ext = decode_ext_key(raw)?;
            let (key, _, _) = xprv_key_and_chain(&ext)?;
            let rail = WalletRail::Bitcoin;
            let kind = WalletKind::Xprv;
            let id = derive_id(kind, req.network, rail, &ext);
            let address = address_for_privkey(&key, true, req.network.to_btc()?, 44)?;
            Ok(CatalogEntry {
                id,
                label,
                network: req.network,
                rail,
                kind,
                address,
                secret: SecretPayload::Xprv { ext },
            })
        }
        ImportedWalletFormat::ExtendedPublicKey { network, .. } => {
            if BoundNetwork::from_btc(network) != req.network
                && !(req.network == BoundNetwork::BitcoinRegtest && network == Network::Testnet)
            {
                return Err(
                    "network mismatch: xpub network does not match bound network".to_string(),
                );
            }
            if watch_only_contains_secret(raw) {
                return Err("watch-only import rejected secret material".to_string());
            }
            let rail = WalletRail::Bitcoin;
            let kind = WalletKind::WatchOnly;
            let id = derive_id(kind, req.network, rail, raw.as_bytes());
            Ok(CatalogEntry {
                id,
                label,
                network: req.network,
                rail,
                kind,
                address: raw.to_string(),
                secret: SecretPayload::WatchOnly {
                    descriptor_or_xpub: raw.to_string(),
                },
            })
        }
        ImportedWalletFormat::OutputDescriptor { watch_only, .. } => {
            if !watch_only || watch_only_contains_secret(raw) {
                return Err(
                    "private descriptors are refused; this slice holds watch-only descriptors only"
                        .to_string(),
                );
            }
            if let Some(hint) = inspection.network_hint {
                if BoundNetwork::from_btc(hint) != req.network
                    && !(req.network == BoundNetwork::BitcoinRegtest && hint == Network::Testnet)
                {
                    return Err(
                        "network mismatch: descriptor network does not match bound network"
                            .to_string(),
                    );
                }
            }
            let rail = WalletRail::Bitcoin;
            let kind = WalletKind::WatchOnly;
            let id = derive_id(kind, req.network, rail, raw.as_bytes());
            Ok(CatalogEntry {
                id,
                label,
                network: req.network,
                rail,
                kind,
                address: raw.to_string(),
                secret: SecretPayload::WatchOnly {
                    descriptor_or_xpub: raw.to_string(),
                },
            })
        }
        ImportedWalletFormat::BitcoinCoreDumpWallet { .. } => {
            Err("dumpwallet imports must include the full dump text".to_string())
        }
        ImportedWalletFormat::MastercoinMcwBackup => {
            Err("use migrate_mcw1 to import an MCW1 vault".to_string())
        }
        ImportedWalletFormat::MastercoinRecoveryCode => {
            Err("recovery code import path failed unexpectedly".to_string())
        }
        ImportedWalletFormat::RawHexSeed => {
            Err("ambiguous raw hex requires an explicit chain (mastercoin or bitcoin)".to_string())
        }
    }
}

fn build_monero_entry(label: String, req: AddWalletRequest<'_>) -> Result<CatalogEntry, String> {
    let restore_height = req
        .restore_height
        .ok_or_else(|| "Monero import requires an explicit restore height".to_string())?;
    if restore_height == 0 && req.network == BoundNetwork::MoneroMainnet {
        return Err("Monero mainnet restore height must not default to 0".to_string());
    }
    let raw = req.secret.trim();
    let (spend_hex, view_hex) = if let Some(view) = req.monero_view_hex {
        (raw, view.trim())
    } else {
        let parts: Vec<&str> = raw.split_whitespace().collect();
        if parts.len() != 2 {
            return Err(
                "Monero import requires spend and view key hex plus restore height".to_string(),
            );
        }
        (parts[0], parts[1])
    };
    let mut spend = parse_hex32(spend_hex)?;
    let mut view = parse_hex32(view_hex)?;
    if spend.iter().all(|&b| b == 0) || view.iter().all(|&b| b == 0) {
        zeroize_bytes(&mut spend);
        zeroize_bytes(&mut view);
        return Err("Monero spend/view keys must not be zero".to_string());
    }
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(&spend);
    material[32..].copy_from_slice(&view);
    let rail = WalletRail::Monero;
    let kind = WalletKind::Monero;
    let id = derive_id(kind, req.network, rail, &material);
    zeroize_bytes(&mut material);
    Ok(CatalogEntry {
        id,
        label,
        network: req.network,
        rail,
        kind,
        address: format!("xmr-restore-{restore_height}"),
        secret: SecretPayload::Monero {
            spend,
            view,
            restore_height,
        },
    })
}

/// Migrate a single-wallet MCW1 file into a new catalog entry.
pub fn migrate_mcw1(
    catalog: &mut WalletCatalog,
    mcw_path: &Path,
    mcw_passphrase: &str,
    label: &str,
    network: BoundNetwork,
) -> Result<WalletPublicMeta, String> {
    if !network.is_bitcoin() {
        return Err("MCW1 migration requires a Bitcoin/Mastercoin bound network".to_string());
    }
    let stored = load_encrypted_wallet(mcw_path, mcw_passphrase)?;
    migrate_mcw1_seed(
        catalog,
        stored.seed.as_bytes(),
        &stored.pool_addr,
        label,
        network,
    )
}

/// Migrate MCW1 bytes (already loaded) into the catalog.
pub fn migrate_mcw1_bytes(
    catalog: &mut WalletCatalog,
    mcw_bytes: &[u8],
    mcw_passphrase: &str,
    label: &str,
    network: BoundNetwork,
) -> Result<WalletPublicMeta, String> {
    if mcw_bytes.len() > MAX_WALLET_FILE_BYTES {
        return Err("MCW1 backup exceeds maximum size".to_string());
    }
    let stored = decrypt_wallet_bytes(mcw_bytes, mcw_passphrase)?;
    migrate_mcw1_seed(
        catalog,
        stored.seed.as_bytes(),
        &stored.pool_addr,
        label,
        network,
    )
}

fn migrate_mcw1_seed(
    catalog: &mut WalletCatalog,
    seed: &[u8; 32],
    pool_addr: &str,
    label: &str,
    network: BoundNetwork,
) -> Result<WalletPublicMeta, String> {
    let label = validate_label(label)?;
    if catalog.entries.iter().any(|e| e.label == label) {
        return Err("label already exists; refusing to overwrite".to_string());
    }
    let rail = WalletRail::Mastercoin;
    let kind = WalletKind::NativeMastercoinSeed;
    let id = derive_id(kind, network, rail, seed);
    if catalog.entries.iter().any(|e| e.id == id) {
        return Err("duplicate key material; refusing to overwrite existing wallet".to_string());
    }
    let mut seed_copy = *seed;
    let address = crate::wallet_store::seed_fingerprint_hex(&seed_copy);
    let entry = CatalogEntry {
        id,
        label,
        network,
        rail,
        kind,
        address,
        secret: SecretPayload::NativeSeed {
            seed: seed_copy,
            pool_addr: pool_addr.to_string(),
        },
    };
    zeroize_bytes(&mut seed_copy);
    let meta = entry.public_meta();
    if catalog.active_id.is_none() {
        catalog.active_id = Some(entry.id);
    }
    catalog.entries.push(entry);
    Ok(meta)
}

/// Export an encrypted backup (same MCWS format, fresh salt/nonce).
pub fn export_catalog_backup(catalog: &WalletCatalog, passphrase: &str) -> Result<Vec<u8>, String> {
    encrypt_catalog_bytes(catalog, passphrase, catalog.kdf_rounds)
}

/// Test helper: produce a catalog file whose first two inner secrets were swapped
/// under the original entry AADs. Load must fail closed.
#[cfg(test)]
pub(crate) fn catalog_bytes_with_swapped_entries(
    catalog: &WalletCatalog,
    passphrase: &str,
) -> Result<Vec<u8>, String> {
    if catalog.entries.len() < 2 {
        return Err("need two entries".to_string());
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    read_os_random(&mut salt);
    read_os_random(&mut nonce);
    let mut key = derive_aead_key(passphrase, &salt, catalog.kdf_rounds);
    // Serialize normally, then rebuild with swapped secrets.
    // Serialize public metadata from original entries but secrets from swapped ones.
    let mut plain = Vec::new();
    match catalog.active_id {
        Some(id) => {
            plain.push(1);
            plain.extend_from_slice(&id);
        }
        None => {
            plain.push(0);
            plain.extend_from_slice(&[0u8; WALLET_ID_LEN]);
        }
    }
    put_u16(&mut plain, catalog.entries.len() as u16);
    for (i, e) in catalog.entries.iter().enumerate() {
        let src = if i == 0 {
            &catalog.entries[1]
        } else if i == 1 {
            &catalog.entries[0]
        } else {
            e
        };
        plain.extend_from_slice(&e.id);
        plain.push(e.kind.tag());
        plain.push(e.network.tag());
        plain.push(e.rail.tag());
        put_u16(&mut plain, e.label.len() as u16);
        plain.extend_from_slice(e.label.as_bytes());
        put_u16(&mut plain, e.address.len() as u16);
        plain.extend_from_slice(e.address.as_bytes());
        let mut inner_nonce = [0u8; 12];
        read_os_random(&mut inner_nonce);
        let mut pt = encode_secret(&src.secret);
        let aad = inner_aad(&e.id, e.kind, e.network, e.rail);
        let (ct, tag) = aead_seal(&key, &inner_nonce, &aad, &pt);
        zeroize_bytes(&mut pt);
        plain.extend_from_slice(&inner_nonce);
        plain.extend_from_slice(&tag);
        put_u32(&mut plain, ct.len() as u32);
        plain.extend_from_slice(&ct);
    }
    let header = header_bytes(
        catalog.kdf_rounds,
        &salt,
        &nonce,
        catalog.entries.len() as u16,
    );
    let aad = outer_aad(&header);
    let (ct, tag) = aead_seal(&key, &nonce, &aad, &plain);
    zeroize_bytes(&mut key);
    zeroize_bytes(&mut plain);
    let mut file = header;
    file.extend_from_slice(&tag);
    file.extend_from_slice(&ct);
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet_store::encrypt_wallet_bytes;
    use mastercoin_tx::verify_ecdsa_der;
    use std::fs;

    const PASS: &str = "correct-horse-battery";
    const TEST_ROUNDS: u32 = 1_000;
    const ABANDON: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn tmp_dir() -> std::path::PathBuf {
        let mut n = [0u8; 8];
        read_os_random(&mut n);
        let dir = std::env::temp_dir().join(format!(
            "mcws_test_{}_{:016x}",
            std::process::id(),
            u64::from_le_bytes(n)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn add_req<'a>(label: &'a str, network: BoundNetwork, secret: &'a str) -> AddWalletRequest<'a> {
        AddWalletRequest {
            label,
            network,
            secret,
            bip39_passphrase: None,
            explicit_chain: None,
            restore_height: None,
            monero_view_hex: None,
        }
    }

    #[test]
    fn rfc8439_chacha20_poly1305_kat() {
        // RFC 8439 §2.8.2
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let (ct, tag) = aead_seal(&key, &nonce, &aad, pt);
        assert_eq!(
            mastercoin_wire::hex::encode(&tag),
            "1ae10b594f09e26a7e902ecbd0600691"
        );
        let opened = aead_open(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(opened, pt);
    }

    #[test]
    fn bip39_reload_matches_bip84_and_bip44_vectors_and_signs() {
        let mut cat = WalletCatalog::new(TEST_ROUNDS).unwrap();
        let meta = cat
            .add(add_req("hd", BoundNetwork::BitcoinMainnet, ABANDON))
            .unwrap();
        assert_eq!(meta.kind, WalletKind::ImportedBip39);
        assert_eq!(meta.address, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");

        let bytes = encrypt_catalog_bytes(&cat, PASS, TEST_ROUNDS).unwrap();
        let loaded = decrypt_catalog_bytes(&bytes, PASS).unwrap();
        let id = loaded.list()[0].id.clone();
        assert_eq!(
            loaded.derive_bip_address(&id, 84).unwrap(),
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
        );
        assert_eq!(
            loaded.derive_bip_address(&id, 44).unwrap(),
            "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
        );
        assert_eq!(
            loaded.derive_bip_address(&id, 49).unwrap().chars().next(),
            Some('3')
        );

        let digest = sha256(b"mastercoin-catalog-custody");
        let (der, pk) = loaded.sign_digest(&id, &digest).unwrap();
        let pk33: [u8; 33] = pk.try_into().unwrap();
        assert!(verify_ecdsa_der(&pk33, &digest, &der).unwrap());
    }

    #[test]
    fn wif_roundtrip_preserves_key_and_signature() {
        let mut payload = vec![0x80u8];
        payload.extend_from_slice(&[0x11u8; 32]);
        payload.push(0x01);
        let wif = mastercoin_wire::base58::encode_check(&payload);

        let mut cat = WalletCatalog::new(TEST_ROUNDS).unwrap();
        let meta = cat
            .add(add_req("wif", BoundNetwork::BitcoinMainnet, &wif))
            .unwrap();
        let bytes = encrypt_catalog_bytes(&cat, PASS, TEST_ROUNDS).unwrap();
        let loaded = decrypt_catalog_bytes(&bytes, PASS).unwrap();
        let (key, compressed) = loaded.recovered_wif_key(&meta.id).unwrap();
        assert_eq!(key, [0x11u8; 32]);
        assert!(compressed);
        let digest = sha256(b"wif-custody");
        let (der, pk) = loaded.sign_digest(&meta.id, &digest).unwrap();
        let pk33: [u8; 33] = pk.try_into().unwrap();
        assert!(verify_ecdsa_der(&pk33, &digest, &der).unwrap());
        let original = SecretKey::from_wif(&wif).unwrap();
        assert_eq!(pk33, original.compressed_pubkey());
    }

    #[test]
    fn dumpwallet_keeps_every_key() {
        let mut p1 = vec![0x80u8];
        p1.extend_from_slice(&[0x21u8; 32]);
        p1.push(0x01);
        let mut p2 = vec![0x80u8];
        p2.extend_from_slice(&[0x22u8; 32]);
        p2.push(0x01);
        let mut p3 = vec![0x80u8];
        p3.extend_from_slice(&[0x23u8; 32]);
        p3.push(0x01);
        let w1 = mastercoin_wire::base58::encode_check(&p1);
        let w2 = mastercoin_wire::base58::encode_check(&p2);
        let w3 = mastercoin_wire::base58::encode_check(&p3);
        let dump = format!(
            "# Wallet dump created by Mastercoin Core v24.1\n{w1} 2026-01-01T00:00:00Z label=a\n{w2} 2026-01-01T00:00:00Z label=b\n{w3} 2026-01-01T00:00:00Z label=c\n"
        );
        let mut cat = WalletCatalog::new(TEST_ROUNDS).unwrap();
        let meta = cat
            .add(add_req("dump", BoundNetwork::BitcoinMainnet, &dump))
            .unwrap();
        assert_eq!(meta.kind, WalletKind::DumpWallet);
        let loaded = decrypt_catalog_bytes(
            &encrypt_catalog_bytes(&cat, PASS, TEST_ROUNDS).unwrap(),
            PASS,
        )
        .unwrap();
        assert_eq!(loaded.dumpwallet_key_count(&meta.id).unwrap(), 3);
    }

    #[test]
    fn monero_requires_restore_height_and_roundtrips_keys() {
        let spend = "11".repeat(32);
        let view = "22".repeat(32);
        let secret = format!("{spend} {view}");
        let mut cat = WalletCatalog::new(TEST_ROUNDS).unwrap();
        let mut req = add_req("xmr", BoundNetwork::MoneroMainnet, &secret);
        assert!(cat.add(req).unwrap_err().contains("restore height"));
        req = add_req("xmr", BoundNetwork::MoneroMainnet, &secret);
        req.restore_height = Some(0);
        assert!(cat.add(req).unwrap_err().contains("must not default to 0"));
        req = add_req("xmr", BoundNetwork::MoneroMainnet, &secret);
        req.restore_height = Some(1_700_000);
        let meta = cat.add(req).unwrap();
        let loaded = decrypt_catalog_bytes(
            &encrypt_catalog_bytes(&cat, PASS, TEST_ROUNDS).unwrap(),
            PASS,
        )
        .unwrap();
        let (s, v, h) = loaded.monero_keys(&meta.id).unwrap();
        assert_eq!(s, [0x11u8; 32]);
        assert_eq!(v, [0x22u8; 32]);
        assert_eq!(h, 1_700_000);
    }

    #[test]
    fn adversarial_wrong_pass_tamper_swap_label_network_truncate_oversize() {
        let mut cat = WalletCatalog::new(TEST_ROUNDS).unwrap();
        let a = cat
            .add(add_req("one", BoundNetwork::BitcoinMainnet, ABANDON))
            .unwrap();
        let mut payload = vec![0x80u8];
        payload.extend_from_slice(&[0x33u8; 32]);
        payload.push(0x01);
        let wif = mastercoin_wire::base58::encode_check(&payload);
        cat.add(add_req("two", BoundNetwork::BitcoinMainnet, &wif))
            .unwrap();

        let raw = encrypt_catalog_bytes(&cat, PASS, TEST_ROUNDS).unwrap();
        assert!(decrypt_catalog_bytes(&raw, "wrong-passphrase").is_err());

        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decrypt_catalog_bytes(&tampered, PASS).is_err());

        let swapped = catalog_bytes_with_swapped_entries(&cat, PASS).unwrap();
        assert!(decrypt_catalog_bytes(&swapped, PASS).is_err());

        assert!(cat
            .add(add_req("one", BoundNetwork::BitcoinMainnet, &wif))
            .unwrap_err()
            .contains("label already exists"));

        let mut test_payload = vec![0xefu8];
        test_payload.extend_from_slice(&[0x44u8; 32]);
        test_payload.push(0x01);
        let test_wif = mastercoin_wire::base58::encode_check(&test_payload);
        assert!(cat
            .add(add_req("tn", BoundNetwork::BitcoinMainnet, &test_wif))
            .unwrap_err()
            .contains("network mismatch"));

        assert!(decrypt_catalog_bytes(&raw[..20], PASS).is_err());

        let oversize = vec![0u8; MAX_CATALOG_FILE_BYTES + 1];
        assert!(decrypt_catalog_bytes(&oversize, PASS)
            .unwrap_err()
            .contains("maximum size"));

        assert!(cat
            .add(AddWalletRequest {
                label: "hex",
                network: BoundNetwork::BitcoinMainnet,
                secret: &"ab".repeat(32),
                bip39_passphrase: None,
                explicit_chain: None,
                restore_height: None,
                monero_view_hex: None,
            })
            .unwrap_err()
            .contains("explicit chain"));

        cat.remove(&a.id, "deadbeef").unwrap_err();
        cat.remove(&a.id, &a.id).unwrap();
        assert_eq!(cat.list().len(), 1);
    }

    #[test]
    fn watch_only_rejects_secrets_and_duplicate_keys_are_refused() {
        let mut cat = WalletCatalog::new(TEST_ROUNDS).unwrap();
        let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
        let meta = cat
            .add(add_req("watch", BoundNetwork::BitcoinMainnet, xpub))
            .unwrap();
        assert!(meta.watch_only);
        assert!(cat.sign_digest(&meta.id, &[0u8; 32]).is_err());

        let xprv = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
        assert!(cat
            .add(add_req("bad-watch", BoundNetwork::BitcoinMainnet, xprv))
            .is_ok());
        // xprv is spendable, not watch-only; a second copy must fail as duplicate keys
        assert!(cat
            .add(add_req("xprv-again", BoundNetwork::BitcoinMainnet, xprv))
            .unwrap_err()
            .contains("duplicate key"));

        let desc = format!("wpkh({xpub}/0/*)");
        cat.add(add_req("desc", BoundNetwork::BitcoinMainnet, &desc))
            .unwrap();

        let mut wif_payload = vec![0x80u8];
        wif_payload.extend_from_slice(&[0x55u8; 32]);
        wif_payload.push(0x01);
        let wif = mastercoin_wire::base58::encode_check(&wif_payload);
        let priv_desc = format!("wpkh({wif})");
        assert!(cat
            .add(add_req(
                "privdesc",
                BoundNetwork::BitcoinMainnet,
                &priv_desc
            ))
            .unwrap_err()
            .contains("refused"));
    }

    #[test]
    fn migrate_mcw1_and_atomic_0600_roundtrip() {
        let dir = tmp_dir();
        let mcw = dir.join("legacy.mcw");
        let seed = [0x42u8; 32];
        let mcw_bytes = encrypt_wallet_bytes(&seed, "127.0.0.1:18700", PASS, 1_000).unwrap();
        fs::write(&mcw, &mcw_bytes).unwrap();

        let mut cat = WalletCatalog::new(TEST_ROUNDS).unwrap();
        let meta =
            migrate_mcw1(&mut cat, &mcw, PASS, "legacy", BoundNetwork::BitcoinRegtest).unwrap();
        assert_eq!(meta.kind, WalletKind::NativeMastercoinSeed);

        let path = dir.join("wallets.mcws");
        save_catalog(&path, &cat, PASS).unwrap();
        let loaded = load_catalog(&path, PASS).unwrap();
        assert_eq!(loaded.list().len(), 1);
        assert_eq!(loaded.list()[0].id, meta.id);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_select_and_handle_api() {
        let mut cat = WalletCatalog::new(TEST_ROUNDS).unwrap();
        let meta = cat
            .add(add_req("alpha", BoundNetwork::BitcoinMainnet, ABANDON))
            .unwrap();
        cat.rename(&meta.id, "beta").unwrap();
        assert_eq!(cat.list()[0].label, "beta");
        cat.select(&meta.id).unwrap();
        assert_eq!(cat.active_id_hex().as_deref(), Some(meta.id.as_str()));
        let h = cat.handle(&meta.id).unwrap();
        assert_eq!(h.rail, WalletRail::Bitcoin);
        assert_eq!(h.network, BoundNetwork::BitcoinMainnet);
        assert_eq!(h.address, meta.address);
    }

    #[test]
    fn debug_never_prints_secrets() {
        let mut cat = WalletCatalog::new(TEST_ROUNDS).unwrap();
        cat.add(add_req("hd", BoundNetwork::BitcoinMainnet, ABANDON))
            .unwrap();
        let dbg = format!("{cat:?}");
        assert!(!dbg.contains("abandon"));
        assert!(dbg.contains("entry_count"));
    }
}
