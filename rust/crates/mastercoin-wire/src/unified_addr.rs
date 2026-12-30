//! Canonical Unified `msc1...` BIP-350 Bech32m Address Codec & Internal Pool-Prototype Validator.
//!
//! Normative specification: `doc/mastercoin/UNIFIED-MSC1-ADDRESS-SPEC.md` (§3.1, §3.2, §3.3, §6).
//!
//! Mastercoin exposes **one unified user-facing Bech32m address prefix family** with a strict
//! 1-to-1 bijection between network and human-readable part (HRP):
//! - `Mainnet` → `"msc"` (`msc1...`, 63 chars `v0` / 116 chars `v1`)
//! - `Signet`  → `"smsc"` (`smsc1...`, 64 chars `v0` / 117 chars `v1`)
//! - `Testnet` → `"tmsc"` (`tmsc1...`, 64 chars `v0` / 117 chars `v1`)
//! - `Regtest` → `"rmsc"` (`rmsc1...`, 64 chars `v0` / 117 chars `v1`)
//!
//! Payload layout (encoded via BIP-350 Bech32m, `BECH32M_CONST = 0x2bc8_30a3`, hard ceiling
//! `128` chars well below the 1,023-char GF(32) BCH cycle length):
//! - `v0` (`0x00`, `33` bytes): `0x00 || pk_hash(32)` — compact pool-less Plonky3 STARK receiver.
//! - `v1` (`0x01`, `66` bytes): `0x01 || pk_hash(32) || mcqr_scheme(1) || mcqr_pq_root(32)` —
//!   default unified Shielded STARK + hash-only post-quantum `MCQR` receiver.
//!
//! Deferred Phase-2 off-chain pool prototype addresses (`mastercoin-shielded`) are evicted off
//! `msc1` onto `mscpool1` / `smscpool1` / `tmscpool1` / `rmscpool1` and validated exclusively via
//! [`validate_pool_prototype_address`] using their 4-byte `SHA-256d` / `SHA3-256` checksums with
//! symmetric `hrp || ':'` domain separation.

use std::fmt;

use crate::hash::{sha256d, sha3_256};
use crate::pq_hash::{ct_eq_32, McqrScheme};

/// Mainnet Bech32m HRP (`msc1...`).
pub const HRP_MAINNET: &str = "msc";
/// Signet Bech32m HRP (`smsc1...`).
pub const HRP_SIGNET: &str = "smsc";
/// Testnet Bech32m HRP (`tmsc1...`).
pub const HRP_TESTNET: &str = "tmsc";
/// Regtest Bech32m HRP (`rmsc1...`).
pub const HRP_REGTEST: &str = "rmsc";

/// Internal Phase-2 off-chain pool prototype HRP for Mainnet (`mscpool1...`).
pub const POOL_PROTO_HRP_MAINNET: &str = "mscpool";
/// Internal Phase-2 off-chain pool prototype HRP for Signet (`smscpool1...`).
pub const POOL_PROTO_HRP_SIGNET: &str = "smscpool";
/// Internal Phase-2 off-chain pool prototype HRP for Testnet (`tmscpool1...`).
pub const POOL_PROTO_HRP_TESTNET: &str = "tmscpool";
/// Internal Phase-2 off-chain pool prototype HRP for Regtest (`rmscpool1...`).
pub const POOL_PROTO_HRP_REGTEST: &str = "rmscpool";

/// Version byte `0x00`: compact pool-less Plonky3 STARK shielded receiver.
pub const UNIFIED_VERSION_SHIELDED_V0: u8 = 0x00;
/// Version byte `0x01`: unified Shielded STARK + Post-Quantum `MCQR` receiver.
pub const UNIFIED_VERSION_SHIELDED_MCQR_V1: u8 = 0x01;

/// Exact raw payload length for `v0` (`version(1) + pk_hash(32)`).
pub const V0_PAYLOAD_BYTES: usize = 33;
/// Exact raw payload length for `v1` (`version(1) + pk_hash(32) + mcqr_scheme(1) + mcqr_pq_root(32)`).
pub const V1_PAYLOAD_BYTES: usize = 66;

/// Minimum canonical unified Bech32m string length (`msc1` + 53 data chars + 6 checksum chars).
pub const MIN_UNIFIED_BECH32M_LEN: usize = 63;
/// Maximum canonical unified Bech32m string length (fits `v0` & `v1`, far below the 1,023-char BCH cycle).
pub const MAX_UNIFIED_BECH32M_LEN: usize = 128;

/// BIP-350 Bech32m final polymod constant.
pub const BECH32M_CONST: u32 = 0x2bc8_30a3;
/// Plonky3 BabyBear prime field modulus (`2^31 - 2^27 + 1 = 0x7800_0001`).
pub const BABY_BEAR_P: u32 = 0x7800_0001;

/// Internal pool prototype v1 primary wire version byte.
pub const POOL_PROTO_V1_VERSION: u8 = 0x01;
/// Internal pool prototype v2 subaddress wire version byte.
pub const POOL_PROTO_V2_VERSION: u8 = 0x02;
/// Internal pool prototype v1 payload length before 4-byte `SHA-256d` checksum (`1 + 33 + 32 + 1184`).
pub const POOL_PROTO_V1_PAYLOAD_BYTES: usize = 1_250;
/// Internal pool prototype v1 wire length including 4-byte checksum.
pub const POOL_PROTO_V1_WIRE_BYTES: usize = POOL_PROTO_V1_PAYLOAD_BYTES + 4;
/// Internal pool prototype v2 payload length before 4-byte `SHA3-256` checksum (`1 + 33 + 33 + 1184`).
pub const POOL_PROTO_V2_PAYLOAD_BYTES: usize = 1_251;
/// Internal pool prototype v2 wire length including 4-byte checksum.
pub const POOL_PROTO_V2_WIRE_BYTES: usize = POOL_PROTO_V2_PAYLOAD_BYTES + 4;
/// Minimum encoded string length for an internal pool prototype address (`mscpool1` + 2,007 base32 chars).
pub const MIN_POOL_PROTO_LEN: usize = 2_015;
/// Maximum encoded string length for an internal pool prototype address (`smscpool1` + 2,008 base32 chars).
pub const MAX_POOL_PROTO_LEN: usize = 2_017;

pub(crate) const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const POOL_PROTO_V1_DOMAIN: &[u8] = b"Mastercoin:ShieldedAddr:v1:";
const POOL_PROTO_V2_DOMAIN: &[u8] = b"Mastercoin:ShieldedSubaddr:v2:";

/// Strict 4-network selector for canonical unified `msc1` / `smsc1` / `tmsc1` / `rmsc1` addresses.
///
/// Every network has its own distinct Bech32m HRP so all 12 ordered cross-network pairs —
/// including `Signet` ↔ `Testnet` — fail closed both visually and cryptographically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnifiedNetwork {
    Mainnet,
    Signet,
    Testnet,
    Regtest,
}

impl UnifiedNetwork {
    /// All four supported networks in canonical order.
    pub const ALL: [UnifiedNetwork; 4] = [
        Self::Mainnet,
        Self::Signet,
        Self::Testnet,
        Self::Regtest,
    ];

    /// Bech32m human-readable part (HRP) for this network.
    pub const fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => HRP_MAINNET,
            Self::Signet => HRP_SIGNET,
            Self::Testnet => HRP_TESTNET,
            Self::Regtest => HRP_REGTEST,
        }
    }

    /// Full address prefix including the `'1'` separator.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Mainnet => "msc1",
            Self::Signet => "smsc1",
            Self::Testnet => "tmsc1",
            Self::Regtest => "rmsc1",
        }
    }

    /// Canonical lowercase network name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Signet => "signet",
            Self::Testnet => "testnet",
            Self::Regtest => "regtest",
        }
    }

    /// Strict bijection from lowercase Bech32m HRP to [`UnifiedNetwork`].
    pub fn from_hrp(hrp: &str) -> Option<Self> {
        match hrp {
            HRP_MAINNET => Some(Self::Mainnet),
            HRP_SIGNET => Some(Self::Signet),
            HRP_TESTNET => Some(Self::Testnet),
            HRP_REGTEST => Some(Self::Regtest),
            _ => None,
        }
    }
}

impl fmt::Display for UnifiedNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Versioned receiver payload carried inside a unified `msc1` / `smsc1` / `tmsc1` / `rmsc1` address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnifiedReceiver {
    /// Version `0x00`: compact pool-less Plonky3 STARK shielded receiver (`33` payload bytes).
    ShieldedStarkV0 {
        pk_hash: [u8; 32],
    },
    /// Version `0x01`: default unified Shielded STARK + Post-Quantum `MCQR` receiver (`66` payload bytes).
    ShieldedMcqrV1 {
        pk_hash: [u8; 32],
        mcqr_scheme: McqrScheme,
        mcqr_pq_root: [u8; 32],
    },
}

impl UnifiedReceiver {
    /// Wire version discriminator byte (`0x00` for `v0`, `0x01` for `v1`).
    pub const fn version(&self) -> u8 {
        match self {
            Self::ShieldedStarkV0 { .. } => UNIFIED_VERSION_SHIELDED_V0,
            Self::ShieldedMcqrV1 { .. } => UNIFIED_VERSION_SHIELDED_MCQR_V1,
        }
    }

    /// 32-byte canonical BabyBear Plonky3 shielded receiver public-key hash (`pk_hash`).
    pub const fn pk_hash(&self) -> &[u8; 32] {
        match self {
            Self::ShieldedStarkV0 { pk_hash } | Self::ShieldedMcqrV1 { pk_hash, .. } => pk_hash,
        }
    }

    /// Post-quantum `MCQR` recovery/auth scheme, if carried (`v1` only).
    pub const fn mcqr_scheme(&self) -> Option<McqrScheme> {
        match self {
            Self::ShieldedStarkV0 { .. } => None,
            Self::ShieldedMcqrV1 { mcqr_scheme, .. } => Some(*mcqr_scheme),
        }
    }

    /// 32-byte non-zero post-quantum `MCQR` root, if carried (`v1` only).
    pub const fn mcqr_pq_root(&self) -> Option<&[u8; 32]> {
        match self {
            Self::ShieldedStarkV0 { .. } => None,
            Self::ShieldedMcqrV1 { mcqr_pq_root, .. } => Some(mcqr_pq_root),
        }
    }
}

/// Decoded canonical unified Mastercoin receiving address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedAddress {
    pub network: UnifiedNetwork,
    pub receiver: UnifiedReceiver,
}

impl UnifiedAddress {
    /// Encode this address into its canonical lowercase BIP-350 Bech32m representation.
    pub fn encode(&self) -> Result<String, UnifiedAddressError> {
        encode_unified_address(self.network, &self.receiver)
    }

    /// Decode any canonical unified address (`msc1`, `smsc1`, `tmsc1`, `rmsc1`).
    pub fn decode(addr: &str) -> Result<Self, UnifiedAddressError> {
        decode_unified_address(addr)
    }

    /// Decode a unified address and require that its HRP matches `expected`.
    pub fn decode_for(expected: UnifiedNetwork, addr: &str) -> Result<Self, UnifiedAddressError> {
        decode_unified_address_for(expected, addr)
    }

    /// Wire version discriminator byte (`0x00` or `0x01`).
    pub const fn version(&self) -> u8 {
        self.receiver.version()
    }

    /// 32-byte canonical BabyBear shielded receiver `pk_hash`.
    pub const fn pk_hash(&self) -> &[u8; 32] {
        self.receiver.pk_hash()
    }
}

/// Fail-closed error taxonomy for canonical unified `msc1` encoding/decoding and internal
/// pool-prototype validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnifiedAddressError {
    /// Input address string is empty.
    Empty,
    /// Input string length falls outside allowed bounds.
    InvalidLength,
    /// Input contains non-printable ASCII, whitespace, non-ASCII UTF-8, or a character outside the Bech32 alphabet.
    InvalidCharacter,
    /// Input mixes ASCII uppercase and lowercase characters.
    MixedCase,
    /// Missing or misplaced `'1'` separator.
    MissingSeparator,
    /// Human-readable part (HRP) is not in the strict allowlist.
    InvalidHrp,
    /// Decoded address belongs to a different network than expected.
    WrongNetwork,
    /// BIP-350 Bech32m polymod checksum or 4-byte pool hash checksum failed.
    InvalidChecksum,
    /// Non-zero or excess trailing bits in 5-to-8 bit conversion.
    InvalidPadding,
    /// Decoded raw byte payload length does not match the version's exact byte size.
    InvalidPayloadLength,
    /// Payload version byte is unsupported or reserved.
    UnsupportedVersion(u8),
    /// A 32-bit big-endian `pk_hash` limb is `>= BABY_BEAR_P` (or compressed pubkey prefix is invalid).
    NonCanonicalDigest,
    /// `pk_hash` (or pool key material) is all-zero.
    ZeroPkHash,
    /// `v1` `mcqr_scheme` byte is not a recognized [`McqrScheme`].
    UnsupportedMcqrScheme(u8),
    /// `v1` `mcqr_pq_root` is all-zero.
    ZeroMcqrRoot,
}

impl fmt::Display for UnifiedAddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("unified address is empty"),
            Self::InvalidLength => f.write_str("unified address length out of bounds"),
            Self::InvalidCharacter => f.write_str("unified address contains an invalid character"),
            Self::MixedCase => f.write_str("unified address must not mix uppercase and lowercase"),
            Self::MissingSeparator => f.write_str("unified address missing valid '1' separator"),
            Self::InvalidHrp => f.write_str("unified address has an unsupported HRP"),
            Self::WrongNetwork => f.write_str("unified address network does not match expected network"),
            Self::InvalidChecksum => f.write_str("unified address checksum verification failed"),
            Self::InvalidPadding => f.write_str("unified address has non-canonical base32 padding"),
            Self::InvalidPayloadLength => {
                f.write_str("unified address decoded payload length does not match version")
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "unified address uses unsupported version 0x{v:02x}")
            }
            Self::NonCanonicalDigest => {
                f.write_str("unified address contains a non-canonical field digest or key prefix")
            }
            Self::ZeroPkHash => f.write_str("unified address pk_hash must not be all-zero"),
            Self::UnsupportedMcqrScheme(s) => {
                write!(f, "unified address uses unsupported MCQR scheme 0x{s:02x}")
            }
            Self::ZeroMcqrRoot => f.write_str("unified address mcqr_pq_root must not be all-zero"),
        }
    }
}

impl std::error::Error for UnifiedAddressError {}

/// Network selector for internal / deferred Phase-2 off-chain pool prototype addresses
/// (`mscpool1...`, `smscpool1...`, `tmscpool1...`, `rmscpool1...`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PoolPrototypeNetwork {
    Mainnet,
    Signet,
    Testnet,
    Regtest,
}

impl PoolPrototypeNetwork {
    /// All four internal pool prototype networks.
    pub const ALL: [PoolPrototypeNetwork; 4] = [
        Self::Mainnet,
        Self::Signet,
        Self::Testnet,
        Self::Regtest,
    ];

    /// Pool prototype HRP (`mscpool`, `smscpool`, `tmscpool`, `rmscpool`).
    pub const fn hrp(self) -> &'static str {
        match self {
            Self::Mainnet => POOL_PROTO_HRP_MAINNET,
            Self::Signet => POOL_PROTO_HRP_SIGNET,
            Self::Testnet => POOL_PROTO_HRP_TESTNET,
            Self::Regtest => POOL_PROTO_HRP_REGTEST,
        }
    }

    /// Pool prototype prefix including `'1'`.
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Mainnet => "mscpool1",
            Self::Signet => "smscpool1",
            Self::Testnet => "tmscpool1",
            Self::Regtest => "rmscpool1",
        }
    }

    /// Canonical lowercase network name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Signet => "signet",
            Self::Testnet => "testnet",
            Self::Regtest => "regtest",
        }
    }

    /// Strict bijection from lowercase pool prototype HRP to [`PoolPrototypeNetwork`].
    pub fn from_hrp(hrp: &str) -> Option<Self> {
        match hrp {
            POOL_PROTO_HRP_MAINNET => Some(Self::Mainnet),
            POOL_PROTO_HRP_SIGNET => Some(Self::Signet),
            POOL_PROTO_HRP_TESTNET => Some(Self::Testnet),
            POOL_PROTO_HRP_REGTEST => Some(Self::Regtest),
            _ => None,
        }
    }
}

impl fmt::Display for PoolPrototypeNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Wire format variant of an internal Phase-2 off-chain pool prototype address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PoolPrototypeKind {
    /// Version `0x01`: Hybrid PQ primary pool address (`1,250` payload bytes + 4-byte `SHA-256d` checksum).
    PrimaryV1,
    /// Version `0x02`: Monero-style PQ pool subaddress (`1,251` payload bytes + 4-byte `SHA3-256` checksum).
    SubaddressV2,
}

/// Validated metadata for an internal Phase-2 off-chain pool prototype address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolPrototypeAddress {
    pub network: PoolPrototypeNetwork,
    pub kind: PoolPrototypeKind,
}

pub(crate) fn hrp_expand(hrp: &str) -> Vec<u32> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(u32::from(b >> 5));
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(u32::from(b & 31));
    }
    out
}

pub(crate) fn bech32_polymod(values: &[u32]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk: u32 = 1;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v;
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

pub(crate) fn create_bech32m_checksum(hrp: &str, data: &[u8]) -> [u8; 6] {
    let mut values = hrp_expand(hrp);
    values.extend(data.iter().map(|&w| u32::from(w)));
    values.extend_from_slice(&[0u32; 6]);
    let pm = bech32_polymod(&values) ^ BECH32M_CONST;
    let mut out = [0u8; 6];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = ((pm >> (5 * (5 - i))) & 31) as u8;
    }
    out
}

pub(crate) fn decode_bech32_char(b: u8) -> Option<u8> {
    BECH32_CHARSET.iter().position(|&c| c == b).map(|i| i as u8)
}

pub(crate) fn convert_bits_8_to_5(bytes: &[u8]) -> Vec<u8> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity((bytes.len() * 8).div_ceil(5));
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

pub(crate) fn convert_bits_5_to_8(words: &[u8]) -> Result<Vec<u8>, UnifiedAddressError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity((words.len() * 5) / 8);
    for &w in words {
        if w >= 32 {
            return Err(UnifiedAddressError::InvalidCharacter);
        }
        acc = (acc << 5) | u32::from(w);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || (bits > 0 && ((acc << (8 - bits)) & 0xff) != 0) {
        return Err(UnifiedAddressError::InvalidPadding);
    }
    Ok(out)
}

fn validate_pk_hash(pk_hash: &[u8; 32]) -> Result<(), UnifiedAddressError> {
    for chunk in pk_hash.chunks_exact(4) {
        let limb = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if limb >= BABY_BEAR_P {
            return Err(UnifiedAddressError::NonCanonicalDigest);
        }
    }
    if ct_eq_32(pk_hash, &[0u8; 32]) {
        return Err(UnifiedAddressError::ZeroPkHash);
    }
    Ok(())
}

fn validate_mcqr_root(mcqr_pq_root: &[u8; 32]) -> Result<(), UnifiedAddressError> {
    if ct_eq_32(mcqr_pq_root, &[0u8; 32]) {
        return Err(UnifiedAddressError::ZeroMcqrRoot);
    }
    Ok(())
}

#[inline(never)]
fn ct_eq_4(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 4 || b.len() != 4 {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..4 {
        diff |= a[i] ^ b[i];
    }
    std::hint::black_box(diff) == 0
}

/// Encode a canonical lowercase BIP-350 Bech32m unified Mastercoin address
/// (`msc1...`, `smsc1...`, `tmsc1...`, `rmsc1...`).
///
/// Validates all semantic invariants (`pk_hash` canonical BabyBear + non-zero, and for `v1`
/// non-zero `mcqr_pq_root`) fail-closed before producing any string.
pub fn encode_unified_address(
    network: UnifiedNetwork,
    receiver: &UnifiedReceiver,
) -> Result<String, UnifiedAddressError> {
    let payload: Vec<u8> = match *receiver {
        UnifiedReceiver::ShieldedStarkV0 { pk_hash } => {
            validate_pk_hash(&pk_hash)?;
            let mut p = Vec::with_capacity(V0_PAYLOAD_BYTES);
            p.push(UNIFIED_VERSION_SHIELDED_V0);
            p.extend_from_slice(&pk_hash);
            p
        }
        UnifiedReceiver::ShieldedMcqrV1 {
            pk_hash,
            mcqr_scheme,
            mcqr_pq_root,
        } => {
            validate_pk_hash(&pk_hash)?;
            validate_mcqr_root(&mcqr_pq_root)?;
            let mut p = Vec::with_capacity(V1_PAYLOAD_BYTES);
            p.push(UNIFIED_VERSION_SHIELDED_MCQR_V1);
            p.extend_from_slice(&pk_hash);
            p.push(mcqr_scheme as u8);
            p.extend_from_slice(&mcqr_pq_root);
            p
        }
    };

    let hrp = network.hrp();
    let data_words = convert_bits_8_to_5(&payload);
    let checksum = create_bech32m_checksum(hrp, &data_words);
    let mut out = String::with_capacity(hrp.len() + 1 + data_words.len() + checksum.len());
    out.push_str(hrp);
    out.push('1');
    for &w in data_words.iter().chain(checksum.iter()) {
        out.push(BECH32_CHARSET[usize::from(w)] as char);
    }
    Ok(out)
}

/// Strictly decode a canonical unified Mastercoin BIP-350 Bech32m address
/// (`msc1...`, `smsc1...`, `tmsc1...`, `rmsc1...`).
///
/// Performs zero silent trimming, zero silent truncation, and rejects legacy prefixes
/// (`mscp1`, `smscp1`, `tmscp1`, `rmscp1`, `mscq1`), internal pool prefixes (`mscpool1`, ...),
/// plain BIP-173 Bech32 checksums, non-canonical padding, unknown versions, and invalid fields.
///
/// Callers sending or receiving funds on a specific chain MUST prefer
/// [`decode_unified_address_for`] to enforce network isolation.
pub fn decode_unified_address(addr: &str) -> Result<UnifiedAddress, UnifiedAddressError> {
    // Step 1: Empty & length bounds.
    if addr.is_empty() {
        return Err(UnifiedAddressError::Empty);
    }
    if addr.len() < MIN_UNIFIED_BECH32M_LEN || addr.len() > MAX_UNIFIED_BECH32M_LEN {
        return Err(UnifiedAddressError::InvalidLength);
    }

    // Step 2: Printable ASCII & single-case check (no silent trimming).
    let mut has_lower = false;
    let mut has_upper = false;
    for b in addr.bytes() {
        if !(0x21..=0x7e).contains(&b) {
            return Err(UnifiedAddressError::InvalidCharacter);
        }
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    if has_lower && has_upper {
        return Err(UnifiedAddressError::MixedCase);
    }
    let lower = addr.to_ascii_lowercase();

    // Step 3: Separator & strict HRP allowlist.
    let sep = lower.rfind('1').ok_or(UnifiedAddressError::MissingSeparator)?;
    if sep == 0 || sep + 7 > lower.len() {
        return Err(UnifiedAddressError::MissingSeparator);
    }
    let hrp = &lower[..sep];
    let network = UnifiedNetwork::from_hrp(hrp).ok_or(UnifiedAddressError::InvalidHrp)?;

    // Step 4: Bech32 character decode & BIP-350 Bech32m checksum verification.
    let data_str = &lower[sep + 1..];
    let mut data = Vec::with_capacity(data_str.len());
    for b in data_str.bytes() {
        let w = decode_bech32_char(b).ok_or(UnifiedAddressError::InvalidCharacter)?;
        data.push(w);
    }
    let mut check = hrp_expand(hrp);
    check.extend(data.iter().map(|&w| u32::from(w)));
    if bech32_polymod(&check) != BECH32M_CONST {
        return Err(UnifiedAddressError::InvalidChecksum);
    }

    // Step 5: Strict 5-to-8 bit conversion (no excess or non-zero trailing pad bits).
    let payload_words = &data[..data.len() - 6];
    let payload = convert_bits_5_to_8(payload_words)?;
    if payload.is_empty() {
        return Err(UnifiedAddressError::InvalidPayloadLength);
    }

    // Step 6 & 7: Version dispatch, exact payload length, and semantic field validation.
    let version = payload[0];
    let receiver = match version {
        UNIFIED_VERSION_SHIELDED_V0 => {
            if payload.len() != V0_PAYLOAD_BYTES {
                return Err(UnifiedAddressError::InvalidPayloadLength);
            }
            let mut pk_hash = [0u8; 32];
            pk_hash.copy_from_slice(&payload[1..33]);
            validate_pk_hash(&pk_hash)?;
            UnifiedReceiver::ShieldedStarkV0 { pk_hash }
        }
        UNIFIED_VERSION_SHIELDED_MCQR_V1 => {
            if payload.len() != V1_PAYLOAD_BYTES {
                return Err(UnifiedAddressError::InvalidPayloadLength);
            }
            let mut pk_hash = [0u8; 32];
            pk_hash.copy_from_slice(&payload[1..33]);
            validate_pk_hash(&pk_hash)?;
            let mcqr_scheme = McqrScheme::from_u8(payload[33])
                .map_err(|_| UnifiedAddressError::UnsupportedMcqrScheme(payload[33]))?;
            let mut mcqr_pq_root = [0u8; 32];
            mcqr_pq_root.copy_from_slice(&payload[34..66]);
            validate_mcqr_root(&mcqr_pq_root)?;
            UnifiedReceiver::ShieldedMcqrV1 {
                pk_hash,
                mcqr_scheme,
                mcqr_pq_root,
            }
        }
        other => return Err(UnifiedAddressError::UnsupportedVersion(other)),
    };

    Ok(UnifiedAddress { network, receiver })
}

/// Strictly decode a canonical unified address and verify that its network matches `expected`.
///
/// Every one of the 12 ordered cross-network pairs (including `Signet` ↔ `Testnet`) fails closed
/// with [`UnifiedAddressError::WrongNetwork`].
pub fn decode_unified_address_for(
    expected: UnifiedNetwork,
    addr: &str,
) -> Result<UnifiedAddress, UnifiedAddressError> {
    let decoded = decode_unified_address(addr)?;
    if decoded.network != expected {
        return Err(UnifiedAddressError::WrongNetwork);
    }
    Ok(decoded)
}

/// Strictly validate an internal / deferred Phase-2 off-chain pool prototype address
/// (`mscpool1...`, `smscpool1...`, `tmscpool1...`, `rmscpool1...`).
///
/// Format rules:
/// - Rejects flagship unified `msc1`/`smsc1`/`tmsc1`/`rmsc1` addresses fail-closed with
///   [`UnifiedAddressError::InvalidHrp`].
/// - Base32 payload uses the MSB-first 5-bit Bech32 alphabet with strict zero-padding checks.
/// - `v1` primary (`1,254` bytes): `version(0x01) || spend_pk(33) || x25519_pk(32) || mlkem768_ek(1184) || sha256d(4)`
///   with symmetric domain tag `"Mastercoin:ShieldedAddr:v1:" || hrp || ":" || payload[..1250]`.
/// - `v2` subaddress (`1,255` bytes): `version(0x02) || spend_pk(33) || view_pk(33) || mlkem768_ek(1184) || sha3_256(4)`
///   with symmetric domain tag `"Mastercoin:ShieldedSubaddr:v2:" || hrp || ":" || payload[..1251]`.
pub fn validate_pool_prototype_address(
    addr: &str,
) -> Result<PoolPrototypeAddress, UnifiedAddressError> {
    if addr.is_empty() {
        return Err(UnifiedAddressError::Empty);
    }
    if addr.len() > MAX_POOL_PROTO_LEN {
        return Err(UnifiedAddressError::InvalidLength);
    }

    let mut has_lower = false;
    let mut has_upper = false;
    for b in addr.bytes() {
        if !(0x21..=0x7e).contains(&b) {
            return Err(UnifiedAddressError::InvalidCharacter);
        }
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    if has_lower && has_upper {
        return Err(UnifiedAddressError::MixedCase);
    }
    let lower = addr.to_ascii_lowercase();

    let sep = lower.rfind('1').ok_or(UnifiedAddressError::MissingSeparator)?;
    if sep == 0 || sep + 1 >= lower.len() {
        return Err(UnifiedAddressError::MissingSeparator);
    }
    let hrp = &lower[..sep];
    let network = PoolPrototypeNetwork::from_hrp(hrp).ok_or(UnifiedAddressError::InvalidHrp)?;

    if lower.len() < MIN_POOL_PROTO_LEN {
        return Err(UnifiedAddressError::InvalidLength);
    }

    let data_str = &lower[sep + 1..];
    let mut words = Vec::with_capacity(data_str.len());
    for b in data_str.bytes() {
        let w = decode_bech32_char(b).ok_or(UnifiedAddressError::InvalidCharacter)?;
        words.push(w);
    }
    let wire = convert_bits_5_to_8(&words)?;
    if wire.is_empty() {
        return Err(UnifiedAddressError::InvalidPayloadLength);
    }

    let kind = match wire[0] {
        POOL_PROTO_V1_VERSION => {
            if wire.len() != POOL_PROTO_V1_WIRE_BYTES {
                return Err(UnifiedAddressError::InvalidPayloadLength);
            }
            let (payload, cksum) = wire.split_at(POOL_PROTO_V1_PAYLOAD_BYTES);
            let mut pre =
                Vec::with_capacity(POOL_PROTO_V1_DOMAIN.len() + hrp.len() + 1 + payload.len());
            pre.extend_from_slice(POOL_PROTO_V1_DOMAIN);
            pre.extend_from_slice(hrp.as_bytes());
            pre.push(b':');
            pre.extend_from_slice(payload);
            let digest = sha256d(&pre);
            if !ct_eq_4(cksum, &digest[..4]) {
                return Err(UnifiedAddressError::InvalidChecksum);
            }
            // Semantic field checks matching `HybridShieldedAddress`:
            // payload = version(1) || spend_pk(33) || x25519_pk(32) || mlkem768_ek(1184)
            if payload[1] != 0x02 && payload[1] != 0x03 {
                return Err(UnifiedAddressError::NonCanonicalDigest);
            }
            if payload[2..34].iter().all(|&b| b == 0) {
                return Err(UnifiedAddressError::ZeroPkHash);
            }
            if payload[34..66].iter().all(|&b| b == 0) {
                return Err(UnifiedAddressError::ZeroPkHash);
            }
            if payload[66..POOL_PROTO_V1_PAYLOAD_BYTES]
                .iter()
                .all(|&b| b == 0)
            {
                return Err(UnifiedAddressError::ZeroPkHash);
            }
            PoolPrototypeKind::PrimaryV1
        }
        POOL_PROTO_V2_VERSION => {
            if wire.len() != POOL_PROTO_V2_WIRE_BYTES {
                return Err(UnifiedAddressError::InvalidPayloadLength);
            }
            let (payload, cksum) = wire.split_at(POOL_PROTO_V2_PAYLOAD_BYTES);
            let mut pre =
                Vec::with_capacity(POOL_PROTO_V2_DOMAIN.len() + hrp.len() + 1 + payload.len());
            pre.extend_from_slice(POOL_PROTO_V2_DOMAIN);
            pre.extend_from_slice(hrp.as_bytes());
            pre.push(b':');
            pre.extend_from_slice(payload);
            let digest = sha3_256(&pre);
            if !ct_eq_4(cksum, &digest[..4]) {
                return Err(UnifiedAddressError::InvalidChecksum);
            }
            // Semantic field checks matching `ShieldedSubaddress`:
            // payload = version(1) || spend_pk(33) || view_pk(33) || mlkem768_ek(1184)
            if payload[1] != 0x02 && payload[1] != 0x03 {
                return Err(UnifiedAddressError::NonCanonicalDigest);
            }
            if payload[2..34].iter().all(|&b| b == 0) {
                return Err(UnifiedAddressError::ZeroPkHash);
            }
            if payload[34] != 0x02 && payload[34] != 0x03 {
                return Err(UnifiedAddressError::NonCanonicalDigest);
            }
            if payload[35..67].iter().all(|&b| b == 0) {
                return Err(UnifiedAddressError::ZeroPkHash);
            }
            if payload[67..POOL_PROTO_V2_PAYLOAD_BYTES]
                .iter()
                .all(|&b| b == 0)
            {
                return Err(UnifiedAddressError::ZeroPkHash);
            }
            PoolPrototypeKind::SubaddressV2
        }
        other => return Err(UnifiedAddressError::UnsupportedVersion(other)),
    };

    Ok(PoolPrototypeAddress { network, kind })
}

/// Strictly validate an internal pool prototype address and require its network matches `expected`.
pub fn validate_pool_prototype_address_for(
    expected: PoolPrototypeNetwork,
    addr: &str,
) -> Result<PoolPrototypeAddress, UnifiedAddressError> {
    let decoded = validate_pool_prototype_address(addr)?;
    if decoded.network != expected {
        return Err(UnifiedAddressError::WrongNetwork);
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::sha256;

    /// Reference canonical BabyBear `pk_hash` (`StarkDigest([11, 22, 33, 44, 55, 66, 77, 88])`)
    /// from `UNIFIED-MSC1-ADDRESS-SPEC.md` §6.
    fn spec_pk_hash() -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, limb) in [11u32, 22, 33, 44, 55, 66, 77, 88].into_iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&limb.to_be_bytes());
        }
        out
    }

    /// Reference non-zero `mcqr_pq_root` (`101112...2f`) from `UNIFIED-MSC1-ADDRESS-SPEC.md` §6.
    fn spec_mcqr_pq_root() -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = 0x10u8 + (i as u8);
        }
        out
    }

    /// Deterministic canonical BabyBear `pk_hash` domain-separated per network for the B-2 matrix.
    fn network_scoped_pk_hash(network: UnifiedNetwork, seed: &[u8]) -> [u8; 32] {
        let mut pre = Vec::with_capacity(32 + network.as_str().len() + seed.len());
        pre.extend_from_slice(b"Mastercoin:TestPkHash:v1:");
        pre.extend_from_slice(network.as_str().as_bytes());
        pre.extend_from_slice(seed);
        let h = sha256(&pre);
        let mut out = [0u8; 32];
        for i in 0..8 {
            let raw = u32::from_be_bytes([h[i * 4], h[i * 4 + 1], h[i * 4 + 2], h[i * 4 + 3]]);
            let canonical = (raw % (BABY_BEAR_P - 1)) + 1;
            out[i * 4..i * 4 + 4].copy_from_slice(&canonical.to_be_bytes());
        }
        out
    }

    fn encode_pool_v1_raw(hrp: &str, payload: &[u8], omit_hrp_in_domain: bool) -> String {
        assert_eq!(payload.len(), POOL_PROTO_V1_PAYLOAD_BYTES);
        let mut pre = Vec::new();
        pre.extend_from_slice(POOL_PROTO_V1_DOMAIN);
        if !omit_hrp_in_domain {
            pre.extend_from_slice(hrp.as_bytes());
            pre.push(b':');
        }
        pre.extend_from_slice(payload);
        let digest = sha256d(&pre);
        let mut wire = Vec::with_capacity(POOL_PROTO_V1_WIRE_BYTES);
        wire.extend_from_slice(payload);
        wire.extend_from_slice(&digest[..4]);
        let words = convert_bits_8_to_5(&wire);
        let mut out = String::with_capacity(hrp.len() + 1 + words.len());
        out.push_str(hrp);
        out.push('1');
        for w in words {
            out.push(BECH32_CHARSET[usize::from(w)] as char);
        }
        out
    }

    fn encode_pool_v2_raw(hrp: &str, payload: &[u8], omit_hrp_in_domain: bool) -> String {
        assert_eq!(payload.len(), POOL_PROTO_V2_PAYLOAD_BYTES);
        let mut pre = Vec::new();
        pre.extend_from_slice(POOL_PROTO_V2_DOMAIN);
        if !omit_hrp_in_domain {
            pre.extend_from_slice(hrp.as_bytes());
            pre.push(b':');
        }
        pre.extend_from_slice(payload);
        let digest = sha3_256(&pre);
        let mut wire = Vec::with_capacity(POOL_PROTO_V2_WIRE_BYTES);
        wire.extend_from_slice(payload);
        wire.extend_from_slice(&digest[..4]);
        let words = convert_bits_8_to_5(&wire);
        let mut out = String::with_capacity(hrp.len() + 1 + words.len());
        out.push_str(hrp);
        out.push('1');
        for w in words {
            out.push(BECH32_CHARSET[usize::from(w)] as char);
        }
        out
    }

    fn sample_pool_v1_payload() -> Vec<u8> {
        let mut p = vec![0u8; POOL_PROTO_V1_PAYLOAD_BYTES];
        p[0] = POOL_PROTO_V1_VERSION;
        p[1] = 0x02;
        for (i, b) in p[2..34].iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        for (i, b) in p[34..66].iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(0x40);
        }
        for (i, b) in p[66..POOL_PROTO_V1_PAYLOAD_BYTES].iter_mut().enumerate() {
            *b = ((i % 251) as u8).wrapping_add(1);
        }
        p
    }

    fn sample_pool_v2_payload() -> Vec<u8> {
        let mut p = vec![0u8; POOL_PROTO_V2_PAYLOAD_BYTES];
        p[0] = POOL_PROTO_V2_VERSION;
        p[1] = 0x03;
        for (i, b) in p[2..34].iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(1);
        }
        p[34] = 0x02;
        for (i, b) in p[35..67].iter_mut().enumerate() {
            *b = (i as u8).wrapping_add(0x21);
        }
        for (i, b) in p[67..POOL_PROTO_V2_PAYLOAD_BYTES].iter_mut().enumerate() {
            *b = ((i % 251) as u8).wrapping_add(1);
        }
        p
    }

    #[test]
    fn spec_section_6_1_all_8_valid_canonical_vectors_and_uppercase_qr_parity() {
        let pk_hash = spec_pk_hash();
        let mcqr_pq_root = spec_mcqr_pq_root();
        let v0 = UnifiedReceiver::ShieldedStarkV0 { pk_hash };
        let v1 = UnifiedReceiver::ShieldedMcqrV1 {
            pk_hash,
            mcqr_scheme: McqrScheme::HashMerkleWotsSha256,
            mcqr_pq_root,
        };

        let vectors: [(&str, UnifiedNetwork, UnifiedReceiver, usize, &str); 8] = [
            (
                "V0_MAINNET",
                UnifiedNetwork::Mainnet,
                v0,
                63,
                "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6",
            ),
            (
                "V0_SIGNET",
                UnifiedNetwork::Signet,
                v0,
                64,
                "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu",
            ),
            (
                "V0_TESTNET",
                UnifiedNetwork::Testnet,
                v0,
                64,
                "tmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sgclhu0",
            ),
            (
                "V0_REGTEST",
                UnifiedNetwork::Regtest,
                v0,
                64,
                "rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8",
            ),
            (
                "V1_MAINNET",
                UnifiedNetwork::Mainnet,
                v1,
                116,
                "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ul680km",
            ),
            (
                "V1_SIGNET",
                UnifiedNetwork::Signet,
                v1,
                117,
                "smsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9u0hpdln",
            ),
            (
                "V1_TESTNET",
                UnifiedNetwork::Testnet,
                v1,
                117,
                "tmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ue4ujr3",
            ),
            (
                "V1_REGTEST",
                UnifiedNetwork::Regtest,
                v1,
                117,
                "rmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uxyc8mq",
            ),
        ];

        for (id, network, receiver, expected_len, expected_str) in vectors {
            assert_eq!(expected_str.len(), expected_len, "{id} length mismatch");
            let encoded = encode_unified_address(network, &receiver)
                .unwrap_or_else(|e| panic!("{id} encode failed: {e}"));
            assert_eq!(encoded, expected_str, "{id} canonical encoding mismatch");

            let expected_addr = UnifiedAddress { network, receiver };
            assert_eq!(
                decode_unified_address(expected_str),
                Ok(expected_addr),
                "{id} decode mismatch"
            );
            assert_eq!(
                decode_unified_address_for(network, expected_str),
                Ok(expected_addr),
                "{id} decode_for mismatch"
            );

            // BIP-350 uppercase QR parity: uppercase string decodes identically and re-encodes lowercase.
            let upper = expected_str.to_ascii_uppercase();
            let decoded_upper = decode_unified_address(&upper)
                .unwrap_or_else(|e| panic!("{id} uppercase QR decode failed: {e}"));
            assert_eq!(decoded_upper, expected_addr, "{id} uppercase decode mismatch");
            assert_eq!(
                decoded_upper.encode(),
                Ok(expected_str.to_string()),
                "{id} uppercase re-encode must be lowercase"
            );
            assert_eq!(
                decode_unified_address_for(network, &upper),
                Ok(expected_addr),
                "{id} uppercase decode_for mismatch"
            );
        }
    }

    #[test]
    fn v1_roundtrips_all_mcqr_schemes() {
        let pk_hash = spec_pk_hash();
        let mcqr_pq_root = spec_mcqr_pq_root();
        for scheme in [
            McqrScheme::HashMerkleWotsSha256,
            McqrScheme::SlhDsaSha2_128s,
            McqrScheme::QsbScriptSha256,
        ] {
            for network in UnifiedNetwork::ALL {
                let receiver = UnifiedReceiver::ShieldedMcqrV1 {
                    pk_hash,
                    mcqr_scheme: scheme,
                    mcqr_pq_root,
                };
                let encoded = encode_unified_address(network, &receiver).expect("encode");
                let decoded = decode_unified_address_for(network, &encoded).expect("decode");
                assert_eq!(decoded.network, network);
                assert_eq!(decoded.receiver, receiver);
                assert_eq!(decoded.version(), UNIFIED_VERSION_SHIELDED_MCQR_V1);
                assert_eq!(decoded.pk_hash(), &pk_hash);
                assert_eq!(decoded.receiver.mcqr_scheme(), Some(scheme));
                assert_eq!(decoded.receiver.mcqr_pq_root(), Some(&mcqr_pq_root));
            }
        }
    }

    #[test]
    fn encode_refuses_invalid_semantic_inputs_fail_closed() {
        let valid_pk = spec_pk_hash();
        let valid_root = spec_mcqr_pq_root();

        // All-zero pk_hash refused for v0 and v1.
        assert_eq!(
            encode_unified_address(
                UnifiedNetwork::Mainnet,
                &UnifiedReceiver::ShieldedStarkV0 { pk_hash: [0u8; 32] }
            ),
            Err(UnifiedAddressError::ZeroPkHash)
        );
        assert_eq!(
            encode_unified_address(
                UnifiedNetwork::Signet,
                &UnifiedReceiver::ShieldedMcqrV1 {
                    pk_hash: [0u8; 32],
                    mcqr_scheme: McqrScheme::HashMerkleWotsSha256,
                    mcqr_pq_root: valid_root,
                }
            ),
            Err(UnifiedAddressError::ZeroPkHash)
        );

        // Non-canonical BabyBear limb (>= BABY_BEAR_P) refused in every limb position 0..8.
        for limb_idx in 0..8 {
            for bad_val in [BABY_BEAR_P, BABY_BEAR_P + 1, u32::MAX] {
                let mut bad_pk = valid_pk;
                bad_pk[limb_idx * 4..limb_idx * 4 + 4].copy_from_slice(&bad_val.to_be_bytes());
                assert_eq!(
                    encode_unified_address(
                        UnifiedNetwork::Mainnet,
                        &UnifiedReceiver::ShieldedStarkV0 { pk_hash: bad_pk }
                    ),
                    Err(UnifiedAddressError::NonCanonicalDigest),
                    "limb {limb_idx} val 0x{bad_val:08x} must fail"
                );
            }
        }

        // All-zero mcqr_pq_root refused for v1.
        assert_eq!(
            encode_unified_address(
                UnifiedNetwork::Mainnet,
                &UnifiedReceiver::ShieldedMcqrV1 {
                    pk_hash: valid_pk,
                    mcqr_scheme: McqrScheme::HashMerkleWotsSha256,
                    mcqr_pq_root: [0u8; 32],
                }
            ),
            Err(UnifiedAddressError::ZeroMcqrRoot)
        );
    }

    #[test]
    fn spec_section_6_2_all_33_adversarial_rejection_vectors() {
        // 1. ADV_EMPTY
        assert_eq!(decode_unified_address(""), Err(UnifiedAddressError::Empty));

        // 2. ADV_BAD_CHECKSUM
        assert_eq!(
            decode_unified_address(
                "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfrq"
            ),
            Err(UnifiedAddressError::InvalidChecksum)
        );

        // 3. ADV_PLAIN_BECH32 (const = 1)
        assert_eq!(
            decode_unified_address(
                "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sktt9xc"
            ),
            Err(UnifiedAddressError::InvalidChecksum)
        );

        // 4. ADV_CROSS_NET_SIGNET_ON_MAIN
        assert_eq!(
            decode_unified_address_for(
                UnifiedNetwork::Mainnet,
                "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu"
            ),
            Err(UnifiedAddressError::WrongNetwork)
        );

        // 5. ADV_CROSS_NET_SIGNET_ON_TEST
        assert_eq!(
            decode_unified_address_for(
                UnifiedNetwork::Testnet,
                "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu"
            ),
            Err(UnifiedAddressError::WrongNetwork)
        );

        // 6. ADV_CROSS_NET_TEST_ON_SIGNET
        assert_eq!(
            decode_unified_address_for(
                UnifiedNetwork::Signet,
                "tmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ue4ujr3"
            ),
            Err(UnifiedAddressError::WrongNetwork)
        );

        // 7. ADV_CROSS_NET_REG_ON_SIGNET
        assert_eq!(
            decode_unified_address_for(
                UnifiedNetwork::Signet,
                "rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8"
            ),
            Err(UnifiedAddressError::WrongNetwork)
        );

        // 8. ADV_LEGACY_HRP_MSCP
        assert_eq!(
            decode_unified_address(
                "mscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s4tsk07"
            ),
            Err(UnifiedAddressError::InvalidHrp)
        );

        // 9. ADV_LEGACY_HRP_SMSCP
        assert_eq!(
            decode_unified_address(
                "smscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s8ymq8z"
            ),
            Err(UnifiedAddressError::InvalidHrp)
        );

        // 10. ADV_LEGACY_HRP_TMSCP
        assert_eq!(
            decode_unified_address(
                "tmscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s22y4g4"
            ),
            Err(UnifiedAddressError::InvalidHrp)
        );

        // 11. ADV_LEGACY_HRP_RMSCP
        assert_eq!(
            decode_unified_address(
                "rmscp1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9stx38ck"
            ),
            Err(UnifiedAddressError::InvalidHrp)
        );

        // 12. ADV_LEGACY_HRP_MSCQ
        assert_eq!(
            decode_unified_address(
                "mscq1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uzy3yv0"
            ),
            Err(UnifiedAddressError::InvalidHrp)
        );

        // 13. ADV_POOL_HRP_REJECTED
        assert_eq!(
            decode_unified_address(
                "mscpool1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swgpkk9"
            ),
            Err(UnifiedAddressError::InvalidHrp)
        );

        // 14. ADV_TOO_SHORT_62C
        assert_eq!(
            decode_unified_address(
                "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqqqfphmr6"
            ),
            Err(UnifiedAddressError::InvalidLength)
        );

        // 15. ADV_V0_TRUNCATED_32B
        assert_eq!(
            decode_unified_address(
                "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqqq54qyxv"
            ),
            Err(UnifiedAddressError::InvalidPayloadLength)
        );

        // 16. ADV_V0_TRAILING_34B
        assert_eq!(
            decode_unified_address(
                "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqqrh2ljw"
            ),
            Err(UnifiedAddressError::InvalidPayloadLength)
        );

        // 17. ADV_V1_TRUNCATED_65B
        assert_eq!(
            decode_unified_address(
                "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfwr5h608"
            ),
            Err(UnifiedAddressError::InvalidPayloadLength)
        );

        // 18. ADV_V1_TRAILING_67B
        assert_eq!(
            decode_unified_address(
                "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uqqraar9p"
            ),
            Err(UnifiedAddressError::InvalidPayloadLength)
        );

        // 19. ADV_OVERSIZED_129C
        assert_eq!(
            decode_unified_address(
                "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw97424242424242s06j0ed"
            ),
            Err(UnifiedAddressError::InvalidLength)
        );

        // 20. ADV_UNKNOWN_VER_02
        assert_eq!(
            decode_unified_address(
                "msc1qgqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s7qc79a"
            ),
            Err(UnifiedAddressError::UnsupportedVersion(0x02))
        );

        // 21. ADV_UNKNOWN_VER_FF
        assert_eq!(
            decode_unified_address(
                "smsc1luqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9s8qju0q"
            ),
            Err(UnifiedAddressError::UnsupportedVersion(0xFF))
        );

        // 22. ADV_V0_NONZERO_PAD
        assert_eq!(
            decode_unified_address(
                "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq937p0u7g"
            ),
            Err(UnifiedAddressError::InvalidPadding)
        );

        // 23. ADV_V1_NONZERO_PAD
        assert_eq!(
            decode_unified_address(
                "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9azvn6tf"
            ),
            Err(UnifiedAddressError::InvalidPadding)
        );

        // 24. ADV_NONCANON_BABYBEAR
        assert_eq!(
            decode_unified_address(
                "smsc1qpuqqqqpqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swxmux3"
            ),
            Err(UnifiedAddressError::NonCanonicalDigest)
        );

        // 25. ADV_ZERO_PK_HASH
        assert_eq!(
            decode_unified_address(
                "msc1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq09pgzh"
            ),
            Err(UnifiedAddressError::ZeroPkHash)
        );

        // 26. ADV_V1_BAD_MCQR_SCHEME_00
        assert_eq!(
            decode_unified_address(
                "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqqszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uzdycsu"
            ),
            Err(UnifiedAddressError::UnsupportedMcqrScheme(0x00))
        );

        // 27. ADV_V1_BAD_MCQR_SCHEME_04
        assert_eq!(
            decode_unified_address(
                "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9spqszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9uax5adz"
            ),
            Err(UnifiedAddressError::UnsupportedMcqrScheme(0x04))
        );

        // 28. ADV_V1_ZERO_MCQR_ROOT
        assert_eq!(
            decode_unified_address(
                "msc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq9qqvpy"
            ),
            Err(UnifiedAddressError::ZeroMcqrRoot)
        );

        // 29. ADV_MIXED_CASE
        assert_eq!(
            decode_unified_address(
                "Msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6"
            ),
            Err(UnifiedAddressError::MixedCase)
        );

        // 30. ADV_DOUBLE_SEP
        assert_eq!(
            decode_unified_address(
                "msc11qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6"
            ),
            Err(UnifiedAddressError::InvalidHrp)
        );

        // 31. ADV_INVALID_CHAR ('b')
        assert_eq!(
            decode_unified_address(
                "msc1bqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6"
            ),
            Err(UnifiedAddressError::InvalidCharacter)
        );

        // 32. ADV_LEADING_SPACE
        assert_eq!(
            decode_unified_address(
                " msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6"
            ),
            Err(UnifiedAddressError::InvalidCharacter)
        );

        // 33. ADV_MISSING_SEP
        assert_eq!(
            decode_unified_address(
                "mscqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq"
            ),
            Err(UnifiedAddressError::MissingSeparator)
        );
    }

    #[test]
    fn spec_section_6_3_exhaustive_b2_cross_network_matrix_v0_and_v1() {
        let mcqr_pq_root = spec_mcqr_pq_root();
        let mut ok_count_v0 = 0usize;
        let mut err_count_v0 = 0usize;
        let mut ok_count_v1 = 0usize;
        let mut err_count_v1 = 0usize;

        for minted in UnifiedNetwork::ALL {
            let pk_hash = network_scoped_pk_hash(minted, b"b2-cross-network-seed");
            let v0_receiver = UnifiedReceiver::ShieldedStarkV0 { pk_hash };
            let v1_receiver = UnifiedReceiver::ShieldedMcqrV1 {
                pk_hash,
                mcqr_scheme: McqrScheme::HashMerkleWotsSha256,
                mcqr_pq_root,
            };

            let addr_v0 = encode_unified_address(minted, &v0_receiver).expect("encode v0");
            let addr_v1 = encode_unified_address(minted, &v1_receiver).expect("encode v1");

            for presented in UnifiedNetwork::ALL {
                if presented == minted {
                    assert_eq!(
                        decode_unified_address_for(presented, &addr_v0),
                        Ok(UnifiedAddress {
                            network: minted,
                            receiver: v0_receiver,
                        }),
                        "v0 same-network {minted} must succeed"
                    );
                    assert_eq!(
                        decode_unified_address_for(presented, &addr_v1),
                        Ok(UnifiedAddress {
                            network: minted,
                            receiver: v1_receiver,
                        }),
                        "v1 same-network {minted} must succeed"
                    );
                    ok_count_v0 += 1;
                    ok_count_v1 += 1;
                } else {
                    assert_eq!(
                        decode_unified_address_for(presented, &addr_v0),
                        Err(UnifiedAddressError::WrongNetwork),
                        "v0 minted for {minted} presented on {presented} must refuse"
                    );
                    assert_eq!(
                        decode_unified_address_for(presented, &addr_v1),
                        Err(UnifiedAddressError::WrongNetwork),
                        "v1 minted for {minted} presented on {presented} must refuse"
                    );
                    err_count_v0 += 1;
                    err_count_v1 += 1;
                }
            }
        }

        assert_eq!(ok_count_v0, 4);
        assert_eq!(err_count_v0, 12);
        assert_eq!(ok_count_v1, 4);
        assert_eq!(err_count_v1, 12);
    }

    #[test]
    fn pool_prototype_v1_and_v2_valid_roundtrip_and_uppercase_parity() {
        let p1 = sample_pool_v1_payload();
        let p2 = sample_pool_v2_payload();

        for network in PoolPrototypeNetwork::ALL {
            let expected_v1_len = if network == PoolPrototypeNetwork::Mainnet {
                2_015
            } else {
                2_016
            };
            let expected_v2_len = if network == PoolPrototypeNetwork::Mainnet {
                2_016
            } else {
                2_017
            };

            let v1_addr = encode_pool_v1_raw(network.hrp(), &p1, false);
            assert_eq!(v1_addr.len(), expected_v1_len);
            assert!(v1_addr.starts_with(network.prefix()));
            assert_eq!(
                validate_pool_prototype_address(&v1_addr),
                Ok(PoolPrototypeAddress {
                    network,
                    kind: PoolPrototypeKind::PrimaryV1,
                })
            );
            assert_eq!(
                validate_pool_prototype_address(&v1_addr.to_ascii_uppercase()),
                Ok(PoolPrototypeAddress {
                    network,
                    kind: PoolPrototypeKind::PrimaryV1,
                })
            );

            let v2_addr = encode_pool_v2_raw(network.hrp(), &p2, false);
            assert_eq!(v2_addr.len(), expected_v2_len);
            assert!(v2_addr.starts_with(network.prefix()));
            assert_eq!(
                validate_pool_prototype_address(&v2_addr),
                Ok(PoolPrototypeAddress {
                    network,
                    kind: PoolPrototypeKind::SubaddressV2,
                })
            );
            assert_eq!(
                validate_pool_prototype_address(&v2_addr.to_ascii_uppercase()),
                Ok(PoolPrototypeAddress {
                    network,
                    kind: PoolPrototypeKind::SubaddressV2,
                })
            );
        }
    }

    #[test]
    fn pool_prototype_bitflip_cross_hrp_and_msc1_rejections() {
        let p1 = sample_pool_v1_payload();
        let p2 = sample_pool_v2_payload();

        // Single-char bitflip in payload and checksum for both v1 and v2.
        for (addr, label) in [
            (encode_pool_v1_raw(POOL_PROTO_HRP_MAINNET, &p1, false), "v1"),
            (encode_pool_v2_raw(POOL_PROTO_HRP_SIGNET, &p2, false), "v2"),
        ] {
            let mut flipped_end = addr.clone();
            let last = flipped_end.pop().expect("last char");
            flipped_end.push(if last == 'q' { 'p' } else { 'q' });
            assert_eq!(
                validate_pool_prototype_address(&flipped_end),
                Err(UnifiedAddressError::InvalidChecksum),
                "{label} checksum flip must fail"
            );

            let mut flipped_mid = addr.clone();
            let mid = 100;
            let ch = flipped_mid.as_bytes()[mid] as char;
            let repl = if ch == 'q' { "p" } else { "q" };
            flipped_mid.replace_range(mid..mid + 1, repl);
            assert_eq!(
                validate_pool_prototype_address(&flipped_mid),
                Err(UnifiedAddressError::InvalidChecksum),
                "{label} payload flip must fail"
            );
        }

        // Cross-HRP transplant: swapping HRP prefix breaks symmetric `hrp:` domain checksum.
        let main_v1 = encode_pool_v1_raw(POOL_PROTO_HRP_MAINNET, &p1, false);
        let data_v1 = main_v1.strip_prefix("mscpool1").expect("prefix");
        for foreign in [
            POOL_PROTO_HRP_SIGNET,
            POOL_PROTO_HRP_TESTNET,
            POOL_PROTO_HRP_REGTEST,
        ] {
            let transplanted = format!("{foreign}1{data_v1}");
            assert_eq!(
                validate_pool_prototype_address(&transplanted),
                Err(UnifiedAddressError::InvalidChecksum),
                "v1 transplanted to {foreign} must fail checksum"
            );
        }

        let signet_v2 = encode_pool_v2_raw(POOL_PROTO_HRP_SIGNET, &p2, false);
        let data_v2 = signet_v2.strip_prefix("smscpool1").expect("prefix");
        let signet_as_testnet = format!("{POOL_PROTO_HRP_TESTNET}1{data_v2}");
        assert_eq!(
            validate_pool_prototype_address(&signet_as_testnet),
            Err(UnifiedAddressError::InvalidChecksum),
            "v2 transplanted from smscpool to tmscpool must fail checksum"
        );

        // Exhaustive 4x4 network-scoped pool validation matrix.
        for minted in PoolPrototypeNetwork::ALL {
            let v1 = encode_pool_v1_raw(minted.hrp(), &p1, false);
            let v2 = encode_pool_v2_raw(minted.hrp(), &p2, false);
            for presented in PoolPrototypeNetwork::ALL {
                if presented == minted {
                    assert!(validate_pool_prototype_address_for(presented, &v1).is_ok());
                    assert!(validate_pool_prototype_address_for(presented, &v2).is_ok());
                } else {
                    assert_eq!(
                        validate_pool_prototype_address_for(presented, &v1),
                        Err(UnifiedAddressError::WrongNetwork)
                    );
                    assert_eq!(
                        validate_pool_prototype_address_for(presented, &v2),
                        Err(UnifiedAddressError::WrongNetwork)
                    );
                }
            }
        }

        // Legacy mainnet checksum without `"mscpool:"` domain prefix MUST fail closed.
        let legacy_no_hrp_v1 = encode_pool_v1_raw(POOL_PROTO_HRP_MAINNET, &p1, true);
        assert_eq!(
            validate_pool_prototype_address(&legacy_no_hrp_v1),
            Err(UnifiedAddressError::InvalidChecksum)
        );
        let legacy_no_hrp_v2 = encode_pool_v2_raw(POOL_PROTO_HRP_MAINNET, &p2, true);
        assert_eq!(
            validate_pool_prototype_address(&legacy_no_hrp_v2),
            Err(UnifiedAddressError::InvalidChecksum)
        );

        // Strict isolation: unified `msc1`/`smsc1`/`tmsc1`/`rmsc1` strings AND legacy ~2,011-char
        // `msc1...` pool strings are refused fail-closed with `InvalidHrp`.
        for unified in [
            "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6",
            "smsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9swf7tvu",
            "tmsc1qyqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sqgszyfpx9q4zct3sxg6rvwp68slyqsjygeyy5nzw2pf9g4jctfw9ue4ujr3",
            "rmsc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9sjpr0e8",
        ] {
            assert_eq!(
                validate_pool_prototype_address(unified),
                Err(UnifiedAddressError::InvalidHrp)
            );
        }
        let legacy_msc1_pool_v1 = encode_pool_v1_raw(HRP_MAINNET, &p1, true);
        assert_eq!(
            validate_pool_prototype_address(&legacy_msc1_pool_v1),
            Err(UnifiedAddressError::InvalidHrp)
        );
        let legacy_tmsc1_pool_v2 = encode_pool_v2_raw(HRP_TESTNET, &p2, false);
        assert_eq!(
            validate_pool_prototype_address(&legacy_tmsc1_pool_v2),
            Err(UnifiedAddressError::InvalidHrp)
        );

        // Pool decoder rejects empty, oversized, short, whitespace, mixed-case, bad padding,
        // unknown version, and invalid semantic keys.
        assert_eq!(validate_pool_prototype_address(""), Err(UnifiedAddressError::Empty));
        assert_eq!(
            validate_pool_prototype_address(&format!("{main_v1}qqq")),
            Err(UnifiedAddressError::InvalidLength)
        );
        assert_eq!(
            validate_pool_prototype_address("mscpool1qqqqqqqq"),
            Err(UnifiedAddressError::InvalidLength)
        );
        assert_eq!(
            validate_pool_prototype_address(&format!(" {main_v1}")),
            Err(UnifiedAddressError::InvalidCharacter)
        );
        let mut mixed_pool = main_v1.clone();
        mixed_pool.replace_range(0..1, "M");
        assert_eq!(
            validate_pool_prototype_address(&mixed_pool),
            Err(UnifiedAddressError::MixedCase)
        );

        // Non-zero trailing pad bit on v1 (1254 bytes = 10032 bits, 2007 base32 chars -> 3 zero pad bits).
        let mut pre_v1 = Vec::new();
        pre_v1.extend_from_slice(POOL_PROTO_V1_DOMAIN);
        pre_v1.extend_from_slice(b"mscpool:");
        pre_v1.extend_from_slice(&p1);
        let d_v1 = sha256d(&pre_v1);
        let mut wire_v1 = p1.clone();
        wire_v1.extend_from_slice(&d_v1[..4]);
        let mut words_v1 = convert_bits_8_to_5(&wire_v1);
        let last_idx = words_v1.len() - 1;
        assert_eq!(words_v1[last_idx] & 0x07, 0);
        words_v1[last_idx] |= 0x01;
        let mut bad_pad_pool = String::from("mscpool1");
        for w in words_v1 {
            bad_pad_pool.push(BECH32_CHARSET[usize::from(w)] as char);
        }
        assert_eq!(
            validate_pool_prototype_address(&bad_pad_pool),
            Err(UnifiedAddressError::InvalidPadding)
        );

        // Unsupported version byte `0x03`.
        let mut bad_ver = p1.clone();
        bad_ver[0] = 0x03;
        let bad_ver_addr = encode_pool_v1_raw(POOL_PROTO_HRP_MAINNET, &bad_ver, false);
        assert_eq!(
            validate_pool_prototype_address(&bad_ver_addr),
            Err(UnifiedAddressError::UnsupportedVersion(0x03))
        );

        // Invalid compressed spend_pk prefix (`0x04`).
        let mut bad_spend = p1.clone();
        bad_spend[1] = 0x04;
        assert_eq!(
            validate_pool_prototype_address(&encode_pool_v1_raw(
                POOL_PROTO_HRP_MAINNET,
                &bad_spend,
                false
            )),
            Err(UnifiedAddressError::NonCanonicalDigest)
        );

        // All-zero x25519_pk in v1.
        let mut zero_x25519 = p1.clone();
        zero_x25519[34..66].fill(0);
        assert_eq!(
            validate_pool_prototype_address(&encode_pool_v1_raw(
                POOL_PROTO_HRP_MAINNET,
                &zero_x25519,
                false
            )),
            Err(UnifiedAddressError::ZeroPkHash)
        );

        // Invalid compressed view_pk prefix (`0x04`) and all-zero mlkem768_ek in v2.
        let mut bad_view = p2.clone();
        bad_view[34] = 0x04;
        assert_eq!(
            validate_pool_prototype_address(&encode_pool_v2_raw(
                POOL_PROTO_HRP_MAINNET,
                &bad_view,
                false
            )),
            Err(UnifiedAddressError::NonCanonicalDigest)
        );
        // All-zero mlkem768_ek in v2.
        let mut zero_ek = p2.clone();
        zero_ek[67..POOL_PROTO_V2_PAYLOAD_BYTES].fill(0);
        assert_eq!(
            validate_pool_prototype_address(&encode_pool_v2_raw(
                POOL_PROTO_HRP_MAINNET,
                &zero_ek,
                false
            )),
            Err(UnifiedAddressError::ZeroPkHash)
        );

        // Cross-version wire length mismatch (v2 tag on v1 length; v1 tag on v2 length).
        let mut v2_tag_on_v1_len = p1.clone();
        v2_tag_on_v1_len[0] = POOL_PROTO_V2_VERSION;
        assert_eq!(
            validate_pool_prototype_address(&encode_pool_v1_raw(
                POOL_PROTO_HRP_MAINNET,
                &v2_tag_on_v1_len,
                false
            )),
            Err(UnifiedAddressError::InvalidPayloadLength)
        );
        let mut v1_tag_on_v2_len = p2.clone();
        v1_tag_on_v2_len[0] = POOL_PROTO_V1_VERSION;
        assert_eq!(
            validate_pool_prototype_address(&encode_pool_v2_raw(
                POOL_PROTO_HRP_MAINNET,
                &v1_tag_on_v2_len,
                false
            )),
            Err(UnifiedAddressError::InvalidPayloadLength)
        );

        // Missing or trailing separator in pool validator.
        assert_eq!(
            validate_pool_prototype_address("mscpoolqqqqqqqqqqqqqqq"),
            Err(UnifiedAddressError::MissingSeparator)
        );
        assert_eq!(
            validate_pool_prototype_address("mscpool1"),
            Err(UnifiedAddressError::MissingSeparator)
        );
        // Trailing newline and NUL rejected without silent trimming.
        let mut with_nl = main_v1.clone();
        with_nl.pop();
        with_nl.push('\n');
        assert_eq!(
            validate_pool_prototype_address(&with_nl),
            Err(UnifiedAddressError::InvalidCharacter)
        );
    }

    #[test]
    fn rejects_control_nul_newline_and_non_ascii_bidi_characters() {
        let valid_v0 = "msc1qqqqqqqtqqqqq9sqqqqzzqqqqqkqqqqqxuqqqqzzqqqqqngqqqq9srhmfr6";
        // Trailing newline (64 chars, within 63..=128) must NOT be trimmed.
        assert_eq!(
            decode_unified_address(&format!("{valid_v0}\n")),
            Err(UnifiedAddressError::InvalidCharacter)
        );
        // Embedded NUL byte.
        assert_eq!(
            decode_unified_address(&format!("{valid_v0}\0")),
            Err(UnifiedAddressError::InvalidCharacter)
        );
        // Unicode BiDi RLO (U+202E, 3 UTF-8 bytes, total 66 bytes within 63..=128).
        assert_eq!(
            decode_unified_address(&format!("\u{202E}{valid_v0}")),
            Err(UnifiedAddressError::InvalidCharacter)
        );
        // Separator at start or with fewer than 6 chars after '1'.
        assert_eq!(
            decode_unified_address(&format!("1{}", "q".repeat(62))),
            Err(UnifiedAddressError::MissingSeparator)
        );
        assert_eq!(
            decode_unified_address(&format!("{}1qqqqq", "m".repeat(57))),
            Err(UnifiedAddressError::MissingSeparator)
        );
    }

    #[test]
    fn all_15_error_variants_implement_display_and_std_error() {
        let all: [UnifiedAddressError; 15] = [
            UnifiedAddressError::Empty,
            UnifiedAddressError::InvalidLength,
            UnifiedAddressError::InvalidCharacter,
            UnifiedAddressError::MixedCase,
            UnifiedAddressError::MissingSeparator,
            UnifiedAddressError::InvalidHrp,
            UnifiedAddressError::WrongNetwork,
            UnifiedAddressError::InvalidChecksum,
            UnifiedAddressError::InvalidPadding,
            UnifiedAddressError::InvalidPayloadLength,
            UnifiedAddressError::UnsupportedVersion(0x02),
            UnifiedAddressError::NonCanonicalDigest,
            UnifiedAddressError::ZeroPkHash,
            UnifiedAddressError::UnsupportedMcqrScheme(0x04),
            UnifiedAddressError::ZeroMcqrRoot,
        ];
        for err in all {
            let msg = err.to_string();
            assert!(!msg.is_empty(), "{err:?} Display must be non-empty");
            let dyn_err: &dyn std::error::Error = &err;
            assert_eq!(dyn_err.to_string(), msg);
        }
    }
}
