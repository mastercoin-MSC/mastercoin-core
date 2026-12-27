//! Universal Mastercoin Subaddress (`msc1u...` / `smsc1u...` / `tmsc1u...` / `rmsc1u...`),
//! BIP-21 universal payment wrapper, and oracle-free Competitive Best-Route Auto-Conversion Selector
//! (`std`-only, zero external `crates.io` dependencies).
//!
//! ## Vision & Wire Layout
//! One compact, memorable, unlinkable Mastercoin subaddress (~82–116 Bech32m chars, fits a single
//! standard QR code) advertises:
//! - The recipient's **accepted currencies** bitmask (e.g., `BTC | MSC | USDC | XMR`),
//! - An optional **preferred unit of exchange** (or `None` = settle in whichever accepted currency
//!   has the lowest all-in conversion cost / highest net value delivered at live solver quotes),
//! - An unlinkable 8-byte diversified **subaddress tag** derived from `(master_view_secret, major, minor)`,
//! - A 32-byte canonical BabyBear **Plonky3 STARK private receiver** (`stark_pk_hash`), and
//! - An optional **Bitcoin/Omni L1 fallback receiver** (P2PKH / P2SH / P2WPKH / P2TR, rejecting
//!   `ExodusAddress`) so even unmodified third-party Bitcoin wallets can pay via BIP-21 fallback
//!   (`bitcoin:<l1_fallback>?msc=<msc1u...>`).
//!
//! ## Disjointness from Legacy `msc1...` Pool Addresses
//! Uses BIP-350 Bech32m (`0x2bc830a3`) with a leading 5-bit version word `28` (`'u'`) —
//! producing `msc1u...` on Mainnet, `smsc1u...` on Signet, `tmsc1u...` on Testnet, and
//! `rmsc1u...` on Regtest — plus compact 45–78 byte payloads (vs ~1,255-byte / ~2,050-char legacy
//! Hybrid-PQ pool addresses). Cross-parsing between legacy pool addresses and Universal Subaddresses
//! is rejected fail-closed.

use crate::address::{Address, AddressKind, Network};
use crate::hash::sha256;
use std::fmt;

/// Mainnet HRP (`msc1u...`).
pub const UNIVERSAL_HRP_MAINNET: &str = "msc";
/// Signet HRP (`smsc1u...`).
pub const UNIVERSAL_HRP_SIGNET: &str = "smsc";
/// Testnet HRP (`tmsc1u...`).
pub const UNIVERSAL_HRP_TESTNET: &str = "tmsc";
/// Regtest HRP (`rmsc1u...`).
pub const UNIVERSAL_HRP_REGTEST: &str = "rmsc";

/// Leading 5-bit Bech32m version word (`28` -> `'u'` in BIP-173 charset), producing `msc1u...`.
pub const UNIVERSAL_WITNESS_VERSION_CHAR_INDEX: u8 = 28;
/// Inner TLV wire format version.
pub const UNIVERSAL_PAYLOAD_VERSION: u8 = 0x01;
/// Upper bound on encoded Universal Subaddress string length (guards against OOM DoS).
pub const MAX_UNIVERSAL_ADDR_CHARS: usize = 512;
/// Upper bound on BIP-21 wrapped URI length.
pub const MAX_BIP21_UNIVERSAL_URI_LEN: usize = 1024;
/// BabyBear prime modulus for canonical Plonky3 `stark_pk_hash` limbs.
const BABY_BEAR_P: u32 = 0x7800_0001;
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Mainnet ExodusAddress (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`) HASH160.
const EXODUS_MAINNET_HASH160: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];
/// Testnet/Signet/Regtest ExodusAddress (`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`) HASH160.
const EXODUS_TESTNET_HASH160: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

/// Strict per-network enum for Universal Mastercoin Subaddresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UniversalNetwork {
    Mainnet,
    Signet,
    Testnet,
    Regtest,
}

impl UniversalNetwork {
    pub const fn hrp(self) -> &'static str {
        match self {
            UniversalNetwork::Mainnet => UNIVERSAL_HRP_MAINNET,
            UniversalNetwork::Signet => UNIVERSAL_HRP_SIGNET,
            UniversalNetwork::Testnet => UNIVERSAL_HRP_TESTNET,
            UniversalNetwork::Regtest => UNIVERSAL_HRP_REGTEST,
        }
    }

    pub fn from_hrp(hrp: &str) -> Option<Self> {
        match hrp {
            UNIVERSAL_HRP_MAINNET => Some(UniversalNetwork::Mainnet),
            UNIVERSAL_HRP_SIGNET => Some(UniversalNetwork::Signet),
            UNIVERSAL_HRP_TESTNET => Some(UniversalNetwork::Testnet),
            UNIVERSAL_HRP_REGTEST => Some(UniversalNetwork::Regtest),
            _ => None,
        }
    }

    pub const fn to_wire_network(self) -> Network {
        match self {
            UniversalNetwork::Mainnet => Network::Mainnet,
            UniversalNetwork::Signet | UniversalNetwork::Testnet => Network::Testnet,
            UniversalNetwork::Regtest => Network::Regtest,
        }
    }
}

/// Currencies that a recipient can advertise as personally accepted inside their `msc1u...` address
/// (or that a sender can pay from for automatic lowest-cost atomic conversion).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum AcceptedCurrency {
    Btc = 1,
    Msc = 2,
    Usdc = 3,
    Usdt = 4,
    Xmr = 5,
    Eth = 6,
    Ln = 7,
    Ltc = 8,
    Doge = 9,
    Sol = 10,
}

impl AcceptedCurrency {
    pub const ALL: [AcceptedCurrency; 10] = [
        AcceptedCurrency::Btc,
        AcceptedCurrency::Msc,
        AcceptedCurrency::Usdc,
        AcceptedCurrency::Usdt,
        AcceptedCurrency::Xmr,
        AcceptedCurrency::Eth,
        AcceptedCurrency::Ln,
        AcceptedCurrency::Ltc,
        AcceptedCurrency::Doge,
        AcceptedCurrency::Sol,
    ];

    pub const fn bit(self) -> u16 {
        1u16 << ((self as u8) - 1)
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(AcceptedCurrency::Btc),
            2 => Some(AcceptedCurrency::Msc),
            3 => Some(AcceptedCurrency::Usdc),
            4 => Some(AcceptedCurrency::Usdt),
            5 => Some(AcceptedCurrency::Xmr),
            6 => Some(AcceptedCurrency::Eth),
            7 => Some(AcceptedCurrency::Ln),
            8 => Some(AcceptedCurrency::Ltc),
            9 => Some(AcceptedCurrency::Doge),
            10 => Some(AcceptedCurrency::Sol),
            _ => None,
        }
    }

    pub const fn ticker(self) -> &'static str {
        match self {
            AcceptedCurrency::Btc => "BTC",
            AcceptedCurrency::Msc => "MSC",
            AcceptedCurrency::Usdc => "USDC",
            AcceptedCurrency::Usdt => "USDT",
            AcceptedCurrency::Xmr => "XMR",
            AcceptedCurrency::Eth => "ETH",
            AcceptedCurrency::Ln => "LN",
            AcceptedCurrency::Ltc => "LTC",
            AcceptedCurrency::Doge => "DOGE",
            AcceptedCurrency::Sol => "SOL",
        }
    }
}

/// Bitmask of all valid `AcceptedCurrency` bits (`0x03FF`).
pub const ACCEPTED_CURRENCY_VALID_MASK: u16 = 0x03FF;

/// Bitset of currencies accepted by a Universal Mastercoin Subaddress.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AcceptedCurrencies(u16);

impl AcceptedCurrencies {
    pub fn from_slice(currencies: &[AcceptedCurrency]) -> Result<Self, UniversalAddressError> {
        let mut mask = 0u16;
        for &c in currencies {
            mask |= c.bit();
        }
        Self::from_bits(mask)
    }

    pub fn from_bits(bits: u16) -> Result<Self, UniversalAddressError> {
        if bits == 0 {
            return Err(UniversalAddressError::EmptyAcceptedCurrencies);
        }
        if (bits & !ACCEPTED_CURRENCY_VALID_MASK) != 0 {
            return Err(UniversalAddressError::UnknownCurrencyBits(bits));
        }
        Ok(Self(bits))
    }

    pub const fn bits(self) -> u16 {
        self.0
    }

    pub const fn contains(self, c: AcceptedCurrency) -> bool {
        (self.0 & c.bit()) != 0
    }

    pub fn list(self) -> Vec<AcceptedCurrency> {
        AcceptedCurrency::ALL
            .iter()
            .copied()
            .filter(|&c| self.contains(c))
            .collect()
    }
}

/// Optional Bitcoin/Omni L1 fallback receiver embedded inside `msc1u...` for BIP-21 compatibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum L1FallbackReceiver {
    P2pkh([u8; 20]),
    P2sh([u8; 20]),
    P2wpkh([u8; 20]),
    P2tr([u8; 32]),
}

impl L1FallbackReceiver {
    pub fn validate(self) -> Result<(), UniversalAddressError> {
        match self {
            L1FallbackReceiver::P2pkh(h) => {
                if h == [0u8; 20] {
                    return Err(UniversalAddressError::InvalidL1Fallback("zero P2PKH hash"));
                }
                if h == EXODUS_MAINNET_HASH160 || h == EXODUS_TESTNET_HASH160 {
                    return Err(UniversalAddressError::ExodusAddressForbidden);
                }
            }
            L1FallbackReceiver::P2sh(h) | L1FallbackReceiver::P2wpkh(h) => {
                if h == [0u8; 20] {
                    return Err(UniversalAddressError::InvalidL1Fallback("zero 20-byte L1 hash"));
                }
            }
            L1FallbackReceiver::P2tr(k) => {
                if k == [0u8; 32] {
                    return Err(UniversalAddressError::InvalidL1Fallback("zero P2TR x-only key"));
                }
            }
        }
        Ok(())
    }

    pub fn to_bitcoin_address(self, net: UniversalNetwork) -> Address {
        let wire_net = net.to_wire_network();
        let kind = match self {
            L1FallbackReceiver::P2pkh(h) => AddressKind::P2pkh(h),
            L1FallbackReceiver::P2sh(h) => AddressKind::P2sh(h),
            L1FallbackReceiver::P2wpkh(h) => AddressKind::P2wpkh(h),
            L1FallbackReceiver::P2tr(k) => AddressKind::P2tr(k),
        };
        Address {
            network: wire_net,
            kind,
        }
    }

    pub fn from_bitcoin_address(addr: &Address) -> Result<Self, UniversalAddressError> {
        let fb = match addr.kind {
            AddressKind::P2pkh(h) => L1FallbackReceiver::P2pkh(h),
            AddressKind::P2sh(h) => L1FallbackReceiver::P2sh(h),
            AddressKind::P2wpkh(h) => L1FallbackReceiver::P2wpkh(h),
            AddressKind::P2tr(k) => L1FallbackReceiver::P2tr(k),
            AddressKind::P2wsh(_) => {
                return Err(UniversalAddressError::InvalidL1Fallback(
                    "P2WSH fallback not supported in compact TLV",
                ));
            }
        };
        fb.validate()?;
        Ok(fb)
    }
}

/// Errors returned by Universal Mastercoin Subaddress codec, BIP-21 parser, or route selector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UniversalAddressError {
    Empty,
    TooLong { len: usize, max: usize },
    MixedCase,
    InvalidCharacter,
    MissingSeparator,
    InvalidHrp(String),
    WrongNetwork { expected: UniversalNetwork, got: UniversalNetwork },
    InvalidChecksum,
    InvalidVersion(u8),
    InvalidPadding,
    InvalidPayloadLength { got: usize },
    EmptyAcceptedCurrencies,
    UnknownCurrencyBits(u16),
    PreferredCurrencyNotAccepted(AcceptedCurrency),
    UnknownPreferredCurrency(u8),
    NonCanonicalStarkPkHash,
    InvalidL1Fallback(&'static str),
    ExodusAddressForbidden,
    MissingL1FallbackForBip21,
    InvalidBip21Uri(String),
    Bip21FallbackMismatch,
    NoEligibleRoute(Vec<RejectedQuote>),
}

impl fmt::Display for UniversalAddressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for UniversalAddressError {}

/// Check that a 32-byte Plonky3 `stark_pk_hash` is non-zero and every u32 limb is canonical `< BABY_BEAR_P`.
pub fn is_canonical_stark_pk_hash(pk_hash: &[u8; 32]) -> bool {
    if *pk_hash == [0u8; 32] {
        return false;
    }
    for chunk in pk_hash.chunks_exact(4) {
        let limb = u32::from_le_bytes(chunk.try_into().unwrap());
        if limb >= BABY_BEAR_P {
            return false;
        }
    }
    true
}

/// One Universal Mastercoin Subaddress (`msc1u...` / `smsc1u...` / `tmsc1u...` / `rmsc1u...`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UniversalAddress {
    pub network: UniversalNetwork,
    pub accepted: AcceptedCurrencies,
    /// Optional preferred unit of exchange; `None` means "any accepted currency at lowest conversion cost".
    pub preferred_unit: Option<AcceptedCurrency>,
    /// Unlinkable 8-byte diversified subaddress tag.
    pub subaddress_tag: [u8; 8],
    /// Canonical Plonky3 STARK private receiver (`version 0x00` pk_hash).
    pub stark_pk_hash: [u8; 32],
    /// Optional Bitcoin/Omni L1 fallback for unmodified third-party wallets via BIP-21.
    pub l1_fallback: Option<L1FallbackReceiver>,
}

impl UniversalAddress {
    pub fn validate(&self) -> Result<(), UniversalAddressError> {
        // Re-validate accepted bits.
        AcceptedCurrencies::from_bits(self.accepted.bits())?;
        if let Some(pref) = self.preferred_unit {
            if !self.accepted.contains(pref) {
                return Err(UniversalAddressError::PreferredCurrencyNotAccepted(pref));
            }
        }
        if !is_canonical_stark_pk_hash(&self.stark_pk_hash) {
            return Err(UniversalAddressError::NonCanonicalStarkPkHash);
        }
        if let Some(fb) = self.l1_fallback {
            fb.validate()?;
        }
        Ok(())
    }

    pub const fn accepts(&self, currency: AcceptedCurrency) -> bool {
        self.accepted.contains(currency)
    }

    /// Deterministically derive an unlinkable Universal Subaddress for `(major, minor)` from a
    /// 32-byte `master_view_secret` (zero external deps, pure SHA-256 domain separation).
    pub fn derive_subaddress(
        network: UniversalNetwork,
        master_view_secret: &[u8; 32],
        major: u32,
        minor: u32,
        accepted: AcceptedCurrencies,
        preferred_unit: Option<AcceptedCurrency>,
        l1_fallback: Option<L1FallbackReceiver>,
    ) -> Result<Self, UniversalAddressError> {
        let mut tag_in = Vec::with_capacity(64);
        tag_in.extend_from_slice(b"Mastercoin:UniversalSubaddrTag:v1");
        tag_in.push(network as u8);
        tag_in.extend_from_slice(master_view_secret);
        tag_in.extend_from_slice(&major.to_be_bytes());
        tag_in.extend_from_slice(&minor.to_be_bytes());
        let tag_hash = sha256(&tag_in);
        let mut subaddress_tag = [0u8; 8];
        subaddress_tag.copy_from_slice(&tag_hash[..8]);

        // Derive canonical 8-limb BabyBear pk_hash via deterministic per-limb domain hashing.
        let mut stark_pk_hash = [0u8; 32];
        for limb_idx in 0u8..8 {
            let mut pk_in = Vec::with_capacity(72);
            pk_in.extend_from_slice(b"Mastercoin:UniversalStarkPkLimb:v1");
            pk_in.push(network as u8);
            pk_in.push(limb_idx);
            pk_in.extend_from_slice(master_view_secret);
            pk_in.extend_from_slice(&major.to_be_bytes());
            pk_in.extend_from_slice(&minor.to_be_bytes());
            let h = sha256(&pk_in);
            let raw = u64::from_le_bytes(h[..8].try_into().unwrap());
            let mut reduced = (raw % u64::from(BABY_BEAR_P)) as u32;
            if limb_idx == 0 && reduced == 0 {
                reduced = 1;
            }
            let base = usize::from(limb_idx) * 4;
            stark_pk_hash[base..base + 4].copy_from_slice(&reduced.to_le_bytes());
        }

        let addr = Self {
            network,
            accepted,
            preferred_unit,
            subaddress_tag,
            stark_pk_hash,
            l1_fallback,
        };
        addr.validate()?;
        Ok(addr)
    }

    /// Encode to canonical lowercase Bech32m string (`msc1u...` / `smsc1u...` / `tmsc1u...` / `rmsc1u...`).
    pub fn encode(&self) -> Result<String, UniversalAddressError> {
        self.validate()?;
        let mut payload = Vec::with_capacity(78);
        payload.push(UNIVERSAL_PAYLOAD_VERSION);
        payload.extend_from_slice(&self.accepted.bits().to_be_bytes());
        payload.push(self.preferred_unit.map(|c| c as u8).unwrap_or(0));
        payload.extend_from_slice(&self.subaddress_tag);
        payload.extend_from_slice(&self.stark_pk_hash);
        match self.l1_fallback {
            None => payload.push(0x00),
            Some(L1FallbackReceiver::P2pkh(h)) => {
                payload.push(0x01);
                payload.extend_from_slice(&h);
            }
            Some(L1FallbackReceiver::P2sh(h)) => {
                payload.push(0x02);
                payload.extend_from_slice(&h);
            }
            Some(L1FallbackReceiver::P2wpkh(h)) => {
                payload.push(0x03);
                payload.extend_from_slice(&h);
            }
            Some(L1FallbackReceiver::P2tr(k)) => {
                payload.push(0x04);
                payload.extend_from_slice(&k);
            }
        }
        let mut data5 = Vec::with_capacity(1 + (payload.len() * 8 + 4) / 5);
        data5.push(UNIVERSAL_WITNESS_VERSION_CHAR_INDEX);
        data5.extend(convert_8_to_5(&payload));
        let encoded = bech32m_encode(self.network.hrp(), &data5);
        if encoded.len() > MAX_UNIVERSAL_ADDR_CHARS {
            return Err(UniversalAddressError::TooLong {
                len: encoded.len(),
                max: MAX_UNIVERSAL_ADDR_CHARS,
            });
        }
        Ok(encoded)
    }

    /// Decode a Universal Mastercoin Subaddress strictly (BIP-350 Bech32m, fail-closed).
    pub fn decode(s: &str) -> Result<Self, UniversalAddressError> {
        if s.is_empty() {
            return Err(UniversalAddressError::Empty);
        }
        if s.len() > MAX_UNIVERSAL_ADDR_CHARS {
            return Err(UniversalAddressError::TooLong {
                len: s.len(),
                max: MAX_UNIVERSAL_ADDR_CHARS,
            });
        }
        let (hrp, data5) = bech32m_decode(s)?;
        let network = UniversalNetwork::from_hrp(&hrp)
            .ok_or_else(|| UniversalAddressError::InvalidHrp(hrp.clone()))?;
        if data5.is_empty() {
            return Err(UniversalAddressError::InvalidPayloadLength { got: 0 });
        }
        if data5[0] != UNIVERSAL_WITNESS_VERSION_CHAR_INDEX {
            return Err(UniversalAddressError::InvalidVersion(data5[0]));
        }
        let payload = convert_5_to_8(&data5[1..])?;
        if payload.len() < 45 {
            return Err(UniversalAddressError::InvalidPayloadLength { got: payload.len() });
        }
        if payload[0] != UNIVERSAL_PAYLOAD_VERSION {
            return Err(UniversalAddressError::InvalidVersion(payload[0]));
        }
        let bits = u16::from_be_bytes([payload[1], payload[2]]);
        let accepted = AcceptedCurrencies::from_bits(bits)?;
        let preferred_unit = if payload[3] == 0 {
            None
        } else {
            let c = AcceptedCurrency::from_u8(payload[3])
                .ok_or(UniversalAddressError::UnknownPreferredCurrency(payload[3]))?;
            if !accepted.contains(c) {
                return Err(UniversalAddressError::PreferredCurrencyNotAccepted(c));
            }
            Some(c)
        };
        let mut subaddress_tag = [0u8; 8];
        subaddress_tag.copy_from_slice(&payload[4..12]);
        let mut stark_pk_hash = [0u8; 32];
        stark_pk_hash.copy_from_slice(&payload[12..44]);
        let fb_tag = payload[44];
        let rest = &payload[45..];
        let l1_fallback = match (fb_tag, rest.len()) {
            (0x00, 0) => None,
            (0x01, 20) => {
                let mut h = [0u8; 20];
                h.copy_from_slice(rest);
                Some(L1FallbackReceiver::P2pkh(h))
            }
            (0x02, 20) => {
                let mut h = [0u8; 20];
                h.copy_from_slice(rest);
                Some(L1FallbackReceiver::P2sh(h))
            }
            (0x03, 20) => {
                let mut h = [0u8; 20];
                h.copy_from_slice(rest);
                Some(L1FallbackReceiver::P2wpkh(h))
            }
            (0x04, 32) => {
                let mut k = [0u8; 32];
                k.copy_from_slice(rest);
                Some(L1FallbackReceiver::P2tr(k))
            }
            _ => {
                return Err(UniversalAddressError::InvalidPayloadLength {
                    got: payload.len(),
                });
            }
        };
        let addr = Self {
            network,
            accepted,
            preferred_unit,
            subaddress_tag,
            stark_pk_hash,
            l1_fallback,
        };
        addr.validate()?;
        Ok(addr)
    }

    /// Decode and assert exact network match (prevents cross-network fund loss).
    pub fn decode_for_network(
        s: &str,
        expected: UniversalNetwork,
    ) -> Result<Self, UniversalAddressError> {
        let decoded = Self::decode(s)?;
        if decoded.network != expected {
            return Err(UniversalAddressError::WrongNetwork {
                expected,
                got: decoded.network,
            });
        }
        Ok(decoded)
    }

    /// Format a BIP-21 Universal Payment URI (`bitcoin:<l1_fallback>?msc=<msc1u...>`) so BOTH
    /// unmodified third-party Bitcoin wallets AND Mastercoin wallets can scan the exact same QR.
    pub fn to_bip21_universal_uri(&self) -> Result<String, UniversalAddressError> {
        let fb = self
            .l1_fallback
            .ok_or(UniversalAddressError::MissingL1FallbackForBip21)?;
        let btc_addr = fb.to_bitcoin_address(self.network).encode();
        let msc_addr = self.encode()?;
        let uri = format!("bitcoin:{btc_addr}?msc={msc_addr}");
        if uri.len() > MAX_BIP21_UNIVERSAL_URI_LEN {
            return Err(UniversalAddressError::TooLong {
                len: uri.len(),
                max: MAX_BIP21_UNIVERSAL_URI_LEN,
            });
        }
        Ok(uri)
    }

    /// Parse a BIP-21 Universal Payment URI and verify that the Bitcoin L1 address matches the
    /// `l1_fallback` embedded inside `msc=<msc1u...>` (prevents URI splicing attacks!).
    pub fn parse_bip21_universal_uri(uri: &str) -> Result<Self, UniversalAddressError> {
        if uri.len() > MAX_BIP21_UNIVERSAL_URI_LEN {
            return Err(UniversalAddressError::TooLong {
                len: uri.len(),
                max: MAX_BIP21_UNIVERSAL_URI_LEN,
            });
        }
        if uri.bytes().any(|b| b < 0x21 || b == 0x7f) || uri.contains('#') {
            return Err(UniversalAddressError::InvalidBip21Uri(
                "control characters, whitespace, or fragment forbidden".into(),
            ));
        }
        let rest = uri
            .strip_prefix("bitcoin:")
            .or_else(|| uri.strip_prefix("BITCOIN:"))
            .ok_or_else(|| UniversalAddressError::InvalidBip21Uri("missing bitcoin: scheme".into()))?;
        let (btc_part, query) = rest.split_once('?').ok_or_else(|| {
            UniversalAddressError::InvalidBip21Uri("missing ?msc= query parameter".into())
        })?;
        let parsed_btc = Address::parse(btc_part).map_err(|e| {
            UniversalAddressError::InvalidBip21Uri(format!("invalid bitcoin fallback: {e}"))
        })?;
        let expected_fb = L1FallbackReceiver::from_bitcoin_address(&parsed_btc)?;

        let mut msc_val: Option<&str> = None;
        for pair in query.split('&') {
            let (k, v) = pair.split_once('=').ok_or_else(|| {
                UniversalAddressError::InvalidBip21Uri("malformed query pair".into())
            })?;
            if k == "msc" {
                if msc_val.is_some() {
                    return Err(UniversalAddressError::InvalidBip21Uri(
                        "duplicate msc= parameter".into(),
                    ));
                }
                msc_val = Some(v);
            }
        }
        let msc_str = msc_val.ok_or_else(|| {
            UniversalAddressError::InvalidBip21Uri("missing msc= parameter".into())
        })?;
        let universal = Self::decode(msc_str)?;
        if parsed_btc.network != universal.network.to_wire_network() {
            return Err(UniversalAddressError::Bip21FallbackMismatch);
        }
        match universal.l1_fallback {
            Some(embedded) if embedded == expected_fb => Ok(universal),
            _ => Err(UniversalAddressError::Bip21FallbackMismatch),
        }
    }
}

// ============================================================================
// Oracle-Free Competitive Best-Route Auto-Conversion Selector
// ============================================================================

/// Executable quote from a competing liquidity maker/solver (or direct zero-swap route).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConversionQuote {
    pub solver_id: String,
    pub source_currency: AcceptedCurrency,
    pub target_currency: AcceptedCurrency,
    pub source_amount_atomic: u128,
    /// Executable target amount delivered to recipient after all source/dest fees & spread.
    pub target_amount_atomic: u128,
    /// Minimum guaranteed output enforced by the atomic-swap contract / HTLC.
    pub min_output_atomic: u128,
    /// All-in effective conversion cost in basis points (spread + source gas + dest fee + slippage).
    /// Lower is strictly better for the user.
    pub total_cost_bps: u32,
    /// Live executable net value delivered in USD micro-units (1e-6 USD) at maker's quoted rate.
    pub net_value_usd_micros: u128,
    /// Quote expiration unix timestamp.
    pub expires_at_ts: u64,
    /// True ONLY if `mastercoin-preflight` verified the swap contract / adaptor script (`SAFE_TO_SIGN`).
    pub preflight_safe: bool,
    /// True if `source_currency == target_currency` and no cross-chain swap is required.
    pub is_direct_transfer: bool,
    /// Optional MSC anti-griefing solver bond (in atomic MSC units); used strictly as a clean tie-breaker.
    pub msc_bonded_atomic: u64,
}

/// Fail-closed policy governing automatic route selection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSelectionPolicy {
    /// Maximum acceptable all-in conversion cost in bps (e.g., `250` = 2.50%).
    pub max_total_cost_bps: u32,
    /// Minimum remaining quote lifetime in seconds before execution.
    pub min_validity_secs: u64,
    /// Require `preflight_safe == true` (`mastercoin-preflight` SAFE_TO_SIGN) before choosing any swap.
    pub require_preflight_safe: bool,
    /// If true and recipient set `preferred_unit = Some(c)`, restrict strictly to `c`;
    /// if false, allow ANY currency in `recipient.accepted` and pick the cheapest conversion overall.
    pub enforce_preferred_unit_only: bool,
}

impl Default for RouteSelectionPolicy {
    fn default() -> Self {
        Self {
            max_total_cost_bps: 300, // 3.00% hard ceiling
            min_validity_secs: 60,
            require_preflight_safe: true,
            enforce_preferred_unit_only: false,
        }
    }
}

/// Reason a candidate solver quote was refused by the router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectedQuote {
    pub solver_id: String,
    pub target_currency: AcceptedCurrency,
    pub reason: &'static str,
}

/// Whether the winning route is a direct private transfer or an atomic auto-swap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelectedRouteKind {
    DirectPrivate,
    AutoSwapToAccepted,
}

/// Winning lowest-cost conversion route plus full audit trail of rejected candidates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedConversionRoute {
    pub route_kind: SelectedRouteKind,
    pub winning_quote: ConversionQuote,
    pub rejected_quotes: Vec<RejectedQuote>,
}

/// Select the **cheapest / best-net-value** executable route from `(sender_currency, sender_amount_atomic)`
/// into ANY currency accepted by `recipient` (`msc1u...`), failing closed if no safe quote passes.
///
/// Ranking order (deterministic, oracle-free):
/// 1. Lowest `total_cost_bps` (all-in spread + source gas + destination fee + slippage),
/// 2. Highest `net_value_usd_micros` (best net value delivered),
/// 3. Direct transfer preferred on exact cost/value tie,
/// 4. Recipient's `preferred_unit` preferred on exact tie,
/// 5. Highest `msc_bonded_atomic` solver bond on exact tie,
/// 6. Lexicographic `solver_id`.
pub fn select_best_conversion_route(
    recipient: &UniversalAddress,
    sender_currency: AcceptedCurrency,
    sender_amount_atomic: u128,
    now_ts: u64,
    quotes: &[ConversionQuote],
    policy: &RouteSelectionPolicy,
) -> Result<SelectedConversionRoute, UniversalAddressError> {
    recipient.validate()?;
    let mut rejected = Vec::new();
    let mut eligible: Vec<&ConversionQuote> = Vec::new();

    for q in quotes {
        if q.solver_id.trim().is_empty() {
            rejected.push(RejectedQuote {
                solver_id: q.solver_id.clone(),
                target_currency: q.target_currency,
                reason: "empty solver_id",
            });
            continue;
        }
        if q.source_currency != sender_currency {
            rejected.push(RejectedQuote {
                solver_id: q.solver_id.clone(),
                target_currency: q.target_currency,
                reason: "source_currency mismatch",
            });
            continue;
        }
        if q.source_amount_atomic != sender_amount_atomic || sender_amount_atomic == 0 {
            rejected.push(RejectedQuote {
                solver_id: q.solver_id.clone(),
                target_currency: q.target_currency,
                reason: "source_amount mismatch or zero",
            });
            continue;
        }
        if !recipient.accepts(q.target_currency) {
            rejected.push(RejectedQuote {
                solver_id: q.solver_id.clone(),
                target_currency: q.target_currency,
                reason: "target currency NOT in recipient accepted set",
            });
            continue;
        }
        if policy.enforce_preferred_unit_only {
            if let Some(pref) = recipient.preferred_unit {
                if q.target_currency != pref {
                    rejected.push(RejectedQuote {
                        solver_id: q.solver_id.clone(),
                        target_currency: q.target_currency,
                        reason: "target currency does not match enforced preferred_unit",
                    });
                    continue;
                }
            }
        }
        if q.is_direct_transfer && q.source_currency != q.target_currency {
            rejected.push(RejectedQuote {
                solver_id: q.solver_id.clone(),
                target_currency: q.target_currency,
                reason: "direct transfer flag set on mismatched currencies",
            });
            continue;
        }
        if policy.require_preflight_safe && !q.is_direct_transfer && !q.preflight_safe {
            rejected.push(RejectedQuote {
                solver_id: q.solver_id.clone(),
                target_currency: q.target_currency,
                reason: "preflight_safe=false (must pass mastercoin-preflight SAFE_TO_SIGN)",
            });
            continue;
        }
        let min_expiry = now_ts.saturating_add(policy.min_validity_secs);
        if q.expires_at_ts < min_expiry {
            rejected.push(RejectedQuote {
                solver_id: q.solver_id.clone(),
                target_currency: q.target_currency,
                reason: "quote expired or insufficient remaining validity",
            });
            continue;
        }
        if q.target_amount_atomic == 0
            || q.min_output_atomic == 0
            || q.target_amount_atomic < q.min_output_atomic
        {
            rejected.push(RejectedQuote {
                solver_id: q.solver_id.clone(),
                target_currency: q.target_currency,
                reason: "target_amount zero or below min_output_atomic",
            });
            continue;
        }
        if q.total_cost_bps > policy.max_total_cost_bps {
            rejected.push(RejectedQuote {
                solver_id: q.solver_id.clone(),
                target_currency: q.target_currency,
                reason: "total_cost_bps exceeds policy max_total_cost_bps",
            });
            continue;
        }
        eligible.push(q);
    }

    if eligible.is_empty() {
        return Err(UniversalAddressError::NoEligibleRoute(rejected));
    }

    eligible.sort_by(|a, b| {
        a.total_cost_bps
            .cmp(&b.total_cost_bps)
            .then_with(|| b.net_value_usd_micros.cmp(&a.net_value_usd_micros))
            .then_with(|| b.is_direct_transfer.cmp(&a.is_direct_transfer))
            .then_with(|| {
                let a_pref = recipient.preferred_unit == Some(a.target_currency);
                let b_pref = recipient.preferred_unit == Some(b.target_currency);
                b_pref.cmp(&a_pref)
            })
            .then_with(|| b.msc_bonded_atomic.cmp(&a.msc_bonded_atomic))
            .then_with(|| a.solver_id.cmp(&b.solver_id))
    });

    let winner = eligible[0].clone();
    let route_kind = if winner.is_direct_transfer {
        SelectedRouteKind::DirectPrivate
    } else {
        SelectedRouteKind::AutoSwapToAccepted
    };
    Ok(SelectedConversionRoute {
        route_kind,
        winning_quote: winner,
        rejected_quotes: rejected,
    })
}

// ============================================================================
// Self-contained BIP-350 Bech32m helpers (zero external deps)
// ============================================================================

fn polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a_57b2, 0x2650_8e6d, 0x1ea1_19fa, 0x3d42_33dd, 0x2a14_62b3];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ u32::from(v);
        for (i, &g) in GEN.iter().enumerate() {
            if (top >> i) & 1 != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn bech32m_encode(hrp: &str, data5: &[u8]) -> String {
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(data5);
    values.extend_from_slice(&[0u8; 6]);
    let pm = polymod(&values) ^ BECH32M_CONST;
    let mut out = String::with_capacity(hrp.len() + 1 + data5.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &d in data5 {
        out.push(BECH32_CHARSET[usize::from(d)] as char);
    }
    for i in 0..6 {
        let idx = ((pm >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[idx] as char);
    }
    out
}

fn bech32m_decode(s: &str) -> Result<(String, Vec<u8>), UniversalAddressError> {
    let mut has_lower = false;
    let mut has_upper = false;
    for b in s.bytes() {
        if !(33..=126).contains(&b) {
            return Err(UniversalAddressError::InvalidCharacter);
        }
        if b.is_ascii_lowercase() {
            has_lower = true;
        } else if b.is_ascii_uppercase() {
            has_upper = true;
        }
    }
    if has_lower && has_upper {
        return Err(UniversalAddressError::MixedCase);
    }
    let lower = s.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or(UniversalAddressError::MissingSeparator)?;
    if sep == 0 || sep + 7 > lower.len() {
        return Err(UniversalAddressError::MissingSeparator);
    }
    let hrp = &lower[..sep];
    let data_part = &lower[sep + 1..];
    let mut data5 = Vec::with_capacity(data_part.len());
    for b in data_part.bytes() {
        let pos = BECH32_CHARSET
            .iter()
            .position(|&c| c == b)
            .ok_or(UniversalAddressError::InvalidCharacter)?;
        data5.push(pos as u8);
    }
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data5);
    if polymod(&values) != BECH32M_CONST {
        return Err(UniversalAddressError::InvalidChecksum);
    }
    data5.truncate(data5.len() - 6);
    Ok((hrp.to_string(), data5))
}

fn convert_8_to_5(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity((bytes.len() * 8 + 4) / 5);
    let mut acc = 0u32;
    let mut bits = 0u32;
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

fn convert_5_to_8(words: &[u8]) -> Result<Vec<u8>, UniversalAddressError> {
    let mut out = Vec::with_capacity((words.len() * 5) / 8);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &w in words {
        if w >= 32 {
            return Err(UniversalAddressError::InvalidCharacter);
        }
        acc = (acc << 5) | u32::from(w);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return Err(UniversalAddressError::InvalidPadding);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msc1u_subaddress_roundtrip_unlinkability_and_network_isolation() {
        let secret = [0x42u8; 32];
        let accepted = AcceptedCurrencies::from_slice(&[
            AcceptedCurrency::Xmr,
            AcceptedCurrency::Usdc,
            AcceptedCurrency::Btc,
        ])
        .unwrap();
        let btc_fallback = Address::parse("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4").unwrap();
        let fb = L1FallbackReceiver::from_bitcoin_address(&btc_fallback).unwrap();

        let sub0 = UniversalAddress::derive_subaddress(
            UniversalNetwork::Mainnet,
            &secret,
            0,
            0,
            accepted,
            None,
            Some(fb),
        )
        .unwrap();
        let sub1 = UniversalAddress::derive_subaddress(
            UniversalNetwork::Mainnet,
            &secret,
            0,
            1,
            accepted,
            None,
            Some(fb),
        )
        .unwrap();

        let enc0 = sub0.encode().unwrap();
        let enc1 = sub1.encode().unwrap();
        assert!(enc0.starts_with("msc1u"), "expected msc1u..., got {enc0}");
        assert!(enc1.starts_with("msc1u"));
        assert!(enc0.len() <= 128, "must remain compact single-QR size, got {}", enc0.len());
        // Diversified subaddresses must be unlinkable (distinct tags & stark_pk_hash).
        assert_ne!(sub0.subaddress_tag, sub1.subaddress_tag);
        assert_ne!(sub0.stark_pk_hash, sub1.stark_pk_hash);

        let dec0 = UniversalAddress::decode_for_network(&enc0, UniversalNetwork::Mainnet).unwrap();
        assert_eq!(dec0, sub0);
        assert!(dec0.accepts(AcceptedCurrency::Xmr));
        assert!(dec0.accepts(AcceptedCurrency::Usdc));
        assert!(dec0.accepts(AcceptedCurrency::Btc));
        assert!(!dec0.accepts(AcceptedCurrency::Eth));

        // Cross-network decode MUST fail closed.
        assert!(matches!(
            UniversalAddress::decode_for_network(&enc0, UniversalNetwork::Signet),
            Err(UniversalAddressError::WrongNetwork { .. })
        ));

        // Signet / Testnet / Regtest use strictly distinct HRPs (`smsc1u`, `tmsc1u`, `rmsc1u`).
        let sig = UniversalAddress::derive_subaddress(
            UniversalNetwork::Signet,
            &secret,
            0,
            0,
            accepted,
            Some(AcceptedCurrency::Btc),
            None,
        )
        .unwrap()
        .encode()
        .unwrap();
        assert!(sig.starts_with("smsc1u"));
        assert!(sig.len() <= 90, "compact without fallback: {}", sig.len());

        // BIP-21 universal wrapper roundtrips and rejects spliced bitcoin: fallback.
        let bip21 = sub0.to_bip21_universal_uri().unwrap();
        assert!(bip21.starts_with("bitcoin:bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4?msc=msc1u"));
        let parsed_bip21 = UniversalAddress::parse_bip21_universal_uri(&bip21).unwrap();
        assert_eq!(parsed_bip21, sub0);

        let spliced = format!("bitcoin:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa?msc={enc0}");
        assert_eq!(
            UniversalAddress::parse_bip21_universal_uri(&spliced),
            Err(UniversalAddressError::Bip21FallbackMismatch)
        );
    }

    #[test]
    fn adversarial_address_refusals_exodus_mixed_case_bitflip_and_bad_preferred() {
        // Rejects ExodusAddress (mainnet & testnet) as L1 fallback.
        let exodus_main = Address::parse("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P").unwrap();
        assert_eq!(
            L1FallbackReceiver::from_bitcoin_address(&exodus_main),
            Err(UniversalAddressError::ExodusAddressForbidden)
        );
        let exodus_test = Address::parse("mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv").unwrap();
        assert_eq!(
            L1FallbackReceiver::from_bitcoin_address(&exodus_test),
            Err(UniversalAddressError::ExodusAddressForbidden)
        );

        // Rejects preferred_unit not in accepted set.
        let accepted = AcceptedCurrencies::from_slice(&[AcceptedCurrency::Btc]).unwrap();
        assert_eq!(
            UniversalAddress::derive_subaddress(
                UniversalNetwork::Mainnet,
                &[0x11; 32],
                0,
                0,
                accepted,
                Some(AcceptedCurrency::Xmr),
                None,
            ),
            Err(UniversalAddressError::PreferredCurrencyNotAccepted(
                AcceptedCurrency::Xmr
            ))
        );

        // Rejects mixed case and single-char checksum tamper.
        let good = UniversalAddress::derive_subaddress(
            UniversalNetwork::Mainnet,
            &[0x22; 32],
            0,
            0,
            accepted,
            None,
            None,
        )
        .unwrap()
        .encode()
        .unwrap();
        let mut mixed = good.clone();
        mixed.replace_range(0..1, "M");
        assert_eq!(
            UniversalAddress::decode(&mixed),
            Err(UniversalAddressError::MixedCase)
        );

        let mut flipped = good.into_bytes();
        let last = flipped.last_mut().unwrap();
        *last = if *last == b'q' { b'p' } else { b'q' };
        assert_eq!(
            UniversalAddress::decode(std::str::from_utf8(&flipped).unwrap()),
            Err(UniversalAddressError::InvalidChecksum)
        );
    }

    #[test]
    fn eth_sender_auto_converts_into_cheapest_accepted_currency_with_fail_closed_filters() {
        // Alice accepts {XMR, USDC, BTC} with NO fixed preferred_unit ("cheapest conversion wins").
        let alice = UniversalAddress::derive_subaddress(
            UniversalNetwork::Mainnet,
            &[0x77; 32],
            0,
            5,
            AcceptedCurrencies::from_slice(&[
                AcceptedCurrency::Xmr,
                AcceptedCurrency::Usdc,
                AcceptedCurrency::Btc,
            ])
            .unwrap(),
            None,
            None,
        )
        .unwrap();

        let now = 1_700_000_000u64;
        let eth_in: u128 = 50_000_000_000_000_000; // 0.05 ETH
        let quotes = vec![
            // 1. Cheap ETH -> SOL quote MUST be rejected because Alice does NOT accept SOL!
            ConversionQuote {
                solver_id: "solver-sol-unaccepted".into(),
                source_currency: AcceptedCurrency::Eth,
                target_currency: AcceptedCurrency::Sol,
                source_amount_atomic: eth_in,
                target_amount_atomic: 1_000_000_000,
                min_output_atomic: 990_000_000,
                total_cost_bps: 5,
                net_value_usd_micros: 150_000_000,
                expires_at_ts: now + 300,
                preflight_safe: true,
                is_direct_transfer: false,
                msc_bonded_atomic: 0,
            },
            // 2. Cheap ETH -> USDC quote with preflight_safe=false MUST be rejected fail-closed!
            ConversionQuote {
                solver_id: "solver-usdc-unsafe".into(),
                source_currency: AcceptedCurrency::Eth,
                target_currency: AcceptedCurrency::Usdc,
                source_amount_atomic: eth_in,
                target_amount_atomic: 150_000_000,
                min_output_atomic: 149_000_000,
                total_cost_bps: 10,
                net_value_usd_micros: 150_000_000,
                expires_at_ts: now + 300,
                preflight_safe: false,
                is_direct_transfer: false,
                msc_bonded_atomic: 0,
            },
            // 3. Valid ETH -> BTC quote (85 bps all-in cost).
            ConversionQuote {
                solver_id: "solver-btc".into(),
                source_currency: AcceptedCurrency::Eth,
                target_currency: AcceptedCurrency::Btc,
                source_amount_atomic: eth_in,
                target_amount_atomic: 150_000,
                min_output_atomic: 149_000,
                total_cost_bps: 85,
                net_value_usd_micros: 148_725_000,
                expires_at_ts: now + 300,
                preflight_safe: true,
                is_direct_transfer: false,
                msc_bonded_atomic: 100_000_000,
            },
            // 4. Valid ETH -> XMR quote (65 bps all-in cost).
            ConversionQuote {
                solver_id: "solver-xmr".into(),
                source_currency: AcceptedCurrency::Eth,
                target_currency: AcceptedCurrency::Xmr,
                source_amount_atomic: eth_in,
                target_amount_atomic: 750_000_000_000,
                min_output_atomic: 745_000_000_000,
                total_cost_bps: 65,
                net_value_usd_micros: 149_025_000,
                expires_at_ts: now + 300,
                preflight_safe: true,
                is_direct_transfer: false,
                msc_bonded_atomic: 50_000_000,
            },
            // 5. Valid ETH -> USDC quote (22 bps all-in cost) -> CHEAPEST SAFE ACCEPTED ROUTE!
            ConversionQuote {
                solver_id: "solver-usdc-best".into(),
                source_currency: AcceptedCurrency::Eth,
                target_currency: AcceptedCurrency::Usdc,
                source_amount_atomic: eth_in,
                target_amount_atomic: 149_670_000,
                min_output_atomic: 149_000_000,
                total_cost_bps: 22,
                net_value_usd_micros: 149_670_000,
                expires_at_ts: now + 300,
                preflight_safe: true,
                is_direct_transfer: false,
                msc_bonded_atomic: 500_000_000,
            },
            // 6. Expired quote MUST be rejected.
            ConversionQuote {
                solver_id: "solver-usdc-expired".into(),
                source_currency: AcceptedCurrency::Eth,
                target_currency: AcceptedCurrency::Usdc,
                source_amount_atomic: eth_in,
                target_amount_atomic: 149_990_000,
                min_output_atomic: 149_000_000,
                total_cost_bps: 1,
                net_value_usd_micros: 149_990_000,
                expires_at_ts: now + 10, // < 60s min validity
                preflight_safe: true,
                is_direct_transfer: false,
                msc_bonded_atomic: 0,
            },
        ];

        let selected = select_best_conversion_route(
            &alice,
            AcceptedCurrency::Eth,
            eth_in,
            now,
            &quotes,
            &RouteSelectionPolicy::default(),
        )
        .expect("must pick cheapest safe accepted route");

        assert_eq!(selected.route_kind, SelectedRouteKind::AutoSwapToAccepted);
        assert_eq!(selected.winning_quote.solver_id, "solver-usdc-best");
        assert_eq!(selected.winning_quote.target_currency, AcceptedCurrency::Usdc);
        assert_eq!(selected.rejected_quotes.len(), 3);

        // On an exact cost/value tie, MSC-bonded solver wins deterministically!
        let tied = vec![
            ConversionQuote {
                solver_id: "solver-unbonded".into(),
                msc_bonded_atomic: 0,
                ..selected.winning_quote.clone()
            },
            ConversionQuote {
                solver_id: "solver-msc-bonded".into(),
                msc_bonded_atomic: 200_000_000,
                ..selected.winning_quote.clone()
            },
        ];
        let tie_win = select_best_conversion_route(
            &alice,
            AcceptedCurrency::Eth,
            eth_in,
            now,
            &tied,
            &RouteSelectionPolicy::default(),
        )
        .unwrap();
        assert_eq!(tie_win.winning_quote.solver_id, "solver-msc-bonded");
    }
}
