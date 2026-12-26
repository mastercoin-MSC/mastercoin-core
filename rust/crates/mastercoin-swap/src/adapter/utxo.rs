//! `UtxoAdapter` — Universal Bitcoin-family UTXO counterparty settlement adapter
//! (`BTC`, `LTC`, `DOGE`) implementing [`CounterpartySettlementAdapter`]
//! (Issue #779 / MULTICHAIN-XMR-SWAP-SPEC §1).
//!
//! Completes the Universal 3-Adapter architecture alongside [`super::evm::EvmAdapter`]
//! and [`super::solana::SolanaAdapter`] with **zero external `crates.io` dependencies**:
//!
//! - **Bitcoin (`BTC` / `sBTC` / `tBTC` / `rBTC`)** — Native SegWit v0 **P2WSH**
//!   (`bc1q...` / `tb1q...` / `bcrt1q...`), BIP-143 `SIGHASH_ALL` signing.
//! - **Litecoin (`LTC` / `tLTC` / `rLTC`)** — Native SegWit v0 **P2WSH**
//!   (`ltc1q...` / `tltc1q...` / `rltc1q...`), BIP-143 `SIGHASH_ALL` signing.
//! - **Dogecoin (`DOGE` / `tDOGE` / `rDOGE`)** — Non-SegWit legacy **P2SH**
//!   (`9...`/`A...` on mainnet `0x16`, `2...` on testnet/regtest `0xc4`),
//!   legacy `SIGHASH_ALL` signing and legacy tx serialization (no witness marker).
//!
//! ## Dual-Secret CLTV HTLC Script & Security Model
//!
//! ```text
//! OP_IF
//!     OP_SIZE <0x20> OP_EQUALVERIFY
//!     OP_SHA256 <claim_hash_32> OP_EQUALVERIFY
//!     <claim_pk_secp_33> OP_CHECKSIG
//! OP_ELSE
//!     <t1_cltv> OP_CHECKLOCKTIMEVERIFY OP_DROP
//!     OP_SIZE <0x20> OP_EQUALVERIFY
//!     OP_SHA256 <refund_hash_32> OP_EQUALVERIFY
//!     <refund_pk_secp_33> OP_CHECKSIG
//! OP_ENDIF
//! ```
//!
//! - Both branches bind their secp256k1 signing keys directly to the DLEQ-bound
//!   swap share points (`claim_pk_secp = S_b = s_b * G_secp`,
//!   `refund_pk_secp = S_a = s_a * G_secp`) AND pin each revealed preimage to
//!   exactly 32 bytes (`OP_SIZE 32 OP_EQUALVERIFY`).
//! - The refund branch requires revealing `s_a` after `t1`, preventing stranded
//!   Monero even on legacy non-SegWit chains like Dogecoin.
//! - **Script-layer boundary:** Bitcoin/Litecoin/Dogecoin Script does not expose
//!   an `OP_SCALARMUL` opcode, so on-chain script execution enforces
//!   `SHA256(preimage) == hash && ECDSA_Verify(S, sig)` rather than verifying
//!   `preimage * G == S` in Script itself. `UtxoAdapter::inspect_settlement`
//!   enforces BOTH `SHA256(s) == expected_hash` and `s * G_secp == expected_pk`
//!   off-chain when extracting secrets, and `dleq_domain_context` binds both
//!   hash commitments alongside the secp256k1/Ed25519 keys. For trustless
//!   scriptless adaptor-signature swaps on Taproot-enabled chains (BTC/LTC),
//!   see [`crate::taproot_leg::BitcoinTaprootLeg`] and [`crate::utxo_leg::UtxoTaprootLeg`].

use std::sync::atomic::{AtomicU64, Ordering};

use mastercoin_tx::crypto::{
    secp_point_from_scalar, validate_compressed_pubkey, verify_ecdsa_der, SecretKey,
};
use mastercoin_tx::sighash::{bip143_p2wsh_sighash, SIGHASH_ALL};
use mastercoin_wire::base58;
use mastercoin_wire::hash::{hash160, sha256, sha256d};
use mastercoin_wire::hex;
use mastercoin_wire::script::push_data as wire_push_data;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE};
use mastercoin_wire::Network;

use super::{
    CounterpartyCurve, CounterpartyJournalEnvelope, CounterpartySettlementAdapter,
    CounterpartySettlementStatus, VerifiedCounterpartyLock,
};
use crate::btc_rpc::BitcoinRpcClient;
use crate::monero_leg::MoneroNetwork;
use crate::swap_leg::SwapError;
use crate::taproot_leg::push_script_num;

pub const UTXO_ADAPTER_ID: &str = "utxo-htlc-v1";

/// Bitcoin `MAX_SCRIPT_ELEMENT_SIZE`: no single script push may exceed 520 bytes.
const MAX_SCRIPT_ELEMENT_SIZE: usize = 520;
/// Block-height CLTV locktimes must stay strictly below `LOCKTIME_THRESHOLD` (500_000_000).
pub const MAX_UTXO_CLTV_HEIGHT: u32 = 499_999_999;
/// Journal binary payload magic header.
const UTXO_JOURNAL_MAGIC: &[u8; 8] = b"MCUTXO1\0";
/// Maximum serialized address byte length accepted in journal payloads.
const MAX_JOURNAL_ADDR_LEN: usize = 128;

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;

static UTXO_SESSION_COUNTER: AtomicU64 = AtomicU64::new(0);

fn fresh_utxo_session_token(endpoint: &str) -> String {
    let seq = UTXO_SESSION_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut pre = Vec::new();
    pre.extend_from_slice(b"mastercoin-utxo-tor-isolation-v1");
    pre.extend_from_slice(endpoint.as_bytes());
    pre.extend_from_slice(&std::process::id().to_le_bytes());
    pre.extend_from_slice(&nanos.to_le_bytes());
    pre.extend_from_slice(&seq.to_le_bytes());
    hex::encode(&sha256(&pre)[..16])
}

/// Supported Bitcoin-family UTXO networks for [`UtxoAdapter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UtxoChain {
    BitcoinMainnet = 0,
    BitcoinSignet = 1,
    BitcoinTestnet = 2,
    BitcoinRegtest = 3,
    LitecoinMainnet = 4,
    LitecoinTestnet = 5,
    LitecoinRegtest = 6,
    DogecoinMainnet = 7,
    DogecoinTestnet = 8,
    DogecoinRegtest = 9,
}

impl UtxoChain {
    pub fn from_u8(v: u8) -> Result<Self, SwapError> {
        match v {
            0 => Ok(Self::BitcoinMainnet),
            1 => Ok(Self::BitcoinSignet),
            2 => Ok(Self::BitcoinTestnet),
            3 => Ok(Self::BitcoinRegtest),
            4 => Ok(Self::LitecoinMainnet),
            5 => Ok(Self::LitecoinTestnet),
            6 => Ok(Self::LitecoinRegtest),
            7 => Ok(Self::DogecoinMainnet),
            8 => Ok(Self::DogecoinTestnet),
            9 => Ok(Self::DogecoinRegtest),
            other => Err(SwapError::InvalidState(format!(
                "unknown UtxoChain discriminant {other}"
            ))),
        }
    }

    pub fn domain_id(self) -> &'static str {
        match self {
            Self::BitcoinMainnet => "utxo:bitcoin-mainnet",
            Self::BitcoinSignet => "utxo:bitcoin-signet",
            Self::BitcoinTestnet => "utxo:bitcoin-testnet",
            Self::BitcoinRegtest => "utxo:bitcoin-regtest",
            Self::LitecoinMainnet => "utxo:litecoin-mainnet",
            Self::LitecoinTestnet => "utxo:litecoin-testnet",
            Self::LitecoinRegtest => "utxo:litecoin-regtest",
            Self::DogecoinMainnet => "utxo:dogecoin-mainnet",
            Self::DogecoinTestnet => "utxo:dogecoin-testnet",
            Self::DogecoinRegtest => "utxo:dogecoin-regtest",
        }
    }

    pub fn asset_symbol(self) -> &'static str {
        match self {
            Self::BitcoinMainnet => "BTC",
            Self::BitcoinSignet => "sBTC",
            Self::BitcoinTestnet => "tBTC",
            Self::BitcoinRegtest => "rBTC",
            Self::LitecoinMainnet => "LTC",
            Self::LitecoinTestnet => "tLTC",
            Self::LitecoinRegtest => "rLTC",
            Self::DogecoinMainnet => "DOGE",
            Self::DogecoinTestnet => "tDOGE",
            Self::DogecoinRegtest => "rDOGE",
        }
    }

    pub fn is_mainnet(self) -> bool {
        matches!(
            self,
            Self::BitcoinMainnet | Self::LitecoinMainnet | Self::DogecoinMainnet
        )
    }

    /// True for SegWit v0 P2WSH chains (Bitcoin, Litecoin); false for legacy P2SH (Dogecoin).
    pub fn uses_segwit_p2wsh(self) -> bool {
        !matches!(
            self,
            Self::DogecoinMainnet | Self::DogecoinTestnet | Self::DogecoinRegtest
        )
    }

    /// Bech32 / Bech32m human-readable part for SegWit chains, or `None` for Dogecoin.
    pub fn bech32_hrp(self) -> Option<&'static str> {
        match self {
            Self::BitcoinMainnet => Some("bc"),
            Self::BitcoinSignet | Self::BitcoinTestnet => Some("tb"),
            Self::BitcoinRegtest => Some("bcrt"),
            Self::LitecoinMainnet => Some("ltc"),
            Self::LitecoinTestnet => Some("tltc"),
            Self::LitecoinRegtest => Some("rltc"),
            Self::DogecoinMainnet | Self::DogecoinTestnet | Self::DogecoinRegtest => None,
        }
    }

    /// Base58Check P2PKH version byte.
    pub fn p2pkh_version(self) -> u8 {
        match self {
            Self::BitcoinMainnet => 0x00,
            Self::BitcoinSignet | Self::BitcoinTestnet | Self::BitcoinRegtest => 0x6f,
            Self::LitecoinMainnet => 0x30,
            Self::LitecoinTestnet | Self::LitecoinRegtest => 0x6f,
            Self::DogecoinMainnet => 0x1e,
            Self::DogecoinTestnet => 0x71,
            Self::DogecoinRegtest => 0x6f,
        }
    }

    /// Base58Check P2SH version byte (Litecoin mainnet accepts both `0x32` M-addr and legacy `0x05`).
    pub fn p2sh_version(self) -> u8 {
        match self {
            Self::BitcoinMainnet => 0x05,
            Self::BitcoinSignet | Self::BitcoinTestnet | Self::BitcoinRegtest => 0xc4,
            Self::LitecoinMainnet => 0x32,
            Self::LitecoinTestnet | Self::LitecoinRegtest => 0x3a,
            Self::DogecoinMainnet => 0x16,
            Self::DogecoinTestnet | Self::DogecoinRegtest => 0xc4,
        }
    }

    /// Additional legacy P2SH version byte accepted for payout destinations (e.g. Litecoin `3...` / `2...`).
    fn alt_p2sh_version(self) -> Option<u8> {
        match self {
            Self::LitecoinMainnet => Some(0x05),
            Self::LitecoinTestnet | Self::LitecoinRegtest => Some(0xc4),
            _ => None,
        }
    }

    /// Standard dust floor in atomic units (`1_000_000` koinu = 0.01 DOGE; `546` sats/litoshis).
    pub fn dust_limit_atomic(self) -> u64 {
        match self {
            Self::DogecoinMainnet | Self::DogecoinTestnet | Self::DogecoinRegtest => 1_000_000,
            _ => 546,
        }
    }

    /// Default minimum block confirmations before accepting a lock as finalized.
    pub fn default_min_confirmations(self) -> u64 {
        match self {
            Self::BitcoinMainnet => 3,
            Self::BitcoinSignet | Self::BitcoinTestnet | Self::BitcoinRegtest => 1,
            Self::LitecoinMainnet => 6,
            Self::LitecoinTestnet => 2,
            Self::LitecoinRegtest => 1,
            Self::DogecoinMainnet => 12,
            Self::DogecoinTestnet => 2,
            Self::DogecoinRegtest => 1,
        }
    }

    /// Minimum blocks that must remain before `t0` so 10 Monero confirmations (~20 min) clear safely.
    pub fn min_xmr_lock_lead_blocks(self) -> u64 {
        match self {
            Self::BitcoinMainnet | Self::BitcoinSignet | Self::BitcoinTestnet => 4,
            Self::BitcoinRegtest => 2,
            Self::LitecoinMainnet | Self::LitecoinTestnet => 16,
            Self::LitecoinRegtest => 2,
            Self::DogecoinMainnet | Self::DogecoinTestnet => 40,
            Self::DogecoinRegtest => 2,
        }
    }

    /// Minimum block delta between `t0` and `t1` (claim window).
    pub fn min_claim_window_blocks(self) -> u64 {
        match self {
            Self::BitcoinMainnet => 12,
            Self::LitecoinMainnet => 48,
            Self::DogecoinMainnet => 120,
            _ => 2,
        }
    }

    fn wire_network(self) -> Network {
        if self.is_mainnet() {
            Network::Mainnet
        } else {
            Network::Testnet
        }
    }
}

/// Parameters defining a dual-secret UTXO HTLC swap lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoLockParams {
    pub chain: UtxoChain,
    /// Lock amount in chain atomic units (satoshis / litoshis / koinu).
    pub amount_atomic: u64,
    /// Fee budget reserved when spending the HTLC output (claim or refund).
    pub fee_atomic: u64,
    /// Paired Monero network (must match mainnet/non-mainnet class of `chain`).
    pub monero_network: MoneroNetwork,
    /// Paired Monero amount in piconero, bound into the DLEQ domain transcript.
    pub xmr_amount_piconero: u128,
    /// Compressed secp256k1 claim public key `S_b = s_b * G_secp`.
    pub claim_pk_secp: [u8; 33],
    /// Compressed secp256k1 refund public key `S_a = s_a * G_secp`.
    pub refund_pk_secp: [u8; 33],
    /// `SHA256(s_b)` hashlock enforced by the HTLC claim branch.
    pub claim_hash: [u8; 32],
    /// `SHA256(s_a)` hashlock enforced by the HTLC refund branch.
    pub refund_hash: [u8; 32],
    /// Target block height by which Monero locking completes (lead-time guard).
    pub t0_height: u32,
    /// Absolute CLTV block height after which Alice may refund by revealing `s_a`.
    pub t1_height: u32,
    /// Default payout address for Bob's claim transaction (overridable via `payout_override`).
    pub claim_dest_address: String,
    /// Default payout address for Alice's refund transaction (overridable via `payout_override`).
    pub refund_dest_address: String,
    /// 32-byte quote nonce preventing cross-session DLEQ replay.
    pub quote_nonce: [u8; 32],
}

/// Persisted on-chain handle for a funded UTXO HTLC lock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoLockHandle {
    pub lock_txid: String,
    pub lock_vout: u32,
    pub lock_height: u64,
    pub htlc_address: String,
    pub htlc_script_pubkey: Vec<u8>,
}

/// Deterministic derived HTLC lock script, `scriptPubKey`, and chain address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoHtlcDescriptor {
    pub chain: UtxoChain,
    pub script: Vec<u8>,
    pub script_pubkey: Vec<u8>,
    pub address: String,
}

// ---------------------------------------------------------------------------
// Bech32 / Bech32m + Base58Check multi-chain address encoding & decoding
// ---------------------------------------------------------------------------

fn bech32_polymod(values: &[u8]) -> u32 {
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
        chk = ((chk & 0x01ff_ffff) << 5) ^ (v as u32);
        for (i, &g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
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

fn bech32_convert_bits(
    data: &[u8],
    from_bits: u32,
    to_bits: u32,
    pad: bool,
) -> Result<Vec<u8>, SwapError> {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << to_bits) - 1;
    let mut ret = Vec::with_capacity((data.len() * from_bits as usize) / to_bits as usize + 1);
    for &value in data {
        if (value as u32) >> from_bits != 0 {
            return Err(SwapError::InvalidProof(
                "invalid bech32 bit-group value".into(),
            ));
        }
        acc = (acc << from_bits) | (value as u32);
        bits += from_bits;
        while bits >= to_bits {
            bits -= to_bits;
            ret.push(((acc >> bits) & maxv) as u8);
        }
    }
    if pad {
        if bits > 0 {
            ret.push(((acc << (to_bits - bits)) & maxv) as u8);
        }
    } else if bits >= from_bits || ((acc << (to_bits - bits)) & maxv) != 0 {
        return Err(SwapError::InvalidProof("non-zero bech32 padding bits".into()));
    }
    Ok(ret)
}

/// Encode a BIP-173 Bech32 witness-v0 address (P2WPKH or P2WSH) for `hrp`.
pub fn encode_bech32_segwit_v0(hrp: &str, program: &[u8]) -> Result<String, SwapError> {
    if program.len() != 20 && program.len() != 32 {
        return Err(SwapError::InvalidProof(format!(
            "witness v0 program must be 20 or 32 bytes, got {}",
            program.len()
        )));
    }
    let mut data = Vec::with_capacity(1 + (program.len() * 8 + 4) / 5);
    data.push(0u8); // witness version 0
    data.extend_from_slice(&bech32_convert_bits(program, 8, 5, true)?);
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0u8; 6]);
    let polymod = bech32_polymod(&values) ^ BECH32_CONST;
    let mut out = String::with_capacity(hrp.len() + 1 + data.len() + 6);
    out.push_str(hrp);
    out.push('1');
    for &d in &data {
        out.push(BECH32_CHARSET[d as usize] as char);
    }
    for i in 0..6 {
        let idx = ((polymod >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[idx] as char);
    }
    Ok(out)
}

/// Encode a Base58Check address from a 1-byte version prefix and 20-byte hash.
pub fn encode_base58check_address(version: u8, hash20: &[u8; 20]) -> String {
    let mut payload = [0u8; 21];
    payload[0] = version;
    payload[1..21].copy_from_slice(hash20);
    base58::encode_check(&payload)
}

/// Strictly decode a destination payout address for `chain` into its consensus `scriptPubKey`.
/// Rejects wrong-chain HRPs/version bytes, mixed-case Bech32, SegWit addresses on Dogecoin,
/// and non-standard/invalid checksums.
pub fn decode_utxo_address_to_script_pubkey(
    chain: UtxoChain,
    address: &str,
) -> Result<Vec<u8>, SwapError> {
    if address.is_empty() || address.len() > 90 {
        return Err(SwapError::InvalidProof(format!(
            "invalid {} address length {}",
            chain.asset_symbol(),
            address.len()
        )));
    }

    // Try SegWit Bech32/Bech32m if this chain supports SegWit and the address starts with its HRP.
    let lower = address.to_ascii_lowercase();
    if let Some(expected_hrp) = chain.bech32_hrp() {
        let prefix = format!("{expected_hrp}1");
        if lower.starts_with(&prefix) {
            let has_lower = address.bytes().any(|b| b.is_ascii_lowercase());
            let has_upper = address.bytes().any(|b| b.is_ascii_uppercase());
            if has_lower && has_upper {
                return Err(SwapError::InvalidProof(
                    "mixed-case Bech32 address rejected".into(),
                ));
            }
            let sep = lower
                .rfind('1')
                .ok_or_else(|| SwapError::InvalidProof("missing Bech32 separator".into()))?;
            let (hrp, data_part) = (&lower[..sep], &lower[sep + 1..]);
            if hrp != expected_hrp || data_part.len() < 7 {
                return Err(SwapError::InvalidProof(format!(
                    "Bech32 HRP mismatch for {}: got '{hrp}', expected '{expected_hrp}'",
                    chain.asset_symbol()
                )));
            }
            let mut vals = Vec::with_capacity(data_part.len());
            for ch in data_part.bytes() {
                let pos = BECH32_CHARSET
                    .iter()
                    .position(|&c| c == ch)
                    .ok_or_else(|| {
                        SwapError::InvalidProof("invalid Bech32 character in address".into())
                    })?;
                vals.push(pos as u8);
            }
            let mut chk_in = bech32_hrp_expand(hrp);
            chk_in.extend_from_slice(&vals);
            let polymod = bech32_polymod(&chk_in);
            let payload_5 = &vals[..vals.len() - 6];
            if payload_5.is_empty() {
                return Err(SwapError::InvalidProof("empty Bech32 witness program".into()));
            }
            let witver = payload_5[0];
            let program = bech32_convert_bits(&payload_5[1..], 5, 8, false)?;
            return match (witver, polymod, program.len()) {
                (0, BECH32_CONST, 20) => {
                    let mut spk = Vec::with_capacity(22);
                    spk.push(0x00);
                    spk.push(0x14);
                    spk.extend_from_slice(&program);
                    Ok(spk)
                }
                (0, BECH32_CONST, 32) => {
                    let mut spk = Vec::with_capacity(34);
                    spk.push(0x00);
                    spk.push(0x20);
                    spk.extend_from_slice(&program);
                    Ok(spk)
                }
                (1, BECH32M_CONST, 32) => {
                    let mut spk = Vec::with_capacity(34);
                    spk.push(0x51);
                    spk.push(0x20);
                    spk.extend_from_slice(&program);
                    Ok(spk)
                }
                _ => Err(SwapError::InvalidProof(format!(
                    "invalid Bech32/Bech32m witness version/checksum/length for {}",
                    chain.asset_symbol()
                ))),
            };
        }
    } else if lower.contains('1') && (lower.starts_with("bc1") || lower.starts_with("tb1") || lower.starts_with("ltc1") || lower.starts_with("tltc1") || lower.starts_with("bcrt1")) {
        return Err(SwapError::InvalidProof(format!(
            "{} does not support SegWit/Bech32 addresses",
            chain.asset_symbol()
        )));
    }

    // Otherwise decode strictly as Base58Check P2PKH or P2SH for this exact chain.
    let decoded = base58::decode_check(address)
        .map_err(|e| SwapError::InvalidProof(format!("invalid Base58Check address: {e}")))?;
    if decoded.len() != 21 {
        return Err(SwapError::InvalidProof(format!(
            "Base58Check payload must be 21 bytes, got {}",
            decoded.len()
        )));
    }
    let ver = decoded[0];
    let hash20 = &decoded[1..21];
    if ver == chain.p2pkh_version() {
        let mut spk = Vec::with_capacity(25);
        spk.push(0x76); // OP_DUP
        spk.push(0xa9); // OP_HASH160
        spk.push(0x14); // PUSH20
        spk.extend_from_slice(hash20);
        spk.push(0x88); // OP_EQUALVERIFY
        spk.push(0xac); // OP_CHECKSIG
        return Ok(spk);
    }
    if ver == chain.p2sh_version() || chain.alt_p2sh_version() == Some(ver) {
        let mut spk = Vec::with_capacity(23);
        spk.push(0xa9); // OP_HASH160
        spk.push(0x14); // PUSH20
        spk.extend_from_slice(hash20);
        spk.push(0x87); // OP_EQUAL
        return Ok(spk);
    }
    Err(SwapError::InvalidProof(format!(
        "Base58Check version 0x{ver:02x} does not match {}",
        chain.domain_id()
    )))
}

// ---------------------------------------------------------------------------
// Dual-Secret CLTV HTLC Script & Descriptor Derivation
// ---------------------------------------------------------------------------

fn push_minimal_script_data(out: &mut Vec<u8>, data: &[u8]) -> Result<(), SwapError> {
    if data.len() > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(SwapError::InvalidProof(format!(
            "script push {} bytes exceeds MAX_SCRIPT_ELEMENT_SIZE {MAX_SCRIPT_ELEMENT_SIZE}",
            data.len()
        )));
    }
    match data {
        [] => {
            out.push(0x00); // OP_0
            return Ok(());
        }
        [b] if (1..=16).contains(b) => {
            out.push(0x50 + b); // OP_1..OP_16
            return Ok(());
        }
        [0x81] => {
            out.push(0x4f); // OP_1NEGATE
            return Ok(());
        }
        _ => {}
    }
    wire_push_data(out, data)
        .map_err(|e| SwapError::InvalidProof(format!("script push error: {e}")))
}

/// Build the canonical dual-secret CLTV HTLC witness/redeem script:
/// `OP_IF OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <claim_hash> OP_EQUALVERIFY <claim_pk_33> OP_CHECKSIG`
/// `OP_ELSE <t1> OP_CLTV OP_DROP OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 <refund_hash> OP_EQUALVERIFY <refund_pk_33> OP_CHECKSIG OP_ENDIF`
pub fn build_dual_secret_htlc_script(
    claim_hash: &[u8; 32],
    claim_pk_secp: &[u8; 33],
    refund_hash: &[u8; 32],
    refund_pk_secp: &[u8; 33],
    t1_height: u32,
) -> Result<Vec<u8>, SwapError> {
    if t1_height == 0 || t1_height > MAX_UTXO_CLTV_HEIGHT {
        return Err(SwapError::InvalidProof(format!(
            "CLTV height {t1_height} outside valid block-height range 1..={MAX_UTXO_CLTV_HEIGHT}"
        )));
    }
    if *claim_hash == [0u8; 32] || *refund_hash == [0u8; 32] {
        return Err(SwapError::InvalidProof(
            "HTLC claim_hash and refund_hash must be non-zero".into(),
        ));
    }
    if claim_hash == refund_hash {
        return Err(SwapError::InvalidProof(
            "HTLC claim_hash and refund_hash must differ".into(),
        ));
    }
    validate_compressed_pubkey(claim_pk_secp)
        .map_err(|e| SwapError::Crypto(format!("claim_pk_secp off-curve: {e}")))?;
    validate_compressed_pubkey(refund_pk_secp)
        .map_err(|e| SwapError::Crypto(format!("refund_pk_secp off-curve: {e}")))?;
    if claim_pk_secp == refund_pk_secp {
        return Err(SwapError::InvalidProof(
            "HTLC claim_pk_secp and refund_pk_secp must differ".into(),
        ));
    }

    let mut s = Vec::with_capacity(165);
    s.push(0x63); // OP_IF
    s.push(0x82); // OP_SIZE
    s.push(0x01); // PUSH1
    s.push(0x20); // 32
    s.push(0x88); // OP_EQUALVERIFY
    s.push(0xa8); // OP_SHA256
    push_minimal_script_data(&mut s, claim_hash)?;
    s.push(0x88); // OP_EQUALVERIFY
    push_minimal_script_data(&mut s, claim_pk_secp)?;
    s.push(0xac); // OP_CHECKSIG
    s.push(0x67); // OP_ELSE
    s.extend_from_slice(&push_script_num(t1_height));
    s.push(0xb1); // OP_CHECKLOCKTIMEVERIFY
    s.push(0x75); // OP_DROP
    s.push(0x82); // OP_SIZE
    s.push(0x01); // PUSH1
    s.push(0x20); // 32
    s.push(0x88); // OP_EQUALVERIFY
    s.push(0xa8); // OP_SHA256
    push_minimal_script_data(&mut s, refund_hash)?;
    s.push(0x88); // OP_EQUALVERIFY
    push_minimal_script_data(&mut s, refund_pk_secp)?;
    s.push(0xac); // OP_CHECKSIG
    s.push(0x68); // OP_ENDIF
    if s.len() > MAX_SCRIPT_ELEMENT_SIZE {
        return Err(SwapError::InvalidProof(
            "HTLC script exceeds MAX_SCRIPT_ELEMENT_SIZE".into(),
        ));
    }
    Ok(s)
}

impl UtxoHtlcDescriptor {
    pub fn derive(p: &UtxoLockParams) -> Result<Self, SwapError> {
        let script = build_dual_secret_htlc_script(
            &p.claim_hash,
            &p.claim_pk_secp,
            &p.refund_hash,
            &p.refund_pk_secp,
            p.t1_height,
        )?;
        if p.chain.uses_segwit_p2wsh() {
            let witness_hash = sha256(&script);
            let mut spk = Vec::with_capacity(34);
            spk.push(0x00); // OP_0
            spk.push(0x20); // PUSH32
            spk.extend_from_slice(&witness_hash);
            let hrp = p
                .chain
                .bech32_hrp()
                .ok_or_else(|| SwapError::InvalidState("missing Bech32 HRP".into()))?;
            let address = encode_bech32_segwit_v0(hrp, &witness_hash)?;
            Ok(Self {
                chain: p.chain,
                script,
                script_pubkey: spk,
                address,
            })
        } else {
            let script_hash = hash160(&script);
            let mut spk = Vec::with_capacity(23);
            spk.push(0xa9); // OP_HASH160
            spk.push(0x14); // PUSH20
            spk.extend_from_slice(&script_hash);
            spk.push(0x87); // OP_EQUAL
            let address = encode_base58check_address(p.chain.p2sh_version(), &script_hash);
            Ok(Self {
                chain: p.chain,
                script,
                script_pubkey: spk,
                address,
            })
        }
    }
}

/// Verify that a 32-byte big-endian scalar `secret_be` maps to BOTH `expected_pk_secp`
/// (`secret * G_secp == expected_pk_secp`) AND `expected_hash` (`SHA256(secret) == expected_hash`).
pub fn verify_utxo_secret_binding(
    secret_be: &[u8; 32],
    expected_pk_secp: &[u8; 33],
    expected_hash: &[u8; 32],
) -> Result<(), SwapError> {
    if sha256(secret_be) != *expected_hash {
        return Err(SwapError::InvalidProof(
            "UTXO secret preimage does not match HTLC SHA-256 hashlock".into(),
        ));
    }
    let derived_pk = secp_point_from_scalar(secret_be)
        .map_err(|e| SwapError::Crypto(format!("invalid secp256k1 secret scalar: {e}")))?;
    if derived_pk != *expected_pk_secp {
        return Err(SwapError::InvalidProof(
            "UTXO secret scalar does not match DLEQ-bound secp256k1 public key".into(),
        ));
    }
    Ok(())
}

/// Parse push-only P2SH `scriptSig` into its sequence of pushed byte slices (enforcing BIP-62 push-only).
fn parse_push_only_script_sig(script_sig: &[u8]) -> Result<Vec<Vec<u8>>, SwapError> {
    let mut items = Vec::new();
    let mut i = 0usize;
    while i < script_sig.len() {
        let op = script_sig[i];
        i += 1;
        match op {
            0x00 => items.push(Vec::new()),
            0x01..=0x4b => {
                let len = op as usize;
                if i + len > script_sig.len() {
                    return Err(SwapError::InvalidProof(
                        "truncated direct push in P2SH scriptSig".into(),
                    ));
                }
                items.push(script_sig[i..i + len].to_vec());
                i += len;
            }
            0x4c => {
                if i >= script_sig.len() {
                    return Err(SwapError::InvalidProof(
                        "truncated OP_PUSHDATA1 length in P2SH scriptSig".into(),
                    ));
                }
                let len = script_sig[i] as usize;
                i += 1;
                if i + len > script_sig.len() {
                    return Err(SwapError::InvalidProof(
                        "truncated OP_PUSHDATA1 payload in P2SH scriptSig".into(),
                    ));
                }
                items.push(script_sig[i..i + len].to_vec());
                i += len;
            }
            0x4d => {
                if i + 2 > script_sig.len() {
                    return Err(SwapError::InvalidProof(
                        "truncated OP_PUSHDATA2 length in P2SH scriptSig".into(),
                    ));
                }
                let len = u16::from_le_bytes([script_sig[i], script_sig[i + 1]]) as usize;
                i += 2;
                if i + len > script_sig.len() {
                    return Err(SwapError::InvalidProof(
                        "truncated OP_PUSHDATA2 payload in P2SH scriptSig".into(),
                    ));
                }
                items.push(script_sig[i..i + len].to_vec());
                i += len;
            }
            0x51..=0x60 => {
                items.push(vec![op - 0x50]);
            }
            other => {
                return Err(SwapError::InvalidProof(format!(
                    "non-push opcode 0x{other:02x} in P2SH scriptSig"
                )));
            }
        }
    }
    Ok(items)
}

/// Extract `(is_claim_branch, revealed_32b_secret)` from a spending transaction input.
fn extract_secret_from_spending_tx(
    tx: &Transaction,
    target_outpoint: &OutPoint,
    desc: &UtxoHtlcDescriptor,
) -> Result<(bool, [u8; 32]), SwapError> {
    let inp = tx
        .inputs
        .iter()
        .find(|inp| inp.previous_output == *target_outpoint)
        .ok_or_else(|| {
            SwapError::InvalidProof(
                "candidate spending tx does not spend the HTLC outpoint".into(),
            )
        })?;

    let stack: Vec<Vec<u8>> = if desc.chain.uses_segwit_p2wsh() {
        if inp.witness.len() != 4 {
            return Err(SwapError::InvalidProof(format!(
                "expected 4 P2WSH witness items, got {}",
                inp.witness.len()
            )));
        }
        inp.witness.clone()
    } else {
        if !inp.witness.is_empty() {
            return Err(SwapError::InvalidProof(
                "non-SegWit P2SH chain spending tx must not carry witness data".into(),
            ));
        }
        let items = parse_push_only_script_sig(&inp.script_sig)?;
        if items.len() != 4 {
            return Err(SwapError::InvalidProof(format!(
                "expected 4 P2SH scriptSig push elements, got {}",
                items.len()
            )));
        }
        items
    };

    if stack[3] != desc.script {
        return Err(SwapError::InvalidProof(
            "spending transaction HTLC script does not match expected descriptor".into(),
        ));
    }
    if stack[1].len() != 32 {
        return Err(SwapError::InvalidProof(format!(
            "revealed HTLC preimage must be 32 bytes, got {}",
            stack[1].len()
        )));
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&stack[1]);

    let is_claim = match stack[2].as_slice() {
        [0x01] => true,
        [] => false,
        other => {
            return Err(SwapError::InvalidProof(format!(
                "non-canonical HTLC OP_IF selector bytes: {:02x?}",
                other
            )));
        }
    };

    Ok((is_claim, secret))
}

fn legacy_p2sh_sighash(
    tx: &Transaction,
    input_index: usize,
    redeem_script: &[u8],
) -> Result<[u8; 32], SwapError> {
    if input_index >= tx.inputs.len() {
        return Err(SwapError::InvalidState("sighash input_index out of bounds".into()));
    }
    let mut tx_copy = tx.clone();
    for (idx, inp) in tx_copy.inputs.iter_mut().enumerate() {
        inp.witness.clear();
        if idx == input_index {
            inp.script_sig = redeem_script.to_vec();
        } else {
            inp.script_sig.clear();
        }
    }
    let mut pre = tx_copy.serialize_legacy();
    pre.extend_from_slice(&SIGHASH_ALL.to_le_bytes());
    Ok(sha256d(&pre))
}

fn validate_txid_hex(txid: &str) -> Result<(), SwapError> {
    let bytes = hex::decode(txid)
        .map_err(|e| SwapError::InvalidProof(format!("invalid txid hex: {e}")))?;
    if bytes.len() != 32 {
        return Err(SwapError::InvalidProof(format!(
            "txid must decode to 32 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// UtxoAdapter struct & CounterpartySettlementAdapter implementation
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct UtxoAdapter {
    pub chain: UtxoChain,
    pub rpc_endpoint: String,
    pub basic_auth: Option<(String, String)>,
    pub socks5_proxy: Option<String>,
    pub isolation_token: String,
    pub min_confirmations_override: Option<u64>,
    pub timeout_ms: u64,
}

impl UtxoAdapter {
    pub fn new(chain: UtxoChain, rpc_endpoint: impl Into<String>) -> Self {
        let ep = rpc_endpoint.into();
        let token = fresh_utxo_session_token(&ep);
        Self {
            chain,
            rpc_endpoint: ep,
            basic_auth: None,
            socks5_proxy: None,
            isolation_token: token,
            min_confirmations_override: None,
            timeout_ms: 10_000,
        }
    }

    pub fn with_basic_auth(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.basic_auth = Some((user.into(), pass.into()));
        self
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    pub fn with_isolation_token(mut self, token: impl Into<String>) -> Self {
        self.isolation_token = token.into();
        self
    }

    pub fn with_min_confirmations(mut self, min_confs: u64) -> Self {
        self.min_confirmations_override = Some(min_confs);
        self
    }

    pub fn min_confirmations(&self) -> u64 {
        self.min_confirmations_override
            .unwrap_or_else(|| self.chain.default_min_confirmations())
    }

    pub fn effective_isolation_token(&self) -> &str {
        &self.isolation_token
    }

    fn rpc_client(&self) -> BitcoinRpcClient {
        let mut c = BitcoinRpcClient::new(self.rpc_endpoint.clone())
            .with_isolation_token(self.isolation_token.clone());
        c.timeout_ms = self.timeout_ms;
        if let Some((ref u, ref p)) = self.basic_auth {
            c = c.with_basic_auth(u.clone(), p.clone());
        }
        if let Some(ref px) = self.socks5_proxy {
            c = c.with_socks5_proxy(px.clone());
        }
        c
    }

    /// Strictly validate all lock parameters before building scripts, DLEQ contexts, or txs.
    pub fn validate_params(&self, p: &UtxoLockParams) -> Result<UtxoHtlcDescriptor, SwapError> {
        if p.chain != self.chain {
            return Err(SwapError::InvalidState(format!(
                "UTXO chain mismatch: params {} != adapter {}",
                p.chain.domain_id(),
                self.chain.domain_id()
            )));
        }
        let xmr_mainnet = p.monero_network == MoneroNetwork::Mainnet;
        if p.chain.is_mainnet() != xmr_mainnet {
            return Err(SwapError::InvalidState(format!(
                "refusing cross-network mainnet/testnet pairing ({} vs {:?})",
                p.chain.domain_id(),
                p.monero_network
            )));
        }
        if p.amount_atomic > i64::MAX as u64 {
            return Err(SwapError::InvalidProof(
                "UTXO amount_atomic exceeds i64::MAX CAmount bound".into(),
            ));
        }
        if p.xmr_amount_piconero == 0 {
            return Err(SwapError::InvalidProof(
                "xmr_amount_piconero must be > 0".into(),
            ));
        }
        let net_out = p
            .amount_atomic
            .checked_sub(p.fee_atomic)
            .ok_or_else(|| {
                SwapError::InvalidProof("amount_atomic must exceed fee_atomic".into())
            })?;
        let dust = p.chain.dust_limit_atomic();
        if net_out < dust {
            return Err(SwapError::InvalidProof(format!(
                "post-fee output {net_out} is below {} dust limit {dust}",
                p.chain.asset_symbol()
            )));
        }
        if p.t0_height == 0 || p.t1_height > MAX_UTXO_CLTV_HEIGHT {
            return Err(SwapError::InvalidProof(
                "t0_height/t1_height out of valid CLTV block-height range".into(),
            ));
        }
        let min_win = p.chain.min_claim_window_blocks();
        if (p.t1_height as u64) < (p.t0_height as u64).saturating_add(min_win) {
            return Err(SwapError::InvalidProof(format!(
                "t1_height {} must be >= t0_height {} + {min_win} blocks",
                p.t1_height, p.t0_height
            )));
        }

        let desc = UtxoHtlcDescriptor::derive(p)?;
        let claim_spk = decode_utxo_address_to_script_pubkey(p.chain, &p.claim_dest_address)?;
        let refund_spk = decode_utxo_address_to_script_pubkey(p.chain, &p.refund_dest_address)?;
        if claim_spk == desc.script_pubkey || refund_spk == desc.script_pubkey {
            return Err(SwapError::InvalidProof(
                "payout destination must not equal the HTLC's own scriptPubKey (self re-lock)"
                    .into(),
            ));
        }
        Ok(desc)
    }

    fn build_and_sign_spend_tx(
        &self,
        p: &UtxoLockParams,
        h: &UtxoLockHandle,
        desc: &UtxoHtlcDescriptor,
        is_claim: bool,
        secret_be: &[u8; 32],
        payout_override: Option<&str>,
    ) -> Result<Transaction, SwapError> {
        let dest_addr = match payout_override {
            Some(ov) if !ov.is_empty() => ov,
            _ => {
                if is_claim {
                    p.claim_dest_address.as_str()
                } else {
                    p.refund_dest_address.as_str()
                }
            }
        };
        let dest_spk = decode_utxo_address_to_script_pubkey(p.chain, dest_addr)?;
        if dest_spk == desc.script_pubkey {
            return Err(SwapError::InvalidProof(
                "payout destination must not equal HTLC scriptPubKey".into(),
            ));
        }
        let outpoint = OutPoint::from_display_hex(&h.lock_txid, h.lock_vout)
            .map_err(|e| SwapError::InvalidProof(format!("invalid lock_txid: {e}")))?;

        let (version, sequence, lock_time) = if is_claim {
            (2i32, DEFAULT_SEQUENCE, 0u32)
        } else {
            // BIP-65 CLTV requires nSequence != 0xffff_ffff and nLockTime >= t1_height.
            (2i32, 0xffff_fffe, p.t1_height)
        };
        let out_value = p
            .amount_atomic
            .checked_sub(p.fee_atomic)
            .ok_or_else(|| SwapError::InvalidProof("amount_atomic < fee_atomic".into()))?;

        let mut tx = Transaction {
            version,
            inputs: vec![TxIn {
                previous_output: outpoint,
                script_sig: Vec::new(),
                sequence,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: out_value,
                script_pubkey: dest_spk,
            }],
            lock_time,
        };

        let sk = SecretKey::from_bytes(*secret_be, p.chain.wire_network())
            .map_err(|e| SwapError::Crypto(format!("invalid secp256k1 secret key: {e}")))?;
        let pk_33 = sk.compressed_pubkey();
        let expected_pk = if is_claim {
            &p.claim_pk_secp
        } else {
            &p.refund_pk_secp
        };
        if pk_33 != *expected_pk {
            return Err(SwapError::InvalidProof(
                "signing key does not match HTLC branch public key".into(),
            ));
        }

        let sighash = if p.chain.uses_segwit_p2wsh() {
            bip143_p2wsh_sighash(&tx, 0, &desc.script, p.amount_atomic)
                .map_err(SwapError::Crypto)?
        } else {
            legacy_p2sh_sighash(&tx, 0, &desc.script)?
        };

        let der = sk.sign_ecdsa_der(&sighash);
        match verify_ecdsa_der(&pk_33, &sighash, &der) {
            Ok(true) => {}
            Ok(false) => {
                return Err(SwapError::Crypto(
                    "internal ECDSA self-verify failed on UTXO HTLC spend".into(),
                ));
            }
            Err(e) => {
                return Err(SwapError::Crypto(format!(
                    "internal ECDSA DER self-verify error: {e}"
                )));
            }
        }
        let mut sig_with_hashtype = der;
        sig_with_hashtype.push(SIGHASH_ALL as u8);

        if p.chain.uses_segwit_p2wsh() {
            let selector = if is_claim { vec![0x01] } else { Vec::new() };
            tx.inputs[0].witness = vec![
                sig_with_hashtype,
                secret_be.to_vec(),
                selector,
                desc.script.clone(),
            ];
        } else {
            let mut script_sig = Vec::with_capacity(128 + desc.script.len());
            push_minimal_script_data(&mut script_sig, &sig_with_hashtype)?;
            push_minimal_script_data(&mut script_sig, secret_be)?;
            if is_claim {
                script_sig.push(0x51); // OP_1
            } else {
                script_sig.push(0x00); // OP_0
            }
            push_minimal_script_data(&mut script_sig, &desc.script)?;
            tx.inputs[0].script_sig = script_sig;
        }
        Ok(tx)
    }
}

impl CounterpartySettlementAdapter for UtxoAdapter {
    type LockParams = UtxoLockParams;
    type LockHandle = UtxoLockHandle;

    fn adapter_id(&self) -> &'static str {
        UTXO_ADAPTER_ID
    }

    fn curve_mode(&self) -> CounterpartyCurve {
        CounterpartyCurve::Secp256k1CrossCurveDleq
    }

    fn dleq_domain_context(&self, p: &UtxoLockParams, role_tag: &[u8]) -> Vec<u8> {
        let domain = p.chain.domain_id().as_bytes();
        let mut ctx = Vec::with_capacity(280 + domain.len() + role_tag.len());
        ctx.extend_from_slice(b"Mastercoin:XmrUtxoSwap:DLEQ:v1:");
        ctx.extend_from_slice(&(role_tag.len() as u32).to_be_bytes());
        ctx.extend_from_slice(role_tag);
        ctx.extend_from_slice(&(domain.len() as u32).to_be_bytes());
        ctx.extend_from_slice(domain);
        ctx.extend_from_slice(&p.amount_atomic.to_be_bytes());
        ctx.extend_from_slice(&p.fee_atomic.to_be_bytes());
        ctx.push(p.monero_network.standard_prefix());
        ctx.extend_from_slice(&p.xmr_amount_piconero.to_be_bytes());
        ctx.extend_from_slice(&p.claim_pk_secp);
        ctx.extend_from_slice(&p.refund_pk_secp);
        ctx.extend_from_slice(&p.claim_hash);
        ctx.extend_from_slice(&p.refund_hash);
        ctx.extend_from_slice(&p.t0_height.to_be_bytes());
        ctx.extend_from_slice(&p.t1_height.to_be_bytes());
        ctx.extend_from_slice(&p.quote_nonce);
        ctx
    }

    fn min_xmr_lock_lead_time(&self) -> u64 {
        self.chain.min_xmr_lock_lead_blocks()
    }

    fn verify_lock_finalized(
        &self,
        p: &UtxoLockParams,
        h: &UtxoLockHandle,
        expected_s_a_secp: Option<&[u8; 33]>,
        _expected_s_a_ed: &[u8; 32],
        expected_s_b_secp: Option<&[u8; 33]>,
        _expected_s_b_ed: &[u8; 32],
    ) -> Result<VerifiedCounterpartyLock, SwapError> {
        let desc = self.validate_params(p)?;
        let sa_secp = expected_s_a_secp.ok_or_else(|| {
            SwapError::InvalidProof("UtxoAdapter requires expected_s_a_secp".into())
        })?;
        let sb_secp = expected_s_b_secp.ok_or_else(|| {
            SwapError::InvalidProof("UtxoAdapter requires expected_s_b_secp".into())
        })?;
        if *sa_secp != p.refund_pk_secp || *sb_secp != p.claim_pk_secp {
            return Err(SwapError::InvalidProof(
                "UTXO HTLC pubkeys do not match DLEQ-verified secp256k1 points".into(),
            ));
        }
        validate_txid_hex(&h.lock_txid)?;
        if h.htlc_address != desc.address || h.htlc_script_pubkey != desc.script_pubkey {
            return Err(SwapError::InvalidProof(
                "UTXO lock handle address/scriptPubKey does not match derived HTLC descriptor"
                    .into(),
            ));
        }

        let rpc = self.rpc_client();
        let utxo = rpc
            .get_tx_out(&h.lock_txid, h.lock_vout)?
            .ok_or_else(|| {
                SwapError::InvalidState(format!(
                    "UTXO HTLC outpoint {}:{} not found or already spent",
                    h.lock_txid, h.lock_vout
                ))
            })?;

        let expected_spk_hex = hex::encode(&desc.script_pubkey);
        if !utxo.script_pubkey_hex.eq_ignore_ascii_case(&expected_spk_hex) {
            return Err(SwapError::InvalidProof(
                "on-chain UTXO scriptPubKey does not match derived HTLC descriptor".into(),
            ));
        }
        if utxo.value_sats < p.amount_atomic {
            return Err(SwapError::InvalidProof(format!(
                "on-chain UTXO amount {} < expected {}",
                utxo.value_sats, p.amount_atomic
            )));
        }

        let need_confs = self.min_confirmations();
        if utxo.confirmations < need_confs {
            return Err(SwapError::InsufficientConfirmations {
                have: utxo.confirmations,
                need: need_confs,
            });
        }

        let tip = rpc.get_block_count()?;
        let lead = self.min_xmr_lock_lead_time();
        if tip.saturating_add(lead) > p.t0_height as u64 {
            return Err(SwapError::InvalidState(format!(
                "insufficient block lead time before t0={} at chain height {} (need >= {} blocks)",
                p.t0_height, tip, lead
            )));
        }

        Ok(VerifiedCounterpartyLock {
            adapter_id: UTXO_ADAPTER_ID,
            chain_domain_id: p.chain.domain_id().to_string(),
            lock_tx_id: h.lock_txid.clone(),
            asset_id: p.chain.asset_symbol().to_string(),
            amount_atomic: utxo.value_sats as u128,
            finalized_at_height_or_slot: tip,
            t0_unix_or_height: p.t0_height as u64,
            t1_unix_or_height: p.t1_height as u64,
        })
    }

    fn fund_counterparty_lock(
        &self,
        p: &UtxoLockParams,
    ) -> Result<(UtxoLockHandle, CounterpartyJournalEnvelope), SwapError> {
        let desc = self.validate_params(p)?;
        let rpc = self.rpc_client();
        let lock_height = rpc.get_block_count()?;
        let lock_txid = rpc.send_to_address(&desc.address, p.amount_atomic)?;
        validate_txid_hex(&lock_txid)?;
        let (lock_vout, funded_val) =
            rpc.find_vout_for_script_pubkey(&lock_txid, &desc.script_pubkey)?;
        if funded_val < p.amount_atomic {
            return Err(SwapError::InvalidProof(format!(
                "broadcast funding tx output value {funded_val} < required {}",
                p.amount_atomic
            )));
        }

        let handle = UtxoLockHandle {
            lock_txid,
            lock_vout,
            lock_height,
            htlc_address: desc.address,
            htlc_script_pubkey: desc.script_pubkey,
        };
        let payload = encode_utxo_journal_payload(p, &handle)?;
        Ok((
            handle,
            CounterpartyJournalEnvelope::Opaque {
                adapter_id: UTXO_ADAPTER_ID.to_string(),
                payload,
            },
        ))
    }

    fn signal_xmr_locked_ready(
        &self,
        p: &UtxoLockParams,
        _h: &UtxoLockHandle,
    ) -> Result<Option<String>, SwapError> {
        self.validate_params(p)?;
        // UTXO HTLCs have no on-chain "setReady" state transition; Bob claims directly once XMR locks.
        Ok(None)
    }

    fn claim_with_secret_s_b(
        &self,
        p: &UtxoLockParams,
        h: &UtxoLockHandle,
        s_b_be: &[u8; 32],
        payout_override: Option<&str>,
    ) -> Result<String, SwapError> {
        let desc = self.validate_params(p)?;
        verify_utxo_secret_binding(s_b_be, &p.claim_pk_secp, &p.claim_hash)?;
        let tx = self.build_and_sign_spend_tx(p, h, &desc, true, s_b_be, payout_override)?;
        let raw_bytes = if p.chain.uses_segwit_p2wsh() {
            tx.serialize()
        } else {
            tx.serialize_legacy()
        };
        self.rpc_client().send_raw_transaction(&hex::encode(&raw_bytes))
    }

    fn refund_with_secret_s_a(
        &self,
        p: &UtxoLockParams,
        h: &UtxoLockHandle,
        s_a_be: &[u8; 32],
        payout_override: Option<&str>,
    ) -> Result<String, SwapError> {
        let desc = self.validate_params(p)?;
        verify_utxo_secret_binding(s_a_be, &p.refund_pk_secp, &p.refund_hash)?;
        let rpc = self.rpc_client();
        let tip = rpc.get_block_count()?;
        if tip < p.t1_height as u64 {
            return Err(SwapError::InvalidState(format!(
                "UTXO CLTV refund locktime t1={} not yet reached (current height={tip})",
                p.t1_height
            )));
        }
        let tx = self.build_and_sign_spend_tx(p, h, &desc, false, s_a_be, payout_override)?;
        let raw_bytes = if p.chain.uses_segwit_p2wsh() {
            tx.serialize()
        } else {
            tx.serialize_legacy()
        };
        rpc.send_raw_transaction(&hex::encode(&raw_bytes))
    }

    fn inspect_settlement(
        &self,
        p: &UtxoLockParams,
        h: &UtxoLockHandle,
    ) -> Result<CounterpartySettlementStatus, SwapError> {
        let desc = self.validate_params(p)?;
        validate_txid_hex(&h.lock_txid)?;
        let rpc = self.rpc_client();

        if let Some(utxo) = rpc.get_tx_out(&h.lock_txid, h.lock_vout)? {
            let expected_spk_hex = hex::encode(&desc.script_pubkey);
            if !utxo.script_pubkey_hex.eq_ignore_ascii_case(&expected_spk_hex) {
                return Err(SwapError::InvalidProof(
                    "on-chain UTXO scriptPubKey mismatch during inspect_settlement".into(),
                ));
            }
            if utxo.value_sats < p.amount_atomic {
                return Err(SwapError::InvalidProof(
                    "on-chain UTXO amount below expected lock amount".into(),
                ));
            }
            let tip = rpc.get_block_count()?;
            if tip >= p.t0_height as u64 {
                return Ok(CounterpartySettlementStatus::ClaimWindowOpen {
                    confirmations: utxo.confirmations,
                });
            }
            return Ok(CounterpartySettlementStatus::LockedPending {
                confirmations: utxo.confirmations,
            });
        }

        // UTXO is spent — locate spending tx in mempool or blocks >= lock_height and extract secret.
        let (spend_txid, bhash) = rpc
            .find_spending_txid_with_block(&h.lock_txid, h.lock_vout, h.lock_height)?
            .ok_or_else(|| {
                SwapError::InvalidState(format!(
                    "UTXO {}:{} is spent/missing but no spending tx found from height {}",
                    h.lock_txid, h.lock_vout, h.lock_height
                ))
            })?;
        let raw_hex = rpc.get_raw_transaction_hex_in_block(&spend_txid, bhash.as_deref())?;
        let raw_bytes = hex::decode(&raw_hex)
            .map_err(|e| SwapError::Rpc(format!("invalid spending raw tx hex: {e}")))?;
        let tx = Transaction::deserialize(&raw_bytes)
            .map_err(|e| SwapError::Rpc(format!("deserialize spending tx {spend_txid}: {e}")))?;
        let target_outpoint = OutPoint::from_display_hex(&h.lock_txid, h.lock_vout)
            .map_err(|e| SwapError::InvalidProof(format!("invalid lock_txid: {e}")))?;

        let (is_claim, secret) = extract_secret_from_spending_tx(&tx, &target_outpoint, &desc)?;
        if is_claim {
            verify_utxo_secret_binding(&secret, &p.claim_pk_secp, &p.claim_hash)?;
            Ok(CounterpartySettlementStatus::Claimed {
                claim_tx_id: spend_txid,
                revealed_s_b_be: secret,
            })
        } else {
            verify_utxo_secret_binding(&secret, &p.refund_pk_secp, &p.refund_hash)?;
            Ok(CounterpartySettlementStatus::Refunded {
                refund_tx_id: spend_txid,
                revealed_s_a_be: secret,
            })
        }
    }

    fn rebuild_from_journal(
        &self,
        envelope: &CounterpartyJournalEnvelope,
    ) -> Result<(UtxoLockParams, UtxoLockHandle), SwapError> {
        match envelope {
            CounterpartyJournalEnvelope::Opaque {
                adapter_id,
                payload,
            } if adapter_id == UTXO_ADAPTER_ID => {
                let (params, handle) = decode_utxo_journal_payload(payload)?;
                let desc = self.validate_params(&params)?;
                if handle.htlc_address != desc.address
                    || handle.htlc_script_pubkey != desc.script_pubkey
                {
                    return Err(SwapError::InvalidState(
                        "UTXO journal handle does not match derived HTLC descriptor".into(),
                    ));
                }
                Ok((params, handle))
            }
            _ => Err(SwapError::InvalidState(
                "UtxoAdapter cannot rebuild non-UTXO journal envelope".into(),
            )),
        }
    }
}

// ---------------------------------------------------------------------------
// Canonical Journal Codec
// ---------------------------------------------------------------------------

fn write_str_u16(out: &mut Vec<u8>, s: &str, max_len: usize) -> Result<(), SwapError> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > max_len {
        return Err(SwapError::InvalidState(format!(
            "journal string length {} out of bounds 1..={max_len}",
            b.len()
        )));
    }
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn read_str_u16(data: &[u8], off: &mut usize, max_len: usize) -> Result<String, SwapError> {
    if *off + 2 > data.len() {
        return Err(SwapError::InvalidState("UTXO journal truncated (str len)".into()));
    }
    let len = u16::from_le_bytes([data[*off], data[*off + 1]]) as usize;
    *off += 2;
    if len == 0 || len > max_len || *off + len > data.len() {
        return Err(SwapError::InvalidState(
            "UTXO journal string length invalid or truncated".into(),
        ));
    }
    let s = String::from_utf8(data[*off..*off + len].to_vec())
        .map_err(|_| SwapError::InvalidState("UTXO journal contains non-UTF-8 string".into()))?;
    *off += len;
    Ok(s)
}

pub fn encode_utxo_journal_payload(
    p: &UtxoLockParams,
    h: &UtxoLockHandle,
) -> Result<Vec<u8>, SwapError> {
    let mut out = Vec::with_capacity(420);
    out.extend_from_slice(UTXO_JOURNAL_MAGIC);
    out.push(p.chain as u8);
    out.extend_from_slice(&p.amount_atomic.to_le_bytes());
    out.extend_from_slice(&p.fee_atomic.to_le_bytes());
    out.push(p.monero_network.standard_prefix());
    out.extend_from_slice(&p.xmr_amount_piconero.to_be_bytes());
    out.extend_from_slice(&p.claim_pk_secp);
    out.extend_from_slice(&p.refund_pk_secp);
    out.extend_from_slice(&p.claim_hash);
    out.extend_from_slice(&p.refund_hash);
    out.extend_from_slice(&p.t0_height.to_le_bytes());
    out.extend_from_slice(&p.t1_height.to_le_bytes());
    out.extend_from_slice(&p.quote_nonce);
    write_str_u16(&mut out, &p.claim_dest_address, MAX_JOURNAL_ADDR_LEN)?;
    write_str_u16(&mut out, &p.refund_dest_address, MAX_JOURNAL_ADDR_LEN)?;
    write_str_u16(&mut out, &h.lock_txid, 64)?;
    out.extend_from_slice(&h.lock_vout.to_le_bytes());
    out.extend_from_slice(&h.lock_height.to_le_bytes());
    write_str_u16(&mut out, &h.htlc_address, MAX_JOURNAL_ADDR_LEN)?;
    if h.htlc_script_pubkey.is_empty() || h.htlc_script_pubkey.len() > 64 {
        return Err(SwapError::InvalidState(
            "UTXO journal htlc_script_pubkey length invalid".into(),
        ));
    }
    out.extend_from_slice(&(h.htlc_script_pubkey.len() as u16).to_le_bytes());
    out.extend_from_slice(&h.htlc_script_pubkey);
    Ok(out)
}

pub fn decode_utxo_journal_payload(
    data: &[u8],
) -> Result<(UtxoLockParams, UtxoLockHandle), SwapError> {
    if data.len() < 220 || &data[0..8] != UTXO_JOURNAL_MAGIC {
        return Err(SwapError::InvalidState(
            "UTXO journal payload missing MCUTXO1 magic or truncated".into(),
        ));
    }
    let mut o = 8usize;
    let take = |off: &mut usize, n: usize| -> Result<&[u8], SwapError> {
        if *off + n > data.len() {
            return Err(SwapError::InvalidState("UTXO journal truncated".into()));
        }
        let s = &data[*off..*off + n];
        *off += n;
        Ok(s)
    };

    let chain = UtxoChain::from_u8(take(&mut o, 1)?[0])?;
    let amount_atomic = u64::from_le_bytes(take(&mut o, 8)?.try_into().unwrap());
    let fee_atomic = u64::from_le_bytes(take(&mut o, 8)?.try_into().unwrap());
    let monero_network = match take(&mut o, 1)?[0] {
        0x12 => MoneroNetwork::Mainnet,
        0x18 => MoneroNetwork::Stagenet,
        0x35 => MoneroNetwork::Testnet,
        other => {
            return Err(SwapError::InvalidState(format!(
                "unknown Monero network prefix 0x{other:02x} in UTXO journal"
            )))
        }
    };
    let xmr_amount_piconero = u128::from_be_bytes(take(&mut o, 16)?.try_into().unwrap());
    let claim_pk_secp: [u8; 33] = take(&mut o, 33)?.try_into().unwrap();
    let refund_pk_secp: [u8; 33] = take(&mut o, 33)?.try_into().unwrap();
    let claim_hash: [u8; 32] = take(&mut o, 32)?.try_into().unwrap();
    let refund_hash: [u8; 32] = take(&mut o, 32)?.try_into().unwrap();
    let t0_height = u32::from_le_bytes(take(&mut o, 4)?.try_into().unwrap());
    let t1_height = u32::from_le_bytes(take(&mut o, 4)?.try_into().unwrap());
    let quote_nonce: [u8; 32] = take(&mut o, 32)?.try_into().unwrap();
    let claim_dest_address = read_str_u16(data, &mut o, MAX_JOURNAL_ADDR_LEN)?;
    let refund_dest_address = read_str_u16(data, &mut o, MAX_JOURNAL_ADDR_LEN)?;
    let lock_txid = read_str_u16(data, &mut o, 64)?;
    validate_txid_hex(&lock_txid)?;
    let lock_vout = u32::from_le_bytes(take(&mut o, 4)?.try_into().unwrap());
    let lock_height = u64::from_le_bytes(take(&mut o, 8)?.try_into().unwrap());
    let htlc_address = read_str_u16(data, &mut o, MAX_JOURNAL_ADDR_LEN)?;
    let spk_len = u16::from_le_bytes(take(&mut o, 2)?.try_into().unwrap()) as usize;
    if spk_len == 0 || spk_len > 64 {
        return Err(SwapError::InvalidState(
            "UTXO journal scriptPubKey length out of bounds".into(),
        ));
    }
    let htlc_script_pubkey = take(&mut o, spk_len)?.to_vec();
    if o != data.len() {
        return Err(SwapError::InvalidState(
            "UTXO journal payload contains trailing bytes".into(),
        ));
    }

    Ok((
        UtxoLockParams {
            chain,
            amount_atomic,
            fee_atomic,
            monero_network,
            xmr_amount_piconero,
            claim_pk_secp,
            refund_pk_secp,
            claim_hash,
            refund_hash,
            t0_height,
            t1_height,
            claim_dest_address,
            refund_dest_address,
            quote_nonce,
        },
        UtxoLockHandle {
            lock_txid,
            lock_vout,
            lock_height,
            htlc_address,
            htlc_script_pubkey,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utxo_session_isolation_tokens_are_unique_and_overridable() {
        let a = UtxoAdapter::new(UtxoChain::LitecoinMainnet, "127.0.0.1:9332");
        let b = UtxoAdapter::new(UtxoChain::LitecoinMainnet, "127.0.0.1:9332");
        assert_ne!(a.effective_isolation_token(), b.effective_isolation_token());
        assert!(!a.effective_isolation_token().is_empty());
        assert!(a.effective_isolation_token().len() <= 255);
        let c = a.clone().with_isolation_token("swap-custom-iso");
        assert_eq!(c.effective_isolation_token(), "swap-custom-iso");
    }

    #[test]
    fn bech32_and_base58_addresses_match_chain_rules() {
        let h20 = [0x42u8; 20];
        let h32 = [0x24u8; 32];

        let ltc_p2wsh = encode_bech32_segwit_v0("ltc", &h32).unwrap();
        assert!(ltc_p2wsh.starts_with("ltc1q"));
        let ltc_spk =
            decode_utxo_address_to_script_pubkey(UtxoChain::LitecoinMainnet, &ltc_p2wsh).unwrap();
        assert_eq!(ltc_spk.len(), 34);
        assert_eq!(&ltc_spk[..2], &[0x00, 0x20]);
        assert_eq!(&ltc_spk[2..], &h32);

        // Cross-chain rejection: ltc1q must fail on BitcoinMainnet and DogecoinMainnet
        assert!(decode_utxo_address_to_script_pubkey(UtxoChain::BitcoinMainnet, &ltc_p2wsh).is_err());
        assert!(decode_utxo_address_to_script_pubkey(UtxoChain::DogecoinMainnet, &ltc_p2wsh).is_err());

        // Dogecoin Mainnet P2SH starts with '9' or 'A' (version 0x16)
        let doge_p2sh = encode_base58check_address(UtxoChain::DogecoinMainnet.p2sh_version(), &h20);
        assert!(
            doge_p2sh.starts_with('9') || doge_p2sh.starts_with('A'),
            "unexpected doge p2sh: {doge_p2sh}"
        );
        let doge_spk =
            decode_utxo_address_to_script_pubkey(UtxoChain::DogecoinMainnet, &doge_p2sh).unwrap();
        assert_eq!(doge_spk.len(), 23);
        assert_eq!(doge_spk[0], 0xa9);
        assert_eq!(doge_spk[22], 0x87);

        // Dogecoin Mainnet P2PKH starts with 'D' (version 0x1e)
        let doge_p2pkh =
            encode_base58check_address(UtxoChain::DogecoinMainnet.p2pkh_version(), &h20);
        assert!(doge_p2pkh.starts_with('D'), "unexpected doge p2pkh: {doge_p2pkh}");
        let doge_p2pkh_spk =
            decode_utxo_address_to_script_pubkey(UtxoChain::DogecoinMainnet, &doge_p2pkh).unwrap();
        assert_eq!(doge_p2pkh_spk.len(), 25);
        assert_eq!(doge_p2pkh_spk[0], 0x76);

        // Dogecoin address rejected on BitcoinMainnet and DogecoinTestnet
        assert!(decode_utxo_address_to_script_pubkey(UtxoChain::BitcoinMainnet, &doge_p2sh).is_err());
        assert!(decode_utxo_address_to_script_pubkey(UtxoChain::DogecoinTestnet, &doge_p2sh).is_err());
    }
}
