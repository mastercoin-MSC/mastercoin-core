//! Regtest prototype of a one-way transparent move from Omni balances to
//! Bitcoin UTXO-bound assets (`mastercoin-output-assets`).
//!
//! Zero external dependencies (`std`-only, building on `mastercoin-wire`,
//! `mastercoin-tx`, and `mastercoin-shielded`). Requires zero consensus changes
//! in either Omni Core v0.12.0.1 or Mastercoin Core:
//!
//! 1. **Lock (ordinary L1 Omni Type-0 SimpleSend):**
//!    Tokens of a fungible Omni property `X` (`property_id >= 1`) are sent via
//!    an ordinary version-0, type-0 Class C SimpleSend (`omni_send` or
//!    [`build_unsigned_lock_tx`]) to a deterministic, unspendable legacy P2SH
//!    lock address committing to `(network, genesis_block_hash, property_id,
//!    initial_owner_p2wpkh_script_pubkey)`. Both Omni Core and Mastercoin Core
//!    credit and retain the locked balance at that P2SH address forever.
//!
//! 2. **Mint (owner-authorized transparent P2WPKH carrier + `MCOA` commitment):**
//!    Once the lock reaches `min_confirmations` (default 6, never 0), the
//!    initial owner committed in the lock address authorizes a Bitcoin mint
//!    transaction by spending one of their confirmed P2WPKH UTXOs in `input 0`
//!    with a BIP-143 `SIGHASH_ALL` signature (`0x01`), creating `output 0` as
//!    the P2WPKH carrier UTXO for that initial owner and `output 1` as a
//!    49-byte `OP_RETURN` payload
//!    `"MCOA" || 0x01 || commitment_hash || auth_block_height || auth_value_sats`
//!    (`51`-byte `scriptPubKey` `<= 83`, ignored by both Omni Core and
//!    Mastercoin Core), plus an optional `output 2` for BTC change.
//!
//! 3. **Transfer (1-in-2-out P2WPKH spend + chained `MCOA` commitment):**
//!    Spending the current carrier UTXO (`input 0`, `SIGHASH_ALL` P2WPKH
//!    witness) into one new P2WPKH carrier (`output 0`) and a new 37-byte
//!    `MCOA` commitment (`output 1`, `39`-byte `scriptPubKey`) transfers the
//!    full locked token balance to the new carrier's key. No splits or merges
//!    are permitted in this prototype.
//!
//! 4. **Stateless read-only verification:**
//!    Any verifier with its own Bitcoin/Omni node takes `(network, genesis)`
//!    from that node, pins the active chain tip before and after verification,
//!    recomputes the lock address, checks Omni state and merkle-checked raw
//!    blocks, verifies the initial owner's `SIGHASH_ALL` mint signature and
//!    merkle-checked on-chain authorization prevout, scans
//!    `lock_block..=mint_block` (bounded by [`DEFAULT_MAX_MINT_SCAN_BLOCKS`])
//!    with the exact same owner-authorized mint validity rule so unauthorized
//!    or griefing mints can never become canonical or block the owner,
//!    cryptographically verifies every transfer's BIP-143 `SIGHASH_ALL` P2WPKH
//!    witness signature, and checks `gettxout(..., include_mempool=true)` to
//!    confirm the final carrier UTXO is currently unspent.

pub mod claim_store;
pub mod json;
pub mod rpc_verify;

use std::fmt;
use std::fs;
use std::path::Path;

use mastercoin_shielded::l1_bridge::DEFAULT_MIN_CONFIRMATIONS;
use mastercoin_tx::builder::{
    build_simple_send, BuildSimpleSendRequest, BuiltTransaction, SpendingKind, UtxoInput,
};
use mastercoin_tx::crypto::{validate_compressed_pubkey, verify_ecdsa_der};
use mastercoin_tx::sighash::{try_bip143_p2wpkh_sighash, SIGHASH_ALL};
use mastercoin_wire::address::{Address, AddressKind, Network};
use mastercoin_wire::dust::{get_dust_threshold, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB};
use mastercoin_wire::hash::{hash160, sha256};
use mastercoin_wire::hex;
use mastercoin_wire::payload::OmniPayload;
use mastercoin_wire::script::{
    extract_tx_omni_class_c_payload, op_return_script, p2sh_script_pubkey, p2wpkh_script_pubkey,
    parse_omni_class_c_script, parse_op_return_data, MAX_OP_RETURN_RELAY, OP_RETURN,
};
use mastercoin_wire::single_use::{parse_txid_hex_lowercase, CanonicalOutpoint};
use mastercoin_wire::tx::{
    read_compact_size, write_compact_size, OutPoint, Transaction, TxIn, TxOut, DEFAULT_SEQUENCE,
    MAX_MONEY_SATS,
};

/// 4-byte `OP_RETURN` marker for transparent output-bound asset commitments.
/// Distinct from `"omni"`, `"MSC1"`, `"MCEX"`, `"MCPP1"`, and `"MCPT"`.
pub const MCOA_MARKER: [u8; 4] = *b"MCOA";
/// Commitment and `OP_RETURN` wire version (`1`).
pub const MCOA_VERSION: u8 = 1;
/// Exact transfer `OP_RETURN` data push size: `4 ("MCOA") + 1 (version) + 32 (SHA-256)` = 37 bytes.
pub const MCOA_PAYLOAD_LEN: usize = 37;
/// Exact transfer `OP_RETURN` scriptPubKey size: `OP_RETURN (1) + PUSHBYTES_37 (1) + 37` = 39 bytes (`<= 83`).
pub const MCOA_SCRIPT_LEN: usize = 39;
/// Exact mint `OP_RETURN` data push size:
/// `4 ("MCOA") + 1 (version) + 32 (SHA-256) + 4 (auth_block_height) + 8 (auth_value_sats)` = 49 bytes.
pub const MCOA_MINT_PAYLOAD_LEN: usize = 49;
/// Exact mint `OP_RETURN` scriptPubKey size:
/// `OP_RETURN (1) + PUSHBYTES_49 (1) + 49` = 51 bytes (`<= 83`).
pub const MCOA_MINT_SCRIPT_LEN: usize = 51;

/// Domain tag for the deterministic unspendable P2SH lock redeem script hash.
pub const LOCK_DOMAIN_TAG: &[u8] = b"Mastercoin/one-way/v1/lock";
/// Domain tag for mint and transfer commitment hashes.
pub const COMMITMENT_DOMAIN_TAG: &[u8] = b"Mastercoin/one-way/v1/commitment";

/// 8-byte file magic for serialized [`AssetProof`] blobs.
pub const PROOF_MAGIC: [u8; 8] = *b"MCOAPRF\x00";
/// Proof format version (`1`).
pub const PROOF_VERSION: u8 = 1;
/// Hard upper bound on serialized proof size (256 KiB).
pub const MAX_PROOF_BYTES: usize = 256 * 1024;
/// Hard upper bound on mint+transfer steps in one proof.
pub const MAX_PROOF_STEPS: usize = 1_024;

/// Default maximum block span (`mint_height - lock_height + 1`) scanned by a
/// stateless verifier to prove no earlier valid mint claimed the lock.
pub const DEFAULT_MAX_MINT_SCAN_BLOCKS: u32 = 4_096;
/// Hard ceiling on `max_scan_blocks` to prevent unbounded RPC scans.
pub const HARD_MAX_MINT_SCAN_BLOCKS: u32 = 65_536;

/// Standard non-dust floor applied to carrier and change outputs (satoshis).
pub const DUST_LIMIT_SATS: u64 = 546;
/// Default BTC value placed on the initial minted carrier so it can pay fees
/// across dozens of 1-input transfers without external fee inputs.
pub const DEFAULT_INITIAL_CARRIER_SATS: u64 = 50_000;
/// Maximum funding inputs accepted on a strict mint transaction.
pub const MAX_MINT_INPUTS: usize = 16;
/// Maximum Omni atomic amount (`i64::MAX`).
pub const MAX_OMNI_AMOUNT: u64 = i64::MAX as u64;

/// Mainnet Exodus P2PKH HASH160 (`1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P`).
const EXODUS_MAINNET_PKH: [u8; 20] = [
    0x94, 0x6c, 0xb2, 0xe0, 0x80, 0x75, 0xbc, 0xba, 0xf1, 0x57, 0xe4, 0x7b, 0xcb, 0x67, 0xeb, 0x2b,
    0x23, 0x39, 0xd2, 0x42,
];
/// Testnet/Regtest Exodus P2PKH HASH160 (`mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv`).
const EXODUS_TESTNET_PKH: [u8; 20] = [
    0x64, 0x3c, 0xe1, 0x2b, 0x15, 0x90, 0x63, 0x30, 0x77, 0xb8, 0x62, 0x03, 0x16, 0xf4, 0x3a, 0x93,
    0x62, 0xef, 0x18, 0xe5,
];

/// Re-export default confirmation depth (`6`) from `mastercoin-shielded`.
pub const DEFAULT_LOCK_CONFIRMATIONS: u32 = DEFAULT_MIN_CONFIRMATIONS as u32;

/// Bitcoin chain identifier matching Bitcoin Core `getblockchaininfo.chain`.
/// Distinguishes `testnet`, `signet`, and `regtest` explicitly even though
/// they share legacy `0x6f`/`0xc4` Base58 address version bytes.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Ord, PartialOrd, Hash)]
pub enum AssetNetwork {
    Mainnet,
    Testnet,
    Signet,
    Regtest,
}

impl AssetNetwork {
    /// Canonical lowercase chain string matching `getblockchaininfo.chain`.
    pub fn canonical_tag(self) -> &'static str {
        match self {
            Self::Mainnet => "main",
            Self::Testnet => "test",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
        }
    }

    /// Parse a canonical chain string (`"main"`, `"test"`, `"signet"`, `"regtest"`).
    /// Non-canonical spellings or uppercase strings are rejected.
    pub fn from_chain_tag(tag: &str) -> Result<Self, OutputAssetError> {
        match tag {
            "main" => Ok(Self::Mainnet),
            "test" => Ok(Self::Testnet),
            "signet" => Ok(Self::Signet),
            "regtest" => Ok(Self::Regtest),
            other => Err(OutputAssetError::UnsupportedNetwork(other.to_string())),
        }
    }

    /// Map to `mastercoin_wire::Network` for address encoding.
    pub fn to_wire_network(self) -> Network {
        match self {
            Self::Mainnet => Network::Mainnet,
            Self::Testnet | Self::Signet => Network::Testnet,
            Self::Regtest => Network::Regtest,
        }
    }

    /// Parse an address and ensure its encoding is valid on `self`.
    /// Note: Base58 `0x6f`/`0xc4` addresses are shared across `Testnet`, `Signet`,
    /// and `Regtest`, whereas Bech32 HRPs (`bc`, `tb`, `bcrt`) are checked against
    /// `self.to_wire_network()`.
    pub fn parse_address(self, addr_str: &str) -> Result<Address, OutputAssetError> {
        let parsed = Address::parse(addr_str).map_err(|e| {
            OutputAssetError::Wire(format!("invalid Bitcoin address {addr_str:?}: {e}"))
        })?;
        let target_wire = self.to_wire_network();
        let ok = if parsed.network == target_wire {
            true
        } else {
            matches!(
                (parsed.network, target_wire, &parsed.kind),
                (
                    Network::Testnet,
                    Network::Regtest,
                    AddressKind::P2pkh(_) | AddressKind::P2sh(_)
                ) | (
                    Network::Regtest,
                    Network::Testnet,
                    AddressKind::P2pkh(_) | AddressKind::P2sh(_)
                )
            )
        };
        if !ok {
            return Err(OutputAssetError::NetworkMismatch {
                expected: self.canonical_tag().to_string(),
                got: format!("{:?}", parsed.network),
            });
        }
        Ok(Address {
            network: target_wire,
            kind: parsed.kind,
        })
    }

    /// Parse a native SegWit v0 P2WPKH address strictly for `self` and return
    /// `(pubkey_hash_20, script_pubkey_22)`.
    pub fn parse_p2wpkh_address(self, addr_str: &str) -> Result<([u8; 20], Vec<u8>), OutputAssetError> {
        let parsed = Address::parse(addr_str).map_err(|e| {
            OutputAssetError::InvalidOwnerScript(format!("invalid P2WPKH address {addr_str:?}: {e}"))
        })?;
        let expected_wire = self.to_wire_network();
        if parsed.network != expected_wire {
            return Err(OutputAssetError::NetworkMismatch {
                expected: self.canonical_tag().to_string(),
                got: format!("{:?}", parsed.network),
            });
        }
        match parsed.kind {
            AddressKind::P2wpkh(pkh) => {
                if pkh == [0u8; 20] {
                    return Err(OutputAssetError::ForbiddenDestination(
                        "all-zero P2WPKH pubkey hash refused".to_string(),
                    ));
                }
                Ok((pkh, p2wpkh_script_pubkey(&pkh)))
            }
            other => Err(OutputAssetError::InvalidOwnerScript(format!(
                "owner/carrier address must be P2WPKH, got {other:?}"
            ))),
        }
    }
}

/// Step kind inside an output-bound asset chain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum StepType {
    Mint = 1,
    Transfer = 2,
}

impl StepType {
    pub fn from_u8(v: u8) -> Result<Self, OutputAssetError> {
        match v {
            1 => Ok(Self::Mint),
            2 => Ok(Self::Transfer),
            other => Err(OutputAssetError::NonCanonicalProof(format!(
                "unknown step_type byte {other}"
            ))),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OutputAssetError {
    UnsupportedNetwork(String),
    RegtestOnly(String),
    NetworkMismatch { expected: String, got: String },
    GenesisMismatch { expected: String, got: String },
    InvalidPropertyId(u32),
    NonFungibleProperty(u32),
    InvalidAmount(String),
    AmountMismatch { expected: u64, got: u64 },
    PropertyIdMismatch { expected: u32, got: u32 },
    InvalidOwnerScript(String),
    ForbiddenDestination(String),
    InvalidMinConfirmations,
    InsufficientConfirmations { have: u32, need: u32 },
    UnconfirmedLock(String),
    InvalidOmniTransaction(String),
    InvalidLockShape(String),
    InvalidMintShape(String),
    InvalidMintAuthorization(String),
    InvalidTransferShape(String),
    CommitmentMismatch(String),
    WrongPreviousCarrier { expected: String, got: String },
    InvalidWitnessSignature(String),
    DuplicateLockClaim { earlier_txid: String, earlier_height: u32 },
    MintScanBoundExceeded { span_blocks: u32, max_blocks: u32 },
    OutOfChainOrder(String),
    BlockNotOnActiveChain { height: u32, expected_hash: String },
    TxNotInBlock { txid: String, height: u32 },
    FinalCarrierSpent(String),
    FinalCarrierMismatch(String),
    TipChanged { start_height: u32, end_height: u32 },
    LockAlreadyClaimed(String),
    ClaimStoreCorrupt(String),
    UnsupportedVersion(u8),
    NonCanonicalProof(String),
    ProofTooLarge { size: usize, max: usize },
    TrailingBytes(usize),
    Wire(String),
    Rpc(String),
}

impl fmt::Display for OutputAssetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedNetwork(s) => write!(f, "unsupported network: {s}"),
            Self::RegtestOnly(net) => {
                write!(f, "CLI is restricted to regtest; refusing network {net:?}")
            }
            Self::NetworkMismatch { expected, got } => {
                write!(f, "network mismatch: expected {expected}, got {got}")
            }
            Self::GenesisMismatch { expected, got } => {
                write!(f, "genesis block hash mismatch: expected {expected}, got {got}")
            }
            Self::InvalidPropertyId(id) => write!(f, "invalid Omni property_id {id}"),
            Self::NonFungibleProperty(id) => {
                write!(f, "non-fungible Omni property {id} is not supported")
            }
            Self::InvalidAmount(msg) => write!(f, "invalid amount: {msg}"),
            Self::AmountMismatch { expected, got } => {
                write!(f, "amount mismatch: expected {expected}, got {got}")
            }
            Self::PropertyIdMismatch { expected, got } => {
                write!(f, "property_id mismatch: expected {expected}, got {got}")
            }
            Self::InvalidOwnerScript(msg) => write!(f, "invalid P2WPKH owner script: {msg}"),
            Self::ForbiddenDestination(msg) => write!(f, "forbidden destination: {msg}"),
            Self::InvalidMinConfirmations => {
                write!(f, "min_confirmations must be >= 1 (0-conf locks are never valid)")
            }
            Self::InsufficientConfirmations { have, need } => {
                write!(f, "insufficient confirmations: have {have}, need {need}")
            }
            Self::UnconfirmedLock(txid) => write!(f, "lock transaction {txid} is unconfirmed"),
            Self::InvalidOmniTransaction(msg) => write!(f, "invalid Omni lock transaction: {msg}"),
            Self::InvalidLockShape(msg) => write!(f, "invalid lock transaction shape: {msg}"),
            Self::InvalidMintShape(msg) => write!(f, "invalid mint transaction shape: {msg}"),
            Self::InvalidMintAuthorization(msg) => {
                write!(f, "invalid mint owner authorization: {msg}")
            }
            Self::InvalidTransferShape(msg) => {
                write!(f, "invalid transfer transaction shape: {msg}")
            }
            Self::CommitmentMismatch(msg) => write!(f, "MCOA commitment mismatch: {msg}"),
            Self::WrongPreviousCarrier { expected, got } => write!(
                f,
                "transfer spends {got} instead of current carrier {expected}"
            ),
            Self::InvalidWitnessSignature(msg) => {
                write!(f, "invalid P2WPKH witness signature: {msg}")
            }
            Self::DuplicateLockClaim {
                earlier_txid,
                earlier_height,
            } => write!(
                f,
                "duplicate lock claim rejected: earlier valid mint {earlier_txid} at height {earlier_height}"
            ),
            Self::MintScanBoundExceeded {
                span_blocks,
                max_blocks,
            } => write!(
                f,
                "mint scan span {span_blocks} blocks exceeds max_scan_blocks {max_blocks} (fail closed)"
            ),
            Self::OutOfChainOrder(msg) => write!(f, "proof steps out of chain order: {msg}"),
            Self::BlockNotOnActiveChain {
                height,
                expected_hash,
            } => write!(
                f,
                "block {expected_hash} at height {height} is not on the active chain"
            ),
            Self::TxNotInBlock { txid, height } => {
                write!(f, "transaction {txid} not found in block at height {height}")
            }
            Self::FinalCarrierSpent(op) => {
                write!(f, "final carrier UTXO {op} is already spent")
            }
            Self::FinalCarrierMismatch(msg) => {
                write!(f, "final carrier UTXO state mismatch: {msg}")
            }
            Self::TipChanged {
                start_height,
                end_height,
            } => write!(
                f,
                "chain tip changed during verification ({start_height} -> {end_height}); failing closed"
            ),
            Self::LockAlreadyClaimed(op) => {
                write!(f, "lock {op} has already been claimed in local mint store")
            }
            Self::ClaimStoreCorrupt(msg) => write!(f, "local claim store error: {msg}"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported version {v}"),
            Self::NonCanonicalProof(msg) => write!(f, "non-canonical proof: {msg}"),
            Self::ProofTooLarge { size, max } => {
                write!(f, "proof size {size} bytes exceeds max {max} bytes")
            }
            Self::TrailingBytes(n) => write!(f, "trailing {n} byte(s) after canonical payload"),
            Self::Wire(msg) => write!(f, "wire error: {msg}"),
            Self::Rpc(msg) => write!(f, "RPC error: {msg}"),
        }
    }
}

impl std::error::Error for OutputAssetError {}

/// Write a canonical `u32` big-endian length-prefixed field into `out`.
fn write_lp_bytes(out: &mut Vec<u8>, field: &[u8]) {
    let len = u32::try_from(field.len()).expect("field length fits in u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

/// Check that `spk` is an exact 22-byte native SegWit v0 P2WPKH scriptPubKey
/// (`OP_0 PUSHBYTES_20 <20-byte hash>`) with a non-zero pubkey hash.
pub fn extract_p2wpkh_hash(spk: &[u8]) -> Result<[u8; 20], OutputAssetError> {
    if spk.len() != 22 || spk[0] != 0x00 || spk[1] != 0x14 {
        return Err(OutputAssetError::InvalidOwnerScript(format!(
            "expected 22-byte P2WPKH scriptPubKey (0014<20B>), got {} bytes",
            spk.len()
        )));
    }
    let mut h = [0u8; 20];
    h.copy_from_slice(&spk[2..22]);
    if h == [0u8; 20] {
        return Err(OutputAssetError::ForbiddenDestination(
            "all-zero P2WPKH pubkey hash refused".to_string(),
        ));
    }
    Ok(h)
}

/// Standard spendable scriptPubKey shapes permitted for BTC change outputs:
/// P2PKH, P2SH, P2WPKH, P2WSH, P2TR (never `OP_RETURN` and never Exodus/all-zero).
pub fn is_valid_change_script_pubkey(spk: &[u8]) -> bool {
    match spk.len() {
        25 if spk[0] == 0x76
            && spk[1] == 0xa9
            && spk[2] == 0x14
            && spk[23] == 0x88
            && spk[24] == 0xac =>
        {
            let h = &spk[3..23];
            h != [0u8; 20] && h != EXODUS_MAINNET_PKH && h != EXODUS_TESTNET_PKH
        }
        23 if spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87 => spk[2..22] != [0u8; 20],
        22 if spk[0] == 0x00 && spk[1] == 0x14 => spk[2..22] != [0u8; 20],
        34 if (spk[0] == 0x00 || spk[0] == 0x51) && spk[1] == 0x20 => spk[2..34] != [0u8; 32],
        _ => false,
    }
}

/// Derived deterministic unspendable legacy P2SH lock address and scripts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockDescriptor {
    pub network: AssetNetwork,
    /// Display-order 32-byte genesis block hash.
    pub genesis_hash: [u8; 32],
    pub property_id: u32,
    pub initial_owner_pubkey_hash: [u8; 20],
    pub initial_owner_script_pubkey: Vec<u8>,
    /// `SHA-256("Mastercoin/one-way/v1/lock" || lp(network) || lp(genesis_hash) || lp(property_id) || lp(owner_spk))`.
    pub lock_tag_hash: [u8; 32],
    /// `OP_RETURN <32-byte lock_tag_hash>` (34 bytes, provably unspendable as a P2SH redeemScript).
    pub redeem_script: Vec<u8>,
    pub lock_script_hash: [u8; 20],
    /// `OP_HASH160 <20-byte lock_script_hash> OP_EQUAL` (23 bytes).
    pub lock_script_pubkey: Vec<u8>,
    pub lock_address: Address,
}

/// Derive the deterministic legacy P2SH lock address committing to
/// `(network, genesis_hash, property_id, initial_owner_p2wpkh_script_pubkey)`.
///
/// Because `redeem_script` begins with `OP_RETURN`, the small Bitcoin dust
/// output at the lock address can never be spent, and because `property_id`
/// and `initial_owner_script_pubkey` are hashed into the redeem script,
/// nobody can claim a lock for a different initial owner or property.
///
/// **Warning:** Anyone who sends the wrong property ID, non-fungible tokens,
/// or tokens to a lock address derived for a wrong owner/network/genesis
/// loses those tokens permanently.
pub fn derive_lock_descriptor(
    network: AssetNetwork,
    genesis_hash: &[u8; 32],
    property_id: u32,
    initial_owner_p2wpkh_spk: &[u8],
) -> Result<LockDescriptor, OutputAssetError> {
    if property_id == 0 {
        return Err(OutputAssetError::InvalidPropertyId(0));
    }
    let owner_pkh = extract_p2wpkh_hash(initial_owner_p2wpkh_spk)?;

    let mut preimage = Vec::with_capacity(LOCK_DOMAIN_TAG.len() + 4 * 4 + 8 + 32 + 4 + 22);
    preimage.extend_from_slice(LOCK_DOMAIN_TAG);
    write_lp_bytes(&mut preimage, network.canonical_tag().as_bytes());
    write_lp_bytes(&mut preimage, genesis_hash);
    write_lp_bytes(&mut preimage, &property_id.to_be_bytes());
    write_lp_bytes(&mut preimage, initial_owner_p2wpkh_spk);

    let lock_tag_hash = sha256(&preimage);
    let redeem_script = op_return_script(&lock_tag_hash, true)
        .map_err(|e| OutputAssetError::Wire(e.to_string()))?;
    let lock_script_hash = hash160(&redeem_script);
    if lock_script_hash == [0u8; 20] {
        return Err(OutputAssetError::ForbiddenDestination(
            "derived all-zero P2SH script hash".to_string(),
        ));
    }
    let lock_script_pubkey = p2sh_script_pubkey(&lock_script_hash);
    let lock_address = Address {
        network: network.to_wire_network(),
        kind: AddressKind::P2sh(lock_script_hash),
    };
    let encoded = lock_address.encode();
    if encoded == "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P"
        || encoded == "mpexoDuSkGGqvqrkrjiFng38QPkJQVFyqv"
        || encoded == "1111111111111111111114oLvT2"
    {
        return Err(OutputAssetError::ForbiddenDestination(encoded));
    }

    Ok(LockDescriptor {
        network,
        genesis_hash: *genesis_hash,
        property_id,
        initial_owner_pubkey_hash: owner_pkh,
        initial_owner_script_pubkey: initial_owner_p2wpkh_spk.to_vec(),
        lock_tag_hash,
        redeem_script,
        lock_script_hash,
        lock_script_pubkey,
        lock_address,
    })
}

/// Compute the canonical domain-separated, length-prefixed SHA-256 commitment
/// for an owner-authorized **mint** step (`StepType::Mint`), binding the exact
/// lock outpoint, carrier value, carrier `scriptPubKey`, and the initial owner's
/// authorizing input outpoint, active-chain block height, and satoshi value.
#[allow(clippy::too_many_arguments)]
pub fn compute_mint_commitment(
    network: AssetNetwork,
    genesis_hash: &[u8; 32],
    lock_outpoint: CanonicalOutpoint,
    property_id: u32,
    amount: u64,
    carrier_vout: u32,
    carrier_value_sats: u64,
    carrier_script_pubkey: &[u8],
    auth_outpoint: CanonicalOutpoint,
    auth_block_height: u32,
    auth_value_sats: u64,
) -> Result<[u8; 32], OutputAssetError> {
    if property_id == 0 {
        return Err(OutputAssetError::InvalidPropertyId(0));
    }
    if amount == 0 || amount > MAX_OMNI_AMOUNT {
        return Err(OutputAssetError::InvalidAmount(format!(
            "amount {amount} out of range 1..={MAX_OMNI_AMOUNT}"
        )));
    }
    if auth_block_height == 0 {
        return Err(OutputAssetError::InvalidMintAuthorization(
            "mint auth_block_height must be >= 1".to_string(),
        ));
    }
    if auth_value_sats == 0 || auth_value_sats > MAX_MONEY_SATS {
        return Err(OutputAssetError::InvalidMintAuthorization(format!(
            "mint auth_value_sats {auth_value_sats} out of range 1..={MAX_MONEY_SATS}"
        )));
    }
    let _ = extract_p2wpkh_hash(carrier_script_pubkey)?;

    let mut preimage = Vec::with_capacity(264);
    preimage.extend_from_slice(COMMITMENT_DOMAIN_TAG);
    write_lp_bytes(&mut preimage, &[MCOA_VERSION]);
    write_lp_bytes(&mut preimage, &[StepType::Mint as u8]);
    write_lp_bytes(&mut preimage, network.canonical_tag().as_bytes());
    write_lp_bytes(&mut preimage, genesis_hash);
    write_lp_bytes(&mut preimage, &lock_outpoint.txid);
    write_lp_bytes(&mut preimage, &lock_outpoint.vout.to_be_bytes());
    write_lp_bytes(&mut preimage, &property_id.to_be_bytes());
    write_lp_bytes(&mut preimage, &amount.to_be_bytes());
    write_lp_bytes(&mut preimage, &carrier_vout.to_be_bytes());
    write_lp_bytes(&mut preimage, &carrier_value_sats.to_be_bytes());
    write_lp_bytes(&mut preimage, carrier_script_pubkey);
    write_lp_bytes(&mut preimage, &auth_outpoint.txid);
    write_lp_bytes(&mut preimage, &auth_outpoint.vout.to_be_bytes());
    write_lp_bytes(&mut preimage, &auth_block_height.to_be_bytes());
    write_lp_bytes(&mut preimage, &auth_value_sats.to_be_bytes());

    Ok(sha256(&preimage))
}

/// Compute the canonical domain-separated, length-prefixed SHA-256 commitment
/// for a **transfer** step (`StepType::Transfer`), chaining `prev_commitment`
/// and `prev_carrier_outpoint`.
#[allow(clippy::too_many_arguments)]
pub fn compute_transfer_commitment(
    network: AssetNetwork,
    genesis_hash: &[u8; 32],
    lock_outpoint: CanonicalOutpoint,
    property_id: u32,
    amount: u64,
    carrier_vout: u32,
    carrier_value_sats: u64,
    carrier_script_pubkey: &[u8],
    prev_commitment: &[u8; 32],
    prev_carrier_outpoint: CanonicalOutpoint,
) -> Result<[u8; 32], OutputAssetError> {
    if property_id == 0 {
        return Err(OutputAssetError::InvalidPropertyId(0));
    }
    if amount == 0 || amount > MAX_OMNI_AMOUNT {
        return Err(OutputAssetError::InvalidAmount(format!(
            "amount {amount} out of range 1..={MAX_OMNI_AMOUNT}"
        )));
    }
    let _ = extract_p2wpkh_hash(carrier_script_pubkey)?;

    let mut preimage = Vec::with_capacity(280);
    preimage.extend_from_slice(COMMITMENT_DOMAIN_TAG);
    write_lp_bytes(&mut preimage, &[MCOA_VERSION]);
    write_lp_bytes(&mut preimage, &[StepType::Transfer as u8]);
    write_lp_bytes(&mut preimage, network.canonical_tag().as_bytes());
    write_lp_bytes(&mut preimage, genesis_hash);
    write_lp_bytes(&mut preimage, &lock_outpoint.txid);
    write_lp_bytes(&mut preimage, &lock_outpoint.vout.to_be_bytes());
    write_lp_bytes(&mut preimage, &property_id.to_be_bytes());
    write_lp_bytes(&mut preimage, &amount.to_be_bytes());
    write_lp_bytes(&mut preimage, &carrier_vout.to_be_bytes());
    write_lp_bytes(&mut preimage, &carrier_value_sats.to_be_bytes());
    write_lp_bytes(&mut preimage, carrier_script_pubkey);
    write_lp_bytes(&mut preimage, prev_commitment);
    write_lp_bytes(&mut preimage, &prev_carrier_outpoint.txid);
    write_lp_bytes(&mut preimage, &prev_carrier_outpoint.vout.to_be_bytes());

    Ok(sha256(&preimage))
}

/// Build the 51-byte zero-value **mint** `OP_RETURN` scriptPubKey carrying
/// `"MCOA" (4B) || version (1B) || commitment (32B) || auth_block_height (4B BE) || auth_value_sats (8B BE)`.
pub fn mcoa_mint_opreturn_script(
    commitment: &[u8; 32],
    auth_block_height: u32,
    auth_value_sats: u64,
) -> Vec<u8> {
    let mut payload = [0u8; MCOA_MINT_PAYLOAD_LEN];
    payload[0..4].copy_from_slice(&MCOA_MARKER);
    payload[4] = MCOA_VERSION;
    payload[5..37].copy_from_slice(commitment);
    payload[37..41].copy_from_slice(&auth_block_height.to_be_bytes());
    payload[41..49].copy_from_slice(&auth_value_sats.to_be_bytes());
    let spk = op_return_script(&payload, true).expect("49-byte MCOA mint payload fits 83-byte relay cap");
    debug_assert_eq!(spk.len(), MCOA_MINT_SCRIPT_LEN);
    debug_assert!(spk.len() <= MAX_OP_RETURN_RELAY);
    spk
}

/// Strictly parse a canonical single-push `MCOA` v1 **mint** `OP_RETURN`
/// scriptPubKey, returning `(commitment, auth_block_height, auth_value_sats)`.
/// Fails closed if owner authorization metadata is missing, version is unknown,
/// or length/bounds are non-canonical.
pub fn parse_mcoa_mint_opreturn_script(
    script_pubkey: &[u8],
) -> Result<([u8; 32], u32, u64), OutputAssetError> {
    let Some(data) = parse_op_return_data(script_pubkey) else {
        return Err(OutputAssetError::CommitmentMismatch(
            "output 1 is not a single-push OP_RETURN script".to_string(),
        ));
    };
    if data.len() < 4 || data[0..4] != MCOA_MARKER {
        return Err(OutputAssetError::CommitmentMismatch(
            "OP_RETURN does not carry MCOA marker".to_string(),
        ));
    }
    if data.len() < 5 {
        return Err(OutputAssetError::CommitmentMismatch(
            "truncated MCOA OP_RETURN header".to_string(),
        ));
    }
    let ver = data[4];
    if ver != MCOA_VERSION {
        return Err(OutputAssetError::UnsupportedVersion(ver));
    }
    if data.len() == MCOA_PAYLOAD_LEN {
        return Err(OutputAssetError::InvalidMintAuthorization(
            "mint MCOA OP_RETURN is missing owner authorization metadata".to_string(),
        ));
    }
    if data.len() != MCOA_MINT_PAYLOAD_LEN || script_pubkey.len() != MCOA_MINT_SCRIPT_LEN {
        return Err(OutputAssetError::CommitmentMismatch(format!(
            "non-canonical MCOA mint OP_RETURN length (data={}, script={})",
            data.len(),
            script_pubkey.len()
        )));
    }
    let mut commitment = [0u8; 32];
    commitment.copy_from_slice(&data[5..37]);
    let auth_block_height = u32::from_be_bytes([data[37], data[38], data[39], data[40]]);
    let auth_value_sats = u64::from_be_bytes([
        data[41], data[42], data[43], data[44], data[45], data[46], data[47], data[48],
    ]);
    if auth_block_height == 0 {
        return Err(OutputAssetError::InvalidMintAuthorization(
            "mint auth_block_height in OP_RETURN cannot be 0".to_string(),
        ));
    }
    if auth_value_sats == 0 || auth_value_sats > MAX_MONEY_SATS {
        return Err(OutputAssetError::InvalidMintAuthorization(format!(
            "mint auth_value_sats {auth_value_sats} in OP_RETURN out of valid range"
        )));
    }
    Ok((commitment, auth_block_height, auth_value_sats))
}

/// Build the 39-byte zero-value **transfer** `OP_RETURN` scriptPubKey carrying
/// `"MCOA" (4B) || version (1B) || commitment (32B)`.
pub fn mcoa_opreturn_script(commitment: &[u8; 32]) -> Vec<u8> {
    let mut payload = [0u8; MCOA_PAYLOAD_LEN];
    payload[0..4].copy_from_slice(&MCOA_MARKER);
    payload[4] = MCOA_VERSION;
    payload[5..37].copy_from_slice(commitment);
    let spk = op_return_script(&payload, true).expect("37-byte MCOA payload fits 83-byte relay cap");
    debug_assert_eq!(spk.len(), MCOA_SCRIPT_LEN);
    debug_assert!(spk.len() <= MAX_OP_RETURN_RELAY);
    spk
}

/// Strictly parse a canonical single-push `MCOA` v1 `OP_RETURN` scriptPubKey.
/// Fails closed if the marker is `MCOA` with an unknown version or wrong length.
pub fn parse_mcoa_opreturn_script(script_pubkey: &[u8]) -> Result<[u8; 32], OutputAssetError> {
    let Some(data) = parse_op_return_data(script_pubkey) else {
        return Err(OutputAssetError::CommitmentMismatch(
            "output 1 is not a single-push OP_RETURN script".to_string(),
        ));
    };
    if data.len() < 4 || data[0..4] != MCOA_MARKER {
        return Err(OutputAssetError::CommitmentMismatch(
            "OP_RETURN does not carry MCOA marker".to_string(),
        ));
    }
    if data.len() < 5 {
        return Err(OutputAssetError::CommitmentMismatch(
            "truncated MCOA OP_RETURN header".to_string(),
        ));
    }
    let ver = data[4];
    if ver != MCOA_VERSION {
        return Err(OutputAssetError::UnsupportedVersion(ver));
    }
    if data.len() != MCOA_PAYLOAD_LEN || script_pubkey.len() != MCOA_SCRIPT_LEN {
        return Err(OutputAssetError::CommitmentMismatch(format!(
            "non-canonical MCOA OP_RETURN length (data={}, script={})",
            data.len(),
            script_pubkey.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&data[5..37]);
    Ok(out)
}

/// Return true if `script_pubkey` is an `OP_RETURN` script (`0x6a...`).
pub fn is_op_return(script_pubkey: &[u8]) -> bool {
    script_pubkey.first().copied() == Some(OP_RETURN)
}

/// Return true if `script_pubkey` is recognized as an allowed Omni destination
/// on `network` and is NOT `ExodusAddress`, matching `src/omnicore/omnicore.cpp`.
fn is_omni_reference_candidate(script_pubkey: &[u8], network: AssetNetwork) -> bool {
    match script_pubkey.len() {
        // P2PKH (skipping ExodusAddress on mainnet and testnet/regtest)
        25 if script_pubkey[0] == 0x76
            && script_pubkey[1] == 0xa9
            && script_pubkey[2] == 0x14
            && script_pubkey[23] == 0x88
            && script_pubkey[24] == 0xac =>
        {
            let pkh = &script_pubkey[3..23];
            pkh != EXODUS_MAINNET_PKH && pkh != EXODUS_TESTNET_PKH
        }
        // P2SH (recognized on every network)
        23 if script_pubkey[0] == 0xa9 && script_pubkey[1] == 0x14 && script_pubkey[22] == 0x87 => {
            true
        }
        // P2WPKH / P2WSH / P2TR: ignored on mainnet (`WITNESS_V0/V1_BLOCK = NEVER_ACTIVATED_BLOCK`),
        // recognized on testnet/signet/regtest.
        22 if script_pubkey[0] == 0x00 && script_pubkey[1] == 0x14 => {
            network != AssetNetwork::Mainnet
        }
        34 if (script_pubkey[0] == 0x00 || script_pubkey[0] == 0x51) && script_pubkey[1] == 0x20 => {
            network != AssetNetwork::Mainnet
        }
        _ => false,
    }
}

/// Identify the Omni Class B/C recipient reference `vout` using the exact rule
/// of `src/omnicore/omnicore.cpp` (`address_data` population + `changeRemoved` +
/// highest remaining `vout`).
pub fn identify_omni_class_c_reference_vout(
    outputs: &[TxOut],
    sender_script_pubkey: &[u8],
    network: AssetNetwork,
) -> Option<u32> {
    let candidates: Vec<(u32, &[u8])> = outputs
        .iter()
        .enumerate()
        .filter(|(_, txo)| is_omni_reference_candidate(&txo.script_pubkey, network))
        .map(|(idx, txo)| (idx as u32, txo.script_pubkey.as_slice()))
        .collect();

    if candidates.is_empty() {
        return None;
    }
    if candidates.len() == 1 {
        return Some(candidates[0].0);
    }

    let mut change_removed = false;
    let mut reference_vout = None;
    for (vout, spk) in candidates {
        if spk == sender_script_pubkey && !change_removed {
            change_removed = true;
        } else {
            reference_vout = Some(vout);
        }
    }
    reference_vout
}

/// Convert a [`CanonicalOutpoint`] (big-endian display txid) into a wire [`OutPoint`]
/// (little-endian internal txid).
pub fn canonical_to_wire_outpoint(op: CanonicalOutpoint) -> OutPoint {
    let mut internal = op.txid;
    internal.reverse();
    OutPoint {
        txid: internal,
        vout: op.vout,
    }
}

/// Convert a wire [`OutPoint`] (little-endian internal txid) into a [`CanonicalOutpoint`].
pub fn wire_to_canonical_outpoint(op: &OutPoint) -> CanonicalOutpoint {
    let mut display = op.txid;
    display.reverse();
    CanonicalOutpoint::new(display, op.vout)
}

/// Display-order 32-byte txid of a [`Transaction`].
pub fn tx_display_txid_bytes(tx: &Transaction) -> [u8; 32] {
    let mut id = tx.txid_bytes();
    id.reverse();
    id
}

/// Bitcoin Core standard dust floor for `script_pubkey` at 3,000 sat/kvB
/// (`540` sat for P2SH, `294` sat for P2WPKH, `546` sat for P2PKH, `330` sat for P2WSH/P2TR).
pub fn script_dust_limit_sats(script_pubkey: &[u8]) -> u64 {
    get_dust_threshold(script_pubkey, DEFAULT_DUST_RELAY_FEE_SAT_PER_KVB).max(1)
}

/// Strictly validate a raw Omni lock transaction against the recomputed
/// [`LockDescriptor`], expected `lock_vout`, `property_id`, `amount`, and the
/// Omni `sender_script_pubkey` reported by `omni_gettransaction`.
///
/// Strict lock shape accepted for the prototype:
/// - 2 or 3 outputs total;
/// - at least 1 non-coinbase input and no duplicate input outpoints;
/// - exactly one `OP_RETURN` output (zero BTC value, single-push Class C
///   `"omni" || 16-byte version-0 Type-0 SimpleSend` matching `property_id`
///   and `amount`);
/// - exactly one output paying `descriptor.lock_script_pubkey`
///   (`>= script_dust_limit_sats`, i.e. `540` sats for P2SH);
/// - at most one BTC change output, which if present MUST pay
///   `sender_script_pubkey` (`!= descriptor.lock_script_pubkey`, accepting both
///   `build_simple_send` ordering and all `3! = 6` shuffled output permutations
///   emitted by `omni_send` / `CreateFundedTransaction`, while rejecting any
///   third-party output);
/// - `identify_omni_class_c_reference_vout` uniquely resolves to `expected_lock_vout`.
pub fn validate_lock_tx(
    tx: &Transaction,
    descriptor: &LockDescriptor,
    expected_lock_vout: u32,
    expected_property_id: u32,
    expected_amount: u64,
    sender_script_pubkey: &[u8],
) -> Result<(), OutputAssetError> {
    if expected_property_id == 0 || expected_property_id != descriptor.property_id {
        return Err(OutputAssetError::PropertyIdMismatch {
            expected: descriptor.property_id,
            got: expected_property_id,
        });
    }
    if expected_amount == 0 || expected_amount > MAX_OMNI_AMOUNT {
        return Err(OutputAssetError::InvalidAmount(format!(
            "invalid expected lock amount {expected_amount}"
        )));
    }
    if tx.inputs.is_empty() {
        return Err(OutputAssetError::InvalidLockShape(
            "lock transaction has zero inputs".to_string(),
        ));
    }
    ensure_unique_non_coinbase_inputs(&tx.inputs)
        .map_err(OutputAssetError::InvalidLockShape)?;

    let out_len = tx.outputs.len();
    if out_len != 2 && out_len != 3 {
        return Err(OutputAssetError::InvalidLockShape(format!(
            "lock transaction must have 2 or 3 outputs, got {out_len}"
        )));
    }
    if sender_script_pubkey == descriptor.lock_script_pubkey {
        return Err(OutputAssetError::InvalidLockShape(
            "lock sender scriptPubKey cannot equal derived lock address".to_string(),
        ));
    }
    if !is_valid_change_script_pubkey(sender_script_pubkey) {
        return Err(OutputAssetError::InvalidLockShape(
            "lock sender scriptPubKey is not a standard non-Exodus script".to_string(),
        ));
    }

    let op_return_indices: Vec<usize> = tx
        .outputs
        .iter()
        .enumerate()
        .filter(|(_, o)| is_op_return(&o.script_pubkey))
        .map(|(i, _)| i)
        .collect();
    if op_return_indices.len() != 1 {
        return Err(OutputAssetError::InvalidLockShape(format!(
            "lock transaction must have exactly 1 OP_RETURN output, got {}",
            op_return_indices.len()
        )));
    }
    let op_ret_idx = op_return_indices[0];
    if tx.outputs[op_ret_idx].value != 0 {
        return Err(OutputAssetError::InvalidLockShape(
            "Omni Class C OP_RETURN output must have 0 satoshi value".to_string(),
        ));
    }

    // Require single-push Class C script AND confirm whole-tx reassembly matches identically.
    let single_payload = parse_omni_class_c_script(&tx.outputs[op_ret_idx].script_pubkey)
        .ok_or_else(|| {
            OutputAssetError::InvalidLockShape(
                "OP_RETURN is not a canonical single-push Omni Class C payload".to_string(),
            )
        })?;
    let (extracted_vout, reassembled) = extract_tx_omni_class_c_payload(tx).ok_or_else(|| {
        OutputAssetError::InvalidLockShape("missing Omni Class C payload".to_string())
    })?;
    if extracted_vout != op_ret_idx || reassembled.as_slice() != single_payload {
        return Err(OutputAssetError::InvalidLockShape(
            "ambiguous or multi-push Omni Class C payload".to_string(),
        ));
    }
    // Version-0 Type-0 SimpleSend is fixed 16 bytes (`ver:u16=0 || type:u16=0 || prop:u32 || amt:u64`).
    if single_payload.len() != 16 {
        return Err(OutputAssetError::InvalidLockShape(format!(
            "version-0 SimpleSend payload must be exactly 16 bytes, got {}",
            single_payload.len()
        )));
    }
    match OmniPayload::decode(single_payload) {
        Ok(OmniPayload::SimpleSend {
            property_id,
            amount,
        }) => {
            if property_id != expected_property_id {
                return Err(OutputAssetError::PropertyIdMismatch {
                    expected: expected_property_id,
                    got: property_id,
                });
            }
            if amount != expected_amount {
                return Err(OutputAssetError::AmountMismatch {
                    expected: expected_amount,
                    got: amount,
                });
            }
        }
        Ok(other) => {
            return Err(OutputAssetError::InvalidLockShape(format!(
                "expected version-0 SimpleSend payload, got {other:?}"
            )));
        }
        Err(e) => {
            return Err(OutputAssetError::InvalidLockShape(format!(
                "failed to decode Omni payload: {e}"
            )));
        }
    }

    let lock_indices: Vec<usize> = tx
        .outputs
        .iter()
        .enumerate()
        .filter(|(_, o)| o.script_pubkey == descriptor.lock_script_pubkey)
        .map(|(i, _)| i)
        .collect();
    if lock_indices.len() != 1 {
        return Err(OutputAssetError::InvalidLockShape(format!(
            "lock transaction must have exactly 1 output to derived lock address, got {}",
            lock_indices.len()
        )));
    }
    let lock_idx = lock_indices[0];
    if expected_lock_vout != lock_idx as u32 {
        return Err(OutputAssetError::InvalidLockShape(format!(
            "proof lock_vout {expected_lock_vout} does not match actual lock output index {lock_idx}"
        )));
    }
    let lock_dust = script_dust_limit_sats(&descriptor.lock_script_pubkey);
    if tx.outputs[lock_idx].value < lock_dust || tx.outputs[lock_idx].value > MAX_MONEY_SATS {
        return Err(OutputAssetError::InvalidLockShape(format!(
            "lock reference output value {} sat is out of non-dust range ({lock_dust}..={MAX_MONEY_SATS} sat)",
            tx.outputs[lock_idx].value
        )));
    }

    if out_len == 3 {
        let change_idx = (0..3)
            .find(|&i| i != op_ret_idx && i != lock_idx)
            .expect("third index exists");
        let change_out = &tx.outputs[change_idx];
        if change_out.value == 0 || change_out.script_pubkey != sender_script_pubkey {
            return Err(OutputAssetError::InvalidLockShape(
                "third output in lock transaction is not BTC change back to the Omni sender"
                    .to_string(),
            ));
        }
    }

    let resolved_ref =
        identify_omni_class_c_reference_vout(&tx.outputs, sender_script_pubkey, descriptor.network);
    if resolved_ref != Some(expected_lock_vout) {
        return Err(OutputAssetError::InvalidLockShape(format!(
            "Omni Class C reference rules resolved vout {resolved_ref:?}, expected Some({expected_lock_vout})"
        )));
    }

    Ok(())
}

fn ensure_unique_non_coinbase_inputs(inputs: &[TxIn]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for inp in inputs {
        if inp.previous_output.txid == [0u8; 32] && inp.previous_output.vout == u32::MAX {
            return Err("coinbase input is forbidden".to_string());
        }
        if !seen.insert((inp.previous_output.txid, inp.previous_output.vout)) {
            return Err("duplicate transaction input outpoint".to_string());
        }
    }
    Ok(())
}

/// Verified fields extracted from a signed, owner-authorized mint transaction.
///
/// Note: full on-chain verification ALSO verifies through [`crate::rpc_verify`]
/// that `auth_outpoint` exists in the merkle-checked active-chain block at
/// `auth_block_height` prior to the mint transaction, pays
/// `descriptor.initial_owner_script_pubkey`, and has exact value `auth_value_sats`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedMint {
    pub txid: [u8; 32],
    pub carrier_outpoint: CanonicalOutpoint,
    pub carrier_value_sats: u64,
    pub carrier_script_pubkey: Vec<u8>,
    pub commitment: [u8; 32],
    pub auth_outpoint: CanonicalOutpoint,
    pub auth_block_height: u32,
    pub auth_value_sats: u64,
}

/// Validate the structural shape and `MCOA` commitment of a mint transaction
/// (before or after signing). Does NOT check `input 0`'s witness signature and
/// MUST NOT be used on its own to accept a mint; callers validating a mint MUST
/// call [`validate_mint_tx`] (plus active-chain prevout verification in
/// [`crate::rpc_verify`]).
fn validate_unsigned_mint_tx(
    tx: &Transaction,
    descriptor: &LockDescriptor,
    lock_outpoint: CanonicalOutpoint,
    amount: u64,
) -> Result<ValidatedMint, OutputAssetError> {
    if tx.inputs.is_empty() || tx.inputs.len() > MAX_MINT_INPUTS {
        return Err(OutputAssetError::InvalidMintShape(format!(
            "mint transaction must have 1..={MAX_MINT_INPUTS} inputs, got {}",
            tx.inputs.len()
        )));
    }
    ensure_unique_non_coinbase_inputs(&tx.inputs)
        .map_err(OutputAssetError::InvalidMintShape)?;

    if tx.outputs.len() != 2 && tx.outputs.len() != 3 {
        return Err(OutputAssetError::InvalidMintShape(format!(
            "mint transaction must have 2 or 3 outputs, got {}",
            tx.outputs.len()
        )));
    }

    let carrier = &tx.outputs[0];
    let _ = extract_p2wpkh_hash(&carrier.script_pubkey)?;
    if carrier.script_pubkey != descriptor.initial_owner_script_pubkey {
        return Err(OutputAssetError::InvalidMintShape(
            "mint output 0 scriptPubKey does not match initial owner committed in lock address"
                .to_string(),
        ));
    }
    if carrier.value < DUST_LIMIT_SATS || carrier.value > MAX_MONEY_SATS {
        return Err(OutputAssetError::InvalidMintShape(format!(
            "mint output 0 carrier BTC value {} sat out of range",
            carrier.value
        )));
    }

    let commit_out = &tx.outputs[1];
    if commit_out.value != 0 {
        return Err(OutputAssetError::InvalidMintShape(
            "mint output 1 commitment OP_RETURN must have 0 satoshi value".to_string(),
        ));
    }
    let (observed_commitment, auth_block_height, auth_value_sats) =
        parse_mcoa_mint_opreturn_script(&commit_out.script_pubkey)?;

    if tx.outputs.len() == 3 {
        let change_out = &tx.outputs[2];
        if is_op_return(&change_out.script_pubkey)
            || !is_valid_change_script_pubkey(&change_out.script_pubkey)
        {
            return Err(OutputAssetError::InvalidMintShape(
                "mint output 2 must be a standard spendable BTC change script (duplicate OP_RETURN refused)"
                    .to_string(),
            ));
        }
        if change_out.value < DUST_LIMIT_SATS {
            return Err(OutputAssetError::InvalidMintShape(format!(
                "mint output 2 change {} sat is below dust ({DUST_LIMIT_SATS} sat)",
                change_out.value
            )));
        }
    }

    let auth_outpoint = wire_to_canonical_outpoint(&tx.inputs[0].previous_output);
    let expected_commitment = compute_mint_commitment(
        descriptor.network,
        &descriptor.genesis_hash,
        lock_outpoint,
        descriptor.property_id,
        amount,
        0,
        carrier.value,
        &carrier.script_pubkey,
        auth_outpoint,
        auth_block_height,
        auth_value_sats,
    )?;
    if observed_commitment != expected_commitment {
        return Err(OutputAssetError::CommitmentMismatch(format!(
            "mint commitment {} != expected {}",
            hex::encode(&observed_commitment),
            hex::encode(&expected_commitment)
        )));
    }

    let txid = tx_display_txid_bytes(tx);
    Ok(ValidatedMint {
        txid,
        carrier_outpoint: CanonicalOutpoint::new(txid, 0),
        carrier_value_sats: carrier.value,
        carrier_script_pubkey: carrier.script_pubkey.clone(),
        commitment: expected_commitment,
        auth_outpoint,
        auth_block_height,
        auth_value_sats,
    })
}

/// Cryptographically verify a BIP-143 `SIGHASH_ALL` (`0x01`) P2WPKH witness on
/// `tx.inputs[input_index]` against `expected_pubkey_hash` and `prevout_value_sats`.
fn verify_p2wpkh_sighash_all_witness(
    tx: &Transaction,
    input_index: usize,
    expected_pubkey_hash: &[u8; 20],
    prevout_value_sats: u64,
    context_label: &str,
) -> Result<(), String> {
    let inp = tx
        .inputs
        .get(input_index)
        .ok_or_else(|| format!("{context_label} input {input_index} missing"))?;
    if inp.witness.len() != 2 {
        return Err(format!(
            "P2WPKH witness must have exactly 2 items, got {}",
            inp.witness.len()
        ));
    }
    let sig_with_hashtype = &inp.witness[0];
    let pubkey_bytes = &inp.witness[1];
    if pubkey_bytes.len() != 33 {
        return Err(format!(
            "P2WPKH witness pubkey must be 33-byte compressed SEC1, got {} bytes",
            pubkey_bytes.len()
        ));
    }
    let mut pk33 = [0u8; 33];
    pk33.copy_from_slice(pubkey_bytes);
    validate_compressed_pubkey(&pk33)?;
    if hash160(&pk33) != *expected_pubkey_hash {
        return Err(format!(
            "witness public key HASH160 does not match expected {context_label} P2WPKH scriptPubKey"
        ));
    }

    if sig_with_hashtype.len() < 9 || sig_with_hashtype.len() > 73 {
        return Err(format!(
            "invalid witness signature length {}",
            sig_with_hashtype.len()
        ));
    }
    let (&hashtype, der) = sig_with_hashtype
        .split_last()
        .expect("checked sig_with_hashtype.len() >= 9");
    if hashtype as u32 != SIGHASH_ALL {
        return Err(format!(
            "{context_label} signature must use SIGHASH_ALL (0x01), got 0x{hashtype:02x}"
        ));
    }
    let sighash =
        try_bip143_p2wpkh_sighash(tx, input_index, expected_pubkey_hash, prevout_value_sats)?;
    let sig_ok = verify_ecdsa_der(&pk33, &sighash, der)?;
    if !sig_ok {
        return Err(format!(
            "ECDSA signature verification failed against {context_label}"
        ));
    }
    Ok(())
}

/// Strictly validate a signed, owner-authorized mint transaction for
/// `(descriptor, lock_outpoint, amount)`:
/// - `1..=MAX_MINT_INPUTS` non-coinbase unique inputs;
/// - `input 0` spends a P2WPKH UTXO controlled by `descriptor.initial_owner_pubkey_hash`
///   with empty `scriptSig` and a valid 2-item BIP-143 `SIGHASH_ALL` (`0x01`)
///   ECDSA witness over `auth_value_sats`, binding all inputs and all outputs
///   (including the exact `carrier_value_sats` and the `MCOA` mint commitment
///   for this exact `lock_outpoint`);
/// - strict mint outputs:
///   - `output 0`: P2WPKH carrier paying `descriptor.initial_owner_script_pubkey` (`>= 546` sats),
///   - `output 1`: zero-value 51-byte `MCOA` v1 mint `OP_RETURN` matching [`compute_mint_commitment`],
///   - optional `output 2`: non-dust standard spendable BTC change (never `OP_RETURN`).
pub fn validate_mint_tx(
    tx: &Transaction,
    descriptor: &LockDescriptor,
    lock_outpoint: CanonicalOutpoint,
    amount: u64,
) -> Result<ValidatedMint, OutputAssetError> {
    let vmint = validate_unsigned_mint_tx(tx, descriptor, lock_outpoint, amount)?;
    if !tx.inputs[0].script_sig.is_empty() {
        return Err(OutputAssetError::InvalidMintAuthorization(
            "mint input 0 P2WPKH authorization spend must have empty scriptSig".to_string(),
        ));
    }
    verify_p2wpkh_sighash_all_witness(
        tx,
        0,
        &descriptor.initial_owner_pubkey_hash,
        vmint.auth_value_sats,
        "initial owner",
    )
    .map_err(OutputAssetError::InvalidMintAuthorization)?;
    Ok(vmint)
}

/// Verified fields extracted from a valid transfer transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedTransfer {
    pub txid: [u8; 32],
    pub carrier_outpoint: CanonicalOutpoint,
    pub carrier_value_sats: u64,
    pub carrier_script_pubkey: Vec<u8>,
    pub commitment: [u8; 32],
}

/// Strictly validate a signed transfer transaction against the previous carrier
/// and previous commitment, including cryptographic BIP-143 `SIGHASH_ALL`
/// P2WPKH witness ECDSA verification:
/// - `tx.inputs.len() == 1` (extra inputs rejected);
/// - `tx.inputs[0].previous_output == prev_carrier_outpoint`;
/// - `tx.inputs[0].script_sig.is_empty()`;
/// - `tx.outputs.len() == 2`:
///   - `output 0`: new P2WPKH carrier (`546 <= value < prev_carrier_value_sats`),
///   - `output 1`: zero-value `MCOA` v1 commitment matching [`compute_transfer_commitment`];
/// - `tx.inputs[0].witness == [der_sig || SIGHASH_ALL (0x01), compressed_pubkey_33]`
///   where `HASH160(compressed_pubkey_33)` matches `prev_carrier_script_pubkey` and
///   `verify_ecdsa_der` passes over `try_bip143_p2wpkh_sighash`.
#[allow(clippy::too_many_arguments)]
pub fn validate_transfer_tx(
    tx: &Transaction,
    network: AssetNetwork,
    genesis_hash: &[u8; 32],
    lock_outpoint: CanonicalOutpoint,
    property_id: u32,
    amount: u64,
    prev_carrier_outpoint: CanonicalOutpoint,
    prev_carrier_value_sats: u64,
    prev_carrier_script_pubkey: &[u8],
    prev_commitment: &[u8; 32],
) -> Result<ValidatedTransfer, OutputAssetError> {
    let prev_pkh = extract_p2wpkh_hash(prev_carrier_script_pubkey)?;

    if tx.inputs.len() != 1 {
        return Err(OutputAssetError::InvalidTransferShape(format!(
            "transfer transaction must have exactly 1 input (the current carrier), got {}",
            tx.inputs.len()
        )));
    }
    let inp = &tx.inputs[0];
    let spent_op = wire_to_canonical_outpoint(&inp.previous_output);
    if spent_op != prev_carrier_outpoint {
        return Err(OutputAssetError::WrongPreviousCarrier {
            expected: prev_carrier_outpoint.to_canonical_string(),
            got: spent_op.to_canonical_string(),
        });
    }
    if !inp.script_sig.is_empty() {
        return Err(OutputAssetError::InvalidTransferShape(
            "P2WPKH carrier spend must have empty scriptSig".to_string(),
        ));
    }

    if tx.outputs.len() != 2 {
        return Err(OutputAssetError::InvalidTransferShape(format!(
            "transfer transaction must have exactly 2 outputs (carrier + commitment), got {}",
            tx.outputs.len()
        )));
    }

    let new_carrier = &tx.outputs[0];
    let _ = extract_p2wpkh_hash(&new_carrier.script_pubkey)?;
    if new_carrier.value < DUST_LIMIT_SATS {
        return Err(OutputAssetError::InvalidTransferShape(format!(
            "new carrier output value {} sat is below dust ({DUST_LIMIT_SATS} sat)",
            new_carrier.value
        )));
    }
    if new_carrier.value >= prev_carrier_value_sats {
        return Err(OutputAssetError::InvalidTransferShape(format!(
            "new carrier value {} sat must be strictly less than previous carrier {} sat to pay miner fee",
            new_carrier.value, prev_carrier_value_sats
        )));
    }

    let commit_out = &tx.outputs[1];
    if commit_out.value != 0 {
        return Err(OutputAssetError::InvalidTransferShape(
            "transfer output 1 commitment OP_RETURN must have 0 satoshi value".to_string(),
        ));
    }
    let observed_commitment = parse_mcoa_opreturn_script(&commit_out.script_pubkey)?;
    let expected_commitment = compute_transfer_commitment(
        network,
        genesis_hash,
        lock_outpoint,
        property_id,
        amount,
        0,
        new_carrier.value,
        &new_carrier.script_pubkey,
        prev_commitment,
        prev_carrier_outpoint,
    )?;
    if observed_commitment != expected_commitment {
        return Err(OutputAssetError::CommitmentMismatch(format!(
            "transfer commitment {} != expected {}",
            hex::encode(&observed_commitment),
            hex::encode(&expected_commitment)
        )));
    }

    // Cryptographically verify P2WPKH witness ownership (`SIGHASH_ALL` required).
    verify_p2wpkh_sighash_all_witness(
        tx,
        0,
        &prev_pkh,
        prev_carrier_value_sats,
        "previous carrier",
    )
    .map_err(OutputAssetError::InvalidWitnessSignature)?;

    let txid = tx_display_txid_bytes(tx);
    Ok(ValidatedTransfer {
        txid,
        carrier_outpoint: CanonicalOutpoint::new(txid, 0),
        carrier_value_sats: new_carrier.value,
        carrier_script_pubkey: new_carrier.script_pubkey.clone(),
        commitment: expected_commitment,
    })
}

/// Construct an unsigned ordinary Class C version-0 SimpleSend lock transaction
/// via `mastercoin_tx::build_simple_send` (ready for `signrawtransactionwithwallet`).
#[allow(clippy::too_many_arguments)]
pub fn build_unsigned_lock_tx(
    descriptor: &LockDescriptor,
    amount: u64,
    sender_outpoint: CanonicalOutpoint,
    sender_value_sats: u64,
    sender_kind: SpendingKind,
    change_address: Address,
    fee_rate_sat_vb: u64,
) -> Result<BuiltTransaction, OutputAssetError> {
    if amount == 0 || amount > MAX_OMNI_AMOUNT {
        return Err(OutputAssetError::InvalidAmount(format!(
            "lock amount {amount} out of range 1..={MAX_OMNI_AMOUNT}"
        )));
    }
    let req = BuildSimpleSendRequest {
        property_id: descriptor.property_id,
        amount,
        recipient: descriptor.lock_address.clone(),
        sender_inputs: vec![UtxoInput {
            outpoint: canonical_to_wire_outpoint(sender_outpoint),
            value_sats: sender_value_sats,
            kind: sender_kind,
            secret_key: None,
        }],
        fee_inputs: Vec::new(),
        change_address,
        fee_rate_sat_vb,
        min_relay_fee_sat_kvb: BuildSimpleSendRequest::default_min_relay_fee(),
        reference_amount_sats: None,
    };
    build_simple_send(&req).map_err(OutputAssetError::Wire)
}

/// Construct an unsigned strict owner-authorized mint transaction (`input 0` =
/// initial owner's confirmed P2WPKH UTXO at `funding_block_height`, `output 0` =
/// P2WPKH carrier, `output 1` = 51-byte `MCOA` v1 mint `OP_RETURN`, optional
/// `output 2` = BTC change).
/// Returns `(unsigned_tx, commitment)`.
#[allow(clippy::too_many_arguments)]
pub fn build_unsigned_mint_tx(
    descriptor: &LockDescriptor,
    lock_outpoint: CanonicalOutpoint,
    amount: u64,
    funding_outpoint: CanonicalOutpoint,
    funding_block_height: u32,
    funding_value_sats: u64,
    carrier_value_sats: u64,
    fee_sats: u64,
    change_script_pubkey: &[u8],
) -> Result<(Transaction, [u8; 32]), OutputAssetError> {
    if funding_block_height == 0 {
        return Err(OutputAssetError::InvalidMintAuthorization(
            "funding_block_height must be >= 1".to_string(),
        ));
    }
    if carrier_value_sats < DUST_LIMIT_SATS {
        return Err(OutputAssetError::InvalidMintShape(format!(
            "carrier_value_sats {carrier_value_sats} < dust ({DUST_LIMIT_SATS})"
        )));
    }
    if fee_sats == 0 {
        return Err(OutputAssetError::InvalidMintShape(
            "mint fee_sats must be >= 1".to_string(),
        ));
    }
    if !is_valid_change_script_pubkey(change_script_pubkey) {
        return Err(OutputAssetError::InvalidMintShape(
            "change_script_pubkey is not a standard spendable non-Exodus script".to_string(),
        ));
    }
    let needed = carrier_value_sats
        .checked_add(fee_sats)
        .ok_or_else(|| OutputAssetError::InvalidMintShape("mint value overflow".to_string()))?;
    if funding_value_sats < needed || funding_value_sats > MAX_MONEY_SATS {
        return Err(OutputAssetError::InvalidMintShape(format!(
            "insufficient funding UTXO: have {funding_value_sats} sat, need {needed} sat"
        )));
    }

    let commitment = compute_mint_commitment(
        descriptor.network,
        &descriptor.genesis_hash,
        lock_outpoint,
        descriptor.property_id,
        amount,
        0,
        carrier_value_sats,
        &descriptor.initial_owner_script_pubkey,
        funding_outpoint,
        funding_block_height,
        funding_value_sats,
    )?;

    let mut outputs = vec![
        TxOut {
            value: carrier_value_sats,
            script_pubkey: descriptor.initial_owner_script_pubkey.clone(),
        },
        TxOut {
            value: 0,
            script_pubkey: mcoa_mint_opreturn_script(
                &commitment,
                funding_block_height,
                funding_value_sats,
            ),
        },
    ];
    let remainder = funding_value_sats - needed;
    if remainder >= DUST_LIMIT_SATS {
        outputs.push(TxOut {
            value: remainder,
            script_pubkey: change_script_pubkey.to_vec(),
        });
    }

    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: canonical_to_wire_outpoint(funding_outpoint),
            script_sig: Vec::new(),
            sequence: DEFAULT_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs,
        lock_time: 0,
    };

    // Self-check our unsigned mint transaction shape & commitment before returning.
    let _ = validate_unsigned_mint_tx(&tx, descriptor, lock_outpoint, amount)?;
    Ok((tx, commitment))
}

/// Construct an unsigned strict 1-in-2-out transfer transaction spending the
/// current carrier into `next_owner_p2wpkh_spk` (`new_value = prev_value - fee_sats`).
/// Returns `(unsigned_tx, new_carrier_value_sats, commitment)`.
#[allow(clippy::too_many_arguments)]
pub fn build_unsigned_transfer_tx(
    network: AssetNetwork,
    genesis_hash: &[u8; 32],
    lock_outpoint: CanonicalOutpoint,
    property_id: u32,
    amount: u64,
    prev_carrier_outpoint: CanonicalOutpoint,
    prev_carrier_value_sats: u64,
    prev_commitment: &[u8; 32],
    next_owner_p2wpkh_spk: &[u8],
    fee_sats: u64,
) -> Result<(Transaction, u64, [u8; 32]), OutputAssetError> {
    let _ = extract_p2wpkh_hash(next_owner_p2wpkh_spk)?;
    if fee_sats == 0 {
        return Err(OutputAssetError::InvalidTransferShape(
            "transfer fee_sats must be >= 1".to_string(),
        ));
    }
    let new_carrier_value_sats = prev_carrier_value_sats
        .checked_sub(fee_sats)
        .ok_or_else(|| {
            OutputAssetError::InvalidTransferShape(format!(
                "carrier value {prev_carrier_value_sats} sat cannot cover fee {fee_sats} sat"
            ))
        })?;
    if new_carrier_value_sats < DUST_LIMIT_SATS {
        return Err(OutputAssetError::InvalidTransferShape(format!(
            "remaining carrier value {new_carrier_value_sats} sat would fall below dust ({DUST_LIMIT_SATS} sat)"
        )));
    }

    let commitment = compute_transfer_commitment(
        network,
        genesis_hash,
        lock_outpoint,
        property_id,
        amount,
        0,
        new_carrier_value_sats,
        next_owner_p2wpkh_spk,
        prev_commitment,
        prev_carrier_outpoint,
    )?;

    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn {
            previous_output: canonical_to_wire_outpoint(prev_carrier_outpoint),
            script_sig: Vec::new(),
            sequence: DEFAULT_SEQUENCE,
            witness: Vec::new(),
        }],
        outputs: vec![
            TxOut {
                value: new_carrier_value_sats,
                script_pubkey: next_owner_p2wpkh_spk.to_vec(),
            },
            TxOut {
                value: 0,
                script_pubkey: mcoa_opreturn_script(&commitment),
            },
        ],
        lock_time: 0,
    };

    Ok((tx, new_carrier_value_sats, commitment))
}

// ---------------------------------------------------------------------------
// Proof chain data structure & canonical binary codec
// ---------------------------------------------------------------------------

/// One confirmed mint or transfer step recorded in an [`AssetProof`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProofStep {
    pub step_type: StepType,
    /// Display-order 32-byte transaction ID.
    pub txid: [u8; 32],
    pub block_height: u32,
    /// Display-order 32-byte confirming block hash.
    pub block_hash: [u8; 32],
    /// Must equal `(txid, 0)`.
    pub carrier_outpoint: CanonicalOutpoint,
    pub carrier_value_sats: u64,
    /// 22-byte P2WPKH `scriptPubKey`.
    pub carrier_script_pubkey: Vec<u8>,
    pub commitment: [u8; 32],
}

/// Complete portable proof chain from the confirmed Omni L1 lock through every
/// mint and transfer up to the current owner's unspent P2WPKH carrier UTXO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetProof {
    pub version: u8,
    pub network: AssetNetwork,
    /// Display-order 32-byte Bitcoin genesis block hash.
    pub genesis_hash: [u8; 32],
    pub lock_outpoint: CanonicalOutpoint,
    pub lock_block_height: u32,
    /// Display-order 32-byte confirming block hash of the lock transaction.
    pub lock_block_hash: [u8; 32],
    pub property_id: u32,
    pub amount: u64,
    /// 22-byte P2WPKH `scriptPubKey` of the initial owner committed in the lock address.
    pub initial_owner_script_pubkey: Vec<u8>,
    /// Ordered steps: `steps[0]` is `StepType::Mint`, `steps[1..]` are `StepType::Transfer`.
    pub steps: Vec<ProofStep>,
}

/// Minimum encoded byte size of one [`ProofStep`]:
/// `1 (type) + 32 (txid) + 4 (height) + 32 (bhash) + 36 (outpoint) + 8 (value) + 1+22 (spk) + 32 (commit)` = 168 bytes.
const MIN_ENCODED_STEP_BYTES: usize = 168;

impl AssetProof {
    /// Return the final (current) [`ProofStep`].
    pub fn current_step(&self) -> Result<&ProofStep, OutputAssetError> {
        self.steps
            .last()
            .ok_or_else(|| OutputAssetError::NonCanonicalProof("proof has zero steps".to_string()))
    }

    /// Validate structural invariants of `self` before encoding or after decoding.
    pub fn validate_structure(&self) -> Result<(), OutputAssetError> {
        if self.version != PROOF_VERSION {
            return Err(OutputAssetError::UnsupportedVersion(self.version));
        }
        if self.property_id == 0 {
            return Err(OutputAssetError::InvalidPropertyId(0));
        }
        if self.amount == 0 || self.amount > MAX_OMNI_AMOUNT {
            return Err(OutputAssetError::InvalidAmount(format!(
                "proof amount {} out of range 1..={MAX_OMNI_AMOUNT}",
                self.amount
            )));
        }
        let _ = extract_p2wpkh_hash(&self.initial_owner_script_pubkey)?;
        if self.steps.is_empty() {
            return Err(OutputAssetError::NonCanonicalProof(
                "proof must contain at least 1 step (mint)".to_string(),
            ));
        }
        if self.steps.len() > MAX_PROOF_STEPS {
            return Err(OutputAssetError::NonCanonicalProof(format!(
                "proof step count {} exceeds MAX_PROOF_STEPS ({MAX_PROOF_STEPS})",
                self.steps.len()
            )));
        }

        for (idx, step) in self.steps.iter().enumerate() {
            let expected_kind = if idx == 0 {
                StepType::Mint
            } else {
                StepType::Transfer
            };
            if step.step_type != expected_kind {
                return Err(OutputAssetError::NonCanonicalProof(format!(
                    "step[{idx}] must be {expected_kind:?}, got {:?}",
                    step.step_type
                )));
            }
            if step.carrier_outpoint.txid != step.txid || step.carrier_outpoint.vout != 0 {
                return Err(OutputAssetError::NonCanonicalProof(format!(
                    "step[{idx}] carrier_outpoint must equal (step.txid, 0)"
                )));
            }
            if step.carrier_value_sats < DUST_LIMIT_SATS
                || step.carrier_value_sats > MAX_MONEY_SATS
            {
                return Err(OutputAssetError::NonCanonicalProof(format!(
                    "step[{idx}] carrier_value_sats {} out of range",
                    step.carrier_value_sats
                )));
            }
            let _ = extract_p2wpkh_hash(&step.carrier_script_pubkey)?;
            if idx == 0 && step.carrier_script_pubkey != self.initial_owner_script_pubkey {
                return Err(OutputAssetError::NonCanonicalProof(
                    "mint step carrier_script_pubkey must match initial_owner_script_pubkey"
                        .to_string(),
                ));
            }
            if idx > 0 {
                let prev = &self.steps[idx - 1];
                if step.carrier_value_sats >= prev.carrier_value_sats {
                    return Err(OutputAssetError::NonCanonicalProof(format!(
                        "step[{idx}] carrier value {} sat must be < previous step {} sat",
                        step.carrier_value_sats, prev.carrier_value_sats
                    )));
                }
                if step.block_height < prev.block_height {
                    return Err(OutputAssetError::OutOfChainOrder(format!(
                        "step[{idx}] height {} < step[{}] height {}",
                        step.block_height,
                        idx - 1,
                        prev.block_height
                    )));
                }
            } else if step.block_height < self.lock_block_height {
                return Err(OutputAssetError::OutOfChainOrder(format!(
                    "mint height {} < lock height {}",
                    step.block_height, self.lock_block_height
                )));
            }
        }
        Ok(())
    }

    /// Serialize to canonical binary bytes (`<= MAX_PROOF_BYTES`).
    pub fn encode(&self) -> Result<Vec<u8>, OutputAssetError> {
        self.validate_structure()?;
        let mut out = Vec::with_capacity(140 + self.steps.len() * MIN_ENCODED_STEP_BYTES);
        out.extend_from_slice(&PROOF_MAGIC);
        out.push(self.version);

        let net_bytes = self.network.canonical_tag().as_bytes();
        write_compact_size(&mut out, net_bytes.len());
        out.extend_from_slice(net_bytes);

        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.lock_outpoint.to_bytes());
        out.extend_from_slice(&self.lock_block_height.to_be_bytes());
        out.extend_from_slice(&self.lock_block_hash);
        out.extend_from_slice(&self.property_id.to_be_bytes());
        out.extend_from_slice(&self.amount.to_be_bytes());

        write_compact_size(&mut out, self.initial_owner_script_pubkey.len());
        out.extend_from_slice(&self.initial_owner_script_pubkey);

        write_compact_size(&mut out, self.steps.len());
        for step in &self.steps {
            out.push(step.step_type as u8);
            out.extend_from_slice(&step.txid);
            out.extend_from_slice(&step.block_height.to_be_bytes());
            out.extend_from_slice(&step.block_hash);
            out.extend_from_slice(&step.carrier_outpoint.to_bytes());
            out.extend_from_slice(&step.carrier_value_sats.to_be_bytes());
            write_compact_size(&mut out, step.carrier_script_pubkey.len());
            out.extend_from_slice(&step.carrier_script_pubkey);
            out.extend_from_slice(&step.commitment);
        }

        if out.len() > MAX_PROOF_BYTES {
            return Err(OutputAssetError::ProofTooLarge {
                size: out.len(),
                max: MAX_PROOF_BYTES,
            });
        }
        Ok(out)
    }

    /// Decode and strictly validate canonical proof bytes. Rejects oversized
    /// inputs, unknown versions, non-canonical `CompactSize` varints, invalid
    /// scripts/outpoints, and any trailing bytes.
    pub fn decode(data: &[u8]) -> Result<Self, OutputAssetError> {
        if data.len() > MAX_PROOF_BYTES {
            return Err(OutputAssetError::ProofTooLarge {
                size: data.len(),
                max: MAX_PROOF_BYTES,
            });
        }
        let mut pos = 0usize;
        let magic = take_bytes(data, &mut pos, PROOF_MAGIC.len())?;
        if magic != PROOF_MAGIC {
            return Err(OutputAssetError::NonCanonicalProof(
                "bad proof magic header".to_string(),
            ));
        }
        let version = take_bytes(data, &mut pos, 1)?[0];
        if version != PROOF_VERSION {
            return Err(OutputAssetError::UnsupportedVersion(version));
        }

        let net_len = read_cs_strict(data, &mut pos)?;
        if net_len == 0 || net_len > 16 {
            return Err(OutputAssetError::NonCanonicalProof(format!(
                "invalid network tag length {net_len}"
            )));
        }
        let net_slice = take_bytes(data, &mut pos, net_len)?;
        let net_str = std::str::from_utf8(net_slice).map_err(|_| {
            OutputAssetError::NonCanonicalProof("non-UTF8 network tag".to_string())
        })?;
        let network = AssetNetwork::from_chain_tag(net_str)?;

        let genesis_hash = take_array32(data, &mut pos)?;
        let lock_op_bytes = take_bytes(data, &mut pos, CanonicalOutpoint::ENCODED_LEN)?;
        let lock_outpoint = CanonicalOutpoint::from_bytes(lock_op_bytes)
            .map_err(|e| OutputAssetError::NonCanonicalProof(e.to_string()))?;
        let lock_block_height = take_u32_be(data, &mut pos)?;
        let lock_block_hash = take_array32(data, &mut pos)?;
        let property_id = take_u32_be(data, &mut pos)?;
        let amount = take_u64_be(data, &mut pos)?;

        let owner_spk_len = read_cs_strict(data, &mut pos)?;
        if owner_spk_len != 22 {
            return Err(OutputAssetError::InvalidOwnerScript(format!(
                "initial_owner_script_pubkey must be 22 bytes, got {owner_spk_len}"
            )));
        }
        let initial_owner_script_pubkey = take_bytes(data, &mut pos, owner_spk_len)?.to_vec();

        let step_count = read_cs_strict(data, &mut pos)?;
        if step_count == 0 || step_count > MAX_PROOF_STEPS {
            return Err(OutputAssetError::NonCanonicalProof(format!(
                "invalid proof step_count {step_count}"
            )));
        }
        if step_count > (data.len() - pos) / MIN_ENCODED_STEP_BYTES {
            return Err(OutputAssetError::NonCanonicalProof(
                "truncated proof steps".to_string(),
            ));
        }

        let mut steps = Vec::with_capacity(step_count);
        for _ in 0..step_count {
            let step_type = StepType::from_u8(take_bytes(data, &mut pos, 1)?[0])?;
            let txid = take_array32(data, &mut pos)?;
            let block_height = take_u32_be(data, &mut pos)?;
            let block_hash = take_array32(data, &mut pos)?;
            let carrier_op_bytes = take_bytes(data, &mut pos, CanonicalOutpoint::ENCODED_LEN)?;
            let carrier_outpoint = CanonicalOutpoint::from_bytes(carrier_op_bytes)
                .map_err(|e| OutputAssetError::NonCanonicalProof(e.to_string()))?;
            let carrier_value_sats = take_u64_be(data, &mut pos)?;
            let spk_len = read_cs_strict(data, &mut pos)?;
            if spk_len != 22 {
                return Err(OutputAssetError::InvalidOwnerScript(format!(
                    "step carrier_script_pubkey must be 22 bytes, got {spk_len}"
                )));
            }
            let carrier_script_pubkey = take_bytes(data, &mut pos, spk_len)?.to_vec();
            let commitment = take_array32(data, &mut pos)?;

            steps.push(ProofStep {
                step_type,
                txid,
                block_height,
                block_hash,
                carrier_outpoint,
                carrier_value_sats,
                carrier_script_pubkey,
                commitment,
            });
        }

        if pos != data.len() {
            return Err(OutputAssetError::TrailingBytes(data.len() - pos));
        }

        let proof = Self {
            version,
            network,
            genesis_hash,
            lock_outpoint,
            lock_block_height,
            lock_block_hash,
            property_id,
            amount,
            initial_owner_script_pubkey,
            steps,
        };
        proof.validate_structure()?;

        // Confirm byte-exact round-trip canonicality.
        if proof.encode()? != data {
            return Err(OutputAssetError::NonCanonicalProof(
                "decoded proof did not re-encode identically".to_string(),
            ));
        }
        Ok(proof)
    }

    /// Read a proof file safely, enforcing [`MAX_PROOF_BYTES`] via filesystem
    /// metadata before allocating.
    pub fn read_from_file(path: &Path) -> Result<Self, OutputAssetError> {
        let meta = fs::metadata(path)
            .map_err(|e| OutputAssetError::Wire(format!("stat proof {}: {e}", path.display())))?;
        if meta.len() > MAX_PROOF_BYTES as u64 {
            return Err(OutputAssetError::ProofTooLarge {
                size: usize::try_from(meta.len()).unwrap_or(usize::MAX),
                max: MAX_PROOF_BYTES,
            });
        }
        let bytes = fs::read(path)
            .map_err(|e| OutputAssetError::Wire(format!("read proof {}: {e}", path.display())))?;
        Self::decode(&bytes)
    }

    /// Atomically write canonical proof bytes to `path` via a temporary file rename.
    pub fn write_to_file(&self, path: &Path) -> Result<(), OutputAssetError> {
        let bytes = self.encode()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    OutputAssetError::Wire(format!("create proof parent dir: {e}"))
                })?;
            }
        }
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(format!(".tmp.{}", std::process::id()));
        let tmp_path = std::path::PathBuf::from(tmp);
        fs::write(&tmp_path, &bytes)
            .map_err(|e| OutputAssetError::Wire(format!("write temp proof: {e}")))?;
        fs::rename(&tmp_path, path)
            .map_err(|e| OutputAssetError::Wire(format!("rename temp proof: {e}")))?;
        Ok(())
    }
}

fn take_bytes<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], OutputAssetError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| OutputAssetError::NonCanonicalProof("offset overflow".to_string()))?;
    if end > data.len() {
        return Err(OutputAssetError::NonCanonicalProof(
            "unexpected EOF while decoding proof".to_string(),
        ));
    }
    let s = &data[*pos..end];
    *pos = end;
    Ok(s)
}

fn take_array32(data: &[u8], pos: &mut usize) -> Result<[u8; 32], OutputAssetError> {
    let s = take_bytes(data, pos, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(s);
    Ok(out)
}

fn take_u32_be(data: &[u8], pos: &mut usize) -> Result<u32, OutputAssetError> {
    let s = take_bytes(data, pos, 4)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn take_u64_be(data: &[u8], pos: &mut usize) -> Result<u64, OutputAssetError> {
    let s = take_bytes(data, pos, 8)?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_cs_strict(data: &[u8], pos: &mut usize) -> Result<usize, OutputAssetError> {
    read_compact_size(data, pos).map_err(|e| OutputAssetError::NonCanonicalProof(e.to_string()))
}

/// Parse a lowercase 64-char hex hash into 32 bytes.
pub fn parse_hash32_hex(s: &str) -> Result<[u8; 32], OutputAssetError> {
    parse_txid_hex_lowercase(s).map_err(|e| OutputAssetError::Wire(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_shielded::force_exit::EXIT_MARKER;
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_tx::sighash::sign_p2wpkh_input;
    use mastercoin_wire::script::{p2pkh_script_pubkey, MSC1_CHECKPOINT_MARKER, OMNI_MARKER};

    fn sample_genesis() -> [u8; 32] {
        parse_hash32_hex("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206")
            .unwrap()
    }

    #[test]
    fn marker_does_not_collide_with_existing_mastercoin_markers() {
        assert_ne!(MCOA_MARKER, OMNI_MARKER);
        assert_ne!(MCOA_MARKER, MSC1_CHECKPOINT_MARKER);
        assert_ne!(&MCOA_MARKER[..], EXIT_MARKER);
        assert_ne!(&MCOA_MARKER[..], &b"MCPP1"[..4]);
        assert_ne!(MCOA_MARKER, *b"MCPT");
        assert_ne!(MCOA_MARKER, *b"MCVT");
        assert_ne!(MCOA_MARKER, *b"MCQR");
    }

    #[test]
    fn lock_address_binds_network_genesis_property_and_owner() {
        let sk_a = SecretKey::from_bytes([0x11; 32], Network::Regtest).unwrap();
        let sk_b = SecretKey::from_bytes([0x22; 32], Network::Regtest).unwrap();
        let spk_a = p2wpkh_script_pubkey(&hash160(&sk_a.compressed_pubkey()));
        let spk_b = p2wpkh_script_pubkey(&hash160(&sk_b.compressed_pubkey()));
        let gen1 = sample_genesis();
        let gen2 = [0x99u8; 32];

        let base = derive_lock_descriptor(AssetNetwork::Regtest, &gen1, 1, &spk_a).unwrap();
        assert_eq!(base.redeem_script[0], OP_RETURN);
        assert_eq!(base.redeem_script.len(), 34);
        assert!(base.lock_address.is_p2sh());

        // Testnet and Regtest share 0xc4 Base58 version bytes, yet their derived
        // lock scriptPubKeys MUST differ because `network` is bound in the redeem script!
        let testnet_same_gen =
            derive_lock_descriptor(AssetNetwork::Testnet, &gen1, 1, &spk_a).unwrap();
        assert_ne!(base.lock_script_pubkey, testnet_same_gen.lock_script_pubkey);
        assert_ne!(base.lock_address.encode(), testnet_same_gen.lock_address.encode());

        let signet_same_gen =
            derive_lock_descriptor(AssetNetwork::Signet, &gen1, 1, &spk_a).unwrap();
        assert_ne!(base.lock_script_pubkey, signet_same_gen.lock_script_pubkey);
        assert_ne!(
            testnet_same_gen.lock_script_pubkey,
            signet_same_gen.lock_script_pubkey
        );

        let diff_gen = derive_lock_descriptor(AssetNetwork::Regtest, &gen2, 1, &spk_a).unwrap();
        assert_ne!(base.lock_script_pubkey, diff_gen.lock_script_pubkey);

        let diff_prop = derive_lock_descriptor(AssetNetwork::Regtest, &gen1, 2, &spk_a).unwrap();
        assert_ne!(base.lock_script_pubkey, diff_prop.lock_script_pubkey);

        let diff_owner = derive_lock_descriptor(AssetNetwork::Regtest, &gen1, 1, &spk_b).unwrap();
        assert_ne!(base.lock_script_pubkey, diff_owner.lock_script_pubkey);

        // Property 0 and non-P2WPKH owner scripts are rejected.
        assert!(derive_lock_descriptor(AssetNetwork::Regtest, &gen1, 0, &spk_a).is_err());
        let p2pkh = p2pkh_script_pubkey(&[0x33; 20]);
        assert!(derive_lock_descriptor(AssetNetwork::Regtest, &gen1, 1, &p2pkh).is_err());
    }

    #[test]
    fn lock_mint_and_transfer_validation_and_proof_codec_roundtrip() {
        let gen = sample_genesis();
        let sender_sk = SecretKey::from_bytes([0x10; 32], Network::Regtest).unwrap();
        let alice_sk = SecretKey::from_bytes([0x20; 32], Network::Regtest).unwrap();
        let bob_sk = SecretKey::from_bytes([0x30; 32], Network::Regtest).unwrap();

        let sender_addr = Address::p2wpkh_from_pubkey(&sender_sk.compressed_pubkey(), Network::Regtest);
        let alice_spk = p2wpkh_script_pubkey(&hash160(&alice_sk.compressed_pubkey()));
        let bob_spk = p2wpkh_script_pubkey(&hash160(&bob_sk.compressed_pubkey()));

        let desc = derive_lock_descriptor(AssetNetwork::Regtest, &gen, 1, &alice_spk).unwrap();
        let built_lock = build_unsigned_lock_tx(
            &desc,
            250_000_000,
            CanonicalOutpoint::new([0x01; 32], 0),
            100_000,
            SpendingKind::P2wpkh,
            sender_addr.clone(),
            2,
        )
        .unwrap();
        let mut lock_tx = built_lock.tx;
        sign_p2wpkh_input(&mut lock_tx, 0, 100_000, &sender_sk).unwrap();
        let lock_vout = (lock_tx.outputs.len() - 1) as u32;
        validate_lock_tx(
            &lock_tx,
            &desc,
            lock_vout,
            1,
            250_000_000,
            &sender_addr.script_pubkey(),
        )
        .unwrap();

        // `omni_send` (`CreateFundedTransaction` -> Bitcoin Core `CreateTransaction`)
        // randomly shuffles `(OP_RETURN, sender_change, lock)` across all `3! = 6`
        // permutations; because `sender_change != lock`, Omni Core's `changeRemoved`
        // Class C rule unambiguously resolves `lock` in every permutation:
        let orig = [
            lock_tx.outputs[0].clone(), // OP_RETURN
            lock_tx.outputs[1].clone(), // sender_change
            lock_tx.outputs[2].clone(), // lock
        ];
        for perm in [
            [0usize, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let perm_lock_vout = perm.iter().position(|&x| x == 2).unwrap() as u32;
            let perm_tx = Transaction {
                outputs: vec![
                    orig[perm[0]].clone(),
                    orig[perm[1]].clone(),
                    orig[perm[2]].clone(),
                ],
                ..lock_tx.clone()
            };
            validate_lock_tx(
                &perm_tx,
                &desc,
                perm_lock_vout,
                1,
                250_000_000,
                &sender_addr.script_pubkey(),
            )
            .unwrap();
        }

        // `omni_send` funds 23-byte P2SH reference outputs at Bitcoin Core's P2SH dust
        // floor (`540` sat at 3,000 sat/kvB); `540` sat MUST pass while `539` sat MUST fail:
        assert_eq!(script_dust_limit_sats(&desc.lock_script_pubkey), 540);
        let mut omni_send_540 = Transaction {
            outputs: vec![orig[1].clone(), orig[2].clone(), orig[0].clone()],
            ..lock_tx.clone()
        };
        omni_send_540.outputs[1].value = 540;
        validate_lock_tx(
            &omni_send_540,
            &desc,
            1,
            1,
            250_000_000,
            &sender_addr.script_pubkey(),
        )
        .unwrap();
        omni_send_540.outputs[1].value = 539;
        assert!(validate_lock_tx(
            &omni_send_540,
            &desc,
            1,
            1,
            250_000_000,
            &sender_addr.script_pubkey(),
        )
        .is_err());

        // Ambiguous third-party output (paying `bob_spk != sender_spk`) MUST fail!
        let mut ambiguous_third_party = lock_tx.clone();
        ambiguous_third_party.outputs[1].script_pubkey = bob_spk.clone();
        assert!(validate_lock_tx(
            &ambiguous_third_party,
            &desc,
            2,
            1,
            250_000_000,
            &sender_addr.script_pubkey(),
        )
        .is_err());

        let lock_op = CanonicalOutpoint::new(tx_display_txid_bytes(&lock_tx), lock_vout);
        let (mut mint_tx, mint_commit) = build_unsigned_mint_tx(
            &desc,
            lock_op,
            250_000_000,
            CanonicalOutpoint::new([0x02; 32], 1),
            105,
            80_000,
            DEFAULT_INITIAL_CARRIER_SATS,
            1_000,
            &sender_addr.script_pubkey(),
        )
        .unwrap();
        sign_p2wpkh_input(&mut mint_tx, 0, 80_000, &alice_sk).unwrap();
        let vmint = validate_mint_tx(&mint_tx, &desc, lock_op, 250_000_000).unwrap();
        assert_eq!(vmint.commitment, mint_commit);
        assert_eq!(vmint.auth_block_height, 105);
        assert_eq!(vmint.auth_value_sats, 80_000);

        let (mut xfer_tx, xfer_sats, xfer_commit) = build_unsigned_transfer_tx(
            AssetNetwork::Regtest,
            &gen,
            lock_op,
            1,
            250_000_000,
            vmint.carrier_outpoint,
            vmint.carrier_value_sats,
            &vmint.commitment,
            &bob_spk,
            500,
        )
        .unwrap();
        sign_p2wpkh_input(&mut xfer_tx, 0, vmint.carrier_value_sats, &alice_sk).unwrap();
        let vxfer = validate_transfer_tx(
            &xfer_tx,
            AssetNetwork::Regtest,
            &gen,
            lock_op,
            1,
            250_000_000,
            vmint.carrier_outpoint,
            vmint.carrier_value_sats,
            &vmint.carrier_script_pubkey,
            &vmint.commitment,
        )
        .unwrap();
        assert_eq!(vxfer.carrier_value_sats, xfer_sats);
        assert_eq!(vxfer.commitment, xfer_commit);

        // Wrong signing key (Bob signing instead of Alice) must fail witness check!
        let mut bad_sig_tx = xfer_tx.clone();
        sign_p2wpkh_input(&mut bad_sig_tx, 0, vmint.carrier_value_sats, &bob_sk).unwrap();
        assert!(matches!(
            validate_transfer_tx(
                &bad_sig_tx,
                AssetNetwork::Regtest,
                &gen,
                lock_op,
                1,
                250_000_000,
                vmint.carrier_outpoint,
                vmint.carrier_value_sats,
                &vmint.carrier_script_pubkey,
                &vmint.commitment,
            ),
            Err(OutputAssetError::InvalidWitnessSignature(_))
        ));

        // Non-SIGHASH_ALL flag (e.g. SIGHASH_ANYONECANPAY | SIGHASH_ALL = 0x81) must fail!
        let mut bad_hashtype_tx = xfer_tx.clone();
        let last_idx = bad_hashtype_tx.inputs[0].witness[0].len() - 1;
        bad_hashtype_tx.inputs[0].witness[0][last_idx] = 0x81;
        assert!(matches!(
            validate_transfer_tx(
                &bad_hashtype_tx,
                AssetNetwork::Regtest,
                &gen,
                lock_op,
                1,
                250_000_000,
                vmint.carrier_outpoint,
                vmint.carrier_value_sats,
                &vmint.carrier_script_pubkey,
                &vmint.commitment,
            ),
            Err(OutputAssetError::InvalidWitnessSignature(_))
        ));

        // Proof round-trip and negative codec checks:
        let proof = AssetProof {
            version: PROOF_VERSION,
            network: AssetNetwork::Regtest,
            genesis_hash: gen,
            lock_outpoint: lock_op,
            lock_block_height: 120,
            lock_block_hash: [0xaa; 32],
            property_id: 1,
            amount: 250_000_000,
            initial_owner_script_pubkey: alice_spk,
            steps: vec![
                ProofStep {
                    step_type: StepType::Mint,
                    txid: vmint.txid,
                    block_height: 126,
                    block_hash: [0xbb; 32],
                    carrier_outpoint: vmint.carrier_outpoint,
                    carrier_value_sats: vmint.carrier_value_sats,
                    carrier_script_pubkey: vmint.carrier_script_pubkey,
                    commitment: vmint.commitment,
                },
                ProofStep {
                    step_type: StepType::Transfer,
                    txid: vxfer.txid,
                    block_height: 127,
                    block_hash: [0xcc; 32],
                    carrier_outpoint: vxfer.carrier_outpoint,
                    carrier_value_sats: vxfer.carrier_value_sats,
                    carrier_script_pubkey: vxfer.carrier_script_pubkey,
                    commitment: vxfer.commitment,
                },
            ],
        };
        let raw_proof = proof.encode().unwrap();
        assert_eq!(AssetProof::decode(&raw_proof).unwrap(), proof);

        // Unknown version rejected:
        let mut bad_ver = raw_proof.clone();
        bad_ver[8] = 2;
        assert!(matches!(
            AssetProof::decode(&bad_ver),
            Err(OutputAssetError::UnsupportedVersion(2))
        ));

        // Non-canonical CompactSize (0xfd 0x07 0x00 for network tag length 7) rejected:
        let mut noncanon_cs = Vec::new();
        noncanon_cs.extend_from_slice(&raw_proof[..9]);
        noncanon_cs.extend_from_slice(&[0xfd, 0x07, 0x00]);
        noncanon_cs.extend_from_slice(&raw_proof[10..]);
        assert!(matches!(
            AssetProof::decode(&noncanon_cs),
            Err(OutputAssetError::NonCanonicalProof(_))
        ));

        // Trailing data rejected:
        let mut trailing = raw_proof.clone();
        trailing.push(0x00);
        assert!(matches!(
            AssetProof::decode(&trailing),
            Err(OutputAssetError::TrailingBytes(1))
        ));

        // Oversized proof rejected:
        let oversized = vec![0u8; MAX_PROOF_BYTES + 1];
        assert!(matches!(
            AssetProof::decode(&oversized),
            Err(OutputAssetError::ProofTooLarge { .. })
        ));
    }

    #[test]
    fn mint_owner_authorization_rejects_griefing_replay_missing_and_non_sighash_all() {
        let gen = sample_genesis();
        let griefer_sk = SecretKey::from_bytes([0x19; 32], Network::Regtest).unwrap();
        let alice_sk = SecretKey::from_bytes([0x29; 32], Network::Regtest).unwrap();
        let alice_spk = p2wpkh_script_pubkey(&hash160(&alice_sk.compressed_pubkey()));
        let griefer_spk = p2wpkh_script_pubkey(&hash160(&griefer_sk.compressed_pubkey()));

        let desc = derive_lock_descriptor(AssetNetwork::Regtest, &gen, 1, &alice_spk).unwrap();
        let lock_a = CanonicalOutpoint::new([0x41; 32], 2);
        let lock_b = CanonicalOutpoint::new([0x42; 32], 2);
        let auth_op = CanonicalOutpoint::new([0x51; 32], 0);

        // 1. Missing witness (unsigned mint) MUST fail closed.
        let (unsigned_mint, _) = build_unsigned_mint_tx(
            &desc,
            lock_a,
            100_000_000,
            auth_op,
            110,
            80_000,
            DEFAULT_INITIAL_CARRIER_SATS,
            1_000,
            &alice_spk,
        )
        .unwrap();
        assert!(matches!(
            validate_mint_tx(&unsigned_mint, &desc, lock_a, 100_000_000),
            Err(OutputAssetError::InvalidMintAuthorization(_))
        ));

        // 2. Legacy 37-byte MCOA OP_RETURN missing 12-byte owner authorization metadata MUST fail closed.
        let mut missing_meta_tx = unsigned_mint.clone();
        missing_meta_tx.outputs[1].script_pubkey = mcoa_opreturn_script(&[0x77; 32]);
        sign_p2wpkh_input(&mut missing_meta_tx, 0, 80_000, &alice_sk).unwrap();
        assert!(matches!(
            validate_mint_tx(&missing_meta_tx, &desc, lock_a, 100_000_000),
            Err(OutputAssetError::InvalidMintAuthorization(_))
        ));

        // 3. Third-party griefer signing a self-consistently committed 546-sat dust carrier
        // (and a 50,000-sat carrier) paying the true owner `alice_spk` MUST be rejected.
        for grief_sats in [DUST_LIMIT_SATS, DEFAULT_INITIAL_CARRIER_SATS] {
            let (mut grief_tx, _) = build_unsigned_mint_tx(
                &desc,
                lock_a,
                100_000_000,
                CanonicalOutpoint::new([0x61; 32], 0),
                110,
                80_000,
                grief_sats,
                1_000,
                &griefer_spk,
            )
            .unwrap();
            sign_p2wpkh_input(&mut grief_tx, 0, 80_000, &griefer_sk).unwrap();
            assert!(matches!(
                validate_mint_tx(&grief_tx, &desc, lock_a, 100_000_000),
                Err(OutputAssetError::InvalidMintAuthorization(_))
            ));
        }

        // 4. Valid owner-signed mint passes:
        let mut valid_mint = unsigned_mint.clone();
        sign_p2wpkh_input(&mut valid_mint, 0, 80_000, &alice_sk).unwrap();
        validate_mint_tx(&valid_mint, &desc, lock_a, 100_000_000).unwrap();

        // 5. Replayed owner witness from `lock_a` onto `lock_b` (same owner key, same auth input)
        // MUST fail because `lock_outpoint` is bound inside the MCOA commitment signed by SIGHASH_ALL.
        let (mut replay_tx, _) = build_unsigned_mint_tx(
            &desc,
            lock_b,
            100_000_000,
            auth_op,
            110,
            80_000,
            DEFAULT_INITIAL_CARRIER_SATS,
            1_000,
            &alice_spk,
        )
        .unwrap();
        replay_tx.inputs[0].witness = valid_mint.inputs[0].witness.clone();
        assert!(matches!(
            validate_mint_tx(&replay_tx, &desc, lock_b, 100_000_000),
            Err(OutputAssetError::InvalidMintAuthorization(_))
        ));

        // 6. Every non-SIGHASH_ALL mode (`SIGHASH_NONE`, `SIGHASH_SINGLE`, `ANYONECANPAY`) MUST fail.
        for bad_hashtype in [0x00u8, 0x02, 0x03, 0x81, 0x82, 0x83] {
            let mut bad_sh = valid_mint.clone();
            let last = bad_sh.inputs[0].witness[0].len() - 1;
            bad_sh.inputs[0].witness[0][last] = bad_hashtype;
            assert!(matches!(
                validate_mint_tx(&bad_sh, &desc, lock_a, 100_000_000),
                Err(OutputAssetError::InvalidMintAuthorization(_))
            ));
        }

        // 7. Third-party mutating carrier value from 50,000 down to 546 sats after owner signing
        // (even after recomputing the MCOA commitment OP_RETURN) invalidates the SIGHASH_ALL witness.
        let (mut downgraded_carrier_tx, _) = build_unsigned_mint_tx(
            &desc,
            lock_a,
            100_000_000,
            auth_op,
            110,
            80_000,
            DUST_LIMIT_SATS,
            1_000,
            &alice_spk,
        )
        .unwrap();
        downgraded_carrier_tx.inputs[0].witness = valid_mint.inputs[0].witness.clone();
        assert!(matches!(
            validate_mint_tx(&downgraded_carrier_tx, &desc, lock_a, 100_000_000),
            Err(OutputAssetError::InvalidMintAuthorization(_))
        ));
    }
}
