//! `EvmAdapter` scaffold (MULTICHAIN-XMR-SWAP-SPEC §1.3, Slice 1).
//!
//! Pure, chain-independent pieces are live now: chain registry, finality
//! policy, dual-timelock policy, DLEQ domain context, and `ecrecover`
//! commitment derivation (`AffinePoint::eth_address`). The zero-dependency
//! JSON-RPC / EIP-1559 transaction plumbing lands in Slice 3; chain I/O
//! methods return an explicit not-yet-implemented error until then.

use super::evm_rpc::{
    abi_encode_claim, abi_encode_erc20_allowance, abi_encode_erc20_approve,
    abi_encode_erc20_balance_of, abi_encode_erc20_decimals, abi_encode_is_blacklisted_usdc,
    abi_encode_is_blacklisted_usdt, abi_encode_lock, abi_encode_next_nonce_query,
    abi_encode_paused, abi_encode_refund, abi_encode_revealed_secret_query, abi_encode_set_ready,
    abi_encode_swaps_query, compute_evm_swap_id, decode_abi_bool, decode_abi_u128, decode_abi_u64,
    decode_safe_erc20_return, parse_eth_address, Eip1559Tx, EvmRpcClient, EvmSwapStage,
    EvmSwapTuple,
};
use super::{
    CounterpartyCurve, CounterpartyJournalEnvelope, CounterpartySettlementAdapter,
    CounterpartySettlementStatus, LockPurpose, VerifiedLock,
};
use crate::monero_leg::{keccak256, MoneroNetwork};
use crate::secp340::{mul_g_ct, AffinePoint, Scalar};
use crate::swap_leg::SwapError;
use mastercoin_wire::hex;

pub const EVM_ADAPTER_ID: &str = "evm-escrow-v1";
/// 35 min: 10 Monero confirmations (~20 min) + safety margin (spec §2.3).
pub const MIN_XMR_LOCK_LEAD_SECS: u64 = 2_100;
/// Hero-flow timelocks (spec §3): t0 = lock + 45 min; mainnet claim window
/// 26 h (> Arbitrum's 24 h L1 force-inclusion delay); testnet 60 min.
pub const T0_OFFSET_SECS: u64 = 2_700;
pub const MAINNET_CLAIM_WINDOW_SECS: u64 = 93_600;
pub const TESTNET_CLAIM_WINDOW_SECS: u64 = 3_600;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmFinalityTag {
    /// L1 batch-posted block (Arbitrum/Base/Optimism; Ethereum safe head).
    Safe,
    /// Finalized checkpoint (Polygon PoS; Ethereum finalized).
    Finalized,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvmChain {
    pub chain_id: u64,
    pub name: &'static str,
    pub finality: EvmFinalityTag,
    pub mainnet: bool,
}

pub const SUPPORTED_CHAINS: &[EvmChain] = &[
    EvmChain { chain_id: 42161, name: "arbitrum-one", finality: EvmFinalityTag::Safe, mainnet: true },
    EvmChain { chain_id: 421614, name: "arbitrum-sepolia", finality: EvmFinalityTag::Safe, mainnet: false },
    EvmChain { chain_id: 8453, name: "base", finality: EvmFinalityTag::Safe, mainnet: true },
    EvmChain { chain_id: 10, name: "optimism", finality: EvmFinalityTag::Safe, mainnet: true },
    EvmChain { chain_id: 137, name: "polygon-pos", finality: EvmFinalityTag::Finalized, mainnet: true },
    EvmChain { chain_id: 1, name: "ethereum", finality: EvmFinalityTag::Safe, mainnet: true },
    EvmChain { chain_id: 11155111, name: "ethereum-sepolia", finality: EvmFinalityTag::Safe, mainnet: false },
];

/// Canonical Tether USD (USDT0 / USDT, 6 decimals) on Arbitrum One (`0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9`).
pub const ARBITRUM_ONE_USDT: [u8; 20] = [
    0xfd, 0x08, 0x6b, 0xc7, 0xcd, 0x5c, 0x48, 0x1d, 0xcc, 0x9c,
    0x85, 0xeb, 0xe4, 0x78, 0xa1, 0xc0, 0xb6, 0x9f, 0xcb, 0xb9,
];
/// Canonical Native USDC (6 decimals) on Arbitrum One (`0xaf88d065e77c8cC2239327C5EDb3A432268e5831`).
pub const ARBITRUM_ONE_USDC: [u8; 20] = [
    0xaf, 0x88, 0xd0, 0x65, 0xe7, 0x7c, 0x8c, 0xc2, 0x23, 0x93,
    0x27, 0xc5, 0xed, 0xb3, 0xa4, 0x32, 0x26, 0x8e, 0x58, 0x31,
];
/// Canonical Native USDC (6 decimals) on Base (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`).
pub const BASE_USDC: [u8; 20] = [
    0x83, 0x35, 0x89, 0xfc, 0xd6, 0xed, 0xb6, 0xe0, 0x8f, 0x4c,
    0x7c, 0x32, 0xd4, 0xf7, 0x1b, 0x54, 0xbd, 0xa0, 0x29, 0x13,
];
/// Canonical L2 Standard Bridged USDT (6 decimals) on Base (`0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2`).
pub const BASE_USDT: [u8; 20] = [
    0xfd, 0xe4, 0xc9, 0x6c, 0x85, 0x93, 0x53, 0x6e, 0x31, 0xf2,
    0x29, 0xea, 0x8f, 0x37, 0xb2, 0xad, 0xa2, 0x69, 0x9b, 0xb2,
];
/// Canonical USDT (6 decimals) on Optimism (`0x94b008aA00579c1307B0EF2c499aD98a8ce58e58`).
pub const OPTIMISM_USDT: [u8; 20] = [
    0x94, 0xb0, 0x08, 0xaa, 0x00, 0x57, 0x9c, 0x13, 0x07, 0xb0,
    0xef, 0x2c, 0x49, 0x9a, 0xd9, 0x8a, 0x8c, 0xe5, 0x8e, 0x58,
];
/// Canonical USDT (6 decimals) on Ethereum Mainnet (`0xdAC17F958D2ee523a2206206994597C13D831ec7`).
pub const ETHEREUM_USDT: [u8; 20] = [
    0xda, 0xc1, 0x7f, 0x95, 0x8d, 0x2e, 0xe5, 0x23, 0xa2, 0x20,
    0x62, 0x06, 0x99, 0x45, 0x97, 0xc1, 0x3d, 0x83, 0x1e, 0xc7,
];
/// Canonical USDC (6 decimals) on Ethereum Mainnet (`0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48`).
pub const ETHEREUM_USDC: [u8; 20] = [
    0xa0, 0xb8, 0x69, 0x91, 0xc6, 0x21, 0x8b, 0x36, 0xc1, 0xd1,
    0x9d, 0x4a, 0x2e, 0x9e, 0xb0, 0xce, 0x36, 0x06, 0xeb, 0x48,
];

/// Pinned canonical EVM stablecoin metadata (contract address + decimals + freeze-selector family).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanonicalEvmAsset {
    pub chain_id: u64,
    pub symbol: &'static str,
    pub label: &'static str,
    pub address: [u8; 20],
    pub decimals: u8,
    pub is_usdt_family: bool,
    pub is_usdc_family: bool,
}

/// Canonical pinned USDT & USDC contracts across Arbitrum One, Base, Ethereum Mainnet, and Optimism.
pub const CANONICAL_EVM_ASSETS: &[CanonicalEvmAsset] = &[
    CanonicalEvmAsset {
        chain_id: 42161,
        symbol: "USDT",
        label: "Canonical Arbitrum One USDT (USDT0)",
        address: ARBITRUM_ONE_USDT,
        decimals: 6,
        is_usdt_family: true,
        is_usdc_family: false,
    },
    CanonicalEvmAsset {
        chain_id: 42161,
        symbol: "USDC",
        label: "Canonical Arbitrum One USDC",
        address: ARBITRUM_ONE_USDC,
        decimals: 6,
        is_usdt_family: false,
        is_usdc_family: true,
    },
    CanonicalEvmAsset {
        chain_id: 8453,
        symbol: "USDT",
        label: "Canonical Base Bridged USDT",
        address: BASE_USDT,
        decimals: 6,
        is_usdt_family: true,
        is_usdc_family: false,
    },
    CanonicalEvmAsset {
        chain_id: 8453,
        symbol: "USDC",
        label: "Canonical Base Native USDC",
        address: BASE_USDC,
        decimals: 6,
        is_usdt_family: false,
        is_usdc_family: true,
    },
    CanonicalEvmAsset {
        chain_id: 1,
        symbol: "USDT",
        label: "Canonical Ethereum Mainnet USDT",
        address: ETHEREUM_USDT,
        decimals: 6,
        is_usdt_family: true,
        is_usdc_family: false,
    },
    CanonicalEvmAsset {
        chain_id: 1,
        symbol: "USDC",
        label: "Canonical Ethereum Mainnet USDC",
        address: ETHEREUM_USDC,
        decimals: 6,
        is_usdt_family: false,
        is_usdc_family: true,
    },
    CanonicalEvmAsset {
        chain_id: 10,
        symbol: "USDT",
        label: "Canonical Optimism USDT",
        address: OPTIMISM_USDT,
        decimals: 6,
        is_usdt_family: true,
        is_usdc_family: false,
    },
];

/// Look up pinned canonical asset metadata (including decimals) for `(chain_id, address)`.
pub fn canonical_evm_asset(chain_id: u64, asset: &[u8; 20]) -> Option<CanonicalEvmAsset> {
    CANONICAL_EVM_ASSETS
        .iter()
        .copied()
        .find(|a| a.chain_id == chain_id && a.address == *asset)
}

/// Resolve a human-friendly EVM asset specifier (`"eth"`, `"usdt"`, `"usdc"`, or `"0x..."`)
/// for `chain_id` into its 20-byte token address (`[0u8; 20]` for native ETH).
pub fn resolve_evm_asset_address(chain_id: u64, asset_spec: &str) -> Result<[u8; 20], SwapError> {
    let trimmed = asset_spec.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "eth" | "native" => Ok([0u8; 20]),
        "usdt" | "usdt0" => match chain_id {
            42161 => Ok(ARBITRUM_ONE_USDT),
            8453 => Ok(BASE_USDT),
            10 => Ok(OPTIMISM_USDT),
            1 => Ok(ETHEREUM_USDT),
            _ => Err(SwapError::InvalidState(format!(
                "no canonical USDT address for chain_id {chain_id}; pass an explicit 0x token address"
            ))),
        },
        "usdc" => match chain_id {
            42161 => Ok(ARBITRUM_ONE_USDC),
            8453 => Ok(BASE_USDC),
            1 => Ok(ETHEREUM_USDC),
            _ => Err(SwapError::InvalidState(format!(
                "no canonical USDC address for chain_id {chain_id}; pass an explicit 0x token address"
            ))),
        },
        _ => parse_eth_address(trimmed),
    }
}

/// EIP-1167 minimal proxy runtime bytecode prefix (`363d3d373d3d3d363d73`).
const EIP1167_MINIMAL_PROXY_PREFIX: &[u8] = &[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];

/// Inspect deployed EVM runtime bytecode and fail closed on empty code, EIP-1167 minimal
/// proxies, or upgradeable/mutable proxy opcodes (`DELEGATECALL` `0xf4`, `CALLCODE` `0xf2`,
/// `SELFDESTRUCT` `0xff`), properly skipping `PUSH1..PUSH32` (`0x60..=0x7f`) immediate data.
///
/// A strictly validated trailing solc CBOR metadata section is excluded from the scan.
/// Invalid, truncated, or opcode-bearing "metadata" is scanned as executable code.
pub fn detect_proxy_or_mutable_opcodes(runtime_code: &[u8]) -> Result<(), SwapError> {
    if runtime_code.is_empty() {
        return Err(SwapError::InvalidProof(
            "escrow runtime bytecode is empty (EOA or undeployed contract)".into(),
        ));
    }
    if runtime_code.starts_with(EIP1167_MINIMAL_PROXY_PREFIX) {
        return Err(SwapError::InvalidProof(
            "refusing EIP-1167 minimal proxy escrow contract (must be immutable bytecode)".into(),
        ));
    }
    let scan_end = executable_scan_end(runtime_code);
    let mut pc = 0usize;
    while pc < scan_end {
        let op = runtime_code[pc];
        match op {
            0x60..=0x7f => {
                // PUSH1..PUSH32: skip immediate operand bytes so data bytes are never misread as opcodes.
                let imm_len = (op - 0x5f) as usize;
                pc = pc.saturating_add(1 + imm_len);
                continue;
            }
            0xf4 => {
                return Err(SwapError::InvalidProof(format!(
                    "refusing upgradeable/proxy escrow bytecode containing DELEGATECALL (0xf4) at offset {pc}"
                )));
            }
            0xf2 => {
                return Err(SwapError::InvalidProof(format!(
                    "refusing proxy escrow bytecode containing CALLCODE (0xf2) at offset {pc}"
                )));
            }
            0xff => {
                return Err(SwapError::InvalidProof(format!(
                    "refusing mutable escrow bytecode containing SELFDESTRUCT (0xff) at offset {pc}"
                )));
            }
            _ => {
                pc += 1;
            }
        }
    }
    Ok(())
}

/// Return the exclusive end offset of executable runtime. A strictly
/// validated solc CBOR trailer (`cbor || u16be(len)`) is excluded only when
/// it cannot be reached: `scan_end` is an instruction boundary, the preceding
/// instruction halts, and the trailer contains no valid JUMPDEST.
fn executable_scan_end(runtime_code: &[u8]) -> usize {
    match trailing_solc_cbor_metadata_len(runtime_code) {
        Some(meta_len) => {
            let scan_end = runtime_code.len() - meta_len;
            if metadata_trailer_unreachable(runtime_code, scan_end) {
                scan_end
            } else {
                runtime_code.len()
            }
        }
        None => runtime_code.len(),
    }
}

fn metadata_trailer_unreachable(code: &[u8], scan_end: usize) -> bool {
    if scan_end == 0 || scan_end >= code.len() {
        return false;
    }
    let mut starts = vec![false; code.len() + 1];
    let mut prev_start = None;
    let mut pc = 0usize;
    while pc < code.len() {
        starts[pc] = true;
        if pc < scan_end {
            prev_start = Some(pc);
        }
        let op = code[pc];
        if (0x60..=0x7f).contains(&op) {
            let imm = (op - 0x5f) as usize;
            pc = pc.saturating_add(1 + imm);
        } else {
            pc += 1;
        }
    }
    if !starts[scan_end] {
        return false;
    }
    let Some(prev) = prev_start else {
        return false;
    };
    if !matches!(code[prev], 0x00 | 0xf3 | 0xfd | 0xfe) {
        return false;
    }
    for (offset, op) in code.iter().enumerate().skip(scan_end) {
        if starts[offset] && *op == 0x5b {
            return false;
        }
    }
    true
}

fn trailing_solc_cbor_metadata_len(runtime_code: &[u8]) -> Option<usize> {
    if runtime_code.len() < 13 {
        return None;
    }
    let n = u16::from_be_bytes([
        runtime_code[runtime_code.len() - 2],
        runtime_code[runtime_code.len() - 1],
    ]) as usize;
    if n < 11 || n + 2 > runtime_code.len() {
        return None;
    }
    let meta = &runtime_code[runtime_code.len() - 2 - n..runtime_code.len() - 2];
    if strict_solc_cbor_map(meta) {
        Some(n + 2)
    } else {
        None
    }
}

/// Accept only a definite CBOR map whose keys are the solc metadata set
/// (`ipfs` / `bzzr0` / `bzzr1` / `solc` / `experimental`) and whose values
/// match the compiler encoding. Any leftover byte fails closed.
fn strict_solc_cbor_map(meta: &[u8]) -> bool {
    if meta.is_empty() {
        return false;
    }
    let map_len = match meta[0] {
        0xa1 => 1usize,
        0xa2 => 2,
        0xa3 => 3,
        0xa4 => 4,
        _ => return false,
    };
    let mut i = 1usize;
    let mut saw_solc = false;
    let mut saw_hash = false;
    for _ in 0..map_len {
        let Some((key, next)) = cbor_short_text(meta, i) else {
            return false;
        };
        i = next;
        match key {
            b"solc" => {
                let Some((val, next)) = cbor_short_bytes(meta, i) else {
                    return false;
                };
                if val.len() != 3 {
                    return false;
                }
                saw_solc = true;
                i = next;
            }
            b"ipfs" => {
                let Some((val, next)) = cbor_short_bytes(meta, i) else {
                    return false;
                };
                if val.len() != 34 || val[0] != 0x12 || val[1] != 0x20 {
                    return false;
                }
                saw_hash = true;
                i = next;
            }
            b"bzzr0" | b"bzzr1" => {
                let Some((val, next)) = cbor_short_bytes(meta, i) else {
                    return false;
                };
                if val.len() != 32 {
                    return false;
                }
                saw_hash = true;
                i = next;
            }
            b"experimental" => {
                if i >= meta.len() || (meta[i] != 0xf4 && meta[i] != 0xf5) {
                    return false;
                }
                i += 1;
            }
            _ => return false,
        }
    }
    i == meta.len() && saw_solc && saw_hash
}

fn cbor_short_text(buf: &[u8], i: usize) -> Option<(&[u8], usize)> {
    if i >= buf.len() {
        return None;
    }
    let hdr = buf[i];
    if hdr & 0xe0 != 0x60 {
        return None;
    }
    let len = (hdr & 0x1f) as usize;
    if len == 0 || len >= 24 {
        return None;
    }
    let start = i + 1;
    let end = start.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((&buf[start..end], end))
}

fn cbor_short_bytes(buf: &[u8], i: usize) -> Option<(&[u8], usize)> {
    if i >= buf.len() {
        return None;
    }
    let hdr = buf[i];
    let (len, start) = if hdr & 0xe0 == 0x40 && (hdr & 0x1f) < 24 {
        ((hdr & 0x1f) as usize, i + 1)
    } else if hdr == 0x58 {
        if i + 1 >= buf.len() {
            return None;
        }
        (buf[i + 1] as usize, i + 2)
    } else {
        return None;
    };
    let end = start.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    Some((&buf[start..end], end))
}

/// Live ERC-20 freeze/blacklist/pause health snapshot for pre-flight gating.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EvmTokenHealth {
    pub paused: bool,
    pub depositor_blacklisted: bool,
    pub recipient_blacklisted: bool,
    pub escrow_blacklisted: bool,
    pub decimals: Option<u8>,
}

/// Maximum tolerated age (30 minutes) of an L2 finalized/safe block header relative to local wall clock
/// before failing closed on a suspected L2 sequencer outage / stall.
pub const MAX_EVM_SEQUENCER_STALL_SECS: u64 = 1_800;

pub fn chain_by_id(chain_id: u64) -> Option<EvmChain> {
    SUPPORTED_CHAINS.iter().copied().find(|c| c.chain_id == chain_id)
}

/// `(t0, t1)` for a lock broadcast at `lock_unix` on `chain` (spec §3).
pub fn timelocks_for(chain: EvmChain, lock_unix: u64) -> (u64, u64) {
    let t0 = lock_unix + T0_OFFSET_SECS;
    let window = if chain.mainnet { MAINNET_CLAIM_WINDOW_SECS } else { TESTNET_CLAIM_WINDOW_SECS };
    (t0, t0 + window)
}

/// `claimCommitment`/`refundCommitment`: ethAddr of the DLEQ-verified
/// secp256k1 share point, for the contract's `ecrecover` reveal check.
pub fn commitment_from_secp_point(pt: AffinePoint) -> Result<[u8; 20], SwapError> {
    pt.eth_address()
        .ok_or_else(|| SwapError::Crypto("secp256k1 share point at infinity".into()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmLockParams {
    pub chain_id: u64,
    pub escrow: [u8; 20],
    /// `[0; 20]` = native ETH, else the ERC-20 token address.
    pub asset: [u8; 20],
    pub amount_atomic: u128,
    /// Monero leg network (spec §3 Step 0 `xmr_net`), bound into the DLEQ
    /// context as its 1-byte standard address prefix.
    pub monero_network: MoneroNetwork,
    /// Monero leg amount in piconero (spec §3 Step 0 `xmr_piconero`),
    /// bound into the DLEQ context as 16-byte big-endian. The escrow
    /// contract never sees the Monero leg, so this binding lives only in
    /// the off-chain DLEQ handshake: a proof made for another network or
    /// another XMR amount must not verify for these params.
    pub xmr_amount_piconero: u128,
    pub depositor: [u8; 20],
    pub recipient: [u8; 20],
    pub claim_commitment: [u8; 20],
    pub refund_commitment: [u8; 20],
    pub t0: u64,
    pub t1: u64,
    pub quote_nonce: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmLockHandle {
    pub swap_id: [u8; 32],
    pub nonce: u64,
    pub lock_tx_hash: String,
    pub lock_block: u64,
}

/// Persisted EVM state inside the journal envelope (spec §1.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmJournalState {
    pub params: EvmLockParams,
    pub handle: Option<EvmLockHandle>,
}

#[derive(Clone)]
pub struct EvmAdapter {
    pub chain: EvmChain,
    pub rpc_url: String,
    pub escrow: [u8; 20],
    /// Optional secp256k1 signing key for broadcasting EIP-1559 escrow txs. Zeroized on Drop.
    signer_sk: Option<Scalar>,
    pub socks5_proxy: Option<String>,
    pub gas_limit: u64,
    /// Optional pinned `keccak256(runtime_bytecode)` for `MastercoinXmrEvmSwap.sol`.
    /// When set, `verify_escrow_bytecode` fails closed if on-chain code differs.
    pub expected_escrow_code_hash: Option<[u8; 32]>,
}

impl std::fmt::Debug for EvmAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvmAdapter")
            .field("chain", &self.chain)
            .field("rpc_url", &self.rpc_url)
            .field("escrow", &hex::encode(&self.escrow))
            .field("signer_sk", &self.signer_sk.as_ref().map(|_| "[redacted]"))
            .field("socks5_proxy", &self.socks5_proxy)
            .field("gas_limit", &self.gas_limit)
            .field(
                "expected_escrow_code_hash",
                &self.expected_escrow_code_hash.map(|h| hex::encode(&h)),
            )
            .finish()
    }
}

impl Drop for EvmAdapter {
    fn drop(&mut self) {
        if let Some(sk) = self.signer_sk.as_mut() {
            sk.zeroize();
        }
    }
}

impl EvmAdapter {
    pub fn new(chain_id: u64, rpc_url: String, escrow: [u8; 20]) -> Result<Self, SwapError> {
        if escrow == [0u8; 20] {
            return Err(SwapError::InvalidState(
                "EvmAdapter escrow contract address must not be zero".into(),
            ));
        }
        let chain = chain_by_id(chain_id)
            .ok_or_else(|| SwapError::InvalidState(format!("unsupported EVM chain_id {chain_id}")))?;
        if escrow == [0u8; 20] {
            return Err(SwapError::InvalidState(
                "EVM escrow address must be non-zero".into(),
            ));
        }
        Ok(Self {
            chain,
            rpc_url,
            escrow,
            signer_sk: None,
            socks5_proxy: None,
            gas_limit: 250_000,
            expected_escrow_code_hash: None,
        })
    }

    pub fn with_signer_sk(mut self, sk: Scalar) -> Self {
        self.signer_sk = Some(sk);
        self
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    pub fn with_gas_limit(mut self, gas_limit: u64) -> Self {
        self.gas_limit = gas_limit;
        self
    }

    pub fn with_expected_escrow_code_hash(mut self, code_hash: [u8; 32]) -> Self {
        self.expected_escrow_code_hash = Some(code_hash);
        self
    }

    fn rpc_client(&self) -> EvmRpcClient {
        let mut c = EvmRpcClient::new(self.rpc_url.clone());
        if let Some(ref px) = self.socks5_proxy {
            c = c.with_socks5_proxy(px.clone());
        }
        c
    }

    fn finality_tag(&self) -> &'static str {
        match self.chain.finality {
            EvmFinalityTag::Safe => "safe",
            EvmFinalityTag::Finalized => "finalized",
        }
    }

    fn require_signer(&self) -> Result<(Scalar, [u8; 20]), SwapError> {
        let sk = self.signer_sk.ok_or_else(|| {
            SwapError::InvalidState("EvmAdapter signer_sk not configured for transaction broadcast".into())
        })?;
        let addr = commitment_from_secp_point(mul_g_ct(sk))?;
        Ok((sk, addr))
    }

    fn swap_tuple(p: &EvmLockParams, nonce: u64) -> EvmSwapTuple {
        EvmSwapTuple {
            depositor: p.depositor,
            recipient: p.recipient,
            asset: p.asset,
            amount: p.amount_atomic,
            claim_commitment: p.claim_commitment,
            refund_commitment: p.refund_commitment,
            t0: p.t0,
            t1: p.t1,
            nonce,
        }
    }

    fn require_verified_lock_binding(
        &self,
        lock: &VerifiedLock,
        p: &EvmLockParams,
        h: &EvmLockHandle,
        purpose: LockPurpose,
    ) -> Result<(), SwapError> {
        lock.require_adapter(EVM_ADAPTER_ID)?;
        lock.require_purpose(purpose)?;
        let tuple = Self::swap_tuple(p, h.nonce);
        let expected_swap_id = compute_evm_swap_id(self.chain.chain_id, &self.escrow, &tuple);
        if h.swap_id != expected_swap_id || lock.swap_id() != &expected_swap_id {
            return Err(SwapError::InvalidProof(
                "VerifiedLock swap_id does not match params-derived EVM swap_id".into(),
            ));
        }
        let expected_asset = format!("0x{}", hex::encode(&p.asset));
        let expected_domain = format!("eip155:{}", self.chain.chain_id);
        if lock.chain_domain_id() != expected_domain
            || lock.asset_id() != expected_asset
            || lock.amount_atomic() != p.amount_atomic
            || lock.t0_unix_or_height() != p.t0
            || lock.t1_unix_or_height() != p.t1
            || lock.lock_tx_id() != h.lock_tx_hash
        {
            return Err(SwapError::InvalidProof(
                "VerifiedLock fields do not match the release params and handle".into(),
            ));
        }
        Ok(())
    }

    pub fn signer_address(&self) -> Result<[u8; 20], SwapError> {
        self.require_signer().map(|(_, addr)| addr)
    }

    pub fn query_erc20_balance(&self, token: &[u8; 20], owner: &[u8; 20]) -> Result<u128, SwapError> {
        self.query_erc20_balance_at(token, owner, "latest")
    }

    pub fn query_erc20_balance_at(
        &self,
        token: &[u8; 20],
        owner: &[u8; 20],
        block_tag: &str,
    ) -> Result<u128, SwapError> {
        let rpc = self.rpc_client();
        let raw = rpc.eth_call(token, &abi_encode_erc20_balance_of(owner), block_tag)?;
        decode_abi_u128(&raw)
    }

    /// Query `decimals()` on an ERC-20 token and verify it matches `expected_decimals`.
    pub fn verify_erc20_decimals(
        &self,
        token: &[u8; 20],
        expected_decimals: u8,
        block_tag: &str,
    ) -> Result<u8, SwapError> {
        let rpc = self.rpc_client();
        let raw = rpc.eth_call(token, &abi_encode_erc20_decimals(), block_tag)?;
        let dec_u64 = decode_abi_u64(&raw)?;
        if dec_u64 > u8::MAX as u64 {
            return Err(SwapError::InvalidProof(format!(
                "ERC-20 0x{} decimals() out of range: {dec_u64}",
                hex::encode(token)
            )));
        }
        let dec = dec_u64 as u8;
        if dec != expected_decimals {
            return Err(SwapError::InvalidProof(format!(
                "ERC-20 0x{} decimals() = {dec} != pinned expected {expected_decimals}",
                hex::encode(token)
            )));
        }
        Ok(dec)
    }

    /// Dry-run an ERC-20 `approve`/`transfer`/`transferFrom` call via `eth_call` using SafeERC20
    /// return-value semantics (accepts legacy USDT empty return `[]` or ABI `true`; refuses `false`
    /// or malformed return data).
    pub fn simulate_safe_erc20_call(
        &self,
        token: &[u8; 20],
        calldata: &[u8],
        block_tag: &str,
    ) -> Result<(), SwapError> {
        let rpc = self.rpc_client();
        let raw = rpc.eth_call(token, calldata, block_tag)?;
        decode_safe_erc20_return(&raw)
    }

    /// Verify exact post-transfer `balanceOf` delta on `account` (blocks fee-on-transfer
    /// and rebasing short-deposit traps).
    pub fn verify_erc20_balance_delta(
        &self,
        token: &[u8; 20],
        account: &[u8; 20],
        balance_before: u128,
        expected_delta: u128,
        block_tag: &str,
    ) -> Result<u128, SwapError> {
        if *token == [0u8; 20] {
            return Ok(expected_delta);
        }
        let balance_after = self.query_erc20_balance_at(token, account, block_tag)?;
        let delta = balance_after.saturating_sub(balance_before);
        if delta != expected_delta {
            return Err(SwapError::InvalidState(format!(
                "ERC-20 fee-on-transfer / rebasing short deposit on 0x{}: expected balanceOf delta {expected_delta}, observed {delta} (before={balance_before}, after={balance_after})",
                hex::encode(token)
            )));
        }
        Ok(delta)
    }

    /// Verify the escrow contract actually holds at least `expected_min_amount` of `token`
    /// at `block_tag` (defends against fee-on-transfer or rebasing shortfall).
    pub fn verify_erc20_escrow_funded(
        &self,
        token: &[u8; 20],
        expected_min_amount: u128,
        block_tag: &str,
    ) -> Result<u128, SwapError> {
        if *token == [0u8; 20] {
            return self.verify_native_escrow_funded(expected_min_amount, block_tag);
        }
        let bal = self.query_erc20_balance_at(token, &self.escrow, block_tag)?;
        if bal < expected_min_amount {
            return Err(SwapError::InvalidState(format!(
                "ERC-20 escrow 0x{} balanceOf ({bal}) < required swap amount ({expected_min_amount}) at '{block_tag}' (fee-on-transfer or underfunded escrow)",
                hex::encode(&self.escrow)
            )));
        }
        Ok(bal)
    }

    /// Native ETH escrow must hold at least `expected_min_amount` wei.
    pub fn verify_native_escrow_funded(
        &self,
        expected_min_amount: u128,
        block_tag: &str,
    ) -> Result<u128, SwapError> {
        let bal = self.rpc_client().eth_get_balance(&self.escrow, block_tag)?;
        if bal < expected_min_amount {
            return Err(SwapError::InvalidState(format!(
                "native ETH escrow 0x{} balance ({bal}) < required swap amount ({expected_min_amount}) at '{block_tag}'",
                hex::encode(&self.escrow)
            )));
        }
        Ok(bal)
    }

    fn require_pinned_escrow(&self) -> Result<(), SwapError> {
        if self.chain.mainnet && self.expected_escrow_code_hash.is_none() {
            return Err(SwapError::InvalidState(
                "mainnet EvmAdapter requires a pinned expected_escrow_code_hash".into(),
            ));
        }
        Ok(())
    }

    fn preflight_secret_release(
        &self,
        p: &EvmLockParams,
        h: &EvmLockHandle,
        action: SecretRelease,
    ) -> Result<(), SwapError> {
        self.require_pinned_escrow()?;
        let rpc = self.rpc_client();
        let chain_id = rpc.eth_chain_id()?;
        if chain_id != self.chain.chain_id {
            return Err(SwapError::InvalidState(format!(
                "RPC chain_id {chain_id} != adapter chain_id {}",
                self.chain.chain_id
            )));
        }
        self.verify_escrow_bytecode("latest")?;
        let blk = rpc.eth_get_block_by_tag("latest")?;
        let stage_raw = rpc.eth_call(&self.escrow, &abi_encode_swaps_query(&h.swap_id), "latest")?;
        let stage = EvmSwapStage::from_abi_word(&stage_raw)?;
        match action {
            SecretRelease::Claim => {
                let claimable = matches!(stage, EvmSwapStage::Ready)
                    || (matches!(stage, EvmSwapStage::Pending) && blk.timestamp >= p.t0);
                if !claimable {
                    return Err(SwapError::InvalidState(format!(
                        "EVM claim refused: stage={stage:?} timestamp={} t0={} (would revert and leak s_b)",
                        blk.timestamp, p.t0
                    )));
                }
                const CLAIM_SAFETY_MARGIN_SECS: u64 = 900;
                if blk.timestamp.saturating_add(CLAIM_SAFETY_MARGIN_SECS) > p.t1 {
                    return Err(SwapError::InvalidState(format!(
                        "EVM claim refused: only {}s remain before t1={} (need {CLAIM_SAFETY_MARGIN_SECS}s)",
                        p.t1.saturating_sub(blk.timestamp),
                        p.t1
                    )));
                }
            }
            SecretRelease::Refund => {
                let early = matches!(stage, EvmSwapStage::Pending) && blk.timestamp < p.t0;
                let timed_out = matches!(stage, EvmSwapStage::Pending | EvmSwapStage::Ready)
                    && blk.timestamp >= p.t1;
                if !early && !timed_out {
                    return Err(SwapError::InvalidState(format!(
                        "EVM refund refused: stage={stage:?} timestamp={} t0={} t1={} (would revert and leak s_a)",
                        blk.timestamp, p.t0, p.t1
                    )));
                }
            }
        }
        Ok(())
    }

    /// Query a single boolean freeze/pause selector; treats explicit EVM contract revert
    /// (unsupported selector on another token family) as `Ok(false)` while failing closed on
    /// `true`, malformed return words, or transport errors.
    fn query_optional_bool_flag(
        rpc: &EvmRpcClient,
        token: &[u8; 20],
        calldata: &[u8],
        block_tag: &str,
    ) -> Result<bool, SwapError> {
        match rpc.eth_call(token, calldata, block_tag) {
            Ok(raw) if raw.is_empty() => Ok(false),
            Ok(raw) => decode_abi_bool(&raw),
            Err(SwapError::Rpc(msg)) if msg.to_ascii_lowercase().contains("revert") => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Pre-flight stablecoin freeze/blacklist/pause check across `paused()`, USDT
    /// `isBlackListed(address)`, and USDC `isBlacklisted(address)` for `depositor`,
    /// `recipient`, and `escrow`. Fails closed if the token is paused or ANY party/escrow
    /// is blacklisted so neither party ever locks BTC against a frozen EVM address.
    pub fn check_token_freeze_and_pause(
        &self,
        token: &[u8; 20],
        depositor: &[u8; 20],
        recipient: &[u8; 20],
        escrow: &[u8; 20],
        block_tag: &str,
    ) -> Result<EvmTokenHealth, SwapError> {
        if *token == [0u8; 20] {
            return Ok(EvmTokenHealth::default());
        }
        let rpc = self.rpc_client();
        let paused = Self::query_optional_bool_flag(&rpc, token, &abi_encode_paused(), block_tag)?;
        if paused {
            return Err(SwapError::InvalidState(format!(
                "ERC-20 token 0x{} is PAUSED at '{block_tag}'; refusing swap",
                hex::encode(token)
            )));
        }
        let check_addr = |role: &str, addr: &[u8; 20]| -> Result<(), SwapError> {
            let usdt_bl = Self::query_optional_bool_flag(
                &rpc,
                token,
                &abi_encode_is_blacklisted_usdt(addr),
                block_tag,
            )?;
            let usdc_bl = Self::query_optional_bool_flag(
                &rpc,
                token,
                &abi_encode_is_blacklisted_usdc(addr),
                block_tag,
            )?;
            if usdt_bl || usdc_bl {
                return Err(SwapError::InvalidState(format!(
                    "ERC-20 token 0x{} has BLACKLISTED {role} address 0x{} at '{block_tag}'; refusing swap",
                    hex::encode(token),
                    hex::encode(addr)
                )));
            }
            Ok(())
        };
        check_addr("depositor", depositor)?;
        check_addr("recipient", recipient)?;
        check_addr("escrow", escrow)?;

        let decimals = if let Some(pinned) = canonical_evm_asset(self.chain.chain_id, token) {
            Some(self.verify_erc20_decimals(token, pinned.decimals, block_tag)?)
        } else {
            None
        };
        Ok(EvmTokenHealth {
            paused: false,
            depositor_blacklisted: false,
            recipient_blacklisted: false,
            escrow_blacklisted: false,
            decimals,
        })
    }

    fn sign_and_send_to_with_nonce(
        &self,
        to: [u8; 20],
        calldata: Vec<u8>,
        value_wei: u128,
        gas_limit: u64,
        explicit_nonce: Option<u64>,
    ) -> Result<String, SwapError> {
        let (sk, sender) = self.require_signer()?;
        let rpc = self.rpc_client();
        let chain_id = rpc.eth_chain_id()?;
        if chain_id != self.chain.chain_id {
            return Err(SwapError::InvalidState(format!(
                "RPC eth_chainId {} != adapter chain_id {}",
                chain_id, self.chain.chain_id
            )));
        }
        let nonce = match explicit_nonce {
            Some(n) => n,
            None => rpc.eth_get_transaction_count(&sender)?,
        };
        let gas_price = rpc.eth_gas_price()?;
        // L2 rollups (Arbitrum/Base/Optimism) routinely price gas at 0.01-0.1 gwei;
        // avoid a 1 gwei floor that would overpay 10x-100x on Arbitrum.
        let min_priority = match self.chain.chain_id {
            42161 | 421614 | 8453 | 10 => 1_000_000u128, // 0.001 gwei on L2
            _ => 1_000_000_000u128,                      // 1 gwei on L1/Polygon
        };
        let max_priority = (gas_price / 10).max(min_priority);
        let max_fee = gas_price.saturating_mul(2).max(max_priority);
        let tx = Eip1559Tx {
            chain_id: self.chain.chain_id,
            nonce,
            max_priority_fee_per_gas: max_priority,
            max_fee_per_gas: max_fee,
            gas_limit,
            to,
            value: value_wei,
            data: calldata,
        };
        let raw = tx.sign(sk)?;
        rpc.eth_send_raw_transaction(&raw)
    }

    fn sign_and_send_to(
        &self,
        to: [u8; 20],
        calldata: Vec<u8>,
        value_wei: u128,
        gas_limit: u64,
    ) -> Result<String, SwapError> {
        self.sign_and_send_to_with_nonce(to, calldata, value_wei, gas_limit, None)
    }

    fn sign_and_send(&self, calldata: Vec<u8>, value_wei: u128) -> Result<String, SwapError> {
        self.sign_and_send_to(self.escrow, calldata, value_wei, self.gas_limit)
    }

    fn ensure_erc20_allowance_with_nonce(
        &self,
        token: &[u8; 20],
        required_amount: u128,
        next_nonce: &mut Option<u64>,
    ) -> Result<Vec<String>, SwapError> {
        if *token == [0u8; 20] || required_amount == 0 {
            return Ok(Vec::new());
        }
        // Fail closed before broadcasting any ERC-20 approve() to an EOA,
        // undeployed address, or fake/proxy contract whose bytecode differs from pin.
        self.verify_escrow_bytecode("latest")?;
        let (_, sender) = self.require_signer()?;
        let rpc = self.rpc_client();
        let raw = rpc.eth_call(token, &abi_encode_erc20_allowance(&sender, &self.escrow), "latest")?;
        if raw.len() < 32 {
            return Err(SwapError::Rpc("short ABI uint256 word for allowance".into()));
        }
        // Any pre-existing allowance > u128::MAX (e.g. type(uint256).max) already satisfies
        // any u128 required_amount; do not fail closed on decode_abi_u128 overflow.
        if raw[..16].iter().any(|&b| b != 0) {
            return Ok(Vec::new());
        }
        let current = decode_abi_u128(&raw)?;
        if current >= required_amount {
            return Ok(Vec::new());
        }
        let mut nonce = match *next_nonce {
            Some(n) => n,
            None => rpc.eth_get_transaction_count(&sender)?,
        };
        let approve_gas = self.gas_limit.max(100_000);
        let mut txs = Vec::new();
        if current > 0 {
            let reset_tx = self.sign_and_send_to_with_nonce(
                *token,
                abi_encode_erc20_approve(&self.escrow, 0),
                0,
                approve_gas,
                Some(nonce),
            )?;
            nonce = nonce.checked_add(1).ok_or_else(|| SwapError::InvalidState("EVM nonce overflow".into()))?;
            txs.push(reset_tx);
        }
        let approve_tx = self.sign_and_send_to_with_nonce(
            *token,
            abi_encode_erc20_approve(&self.escrow, required_amount),
            0,
            approve_gas,
            Some(nonce),
        )?;
        nonce = nonce.checked_add(1).ok_or_else(|| SwapError::InvalidState("EVM nonce overflow".into()))?;
        txs.push(approve_tx);
        *next_nonce = Some(nonce);
        Ok(txs)
    }

    /// Ensure ERC-20 `allowance(signer, self.escrow) >= required_amount`.
    /// Handles legacy USDT's non-zero-to-non-zero approve revert quirk by resetting
    /// allowance to `0` first when `0 < current < required_amount`, assigning
    /// deterministic sequential nonces so load-balanced RPCs cannot collide.
    pub fn ensure_erc20_allowance(
        &self,
        token: &[u8; 20],
        required_amount: u128,
    ) -> Result<Vec<String>, SwapError> {
        let mut next_nonce = None;
        self.ensure_erc20_allowance_with_nonce(token, required_amount, &mut next_nonce)
    }

    fn fund_counterparty_lock_with_nonce(
        &self,
        p: &EvmLockParams,
        explicit_nonce: Option<u64>,
    ) -> Result<(EvmLockHandle, CounterpartyJournalEnvelope), SwapError> {
        self.validate_params(p)?;
        self.require_pinned_escrow()?;
        // Fail closed on empty or mismatched escrow bytecode before sending lock() / ETH.
        self.verify_escrow_bytecode("latest")?;
        let (_, sender) = self.require_signer()?;
        if sender != p.depositor {
            return Err(SwapError::InvalidState(format!(
                "signer address 0x{} != depositor 0x{}",
                hex::encode(&sender),
                hex::encode(&p.depositor)
            )));
        }
        let rpc = self.rpc_client();
        let nonce_raw = rpc.eth_call(&self.escrow, &abi_encode_next_nonce_query(), "latest")?;
        let escrow_nonce = decode_abi_u64(&nonce_raw)?;
        let tuple = Self::swap_tuple(p, escrow_nonce);
        let swap_id = compute_evm_swap_id(self.chain.chain_id, &self.escrow, &tuple);

        let calldata = abi_encode_lock(
            &p.recipient,
            &p.asset,
            p.amount_atomic,
            &p.claim_commitment,
            &p.refund_commitment,
            p.t0,
            p.t1,
        );
        let value_wei = if p.asset == [0u8; 20] {
            p.amount_atomic
        } else {
            0
        };
        let tx_hash =
            self.sign_and_send_to_with_nonce(self.escrow, calldata, value_wei, self.gas_limit, explicit_nonce)?;
        let latest = rpc.eth_get_block_by_tag("latest")?;
        let handle = EvmLockHandle {
            swap_id,
            nonce: escrow_nonce,
            lock_tx_hash: tx_hash,
            lock_block: latest.number,
        };
        let env = CounterpartyJournalEnvelope::Evm(EvmJournalState {
            params: p.clone(),
            handle: Some(handle.clone()),
        });
        Ok((handle, env))
    }

    /// Verify deployed runtime bytecode at `self.escrow` via `eth_getCode`:
    /// - Always fails closed if `self.escrow` has empty bytecode (EOA / undeployed / self-destructed).
    /// - Always scans opcodes and fails closed on EIP-1167 minimal proxies or `DELEGATECALL` /
    ///   `CALLCODE` / `SELFDESTRUCT` (refuses upgradeable proxy escrows fail-closed).
    /// - Computes `keccak256(runtime_code)` and, when `self.expected_escrow_code_hash` is pinned,
    ///   fails closed if the on-chain runtime bytecode differs (blocks fake/proxy escrow contracts).
    pub fn verify_escrow_bytecode(&self, block_tag: &str) -> Result<[u8; 32], SwapError> {
        let rpc = self.rpc_client();
        let code = rpc.eth_get_code(&self.escrow, block_tag)?;
        if code.is_empty() {
            return Err(SwapError::InvalidProof(format!(
                "escrow address 0x{} has empty runtime bytecode at '{block_tag}' (not a deployed contract)",
                hex::encode(&self.escrow)
            )));
        }
        detect_proxy_or_mutable_opcodes(&code)?;
        let code_hash = keccak256(&code);
        if let Some(expected) = self.expected_escrow_code_hash {
            if code_hash != expected {
                return Err(SwapError::InvalidProof(format!(
                    "escrow 0x{} runtime bytecode hash 0x{} != pinned expected 0x{} (possible fake or proxy contract)",
                    hex::encode(&self.escrow),
                    hex::encode(&code_hash),
                    hex::encode(&expected),
                )));
            }
        }
        Ok(code_hash)
    }

    /// Recover the authoritative on-chain [`EvmLockHandle`] (`swap_id`, `nonce`, `lock_block`)
    /// from the mined `SwapLocked` event in `lock_tx_hash`'s receipt, verifying that
    /// `compute_evm_swap_id(chain_id, escrow, tuple(p, logged_nonce)) == logged_swap_id`.
    /// Eliminates concurrent-user `nextNonce()` drift when multiple swaps lock into the shared escrow.
    pub fn resolve_locked_swap_from_receipt(
        &self,
        p: &EvmLockParams,
        lock_tx_hash: &str,
    ) -> Result<Option<EvmLockHandle>, SwapError> {
        self.validate_params(p)?;
        let rpc = self.rpc_client();
        let Some((block_number, logged_swap_id, logged_nonce)) =
            rpc.eth_get_swap_locked_receipt(lock_tx_hash, &self.escrow)?
        else {
            return Ok(None);
        };
        let tuple = Self::swap_tuple(p, logged_nonce);
        let recomputed = compute_evm_swap_id(self.chain.chain_id, &self.escrow, &tuple);
        if recomputed != logged_swap_id {
            return Err(SwapError::InvalidProof(format!(
                "receipt SwapLocked swap_id 0x{} != recomputed canonical swap_id 0x{} for nonce {logged_nonce}",
                hex::encode(&logged_swap_id),
                hex::encode(&recomputed),
            )));
        }
        Ok(Some(EvmLockHandle {
            swap_id: logged_swap_id,
            nonce: logged_nonce,
            lock_tx_hash: lock_tx_hash.to_string(),
            lock_block: block_number,
        }))
    }

    /// Approve ERC-20 allowance if needed (USDT-safe, monotonic sequential nonces)
    /// and lock into `MastercoinXmrEvmSwap`, after verifying immutable escrow bytecode
    /// and stablecoin freeze/blacklist/pause/decimals health.
    pub fn fund_erc20_lock_with_approve(
        &self,
        p: &EvmLockParams,
    ) -> Result<(Vec<String>, EvmLockHandle, CounterpartyJournalEnvelope), SwapError> {
        self.validate_params(p)?;
        // Verify immutable escrow bytecode up front before approving or locking any asset.
        self.verify_escrow_bytecode("latest")?;
        // Verify stablecoin is not paused, none of depositor/recipient/escrow are blacklisted,
        // and canonical decimals() match before approving or locking.
        let bal_before = if p.asset != [0u8; 20] {
            self.check_token_freeze_and_pause(
                &p.asset,
                &p.depositor,
                &p.recipient,
                &self.escrow,
                "latest",
            )?;
            Some(self.query_erc20_balance_at(&p.asset, &self.escrow, "latest")?)
        } else {
            None
        };
        let mut next_nonce = None;
        let approval_txs = if p.asset != [0u8; 20] {
            self.ensure_erc20_allowance_with_nonce(&p.asset, p.amount_atomic, &mut next_nonce)?
        } else {
            Vec::new()
        };
        let (handle, env) = self.fund_counterparty_lock_with_nonce(p, next_nonce)?;
        if let Some(before) = bal_before {
            self.verify_erc20_balance_delta(
                &p.asset,
                &self.escrow,
                before,
                p.amount_atomic,
                "latest",
            )?;
        }
        Ok((approval_txs, handle, env))
    }

    /// Verify an on-chain EVM escrow lock for a direct **same-curve (`secp256k1`)**
    /// BTC Taproot <-> EVM (Arbitrum/Base/Ethereum USDT / USDC / ETH) swap, enforcing:
    /// - `ethAddr(expected_claim_pt) == p.claim_commitment`
    /// - `ethAddr(expected_refund_pt) == p.refund_commitment`
    /// - canonical `computeSwapId` parity and `eth_chainId` match
    /// - immutable non-proxy escrow bytecode (and pinned `keccak256(runtime_code)` when configured)
    /// - ERC-20 not paused, depositor/recipient/escrow not blacklisted, pinned decimals match,
    ///   and escrow `balanceOf >= p.amount_atomic` (blocks fee-on-transfer/rebasing short deposits)
    /// - finalized (`safe` / `finalized`) block inclusion
    /// - optional L2 sequencer freshness check when `local_now_unix` is supplied
    /// - **irrevocable claim window (closes `Stage.Pending && now < t0` early-abort theft)**:
    ///   requires `stage == Ready` OR (`stage == Pending && finalized_blk.timestamp >= p.t0`)
    /// - remaining claim window before `t1` is at least `min_remaining_to_t1_secs`
    pub fn verify_lock_finalized_same_curve_at_time(
        &self,
        p: &EvmLockParams,
        h: &EvmLockHandle,
        expected_claim_pt: AffinePoint,
        expected_refund_pt: AffinePoint,
        min_remaining_to_t1_secs: u64,
        local_now_unix: Option<u64>,
    ) -> Result<VerifiedLock, SwapError> {
        self.validate_params(p)?;
        let expected_claim = commitment_from_secp_point(expected_claim_pt)?;
        let expected_refund = commitment_from_secp_point(expected_refund_pt)?;
        if expected_claim != p.claim_commitment || expected_refund != p.refund_commitment {
            return Err(SwapError::InvalidProof(
                "EVM lock commitments do not match expected secp256k1 points".into(),
            ));
        }

        let tuple = Self::swap_tuple(p, h.nonce);
        let expected_swap_id = compute_evm_swap_id(self.chain.chain_id, &self.escrow, &tuple);
        if h.swap_id != expected_swap_id {
            return Err(SwapError::InvalidProof(
                "EVM handle swap_id does not match canonical computeSwapId".into(),
            ));
        }

        let rpc = self.rpc_client();
        let chain_id = rpc.eth_chain_id()?;
        if chain_id != self.chain.chain_id {
            return Err(SwapError::InvalidState(format!(
                "RPC chain_id {chain_id} != adapter chain_id {}",
                self.chain.chain_id
            )));
        }

        let tag = self.finality_tag();
        self.require_pinned_escrow()?;
        self.verify_escrow_bytecode(tag)?;
        if p.asset != [0u8; 20] {
            self.check_token_freeze_and_pause(
                &p.asset,
                &p.depositor,
                &p.recipient,
                &self.escrow,
                tag,
            )?;
            self.verify_erc20_escrow_funded(&p.asset, p.amount_atomic, tag)?;
        } else {
            self.verify_native_escrow_funded(p.amount_atomic, tag)?;
        }
        let finalized_blk = rpc.eth_get_block_by_tag(tag)?;
        if finalized_blk.number < h.lock_block {
            return Err(SwapError::InsufficientConfirmations {
                have: finalized_blk.number,
                need: h.lock_block,
            });
        }
        if let Some(now_unix) = local_now_unix {
            let stall_age = now_unix.saturating_sub(finalized_blk.timestamp);
            if stall_age > MAX_EVM_SEQUENCER_STALL_SECS {
                return Err(SwapError::InvalidState(format!(
                    "EVM L2 sequencer stall detected: finalized '{tag}' block timestamp {} lags local wall-clock {} by {stall_age}s (> max {}s); refusing to lock BTC",
                    finalized_blk.timestamp, now_unix, MAX_EVM_SEQUENCER_STALL_SECS
                )));
            }
        }
        let stage_raw = rpc.eth_call(&self.escrow, &abi_encode_swaps_query(&h.swap_id), tag)?;
        let stage = EvmSwapStage::from_abi_word(&stage_raw)?;
        let early_refund_closed = match stage {
            EvmSwapStage::Ready => true,
            EvmSwapStage::Pending => finalized_blk.timestamp >= p.t0,
            _ => false,
        };
        if !early_refund_closed {
            return Err(SwapError::InvalidState(format!(
                "EVM swap at '{tag}' block is not irrevocably claimable (stage={stage:?}, finalized_timestamp={}, t0={}); require Stage::Ready or timestamp >= t0 before funding BTC",
                finalized_blk.timestamp, p.t0
            )));
        }
        let effective_now = local_now_unix
            .map(|n| n.max(finalized_blk.timestamp))
            .unwrap_or(finalized_blk.timestamp);
        if effective_now.saturating_add(min_remaining_to_t1_secs) > p.t1 {
            return Err(SwapError::InvalidState(format!(
                "insufficient EVM claim window before t1={} at effective timestamp {} (need {}s)",
                p.t1, effective_now, min_remaining_to_t1_secs
            )));
        }

        Ok(VerifiedLock::mint(
            EVM_ADAPTER_ID,
            format!("eip155:{}", self.chain.chain_id),
            h.lock_tx_hash.clone(),
            format!("0x{}", hex::encode(&p.asset)),
            p.amount_atomic,
            finalized_blk.number,
            p.t0,
            p.t1,
            h.swap_id,
            LockPurpose::Claim,
        ))
    }

    /// Verify a funded escrow that is still allowed to call `setReady`.
    /// Unlike claim verification, this accepts `Stage::Pending` before `t0`.
    /// The minted token is ready-purpose: it can signal ready, and it cannot
    /// claim or refund. Time remaining before `t1` and sequencer freshness
    /// are enforced the same way as claim verification.
    pub fn verify_lock_funded_for_ready(
        &self,
        p: &EvmLockParams,
        h: &EvmLockHandle,
        expected_claim_pt: AffinePoint,
        expected_refund_pt: AffinePoint,
        min_remaining_to_t1_secs: u64,
        local_now_unix: Option<u64>,
    ) -> Result<VerifiedLock, SwapError> {
        self.validate_params(p)?;
        let expected_claim = commitment_from_secp_point(expected_claim_pt)?;
        let expected_refund = commitment_from_secp_point(expected_refund_pt)?;
        if expected_claim != p.claim_commitment || expected_refund != p.refund_commitment {
            return Err(SwapError::InvalidProof(
                "EVM lock commitments do not match expected secp256k1 points".into(),
            ));
        }
        let tuple = Self::swap_tuple(p, h.nonce);
        let expected_swap_id = compute_evm_swap_id(self.chain.chain_id, &self.escrow, &tuple);
        if h.swap_id != expected_swap_id {
            return Err(SwapError::InvalidProof(
                "EVM handle swap_id does not match canonical computeSwapId".into(),
            ));
        }
        let rpc = self.rpc_client();
        let chain_id = rpc.eth_chain_id()?;
        if chain_id != self.chain.chain_id {
            return Err(SwapError::InvalidState(format!(
                "RPC chain_id {chain_id} != adapter chain_id {}",
                self.chain.chain_id
            )));
        }
        let tag = self.finality_tag();
        self.require_pinned_escrow()?;
        self.verify_escrow_bytecode(tag)?;
        if p.asset != [0u8; 20] {
            self.verify_erc20_escrow_funded(&p.asset, p.amount_atomic, tag)?;
        } else {
            self.verify_native_escrow_funded(p.amount_atomic, tag)?;
        }
        let finalized_blk = rpc.eth_get_block_by_tag(tag)?;
        if let Some(now_unix) = local_now_unix {
            let stall_age = now_unix.saturating_sub(finalized_blk.timestamp);
            if stall_age > MAX_EVM_SEQUENCER_STALL_SECS {
                return Err(SwapError::InvalidState(format!(
                    "EVM L2 sequencer stall detected: finalized '{tag}' block timestamp {} lags local wall-clock {} by {stall_age}s (> max {}s); refusing setReady",
                    finalized_blk.timestamp, now_unix, MAX_EVM_SEQUENCER_STALL_SECS
                )));
            }
        }
        let stage_raw = rpc.eth_call(&self.escrow, &abi_encode_swaps_query(&h.swap_id), tag)?;
        let stage = EvmSwapStage::from_abi_word(&stage_raw)?;
        if !matches!(stage, EvmSwapStage::Pending | EvmSwapStage::Ready) {
            return Err(SwapError::InvalidState(format!(
                "EVM swap is not active at '{tag}' block (stage={stage:?})"
            )));
        }
        let effective_now = local_now_unix
            .map(|n| n.max(finalized_blk.timestamp))
            .unwrap_or(finalized_blk.timestamp);
        if effective_now.saturating_add(min_remaining_to_t1_secs) > p.t1 {
            return Err(SwapError::InvalidState(format!(
                "insufficient EVM claim window before t1={} at effective timestamp {} (need {}s)",
                p.t1, effective_now, min_remaining_to_t1_secs
            )));
        }
        Ok(VerifiedLock::mint(
            EVM_ADAPTER_ID,
            format!("eip155:{}", self.chain.chain_id),
            h.lock_tx_hash.clone(),
            format!("0x{}", hex::encode(&p.asset)),
            p.amount_atomic,
            finalized_blk.number,
            p.t0,
            p.t1,
            h.swap_id,
            LockPurpose::Ready,
        ))
    }

    /// Convenience wrapper for [`Self::verify_lock_finalized_same_curve_at_time`] without a
    /// local wall-clock sequencer stall bound.
    pub fn verify_lock_finalized_same_curve(
        &self,
        p: &EvmLockParams,
        h: &EvmLockHandle,
        expected_claim_pt: AffinePoint,
        expected_refund_pt: AffinePoint,
        min_remaining_to_t1_secs: u64,
    ) -> Result<VerifiedLock, SwapError> {
        self.verify_lock_finalized_same_curve_at_time(
            p,
            h,
            expected_claim_pt,
            expected_refund_pt,
            min_remaining_to_t1_secs,
            None,
        )
    }

    /// Reject lock params that do not match this adapter or carry zero /
    /// degenerate fields, before any DLEQ proof or lock is built on them.
    pub fn validate_params(&self, p: &EvmLockParams) -> Result<(), SwapError> {
        if p.chain_id != self.chain.chain_id {
            return Err(SwapError::InvalidState(format!(
                "EVM chain_id mismatch: params {} != adapter {}",
                p.chain_id, self.chain.chain_id
            )));
        }
        if p.escrow != self.escrow {
            return Err(SwapError::InvalidState("EVM escrow mismatch".into()));
        }
        if p.amount_atomic == 0 {
            return Err(SwapError::InvalidState("EVM amount_atomic must be > 0".into()));
        }
        if p.xmr_amount_piconero == 0 {
            return Err(SwapError::InvalidState(
                "EVM xmr_amount_piconero must be > 0".into(),
            ));
        }
        if p.depositor == [0u8; 20] {
            return Err(SwapError::InvalidState("EVM depositor must be non-zero".into()));
        }
        if p.recipient == [0u8; 20] {
            return Err(SwapError::InvalidState("EVM recipient must be non-zero".into()));
        }
        if p.claim_commitment == [0u8; 20] {
            return Err(SwapError::InvalidState("EVM claim_commitment must be non-zero".into()));
        }
        if p.refund_commitment == [0u8; 20] {
            return Err(SwapError::InvalidState("EVM refund_commitment must be non-zero".into()));
        }
        if p.claim_commitment == p.refund_commitment {
            return Err(SwapError::InvalidState(
                "EVM claim_commitment and refund_commitment must differ (one commitment controlling both reveals breaks atomicity)".into(),
            ));
        }
        let min_claim_window = if self.chain.mainnet {
            MAINNET_CLAIM_WINDOW_SECS
        } else {
            300
        };
        if p.t1 < p.t0.saturating_add(min_claim_window) {
            return Err(SwapError::InvalidState(format!(
                "EVM t1 must be >= t0 + {min_claim_window} seconds"
            )));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum SecretRelease {
    Claim,
    Refund,
}

fn parse_secp_compressed(bytes: &[u8; 33]) -> Result<AffinePoint, SwapError> {
    let rx: [u8; 32] = bytes[1..33].try_into().unwrap();
    let pt = AffinePoint::lift_x(&rx)
        .ok_or_else(|| SwapError::InvalidProof("invalid secp256k1 compressed point".into()))?;
    match bytes[0] {
        0x02 => Ok(pt),
        0x03 => Ok(pt.neg()),
        _ => Err(SwapError::InvalidProof("invalid secp256k1 prefix byte".into())),
    }
}

fn verify_secret_matches_commitment(
    secret_be: &[u8; 32],
    expected_commitment: &[u8; 20],
) -> Result<(), SwapError> {
    let sk = Scalar::from_be_bytes_exact(secret_be)
        .ok_or_else(|| SwapError::Crypto("EVM reveal secret out of secp256k1 range".into()))?;
    if sk.is_zero() {
        return Err(SwapError::Crypto("EVM reveal secret must be non-zero".into()));
    }
    let derived = commitment_from_secp_point(mul_g_ct(sk))?;
    if derived != *expected_commitment {
        return Err(SwapError::InvalidProof(
            "secret does not match EVM ecrecover commitment".into(),
        ));
    }
    Ok(())
}

impl CounterpartySettlementAdapter for EvmAdapter {
    type LockParams = EvmLockParams;
    type LockHandle = EvmLockHandle;

    fn adapter_id(&self) -> &'static str {
        EVM_ADAPTER_ID
    }
    fn curve_mode(&self) -> CounterpartyCurve {
        CounterpartyCurve::Secp256k1CrossCurveDleq
    }
    fn dleq_domain_context(&self, p: &EvmLockParams, role_tag: &[u8]) -> Vec<u8> {
        // Length-prefix the variable-length role tag and bind depositor +
        // recipient, so a relay cannot replay a DLEQ proof under substituted
        // participant addresses or a shifted role/chain boundary (T2-H1).
        // The Monero network (1-byte standard prefix) and XMR amount
        // (16-byte BE piconero) follow the EVM amount in spec §3 Step 0
        // order, so a proof quoted for another Monero network or another
        // XMR amount does not verify against these params.
        let mut ctx = Vec::with_capacity(221 + role_tag.len());
        ctx.extend_from_slice(b"Mastercoin:XmrEvmSwap:DLEQ:v1:");
        ctx.extend_from_slice(&(role_tag.len() as u32).to_be_bytes());
        ctx.extend_from_slice(role_tag);
        ctx.extend_from_slice(&p.chain_id.to_be_bytes());
        ctx.extend_from_slice(&p.escrow);
        ctx.extend_from_slice(&p.asset);
        ctx.extend_from_slice(&p.amount_atomic.to_be_bytes());
        ctx.push(p.monero_network.standard_prefix());
        ctx.extend_from_slice(&p.xmr_amount_piconero.to_be_bytes());
        ctx.extend_from_slice(&p.depositor);
        ctx.extend_from_slice(&p.recipient);
        ctx.extend_from_slice(&p.t0.to_be_bytes());
        ctx.extend_from_slice(&p.t1.to_be_bytes());
        ctx.extend_from_slice(&p.quote_nonce);
        ctx
    }
    fn min_xmr_lock_lead_time(&self) -> u64 {
        MIN_XMR_LOCK_LEAD_SECS
    }
    fn verify_lock_finalized(
        &self,
        p: &EvmLockParams,
        h: &EvmLockHandle,
        sa_secp: Option<&[u8; 33]>,
        _sa_ed: &[u8; 32],
        sb_secp: Option<&[u8; 33]>,
        _sb_ed: &[u8; 32],
    ) -> Result<VerifiedLock, SwapError> {
        self.validate_params(p)?;
        let sa_bytes = sa_secp.ok_or_else(|| {
            SwapError::InvalidProof("EvmAdapter requires expected_s_a_secp".into())
        })?;
        let sb_bytes = sb_secp.ok_or_else(|| {
            SwapError::InvalidProof("EvmAdapter requires expected_s_b_secp".into())
        })?;
        let expected_refund = commitment_from_secp_point(parse_secp_compressed(sa_bytes)?)?;
        let expected_claim = commitment_from_secp_point(parse_secp_compressed(sb_bytes)?)?;
        if expected_refund != p.refund_commitment || expected_claim != p.claim_commitment {
            return Err(SwapError::InvalidProof(
                "EVM lock commitments do not match DLEQ secp256k1 points".into(),
            ));
        }

        let tuple = Self::swap_tuple(p, h.nonce);
        let expected_swap_id = compute_evm_swap_id(self.chain.chain_id, &self.escrow, &tuple);
        if h.swap_id != expected_swap_id {
            return Err(SwapError::InvalidProof(
                "EVM handle swap_id does not match canonical computeSwapId".into(),
            ));
        }

        let rpc = self.rpc_client();
        let chain_id = rpc.eth_chain_id()?;
        if chain_id != self.chain.chain_id {
            return Err(SwapError::InvalidState(format!(
                "RPC chain_id {chain_id} != adapter chain_id {}",
                self.chain.chain_id
            )));
        }

        let tag = self.finality_tag();
        // Wave 8C CRITICAL F-04: enforce bytecode/proxy pin, stablecoin freeze/pause,
        // and actual ERC-20 escrow funding at the finalized block before accepting the lock.
        self.require_pinned_escrow()?;
        self.verify_escrow_bytecode(tag)?;
        if p.asset != [0u8; 20] {
            self.check_token_freeze_and_pause(
                &p.asset,
                &p.depositor,
                &p.recipient,
                &self.escrow,
                tag,
            )?;
            self.verify_erc20_escrow_funded(&p.asset, p.amount_atomic, tag)?;
        } else {
            self.verify_native_escrow_funded(p.amount_atomic, tag)?;
        }

        let finalized_blk = rpc.eth_get_block_by_tag(tag)?;
        if finalized_blk.number < h.lock_block {
            return Err(SwapError::InsufficientConfirmations {
                have: finalized_blk.number,
                need: h.lock_block,
            });
        }
        let stage_raw = rpc.eth_call(&self.escrow, &abi_encode_swaps_query(&h.swap_id), tag)?;
        let stage = EvmSwapStage::from_abi_word(&stage_raw)?;
        if !matches!(stage, EvmSwapStage::Pending | EvmSwapStage::Ready) {
            return Err(SwapError::InvalidState(format!(
                "EVM swap is not active at '{tag}' block (stage={stage:?})"
            )));
        }
        if finalized_blk.timestamp.saturating_add(MIN_XMR_LOCK_LEAD_SECS) > p.t0 {
            return Err(SwapError::InvalidState(format!(
                "insufficient lead time before t0={} at finalized timestamp {}",
                p.t0, finalized_blk.timestamp
            )));
        }
        let min_claim_window = if self.chain.mainnet {
            MAINNET_CLAIM_WINDOW_SECS
        } else {
            300
        };
        if finalized_blk.timestamp.saturating_add(min_claim_window) > p.t1 {
            return Err(SwapError::InvalidState(format!(
                "insufficient claim window before t1={} at finalized timestamp {} (need {min_claim_window}s)",
                p.t1, finalized_blk.timestamp
            )));
        }

        Ok(VerifiedLock::mint(
            EVM_ADAPTER_ID,
            format!("eip155:{}", self.chain.chain_id),
            h.lock_tx_hash.clone(),
            format!("0x{}", hex::encode(&p.asset)),
            p.amount_atomic,
            finalized_blk.number,
            p.t0,
            p.t1,
            h.swap_id,
            LockPurpose::Claim,
        ))
    }

    fn verify_refund_ready(
        &self,
        p: &EvmLockParams,
        h: &EvmLockHandle,
    ) -> Result<VerifiedLock, SwapError> {
        self.validate_params(p)?;
        self.require_pinned_escrow()?;
        let rpc = self.rpc_client();
        let tag = self.finality_tag();
        self.verify_escrow_bytecode(tag)?;
        let blk = rpc.eth_get_block_by_tag(tag)?;
        let stage_raw = rpc.eth_call(&self.escrow, &abi_encode_swaps_query(&h.swap_id), tag)?;
        let stage = EvmSwapStage::from_abi_word(&stage_raw)?;
        let early = matches!(stage, EvmSwapStage::Pending) && blk.timestamp < p.t0;
        let timed_out = matches!(stage, EvmSwapStage::Pending | EvmSwapStage::Ready) && blk.timestamp >= p.t1;
        if !early && !timed_out {
            return Err(SwapError::InvalidState(format!(
                "EVM refund not currently valid (stage={stage:?}, timestamp={}, t0={}, t1={})",
                blk.timestamp, p.t0, p.t1
            )));
        }
        Ok(VerifiedLock::mint(
            EVM_ADAPTER_ID,
            format!("eip155:{}", self.chain.chain_id),
            h.lock_tx_hash.clone(),
            format!("0x{}", hex::encode(&p.asset)),
            p.amount_atomic,
            blk.number,
            p.t0,
            p.t1,
            h.swap_id,
            LockPurpose::Refund,
        ))
    }

    fn fund_counterparty_lock(
        &self,
        p: &EvmLockParams,
    ) -> Result<(EvmLockHandle, CounterpartyJournalEnvelope), SwapError> {
        self.fund_counterparty_lock_with_nonce(p, None)
    }

    fn signal_xmr_locked_ready(
        &self,
        lock: &VerifiedLock,
        p: &EvmLockParams,
        h: &EvmLockHandle,
    ) -> Result<Option<String>, SwapError> {
        self.validate_params(p)?;
        self.require_verified_lock_binding(lock, p, h, LockPurpose::Ready)?;
        self.require_pinned_escrow()?;
        self.verify_escrow_bytecode("latest")?;
        let tuple = Self::swap_tuple(p, h.nonce);
        let tx_hash = self.sign_and_send(abi_encode_set_ready(&tuple), 0)?;
        Ok(Some(tx_hash))
    }

    fn claim_with_secret_s_b(
        &self,
        lock: &VerifiedLock,
        p: &EvmLockParams,
        h: &EvmLockHandle,
        s_b: &[u8; 32],
        to: Option<&str>,
    ) -> Result<String, SwapError> {
        self.validate_params(p)?;
        self.require_verified_lock_binding(lock, p, h, LockPurpose::Claim)?;
        verify_secret_matches_commitment(s_b, &p.claim_commitment)?;
        self.preflight_secret_release(p, h, SecretRelease::Claim)?;
        let payout_to = match to {
            Some(addr_str) => parse_eth_address(addr_str)?,
            None => [0u8; 20],
        };
        let tuple = Self::swap_tuple(p, h.nonce);
        self.sign_and_send(abi_encode_claim(&tuple, s_b, &payout_to), 0)
    }

    fn refund_with_secret_s_a(
        &self,
        lock: &VerifiedLock,
        p: &EvmLockParams,
        h: &EvmLockHandle,
        s_a: &[u8; 32],
        to: Option<&str>,
    ) -> Result<String, SwapError> {
        self.validate_params(p)?;
        self.require_verified_lock_binding(lock, p, h, LockPurpose::Refund)?;
        verify_secret_matches_commitment(s_a, &p.refund_commitment)?;
        self.preflight_secret_release(p, h, SecretRelease::Refund)?;
        let payout_to = match to {
            Some(addr_str) => parse_eth_address(addr_str)?,
            None => [0u8; 20],
        };
        let tuple = Self::swap_tuple(p, h.nonce);
        self.sign_and_send(abi_encode_refund(&tuple, s_a, &payout_to), 0)
    }

    fn inspect_settlement(
        &self,
        p: &EvmLockParams,
        h: &EvmLockHandle,
    ) -> Result<CounterpartySettlementStatus, SwapError> {
        self.validate_params(p)?;
        let rpc = self.rpc_client();
        let tag = self.finality_tag();
        let blk = rpc.eth_get_block_by_tag(tag)?;
        let stage_raw = rpc.eth_call(&self.escrow, &abi_encode_swaps_query(&h.swap_id), tag)?;
        let stage = EvmSwapStage::from_abi_word(&stage_raw)?;
        let confs = blk.number.saturating_sub(h.lock_block).saturating_add(1);

        match stage {
            EvmSwapStage::Invalid => Err(SwapError::InvalidState(
                "EVM swap not found at finalized block".into(),
            )),
            EvmSwapStage::Pending => {
                if blk.timestamp >= p.t0 {
                    Ok(CounterpartySettlementStatus::ClaimWindowOpen { confirmations: confs })
                } else {
                    Ok(CounterpartySettlementStatus::LockedPending { confirmations: confs })
                }
            }
            EvmSwapStage::Ready => {
                Ok(CounterpartySettlementStatus::ClaimWindowOpen { confirmations: confs })
            }
            EvmSwapStage::Claimed => {
                let sec_raw = rpc.eth_call(
                    &self.escrow,
                    &abi_encode_revealed_secret_query(&h.swap_id),
                    tag,
                )?;
                if sec_raw.len() < 32 {
                    return Err(SwapError::Rpc("short ABI response for revealedSecret".into()));
                }
                let secret: [u8; 32] = sec_raw[0..32].try_into().unwrap();
                verify_secret_matches_commitment(&secret, &p.claim_commitment)?;
                Ok(CounterpartySettlementStatus::Claimed {
                    claim_tx_id: format!("0x{}", hex::encode(&h.swap_id)),
                    revealed_s_b_be: secret,
                })
            }
            EvmSwapStage::Refunded => {
                let sec_raw = rpc.eth_call(
                    &self.escrow,
                    &abi_encode_revealed_secret_query(&h.swap_id),
                    tag,
                )?;
                if sec_raw.len() < 32 {
                    return Err(SwapError::Rpc("short ABI response for revealedSecret".into()));
                }
                let secret: [u8; 32] = sec_raw[0..32].try_into().unwrap();
                verify_secret_matches_commitment(&secret, &p.refund_commitment)?;
                Ok(CounterpartySettlementStatus::Refunded {
                    refund_tx_id: format!("0x{}", hex::encode(&h.swap_id)),
                    revealed_s_a_be: secret,
                })
            }
        }
    }
    fn rebuild_from_journal(
        &self,
        envelope: &CounterpartyJournalEnvelope,
    ) -> Result<(EvmLockParams, EvmLockHandle), SwapError> {
        match envelope {
            CounterpartyJournalEnvelope::Evm(st) => {
                let handle = st.handle.clone().ok_or_else(|| {
                    SwapError::InvalidState("EVM journal state has no lock handle yet".into())
                })?;
                Ok((st.params.clone(), handle))
            }
            CounterpartyJournalEnvelope::Opaque { adapter_id, .. } => Err(SwapError::InvalidState(
                format!("EvmAdapter cannot rebuild journal envelope for '{adapter_id}'"),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secp340::{mul_g_ct, Scalar};
    use mastercoin_wire::hex;

    fn params(chain_id: u64) -> EvmLockParams {
        EvmLockParams {
            chain_id,
            escrow: [0xEE; 20],
            asset: [0xAA; 20],
            amount_atomic: 1_000_000_000,
            monero_network: MoneroNetwork::Mainnet,
            xmr_amount_piconero: 150_000_000_000,
            depositor: [0x11; 20],
            recipient: [0x22; 20],
            claim_commitment: [0x33; 20],
            refund_commitment: [0x44; 20],
            t0: 1_000,
            t1: 1_000 + MAINNET_CLAIM_WINDOW_SECS,
            quote_nonce: [7u8; 32],
        }
    }

    #[test]
    fn eth_commitment_matches_known_vectors() {
        // Private keys 1 and 2 -> well-known Ethereum addresses; these are
        // the same vectors the Foundry suite uses for s_b=1, s_a=2.
        let one = mul_g_ct(Scalar::ONE);
        assert_eq!(
            hex::encode(&commitment_from_secp_point(one).unwrap()),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf"
        );
        let two = mul_g_ct(Scalar::from_be_bytes_mod_n(&{
            let mut b = [0u8; 32];
            b[31] = 2;
            b
        }));
        assert_eq!(
            hex::encode(&commitment_from_secp_point(two).unwrap()),
            "2b5ad5c4795c026514f8317c7a215e218dccd6cf"
        );
        assert!(commitment_from_secp_point(AffinePoint::INFINITY).is_err());
    }

    #[test]
    fn timelock_and_context_policy() {
        let arb = chain_by_id(42161).unwrap();
        let (t0, t1) = timelocks_for(arb, 10_000);
        assert_eq!(t0 - 10_000, T0_OFFSET_SECS);
        assert_eq!(t1 - t0, MAINNET_CLAIM_WINDOW_SECS);
        assert!(t1 - t0 > 24 * 3600, "mainnet window must exceed 24h force-inclusion");
        let sep = chain_by_id(421614).unwrap();
        let (t0s, t1s) = timelocks_for(sep, 10_000);
        assert_eq!(t1s - t0s, TESTNET_CLAIM_WINDOW_SECS);
        assert!(chain_by_id(999_999).is_none());

        let a = EvmAdapter::new(42161, "http://localhost".into(), [0xEE; 20]).unwrap();
        let ctx_a = a.dleq_domain_context(&params(42161), b"depositor");
        let ctx_b = a.dleq_domain_context(&params(8453), b"depositor");
        let ctx_r = a.dleq_domain_context(&params(42161), b"recipient");
        assert_ne!(ctx_a, ctx_b, "context must bind chain_id (attack 06)");
        assert_ne!(ctx_a, ctx_r, "context must bind role");
        assert_eq!(a.min_xmr_lock_lead_time(), 2_100);
        assert_eq!(a.adapter_id(), "evm-escrow-v1");
    }

    #[test]
    fn journal_rebuild_roundtrip_and_chain_io_is_slice3() {
        let a = EvmAdapter::new(421614, "http://localhost".into(), [0xEE; 20]).unwrap();
        let p = params(421614);
        let h = EvmLockHandle { swap_id: [9u8; 32], nonce: 0, lock_tx_hash: "0xabc".into(), lock_block: 5 };
        let env = CounterpartyJournalEnvelope::Evm(EvmJournalState {
            params: p.clone(),
            handle: Some(h.clone()),
        });
        let (p2, h2) = a.rebuild_from_journal(&env).unwrap();
        assert_eq!((p2, h2), (p.clone(), h.clone()));
        assert!(a.fund_counterparty_lock(&p).is_err(), "chain I/O must not silently succeed in Slice 1");
    }

    #[test]
    fn dleq_context_binds_depositor_recipient_and_length_prefixed_role() {
        let a = EvmAdapter::new(42161, "http://localhost".into(), [0xEE; 20]).unwrap();
        let base = params(42161);
        let ctx = a.dleq_domain_context(&base, b"depositor");

        // Attack T2-H1: a relay substitutes depositor or recipient and
        // replays Bob's DLEQ proof. The context must change, so verifying
        // the replayed proof against the substituted params fails.
        let mut evil_depositor = base.clone();
        evil_depositor.depositor = [0x99; 20];
        assert_ne!(
            ctx,
            a.dleq_domain_context(&evil_depositor, b"depositor"),
            "context must bind depositor (MITM replay)"
        );
        let mut evil_recipient = base.clone();
        evil_recipient.recipient = [0x99; 20];
        assert_ne!(
            ctx,
            a.dleq_domain_context(&evil_recipient, b"depositor"),
            "context must bind recipient (MITM replay)"
        );

        // The variable-length role tag is length-prefixed, so tags can't
        // be shifted into the fixed-width fields that follow them.
        let dom = b"Mastercoin:XmrEvmSwap:DLEQ:v1:";
        assert!(ctx.starts_with(dom));
        assert_eq!(
            &ctx[dom.len()..dom.len() + 4],
            &(b"depositor".len() as u32).to_be_bytes()
        );
        let ctx_short = a.dleq_domain_context(&base, b"a");
        let ctx_long = a.dleq_domain_context(&base, b"ab");
        assert_ne!(ctx_short, ctx_long);
        assert_eq!(ctx_long.len(), ctx_short.len() + 1);
        assert_ne!(
            &ctx_short[dom.len()..dom.len() + 4],
            &ctx_long[dom.len()..dom.len() + 4],
            "length prefix must change when role_tag length changes"
        );
    }

    #[test]
    fn validate_params_rejects_mismatched_and_zero_fields() {
        let a = EvmAdapter::new(42161, "http://localhost".into(), [0xEE; 20]).unwrap();
        let ok = params(42161);
        assert!(a.validate_params(&ok).is_ok());

        let mut bad = ok.clone();
        bad.chain_id = 8453;
        assert!(a.validate_params(&bad).is_err(), "chain_id mismatch must be rejected");

        let mut bad = ok.clone();
        bad.escrow = [0xDD; 20];
        assert!(a.validate_params(&bad).is_err(), "escrow mismatch must be rejected");

        let mut bad = ok.clone();
        bad.amount_atomic = 0;
        assert!(a.validate_params(&bad).is_err(), "zero amount must be rejected");

        let mut bad = ok.clone();
        bad.xmr_amount_piconero = 0;
        assert!(a.validate_params(&bad).is_err(), "zero XMR amount must be rejected");

        let mut bad = ok.clone();
        bad.depositor = [0u8; 20];
        assert!(a.validate_params(&bad).is_err(), "zero depositor must be rejected");

        let mut bad = ok.clone();
        bad.recipient = [0u8; 20];
        assert!(a.validate_params(&bad).is_err(), "zero recipient must be rejected");

        let mut bad = ok.clone();
        bad.claim_commitment = [0u8; 20];
        assert!(a.validate_params(&bad).is_err(), "zero claim_commitment must be rejected");

        let mut bad = ok.clone();
        bad.refund_commitment = [0u8; 20];
        assert!(a.validate_params(&bad).is_err(), "zero refund_commitment must be rejected");

        let mut bad = ok.clone();
        bad.t1 = bad.t0 + MAINNET_CLAIM_WINDOW_SECS - 1;
        assert!(
            a.validate_params(&bad).is_err(),
            "mainnet t1 < t0 + MAINNET_CLAIM_WINDOW_SECS must be rejected"
        );

        let mut edge = ok.clone();
        edge.t1 = edge.t0 + MAINNET_CLAIM_WINDOW_SECS;
        assert!(
            a.validate_params(&edge).is_ok(),
            "mainnet t1 == t0 + MAINNET_CLAIM_WINDOW_SECS is the minimum allowed"
        );

        let sep = EvmAdapter::new(421614, "http://localhost".into(), [0xEE; 20]).unwrap();
        let mut sep_edge = params(421614);
        sep_edge.t1 = sep_edge.t0 + 299;
        assert!(sep.validate_params(&sep_edge).is_err(), "testnet t1 < t0 + 300 must be rejected");
        sep_edge.t1 = sep_edge.t0 + 300;
        assert!(sep.validate_params(&sep_edge).is_ok(), "testnet t1 == t0 + 300 is allowed");
    }

    #[test]
    fn dleq_proof_bound_to_other_xmr_network_or_amount_is_refused() {
        use crate::dleq::{
            generate_adaptor_secret, prove_cross_curve_dleq, verify_cross_curve_dleq,
            REQUIRED_DLEQ_ROUNDS,
        };

        let a = EvmAdapter::new(42161, "http://localhost".into(), [0xEE; 20]).unwrap();
        let honest = params(42161); // MoneroNetwork::Mainnet, 150_000_000_000 piconero
        let (secret, _secp, _ed) = generate_adaptor_secret();
        let ctx = a.dleq_domain_context(&honest, b"recipient");
        let (t_secp, t_ed, proof) =
            prove_cross_curve_dleq(&secret, &ctx, REQUIRED_DLEQ_ROUNDS).unwrap();
        assert!(
            verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &ctx),
            "honest-context proof must verify"
        );

        // Attack: replay the same proof for a swap quoted on another
        // Monero network (e.g. stagenet XMR for mainnet-priced USDT).
        let mut evil_net = honest.clone();
        evil_net.monero_network = MoneroNetwork::Stagenet;
        let evil_net_ctx = a.dleq_domain_context(&evil_net, b"recipient");
        assert_ne!(ctx, evil_net_ctx, "context must bind Monero network");
        assert!(
            !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &evil_net_ctx),
            "proof bound to mainnet must be refused for stagenet params"
        );

        // Attack: replay the same proof for a different XMR amount
        // (e.g. lock less XMR than the EVM leg was priced against).
        let mut evil_amt = honest.clone();
        evil_amt.xmr_amount_piconero = honest.xmr_amount_piconero - 1;
        let evil_amt_ctx = a.dleq_domain_context(&evil_amt, b"recipient");
        assert_ne!(ctx, evil_amt_ctx, "context must bind XMR amount");
        assert!(
            !verify_cross_curve_dleq(&t_secp, &t_ed, &proof, &evil_amt_ctx),
            "proof bound to the quoted XMR amount must be refused for another amount"
        );

        let mut evil_testnet = honest.clone();
        evil_testnet.monero_network = MoneroNetwork::Testnet;
        assert!(
            !verify_cross_curve_dleq(
                &t_secp,
                &t_ed,
                &proof,
                &a.dleq_domain_context(&evil_testnet, b"recipient")
            ),
            "proof bound to mainnet must be refused for testnet params"
        );
    }

    fn mint_purpose(p: &EvmLockParams, h: &EvmLockHandle, purpose: LockPurpose) -> VerifiedLock {
        VerifiedLock::mint(
            "evm-escrow-v1",
            format!("eip155:{}", p.chain_id),
            h.lock_tx_hash.clone(),
            format!("0x{}", hex::encode(&p.asset)),
            p.amount_atomic,
            h.lock_block,
            p.t0,
            p.t1,
            h.swap_id,
            purpose,
        )
    }

    #[test]
    fn claim_refuses_refund_purpose_token_and_refund_refuses_claim_purpose_token() {
        let a = EvmAdapter::new(42161, "http://127.0.0.1:1".into(), [0xEE; 20]).unwrap();
        let p = params(42161);
        let h = EvmLockHandle {
            swap_id: [9u8; 32],
            nonce: 0,
            lock_tx_hash: "0xabc".into(),
            lock_block: 5,
        };
        let claim_tok = mint_purpose(&p, &h, LockPurpose::Claim);
        let refund_tok = mint_purpose(&p, &h, LockPurpose::Refund);
        let secret = [1u8; 32];

        let err = a
            .refund_with_secret_s_a(&claim_tok, &p, &h, &secret, None)
            .expect_err("claim-path token must not refund");
        assert!(
            err.to_string().contains("purpose"),
            "got: {err}"
        );

        let err = a
            .claim_with_secret_s_b(&refund_tok, &p, &h, &secret, None)
            .expect_err("refund-path token must not claim");
        assert!(
            err.to_string().contains("purpose"),
            "got: {err}"
        );

        let err = a
            .signal_xmr_locked_ready(&refund_tok, &p, &h)
            .expect_err("refund-path token must not signal ready");
        assert!(
            err.to_string().contains("purpose"),
            "got: {err}"
        );

        let err = a
            .signal_xmr_locked_ready(&claim_tok, &p, &h)
            .expect_err("claim-path token must not signal ready");
        assert!(
            err.to_string().contains("purpose"),
            "got: {err}"
        );
    }

    #[test]
    fn release_refuses_verified_lock_whose_fields_do_not_match_params() {
        let a = EvmAdapter::new(42161, "http://127.0.0.1:1".into(), [0xEE; 20]).unwrap();
        let p = params(42161);
        let nonce = 0u64;
        let tuple = EvmAdapter::swap_tuple(&p, nonce);
        let swap_id = compute_evm_swap_id(42161, &[0xEE; 20], &tuple);
        let h = EvmLockHandle {
            swap_id,
            nonce,
            lock_tx_hash: "0xabc".into(),
            lock_block: 5,
        };
        let mut mismatched = p.clone();
        mismatched.amount_atomic = p.amount_atomic + 1;
        let token = VerifiedLock::mint(
            "evm-escrow-v1",
            "eip155:42161".into(),
            h.lock_tx_hash.clone(),
            format!("0x{}", hex::encode(&p.asset)),
            p.amount_atomic,
            h.lock_block,
            p.t0,
            p.t1,
            swap_id,
            LockPurpose::Claim,
        );
        let err = a
            .claim_with_secret_s_b(&token, &mismatched, &h, &[1u8; 32], None)
            .expect_err("substituted amount must be refused before secret release");
        assert!(
            err.to_string().contains("swap_id") || err.to_string().contains("do not match"),
            "got: {err}"
        );

        let token_wrong_amount = VerifiedLock::mint(
            "evm-escrow-v1",
            "eip155:42161".into(),
            h.lock_tx_hash.clone(),
            format!("0x{}", hex::encode(&p.asset)),
            p.amount_atomic + 7,
            h.lock_block,
            p.t0,
            p.t1,
            swap_id,
            LockPurpose::Claim,
        );
        let err = a
            .claim_with_secret_s_b(&token_wrong_amount, &p, &h, &[1u8; 32], None)
            .expect_err("token amount that does not match params must be refused");
        assert!(err.to_string().contains("do not match"), "got: {err}");
    }

    #[test]
    fn verified_lock_is_not_clone() {
        trait AmbiguousIfClone<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfClone<()> for T {}
        impl<T: Clone> AmbiguousIfClone<u8> for T {}
        fn assert_not_clone<T: AmbiguousIfClone<()>>() {
            <T as AmbiguousIfClone<()>>::check();
        }
        assert_not_clone::<VerifiedLock>();
    }
}
