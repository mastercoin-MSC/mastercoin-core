//! Zero-dependency Ethereum RLP encoder, EIP-1559 transaction signer,
//! `MastercoinXmrEvmSwap.sol` ABI encoder/decoder, and HTTP/1.1 (+ SOCKS5/Tor)
//! JSON-RPC 2.0 client (MULTICHAIN-XMR-SWAP-SPEC Slice 3).

use std::io::{Read, Write};

use mastercoin_wire::hex;

use crate::btc_rpc::connect_tcp_or_socks5_isolated;
use crate::dleq::fill_os_random;
use crate::monero_leg::keccak256;
use crate::secp340::{ecdsa_sign_recoverable, Scalar};
use crate::swap_leg::SwapError;

/// Maximum EVM JSON-RPC HTTP response size (4 MiB) to prevent OOM DoS from untrusted endpoints.
pub const MAX_EVM_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Read an EVM RPC HTTP response with a strict upper bound, failing closed if exceeded.
/// Tolerates Windows `ConnectionReset`/`ConnectionAborted` after bytes have already arrived
/// on `Connection: close` responses; `call_raw` still validates complete HTTP headers and
/// `Content-Length` so genuinely truncated responses fail closed.
pub fn read_bounded_evm_response<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, SwapError> {
    let mut resp = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&chunk[..n]);
                if resp.len() > max_bytes {
                    return Err(SwapError::Rpc(format!(
                        "evm rpc response exceeded {max_bytes}-byte cap"
                    )));
                }
            }
            Err(e)
                if !resp.is_empty()
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    ) =>
            {
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(SwapError::Rpc(format!("evm rpc read: {e}"))),
        }
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Minimal RLP Encoder (EIP-1559 Type-2 Transactions)
// ---------------------------------------------------------------------------

pub fn rlp_encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return vec![data[0]];
    }
    if data.len() <= 55 {
        let mut out = Vec::with_capacity(1 + data.len());
        out.push(0x80 + (data.len() as u8));
        out.extend_from_slice(data);
        out
    } else {
        let len_bytes = be_minimal_usize(data.len());
        let mut out = Vec::with_capacity(1 + len_bytes.len() + data.len());
        out.push(0xb7 + (len_bytes.len() as u8));
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(data);
        out
    }
}

pub fn rlp_encode_u64(v: u64) -> Vec<u8> {
    if v == 0 {
        return vec![0x80];
    }
    let bytes = v.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(8);
    rlp_encode_bytes(&bytes[first..])
}

pub fn rlp_encode_u128(v: u128) -> Vec<u8> {
    if v == 0 {
        return vec![0x80];
    }
    let bytes = v.to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(16);
    rlp_encode_bytes(&bytes[first..])
}

pub fn rlp_encode_u256_be(bytes: &[u8; 32]) -> Vec<u8> {
    let Some(first) = bytes.iter().position(|&b| b != 0) else {
        return vec![0x80];
    };
    rlp_encode_bytes(&bytes[first..])
}

pub fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = items.iter().map(|i| i.len()).sum();
    let mut out = Vec::with_capacity(1 + 8 + payload_len);
    if payload_len <= 55 {
        out.push(0xc0 + (payload_len as u8));
    } else {
        let len_bytes = be_minimal_usize(payload_len);
        out.push(0xf7 + (len_bytes.len() as u8));
        out.extend_from_slice(&len_bytes);
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn be_minimal_usize(v: usize) -> Vec<u8> {
    let bytes = (v as u64).to_be_bytes();
    let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    bytes[first..].to_vec()
}

/// Unsigned EIP-1559 (Type `0x02`) Ethereum transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eip1559Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: [u8; 20],
    pub value: u128,
    pub data: Vec<u8>,
}

impl Eip1559Tx {
    /// Compute the EIP-1559 signing digest: `keccak256(0x02 || rlp([chain_id, nonce, ...]))`.
    pub fn signing_hash(&self) -> [u8; 32] {
        let fields = vec![
            rlp_encode_u64(self.chain_id),
            rlp_encode_u64(self.nonce),
            rlp_encode_u128(self.max_priority_fee_per_gas),
            rlp_encode_u128(self.max_fee_per_gas),
            rlp_encode_u64(self.gas_limit),
            rlp_encode_bytes(&self.to),
            rlp_encode_u128(self.value),
            rlp_encode_bytes(&self.data),
            rlp_encode_list(&[]), // empty access_list
        ];
        let mut preimage = Vec::with_capacity(1 + 256);
        preimage.push(0x02);
        preimage.extend_from_slice(&rlp_encode_list(&fields));
        keccak256(&preimage)
    }

    /// Sign with `sk` and return raw `0x02 || rlp(...)` bytes ready for `eth_sendRawTransaction`.
    pub fn sign(&self, sk: Scalar) -> Result<Vec<u8>, SwapError> {
        let digest = self.signing_hash();
        let (r, s, y_parity) = ecdsa_sign_recoverable(sk, &digest).map_err(SwapError::Crypto)?;
        let fields = vec![
            rlp_encode_u64(self.chain_id),
            rlp_encode_u64(self.nonce),
            rlp_encode_u128(self.max_priority_fee_per_gas),
            rlp_encode_u128(self.max_fee_per_gas),
            rlp_encode_u64(self.gas_limit),
            rlp_encode_bytes(&self.to),
            rlp_encode_u128(self.value),
            rlp_encode_bytes(&self.data),
            rlp_encode_list(&[]), // empty access_list
            rlp_encode_u64(y_parity as u64),
            rlp_encode_u256_be(&r),
            rlp_encode_u256_be(&s),
        ];
        let mut raw = Vec::with_capacity(1 + 320);
        raw.push(0x02);
        raw.extend_from_slice(&rlp_encode_list(&fields));
        Ok(raw)
    }
}

// ---------------------------------------------------------------------------
// Solidity ABI Encoders for `contracts/evm/MastercoinXmrEvmSwap.sol`
// ---------------------------------------------------------------------------

/// Solidity `MastercoinXmrEvmSwap.Swap` tuple fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmSwapTuple {
    pub depositor: [u8; 20],
    pub recipient: [u8; 20],
    pub asset: [u8; 20],
    pub amount: u128,
    pub claim_commitment: [u8; 20],
    pub refund_commitment: [u8; 20],
    pub t0: u64,
    pub t1: u64,
    pub nonce: u64,
}

fn abi_word_address(addr: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..32].copy_from_slice(addr);
    w
}

fn abi_word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn abi_word_u128(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..32].copy_from_slice(&v.to_be_bytes());
    w
}

fn append_swap_tuple(out: &mut Vec<u8>, s: &EvmSwapTuple) {
    out.extend_from_slice(&abi_word_address(&s.depositor));
    out.extend_from_slice(&abi_word_address(&s.recipient));
    out.extend_from_slice(&abi_word_address(&s.asset));
    out.extend_from_slice(&abi_word_u128(s.amount));
    out.extend_from_slice(&abi_word_address(&s.claim_commitment));
    out.extend_from_slice(&abi_word_address(&s.refund_commitment));
    out.extend_from_slice(&abi_word_u64(s.t0));
    out.extend_from_slice(&abi_word_u64(s.t1));
    out.extend_from_slice(&abi_word_u64(s.nonce));
}

pub fn abi_selector(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

/// Exact off-chain match for `MastercoinXmrEvmSwap.computeSwapId(Swap)`:
/// `keccak256(abi.encode(keccak256("Mastercoin:XmrEvmSwap:v1"), chainId, escrow, swap))`.
pub fn compute_evm_swap_id(chain_id: u64, escrow: &[u8; 20], s: &EvmSwapTuple) -> [u8; 32] {
    let domain_tag = keccak256(b"Mastercoin:XmrEvmSwap:v1");
    let mut buf = Vec::with_capacity(12 * 32);
    buf.extend_from_slice(&domain_tag);
    buf.extend_from_slice(&abi_word_u64(chain_id));
    buf.extend_from_slice(&abi_word_address(escrow));
    append_swap_tuple(&mut buf, s);
    keccak256(&buf)
}

pub fn abi_encode_lock(
    recipient: &[u8; 20],
    asset: &[u8; 20],
    amount: u128,
    claim_commitment: &[u8; 20],
    refund_commitment: &[u8; 20],
    t0: u64,
    t1: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 7 * 32);
    out.extend_from_slice(&abi_selector(
        "lock(address,address,uint256,address,address,uint64,uint64)",
    ));
    out.extend_from_slice(&abi_word_address(recipient));
    out.extend_from_slice(&abi_word_address(asset));
    out.extend_from_slice(&abi_word_u128(amount));
    out.extend_from_slice(&abi_word_address(claim_commitment));
    out.extend_from_slice(&abi_word_address(refund_commitment));
    out.extend_from_slice(&abi_word_u64(t0));
    out.extend_from_slice(&abi_word_u64(t1));
    out
}

pub fn abi_encode_set_ready(s: &EvmSwapTuple) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 9 * 32);
    out.extend_from_slice(&abi_selector(
        "setReady((address,address,address,uint256,address,address,uint64,uint64,uint256))",
    ));
    append_swap_tuple(&mut out, s);
    out
}

pub fn abi_encode_claim(s: &EvmSwapTuple, secret_be: &[u8; 32], payout_to: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 11 * 32);
    out.extend_from_slice(&abi_selector(
        "claim((address,address,address,uint256,address,address,uint64,uint64,uint256),bytes32,address)",
    ));
    append_swap_tuple(&mut out, s);
    out.extend_from_slice(secret_be);
    out.extend_from_slice(&abi_word_address(payout_to));
    out
}

pub fn abi_encode_refund(s: &EvmSwapTuple, secret_be: &[u8; 32], payout_to: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 11 * 32);
    out.extend_from_slice(&abi_selector(
        "refund((address,address,address,uint256,address,address,uint64,uint64,uint256),bytes32,address)",
    ));
    append_swap_tuple(&mut out, s);
    out.extend_from_slice(secret_be);
    out.extend_from_slice(&abi_word_address(payout_to));
    out
}

pub fn abi_encode_swaps_query(swap_id: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&abi_selector("swaps(bytes32)"));
    out.extend_from_slice(swap_id);
    out
}

pub fn abi_encode_revealed_secret_query(swap_id: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&abi_selector("revealedSecret(bytes32)"));
    out.extend_from_slice(swap_id);
    out
}

pub fn abi_encode_next_nonce_query() -> Vec<u8> {
    abi_selector("nextNonce()").to_vec()
}

/// ERC-20 `allowance(address owner, address spender)` calldata (`0xdd62ed3e`).
pub fn abi_encode_erc20_allowance(owner: &[u8; 20], spender: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&abi_selector("allowance(address,address)"));
    out.extend_from_slice(&abi_word_address(owner));
    out.extend_from_slice(&abi_word_address(spender));
    out
}

/// ERC-20 `approve(address spender, uint256 value)` calldata (`0x095ea7b3`).
pub fn abi_encode_erc20_approve(spender: &[u8; 20], amount: u128) -> Vec<u8> {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&abi_selector("approve(address,uint256)"));
    out.extend_from_slice(&abi_word_address(spender));
    out.extend_from_slice(&abi_word_u128(amount));
    out
}

/// ERC-20 `balanceOf(address account)` calldata (`0x70a08231`).
pub fn abi_encode_erc20_balance_of(owner: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&abi_selector("balanceOf(address)"));
    out.extend_from_slice(&abi_word_address(owner));
    out
}

/// ERC-20 `decimals()` calldata (`0x313ce567`).
pub fn abi_encode_erc20_decimals() -> Vec<u8> {
    abi_selector("decimals()").to_vec()
}

/// ERC-20 `transfer(address to, uint256 value)` calldata (`0xa9059cbb`).
pub fn abi_encode_erc20_transfer(to: &[u8; 20], amount: u128) -> Vec<u8> {
    let mut out = Vec::with_capacity(68);
    out.extend_from_slice(&abi_selector("transfer(address,uint256)"));
    out.extend_from_slice(&abi_word_address(to));
    out.extend_from_slice(&abi_word_u128(amount));
    out
}

/// ERC-20 `transferFrom(address from, address to, uint256 value)` calldata (`0x23b872dd`).
pub fn abi_encode_erc20_transfer_from(
    from: &[u8; 20],
    to: &[u8; 20],
    amount: u128,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(100);
    out.extend_from_slice(&abi_selector("transferFrom(address,address,uint256)"));
    out.extend_from_slice(&abi_word_address(from));
    out.extend_from_slice(&abi_word_address(to));
    out.extend_from_slice(&abi_word_u128(amount));
    out
}

/// Tether USDT `isBlackListed(address)` calldata (`0xe47d6060`, capital `L`).
pub fn abi_encode_is_blacklisted_usdt(addr: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&abi_selector("isBlackListed(address)"));
    out.extend_from_slice(&abi_word_address(addr));
    out
}

/// Circle USDC `isBlacklisted(address)` calldata (`0xfe575a87`, lowercase `l`).
pub fn abi_encode_is_blacklisted_usdc(addr: &[u8; 20]) -> Vec<u8> {
    let mut out = Vec::with_capacity(36);
    out.extend_from_slice(&abi_selector("isBlacklisted(address)"));
    out.extend_from_slice(&abi_word_address(addr));
    out
}

/// Pausable ERC-20 `paused()` calldata (`0x5c975abb`, shared by USDT & USDC).
pub fn abi_encode_paused() -> Vec<u8> {
    abi_selector("paused()").to_vec()
}

/// Strictly decode a 32-byte ABI `bool` word (fails closed on malformed length or non-0/1 values).
pub fn decode_abi_bool(word: &[u8]) -> Result<bool, SwapError> {
    if word.len() != 32 || !word[..31].iter().all(|&b| b == 0) {
        return Err(SwapError::Rpc(
            "invalid ABI bool word (expected 32 bytes with zero upper 31 bytes)".into(),
        ));
    }
    match word[31] {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(SwapError::Rpc(format!("non-boolean ABI bool value {other}"))),
    }
}

/// SafeERC20 return-value validator (OpenZeppelin v5 semantics):
/// - Accepts empty return data (`[]`) for legacy non-standard USDT `approve`/`transfer`/`transferFrom`.
/// - Accepts canonical 32-byte ABI `true`.
/// - Fails closed on 32-byte `false`, truncated/oversized return data, or non-boolean words.
pub fn decode_safe_erc20_return(raw: &[u8]) -> Result<(), SwapError> {
    if raw.is_empty() {
        return Ok(());
    }
    match decode_abi_bool(raw)? {
        true => Ok(()),
        false => Err(SwapError::InvalidState(
            "ERC-20 operation returned false (SafeERC20 fail-closed)".into(),
        )),
    }
}

/// Decode a 32-byte big-endian ABI `uint256` into `u128` (fails closed on overflow).
pub fn decode_abi_u128(word: &[u8]) -> Result<u128, SwapError> {
    if word.len() < 32 {
        return Err(SwapError::Rpc("short ABI uint256 word".into()));
    }
    if word[..16].iter().any(|&b| b != 0) {
        return Err(SwapError::Rpc("ABI uint256 value overflows u128".into()));
    }
    Ok(u128::from_be_bytes(word[16..32].try_into().unwrap()))
}

/// Decode a 32-byte big-endian ABI `uint256` into `u64` (fails closed on non-zero upper 24 bytes).
pub fn decode_abi_u64(word: &[u8]) -> Result<u64, SwapError> {
    if word.len() < 32 {
        return Err(SwapError::Rpc("short ABI uint256 word".into()));
    }
    if word[..24].iter().any(|&b| b != 0) {
        return Err(SwapError::Rpc("ABI uint256 value overflows u64".into()));
    }
    Ok(u64::from_be_bytes(word[24..32].try_into().unwrap()))
}

/// Canonical EVM log topic0 for `MastercoinXmrEvmSwap.SwapLocked`.
pub fn swap_locked_event_topic() -> [u8; 32] {
    keccak256(
        b"SwapLocked(bytes32,address,address,(address,address,address,uint256,address,address,uint64,uint64,uint256))",
    )
}

/// On-chain `MastercoinXmrEvmSwap.Stage` enum decoded from `swaps(bytes32)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvmSwapStage {
    Invalid = 0,
    Pending = 1,
    Ready = 2,
    Claimed = 3,
    Refunded = 4,
}

impl EvmSwapStage {
    pub fn from_abi_word(bytes: &[u8]) -> Result<Self, SwapError> {
        if bytes.len() != 32 || !bytes[..31].iter().all(|&b| b == 0) {
            return Err(SwapError::Rpc(
                "invalid ABI uint8 word for Stage (expected 32 bytes with zero upper 31 bytes)"
                    .into(),
            ));
        }
        match bytes[31] {
            0 => Ok(EvmSwapStage::Invalid),
            1 => Ok(EvmSwapStage::Pending),
            2 => Ok(EvmSwapStage::Ready),
            3 => Ok(EvmSwapStage::Claimed),
            4 => Ok(EvmSwapStage::Refunded),
            other => Err(SwapError::Rpc(format!("unknown EVM swap stage {other}"))),
        }
    }
}

// ---------------------------------------------------------------------------
// Zero-Dependency HTTP/1.1 (+ SOCKS5/Tor) Ethereum JSON-RPC 2.0 Client
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvmBlockHeader {
    pub number: u64,
    pub timestamp: u64,
}

#[derive(Clone, Debug)]
pub struct EvmRpcClient {
    pub url: String,
    pub socks5_proxy: Option<String>,
    pub isolation_token: String,
    pub timeout_ms: u64,
}

impl EvmRpcClient {
    pub fn new(url: impl Into<String>) -> Self {
        let mut tok = [0u8; 16];
        fill_os_random(&mut tok);
        Self {
            url: url.into(),
            socks5_proxy: None,
            isolation_token: format!("mc-evm-{}", hex::encode(&tok)),
            timeout_ms: 30_000,
        }
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    pub fn with_isolation_token(mut self, token: impl Into<String>) -> Self {
        self.isolation_token = token.into();
        self
    }

    fn parse_host_path(&self) -> Result<(String, String), SwapError> {
        let stripped = self
            .url
            .strip_prefix("http://")
            .unwrap_or(self.url.as_str());
        if self.url.starts_with("https://") {
            return Err(SwapError::Rpc(
                "EvmRpcClient is std-only HTTP/1.1; use a local RPC node or TLS-terminating proxy / Tor .onion HTTP endpoint".into(),
            ));
        }
        let (host_port, path) = match stripped.split_once('/') {
            Some((h, p)) => (h.to_string(), format!("/{p}")),
            None => (stripped.to_string(), "/".to_string()),
        };
        if !host_port.contains(':') {
            Ok((format!("{host_port}:8545"), path))
        } else {
            Ok((host_port, path))
        }
    }

    pub fn call_raw(&self, method: &str, params_json: &str) -> Result<String, SwapError> {
        if self.url.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(SwapError::Rpc(
                "EVM RPC URL contains forbidden CR/LF or NUL byte".into(),
            ));
        }
        if method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
        {
            return Err(SwapError::Rpc(
                "EVM RPC method contains invalid characters".into(),
            ));
        }
        let (host_port, path) = self.parse_host_path()?;
        if host_port.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            || path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
        {
            return Err(SwapError::Rpc(
                "EVM RPC host/path contains forbidden control or whitespace characters".into(),
            ));
        }
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params_json}}}"#
        );
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut stream = connect_tcp_or_socks5_isolated(
            &host_port,
            self.socks5_proxy.as_deref(),
            self.timeout_ms,
            Some(&self.isolation_token),
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("evm rpc write: {e}")))?;
        let resp = read_bounded_evm_response(&mut stream, MAX_EVM_RPC_RESPONSE_BYTES)?;
        let text = String::from_utf8(resp)
            .map_err(|e| SwapError::Rpc(format!("evm rpc non-utf8: {e}")))?;
        let (headers, resp_body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| SwapError::Rpc("malformed EVM HTTP response".into()))?;
        let status = headers.lines().next().unwrap_or("");
        if !status.contains(" 200 ") {
            return Err(SwapError::Rpc(format!("evm HTTP error: {status}")));
        }
        if headers.lines().skip(1).any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.starts_with("transfer-encoding:") && lower.contains("chunked")
        }) {
            return Err(SwapError::Rpc(
                "EvmRpcClient refuses HTTP Transfer-Encoding: chunked responses".into(),
            ));
        }
        for line in headers.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    if let Ok(expected_len) = v.trim().parse::<usize>() {
                        if resp_body.len() < expected_len {
                            return Err(SwapError::Rpc(format!(
                                "truncated EVM HTTP response body ({} < Content-Length {})",
                                resp_body.len(),
                                expected_len
                            )));
                        }
                    }
                }
            }
        }
        if resp_body.contains(r#""error""#) && !resp_body.contains(r#""error":null"#) {
            return Err(SwapError::Rpc(format!("evm JSON-RPC error: {resp_body}")));
        }
        Ok(resp_body.to_string())
    }

    pub fn eth_chain_id(&self) -> Result<u64, SwapError> {
        let resp = self.call_raw("eth_chainId", "[]")?;
        let hex_str = extract_json_str(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing result in eth_chainId: {resp}")))?;
        parse_hex_u64(&hex_str)
    }

    pub fn eth_get_block_by_tag(&self, tag: &str) -> Result<EvmBlockHeader, SwapError> {
        let params = format!(r#"["{tag}",false]"#);
        let resp = self.call_raw("eth_getBlockByNumber", &params)?;
        let num_hex = extract_json_str(&resp, "number")
            .ok_or_else(|| SwapError::Rpc(format!("missing block number for tag {tag}: {resp}")))?;
        let ts_hex = extract_json_str(&resp, "timestamp")
            .ok_or_else(|| SwapError::Rpc(format!("missing timestamp for tag {tag}: {resp}")))?;
        Ok(EvmBlockHeader {
            number: parse_hex_u64(&num_hex)?,
            timestamp: parse_hex_u64(&ts_hex)?,
        })
    }

    pub fn eth_call(
        &self,
        to: &[u8; 20],
        data: &[u8],
        block_tag: &str,
    ) -> Result<Vec<u8>, SwapError> {
        self.eth_call_inner(None, to, data, block_tag)
    }

    /// `eth_call` with an explicit `from`, so a state-changing call can be
    /// dry-run exactly as the signer would execute it. A contract revert
    /// surfaces as a JSON-RPC error here and never reaches the mempool.
    pub fn eth_call_from(
        &self,
        from: &[u8; 20],
        to: &[u8; 20],
        data: &[u8],
        tag: &str,
    ) -> Result<Vec<u8>, SwapError> {
        self.eth_call_inner(Some(from), to, data, tag)
    }

    fn eth_call_inner(
        &self,
        from: Option<&[u8; 20]>,
        to: &[u8; 20],
        data: &[u8],
        block_tag: &str,
    ) -> Result<Vec<u8>, SwapError> {
        let from_field = match from {
            Some(addr) => format!(r#""from":"0x{}", "#, hex::encode(addr)),
            None => String::new(),
        };
        let params = format!(
            r#"[{{{from_field}"to":"0x{}","data":"0x{}"}},"{block_tag}"]"#,
            hex::encode(to),
            hex::encode(data)
        );
        let resp = self.call_raw("eth_call", &params)?;
        let hex_str = extract_json_str(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing result in eth_call: {resp}")))?;
        let stripped = hex_str.strip_prefix("0x").unwrap_or(&hex_str);
        hex::decode(stripped).map_err(|e| SwapError::Rpc(format!("invalid eth_call hex: {e}")))
    }

    pub fn eth_get_transaction_count(&self, addr: &[u8; 20]) -> Result<u64, SwapError> {
        let params = format!(r#"["0x{}","pending"]"#, hex::encode(addr));
        let resp = self.call_raw("eth_getTransactionCount", &params)?;
        let hex_str = extract_json_str(&resp, "result").ok_or_else(|| {
            SwapError::Rpc(format!("missing result in eth_getTransactionCount: {resp}"))
        })?;
        parse_hex_u64(&hex_str)
    }

    pub fn eth_gas_price(&self) -> Result<u128, SwapError> {
        let resp = self.call_raw("eth_gasPrice", "[]")?;
        let hex_str = extract_json_str(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing result in eth_gasPrice: {resp}")))?;
        parse_hex_u128(&hex_str)
    }

    pub fn eth_send_raw_transaction(&self, raw_tx: &[u8]) -> Result<String, SwapError> {
        let params = format!(r#"["0x{}"]"#, hex::encode(raw_tx));
        let resp = self.call_raw("eth_sendRawTransaction", &params)?;
        extract_json_str(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing tx hash in eth_sendRawTransaction: {resp}")))
    }

    /// Query deployed runtime bytecode at `addr` (`eth_getCode`).
    pub fn eth_get_code(&self, addr: &[u8; 20], block_tag: &str) -> Result<Vec<u8>, SwapError> {
        let params = format!(r#"["0x{}","{block_tag}"]"#, hex::encode(addr));
        let resp = self.call_raw("eth_getCode", &params)?;
        let hex_str = extract_json_str(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing result in eth_getCode: {resp}")))?;
        let stripped = hex_str
            .strip_prefix("0x")
            .or_else(|| hex_str.strip_prefix("0X"))
            .unwrap_or(&hex_str);
        if stripped.is_empty() {
            return Ok(Vec::new());
        }
        hex::decode(stripped).map_err(|e| SwapError::Rpc(format!("invalid eth_getCode hex: {e}")))
    }

    /// Query native balance (wei) at `addr` (`eth_getBalance`).
    pub fn eth_get_balance(&self, addr: &[u8; 20], block_tag: &str) -> Result<u128, SwapError> {
        let params = format!(r#"["0x{}","{block_tag}"]"#, hex::encode(addr));
        let resp = self.call_raw("eth_getBalance", &params)?;
        let hex_str = extract_json_str(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing result in eth_getBalance: {resp}")))?;
        parse_hex_u128(&hex_str)
    }

    /// Query `eth_getTransactionReceipt`: returns `Ok(None)` while pending, or
    /// `Ok(Some((block_number, status_ok)))` once mined.
    pub fn eth_get_transaction_receipt_status(
        &self,
        tx_hash: &str,
    ) -> Result<Option<(u64, bool)>, SwapError> {
        let clean = tx_hash.strip_prefix("0x").or_else(|| tx_hash.strip_prefix("0X")).unwrap_or(tx_hash);
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SwapError::InvalidProof("invalid EVM tx_hash hex".into()));
        }
        let params = format!(r#"["0x{}"]"#, clean.to_ascii_lowercase());
        let resp = self.call_raw("eth_getTransactionReceipt", &params)?;
        if receipt_result_is_pending_shaped(&resp) {
            return Ok(None);
        }
        let blk_hex = extract_json_str(&resp, "blockNumber").ok_or_else(|| {
            SwapError::Rpc(format!("missing blockNumber in receipt: {resp}"))
        })?;
        let status_hex = extract_json_str(&resp, "status").ok_or_else(|| {
            SwapError::Rpc(format!("missing status in receipt: {resp}"))
        })?;
        let block_number = parse_hex_u64(&blk_hex)?;
        let status = parse_hex_u64(&status_hex)?;
        Ok(Some((block_number, status == 1)))
    }

    /// Parse the authoritative on-chain `SwapLocked(bytes32 indexed swapId, address indexed depositor,
    /// address indexed recipient, Swap swap)` log emitted by `expected_escrow` in `tx_hash`.
    /// Returns `Ok(None)` while pending, or `Ok(Some((block_number, swap_id, nonce)))` once mined
    /// and succeeded (`status == 1`). Eliminates the global `nextNonce()` concurrent-user race.
    pub fn eth_get_swap_locked_receipt(
        &self,
        tx_hash: &str,
        expected_escrow: &[u8; 20],
    ) -> Result<Option<(u64, [u8; 32], u64)>, SwapError> {
        let clean = tx_hash
            .strip_prefix("0x")
            .or_else(|| tx_hash.strip_prefix("0X"))
            .unwrap_or(tx_hash);
        if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(SwapError::InvalidProof("invalid EVM tx_hash hex".into()));
        }
        let params = format!(r#"["0x{}"]"#, clean.to_ascii_lowercase());
        let resp = self.call_raw("eth_getTransactionReceipt", &params)?;
        if receipt_result_is_pending_shaped(&resp) {
            return Ok(None);
        }
        let blk_hex = extract_json_str(&resp, "blockNumber")
            .ok_or_else(|| SwapError::Rpc(format!("missing blockNumber in receipt: {resp}")))?;
        let status_hex = extract_json_str(&resp, "status")
            .ok_or_else(|| SwapError::Rpc(format!("missing status in receipt: {resp}")))?;
        let block_number = parse_hex_u64(&blk_hex)?;
        if parse_hex_u64(&status_hex)? != 1 {
            return Err(SwapError::InvalidState(format!(
                "EVM lock transaction 0x{clean} reverted on-chain"
            )));
        }

        let topic0_hex = format!("0x{}", hex::encode(&swap_locked_event_topic()));
        let escrow_hex = format!("0x{}", hex::encode(expected_escrow));

        let logs_key = resp
            .find(r#""logs""#)
            .ok_or_else(|| SwapError::Rpc("receipt missing logs array".into()))?;
        let after_logs = &resp[logs_key + 6..];
        let arr_start = after_logs
            .find('[')
            .ok_or_else(|| SwapError::Rpc("receipt logs missing opening '['".into()))?;
        let mut depth = 0usize;
        let mut in_str = false;
        let mut esc = false;
        let mut arr_end_opt = None;
        for (idx, b) in after_logs[arr_start..].bytes().enumerate() {
            if esc {
                esc = false;
                continue;
            }
            if in_str {
                if b == b'\\' {
                    esc = true;
                } else if b == b'"' {
                    in_str = false;
                }
                continue;
            }
            match b {
                b'"' => in_str = true,
                b'[' => depth += 1,
                b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        arr_end_opt = Some(arr_start + idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        let arr_end = arr_end_opt
            .ok_or_else(|| SwapError::Rpc("receipt logs missing closing ']'".into()))?;
        let logs_slice = &after_logs[arr_start + 1..arr_end];
        let mut cursor = 0usize;
        while let Some(obj_rel) = logs_slice[cursor..].find('{') {
            let start = cursor + obj_rel;
            let Some(end_rel) = logs_slice[start..].find('}') else {
                break;
            };
            let entry = &logs_slice[start..=start + end_rel];
            cursor = start + end_rel + 1;

            let addr_ok = extract_json_str(entry, "address")
                .map(|a| a.eq_ignore_ascii_case(&escrow_hex))
                .unwrap_or(false);
            if !addr_ok {
                continue;
            }
            let Some(t_pos) = entry.find(r#""topics""#) else {
                continue;
            };
            let Some(t_open) = entry[t_pos..].find('[') else {
                continue;
            };
            let Some(t_close) = entry[t_pos + t_open..].find(']') else {
                continue;
            };
            let topics_str = &entry[t_pos + t_open + 1..t_pos + t_open + t_close];
            let mut topics: Vec<String> = Vec::new();
            let mut ti = 0usize;
            let tb = topics_str.as_bytes();
            while ti < tb.len() {
                if tb[ti] == b'"' {
                    let s = ti + 1;
                    let mut e = s;
                    while e < tb.len() && tb[e] != b'"' {
                        e += 1;
                    }
                    topics.push(topics_str[s..e].to_string());
                    ti = e + 1;
                } else {
                    ti += 1;
                }
            }
            if topics.len() < 2 || !topics[0].eq_ignore_ascii_case(&topic0_hex) {
                continue;
            }
            let swap_id_clean = topics[1]
                .strip_prefix("0x")
                .or_else(|| topics[1].strip_prefix("0X"))
                .unwrap_or(&topics[1]);
            let swap_id_bytes = hex::decode(swap_id_clean)
                .map_err(|e| SwapError::Rpc(format!("invalid SwapLocked swapId hex: {e}")))?;
            if swap_id_bytes.len() != 32 {
                return Err(SwapError::Rpc("SwapLocked topic1 swapId != 32 bytes".into()));
            }
            let mut swap_id = [0u8; 32];
            swap_id.copy_from_slice(&swap_id_bytes);

            let data_hex = extract_json_str(entry, "data")
                .ok_or_else(|| SwapError::Rpc("SwapLocked log missing data".into()))?;
            let data_clean = data_hex
                .strip_prefix("0x")
                .or_else(|| data_hex.strip_prefix("0X"))
                .unwrap_or(&data_hex);
            let data_bytes = hex::decode(data_clean)
                .map_err(|e| SwapError::Rpc(format!("invalid SwapLocked data hex: {e}")))?;
            // Swap struct is 9 static ABI words (288 bytes); field 8 (bytes 256..288) is `nonce`.
            if data_bytes.len() < 9 * 32 {
                return Err(SwapError::Rpc(format!(
                    "SwapLocked data too short: {} bytes (need >= 288)",
                    data_bytes.len()
                )));
            }
            let nonce = decode_abi_u64(&data_bytes[8 * 32..9 * 32])?;
            return Ok(Some((block_number, swap_id, nonce)));
        }

        Err(SwapError::InvalidProof(format!(
            "EVM receipt for 0x{clean} did not emit SwapLocked from escrow {escrow_hex}"
        )))
    }
}

pub fn parse_eth_address(s: &str) -> Result<[u8; 20], SwapError> {
    let stripped = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let bytes = hex::decode(stripped)
        .map_err(|e| SwapError::InvalidProof(format!("invalid EVM address hex: {e}")))?;
    if bytes.len() != 20 {
        return Err(SwapError::InvalidProof(format!(
            "EVM address must be 20 bytes, got {}",
            bytes.len()
        )));
    }
    Ok(bytes.try_into().unwrap())
}

fn has_non_null_json_error(resp: &str) -> bool {
    let key = r#""error""#;
    let mut offset = 0usize;
    while let Some(rel) = resp[offset..].find(key) {
        let pos = offset + rel;
        let prev = resp[..pos].trim_end().as_bytes().last().copied();
        offset = pos + key.len();
        if !matches!(prev, Some(b'{') | Some(b',')) {
            continue;
        }
        let rest = resp[offset..].trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            return true;
        };
        let after_val = after_colon.trim_start();
        let Some(tail) = after_val.strip_prefix("null") else {
            return true;
        };
        let next = tail.trim_start().as_bytes().first().copied();
        if !matches!(next, Some(b',') | Some(b'}')) {
            return true;
        }
    }
    false
}

/// Match ONLY explicit pending sentinels (`null`, `"pending"`, `"queued"`)
/// in an `eth_getTransactionReceipt` JSON-RPC response. Unexpected JSON
/// types/values (numbers, booleans, arrays, arbitrary strings such as
/// `"0x0"`, receipt objects, malformed syntax, or error responses) return
/// `false` so callers fail closed instead of treating corrupt responses
/// as pending (QA #1109 B-3).
pub fn receipt_result_is_pending_shaped(resp: &str) -> bool {
    if has_non_null_json_error(resp) {
        return false;
    }
    let key = r#""result""#;
    let mut offset = 0usize;
    while let Some(rel) = resp[offset..].find(key) {
        let pos = offset + rel;
        let prev = resp[..pos].trim_end().as_bytes().last().copied();
        offset = pos + key.len();
        if !matches!(prev, Some(b'{') | Some(b',')) {
            continue;
        }
        let rest = resp[offset..].trim_start();
        let Some(after_colon) = rest.strip_prefix(':') else {
            return false;
        };
        let after = after_colon.trim_start();
        let tail = if let Some(t) = after.strip_prefix("null") {
            t
        } else if let Some(t) = after.strip_prefix(r#""pending""#) {
            t
        } else if let Some(t) = after.strip_prefix(r#""queued""#) {
            t
        } else {
            return false;
        };
        let next = tail.trim_start().as_bytes().first().copied();
        return matches!(next, Some(b',') | Some(b'}'));
    }
    false
}

fn parse_hex_u64(s: &str) -> Result<u64, SwapError> {
    let stripped = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if stripped.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(stripped, 16)
        .map_err(|e| SwapError::Rpc(format!("invalid hex u64 '{s}': {e}")))
}

fn parse_hex_u128(s: &str) -> Result<u128, SwapError> {
    let stripped = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if stripped.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(stripped, 16)
        .map_err(|e| SwapError::Rpc(format!("invalid hex u128 '{s}': {e}")))
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

#[cfg(test)]
mod receipt_pending_shape_tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::{receipt_result_is_pending_shaped, EvmRpcClient};

    #[test]
    fn explicit_pending_sentinels_are_pending_shaped() {
        for resp in [
            r#"{"jsonrpc":"2.0","id":1,"result":null}"#,
            r#"{"jsonrpc":"2.0","id":1,"result": null }"#,
            r#"{"jsonrpc":"2.0","id":1,"result":"pending"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result": "queued", "extra":1}"#,
            r#"{"jsonrpc":"2.0","id":1,"error":null,"result":null}"#,
        ] {
            assert!(
                receipt_result_is_pending_shaped(resp),
                "explicit pending sentinel must be accepted: {resp}"
            );
        }
    }

    #[test]
    fn unexpected_or_malformed_receipt_results_fail_closed() {
        for resp in [
            r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":"0x1"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":"unknown"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":"PENDING"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":"pending_tx"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":"queued_tx"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":0}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":123}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":true}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":false}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":[]}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"blockNumber":"0x1","status":"0x1","logs":[]}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"status":"0x1"}}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":nullified}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":null123}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":::null}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":null"#,
            r#"{"jsonrpc":"2.0","id":1,"result":null,"error":{"code":-32000,"message":"boom"}}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"not-json-at-all"#,
        ] {
            assert!(
                !receipt_result_is_pending_shaped(resp),
                "unexpected/malformed receipt result must fail closed: {resp}"
            );
        }
    }

    fn serve_once(body: &'static str) -> (String, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut req = [0u8; 4096];
            let _ = stream.read(&mut req);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn receipt_call_sites_fail_closed_on_non_pending_results() {
        let tx_hash = format!("0x{}", "ab".repeat(32));
        for pending_body in [
            r#"{"jsonrpc":"2.0","id":1,"result":null}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":"pending"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":"queued"}"#,
        ] {
            let (url, h) = serve_once(pending_body);
            assert_eq!(
                EvmRpcClient::new(url)
                    .eth_get_transaction_receipt_status(&tx_hash)
                    .unwrap(),
                None,
                "status call site must treat {pending_body} as pending"
            );
            h.join().unwrap();

            let (url, h) = serve_once(pending_body);
            assert_eq!(
                EvmRpcClient::new(url)
                    .eth_get_swap_locked_receipt(&tx_hash, &[0xEE; 20])
                    .unwrap(),
                None,
                "swap_locked call site must treat {pending_body} as pending"
            );
            h.join().unwrap();
        }

        for bad_body in [
            r#"{"jsonrpc":"2.0","id":1,"result":"0x0"}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":42}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":true}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":[]}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":nullified}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":{"status":"0x1"}}"#,
        ] {
            let (url, h) = serve_once(bad_body);
            assert!(
                EvmRpcClient::new(url)
                    .eth_get_transaction_receipt_status(&tx_hash)
                    .is_err(),
                "status call site must fail closed on {bad_body}"
            );
            h.join().unwrap();

            let (url, h) = serve_once(bad_body);
            assert!(
                EvmRpcClient::new(url)
                    .eth_get_swap_locked_receipt(&tx_hash, &[0xEE; 20])
                    .is_err(),
                "swap_locked call site must fail closed on {bad_body}"
            );
            h.join().unwrap();
        }
    }
}
