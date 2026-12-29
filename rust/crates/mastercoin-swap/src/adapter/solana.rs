//! `SolanaAdapter` — Native same-curve Ed25519 counterparty settlement adapter
//! for Solana (`SOL` + SPL / Token-2022 `USDC`, `USDT`) implementing
//! [`CounterpartySettlementAdapter`] (MULTICHAIN-XMR-SWAP-SPEC §1 & §4).
//!
//! Because Solana and Monero share the exact same Ed25519 prime-order subgroup
//! `ED_L`, `s_a` and `s_b` bind directly (`S_a = s_a * G_ed`, `S_b = s_b * G_ed`)
//! without cross-curve DLEQ proofs. Zero external `crates.io` dependencies.

use std::io::{Read, Write};

use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use super::{
    CounterpartyCurve, CounterpartyJournalEnvelope, CounterpartySettlementAdapter,
    CounterpartySettlementStatus, LockPurpose, VerifiedLock,
};
use crate::btc_rpc::connect_tcp_or_socks5_isolated;
use crate::dleq::{ed_mul_g_ct, ed_point_to_bytes, U256};
use crate::monero_leg::MoneroNetwork;
use crate::swap_leg::SwapError;

pub const SOLANA_ADAPTER_ID: &str = "solana-anchor-v1";
/// 35 minutes lead time before `t0` so 10 Monero confirmations (~20 min) always clear safely.
pub const SOLANA_MIN_XMR_LOCK_LEAD_SECS: u64 = 2_100;
pub const SOLANA_MIN_TIMEOUT_DELTA_SECS: u64 = 300;

/// Canonical fixed-layout binary escrow account state (257 bytes) stored in the Solana PDA:
/// `[stage: u8][swap_id: 32][depositor: 32][recipient: 32][mint: 32][amount_u64_le: 8]`
/// `[claim_pk: 32][refund_pk: 32][t0_u64_le: 8][t1_u64_le: 8][revealed_secret: 32][reserved: 8]`.
pub const SOLANA_ESCROW_ACCOUNT_LEN: usize = 257;

/// Hard cap on a Solana JSON-RPC HTTP response body (4 MiB). A hostile or
/// compromised RPC endpoint must not be able to exhaust memory with an
/// unbounded `read_to_end`; reads beyond this bound fail closed.
pub const MAX_SOLANA_RPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Process-local counter mixed into per-session Tor isolation tokens so two
/// clients created in the same nanosecond still get distinct tokens.
static SOLANA_SESSION_COUNTER: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Derive a fresh per-session Tor stream-isolation token (RFC 1929 password)
/// for one `SolanaRpcClient` session. Std-only: SHA-256 over the RPC URL,
/// the process id, the wall-clock nanos and a process-local counter.
fn fresh_solana_session_token(url: &str) -> String {
    let seq = SOLANA_SESSION_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut pre = Vec::new();
    pre.extend_from_slice(b"mastercoin-solana-tor-isolation-v1");
    pre.extend_from_slice(url.as_bytes());
    pre.extend_from_slice(&std::process::id().to_le_bytes());
    pre.extend_from_slice(&nanos.to_le_bytes());
    pre.extend_from_slice(&seq.to_le_bytes());
    hex::encode(&sha256(&pre)[..16])
}

/// Read an HTTP response from `stream` with a hard size bound: at most
/// `MAX_SOLANA_RPC_RESPONSE_BYTES` bytes are accepted; one extra byte is
/// read so an oversized response is detected and fails closed with
/// `SwapError::Rpc` instead of being silently truncated.
fn read_bounded_solana_response(stream: &mut impl Read) -> Result<Vec<u8>, SwapError> {
    let mut resp = Vec::new();
    stream
        .take(MAX_SOLANA_RPC_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut resp)
        .map_err(|e| SwapError::Rpc(format!("solana rpc read: {e}")))?;
    if resp.len() > MAX_SOLANA_RPC_RESPONSE_BYTES {
        return Err(SwapError::Rpc(format!(
            "solana rpc response exceeds {MAX_SOLANA_RPC_RESPONSE_BYTES} byte limit"
        )));
    }
    Ok(resp)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SolanaCluster {
    MainnetBeta,
    Devnet,
    Testnet,
}

impl SolanaCluster {
    pub fn domain_id(&self) -> &'static str {
        match self {
            SolanaCluster::MainnetBeta => "solana:mainnet-beta",
            SolanaCluster::Devnet => "solana:devnet",
            SolanaCluster::Testnet => "solana:testnet",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SolanaEscrowStage {
    Invalid = 0,
    Pending = 1,
    Ready = 2,
    Claimed = 3,
    Refunded = 4,
}

impl SolanaEscrowStage {
    pub fn from_u8(v: u8) -> Result<Self, SwapError> {
        match v {
            0 => Ok(SolanaEscrowStage::Invalid),
            1 => Ok(SolanaEscrowStage::Pending),
            2 => Ok(SolanaEscrowStage::Ready),
            3 => Ok(SolanaEscrowStage::Claimed),
            4 => Ok(SolanaEscrowStage::Refunded),
            other => Err(SwapError::Rpc(format!("unknown Solana escrow stage {other}"))),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolanaLockParams {
    pub cluster: SolanaCluster,
    pub program_id: [u8; 32],
    /// `[0; 32]` = native SOL, else SPL / Token-2022 mint pubkey (e.g. USDC).
    pub mint: [u8; 32],
    pub amount_atomic: u64,
    pub monero_network: MoneroNetwork,
    pub xmr_amount_piconero: u128,
    pub depositor: [u8; 32],
    pub recipient: [u8; 32],
    /// Ed25519 claim public key `S_b = s_b * G_ed`.
    pub claim_pk_ed: [u8; 32],
    /// Ed25519 refund public key `S_a = s_a * G_ed`.
    pub refund_pk_ed: [u8; 32],
    pub t0: u64,
    pub t1: u64,
    pub quote_nonce: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolanaLockHandle {
    pub swap_id: [u8; 32],
    pub escrow_pda: [u8; 32],
    pub lock_signature: String,
    pub lock_slot: u64,
}

/// Decoded on-chain Solana escrow PDA account state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolanaEscrowAccount {
    pub stage: SolanaEscrowStage,
    pub swap_id: [u8; 32],
    pub depositor: [u8; 32],
    pub recipient: [u8; 32],
    pub mint: [u8; 32],
    pub amount_atomic: u64,
    pub claim_pk_ed: [u8; 32],
    pub refund_pk_ed: [u8; 32],
    pub t0: u64,
    pub t1: u64,
    pub revealed_secret: [u8; 32],
}

impl SolanaEscrowAccount {
    pub fn encode(&self) -> [u8; SOLANA_ESCROW_ACCOUNT_LEN] {
        let mut buf = [0u8; SOLANA_ESCROW_ACCOUNT_LEN];
        buf[0] = self.stage as u8;
        buf[1..33].copy_from_slice(&self.swap_id);
        buf[33..65].copy_from_slice(&self.depositor);
        buf[65..97].copy_from_slice(&self.recipient);
        buf[97..129].copy_from_slice(&self.mint);
        buf[129..137].copy_from_slice(&self.amount_atomic.to_le_bytes());
        buf[137..169].copy_from_slice(&self.claim_pk_ed);
        buf[169..201].copy_from_slice(&self.refund_pk_ed);
        buf[201..209].copy_from_slice(&self.t0.to_le_bytes());
        buf[209..217].copy_from_slice(&self.t1.to_le_bytes());
        buf[217..249].copy_from_slice(&self.revealed_secret);
        buf
    }

    pub fn decode(data: &[u8]) -> Result<Self, SwapError> {
        if data.len() < SOLANA_ESCROW_ACCOUNT_LEN {
            return Err(SwapError::Rpc(format!(
                "Solana escrow account truncated: {} < {SOLANA_ESCROW_ACCOUNT_LEN}",
                data.len()
            )));
        }
        Ok(Self {
            stage: SolanaEscrowStage::from_u8(data[0])?,
            swap_id: data[1..33].try_into().unwrap(),
            depositor: data[33..65].try_into().unwrap(),
            recipient: data[65..97].try_into().unwrap(),
            mint: data[97..129].try_into().unwrap(),
            amount_atomic: u64::from_le_bytes(data[129..137].try_into().unwrap()),
            claim_pk_ed: data[137..169].try_into().unwrap(),
            refund_pk_ed: data[169..201].try_into().unwrap(),
            t0: u64::from_le_bytes(data[201..209].try_into().unwrap()),
            t1: u64::from_le_bytes(data[209..217].try_into().unwrap()),
            revealed_secret: data[217..249].try_into().unwrap(),
        })
    }
}

/// Deterministic domain-separated Solana swap identifier.
pub fn compute_solana_swap_id(p: &SolanaLockParams) -> [u8; 32] {
    let mut pre = Vec::with_capacity(280);
    pre.extend_from_slice(b"Mastercoin:XmrSolanaSwap:v1:");
    pre.extend_from_slice(p.cluster.domain_id().as_bytes());
    pre.extend_from_slice(&p.program_id);
    pre.extend_from_slice(&p.mint);
    pre.extend_from_slice(&p.amount_atomic.to_le_bytes());
    pre.extend_from_slice(&p.depositor);
    pre.extend_from_slice(&p.recipient);
    pre.extend_from_slice(&p.claim_pk_ed);
    pre.extend_from_slice(&p.refund_pk_ed);
    pre.extend_from_slice(&p.t0.to_le_bytes());
    pre.extend_from_slice(&p.t1.to_le_bytes());
    pre.extend_from_slice(&p.quote_nonce);
    sha256(&pre)
}

/// Deterministic PDA address commitment `SHA256("escrow" || swap_id || program_id || "ProgramDerivedAddress")`.
pub fn derive_solana_escrow_pda(program_id: &[u8; 32], swap_id: &[u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(6 + 32 + 32 + 21);
    pre.extend_from_slice(b"escrow");
    pre.extend_from_slice(swap_id);
    pre.extend_from_slice(program_id);
    pre.extend_from_slice(b"ProgramDerivedAddress");
    sha256(&pre)
}

///// Verify that a canonical 32-byte big-endian scalar `secret_be` (`0 < s < ED_L`)
/// maps to `expected_pk_ed` on Ed25519 (`s * G_ed == expected_pk_ed`).
pub fn verify_ed25519_secret_matches_pk(
    secret_be: &[u8; 32],
    expected_pk_ed: &[u8; 32],
) -> Result<(), SwapError> {
    let raw = U256::from_be_bytes(secret_be);
    if raw.is_zero() || raw >= crate::dleq::ED_L {
        return Err(SwapError::Crypto(
            "Ed25519 reveal secret must be canonical (0 < s < ED_L)".into(),
        ));
    }
    let pk = ed_point_to_bytes(ed_mul_g_ct(raw));
    if pk != *expected_pk_ed {
        return Err(SwapError::InvalidProof(
            "Ed25519 reveal secret does not match expected public key".into(),
        ));
    }
    Ok(())
}

/// Verified metadata + bytes returned by Solana `getAccountInfo`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolanaAccountInfo {
    pub owner: String,
    pub lamports: u64,
    pub data: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Zero-Dependency HTTP/1.1 (+ SOCKS5/Tor) Solana JSON-RPC 2.0 Client
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct SolanaRpcClient {
    pub url: String,
    pub socks5_proxy: Option<String>,
    pub timeout_ms: u64,
    /// Explicit Tor stream-isolation token (RFC 1929 password). When `None`,
    /// the per-session token generated at construction is used whenever a
    /// SOCKS5 proxy is set, so this client's circuits are never pooled with
    /// another adapter/session's circuits.
    pub isolation_token: Option<String>,
    /// Per-session isolation token generated in `new` (see
    /// `fresh_solana_session_token`).
    pub session_token: String,
}

impl SolanaRpcClient {
    pub fn new(url: impl Into<String>) -> Self {
        let url = url.into();
        let session_token = fresh_solana_session_token(&url);
        Self {
            url,
            socks5_proxy: None,
            timeout_ms: 30_000,
            isolation_token: None,
            session_token,
        }
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    pub fn with_isolation_token(mut self, token: impl Into<String>) -> Self {
        self.isolation_token = Some(token.into());
        self
    }

    /// The isolation token in effect for proxied calls: the explicit token
    /// when set, otherwise this session's generated token.
    fn effective_isolation_token(&self) -> &str {
        self.isolation_token.as_deref().unwrap_or(&self.session_token)
    }

    fn parse_host_path(&self) -> Result<(String, String), SwapError> {
        if self.url.starts_with("https://") {
            return Err(SwapError::Rpc(
                "SolanaRpcClient is std-only HTTP/1.1; use a local RPC node or TLS proxy / Tor .onion HTTP endpoint".into(),
            ));
        }
        let stripped = self.url.strip_prefix("http://").unwrap_or(self.url.as_str());
        let (host_port, path) = match stripped.split_once('/') {
            Some((h, p)) => (h.to_string(), format!("/{p}")),
            None => (stripped.to_string(), "/".to_string()),
        };
        if !host_port.contains(':') {
            Ok((format!("{host_port}:8899"), path))
        } else {
            Ok((host_port, path))
        }
    }

    pub fn call_raw(&self, method: &str, params_json: &str) -> Result<String, SwapError> {
        let (host_port, path) = self.parse_host_path()?;
        let body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params_json}}}"#
        );
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        // Privacy: when a SOCKS5/Tor proxy is set, always connect with a
        // per-session (or caller-supplied per-adapter) isolation token so
        // Tor never pools this client's circuits with another session's.
        let isolation = self
            .socks5_proxy
            .is_some()
            .then(|| self.effective_isolation_token());
        let mut stream = connect_tcp_or_socks5_isolated(
            &host_port,
            self.socks5_proxy.as_deref(),
            self.timeout_ms,
            isolation,
        )?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| SwapError::Rpc(format!("solana rpc write: {e}")))?;
        let resp = read_bounded_solana_response(&mut stream)?;
        let text = String::from_utf8(resp)
            .map_err(|e| SwapError::Rpc(format!("solana rpc non-utf8: {e}")))?;
        let (headers, resp_body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| SwapError::Rpc("malformed Solana HTTP response".into()))?;
        let status = headers.lines().next().unwrap_or("");
        if !status.contains(" 200 ") {
            return Err(SwapError::Rpc(format!("solana HTTP error: {status}")));
        }
        if resp_body.contains(r#""error""#) && !resp_body.contains(r#""error":null"#) {
            return Err(SwapError::Rpc(format!("solana JSON-RPC error: {resp_body}")));
        }
        Ok(resp_body.to_string())
    }

    pub fn get_slot_finalized(&self) -> Result<u64, SwapError> {
        let resp = self.call_raw("getSlot", r#"[{"commitment":"finalized"}]"#)?;
        extract_json_u64(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing slot in getSlot: {resp}")))
    }

    pub fn get_block_time(&self, slot: u64) -> Result<u64, SwapError> {
        let resp = self.call_raw("getBlockTime", &format!("[{slot}]"))?;
        extract_json_u64(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing blockTime: {resp}")))
    }

    pub fn get_latest_blockhash(&self) -> Result<String, SwapError> {
        let resp = self.call_raw("getLatestBlockhash", r#"[{"commitment":"finalized"}]"#)?;
        extract_json_str(&resp, "blockhash")
            .ok_or_else(|| SwapError::Rpc(format!("missing blockhash: {resp}")))
    }

    pub fn get_account_info_verified(&self, pda_base58: &str) -> Result<SolanaAccountInfo, SwapError> {
        let params = format!(
            r#"["{pda_base58}",{{"commitment":"finalized","encoding":"base64"}}]"#
        );
        let resp = self.call_raw("getAccountInfo", &params)?;
        let owner = extract_json_str(&resp, "owner")
            .ok_or_else(|| SwapError::Rpc(format!("missing account owner: {resp}")))?;
        let lamports = extract_json_u64(&resp, "lamports")
            .ok_or_else(|| SwapError::Rpc(format!("missing account lamports: {resp}")))?;
        let b64 = extract_first_array_str(&resp, "data")
            .ok_or_else(|| SwapError::Rpc(format!("missing account data: {resp}")))?;
        let data = base64_decode(&b64)?;
        Ok(SolanaAccountInfo {
            owner,
            lamports,
            data,
        })
    }

    pub fn get_account_data_hex(&self, pda_base58: &str) -> Result<Vec<u8>, SwapError> {
        Ok(self.get_account_info_verified(pda_base58)?.data)
    }

    pub fn send_transaction(&self, wire_tx: &[u8]) -> Result<String, SwapError> {
        let b64 = base64_encode(wire_tx);
        let params = format!(r#"["{b64}",{{"encoding":"base64"}}]"#);
        let resp = self.call_raw("sendTransaction", &params)?;
        extract_json_str(&resp, "result")
            .ok_or_else(|| SwapError::Rpc(format!("missing signature in sendTransaction: {resp}")))
    }
}

/// Native same-curve Ed25519 Solana adapter implementing [`CounterpartySettlementAdapter`].
#[derive(Clone, Debug)]
pub struct SolanaAdapter {
    pub cluster: SolanaCluster,
    pub rpc_url: String,
    pub program_id: [u8; 32],
    pub socks5_proxy: Option<String>,
    /// Per-adapter Tor stream-isolation token; forwarded to every RPC
    /// client this adapter creates. `None` = per-session generated token.
    pub isolation_token: Option<String>,
}

impl SolanaAdapter {
    pub fn new(cluster: SolanaCluster, rpc_url: String, program_id: [u8; 32]) -> Self {
        Self {
            cluster,
            rpc_url,
            program_id,
            socks5_proxy: None,
            isolation_token: None,
        }
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self
    }

    pub fn with_isolation_token(mut self, token: impl Into<String>) -> Self {
        self.isolation_token = Some(token.into());
        self
    }

    fn require_verified_lock_binding(
        &self,
        lock: &VerifiedLock,
        p: &SolanaLockParams,
        h: &SolanaLockHandle,
        purpose: LockPurpose,
    ) -> Result<(), SwapError> {
        lock.require_adapter(SOLANA_ADAPTER_ID)?;
        lock.require_purpose(purpose)?;
        let expected_swap_id = compute_solana_swap_id(p);
        if h.swap_id != expected_swap_id || lock.swap_id() != &expected_swap_id {
            return Err(SwapError::InvalidProof(
                "VerifiedLock swap_id does not match params-derived Solana swap_id".into(),
            ));
        }
        let expected_asset = mastercoin_wire::base58::encode(&p.mint);
        if lock.chain_domain_id() != self.cluster.domain_id()
            || lock.asset_id() != expected_asset
            || lock.amount_atomic() != p.amount_atomic as u128
            || lock.t0_unix_or_height() != p.t0
            || lock.t1_unix_or_height() != p.t1
            || lock.lock_tx_id() != h.lock_signature
        {
            return Err(SwapError::InvalidProof(
                "VerifiedLock fields do not match the release params and handle".into(),
            ));
        }
        Ok(())
    }

    fn rpc(&self) -> SolanaRpcClient {
        let mut c = SolanaRpcClient::new(self.rpc_url.clone());
        if let Some(ref p) = self.socks5_proxy {
            c = c.with_socks5_proxy(p.clone());
        }
        if let Some(ref tok) = self.isolation_token {
            c = c.with_isolation_token(tok.clone());
        }
        c
    }

    pub fn validate_params(&self, p: &SolanaLockParams) -> Result<(), SwapError> {
        if p.cluster != self.cluster {
            return Err(SwapError::InvalidState("Solana cluster mismatch".into()));
        }
        if p.program_id != self.program_id {
            return Err(SwapError::InvalidState("Solana program_id mismatch".into()));
        }
        if p.amount_atomic == 0 || p.xmr_amount_piconero == 0 {
            return Err(SwapError::InvalidState("Solana/XMR amounts must be > 0".into()));
        }
        if p.depositor == [0u8; 32]
            || p.recipient == [0u8; 32]
            || p.claim_pk_ed == [0u8; 32]
            || p.refund_pk_ed == [0u8; 32]
        {
            return Err(SwapError::InvalidState("Solana pubkeys must be non-zero".into()));
        }
        if p.claim_pk_ed == p.refund_pk_ed {
            return Err(SwapError::InvalidState(
                "Solana claim_pk_ed and refund_pk_ed must differ".into(),
            ));
        }
        // Wave 8C CRITICAL F-05: reject low-order / torsion / non-canonical Ed25519 points.
        crate::dleq::ed_bytes_to_point(&p.claim_pk_ed).map_err(|e| {
            SwapError::InvalidProof(format!("Solana claim_pk_ed invalid/torsion point: {e}"))
        })?;
        crate::dleq::ed_bytes_to_point(&p.refund_pk_ed).map_err(|e| {
            SwapError::InvalidProof(format!("Solana refund_pk_ed invalid/torsion point: {e}"))
        })?;
        if p.t1 < p.t0.saturating_add(SOLANA_MIN_TIMEOUT_DELTA_SECS) {
            return Err(SwapError::InvalidState(
                "Solana t1 must be >= t0 + 300 seconds".into(),
            ));
        }
        Ok(())
    }

    fn build_instruction_envelope(
        tag: u8,
        blockhash: &str,
        swap_id: &[u8; 32],
        pda: &[u8; 32],
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tx = Vec::with_capacity(1 + 32 + 32 + blockhash.len() + payload.len());
        tx.push(tag);
        tx.extend_from_slice(swap_id);
        tx.extend_from_slice(pda);
        tx.extend_from_slice(blockhash.as_bytes());
        tx.extend_from_slice(payload);
        tx
    }

    fn preflight_solana_secret_release(
        &self,
        p: &SolanaLockParams,
        h: &SolanaLockHandle,
        claiming: bool,
    ) -> Result<(), SwapError> {
        let rpc = self.rpc();
        let slot = rpc.get_slot_finalized()?;
        let block_time = rpc.get_block_time(slot)?;
        let pda_b58 = mastercoin_wire::base58::encode(&h.escrow_pda);
        let expected_owner_b58 = mastercoin_wire::base58::encode(&self.program_id);
        let info = rpc.get_account_info_verified(&pda_b58)?;
        if info.owner != expected_owner_b58 {
            return Err(SwapError::InvalidProof(
                "Solana secret release refused: escrow owner mismatch".into(),
            ));
        }
        let acc = SolanaEscrowAccount::decode(&info.data)?;
        if claiming {
            let claimable = matches!(acc.stage, SolanaEscrowStage::Ready)
                || (matches!(acc.stage, SolanaEscrowStage::Pending) && block_time >= p.t0);
            if !claimable {
                return Err(SwapError::InvalidState(
                    "Solana claim refused: stage/time would revert and leak s_b".into(),
                ));
            }
        } else {
            let early = matches!(acc.stage, SolanaEscrowStage::Pending) && block_time < p.t0;
            let timed_out = matches!(
                acc.stage,
                SolanaEscrowStage::Pending | SolanaEscrowStage::Ready
            ) && block_time >= p.t1;
            if !early && !timed_out {
                return Err(SwapError::InvalidState(
                    "Solana refund refused: stage/time would revert and leak s_a".into(),
                ));
            }
        }
        Ok(())
    }
}

impl CounterpartySettlementAdapter for SolanaAdapter {
    type LockParams = SolanaLockParams;
    type LockHandle = SolanaLockHandle;

    fn adapter_id(&self) -> &'static str {
        SOLANA_ADAPTER_ID
    }

    fn curve_mode(&self) -> CounterpartyCurve {
        CounterpartyCurve::Ed25519NativeSameCurve
    }

    fn dleq_domain_context(&self, p: &SolanaLockParams, role_tag: &[u8]) -> Vec<u8> {
        let mut ctx = Vec::with_capacity(256 + role_tag.len());
        ctx.extend_from_slice(b"Mastercoin:XmrSolanaSwap:Context:v1:");
        ctx.extend_from_slice(&(role_tag.len() as u32).to_be_bytes());
        ctx.extend_from_slice(role_tag);
        ctx.extend_from_slice(p.cluster.domain_id().as_bytes());
        ctx.extend_from_slice(&p.program_id);
        ctx.extend_from_slice(&p.mint);
        ctx.extend_from_slice(&p.amount_atomic.to_le_bytes());
        ctx.push(p.monero_network.standard_prefix());
        ctx.extend_from_slice(&p.xmr_amount_piconero.to_be_bytes());
        ctx.extend_from_slice(&p.depositor);
        ctx.extend_from_slice(&p.recipient);
        ctx.extend_from_slice(&p.t0.to_le_bytes());
        ctx.extend_from_slice(&p.t1.to_le_bytes());
        ctx.extend_from_slice(&p.quote_nonce);
        ctx
    }

    fn min_xmr_lock_lead_time(&self) -> u64 {
        SOLANA_MIN_XMR_LOCK_LEAD_SECS
    }

    fn verify_lock_finalized(
        &self,
        p: &SolanaLockParams,
        h: &SolanaLockHandle,
        _sa_secp: Option<&[u8; 33]>,
        sa_ed: &[u8; 32],
        _sb_secp: Option<&[u8; 33]>,
        sb_ed: &[u8; 32],
    ) -> Result<VerifiedLock, SwapError> {
        self.validate_params(p)?;
        if p.refund_pk_ed != *sa_ed || p.claim_pk_ed != *sb_ed {
            return Err(SwapError::InvalidProof(
                "Solana Ed25519 claim/refund keys do not match expected shares".into(),
            ));
        }
        let expected_id = compute_solana_swap_id(p);
        let expected_pda = derive_solana_escrow_pda(&self.program_id, &expected_id);
        if h.swap_id != expected_id || h.escrow_pda != expected_pda {
            return Err(SwapError::InvalidProof(
                "Solana handle swap_id or escrow_pda mismatch".into(),
            ));
        }

        let rpc = self.rpc();
        let finalized_slot = rpc.get_slot_finalized()?;
        if finalized_slot < h.lock_slot {
            return Err(SwapError::InsufficientConfirmations {
                have: finalized_slot,
                need: h.lock_slot,
            });
        }
        let block_time = rpc.get_block_time(finalized_slot)?;
        if block_time.saturating_add(SOLANA_MIN_XMR_LOCK_LEAD_SECS) > p.t0 {
            return Err(SwapError::InvalidState(format!(
                "insufficient lead time before t0={} at finalized blockTime {}",
                p.t0, block_time
            )));
        }
        if block_time.saturating_add(SOLANA_MIN_TIMEOUT_DELTA_SECS) > p.t1 {
            return Err(SwapError::InvalidState(format!(
                "insufficient claim window before t1={} at finalized blockTime {}",
                p.t1, block_time
            )));
        }

        let pda_b58 = mastercoin_wire::base58::encode(&h.escrow_pda);
        let expected_owner_b58 = mastercoin_wire::base58::encode(&self.program_id);
        let info = rpc.get_account_info_verified(&pda_b58)?;
        // Wave 8C CRITICAL F-05: verify the on-chain account is genuinely owned by
        // `self.program_id` (prevents System-Program / attacker-owned account spoofing).
        if info.owner != expected_owner_b58 {
            return Err(SwapError::InvalidProof(format!(
                "Solana escrow account owner '{}' != expected program_id '{}'",
                info.owner, expected_owner_b58
            )));
        }
        // Native SOL: lamports must cover the locked amount. SPL: the
        // program-owned escrow account must still be rent-funded; a
        // 0-lamport stub is not a live lock.
        if p.mint == [0u8; 32] {
            if info.lamports < p.amount_atomic {
                return Err(SwapError::InvalidState(format!(
                    "Solana native escrow lamports ({}) < required amount ({})",
                    info.lamports, p.amount_atomic
                )));
            }
        } else if info.lamports == 0 {
            return Err(SwapError::InvalidState(
                "Solana SPL escrow account has 0 lamports (closed or forged stub)".into(),
            ));
        }

        let acc = SolanaEscrowAccount::decode(&info.data)?;
        if !matches!(acc.stage, SolanaEscrowStage::Pending | SolanaEscrowStage::Ready) {
            return Err(SwapError::InvalidState(format!(
                "Solana escrow not active (stage={:?})",
                acc.stage
            )));
        }
        if acc.swap_id != expected_id
            || acc.depositor != p.depositor
            || acc.recipient != p.recipient
            || acc.mint != p.mint
            || acc.amount_atomic < p.amount_atomic
            || acc.claim_pk_ed != p.claim_pk_ed
            || acc.refund_pk_ed != p.refund_pk_ed
            || acc.t0 != p.t0
            || acc.t1 != p.t1
        {
            return Err(SwapError::InvalidProof(
                "on-chain Solana escrow PDA fields do not match lock params".into(),
            ));
        }

        Ok(VerifiedLock::mint(
            SOLANA_ADAPTER_ID,
            self.cluster.domain_id().to_string(),
            h.lock_signature.clone(),
            mastercoin_wire::base58::encode(&p.mint),
            acc.amount_atomic as u128,
            finalized_slot,
            p.t0,
            p.t1,
            h.swap_id,
            LockPurpose::Claim,
        ))
    }

    fn verify_refund_ready(
        &self,
        p: &SolanaLockParams,
        h: &SolanaLockHandle,
    ) -> Result<VerifiedLock, SwapError> {
        self.validate_params(p)?;
        let rpc = self.rpc();
        let finalized_slot = rpc.get_slot_finalized()?;
        let block_time = rpc.get_block_time(finalized_slot)?;
        let pda_b58 = mastercoin_wire::base58::encode(&h.escrow_pda);
        let expected_owner_b58 = mastercoin_wire::base58::encode(&self.program_id);
        let info = rpc.get_account_info_verified(&pda_b58)?;
        if info.owner != expected_owner_b58 {
            return Err(SwapError::InvalidProof(format!(
                "Solana escrow account owner '{}' != expected program_id '{}'",
                info.owner, expected_owner_b58
            )));
        }
        let acc = SolanaEscrowAccount::decode(&info.data)?;
        let early = matches!(acc.stage, SolanaEscrowStage::Pending) && block_time < p.t0;
        let timed_out = matches!(acc.stage, SolanaEscrowStage::Pending | SolanaEscrowStage::Ready)
            && block_time >= p.t1;
        if !early && !timed_out {
            return Err(SwapError::InvalidState(format!(
                "Solana refund not currently valid (stage={:?}, blockTime={}, t0={}, t1={})",
                acc.stage, block_time, p.t0, p.t1
            )));
        }
        Ok(VerifiedLock::mint(
            SOLANA_ADAPTER_ID,
            self.cluster.domain_id().to_string(),
            h.lock_signature.clone(),
            mastercoin_wire::base58::encode(&p.mint),
            acc.amount_atomic as u128,
            finalized_slot,
            p.t0,
            p.t1,
            h.swap_id,
            LockPurpose::Refund,
        ))
    }

    fn fund_counterparty_lock(
        &self,
        p: &SolanaLockParams,
    ) -> Result<(SolanaLockHandle, CounterpartyJournalEnvelope), SwapError> {
        self.validate_params(p)?;
        let swap_id = compute_solana_swap_id(p);
        let escrow_pda = derive_solana_escrow_pda(&self.program_id, &swap_id);
        let rpc = self.rpc();
        let bh = rpc.get_latest_blockhash()?;
        let slot = rpc.get_slot_finalized()?;

        let mut payload = Vec::with_capacity(160);
        payload.extend_from_slice(&p.mint);
        payload.extend_from_slice(&p.amount_atomic.to_le_bytes());
        payload.extend_from_slice(&p.claim_pk_ed);
        payload.extend_from_slice(&p.refund_pk_ed);
        payload.extend_from_slice(&p.t0.to_le_bytes());
        payload.extend_from_slice(&p.t1.to_le_bytes());
        let wire_tx = Self::build_instruction_envelope(0x01, &bh, &swap_id, &escrow_pda, &payload);
        let sig = rpc.send_transaction(&wire_tx)?;

        let handle = SolanaLockHandle {
            swap_id,
            escrow_pda,
            lock_signature: sig,
            lock_slot: slot,
        };
        let env_payload = encode_solana_journal_payload(p, &handle);
        Ok((
            handle,
            CounterpartyJournalEnvelope::Opaque {
                adapter_id: SOLANA_ADAPTER_ID.to_string(),
                payload: env_payload,
            },
        ))
    }

    fn signal_xmr_locked_ready(
        &self,
        lock: &VerifiedLock,
        p: &SolanaLockParams,
        h: &SolanaLockHandle,
    ) -> Result<Option<String>, SwapError> {
        self.validate_params(p)?;
        self.require_verified_lock_binding(lock, p, h, LockPurpose::Claim)?;
        let rpc = self.rpc();
        let bh = rpc.get_latest_blockhash()?;
        let wire_tx = Self::build_instruction_envelope(0x02, &bh, &h.swap_id, &h.escrow_pda, &[]);
        let sig = rpc.send_transaction(&wire_tx)?;
        Ok(Some(sig))
    }

    fn claim_with_secret_s_b(
        &self,
        lock: &VerifiedLock,
        p: &SolanaLockParams,
        h: &SolanaLockHandle,
        s_b: &[u8; 32],
        payout_override: Option<&str>,
    ) -> Result<String, SwapError> {
        self.validate_params(p)?;
        self.require_verified_lock_binding(lock, p, h, LockPurpose::Claim)?;
        verify_ed25519_secret_matches_pk(s_b, &p.claim_pk_ed)?;
        self.preflight_solana_secret_release(p, h, true)?;
        let rpc = self.rpc();
        let bh = rpc.get_latest_blockhash()?;
        let mut payload = s_b.to_vec();
        if let Some(ov) = payout_override {
            payload.extend_from_slice(ov.as_bytes());
        }
        let wire_tx = Self::build_instruction_envelope(0x03, &bh, &h.swap_id, &h.escrow_pda, &payload);
        rpc.send_transaction(&wire_tx)
    }

    fn refund_with_secret_s_a(
        &self,
        lock: &VerifiedLock,
        p: &SolanaLockParams,
        h: &SolanaLockHandle,
        s_a: &[u8; 32],
        payout_override: Option<&str>,
    ) -> Result<String, SwapError> {
        self.validate_params(p)?;
        self.require_verified_lock_binding(lock, p, h, LockPurpose::Refund)?;
        verify_ed25519_secret_matches_pk(s_a, &p.refund_pk_ed)?;
        self.preflight_solana_secret_release(p, h, false)?;
        let rpc = self.rpc();
        let bh = rpc.get_latest_blockhash()?;
        let mut payload = s_a.to_vec();
        if let Some(ov) = payout_override {
            payload.extend_from_slice(ov.as_bytes());
        }
        let wire_tx = Self::build_instruction_envelope(0x04, &bh, &h.swap_id, &h.escrow_pda, &payload);
        rpc.send_transaction(&wire_tx)
    }

    fn inspect_settlement(
        &self,
        p: &SolanaLockParams,
        h: &SolanaLockHandle,
    ) -> Result<CounterpartySettlementStatus, SwapError> {
        self.validate_params(p)?;
        let rpc = self.rpc();
        let finalized_slot = rpc.get_slot_finalized()?;
        let block_time = rpc.get_block_time(finalized_slot)?;
        let pda_b58 = mastercoin_wire::base58::encode(&h.escrow_pda);
        let raw_acc = rpc.get_account_data_hex(&pda_b58)?;
        let acc = SolanaEscrowAccount::decode(&raw_acc)?;
        let confs = finalized_slot.saturating_sub(h.lock_slot).saturating_add(1);

        match acc.stage {
            SolanaEscrowStage::Invalid => Err(SwapError::InvalidState(
                "Solana escrow account invalid".into(),
            )),
            SolanaEscrowStage::Pending => {
                if block_time >= p.t0 {
                    Ok(CounterpartySettlementStatus::ClaimWindowOpen { confirmations: confs })
                } else {
                    Ok(CounterpartySettlementStatus::LockedPending { confirmations: confs })
                }
            }
            SolanaEscrowStage::Ready => {
                Ok(CounterpartySettlementStatus::ClaimWindowOpen { confirmations: confs })
            }
            SolanaEscrowStage::Claimed => {
                verify_ed25519_secret_matches_pk(&acc.revealed_secret, &p.claim_pk_ed)?;
                Ok(CounterpartySettlementStatus::Claimed {
                    claim_tx_id: hex::encode(&h.swap_id),
                    revealed_s_b_be: acc.revealed_secret,
                })
            }
            SolanaEscrowStage::Refunded => {
                verify_ed25519_secret_matches_pk(&acc.revealed_secret, &p.refund_pk_ed)?;
                Ok(CounterpartySettlementStatus::Refunded {
                    refund_tx_id: hex::encode(&h.swap_id),
                    revealed_s_a_be: acc.revealed_secret,
                })
            }
        }
    }

    fn rebuild_from_journal(
        &self,
        envelope: &CounterpartyJournalEnvelope,
    ) -> Result<(SolanaLockParams, SolanaLockHandle), SwapError> {
        match envelope {
            CounterpartyJournalEnvelope::Opaque { adapter_id, payload }
                if adapter_id == SOLANA_ADAPTER_ID =>
            {
                decode_solana_journal_payload(payload)
            }
            _ => Err(SwapError::InvalidState(
                "SolanaAdapter cannot rebuild non-Solana journal envelope".into(),
            )),
        }
    }
}

fn encode_solana_journal_payload(p: &SolanaLockParams, h: &SolanaLockHandle) -> Vec<u8> {
    let mut out = Vec::with_capacity(380);
    out.push(match p.cluster {
        SolanaCluster::MainnetBeta => 0,
        SolanaCluster::Devnet => 1,
        SolanaCluster::Testnet => 2,
    });
    out.extend_from_slice(&p.program_id);
    out.extend_from_slice(&p.mint);
    out.extend_from_slice(&p.amount_atomic.to_le_bytes());
    out.push(p.monero_network.standard_prefix());
    out.extend_from_slice(&p.xmr_amount_piconero.to_be_bytes());
    out.extend_from_slice(&p.depositor);
    out.extend_from_slice(&p.recipient);
    out.extend_from_slice(&p.claim_pk_ed);
    out.extend_from_slice(&p.refund_pk_ed);
    out.extend_from_slice(&p.t0.to_le_bytes());
    out.extend_from_slice(&p.t1.to_le_bytes());
    out.extend_from_slice(&p.quote_nonce);
    out.extend_from_slice(&h.swap_id);
    out.extend_from_slice(&h.escrow_pda);
    out.extend_from_slice(&h.lock_slot.to_le_bytes());
    let sig_bytes = h.lock_signature.as_bytes();
    out.extend_from_slice(&(sig_bytes.len() as u16).to_le_bytes());
    out.extend_from_slice(sig_bytes);
    out
}

fn decode_solana_journal_payload(
    data: &[u8],
) -> Result<(SolanaLockParams, SolanaLockHandle), SwapError> {
    if data.len() < 340 {
        return Err(SwapError::InvalidState("Solana journal payload truncated".into()));
    }
    let cluster = match data[0] {
        0 => SolanaCluster::MainnetBeta,
        1 => SolanaCluster::Devnet,
        2 => SolanaCluster::Testnet,
        other => return Err(SwapError::InvalidState(format!("unknown Solana cluster {other}"))),
    };
    let mut o = 1;
    let take32 = |off: &mut usize| -> [u8; 32] {
        let arr: [u8; 32] = data[*off..*off + 32].try_into().unwrap();
        *off += 32;
        arr
    };
    let program_id = take32(&mut o);
    let mint = take32(&mut o);
    let amount_atomic = u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
    o += 8;
    let monero_network = match data[o] {
        0x12 => MoneroNetwork::Mainnet,
        0x18 => MoneroNetwork::Stagenet,
        0x35 => MoneroNetwork::Testnet,
        other => return Err(SwapError::InvalidState(format!("unknown xmr prefix {other}"))),
    };
    o += 1;
    let xmr_amount_piconero = u128::from_be_bytes(data[o..o + 16].try_into().unwrap());
    o += 16;
    let depositor = take32(&mut o);
    let recipient = take32(&mut o);
    let claim_pk_ed = take32(&mut o);
    let refund_pk_ed = take32(&mut o);
    let t0 = u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
    o += 8;
    let t1 = u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
    o += 8;
    let quote_nonce = take32(&mut o);
    let swap_id = take32(&mut o);
    let escrow_pda = take32(&mut o);
    let lock_slot = u64::from_le_bytes(data[o..o + 8].try_into().unwrap());
    o += 8;
    let sig_len = u16::from_le_bytes(data[o..o + 2].try_into().unwrap()) as usize;
    o += 2;
    if data.len() != o + sig_len {
        return Err(SwapError::InvalidState("Solana journal signature length mismatch".into()));
    }
    let lock_signature = String::from_utf8(data[o..o + sig_len].to_vec())
        .map_err(|_| SwapError::InvalidState("non-utf8 Solana lock_signature".into()))?;

    Ok((
        SolanaLockParams {
            cluster,
            program_id,
            mint,
            amount_atomic,
            monero_network,
            xmr_amount_piconero,
            depositor,
            recipient,
            claim_pk_ed,
            refund_pk_ed,
            t0,
            t1,
            quote_nonce,
        },
        SolanaLockHandle {
            swap_id,
            escrow_pda,
            lock_signature,
            lock_slot,
        },
    ))
}

// ---------------------------------------------------------------------------
// Minimal std-only Base64 & JSON helpers
// ---------------------------------------------------------------------------

pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((triple >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(triple & 0x3f) as usize] as char } else { '=' });
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, SwapError> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err(SwapError::Rpc("invalid base64 length".into()));
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks(4) {
        let a = val(chunk[0]).ok_or_else(|| SwapError::Rpc("invalid base64 char".into()))? as u32;
        let b = val(chunk[1]).ok_or_else(|| SwapError::Rpc("invalid base64 char".into()))? as u32;
        let c = if chunk[2] == b'=' {
            0
        } else {
            val(chunk[2]).ok_or_else(|| SwapError::Rpc("invalid base64 char".into()))? as u32
        };
        let d = if chunk[3] == b'=' {
            0
        } else {
            val(chunk[3]).ok_or_else(|| SwapError::Rpc("invalid base64 char".into()))? as u32
        };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xff) as u8);
        if chunk[2] != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if chunk[3] != b'=' {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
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

fn extract_first_array_str(json: &str, key: &str) -> Option<String> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let lb = rest.find('[')?;
    let after = rest[lb + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let inner = &after[1..];
    let end = inner.find('"')?;
    Some(inner[..end].to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn oversized_rpc_response_fails_closed() {
        let big = vec![b'x'; MAX_SOLANA_RPC_RESPONSE_BYTES + 1];
        let mut cur = Cursor::new(big);
        let err = read_bounded_solana_response(&mut cur)
            .expect_err("oversized RPC response must fail closed");
        match err {
            SwapError::Rpc(msg) => assert!(msg.contains("exceeds"), "unexpected error: {msg}"),
            other => panic!("expected SwapError::Rpc, got {other:?}"),
        }
    }

    #[test]
    fn rpc_response_at_and_under_limit_is_accepted() {
        let mut at = Cursor::new(vec![b'y'; MAX_SOLANA_RPC_RESPONSE_BYTES]);
        let out = read_bounded_solana_response(&mut at).expect("at-limit response must pass");
        assert_eq!(out.len(), MAX_SOLANA_RPC_RESPONSE_BYTES);
        let mut small = Cursor::new(b"HTTP/1.1 200 OK\r\n\r\n{}".to_vec());
        let out = read_bounded_solana_response(&mut small).expect("small response must pass");
        assert!(out.ends_with(b"{}"));
    }

    #[test]
    fn solana_session_isolation_tokens_are_unique_and_overridable() {
        let a = SolanaRpcClient::new("http://127.0.0.1:8899");
        let b = SolanaRpcClient::new("http://127.0.0.1:8899");
        assert_ne!(a.effective_isolation_token(), b.effective_isolation_token());
        assert!(!a.effective_isolation_token().is_empty());
        assert!(a.effective_isolation_token().len() <= 255);
        let c = a.clone().with_isolation_token("per-adapter-token");
        assert_eq!(c.effective_isolation_token(), "per-adapter-token");
    }
}
