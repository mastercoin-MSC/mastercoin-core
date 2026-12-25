//! Production Rust Federation Operator Signer Daemon & M-of-N Quorum Coordinator (P4-F8).
//!
//! Replaces the PoC Python `poc/operator_node.py` secret-handling daemon with a
//! zero-dependency, constant-time Rust HTTP/1.1 service:
//! - Operator signing keys are held in [`SecretScalar`] (volatile zeroization on `Drop`,
//!   redacted `Debug`).
//! - Checkpoint signing uses constant-time `mul_g_ct` Schnorr over the v2 domain context
//!   `b"Mastercoin:Checkpoint:v2" || pool_id || be32(epoch) || state_root`.
//! - HTTP Bearer token authentication uses constant-time [`ct_eq_bytes`].

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

use mastercoin_wire::hex;

use crate::l1_bridge::OmniRpcClient;
use crate::secp256k1::{mul_g_ct, AffinePoint, Scalar};
use crate::sha256::sha256;
use crate::shielded::{prove_schnorr, verify_schnorr, SchnorrProof};
use crate::timing::{
    drain_and_shed_overload, read_http_request_with_deadline, write_http_json_graceful,
    ConcurrencyCap, HttpReadOutcome, OperatorTimingPolicy, ResponsePacer, WorkerTracker,
    DEFAULT_HTTP_BODY_READ_TIMEOUT, DEFAULT_HTTP_HEADER_READ_TIMEOUT,
    DEFAULT_MAX_CONCURRENT_HTTP_CONNS, DEFAULT_MAX_CONNS_PER_PEER, DEFAULT_MAX_HTTP_INTAKE_CONNS,
};
use crate::zeroize::{ct_eq_bytes, SecretBytes, SecretScalar};

/// Build the v2 checkpoint signing context matching `PRIVACY-FOUNDATION.md §2.3`.
pub fn checkpoint_signing_context(
    pool_id: &[u8; 32],
    epoch: u32,
    state_root: &[u8; 32],
) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(24 + 32 + 4 + 32);
    ctx.extend_from_slice(b"Mastercoin:Checkpoint:v2");
    ctx.extend_from_slice(pool_id);
    ctx.extend_from_slice(&epoch.to_be_bytes());
    ctx.extend_from_slice(state_root);
    ctx
}

/// Quorum-signed shielded pool checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCheckpoint {
    pub pool_id: [u8; 32],
    pub epoch: u32,
    pub state_root: [u8; 32],
    /// Map of `operator_id -> 65-byte serialized SchnorrProof`.
    pub attestations: BTreeMap<String, Vec<u8>>,
}

impl QuorumCheckpoint {
    /// Verify that at least `quorum` distinct authorized operators signed this checkpoint.
    pub fn verify_quorum(
        &self,
        operator_pubkeys: &BTreeMap<String, [u8; 33]>,
        quorum: usize,
    ) -> bool {
        if quorum == 0 {
            return false;
        }
        let ctx = checkpoint_signing_context(&self.pool_id, self.epoch, &self.state_root);
        let mut valid = 0usize;
        for (op_id, sig_bytes) in &self.attestations {
            let Some(pk_bytes) = operator_pubkeys.get(op_id) else {
                continue;
            };
            let Ok(pk) = AffinePoint::from_bytes(pk_bytes) else {
                continue;
            };
            let Ok(proof) = SchnorrProof::deserialize(sig_bytes) else {
                continue;
            };
            if verify_schnorr(pk, &proof, &ctx) {
                valid += 1;
            }
        }
        valid >= quorum
    }
}

/// Compute the deterministic domain-separated SHA-256 commitment over sorted
/// `(asset_id, net_supply)` pairs for Checkpoint v3 per-block accounting.
pub fn compute_supply_root(pool_net_supply: &BTreeMap<u32, u64>) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(24 + pool_net_supply.len() * 12);
    preimage.extend_from_slice(b"Mastercoin:SupplyRoot:v1");
    for (&asset_id, &net_supply) in pool_net_supply {
        preimage.extend_from_slice(&asset_id.to_be_bytes());
        preimage.extend_from_slice(&net_supply.to_be_bytes());
    }
    sha256(&preimage)
}

/// Build the v3 block-bound accounting checkpoint signing context.
///
/// Binds every operator attestation to a specific confirmed Bitcoin/Mastercoin
/// block `(block_height, block_hash)` and the reconciled per-asset `supply_root`,
/// eliminating blind-signer trust in the pool coordinator (#772).
pub fn checkpoint_v3_signing_context(
    pool_id: &[u8; 32],
    epoch: u32,
    block_height: u64,
    block_hash: &[u8; 32],
    state_root: &[u8; 32],
    supply_root: &[u8; 32],
) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(24 + 32 + 4 + 8 + 32 + 32 + 32);
    ctx.extend_from_slice(b"Mastercoin:Checkpoint:v3");
    ctx.extend_from_slice(pool_id);
    ctx.extend_from_slice(&epoch.to_be_bytes());
    ctx.extend_from_slice(&block_height.to_be_bytes());
    ctx.extend_from_slice(block_hash);
    ctx.extend_from_slice(state_root);
    ctx.extend_from_slice(supply_root);
    ctx
}

/// Quorum-signed block-bound shielded pool checkpoint (Checkpoint v3, #772).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockQuorumCheckpoint {
    pub pool_id: [u8; 32],
    pub epoch: u32,
    pub block_height: u64,
    pub block_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub supply_root: [u8; 32],
    /// Map of `operator_id -> 65-byte serialized SchnorrProof`.
    pub attestations: BTreeMap<String, Vec<u8>>,
}

impl BlockQuorumCheckpoint {
    /// Verify that at least `quorum` distinct authorized operators signed this
    /// block-bound accounting checkpoint.
    pub fn verify_quorum(
        &self,
        operator_pubkeys: &BTreeMap<String, [u8; 33]>,
        quorum: usize,
    ) -> bool {
        if quorum == 0 {
            return false;
        }
        let ctx = checkpoint_v3_signing_context(
            &self.pool_id,
            self.epoch,
            self.block_height,
            &self.block_hash,
            &self.state_root,
            &self.supply_root,
        );
        let mut valid = 0usize;
        for (op_id, sig_bytes) in &self.attestations {
            let Some(pk_bytes) = operator_pubkeys.get(op_id) else {
                continue;
            };
            let Ok(pk) = AffinePoint::from_bytes(pk_bytes) else {
                continue;
            };
            let Ok(proof) = SchnorrProof::deserialize(sig_bytes) else {
                continue;
            };
            if verify_schnorr(pk, &proof, &ctx) {
                valid += 1;
            }
        }
        valid >= quorum
    }
}

/// Structured refusal reasons for operator checkpoint signing (#772).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorSignError {
    PoolIdMismatch {
        expected: [u8; 32],
        got: [u8; 32],
    },
    Equivocation {
        epoch: u32,
    },
    EpochRegression {
        last_epoch: u32,
        got: u32,
    },
    AccountingRequired,
    UnconfirmedBlock {
        block_height: u64,
    },
    BlockHashMismatch {
        block_height: u64,
    },
    InsolventSupply {
        asset_id: u32,
        shielded_supply: u64,
        l1_reserve: u64,
    },
    RpcError(String),
}

impl OperatorSignError {
    pub fn http_status(&self) -> &'static str {
        match self {
            Self::PoolIdMismatch { .. } => "403 Forbidden",
            Self::RpcError(_) => "502 Bad Gateway",
            _ => "409 Conflict",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Self::PoolIdMismatch { expected, got } => format!(
                "pool_id mismatch: operator is pinned to {} but got {}",
                hex::encode(expected),
                hex::encode(got)
            ),
            Self::Equivocation { epoch } => {
                format!("equivocation refused: epoch {epoch} already signed with a different commitment")
            }
            Self::EpochRegression { last_epoch, got } => {
                format!("epoch regression refused: got epoch {got} < last signed epoch {last_epoch}")
            }
            Self::AccountingRequired => {
                "blind v2 checkpoint signing is disabled; use /sign/block-checkpoint with confirmed L1 accounting".to_string()
            }
            Self::UnconfirmedBlock { block_height } => {
                format!("block {block_height} is not confirmed in operator L1 accounting ledger")
            }
            Self::BlockHashMismatch { block_height } => {
                format!("block_hash mismatch at height {block_height} (possible L1 reorg or forged checkpoint)")
            }
            Self::InsolventSupply {
                asset_id,
                shielded_supply,
                l1_reserve,
            } => format!(
                "solvency invariant violated for asset {asset_id}: shielded supply {shielded_supply} > confirmed L1 vault reserve {l1_reserve}"
            ),
            Self::RpcError(e) => format!("operator L1 RPC verification failed: {e}"),
        }
    }
}

/// In-memory only: anti-equivocation state is lost on restart (N-1, non-blocking).
#[derive(Default)]
struct OperatorCheckpointLedger {
    last_epoch_by_pool: BTreeMap<[u8; 32], u32>,
    signed_commitments: BTreeMap<([u8; 32], u32), [u8; 32]>,
}

impl OperatorCheckpointLedger {
    fn check_and_record(
        &mut self,
        pool_id: [u8; 32],
        epoch: u32,
        commitment: [u8; 32],
    ) -> Result<(), OperatorSignError> {
        if let Some(&existing) = self.signed_commitments.get(&(pool_id, epoch)) {
            if existing == commitment {
                return Ok(());
            }
            return Err(OperatorSignError::Equivocation { epoch });
        }
        if let Some(&last_epoch) = self.last_epoch_by_pool.get(&pool_id) {
            if epoch < last_epoch {
                return Err(OperatorSignError::EpochRegression {
                    last_epoch,
                    got: epoch,
                });
            }
        }
        self.signed_commitments.insert((pool_id, epoch), commitment);
        self.last_epoch_by_pool.insert(pool_id, epoch);
        Ok(())
    }
}

/// Independent per-block L1 accounting state maintained by each operator (#772).
struct OperatorAccountingLedger {
    block_hashes: BTreeMap<u64, [u8; 32]>,
    last_confirmed_height: Option<u64>,
    /// Confirmed L1 vault reserves keyed by block height, then asset id.
    /// Trimmed alongside `block_hashes` on reorg so orphaned reserves
    /// can never back a checkpoint at a surviving height.
    reserves_by_height: BTreeMap<u64, BTreeMap<u32, u64>>,
    min_confirmations: u64,
    rpc: Option<OmniRpcClient>,
}

impl Default for OperatorAccountingLedger {
    fn default() -> Self {
        Self {
            block_hashes: BTreeMap::new(),
            last_confirmed_height: None,
            reserves_by_height: BTreeMap::new(),
            min_confirmations: 1,
            rpc: None,
        }
    }
}

impl OperatorAccountingLedger {
    fn verify_rpc_block(
        &self,
        block_height: u64,
        block_hash: &[u8; 32],
    ) -> Result<(), OperatorSignError> {
        let Some(ref rpc) = self.rpc else {
            return Ok(());
        };
        let tip = rpc
            .get_block_count()
            .map_err(OperatorSignError::RpcError)?;
        let confs = tip.saturating_sub(block_height).saturating_add(1);
        if tip < block_height || confs < self.min_confirmations.max(1) {
            return Err(OperatorSignError::UnconfirmedBlock { block_height });
        }
        let canonical_hex = rpc
            .get_block_hash(block_height)
            .map_err(OperatorSignError::RpcError)?;
        let canonical_bytes = hex::decode(canonical_hex.trim())
            .map_err(|e| OperatorSignError::RpcError(format!("invalid block hash hex: {e}")))?;
        if canonical_bytes.as_slice() != block_hash {
            return Err(OperatorSignError::BlockHashMismatch { block_height });
        }
        Ok(())
    }

    fn record_confirmed_block(
        &mut self,
        block_height: u64,
        block_hash: [u8; 32],
        l1_vault_reserves: BTreeMap<u32, u64>,
    ) -> Result<(), OperatorSignError> {
        self.verify_rpc_block(block_height, &block_hash)?;
        if let Some(last) = self.last_confirmed_height {
            if block_height < last {
                return Err(OperatorSignError::UnconfirmedBlock { block_height });
            }
            if block_height == last {
                if self.block_hashes.get(&block_height) != Some(&block_hash) {
                    return Err(OperatorSignError::BlockHashMismatch { block_height });
                }
            }
        }
        self.block_hashes.insert(block_height, block_hash);
        self.last_confirmed_height = Some(block_height);
        self.reserves_by_height
            .insert(block_height, l1_vault_reserves);
        Ok(())
    }

    fn rollback_reorg(&mut self, common_ancestor_height: Option<u64>) {
        match common_ancestor_height {
            Some(ancestor) => {
                self.block_hashes.retain(|&h, _| h <= ancestor);
                self.reserves_by_height.retain(|&h, _| h <= ancestor);
                self.last_confirmed_height = self.block_hashes.keys().next_back().copied();
            }
            None => {
                self.block_hashes.clear();
                self.last_confirmed_height = None;
                self.reserves_by_height.clear();
            }
        }
    }

    fn verify_block_accounting(
        &self,
        block_height: u64,
        block_hash: &[u8; 32],
        pool_net_supply: &BTreeMap<u32, u64>,
    ) -> Result<(), OperatorSignError> {
        self.verify_rpc_block(block_height, block_hash)?;
        let Some(recorded_hash) = self.block_hashes.get(&block_height) else {
            return Err(OperatorSignError::UnconfirmedBlock { block_height });
        };
        if recorded_hash != block_hash {
            return Err(OperatorSignError::BlockHashMismatch { block_height });
        }
        // Fail closed: solvency is checked against the reserves confirmed
        // at `block_height` itself, never a later (possibly orphaned) height.
        let Some(reserves_at_height) = self.reserves_by_height.get(&block_height) else {
            return Err(OperatorSignError::UnconfirmedBlock { block_height });
        };
        for (&asset_id, &shielded_supply) in pool_net_supply {
            let l1_reserve = reserves_at_height.get(&asset_id).copied().unwrap_or(0);
            if shielded_supply > l1_reserve {
                return Err(OperatorSignError::InsolventSupply {
                    asset_id,
                    shielded_supply,
                    l1_reserve,
                });
            }
        }
        Ok(())
    }
}

/// Isolated single-operator signing key holder (zeroized on `Drop`).
pub struct OperatorSigner {
    pub operator_id: String,
    sk: SecretScalar,
    pub pubkey_bytes: [u8; 33],
    auth_token: SecretBytes<32>,
    pinned_pool_id: Option<[u8; 32]>,
    require_accounting: bool,
    ledger: Mutex<OperatorCheckpointLedger>,
    accounting: Mutex<OperatorAccountingLedger>,
}

impl OperatorSigner {
    pub fn new(
        operator_id: impl Into<String>,
        sk: Scalar,
        auth_token: [u8; 32],
    ) -> Result<Self, String> {
        if sk.is_zero() {
            return Err("operator secret key must be non-zero".to_string());
        }
        let pubkey_bytes = mul_g_ct(sk).to_bytes();
        Ok(Self {
            operator_id: operator_id.into(),
            sk: SecretScalar::new(sk),
            pubkey_bytes,
            auth_token: SecretBytes::new(auth_token),
            pinned_pool_id: None,
            require_accounting: false,
            ledger: Mutex::new(OperatorCheckpointLedger::default()),
            accounting: Mutex::new(OperatorAccountingLedger::default()),
        })
    }

    /// Pin this operator to a single `pool_id`; foreign pool signing requests are rejected.
    pub fn with_pinned_pool_id(mut self, pool_id: [u8; 32]) -> Self {
        self.pinned_pool_id = Some(pool_id);
        self
    }

    /// Disable blind v2 checkpoint signing so every signature requires confirmed
    /// per-block L1 accounting via `sign_block_checkpoint` / `POST /sign/block-checkpoint`.
    pub fn with_require_accounting(mut self, require: bool) -> Self {
        self.require_accounting = require;
        self
    }

    /// Attach this operator's own local `mastercoind` RPC client for independent
    /// L1 block confirmation & canonical block-hash verification.
    pub fn with_l1_rpc(self, rpc: OmniRpcClient, min_confirmations: u64) -> Self {
        {
            let mut acc = self.accounting.lock().unwrap();
            acc.rpc = Some(rpc);
            acc.min_confirmations = min_confirmations.max(1);
        }
        self
    }

    pub fn pinned_pool_id(&self) -> Option<[u8; 32]> {
        self.pinned_pool_id
    }

    pub fn require_accounting(&self) -> bool {
        self.require_accounting
    }

    pub fn last_confirmed_height(&self) -> Option<u64> {
        self.accounting.lock().unwrap().last_confirmed_height
    }

    /// Record an operator-verified confirmed Mastercoin/Bitcoin block and its
    /// per-asset confirmed L1 vault reserves.
    pub fn record_confirmed_block(
        &self,
        block_height: u64,
        block_hash: [u8; 32],
        l1_vault_reserves: BTreeMap<u32, u64>,
    ) -> Result<(), OperatorSignError> {
        self.accounting
            .lock()
            .unwrap()
            .record_confirmed_block(block_height, block_hash, l1_vault_reserves)
    }

    /// Roll back operator L1 block accounting on chain reorganization.
    pub fn rollback_reorg(&self, common_ancestor_height: Option<u64>) {
        self.accounting
            .lock()
            .unwrap()
            .rollback_reorg(common_ancestor_height);
    }

    pub fn verify_bearer_hex(&self, presented_hex: &str) -> bool {
        let Ok(bytes) = hex::decode(presented_hex) else {
            return false;
        };
        ct_eq_bytes(&bytes, self.auth_token.as_bytes())
    }

    /// Sign a v2 `PoolCheckpoint` using constant-time Schnorr (`mul_g_ct`).
    ///
    /// Prefer [`Self::sign_block_checkpoint`] for per-block L1 accounting enforcement.
    pub fn sign_checkpoint(
        &self,
        pool_id: &[u8; 32],
        epoch: u32,
        state_root: &[u8; 32],
    ) -> Vec<u8> {
        let ctx = checkpoint_signing_context(pool_id, epoch, state_root);
        let proof = prove_schnorr(*self.sk.expose_ref(), &ctx);
        proof.serialize()
    }

    /// Guarded v2 checkpoint signing enforcing `pool_id` pinning, accounting gate,
    /// epoch monotonicity, and anti-equivocation (#772).
    pub fn sign_checkpoint_checked(
        &self,
        pool_id: &[u8; 32],
        epoch: u32,
        state_root: &[u8; 32],
    ) -> Result<Vec<u8>, OperatorSignError> {
        if let Some(expected) = self.pinned_pool_id {
            if expected != *pool_id {
                return Err(OperatorSignError::PoolIdMismatch {
                    expected,
                    got: *pool_id,
                });
            }
        }
        if self.require_accounting {
            return Err(OperatorSignError::AccountingRequired);
        }
        self.ledger
            .lock()
            .unwrap()
            .check_and_record(*pool_id, epoch, *state_root)?;
        Ok(self.sign_checkpoint(pool_id, epoch, state_root))
    }

    /// Sign a v3 block-bound accounting checkpoint after independently verifying:
    /// 1. `pool_id` pinning,
    /// 2. confirmed L1 `(block_height, block_hash)` (and operator's own `mastercoind` RPC if set),
    /// 3. hard per-asset solvency invariant `pool_net_supply[asset] <= reserves_by_height[block_height][asset]`,
    /// 4. strict epoch monotonicity and anti-equivocation (#772).
    pub fn sign_block_checkpoint(
        &self,
        pool_id: &[u8; 32],
        epoch: u32,
        block_height: u64,
        block_hash: &[u8; 32],
        state_root: &[u8; 32],
        pool_net_supply: &BTreeMap<u32, u64>,
    ) -> Result<(Vec<u8>, [u8; 32]), OperatorSignError> {
        if let Some(expected) = self.pinned_pool_id {
            if expected != *pool_id {
                return Err(OperatorSignError::PoolIdMismatch {
                    expected,
                    got: *pool_id,
                });
            }
        }
        self.accounting
            .lock()
            .unwrap()
            .verify_block_accounting(block_height, block_hash, pool_net_supply)?;
        let supply_root = compute_supply_root(pool_net_supply);
        let ctx = checkpoint_v3_signing_context(
            pool_id,
            epoch,
            block_height,
            block_hash,
            state_root,
            &supply_root,
        );
        let commitment = sha256(&ctx);
        self.ledger
            .lock()
            .unwrap()
            .check_and_record(*pool_id, epoch, commitment)?;
        let proof = prove_schnorr(*self.sk.expose_ref(), &ctx);
        Ok((proof.serialize(), supply_root))
    }
}

/// Running multi-threaded localhost HTTP/1.1 operator signing daemon.
pub struct OperatorSignerServer {
    pub bind_addr: String,
    pub operator_id: String,
    pub pubkey_bytes: [u8; 33],
    stop: Arc<AtomicBool>,
    workers: Arc<WorkerTracker>,
    handle: Option<thread::JoinHandle<()>>,
}

impl OperatorSignerServer {
    pub fn start(bind_addr: &str, signer: OperatorSigner) -> Result<Self, String> {
        Self::start_with_timing(bind_addr, signer, OperatorTimingPolicy::default())
    }

    pub fn start_with_timing(
        bind_addr: &str,
        signer: OperatorSigner,
        timing: OperatorTimingPolicy,
    ) -> Result<Self, String> {
        let listener =
            TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
        let actual_addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .to_string();
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("set_nonblocking: {e}"))?;

        let operator_id = signer.operator_id.clone();
        let pubkey_bytes = signer.pubkey_bytes;
        let signer = Arc::new(signer);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let conn_cap = ConcurrencyCap::with_per_peer(
            DEFAULT_MAX_CONCURRENT_HTTP_CONNS,
            DEFAULT_MAX_CONNS_PER_PEER,
        );
        let intake_cap = ConcurrencyCap::new(DEFAULT_MAX_HTTP_INTAKE_CONNS);
        let workers = Arc::new(WorkerTracker::new());
        let workers_bg = workers.clone();

        let handle = thread::spawn(move || {
            let server_origin = Instant::now();
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, peer_addr)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Some(intake_permit) = intake_cap.try_acquire() {
                            let signer_c = signer.clone();
                            let cap_c = conn_cap.clone();
                            let stop_w = stop_bg.clone();
                            let peer_ip = Some(peer_addr.ip());
                            let _ = workers_bg.spawn(move || {
                                let _intake = intake_permit;
                                handle_operator_http(
                                    &mut stream,
                                    peer_ip,
                                    &signer_c,
                                    timing,
                                    server_origin,
                                    &cap_c,
                                    &stop_w,
                                );
                            });
                        } else {
                            drain_and_shed_overload(&mut stream, "", timing.sign_pad_ms, &stop_bg);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            bind_addr: actual_addr,
            operator_id,
            pubkey_bytes,
            stop,
            workers,
            handle: Some(handle),
        })
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.workers.join_all();
    }
}

impl Drop for OperatorSignerServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn write_http_json(stream: &mut TcpStream, status: &str, body: &str) {
    write_http_json_graceful(stream, status, "", body);
}

fn handle_operator_http(
    stream: &mut TcpStream,
    peer_ip: Option< std::net::IpAddr>,
    signer: &OperatorSigner,
    timing: OperatorTimingPolicy,
    server_origin: Instant,
    conn_cap: &ConcurrencyCap,
    stop: &AtomicBool,
) {
    let (headers, body) = match read_http_request_with_deadline(
        stream,
        DEFAULT_HTTP_HEADER_READ_TIMEOUT,
        DEFAULT_HTTP_BODY_READ_TIMEOUT,
        64 * 1024,
    ) {
        HttpReadOutcome::Ok { headers, body } => (headers, body),
        HttpReadOutcome::Timeout => {
            write_http_json(stream, "408 Request Timeout", r#"{"error":"request read timeout"}"#);
            return;
        }
        HttpReadOutcome::PayloadTooLarge => {
            write_http_json(stream, "413 Payload Too Large", r#"{"error":"body too large"}"#);
            return;
        }
        HttpReadOutcome::MalformedOrEof => {
            write_http_json(stream, "400 Bad Request", r#"{"error":"malformed http"}"#);
            return;
        }
    };
    let started_at = Instant::now();
    let request_line = headers.lines().next().unwrap_or("");
    if request_line.starts_with("GET /health ") {
        let pinned = match signer.pinned_pool_id() {
            Some(p) => format!(r#""{}""#, hex::encode(&p)),
            None => "null".to_string(),
        };
        let last_h = match signer.last_confirmed_height() {
            Some(h) => h.to_string(),
            None => "null".to_string(),
        };
        let resp = format!(
            r#"{{"ok":true,"operator_id":"{}","pubkey":"{}","pinned_pool_id":{},"require_accounting":{},"last_confirmed_height":{}}}"#,
            signer.operator_id,
            hex::encode(&signer.pubkey_bytes),
            pinned,
            signer.require_accounting(),
            last_h
        );
        write_http_json(stream, "200 OK", &resp);
        return;
    }

    let pacer = ResponsePacer::new(server_origin, timing.sign_pad_ms, timing.tick_ms);
    let Some(_permit) = conn_cap.try_acquire_for_peer(peer_ip) else {
        pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
        write_http_json_graceful(
            stream,
            "503 Service Unavailable",
            "Retry-After: 1\r\n",
            r#"{"error":"server busy"}"#,
        );
        return;
    };
    let (status, resp) = process_operator_auth_request(request_line, &headers, &body, signer);
    pacer.wait_from_until_stopped(started_at, Duration::ZERO, stop);
    write_http_json(stream, status, &resp);
}

fn process_operator_auth_request(
    request_line: &str,
    headers: &str,
    body: &str,
    signer: &OperatorSigner,
) -> (&'static str, String) {
    // Authenticate Bearer token in constant time
    let bearer = headers.lines().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("authorization:") {
            let val = line.split_once(':')?.1.trim();
            val.strip_prefix("Bearer ").map(|t| t.trim().to_string())
        } else {
            None
        }
    });
    match bearer {
        Some(tok) if signer.verify_bearer_hex(&tok) => {}
        _ => {
            return ("401 Unauthorized", r#"{"error":"unauthorized"}"#.to_string());
        }
    }

    if request_line.starts_with("POST /accounting/confirm-block ") {
        let Some(block_height) = extract_json_u64(body, "block_height") else {
            return ("400 Bad Request", r#"{"error":"missing block_height"}"#.to_string());
        };
        let Some(hash_hex) = extract_json_str(body, "block_hash") else {
            return ("400 Bad Request", r#"{"error":"missing block_hash"}"#.to_string());
        };
        let Ok(hash_v) = hex::decode(&hash_hex) else {
            return ("400 Bad Request", r#"{"error":"invalid block_hash hex"}"#.to_string());
        };
        if hash_v.len() != 32 {
            return (
                "400 Bad Request",
                r#"{"error":"expected 32-byte block_hash"}"#.to_string(),
            );
        }
        let block_hash: [u8; 32] = hash_v.try_into().unwrap();
        let reserves = match extract_json_u32_u64_map(body, "l1_vault_reserves") {
            Ok(m) => m,
            Err(e) => {
                return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#));
            }
        };
        return match signer.record_confirmed_block(block_height, block_hash, reserves) {
            Ok(()) => (
                "200 OK",
                format!(
                    r#"{{"ok":true,"operator_id":"{}","block_height":{},"block_hash":"{}"}}"#,
                    signer.operator_id,
                    block_height,
                    hex::encode(&block_hash)
                ),
            ),
            Err(e) => (e.http_status(), format!(r#"{{"error":"{}"}}"#, e.message())),
        };
    }

    if request_line.starts_with("POST /sign/block-checkpoint ") {
        let Some(pool_hex) = extract_json_str(body, "pool_id") else {
            return ("400 Bad Request", r#"{"error":"missing pool_id"}"#.to_string());
        };
        let Some(root_hex) = extract_json_str(body, "state_root") else {
            return ("400 Bad Request", r#"{"error":"missing state_root"}"#.to_string());
        };
        let Some(hash_hex) = extract_json_str(body, "block_hash") else {
            return ("400 Bad Request", r#"{"error":"missing block_hash"}"#.to_string());
        };
        let Some(epoch) = extract_json_u32(body, "epoch") else {
            return ("400 Bad Request", r#"{"error":"missing epoch"}"#.to_string());
        };
        let Some(block_height) = extract_json_u64(body, "block_height") else {
            return ("400 Bad Request", r#"{"error":"missing block_height"}"#.to_string());
        };
        let (Ok(pool_v), Ok(root_v), Ok(hash_v)) = (
            hex::decode(&pool_hex),
            hex::decode(&root_hex),
            hex::decode(&hash_hex),
        ) else {
            return ("400 Bad Request", r#"{"error":"invalid hex"}"#.to_string());
        };
        if pool_v.len() != 32 || root_v.len() != 32 || hash_v.len() != 32 {
            return (
                "400 Bad Request",
                r#"{"error":"expected 32-byte pool_id, state_root, and block_hash"}"#.to_string(),
            );
        }
        let pool_net_supply = match extract_json_u32_u64_map(body, "pool_net_supply") {
            Ok(m) => m,
            Err(e) => {
                return ("400 Bad Request", format!(r#"{{"error":"{e}"}}"#));
            }
        };
        let pool_id: [u8; 32] = pool_v.try_into().unwrap();
        let state_root: [u8; 32] = root_v.try_into().unwrap();
        let block_hash: [u8; 32] = hash_v.try_into().unwrap();
        return match signer.sign_block_checkpoint(
            &pool_id,
            epoch,
            block_height,
            &block_hash,
            &state_root,
            &pool_net_supply,
        ) {
            Ok((sig, supply_root)) => (
                "200 OK",
                format!(
                    r#"{{"operator_id":"{}","signature":"{}","supply_root":"{}","block_height":{},"block_hash":"{}"}}"#,
                    signer.operator_id,
                    hex::encode(&sig),
                    hex::encode(&supply_root),
                    block_height,
                    hex::encode(&block_hash)
                ),
            ),
            Err(e) => (e.http_status(), format!(r#"{{"error":"{}"}}"#, e.message())),
        };
    }

    if !request_line.starts_with("POST /sign/checkpoint ") {
        return ("404 Not Found", r#"{"error":"not found"}"#.to_string());
    }

    let Some(pool_hex) = extract_json_str(body, "pool_id") else {
        return ("400 Bad Request", r#"{"error":"missing pool_id"}"#.to_string());
    };
    let Some(root_hex) = extract_json_str(body, "state_root") else {
        return ("400 Bad Request", r#"{"error":"missing state_root"}"#.to_string());
    };
    let Some(epoch) = extract_json_u32(body, "epoch") else {
        return ("400 Bad Request", r#"{"error":"missing epoch"}"#.to_string());
    };
    let (Ok(pool_v), Ok(root_v)) = (hex::decode(&pool_hex), hex::decode(&root_hex)) else {
        return ("400 Bad Request", r#"{"error":"invalid hex"}"#.to_string());
    };
    if pool_v.len() != 32 || root_v.len() != 32 {
        return (
            "400 Bad Request",
            r#"{"error":"expected 32-byte pool_id and state_root"}"#.to_string(),
        );
    }
    let pool_id: [u8; 32] = pool_v.try_into().unwrap();
    let state_root: [u8; 32] = root_v.try_into().unwrap();
    match signer.sign_checkpoint_checked(&pool_id, epoch, &state_root) {
        Ok(sig) => {
            let resp = format!(
                r#"{{"operator_id":"{}","signature":"{}"}}"#,
                signer.operator_id,
                hex::encode(&sig)
            );
            ("200 OK", resp)
        }
        Err(e) => (e.http_status(), format!(r#"{{"error":"{}"}}"#, e.message())),
    }
}

/// Endpoint descriptor used by [`QuorumCoordinator`].
#[derive(Clone, Debug)]
pub struct OperatorEndpoint {
    pub operator_id: String,
    pub addr: String,
    pub pubkey_bytes: [u8; 33],
    pub bearer_token_hex: String,
}

/// Collects and verifies M-of-N checkpoint signatures from isolated Rust operator daemons
/// (optionally routed over an RFC 1928 SOCKS5/Tor proxy for `.onion` hidden operators).
pub struct QuorumCoordinator {
    pub endpoints: Vec<OperatorEndpoint>,
    pub quorum: usize,
    pub timeout_ms: u64,
    pub socks5_proxy: Option<String>,
}

impl QuorumCoordinator {
    pub fn new(endpoints: Vec<OperatorEndpoint>, quorum: usize) -> Self {
        Self {
            endpoints,
            quorum,
            timeout_ms: 3_000,
            socks5_proxy: None,
        }
    }

    pub fn with_socks5_proxy(mut self, proxy: impl Into<String>) -> Self {
        self.socks5_proxy = Some(proxy.into());
        self.timeout_ms = self.timeout_ms.max(15_000);
        self
    }

    pub fn collect_checkpoint(
        &self,
        pool_id: [u8; 32],
        epoch: u32,
        state_root: [u8; 32],
    ) -> Result<(QuorumCheckpoint, Vec<String>), String> {
        let mut attestations = BTreeMap::new();
        let mut pubkeys = BTreeMap::new();
        let mut errors = Vec::new();
        let body = format!(
            r#"{{"pool_id":"{}","epoch":{},"state_root":"{}"}}"#,
            hex::encode(&pool_id),
            epoch,
            hex::encode(&state_root)
        );

        for ep in &self.endpoints {
            pubkeys.insert(ep.operator_id.clone(), ep.pubkey_bytes);
            match post_sign_request(
                &ep.addr,
                self.socks5_proxy.as_deref(),
                &ep.bearer_token_hex,
                &body,
                self.timeout_ms,
            ) {
                Ok(sig_hex) => match hex::decode(&sig_hex) {
                    Ok(sig_bytes) => {
                        attestations.insert(ep.operator_id.clone(), sig_bytes);
                    }
                    Err(e) => errors.push(format!("{}: bad sig hex: {e}", ep.operator_id)),
                },
                Err(e) => errors.push(format!("{}: {e}", ep.operator_id)),
            }
        }

        let cp = QuorumCheckpoint {
            pool_id,
            epoch,
            state_root,
            attestations,
        };
        if !cp.verify_quorum(&pubkeys, self.quorum) {
            return Err(format!(
                "quorum {}/{} not reached (errors: {:?})",
                cp.attestations.len(),
                self.quorum,
                errors
            ));
        }
        Ok((cp, errors))
    }

    /// Collect and verify an M-of-N block-bound accounting checkpoint (v3, #772).
    pub fn collect_block_checkpoint(
        &self,
        pool_id: [u8; 32],
        epoch: u32,
        block_height: u64,
        block_hash: [u8; 32],
        state_root: [u8; 32],
        pool_net_supply: &BTreeMap<u32, u64>,
    ) -> Result<(BlockQuorumCheckpoint, Vec<String>), String> {
        let supply_root = compute_supply_root(pool_net_supply);
        let mut attestations = BTreeMap::new();
        let mut pubkeys = BTreeMap::new();
        let mut errors = Vec::new();
        let supply_entries: Vec<String> = pool_net_supply
            .iter()
            .map(|(k, v)| format!(r#""{k}":{v}"#))
            .collect();
        let body = format!(
            r#"{{"pool_id":"{}","epoch":{},"block_height":{},"block_hash":"{}","state_root":"{}","pool_net_supply":{{{}}}}}"#,
            hex::encode(&pool_id),
            epoch,
            block_height,
            hex::encode(&block_hash),
            hex::encode(&state_root),
            supply_entries.join(",")
        );

        for ep in &self.endpoints {
            pubkeys.insert(ep.operator_id.clone(), ep.pubkey_bytes);
            match post_operator_json(
                &ep.addr,
                "/sign/block-checkpoint",
                self.socks5_proxy.as_deref(),
                &ep.bearer_token_hex,
                &body,
                self.timeout_ms,
            ) {
                Ok(resp_body) => match extract_json_str(&resp_body, "signature")
                    .ok_or_else(|| format!("missing signature in response: {resp_body}"))
                    .and_then(|s| hex::decode(&s).map_err(|e| format!("bad sig hex: {e}")))
                {
                    Ok(sig_bytes) => {
                        attestations.insert(ep.operator_id.clone(), sig_bytes);
                    }
                    Err(e) => errors.push(format!("{}: {e}", ep.operator_id)),
                },
                Err(e) => errors.push(format!("{}: {e}", ep.operator_id)),
            }
        }

        let cp = BlockQuorumCheckpoint {
            pool_id,
            epoch,
            block_height,
            block_hash,
            state_root,
            supply_root,
            attestations,
        };
        if !cp.verify_quorum(&pubkeys, self.quorum) {
            return Err(format!(
                "block checkpoint quorum {}/{} not reached (errors: {:?})",
                cp.attestations.len(),
                self.quorum,
                errors
            ));
        }
        Ok((cp, errors))
    }
}

fn post_sign_request(
    addr: &str,
    socks5_proxy: Option<&str>,
    bearer_hex: &str,
    body: &str,
    timeout_ms: u64,
) -> Result<String, String> {
    let resp_body = post_operator_json(
        addr,
        "/sign/checkpoint",
        socks5_proxy,
        bearer_hex,
        body,
        timeout_ms,
    )?;
    extract_json_str(&resp_body, "signature")
        .ok_or_else(|| format!("missing signature in response: {resp_body}"))
}

fn post_operator_json(
    addr: &str,
    path: &str,
    socks5_proxy: Option<&str>,
    bearer_hex: &str,
    body: &str,
    timeout_ms: u64,
) -> Result<String, String> {
    let timeout_secs = timeout_ms.div_ceil(1_000).max(1);
    let mut stream = crate::wallet_daemon::connect_tcp_or_socks5(addr, socks5_proxy, timeout_secs)?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer_hex}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    const MAX_OP_RESP_BYTES: u64 = 65_536;
    let mut resp = Vec::new();
    stream
        .take(MAX_OP_RESP_BYTES + 1)
        .read_to_end(&mut resp)
        .map_err(|e| format!("read: {e}"))?;
    if (resp.len() as u64) > MAX_OP_RESP_BYTES {
        return Err("operator HTTP response exceeded 64 KiB limit".to_string());
    }
    let resp_str = String::from_utf8(resp).map_err(|e| format!("utf8: {e}"))?;
    let (headers, resp_body) = resp_str
        .split_once("\r\n\r\n")
        .ok_or_else(|| "malformed http response".to_string())?;
    let status = headers.lines().next().unwrap_or("");
    if !status.contains(" 200 ") {
        return Err(format!("HTTP {status}: {resp_body}"));
    }
    Ok(resp_body.to_string())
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

fn extract_json_u32(json: &str, key: &str) -> Option<u32> {
    let needle = format!(r#""{key}""#);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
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

fn extract_json_u32_u64_map(json: &str, key: &str) -> Result<BTreeMap<u32, u64>, String> {
    let needle = format!(r#""{key}""#);
    let idx = json
        .find(&needle)
        .ok_or_else(|| format!("missing {key}"))?;
    let rest = &json[idx + needle.len()..];
    let colon = rest
        .find(':')
        .ok_or_else(|| format!("malformed {key}"))?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('{') {
        return Err(format!("{key} must be a JSON object"));
    }
    let close = after
        .find('}')
        .ok_or_else(|| format!("unterminated {key} object"))?;
    let inner = after[1..close].trim();
    let mut out = BTreeMap::new();
    if inner.is_empty() {
        return Ok(out);
    }
    for entry in inner.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let (k_raw, v_raw) = entry
            .split_once(':')
            .ok_or_else(|| format!("malformed entry in {key}"))?;
        let k_str = k_raw.trim().trim_matches('"');
        let asset_id = k_str
            .parse::<u32>()
            .map_err(|_| format!("invalid asset_id '{k_str}' in {key}"))?;
        let amount = v_raw
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid u64 amount for asset {asset_id} in {key}"))?;
        out.insert(asset_id, amount);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_signer(id: &str, sk_byte: u8) -> OperatorSigner {
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = sk_byte;
        let sk = Scalar::from_be_bytes_exact(&sk_bytes).unwrap();
        OperatorSigner::new(id, sk, [sk_byte; 32]).unwrap()
    }

    #[test]
    fn redteam_pool_id_pinning_rejects_foreign_pool() {
        let pool_a = [0x11u8; 32];
        let pool_b = [0x22u8; 32];
        let signer = test_signer("op1", 7).with_pinned_pool_id(pool_a);

        let err = signer
            .sign_checkpoint_checked(&pool_b, 1, &[0xaa; 32])
            .expect_err("foreign pool_id must be rejected");
        assert!(matches!(err, OperatorSignError::PoolIdMismatch { .. }));
        assert_eq!(err.http_status(), "403 Forbidden");

        assert!(signer
            .sign_checkpoint_checked(&pool_a, 1, &[0xaa; 32])
            .is_ok());
    }

    #[test]
    fn redteam_anti_equivocation_and_epoch_monotonicity() {
        let pool = [0x33u8; 32];
        let signer = test_signer("op1", 9).with_pinned_pool_id(pool);

        // Epoch 5 signed with root A succeeds.
        assert!(signer.sign_checkpoint_checked(&pool, 5, &[0xaa; 32]).is_ok());
        // Idempotent retry on same (epoch 5, root A) succeeds.
        assert!(signer.sign_checkpoint_checked(&pool, 5, &[0xaa; 32]).is_ok());
        // Conflicting root B for same epoch 5 MUST fail (equivocation).
        let eq = signer
            .sign_checkpoint_checked(&pool, 5, &[0xbb; 32])
            .expect_err("equivocation must be refused");
        assert_eq!(eq, OperatorSignError::Equivocation { epoch: 5 });
        // Regressive epoch 4 MUST fail.
        let reg = signer
            .sign_checkpoint_checked(&pool, 4, &[0xcc; 32])
            .expect_err("epoch regression must be refused");
        assert_eq!(
            reg,
            OperatorSignError::EpochRegression {
                last_epoch: 5,
                got: 4
            }
        );
    }

    #[test]
    fn redteam_per_block_accounting_blocks_inflation_and_reorg_forgery() {
        let pool = [0x44u8; 32];
        let block_h = 336_583u64;
        let block_hash = [0x99u8; 32];
        let wrong_hash = [0x88u8; 32];
        let state_root = [0x77u8; 32];

        let signer = test_signer("op1", 11)
            .with_pinned_pool_id(pool)
            .with_require_accounting(true);

        // Blind v2 signing is blocked when require_accounting=true.
        assert_eq!(
            signer.sign_checkpoint_checked(&pool, 1, &state_root),
            Err(OperatorSignError::AccountingRequired)
        );

        // Unconfirmed block height is rejected before confirmation.
        let mut supply = BTreeMap::new();
        supply.insert(0u32, 100_000u64);
        assert_eq!(
            signer.sign_block_checkpoint(&pool, 1, block_h, &block_hash, &state_root, &supply),
            Err(OperatorSignError::UnconfirmedBlock {
                block_height: block_h
            })
        );

        // Operator confirms block 336,583 with 100,000 sats of BTC (asset 0) in L1 vault.
        let mut reserves = BTreeMap::new();
        reserves.insert(0u32, 100_000u64);
        signer
            .record_confirmed_block(block_h, block_hash, reserves)
            .unwrap();

        // Red Team Inflation Attack: 100,001 sats (+1 sat over L1 reserve) MUST be rejected!
        let mut inflated = BTreeMap::new();
        inflated.insert(0u32, 100_001u64);
        assert_eq!(
            signer.sign_block_checkpoint(&pool, 1, block_h, &block_hash, &state_root, &inflated),
            Err(OperatorSignError::InsolventSupply {
                asset_id: 0,
                shielded_supply: 100_001,
                l1_reserve: 100_000
            })
        );

        // Red Team Unbacked Asset Attack: asset 1 (MSC) with 0 L1 reserve MUST be rejected!
        let mut unbacked = BTreeMap::new();
        unbacked.insert(1u32, 1u64);
        assert_eq!(
            signer.sign_block_checkpoint(&pool, 1, block_h, &block_hash, &state_root, &unbacked),
            Err(OperatorSignError::InsolventSupply {
                asset_id: 1,
                shielded_supply: 1,
                l1_reserve: 0
            })
        );

        // Red Team Reorg/Forged Block Hash Attack MUST be rejected!
        assert_eq!(
            signer.sign_block_checkpoint(&pool, 1, block_h, &wrong_hash, &state_root, &supply),
            Err(OperatorSignError::BlockHashMismatch {
                block_height: block_h
            })
        );

        // Honest solvent checkpoint succeeds and verifies under Checkpoint v3!
        let (sig, supply_root) = signer
            .sign_block_checkpoint(&pool, 1, block_h, &block_hash, &state_root, &supply)
            .expect("solvent block checkpoint must succeed");
        let mut att = BTreeMap::new();
        att.insert("op1".to_string(), sig);
        let mut pks = BTreeMap::new();
        pks.insert("op1".to_string(), signer.pubkey_bytes);
        let cp = BlockQuorumCheckpoint {
            pool_id: pool,
            epoch: 1,
            block_height: block_h,
            block_hash,
            state_root,
            supply_root,
            attestations: att,
        };
        assert!(cp.verify_quorum(&pks, 1));

        // Reorg rollback cleanly allows recording the new canonical block hash.
        signer.rollback_reorg(Some(block_h - 1));
        let mut new_reserves = BTreeMap::new();
        new_reserves.insert(0u32, 200_000u64);
        assert!(signer
            .record_confirmed_block(block_h, wrong_hash, new_reserves)
            .is_ok());
    }

    #[test]
    fn redteam_partial_reorg_rolls_back_l1_vault_reserves() {
        // B-1 regression (#774): a partial reorg must roll back the L1
        // reserves recorded in orphaned blocks, not just `block_hashes`.
        let pool = [0x66u8; 32];
        let h = 400_000u64;
        let hash_h = [0xa1u8; 32];
        let hash_h1 = [0xa2u8; 32];
        let state_root = [0xbbu8; 32];

        let signer = test_signer("op1", 13)
            .with_pinned_pool_id(pool)
            .with_require_accounting(true);

        // Block H confirms reserve 100 for asset 0; H+1 adds a deposit
        // raising the confirmed reserve to 200.
        let mut reserves_h = BTreeMap::new();
        reserves_h.insert(0u32, 100u64);
        signer.record_confirmed_block(h, hash_h, reserves_h).unwrap();
        let mut reserves_h1 = BTreeMap::new();
        reserves_h1.insert(0u32, 200u64);
        signer
            .record_confirmed_block(h + 1, hash_h1, reserves_h1)
            .unwrap();

        let mut supply_150 = BTreeMap::new();
        supply_150.insert(0u32, 150u64);

        // Even before any reorg, supply 150 at height H is checked against
        // the reserves confirmed at H (100), not the latest reserves (200).
        assert_eq!(
            signer.sign_block_checkpoint(&pool, 1, h, &hash_h, &state_root, &supply_150),
            Err(OperatorSignError::InsolventSupply {
                asset_id: 0,
                shielded_supply: 150,
                l1_reserve: 100,
            })
        );

        // One-block reorg orphans H+1 and its 200 reserve.
        signer.rollback_reorg(Some(h));

        // The orphaned height itself is no longer confirmed.
        assert_eq!(
            signer.sign_block_checkpoint(&pool, 1, h + 1, &hash_h1, &state_root, &supply_150),
            Err(OperatorSignError::UnconfirmedBlock {
                block_height: h + 1,
            })
        );

        // Core attack: signing supply 150 at surviving height H must be
        // refused; the orphaned H+1 reserve must not back it.
        assert_eq!(
            signer.sign_block_checkpoint(&pool, 1, h, &hash_h, &state_root, &supply_150),
            Err(OperatorSignError::InsolventSupply {
                asset_id: 0,
                shielded_supply: 150,
                l1_reserve: 100,
            })
        );

        // A supply that was solvent at H (100 <= 100) is still accepted.
        let mut supply_100 = BTreeMap::new();
        supply_100.insert(0u32, 100u64);
        assert!(
            signer
                .sign_block_checkpoint(&pool, 1, h, &hash_h, &state_root, &supply_100)
                .is_ok(),
            "supply solvent at H must still sign after partial reorg rollback"
        );

        // Full rollback (None) clears hashes and reserves together.
        signer.rollback_reorg(None);
        assert_eq!(
            signer.sign_block_checkpoint(&pool, 2, h, &hash_h, &state_root, &supply_100),
            Err(OperatorSignError::UnconfirmedBlock { block_height: h })
        );
    }

    #[test]
    fn redteam_http_2_of_3_block_checkpoint_quorum_e2e() {
        let pool = [0x55u8; 32];
        let block_h = 336_584u64;
        let block_hash = [0xab; 32];
        let state_root = [0xcd; 32];
        let mut reserves = BTreeMap::new();
        reserves.insert(0u32, 500_000u64);

        let mut servers = Vec::new();
        let mut endpoints = Vec::new();
        for (i, id) in ["op1", "op2", "op3"].iter().enumerate() {
            let tok = [0x10u8 + i as u8; 32];
            let mut sk_bytes = [0u8; 32];
            sk_bytes[31] = 20 + i as u8;
            let sk = Scalar::from_be_bytes_exact(&sk_bytes).unwrap();
            let signer = OperatorSigner::new(*id, sk, tok)
                .unwrap()
                .with_pinned_pool_id(pool)
                .with_require_accounting(true);
            // Only op1 and op2 confirm the block; op3 has NOT confirmed it (simulates lagging/disagreeing op).
            if i < 2 {
                signer
                    .record_confirmed_block(block_h, block_hash, reserves.clone())
                    .unwrap();
            }
            let srv = OperatorSignerServer::start_with_timing(
                "127.0.0.1:0",
                signer,
                OperatorTimingPolicy {
                    sign_pad_ms: 0,
                    tick_ms: 0,
                },
            )
            .unwrap();
            endpoints.push(OperatorEndpoint {
                operator_id: (*id).to_string(),
                addr: srv.bind_addr.clone(),
                pubkey_bytes: srv.pubkey_bytes,
                bearer_token_hex: hex::encode(&tok),
            });
            servers.push(srv);
        }

        let coord = QuorumCoordinator::new(endpoints, 2);

        // Solvent 2-of-3 succeeds (op1 + op2 sign, op3 rejects unconfirmed).
        let mut solvent = BTreeMap::new();
        solvent.insert(0u32, 500_000u64);
        let (cp, errs) = coord
            .collect_block_checkpoint(pool, 1, block_h, block_hash, state_root, &solvent)
            .expect("2-of-3 solvent block checkpoint must reach quorum");
        assert_eq!(cp.attestations.len(), 2);
        assert_eq!(errs.len(), 1);

        // Insolvent 500,001 sats MUST fail quorum (0-of-3 sign!).
        let mut insolvent = BTreeMap::new();
        insolvent.insert(0u32, 500_001u64);
        let err = coord
            .collect_block_checkpoint(pool, 2, block_h, block_hash, [0xef; 32], &insolvent)
            .expect_err("insolvent checkpoint must fail quorum");
        assert!(err.contains("0/2"), "expected 0/2 quorum, got: {err}");
    }
}
