//! Loopback-only, zero-dependency HTTP/1.1 JSON matching server for Mastercoin Private Perps.
//!
//! Security invariants:
//! - Binds ONLY to loopback addresses (`127.0.0.1` or `::1`); non-loopback binds fail closed.
//! - Bounded HTTP headers (16 KiB) and request bodies (256 KiB); rejects `Transfer-Encoding: chunked`.
//! - Zero-tollman invariant (`protocol_fee_bps == 0`) enforced and reported on `/health` and `/solvency`.
//! - Trade-only BIP-340 Schnorr session keys can place/cancel orders with nonce replay protection,
//!   and are explicitly blocked from `/withdraw` (`403 Forbidden`).
//! - `/oracle/mark` requires a valid t-of-n BIP-340 Schnorr quorum attestation batch.

use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mastercoin_tx::crypto::{tagged_hash, verify_bip340_schnorr};
use mastercoin_wire::hex::{decode as hex_decode, encode as hex_encode};

use crate::oracle::{
    validate_network_tag, validate_xonly_pubkey, OraclePriceAttestation, OracleQuorumVerifier,
    DEFAULT_NETWORK_TAG, MAX_ORACLE_QUORUM_SIZE,
};
use crate::solvency::{SolvencyTree, PERPS_CHECKPOINT_WIRE_BYTES};
use crate::{
    AccountId, OrderId, PerpMarket, SessionKeyRegistry, SessionPubKey, Side, TimeInForce,
    PROTOCOL_FEE_BPS,
};

pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
pub const MAX_JSON_DEPTH: usize = 16;
pub const MAX_CONCURRENT_CONNS: usize = 64;
pub const TOTAL_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_TRACKED_NONCE_KEYS: usize = 100_000;

pub const SESSION_ORDER_TAG: &str = "mastercoin-perps-order-v1";
pub const SESSION_CANCEL_TAG: &str = "mastercoin-perps-cancel-v1";
pub const OWNER_WITHDRAW_TAG: &str = "MSC_PERPS_WITHDRAW_V1";
pub const OWNER_SESSION_AUTH_TAG: &str = "MSC_PERPS_SESSION_AUTH_V1";
pub const OWNER_SESSION_REVOKE_TAG: &str = "MSC_PERPS_SESSION_REVOKE_V1";
pub const OWNER_FORCE_EXIT_PROOF_TAG: &str = "MSC_PERPS_FORCE_EXIT_PROOF_V1";

fn push_len_prefixed(pre: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    pre.extend_from_slice(&(b.len() as u32).to_be_bytes());
    pre.extend_from_slice(b);
}

/// Canonical 32-byte BIP-340 digest signed by a trade-only session key when placing an order.
#[allow(clippy::too_many_arguments)]
pub fn session_order_digest(
    network_tag: &str,
    market_symbol: &str,
    account: &AccountId,
    side: Side,
    price: u64,
    size: u64,
    tif: TimeInForce,
    reduce_only: bool,
    nonce: u64,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(
        4 + network_tag.len() + 4 + market_symbol.len() + 32 + 1 + 8 + 8 + 1 + 1 + 8,
    );
    push_len_prefixed(&mut pre, network_tag);
    push_len_prefixed(&mut pre, market_symbol);
    pre.extend_from_slice(account);
    pre.push(match side {
        Side::Buy => 1,
        Side::Sell => 2,
    });
    pre.extend_from_slice(&price.to_be_bytes());
    pre.extend_from_slice(&size.to_be_bytes());
    pre.push(match tif {
        TimeInForce::Gtc => 1,
        TimeInForce::Ioc => 2,
        TimeInForce::Alo => 3,
    });
    pre.push(u8::from(reduce_only));
    pre.extend_from_slice(&nonce.to_be_bytes());
    tagged_hash(SESSION_ORDER_TAG, &pre)
}

/// Canonical 32-byte BIP-340 digest signed by a trade-only session key when canceling an order.
pub fn session_cancel_digest(
    network_tag: &str,
    market_symbol: &str,
    account: &AccountId,
    order_id: OrderId,
    nonce: u64,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(4 + network_tag.len() + 4 + market_symbol.len() + 32 + 8 + 8);
    push_len_prefixed(&mut pre, network_tag);
    push_len_prefixed(&mut pre, market_symbol);
    pre.extend_from_slice(account);
    pre.extend_from_slice(&order_id.to_be_bytes());
    pre.extend_from_slice(&nonce.to_be_bytes());
    tagged_hash(SESSION_CANCEL_TAG, &pre)
}

/// Canonical 32-byte BIP-340 digest signed by the account owner to withdraw collateral.
pub fn owner_withdraw_digest(
    network_tag: &str,
    market_symbol: &str,
    account: &AccountId,
    amount: i128,
    nonce: u64,
) -> [u8; 32] {
    let mut pre = Vec::with_capacity(4 + network_tag.len() + 4 + market_symbol.len() + 32 + 16 + 8);
    push_len_prefixed(&mut pre, network_tag);
    push_len_prefixed(&mut pre, market_symbol);
    pre.extend_from_slice(account);
    pre.extend_from_slice(&amount.to_be_bytes());
    pre.extend_from_slice(&nonce.to_be_bytes());
    tagged_hash(OWNER_WITHDRAW_TAG, &pre)
}

/// Canonical 32-byte BIP-340 digest signed by the account owner to authorize a trade-only session key.
pub fn owner_session_auth_digest(
    network_tag: &str,
    market_symbol: &str,
    owner: &AccountId,
    session_key: &SessionPubKey,
    max_notional: i128,
    expires_at: u64,
    nonce: u64,
) -> [u8; 32] {
    let mut pre =
        Vec::with_capacity(4 + network_tag.len() + 4 + market_symbol.len() + 32 + 32 + 16 + 8 + 8);
    push_len_prefixed(&mut pre, network_tag);
    push_len_prefixed(&mut pre, market_symbol);
    pre.extend_from_slice(owner);
    pre.extend_from_slice(session_key);
    pre.extend_from_slice(&max_notional.to_be_bytes());
    pre.extend_from_slice(&expires_at.to_be_bytes());
    pre.extend_from_slice(&nonce.to_be_bytes());
    tagged_hash(OWNER_SESSION_AUTH_TAG, &pre)
}

/// Canonical 32-byte BIP-340 digest signed by the account owner to revoke a trade-only session key.
pub fn owner_session_revoke_digest(
    network_tag: &str,
    market_symbol: &str,
    owner: &AccountId,
    session_key: &SessionPubKey,
    nonce: u64,
) -> [u8; 32] {
    let mut pre =
        Vec::with_capacity(4 + network_tag.len() + 4 + market_symbol.len() + 32 + 32 + 8);
    push_len_prefixed(&mut pre, network_tag);
    push_len_prefixed(&mut pre, market_symbol);
    pre.extend_from_slice(owner);
    pre.extend_from_slice(session_key);
    pre.extend_from_slice(&nonce.to_be_bytes());
    tagged_hash(OWNER_SESSION_REVOKE_TAG, &pre)
}

/// Canonical 32-byte BIP-340 digest signed by the account owner to privately fetch their
/// unilateral L1 force-exit Merkle-Sum proof (prevents unauthorized third-party balance enumeration).
pub fn owner_force_exit_proof_digest(
    network_tag: &str,
    market_symbol: &str,
    account: &AccountId,
    epoch: u64,
    nonce: u64,
) -> [u8; 32] {
    let mut pre =
        Vec::with_capacity(4 + network_tag.len() + 4 + market_symbol.len() + 32 + 8 + 8);
    push_len_prefixed(&mut pre, network_tag);
    push_len_prefixed(&mut pre, market_symbol);
    pre.extend_from_slice(account);
    pre.extend_from_slice(&epoch.to_be_bytes());
    pre.extend_from_slice(&nonce.to_be_bytes());
    tagged_hash(OWNER_FORCE_EXIT_PROOF_TAG, &pre)
}

/// Constant-time string comparison (never short-circuits on length or byte mismatch).
fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut diff: u8 = u8::from(ab.len() != bb.len());
    let max_len = ab.len().max(bb.len());
    for i in 0..max_len {
        let x = ab.get(i).copied().unwrap_or(0);
        let y = bb.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Combined state owned by the loopback HTTP matching server.
pub struct PerpEngineState {
    pub network_tag: String,
    pub market: PerpMarket,
    pub sessions: SessionKeyRegistry,
    pub oracle: Option<OracleQuorumVerifier>,
    pub require_session_auth: bool,
    admin_token: Option<String>,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    last_session_nonce: BTreeMap<SessionPubKey, u64>,
    last_owner_nonce: BTreeMap<AccountId, u64>,
    next_checkpoint_epoch: u64,
    latest_solvency: Option<SolvencyTree>,
}

impl Drop for PerpEngineState {
    fn drop(&mut self) {
        if let Some(ref mut tok) = self.admin_token {
            // SAFETY: zeroize the underlying UTF-8 buffer with all-zero ASCII bytes before drop.
            let bytes = unsafe { tok.as_bytes_mut() };
            for b in bytes.iter_mut() {
                unsafe { std::ptr::write_volatile(b, 0) };
            }
            std::sync::atomic::compiler_fence(Ordering::SeqCst);
        }
    }
}

impl PerpEngineState {
    pub fn new(
        market: PerpMarket,
        oracle: Option<OracleQuorumVerifier>,
        require_session_auth: bool,
    ) -> Self {
        let network_tag = oracle
            .as_ref()
            .map(|o| o.config.network_tag.clone())
            .unwrap_or_else(|| DEFAULT_NETWORK_TAG.to_string());
        Self {
            network_tag,
            market,
            sessions: SessionKeyRegistry::default(),
            oracle,
            require_session_auth,
            admin_token: None,
            clock: Arc::new(current_unix_secs),
            last_session_nonce: BTreeMap::new(),
            last_owner_nonce: BTreeMap::new(),
            next_checkpoint_epoch: 1,
            latest_solvency: None,
        }
    }

    pub fn new_for_network(
        network_tag: impl Into<String>,
        market: PerpMarket,
        oracle: Option<OracleQuorumVerifier>,
        require_session_auth: bool,
    ) -> Result<Self, String> {
        let network_tag = network_tag.into();
        validate_network_tag(&network_tag)?;
        if let Some(ref o) = oracle {
            o.config.validate()?;
            if o.config.network_tag != network_tag {
                return Err(format!(
                    "oracle network_tag '{}' does not match engine network_tag '{network_tag}'",
                    o.config.network_tag
                ));
            }
        }
        Ok(Self {
            network_tag,
            market,
            sessions: SessionKeyRegistry::default(),
            oracle,
            require_session_auth,
            admin_token: None,
            clock: Arc::new(current_unix_secs),
            last_session_nonce: BTreeMap::new(),
            last_owner_nonce: BTreeMap::new(),
            next_checkpoint_epoch: 1,
            latest_solvency: None,
        })
    }

    /// Return the latest published solvency tree, if any.
    pub fn latest_solvency(&self) -> Option<&SolvencyTree> {
        self.latest_solvency.as_ref()
    }

    /// Configure the constant-time `X-Perps-Admin` bearer token required for `/deposit`.
    /// Passing an empty string leaves `/deposit` fail-closed (`403 Forbidden`).
    pub fn with_admin_token(mut self, token: impl Into<String>) -> Self {
        let tok = token.into();
        self.admin_token = if tok.is_empty() { None } else { Some(tok) };
        self
    }

    /// Inject a custom server-side clock (for deterministic tests; never exposed over HTTP).
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Authoritative server-side Unix timestamp (seconds).
    pub fn now_unix_secs(&self) -> u64 {
        (self.clock)()
    }

    fn check_and_advance_session_nonce(
        &mut self,
        session_key: SessionPubKey,
        nonce: u64,
    ) -> Result<(), String> {
        if nonce == 0 {
            return Err("session nonce must be >= 1".to_string());
        }
        if let Some(&last) = self.last_session_nonce.get(&session_key) {
            if nonce <= last {
                return Err("session nonce replay rejected (must strictly increase)".to_string());
            }
        } else if self.last_session_nonce.len() >= MAX_TRACKED_NONCE_KEYS {
            return Err("session nonce key table full".to_string());
        }
        self.last_session_nonce.insert(session_key, nonce);
        Ok(())
    }

    fn check_and_advance_owner_nonce(
        &mut self,
        owner: AccountId,
        nonce: u64,
    ) -> Result<(), String> {
        if nonce == 0 {
            return Err("owner nonce must be >= 1".to_string());
        }
        if let Some(&last) = self.last_owner_nonce.get(&owner) {
            if nonce <= last {
                return Err("owner nonce replay rejected (must strictly increase)".to_string());
            }
        } else if self.last_owner_nonce.len() >= MAX_TRACKED_NONCE_KEYS {
            return Err("owner nonce key table full".to_string());
        }
        self.last_owner_nonce.insert(owner, nonce);
        Ok(())
    }
}

/// Handle to a running loopback HTTP server; call `shutdown()` to stop cleanly.
pub struct PerpServerHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl PerpServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

impl Drop for PerpServerHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

struct ConnPermit {
    active: Arc<AtomicUsize>,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn_permit(active: &Arc<AtomicUsize>) -> Option<ConnPermit> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_CONNS {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(ConnPermit {
                    active: Arc::clone(active),
                })
            }
            Err(actual) => cur = actual,
        }
    }
}

/// Bind and spawn the loopback-only HTTP/1.1 matching server with bounded worker threads
/// (`MAX_CONCURRENT_CONNS`) and a single wall-clock total read deadline (`TOTAL_READ_TIMEOUT`).
pub fn spawn_loopback_server(
    bind_addr: SocketAddr,
    state: Arc<Mutex<PerpEngineState>>,
) -> Result<PerpServerHandle, String> {
    if !bind_addr.ip().is_loopback() {
        return Err(format!(
            "SECURITY BLOCK: mastercoin-perps-server only binds to loopback addresses, refusing {}",
            bind_addr.ip()
        ));
    }
    let listener = TcpListener::bind(bind_addr).map_err(|e| format!("bind failed: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("local_addr failed: {e}"))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let active_conns = Arc::new(AtomicUsize::new(0));

    let join = thread::spawn(move || {
        for stream_res in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(mut stream) = stream_res {
                let Some(permit) = try_acquire_conn_permit(&active_conns) else {
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    write_http_json(
                        &mut stream,
                        503,
                        "{\"error\":\"server busy: max concurrent connections reached\"}",
                    );
                    continue;
                };
                let state_clone = Arc::clone(&state);
                let spawned = thread::Builder::new()
                    .name("perps-http-worker".to_string())
                    .spawn(move || {
                        let _permit = permit;
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        handle_connection(&mut stream, &state_clone);
                    });
                if spawned.is_err() {
                    // `permit` dropped automatically if thread spawn failed.
                }
            }
        }
    });

    Ok(PerpServerHandle {
        addr: local_addr,
        stop,
        join: Some(join),
    })
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn handle_connection(stream: &mut TcpStream, state: &Arc<Mutex<PerpEngineState>>) {
    let req = match read_http_request(stream, TOTAL_READ_TIMEOUT) {
        Ok(r) => r,
        Err((status, msg)) => {
            write_http_json(stream, status, &format!("{{\"error\":{}}}", json_str(&msg)));
            return;
        }
    };

    let (status, body) = dispatch_request(
        &req.method,
        &req.path,
        req.admin_header.as_deref(),
        &req.body,
        state,
    );
    write_http_json(stream, status, &body);
}

struct HttpRequest {
    method: String,
    path: String,
    admin_header: Option<String>,
    body: Vec<u8>,
}

fn read_with_deadline(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize, (u16, String)> {
    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
        return Err((408, "HTTP read deadline exceeded".to_string()));
    };
    if rem.is_zero() {
        return Err((408, "HTTP read deadline exceeded".to_string()));
    }
    let _ = stream.set_read_timeout(Some(rem));
    match stream.read(buf) {
        Ok(n) => Ok(n),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            Err((408, "HTTP read deadline exceeded".to_string()))
        }
        Err(_) => Err((400, "failed reading HTTP request".to_string())),
    }
}

fn read_http_request(
    stream: &mut TcpStream,
    total_timeout: Duration,
) -> Result<HttpRequest, (u16, String)> {
    let deadline = Instant::now() + total_timeout;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err((431, "HTTP headers exceed 16 KiB limit".to_string()));
        }
        let n = read_with_deadline(stream, &mut tmp, deadline)?;
        if n == 0 {
            return Err((400, "unexpected EOF before end of HTTP headers".to_string()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end];
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| (400, "invalid UTF-8 in HTTP headers".to_string()))?;
    // Reject bare LF or bare CR inside header block (strict RFC 9112 CRLF framing).
    if header_str
        .split("\r\n")
        .any(|line| line.contains('\n') || line.contains('\r'))
    {
        return Err((400, "malformed CR/LF in HTTP headers".to_string()));
    }
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| (400, "missing HTTP request line".to_string()))?;
    let req_parts: Vec<&str> = request_line.split_whitespace().collect();
    if req_parts.len() != 3 || !req_parts[2].starts_with("HTTP/1.") {
        return Err((400, "malformed HTTP/1.x request line".to_string()));
    }
    let method = req_parts[0].to_string();
    let raw_target = req_parts[1];
    let path = raw_target.split('?').next().unwrap_or(raw_target).to_string();

    let mut content_length: usize = 0;
    let mut seen_content_length = false;
    let mut admin_header: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            return Err((400, "unexpected empty header line".to_string()));
        }
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            return Err((400, "malformed HTTP header line missing ':'".to_string()));
        };
        if raw_key.is_empty() || raw_key.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err((400, "invalid HTTP header name".to_string()));
        }
        let key = raw_key.to_ascii_lowercase();
        let val = raw_val.trim();
        if key == "transfer-encoding" {
            return Err((400, "Transfer-Encoding is not supported".to_string()));
        }
        if key == "content-length" {
            if seen_content_length {
                return Err((400, "duplicate Content-Length header".to_string()));
            }
            seen_content_length = true;
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "invalid Content-Length".to_string()));
            }
            content_length = val
                .parse::<usize>()
                .map_err(|_| (400, "invalid Content-Length".to_string()))?;
            if content_length > MAX_HTTP_BODY_BYTES {
                return Err((413, "request body exceeds 256 KiB limit".to_string()));
            }
        }
        if key == "x-perps-admin" {
            if admin_header.is_some() {
                return Err((400, "duplicate X-Perps-Admin header".to_string()));
            }
            admin_header = Some(val.to_string());
        }
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if buf.len() > body_start {
        let already = &buf[body_start..];
        if already.len() > content_length {
            return Err((400, "trailing bytes beyond Content-Length".to_string()));
        }
        body.extend_from_slice(already);
    }
    while body.len() < content_length {
        let need = (content_length - body.len()).min(tmp.len());
        let n = read_with_deadline(stream, &mut tmp[..need], deadline)?;
        if n == 0 {
            return Err((400, "unexpected EOF while reading HTTP body".to_string()));
        }
        body.extend_from_slice(&tmp[..n]);
    }

    Ok(HttpRequest {
        method,
        path,
        admin_header,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn write_http_json(stream: &mut TcpStream, status: u16, json_body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n\
         {json_body}",
        json_body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn dispatch_request(
    method: &str,
    path: &str,
    admin_header: Option<&str>,
    body: &[u8],
    state: &Arc<Mutex<PerpEngineState>>,
) -> (u16, String) {
    let mut guard = match state.lock() {
        Ok(g) => g,
        Err(_) => return (500, "{\"error\":\"state lock poisoned\"}".to_string()),
    };

    match (method, path) {
        ("GET", "/health") => {
            let m = &guard.market;
            debug_assert_eq!(m.protocol_fee_bps, PROTOCOL_FEE_BPS);
            let out = format!(
                "{{\"status\":\"ok\",\"network\":{},\"market\":{},\"mark_price\":{},\"protocol_fee_bps\":{},\"total_fills\":{},\"oracle_configured\":{},\"require_session_auth\":{},\"admin_deposit_enabled\":{}}}",
                json_str(&guard.network_tag),
                json_str(&m.params.symbol),
                m.mark_price,
                m.protocol_fee_bps,
                m.total_fills,
                guard.oracle.is_some(),
                guard.require_session_auth,
                guard.admin_token.is_some(),
            );
            (200, out)
        }
        ("GET", "/book") => {
            let m = &guard.market;
            let best_bid = m
                .best_bid()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "null".to_string());
            let best_ask = m
                .best_ask()
                .map(|p| p.to_string())
                .unwrap_or_else(|| "null".to_string());
            let mut bids_json = String::from("[");
            for (i, (rev_p, q)) in m.bids.iter().take(20).enumerate() {
                if i > 0 {
                    bids_json.push(',');
                }
                let total_sz: u64 = q.iter().fold(0u64, |acc, o| acc.saturating_add(o.remaining));
                bids_json.push_str(&format!(
                    "{{\"price\":{},\"size\":{},\"orders\":{}}}",
                    rev_p.0,
                    total_sz,
                    q.len()
                ));
            }
            bids_json.push(']');

            let mut asks_json = String::from("[");
            for (i, (p, q)) in m.asks.iter().take(20).enumerate() {
                if i > 0 {
                    asks_json.push(',');
                }
                let total_sz: u64 = q.iter().fold(0u64, |acc, o| acc.saturating_add(o.remaining));
                asks_json.push_str(&format!(
                    "{{\"price\":{},\"size\":{},\"orders\":{}}}",
                    p,
                    total_sz,
                    q.len()
                ));
            }
            asks_json.push(']');

            let out = format!(
                "{{\"market\":{},\"mark_price\":{},\"best_bid\":{best_bid},\"best_ask\":{best_ask},\"bids\":{bids_json},\"asks\":{asks_json}}}",
                json_str(&m.params.symbol),
                m.mark_price,
            );
            (200, out)
        }
        ("GET", "/solvency") => match guard.market.check_solvency_invariant() {
            Ok(root) => {
                let m = &guard.market;
                let out = format!(
                    "{{\"solvent\":true,\"state_root_hex\":{},\"protocol_fee_bps\":{},\"insurance_fund\":{},\"total_deposits\":{},\"total_withdrawals\":{},\"mark_price\":{}}}",
                    json_str(&hex_encode(&root)),
                    m.protocol_fee_bps,
                    m.insurance_fund,
                    m.total_deposits,
                    m.total_withdrawals,
                    m.mark_price,
                );
                (200, out)
            }
            Err(e) => (
                500,
                format!("{{\"solvent\":false,\"error\":{}}}", json_str(&e)),
            ),
        },
        ("GET", "/checkpoint") => handle_checkpoint_get(&guard),
        ("POST", "/checkpoint") => handle_checkpoint_publish(admin_header, &mut guard),
        ("POST", "/force-exit/proof") => handle_force_exit_proof(body, &mut guard),
        ("POST", "/deposit") => handle_deposit(admin_header, body, &mut guard),
        ("POST", "/withdraw") => handle_withdraw(body, &mut guard),
        ("POST", "/session/authorize") => handle_session_authorize(body, &mut guard),
        ("POST", "/session/revoke") => handle_session_revoke(body, &mut guard),
        ("POST", "/order") => handle_order(body, &mut guard),
        ("POST", "/cancel") => handle_cancel(body, &mut guard),
        ("POST", "/oracle/mark") => handle_oracle_mark(body, &mut guard),
        ("POST", "/liquidate") => handle_liquidate(body, &mut guard),
        (
            _,
            "/health"
            | "/book"
            | "/solvency"
            | "/checkpoint"
            | "/force-exit/proof"
            | "/deposit"
            | "/withdraw"
            | "/session/authorize"
            | "/session/revoke"
            | "/order"
            | "/cancel"
            | "/oracle/mark"
            | "/liquidate",
        ) => (405, "{\"error\":\"method not allowed\"}".to_string()),
        _ => (404, "{\"error\":\"not found\"}".to_string()),
    }
}

fn format_checkpoint_json(tree: &SolvencyTree) -> Result<String, String> {
    let cp = &tree.checkpoint;
    let wire = cp.encode()?;
    Ok(format!(
        "{{\"ok\":true,\"epoch\":{},\"state_root_hex\":{},\"mark_price\":{},\"vault_reserves_atomic\":{},\"insurance_fund_atomic\":{},\"account_count\":{},\"protocol_fee_bps\":{},\"sum_equity_atomic\":{},\"op_return_bytes\":{},\"op_return_hex\":{}}}",
        cp.epoch,
        json_str(&hex_encode(&cp.state_root)),
        cp.mark_price,
        cp.vault_reserves_atomic,
        cp.insurance_fund_atomic,
        cp.account_count,
        cp.protocol_fee_bps,
        tree.root.sum_equity,
        PERPS_CHECKPOINT_WIRE_BYTES,
        json_str(&hex_encode(&wire)),
    ))
}

fn handle_checkpoint_get(state: &PerpEngineState) -> (u16, String) {
    match state.latest_solvency.as_ref() {
        Some(tree) => match format_checkpoint_json(tree) {
            Ok(j) => (200, j),
            Err(e) => (500, err_json(&e)),
        },
        None => (404, err_json("no L1 solvency checkpoint published yet")),
    }
}

fn handle_checkpoint_publish(
    admin_header: Option<&str>,
    state: &mut PerpEngineState,
) -> (u16, String) {
    let expected = match state.admin_token.as_deref() {
        Some(t) if !t.is_empty() => t,
        _ => {
            return (
                403,
                err_json("SECURITY BLOCK: /checkpoint publish disabled (admin_token not configured)"),
            )
        }
    };
    let supplied_raw = match admin_header {
        Some(h) if !h.is_empty() => h,
        _ => return (401, err_json("missing X-Perps-Admin authentication header")),
    };
    let supplied = supplied_raw
        .strip_prefix("Bearer ")
        .or_else(|| supplied_raw.strip_prefix("bearer "))
        .unwrap_or(supplied_raw);
    if !ct_eq_str(supplied, expected) {
        return (401, err_json("invalid X-Perps-Admin bearer token"));
    }

    let epoch = state.next_checkpoint_epoch;
    let tree = match SolvencyTree::build(&state.market, epoch) {
        Ok(t) => t,
        Err(e) => return (500, err_json(&e)),
    };
    let json = match format_checkpoint_json(&tree) {
        Ok(j) => j,
        Err(e) => return (500, err_json(&e)),
    };
    state.next_checkpoint_epoch = epoch.saturating_add(1);
    state.latest_solvency = Some(tree);
    (200, json)
}

fn handle_force_exit_proof(body: &[u8], state: &mut PerpEngineState) -> (u16, String) {
    let obj = match parse_body_obj(body) {
        Ok(o) => o,
        Err((s, e)) => return (s, err_json(&e)),
    };
    // Trade-only session keys are barred from reading private force-exit proofs.
    if obj.contains_key("session_key_hex") {
        return (
            403,
            err_json("SECURITY BLOCK: trade-only session keys cannot request private force-exit proofs"),
        );
    }
    let acct = match req_hex32(&obj, "account_hex") {
        Ok(a) => a,
        Err(e) => return (400, err_json(&e)),
    };
    if let Err(e) = validate_xonly_pubkey(&acct) {
        return (403, err_json(&e));
    }
    let epoch = match req_u64(&obj, "epoch") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let nonce = match req_u64(&obj, "nonce") {
        Ok(v) => v,
        Err(e) => return (403, err_json(&e)),
    };
    let owner_sig = match req_hex64(&obj, "owner_sig_hex") {
        Ok(v) => v,
        Err(e) => return (403, err_json(&e)),
    };

    let digest = owner_force_exit_proof_digest(
        &state.network_tag,
        &state.market.params.symbol,
        &acct,
        epoch,
        nonce,
    );
    let sig_ok = verify_bip340_schnorr(&acct, &digest, &owner_sig).unwrap_or(false);
    if !sig_ok {
        return (403, err_json("invalid BIP-340 owner force-exit proof signature"));
    }
    if let Err(e) = state.check_and_advance_owner_nonce(acct, nonce) {
        return (403, err_json(&e));
    }

    let Some(tree) = state.latest_solvency.as_ref() else {
        return (404, err_json("no L1 solvency checkpoint published yet"));
    };
    if tree.checkpoint.epoch != epoch {
        return (
            404,
            err_json(&format!(
                "requested checkpoint epoch {epoch} does not match latest epoch {}",
                tree.checkpoint.epoch
            )),
        );
    }
    let proof = match tree.generate_force_exit_proof(&acct) {
        Ok(p) => p,
        Err(e) => return (400, err_json(&e)),
    };
    let nullifier = proof.exit_nullifier();
    let op_return = match proof.checkpoint.encode() {
        Ok(w) => w,
        Err(e) => return (500, err_json(&e)),
    };
    let mut steps_json = String::from("[");
    for (i, s) in proof.proof_steps.iter().enumerate() {
        if i > 0 {
            steps_json.push(',');
        }
        steps_json.push_str(&format!(
            "{{\"is_right_sibling\":{},\"sibling_hash_hex\":{},\"sibling_sum_equity\":{},\"sibling_sum_net_balance\":{},\"sibling_sum_position\":{}}}",
            s.is_right_sibling,
            json_str(&hex_encode(&s.sibling_hash)),
            s.sibling_sum_equity,
            s.sibling_sum_net_balance,
            s.sibling_sum_position,
        ));
    }
    steps_json.push(']');

    let out = format!(
        "{{\"ok\":true,\"epoch\":{},\"state_root_hex\":{},\"op_return_hex\":{},\"account_hex\":{},\"claimable_atomic\":{},\"exit_nullifier_hex\":{},\"leaf\":{{\"collateral\":{},\"position_size\":{},\"open_notional\":{},\"net_balance\":{},\"equity\":{},\"leaf_salt_hex\":{}}},\"proof_steps\":{steps_json}}}",
        proof.checkpoint.epoch,
        json_str(&hex_encode(&proof.checkpoint.state_root)),
        json_str(&hex_encode(&op_return)),
        json_str(&hex_encode(&proof.leaf.account_id)),
        proof.claimable_atomic,
        json_str(&hex_encode(&nullifier)),
        proof.leaf.collateral,
        proof.leaf.position_size,
        proof.leaf.open_notional,
        proof.leaf.net_balance,
        proof.leaf.equity,
        json_str(&hex_encode(&proof.leaf.leaf_salt)),
    );
    (200, out)
}

fn parse_body_obj(body: &[u8]) -> Result<BTreeMap<String, JsonVal>, (u16, String)> {
    let text = std::str::from_utf8(body).map_err(|_| (400, "body must be UTF-8".to_string()))?;
    let val = parse_json(text).map_err(|e| (400, format!("invalid JSON: {e}")))?;
    match val {
        JsonVal::Object(map) => Ok(map),
        _ => Err((400, "JSON body must be an object".to_string())),
    }
}

fn handle_deposit(
    admin_header: Option<&str>,
    body: &[u8],
    state: &mut PerpEngineState,
) -> (u16, String) {
    let expected = match state.admin_token.as_deref() {
        Some(t) if !t.is_empty() => t,
        _ => {
            return (
                403,
                err_json("SECURITY BLOCK: /deposit disabled (admin_token not configured)"),
            )
        }
    };
    let supplied_raw = match admin_header {
        Some(h) if !h.is_empty() => h,
        _ => return (401, err_json("missing X-Perps-Admin authentication header")),
    };
    let supplied = supplied_raw
        .strip_prefix("Bearer ")
        .or_else(|| supplied_raw.strip_prefix("bearer "))
        .unwrap_or(supplied_raw);
    if !ct_eq_str(supplied, expected) {
        return (401, err_json("invalid X-Perps-Admin bearer token"));
    }

    let obj = match parse_body_obj(body) {
        Ok(o) => o,
        Err((s, e)) => return (s, err_json(&e)),
    };
    let amount = match req_i128(&obj, "amount") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let is_insurance = opt_bool(&obj, "insurance").unwrap_or(false);
    if is_insurance {
        match state.market.fund_insurance(amount) {
            Ok(()) => (
                200,
                format!(
                    "{{\"ok\":true,\"insurance_fund\":{}}}",
                    state.market.insurance_fund
                ),
            ),
            Err(e) => (400, err_json(&e)),
        }
    } else {
        let acct = match req_hex32(&obj, "account_hex") {
            Ok(a) => a,
            Err(e) => return (400, err_json(&e)),
        };
        match state.market.deposit_collateral(acct, amount) {
            Ok(()) => {
                let col = state
                    .market
                    .accounts
                    .get(&acct)
                    .map(|a| a.collateral)
                    .unwrap_or(0);
                (200, format!("{{\"ok\":true,\"collateral\":{col}}}"))
            }
            Err(e) => (400, err_json(&e)),
        }
    }
}

fn handle_withdraw(body: &[u8], state: &mut PerpEngineState) -> (u16, String) {
    let obj = match parse_body_obj(body) {
        Ok(o) => o,
        Err((s, e)) => return (s, err_json(&e)),
    };
    // Trade-only session keys are unconditionally blocked from withdrawing collateral.
    if obj.contains_key("session_key_hex") {
        let sk = opt_str(&obj, "session_key_hex")
            .and_then(|s| decode_hex32(s).ok())
            .unwrap_or([0u8; 32]);
        let err = state
            .sessions
            .verify_withdraw_permission(&sk)
            .unwrap_err();
        return (403, err_json(&err));
    }
    let acct = match req_hex32(&obj, "account_hex") {
        Ok(a) => a,
        Err(e) => return (400, err_json(&e)),
    };
    if let Err(e) = validate_xonly_pubkey(&acct) {
        return (403, err_json(&e));
    }
    let amount = match req_i128(&obj, "amount") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let nonce = match req_u64(&obj, "nonce") {
        Ok(v) => v,
        Err(e) => return (403, err_json(&e)),
    };
    let owner_sig = match req_hex64(&obj, "owner_sig_hex") {
        Ok(v) => v,
        Err(e) => return (403, err_json(&e)),
    };
    let digest = owner_withdraw_digest(
        &state.network_tag,
        &state.market.params.symbol,
        &acct,
        amount,
        nonce,
    );
    let sig_ok = verify_bip340_schnorr(&acct, &digest, &owner_sig).unwrap_or(false);
    if !sig_ok {
        return (403, err_json("invalid BIP-340 owner withdrawal signature"));
    }
    if let Err(e) = state.check_and_advance_owner_nonce(acct, nonce) {
        return (403, err_json(&e));
    }
    match state.market.withdraw_collateral(acct, amount) {
        Ok(()) => (200, "{\"ok\":true}".to_string()),
        Err(e) => (400, err_json(&e)),
    }
}

fn handle_session_authorize(body: &[u8], state: &mut PerpEngineState) -> (u16, String) {
    let obj = match parse_body_obj(body) {
        Ok(o) => o,
        Err((s, e)) => return (s, err_json(&e)),
    };
    let owner = match req_hex32(&obj, "owner_hex") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    if let Err(e) = validate_xonly_pubkey(&owner) {
        return (403, err_json(&e));
    }
    let session_key = match req_hex32(&obj, "session_key_hex") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    if let Err(e) = validate_xonly_pubkey(&session_key) {
        return (400, err_json(&e));
    }
    let max_notional = match req_i128(&obj, "max_notional") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let expires_at = match req_u64(&obj, "expires_at") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let nonce = match req_u64(&obj, "nonce") {
        Ok(v) => v,
        Err(e) => return (403, err_json(&e)),
    };
    let owner_sig = match req_hex64(&obj, "owner_sig_hex") {
        Ok(v) => v,
        Err(e) => return (403, err_json(&e)),
    };
    let now_unix = state.now_unix_secs();
    if expires_at <= now_unix {
        return (400, err_json("session expires_at must be in the future"));
    }
    let digest = owner_session_auth_digest(
        &state.network_tag,
        &state.market.params.symbol,
        &owner,
        &session_key,
        max_notional,
        expires_at,
        nonce,
    );
    let sig_ok = verify_bip340_schnorr(&owner, &digest, &owner_sig).unwrap_or(false);
    if !sig_ok {
        return (
            403,
            err_json("invalid BIP-340 owner session authorization signature"),
        );
    }
    if let Err(e) = state.check_and_advance_owner_nonce(owner, nonce) {
        return (403, err_json(&e));
    }
    match state
        .sessions
        .authorize(owner, session_key, max_notional, expires_at)
    {
        Ok(()) => (200, "{\"ok\":true,\"can_withdraw\":false}".to_string()),
        Err(e) => (400, err_json(&e)),
    }
}

fn handle_session_revoke(body: &[u8], state: &mut PerpEngineState) -> (u16, String) {
    let obj = match parse_body_obj(body) {
        Ok(o) => o,
        Err((s, e)) => return (s, err_json(&e)),
    };
    let owner = match req_hex32(&obj, "owner_hex") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    if let Err(e) = validate_xonly_pubkey(&owner) {
        return (403, err_json(&e));
    }
    let session_key = match req_hex32(&obj, "session_key_hex") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let nonce = match req_u64(&obj, "nonce") {
        Ok(v) => v,
        Err(e) => return (403, err_json(&e)),
    };
    let owner_sig = match req_hex64(&obj, "owner_sig_hex") {
        Ok(v) => v,
        Err(e) => return (403, err_json(&e)),
    };
    let digest = owner_session_revoke_digest(
        &state.network_tag,
        &state.market.params.symbol,
        &owner,
        &session_key,
        nonce,
    );
    let sig_ok = verify_bip340_schnorr(&owner, &digest, &owner_sig).unwrap_or(false);
    if !sig_ok {
        return (
            403,
            err_json("invalid BIP-340 owner session revocation signature"),
        );
    }
    if let Err(e) = state.check_and_advance_owner_nonce(owner, nonce) {
        return (403, err_json(&e));
    }
    match state.sessions.revoke(owner, session_key) {
        Ok(()) => (200, "{\"ok\":true}".to_string()),
        Err(e) => (400, err_json(&e)),
    }
}

fn handle_order(body: &[u8], state: &mut PerpEngineState) -> (u16, String) {
    let obj = match parse_body_obj(body) {
        Ok(o) => o,
        Err((s, e)) => return (s, err_json(&e)),
    };
    let acct = match req_hex32(&obj, "account_hex") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let side = match req_str(&obj, "side") {
        Ok("buy") => Side::Buy,
        Ok("sell") => Side::Sell,
        Ok(_) => return (400, err_json("side must be 'buy' or 'sell'")),
        Err(e) => return (400, err_json(&e)),
    };
    let price = match req_u64(&obj, "price") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let size = match req_u64(&obj, "size") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let tif = match opt_str(&obj, "tif").unwrap_or("gtc") {
        "gtc" => TimeInForce::Gtc,
        "ioc" => TimeInForce::Ioc,
        "alo" | "post_only" => TimeInForce::Alo,
        _ => return (400, err_json("tif must be gtc|ioc|alo")),
    };
    let reduce_only = opt_bool(&obj, "reduce_only").unwrap_or(false);

    if state.require_session_auth || obj.contains_key("session_key_hex") {
        let session_key = match req_hex32(&obj, "session_key_hex") {
            Ok(v) => v,
            Err(e) => return (403, err_json(&e)),
        };
        let sig = match req_hex64(&obj, "session_sig_hex") {
            Ok(v) => v,
            Err(e) => return (403, err_json(&e)),
        };
        let nonce = match req_u64(&obj, "nonce") {
            Ok(v) => v,
            Err(e) => return (400, err_json(&e)),
        };
        // Server-authoritative wall clock only (never trust client-supplied now_unix).
        let now_unix = state.now_unix_secs();
        let order_notional = ((price as i128).saturating_mul(size as i128) / crate::SCALE).max(1);
        match state
            .sessions
            .verify_trade_permission(&session_key, order_notional, now_unix)
        {
            Ok(owner) if owner == acct => {}
            Ok(_) => return (403, err_json("session_key does not belong to account_hex")),
            Err(e) => return (403, err_json(&e)),
        }
        let digest = session_order_digest(
            &state.network_tag,
            &state.market.params.symbol,
            &acct,
            side,
            price,
            size,
            tif,
            reduce_only,
            nonce,
        );
        let sig_ok = verify_bip340_schnorr(&session_key, &digest, &sig).unwrap_or(false);
        if !sig_ok {
            return (403, err_json("invalid BIP-340 session key signature"));
        }
        if let Err(e) = state.check_and_advance_session_nonce(session_key, nonce) {
            return (403, err_json(&e));
        }
    }

    match state
        .market
        .place_order(acct, side, price, size, tif, reduce_only)
    {
        Ok((order_id, fills)) => {
            let mut fills_json = String::from("[");
            for (i, f) in fills.iter().enumerate() {
                if i > 0 {
                    fills_json.push(',');
                }
                fills_json.push_str(&format!(
                    "{{\"maker_order_id\":{},\"taker_order_id\":{},\"price\":{},\"size\":{}}}",
                    f.maker_order_id, f.taker_order_id, f.price, f.size
                ));
            }
            fills_json.push(']');
            (
                200,
                format!(
                    "{{\"ok\":true,\"order_id\":{order_id},\"fills\":{fills_json},\"protocol_fee_bps\":{}}}",
                    state.market.protocol_fee_bps
                ),
            )
        }
        Err(e) => (400, err_json(&e)),
    }
}

fn handle_cancel(body: &[u8], state: &mut PerpEngineState) -> (u16, String) {
    let obj = match parse_body_obj(body) {
        Ok(o) => o,
        Err((s, e)) => return (s, err_json(&e)),
    };
    let acct = match req_hex32(&obj, "account_hex") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let order_id = match req_u64(&obj, "order_id") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };

    if state.require_session_auth || obj.contains_key("session_key_hex") {
        let session_key = match req_hex32(&obj, "session_key_hex") {
            Ok(v) => v,
            Err(e) => return (403, err_json(&e)),
        };
        let sig = match req_hex64(&obj, "session_sig_hex") {
            Ok(v) => v,
            Err(e) => return (403, err_json(&e)),
        };
        let nonce = match req_u64(&obj, "nonce") {
            Ok(v) => v,
            Err(e) => return (400, err_json(&e)),
        };
        // Server-authoritative wall clock only (never trust client-supplied now_unix).
        let now_unix = state.now_unix_secs();
        match state
            .sessions
            .verify_trade_permission(&session_key, 1, now_unix)
        {
            Ok(owner) if owner == acct => {}
            Ok(_) => return (403, err_json("session_key does not belong to account_hex")),
            Err(e) => return (403, err_json(&e)),
        }
        let digest = session_cancel_digest(
            &state.network_tag,
            &state.market.params.symbol,
            &acct,
            order_id,
            nonce,
        );
        let sig_ok = verify_bip340_schnorr(&session_key, &digest, &sig).unwrap_or(false);
        if !sig_ok {
            return (403, err_json("invalid BIP-340 session key cancel signature"));
        }
        if let Err(e) = state.check_and_advance_session_nonce(session_key, nonce) {
            return (403, err_json(&e));
        }
    }

    match state.market.cancel_order(acct, order_id) {
        Ok(canceled) => (200, format!("{{\"ok\":true,\"canceled\":{canceled}}}")),
        Err(e) => (400, err_json(&e)),
    }
}

fn handle_oracle_mark(body: &[u8], state: &mut PerpEngineState) -> (u16, String) {
    let obj = match parse_body_obj(body) {
        Ok(o) => o,
        Err((s, e)) => return (s, err_json(&e)),
    };
    // Server-authoritative wall clock only (never trust client-supplied now_unix).
    let now_unix = state.now_unix_secs();
    let arr = match obj.get("attestations") {
        Some(JsonVal::Array(a)) => a,
        _ => return (400, err_json("missing 'attestations' array")),
    };
    if arr.is_empty() || arr.len() > MAX_ORACLE_QUORUM_SIZE {
        return (
            400,
            err_json(&format!(
                "attestations length must be in 1..={MAX_ORACLE_QUORUM_SIZE}"
            )),
        );
    }

    let mut attestations = Vec::with_capacity(arr.len());
    for item in arr {
        let m = match item {
            JsonVal::Object(map) => map,
            _ => return (400, err_json("each attestation must be a JSON object")),
        };
        let oracle_pubkey = match req_hex32(m, "oracle_pubkey_hex") {
            Ok(v) => v,
            Err(e) => return (400, err_json(&e)),
        };
        let market_symbol = match req_str(m, "market_symbol") {
            Ok(v) => v.to_string(),
            Err(e) => return (400, err_json(&e)),
        };
        let mark_price = match req_u64(m, "mark_price") {
            Ok(v) => v,
            Err(e) => return (400, err_json(&e)),
        };
        let timestamp_unix = match req_u64(m, "timestamp_unix") {
            Ok(v) => v,
            Err(e) => return (400, err_json(&e)),
        };
        let signature = match req_hex64(m, "signature_hex") {
            Ok(v) => v,
            Err(e) => return (400, err_json(&e)),
        };
        attestations.push(OraclePriceAttestation {
            oracle_pubkey,
            market_symbol,
            mark_price,
            timestamp_unix,
            signature,
        });
    }

    let verifier = match state.oracle.as_mut() {
        Some(v) => v,
        None => return (403, err_json("oracle quorum not configured on server")),
    };
    let upd = match verifier.verify_and_aggregate(&attestations, now_unix) {
        Ok(u) => u,
        Err(e) => return (403, err_json(&e)),
    };
    if let Err(e) = state.market.update_mark_price(upd.median_mark_price) {
        return (400, err_json(&e));
    }
    (
        200,
        format!(
            "{{\"ok\":true,\"mark_price\":{},\"quorum_timestamp_unix\":{},\"valid_signers\":{}}}",
            upd.median_mark_price,
            upd.quorum_timestamp_unix,
            upd.valid_signers.len()
        ),
    )
}

fn handle_liquidate(body: &[u8], state: &mut PerpEngineState) -> (u16, String) {
    let obj = match parse_body_obj(body) {
        Ok(o) => o,
        Err((s, e)) => return (s, err_json(&e)),
    };
    let acct = match req_hex32(&obj, "account_hex") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    match state.market.liquidate_if_underwater(acct) {
        Ok(liquidated) => match state.market.check_solvency_invariant() {
            Ok(root) => (
                200,
                format!(
                    "{{\"ok\":true,\"liquidated\":{liquidated},\"state_root_hex\":{}}}",
                    json_str(&hex_encode(&root))
                ),
            ),
            Err(e) => (500, err_json(&e)),
        },
        Err(e) => (400, err_json(&e)),
    }
}

// ---------- Minimal Zero-Dep JSON Parser & Helpers ----------

#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Array(Vec<JsonVal>),
    Object(BTreeMap<String, JsonVal>),
}

fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut p = JsonParser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters after JSON value".to_string());
    }
    Ok(v)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true").map(|()| JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false").map(|()| JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null").map(|()| JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_int().map(JsonVal::Int),
            _ => Err("unexpected token in JSON".to_string()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err("unexpected literal in JSON".to_string())
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("expected string key in JSON object".to_string());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' after object key".to_string());
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            if map.contains_key(&key) {
                return Err(format!("duplicate JSON key '{key}'"));
            }
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Object(map));
                }
                _ => return Err("expected ',' or '}' in JSON object".to_string()),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Array(items));
        }
        loop {
            let val = self.parse_value(depth)?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Array(items));
                }
                _ => return Err("expected ',' or ']' in JSON array".to_string()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("unterminated escape in JSON string".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        _ => return Err("unsupported escape in JSON string".to_string()),
                    }
                }
                0x00..=0x1f => return Err("unescaped control character in JSON string".to_string()),
                _ => {
                    // Consume UTF-8 char from remaining slice.
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    let ch = rest.chars().next().unwrap();
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_int(&mut self) -> Result<i128, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digit_start {
            return Err("invalid integer in JSON".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid int utf8".to_string())?;
        s.parse::<i128>()
            .map_err(|_| "integer out of range".to_string())
    }
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn err_json(msg: &str) -> String {
    format!("{{\"error\":{}}}", json_str(msg))
}

fn req_str<'a>(obj: &'a BTreeMap<String, JsonVal>, key: &str) -> Result<&'a str, String> {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => Ok(s.as_str()),
        _ => Err(format!("missing or non-string field '{key}'")),
    }
}

fn opt_str<'a>(obj: &'a BTreeMap<String, JsonVal>, key: &str) -> Option<&'a str> {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn opt_bool(obj: &BTreeMap<String, JsonVal>, key: &str) -> Option<bool> {
    match obj.get(key) {
        Some(JsonVal::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn req_i128(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<i128, String> {
    match obj.get(key) {
        Some(JsonVal::Int(n)) => Ok(*n),
        _ => Err(format!("missing or non-integer field '{key}'")),
    }
}

fn req_u64(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<u64, String> {
    let n = req_i128(obj, key)?;
    u64::try_from(n).map_err(|_| format!("field '{key}' out of u64 range"))
}

fn decode_hex32(s: &str) -> Result<[u8; 32], String> {
    let raw = hex_decode(s).map_err(|_| "invalid hex".to_string())?;
    if raw.len() != 32 {
        return Err(format!("expected 32-byte hex, got {} bytes", raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn req_hex32(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<[u8; 32], String> {
    let s = req_str(obj, key)?;
    decode_hex32(s).map_err(|e| format!("field '{key}': {e}"))
}

fn req_hex64(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<[u8; 64], String> {
    let s = req_str(obj, key)?;
    let raw = hex_decode(s).map_err(|_| format!("field '{key}': invalid hex"))?;
    if raw.len() != 64 {
        return Err(format!(
            "field '{key}': expected 64-byte hex, got {} bytes",
            raw.len()
        ));
    }
    let mut out = [0u8; 64];
    out.copy_from_slice(&raw);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::{sign_oracle_attestation, OracleQuorumConfig};
    use crate::{MarketParams, SCALE};
    use mastercoin_tx::crypto::SecretKey;
    use mastercoin_wire::Network;
    use std::sync::atomic::AtomicU64;

    fn test_sk(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x11;
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Mainnet).expect("valid sk")
    }

    fn http_req_with_headers(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &str,
        body: &str,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect loopback");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).expect("write req");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read resp");
        let (hdr, b) = resp.split_once("\r\n\r\n").expect("valid http response");
        let status = hdr
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, b.to_string())
    }

    fn http_req(addr: SocketAddr, method: &str, path: &str, body: &str) -> (u16, String) {
        http_req_with_headers(addr, method, path, "", body)
    }

    fn http_raw(addr: SocketAddr, raw: &[u8]) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect loopback");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        stream.write_all(raw).expect("write raw");
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read resp");
        let (hdr, b) = resp.split_once("\r\n\r\n").expect("valid http response");
        let status = hdr
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, b.to_string())
    }

    #[test]
    fn non_loopback_bind_is_rejected() {
        let params = MarketParams {
            symbol: "BTC-USD-PERP".to_string(),
            initial_margin_bps: 1_000,
            maintenance_margin_bps: 500,
            tick_size: 100_000_000,
            lot_size: 1_000_000,
        };
        let market = PerpMarket::new(params, 100_000 * SCALE as u64).unwrap();
        let state = Arc::new(Mutex::new(PerpEngineState::new(market, None, false)));
        let err = spawn_loopback_server("0.0.0.0:0".parse().unwrap(), state)
            .err()
            .expect("0.0.0.0 must be rejected");
        assert!(err.contains("SECURITY BLOCK"), "got: {err}");
    }

    #[test]
    fn loopback_http_e2e_session_auth_oracle_quorum_and_solvency() {
        let o1 = test_sk(1);
        let o2 = test_sk(2);
        let o3 = test_sk(3);
        let alice_owner = test_sk(20);
        let bob_owner = test_sk(21);
        let alice_session = test_sk(10);
        let bob_session = test_sk(11);
        let net = DEFAULT_NETWORK_TAG;
        let sym = "BTC-USD-PERP";
        let admin_tok = "perps-admin-secret-token-32bytes";

        let oracle_cfg = OracleQuorumConfig::new_for_network(
            net,
            sym,
            2,
            vec![o1.xonly_pubkey(), o2.xonly_pubkey(), o3.xonly_pubkey()],
        )
        .unwrap();
        let verifier = OracleQuorumVerifier::new(oracle_cfg).unwrap();

        let params = MarketParams {
            symbol: sym.to_string(),
            initial_margin_bps: 1_000,
            maintenance_margin_bps: 500,
            tick_size: 100_000_000,
            lot_size: 1_000_000,
        };
        let market = PerpMarket::new(params, 100_000 * SCALE as u64).unwrap();
        let clock_val = Arc::new(AtomicU64::new(1_766_800_000));
        let clock_bg = Arc::clone(&clock_val);
        let engine = PerpEngineState::new_for_network(net, market, Some(verifier), true)
            .unwrap()
            .with_admin_token(admin_tok)
            .with_clock(Arc::new(move || clock_bg.load(Ordering::SeqCst)));
        let state = Arc::new(Mutex::new(engine));

        let handle = spawn_loopback_server("127.0.0.1:0".parse().unwrap(), state)
            .expect("spawn loopback server");
        let addr = handle.local_addr();
        let admin_hdr = format!("X-Perps-Admin: Bearer {admin_tok}\r\n");

        // 1. /health reports zero-tollman protocol_fee_bps == 0
        let (st, body) = http_req(addr, "GET", "/health", "");
        assert_eq!(st, 200);
        assert!(body.contains("\"protocol_fee_bps\":0"), "body: {body}");

        let alice = alice_owner.xonly_pubkey();
        let bob = bob_owner.xonly_pubkey();
        let alice_hex = hex_encode(&alice);
        let bob_hex = hex_encode(&bob);

        // 2. Admin-authenticated deposit collateral + fund insurance
        let (st, _) = http_req_with_headers(
            addr,
            "POST",
            "/deposit",
            &admin_hdr,
            &format!("{{\"account_hex\":\"{alice_hex}\",\"amount\":{}}}", 20_000 * SCALE),
        );
        assert_eq!(st, 200);
        let (st, _) = http_req_with_headers(
            addr,
            "POST",
            "/deposit",
            &admin_hdr,
            &format!("{{\"account_hex\":\"{bob_hex}\",\"amount\":{}}}", 20_000 * SCALE),
        );
        assert_eq!(st, 200);
        let (st, _) = http_req_with_headers(
            addr,
            "POST",
            "/deposit",
            &admin_hdr,
            &format!("{{\"insurance\":true,\"amount\":{}}}", 50_000 * SCALE),
        );
        assert_eq!(st, 200);

        let now = clock_val.load(Ordering::SeqCst);
        let expires = now + 3600;
        let max_notional = 200_000 * SCALE;

        // 3. Owner-signed session authorization for Alice & Bob
        let alice_sk = alice_session.xonly_pubkey();
        let bob_sk = bob_session.xonly_pubkey();
        let alice_sk_hex = hex_encode(&alice_sk);
        let bob_sk_hex = hex_encode(&bob_sk);

        let auth_d_a =
            owner_session_auth_digest(net, sym, &alice, &alice_sk, max_notional, expires, 1);
        let auth_sig_a = hex_encode(&alice_owner.sign_bip340(&auth_d_a).unwrap());
        let (st, body) = http_req(
            addr,
            "POST",
            "/session/authorize",
            &format!(
                "{{\"owner_hex\":\"{alice_hex}\",\"session_key_hex\":\"{alice_sk_hex}\",\"max_notional\":{max_notional},\"expires_at\":{expires},\"nonce\":1,\"owner_sig_hex\":\"{auth_sig_a}\"}}"
            ),
        );
        assert_eq!(st, 200, "body: {body}");
        assert!(body.contains("\"can_withdraw\":false"), "body: {body}");

        let auth_d_b = owner_session_auth_digest(net, sym, &bob, &bob_sk, max_notional, expires, 1);
        let auth_sig_b = hex_encode(&bob_owner.sign_bip340(&auth_d_b).unwrap());
        let (st, body) = http_req(
            addr,
            "POST",
            "/session/authorize",
            &format!(
                "{{\"owner_hex\":\"{bob_hex}\",\"session_key_hex\":\"{bob_sk_hex}\",\"max_notional\":{max_notional},\"expires_at\":{expires},\"nonce\":1,\"owner_sig_hex\":\"{auth_sig_b}\"}}"
            ),
        );
        assert_eq!(st, 200, "bob auth body: {body}");

        // 4. Session key CANNOT withdraw collateral -> 403 Forbidden
        let (st, body) = http_req(
            addr,
            "POST",
            "/withdraw",
            &format!(
                "{{\"account_hex\":\"{alice_hex}\",\"amount\":{},\"session_key_hex\":\"{alice_sk_hex}\"}}",
                1_000 * SCALE
            ),
        );
        assert_eq!(st, 403, "body: {body}");
        assert!(body.contains("SECURITY BLOCK"), "body: {body}");

        // 5. Alice posts signed limit BUY 1 BTC @ $100,000; Bob crosses with signed SELL 1 BTC @ $100,000
        let px = 100_000 * SCALE as u64;
        let sz = SCALE as u64;
        let d_alice =
            session_order_digest(net, sym, &alice, Side::Buy, px, sz, TimeInForce::Gtc, false, 1);
        let sig_alice = hex_encode(&alice_session.sign_bip340(&d_alice).unwrap());
        let order_alice = format!(
            "{{\"account_hex\":\"{alice_hex}\",\"side\":\"buy\",\"price\":{px},\"size\":{sz},\"tif\":\"gtc\",\"reduce_only\":false,\"session_key_hex\":\"{alice_sk_hex}\",\"session_sig_hex\":\"{sig_alice}\",\"nonce\":1}}"
        );
        let (st, body) = http_req(addr, "POST", "/order", &order_alice);
        assert_eq!(st, 200, "body: {body}");

        // Replay of exact same signed order nonce MUST be rejected (403)
        let (st, body) = http_req(addr, "POST", "/order", &order_alice);
        assert_eq!(st, 403, "replay body: {body}");
        assert!(body.contains("replay"), "body: {body}");

        let d_bob =
            session_order_digest(net, sym, &bob, Side::Sell, px, sz, TimeInForce::Gtc, false, 1);
        let sig_bob = hex_encode(&bob_session.sign_bip340(&d_bob).unwrap());
        let (st, body) = http_req(
            addr,
            "POST",
            "/order",
            &format!(
                "{{\"account_hex\":\"{bob_hex}\",\"side\":\"sell\",\"price\":{px},\"size\":{sz},\"tif\":\"gtc\",\"reduce_only\":false,\"session_key_hex\":\"{bob_sk_hex}\",\"session_sig_hex\":\"{sig_bob}\",\"nonce\":1}}"
            ),
        );
        assert_eq!(st, 200, "bob body: {body}");
        assert!(body.contains("\"protocol_fee_bps\":0"), "body: {body}");
        assert!(body.contains(&format!("\"size\":{sz}")), "body: {body}");

        // 6. Oracle update: 1-of-3 fails (403); 2-of-3 Schnorr quorum updates mark to $82,000
        clock_val.store(now + 5, Ordering::SeqCst);
        let drop_px = 82_000 * SCALE as u64;
        let att1 = sign_oracle_attestation(&o1, net, sym, drop_px, now + 5).unwrap();
        let att2 = sign_oracle_attestation(&o2, net, sym, drop_px, now + 5).unwrap();

        let att1_json = format!(
            "{{\"oracle_pubkey_hex\":\"{}\",\"market_symbol\":\"{sym}\",\"mark_price\":{},\"timestamp_unix\":{},\"signature_hex\":\"{}\"}}",
            hex_encode(&att1.oracle_pubkey),
            att1.mark_price,
            att1.timestamp_unix,
            hex_encode(&att1.signature)
        );
        let att2_json = format!(
            "{{\"oracle_pubkey_hex\":\"{}\",\"market_symbol\":\"{sym}\",\"mark_price\":{},\"timestamp_unix\":{},\"signature_hex\":\"{}\"}}",
            hex_encode(&att2.oracle_pubkey),
            att2.mark_price,
            att2.timestamp_unix,
            hex_encode(&att2.signature)
        );

        let (st, body) = http_req(
            addr,
            "POST",
            "/oracle/mark",
            &format!("{{\"attestations\":[{att1_json}]}}"),
        );
        assert_eq!(st, 403, "1-of-3 must fail: {body}");

        let (st, body) = http_req(
            addr,
            "POST",
            "/oracle/mark",
            &format!("{{\"attestations\":[{att1_json},{att2_json}]}}"),
        );
        assert_eq!(st, 200, "2-of-3 must pass: {body}");
        assert!(body.contains(&format!("\"mark_price\":{drop_px}")), "body: {body}");

        // 7. Alice is now underwater (equity $2k < 5% maint $4.1k) -> /liquidate succeeds
        let (st, body) = http_req(
            addr,
            "POST",
            "/liquidate",
            &format!("{{\"account_hex\":\"{alice_hex}\"}}"),
        );
        assert_eq!(st, 200, "liq body: {body}");
        assert!(body.contains("\"liquidated\":true"), "body: {body}");

        // 8. /solvency confirms exact collateral conservation + zero tollman
        let (st, body) = http_req(addr, "GET", "/solvency", "");
        assert_eq!(st, 200, "solvency body: {body}");
        assert!(body.contains("\"solvent\":true"), "body: {body}");
        assert!(body.contains("\"protocol_fee_bps\":0"), "body: {body}");

        handle.shutdown();
    }

    #[test]
    fn qa_b1_b2_b3_b4_http_auth_clock_framing_and_dos_guards() {
        let o1 = test_sk(31);
        let o2 = test_sk(32);
        let o3 = test_sk(33);
        let alice_owner = test_sk(41);
        let attacker = test_sk(42);
        let alice_session = test_sk(43);
        let net = "mainnet";
        let sym = "BTC-USD-PERP";
        let admin_tok = "super-secret-admin-bearer-token-999";

        let params = MarketParams {
            symbol: sym.to_string(),
            initial_margin_bps: 1_000,
            maintenance_margin_bps: 500,
            tick_size: 100_000_000,
            lot_size: 1_000_000,
        };

        // B1: Server with NO admin_token fails closed on /deposit (403 Forbidden).
        let no_admin_market = PerpMarket::new(params.clone(), 100_000 * SCALE as u64).unwrap();
        let no_admin_handle = spawn_loopback_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(Mutex::new(PerpEngineState::new(no_admin_market, None, true))),
        )
        .unwrap();
        let alice = alice_owner.xonly_pubkey();
        let alice_hex = hex_encode(&alice);
        let (st, body) = http_req(
            no_admin_handle.local_addr(),
            "POST",
            "/deposit",
            &format!("{{\"account_hex\":\"{alice_hex}\",\"amount\":{}}}", 5_000 * SCALE),
        );
        assert_eq!(st, 403, "B1 no admin_token must fail closed 403: {body}");
        no_admin_handle.shutdown();

        // Main hardened server with admin_token, 2-of-3 oracle, and controllable server clock.
        let oracle_cfg = OracleQuorumConfig::new_for_network(
            net,
            sym,
            2,
            vec![o1.xonly_pubkey(), o2.xonly_pubkey(), o3.xonly_pubkey()],
        )
        .unwrap();
        let verifier = OracleQuorumVerifier::new(oracle_cfg).unwrap();
        let market = PerpMarket::new(params, 100_000 * SCALE as u64).unwrap();
        let clock_val = Arc::new(AtomicU64::new(1_766_800_000));
        let clock_bg = Arc::clone(&clock_val);
        let engine = PerpEngineState::new_for_network(net, market, Some(verifier), true)
            .unwrap()
            .with_admin_token(admin_tok)
            .with_clock(Arc::new(move || clock_bg.load(Ordering::SeqCst)));
        let handle = spawn_loopback_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(Mutex::new(engine)),
        )
        .unwrap();
        let addr = handle.local_addr();
        let admin_hdr = format!("X-Perps-Admin: Bearer {admin_tok}\r\n");

        // B1: /deposit missing or wrong X-Perps-Admin -> 401 Unauthorized.
        let dep_body = format!("{{\"account_hex\":\"{alice_hex}\",\"amount\":{}}}", 10_000 * SCALE);
        let (st, _) = http_req(addr, "POST", "/deposit", &dep_body);
        assert_eq!(st, 401, "B1 missing admin header must return 401");
        let (st, _) = http_req_with_headers(
            addr,
            "POST",
            "/deposit",
            "X-Perps-Admin: Bearer wrong-token\r\n",
            &dep_body,
        );
        assert_eq!(st, 401, "B1 wrong admin header must return 401");
        let (st, _) = http_req_with_headers(addr, "POST", "/deposit", &admin_hdr, &dep_body);
        assert_eq!(st, 200, "B1 valid admin header must succeed");

        // B1: /withdraw WITHOUT session_key_hex and WITHOUT owner_sig_hex -> 403 (no unauthenticated drain!).
        let (st, body) = http_req(
            addr,
            "POST",
            "/withdraw",
            &format!("{{\"account_hex\":\"{alice_hex}\",\"amount\":{}}}", 1_000 * SCALE),
        );
        assert_eq!(st, 403, "B1 unauthenticated withdraw must fail 403: {body}");

        // B1: /withdraw signed by attacker (wrong key) -> 403.
        let wd_amt = 1_000 * SCALE;
        let wd_d = owner_withdraw_digest(net, sym, &alice, wd_amt, 1);
        let bad_sig = hex_encode(&attacker.sign_bip340(&wd_d).unwrap());
        let (st, _) = http_req(
            addr,
            "POST",
            "/withdraw",
            &format!(
                "{{\"account_hex\":\"{alice_hex}\",\"amount\":{wd_amt},\"nonce\":1,\"owner_sig_hex\":\"{bad_sig}\"}}"
            ),
        );
        assert_eq!(st, 403, "B1 attacker-signed withdraw must fail 403");

        // B3: /withdraw signed for wrong network ("testnet") -> 403.
        let tn_wd_d = owner_withdraw_digest("testnet", sym, &alice, wd_amt, 1);
        let tn_wd_sig = hex_encode(&alice_owner.sign_bip340(&tn_wd_d).unwrap());
        let (st, _) = http_req(
            addr,
            "POST",
            "/withdraw",
            &format!(
                "{{\"account_hex\":\"{alice_hex}\",\"amount\":{wd_amt},\"nonce\":1,\"owner_sig_hex\":\"{tn_wd_sig}\"}}"
            ),
        );
        assert_eq!(st, 403, "B3 cross-network withdraw sig must fail 403");

        // B1: Valid owner-signed /withdraw succeeds, and nonce replay is rejected (403).
        let good_wd_sig = hex_encode(&alice_owner.sign_bip340(&wd_d).unwrap());
        let good_wd_body = format!(
            "{{\"account_hex\":\"{alice_hex}\",\"amount\":{wd_amt},\"nonce\":1,\"owner_sig_hex\":\"{good_wd_sig}\"}}"
        );
        let (st, body) = http_req(addr, "POST", "/withdraw", &good_wd_body);
        assert_eq!(st, 200, "B1 valid owner withdraw failed: {body}");
        let (st, body) = http_req(addr, "POST", "/withdraw", &good_wd_body);
        assert_eq!(st, 403, "B1 withdraw nonce replay must fail 403: {body}");

        // B1: Unauthenticated /session/authorize -> 403.
        let now = clock_val.load(Ordering::SeqCst);
        let expires = now + 60;
        let max_notional = 200_000 * SCALE;
        let sk_pub = alice_session.xonly_pubkey();
        let sk_hex = hex_encode(&sk_pub);
        let (st, _) = http_req(
            addr,
            "POST",
            "/session/authorize",
            &format!(
                "{{\"owner_hex\":\"{alice_hex}\",\"session_key_hex\":\"{sk_hex}\",\"max_notional\":{max_notional},\"expires_at\":{expires}}}"
            ),
        );
        assert_eq!(st, 403, "B1 unauthenticated session/authorize must fail 403");

        // Authorize properly with owner nonce=2.
        let auth_d = owner_session_auth_digest(net, sym, &alice, &sk_pub, max_notional, expires, 2);
        let auth_sig = hex_encode(&alice_owner.sign_bip340(&auth_d).unwrap());
        let (st, body) = http_req(
            addr,
            "POST",
            "/session/authorize",
            &format!(
                "{{\"owner_hex\":\"{alice_hex}\",\"session_key_hex\":\"{sk_hex}\",\"max_notional\":{max_notional},\"expires_at\":{expires},\"nonce\":2,\"owner_sig_hex\":\"{auth_sig}\"}}"
            ),
        );
        assert_eq!(st, 200, "valid session/authorize failed: {body}");

        // B3: Cross-network session order signature ("testnet") rejected on "mainnet".
        let px = 100_000 * SCALE as u64;
        let sz = SCALE as u64 / 2;
        let tn_ord_d =
            session_order_digest("testnet", sym, &alice, Side::Buy, px, sz, TimeInForce::Gtc, false, 1);
        let tn_ord_sig = hex_encode(&alice_session.sign_bip340(&tn_ord_d).unwrap());
        let (st, _) = http_req(
            addr,
            "POST",
            "/order",
            &format!(
                "{{\"account_hex\":\"{alice_hex}\",\"side\":\"buy\",\"price\":{px},\"size\":{sz},\"tif\":\"gtc\",\"reduce_only\":false,\"session_key_hex\":\"{sk_hex}\",\"session_sig_hex\":\"{tn_ord_sig}\",\"nonce\":1}}"
            ),
        );
        assert_eq!(st, 403, "B3 cross-network order sig must fail 403");

        // B2: Advance server clock past expires_at; client spoofing "now_unix": 1 MUST still fail 403!
        clock_val.store(expires + 100, Ordering::SeqCst);
        let exp_ord_d =
            session_order_digest(net, sym, &alice, Side::Buy, px, sz, TimeInForce::Gtc, false, 1);
        let exp_ord_sig = hex_encode(&alice_session.sign_bip340(&exp_ord_d).unwrap());
        let (st, body) = http_req(
            addr,
            "POST",
            "/order",
            &format!(
                "{{\"account_hex\":\"{alice_hex}\",\"side\":\"buy\",\"price\":{px},\"size\":{sz},\"tif\":\"gtc\",\"reduce_only\":false,\"session_key_hex\":\"{sk_hex}\",\"session_sig_hex\":\"{exp_ord_sig}\",\"nonce\":1,\"now_unix\":1}}"
            ),
        );
        assert_eq!(st, 403, "B2 client now_unix must not bypass session expiry: {body}");
        assert!(body.contains("expired"), "body: {body}");

        // B2: Stale oracle attestation with spoofed client "now_unix" MUST still fail 403!
        let stale_ts = now - 10; // > 120s behind clock_val (expires + 100 = now + 160)
        let s1 = sign_oracle_attestation(&o1, net, sym, px, stale_ts).unwrap();
        let s2 = sign_oracle_attestation(&o2, net, sym, px, stale_ts).unwrap();
        let mk_att = |a: &OraclePriceAttestation| {
            format!(
                "{{\"oracle_pubkey_hex\":\"{}\",\"market_symbol\":\"{sym}\",\"mark_price\":{},\"timestamp_unix\":{},\"signature_hex\":\"{}\"}}",
                hex_encode(&a.oracle_pubkey),
                a.mark_price,
                a.timestamp_unix,
                hex_encode(&a.signature)
            )
        };
        let (st, body) = http_req(
            addr,
            "POST",
            "/oracle/mark",
            &format!(
                "{{\"now_unix\":{stale_ts},\"attestations\":[{},{}]}}",
                mk_att(&s1),
                mk_att(&s2)
            ),
        );
        assert_eq!(st, 403, "B2 client now_unix must not bypass oracle staleness: {body}");

        // B3: Same-timestamp oracle oscillation rejected on second call via HTTP.
        let live_ts = clock_val.load(Ordering::SeqCst);
        let l1 = sign_oracle_attestation(&o1, net, sym, 100_000 * SCALE as u64, live_ts).unwrap();
        let l2 = sign_oracle_attestation(&o2, net, sym, 100_100 * SCALE as u64, live_ts).unwrap();
        let l3 = sign_oracle_attestation(&o3, net, sym, 99_500 * SCALE as u64, live_ts).unwrap();
        let (st, _) = http_req(
            addr,
            "POST",
            "/oracle/mark",
            &format!("{{\"attestations\":[{},{}]}}", mk_att(&l1), mk_att(&l2)),
        );
        assert_eq!(st, 200);
        let (st, body) = http_req(
            addr,
            "POST",
            "/oracle/mark",
            &format!("{{\"attestations\":[{},{}]}}", mk_att(&l2), mk_att(&l3)),
        );
        assert_eq!(st, 403, "B3 same-timestamp oscillation must fail 403: {body}");

        // B1: Unauthenticated /session/revoke -> 403; valid owner-signed revoke -> 200.
        let (st, _) = http_req(
            addr,
            "POST",
            "/session/revoke",
            &format!("{{\"owner_hex\":\"{alice_hex}\",\"session_key_hex\":\"{sk_hex}\"}}"),
        );
        assert_eq!(st, 403, "B1 unauthenticated revoke must fail 403");
        let rev_d = owner_session_revoke_digest(net, sym, &alice, &sk_pub, 3);
        let rev_sig = hex_encode(&alice_owner.sign_bip340(&rev_d).unwrap());
        let (st, body) = http_req(
            addr,
            "POST",
            "/session/revoke",
            &format!(
                "{{\"owner_hex\":\"{alice_hex}\",\"session_key_hex\":\"{sk_hex}\",\"nonce\":3,\"owner_sig_hex\":\"{rev_sig}\"}}"
            ),
        );
        assert_eq!(st, 200, "valid revoke failed: {body}");

        // B4: Duplicate Content-Length header -> 400 Bad Request.
        let (st, body) = http_raw(
            addr,
            b"POST /health HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert_eq!(st, 400, "B4 duplicate Content-Length must return 400: {body}");

        // B4: Malformed header line without ':' -> 400 Bad Request.
        let (st, body) = http_raw(
            addr,
            b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nMalformedHeaderLine\r\n\r\n",
        );
        assert_eq!(st, 400, "B4 malformed header must return 400: {body}");

        // B4: Premature EOF mid-body -> 400 Bad Request.
        let (st, body) = http_raw(
            addr,
            b"POST /liquidate HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n{\"a\":1}",
        );
        assert_eq!(st, 400, "B4 premature EOF must return 400: {body}");

        // B4: Duplicate JSON object key -> 400 Bad Request.
        let (st, body) = http_req(
            addr,
            "POST",
            "/liquidate",
            &format!("{{\"account_hex\":\"{alice_hex}\",\"account_hex\":\"{alice_hex}\"}}"),
        );
        assert_eq!(st, 400, "B4 duplicate JSON key must return 400: {body}");
        assert!(body.contains("duplicate JSON key"), "body: {body}");

        // B4: Oversize attestations array (> MAX_ORACLE_QUORUM_SIZE) -> 400 Bad Request.
        let many_atts = vec!["{}"; MAX_ORACLE_QUORUM_SIZE + 1].join(",");
        let (st, body) = http_req(
            addr,
            "POST",
            "/oracle/mark",
            &format!("{{\"attestations\":[{many_atts}]}}"),
        );
        assert_eq!(st, 400, "B4 oversize attestations must return 400: {body}");

        // B4: Slowloris client holding open a partial request MUST NOT stall another client.
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .unwrap();
        let (st, body) = http_req(addr, "GET", "/health", "");
        assert_eq!(st, 200, "B4 slowloris stalled concurrent client: {body}");
        drop(slow);

        handle.shutdown();
    }
}
