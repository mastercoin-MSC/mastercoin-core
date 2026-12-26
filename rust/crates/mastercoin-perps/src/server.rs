//! Loopback-only, zero-dependency HTTP/1.1 JSON matching server for Mastercoin Private Perps.
//!
//! Security invariants:
//! - Binds ONLY to loopback addresses (`127.0.0.1` or `::1`); non-loopback binds fail closed.
//! - Bounded HTTP headers (16 KiB) and request bodies (256 KiB); rejects `Transfer-Encoding: chunked`.
//! - Zero-tollman invariant (`protocol_fee_bps == 0`) enforced and reported on `/health` and `/solvency`.
//! - Trade-only BIP-340 Schnorr session keys can place/cancel orders with nonce replay protection,
//!   and are explicitly blocked from `/withdraw` (`403 Forbidden`).
//! - `/oracle/mark` requires a valid t-of-n BIP-340 Schnorr quorum attestation batch.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mastercoin_tx::crypto::{tagged_hash, verify_bip340_schnorr};
use mastercoin_wire::hex::{decode as hex_decode, encode as hex_encode};

use crate::oracle::{OraclePriceAttestation, OracleQuorumVerifier};
use crate::{
    AccountId, OrderId, PerpMarket, SessionKeyRegistry, SessionPubKey, Side, TimeInForce,
    PROTOCOL_FEE_BPS,
};

pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_HTTP_BODY_BYTES: usize = 256 * 1024;
pub const MAX_JSON_DEPTH: usize = 16;
pub const MAX_SESSION_NONCES: usize = 100_000;

pub const SESSION_ORDER_TAG: &str = "mastercoin-perps-order-v1";
pub const SESSION_CANCEL_TAG: &str = "mastercoin-perps-cancel-v1";

/// Canonical 32-byte BIP-340 digest signed by a trade-only session key when placing an order.
pub fn session_order_digest(
    market_symbol: &str,
    account: &AccountId,
    side: Side,
    price: u64,
    size: u64,
    tif: TimeInForce,
    reduce_only: bool,
    nonce: u64,
) -> [u8; 32] {
    let sym = market_symbol.as_bytes();
    let mut pre = Vec::with_capacity(4 + sym.len() + 32 + 1 + 8 + 8 + 1 + 1 + 8);
    pre.extend_from_slice(&(sym.len() as u32).to_be_bytes());
    pre.extend_from_slice(sym);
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
    market_symbol: &str,
    account: &AccountId,
    order_id: OrderId,
    nonce: u64,
) -> [u8; 32] {
    let sym = market_symbol.as_bytes();
    let mut pre = Vec::with_capacity(4 + sym.len() + 32 + 8 + 8);
    pre.extend_from_slice(&(sym.len() as u32).to_be_bytes());
    pre.extend_from_slice(sym);
    pre.extend_from_slice(account);
    pre.extend_from_slice(&order_id.to_be_bytes());
    pre.extend_from_slice(&nonce.to_be_bytes());
    tagged_hash(SESSION_CANCEL_TAG, &pre)
}

/// Combined state owned by the loopback HTTP matching server.
pub struct PerpEngineState {
    pub market: PerpMarket,
    pub sessions: SessionKeyRegistry,
    pub oracle: Option<OracleQuorumVerifier>,
    pub require_session_auth: bool,
    used_session_nonces: BTreeSet<(SessionPubKey, u64)>,
}

impl PerpEngineState {
    pub fn new(
        market: PerpMarket,
        oracle: Option<OracleQuorumVerifier>,
        require_session_auth: bool,
    ) -> Self {
        Self {
            market,
            sessions: SessionKeyRegistry::default(),
            oracle,
            require_session_auth,
            used_session_nonces: BTreeSet::new(),
        }
    }

    fn consume_nonce(&mut self, session_key: SessionPubKey, nonce: u64) -> Result<(), String> {
        if self.used_session_nonces.contains(&(session_key, nonce)) {
            return Err("session nonce replay rejected".to_string());
        }
        if self.used_session_nonces.len() >= MAX_SESSION_NONCES {
            return Err("session nonce table full".to_string());
        }
        self.used_session_nonces.insert((session_key, nonce));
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

/// Bind and spawn the loopback-only HTTP/1.1 matching server.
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

    let join = thread::spawn(move || {
        for stream_res in listener.incoming() {
            if stop_bg.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(mut stream) = stream_res {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                handle_connection(&mut stream, &state);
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
    let req = match read_http_request(stream) {
        Ok(r) => r,
        Err((status, msg)) => {
            write_http_json(stream, status, &format!("{{\"error\":{}}}", json_str(&msg)));
            return;
        }
    };

    let (status, body) = dispatch_request(&req.method, &req.path, &req.body, state);
    write_http_json(stream, status, &body);
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, (u16, String)> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err((431, "HTTP headers exceed 16 KiB limit".to_string()));
        }
        let n = stream
            .read(&mut tmp)
            .map_err(|_| (400, "failed reading HTTP request".to_string()))?;
        if n == 0 {
            return Err((400, "unexpected EOF before end of HTTP headers".to_string()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_bytes = &buf[..header_end];
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| (400, "invalid UTF-8 in HTTP headers".to_string()))?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| (400, "missing HTTP request line".to_string()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP method".to_string()))?
        .to_string();
    let raw_target = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP path".to_string()))?;
    let path = raw_target.split('?').next().unwrap_or(raw_target).to_string();

    let mut content_length: usize = 0;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "transfer-encoding" {
                return Err((400, "Transfer-Encoding is not supported".to_string()));
            }
            if key == "content-length" {
                content_length = val
                    .parse::<usize>()
                    .map_err(|_| (400, "invalid Content-Length".to_string()))?;
                if content_length > MAX_HTTP_BODY_BYTES {
                    return Err((413, "request body exceeds 256 KiB limit".to_string()));
                }
            }
        }
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if buf.len() > body_start {
        let already = &buf[body_start..];
        if already.len() > content_length {
            body.extend_from_slice(&already[..content_length]);
        } else {
            body.extend_from_slice(already);
        }
    }
    while body.len() < content_length {
        let need = (content_length - body.len()).min(tmp.len());
        let n = stream
            .read(&mut tmp[..need])
            .map_err(|_| (400, "failed reading HTTP body".to_string()))?;
        if n == 0 {
            return Err((400, "unexpected EOF while reading HTTP body".to_string()));
        }
        body.extend_from_slice(&tmp[..n]);
    }

    Ok(HttpRequest { method, path, body })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn write_http_json(stream: &mut TcpStream, status: u16, json_body: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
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
                "{{\"status\":\"ok\",\"market\":{},\"mark_price\":{},\"protocol_fee_bps\":{},\"total_fills\":{},\"oracle_configured\":{},\"require_session_auth\":{}}}",
                json_str(&m.params.symbol),
                m.mark_price,
                m.protocol_fee_bps,
                m.total_fills,
                guard.oracle.is_some(),
                guard.require_session_auth,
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
        ("POST", "/deposit") => handle_deposit(body, &mut guard),
        ("POST", "/withdraw") => handle_withdraw(body, &mut guard),
        ("POST", "/session/authorize") => handle_session_authorize(body, &mut guard),
        ("POST", "/session/revoke") => handle_session_revoke(body, &mut guard),
        ("POST", "/order") => handle_order(body, &mut guard),
        ("POST", "/cancel") => handle_cancel(body, &mut guard),
        ("POST", "/oracle/mark") => handle_oracle_mark(body, &mut guard),
        ("POST", "/liquidate") => handle_liquidate(body, &mut guard),
        (_, "/health" | "/book" | "/solvency" | "/deposit" | "/withdraw" | "/session/authorize" | "/session/revoke" | "/order" | "/cancel" | "/oracle/mark" | "/liquidate") => {
            (405, "{\"error\":\"method not allowed\"}".to_string())
        }
        _ => (404, "{\"error\":\"not found\"}".to_string()),
    }
}

fn parse_body_obj(body: &[u8]) -> Result<BTreeMap<String, JsonVal>, (u16, String)> {
    let text = std::str::from_utf8(body).map_err(|_| (400, "body must be UTF-8".to_string()))?;
    let val = parse_json(text).map_err(|e| (400, format!("invalid JSON: {e}")))?;
    match val {
        JsonVal::Object(map) => Ok(map),
        _ => Err((400, "JSON body must be an object".to_string())),
    }
}

fn handle_deposit(body: &[u8], state: &mut PerpEngineState) -> (u16, String) {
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
    if let Some(sk_hex) = opt_str(&obj, "session_key_hex") {
        let sk = decode_hex32(sk_hex).unwrap_or([0u8; 32]);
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
    let amount = match req_i128(&obj, "amount") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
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
    let session_key = match req_hex32(&obj, "session_key_hex") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let max_notional = match req_i128(&obj, "max_notional") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
    let expires_at = match req_u64(&obj, "expires_at") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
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
    let session_key = match req_hex32(&obj, "session_key_hex") {
        Ok(v) => v,
        Err(e) => return (400, err_json(&e)),
    };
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
        let now_unix = opt_u64(&obj, "now_unix").unwrap_or_else(current_unix_secs);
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
        if let Err(e) = state.consume_nonce(session_key, nonce) {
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
        let now_unix = opt_u64(&obj, "now_unix").unwrap_or_else(current_unix_secs);
        match state
            .sessions
            .verify_trade_permission(&session_key, 1, now_unix)
        {
            Ok(owner) if owner == acct => {}
            Ok(_) => return (403, err_json("session_key does not belong to account_hex")),
            Err(e) => return (403, err_json(&e)),
        }
        let digest = session_cancel_digest(&state.market.params.symbol, &acct, order_id, nonce);
        let sig_ok = verify_bip340_schnorr(&session_key, &digest, &sig).unwrap_or(false);
        if !sig_ok {
            return (403, err_json("invalid BIP-340 session key cancel signature"));
        }
        if let Err(e) = state.consume_nonce(session_key, nonce) {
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
    let now_unix = opt_u64(&obj, "now_unix").unwrap_or_else(current_unix_secs);
    let arr = match obj.get("attestations") {
        Some(JsonVal::Array(a)) => a,
        _ => return (400, err_json("missing 'attestations' array")),
    };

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

fn opt_u64(obj: &BTreeMap<String, JsonVal>, key: &str) -> Option<u64> {
    match obj.get(key) {
        Some(JsonVal::Int(n)) => u64::try_from(*n).ok(),
        _ => None,
    }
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

    fn test_sk(seed: u8) -> SecretKey {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x11;
        bytes[31] = seed;
        SecretKey::from_bytes(bytes, Network::Mainnet).expect("valid sk")
    }

    fn http_req(addr: SocketAddr, method: &str, path: &str, body: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect loopback");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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
        let alice_session = test_sk(10);
        let bob_session = test_sk(11);

        let oracle_cfg = OracleQuorumConfig::new(
            "BTC-USD-PERP",
            2,
            vec![o1.xonly_pubkey(), o2.xonly_pubkey(), o3.xonly_pubkey()],
        )
        .unwrap();
        let verifier = OracleQuorumVerifier::new(oracle_cfg).unwrap();

        let params = MarketParams {
            symbol: "BTC-USD-PERP".to_string(),
            initial_margin_bps: 1_000,    // 10x max leverage
            maintenance_margin_bps: 500,  // 5% maintenance
            tick_size: 100_000_000,       // $1 tick
            lot_size: 1_000_000,          // 0.01 BTC lot
        };
        let market = PerpMarket::new(params, 100_000 * SCALE as u64).unwrap();
        let state = Arc::new(Mutex::new(PerpEngineState::new(
            market,
            Some(verifier),
            true, // enforce BIP-340 session key auth
        )));

        let handle = spawn_loopback_server("127.0.0.1:0".parse().unwrap(), state)
            .expect("spawn loopback server");
        let addr = handle.local_addr();

        // 1. /health reports zero-tollman protocol_fee_bps == 0
        let (st, body) = http_req(addr, "GET", "/health", "");
        assert_eq!(st, 200);
        assert!(body.contains("\"protocol_fee_bps\":0"), "body: {body}");

        let alice = [0xAAu8; 32];
        let bob = [0xBBu8; 32];
        let alice_hex = hex_encode(&alice);
        let bob_hex = hex_encode(&bob);

        // 2. Deposit collateral + fund insurance
        let (st, _) = http_req(
            addr,
            "POST",
            "/deposit",
            &format!("{{\"account_hex\":\"{alice_hex}\",\"amount\":{}}}", 20_000 * SCALE),
        );
        assert_eq!(st, 200);
        let (st, _) = http_req(
            addr,
            "POST",
            "/deposit",
            &format!("{{\"account_hex\":\"{bob_hex}\",\"amount\":{}}}", 20_000 * SCALE),
        );
        assert_eq!(st, 200);
        let (st, _) = http_req(
            addr,
            "POST",
            "/deposit",
            &format!("{{\"insurance\":true,\"amount\":{}}}", 50_000 * SCALE),
        );
        assert_eq!(st, 200);

        let now = 1_766_800_000u64;
        // 3. Authorize trade-only session keys for Alice & Bob
        let alice_sk_hex = hex_encode(&alice_session.xonly_pubkey());
        let bob_sk_hex = hex_encode(&bob_session.xonly_pubkey());
        let (st, body) = http_req(
            addr,
            "POST",
            "/session/authorize",
            &format!(
                "{{\"owner_hex\":\"{alice_hex}\",\"session_key_hex\":\"{alice_sk_hex}\",\"max_notional\":{},\"expires_at\":{},\"now_unix\":{now}}}",
                200_000 * SCALE,
                now + 3600
            ),
        );
        assert_eq!(st, 200);
        assert!(body.contains("\"can_withdraw\":false"), "body: {body}");

        let (st, _) = http_req(
            addr,
            "POST",
            "/session/authorize",
            &format!(
                "{{\"owner_hex\":\"{bob_hex}\",\"session_key_hex\":\"{bob_sk_hex}\",\"max_notional\":{},\"expires_at\":{},\"now_unix\":{now}}}",
                200_000 * SCALE,
                now + 3600
            ),
        );
        assert_eq!(st, 200);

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
        let d_alice = session_order_digest(
            "BTC-USD-PERP",
            &alice,
            Side::Buy,
            px,
            sz,
            TimeInForce::Gtc,
            false,
            1,
        );
        let sig_alice = hex_encode(&alice_session.sign_bip340(&d_alice).unwrap());
        let order_alice = format!(
            "{{\"account_hex\":\"{alice_hex}\",\"side\":\"buy\",\"price\":{px},\"size\":{sz},\"tif\":\"gtc\",\"reduce_only\":false,\"session_key_hex\":\"{alice_sk_hex}\",\"session_sig_hex\":\"{sig_alice}\",\"nonce\":1,\"now_unix\":{now}}}"
        );
        let (st, body) = http_req(addr, "POST", "/order", &order_alice);
        assert_eq!(st, 200, "body: {body}");

        // Replay of exact same signed order nonce MUST be rejected (403)
        let (st, body) = http_req(addr, "POST", "/order", &order_alice);
        assert_eq!(st, 403, "replay body: {body}");
        assert!(body.contains("replay"), "body: {body}");

        let d_bob = session_order_digest(
            "BTC-USD-PERP",
            &bob,
            Side::Sell,
            px,
            sz,
            TimeInForce::Gtc,
            false,
            1,
        );
        let sig_bob = hex_encode(&bob_session.sign_bip340(&d_bob).unwrap());
        let (st, body) = http_req(
            addr,
            "POST",
            "/order",
            &format!(
                "{{\"account_hex\":\"{bob_hex}\",\"side\":\"sell\",\"price\":{px},\"size\":{sz},\"tif\":\"gtc\",\"reduce_only\":false,\"session_key_hex\":\"{bob_sk_hex}\",\"session_sig_hex\":\"{sig_bob}\",\"nonce\":1,\"now_unix\":{now}}}"
            ),
        );
        assert_eq!(st, 200, "bob body: {body}");
        assert!(body.contains("\"protocol_fee_bps\":0"), "body: {body}");
        assert!(body.contains(&format!("\"size\":{sz}")), "body: {body}");

        // 6. Oracle update: 1-of-3 fails (403); 2-of-3 Schnorr quorum updates mark to $82,000
        let drop_px = 82_000 * SCALE as u64;
        let att1 = sign_oracle_attestation(&o1, "BTC-USD-PERP", drop_px, now + 5).unwrap();
        let att2 = sign_oracle_attestation(&o2, "BTC-USD-PERP", drop_px, now + 5).unwrap();

        let att1_json = format!(
            "{{\"oracle_pubkey_hex\":\"{}\",\"market_symbol\":\"BTC-USD-PERP\",\"mark_price\":{},\"timestamp_unix\":{},\"signature_hex\":\"{}\"}}",
            hex_encode(&att1.oracle_pubkey),
            att1.mark_price,
            att1.timestamp_unix,
            hex_encode(&att1.signature)
        );
        let att2_json = format!(
            "{{\"oracle_pubkey_hex\":\"{}\",\"market_symbol\":\"BTC-USD-PERP\",\"mark_price\":{},\"timestamp_unix\":{},\"signature_hex\":\"{}\"}}",
            hex_encode(&att2.oracle_pubkey),
            att2.mark_price,
            att2.timestamp_unix,
            hex_encode(&att2.signature)
        );

        let (st, body) = http_req(
            addr,
            "POST",
            "/oracle/mark",
            &format!("{{\"now_unix\":{},\"attestations\":[{att1_json}]}}", now + 5),
        );
        assert_eq!(st, 403, "1-of-3 must fail: {body}");

        let (st, body) = http_req(
            addr,
            "POST",
            "/oracle/mark",
            &format!(
                "{{\"now_unix\":{},\"attestations\":[{att1_json},{att2_json}]}}",
                now + 5
            ),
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
}
