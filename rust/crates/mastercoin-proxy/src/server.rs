//! Hardened HTTP/1.1 JSON-RPC proxy server implementing `doc/mastercoin/OMNILAB-EVAL.md` §2(a).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::allowlist::classify_method;
use crate::auth::ApiKeyStore;
use crate::broadcast::validate_broadcast_tx;
use crate::config::{KeyClass, ProxyConfig};
use crate::jsonrpc::{format_jsonrpc_error, parse_jsonrpc_request, JsonRpcParseError};
use crate::ratelimit::{ConcurrencyLimiter, RateLimiter};
use crate::upstream::{forward_rpc_once, probe_backend_tcp};

pub struct ProxyState {
    pub config: ProxyConfig,
    pub key_store: ApiKeyStore,
    pub rate_limiter: RateLimiter,
    pub concurrency: ConcurrencyLimiter,
    conn_limiter: ConcurrencyLimiter,
    readyz_cache: Mutex<Option<(Instant, bool)>>,
}

impl ProxyState {
    pub fn new(config: ProxyConfig) -> Result<Self, String> {
        config.validate()?;
        let key_store = ApiKeyStore::new(config.keys.clone());
        let rate_limiter = RateLimiter::new_with_proxy_mode(
            config.limits.ip_read_per_min,
            config.limits.ip_broadcast_per_min,
            config.behind_tls_proxy,
        );
        let concurrency = ConcurrencyLimiter::new(config.limits.max_inflight);
        let max_conns = config.limits.max_inflight.saturating_mul(4).max(32);
        let conn_limiter = ConcurrencyLimiter::new(max_conns);
        Ok(Self {
            config,
            key_store,
            rate_limiter,
            concurrency,
            conn_limiter,
            readyz_cache: Mutex::new(None),
        })
    }

    fn check_readyz(&self) -> bool {
        let now = Instant::now();
        {
            let Ok(guard) = self.readyz_cache.lock() else {
                return false;
            };
            if let Some((ts, ok)) = *guard {
                if now.saturating_duration_since(ts) < Duration::from_secs(1) {
                    return ok;
                }
            }
        }
        let ok = probe_backend_tcp(self.config.backend_addr, Duration::from_millis(1000));
        if let Ok(mut guard) = self.readyz_cache.lock() {
            *guard = Some((now, ok));
        }
        ok
    }
}

pub struct RunningServer {
    pub local_addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RunningServer {
    pub fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.local_addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Bind and spawn the proxy server in a background thread (useful for tests and daemon mode).
pub fn spawn_server(state: Arc<ProxyState>) -> Result<RunningServer, String> {
    let listener = TcpListener::bind(state.config.listen_addr)
        .map_err(|e| format!("failed to bind {}: {}", state.config.listen_addr, e))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("failed to get local_addr: {}", e))?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_bg = Arc::clone(&shutdown);

    let handle = thread::Builder::new()
        .name("mastercoin-proxy-accept".to_string())
        .spawn(move || {
            for conn in listener.incoming() {
                if shutdown_bg.load(Ordering::Acquire) {
                    break;
                }
                if let Ok(mut stream) = conn {
                    let Some(conn_guard) = state.conn_limiter.try_acquire() else {
                        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
                        write_http_response(
                            &mut stream,
                            503,
                            "Service Unavailable",
                            &[("Retry-After", "1".to_string())],
                            br#"{"error":"too many active connections"}"#,
                        );
                        continue;
                    };
                    let st = Arc::clone(&state);
                    if thread::Builder::new()
                        .spawn(move || {
                            let _guard = conn_guard;
                            handle_connection(stream, &st);
                        })
                        .is_err()
                    {
                        // Worker spawn failed (e.g. OS thread limit); conn_guard drops automatically.
                    }
                }
            }
        })
        .map_err(|e| format!("failed to spawn accept thread: {}", e))?;

    Ok(RunningServer {
        local_addr,
        shutdown,
        handle: Some(handle),
    })
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, String)],
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        status,
        reason,
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{}: {}\r\n", k, v));
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
    // Half-close write side before drop (RFC 9112 §9.6) so early 400/413 responses
    // are delivered cleanly without a TCP RST on Windows when unread request bytes remain.
    let _ = stream.shutdown(std::net::Shutdown::Write);
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedHttpHead {
    method: String,
    path: String,
    api_key: Option<String>,
    content_len: Option<usize>,
}

struct ParsedHttp {
    method: String,
    path: String,
    api_key: Option<String>,
    body: Vec<u8>,
}

#[derive(Debug, PartialEq, Eq)]
enum HttpReadErr {
    PayloadTooLarge,
    BadRequest(&'static str),
}

fn parse_http_head(head_bytes: &[u8]) -> Result<ParsedHttpHead, HttpReadErr> {
    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| HttpReadErr::BadRequest("invalid UTF-8 headers"))?;
    // Strictly split on CRLF so bare LF inside headers cannot smuggle lines.
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or(HttpReadErr::BadRequest("empty request"))?;
    if req_line.contains('\r') || req_line.contains('\n') {
        return Err(HttpReadErr::BadRequest("bare CR/LF in request line"));
    }
    let mut parts = req_line.split(' ');
    let method = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HttpReadErr::BadRequest("missing method"))?
        .to_string();
    let path = parts
        .next()
        .filter(|s| !s.is_empty())
        .ok_or(HttpReadErr::BadRequest("missing path"))?
        .to_string();
    let http_ver = parts
        .next()
        .ok_or(HttpReadErr::BadRequest("missing HTTP version"))?;
    if (http_ver != "HTTP/1.1" && http_ver != "HTTP/1.0") || parts.next().is_some() {
        return Err(HttpReadErr::BadRequest("invalid HTTP request line"));
    }

    let mut content_len: Option<usize> = None;
    let mut api_key: Option<String> = None;
    let mut auth_header_count = 0usize;

    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err(HttpReadErr::BadRequest("bare CR/LF in HTTP header"));
        }
        if let Some((k_raw, v)) = line.split_once(':') {
            // RFC 9112 §5.1: no whitespace allowed between header field-name and colon.
            if k_raw.is_empty()
                || !k_raw.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(
                            b,
                            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-'
                                | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
                        )
                })
            {
                return Err(HttpReadErr::BadRequest("invalid HTTP header name"));
            }
            let k = k_raw;
            let v = v.trim();
            if k.eq_ignore_ascii_case("transfer-encoding") {
                return Err(HttpReadErr::BadRequest(
                    "transfer-encoding is not supported; use content-length",
                ));
            } else if k.eq_ignore_ascii_case("content-length") {
                if content_len.is_some() {
                    return Err(HttpReadErr::BadRequest("duplicate content-length header"));
                }
                if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(HttpReadErr::BadRequest("invalid content-length"));
                }
                let parsed = v
                    .parse::<usize>()
                    .map_err(|_| HttpReadErr::BadRequest("invalid content-length"))?;
                content_len = Some(parsed);
            } else if k.eq_ignore_ascii_case("x-api-key") {
                auth_header_count += 1;
                if auth_header_count > 1 {
                    return Err(HttpReadErr::BadRequest("duplicate or conflicting auth headers"));
                }
                api_key = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("authorization") {
                auth_header_count += 1;
                if auth_header_count > 1 {
                    return Err(HttpReadErr::BadRequest("duplicate or conflicting auth headers"));
                }
                if let Some(tok) = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")) {
                    api_key = Some(tok.trim().to_string());
                }
            }
        } else {
            return Err(HttpReadErr::BadRequest("malformed HTTP header"));
        }
    }

    Ok(ParsedHttpHead {
        method,
        path,
        api_key,
        content_len,
    })
}

fn validate_body_framing(
    content_len: Option<usize>,
    body_start: &[u8],
    max_body_bytes: usize,
) -> Result<usize, HttpReadErr> {
    if content_len.is_none() && !body_start.is_empty() {
        return Err(HttpReadErr::BadRequest(
            "unexpected request body without content-length",
        ));
    }
    let content_len = content_len.unwrap_or(0);
    if content_len > max_body_bytes || body_start.len() > max_body_bytes {
        return Err(HttpReadErr::PayloadTooLarge);
    }
    Ok(content_len)
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed mutable reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

fn read_http_request(
    stream: &mut TcpStream,
    max_body_bytes: usize,
    t0: Instant,
    deadline: Duration,
) -> Result<ParsedHttp, HttpReadErr> {
    const MAX_HEADER_BYTES: usize = 16_384;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let remaining = deadline.saturating_sub(t0.elapsed());
        if remaining.is_zero() {
            return Err(HttpReadErr::BadRequest("request deadline exceeded"));
        }
        let _ = stream.set_read_timeout(Some(remaining));
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if pos > MAX_HEADER_BYTES {
                return Err(HttpReadErr::BadRequest("headers too large"));
            }
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(HttpReadErr::BadRequest("headers too large"));
        }
        match stream.read(&mut tmp) {
            Ok(0) => return Err(HttpReadErr::BadRequest("unexpected EOF")),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(HttpReadErr::BadRequest("read timeout or error")),
        }
    };

    let parsed_head = parse_http_head(&buf[..header_end])?;
    let body_start = &buf[header_end + 4..];
    let content_len = validate_body_framing(parsed_head.content_len, body_start, max_body_bytes)?;

    let mut body = body_start.to_vec();
    while body.len() < content_len {
        let remaining = deadline.saturating_sub(t0.elapsed());
        if remaining.is_zero() {
            return Err(HttpReadErr::BadRequest("request body deadline exceeded"));
        }
        let _ = stream.set_read_timeout(Some(remaining));
        let need = (content_len - body.len()).min(tmp.len());
        match stream.read(&mut tmp[..need]) {
            Ok(0) => return Err(HttpReadErr::BadRequest("truncated body")),
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(HttpReadErr::BadRequest("body read error")),
        }
    }
    body.truncate(content_len);

    Ok(ParsedHttp {
        method: parsed_head.method,
        path: parsed_head.path,
        api_key: parsed_head.api_key,
        body,
    })
}

fn handle_connection(mut stream: TcpStream, state: &ProxyState) {
    let t0 = Instant::now();
    let deadline = Duration::from_millis(state.config.limits.deadline_ms);
    let _ = stream.set_read_timeout(Some(deadline));
    let _ = stream.set_write_timeout(Some(deadline));

    let peer_ip: IpAddr = stream
        .peer_addr()
        .map(|a| a.ip())
        .unwrap_or_else(|_| IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));

    let req = match read_http_request(&mut stream, state.config.limits.request_bytes, t0, deadline)
    {
        Ok(r) => r,
        Err(HttpReadErr::PayloadTooLarge) => {
            write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                &[],
                br#"{"error":"request body exceeds limit"}"#,
            );
            return;
        }
        Err(HttpReadErr::BadRequest(msg)) => {
            let body = format!("{{\"error\":\"{}\"}}", msg);
            write_http_response(&mut stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    };

    // Health / readiness endpoints (no auth required, never leak secrets, cached 1s)
    if req.method == "GET" && req.path == "/healthz" {
        write_http_response(&mut stream, 200, "OK", &[], br#"{"status":"ok"}"#);
        return;
    }
    if req.method == "GET" && req.path == "/readyz" {
        if state.check_readyz() {
            write_http_response(&mut stream, 200, "OK", &[], br#"{"ready":true}"#);
        } else {
            write_http_response(
                &mut stream,
                503,
                "Service Unavailable",
                &[],
                br#"{"ready":false}"#,
            );
        }
        return;
    }

    if req.method != "POST" {
        write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            &[],
            br#"{"error":"POST required"}"#,
        );
        return;
    }

    // 1. Authenticate client API key (constant-time SHA-256 compare) and scrub presented secret.
    let key_entry = {
        let mut presented = req.api_key;
        let matched = presented
            .as_deref()
            .and_then(|k| state.key_store.authenticate(k));
        if let Some(s) = presented.take() {
            let mut b = s.into_bytes();
            zeroize_bytes(&mut b);
        }
        matched
    };
    let key_entry = match key_entry {
        Some(entry) => entry,
        None => {
            write_http_response(
                &mut stream,
                401,
                "Unauthorized",
                &[],
                br#"{"error":"unauthorized"}"#,
            );
            return;
        }
    };

    // 2. Parse single JSON-RPC request (rejects batches/duplicate keys with -32600, malformed with -32700)
    let rpc = match parse_jsonrpc_request(&req.body) {
        Ok(r) => r,
        Err(JsonRpcParseError::ParseError(msg)) => {
            let body = format_jsonrpc_error("null", -32700, &msg);
            write_http_response(&mut stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
        Err(JsonRpcParseError::InvalidRequest(msg)) => {
            let body = format_jsonrpc_error("null", -32600, &msg);
            write_http_response(&mut stream, 400, "Bad Request", &[], body.as_bytes());
            return;
        }
    };

    // 3. Exact-match method allowlist -> -32601 if unknown or disallowed (never 500)
    let class = match classify_method(&rpc.method) {
        Some(c) => c,
        None => {
            let body = format_jsonrpc_error(&rpc.id_raw, -32601, "Method not found");
            write_http_response(&mut stream, 200, "OK", &[], body.as_bytes());
            log_request(&rpc.method, &key_entry.id, 200, "denied_allowlist", t0);
            return;
        }
    };

    // 4. Key-class authorization (read vs broadcast)
    if !key_entry.allows(class) {
        let body = format_jsonrpc_error(
            &rpc.id_raw,
            -32600,
            "API key lacks permission for this method class",
        );
        write_http_response(&mut stream, 403, "Forbidden", &[], body.as_bytes());
        log_request(&rpc.method, &key_entry.id, 403, "forbidden_class", t0);
        return;
    }

    // 5. Rate limiting (per-key and per-IP token buckets) -> 429 + Retry-After
    let key_limit = match class {
        KeyClass::Read => key_entry.read_per_min,
        KeyClass::Broadcast => key_entry.broadcast_per_min,
    };
    if let Err(retry_after) = state.rate_limiter.check(&key_entry.id, peer_ip, class, key_limit) {
        let body = format_jsonrpc_error(&rpc.id_raw, -32005, "Rate limit exceeded");
        write_http_response(
            &mut stream,
            429,
            "Too Many Requests",
            &[("Retry-After", retry_after.to_string())],
            body.as_bytes(),
        );
        log_request(&rpc.method, &key_entry.id, 429, "rate_limited", t0);
        return;
    }

    // 6. Global concurrency cap
    let _inflight_guard = match state.concurrency.try_acquire() {
        Some(g) => g,
        None => {
            let body = format_jsonrpc_error(&rpc.id_raw, -32005, "Proxy concurrency limit exceeded");
            write_http_response(
                &mut stream,
                429,
                "Too Many Requests",
                &[("Retry-After", "1".to_string())],
                body.as_bytes(),
            );
            log_request(&rpc.method, &key_entry.id, 429, "inflight_capped", t0);
            return;
        }
    };

    // 7. Local broadcast transaction validation before touching backend
    if rpc.method == "sendrawtransaction" {
        if rpc.param_array_len != Some(1) {
            let body = format_jsonrpc_error(
                &rpc.id_raw,
                -32602,
                "sendrawtransaction requires exactly 1 parameter: [raw_tx_hex]",
            );
            write_http_response(&mut stream, 200, "OK", &[], body.as_bytes());
            log_request(&rpc.method, &key_entry.id, 200, "invalid_tx_params", t0);
            return;
        }
        match rpc.first_param_str.as_deref() {
            Some(raw_hex) => {
                if let Err(reason) = validate_broadcast_tx(raw_hex, &state.config.broadcast) {
                    let body = format_jsonrpc_error(&rpc.id_raw, -32602, &reason);
                    write_http_response(&mut stream, 200, "OK", &[], body.as_bytes());
                    log_request(&rpc.method, &key_entry.id, 200, "invalid_tx", t0);
                    return;
                }
            }
            None => {
                let body = format_jsonrpc_error(
                    &rpc.id_raw,
                    -32602,
                    "sendrawtransaction requires hex transaction string as first parameter",
                );
                write_http_response(&mut stream, 200, "OK", &[], body.as_bytes());
                log_request(&rpc.method, &key_entry.id, 200, "missing_tx_param", t0);
                return;
            }
        }
    }

    // 8. Forward canonicalized JSON-RPC body to backend (1 attempt, ZERO retries)
    let remaining = deadline.saturating_sub(t0.elapsed()).max(Duration::from_millis(100));
    match forward_rpc_once(
        state.config.backend_addr,
        &state.config.backend_rpc_auth,
        &rpc.canonical_body,
        remaining,
        state.config.limits.response_bytes,
    ) {
        Ok(resp) => {
            let reason = if resp.status_code == 200 { "OK" } else { "Error" };
            write_http_response(&mut stream, resp.status_code, reason, &[], &resp.body);
            log_request(&rpc.method, &key_entry.id, resp.status_code, "ok", t0);
        }
        Err(_) => {
            write_http_response(
                &mut stream,
                502,
                "Bad Gateway",
                &[],
                br#"{"error":"upstream backend unavailable"}"#,
            );
            log_request(&rpc.method, &key_entry.id, 502, "backend_error", t0);
        }
    }
}

fn sanitize_log_token(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(64));
    for c in s.chars().take(64) {
        if c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.') {
            out.push(c);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "_".to_string()
    } else {
        out
    }
}

fn log_request(method: &str, key_id: &str, status: u16, outcome: &str, t0: Instant) {
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    // Never log API key material, transaction hex, or unsanitized control characters.
    eprintln!(
        "mastercoin-proxy method={} key_id={} status={} outcome={} latency_ms={:.2}",
        sanitize_log_token(method),
        sanitize_log_token(key_id),
        status,
        outcome,
        ms
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_sec1_parse_http_head_rejects_smuggling_and_conflicting_auth() {
        // 1. Bare LF header smuggling is rejected.
        let bare_lf = b"POST / HTTP/1.1\r\nHost: 127.0.0.1\nX-Api-Key: secret\r\nContent-Length: 2";
        assert_eq!(
            parse_http_head(bare_lf),
            Err(HttpReadErr::BadRequest("bare CR/LF in HTTP header"))
        );

        // 2. Bare LF in request line is rejected.
        let bare_req = b"POST / HTTP/1.1\nHost: 127.0.0.1";
        assert_eq!(
            parse_http_head(bare_req),
            Err(HttpReadErr::BadRequest("bare CR/LF in request line"))
        );

        // 3. Conflicting X-Api-Key + Authorization headers are rejected.
        let dup_auth = b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Api-Key: a\r\nAuthorization: Bearer b\r\nContent-Length: 2";
        assert_eq!(
            parse_http_head(dup_auth),
            Err(HttpReadErr::BadRequest("duplicate or conflicting auth headers"))
        );

        // 4. Duplicate Content-Length is rejected.
        let dup_cl = b"POST / HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2";
        assert_eq!(
            parse_http_head(dup_cl),
            Err(HttpReadErr::BadRequest("duplicate content-length header"))
        );

        // 5. Body without Content-Length is rejected.
        assert_eq!(
            validate_body_framing(None, b"{}", 1024),
            Err(HttpReadErr::BadRequest(
                "unexpected request body without content-length"
            ))
        );

        // 6. Canonical request parses cleanly.
        let ok = parse_http_head(
            b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Api-Key: mykey\r\nContent-Length: 2",
        )
        .unwrap();
        assert_eq!(ok.method, "POST");
        assert_eq!(ok.path, "/");
        assert_eq!(ok.api_key.as_deref(), Some("mykey"));
        assert_eq!(ok.content_len, Some(2));
        assert_eq!(validate_body_framing(ok.content_len, b"{}", 1024), Ok(2));
    }
}
