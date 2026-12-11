//! Hardened HTTP/1.1 JSON-RPC proxy server implementing `doc/mastercoin/OMNILAB-EVAL.md` §2(a).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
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
}

impl ProxyState {
    pub fn new(config: ProxyConfig) -> Result<Self, String> {
        config.validate()?;
        let key_store = ApiKeyStore::new(config.keys.clone());
        let rate_limiter =
            RateLimiter::new(config.limits.ip_read_per_min, config.limits.ip_broadcast_per_min);
        let concurrency = ConcurrencyLimiter::new(config.limits.max_inflight);
        Ok(Self {
            config,
            key_store,
            rate_limiter,
            concurrency,
        })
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

    let handle = thread::spawn(move || {
        for conn in listener.incoming() {
            if shutdown_bg.load(Ordering::Acquire) {
                break;
            }
            if let Ok(stream) = conn {
                let st = Arc::clone(&state);
                thread::spawn(move || {
                    handle_connection(stream, &st);
                });
            }
        }
    });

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
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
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
}

struct ParsedHttp {
    method: String,
    path: String,
    api_key: Option<String>,
    body: Vec<u8>,
}

enum HttpReadErr {
    PayloadTooLarge,
    BadRequest(&'static str),
}

fn read_http_request(
    stream: &mut TcpStream,
    max_body_bytes: usize,
) -> Result<ParsedHttp, HttpReadErr> {
    const MAX_HEADER_BYTES: usize = 16_384;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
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

    let head_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| HttpReadErr::BadRequest("invalid UTF-8 headers"))?;
    let mut lines = head_str.lines();
    let req_line = lines.next().ok_or(HttpReadErr::BadRequest("empty request"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(HttpReadErr::BadRequest("missing method"))?
        .to_string();
    let path = parts
        .next()
        .ok_or(HttpReadErr::BadRequest("missing path"))?
        .to_string();

    let mut content_len: usize = 0;
    let mut api_key: Option<String> = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v
                    .parse::<usize>()
                    .map_err(|_| HttpReadErr::BadRequest("invalid content-length"))?;
            } else if k.eq_ignore_ascii_case("x-api-key") {
                api_key = Some(v.to_string());
            } else if k.eq_ignore_ascii_case("authorization") {
                if let Some(tok) = v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")) {
                    api_key = Some(tok.trim().to_string());
                }
            }
        }
    }

    if content_len > max_body_bytes {
        return Err(HttpReadErr::PayloadTooLarge);
    }

    let mut body = buf[header_end + 4..].to_vec();
    if body.len() > max_body_bytes {
        return Err(HttpReadErr::PayloadTooLarge);
    }
    while body.len() < content_len {
        let need = (content_len - body.len()).min(tmp.len());
        match stream.read(&mut tmp[..need]) {
            Ok(0) => return Err(HttpReadErr::BadRequest("truncated body")),
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => return Err(HttpReadErr::BadRequest("body read error")),
        }
    }
    body.truncate(content_len);

    Ok(ParsedHttp {
        method,
        path,
        api_key,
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

    let req = match read_http_request(&mut stream, state.config.limits.request_bytes) {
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

    // Health / readiness endpoints (no auth required, never leak secrets)
    if req.method == "GET" && req.path == "/healthz" {
        write_http_response(&mut stream, 200, "OK", &[], br#"{"status":"ok"}"#);
        return;
    }
    if req.method == "GET" && req.path == "/readyz" {
        if probe_backend_tcp(state.config.backend_addr, Duration::from_millis(1000)) {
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

    // 1. Authenticate client API key (constant-time SHA-256 compare)
    let key_entry = match req
        .api_key
        .as_deref()
        .and_then(|k| state.key_store.authenticate(k))
    {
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

    // 2. Parse single JSON-RPC request (rejects batches with -32600, malformed with -32700)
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

    // 8. Forward to backend (1 attempt for reads, ZERO retries for broadcast)
    match forward_rpc_once(
        state.config.backend_addr,
        &state.config.backend_rpc_auth,
        &req.body,
        deadline,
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

fn log_request(method: &str, key_id: &str, status: u16, outcome: &str, t0: Instant) {
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    // Never log API key material or transaction hex.
    eprintln!(
        "mastercoin-proxy method={} key_id={} status={} outcome={} latency_ms={:.2}",
        method, key_id, status, outcome, ms
    );
}
