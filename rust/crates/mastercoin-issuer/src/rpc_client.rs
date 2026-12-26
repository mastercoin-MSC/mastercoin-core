//! Authenticated HTTP/1.1 JSON-RPC client for `mastercoin-proxy` (Track 2a).

use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

const MAX_RPC_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, uniquely borrowed mutable reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

#[derive(Clone)]
pub struct ProxyRpcClient {
    pub proxy_addr: SocketAddr,
    pub api_key: String,
    pub timeout: Duration,
}

impl fmt::Debug for ProxyRpcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyRpcClient")
            .field("proxy_addr", &self.proxy_addr)
            .field("api_key", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Drop for ProxyRpcClient {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.api_key).into_bytes();
        zeroize_bytes(&mut bytes);
    }
}

#[derive(Debug, Clone)]
pub struct RpcRawResponse {
    pub status_code: u16,
    pub body: String,
}

impl ProxyRpcClient {
    pub fn new(proxy_addr: SocketAddr, api_key: impl Into<String>) -> Self {
        Self {
            proxy_addr,
            api_key: api_key.into(),
            timeout: Duration::from_secs(10),
        }
    }

    /// Execute a single JSON-RPC call against `mastercoin-proxy` with `Authorization: Bearer`.
    pub fn call(&self, method: &str, params_json: &str) -> Result<RpcRawResponse, String> {
        if self.api_key.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("api_key contains invalid HTTP header control characters".to_string());
        }
        if method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(format!("invalid JSON-RPC method name '{}'", method));
        }

        let payload = format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{}\",\"params\":{}}}",
            escape_json_str(method),
            params_json
        );
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            self.proxy_addr,
            self.api_key,
            payload.len(),
            payload
        );

        let t0 = Instant::now();
        let mut stream = TcpStream::connect_timeout(&self.proxy_addr, self.timeout)
            .map_err(|e| format!("connect to proxy {} failed: {}", self.proxy_addr, e))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let write_res = stream.write_all(req.as_bytes()).and_then(|_| stream.flush());
        let mut req_bytes = req.into_bytes();
        zeroize_bytes(&mut req_bytes);
        write_res.map_err(|e| format!("proxy write failed: {}", e))?;

        let hard_cap = MAX_RPC_RESPONSE_BYTES + 32_768;
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let remaining = self.timeout.saturating_sub(t0.elapsed());
            if remaining.is_zero() {
                return Err("proxy response exceeded wall-clock timeout".to_string());
            }
            let _ = stream.set_read_timeout(Some(remaining));
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len().saturating_add(n) > hard_cap {
                        return Err("proxy response exceeded 16 MiB safety cap".to_string());
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(e) => return Err(format!("proxy read failed: {}", e)),
            }
        }

        parse_proxy_http_response(&raw, MAX_RPC_RESPONSE_BYTES)
    }

    pub fn get_info(&self) -> Result<RpcRawResponse, String> {
        self.call("omni_getinfo", "[]")
    }

    pub fn get_property(&self, property_id: u32) -> Result<RpcRawResponse, String> {
        self.call("omni_getproperty", &format!("[{}]", property_id))
    }

    pub fn get_all_balances_for_id(&self, property_id: u32) -> Result<RpcRawResponse, String> {
        self.call("omni_getallbalancesforid", &format!("[{}]", property_id))
    }

    pub fn get_balance(&self, address: &str, property_id: u32) -> Result<RpcRawResponse, String> {
        self.call(
            "omni_getbalance",
            &format!("[\"{}\",{}]", escape_json_str(address), property_id),
        )
    }

    pub fn estimate_smart_fee(&self, conf_target: u32) -> Result<RpcRawResponse, String> {
        self.call("estimatesmartfee", &format!("[{}]", conf_target))
    }

    pub fn get_orderbook(
        &self,
        property_for_sale: u32,
        property_desired: Option<u32>,
    ) -> Result<RpcRawResponse, String> {
        match property_desired {
            Some(des) => self.call(
                "omni_getorderbook",
                &format!("[{},{}]", property_for_sale, des),
            ),
            None => self.call("omni_getorderbook", &format!("[{}]", property_for_sale)),
        }
    }

    pub fn get_active_markets(&self) -> Result<RpcRawResponse, String> {
        self.call("omni_getactivemarkets", "[]")
    }

    pub fn get_trade_history_for_pair(
        &self,
        property_a: u32,
        property_b: u32,
        count: u32,
    ) -> Result<RpcRawResponse, String> {
        self.call(
            "omni_gettradehistoryforpair",
            &format!("[{},{},{}]", property_a, property_b, count),
        )
    }

    pub fn list_pending_transactions(&self, address: Option<&str>) -> Result<RpcRawResponse, String> {
        match address {
            Some(a) => self.call(
                "omni_listpendingtransactions",
                &format!("[\"{}\"]", escape_json_str(a)),
            ),
            None => self.call("omni_listpendingtransactions", "[]"),
        }
    }

    pub fn get_raw_transaction_verbose(&self, txid: &str) -> Result<RpcRawResponse, String> {
        self.call(
            "getrawtransaction",
            &format!("[\"{}\",true]", escape_json_str(txid)),
        )
    }

    /// Broadcast a signed raw transaction via `sendrawtransaction` (never retried by proxy).
    pub fn send_raw_transaction(&self, raw_tx_hex: &str) -> Result<RpcRawResponse, String> {
        self.call(
            "sendrawtransaction",
            &format!("[\"{}\"]", escape_json_str(raw_tx_hex)),
        )
    }
}

fn parse_proxy_http_response(raw: &[u8], max_bytes: usize) -> Result<RpcRawResponse, String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from proxy".to_string())?;
    let head = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "non-UTF8 HTTP headers from proxy".to_string())?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP status line from proxy".to_string())?;
    if status_line.contains('\r') || status_line.contains('\n') {
        return Err("bare CR/LF in proxy HTTP status line".to_string());
    }
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "invalid HTTP status line from proxy".to_string())?;

    let mut is_chunked = false;
    let mut has_content_length = false;
    for line in lines {
        if line.contains('\r') || line.contains('\n') {
            return Err("bare CR/LF in proxy HTTP header".to_string());
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            }
        }
    }
    if is_chunked && has_content_length {
        return Err("ambiguous proxy response: both transfer-encoding and content-length".to_string());
    }

    let body_raw = &raw[header_end + 4..];
    let body_bytes = if is_chunked {
        decode_chunked_response(body_raw, max_bytes)?
    } else {
        if body_raw.len() > max_bytes {
            return Err("proxy response body exceeded 16 MiB safety cap".to_string());
        }
        body_raw.to_vec()
    };
    let body =
        String::from_utf8(body_bytes).map_err(|_| "non-UTF8 proxy response body".to_string())?;
    Ok(RpcRawResponse { status_code, body })
}

fn decode_chunked_response(data: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut pos = 0;
    let mut out = Vec::new();
    loop {
        let crlf = data[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("malformed chunked size line")?;
        let size_str = std::str::from_utf8(&data[pos..pos + crlf])
            .map_err(|_| "invalid chunked size utf8")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len =
            usize::from_str_radix(size_str, 16).map_err(|_| "invalid chunked hex length")?;
        pos += crlf + 2;
        if chunk_len == 0 {
            if data.get(pos..pos + 2) != Some(b"\r\n") || pos + 2 != data.len() {
                return Err("malformed or trailing data after terminal chunk".to_string());
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err("chunked response exceeded safety cap".to_string());
        }
        if pos.saturating_add(chunk_len).saturating_add(2) > data.len()
            || &data[pos + chunk_len..pos + chunk_len + 2] != b"\r\n"
        {
            return Err("truncated or malformed chunked body".to_string());
        }
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
    Ok(out)
}

fn is_exact_json_null(rest: &[u8]) -> bool {
    if !rest.starts_with(b"null") {
        return false;
    }
    match rest.get(4) {
        None => true,
        Some(b) => matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n'),
    }
}

/// Returns `true` iff `body` is a structurally balanced top-level JSON object (`{...}`).
pub fn is_valid_json_object(body: &str) -> bool {
    let trimmed = body.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            } else if b < 0x20 {
                return false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => {
                in_str = true;
                i += 1;
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
                if depth == 0 && i + 1 != bytes.len() {
                    return false;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    !in_str && depth == 0
}

/// Returns `true` if a JSON-RPC response object has a non-null top-level `"error"` field
/// or is not a valid top-level JSON object (fail-closed).
pub fn jsonrpc_has_error(body: &str) -> bool {
    if !is_valid_json_object(body) {
        return true;
    }
    let bytes = body.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = i.saturating_add(2).min(bytes.len());
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                let end = i.min(bytes.len());
                i = (i + 1).min(bytes.len());
                if depth == 1 && &bytes[start..end] == b"\"error" {
                    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] == b':' {
                        i += 1;
                        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                            i += 1;
                        }
                        if is_exact_json_null(&bytes[i..]) {
                            continue;
                        }
                        return true;
                    }
                }
            }
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

pub(crate) fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_rpc_client_redacts_debug_and_rejects_non_json_or_malformed_error() {
        let client = ProxyRpcClient::new("127.0.0.1:8338".parse().unwrap(), "top-secret-bearer");
        let dbg = format!("{:?}", client);
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("top-secret-bearer"));

        assert!(!jsonrpc_has_error(r#"{"result":{},"error":null,"id":1}"#));
        assert!(jsonrpc_has_error(r#"{"result":null,"error":{"code":-1},"id":1}"#));
        assert!(jsonrpc_has_error(r#"{"result":null,"error":null_bogus,"id":1}"#));
        assert!(jsonrpc_has_error("502 Bad Gateway"));
        assert!(jsonrpc_has_error(r#"{"result":{}}{"injected":1}"#));
    }

    #[test]
    fn issuer_sec1_debug_redacts_api_key() {
        let client = ProxyRpcClient::new("127.0.0.1:8332".parse().unwrap(), "super-secret-api-key");
        let dbg = format!("{:?}", client);
        assert!(!dbg.contains("super-secret-api-key"));
        assert!(dbg.contains("<redacted>"));
    }

    #[test]
    fn issuer_sec2_http_response_parser_blocks_smuggling_and_trailing_chunks() {
        let te_cl = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        assert!(parse_proxy_http_response(te_cl, 4096).is_err());

        let bare_lf = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\nContent-Length: 2\r\n\r\n{}";
        assert!(parse_proxy_http_response(bare_lf, 4096).is_err());

        let trailing = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\nSMUGGLED";
        assert!(parse_proxy_http_response(trailing, 4096).is_err());

        let missing_crlf = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n";
        assert!(parse_proxy_http_response(missing_crlf, 4096).is_err());

        let ok = parse_proxy_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
            4096,
        )
        .unwrap();
        assert_eq!(ok.status_code, 200);
        assert_eq!(ok.body, "{}");
    }

    #[test]
    fn issuer_sec3_jsonrpc_has_error_requires_exact_null_boundary() {
        assert!(!jsonrpc_has_error(r#"{"result":"ok","error":null,"id":1}"#));
        assert!(jsonrpc_has_error(r#"{"result":null,"error":{"code":-1},"id":1}"#));
        assert!(jsonrpc_has_error(r#"{"result":"ok","error":nullify,"id":1}"#));
        assert!(jsonrpc_has_error(r#"{"result":"ok","error":null1,"id":1}"#));
        // Unterminated trailing-escape JSON must fail closed (and never panic).
        assert!(jsonrpc_has_error(r#"{"result":"trailing-escape\"#));
    }
}
