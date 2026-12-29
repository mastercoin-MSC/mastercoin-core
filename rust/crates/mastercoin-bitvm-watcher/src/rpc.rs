//! Loopback-only Bitcoin JSON-RPC client for the dispute-slice watcher.
//!
//! Std-only. Accepts `http://127.0.0.1:<port>`, `http://localhost:<port>`, and
//! `http://[::1]:<port>`. Mainnet hosts and credential-bearing URLs are refused.

use crate::types::WatcherError;
use mastercoin_bitvm::require_local_rpc;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const MAX_RPC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const RPC_TIMEOUT: Duration = Duration::from_secs(15);

/// Authenticated JSON-RPC client bound to one loopback node.
#[derive(Clone, Debug)]
pub struct LoopbackRpc {
    host: String,
    port: u16,
    user: String,
    pass: String,
}

impl LoopbackRpc {
    pub fn connect(url: &str, user: &str, pass: &str) -> Result<Self, WatcherError> {
        require_local_rpc(url).map_err(|e| WatcherError::InvalidInput(e.to_string()))?;
        if user.is_empty() || pass.is_empty() {
            return Err(WatcherError::InvalidInput(
                "RPC user and password must be non-empty".into(),
            ));
        }
        let (host, port) = parse_loopback_url(url)?;
        Ok(Self {
            host,
            port,
            user: user.to_string(),
            pass: pass.to_string(),
        })
    }

    pub fn call(&self, method: &str, params_json: &str) -> Result<String, WatcherError> {
        if method.is_empty()
            || !method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(WatcherError::InvalidInput(
                "RPC method must be a simple identifier".into(),
            ));
        }
        let body = format!(
            "{{\"jsonrpc\":\"1.0\",\"id\":\"bitvm-watcher\",\"method\":\"{method}\",\"params\":{params_json}}}"
        );
        let auth = basic_auth(&self.user, &self.pass);
        let req = format!(
            "POST / HTTP/1.1\r\nHost: {}:{}\r\nAuthorization: Basic {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.host,
            self.port,
            body.len()
        );
        let mut stream = TcpStream::connect((self.host.as_str(), self.port)).map_err(|e| {
            WatcherError::InvalidInput(format!(
                "RPC connect {}:{} failed: {e}",
                self.host, self.port
            ))
        })?;
        stream
            .set_read_timeout(Some(RPC_TIMEOUT))
            .map_err(|e| WatcherError::InvalidInput(format!("RPC timeout setup failed: {e}")))?;
        stream
            .set_write_timeout(Some(RPC_TIMEOUT))
            .map_err(|e| WatcherError::InvalidInput(format!("RPC timeout setup failed: {e}")))?;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| WatcherError::InvalidInput(format!("RPC write failed: {e}")))?;
        let mut raw = Vec::new();
        stream
            .take((MAX_RPC_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| WatcherError::InvalidInput(format!("RPC read failed: {e}")))?;
        if raw.len() > MAX_RPC_RESPONSE_BYTES {
            return Err(WatcherError::InvalidInput(
                "RPC response exceeds 8 MiB cap".into(),
            ));
        }
        let text = String::from_utf8(raw)
            .map_err(|_| WatcherError::InvalidInput("RPC response is not UTF-8".into()))?;
        let (_headers, resp_body) = split_http(&text)?;
        extract_rpc_result(resp_body)
    }

    pub fn call_str(&self, method: &str, params_json: &str) -> Result<String, WatcherError> {
        let result = self.call(method, params_json)?;
        unquote_json_string(result.trim()).ok_or_else(|| {
            WatcherError::InvalidInput(format!("RPC {method} result is not a JSON string"))
        })
    }

    pub fn call_u64(&self, method: &str, params_json: &str) -> Result<u64, WatcherError> {
        let result = self.call(method, params_json)?;
        result.trim().parse::<u64>().map_err(|_| {
            WatcherError::InvalidInput(format!("RPC {method} result is not an unsigned integer"))
        })
    }
}

fn parse_loopback_url(url: &str) -> Result<(String, u16), WatcherError> {
    let lower = url.to_ascii_lowercase();
    let (host, rest) = if let Some(rest) = lower.strip_prefix("http://127.0.0.1:") {
        ("127.0.0.1".to_string(), rest)
    } else if let Some(rest) = lower.strip_prefix("http://localhost:") {
        ("127.0.0.1".to_string(), rest)
    } else if let Some(rest) = lower.strip_prefix("http://[::1]:") {
        ("::1".to_string(), rest)
    } else {
        return Err(WatcherError::InvalidInput(format!(
            "RPC must be loopback http://127.0.0.1:<port>, got {url}"
        )));
    };
    let port_str = rest.split('/').next().unwrap_or("");
    let port = port_str
        .parse::<u16>()
        .map_err(|_| WatcherError::InvalidInput(format!("RPC port is invalid in {url}")))?;
    Ok((host, port))
}

fn split_http(resp: &str) -> Result<(&str, &str), WatcherError> {
    let idx = resp.find("\r\n\r\n").ok_or_else(|| {
        WatcherError::InvalidInput("RPC HTTP response missing header terminator".into())
    })?;
    let headers = &resp[..idx];
    // Bitcoin Core returns HTTP 200 on success and HTTP 500 with a JSON-RPC
    // error object on method failure. Both bodies are parsed below.
    let status_ok = headers.starts_with("HTTP/1.1 200")
        || headers.starts_with("HTTP/1.0 200")
        || headers.starts_with("HTTP/1.1 500")
        || headers.starts_with("HTTP/1.0 500");
    if !status_ok {
        let line = headers.lines().next().unwrap_or(headers);
        return Err(WatcherError::InvalidInput(format!(
            "RPC HTTP status is not usable: {line}"
        )));
    }
    Ok((headers, &resp[idx + 4..]))
}

fn extract_rpc_result(body: &str) -> Result<String, WatcherError> {
    if let Some(err) = json_field_raw(body, "error") {
        let trimmed = err.trim();
        if trimmed != "null" {
            return Err(WatcherError::InvalidInput(format!("RPC error: {trimmed}")));
        }
    }
    json_field_raw(body, "result")
        .map(|s| s.to_string())
        .ok_or_else(|| WatcherError::InvalidInput("RPC response missing result".into()))
}

/// Return the raw JSON value of a top-level object field.
pub(crate) fn json_field_raw<'a>(body: &'a str, field: &str) -> Option<&'a str> {
    let key = format!("\"{field}\"");
    let mut search = body;
    let mut offset = 0usize;
    while let Some(rel) = search.find(&key) {
        let at = offset + rel;
        let after_key = at + key.len();
        let rest = body.get(after_key..)?;
        let trimmed = rest.trim_start();
        if !trimmed.starts_with(':') {
            search = body.get(after_key..)?;
            offset = after_key;
            continue;
        }
        let value = trimmed[1..].trim_start();
        let value_at = body.len() - value.len();
        let end = skip_json_value(body, value_at)?;
        return Some(&body[value_at..end]);
    }
    None
}

pub(crate) fn json_array_strings(array_json: &str) -> Result<Vec<String>, WatcherError> {
    let s = array_json.trim();
    if !s.starts_with('[') || !s.ends_with(']') {
        return Err(WatcherError::InvalidInput("expected JSON array".into()));
    }
    let inner = &s[1..s.len() - 1];
    let mut out = Vec::new();
    let mut i = 0usize;
    let bytes = inner.as_bytes();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b',' {
            i += 1;
            continue;
        }
        if bytes[i] != b'"' {
            return Err(WatcherError::InvalidInput(
                "JSON array item is not a string".into(),
            ));
        }
        let start = i;
        let end = skip_json_value(inner, start).ok_or_else(|| {
            WatcherError::InvalidInput("unterminated JSON string in array".into())
        })?;
        let quoted = &inner[start..end];
        let unquoted = unquote_json_string(quoted)
            .ok_or_else(|| WatcherError::InvalidInput("invalid JSON string in array".into()))?;
        out.push(unquoted);
        i = end;
    }
    Ok(out)
}

fn skip_json_value(body: &str, start: usize) -> Option<usize> {
    let bytes = body.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    match bytes[start] {
        b'"' => {
            let mut i = start + 1;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => i = i.saturating_add(2),
                    b'"' => return Some(i + 1),
                    _ => i += 1,
                }
            }
            None
        }
        b'{' | b'[' => {
            let open = bytes[start];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut depth = 0i32;
            let mut i = start;
            let mut in_str = false;
            while i < bytes.len() {
                let c = bytes[i];
                if in_str {
                    if c == b'\\' {
                        i = i.saturating_add(2);
                        continue;
                    }
                    if c == b'"' {
                        in_str = false;
                    }
                    i += 1;
                    continue;
                }
                match c {
                    b'"' => in_str = true,
                    x if x == open => depth += 1,
                    x if x == close => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len() {
                match bytes[i] {
                    b',' | b'}' | b']' | b'\n' | b'\r' => return Some(i),
                    _ => i += 1,
                }
            }
            Some(bytes.len())
        }
    }
}

fn unquote_json_string(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() < 2 || !s.starts_with('"') || !s.ends_with('"') {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    if inner.contains('\\') {
        return None;
    }
    Some(inner.to_string())
}

fn basic_auth(user: &str, pass: &str) -> String {
    b64_encode(format!("{user}:{pass}").as_bytes())
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
        out.push(T[(b0 >> 2) as usize] as char);
        out.push(T[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < data.len() {
            out.push(T[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(T[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_non_loopback_and_empty_auth() {
        assert!(LoopbackRpc::connect("https://mempool.space", "u", "p").is_err());
        assert!(LoopbackRpc::connect("http://127.0.0.1:18443", "", "p").is_err());
        assert!(LoopbackRpc::connect("http://user:pass@127.0.0.1:18443", "u", "p").is_err());
        assert!(LoopbackRpc::connect("http://127.0.0.1:18443", "u", "p").is_ok());
    }

    #[test]
    fn extracts_null_and_string_results() {
        let body = r#"{"result":null,"error":null,"id":"x"}"#;
        assert_eq!(extract_rpc_result(body).unwrap().trim(), "null");
        let body = r#"{"result":"aabb","error":null,"id":"x"}"#;
        assert_eq!(
            unquote_json_string(extract_rpc_result(body).unwrap().trim()).unwrap(),
            "aabb"
        );
        let body = r#"{"result":null,"error":{"code":-5,"message":"No such mempool or blockchain transaction"},"id":"x"}"#;
        assert!(extract_rpc_result(body).is_err());
    }
}
