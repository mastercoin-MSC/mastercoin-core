//! Cookie-authenticated JSON-RPC client for a local omnicored.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use crate::json::{self, Json};

#[derive(Clone, Debug)]
pub struct Rpc {
    pub host: String,
    pub port: u16,
    pub cookie: String,
    pub wallet: Option<String>,
}

impl Rpc {
    pub fn from_cookie(host: &str, port: u16, cookie_path: &Path) -> Result<Self, String> {
        let cookie = fs::read_to_string(cookie_path)
            .map_err(|e| format!("read cookie: {e}"))?
            .trim()
            .to_string();
        if cookie.is_empty() {
            return Err("empty RPC cookie".into());
        }
        Ok(Self {
            host: host.to_string(),
            port,
            cookie,
            wallet: None,
        })
    }

    pub fn wallet(&self, name: &str) -> Self {
        let mut c = self.clone();
        c.wallet = Some(name.to_string());
        c
    }

    pub fn call(&self, method: &str, params: &[Json]) -> Result<Json, String> {
        let body = json::rpc_request(method, params);
        let path = match &self.wallet {
            Some(w) => format!("/wallet/{w}"),
            None => "/".to_string(),
        };
        let auth = base64(self.cookie.as_bytes());
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {}:{}\r\nAuthorization: Basic {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.host,
            self.port,
            body.len()
        );
        let mut stream = TcpStream::connect((self.host.as_str(), self.port))
            .map_err(|e| format!("rpc connect: {e}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("rpc write: {e}"))?;
        let mut buf = Vec::new();
        stream
            .read_to_end(&mut buf)
            .map_err(|e| format!("rpc read: {e}"))?;
        let text = String::from_utf8_lossy(&buf);
        let Some(idx) = text.find("\r\n\r\n") else {
            return Err("rpc response missing headers".into());
        };
        let payload = text[idx + 4..].trim();
        let parsed = json::parse(payload).map_err(|e| format!("rpc json: {e} body={payload}"))?;
        if let Some(err) = parsed.get("error") {
            if *err != Json::Null {
                return Err(format!("rpc {method} error: {}", json::encode(err)));
            }
        }
        parsed
            .get("result")
            .cloned()
            .ok_or_else(|| format!("rpc {method} missing result"))
    }

    pub fn call_str(&self, method: &str, params: &[Json]) -> Result<String, String> {
        self.call(method, params)?
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| format!("rpc {method} result is not a string"))
    }
}

fn base64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < data.len() {
        let b0 = data[i];
        let b1 = if i + 1 < data.len() { data[i + 1] } else { 0 };
        let b2 = if i + 2 < data.len() { data[i + 2] } else { 0 };
        out.push(T[(b0 >> 2) as usize] as char);
        out.push(T[(((b0 & 3) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < data.len() {
            out.push(T[(((b1 & 15) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < data.len() {
            out.push(T[(b2 & 63) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

pub fn s(v: &str) -> Json {
    Json::Str(v.to_string())
}

pub fn n(v: u64) -> Json {
    Json::Num(v.to_string())
}

pub fn amount_to_units(amount: &str, divisible: bool) -> Result<u64, String> {
    if !divisible {
        return amount
            .split('.')
            .next()
            .unwrap_or(amount)
            .parse()
            .map_err(|_| format!("bad indivisible amount {amount}"));
    }
    let (whole, frac) = match amount.split_once('.') {
        Some((w, f)) => (w, f),
        None => (amount, ""),
    };
    let mut frac = frac.to_string();
    while frac.len() < 8 {
        frac.push('0');
    }
    if frac.len() > 8 {
        frac.truncate(8);
    }
    let w: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| format!("bad amount {amount}"))?
    };
    let f: u64 = frac.parse().map_err(|_| format!("bad amount {amount}"))?;
    w.checked_mul(100_000_000)
        .and_then(|x| x.checked_add(f))
        .ok_or_else(|| "amount overflow".into())
}

pub fn units_to_amount(units: u64, divisible: bool) -> String {
    if !divisible {
        return units.to_string();
    }
    format!("{}.{:08}", units / 100_000_000, units % 100_000_000)
}
