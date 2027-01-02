//! Strict, zero-dependency, fail-closed RFC 8259 JSON parser and exact numeric
//! helpers for verifying Bitcoin Core and `omnicored` JSON-RPC responses.
//!
//! Unlike substring extractors, this parser:
//! - Enforces hard byte-length and nesting-depth bounds before allocation.
//! - Rejects duplicate keys inside any JSON object so conflicting fields
//!   (e.g. `{"valid":false,"valid":true}`) cannot smuggle an acceptance.
//! - Rejects trailing bytes and non-standard tokens (`NaN`, `Infinity`, hex).
//! - Parses Bitcoin and Omni decimal amounts with exact integer arithmetic
//!   (never floating-point `f64`).

use std::collections::BTreeMap;

use mastercoin_wire::tx::MAX_MONEY_SATS;

/// Hard upper bound on a JSON-RPC response parsed by `mastercoin-output-assets`.
pub const MAX_JSON_BYTES: usize = 16 * 1024 * 1024;
/// Maximum JSON object/array nesting depth.
pub const MAX_JSON_DEPTH: usize = 32;
/// Maximum Omni atomic amount (`MAX_INT_8_BYTES = i64::MAX`).
pub const MAX_OMNI_ATOMIC: u64 = i64::MAX as u64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(m) => Some(m),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_number_token(&self) -> Option<&str> {
        match self {
            JsonValue::Number(n) => Some(n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Result<u64, String> {
        let tok = self
            .as_number_token()
            .ok_or_else(|| "expected JSON integer".to_string())?;
        parse_u64_exact(tok)
    }

    pub fn as_u32(&self) -> Result<u32, String> {
        let v = self.as_u64()?;
        u32::try_from(v).map_err(|_| format!("JSON integer {v} overflows u32"))
    }

    pub fn as_i64(&self) -> Result<i64, String> {
        let tok = self
            .as_number_token()
            .ok_or_else(|| "expected JSON signed integer".to_string())?;
        parse_i64_exact(tok)
    }
}

pub fn parse_json_strict(input: &str) -> Result<JsonValue, String> {
    if input.len() > MAX_JSON_BYTES {
        return Err(format!(
            "JSON input size {} exceeds limit {}",
            input.len(),
            MAX_JSON_BYTES
        ));
    }
    let bytes = input.as_bytes();
    let mut pos = 0usize;
    skip_ws(bytes, &mut pos);
    let val = parse_value(bytes, &mut pos, 0)?;
    skip_ws(bytes, &mut pos);
    if pos != bytes.len() {
        return Err(format!("trailing bytes in JSON at offset {pos}"));
    }
    Ok(val)
}

/// Parse a JSON-RPC 1.0/2.0 response envelope strictly, failing closed on any
/// non-null `"error"` field or missing `"result"` field.
pub fn unwrap_rpc_result(raw_resp: &str) -> Result<JsonValue, String> {
    let root = parse_json_strict(raw_resp)?;
    let obj = root
        .as_object()
        .ok_or_else(|| "JSON-RPC response root is not an object".to_string())?;
    if let Some(err_val) = obj.get("error") {
        if *err_val != JsonValue::Null {
            return Err(format!("JSON-RPC returned non-null error: {err_val:?}"));
        }
    }
    obj.get("result")
        .cloned()
        .ok_or_else(|| "JSON-RPC response missing result field".to_string())
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t' | b'\r' | b'\n') {
        *pos += 1;
    }
}

fn parse_value(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<JsonValue, String> {
    if depth > MAX_JSON_DEPTH {
        return Err("JSON nesting depth exceeded".to_string());
    }
    skip_ws(bytes, pos);
    let Some(&b) = bytes.get(*pos) else {
        return Err("unexpected end of JSON".to_string());
    };
    match b {
        b'n' => {
            expect_literal(bytes, pos, b"null")?;
            Ok(JsonValue::Null)
        }
        b't' => {
            expect_literal(bytes, pos, b"true")?;
            Ok(JsonValue::Bool(true))
        }
        b'f' => {
            expect_literal(bytes, pos, b"false")?;
            Ok(JsonValue::Bool(false))
        }
        b'"' => parse_string(bytes, pos).map(JsonValue::Str),
        b'[' => parse_array(bytes, pos, depth + 1),
        b'{' => parse_object(bytes, pos, depth + 1),
        b'-' | b'0'..=b'9' => parse_number(bytes, pos).map(JsonValue::Number),
        other => Err(format!(
            "unexpected JSON byte 0x{other:02x} at offset {}",
            *pos
        )),
    }
}

fn expect_literal(bytes: &[u8], pos: &mut usize, lit: &[u8]) -> Result<(), String> {
    let end = pos
        .checked_add(lit.len())
        .ok_or_else(|| "JSON offset overflow".to_string())?;
    if end > bytes.len() || &bytes[*pos..end] != lit {
        return Err(format!("invalid JSON literal at offset {}", *pos));
    }
    *pos = end;
    Ok(())
}

fn parse_string(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    if bytes.get(*pos) != Some(&b'"') {
        return Err("expected '\"' at start of JSON string".to_string());
    }
    *pos += 1;
    let mut out = String::new();
    while *pos < bytes.len() {
        let b = bytes[*pos];
        if b == b'"' {
            *pos += 1;
            return Ok(out);
        }
        if b == b'\\' {
            *pos += 1;
            let Some(&esc) = bytes.get(*pos) else {
                return Err("unterminated escape in JSON string".to_string());
            };
            *pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000c}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let code = parse_hex4(bytes, pos)?;
                    if (0xd800..=0xdbff).contains(&code) {
                        // High UTF-16 surrogate must be followed by `\uDC00..\uDFFF`.
                        if bytes.get(*pos) != Some(&b'\\') || bytes.get(*pos + 1) != Some(&b'u') {
                            return Err("unpaired high UTF-16 surrogate in JSON string".to_string());
                        }
                        *pos += 2;
                        let low = parse_hex4(bytes, pos)?;
                        if !(0xdc00..=0xdfff).contains(&low) {
                            return Err("invalid low UTF-16 surrogate in JSON string".to_string());
                        }
                        let scalar =
                            0x10000 + (((code as u32 - 0xd800) << 10) | (low as u32 - 0xdc00));
                        let ch = char::from_u32(scalar)
                            .ok_or_else(|| "invalid UTF-16 scalar in JSON string".to_string())?;
                        out.push(ch);
                    } else if (0xdc00..=0xdfff).contains(&code) {
                        return Err("unpaired low UTF-16 surrogate in JSON string".to_string());
                    } else {
                        let ch = char::from_u32(code as u32)
                            .ok_or_else(|| "invalid unicode escape in JSON string".to_string())?;
                        out.push(ch);
                    }
                }
                _ => return Err(format!("invalid JSON string escape '\\{}'", esc as char)),
            }
            continue;
        }
        if b < 0x20 {
            return Err("unescaped control character in JSON string".to_string());
        }
        let start = *pos;
        if b < 0x80 {
            *pos += 1;
            out.push(b as char);
        } else {
            let rem = &bytes[start..];
            let s = std::str::from_utf8(rem)
                .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
            let ch = s
                .chars()
                .next()
                .ok_or_else(|| "empty UTF-8 slice".to_string())?;
            *pos += ch.len_utf8();
            out.push(ch);
        }
    }
    Err("unterminated JSON string".to_string())
}

fn parse_hex4(bytes: &[u8], pos: &mut usize) -> Result<u16, String> {
    if *pos + 4 > bytes.len() {
        return Err("truncated \\uXXXX escape in JSON string".to_string());
    }
    let mut val: u16 = 0;
    for i in 0..4 {
        let c = bytes[*pos + i];
        let nib = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => return Err("non-hex digit in \\uXXXX escape".to_string()),
        };
        val = (val << 4) | (nib as u16);
    }
    *pos += 4;
    Ok(val)
}

fn parse_number(bytes: &[u8], pos: &mut usize) -> Result<String, String> {
    let start = *pos;
    if bytes.get(*pos) == Some(&b'-') {
        *pos += 1;
    }
    match bytes.get(*pos) {
        Some(b'0') => {
            *pos += 1;
            if matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                return Err("leading zero in JSON number".to_string());
            }
        }
        Some(b'1'..=b'9') => {
            *pos += 1;
            while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
                *pos += 1;
            }
        }
        _ => return Err("invalid integer part in JSON number".to_string()),
    }
    if bytes.get(*pos) == Some(&b'.') {
        *pos += 1;
        if !matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            return Err("missing fractional digits in JSON number".to_string());
        }
        while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
    }
    if matches!(bytes.get(*pos), Some(b'e' | b'E')) {
        *pos += 1;
        if matches!(bytes.get(*pos), Some(b'+' | b'-')) {
            *pos += 1;
        }
        if !matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            return Err("missing exponent digits in JSON number".to_string());
        }
        while matches!(bytes.get(*pos), Some(b'0'..=b'9')) {
            *pos += 1;
        }
    }
    let s = std::str::from_utf8(&bytes[start..*pos])
        .map_err(|_| "non-ASCII JSON number".to_string())?;
    Ok(s.to_string())
}

fn parse_array(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<JsonValue, String> {
    *pos += 1; // '['
    skip_ws(bytes, pos);
    let mut items = Vec::new();
    if bytes.get(*pos) == Some(&b']') {
        *pos += 1;
        return Ok(JsonValue::Array(items));
    }
    loop {
        items.push(parse_value(bytes, pos, depth)?);
        skip_ws(bytes, pos);
        match bytes.get(*pos) {
            Some(b',') => {
                *pos += 1;
            }
            Some(b']') => {
                *pos += 1;
                return Ok(JsonValue::Array(items));
            }
            _ => return Err(format!("expected ',' or ']' in JSON array at offset {}", *pos)),
        }
    }
}

fn parse_object(bytes: &[u8], pos: &mut usize, depth: usize) -> Result<JsonValue, String> {
    *pos += 1; // '{'
    skip_ws(bytes, pos);
    let mut map = BTreeMap::new();
    if bytes.get(*pos) == Some(&b'}') {
        *pos += 1;
        return Ok(JsonValue::Object(map));
    }
    loop {
        skip_ws(bytes, pos);
        let key = parse_string(bytes, pos)?;
        if map.contains_key(&key) {
            return Err(format!("duplicate key {key:?} in JSON object"));
        }
        skip_ws(bytes, pos);
        if bytes.get(*pos) != Some(&b':') {
            return Err(format!("expected ':' after key {key:?} in JSON object"));
        }
        *pos += 1;
        let val = parse_value(bytes, pos, depth)?;
        map.insert(key, val);
        skip_ws(bytes, pos);
        match bytes.get(*pos) {
            Some(b',') => {
                *pos += 1;
            }
            Some(b'}') => {
                *pos += 1;
                return Ok(JsonValue::Object(map));
            }
            _ => return Err(format!("expected ',' or '}}' in JSON object at offset {}", *pos)),
        }
    }
}

/// Strictly parse an unsigned integer decimal token (`0` or `[1-9][0-9]*`).
pub fn parse_u64_exact(tok: &str) -> Result<u64, String> {
    let b = tok.as_bytes();
    if b.is_empty() || (b.len() > 1 && b[0] == b'0') || !b.iter().all(|c| c.is_ascii_digit()) {
        return Err(format!("invalid canonical u64 token {tok:?}"));
    }
    tok.parse::<u64>()
        .map_err(|_| format!("u64 overflow in {tok:?}"))
}

/// Strictly parse a signed 64-bit integer decimal token.
pub fn parse_i64_exact(tok: &str) -> Result<i64, String> {
    let b = tok.as_bytes();
    if b.is_empty() {
        return Err("empty i64 token".to_string());
    }
    let digits = if b[0] == b'-' { &b[1..] } else { b };
    if digits.is_empty()
        || (digits == b"0" && b[0] == b'-')
        || (digits.len() > 1 && digits[0] == b'0')
        || !digits.iter().all(|c| c.is_ascii_digit())
    {
        return Err(format!("invalid canonical i64 token {tok:?}"));
    }
    tok.parse::<i64>()
        .map_err(|_| format!("i64 overflow in {tok:?}"))
}

/// Parse a non-negative BTC JSON number token (`0`, `1`, `0.0005`, `0.00050000`)
/// into exact satoshis (`<= MAX_MONEY_SATS`), refusing scientific notation or
/// more than 8 fractional digits.
pub fn parse_btc_number_to_sats(tok: &str) -> Result<u64, String> {
    if tok.is_empty() || tok.contains(['e', 'E', '-', '+']) {
        return Err(format!("invalid BTC amount token {tok:?}"));
    }
    let (whole_s, frac_s) = match tok.split_once('.') {
        Some((w, f)) => {
            if f.is_empty() || f.len() > 8 || f.contains('.') {
                return Err(format!("invalid BTC fractional digits in {tok:?}"));
            }
            (w, f)
        }
        None => (tok, ""),
    };
    let whole = parse_u64_exact(whole_s)?;
    if !frac_s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(format!("non-digit in BTC fractional amount {tok:?}"));
    }
    let mut frac: u64 = 0;
    for i in 0..8 {
        let digit = frac_s
            .as_bytes()
            .get(i)
            .map(|c| (c - b'0') as u64)
            .unwrap_or(0);
        frac = frac * 10 + digit;
    }
    let sats = whole
        .checked_mul(100_000_000)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| format!("BTC amount overflow in {tok:?}"))?;
    if sats > MAX_MONEY_SATS {
        return Err(format!(
            "BTC amount {sats} sat exceeds MAX_MONEY ({MAX_MONEY_SATS})"
        ));
    }
    Ok(sats)
}

/// Strictly parse an Omni RPC amount string (`FormatDivisibleMP` `"X.XXXXXXXX"` when
/// `divisible` is true; `FormatIndivisibleMP` `"X"` when `divisible` is false) into
/// non-zero integer atomic units (`1..=MAX_OMNI_ATOMIC`).
pub fn parse_omni_amount_atomic(s: &str, divisible: bool) -> Result<u64, String> {
    let atomic = if divisible {
        let (whole_s, frac_s) = s
            .split_once('.')
            .ok_or_else(|| format!("divisible Omni amount {s:?} missing decimal point"))?;
        if frac_s.len() != 8 || !frac_s.bytes().all(|c| c.is_ascii_digit()) {
            return Err(format!(
                "divisible Omni amount {s:?} must have exactly 8 fractional digits"
            ));
        }
        let whole = parse_u64_exact(whole_s)?;
        let frac: u64 = frac_s
            .parse()
            .map_err(|_| format!("invalid fractional Omni amount {s:?}"))?;
        whole
            .checked_mul(100_000_000)
            .and_then(|v| v.checked_add(frac))
            .ok_or_else(|| format!("Omni divisible amount overflow in {s:?}"))?
    } else {
        if s.contains('.') {
            return Err(format!(
                "indivisible Omni amount {s:?} must not contain a decimal point"
            ));
        }
        parse_u64_exact(s)?
    };
    if atomic == 0 || atomic > MAX_OMNI_ATOMIC {
        return Err(format!(
            "Omni atomic amount {atomic} out of valid range 1..={MAX_OMNI_ATOMIC}"
        ));
    }
    Ok(atomic)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_json_keys_and_trailing_bytes_fail_closed() {
        assert!(parse_json_strict(r#"{"valid":false,"valid":true}"#).is_err());
        assert!(parse_json_strict(r#"{"result":1} trailing"#).is_err());
        assert!(parse_json_strict(r#"{"result":01}"#).is_err());
    }

    #[test]
    fn omni_amount_parser_handles_divisible_and_indivisible_strictly() {
        assert_eq!(parse_omni_amount_atomic("2.50000000", true).unwrap(), 250_000_000);
        assert_eq!(parse_omni_amount_atomic("0.00000001", true).unwrap(), 1);
        assert!(parse_omni_amount_atomic("0.00000000", true).is_err());
        assert!(parse_omni_amount_atomic("2.5", true).is_err());
        assert!(parse_omni_amount_atomic("100", true).is_err());

        assert_eq!(parse_omni_amount_atomic("100", false).unwrap(), 100);
        assert!(parse_omni_amount_atomic("0", false).is_err());
        assert!(parse_omni_amount_atomic("100.00000000", false).is_err());
    }

    #[test]
    fn btc_sats_parser_rejects_float_notation_and_overflow() {
        assert_eq!(parse_btc_number_to_sats("0.0005").unwrap(), 50_000);
        assert_eq!(parse_btc_number_to_sats("0.00050000").unwrap(), 50_000);
        assert_eq!(parse_btc_number_to_sats("21000000").unwrap(), MAX_MONEY_SATS);
        assert!(parse_btc_number_to_sats("21000000.00000001").is_err());
        assert!(parse_btc_number_to_sats("1e-4").is_err());
        assert!(parse_btc_number_to_sats("-0.1").is_err());
        assert!(parse_btc_number_to_sats("0.123456789").is_err());
    }
}
