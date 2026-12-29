//! Minimal strict JSON parser/encoder (zero external crates).

use std::collections::BTreeMap;

use crate::error::{RecordVaultError, Result};

const MAX_JSON_BYTES: usize = 256 * 1024;
const MAX_JSON_DEPTH: usize = 16;
const MAX_JSON_STRING: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub fn as_object(&self) -> Result<&BTreeMap<String, Json>> {
        match self {
            Json::Object(m) => Ok(m),
            _ => Err(RecordVaultError::InvalidInput(
                "expected JSON object".into(),
            )),
        }
    }

    pub fn get<'a>(&'a self, key: &str) -> Result<&'a Json> {
        self.as_object()?
            .get(key)
            .ok_or_else(|| RecordVaultError::InvalidInput(format!("missing field '{key}'")))
    }

    pub fn get_opt<'a>(&'a self, key: &str) -> Result<Option<&'a Json>> {
        Ok(self.as_object()?.get(key))
    }

    pub fn as_str(&self) -> Result<&str> {
        match self {
            Json::String(s) => Ok(s),
            _ => Err(RecordVaultError::InvalidInput(
                "expected JSON string".into(),
            )),
        }
    }

    pub fn as_u64(&self) -> Result<u64> {
        match self {
            Json::Number(n) => n
                .parse::<u64>()
                .map_err(|_| RecordVaultError::InvalidInput("integer out of u64 range".into())),
            Json::String(s) => s.parse::<u64>().map_err(|_| {
                RecordVaultError::InvalidInput("integer string out of u64 range".into())
            }),
            _ => Err(RecordVaultError::InvalidInput(
                "expected unsigned integer".into(),
            )),
        }
    }

    pub fn as_array(&self) -> Result<&[Json]> {
        match self {
            Json::Array(a) => Ok(a),
            _ => Err(RecordVaultError::InvalidInput("expected JSON array".into())),
        }
    }
}

pub fn parse_json(input: &str) -> Result<Json> {
    if input.len() > MAX_JSON_BYTES {
        return Err(RecordVaultError::InvalidInput(
            "JSON input too large".into(),
        ));
    }
    let mut p = Parser {
        bytes: input.as_bytes(),
        i: 0,
    };
    p.skip_ws();
    let v = p.parse_value(0)?;
    p.skip_ws();
    if p.i != p.bytes.len() {
        return Err(RecordVaultError::InvalidInput(
            "trailing JSON garbage".into(),
        ));
    }
    Ok(v)
}

struct Parser<'a> {
    bytes: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.bytes.len()
            && matches!(self.bytes[self.i], b' ' | b'\t' | b'\n' | b'\r')
        {
            self.i += 1;
        }
    }

    fn peek(&self) -> Result<u8> {
        self.bytes
            .get(self.i)
            .copied()
            .ok_or_else(|| RecordVaultError::InvalidInput("unexpected end of JSON".into()))
    }

    fn bump(&mut self) -> Result<u8> {
        let b = self.peek()?;
        self.i += 1;
        Ok(b)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Json> {
        if depth > MAX_JSON_DEPTH {
            return Err(RecordVaultError::InvalidInput(
                "JSON nesting too deep".into(),
            ));
        }
        self.skip_ws();
        match self.peek()? {
            b'n' => self.parse_lit(b"null", Json::Null),
            b't' => self.parse_lit(b"true", Json::Bool(true)),
            b'f' => self.parse_lit(b"false", Json::Bool(false)),
            b'"' => Ok(Json::String(self.parse_string()?)),
            b'[' => self.parse_array(depth),
            b'{' => self.parse_object(depth),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(RecordVaultError::InvalidInput("invalid JSON value".into())),
        }
    }

    fn parse_lit(&mut self, lit: &[u8], value: Json) -> Result<Json> {
        if self.bytes.get(self.i..self.i + lit.len()) == Some(lit) {
            self.i += lit.len();
            Ok(value)
        } else {
            Err(RecordVaultError::InvalidInput(
                "invalid JSON literal".into(),
            ))
        }
    }

    fn parse_number(&mut self) -> Result<Json> {
        let start = self.i;
        if self.peek()? == b'-' {
            return Err(RecordVaultError::InvalidInput(
                "negative JSON numbers are rejected".into(),
            ));
        }
        if self.peek()? == b'0' {
            self.i += 1;
            if self.i < self.bytes.len() && self.bytes[self.i].is_ascii_digit() {
                return Err(RecordVaultError::InvalidInput(
                    "leading zeros in JSON numbers are rejected".into(),
                ));
            }
        } else {
            while self.i < self.bytes.len() && self.bytes[self.i].is_ascii_digit() {
                self.i += 1;
            }
        }
        if self.i < self.bytes.len() && matches!(self.bytes[self.i], b'.' | b'e' | b'E') {
            return Err(RecordVaultError::InvalidInput(
                "non-integer JSON numbers are rejected".into(),
            ));
        }
        let s = std::str::from_utf8(&self.bytes[start..self.i])
            .map_err(|_| RecordVaultError::InvalidInput("invalid JSON number".into()))?;
        Ok(Json::Number(s.to_string()))
    }

    fn parse_string(&mut self) -> Result<String> {
        if self.bump()? != b'"' {
            return Err(RecordVaultError::InvalidInput(
                "expected JSON string".into(),
            ));
        }
        let mut out = String::new();
        loop {
            let b = self.bump()?;
            match b {
                b'"' => break,
                b'\\' => {
                    let e = self.bump()?;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&cp) {
                                if self.bump()? != b'\\' || self.bump()? != b'u' {
                                    return Err(RecordVaultError::InvalidInput(
                                        "unpaired JSON surrogate".into(),
                                    ));
                                }
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(RecordVaultError::InvalidInput(
                                        "invalid JSON surrogate pair".into(),
                                    ));
                                }
                                let c = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                                out.push(char::from_u32(c).ok_or_else(|| {
                                    RecordVaultError::InvalidInput("invalid JSON unicode".into())
                                })?);
                            } else if (0xDC00..=0xDFFF).contains(&cp) {
                                return Err(RecordVaultError::InvalidInput(
                                    "unpaired JSON surrogate".into(),
                                ));
                            } else {
                                out.push(char::from_u32(cp).ok_or_else(|| {
                                    RecordVaultError::InvalidInput("invalid JSON unicode".into())
                                })?);
                            }
                        }
                        _ => {
                            return Err(RecordVaultError::InvalidInput(
                                "invalid JSON escape".into(),
                            ))
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(RecordVaultError::InvalidInput(
                        "raw control character in JSON string".into(),
                    ))
                }
                c if c < 0x80 => out.push(c as char),
                _ => {
                    self.i -= 1;
                    let rest = std::str::from_utf8(&self.bytes[self.i..]).map_err(|_| {
                        RecordVaultError::InvalidInput("invalid UTF-8 in JSON string".into())
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        RecordVaultError::InvalidInput("invalid UTF-8 in JSON string".into())
                    })?;
                    out.push(ch);
                    self.i += ch.len_utf8();
                }
            }
            if out.len() > MAX_JSON_STRING {
                return Err(RecordVaultError::InvalidInput(
                    "JSON string too large".into(),
                ));
            }
        }
        Ok(out)
    }

    fn parse_hex4(&mut self) -> Result<u32> {
        let mut v = 0u32;
        for _ in 0..4 {
            let b = self.bump()?;
            let n = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => {
                    return Err(RecordVaultError::InvalidInput(
                        "invalid JSON unicode escape".into(),
                    ))
                }
            };
            v = (v << 4) | u32::from(n);
        }
        Ok(v)
    }

    fn parse_array(&mut self, depth: usize) -> Result<Json> {
        self.bump()?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek()? == b']' {
            self.i += 1;
            return Ok(Json::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.bump()? {
                b',' => {
                    self.skip_ws();
                    if self.peek()? == b']' {
                        return Err(RecordVaultError::InvalidInput(
                            "trailing comma in JSON array".into(),
                        ));
                    }
                }
                b']' => break,
                _ => {
                    return Err(RecordVaultError::InvalidInput(
                        "expected ',' or ']' in JSON array".into(),
                    ))
                }
            }
        }
        Ok(Json::Array(items))
    }

    fn parse_object(&mut self, depth: usize) -> Result<Json> {
        self.bump()?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek()? == b'}' {
            self.i += 1;
            return Ok(Json::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bump()? != b':' {
                return Err(RecordVaultError::InvalidInput(
                    "expected ':' in JSON object".into(),
                ));
            }
            let value = self.parse_value(depth + 1)?;
            if map.insert(key.clone(), value).is_some() {
                return Err(RecordVaultError::InvalidInput(format!(
                    "duplicate JSON key '{key}'"
                )));
            }
            self.skip_ws();
            match self.bump()? {
                b',' => {
                    self.skip_ws();
                    if self.peek()? == b'}' {
                        return Err(RecordVaultError::InvalidInput(
                            "trailing comma in JSON object".into(),
                        ));
                    }
                }
                b'}' => break,
                _ => {
                    return Err(RecordVaultError::InvalidInput(
                        "expected ',' or '}' in JSON object".into(),
                    ))
                }
            }
        }
        Ok(Json::Object(map))
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn err_json(msg: &str) -> String {
    format!(r#"{{"ok":false,"error":"{}"}}"#, json_escape(msg))
}

pub fn ok_json(body: &str) -> String {
    format!(r#"{{"ok":true,{body}}}"#)
}
