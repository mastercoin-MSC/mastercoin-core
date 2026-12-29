//! Strict recursive-descent JSON parser for swap journals and similar
//! security-sensitive records. Duplicate keys, trailing junk, and
//! non-object roots fail closed. Std-only.

use std::collections::BTreeMap;

use crate::swap_leg::SwapError;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Number(n) if !n.starts_with('-') && !n.contains('.') && !n.contains('e') && !n.contains('E') => {
                n.parse().ok()
            }
            _ => None,
        }
    }
}

pub fn parse_object(text: &str) -> Result<BTreeMap<String, Json>, SwapError> {
    let mut p = Parser {
        bytes: text.as_bytes(),
        i: 0,
    };
    p.skip_ws();
    let value = p.parse_value()?;
    p.skip_ws();
    if p.i != p.bytes.len() {
        return Err(SwapError::InvalidState(
            "trailing junk after JSON document".into(),
        ));
    }
    match value {
        Json::Obj(map) => Ok(map),
        _ => Err(SwapError::InvalidState(
            "JSON root must be an object".into(),
        )),
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    i: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.i < self.bytes.len() && matches!(self.bytes[self.i], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.i += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.i).copied()
    }

    fn bump(&mut self) -> Result<u8, SwapError> {
        let b = self
            .peek()
            .ok_or_else(|| SwapError::InvalidState("unexpected end of JSON".into()))?;
        self.i += 1;
        Ok(b)
    }

    fn parse_value(&mut self) -> Result<Json, SwapError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => Ok(Json::Str(self.parse_str()?)),
            Some(b't') => self.parse_lit(b"true", Json::Bool(true)),
            Some(b'f') => self.parse_lit(b"false", Json::Bool(false)),
            Some(b'n') => self.parse_lit(b"null", Json::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err(SwapError::InvalidState("invalid JSON value".into())),
        }
    }

    fn parse_lit(&mut self, lit: &[u8], value: Json) -> Result<Json, SwapError> {
        if self.bytes.get(self.i..self.i + lit.len()) == Some(lit) {
            self.i += lit.len();
            Ok(value)
        } else {
            Err(SwapError::InvalidState("invalid JSON literal".into()))
        }
    }

    fn parse_number(&mut self) -> Result<Json, SwapError> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        let mut saw_digit = false;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            saw_digit = true;
            self.i += 1;
        }
        if !saw_digit {
            return Err(SwapError::InvalidState("invalid JSON number".into()));
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.i])
            .map_err(|_| SwapError::InvalidState("invalid JSON number utf8".into()))?;
        Ok(Json::Number(raw.to_string()))
    }

    fn parse_str(&mut self) -> Result<String, SwapError> {
        if self.bump()? != b'"' {
            return Err(SwapError::InvalidState("expected JSON string".into()));
        }
        let mut out = String::new();
        loop {
            let b = self.bump()?;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.bump()?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let mut code = 0u32;
                            for _ in 0..4 {
                                let h = self.bump()?;
                                code = (code << 4)
                                    | match h {
                                        b'0'..=b'9' => (h - b'0') as u32,
                                        b'a'..=b'f' => (h - b'a' + 10) as u32,
                                        b'A'..=b'F' => (h - b'A' + 10) as u32,
                                        _ => {
                                            return Err(SwapError::InvalidState(
                                                "invalid JSON unicode escape".into(),
                                            ))
                                        }
                                    };
                            }
                            out.push(char::from_u32(code).ok_or_else(|| {
                                SwapError::InvalidState("invalid JSON unicode scalar".into())
                            })?);
                        }
                        _ => {
                            return Err(SwapError::InvalidState(
                                "invalid JSON escape".into(),
                            ))
                        }
                    }
                }
                c if c < 0x20 => {
                    return Err(SwapError::InvalidState(
                        "unescaped control character in JSON string".into(),
                    ))
                }
                c => out.push(c as char),
            }
        }
    }

    fn parse_arr(&mut self) -> Result<Json, SwapError> {
        self.bump()?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.bump()? {
                b',' => {
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        return Err(SwapError::InvalidState(
                            "trailing comma in JSON array".into(),
                        ));
                    }
                }
                b']' => return Ok(Json::Arr(items)),
                _ => {
                    return Err(SwapError::InvalidState(
                        "expected ',' or ']' in JSON array".into(),
                    ))
                }
            }
        }
    }

    fn parse_obj(&mut self) -> Result<Json, SwapError> {
        self.bump()?;
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Json::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_str()?;
            self.skip_ws();
            if self.bump()? != b':' {
                return Err(SwapError::InvalidState(
                    "expected ':' after JSON object key".into(),
                ));
            }
            let value = self.parse_value()?;
            if map.insert(key.clone(), value).is_some() {
                return Err(SwapError::InvalidState(format!(
                    "duplicate JSON object key '{key}'"
                )));
            }
            self.skip_ws();
            match self.bump()? {
                b',' => {
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return Err(SwapError::InvalidState(
                            "trailing comma in JSON object".into(),
                        ));
                    }
                }
                b'}' => return Ok(Json::Obj(map)),
                _ => {
                    return Err(SwapError::InvalidState(
                        "expected ',' or '}' in JSON object".into(),
                    ))
                }
            }
        }
    }
}
