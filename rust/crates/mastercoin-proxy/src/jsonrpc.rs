//! Minimal zero-dependency JSON-RPC 1.0/2.0 request parser and error formatter.
//!
//! Explicitly rejects JSON-RPC batch arrays (`[...]`) with `-32600` and malformed JSON
//! with `-32700`, matching `doc/mastercoin/OMNILAB-EVAL.md` §2(a).

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonRpcRequest {
    pub id_raw: String,
    pub method: String,
    /// First string element of `params` (if `params` is an array starting with a string).
    pub first_param_str: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonRpcParseError {
    ParseError(String),     // -32700
    InvalidRequest(String), // -32600
}

pub fn format_jsonrpc_error(id_raw: &str, code: i32, message: &str) -> String {
    let escaped = message.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "{{\"jsonrpc\":\"2.0\",\"error\":{{\"code\":{},\"message\":\"{}\"}},\"id\":{}}}",
        code, escaped, id_raw
    )
}

/// Parse a single JSON-RPC request object from raw UTF-8 bytes.
pub fn parse_jsonrpc_request(body: &[u8]) -> Result<JsonRpcRequest, JsonRpcParseError> {
    let s = std::str::from_utf8(body)
        .map_err(|_| JsonRpcParseError::ParseError("invalid UTF-8".to_string()))?;
    let mut p = Parser::new(s);
    p.skip_ws();
    match p.peek() {
        Some(b'[') => {
            // Validate it's syntactically valid JSON or reject batch explicitly
            return Err(JsonRpcParseError::InvalidRequest(
                "JSON-RPC batch requests are not supported".to_string(),
            ));
        }
        Some(b'{') => {}
        _ => {
            return Err(JsonRpcParseError::ParseError(
                "expected JSON object".to_string(),
            ));
        }
    }

    let mut id_raw = "null".to_string();
    let mut method: Option<String> = None;
    let mut first_param_str: Option<String> = None;

    p.pos += 1; // '{'
    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.pos += 1;
    } else {
        loop {
            p.skip_ws();
            let key = p.parse_string()?;
            p.skip_ws();
            p.expect(b':')?;
            p.skip_ws();

            match key.as_str() {
                "method" => {
                    method = Some(p.parse_string().map_err(|_| {
                        JsonRpcParseError::InvalidRequest("method must be a string".to_string())
                    })?);
                }
                "id" => {
                    let start = p.pos;
                    p.skip_value()?;
                    id_raw = p.s[start..p.pos].trim().to_string();
                }
                "params" => {
                    if p.peek() == Some(b'[') {
                        p.pos += 1;
                        p.skip_ws();
                        if p.peek() == Some(b']') {
                            p.pos += 1;
                        } else {
                            if p.peek() == Some(b'"') {
                                first_param_str = Some(p.parse_string()?);
                            } else {
                                p.skip_value()?;
                            }
                            loop {
                                p.skip_ws();
                                match p.peek() {
                                    Some(b',') => {
                                        p.pos += 1;
                                        p.skip_ws();
                                        p.skip_value()?;
                                    }
                                    Some(b']') => {
                                        p.pos += 1;
                                        break;
                                    }
                                    _ => {
                                        return Err(JsonRpcParseError::ParseError(
                                            "unterminated params array".to_string(),
                                        ));
                                    }
                                }
                            }
                        }
                    } else {
                        p.skip_value()?;
                    }
                }
                _ => {
                    p.skip_value()?;
                }
            }

            p.skip_ws();
            match p.peek() {
                Some(b',') => p.pos += 1,
                Some(b'}') => {
                    p.pos += 1;
                    break;
                }
                _ => {
                    return Err(JsonRpcParseError::ParseError(
                        "expected ',' or '}' in JSON object".to_string(),
                    ));
                }
            }
        }
    }

    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(JsonRpcParseError::ParseError(
            "trailing characters after JSON object".to_string(),
        ));
    }

    let method = method.ok_or_else(|| {
        JsonRpcParseError::InvalidRequest("missing 'method' field".to_string())
    })?;

    Ok(JsonRpcRequest {
        id_raw,
        method,
        first_param_str,
    })
}

struct Parser<'a> {
    s: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s,
            bytes: s.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, ch: u8) -> Result<(), JsonRpcParseError> {
        if self.peek() == Some(ch) {
            self.pos += 1;
            Ok(())
        } else {
            Err(JsonRpcParseError::ParseError(format!(
                "expected '{}'",
                ch as char
            )))
        }
    }

    fn parse_string(&mut self) -> Result<String, JsonRpcParseError> {
        self.expect(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| JsonRpcParseError::ParseError("unterminated escape".into()))?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        if self.pos + 4 > self.bytes.len() {
                            return Err(JsonRpcParseError::ParseError("short \\u escape".into()));
                        }
                        let hex_str = &self.s[self.pos..self.pos + 4];
                        let code = u32::from_str_radix(hex_str, 16)
                            .map_err(|_| JsonRpcParseError::ParseError("bad \\u escape".into()))?;
                        if let Some(c) = char::from_u32(code) {
                            out.push(c);
                        }
                        self.pos += 4;
                    }
                    _ => return Err(JsonRpcParseError::ParseError("invalid escape".into())),
                }
            } else if b < 0x20 {
                return Err(JsonRpcParseError::ParseError(
                    "unescaped control character in string".into(),
                ));
            } else {
                let ch = self.s[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| JsonRpcParseError::ParseError("utf8 error".into()))?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JsonRpcParseError::ParseError("unterminated string".into()))
    }

    fn skip_value(&mut self) -> Result<(), JsonRpcParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_ws();
                    let _ = self.parse_string()?;
                    self.skip_ws();
                    self.expect(b':')?;
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(JsonRpcParseError::ParseError(
                                "malformed nested object".into(),
                            ));
                        }
                    }
                }
            }
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(());
                }
                loop {
                    self.skip_value()?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(());
                        }
                        _ => {
                            return Err(JsonRpcParseError::ParseError(
                                "malformed nested array".into(),
                            ));
                        }
                    }
                }
            }
            Some(b't') if self.s[self.pos..].starts_with("true") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'f') if self.s[self.pos..].starts_with("false") => {
                self.pos += 5;
                Ok(())
            }
            Some(b'n') if self.s[self.pos..].starts_with("null") => {
                self.pos += 4;
                Ok(())
            }
            Some(b'-' | b'0'..=b'9') => {
                if self.peek() == Some(b'-') {
                    self.pos += 1;
                }
                let start = self.pos;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
                if self.pos == start {
                    return Err(JsonRpcParseError::ParseError("invalid number".into()));
                }
                if self.peek() == Some(b'.') {
                    self.pos += 1;
                    let frac = self.pos;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                    if self.pos == frac {
                        return Err(JsonRpcParseError::ParseError("invalid fraction".into()));
                    }
                }
                if matches!(self.peek(), Some(b'e' | b'E')) {
                    self.pos += 1;
                    if matches!(self.peek(), Some(b'+' | b'-')) {
                        self.pos += 1;
                    }
                    let exp = self.pos;
                    while matches!(self.peek(), Some(b'0'..=b'9')) {
                        self.pos += 1;
                    }
                    if self.pos == exp {
                        return Err(JsonRpcParseError::ParseError("invalid exponent".into()));
                    }
                }
                Ok(())
            }
            _ => Err(JsonRpcParseError::ParseError("unexpected token".into())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_and_reject_batch_and_malformed() {
        let req = parse_jsonrpc_request(
            br#"{"jsonrpc":"2.0","id":42,"method":"sendrawtransaction","params":["deadbeef"]}"#,
        )
        .unwrap();
        assert_eq!(req.id_raw, "42");
        assert_eq!(req.method, "sendrawtransaction");
        assert_eq!(req.first_param_str.as_deref(), Some("deadbeef"));

        // Batch array explicitly rejected with -32600
        assert!(matches!(
            parse_jsonrpc_request(br#"[{"jsonrpc":"2.0","id":1,"method":"getblockchaininfo"}]"#),
            Err(JsonRpcParseError::InvalidRequest(_))
        ));

        // Malformed JSON rejected with -32700
        assert!(matches!(
            parse_jsonrpc_request(br#"{"jsonrpc":"2.0", invalid"#),
            Err(JsonRpcParseError::ParseError(_))
        ));
    }
}
