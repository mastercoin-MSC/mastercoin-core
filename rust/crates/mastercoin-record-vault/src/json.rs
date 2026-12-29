//! Minimal fail-closed JSON field extractors for the WASM verifier.
//! Rejects duplicate keys and nested-key spoofing at the top level.

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn parse_string(bytes: &[u8], start: usize) -> Result<(String, usize), String> {
    if bytes.get(start) != Some(&b'"') {
        return Err("expected JSON string".to_string());
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                i += 1;
                match bytes.get(i) {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    _ => return Err("unsupported JSON escape".to_string()),
                }
            }
            c if c < 0x20 => return Err("raw control character in JSON string".to_string()),
            c => out.push(c as char),
        }
        i += 1;
    }
    Err("unterminated JSON string".to_string())
}

fn find_top_level_value<'a>(json: &'a str, key: &str) -> Result<&'a str, String> {
    let bytes = json.as_bytes();
    let mut i = skip_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return Err("JSON input must be an object".to_string());
    }
    i += 1;
    let mut found: Option<usize> = None;
    loop {
        i = skip_ws(bytes, i);
        if bytes.get(i) == Some(&b'}') {
            break;
        }
        let (k, next) = parse_string(bytes, i)?;
        i = skip_ws(bytes, next);
        if bytes.get(i) != Some(&b':') {
            return Err("malformed JSON object".to_string());
        }
        i = skip_ws(bytes, i + 1);
        if k == key {
            if found.is_some() {
                return Err(format!("duplicate JSON key '{key}'"));
            }
            found = Some(i);
        }
        i = skip_value(bytes, i)?;
        i = skip_ws(bytes, i);
        match bytes.get(i) {
            Some(&b',') => i += 1,
            Some(&b'}') => break,
            _ => return Err("malformed JSON object".to_string()),
        }
    }
    found
        .map(|idx| &json[idx..])
        .ok_or_else(|| format!("missing JSON key '{key}'"))
}

fn skip_value(bytes: &[u8], i: usize) -> Result<usize, String> {
    let i = skip_ws(bytes, i);
    match bytes.get(i) {
        Some(&b'"') => {
            let (_, next) = parse_string(bytes, i)?;
            Ok(next)
        }
        Some(&b'{') | Some(&b'[') => skip_nested(bytes, i),
        Some(&b't') if bytes.get(i..i + 4) == Some(b"true") => Ok(i + 4),
        Some(&b'f') if bytes.get(i..i + 5) == Some(b"false") => Ok(i + 5),
        Some(&b'n') if bytes.get(i..i + 4) == Some(b"null") => Ok(i + 4),
        Some(c) if c.is_ascii_digit() || *c == b'-' => {
            let mut j = i;
            if bytes[j] == b'-' {
                j += 1;
            }
            if j >= bytes.len() || !bytes[j].is_ascii_digit() {
                return Err("malformed JSON number".to_string());
            }
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            Ok(j)
        }
        _ => Err("malformed JSON value".to_string()),
    }
}

fn skip_nested(bytes: &[u8], start: usize) -> Result<usize, String> {
    let mut i = start;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escape = false;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            if escape {
                escape = false;
            } else if c == b'\\' {
                escape = true;
            } else if c == b'"' {
                in_str = false;
            }
        } else if c == b'"' {
            in_str = true;
        } else if c == b'{' || c == b'[' {
            depth += 1;
        } else if c == b'}' || c == b']' {
            depth -= 1;
            if depth == 0 {
                return Ok(i + 1);
            }
        }
        i += 1;
    }
    Err("unterminated JSON nested value".to_string())
}

/// True when `key` is present at the top level. Parse errors fail closed.
pub fn json_has_key(json: &str, key: &str) -> Result<bool, String> {
    match find_top_level_value(json, key) {
        Ok(_) => Ok(true),
        Err(e) if e.starts_with("missing JSON key") => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn json_req_str(json: &str, key: &str) -> Result<String, String> {
    let val = find_top_level_value(json, key)?;
    if !val.starts_with('"') {
        return Err(format!("'{key}' must be a JSON string"));
    }
    parse_string(val.as_bytes(), 0).map(|(s, _)| s)
}

pub fn json_req_u64(json: &str, key: &str) -> Result<u64, String> {
    let val = find_top_level_value(json, key)?;
    let digits: String = val.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return Err(format!("'{key}' must be a non-negative integer"));
    }
    if let Some(next) = val[digits.len()..].chars().next() {
        if !matches!(next, ',' | '}' | ']' | ' ' | '\t' | '\r' | '\n') {
            return Err(format!("'{key}' must be a non-negative integer"));
        }
    }
    digits
        .parse::<u64>()
        .map_err(|_| format!("'{key}' integer out of u64 range"))
}
