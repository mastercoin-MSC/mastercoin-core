//! `mastercoin-home-demo` — home-services demo CLI (experimental, Signet/regtest only, not audited, no real funds).
//!
//! Issues and transfers transferable warranties, records property title
//! transfers, seals the DCAN anchor payload, and verifies exported
//! attestations offline. State files hold public data only; secret keys are
//! read from files, never from argv, and never printed.

use std::collections::BTreeMap;
use std::path::Path;

use mastercoin_escrow::privacy::fill_os_random;
use mastercoin_escrow::{
    LegalHold, PropertyVault, TitleAttestation, TitleLegalHoldRecord, TitleTransferRecord,
    WarrantyAttestation, WarrantyPassport,
    WarrantyRecord, WarrantyStatus, WarrantyTransferRecord, WARRANTY_PASSPORT_DCAN_PROFILE,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::Network;
use mastercoin_wire::ductor_anchor::{ductor_merkle_root, ductor_profile_digest, DuctorL1Anchor};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;
use mastercoin_wire::tx::Transaction;

const MAX_FILE_BYTES: usize = 1_048_576;

/// Distinct DCAN profile for an anchor whose Merkle tree commits to both
/// the warranty passport chain hashes and the installation record document.
const INSTALLATION_PASSPORT_PROFILE: &str = "mastercoin-installation-passport/v1";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }
    let res = match args[0].as_str() {
        "keygen" => cmd_keygen(&args[1..]),
        "passport-create" => cmd_passport_create(&args[1..]),
        "warranty-issue" => cmd_warranty_issue(&args[1..]),
        "warranty-transfer" => cmd_warranty_transfer(&args[1..]),
        "warranty-claim" => cmd_warranty_claim(&args[1..]),
        "vault-create" => cmd_vault_create(&args[1..]),
        "title-transfer" => cmd_title_transfer(&args[1..]),
        "title-hold" => cmd_title_hold(&args[1..]),
        "anchor-payload" => cmd_anchor_payload(&args[1..]),
        "export" => cmd_export(&args[1..]),
        "verify" => cmd_verify(&args[1..]),
        "verify-title" => cmd_verify_title(&args[1..]),
        other => Err(format!("unknown subcommand '{other}' (run --help)")),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "mastercoin-home-demo — Mastercoin home-services demo (experimental, Signet only, not audited, no real funds)\n\
         \n\
         SUBCOMMANDS:\n\
         \x20 keygen --out FILE\n\
         \x20 passport-create --passport FILE --property-ref REF --owner-pubkey HEX66\n\
         \x20 warranty-issue --passport FILE --issuer-key FILE --warranty-id ID --category C --start UNIX --expires UNIX --transferable true|false --terms-file DOC\n\
         \x20 warranty-transfer --passport FILE --owner-key FILE --new-owner-pubkey HEX66 --sale-unix UNIX\n\
         \x20 warranty-claim --passport FILE --issuer-key FILE --warranty-id ID [--now UNIX]\n\
         \x20 vault-create --vault FILE --vault-id ID --controller-pubkey HEX66\n\
         \x20 title-transfer --vault FILE --controller-key FILE --new-controller HEX66 --price N --sale-unix UNIX\n\
         \x20 title-hold --vault FILE --hold-id ID --reason TEXT --placed-by HEX66 [--placed-unix UNIX]\n\
         \x20 anchor-payload --passport FILE --epoch-seq N [--record-file FILE --record-salt HEX64]\n\
         \x20 export --passport FILE --out FILE\n\
         \x20 export --vault FILE --controller-key FILE --out FILE\n\
         \x20 verify --attestation FILE [--op-return HEX | --anchor-tx HEX | --anchor-payload HEX] [--record-file FILE --record-salt HEX64]\n\
         \x20 verify-title --attestation FILE"
    );
}

// ---------------------------------------------------------------------------
// Minimal JSON (std-only): parser + helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }
    fn as_u64(&self) -> Option<u64> {
        match self {
            Json::Num(n) => n.parse::<u64>().ok(),
            _ => None,
        }
    }
    fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(text: &'a str) -> Result<Json, String> {
        let mut p = Self { bytes: text.as_bytes(), pos: 0, depth: 0 };
        p.skip_ws();
        let v = p.value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing data at byte {}", p.pos));
        }
        Ok(v)
    }
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Result<u8, String> {
        self.bytes.get(self.pos).copied().ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn value(&mut self) -> Result<Json, String> {
        match self.peek()? {
            b'{' => {
                self.depth += 1;
                if self.depth > 64 {
                    return Err("JSON nesting too deep".into());
                }
                self.pos += 1;
                let mut pairs = Vec::new();
                self.skip_ws();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Obj(pairs));
                }
                loop {
                    self.skip_ws();
                    let key = match self.value()? {
                        Json::Str(s) => s,
                        _ => return Err("object key must be a string".into()),
                    };
                    if pairs.iter().any(|(k, _): &(String, Json)| k == &key) {
                        return Err(format!("duplicate JSON object key '{key}'"));
                    }
                    self.skip_ws();
                    if self.peek()? != b':' {
                        return Err("expected ':' in object".into());
                    }
                    self.pos += 1;
                    self.skip_ws();
                    let val = self.value()?;
                    pairs.push((key, val));
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            self.depth -= 1;
                            return Ok(Json::Obj(pairs));
                        }
                        _ => return Err("expected ',' or '}' in object".into()),
                    }
                }
            }
            b'[' => {
                self.depth += 1;
                if self.depth > 64 {
                    return Err("JSON nesting too deep".into());
                }
                self.pos += 1;
                let mut items = Vec::new();
                self.skip_ws();
                if self.peek()? == b']' {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    self.skip_ws();
                    items.push(self.value()?);
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            self.depth -= 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err("expected ',' or ']' in array".into()),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => self.lit("true", Json::Bool(true)),
            b'f' => self.lit("false", Json::Bool(false)),
            b'n' => self.lit("null", Json::Null),
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && matches!(self.bytes[self.pos], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
                {
                    self.pos += 1;
                }
                let s = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid number".to_string())?;
                Ok(Json::Num(s.to_string()))
            }
            c => Err(format!("unexpected character '{}' in JSON", c as char)),
        }
    }
    fn lit(&mut self, word: &str, val: Json) -> Result<Json, String> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(val)
        } else {
            Err(format!("invalid literal, expected '{word}'"))
        }
    }
    fn string(&mut self) -> Result<String, String> {
        // assumes current char is '"'
        self.pos += 1;
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            self.pos += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.peek()?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("truncated \\u escape".into());
                            }
                            let h = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|_| "invalid \\u escape".to_string())?;
                            let cp = u32::from_str_radix(h, 16)
                                .map_err(|_| "invalid \\u escape".to_string())?;
                            self.pos += 4;
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                        _ => return Err("invalid string escape".into()),
                    }
                }
                _ => {
                    // copy the full UTF-8 char
                    let start = self.pos - 1;
                    let mut end = self.pos;
                    while end < self.bytes.len() && (self.bytes[end] & 0xC0) == 0x80 {
                        end += 1;
                    }
                    out.push_str(
                        std::str::from_utf8(&self.bytes[start..end])
                            .map_err(|_| "invalid UTF-8 in string".to_string())?,
                    );
                    self.pos = end;
                }
            }
        }
    }
}

fn esc_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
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

fn q(s: &str) -> String {
    format!("\"{}\"", esc_json(s))
}

// ---------------------------------------------------------------------------
// Flag / file / key helpers
// ---------------------------------------------------------------------------

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    let mut i = 0usize;
    while i < args.len() {
        let key = args[i].as_str();
        if !key.starts_with("--") || !allowed.contains(&key) {
            return Err(format!("unknown or unexpected option '{key}'"));
        }
        if i + 1 >= args.len() {
            return Err(format!("option '{key}' requires a value"));
        }
        if map.insert(key.to_string(), args[i + 1].clone()).is_some() {
            return Err(format!("duplicate option '{key}'"));
        }
        i += 2;
    }
    Ok(map)
}

fn req<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, String> {
    flags.get(name).map(String::as_str).ok_or_else(|| format!("missing required option '{name}'"))
}

fn req_u64(flags: &BTreeMap<String, String>, name: &str) -> Result<u64, String> {
    req(flags, name)?.trim().parse::<u64>().map_err(|_| format!("invalid {name} (expected u64)"))
}

fn opt_u64(flags: &BTreeMap<String, String>, name: &str) -> Result<Option<u64>, String> {
    match flags.get(name) {
        Some(v) => Ok(Some(v.trim().parse::<u64>().map_err(|_| format!("invalid {name}"))?)),
        None => Ok(None),
    }
}

fn read_capped(path: &str) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| format!("read '{path}': {e}"))?;
    let mut data = Vec::new();
    f.take((MAX_FILE_BYTES + 1) as u64).read_to_end(&mut data).map_err(|e| format!("read '{path}': {e}"))?;
    if data.len() > MAX_FILE_BYTES {
        return Err(format!("file '{path}' exceeds {MAX_FILE_BYTES} byte cap"));
    }
    Ok(data)
}

fn read_text(path: &str) -> Result<String, String> {
    String::from_utf8(read_capped(path)?).map_err(|_| format!("file '{path}' is not valid UTF-8"))
}

fn write_file(path: &str, content: &str) -> Result<(), String> {
    std::fs::write(path, content).map_err(|e| format!("write '{path}': {e}"))
}

fn parse_pubkey(s: &str, label: &str) -> Result<[u8; 33], String> {
    let b = hex::decode(s.trim()).map_err(|_| format!("{label} must be 66 hex chars"))?;
    b.try_into().map_err(|_| format!("{label} must be 66 hex chars (33 bytes)"))
}

fn parse_bytes32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let b = hex::decode(s.trim()).map_err(|_| format!("{label} must be 64 hex chars"))?;
    b.try_into().map_err(|_| format!("{label} must be 64 hex chars (32 bytes)"))
}

fn parse_sig(s: &str, label: &str) -> Result<Vec<u8>, String> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    hex::decode(s.trim()).map_err(|_| format!("{label} must be hex"))
}

fn load_secret_key(path: &str) -> Result<SecretKey, String> {
    let text = read_text(path)?;
    let t = text.trim();
    if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        let raw = parse_bytes32(t, "key file")?;
        return SecretKey::from_bytes(raw, Network::Regtest)
            .map_err(|e| format!("invalid secret in key file (value redacted): {e}"));
    }
    SecretKey::from_wif(t).map_err(|_| "invalid WIF in key file (value redacted)".to_string())
}

fn now_unix() -> Result<u64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| format!("system clock error: {e}"))
}

fn json_u64_field(j: &Json, key: &str) -> Result<u64, String> {
    j.get(key).and_then(Json::as_u64).ok_or_else(|| format!("missing or invalid '{key}'"))
}
fn json_str_field(j: &Json, key: &str) -> Result<String, String> {
    j.get(key).and_then(Json::as_str).map(str::to_string).ok_or_else(|| format!("missing or invalid '{key}'"))
}
fn json_u32_field(j: &Json, key: &str) -> Result<u32, String> {
    u32::try_from(json_u64_field(j, key)?).map_err(|_| format!("'{key}' out of range"))
}
fn json_u8_field(j: &Json, key: &str) -> Result<u8, String> {
    u8::try_from(json_u64_field(j, key)?).map_err(|_| format!("'{key}' out of range"))
}
fn json_bool_field(j: &Json, key: &str) -> Result<bool, String> {
    j.get(key).and_then(Json::as_bool).ok_or_else(|| format!("missing or invalid '{key}'"))
}

// ---------------------------------------------------------------------------
// Passport state (public data only + signatures needed for export)
// ---------------------------------------------------------------------------

struct PassportState {
    passport: WarrantyPassport,
    issuer_sigs: BTreeMap<String, Vec<u8>>,
    transfers: Vec<WarrantyTransferRecord>,
}

fn passport_to_json(st: &PassportState) -> String {
    let p = &st.passport;
    let mut warranties = String::new();
    for (i, w) in p.warranties.values().enumerate() {
        if i > 0 {
            warranties.push(',');
        }
        let sig = st.issuer_sigs.get(&w.warranty_id).map(|s| hex::encode(&(s))).unwrap_or_default();
        warranties.push_str(&format!(
            "{{\"warranty_id\":{},\"category\":{},\"issuer_pubkey\":{},\"start_unix\":{},\"expires_unix\":{},\"transferable\":{},\"coverage_terms_digest\":{},\"status\":{},\"claims_fulfilled\":{},\"issuer_sig\":{}}}",
            q(&w.warranty_id),
            q(&w.category),
            q(&hex::encode(&(w.issuer_pubkey))),
            w.start_unix,
            w.expires_unix,
            w.transferable,
            q(&hex::encode(&(w.coverage_terms_digest))),
            q(w.status.as_str()),
            w.claims_fulfilled,
            q(&sig),
        ));
    }
    let mut transfers = String::new();
    for (i, t) in st.transfers.iter().enumerate() {
        if i > 0 {
            transfers.push(',');
        }
        transfers.push_str(&format!(
            "{{\"from_pubkey\":{},\"to_pubkey\":{},\"sale_unix\":{},\"owner_sig\":{}}}",
            q(&hex::encode(&(t.from_pubkey))),
            q(&hex::encode(&(t.to_pubkey))),
            t.sale_unix,
            q(&hex::encode(&t.owner_sig)),
        ));
    }
    let chain: Vec<String> = p.chain_hashes.iter().map(|h| q(h)).collect();
    let mut events = String::new();
    for (i, ev) in p.chain_events.iter().enumerate() {
        if i > 0 { events.push(','); }
        events.push_str(&format!("{{\"event_id\":{},\"kind\":{},\"recorded_unix\":{},\"sig\":{}}}", q(&ev.event_id), q(&ev.kind), ev.recorded_unix, q(&hex::encode(&ev.sig))));
    }
    format!(
        "{{\"v\":1,\"kind\":\"warranty-passport\",\"property_ref\":{},\"genesis_owner_pubkey\":{},\"owner_pubkey\":{},\"transfer_count\":{},\"warranties\":[{}],\"transfers\":[{}],\"chain_hashes\":[{}],\"chain_events\":[{}]}}",
        q(&p.property_vault_id),
        q(&hex::encode(&(p.genesis_owner_pubkey))),
        q(&hex::encode(&(p.current_owner_pubkey))),
        p.transfer_count,
        warranties,
        transfers,
        chain.join(","),
        events,
    )
}

fn passport_from_json(text: &str) -> Result<PassportState, String> {
    let j = JsonParser::parse(text).map_err(|e| format!("invalid passport JSON: {e}"))?;
    let property_ref = json_str_field(&j, "property_ref")?;
    let owner = parse_pubkey(&json_str_field(&j, "owner_pubkey")?, "owner_pubkey")?;
    let transfer_count = json_u32_field(&j, "transfer_count")?;
    let mut warranties = BTreeMap::new();
    let mut issuer_sigs = BTreeMap::new();
    for wj in j.get("warranties").and_then(Json::as_arr).ok_or("missing 'warranties'")? {
        let wid = json_str_field(wj, "warranty_id")?;
        let sig = parse_sig(&json_str_field(wj, "issuer_sig").unwrap_or_default(), "issuer_sig")?;
        if !sig.is_empty() {
            issuer_sigs.insert(wid.clone(), sig);
        }
        warranties.insert(
            wid.clone(),
            WarrantyRecord {
                warranty_id: wid,
                category: json_str_field(wj, "category")?,
                issuer_pubkey: parse_pubkey(&json_str_field(wj, "issuer_pubkey")?, "issuer_pubkey")?,
                start_unix: json_u64_field(wj, "start_unix")?,
                expires_unix: json_u64_field(wj, "expires_unix")?,
                transferable: json_bool_field(wj, "transferable")?,
                coverage_terms_digest: parse_bytes32(
                    &json_str_field(wj, "coverage_terms_digest")?,
                    "coverage_terms_digest",
                )?,
                status: WarrantyStatus::parse(&json_str_field(wj, "status")?)
                    .map_err(|e| e.to_string())?,
                claims_fulfilled: json_u32_field(wj, "claims_fulfilled")?,
            },
        );
    }
    let mut transfers = Vec::new();
    for tj in j.get("transfers").and_then(Json::as_arr).ok_or("missing 'transfers'")? {
        transfers.push(WarrantyTransferRecord {
            from_pubkey: parse_pubkey(&json_str_field(tj, "from_pubkey")?, "from_pubkey")?,
            to_pubkey: parse_pubkey(&json_str_field(tj, "to_pubkey")?, "to_pubkey")?,
            sale_unix: json_u64_field(tj, "sale_unix")?,
            owner_sig: parse_sig(&json_str_field(tj, "owner_sig")?, "owner_sig")?,
        });
    }
    let mut chain_hashes = Vec::new();
    for hj in j.get("chain_hashes").and_then(Json::as_arr).ok_or("missing 'chain_hashes'")? {
        chain_hashes.push(hj.as_str().ok_or("chain_hashes must be strings")?.to_string());
    }
    let genesis_owner = match j.get("genesis_owner_pubkey") {
        Some(v) => parse_pubkey(v.as_str().ok_or("genesis_owner_pubkey must be string")?, "genesis_owner_pubkey")?,
        None => owner,
    };
    let mut chain_events = Vec::new();
    if let Some(arr) = j.get("chain_events").and_then(Json::as_arr) {
        for evj in arr {
            chain_events.push(mastercoin_escrow::WarrantyChainEvent {
                event_id: json_str_field(evj, "event_id")?,
                kind: json_str_field(evj, "kind")?,
                recorded_unix: json_u64_field(evj, "recorded_unix")?,
                sig: parse_sig(&json_str_field(evj, "sig").unwrap_or_default(), "sig")?,
            });
        }
    }
    Ok(PassportState {
        passport: WarrantyPassport {
            property_vault_id: property_ref,
            genesis_owner_pubkey: genesis_owner,
            current_owner_pubkey: owner,
            transfer_count,
            warranties,
            chain_hashes,
            chain_events,
        },
        issuer_sigs,
        transfers,
    })
}

fn load_passport(path: &str) -> Result<PassportState, String> {
    if !Path::new(path).exists() {
        return Err(format!(
            "passport file '{path}' not found (run passport-create first)"
        ));
    }
    passport_from_json(&read_text(path)?)
}

fn save_passport(path: &str, st: &PassportState) -> Result<(), String> {
    write_file(path, &format!("{}\n", passport_to_json(st)))
}

// ---------------------------------------------------------------------------
// Vault state (public data only)
// ---------------------------------------------------------------------------

struct VaultTransfer {
    from_pubkey: [u8; 33],
    to_pubkey: [u8; 33],
    price: u64,
    sale_unix: u64,
    digest: [u8; 32],
    sig: Vec<u8>,
}

struct VaultState {
    vault_id: String,
    genesis_controller: [u8; 33],
    controller: [u8; 33],
    prior: Vec<[u8; 33]>,
    recovery: Vec<[u8; 33]>,
    holds: Vec<LegalHold>,
    transfers: Vec<VaultTransfer>,
    last_digest: [u8; 32],
}

impl VaultState {
    fn to_vault(&self) -> Result<PropertyVault, String> {
        let mut v = PropertyVault::enroll(self.vault_id.clone(), self.controller, self.recovery.clone())
            .map_err(|e| e.to_string())?;
        v.prior_controllers = self.prior.clone();
        for h in &self.holds {
            v.place_legal_hold(h.clone()).map_err(|e| e.to_string())?;
        }
        Ok(v)
    }
    fn legal_hold_active(&self) -> bool {
        !self.holds.is_empty()
    }
}

fn vault_to_json(st: &VaultState) -> String {
    let prior: Vec<String> = st.prior.iter().map(|k| q(&hex::encode(k))).collect();
    let recovery: Vec<String> = st.recovery.iter().map(|k| q(&hex::encode(k))).collect();
    let mut holds = String::new();
    for (i, h) in st.holds.iter().enumerate() {
        if i > 0 {
            holds.push(',');
        }
        holds.push_str(&format!(
            "{{\"hold_id\":{},\"placed_by\":{},\"reason\":{},\"placed_unix\":{}}}",
            q(&h.hold_id),
            q(&hex::encode(&(h.placed_by))),
            q(&h.reason),
            h.placed_unix,
        ));
    }
    let mut transfers = String::new();
    for (i, t) in st.transfers.iter().enumerate() {
        if i > 0 {
            transfers.push(',');
        }
        transfers.push_str(&format!(
            "{{\"from_pubkey\":{},\"to_pubkey\":{},\"price\":{},\"sale_unix\":{},\"digest\":{},\"sig\":{}}}",
            q(&hex::encode(&(t.from_pubkey))),
            q(&hex::encode(&(t.to_pubkey))),
            t.price,
            t.sale_unix,
            q(&hex::encode(&(t.digest))),
            q(&hex::encode(&t.sig)),
        ));
    }
    format!(
        "{{\"v\":1,\"kind\":\"property-vault\",\"vault_id\":{},\"genesis_controller_pubkey\":{},\"controller_pubkey\":{},\"prior_controllers\":[{}],\"recovery_recipients\":[{}],\"legal_holds\":[{}],\"transfers\":[{}],\"last_event_digest\":{}}}",
        q(&st.vault_id),
        q(&hex::encode(&(st.genesis_controller))),
        q(&hex::encode(&(st.controller))),
        prior.join(","),
        recovery.join(","),
        holds,
        transfers,
        q(&hex::encode(&(st.last_digest))),
    )
}

fn vault_from_json(text: &str) -> Result<VaultState, String> {
    let j = JsonParser::parse(text).map_err(|e| format!("invalid vault JSON: {e}"))?;
    let mut prior = Vec::new();
    for pj in j.get("prior_controllers").and_then(Json::as_arr).ok_or("missing 'prior_controllers'")? {
        prior.push(parse_pubkey(pj.as_str().ok_or("prior_controllers must be strings")?, "prior_controllers")?);
    }
    let mut recovery = Vec::new();
    if let Some(arr) = j.get("recovery_recipients").and_then(Json::as_arr) {
        for pj in arr {
            recovery.push(parse_pubkey(pj.as_str().ok_or("recovery must be strings")?, "recovery_recipients")?);
        }
    }
    let mut holds = Vec::new();
    for hj in j.get("legal_holds").and_then(Json::as_arr).ok_or("missing 'legal_holds'")? {
        holds.push(LegalHold {
            hold_id: json_str_field(hj, "hold_id")?,
            placed_by: parse_pubkey(&json_str_field(hj, "placed_by")?, "placed_by")?,
            reason: json_str_field(hj, "reason")?,
            placed_unix: json_u64_field(hj, "placed_unix")?,
        });
    }
    let mut transfers = Vec::new();
    for tj in j.get("transfers").and_then(Json::as_arr).ok_or("missing 'transfers'")? {
        transfers.push(VaultTransfer {
            from_pubkey: parse_pubkey(&json_str_field(tj, "from_pubkey")?, "from_pubkey")?,
            to_pubkey: parse_pubkey(&json_str_field(tj, "to_pubkey")?, "to_pubkey")?,
            price: json_u64_field(tj, "price")?,
            sale_unix: json_u64_field(tj, "sale_unix")?,
            digest: parse_bytes32(&json_str_field(tj, "digest")?, "digest")?,
            sig: parse_sig(&json_str_field(tj, "sig")?, "sig")?,
        });
    }
    let controller = parse_pubkey(&json_str_field(&j, "controller_pubkey")?, "controller_pubkey")?;
    let genesis_controller = match j.get("genesis_controller_pubkey") {
        Some(v) => parse_pubkey(v.as_str().ok_or("genesis_controller_pubkey must be string")?, "genesis_controller_pubkey")?,
        None => if transfers.is_empty() { controller } else { transfers[0].from_pubkey },
    };
    Ok(VaultState {
        vault_id: json_str_field(&j, "vault_id")?,
        genesis_controller,
        controller,
        prior,
        recovery,
        holds,
        transfers,
        last_digest: parse_bytes32(&json_str_field(&j, "last_event_digest")?, "last_event_digest")?,
    })
}

fn load_vault(path: &str) -> Result<VaultState, String> {
    if !Path::new(path).exists() {
        return Err(format!("vault file '{path}' not found (run vault-create first)"));
    }
    vault_from_json(&read_text(path)?)
}

fn save_vault(path: &str, st: &VaultState) -> Result<(), String> {
    write_file(path, &format!("{}\n", vault_to_json(st)))
}

// ---------------------------------------------------------------------------
// Subcommands
// ---------------------------------------------------------------------------

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--out"])?;
    let out = req(&flags, "--out")?;
    let mut sk: Option<SecretKey> = None;
    for _ in 0..16 {
        let mut raw = [0u8; 32];
        fill_os_random(&mut raw)?;
        if let Ok(k) = SecretKey::from_bytes(raw, Network::Regtest) {
            sk = Some(k);
            break;
        }
    }
    let sk = sk.ok_or("CSPRNG failed to produce a valid secp256k1 scalar")?;
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(out).map_err(|e| format!("write '{out}': {e}"))?;
        f.write_all(format!("{}\n", sk.to_wif()).as_bytes()).map_err(|e| format!("write '{out}': {e}"))?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o600));
    }
    println!("{}", hex::encode(&(sk.compressed_pubkey())));
    Ok(())
}

fn cmd_passport_create(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--passport", "--property-ref", "--owner-pubkey"])?;
    let path = req(&flags, "--passport")?;
    if Path::new(path).exists() {
        return Err(format!("passport file '{path}' already exists"));
    }
    let owner = parse_pubkey(req(&flags, "--owner-pubkey")?, "--owner-pubkey")?;
    let passport = WarrantyPassport::new(req(&flags, "--property-ref")?, owner).map_err(|e| e.to_string())?;
    let st = PassportState { passport, issuer_sigs: BTreeMap::new(), transfers: Vec::new() };
    save_passport(path, &st)?;
    println!("{{\"status\":\"created\",\"property_ref\":{},\"owner_pubkey\":{}}}", q(&st.passport.property_vault_id), q(&hex::encode(&(st.passport.current_owner_pubkey))));
    Ok(())
}

fn cmd_warranty_issue(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &["--passport", "--issuer-key", "--warranty-id", "--category", "--start", "--expires", "--transferable", "--terms-file"],
    )?;
    let path = req(&flags, "--passport")?;
    let mut st = load_passport(path)?;
    let issuer_sk = load_secret_key(req(&flags, "--issuer-key")?)?;
    let doc = read_capped(req(&flags, "--terms-file")?)?;
    let digest = sha256(&doc);
    let transferable = match req(&flags, "--transferable")?.trim() {
        "true" => true,
        "false" => false,
        other => return Err(format!("invalid --transferable '{other}' (use true or false)")),
    };
    let warranty_id = req(&flags, "--warranty-id")?.to_string();
    let (d, sig) = st
        .passport
        .register_warranty_signed(
            &issuer_sk,
            warranty_id.clone(),
            req(&flags, "--category")?,
            req_u64(&flags, "--start")?,
            req_u64(&flags, "--expires")?,
            transferable,
            digest,
        )
        .map_err(|e| e.to_string())?;
    st.issuer_sigs.insert(warranty_id.clone(), sig);
    save_passport(path, &st)?;
    println!(
        "{{\"status\":\"issued\",\"warranty_id\":{},\"digest\":{},\"coverage_terms_digest\":{}}}",
        q(&warranty_id),
        q(&hex::encode(&(d))),
        q(&hex::encode(&(digest))),
    );
    Ok(())
}

fn cmd_warranty_transfer(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--passport", "--owner-key", "--new-owner-pubkey", "--sale-unix"])?;
    let path = req(&flags, "--passport")?;
    let mut st = load_passport(path)?;
    let owner_sk = load_secret_key(req(&flags, "--owner-key")?)?;
    let from = st.passport.current_owner_pubkey;
    let new_owner = parse_pubkey(req(&flags, "--new-owner-pubkey")?, "--new-owner-pubkey")?;
    let sale_unix = req_u64(&flags, "--sale-unix")?;
    let (transferred, voided, _d, sig) = st
        .passport
        .transfer_to_new_owner_signed(&owner_sk, new_owner, sale_unix)
        .map_err(|e| e.to_string())?;
    st.transfers.push(WarrantyTransferRecord { from_pubkey: from, to_pubkey: new_owner, sale_unix, owner_sig: sig });
    save_passport(path, &st)?;
    println!("{{\"status\":\"transferred\",\"transferred\":{transferred},\"voided\":{voided},\"new_owner_pubkey\":{}}}", q(&hex::encode(&(new_owner))));
    Ok(())
}

fn cmd_warranty_claim(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--passport", "--issuer-key", "--warranty-id", "--now"])?;
    let path = req(&flags, "--passport")?;
    let mut st = load_passport(path)?;
    let issuer_sk = load_secret_key(req(&flags, "--issuer-key")?)?;
    let now = match opt_u64(&flags, "--now")? {
        Some(n) => n,
        None => now_unix()?,
    };
    st.passport
        .record_claim_fulfilled(&issuer_sk, req(&flags, "--warranty-id")?, now)
        .map_err(|e| e.to_string())?;
    save_passport(path, &st)?;
    println!("{{\"status\":\"claim_recorded\",\"warranty_id\":{}}}", q(req(&flags, "--warranty-id")?));
    Ok(())
}

fn cmd_vault_create(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--vault", "--vault-id", "--controller-pubkey"])?;
    let path = req(&flags, "--vault")?;
    if Path::new(path).exists() {
        return Err(format!("vault file '{path}' already exists"));
    }
    let controller = parse_pubkey(req(&flags, "--controller-pubkey")?, "--controller-pubkey")?;
    // validate via the library constructor
    let _ = PropertyVault::enroll(req(&flags, "--vault-id")?, controller, Vec::new()).map_err(|e| e.to_string())?;
    let st = VaultState {
        vault_id: req(&flags, "--vault-id")?.to_string(),
        genesis_controller: controller,
        controller,
        prior: Vec::new(),
        recovery: Vec::new(),
        holds: Vec::new(),
        transfers: Vec::new(),
        last_digest: [0u8; 32],
    };
    save_vault(path, &st)?;
    println!("{{\"status\":\"created\",\"vault_id\":{},\"controller_pubkey\":{}}}", q(&st.vault_id), q(&hex::encode(&(st.controller))));
    Ok(())
}

fn cmd_title_transfer(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--vault", "--controller-key", "--new-controller", "--price", "--sale-unix"])?;
    let path = req(&flags, "--vault")?;
    let mut st = load_vault(path)?;
    let seller_sk = load_secret_key(req(&flags, "--controller-key")?)?;
    let new_controller = parse_pubkey(req(&flags, "--new-controller")?, "--new-controller")?;
    let price = req_u64(&flags, "--price")?;
    let sale_unix = req_u64(&flags, "--sale-unix")?;
    let from = st.controller;
    let mut vault = st.to_vault()?;
    let (digest, sig) = vault
        .transfer_sale_signed(&seller_sk, new_controller, price, sale_unix)
        .map_err(|e| e.to_string())?;
    st.prior.push(from);
    st.controller = new_controller;
    st.last_digest = digest;
    st.transfers.push(VaultTransfer { from_pubkey: from, to_pubkey: new_controller, price, sale_unix, digest, sig });
    save_vault(path, &st)?;
    println!(
        "{{\"status\":\"title_transferred\",\"digest\":{},\"new_controller\":{}}}",
        q(&hex::encode(&(digest))),
        q(&hex::encode(&(new_controller))),
    );
    Ok(())
}

fn cmd_title_hold(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--vault", "--hold-id", "--reason", "--placed-by", "--placed-unix"])?;
    let path = req(&flags, "--vault")?;
    let mut st = load_vault(path)?;
    let placed_unix = match opt_u64(&flags, "--placed-unix")? {
        Some(n) => n,
        None => now_unix()?,
    };
    let hold = LegalHold {
        hold_id: req(&flags, "--hold-id")?.to_string(),
        placed_by: parse_pubkey(req(&flags, "--placed-by")?, "--placed-by")?,
        reason: req(&flags, "--reason")?.to_string(),
        placed_unix,
    };
    let mut vault = st.to_vault()?;
    vault.place_legal_hold(hold.clone()).map_err(|e| e.to_string())?;
    st.holds.push(hold);
    save_vault(path, &st)?;
    println!("{{\"status\":\"legal_hold_placed\",\"hold_id\":{}}}", q(req(&flags, "--hold-id")?));
    Ok(())
}

/// Domain-separated document commitment, byte-for-byte with
/// `doc_vault_anchor.py`: SHA-256("mastercoin-doc-vault/v1" || 0x00 ||
/// SHA-256(record bytes) || salt[32]). Returns (file_sha256_hex, commitment_hex).
fn document_commitment(record_path: &str, salt_hex: &str) -> Result<(String, String), String> {
    let salt = parse_bytes32(salt_hex.trim(), "--record-salt")?;
    let bytes = read_capped(record_path)?;
    let file_sha = sha256(&bytes);
    let mut pre = Vec::with_capacity(24 + 1 + 32 + 32);
    pre.extend_from_slice(b"mastercoin-doc-vault/v1");
    pre.push(0);
    pre.extend_from_slice(&file_sha);
    pre.extend_from_slice(&salt);
    Ok((hex::encode(&file_sha), hex::encode(&sha256(&pre))))
}

fn record_args<'a>(flags: &'a BTreeMap<String, String>) -> Result<Option<(&'a str, &'a str)>, String> {
    match (flags.get("--record-file"), flags.get("--record-salt")) {
        (Some(f), Some(s)) => Ok(Some((f.as_str(), s.as_str()))),
        (None, None) => Ok(None),
        _ => Err("specify both --record-file and --record-salt (or neither)".into()),
    }
}

/// Combined anchor: Merkle tree over the passport chain hashes plus the
/// document commitment as the final leaf, under the installation profile.
/// With no warranties the tree has the single document leaf, so a newly
/// created installation can be anchored before any warranty is issued.
fn combined_anchor(
    chain_hashes: &[String],
    epoch_seq: u64,
    record_path: &str,
    salt_hex: &str,
) -> Result<(DuctorL1Anchor, String, String), String> {
    let (file_sha, commitment) = document_commitment(record_path, salt_hex)?;
    let mut leaves: Vec<String> = chain_hashes.to_vec();
    leaves.push(commitment.clone());
    let refs: Vec<&str> = leaves.iter().map(String::as_str).collect();
    let root = ductor_merkle_root(&refs).map_err(|e| e.to_string())?;
    let anchor = DuctorL1Anchor {
        epoch_seq,
        entry_count: leaves.len() as u32,
        merkle_root: root,
        profile_digest: ductor_profile_digest(INSTALLATION_PASSPORT_PROFILE),
    };
    anchor.validate().map_err(|e| e.to_string())?;
    Ok((anchor, file_sha, commitment))
}

fn cmd_anchor_payload(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--passport", "--epoch-seq", "--record-file", "--record-salt"])?;
    let st = load_passport(req(&flags, "--passport")?)?;
    let epoch_seq = req_u64(&flags, "--epoch-seq")?;
    let (anchor, profile, doc) = match record_args(&flags)? {
        Some((file, salt)) => {
            let (a, file_sha, commitment) = combined_anchor(&st.passport.chain_hashes, epoch_seq, file, salt)?;
            (a, INSTALLATION_PASSPORT_PROFILE, Some((file_sha, commitment)))
        }
        None => (st.passport.seal_dcan_anchor(epoch_seq).map_err(|e| e.to_string())?,
                 WARRANTY_PASSPORT_DCAN_PROFILE, None),
    };
    let payload = anchor.encode().map_err(|e| e.to_string())?;
    let op_return = anchor.to_op_return_script().map_err(|e| e.to_string())?;
    let doc_json = match &doc {
        Some((file_sha, commitment)) => format!(
            ",\"record_file_sha256\":{},\"document_commitment\":{}",
            q(file_sha), q(commitment)),
        None => String::new(),
    };
    println!(
        "{{\"epoch_seq\":{},\"entry_count\":{},\"merkle_root\":{},\"profile\":{},\"profile_digest\":{},\"dcan_payload_hex\":{},\"op_return_hex\":{},\"mastercoin_tx_args\":{}{}}}",
        anchor.epoch_seq,
        anchor.entry_count,
        q(&hex::encode(&(anchor.merkle_root))),
        q(profile),
        q(&hex::encode(&(anchor.profile_digest))),
        q(&hex::encode(&payload)),
        q(&hex::encode(&op_return)),
        q(&format!(
            "mastercoin-tx build-ductor-anchor --epoch-seq {} --entry-count {} --merkle-root {} --profile {}",
            anchor.epoch_seq,
            anchor.entry_count,
            hex::encode(&(anchor.merkle_root)),
            profile,
        )),
        doc_json,
    );
    Ok(())
}

fn attestation_to_json(a: &WarrantyAttestation) -> String {
    let mut warranties = String::new();
    for (i, w) in a.warranties.iter().enumerate() {
        if i > 0 {
            warranties.push(',');
        }
        warranties.push_str(&format!(
            "{{\"warranty_id\":{},\"category\":{},\"issuer_pubkey\":{},\"start_unix\":{},\"expires_unix\":{},\"transferable\":{},\"coverage_terms_digest\":{},\"status\":{},\"claims_fulfilled\":{},\"issuer_sig\":{}}}",
            q(&w.warranty_id),
            q(&w.category),
            q(&hex::encode(&(w.issuer_pubkey))),
            w.start_unix,
            w.expires_unix,
            w.transferable,
            q(&hex::encode(&(w.coverage_terms_digest))),
            q(w.status.as_str()),
            w.claims_fulfilled,
            q(&hex::encode(&w.issuer_sig)),
        ));
    }
    let mut transfers = String::new();
    for (i, t) in a.transfers.iter().enumerate() {
        if i > 0 {
            transfers.push(',');
        }
        transfers.push_str(&format!(
            "{{\"from_pubkey\":{},\"to_pubkey\":{},\"sale_unix\":{},\"owner_sig\":{}}}",
            q(&hex::encode(&(t.from_pubkey))),
            q(&hex::encode(&(t.to_pubkey))),
            t.sale_unix,
            q(&hex::encode(&t.owner_sig)),
        ));
    }
    let chain: Vec<String> = a.chain_hashes.iter().map(|h| q(h)).collect();
    let mut events = String::new();
    for (i, ev) in a.chain_events.iter().enumerate() {
        if i > 0 { events.push(','); }
        events.push_str(&format!("{{\"event_id\":{},\"kind\":{},\"recorded_unix\":{},\"sig\":{}}}", q(&ev.event_id), q(&ev.kind), ev.recorded_unix, q(&hex::encode(&ev.sig))));
    }
    format!(
        "{{\"v\":1,\"property_ref\":{},\"genesis_owner_pubkey\":{},\"owner_pubkey\":{},\"warranties\":[{}],\"transfers\":[{}],\"chain_hashes\":[{}],\"chain_events\":[{}]}}",
        q(&a.property_ref),
        q(&hex::encode(&(a.genesis_owner_pubkey))),
        q(&hex::encode(&(a.owner_pubkey))),
        warranties,
        transfers,
        chain.join(","),
        events,
    )
}

fn attestation_from_json(text: &str) -> Result<WarrantyAttestation, String> {
    let j = JsonParser::parse(text).map_err(|e| format!("invalid attestation JSON: {e}"))?;
    let v = json_u8_field(&j, "v")?;
    let mut warranties = Vec::new();
    for wj in j.get("warranties").and_then(Json::as_arr).ok_or("missing 'warranties'")? {
        warranties.push(mastercoin_escrow::WarrantyAttestationEntry {
            warranty_id: json_str_field(wj, "warranty_id")?,
            category: json_str_field(wj, "category")?,
            issuer_pubkey: parse_pubkey(&json_str_field(wj, "issuer_pubkey")?, "issuer_pubkey")?,
            start_unix: json_u64_field(wj, "start_unix")?,
            expires_unix: json_u64_field(wj, "expires_unix")?,
            transferable: json_bool_field(wj, "transferable")?,
            coverage_terms_digest: parse_bytes32(&json_str_field(wj, "coverage_terms_digest")?, "coverage_terms_digest")?,
            status: WarrantyStatus::parse(&json_str_field(wj, "status")?).map_err(|e| e.to_string())?,
            claims_fulfilled: json_u32_field(wj, "claims_fulfilled")?,
            issuer_sig: parse_sig(&json_str_field(wj, "issuer_sig")?, "issuer_sig")?,
        });
    }
    let mut transfers = Vec::new();
    for tj in j.get("transfers").and_then(Json::as_arr).ok_or("missing 'transfers'")? {
        transfers.push(WarrantyTransferRecord {
            from_pubkey: parse_pubkey(&json_str_field(tj, "from_pubkey")?, "from_pubkey")?,
            to_pubkey: parse_pubkey(&json_str_field(tj, "to_pubkey")?, "to_pubkey")?,
            sale_unix: json_u64_field(tj, "sale_unix")?,
            owner_sig: parse_sig(&json_str_field(tj, "owner_sig")?, "owner_sig")?,
        });
    }
    let mut chain_hashes = Vec::new();
    for hj in j.get("chain_hashes").and_then(Json::as_arr).ok_or("missing 'chain_hashes'")? {
        chain_hashes.push(hj.as_str().ok_or("chain_hashes must be strings")?.to_string());
    }
    let mut chain_events = Vec::new();
    for evj in j.get("chain_events").and_then(Json::as_arr).ok_or("missing 'chain_events'")? {
        chain_events.push(mastercoin_escrow::WarrantyChainEvent {
            event_id: json_str_field(evj, "event_id")?,
            kind: json_str_field(evj, "kind")?,
            recorded_unix: json_u64_field(evj, "recorded_unix")?,
            sig: parse_sig(&json_str_field(evj, "sig").unwrap_or_default(), "sig")?,
        });
    }
    Ok(WarrantyAttestation {
        v,
        property_ref: json_str_field(&j, "property_ref")?,
        genesis_owner_pubkey: parse_pubkey(&json_str_field(&j, "genesis_owner_pubkey")?, "genesis_owner_pubkey")?,
        owner_pubkey: parse_pubkey(&json_str_field(&j, "owner_pubkey")?, "owner_pubkey")?,
        warranties,
        transfers,
        chain_hashes,
        chain_events,
    })
}

fn title_to_json(a: &TitleAttestation) -> String {
    let mut transfers = String::new();
    for (i, t) in a.transfers.iter().enumerate() {
        if i > 0 { transfers.push(','); }
        transfers.push_str(&format!("{{\"from_pubkey\":{},\"to_pubkey\":{},\"price\":{},\"sale_unix\":{},\"sig\":{}}}", q(&hex::encode(&(t.from_pubkey))), q(&hex::encode(&(t.to_pubkey))), t.price, t.sale_unix, q(&hex::encode(&t.sig))));
    }
    let mut holds = String::new();
    for (i, h) in a.legal_holds.iter().enumerate() {
        if i > 0 { holds.push(','); }
        holds.push_str(&format!("{{\"hold_id\":{},\"placed_by\":{},\"reason\":{},\"placed_unix\":{}}}", q(&h.hold_id), q(&hex::encode(&(h.placed_by))), q(&h.reason), h.placed_unix));
    }
    format!(
        "{{\"v\":1,\"property_ref\":{},\"genesis_controller_pubkey\":{},\"controller_pubkey\":{},\"transfer_count\":{},\"legal_hold\":{},\"last_event_digest\":{},\"controller_sig\":{},\"transfers\":[{}],\"legal_holds\":[{}]}}",
        q(&a.property_ref),
        q(&hex::encode(&(a.genesis_controller_pubkey))),
        q(&hex::encode(&(a.controller_pubkey))),
        a.transfer_count,
        a.legal_hold,
        q(&hex::encode(&(a.last_event_digest))),
        q(&hex::encode(&a.controller_sig)),
        transfers,
        holds,
    )
}

fn title_from_json(text: &str) -> Result<TitleAttestation, String> {
    let j = JsonParser::parse(text).map_err(|e| format!("invalid title attestation JSON: {e}"))?;
    let mut transfers = Vec::new();
    for tj in j.get("transfers").and_then(Json::as_arr).ok_or("missing 'transfers'")? {
        transfers.push(TitleTransferRecord {
            from_pubkey: parse_pubkey(&json_str_field(tj, "from_pubkey")?, "from_pubkey")?,
            to_pubkey: parse_pubkey(&json_str_field(tj, "to_pubkey")?, "to_pubkey")?,
            price: json_u64_field(tj, "price")?,
            sale_unix: json_u64_field(tj, "sale_unix")?,
            sig: parse_sig(&json_str_field(tj, "sig")?, "sig")?,
        });
    }
    let mut legal_holds = Vec::new();
    for hj in j.get("legal_holds").and_then(Json::as_arr).ok_or("missing 'legal_holds'")? {
        legal_holds.push(TitleLegalHoldRecord {
            hold_id: json_str_field(hj, "hold_id")?,
            placed_by: parse_pubkey(&json_str_field(hj, "placed_by")?, "placed_by")?,
            reason: json_str_field(hj, "reason")?,
            placed_unix: json_u64_field(hj, "placed_unix")?,
        });
    }
    Ok(TitleAttestation {
        v: json_u8_field(&j, "v")?,
        property_ref: json_str_field(&j, "property_ref")?,
        genesis_controller_pubkey: parse_pubkey(&json_str_field(&j, "genesis_controller_pubkey")?, "genesis_controller_pubkey")?,
        controller_pubkey: parse_pubkey(&json_str_field(&j, "controller_pubkey")?, "controller_pubkey")?,
        transfer_count: json_u32_field(&j, "transfer_count")?,
        legal_hold: json_bool_field(&j, "legal_hold")?,
        last_event_digest: parse_bytes32(&json_str_field(&j, "last_event_digest")?, "last_event_digest")?,
        controller_sig: parse_sig(&json_str_field(&j, "controller_sig")?, "controller_sig")?,
        transfers,
        legal_holds,
    })
}

fn cmd_export(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--passport", "--vault", "--controller-key", "--out"])?;
    let out = req(&flags, "--out")?;
    match (flags.get("--passport"), flags.get("--vault")) {
        (Some(p), None) => {
            let st = load_passport(p)?;
            let att = WarrantyAttestation::build(&st.passport, &st.issuer_sigs, &st.transfers)
                .map_err(|e| e.to_string())?;
            att.verify(None).map_err(|e| format!("export would not verify: {e}"))?;
            write_file(out, &format!("{}\n", attestation_to_json(&att)))?;
            println!("{{\"status\":\"exported\",\"kind\":\"warranty\",\"out\":{}}}", q(out));
            Ok(())
        }
        (None, Some(vp)) => {
            let st = load_vault(vp)?;
            let key_path = req(&flags, "--controller-key")
                .map_err(|_| "export --vault requires --controller-key FILE".to_string())?;
            let controller_sk = load_secret_key(key_path)?;
            if controller_sk.compressed_pubkey() != st.controller {
                return Err("controller key does not match vault controller".into());
            }
            let att = TitleAttestation::signed(
                &controller_sk,
                st.vault_id.clone(),
                st.genesis_controller,
                u32::try_from(st.transfers.len()).map_err(|_| "too many transfers".to_string())?,
                st.legal_hold_active(),
                st.last_digest,
                st.transfers.iter().map(|t| TitleTransferRecord { from_pubkey: t.from_pubkey, to_pubkey: t.to_pubkey, price: t.price, sale_unix: t.sale_unix, sig: t.sig.clone() }).collect(),
                st.holds.iter().map(|h| TitleLegalHoldRecord { hold_id: h.hold_id.clone(), placed_by: h.placed_by, reason: h.reason.clone(), placed_unix: h.placed_unix }).collect(),
            );
            att.verify().map_err(|e| format!("export would not verify: {e}"))?;
            write_file(out, &format!("{}\n", title_to_json(&att)))?;
            println!("{{\"status\":\"exported\",\"kind\":\"title\",\"out\":{}}}", q(out));
            Ok(())
        }
        _ => Err("specify exactly one of --passport or --vault".into()),
    }
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--attestation", "--op-return", "--anchor-tx", "--anchor-payload", "--record-file", "--record-salt"])?;
    let text = read_text(req(&flags, "--attestation")?)?;
    let att = attestation_from_json(&text)?;
    let anchor = match (
        flags.get("--op-return"),
        flags.get("--anchor-tx"),
        flags.get("--anchor-payload"),
    ) {
        (Some(s), None, None) => {
            let script = hex::decode(s.trim()).map_err(|_| "invalid --op-return hex".to_string())?;
            Some(DuctorL1Anchor::from_op_return_script(&script).map_err(|e| format!("invalid OP_RETURN anchor: {e}"))?)
        }
        (None, Some(s), None) => {
            let raw = hex::decode(s.trim()).map_err(|_| "invalid --anchor-tx hex".to_string())?;
            let tx = Transaction::deserialize(&raw).map_err(|e| format!("invalid anchor tx: {e}"))?;
            match DuctorL1Anchor::from_transaction(&tx) {
                Some(Ok(a)) => Some(a),
                Some(Err(e)) => return Err(format!("invalid DCAN anchor in tx: {e}")),
                None => return Err("anchor tx carries no DCAN anchor".into()),
            }
        }
        (None, None, Some(s)) => {
            let raw = hex::decode(s.trim()).map_err(|_| "invalid --anchor-payload hex".to_string())?;
            Some(DuctorL1Anchor::decode(&raw).map_err(|e| format!("invalid DCAN payload: {e}"))?)
        }
        (None, None, None) => None,
        _ => return Err("specify at most one of --op-return, --anchor-tx, --anchor-payload".into()),
    };
    let doc = record_args(&flags)?;
    if let Some((file, salt)) = doc {
        // Combined verification: recompute the passport chain from the
        // attestation itself, recompute the document commitment from the
        // actual record bytes, and require the anchor to commit to both
        // under the installation profile. A passport-only anchor (profile
        // downgrade), a wrong document, or a wrong salt all fail here.
        let anchor = anchor.as_ref().ok_or(
            "--record-file/--record-salt require an anchor (--op-return, --anchor-tx, or --anchor-payload)")?;
        att.verify(None).map_err(|e| format!("verification failed: {e}"))?;
        let (expected, _file_sha, commitment) = combined_anchor(&att.chain_hashes, anchor.epoch_seq, file, salt)?;
        anchor.validate().map_err(|e| format!("invalid DCAN anchor: {e}"))?;
        if anchor.profile_digest != ductor_profile_digest(INSTALLATION_PASSPORT_PROFILE) {
            return Err("verification failed: anchor profile is not mastercoin-installation-passport/v1 (passport-only anchor does not commit to the installation record)".into());
        }
        if anchor.entry_count != expected.entry_count {
            return Err(format!(
                "verification failed: anchor entry_count {} != passport chain hashes + document {}",
                anchor.entry_count, expected.entry_count));
        }
        if anchor.merkle_root != expected.merkle_root {
            return Err("verification failed: anchor merkle root does not match passport chain hashes plus installation record commitment".into());
        }
        println!("{{\"status\":\"verified\",\"property_ref\":{},\"warranties\":{},\"transfers\":{},\"anchored\":true,\"document_anchored\":true,\"document_commitment\":{}}}", q(&att.property_ref), att.warranties.len(), att.transfers.len(), q(&commitment));
        return Ok(());
    }
    att.verify(anchor.as_ref()).map_err(|e| format!("verification failed: {e}"))?;
    println!("{{\"status\":\"verified\",\"property_ref\":{},\"warranties\":{},\"transfers\":{},\"anchored\":{}}}", q(&att.property_ref), att.warranties.len(), att.transfers.len(), anchor.is_some());
    Ok(())
}

fn cmd_verify_title(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--attestation"])?;
    let text = read_text(req(&flags, "--attestation")?)?;
    let att = title_from_json(&text)?;
    att.verify().map_err(|e| format!("title verification failed: {e}"))?;
    println!("{{\"status\":\"verified\",\"kind\":\"title\",\"property_ref\":{}}}", q(&att.property_ref));
    Ok(())
}
