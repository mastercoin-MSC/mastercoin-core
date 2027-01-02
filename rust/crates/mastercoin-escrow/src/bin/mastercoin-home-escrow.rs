//! `mastercoin-home-escrow` — plain-BTC 2-of-3 home-service escrow CLI
//! (Mastercoin home-services demo). Experimental, Signet only,
//! not audited, no real funds. Never broadcasts; outputs raw tx hex
//! for a wallet / regtest harness to broadcast.
//!
//! Keys are read only from files (`--*-key-file`, WIF or 64-hex).
//! An unsigned funding tx (`signed:false`) may be emitted when no
//! key file is given so an external wallet can sign it.

use std::collections::BTreeMap;
use std::path::Path;

use mastercoin_channel_escrow::{ArbiterRevocation, ArbiterRevocationStatus, ArbiterSuretyProfile, SuretyAttestation};
use mastercoin_escrow::btc_escrow::{
    build_btc_funding_tx, build_btc_refund_tx, build_btc_release_tx, check_spend_signer_policy,
    create_btc_escrow, create_btc_escrow_with_surety, ensure_surety_for_signers,
    ensure_surety_for_signers_with_trusted_evidence, finalize_btc_refund, finalize_btc_release,
    funding_prevout_for_input, recompute_escrow_id,
    reverify_stored_surety_with_trusted_evidence, sign_btc_escrow_input, validate_btc_funding_tx,
    verify_arbiter_surety_with_trusted_evidence, verify_btc_funding_tx,
    verify_btc_spend, verify_stored_surety_signatures,
    BtcEscrow, BtcEscrowState, BtcEscrowTerms, BtcFundingRef, BtcSettlement, BtcSpendKind,
    FundingPrevOut,
};
use mastercoin_escrow::flow::txid_of;
use mastercoin_tx::builder::{SpendingKind, UtxoInput};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::{Address, Network};
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction};

const MAX_FILE_BYTES: usize = 1_000_000;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_usage();
        return;
    }
    let res = match args[0].as_str() {
        "escrow-create" => cmd_create(&args[1..]),
        "escrow-fund" => cmd_fund(&args[1..]),
        "escrow-release" => cmd_release(&args[1..]),
        "escrow-refund" => cmd_refund(&args[1..]),
        "escrow-verify-surety" => cmd_verify_surety(&args[1..]),
        "escrow-verify-spend" => cmd_verify_spend(&args[1..]),
        "escrow-decode" => cmd_decode(&args[1..]),
        other => Err(format!("unknown subcommand '{other}' (run --help)")),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn print_usage() {
    println!(
        "mastercoin-home-escrow — Mastercoin home-services demo: plain-BTC 2-of-3 escrow\n\
         Experimental, Signet only, not audited, no real funds.\n\n\
         SUBCOMMANDS:\n\
         \x20 escrow-create --network signet|testnet|regtest --homeowner-pubkey-file <f>\n\
         \x20   --contractor-pubkey-file <f> --arbiter-pubkey-file <f>\n\
         \x20   --homeowner-address <a> --contractor-address <a> --amount-sats <n>\n\
         \x20   --refund-locktime <n> --job-digest <64hex> --out <escrow.json>\n\
         \x20   --surety-profile-file <f> --trusted-insurer-pubkey-file <f>\n\
         \x20   [--revocation-file <f> [...]] --revocation-status-file <f>\n\
         \x20 escrow-fund --escrow <f> --utxo <txid:vout:value:kind> [--utxo ...]\n\
         \x20   [--homeowner-key-file <f>] --change <a> [--fee-rate <n>] --out <escrow.json>\n\
         \x20   --trusted-insurer-pubkey-file <f> [--revocation-file <f> [...]] --revocation-status-file <f>\n\
         \x20   Import signed funding instead: --funding-tx-hex <hex> --utxo ... (per input)\n\
         \x20   --prev-tx-hex <hex> [--prev-tx-hex <hex>] (previous tx per funding UTXO)\n\
         \x20 escrow-release --escrow <f> --signer-key-file <f> [--signer-key-file <f>]\n\
         \x20   [--fee-rate <n>] --out <escrow.json>\n\
         \x20 escrow-refund --escrow <f> --signer-key-file <f> [--signer-key-file <f>]\n\
         \x20   [--fee-rate <n>] --out <escrow.json>\n\
         \x20   (arbiter-signed release/refund also needs --trusted-insurer-pubkey-file,\n\
         \x20    --revocation-file and --revocation-status-file; cooperative spends do not,\n\
         \x20    but a supplied --revocation-file is verified and persisted on them)\n\
         \x20 escrow-verify-surety --escrow <f> --surety-profile-file <f>\n\
         \x20   --trusted-insurer-pubkey-file <f> [--trusted-insurer-pubkey-file <f>]\n\
         \x20   [--revocation-file <f> [...]] --revocation-status-file <f>\n\
         \x20   [--now-unix <n>] [--reserved-sats <n>] [--out <f>]\n\
         \x20 escrow-verify-spend --escrow <f> --tx-hex <hex> --kind release|refund\n\
         \x20   [--trusted-insurer-pubkey-file <f>] [--revocation-file <f>] [--revocation-status-file <f>] [--now-unix <n>]\n\
         \x20 (--no-revocations is refused on every subcommand: a local assertion\n\
         \x20  is not authenticated revocation evidence)\n\
         \x20 escrow-decode --escrow <f> [--tx-hex <hex>]"
    );
}

// ------------------------------------------------------------ flag helpers

const BOOL_FLAGS: &[&str] = &["--no-revocations"];

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, Vec<String>>, String> {
    // `--no-revocations` fails closed unconditionally, on every
    // subcommand and signer combination (PR #1134 Gemini QA [B2c]):
    // checking it only on arbiter-signed branches let cooperative and
    // unsigned spends accept it silently.
    if args.iter().any(|a| a == "--no-revocations") {
        return Err("--no-revocations is refused: supply current insurer-signed revocation evidence with --revocation-status-file <f> (and any --revocation-file <f> it commits to)".to_string());
    }
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut i = 0;
    while i < args.len() {
        let key = args[i].as_str();
        if !key.starts_with("--") || !allowed.contains(&key) {
            return Err(format!("unknown option '{key}'"));
        }
        if BOOL_FLAGS.contains(&key) {
            map.entry(key.to_string()).or_default().push("true".to_string());
            i += 1;
            continue;
        }
        if i + 1 >= args.len() {
            return Err(format!("option '{key}' requires a value"));
        }
        map.entry(key.to_string()).or_default().push(args[i + 1].clone());
        i += 2;
    }
    Ok(map)
}

fn req<'a>(f: &'a BTreeMap<String, Vec<String>>, k: &str) -> Result<&'a str, String> {
    f.get(k)
        .and_then(|v| v.first())
        .map(String::as_str)
        .ok_or_else(|| format!("missing required option {k}"))
}

fn opt<'a>(f: &'a BTreeMap<String, Vec<String>>, k: &str) -> Option<&'a str> {
    f.get(k).and_then(|v| v.first()).map(String::as_str)
}

fn read_file(path: &str) -> Result<String, String> {
    let data = std::fs::read(Path::new(path))
        .map_err(|e| format!("failed to read '{path}': {e}"))?;
    if data.len() > MAX_FILE_BYTES {
        return Err(format!("'{path}' exceeds {MAX_FILE_BYTES} bytes"));
    }
    String::from_utf8(data).map_err(|_| format!("'{path}' is not valid UTF-8"))
}

fn write_file(path: &str, content: &str) -> Result<(), String> {
    std::fs::write(Path::new(path), content)
        .map_err(|e| format!("failed to write '{path}': {e}"))
}

fn parse_network(s: &str) -> Result<Network, String> {
    // mastercoin-wire maps "signet" to Network::Testnet.
    Network::from_str_name(s).map_err(|e| e.to_string())
}

fn network_label(n: Network) -> &'static str {
    match n {
        Network::Mainnet => "mainnet",
        Network::Testnet => "signet",
        Network::Regtest => "regtest",
    }
}

fn hex32(s: &str, label: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid {label}: {e}"))?;
    if raw.len() != 32 {
        return Err(format!("{label} must be 32 bytes"));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn hex33(s: &str, label: &str) -> Result<[u8; 33], String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("invalid {label}: {e}"))?;
    if raw.len() != 33 {
        return Err(format!("{label} must be 33 bytes"));
    }
    let mut out = [0u8; 33];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn load_pubkey_file(path: &str) -> Result<[u8; 33], String> {
    hex33(read_file(path)?.trim(), "pubkey file")
}

fn load_key_file(path: &str, network: Network) -> Result<SecretKey, String> {
    let txt = read_file(path)?;
    let txt = txt.trim();
    if txt.len() == 64 && txt.chars().all(|c| c.is_ascii_hexdigit()) {
        let raw = hex::decode(txt).map_err(|e| e.to_string())?;
        let mut b = [0u8; 32];
        b.copy_from_slice(&raw);
        SecretKey::from_bytes(b, network)
    } else {
        let sk = SecretKey::from_wif(txt)?;
        // WIF 0xef covers testnet/signet/regtest and cannot distinguish
        // them, but a mainnet WIF (0x80) and any mismatched network are
        // always rejected; mainnet is refused for this demo entirely.
        if sk.network == Network::Mainnet || network == Network::Mainnet {
            return Err("mainnet WIF key is refused for the home-services BTC escrow demo".to_string());
        }
        if sk.network != network && !(matches!(sk.network, Network::Testnet | Network::Regtest) && matches!(network, Network::Testnet | Network::Regtest)) {
            return Err(format!(
                "WIF key network {:?} does not match escrow network {:?}",
                sk.network, network
            ));
        }
        Ok(sk)
    }
}

fn load_trusted_insurers(f: &BTreeMap<String, Vec<String>>) -> Result<Vec<[u8; 33]>, String> {
    let mut out = Vec::new();
    for p in f.get("--trusted-insurer-pubkey-file").cloned().unwrap_or_default() {
        out.push(load_pubkey_file(&p)?);
    }
    for v in f.get("--trusted-insurer-pubkey").cloned().unwrap_or_default() {
        out.push(hex33(&v, "trusted insurer pubkey")?);
    }
    if out.is_empty() {
        return Err("at least one --trusted-insurer-pubkey-file is required (explicit trusted insurer public keys supplied by the caller)".to_string());
    }
    Ok(out)
}

fn revocation_from_json(v: &Json) -> Result<ArbiterRevocation, String> {
    let reason = v.u64_field("reason_code")?;
    Ok(ArbiterRevocation {
        arbiter_pubkey: hex33(&v.str_field("arbiter_pubkey")?, "arbiter_pubkey")?,
        revoked_at_unix: v.u64_field("revoked_at_unix")?,
        reason_code: u8::try_from(reason).map_err(|_| "field 'reason_code' is out of range for u8")?,
        signer_pubkey: hex33(&v.str_field("signer_pubkey")?, "signer_pubkey")?,
        signature: hex::decode(&v.str_field("signature_hex")?).map_err(|e| e.to_string())?,
    })
}

fn load_revocations(f: &BTreeMap<String, Vec<String>>) -> Result<Vec<ArbiterRevocation>, String> {
    let mut out = Vec::new();
    for p in f.get("--revocation-file").cloned().unwrap_or_default() {
        let json = parse_json(&read_file(&p)?)?;
        out.push(revocation_from_json(&json)?);
    }
    Ok(out)
}

/// Arbiter-dependent operations require current insurer-signed
/// revocation evidence (`--revocation-status-file`) outside
/// `escrow.json`. `--no-revocations` is refused (fail closed): a local
/// assertion is not authenticated evidence, and a local `escrow_id`
/// can be recomputed after deleting revocations.
fn load_revocations_checked(
    f: &BTreeMap<String, Vec<String>>,
) -> Result<Vec<ArbiterRevocation>, String> {
    if f.contains_key("--no-revocations") {
        return Err("--no-revocations is refused: supply current insurer-signed revocation evidence with --revocation-status-file <f> (and any --revocation-file <f> it commits to)".to_string());
    }
    load_revocations(f)
}

fn revocation_status_from_json(v: &Json) -> Result<ArbiterRevocationStatus, String> {
    let digests_json = match v.req("revocation_digests")? {
        Json::Arr(items) => items,
        _ => return Err("field 'revocation_digests' must be an array".to_string()),
    };
    let mut revocation_digests = Vec::new();
    for d in digests_json {
        match d {
            Json::Str(s) => revocation_digests.push(hex32(s, "revocation_digests entry")?),
            _ => return Err("field 'revocation_digests' entries must be strings".to_string()),
        }
    }
    Ok(ArbiterRevocationStatus {
        arbiter_pubkey: hex33(&v.str_field("arbiter_pubkey")?, "arbiter_pubkey")?,
        insurer_pubkey: hex33(&v.str_field("insurer_pubkey")?, "insurer_pubkey")?,
        as_of_unix: v.u64_field("as_of_unix")?,
        revocation_digests,
        insurer_signature: hex::decode(&v.str_field("insurer_signature_hex")?).map_err(|e| e.to_string())?,
    })
}

fn load_revocation_status(
    f: &BTreeMap<String, Vec<String>>,
) -> Result<ArbiterRevocationStatus, String> {
    if f.contains_key("--no-revocations") {
        return Err("--no-revocations is refused: supply current insurer-signed revocation evidence with --revocation-status-file <f> (and any --revocation-file <f> it commits to)".to_string());
    }
    let path = req(f, "--revocation-status-file").map_err(|_| "missing insurer-signed revocation evidence: supply --revocation-status-file <f> signed by the trusted insurer".to_string())?;
    revocation_status_from_json(&parse_json(&read_file(path)?)?)
}

fn load_trusted_revocation_evidence(
    f: &BTreeMap<String, Vec<String>>,
) -> Result<(ArbiterRevocationStatus, Vec<ArbiterRevocation>), String> {
    Ok((load_revocation_status(f)?, load_revocations_checked(f)?))
}

fn preserve_revocations(escrow: &mut BtcEscrow, supplied: &[ArbiterRevocation]) {
    for r in supplied {
        if !escrow.arbiter_revocations.iter().any(|x| x.canonical_digest() == r.canonical_digest()) {
            escrow.arbiter_revocations.push(r.clone());
        }
    }
    escrow.escrow_id = recompute_escrow_id(escrow);
}

/// Verify revocations supplied out-of-band (e.g. `--revocation-file` on
/// a cooperative spend) against the escrow's stored surety profile.
/// Malformed, mismatched or badly-signed revocations are rejected —
/// only authentic revocations may be persisted (PR #1134 Gemini QA
/// [B2b]).
fn verify_supplied_revocations(
    escrow: &BtcEscrow,
    supplied: &[ArbiterRevocation],
) -> Result<(), String> {
    if supplied.is_empty() {
        return Ok(());
    }
    let profile = escrow
        .arbiter_surety_profile
        .as_ref()
        .ok_or_else(|| "escrow stores no surety profile to verify supplied revocations against".to_string())?;
    for r in supplied {
        if r.arbiter_pubkey != profile.arbiter_pubkey {
            return Err("supplied revocation arbiter_pubkey does not match escrow arbiter".to_string());
        }
        r.verify(profile).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn parse_now_reserved(f: &BTreeMap<String, Vec<String>>) -> Result<(u64, u64), String> {
    let now: u64 = match opt(f, "--now-unix") {
        Some(v) => v.parse().map_err(|_| "bad --now-unix")?,
        None => now_unix_default(),
    };
    let reserved: u64 = opt(f, "--reserved-sats").unwrap_or("0").parse().map_err(|_| "bad --reserved-sats")?;
    Ok((now, reserved))
}

fn now_unix_default() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ------------------------------------------- strict JSON parser
// Depth-aware, escape-aware, duplicate-key-rejecting JSON parser.
// All escrow/profile/revocation files are read through it, and field
// lookup only ever happens on a parsed object's own keys, so nested
// content can never shadow top-level fields.

const MAX_JSON_DEPTH: usize = 32;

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
            Json::Obj(fields) => fields.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn req(&self, key: &str) -> Result<&Json, String> {
        self.get(key).ok_or_else(|| format!("missing field '{key}'"))
    }
    fn str_field(&self, key: &str) -> Result<String, String> {
        match self.req(key)? {
            Json::Str(s) => Ok(s.clone()),
            _ => Err(format!("field '{key}' must be a string")),
        }
    }
    fn u64_field(&self, key: &str) -> Result<u64, String> {
        match self.req(key)? {
            Json::Num(n) => n
                .parse::<u64>()
                .map_err(|_| format!("field '{key}' is not a u64")),
            _ => Err(format!("field '{key}' must be a number")),
        }
    }
    fn u32_field(&self, key: &str) -> Result<u32, String> {
        u32::try_from(self.u64_field(key)?)
            .map_err(|_| format!("field '{key}' is out of range for u32"))
    }
    fn bool_field(&self, key: &str) -> Result<bool, String> {
        match self.req(key)? {
            Json::Bool(b) => Ok(*b),
            _ => Err(format!("field '{key}' must be a boolean")),
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Result<u8, String> {
        self.bytes.get(self.pos).copied().ok_or_else(|| "unexpected end of JSON".to_string())
    }
    fn expect(&mut self, b: u8) -> Result<(), String> {
        self.ws();
        if self.peek()? != b {
            return Err(format!("expected '{}' at byte {}", b as char, self.pos));
        }
        self.pos += 1;
        Ok(())
    }
    fn literal(&mut self, lit: &str) -> Result<(), String> {
        if self.bytes[self.pos..].starts_with(lit.as_bytes()) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid literal at byte {}", self.pos))
        }
    }
    fn hex4(&mut self) -> Result<u16, String> {
        if self.pos + 4 > self.bytes.len() {
            return Err("truncated \\u escape".to_string());
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid \\u escape".to_string())?;
        let v = u16::from_str_radix(s, 16).map_err(|_| "invalid \\u escape".to_string())?;
        self.pos += 4;
        Ok(v)
    }
    fn string(&mut self) -> Result<String, String> {
        if self.peek()? != b'"' {
            return Err(format!("expected string at byte {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let b = self.peek()?;
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.peek()?;
                    self.pos += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            if (0xD800..0xDC00).contains(&hi) {
                                if self.pos + 1 < self.bytes.len()
                                    && self.bytes[self.pos] == b'\\'
                                    && self.bytes[self.pos + 1] == b'u'
                                {
                                    self.pos += 2;
                                    let lo = self.hex4()?;
                                    if !(0xDC00..0xE000).contains(&lo) {
                                        return Err("invalid low surrogate in \\u escape".to_string());
                                    }
                                    let cp = 0x1_0000u32
                                        + (((hi as u32) - 0xD800) << 10)
                                        + ((lo as u32) - 0xDC00);
                                    out.push(char::from_u32(cp).ok_or("invalid unicode escape")?);
                                } else {
                                    return Err("lone high surrogate in \\u escape".to_string());
                                }
                            } else if (0xDC00..0xE000).contains(&hi) {
                                return Err("lone low surrogate in \\u escape".to_string());
                            } else {
                                out.push(char::from_u32(hi as u32).ok_or("invalid unicode escape")?);
                            }
                        }
                        _ => return Err("invalid escape in JSON string".to_string()),
                    }
                }
                0x00..=0x1F => return Err("unescaped control character in JSON string".to_string()),
                _ => {
                    // Re-decode the full UTF-8 scalar starting here.
                    let start = self.pos - 1;
                    let len = if b < 0x80 { 1 } else if b >> 5 == 0b110 { 2 } else if b >> 4 == 0b1110 { 3 } else { 4 };
                    if start + len > self.bytes.len() {
                        return Err("truncated UTF-8 in JSON string".to_string());
                    }
                    let s = std::str::from_utf8(&self.bytes[start..start + len])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_string())?;
                    out.push_str(s);
                    self.pos = start + len;
                }
            }
        }
    }
    fn number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek()? == b'-' {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid number at byte {start}")),
        }
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
            self.pos += 1;
            if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                return Err("invalid number fraction".to_string());
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
            self.pos += 1;
            if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                return Err("invalid number exponent".to_string());
            }
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
        }
        Ok(Json::Num(
            std::str::from_utf8(&self.bytes[start..self.pos])
                .map_err(|_| "invalid number".to_string())?
                .to_string(),
        ))
    }
    fn value(&mut self, depth: usize) -> Result<Json, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting exceeds maximum depth".to_string());
        }
        self.ws();
        match self.peek()? {
            b'{' => {
                self.pos += 1;
                let mut fields: Vec<(String, Json)> = Vec::new();
                self.ws();
                if self.peek()? == b'}' {
                    self.pos += 1;
                    return Ok(Json::Obj(fields));
                }
                loop {
                    self.ws();
                    let key = self.string()?;
                    if fields.iter().any(|(k, _)| *k == key) {
                        return Err(format!("duplicate JSON key '{key}'"));
                    }
                    self.expect(b':')?;
                    let val = self.value(depth + 1)?;
                    fields.push((key, val));
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Ok(Json::Obj(fields));
                        }
                        _ => return Err("expected ',' or '}' in JSON object".to_string()),
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                let mut items = Vec::new();
                self.ws();
                if self.peek()? == b']' {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                loop {
                    items.push(self.value(depth + 1)?);
                    self.ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Ok(Json::Arr(items));
                        }
                        _ => return Err("expected ',' or ']' in JSON array".to_string()),
                    }
                }
            }
            b'"' => Ok(Json::Str(self.string()?)),
            b't' => {
                self.literal("true")?;
                Ok(Json::Bool(true))
            }
            b'f' => {
                self.literal("false")?;
                Ok(Json::Bool(false))
            }
            b'n' => {
                self.literal("null")?;
                Ok(Json::Null)
            }
            b'-' | b'0'..=b'9' => self.number(),
            _ => Err(format!("unexpected character in JSON at byte {}", self.pos)),
        }
    }
}

fn parse_json(text: &str) -> Result<Json, String> {
    let mut p = JsonParser { bytes: text.as_bytes(), pos: 0 };
    let v = p.value(0)?;
    p.ws();
    if p.pos != p.bytes.len() {
        return Err("trailing data after JSON value".to_string());
    }
    if !matches!(v, Json::Obj(_)) {
        return Err("top-level JSON value must be an object".to_string());
    }
    Ok(v)
}

// ---------------------------------------------------------- escrow file IO

fn escrow_state_json(e: &BtcEscrow) -> String {
    // Public JSON already carries the two payout addresses needed to
    // rebuild terms (and bound by escrow_id), so it is the file format.
    e.to_public_json()
}

fn bond_ceiling_field(v: &Json) -> Result<u64, String> {
    v.u64_field("bond_ceiling_sats")
        .or_else(|_| v.u64_field("bond_ceiling_atomic"))
}

fn parse_surety_profile_json(json: &Json) -> Result<ArbiterSuretyProfile, String> {
    let bond_address = match json.req("bond_address")? {
        Json::Null => None,
        Json::Str(s) => Some(s.clone()),
        _ => return Err("field 'bond_address' must be a string or null".to_string()),
    };
    let version_raw = json.u64_field("version")?;
    let version = u8::try_from(version_raw).map_err(|_| "field 'version' is out of range for u8")?;
    let fee_raw = json.u64_field("fee_bps")?;
    Ok(ArbiterSuretyProfile {
        version,
        arbiter_pubkey: hex33(&json.str_field("arbiter_pubkey")?, "arbiter_pubkey")?,
        fee_bps: u16::try_from(fee_raw).map_err(|_| "field 'fee_bps' is out of range for u16")?,
        bond_ceiling_atomic: bond_ceiling_field(json)?,
        bond_address,
        attestation: SuretyAttestation {
            version,
            arbiter_pubkey: hex33(&json.str_field("arbiter_pubkey")?, "arbiter_pubkey")?,
            insurer_pubkey: hex33(&json.str_field("insurer_pubkey")?, "insurer_pubkey")?,
            bond_ceiling_atomic: bond_ceiling_field(json)?,
            attestation_ref: hex32(&json.str_field("attestation_ref")?, "attestation_ref")?,
            valid_from_unix: json.u64_field("valid_from_unix")?,
            valid_until_unix: json.u64_field("valid_until_unix")?,
            insurer_signature: hex::decode(&json.str_field("insurer_signature_hex")?)
                .map_err(|e| e.to_string())?,
            arbiter_signature: hex::decode(&json.str_field("arbiter_signature_hex")?)
                .map_err(|e| e.to_string())?,
        },
        revoked: json.bool_field("revoked")?,
        profile_signature: hex::decode(&json.str_field("profile_signature_hex")?)
            .map_err(|e| e.to_string())?,
    })
}

fn parse_revocations_array(json: &Json) -> Result<Vec<ArbiterRevocation>, String> {
    match json.get("arbiter_revocations") {
        None => Ok(Vec::new()),
        Some(Json::Arr(items)) => items.iter().map(revocation_from_json).collect(),
        Some(_) => Err("field 'arbiter_revocations' must be an array".to_string()),
    }
}

fn load_escrow(path: &str) -> Result<BtcEscrow, String> {
    let json = parse_json(&read_file(path)?)?;
    let net_s = json.str_field("network")?;
    let network = parse_network(&net_s)?;
    let terms = BtcEscrowTerms {
        network,
        homeowner_pubkey: hex33(&json.str_field("homeowner_pubkey")?, "homeowner_pubkey")?,
        contractor_pubkey: hex33(&json.str_field("contractor_pubkey")?, "contractor_pubkey")?,
        arbiter_pubkey: hex33(&json.str_field("arbiter_pubkey")?, "arbiter_pubkey")?,
        homeowner_address: Address::parse(&json.str_field("homeowner_address")?)
            .map_err(|e| e.to_string())?,
        contractor_address: Address::parse(&json.str_field("contractor_address")?)
            .map_err(|e| e.to_string())?,
        amount_sats: json.u64_field("amount_sats")?,
        refund_locktime: json.u32_field("refund_locktime")?,
        job_digest: hex32(&json.str_field("job_digest")?, "job_digest")?,
    };
    let mut escrow = create_btc_escrow(terms)?;
    match json.req("arbiter_surety_profile")? {
        Json::Null => {}
        Json::Obj(_) => {
            let profile = parse_surety_profile_json(json.req("arbiter_surety_profile")?)?;
            escrow.arbiter_surety_profile = Some(profile);
        }
        _ => return Err("field 'arbiter_surety_profile' must be an object or null".to_string()),
    }
    match json.req("arbiter_surety")? {
        Json::Null => {}
        Json::Obj(_) => {
            let s = json.req("arbiter_surety")?;
            escrow.arbiter_surety = Some(mastercoin_escrow::btc_escrow::BtcSuretyRef {
                attestation_ref: hex32(&s.str_field("attestation_ref")?, "attestation_ref")?,
                valid_until_unix: s.u64_field("valid_until_unix")?,
                bond_ceiling_sats: s.u64_field("bond_ceiling_sats")?,
            });
        }
        _ => return Err("field 'arbiter_surety' must be an object or null".to_string()),
    }
    escrow.arbiter_revocations = parse_revocations_array(&json)?;
    escrow.escrow_id = recompute_escrow_id(&escrow);
    // Stored surety evidence must be authentic: profile, attestation
    // and every stored revocation signature are verified on load, so
    // even cooperative operations reject forged stored surety data.
    mastercoin_escrow::btc_escrow::verify_stored_surety_signatures(&escrow)?;
    // Escrow ID binds payout addresses and the full surety profile.
    let stored = json.str_field("escrow_id")?;
    if stored != escrow.escrow_id_hex() {
        return Err("escrow_id does not match committed terms (payout addresses / surety evidence were substituted)".to_string());
    }
    match json.req("funding")? {
        Json::Null => {}
        Json::Obj(_) => {
            let f = json.req("funding")?;
            escrow.funding = Some(BtcFundingRef {
                outpoint: OutPoint::from_display_hex(&f.str_field("txid")?, f.u32_field("vout")?)
                    .map_err(|e| e.to_string())?,
                value_sats: f.u64_field("value_sats")?,
            });
        }
        _ => return Err("field 'funding' must be an object or null".to_string()),
    }
    match json.req("settlement")? {
        Json::Null => {}
        Json::Obj(_) => {
            let s = json.req("settlement")?;
            escrow.settlement = Some(BtcSettlement {
                txid: s.str_field("txid")?,
                kind: s.str_field("kind")?,
            });
        }
        _ => return Err("field 'settlement' must be an object or null".to_string()),
    }
    let state_s = json.str_field("state")?;
    let parsed = BtcEscrowState::parse(&state_s)?;
    match parsed {
        BtcEscrowState::Disputed | BtcEscrowState::Ruled => {
            return Err(format!("escrow state '{state_s}' is unreachable in the home-services demo and is refused"));
        }
        BtcEscrowState::Created => {
            if escrow.funding.is_some() || escrow.settlement.is_some() {
                return Err("escrow state 'created' is inconsistent with funding/settlement data".to_string());
            }
        }
        BtcEscrowState::Funded => {
            if escrow.funding.is_none() || escrow.settlement.is_some() {
                return Err("escrow state 'funded' requires funding and no settlement".to_string());
            }
        }
        BtcEscrowState::Released | BtcEscrowState::Refunded => {
            let want = if parsed == BtcEscrowState::Released { "release" } else { "refund" };
            if escrow.funding.is_none() {
                return Err("settled escrow requires recorded funding".to_string());
            }
            match &escrow.settlement {
                Some(s) if s.kind == want => {}
                _ => return Err("settled escrow requires a matching settlement record".to_string()),
            }
        }
    }
    escrow.state = parsed;
    Ok(escrow)
}

fn parse_utxo(spec: &str, key: Option<&SecretKey>) -> Result<UtxoInput, String> {
    // txid:vout:value:kind
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 4 {
        return Err(format!("invalid --utxo '{spec}' (expected txid:vout:value:kind)"));
    }
    Ok(UtxoInput {
        outpoint: OutPoint::from_display_hex(parts[0], parts[1].parse().map_err(|_| "bad vout")?)
            .map_err(|e| e.to_string())?,
        value_sats: parts[2].parse().map_err(|_| "bad utxo value")?,
        kind: SpendingKind::from_str_name(parts[3])?,
        secret_key: key.cloned(),
    })
}

// -------------------------------------------------------------- subcommands

fn cmd_create(args: &[String]) -> Result<(), String> {
    let f = parse_flags(args, &[
        "--network", "--homeowner-pubkey-file", "--contractor-pubkey-file",
        "--arbiter-pubkey-file", "--homeowner-address", "--contractor-address",
        "--amount-sats", "--refund-locktime", "--job-digest", "--out",
        "--surety-profile-file", "--trusted-insurer-pubkey-file", "--trusted-insurer-pubkey",
        "--revocation-file", "--revocation-status-file", "--no-revocations", "--now-unix", "--reserved-sats",
    ])?;
    let network = parse_network(req(&f, "--network")?)?;
    if network == Network::Mainnet {
        return Err("mainnet is refused for the home-services BTC escrow demo (Signet/regtest only)".to_string());
    }
    // Every newly created escrow requires arbiter surety in its terms.
    let profile = load_surety_profile(req(&f, "--surety-profile-file")?)?;
    let trusted = load_trusted_insurers(&f)?;
    let (status, revocations) = load_trusted_revocation_evidence(&f)?;
    let (now, reserved) = parse_now_reserved(&f)?;
    let terms = BtcEscrowTerms {
        network,
        homeowner_pubkey: load_pubkey_file(req(&f, "--homeowner-pubkey-file")?)?,
        contractor_pubkey: load_pubkey_file(req(&f, "--contractor-pubkey-file")?)?,
        arbiter_pubkey: load_pubkey_file(req(&f, "--arbiter-pubkey-file")?)?,
        homeowner_address: Address::parse(req(&f, "--homeowner-address")?)
            .map_err(|e| e.to_string())?,
        contractor_address: Address::parse(req(&f, "--contractor-address")?)
            .map_err(|e| e.to_string())?,
        amount_sats: req(&f, "--amount-sats")?.parse().map_err(|_| "bad --amount-sats")?,
        refund_locktime: req(&f, "--refund-locktime")?.parse().map_err(|_| "bad --refund-locktime")?,
        job_digest: hex32(req(&f, "--job-digest")?, "job_digest")?,
    };
    verify_arbiter_surety_with_trusted_evidence(&profile, terms.amount_sats, now, reserved, &trusted, &status, &revocations)?;
    let escrow = create_btc_escrow_with_surety(terms, profile, &trusted, &revocations, now, reserved)?;
    let _ = network_label(escrow.terms.network);
    write_file(req(&f, "--out")?, &escrow_state_json(&escrow))?;
    println!("{}", escrow.to_public_json());
    Ok(())
}

fn funding_prevouts_from_prev_txs(
    f: &BTreeMap<String, Vec<String>>,
    specs: &[String],
) -> Result<Vec<FundingPrevOut>, String> {
    if specs.is_empty() {
        return Err("at least one --utxo is required with --funding-tx-hex (the funding transaction must reference the supplied funding UTXOs)".to_string());
    }
    let prev_hexes = f.get("--prev-tx-hex").cloned().unwrap_or_default();
    if prev_hexes.is_empty() {
        return Err("at least one --prev-tx-hex is required with --funding-tx-hex (previous transactions are required to verify funding input signatures)".to_string());
    }
    let mut prev_txs = Vec::new();
    for h in &prev_hexes {
        let raw = hex::decode(h).map_err(|e| e.to_string())?;
        prev_txs.push(Transaction::deserialize(&raw).map_err(|e| e.to_string())?);
    }
    let mut out = Vec::new();
    for s in specs {
        let utxo = parse_utxo(s, None)?;
        let prev = prev_txs
            .iter()
            .find(|t| mastercoin_escrow::flow::txid_of(t) == utxo.outpoint.txid)
            .ok_or_else(|| {
                format!(
                    "no --prev-tx-hex supplied for funding UTXO {}:{}",
                    utxo.outpoint.display_txid(),
                    utxo.outpoint.vout
                )
            })?;
        let prev_out = prev
            .outputs
            .get(utxo.outpoint.vout as usize)
            .ok_or_else(|| "previous transaction has no output at the funding UTXO vout".to_string())?;
        if prev_out.value != utxo.value_sats {
            return Err(format!(
                "supplied UTXO value {} does not match previous transaction output value {}",
                utxo.value_sats, prev_out.value
            ));
        }
        // The supplied kind must match the actual previous script type.
        let spk = &prev_out.script_pubkey;
        let kind_ok = match utxo.kind {
            SpendingKind::P2pkh => spk.len() == 25 && spk[0] == 0x76 && spk[1] == 0xa9,
            SpendingKind::P2wpkh => spk.len() == 22 && spk[0] == 0x00 && spk[1] == 0x14,
            SpendingKind::P2shP2wpkh => spk.len() == 23 && spk[0] == 0xa9 && spk[1] == 0x14,
            SpendingKind::P2tr => spk.len() == 34 && spk[0] == 0x51 && spk[1] == 0x20,
        };
        if !kind_ok {
            return Err("supplied UTXO kind does not match the previous transaction output script type".to_string());
        }
        out.push(FundingPrevOut {
            outpoint: utxo.outpoint.clone(),
            value_sats: prev_out.value,
            script_pubkey: prev_out.script_pubkey.clone(),
        });
    }
    Ok(out)
}

fn cmd_fund(args: &[String]) -> Result<(), String> {
    let f = parse_flags(args, &[
        "--escrow", "--utxo", "--homeowner-key-file", "--change", "--fee-rate", "--out",
        "--funding-tx-hex", "--prev-tx-hex", "--trusted-insurer-pubkey-file", "--trusted-insurer-pubkey",
        "--revocation-file", "--revocation-status-file", "--no-revocations", "--now-unix", "--reserved-sats",
    ])?;
    let mut escrow = load_escrow(req(&f, "--escrow")?)?;
    if escrow.state != BtcEscrowState::Created || escrow.funding.is_some() {
        return Err(format!("funding is only allowed from created state (current: {})", escrow.state.as_str()));
    }
    // Re-verify full stored surety evidence from caller-supplied trust
    // and an operator-supplied revocation source outside escrow.json.
    let trusted = load_trusted_insurers(&f)?;
    let (status, revocations) = load_trusted_revocation_evidence(&f)?;
    let (now, reserved) = parse_now_reserved(&f)?;
    reverify_stored_surety_with_trusted_evidence(&escrow, &trusted, &status, &revocations, now, reserved)?;
    preserve_revocations(&mut escrow, &revocations);
    if let Some(tx_hex) = opt(&f, "--funding-tx-hex") {
        // Externally signed funding: only the final serialization can
        // yield the real outpoint, so validate and persist from it —
        // after verifying every input signature against the previous
        // transactions supplied with --prev-tx-hex.
        let raw = hex::decode(tx_hex).map_err(|e| e.to_string())?;
        let tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
        let specs = f.get("--utxo").cloned().unwrap_or_default();
        let prevouts = funding_prevouts_from_prev_txs(&f, &specs)?;
        let validated = verify_btc_funding_tx(&tx, &escrow, &prevouts)?;
        escrow.mark_funded(validated.clone())?;
        write_file(req(&f, "--out")?, &escrow_state_json(&escrow))?;
        println!(
            "{{\"escrow_id\":\"{}\",\"txid\":\"{}\",\"signed\":true,\"funding_persisted\":true,\"escrow_outpoint\":\"{}:{}\",\"escrow_value_sats\":{},\"homeowner_address\":\"{}\",\"contractor_address\":\"{}\"}}",
            escrow.escrow_id_hex(), tx.txid_hex(),
            validated.outpoint.display_txid(), validated.outpoint.vout, validated.value_sats,
            escrow.terms.homeowner_address.encode(), escrow.terms.contractor_address.encode()
        );
        return Ok(());
    }
    let key = match opt(&f, "--homeowner-key-file") {
        Some(p) => Some(load_key_file(p, escrow.terms.network)?),
        None => None,
    };
    let specs = f.get("--utxo").cloned().unwrap_or_default();
    if specs.is_empty() {
        return Err("at least one --utxo is required".to_string());
    }
    let mut inputs = Vec::new();
    for s in &specs {
        inputs.push(parse_utxo(s, key.as_ref())?);
    }
    let change = Address::parse(req(&f, "--change")?).map_err(|e| e.to_string())?;
    let fee_rate: u64 = opt(&f, "--fee-rate").unwrap_or("5").parse().map_err(|_| "bad --fee-rate")?;
    let inputs_for_verify = inputs.clone();
    let res = build_btc_funding_tx(&escrow, inputs, change, fee_rate)?;
    if !res.signed {
        validate_btc_funding_tx(&res.tx, &escrow)?;
        // Unsigned txid changes once an external wallet signs, so the
        // unsigned outpoint must never be persisted. Emit the raw tx
        // only; the caller signs it and re-runs with --funding-tx-hex.
        println!(
            "{{\"escrow_id\":\"{}\",\"txid\":\"{}\",\"raw_tx_hex\":\"{}\",\"signed\":false,\"funding_persisted\":false,\"escrow_outpoint\":null,\"fee_sats\":{},\"change_sats\":{},\"escrow_value_sats\":{},\"homeowner_address\":\"{}\",\"contractor_address\":\"{}\",\"note\":\"sign externally, then re-run escrow-fund with --funding-tx-hex <signed-hex> --utxo <txid:vout:value:kind> (repeatable) --prev-tx-hex <previous-tx-hex> (repeatable) --out <escrow.json>\"}}",
            escrow.escrow_id_hex(), res.tx.txid_hex(), hex::encode(&res.tx.serialize()),
            res.fee_sats, res.change_sats, res.escrow_value_sats,
            escrow.terms.homeowner_address.encode(), escrow.terms.contractor_address.encode()
        );
        return Ok(());
    }
    // Locally signed funding is verified the same way as imported
    // funding before anything is persisted.
    let prevouts: Vec<FundingPrevOut> = inputs_for_verify
        .iter()
        .map(funding_prevout_for_input)
        .collect::<Result<_, _>>()?;
    let validated = verify_btc_funding_tx(&res.tx, &escrow, &prevouts)?;
    escrow.mark_funded(validated)?;
    write_file(req(&f, "--out")?, &escrow_state_json(&escrow))?;
    println!(
        "{{\"escrow_id\":\"{}\",\"txid\":\"{}\",\"raw_tx_hex\":\"{}\",\"signed\":true,\"funding_persisted\":true,\"fee_sats\":{},\"change_sats\":{},\"escrow_outpoint\":\"{}:{}\",\"escrow_value_sats\":{},\"homeowner_address\":\"{}\",\"contractor_address\":\"{}\"}}",
        escrow.escrow_id_hex(), res.tx.txid_hex(), hex::encode(&res.tx.serialize()),
        res.fee_sats, res.change_sats,
        res.escrow_outpoint.display_txid(), res.escrow_outpoint.vout, res.escrow_value_sats,
        escrow.terms.homeowner_address.encode(), escrow.terms.contractor_address.encode()
    );
    Ok(())
}

fn spend_common(
    args: &[String],
    is_refund: bool,
) -> Result<(), String> {
    let f = parse_flags(args, &[
        "--escrow", "--signer-key-file", "--fee-rate", "--out",
        "--trusted-insurer-pubkey-file", "--trusted-insurer-pubkey",
        "--revocation-file", "--revocation-status-file", "--no-revocations", "--now-unix", "--reserved-sats",
    ])?;
    let mut escrow = load_escrow(req(&f, "--escrow")?)?;
    if escrow.state != BtcEscrowState::Funded {
        return Err(format!("spend is only allowed from funded state (current: {})", escrow.state.as_str()));
    }
    let funding = escrow
        .funding
        .clone()
        .ok_or_else(|| "escrow is not funded (no funding object)".to_string())?;
    let fee_rate: u64 = opt(&f, "--fee-rate").unwrap_or("5").parse().map_err(|_| "bad --fee-rate")?;
    let draft = if is_refund {
        build_btc_refund_tx(&escrow, funding.outpoint.clone(), funding.value_sats, None, fee_rate)?
    } else {
        build_btc_release_tx(&escrow, funding.outpoint.clone(), funding.value_sats, None, fee_rate)?
    };
    let signer_files = f.get("--signer-key-file").cloned().unwrap_or_default();
    if signer_files.is_empty() {
        // Unsigned draft output: a wallet can collect signatures externally.
        println!(
            "{{\"escrow_id\":\"{}\",\"kind\":\"{}\",\"raw_tx_hex\":\"{}\",\"signed\":false,\"lock_time\":{}}}",
            escrow.escrow_id_hex(),
            if is_refund { "refund" } else { "release" },
            hex::encode(&draft.tx.serialize()),
            draft.tx.lock_time
        );
        return Ok(());
    }
    let mut sigs = Vec::new();
    let mut signer_pubkeys = Vec::new();
    for p in &signer_files {
        let sk = load_key_file(p, escrow.terms.network)?;
        signer_pubkeys.push(sk.compressed_pubkey());
        sigs.push(sign_btc_escrow_input(&draft, &sk)?);
    }
    // When the arbiter signs a settlement, re-verify stored surety from
    // caller-supplied trust; cooperative paths without the arbiter stay
    // available even if surety has expired.
    if signer_pubkeys.contains(&escrow.terms.arbiter_pubkey) {
        let trusted = load_trusted_insurers(&f)?;
        let (status, revocations) = load_trusted_revocation_evidence(&f)?;
        let (now, reserved) = parse_now_reserved(&f)?;
        let _ = reserved;
        reverify_stored_surety_with_trusted_evidence(&escrow, &trusted, &status, &revocations, now, 0)?;
        preserve_revocations(&mut escrow, &revocations);
    } else {
        // Cooperative homeowner+contractor spends stay available after
        // surety expiry, but forged stored surety data is rejected.
        verify_stored_surety_signatures(&escrow)?;
        // A revocation supplied on a cooperative spend is verified
        // against the stored profile and persisted into the settled
        // escrow written to --out, so later revocations survive
        // release/refund instead of being silently dropped ([B2b]).
        // Revocation does not block the cooperative settlement itself:
        // the arbiter is not a signer, and blocking it would lock the
        // homeowner's and contractor's funds.
        if f.contains_key("--revocation-file") {
            let revocations = load_revocations_checked(&f)?;
            verify_supplied_revocations(&escrow, &revocations)?;
            preserve_revocations(&mut escrow, &revocations);
        }
    }
    let tx = if is_refund {
        finalize_btc_refund(&escrow, &draft, &sigs, None)?
    } else {
        finalize_btc_release(&escrow, &draft, &sigs, None)?
    };
    verify_btc_spend(&escrow, &tx, if is_refund { BtcSpendKind::Refund } else { BtcSpendKind::Release })?;
    // Settlement + state are recorded only for a fully signed spend.
    let txid_hex = {
        let mut id = txid_of(&tx);
        id.reverse();
        hex::encode(&id)
    };
    if let Some(out) = opt(&f, "--out") {
        escrow.mark_settled(BtcSettlement {
            txid: txid_hex.clone(),
            kind: if is_refund { "refund".into() } else { "release".into() },
        })?;
        write_file(out, &escrow_state_json(&escrow))?;
    }
    println!(
        "{{\"escrow_id\":\"{}\",\"kind\":\"{}\",\"txid\":\"{}\",\"raw_tx_hex\":\"{}\",\"signed\":true,\"lock_time\":{}}}",
        escrow.escrow_id_hex(),
        if is_refund { "refund" } else { "release" },
        txid_hex,
        hex::encode(&tx.serialize()),
        tx.lock_time
    );
    Ok(())
}

fn cmd_release(args: &[String]) -> Result<(), String> {
    spend_common(args, false)
}

fn cmd_refund(args: &[String]) -> Result<(), String> {
    spend_common(args, true)
}

fn load_surety_profile(path: &str) -> Result<ArbiterSuretyProfile, String> {
    parse_surety_profile_json(&parse_json(&read_file(path)?)?)
}

fn cmd_verify_surety(args: &[String]) -> Result<(), String> {
    let f = parse_flags(args, &[
        "--escrow", "--surety-profile-file", "--now-unix", "--reserved-sats",
        "--trusted-insurer-pubkey-file", "--trusted-insurer-pubkey", "--revocation-file",
        "--revocation-status-file", "--no-revocations", "--out",
    ])?;
    let mut escrow = load_escrow(req(&f, "--escrow")?)?;
    let profile = load_surety_profile(req(&f, "--surety-profile-file")?)?;
    if profile.arbiter_pubkey != escrow.terms.arbiter_pubkey {
        return Err("surety profile arbiter_pubkey does not match escrow arbiter".to_string());
    }
    let trusted = load_trusted_insurers(&f)?;
    let (status, revocations) = load_trusted_revocation_evidence(&f)?;
    let (now, reserved) = parse_now_reserved(&f)?;
    // Writing --out replaces the stored profile and recomputes
    // escrow_id; that is only legitimate before funding ([B2a]).
    if opt(&f, "--out").is_some() && escrow.state != BtcEscrowState::Created {
        return Err(format!(
            "escrow-verify-surety --out may not replace the surety profile or recompute escrow_id unless the escrow is in created state (current: {})",
            escrow.state.as_str()
        ));
    }
    // Union revocations already stored in escrow.json with the
    // supplied ones BEFORE verifying ([B2a]): a stored signed
    // revocation must fail this check exactly as it fails escrow-fund,
    // and the insurer-signed status must commit to the union.
    let mut all_revocations = escrow.arbiter_revocations.clone();
    for r in &revocations {
        if !all_revocations.iter().any(|x| x.canonical_digest() == r.canonical_digest()) {
            all_revocations.push(r.clone());
        }
    }
    let surety = match verify_arbiter_surety_with_trusted_evidence(&profile, escrow.terms.amount_sats, now, reserved, &trusted, &status, &all_revocations) {
        Ok(s) => s,
        Err(e) => {
            // Explicit revocation-recording path ([B2b]): when the
            // only failure is that the arbiter stands revoked, the
            // revocations were already authenticated above (each
            // signature verified and the set matched exactly against
            // the insurer-signed status), so persist them to --out
            // before reporting the failure. The command still fails
            // closed — nothing is reported valid.
            if e.contains("arbiter is revoked") {
                if let Some(out) = opt(&f, "--out") {
                    if escrow.arbiter_surety_profile.is_some() {
                        let mut recorded = escrow.clone();
                        preserve_revocations(&mut recorded, &all_revocations);
                        write_file(out, &escrow_state_json(&recorded))?;
                    }
                }
            }
            return Err(e);
        }
    };
    escrow.arbiter_surety = Some(surety);
    escrow.arbiter_surety_profile = Some(profile);
    preserve_revocations(&mut escrow, &all_revocations);
    if let Some(out) = opt(&f, "--out") {
        write_file(out, &escrow_state_json(&escrow))?;
    }
    println!(
        "{{\"valid\":true,\"escrow_id\":\"{}\",\"arbiter_surety\":{{\"attestation_ref\":\"{}\",\"valid_until_unix\":{},\"bond_ceiling_sats\":{}}}}}",
        escrow.escrow_id_hex(),
        hex::encode(&escrow.arbiter_surety.as_ref().unwrap().attestation_ref),
        escrow.arbiter_surety.as_ref().unwrap().valid_until_unix,
        escrow.arbiter_surety.as_ref().unwrap().bond_ceiling_sats
    );
    Ok(())
}

fn cmd_verify_spend(args: &[String]) -> Result<(), String> {
    let f = parse_flags(args, &[
        "--escrow", "--tx-hex", "--kind",
        "--trusted-insurer-pubkey-file", "--trusted-insurer-pubkey", "--revocation-file",
        "--revocation-status-file", "--no-revocations", "--now-unix",
    ])?;
    let escrow = load_escrow(req(&f, "--escrow")?)?;
    let kind = match req(&f, "--kind")? {
        "release" => BtcSpendKind::Release,
        "refund" => BtcSpendKind::Refund,
        other => return Err(format!("unknown --kind '{other}' (expected release|refund)")),
    };
    let raw = hex::decode(req(&f, "--tx-hex")?).map_err(|e| e.to_string())?;
    let tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
    let signers = verify_btc_spend(&escrow, &tx, kind)?;
    check_spend_signer_policy(&escrow, kind, &signers)?;
    // Arbiter-signed settlements re-verify surety; cooperative spends
    // without the arbiter remain valid even after surety expiry.
    if signers.contains(&escrow.terms.arbiter_pubkey) {
        let trusted = load_trusted_insurers(&f)?;
        let (status, revocations) = load_trusted_revocation_evidence(&f)?;
        let (now, _) = parse_now_reserved(&f)?;
        ensure_surety_for_signers_with_trusted_evidence(&escrow, &signers, &trusted, Some(&status), &revocations, now)?;
    } else {
        ensure_surety_for_signers(&escrow, &signers, &[], &[], 0)?;
        // A revocation file supplied on a cooperative verify-spend is
        // authenticated against the stored profile even though it
        // cannot block a spend the arbiter did not sign ([B2b]):
        // malformed or unverified revocation files are rejected, not
        // silently ignored.
        if f.contains_key("--revocation-file") {
            let revocations = load_revocations_checked(&f)?;
            verify_supplied_revocations(&escrow, &revocations)?;
        }
    }
    println!(
        "{{\"valid\":true,\"escrow_id\":\"{}\",\"kind\":\"{}\",\"txid\":\"{}\",\"signers\":{}}}",
        escrow.escrow_id_hex(),
        kind.as_str(),
        tx.txid_hex(),
        signers.len()
    );
    Ok(())
}

fn cmd_decode(args: &[String]) -> Result<(), String> {
    let f = parse_flags(args, &["--escrow", "--tx-hex"])?;
    let escrow = load_escrow(req(&f, "--escrow")?)?;
    if let Some(tx_hex) = opt(&f, "--tx-hex") {
        let raw = hex::decode(tx_hex).map_err(|e| e.to_string())?;
        let tx = Transaction::deserialize(&raw).map_err(|e| e.to_string())?;
        let funding = validate_btc_funding_tx(&tx, &escrow)
            .map(|r| {
                format!(
                    "{{\"txid\":\"{}\",\"vout\":{},\"value_sats\":{}}}",
                    r.outpoint.display_txid(), r.outpoint.vout, r.value_sats
                )
            })
            .unwrap_or_else(|e| format!("null,\"funding_error\":\"{e}\""));
        // Note: funding JSON above is embedded without a key when valid;
        // keep output simple and explicit below.
        let _ = funding;
        match validate_btc_funding_tx(&tx, &escrow) {
            Ok(r) => println!(
                "{{\"escrow_id\":\"{}\",\"txid\":\"{}\",\"is_funding\":true,\"funding\":{{\"txid\":\"{}\",\"vout\":{},\"value_sats\":{}}},\"lock_time\":{},\"inputs\":{},\"outputs\":{}}}",
                escrow.escrow_id_hex(),
                tx.txid_hex(),
                r.outpoint.display_txid(),
                r.outpoint.vout,
                r.value_sats,
                tx.lock_time,
                tx.inputs.len(),
                tx.outputs.len()
            ),
            Err(e) => println!(
                "{{\"escrow_id\":\"{}\",\"txid\":\"{}\",\"is_funding\":false,\"funding_error\":\"{}\",\"lock_time\":{},\"inputs\":{},\"outputs\":{}}}",
                escrow.escrow_id_hex(),
                tx.txid_hex(),
                e,
                tx.lock_time,
                tx.inputs.len(),
                tx.outputs.len()
            ),
        }
        return Ok(());
    }
    println!("{}", escrow.to_public_json());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_escrow::btc_escrow::surety_profile_json;

    #[test]
    fn strict_json_escapes_duplicates_and_shadowing() {
        let v = parse_json(r#"{"s":"a\"b\\c\ndA😀"}"#).unwrap();
        assert_eq!(v.str_field("s").unwrap(), "a\"b\\c\ndA\u{1F600}");
        assert!(parse_json(r#"{"a":1,"a":2}"#).is_err());
        assert!(parse_json(r#"{"a":{"b":1,"b":2}}"#).is_err());
        let v = parse_json(r#"{"arbiter_surety_profile":{"escrow_id":"nested"},"escrow_id":"top"}"#).unwrap();
        assert_eq!(v.str_field("escrow_id").unwrap(), "top");
        assert_eq!(
            v.req("arbiter_surety_profile").unwrap().str_field("escrow_id").unwrap(),
            "nested"
        );
        assert!(parse_json(r#"{"a":1} extra"#).is_err());
        assert!(parse_json("{\"a\":\"x\ny\"}").is_err());
        let deep = format!("{{\"a\":{}1{}}}", "[".repeat(40), "]".repeat(40));
        assert!(parse_json(&deep).is_err());
        let v = parse_json(r#"{"n":"5"}"#).unwrap();
        assert!(v.u64_field("n").is_err());
    }

    #[test]
    fn cli_json_round_trip_through_special_characters() {
        let profile = ArbiterSuretyProfile {
            version: 1,
            arbiter_pubkey: [2u8; 33],
            fee_bps: 10,
            bond_ceiling_atomic: 500_000,
            bond_address: Some("x\"y\\z\nw\tA".to_string()),
            attestation: SuretyAttestation {
                version: 1,
                arbiter_pubkey: [2u8; 33],
                insurer_pubkey: [3u8; 33],
                bond_ceiling_atomic: 500_000,
                attestation_ref: [9u8; 32],
                valid_from_unix: 10,
                valid_until_unix: 20,
                insurer_signature: vec![0x30, 0x00],
                arbiter_signature: vec![0x30, 0x01],
            },
            revoked: false,
            profile_signature: vec![0x30, 0x02],
        };
        let text = surety_profile_json(&profile);
        let parsed = parse_json(&text).unwrap();
        let back = parse_surety_profile_json(&parsed).unwrap();
        assert_eq!(back, profile);
        let escaped = text.replace('x', "\\u0078");
        let parsed2 = parse_json(&escaped).unwrap();
        assert_eq!(parse_surety_profile_json(&parsed2).unwrap().bond_address, profile.bond_address);
    }

    #[test]
    fn cli_create_round_trip_through_json_escapes() {
        use mastercoin_wire::address::Address as WAddress;
        let dir = std::env::temp_dir().join(format!(
            "mastercoin_home_escrow_cli_test_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, text: &str| -> String {
            let p = dir.join(name);
            std::fs::write(&p, text).unwrap();
            p.to_string_lossy().into_owned()
        };
        let key = |seed: u8| {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Regtest).unwrap()
        };
        let (homeowner, contractor, arbiter, insurer) = (key(11), key(22), key(33), key(44));
        let now = 1_700_000_000u64;
        let bond = WAddress::p2pkh_from_pubkey(&arbiter.compressed_pubkey(), Network::Regtest).encode();
        let profile = mastercoin_channel_escrow::issue_profile(
            &arbiter, &insurer, 0, 1_000_000, Some(bond.clone()), [9u8; 32], now - 10, now + 100_000,
        )
        .unwrap();
        // Encode the bond address's first character as a \u escape in
        // the profile file: the strict parser must decode it back to
        // the exact signed string or the profile signature would fail.
        let escaped_bond = format!("\\u{:04x}{}", bond.as_bytes()[0], &bond[1..]);
        let profile_text =
            mastercoin_escrow::btc_escrow::surety_profile_json(&profile).replace(&bond, &escaped_bond);
        let args: Vec<String> = [
            "--network", "regtest",
            "--homeowner-pubkey-file", &write("h.pk", &hex::encode(&homeowner.compressed_pubkey())),
            "--contractor-pubkey-file", &write("c.pk", &hex::encode(&contractor.compressed_pubkey())),
            "--arbiter-pubkey-file", &write("a.pk", &hex::encode(&arbiter.compressed_pubkey())),
            "--homeowner-address", &WAddress::p2pkh_from_pubkey(&homeowner.compressed_pubkey(), Network::Regtest).encode(),
            "--contractor-address", &WAddress::p2pkh_from_pubkey(&contractor.compressed_pubkey(), Network::Regtest).encode(),
            "--amount-sats", "100000",
            "--refund-locktime", "500000",
            "--job-digest", &hex::encode(&[7u8; 32]),
            "--surety-profile-file", &write("profile.json", &profile_text),
            "--trusted-insurer-pubkey-file", &write("i.pk", &hex::encode(&insurer.compressed_pubkey())),
            "--revocation-status-file", &write("status.json", &{
                let mut st = ArbiterRevocationStatus::for_revocations(arbiter.compressed_pubkey(), insurer.compressed_pubkey(), now, &[]);
                st.sign(&insurer).unwrap();
                format!("{{\"arbiter_pubkey\":\"{}\",\"insurer_pubkey\":\"{}\",\"as_of_unix\":{},\"revocation_digests\":[],\"insurer_signature_hex\":\"{}\"}}", hex::encode(&st.arbiter_pubkey), hex::encode(&st.insurer_pubkey), st.as_of_unix, hex::encode(&st.insurer_signature))
            }),
            "--now-unix", &now.to_string(),
            "--out", &dir.join("escrow.json").to_string_lossy(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        cmd_create(&args).unwrap();
        let escrow = load_escrow(&dir.join("escrow.json").to_string_lossy()).unwrap();
        assert_eq!(
            escrow.arbiter_surety_profile.unwrap().bond_address.as_deref(),
            Some(bond.as_str())
        );
        // Funding without an external revocation source fails closed.
        let fund_args: Vec<String> = [
            "--escrow", &dir.join("escrow.json").to_string_lossy(),
            "--utxo", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:0:200000:p2pkh",
            "--change", &WAddress::p2pkh_from_pubkey(&homeowner.compressed_pubkey(), Network::Regtest).encode(),
            "--trusted-insurer-pubkey-file", &write("i2.pk", &hex::encode(&insurer.compressed_pubkey())),
            "--now-unix", &now.to_string(),
            "--out", &dir.join("funded.json").to_string_lossy(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let err = cmd_fund(&fund_args).unwrap_err();
        assert!(err.contains("revocation"), "{err}");
        // --no-revocations is refused even though a local escrow_id can
        // be recomputed after deleting revocations.
        let mut no_rev_args = fund_args.clone();
        no_rev_args.push("--no-revocations".to_string());
        let err = cmd_fund(&no_rev_args).unwrap_err();
        assert!(err.contains("--no-revocations is refused"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn no_revocations_rejected_by_parse_flags_on_every_subcommand() {
        // [B2c]: the refusal lives in parse_flags, so even a
        // cooperative/unsigned spend shape (which never reaches the
        // arbiter-evidence loaders) fails closed.
        let args: Vec<String> = ["--escrow", "e.json", "--no-revocations"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let err = parse_flags(&args, &["--escrow", "--no-revocations"]).unwrap_err();
        assert!(err.contains("--no-revocations is refused"), "{err}");
    }

    #[test]
    fn verify_surety_honors_stored_revocations_and_records_new_ones() {
        use mastercoin_wire::address::Address as WAddress;
        let dir = std::env::temp_dir().join(format!(
            "mastercoin_home_escrow_verify_surety_test_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, text: &str| -> String {
            let p = dir.join(name);
            std::fs::write(&p, text).unwrap();
            p.to_string_lossy().into_owned()
        };
        let key = |seed: u8| {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Regtest).unwrap()
        };
        let (homeowner, contractor, arbiter, insurer) = (key(11), key(22), key(33), key(44));
        let now = 1_700_000_000u64;
        let bond = WAddress::p2pkh_from_pubkey(&arbiter.compressed_pubkey(), Network::Regtest).encode();
        let profile = mastercoin_channel_escrow::issue_profile(
            &arbiter, &insurer, 0, 1_000_000, Some(bond), [9u8; 32], now - 10, now + 100_000,
        )
        .unwrap();
        let profile_file = write("profile.json", &mastercoin_escrow::btc_escrow::surety_profile_json(&profile));
        let insurer_file = write("i.pk", &hex::encode(&insurer.compressed_pubkey()));
        let status_json = |st: &ArbiterRevocationStatus| -> String {
            format!("{{\"arbiter_pubkey\":\"{}\",\"insurer_pubkey\":\"{}\",\"as_of_unix\":{},\"revocation_digests\":[{}],\"insurer_signature_hex\":\"{}\"}}",
                hex::encode(&st.arbiter_pubkey), hex::encode(&st.insurer_pubkey), st.as_of_unix,
                st.revocation_digests.iter().map(|d| format!("\"{}\"", hex::encode(d))).collect::<Vec<_>>().join(","),
                hex::encode(&st.insurer_signature))
        };
        let empty_status_file = write("status_empty.json", &status_json(&{
            let mut st = ArbiterRevocationStatus::for_revocations(arbiter.compressed_pubkey(), insurer.compressed_pubkey(), now, &[]);
            st.sign(&insurer).unwrap();
            st
        }));
        // Create a clean escrow (no revocations).
        let create_args: Vec<String> = [
            "--network", "regtest",
            "--homeowner-pubkey-file", &write("h.pk", &hex::encode(&homeowner.compressed_pubkey())),
            "--contractor-pubkey-file", &write("c.pk", &hex::encode(&contractor.compressed_pubkey())),
            "--arbiter-pubkey-file", &write("a.pk", &hex::encode(&arbiter.compressed_pubkey())),
            "--homeowner-address", &WAddress::p2pkh_from_pubkey(&homeowner.compressed_pubkey(), Network::Regtest).encode(),
            "--contractor-address", &WAddress::p2pkh_from_pubkey(&contractor.compressed_pubkey(), Network::Regtest).encode(),
            "--amount-sats", "100000",
            "--refund-locktime", "500000",
            "--job-digest", &hex::encode(&[7u8; 32]),
            "--surety-profile-file", &profile_file,
            "--trusted-insurer-pubkey-file", &insurer_file,
            "--revocation-status-file", &empty_status_file,
            "--now-unix", &now.to_string(),
            "--out", &dir.join("escrow.json").to_string_lossy(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        cmd_create(&create_args).unwrap();
        // An authentic insurer-signed revocation for this arbiter.
        let mut revocation = ArbiterRevocation {
            arbiter_pubkey: arbiter.compressed_pubkey(),
            revoked_at_unix: now,
            reason_code: 1,
            signer_pubkey: insurer.compressed_pubkey(),
            signature: Vec::new(),
        };
        revocation.sign(&insurer).unwrap();
        let revocation_file = write("rev.json", &format!(
            "{{\"arbiter_pubkey\":\"{}\",\"revoked_at_unix\":{},\"reason_code\":{},\"signer_pubkey\":\"{}\",\"signature_hex\":\"{}\"}}",
            hex::encode(&revocation.arbiter_pubkey), revocation.revoked_at_unix, revocation.reason_code,
            hex::encode(&revocation.signer_pubkey), hex::encode(&revocation.signature)
        ));
        let revoked_status_file = write("status_revoked.json", &status_json(&{
            let mut st = ArbiterRevocationStatus::for_revocations(arbiter.compressed_pubkey(), insurer.compressed_pubkey(), now, std::slice::from_ref(&revocation));
            st.sign(&insurer).unwrap();
            st
        }));
        // Recording path [B2b]: verify-surety fails closed (revoked)
        // but persists the authenticated revocation to --out.
        let recorded = dir.join("recorded.json").to_string_lossy().into_owned();
        let verify_args: Vec<String> = [
            "--escrow", &dir.join("escrow.json").to_string_lossy(),
            "--surety-profile-file", &profile_file,
            "--trusted-insurer-pubkey-file", &insurer_file,
            "--revocation-file", &revocation_file,
            "--revocation-status-file", &revoked_status_file,
            "--now-unix", &now.to_string(),
            "--out", &recorded,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let err = cmd_verify_surety(&verify_args).unwrap_err();
        assert!(err.contains("arbiter is revoked"), "{err}");
        let recorded_escrow = load_escrow(&recorded).unwrap();
        assert_eq!(recorded_escrow.arbiter_revocations.len(), 1);
        // Stored-revocation union [B2a]: the recorded escrow must now
        // fail verify-surety even against a fresh empty status — the
        // stored revocation is unioned in, so the status no longer
        // matches the revocation set.
        let mut verify_args2 = verify_args.clone();
        let status_pos = verify_args2.iter().position(|a| a == "--revocation-status-file").unwrap();
        verify_args2[status_pos + 1] = empty_status_file.clone();
        let escrow_pos = verify_args2.iter().position(|a| a == "--escrow").unwrap();
        verify_args2[escrow_pos + 1] = recorded.clone();
        let rev_pos = verify_args2.iter().position(|a| a == "--revocation-file").unwrap();
        verify_args2.remove(rev_pos + 1);
        verify_args2.remove(rev_pos);
        let err = cmd_verify_surety(&verify_args2).unwrap_err();
        assert!(err.contains("revocation"), "{err}");
        // Non-Created refusal [B2a]: --out may not replace the profile
        // or recompute escrow_id on a funded escrow.
        let mut funded = load_escrow(&dir.join("escrow.json").to_string_lossy()).unwrap();
        funded.funding = Some(mastercoin_escrow::btc_escrow::BtcFundingRef {
            outpoint: OutPoint::from_display_hex(&"aa".repeat(32), 0).unwrap(),
            value_sats: 200_000,
        });
        funded.state = BtcEscrowState::Funded;
        let funded_file = write("funded.json", &escrow_state_json(&funded));
        let verify_args3: Vec<String> = [
            "--escrow", &funded_file,
            "--surety-profile-file", &profile_file,
            "--trusted-insurer-pubkey-file", &insurer_file,
            "--revocation-status-file", &empty_status_file,
            "--now-unix", &now.to_string(),
            "--out", &dir.join("funded_out.json").to_string_lossy(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let err = cmd_verify_surety(&verify_args3).unwrap_err();
        assert!(err.contains("created state"), "{err}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cli_fund_enforces_conservation_on_imported_and_local_paths() {
        use mastercoin_wire::address::Address as WAddress;
        use mastercoin_wire::tx::{TxIn, TxOut, DEFAULT_SEQUENCE};
        let dir = std::env::temp_dir().join(format!(
            "mastercoin_home_escrow_fund_conservation_{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, text: &str| -> String {
            let p = dir.join(name);
            std::fs::write(&p, text).unwrap();
            p.to_string_lossy().into_owned()
        };
        let key = |seed: u8| {
            let mut b = [0u8; 32];
            b[31] = seed;
            SecretKey::from_bytes(b, Network::Regtest).unwrap()
        };
        let (homeowner, contractor, arbiter, insurer) = (key(11), key(22), key(33), key(44));
        let now = 1_700_000_000u64;
        let profile = mastercoin_channel_escrow::issue_profile(
            &arbiter, &insurer, 0, 1_000_000, None, [9u8; 32], now - 10, now + 100_000,
        )
        .unwrap();
        let profile_file = write("profile.json", &surety_profile_json(&profile));
        let insurer_file = write("i.pk", &hex::encode(&insurer.compressed_pubkey()));
        let status_file = write("status.json", &{
            let mut st = ArbiterRevocationStatus::for_revocations(
                arbiter.compressed_pubkey(),
                insurer.compressed_pubkey(),
                now,
                &[],
            );
            st.sign(&insurer).unwrap();
            format!(
                "{{\"arbiter_pubkey\":\"{}\",\"insurer_pubkey\":\"{}\",\"as_of_unix\":{},\"revocation_digests\":[],\"insurer_signature_hex\":\"{}\"}}",
                hex::encode(&st.arbiter_pubkey),
                hex::encode(&st.insurer_pubkey),
                st.as_of_unix,
                hex::encode(&st.insurer_signature)
            )
        });
        let homeowner_addr =
            WAddress::p2wpkh_from_pubkey(&homeowner.compressed_pubkey(), Network::Regtest);
        let contractor_addr =
            WAddress::p2wpkh_from_pubkey(&contractor.compressed_pubkey(), Network::Regtest);
        let h_pk = write("h.pk", &hex::encode(&homeowner.compressed_pubkey()));
        let c_pk = write("c.pk", &hex::encode(&contractor.compressed_pubkey()));
        let a_pk = write("a.pk", &hex::encode(&arbiter.compressed_pubkey()));
        let h_key = write("h.key", &homeowner.to_wif());

        let mk_escrow = |name: &str, locktime: &str| -> String {
            let out = dir.join(name).to_string_lossy().into_owned();
            let args: Vec<String> = [
                "--network", "regtest",
                "--homeowner-pubkey-file", &h_pk,
                "--contractor-pubkey-file", &c_pk,
                "--arbiter-pubkey-file", &a_pk,
                "--homeowner-address", &homeowner_addr.encode(),
                "--contractor-address", &contractor_addr.encode(),
                "--amount-sats", "100000",
                "--refund-locktime", locktime,
                "--job-digest", &hex::encode(&[7u8; 32]),
                "--surety-profile-file", &profile_file,
                "--trusted-insurer-pubkey-file", &insurer_file,
                "--revocation-status-file", &status_file,
                "--now-unix", &now.to_string(),
                "--out", &out,
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            cmd_create(&args).unwrap();
            out
        };

        let escrow1_path = mk_escrow("escrow1.json", "500000");
        let escrow1 = load_escrow(&escrow1_path).unwrap();

        // 1) Imported --funding-tx-hex spending 1,000 sats to pay 100,000 sats must fail closed.
        let tiny_prev_tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint { txid: [0x11; 32], vout: 0 },
                script_sig: vec![0x01, 0x01],
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: 1_000,
                script_pubkey: homeowner_addr.script_pubkey(),
            }],
            lock_time: 0,
        };
        let tiny_outpoint = OutPoint { txid: txid_of(&tiny_prev_tx), vout: 0 };
        let mut bogus_tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: tiny_outpoint.clone(),
                script_sig: Vec::new(),
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: escrow1.terms.amount_sats,
                script_pubkey: escrow1.escrow_script.script_pubkey.clone(),
            }],
            lock_time: 0,
        };
        mastercoin_tx::sighash::sign_p2wpkh_input(&mut bogus_tx, 0, 1_000, &homeowner).unwrap();
        let bad_out = dir.join("bad_funded.json");
        let import_bad_args: Vec<String> = [
            "--escrow", &escrow1_path,
            "--funding-tx-hex", &hex::encode(&bogus_tx.serialize()),
            "--utxo", &format!("{}:0:1000:p2wpkh", tiny_outpoint.display_txid()),
            "--prev-tx-hex", &hex::encode(&tiny_prev_tx.serialize()),
            "--trusted-insurer-pubkey-file", &insurer_file,
            "--revocation-status-file", &status_file,
            "--now-unix", &now.to_string(),
            "--out", &bad_out.to_string_lossy(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert!(cmd_fund(&import_bad_args).is_err());
        assert!(!bad_out.exists());

        // 2) Locally built funding (200,000 sats in -> 100,000 escrow + change + fee) succeeds,
        // and importing that same conserving signed tx on a second escrow also succeeds.
        let good_prev_tx = Transaction {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint { txid: [0x22; 32], vout: 0 },
                script_sig: vec![0x01, 0x02],
                sequence: DEFAULT_SEQUENCE,
                witness: Vec::new(),
            }],
            outputs: vec![TxOut {
                value: 200_000,
                script_pubkey: homeowner_addr.script_pubkey(),
            }],
            lock_time: 0,
        };
        let good_outpoint = OutPoint { txid: txid_of(&good_prev_tx), vout: 0 };
        let good_utxo_spec = format!("{}:0:200000:p2wpkh", good_outpoint.display_txid());
        let local_out = dir.join("local_funded.json").to_string_lossy().into_owned();
        let local_args: Vec<String> = [
            "--escrow", &escrow1_path,
            "--utxo", &good_utxo_spec,
            "--homeowner-key-file", &h_key,
            "--change", &homeowner_addr.encode(),
            "--fee-rate", "5",
            "--trusted-insurer-pubkey-file", &insurer_file,
            "--revocation-status-file", &status_file,
            "--now-unix", &now.to_string(),
            "--out", &local_out,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        cmd_fund(&local_args).unwrap();
        assert_eq!(load_escrow(&local_out).unwrap().state, BtcEscrowState::Funded);

        let escrow2_path = mk_escrow("escrow2.json", "500010");
        let escrow2 = load_escrow(&escrow2_path).unwrap();
        let built = build_btc_funding_tx(
            &escrow2,
            vec![parse_utxo(&good_utxo_spec, Some(&homeowner)).unwrap()],
            homeowner_addr,
            5,
        )
        .unwrap();
        let imported_out = dir.join("imported_funded.json").to_string_lossy().into_owned();
        let import_ok_args: Vec<String> = [
            "--escrow", &escrow2_path,
            "--funding-tx-hex", &hex::encode(&built.tx.serialize()),
            "--utxo", &good_utxo_spec,
            "--prev-tx-hex", &hex::encode(&good_prev_tx.serialize()),
            "--trusted-insurer-pubkey-file", &insurer_file,
            "--revocation-status-file", &status_file,
            "--now-unix", &now.to_string(),
            "--out", &imported_out,
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        cmd_fund(&import_ok_args).unwrap();
        assert_eq!(load_escrow(&imported_out).unwrap().state, BtcEscrowState::Funded);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn revocation_source_is_required_for_arbiter_operations() {
        let f = BTreeMap::new();
        assert!(load_trusted_revocation_evidence(&f).is_err());
        let mut f = BTreeMap::new();
        f.insert("--no-revocations".to_string(), vec!["true".to_string()]);
        let err = load_trusted_revocation_evidence(&f).unwrap_err();
        assert!(err.contains("--no-revocations is refused"), "{err}");
        assert!(load_revocations_checked(&f).is_err());
    }
}
