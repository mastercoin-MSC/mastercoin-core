//! `mastercoin-home-demo` — Mastercoin home-services demo CLI (experimental, Signet/regtest only, not audited, no real funds).
//!
//! Issues and transfers transferable warranties, records property title
//! transfers, seals the DCAN anchor payload, and verifies exported
//! attestations offline. State files hold public data only; secret keys are
//! read from files, never from argv, and never printed.
//!
//! Trust model (2026-12-31 redesign):
//! * Hold events are signed only by a configured hold-authority key and
//!   warranty-claim events only by the warrantor/issuer key. Signatures
//!   bind network (`signet`), title/property, event type, authority key
//!   and contents (see `vault_legal_hold_payload` / `warranty_claim/v1`)
//!   and are reverified with real secp256k1 ECDSA on every verify path.
//!   The holder has neither key and cannot create, alter or release them;
//!   there is no unsigned or holder-signed release path. Verifiers pin
//!   the authority keys independently (`--expected-hold-authorities`,
//!   `--expected-warrantor-pubkeys`); keys read from the file being
//!   verified are never trusted on their own. Legacy unsigned holds or
//!   claims (empty signature) fail verification.
//! * A payload minted from the same local file (`title-anchor-payload`,
//!   `--anchor-payload`, bare `--op-return`) is NEVER trusted evidence.
//!   The current head never comes from the holder: `--head-attestation
//!   FILE` is an authority-signed `head_attestation/v1` log (hold
//!   authority for titles, warrantor for warranties; keys independently
//!   configured via `--expected-hold-authorities` /
//!   `--expected-warrantor-pubkeys`, the same config as event signatures)
//!   binding title id, network, head anchor txid, anchor height, monotonic
//!   seq and the full event set it covers. The newest entry wins; an
//!   attested state that omits an event in the newest entry, or replays an
//!   older entry, fails. `--pinned-head-anchor-txid` is accepted only as
//!   an equality check against that attested head, never as a trust root.
//! * Anchors must be proven on chain, never by caller-supplied bytes
//!   alone: `--spv-proof FILE` proves txid-in-block via a Merkle branch
//!   into a block header, plus a PoW header chain linking that header to
//!   a compiled Signet checkpoint (see `SIGNET_CHECKPOINT_*` below:
//!   Signet genesis, height 0) with at least `MIN_CONFIRMATIONS`
//!   confirmations. Null-prevout / coinbase-shaped / zero-input txs are
//!   rejected as anchors. `--signet-rpc URL` optionally adds node
//!   confirmation (`getrawtransaction`/`getblockheader`/`gettxoutproof`).
//!   With neither SPV nor RPC proof, verification fails closed and never
//!   prints `signet_anchored:true`; that field is true only for a proven
//!   confirmed Signet anchor at the reported height. Regtest test proofs
//!   (`--spv-mode regtest-test` + `--spv-test-checkpoint`, accepted only
//!   for regtest head attestations) print `regtest_anchored:true` and
//!   `signet_anchored:false` instead; a test checkpoint can never be
//!   used on the Signet path.
//! * Anchors are append-only and the check is mandatory: every verify /
//!   title-transfer requires `--anchor-chain FILE` (entries `{txid,
//!   tx_hex,prev_txid,chain_hashes}`) verified from the pinned genesis
//!   txid through the authority-attested head: links, strict prefix
//!   extension of the title chain, and increasing epochs are all
//!   checked. Forks, reordering, omitted/replaced anchors and rollback
//!   to an older head (stale replay, even with its own older payload/tx)
//!   fail.
//! * Hold/claim state is derived only from those authenticated,
//!   anchored events and the same checks gate `verify-title`,
//!   `verify`, `title-transfer` and anchor creation. `export` only
//!   creates an attestation; it grants no verified status.

use std::collections::BTreeMap;
use std::path::Path;

use mastercoin_escrow::privacy::fill_os_random;
use mastercoin_escrow::{
    canonical_hold_authorities, compute_title_chain_hashes, head_event_set_digest,
    sign_head_attestation, sign_vault_legal_hold, validate_hold_reason,
    verify_head_attestation_sig, LegalHold, PropertyVault, TitleAttestation, TitleLegalHoldRecord,
    TitleTransferRecord, WarrantyAttestation, WarrantyPassport, WarrantyRecord, WarrantyStatus,
    WarrantyTransferRecord, TITLE_DCAN_PROFILE, WARRANTY_PASSPORT_DCAN_PROFILE,
};
use mastercoin_tx::crypto::SecretKey;
use mastercoin_wire::address::Network;
use mastercoin_wire::ductor_anchor::{ductor_merkle_root, ductor_profile_digest, DuctorL1Anchor};
use mastercoin_wire::hash::{sha256, sha256d};
use mastercoin_wire::hex;
use mastercoin_wire::tx::{OutPoint, Transaction, TxIn, TxOut};

const MAX_FILE_BYTES: usize = 1_048_576;

/// Compiled Signet checkpoint the SPV header chain must link back to:
/// Signet genesis block, height 0 (Bitcoin Core `chainparams` signet
/// genesis hash). Deliberately the genesis block so the constant is
/// independently auditable from any Signet node (`getblockhash 0`);
/// verifiers supply headers from height 1 onward. A maintainer may move
/// this to a later height/hash only in a separate, explicit change.
const SIGNET_CHECKPOINT_HEIGHT: u64 = 0;
const SIGNET_CHECKPOINT_HASH: &str =
    "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6";
/// Minimum confirmations (anchor block plus successors) for `*_anchored`.
const MIN_CONFIRMATIONS: u64 = 6;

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
        "head-attest" => cmd_head_attest(&args[1..]),
        "title-anchor-payload" => cmd_title_anchor_payload(&args[1..]),
        "title-anchor-tx" => cmd_title_anchor_tx(&args[1..]),
        "anchor-payload" => cmd_anchor_payload(&args[1..]),
        "anchor-tx" => cmd_anchor_tx(&args[1..]),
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
         \x20 vault-create --vault FILE --vault-id ID --controller-pubkey HEX66 [--hold-authorities HEX66,HEX66]\n\
         \x20 title-transfer --vault FILE --controller-key FILE --new-controller HEX66 --price N --sale-unix UNIX --anchor-tx HEX --anchor-txid HEX --head-attestation FILE --spv-proof FILE --anchor-chain FILE --pinned-genesis-anchor-txid HEX --expected-hold-authorities HEX66[,...] [--pinned-head-anchor-txid HEX] [--spv-mode signet|regtest-test --spv-test-checkpoint H:HASH] [--signet-rpc URL]\n\
         \x20 title-hold --vault FILE --hold-id ID --reason TEXT --placed-by-key FILE [--placed-unix UNIX]\n\
         \x20 head-attest --vault FILE|--passport FILE --authority-key FILE --head-anchor-txid HEX --anchor-height N --seq N --out FILE [--network signet|regtest]  (hold-authority/warrantor only; appends to the log)\n\
         \x20 anchor-payload --passport FILE --epoch-seq N [--prev-anchor-txid HEX]  (creation only, never trusted evidence)\n\
         \x20 anchor-tx --passport FILE --epoch-seq N [--prev-anchor-txid HEX]  (fundless regtest test tx, never broadcast)\n\
         \x20 title-anchor-payload --vault FILE --epoch-seq N [--prev-anchor-txid HEX]  (creation only, never trusted evidence)\n\
         \x20 title-anchor-tx --vault FILE --epoch-seq N [--prev-anchor-txid HEX]  (fundless regtest test tx, never broadcast)\n\
         \x20 export --passport FILE --out FILE\n\
         \x20 export --vault FILE --controller-key FILE --out FILE\n\
         \x20 verify --attestation FILE --anchor-tx HEX --anchor-txid HEX --head-attestation FILE --spv-proof FILE --anchor-chain FILE --pinned-genesis-anchor-txid HEX --expected-warrantor-pubkeys HEX66[,...] [--pinned-head-anchor-txid HEX] [--spv-mode signet|regtest-test --spv-test-checkpoint H:HASH] [--signet-rpc URL]\n\
         \x20 verify-title --attestation FILE --anchor-tx HEX --anchor-txid HEX --head-attestation FILE --spv-proof FILE --anchor-chain FILE --pinned-genesis-anchor-txid HEX --expected-hold-authorities HEX66[,...] [--pinned-head-anchor-txid HEX] [--expected-genesis-pubkey HEX66] [--expected-property-ref REF] [--spv-mode signet|regtest-test --spv-test-checkpoint H:HASH] [--signet-rpc URL]\n\
         \n\
         TRUST INPUTS: --head-attestation is the authority-signed head log obtained independently of the file being verified; --expected-hold-authorities / --expected-warrantor-pubkeys are the independently configured authority keys; --spv-proof is (block_height,tx_index,merkle_branch,headers) proving the anchor tx confirmed under a PoW chain linking to the compiled Signet checkpoint (genesis, height 0; MIN 6 confirmations), or, only with --spv-mode regtest-test, to --spv-test-checkpoint for regtest-generated test proofs (never yields signet_anchored:true). --pinned-head-anchor-txid, if given, must equal the authority-attested head. A payload minted from the same local file, a bare --op-return/--anchor-payload, a null-prevout tx, or a tx whose hash does not equal the attested head txid is rejected. anchor-tx transactions are disposable regtest test evidence only and must never be broadcast."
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
                if self.bytes[self.pos] == b'-' {
                    self.pos += 1;
                    if self.pos >= self.bytes.len() {
                        return Err("invalid number".into());
                    }
                }
                // int part: 0 | [1-9][0-9]*  (leading zeros rejected)
                if self.bytes[self.pos] == b'0' {
                    self.pos += 1;
                    if self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        return Err("leading-zero integer in JSON".into());
                    }
                } else if self.bytes[self.pos].is_ascii_digit() {
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                } else {
                    return Err("invalid number".into());
                }
                // fraction
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'.' {
                    self.pos += 1;
                    if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                        return Err("invalid number fraction".into());
                    }
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                // exponent
                if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'e' | b'E') {
                    self.pos += 1;
                    if self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b'+' | b'-') {
                        self.pos += 1;
                    }
                    if self.pos >= self.bytes.len() || !self.bytes[self.pos].is_ascii_digit() {
                        return Err("invalid number exponent".into());
                    }
                    while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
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
                            let read_hex4 = |p: &JsonParser<'a>| -> Result<u32, String> {
                                if p.pos + 4 > p.bytes.len() {
                                    return Err("truncated \\u escape".into());
                                }
                                let h = std::str::from_utf8(&p.bytes[p.pos..p.pos + 4])
                                    .map_err(|_| "invalid \\u escape".to_string())?;
                                if !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                                    return Err("invalid \\u escape".into());
                                }
                                u32::from_str_radix(h, 16).map_err(|_| "invalid \\u escape".to_string())
                            };
                            let cp = read_hex4(self)?;
                            self.pos += 4;
                            if (0xD800..0xDC00).contains(&cp) {
                                // high surrogate: must be followed by \uXXXX low surrogate
                                if self.pos + 2 > self.bytes.len()
                                    || self.bytes[self.pos] != b'\\'
                                    || self.bytes[self.pos + 1] != b'u'
                                {
                                    return Err("unpaired UTF-16 high surrogate in JSON string".into());
                                }
                                self.pos += 2;
                                let lo = read_hex4(self)?;
                                self.pos += 4;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err("unpaired UTF-16 high surrogate in JSON string".into());
                                }
                                let combined = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
                                out.push(
                                    char::from_u32(combined)
                                        .ok_or_else(|| "invalid surrogate pair".to_string())?,
                                );
                            } else if (0xDC00..0xE000).contains(&cp) {
                                return Err("unpaired UTF-16 low surrogate in JSON string".into());
                            } else {
                                out.push(
                                    char::from_u32(cp)
                                        .ok_or_else(|| "invalid \\u codepoint".to_string())?,
                                );
                            }
                        }
                        _ => return Err("invalid string escape".into()),
                    }
                }
                c if c < 0x20 => {
                    return Err("unescaped control character in JSON string".into());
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
    holds: Vec<TitleLegalHoldRecord>,
    transfers: Vec<VaultTransfer>,
    last_digest: [u8; 32],
    hold_authorities: Vec<[u8; 33]>,
    chain_hashes: Vec<String>,
}

impl VaultState {
    fn to_vault(&self) -> Result<PropertyVault, String> {
        let mut v = PropertyVault::enroll_with_hold_authorities(
            self.vault_id.clone(),
            self.controller,
            self.recovery.clone(),
            self.hold_authorities.clone(),
        )
        .map_err(|e| e.to_string())?;
        v.prior_controllers = self.prior.clone();
        for h in &self.holds {
            v.place_legal_hold(LegalHold {
                hold_id: h.hold_id.clone(),
                placed_by: h.placed_by,
                reason: h.reason.clone(),
                placed_unix: h.placed_unix,
            })
            .map_err(|e| e.to_string())?;
        }
        Ok(v)
    }
    /// Hold state derived only from verified signed chain events: the
    /// caller must have run `validate_vault_chain`, whose recomputation
    /// reverifies every hold signature. Never read `holds` without that.
    fn verified_legal_hold_active(&self) -> bool {
        !self.holds.is_empty()
    }
    fn title_transfers(&self) -> Vec<TitleTransferRecord> {
        self.transfers
            .iter()
            .map(|t| TitleTransferRecord {
                from_pubkey: t.from_pubkey,
                to_pubkey: t.to_pubkey,
                price: t.price,
                sale_unix: t.sale_unix,
                sig: t.sig.clone(),
            })
            .collect()
    }
    fn recompute_chain(&self) -> Result<Vec<String>, String> {
        compute_title_chain_hashes(
            &self.vault_id,
            &self.genesis_controller,
            &self.hold_authorities,
            &self.title_transfers(),
            &self.holds,
        )
        .map_err(|e| e.to_string())
    }
    fn refresh_chain(&mut self) -> Result<(), String> {
        self.chain_hashes = self.recompute_chain()?;
        Ok(())
    }
}

fn parse_pubkey_list(s: &str, label: &str) -> Result<Vec<[u8; 33]>, String> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        out.push(parse_pubkey(part, label)?);
    }
    canonical_hold_authorities(&out).map_err(|e| e.to_string())
}

/// Trusted anchor evidence extracted from an actual transaction.
struct AnchorEvidence {
    anchor: DuctorL1Anchor,
    txid: String,
}

fn parse_txid_hex(s: &str, label: &str) -> Result<String, String> {
    let t = s.trim().to_ascii_lowercase();
    let b = hex::decode(&t).map_err(|_| format!("{label} must be 64 hex chars"))?;
    if b.len() != 32 {
        return Err(format!("{label} must be 64 hex chars (32 bytes)"));
    }
    Ok(t)
}

/// Anchor-link leaf committing a non-genesis anchor to its predecessor.
fn anchor_link_leaf(prev_txid: &str, last_chain_hash: &str) -> Result<String, String> {
    let prev = hex::decode(prev_txid).map_err(|_| "invalid prev anchor txid".to_string())?;
    let mut pre = Vec::new();
    pre.extend_from_slice(b"mastercoin-title-anchor-link-v1\0");
    pre.extend_from_slice(&prev);
    pre.extend_from_slice(last_chain_hash.as_bytes());
    Ok(hex::encode(&sha256(&pre)))
}

/// Merkle root + entry count for `chain_hashes`, with an anchor-link leaf
/// appended when `prev_txid` is present (append-only anchor chain).
fn anchored_root(
    chain_hashes: &[String],
    prev_txid: Option<&str>,
) -> Result<([u8; 32], u32), String> {
    if chain_hashes.is_empty() {
        return Err("cannot anchor empty chain".into());
    }
    let mut leaves: Vec<String> = chain_hashes.to_vec();
    if let Some(prev) = prev_txid {
        leaves.push(anchor_link_leaf(prev, chain_hashes.last().unwrap())?);
    }
    let refs: Vec<&str> = leaves.iter().map(|s| s.as_str()).collect();
    let root = ductor_merkle_root(&refs).map_err(|e| e.to_string())?;
    Ok((root, leaves.len() as u32))
}

fn build_anchor(chain_hashes: &[String], epoch_seq: u64, prev_txid: Option<&str>, profile: &str) -> Result<DuctorL1Anchor, String> {
    let (root, count) = anchored_root(chain_hashes, prev_txid)?;
    let a = DuctorL1Anchor { epoch_seq, entry_count: count, merkle_root: root, profile_digest: ductor_profile_digest(profile) };
    a.validate().map_err(|e| e.to_string())?;
    Ok(a)
}

fn check_anchor(anchor: &DuctorL1Anchor, chain_hashes: &[String], prev_txid: Option<&str>, profile: &str) -> Result<(), String> {
    anchor.validate().map_err(|e| e.to_string())?;
    if anchor.profile_digest != ductor_profile_digest(profile) {
        return Err("anchor profile mismatch".into());
    }
    let (root, count) = anchored_root(chain_hashes, prev_txid)?;
    if anchor.merkle_root != root || anchor.entry_count != count {
        return Err("anchor does not match anchored chain (possible dropped/reordered event or stale anchor)".into());
    }
    Ok(())
}

/// Extract the single DCAN anchor from a raw transaction, rejecting
/// missing and ambiguous OP_RETURN outputs.
fn anchor_from_tx_bytes(raw: &[u8], requested_txid: &str) -> Result<AnchorEvidence, String> {
    let tx = Transaction::deserialize(raw).map_err(|e| format!("invalid anchor tx: {e}"))?;
    if tx.inputs.is_empty() {
        return Err("anchor tx must have at least one input (zero-input tx rejected)".into());
    }
    if tx.inputs.iter().any(|i| i.previous_output.txid == [0u8; 32] && i.previous_output.vout == u32::MAX) {
        return Err("anchor tx has a null prevout (coinbase-shaped dummy tx rejected as anchor)".into());
    }
    let actual = tx.txid_hex();
    if actual != requested_txid {
        return Err(format!("anchor tx does not hash to requested txid (got {actual})"));
    }
    let op_returns = tx.outputs.iter().filter(|o| o.script_pubkey.first() == Some(&0x6a)).count();
    if op_returns != 1 {
        return Err(format!("anchor tx must contain exactly one OP_RETURN output, found {op_returns}"));
    }
    let mut dcan = Vec::new();
    for o in &tx.outputs {
        if let Ok(a) = DuctorL1Anchor::from_op_return_script(&o.script_pubkey) {
            dcan.push(a);
        }
    }
    if dcan.len() != 1 {
        return Err(format!("anchor tx must contain exactly one DCAN anchor, found {}", dcan.len()));
    }
    Ok(AnchorEvidence { anchor: dcan.into_iter().next().unwrap(), txid: actual })
}

/// One authority-signed head attestation entry.
#[derive(Clone)]
struct HeadAtt {
    kind: String,
    network: String,
    title_id: String,
    head_txid: String,
    anchor_height: u64,
    seq: u64,
    chain_hashes: Vec<String>,
    signer: [u8; 33],
    sig: Vec<u8>,
}

fn head_entry_from_json(e: &Json) -> Result<HeadAtt, String> {
    let mut chain_hashes = Vec::new();
    for h in e.get("chain_hashes").and_then(Json::as_arr).ok_or("head attestation missing chain_hashes")? {
        chain_hashes.push(h.as_str().ok_or("head chain_hashes must be strings")?.to_string());
    }
    let h = HeadAtt {
        kind: json_str_field(e, "kind")?,
        network: json_str_field(e, "network")?,
        title_id: json_str_field(e, "title_id")?,
        head_txid: parse_txid_hex(&json_str_field(e, "head_anchor_txid")?, "head_anchor_txid")?,
        anchor_height: json_u64_field(e, "anchor_height")?,
        seq: json_u64_field(e, "seq")?,
        chain_hashes,
        signer: parse_pubkey(&json_str_field(e, "signer_pubkey")?, "signer_pubkey")?,
        sig: parse_sig(&json_str_field(e, "sig")?, "sig")?,
    };
    if json_str_field(e, "event_set_digest")? != head_event_set_digest(&h.chain_hashes) {
        return Err("head attestation event_set_digest does not match its chain_hashes".into());
    }
    Ok(h)
}

fn parse_head_entries(text: &str) -> Result<Vec<HeadAtt>, String> {
    let j = JsonParser::parse(text).map_err(|e| format!("invalid head attestation: {e}"))?;
    let mut out = Vec::new();
    match &j {
        Json::Arr(a) => {
            for e in a {
                out.push(head_entry_from_json(e)?);
            }
        }
        Json::Obj(_) => out.push(head_entry_from_json(&j)?),
        _ => return Err("head attestation must be an object or array of objects".into()),
    }
    if out.is_empty() || out.len() > 1024 {
        return Err("head attestation log must contain 1..=1024 entries".into());
    }
    Ok(out)
}

fn head_entry_to_json(h: &HeadAtt) -> String {
    let chain: Vec<String> = h.chain_hashes.iter().map(|x| q(x)).collect();
    format!(
        "{{\"v\":1,\"kind\":{},\"network\":{},\"title_id\":{},\"head_anchor_txid\":{},\"anchor_height\":{},\"seq\":{},\"chain_hashes\":[{}],\"event_set_digest\":{},\"signer_pubkey\":{},\"sig\":{}}}",
        q(&h.kind), q(&h.network), q(&h.title_id), q(&h.head_txid), h.anchor_height, h.seq,
        chain.join(","), q(&head_event_set_digest(&h.chain_hashes)), q(&hex::encode(&h.signer)), q(&hex::encode(&h.sig)),
    )
}

fn spv_mode(flags: &BTreeMap<String, String>) -> Result<bool, String> {
    match flags.get("--spv-mode").map(String::as_str) {
        None | Some("signet") => Ok(false),
        Some("regtest-test") => Ok(true),
        Some(other) => Err(format!("invalid --spv-mode '{other}' (signet|regtest-test)")),
    }
}

fn expected_network(flags: &BTreeMap<String, String>) -> Result<&'static str, String> {
    Ok(if spv_mode(flags)? { "regtest" } else { "signet" })
}

/// Verify the authority head log and return its newest entry. Every entry
/// must be signed by an independently configured authority for its role;
/// entries must be monotonic (seq, height, append-only event set). The
/// attested state must equal the newest entry's full event set.
fn verify_head(
    flags: &BTreeMap<String, String>,
    kind: &str,
    title_id: &str,
    att_chain: &[String],
    authorities: &[[u8; 33]],
) -> Result<HeadAtt, String> {
    let path = flags.get("--head-attestation").ok_or("authority head attestation required: --head-attestation FILE (signed by the hold authority / warrantor, obtained independently of the holder)")?;
    let entries = parse_head_entries(&read_text(path)?)?;
    let network = expected_network(flags)?;
    let mut prev: Option<&HeadAtt> = None;
    for e in &entries {
        if e.kind != kind {
            return Err(format!("head attestation kind '{}' does not match expected '{kind}' (wrong role)", e.kind));
        }
        if e.network != network {
            return Err(format!("head attestation network '{}' does not match verification network '{network}'", e.network));
        }
        if e.title_id != title_id {
            return Err("head attestation title_id does not match the attested title".into());
        }
        if !authorities.contains(&e.signer) {
            return Err("head attestation signer is not an independently configured authority for this role (holder/wrong-role signer rejected)".into());
        }
        let txid_bytes = parse_bytes32(&e.head_txid, "head_anchor_txid")?;
        verify_head_attestation_sig(&e.signer, &e.network, &e.kind, &e.title_id, &txid_bytes, e.anchor_height, e.seq, &e.chain_hashes, &e.sig)
            .map_err(|e2| format!("head attestation signature invalid: {e2}"))?;
        if let Some(p) = prev {
            if e.seq <= p.seq || e.anchor_height < p.anchor_height {
                return Err("head attestation log is not monotonic (rollback entry)".into());
            }
            if !e.chain_hashes.starts_with(&p.chain_hashes) {
                return Err("head attestation event set is not an append-only extension (fork)".into());
            }
        }
        prev = Some(e);
    }
    let newest = entries.last().unwrap().clone();
    if att_chain != newest.chain_hashes.as_slice() {
        return Err("attested event set does not match the newest authority head attestation (signed hold/claim omitted, or older head replayed)".into());
    }
    if let Some(pin) = flags.get("--pinned-head-anchor-txid") {
        if parse_txid_hex(pin, "--pinned-head-anchor-txid")? != newest.head_txid {
            return Err("--pinned-head-anchor-txid does not equal the authority-attested head".into());
        }
    }
    Ok(newest)
}

struct SpvOutcome {
    anchor_height: u64,
    confirmations: u64,
    regtest: bool,
}

fn display_hash(internal: &[u8; 32]) -> String {
    let mut b = *internal;
    b.reverse();
    hex::encode(&b)
}

fn pow_target(bits: u32) -> Option<[u8; 32]> {
    if bits & 0x0080_0000 != 0 {
        return None;
    }
    let exp = (bits >> 24) as usize;
    let mant = bits & 0x007f_ffff;
    if mant == 0 {
        return None;
    }
    let mut target = [0u8; 32];
    if exp <= 3 {
        let v = mant >> (8 * (3 - exp));
        target[29] = (v >> 16) as u8;
        target[30] = (v >> 8) as u8;
        target[31] = v as u8;
    } else {
        let shift = exp - 3;
        if shift > 29 {
            return None;
        }
        let pos = 32 - 3 - shift;
        target[pos] = (mant >> 16) as u8;
        target[pos + 1] = (mant >> 8) as u8;
        target[pos + 2] = mant as u8;
    }
    Some(target)
}

fn header_hash(header: &[u8]) -> [u8; 32] {
    sha256d(header)
}

/// SPV-style proof: txid Merkle branch into the anchor block header, and a
/// PoW header chain from that block linking back to the checkpoint.
fn verify_spv(flags: &BTreeMap<String, String>, anchor_txid: &str) -> Result<SpvOutcome, String> {
    let regtest = spv_mode(flags)?;
    let (checkpoint_height, checkpoint_hash) = if regtest {
        let spec = flags.get("--spv-test-checkpoint").ok_or("--spv-mode regtest-test requires --spv-test-checkpoint HEIGHT:HASH (test-only, regtest proofs only)")?;
        let (h, hash) = spec.split_once(':').ok_or("--spv-test-checkpoint must be HEIGHT:HASH")?;
        (h.parse::<u64>().map_err(|_| "invalid --spv-test-checkpoint height")?, parse_txid_hex(hash, "--spv-test-checkpoint hash")?)
    } else {
        if flags.contains_key("--spv-test-checkpoint") {
            return Err("--spv-test-checkpoint is impossible on the Signet path; the compiled Signet checkpoint is the only checkpoint".into());
        }
        (SIGNET_CHECKPOINT_HEIGHT, SIGNET_CHECKPOINT_HASH.to_string())
    };
    let path = flags.get("--spv-proof").ok_or("on-chain anchor proof required: --spv-proof FILE (Merkle branch + PoW header chain to the checkpoint); without it anchored status fails closed")?;
    let j = JsonParser::parse(&read_text(path)?).map_err(|e| format!("invalid SPV proof: {e}"))?;
    let block_height = json_u64_field(&j, "block_height")?;
    let tx_index = json_u64_field(&j, "tx_index")?;
    let mut headers = Vec::new();
    for hj in j.get("headers").and_then(Json::as_arr).ok_or("SPV proof missing headers")? {
        let raw = hex::decode(hj.as_str().ok_or("SPV headers must be hex strings")?).map_err(|_| "invalid SPV header hex")?;
        if raw.len() != 80 {
            return Err("SPV header must be exactly 80 bytes".into());
        }
        headers.push(raw);
    }
    if headers.is_empty() || headers.len() > 100_000 {
        return Err("SPV proof must contain 1..=100000 headers".into());
    }
    let first_height = checkpoint_height.checked_add(1).ok_or("checkpoint height overflow")?;
    if block_height < first_height {
        return Err("SPV anchor block height is not after the checkpoint".into());
    }
    let anchor_idx = usize::try_from(block_height - first_height).map_err(|_| "anchor height out of range")?;
    if anchor_idx >= headers.len() {
        return Err("SPV header chain does not reach the anchor block height".into());
    }
    let tip_height = first_height + headers.len() as u64 - 1;
    let confirmations = tip_height - block_height + 1;
    if confirmations < MIN_CONFIRMATIONS {
        return Err(format!("insufficient confirmations: {confirmations} < {MIN_CONFIRMATIONS}"));
    }
    // Header chain: linkage to checkpoint + valid PoW for every header.
    let mut prev_display = checkpoint_hash;
    for (i, h) in headers.iter().enumerate() {
        let mut prev_internal = [0u8; 32];
        prev_internal.copy_from_slice(&h[4..36]);
        if display_hash(&prev_internal) != prev_display {
            return Err(format!("SPV header chain does not link to the checkpoint / previous header at header {i}"));
        }
        let bits = u32::from_le_bytes([h[72], h[73], h[74], h[75]]);
        let target = pow_target(bits).ok_or("SPV header has invalid nBits target")?;
        let hash = header_hash(h);
        let mut hash_be = hash;
        hash_be.reverse();
        if hash_be > target {
            return Err(format!("SPV header {i} has insufficient proof-of-work"));
        }
        prev_display = display_hash(&hash);
    }
    // Merkle branch: leaf is the anchor txid (internal order).
    let txid_display = hex::decode(anchor_txid).map_err(|_| "invalid anchor txid")?;
    let mut leaf = [0u8; 32];
    leaf.copy_from_slice(&txid_display);
    leaf.reverse();
    let mut cur = leaf;
    let mut idx = tx_index;
    for bj in j.get("merkle_branch").and_then(Json::as_arr).ok_or("SPV proof missing merkle_branch")? {
        let sib_bytes = hex::decode(bj.as_str().ok_or("merkle_branch must be hex strings")?).map_err(|_| "invalid merkle_branch hex")?;
        let sib: [u8; 32] = sib_bytes.try_into().map_err(|_| "merkle_branch entries must be 32 bytes")?;
        let mut pre = Vec::with_capacity(64);
        if idx % 2 == 0 {
            pre.extend_from_slice(&cur);
            pre.extend_from_slice(&sib);
        } else {
            pre.extend_from_slice(&sib);
            pre.extend_from_slice(&cur);
        }
        cur = sha256d(&pre);
        idx /= 2;
    }
    if idx != 0 {
        return Err("SPV merkle branch does not reduce to the block root (tx index/branch mismatch)".into());
    }
    let anchor_header = &headers[anchor_idx];
    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(&anchor_header[36..68]);
    if cur != merkle_root {
        return Err("anchor tx is not in the given block (merkle branch does not match block header)".into());
    }
    Ok(SpvOutcome { anchor_height: block_height, confirmations, regtest })
}

fn json_rpc_string(body: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let s = body.find(&needle)? + needle.len();
    let e = body[s..].find('"')? + s;
    Some(body[s..e].to_string())
}

fn json_rpc_u64(body: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let s = body.find(&needle)? + needle.len();
    body[s..].chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().ok()
}

fn signet_rpc_call(url: &str, method: &str, params_json: &str) -> Result<String, String> {
    use std::io::{Read, Write};
    let rest = url.strip_prefix("http://").ok_or("--signet-rpc must be an http:// URL (local node)")?;
    let (auth, hostpath) = match rest.find('@') {
        Some(at) => (Some(&rest[..at]), &rest[at + 1..]),
        None => (None, rest),
    };
    let (hostport, _path) = match hostpath.find('/') {
        Some(s) => (&hostpath[..s], &hostpath[s..]),
        None => (hostpath, "/"),
    };
    let mut stream = std::net::TcpStream::connect(hostport).map_err(|e| format!("--signet-rpc connect failed: {e}"))?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).ok();
    let body = format!("{{\"jsonrpc\":\"1.0\",\"id\":\"home-demo\",\"method\":\"{method}\",\"params\":{params_json}}}");
    let auth_hdr = match auth {
        Some(a) => {
            // Basic auth without an external base64 crate: node URLs in
            // tests use user:pass; encode via a tiny local encoder.
            let mut enc = String::new();
            const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let bytes = a.as_bytes();
            for chunk in bytes.chunks(3) {
                let n = chunk.iter().fold(0u32, |acc, &b| (acc << 8) | b as u32) << (8 * (3 - chunk.len()));
                enc.push(B64[(n >> 18) as usize & 63] as char);
                enc.push(B64[(n >> 12) as usize & 63] as char);
                enc.push(if chunk.len() > 1 { B64[(n >> 6) as usize & 63] as char } else { '=' });
                enc.push(if chunk.len() > 2 { B64[n as usize & 63] as char } else { '=' });
            }
            format!("Authorization: Basic {enc}\r\n")
        }
        None => String::new(),
    };
    let req = format!("POST / HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{auth_hdr}Connection: close\r\n\r\n{body}", body.len());
    stream.write_all(req.as_bytes()).map_err(|e| format!("--signet-rpc write failed: {e}"))?;
    let mut resp = String::new();
    stream.take(1_048_576).read_to_string(&mut resp).map_err(|e| format!("--signet-rpc read failed: {e}"))?;
    if resp.contains("\"error\":{") {
        return Err(format!("--signet-rpc {method} returned an error"));
    }
    Ok(resp)
}

/// Optional node confirmation in addition to (never instead of) SPV.
fn verify_signet_rpc(flags: &BTreeMap<String, String>, txid: &str, anchor_height: u64) -> Result<(), String> {
    let url = match flags.get("--signet-rpc") {
        Some(u) => u,
        None => return Ok(()),
    };
    let raw = signet_rpc_call(url, "getrawtransaction", &format!("[\"{txid}\",true]"))?;
    if json_rpc_string(&raw, "txid").as_deref() != Some(txid) {
        return Err("--signet-rpc getrawtransaction does not confirm the anchor txid".into());
    }
    let confs = json_rpc_u64(&raw, "confirmations").ok_or("--signet-rpc getrawtransaction has no confirmations")?;
    if confs < MIN_CONFIRMATIONS {
        return Err("--signet-rpc anchor has insufficient confirmations".into());
    }
    let blockhash = json_rpc_string(&raw, "blockhash").ok_or("--signet-rpc getrawtransaction has no blockhash")?;
    let hdr = signet_rpc_call(url, "getblockheader", &format!("[\"{blockhash}\"]"))?;
    if json_rpc_u64(&hdr, "height") != Some(anchor_height) {
        return Err("--signet-rpc getblockheader height does not match the attested anchor height".into());
    }
    let proof = signet_rpc_call(url, "gettxoutproof", &format!("[[\"{txid}\"],\"{blockhash}\"]"))?;
    let result = json_rpc_string(&proof, "result").ok_or("--signet-rpc gettxoutproof has no result")?;
    if result.len() < 64 || !result.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("--signet-rpc gettxoutproof did not return a merkle proof".into());
    }
    Ok(())
}

struct TrustedAnchor {
    evidence: AnchorEvidence,
    head: HeadAtt,
    spv: SpvOutcome,
}

/// Full trusted-anchor pipeline: authority head -> tx bytes -> SPV (+RPC)
/// -> mandatory append-only anchor chain. Bare payloads fail closed.
fn parse_trusted_anchor(
    flags: &BTreeMap<String, String>,
    kind: &str,
    title_id: &str,
    att_chain: &[String],
    authorities: &[[u8; 33]],
    profile: &str,
) -> Result<TrustedAnchor, String> {
    if flags.contains_key("--anchor-payload") || flags.contains_key("--op-return") {
        return Err("a payload/OP_RETURN minted from the same local file is not trusted evidence; supply --anchor-tx with an authority --head-attestation and --spv-proof".into());
    }
    let head = verify_head(flags, kind, title_id, att_chain, authorities)?;
    let tx_hex = flags.get("--anchor-tx").ok_or("trusted anchor evidence required: --anchor-tx HEX --anchor-txid HEX --head-attestation FILE --spv-proof FILE --anchor-chain FILE")?;
    let txid = parse_txid_hex(flags.get("--anchor-txid").ok_or("missing --anchor-txid")?, "--anchor-txid")?;
    if txid != head.head_txid {
        return Err("anchor txid does not match the authority-attested head anchor txid (holder-supplied head rejected)".into());
    }
    let raw = hex::decode(tx_hex.trim()).map_err(|_| "invalid --anchor-tx hex".to_string())?;
    let evidence = anchor_from_tx_bytes(&raw, &txid)?;
    let spv = verify_spv(flags, &txid)?;
    if spv.anchor_height != head.anchor_height {
        return Err("SPV anchor block height does not match the authority-attested head height".into());
    }
    verify_signet_rpc(flags, &txid, head.anchor_height)?;
    verify_anchor_chain(flags, att_chain, profile, &evidence)?;
    Ok(TrustedAnchor { evidence, head, spv })
}

/// Fundless, never-broadcast regtest test transaction carrying `anchor`.
/// Its single input references a synthetic non-null prevout (a real anchor
/// must spend a real UTXO; null-prevout txs are rejected by verification).
fn dummy_anchor_tx(anchor: &DuctorL1Anchor) -> Result<(String, String), String> {
    let script = anchor.to_op_return_script().map_err(|e| e.to_string())?;
    let tx = Transaction {
        version: 2,
        inputs: vec![TxIn { previous_output: OutPoint { txid: sha256(b"mastercoin-home-demo regtest anchor funding (never broadcast)"), vout: 0 }, script_sig: Vec::new(), sequence: 0xffff_ffff, witness: Vec::new() }],
        outputs: vec![TxOut { value: 0, script_pubkey: script }],
        lock_time: 0,
    };
    Ok((hex::encode(&tx.serialize()), tx.txid_hex()))
}

/// Verify the mandatory `--anchor-chain FILE` from pinned genesis to the
/// authority-attested head. There is no single-anchor fallback on the
/// default verify / title-transfer paths.
fn verify_anchor_chain(
    flags: &BTreeMap<String, String>,
    att_chain: &[String],
    profile: &str,
    head: &AnchorEvidence,
) -> Result<(), String> {
    let path = flags.get("--anchor-chain").ok_or("append-only anchor chain required: --anchor-chain FILE --pinned-genesis-anchor-txid HEX (mandatory on verify and title-transfer)")?;
    let genesis_pin = parse_txid_hex(flags.get("--pinned-genesis-anchor-txid").ok_or("--anchor-chain requires --pinned-genesis-anchor-txid")?, "--pinned-genesis-anchor-txid")?;
    let text = read_text(path)?;
    let j = JsonParser::parse(&text).map_err(|e| format!("invalid anchor chain: {e}"))?;
    let arr = j.as_arr().ok_or("anchor chain must be a JSON array")?;
    if arr.is_empty() || arr.len() > 1024 {
        return Err("anchor chain must contain 1..=1024 anchors".into());
    }
    let mut prev_txid: Option<String> = None;
    let mut prev_snapshot: Vec<String> = Vec::new();
    let mut prev_epoch = 0u64;
    for (i, e) in arr.iter().enumerate() {
        let txid = parse_txid_hex(&json_str_field(e, "txid")?, "anchor txid")?;
        let tx_hex = json_str_field(e, "tx_hex")?;
        let prev = json_str_field(e, "prev_txid")?;
        let raw = hex::decode(tx_hex.trim()).map_err(|_| "invalid anchor chain tx_hex".to_string())?;
        let ev = anchor_from_tx_bytes(&raw, &txid)?;
        let expected_prev = prev_txid.as_deref().unwrap_or("");
        if prev != expected_prev {
            return Err(format!("anchor chain broken previous-anchor link at index {i}"));
        }
        if i == 0 && txid != genesis_pin {
            return Err("anchor chain does not start at the pinned genesis anchor".into());
        }
        if ev.anchor.epoch_seq <= prev_epoch {
            return Err(format!("anchor chain epoch not strictly increasing at index {i}"));
        }
        prev_epoch = ev.anchor.epoch_seq;
        let mut snapshot = Vec::new();
        for h in e.get("chain_hashes").and_then(Json::as_arr).ok_or("anchor chain entry missing chain_hashes")? {
            snapshot.push(h.as_str().ok_or("anchor chain_hashes must be strings")?.to_string());
        }
        if snapshot.len() <= prev_snapshot.len() && i > 0 {
            return Err(format!("anchor chain snapshot does not append at index {i}"));
        }
        if !snapshot.starts_with(&prev_snapshot) {
            return Err(format!("anchor chain snapshot is not an append-only extension at index {i} (fork or reorder)"));
        }
        if !att_chain.starts_with(&snapshot) {
            return Err(format!("anchor chain snapshot is not a prefix of the attested chain at index {i}"));
        }
        check_anchor(&ev.anchor, &snapshot, prev_txid.as_deref(), profile)?;
        prev_snapshot = snapshot;
        prev_txid = Some(txid);
    }
    if prev_txid.as_deref() != Some(head.txid.as_str()) {
        return Err("anchor chain head does not match the pinned current head anchor (rollback or replaced head)".into());
    }
    if prev_snapshot != att_chain {
        return Err("anchor chain head does not commit to the full attested chain".into());
    }
    Ok(())
}

fn vault_to_json(st: &VaultState) -> String {
    let prior: Vec<String> = st.prior.iter().map(|k| q(&hex::encode(k))).collect();
    let recovery: Vec<String> = st.recovery.iter().map(|k| q(&hex::encode(k))).collect();
    let authorities: Vec<String> = st.hold_authorities.iter().map(|k| q(&hex::encode(k))).collect();
    let chain: Vec<String> = st.chain_hashes.iter().map(|h| q(h)).collect();
    let mut holds = String::new();
    for (i, h) in st.holds.iter().enumerate() {
        if i > 0 {
            holds.push(',');
        }
        holds.push_str(&format!(
            "{{\"hold_id\":{},\"placed_by\":{},\"reason\":{},\"placed_unix\":{},\"sig\":{}}}",
            q(&h.hold_id),
            q(&hex::encode(&(h.placed_by))),
            q(&h.reason),
            h.placed_unix,
            q(&hex::encode(&h.sig)),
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
        "{{\"v\":1,\"kind\":\"property-vault\",\"vault_id\":{},\"genesis_controller_pubkey\":{},\"controller_pubkey\":{},\"prior_controllers\":[{}],\"recovery_recipients\":[{}],\"hold_authorities\":[{}],\"chain_hashes\":[{}],\"legal_holds\":[{}],\"transfers\":[{}],\"last_event_digest\":{}}}",
        q(&st.vault_id),
        q(&hex::encode(&(st.genesis_controller))),
        q(&hex::encode(&(st.controller))),
        prior.join(","),
        recovery.join(","),
        authorities.join(","),
        chain.join(","),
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
    let mut hold_authorities = Vec::new();
    if let Some(arr) = j.get("hold_authorities").and_then(Json::as_arr) {
        for pj in arr {
            hold_authorities.push(parse_pubkey(pj.as_str().ok_or("hold_authorities must be strings")?, "hold_authorities")?);
        }
    }
    hold_authorities = canonical_hold_authorities(&hold_authorities).map_err(|e| e.to_string())?;
    let mut chain_hashes = Vec::new();
    if let Some(arr) = j.get("chain_hashes").and_then(Json::as_arr) {
        for hj in arr {
            chain_hashes.push(hj.as_str().ok_or("chain_hashes must be strings")?.to_string());
        }
    }
    let mut holds = Vec::new();
    for hj in j.get("legal_holds").and_then(Json::as_arr).ok_or("missing 'legal_holds'")? {
        holds.push(TitleLegalHoldRecord {
            hold_id: json_str_field(hj, "hold_id")?,
            placed_by: parse_pubkey(&json_str_field(hj, "placed_by")?, "placed_by")?,
            reason: json_str_field(hj, "reason")?,
            placed_unix: json_u64_field(hj, "placed_unix")?,
            sig: parse_sig(&json_str_field(hj, "sig").unwrap_or_default(), "sig")?,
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
    let mut st = VaultState {
        vault_id: json_str_field(&j, "vault_id")?,
        genesis_controller,
        controller,
        prior,
        recovery,
        holds,
        transfers,
        last_digest: parse_bytes32(&json_str_field(&j, "last_event_digest")?, "last_event_digest")?,
        hold_authorities,
        chain_hashes,
    };
    // Never recompute a missing/empty stored chain from the (possibly
    // tampered) holds and transfers in the same file: that would launder
    // a deletion into a self-consistent chain. An empty chain is left
    // empty so every caller that needs the chain fails closed.
    Ok(st)
}

fn validate_vault_chain(st: &VaultState) -> Result<(), String> {
    if st.chain_hashes.is_empty() {
        return Err("vault chain_hashes are missing or empty (possible deletion)".into());
    }
    if st.recompute_chain()? != st.chain_hashes {
        return Err("vault chain_hashes do not match recomputed signed title chain (possible deletion)".into());
    }
    Ok(())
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
    let flags = parse_flags(args, &["--vault", "--vault-id", "--controller-pubkey", "--hold-authorities"])?;
    let path = req(&flags, "--vault")?;
    if Path::new(path).exists() {
        return Err(format!("vault file '{path}' already exists"));
    }
    let controller = parse_pubkey(req(&flags, "--controller-pubkey")?, "--controller-pubkey")?;
    let hold_authorities = match flags.get("--hold-authorities") {
        Some(s) => parse_pubkey_list(s, "--hold-authorities")?,
        None => Vec::new(),
    };
    let _ = PropertyVault::enroll_with_hold_authorities(
        req(&flags, "--vault-id")?,
        controller,
        Vec::new(),
        hold_authorities.clone(),
    )
    .map_err(|e| e.to_string())?;
    let mut st = VaultState {
        vault_id: req(&flags, "--vault-id")?.to_string(),
        genesis_controller: controller,
        controller,
        prior: Vec::new(),
        recovery: Vec::new(),
        holds: Vec::new(),
        transfers: Vec::new(),
        last_digest: [0u8; 32],
        hold_authorities,
        chain_hashes: Vec::new(),
    };
    st.refresh_chain()?;
    save_vault(path, &st)?;
    println!("{{\"status\":\"created\",\"vault_id\":{},\"controller_pubkey\":{}}}", q(&st.vault_id), q(&hex::encode(&(st.controller))));
    Ok(())
}

fn cmd_title_transfer(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &["--vault", "--controller-key", "--new-controller", "--price", "--sale-unix", "--anchor-payload", "--op-return", "--anchor-tx", "--anchor-txid", "--pinned-head-anchor-txid", "--head-attestation", "--spv-proof", "--spv-mode", "--spv-test-checkpoint", "--signet-rpc", "--anchor-chain", "--pinned-genesis-anchor-txid", "--expected-hold-authorities"],
    )?;
    let path = req(&flags, "--vault")?;
    let mut st = load_vault(path)?;
    let sale_unix = req_u64(&flags, "--sale-unix")?;
    if sale_unix == 0 {
        return Err("sale_unix must be > 0".into());
    }
    validate_vault_chain(&st)?;
    if st.verified_legal_hold_active() {
        return Err("title transfer refused: vault has legal holds".into());
    }
    // Independently configured hold authorities must match the vault's
    // genesis-committed authorities; a holder-rewritten list fails here.
    let expected_auth = parse_pubkey_list(req(&flags, "--expected-hold-authorities")?, "--expected-hold-authorities")?;
    if expected_auth != st.hold_authorities {
        return Err("vault hold_authorities do not match independently configured --expected-hold-authorities".into());
    }
    // Fail closed without an authority-attested, SPV-proven current head
    // and the mandatory append-only anchor chain: a payload minted from
    // this same vault file, or a holder-supplied head txid, is never proof.
    let recomputed = st.recompute_chain()?;
    let _trusted = parse_trusted_anchor(&flags, "title", &st.vault_id, &recomputed, &expected_auth, TITLE_DCAN_PROFILE)
        .map_err(|e| format!("title transfer refused: {e}"))?;
    let seller_sk = load_secret_key(req(&flags, "--controller-key")?)?;
    let new_controller = parse_pubkey(req(&flags, "--new-controller")?, "--new-controller")?;
    let price = req_u64(&flags, "--price")?;
    let from = st.controller;
    let mut vault = st.to_vault()?;
    let (digest, sig) = vault
        .transfer_sale_signed(&seller_sk, new_controller, price, sale_unix)
        .map_err(|e| e.to_string())?;
    st.prior.push(from);
    st.controller = new_controller;
    st.last_digest = digest;
    st.transfers.push(VaultTransfer { from_pubkey: from, to_pubkey: new_controller, price, sale_unix, digest, sig });
    st.refresh_chain()?;
    save_vault(path, &st)?;
    println!(
        "{{\"status\":\"title_transferred\",\"digest\":{},\"new_controller\":{}}}",
        q(&hex::encode(&(digest))),
        q(&hex::encode(&(new_controller))),
    );
    Ok(())
}

fn cmd_title_hold(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--vault", "--hold-id", "--reason", "--placed-by-key", "--placed-unix"])?;
    let path = req(&flags, "--vault")?;
    let mut st = load_vault(path)?;
    validate_vault_chain(&st)?;
    let placed_unix = match opt_u64(&flags, "--placed-unix")? {
        Some(n) => n,
        None => now_unix()?,
    };
    if placed_unix == 0 {
        return Err("placed_unix must be > 0".into());
    }
    let reason = req(&flags, "--reason")?.to_string();
    validate_hold_reason(&reason).map_err(|e| e.to_string())?;
    let authority_sk = load_secret_key(req(&flags, "--placed-by-key")?)?;
    let placed_by = authority_sk.compressed_pubkey();
    if !st.hold_authorities.contains(&placed_by) {
        return Err("legal hold signer is not an authorized hold authority for this vault".into());
    }
    let hold_id = req(&flags, "--hold-id")?.to_string();
    let (_digest, sig) = sign_vault_legal_hold(&authority_sk, &st.vault_id, &hold_id, &reason, placed_unix);
    let hold = LegalHold {
        hold_id: hold_id.clone(),
        placed_by,
        reason: reason.clone(),
        placed_unix,
    };
    let mut vault = st.to_vault()?;
    vault.place_legal_hold_signed(hold.clone(), &sig).map_err(|e| e.to_string())?;
    st.holds.push(TitleLegalHoldRecord {
        hold_id,
        placed_by,
        reason,
        placed_unix,
        sig,
    });
    st.refresh_chain()?;
    save_vault(path, &st)?;
    println!("{{\"status\":\"legal_hold_placed\",\"hold_id\":{}}}", q(req(&flags, "--hold-id")?));
    Ok(())
}

/// Authority-only: append a signed head attestation binding the current
/// state's full event set to a head anchor txid + height. The signer must
/// be a configured hold authority (vault) or warrantor/issuer (passport);
/// the holder/controller key is refused unless it holds that role.
fn cmd_head_attest(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--vault", "--passport", "--authority-key", "--head-anchor-txid", "--anchor-height", "--seq", "--out", "--network"])?;
    let (kind, title_id, chain_hashes) = match (flags.get("--vault"), flags.get("--passport")) {
        (Some(vp), None) => {
            let st = load_vault(vp)?;
            validate_vault_chain(&st)?;
            let sk = load_secret_key(req(&flags, "--authority-key")?)?;
            if !st.hold_authorities.contains(&sk.compressed_pubkey()) {
                return Err("head attestation signer is not a configured hold authority for this vault (holder key refused)".into());
            }
            ("title", st.vault_id.clone(), st.chain_hashes.clone())
        }
        (None, Some(pp)) => {
            let st = load_passport(pp)?;
            let sk = load_secret_key(req(&flags, "--authority-key")?)?;
            if !st.passport.warranties.values().any(|w| w.issuer_pubkey == sk.compressed_pubkey()) {
                return Err("head attestation signer is not a warrantor/issuer for this passport (holder key refused)".into());
            }
            ("warranty", st.passport.property_vault_id.clone(), st.passport.chain_hashes.clone())
        }
        _ => return Err("specify exactly one of --vault or --passport".into()),
    };
    let authority_sk = load_secret_key(req(&flags, "--authority-key")?)?;
    let network = flags.get("--network").map(String::as_str).unwrap_or("signet");
    if !matches!(network, "signet" | "regtest") {
        return Err("invalid --network (signet|regtest)".into());
    }
    let head_txid = parse_txid_hex(req(&flags, "--head-anchor-txid")?, "--head-anchor-txid")?;
    let txid_bytes = parse_bytes32(&head_txid, "--head-anchor-txid")?;
    let anchor_height = req_u64(&flags, "--anchor-height")?;
    let seq = req_u64(&flags, "--seq")?;
    if seq == 0 {
        return Err("--seq must be > 0".into());
    }
    let (_d, sig) = sign_head_attestation(&authority_sk, network, kind, &title_id, &txid_bytes, anchor_height, seq, &chain_hashes);
    let entry = HeadAtt { kind: kind.to_string(), network: network.to_string(), title_id, head_txid: head_txid.clone(), anchor_height, seq, chain_hashes, signer: authority_sk.compressed_pubkey(), sig };
    let out = req(&flags, "--out")?;
    let mut entries: Vec<HeadAtt> = if Path::new(out).exists() {
        parse_head_entries(&read_text(out)?)?
    } else {
        Vec::new()
    };
    if let Some(last) = entries.last() {
        if entry.seq <= last.seq || entry.anchor_height < last.anchor_height {
            return Err("head attestation seq/height must increase monotonically (rollback refused at creation)".into());
        }
        if !entry.chain_hashes.starts_with(&last.chain_hashes) {
            return Err("head attestation event set must extend the previous attested set".into());
        }
        if entry.title_id != last.title_id || entry.kind != last.kind || entry.network != last.network {
            return Err("head attestation log cannot change title/kind/network".into());
        }
    }
    entries.push(entry);
    let body = entries.iter().map(head_entry_to_json).collect::<Vec<_>>().join(",");
    write_file(out, &format!("[{body}]\n"))?;
    println!("{{\"status\":\"head_attested\",\"head_anchor_txid\":{},\"anchor_height\":{},\"seq\":{}}}", q(&head_txid), anchor_height, seq);
    Ok(())
}

fn print_anchor(anchor: &DuctorL1Anchor, profile: &str, prev: Option<&str>, tx: Option<(String, String)>) {
    let payload = anchor.encode().map(|p| hex::encode(&p)).unwrap_or_default();
    let op_return = anchor.to_op_return_script().map(|s| hex::encode(&s)).unwrap_or_default();
    let (tx_hex, txid) = tx.unwrap_or_default();
    println!(
        "{{\"epoch_seq\":{},\"entry_count\":{},\"merkle_root\":{},\"profile\":{},\"profile_digest\":{},\"dcan_payload_hex\":{},\"op_return_hex\":{},\"prev_anchor_txid\":{},\"tx_hex\":{},\"txid\":{},\"evidence_note\":\"creation-only regtest test evidence; verify with the txid pinned independently from Signet, never broadcast\"}}",
        anchor.epoch_seq, anchor.entry_count, q(&hex::encode(&(anchor.merkle_root))), q(profile), q(&hex::encode(&(anchor.profile_digest))), q(&payload), q(&op_return), q(prev.unwrap_or("")), q(&tx_hex), q(&txid),
    );
}

fn cmd_title_anchor_payload(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--vault", "--epoch-seq", "--prev-anchor-txid"])?;
    let st = load_vault(req(&flags, "--vault")?)?;
    let epoch_seq = req_u64(&flags, "--epoch-seq")?;
    if epoch_seq == 0 {
        return Err("epoch_seq must be > 0".into());
    }
    validate_vault_chain(&st)?;
    let recomputed = st.recompute_chain()?;
    let prev = match flags.get("--prev-anchor-txid") { Some(s) => Some(parse_txid_hex(s, "--prev-anchor-txid")?), None => None };
    let anchor = build_anchor(&recomputed, epoch_seq, prev.as_deref(), TITLE_DCAN_PROFILE)?;
    print_anchor(&anchor, TITLE_DCAN_PROFILE, prev.as_deref(), None);
    Ok(())
}

fn cmd_title_anchor_tx(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--vault", "--epoch-seq", "--prev-anchor-txid"])?;
    let st = load_vault(req(&flags, "--vault")?)?;
    let epoch_seq = req_u64(&flags, "--epoch-seq")?;
    if epoch_seq == 0 { return Err("epoch_seq must be > 0".into()); }
    validate_vault_chain(&st)?;
    let recomputed = st.recompute_chain()?;
    let prev = match flags.get("--prev-anchor-txid") { Some(s) => Some(parse_txid_hex(s, "--prev-anchor-txid")?), None => None };
    let anchor = build_anchor(&recomputed, epoch_seq, prev.as_deref(), TITLE_DCAN_PROFILE)?;
    let tx = dummy_anchor_tx(&anchor)?;
    print_anchor(&anchor, TITLE_DCAN_PROFILE, prev.as_deref(), Some(tx));
    Ok(())
}

fn cmd_anchor_payload(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--passport", "--epoch-seq", "--prev-anchor-txid"])?;
    let st = load_passport(req(&flags, "--passport")?)?;
    let epoch_seq = req_u64(&flags, "--epoch-seq")?;
    if epoch_seq == 0 { return Err("epoch_seq must be > 0".into()); }
    let prev = match flags.get("--prev-anchor-txid") { Some(s) => Some(parse_txid_hex(s, "--prev-anchor-txid")?), None => None };
    let anchor = build_anchor(&st.passport.chain_hashes, epoch_seq, prev.as_deref(), WARRANTY_PASSPORT_DCAN_PROFILE)?;
    print_anchor(&anchor, WARRANTY_PASSPORT_DCAN_PROFILE, prev.as_deref(), None);
    Ok(())
}

fn cmd_anchor_tx(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--passport", "--epoch-seq", "--prev-anchor-txid"])?;
    let st = load_passport(req(&flags, "--passport")?)?;
    let epoch_seq = req_u64(&flags, "--epoch-seq")?;
    if epoch_seq == 0 { return Err("epoch_seq must be > 0".into()); }
    let prev = match flags.get("--prev-anchor-txid") { Some(s) => Some(parse_txid_hex(s, "--prev-anchor-txid")?), None => None };
    let anchor = build_anchor(&st.passport.chain_hashes, epoch_seq, prev.as_deref(), WARRANTY_PASSPORT_DCAN_PROFILE)?;
    let tx = dummy_anchor_tx(&anchor)?;
    print_anchor(&anchor, WARRANTY_PASSPORT_DCAN_PROFILE, prev.as_deref(), Some(tx));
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
        holds.push_str(&format!("{{\"hold_id\":{},\"placed_by\":{},\"reason\":{},\"placed_unix\":{},\"sig\":{}}}", q(&h.hold_id), q(&hex::encode(&(h.placed_by))), q(&h.reason), h.placed_unix, q(&hex::encode(&h.sig))));
    }
    let authorities: Vec<String> = a.hold_authorities.iter().map(|k| q(&hex::encode(k))).collect();
    let chain: Vec<String> = a.chain_hashes.iter().map(|h| q(h)).collect();
    format!(
        "{{\"v\":1,\"property_ref\":{},\"genesis_controller_pubkey\":{},\"controller_pubkey\":{},\"transfer_count\":{},\"legal_hold\":{},\"last_event_digest\":{},\"controller_sig\":{},\"hold_authorities\":[{}],\"chain_hashes\":[{}],\"transfers\":[{}],\"legal_holds\":[{}]}}",
        q(&a.property_ref),
        q(&hex::encode(&(a.genesis_controller_pubkey))),
        q(&hex::encode(&(a.controller_pubkey))),
        a.transfer_count,
        a.legal_hold,
        q(&hex::encode(&(a.last_event_digest))),
        q(&hex::encode(&a.controller_sig)),
        authorities.join(","),
        chain.join(","),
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
            sig: parse_sig(&json_str_field(hj, "sig").unwrap_or_default(), "sig")?,
        });
    }
    let mut hold_authorities = Vec::new();
    if let Some(arr) = j.get("hold_authorities").and_then(Json::as_arr) {
        for pj in arr {
            hold_authorities.push(parse_pubkey(pj.as_str().ok_or("hold_authorities must be strings")?, "hold_authorities")?);
        }
    }
    let mut chain_hashes = Vec::new();
    if let Some(arr) = j.get("chain_hashes").and_then(Json::as_arr) {
        for hj in arr {
            chain_hashes.push(hj.as_str().ok_or("chain_hashes must be strings")?.to_string());
        }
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
        hold_authorities,
        chain_hashes,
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
            validate_vault_chain(&st)?;
            let att = TitleAttestation::signed(
                &controller_sk,
                st.vault_id.clone(),
                st.genesis_controller,
                u32::try_from(st.transfers.len()).map_err(|_| "too many transfers".to_string())?,
                st.verified_legal_hold_active(),
                st.last_digest,
                st.title_transfers(),
                st.holds.clone(),
                st.hold_authorities.clone(),
            );
            att.verify(None).map_err(|e| format!("export would not verify: {e}"))?;
            write_file(out, &format!("{}\n", title_to_json(&att)))?;
            println!("{{\"status\":\"exported\",\"kind\":\"title\",\"out\":{}}}", q(out));
            Ok(())
        }
        _ => Err("specify exactly one of --passport or --vault".into()),
    }
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(args, &["--attestation", "--op-return", "--anchor-tx", "--anchor-payload", "--anchor-txid", "--pinned-head-anchor-txid", "--head-attestation", "--spv-proof", "--spv-mode", "--spv-test-checkpoint", "--signet-rpc", "--anchor-chain", "--pinned-genesis-anchor-txid", "--expected-warrantor-pubkeys"])?;
    let text = read_text(req(&flags, "--attestation")?)?;
    let att = attestation_from_json(&text)?;
    // Warrantor keys pinned independently; substituted holder keys fail.
    let warrantors = parse_pubkey_list(req(&flags, "--expected-warrantor-pubkeys")?, "--expected-warrantor-pubkeys")?;
    if warrantors.is_empty() {
        return Err("--expected-warrantor-pubkeys must name at least one warrantor".into());
    }
    for w in &att.warranties {
        if !warrantors.contains(&w.issuer_pubkey) {
            return Err(format!("warranty '{}' issuer is not an independently configured warrantor", w.warranty_id));
        }
    }
    att.verify(None).map_err(|e| format!("verification failed: {e}"))?;
    let trusted = parse_trusted_anchor(&flags, "warranty", &att.property_ref, &att.chain_hashes, &warrantors, WARRANTY_PASSPORT_DCAN_PROFILE)
        .map_err(|e| format!("verification failed: {e}"))?;
    println!("{{\"status\":\"verified\",\"property_ref\":{},\"warranties\":{},\"transfers\":{},\"anchor_txid\":{},\"head_seq\":{},\"anchor_height\":{},\"confirmations\":{},\"signet_anchored\":{},\"regtest_anchored\":{}}}", q(&att.property_ref), att.warranties.len(), att.transfers.len(), q(&trusted.evidence.txid), trusted.head.seq, trusted.spv.anchor_height, trusted.spv.confirmations, !trusted.spv.regtest, trusted.spv.regtest);
    Ok(())
}

fn cmd_verify_title(args: &[String]) -> Result<(), String> {
    let flags = parse_flags(
        args,
        &["--attestation", "--op-return", "--anchor-tx", "--anchor-payload", "--anchor-txid", "--pinned-head-anchor-txid", "--head-attestation", "--spv-proof", "--spv-mode", "--spv-test-checkpoint", "--signet-rpc", "--anchor-chain", "--pinned-genesis-anchor-txid", "--expected-genesis-pubkey", "--expected-property-ref", "--expected-hold-authorities"],
    )?;
    let text = read_text(req(&flags, "--attestation")?)?;
    let att = title_from_json(&text)?;
    let expected_genesis = match flags.get("--expected-genesis-pubkey") {
        Some(s) => Some(parse_pubkey(s, "--expected-genesis-pubkey")?),
        None => None,
    };
    if let Some(exp) = expected_genesis {
        if exp != att.genesis_controller_pubkey {
            return Err("genesis_controller_pubkey does not match --expected-genesis-pubkey".into());
        }
    }
    if let Some(exp_ref) = flags.get("--expected-property-ref") {
        if exp_ref != &att.property_ref {
            return Err("property_ref does not match --expected-property-ref".into());
        }
    }
    // Hold authorities pinned independently of the attested file.
    let expected_auth = parse_pubkey_list(req(&flags, "--expected-hold-authorities")?, "--expected-hold-authorities")?;
    if expected_auth != att.hold_authorities {
        return Err("hold_authorities do not match independently configured --expected-hold-authorities".into());
    }
    att.verify(None).map_err(|e| format!("title verification failed: {e}"))?;
    let trusted = parse_trusted_anchor(&flags, "title", &att.property_ref, &att.chain_hashes, &expected_auth, TITLE_DCAN_PROFILE)
        .map_err(|e| format!("title verification failed: {e}"))?;
    println!(
        "{{\"status\":\"verified\",\"kind\":\"title\",\"property_ref\":{},\"genesis_controller_pubkey\":{},\"controller_pubkey\":{},\"transfer_count\":{},\"legal_hold\":{},\"signet_anchored\":{},\"regtest_anchored\":{},\"anchor_height\":{},\"confirmations\":{},\"head_seq\":{},\"anchor_txid\":{}}}",
        q(&att.property_ref),
        q(&hex::encode(&(att.genesis_controller_pubkey))),
        q(&hex::encode(&(att.controller_pubkey))),
        att.transfer_count,
        att.legal_hold,
        !trusted.spv.regtest,
        trusted.spv.regtest,
        trusted.spv.anchor_height,
        trusted.spv.confirmations,
        trusted.head.seq,
        q(&trusted.evidence.txid),
    );
    Ok(())
}
