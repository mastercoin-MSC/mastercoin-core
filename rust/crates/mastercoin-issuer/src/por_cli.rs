//! CLI helpers for dual-signed Proof-of-Reserve and 72-byte `MCPR1` L1 anchors.

use std::fs;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_tx::SecretKey;
use mastercoin_wire::hex;
use mastercoin_wire::Network;

use mastercoin_issuer::evm_reserve::{
    ReserveDisclosureReport, MAX_RESERVE_REPORT_BYTES,
};
use mastercoin_issuer::proof_of_reserve::{
    ReserveAttestation, ReserveClaim, ReserveL1Anchor, ISSUER_POR_DIGEST_TAG,
    MAX_POR_FUTURE_SKEW_SECS,
};
use mastercoin_wire::hash::sha256;

const MAX_ATTESTATION_FILE_BYTES: usize = 16 * 1024;
const MAX_WIF_FILE_BYTES: usize = 128;

/// Parsed Proof-of-Reserve claim fields collected from CLI flags.
#[derive(Clone, Default)]
pub struct PorCliFields {
    pub network_tag: Option<String>,
    pub property_id: Option<u32>,
    pub epoch: Option<u64>,
    pub l1_circulating_atomic: Option<u64>,
    pub l2_shielded_locked_atomic: Option<u64>,
    pub offchain_reserves_atomic: Option<u64>,
    pub issuer_wif: Option<String>,
    pub auditor_wif: Option<String>,
    pub issuer_wif_file: Option<String>,
    pub auditor_wif_file: Option<String>,
    pub issuer_pubkey: Option<[u8; 32]>,
    pub auditor_pubkey: Option<[u8; 32]>,
    pub issuer_sig: Option<[u8; 64]>,
    pub auditor_sig: Option<[u8; 64]>,
    pub attestation_file: Option<String>,
    pub report_file: Option<String>,
    pub report_sha256: Option<[u8; 32]>,
    pub attestation_uri_sha256: Option<[u8; 32]>,
    pub timestamp_unix: Option<u64>,
    pub expiry_unix: Option<u64>,
    pub now_unix: Option<u64>,
    pub mcpr1_hex: Option<String>,
}

impl std::fmt::Debug for PorCliFields {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PorCliFields")
            .field("network_tag", &self.network_tag)
            .field("property_id", &self.property_id)
            .field("epoch", &self.epoch)
            .field("issuer_wif", &self.issuer_wif.as_ref().map(|_| "<redacted>"))
            .field("auditor_wif", &self.auditor_wif.as_ref().map(|_| "<redacted>"))
            .field(
                "issuer_wif_file",
                &self.issuer_wif_file.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "auditor_wif_file",
                &self.auditor_wif_file.as_ref().map(|_| "<redacted>"),
            )
            .field("attestation_file", &self.attestation_file)
            .field("report_file", &self.report_file)
            .field("now_unix", &self.now_unix)
            .finish()
    }
}

impl Drop for PorCliFields {
    fn drop(&mut self) {
        scrub_opt_secret(&mut self.issuer_wif);
        scrub_opt_secret(&mut self.auditor_wif);
    }
}

pub fn scrub_opt_secret(value: &mut Option<String>) {
    if let Some(ref mut s) = value {
        scrub_string(s);
    }
}

pub fn scrub_string(s: &mut String) {
    // SAFETY: writing ASCII zeroes preserves valid UTF-8 and scrubs the secret.
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    s.clear();
}

pub fn unix_now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock is before Unix epoch".to_string())
}

pub fn parse_hex32(flag: &str, raw: &str) -> Result<[u8; 32], String> {
    parse_hex_n::<32>(flag, raw)
}

pub fn parse_hex64(flag: &str, raw: &str) -> Result<[u8; 64], String> {
    parse_hex_n::<64>(flag, raw)
}

fn parse_hex_n<const N: usize>(flag: &str, raw: &str) -> Result<[u8; N], String> {
    let trimmed = raw.trim();
    if trimmed.len() != N * 2 {
        return Err(format!(
            "{flag} must be exactly {} hex characters ({N} bytes)",
            N * 2
        ));
    }
    let decoded = hex::decode(trimmed).map_err(|_| format!("{flag} is not valid hexadecimal"))?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(&decoded);
    Ok(arr)
}

fn parse_canonical_hex_n<const N: usize>(flag: &str, raw: &str) -> Result<[u8; N], String> {
    if raw.len() != N * 2 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(format!(
            "{flag} must be exactly {} lowercase hex characters",
            N * 2
        ));
    }
    parse_hex_n::<N>(flag, raw)
}

pub fn wif_network_for_tag(tag: &str) -> Result<Network, String> {
    match tag {
        "mainnet" | "main" => Ok(Network::Mainnet),
        "testnet" | "test" | "signet" | "regtest" => Ok(Network::Testnet),
        other => Err(format!(
            "network_tag '{other}' must be mainnet, testnet, signet, or regtest"
        )),
    }
}

fn load_wif(flag: &str, inline: Option<&str>, file: Option<&str>) -> Result<SecretKey, String> {
    if inline.is_some() && file.is_some() {
        return Err(format!("{flag} and {flag}-file cannot both be set"));
    }
    let mut owned = String::new();
    let raw = if let Some(path) = file {
        owned = read_secret_file(path, MAX_WIF_FILE_BYTES)?;
        owned.trim().to_string()
    } else {
        inline
            .ok_or_else(|| format!("{flag} or {flag}-file is required"))?
            .to_string()
    };
    let parsed = SecretKey::from_wif(raw.trim()).map_err(|e| format!("{flag}: {e}"));
    scrub_string(&mut owned);
    parsed
}

fn read_capped_file(path: &str, max_bytes: usize) -> Result<String, String> {
    let file = fs::File::open(path).map_err(|e| format!("cannot read file: {e}"))?;
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read file: {e}"))?;
    if buf.len() > max_bytes {
        return Err("file exceeds size limit".to_string());
    }
    String::from_utf8(buf).map_err(|_| "file is not valid UTF-8".to_string())
}

fn read_secret_file(path: &str, max_bytes: usize) -> Result<String, String> {
    read_capped_file(path, max_bytes)
}

fn bind_wif_network(flag: &str, sk: &SecretKey, tag: &str) -> Result<(), String> {
    let expected = wif_network_for_tag(tag)?;
    if sk.network != expected {
        return Err(format!("{flag} network does not match --network-tag"));
    }
    Ok(())
}

pub fn load_reserve_report_file(
    path: &str,
    expected_network: Option<&str>,
    expected_property: Option<u32>,
    expected_sha256: Option<[u8; 32]>,
) -> Result<(ReserveDisclosureReport, [u8; 32]), String> {
    let raw = read_capped_file(path, MAX_RESERVE_REPORT_BYTES)?;
    let report = ReserveDisclosureReport::from_canonical_json(&raw)?;
    let digest = sha256(raw.as_bytes());
    if let Some(net) = expected_network {
        if report.network_tag != net {
            return Err(format!(
                "reserve report network_tag '{}' does not match --network-tag '{net}'",
                report.network_tag
            ));
        }
    }
    if let Some(pid) = expected_property {
        if report.property_id != pid {
            return Err(format!(
                "reserve report property_id {} does not match --property {pid}",
                report.property_id
            ));
        }
    }
    if let Some(pin) = expected_sha256 {
        if digest != pin {
            return Err(
                "reserve report SHA-256 does not match expected --report-sha256 / attestation report_sha256"
                    .to_string(),
            );
        }
    }
    Ok((report, digest))
}

fn claim_from_fields(
    fields: &PorCliFields,
    issuer_pubkey: [u8; 32],
    auditor_pubkey: [u8; 32],
) -> Result<ReserveClaim, String> {
    let network_tag = fields
        .network_tag
        .clone()
        .ok_or("--network-tag is required")?;
    let property_id = fields.property_id.ok_or("--property is required")?;
    let report_sha256 = if let Some(path) = fields.report_file.as_deref() {
        let (_, digest) = load_reserve_report_file(
            path,
            Some(&network_tag),
            Some(property_id),
            fields.report_sha256,
        )?;
        digest
    } else {
        fields.report_sha256.ok_or("--report-sha256 or --report-file is required")?
    };
    Ok(ReserveClaim {
        network_tag,
        property_id,
        epoch: fields.epoch.ok_or("--epoch is required")?,
        l1_circulating_atomic: fields
            .l1_circulating_atomic
            .ok_or("--l1-circulating is required")?,
        l2_shielded_locked_atomic: fields.l2_shielded_locked_atomic.unwrap_or(0),
        offchain_reserves_atomic: fields
            .offchain_reserves_atomic
            .ok_or("--offchain-reserves is required")?,
        issuer_pubkey,
        auditor_pubkey,
        report_sha256,
        attestation_uri_sha256: fields.attestation_uri_sha256.unwrap_or([0u8; 32]),
        timestamp_unix: fields.timestamp_unix.ok_or("--timestamp is required")?,
        expiry_unix: fields.expiry_unix.ok_or("--expiry is required")?,
    })
}

pub fn verify_now(fields: &PorCliFields) -> Result<u64, String> {
    match fields.now_unix {
        Some(n) => Ok(n),
        None => unix_now(),
    }
}

/// Sign as issuer, auditor, or both. Dual-WIF remains available for local rehearsal;
/// production co-signing uses one WIF plus the counterparty pubkey / detached signature.
pub fn por_sign_json(fields: &PorCliFields) -> Result<String, String> {
    reject_inapplicable_por_flags("por-sign", fields)?;
    let tag = fields
        .network_tag
        .as_deref()
        .ok_or("--network-tag is required")?;
    let issuer_sk = if fields.issuer_wif.is_some() || fields.issuer_wif_file.is_some() {
        Some(load_wif(
            "--issuer-wif",
            fields.issuer_wif.as_deref(),
            fields.issuer_wif_file.as_deref(),
        )?)
    } else {
        None
    };
    let auditor_sk = if fields.auditor_wif.is_some() || fields.auditor_wif_file.is_some() {
        Some(load_wif(
            "--auditor-wif",
            fields.auditor_wif.as_deref(),
            fields.auditor_wif_file.as_deref(),
        )?)
    } else {
        None
    };
    if let Some(ref sk) = issuer_sk {
        bind_wif_network("--issuer-wif", sk, tag)?;
    }
    if let Some(ref sk) = auditor_sk {
        bind_wif_network("--auditor-wif", sk, tag)?;
    }

    match (issuer_sk, auditor_sk) {
        (Some(issuer_sk), Some(auditor_sk)) => {
            check_optional_sign_pins(
                fields,
                issuer_sk.xonly_pubkey(),
                auditor_sk.xonly_pubkey(),
            )?;
            let claim = claim_from_fields(
                fields,
                issuer_sk.xonly_pubkey(),
                auditor_sk.xonly_pubkey(),
            )?;
            let att = claim.sign_dual(&issuer_sk, &auditor_sk)?;
            if let Some(now) = fields.now_unix {
                att.verify_at_unix(now)?;
            }
            check_optional_produced_sigs(fields, &att)?;
            att.to_json()
        }
        (Some(issuer_sk), None) => {
            if fields.issuer_sig.is_some() {
                return Err("issuer-only por-sign refuses --issuer-sig".to_string());
            }
            if fields.auditor_sig.is_some() {
                return Err("issuer-only por-sign refuses --auditor-sig".to_string());
            }
            let auditor_pubkey = fields
                .auditor_pubkey
                .ok_or("--auditor-pubkey is required for issuer-only por-sign")?;
            check_optional_sign_pins(fields, issuer_sk.xonly_pubkey(), auditor_pubkey)?;
            let claim = claim_from_fields(fields, issuer_sk.xonly_pubkey(), auditor_pubkey)?;
            claim.validate()?;
            if let Some(now) = fields.now_unix {
                check_claim_freshness(&claim, now)?;
            }
            let issuer_sig = claim.sign_party(&issuer_sk, claim.issuer_pubkey)?;
            Ok(partial_json(&claim, Some(issuer_sig), None))
        }
        (None, Some(auditor_sk)) => {
            let issuer_pubkey = fields
                .issuer_pubkey
                .ok_or("--issuer-pubkey is required for auditor por-sign")?;
            let issuer_sig = fields
                .issuer_sig
                .ok_or("--issuer-sig is required for auditor por-sign")?;
            check_optional_sign_pins(fields, issuer_pubkey, auditor_sk.xonly_pubkey())?;
            let claim = claim_from_fields(fields, issuer_pubkey, auditor_sk.xonly_pubkey())?;
            let auditor_sig = claim.sign_party(&auditor_sk, claim.auditor_pubkey)?;
            let att = ReserveAttestation::from_signed_parts(claim, issuer_sig, auditor_sig)?;
            check_optional_produced_sigs(fields, &att)?;
            if let Some(now) = fields.now_unix {
                att.verify_at_unix(now)?;
            }
            att.to_json()
        }
        (None, None) => Err(
            "por-sign requires --issuer-wif/--issuer-wif-file and/or --auditor-wif/--auditor-wif-file"
                .to_string(),
        ),
    }
}

fn check_claim_freshness(claim: &ReserveClaim, now_unix: u64) -> Result<(), String> {
    if now_unix > claim.expiry_unix {
        return Err(format!(
            "reserve attestation expired at {} (now={now_unix})",
            claim.expiry_unix
        ));
    }
    if claim.timestamp_unix > now_unix.saturating_add(MAX_POR_FUTURE_SKEW_SECS) {
        return Err(format!(
            "reserve attestation timestamp {} exceeds future skew window (now={now_unix})",
            claim.timestamp_unix
        ));
    }
    Ok(())
}

fn check_optional_produced_sigs(
    fields: &PorCliFields,
    att: &ReserveAttestation,
) -> Result<(), String> {
    if let Some(sig) = fields.issuer_sig {
        if sig != att.issuer_sig {
            return Err("--issuer-sig does not match the signed attestation".to_string());
        }
    }
    if let Some(sig) = fields.auditor_sig {
        if sig != att.auditor_sig {
            return Err("--auditor-sig does not match the signed attestation".to_string());
        }
    }
    Ok(())
}

fn check_optional_sign_pins(
    fields: &PorCliFields,
    issuer_pubkey: [u8; 32],
    auditor_pubkey: [u8; 32],
) -> Result<(), String> {
    if let Some(pin) = fields.issuer_pubkey {
        if pin != issuer_pubkey {
            return Err("--issuer-pubkey does not match the signing key".to_string());
        }
    }
    if let Some(pin) = fields.auditor_pubkey {
        if pin != auditor_pubkey {
            return Err("--auditor-pubkey does not match the signing key".to_string());
        }
    }
    Ok(())
}

fn partial_json(claim: &ReserveClaim, issuer_sig: Option<[u8; 64]>, auditor_sig: Option<[u8; 64]>) -> String {
    format!(
        "{{\"network_tag\":\"{}\",\"property_id\":{},\"epoch\":{},\"l1_circulating_atomic\":{},\"l2_shielded_locked_atomic\":{},\"offchain_reserves_atomic\":{},\"issuer_pubkey\":\"{}\",\"auditor_pubkey\":\"{}\",\"report_sha256\":\"{}\",\"attestation_uri_sha256\":\"{}\",\"timestamp_unix\":{},\"expiry_unix\":{},\"issuer_sig\":{},\"auditor_sig\":{}}}",
        claim.network_tag,
        claim.property_id,
        claim.epoch,
        claim.l1_circulating_atomic,
        claim.l2_shielded_locked_atomic,
        claim.offchain_reserves_atomic,
        hex::encode(&claim.issuer_pubkey),
        hex::encode(&claim.auditor_pubkey),
        hex::encode(&claim.report_sha256),
        hex::encode(&claim.attestation_uri_sha256),
        claim.timestamp_unix,
        claim.expiry_unix,
        issuer_sig
            .map(|s| format!("\"{}\"", hex::encode(&s)))
            .unwrap_or_else(|| "null".to_string()),
        auditor_sig
            .map(|s| format!("\"{}\"", hex::encode(&s)))
            .unwrap_or_else(|| "null".to_string()),
    )
}

/// Decode a 72-byte `MCPR1` payload (hex) into canonical JSON.
pub fn decode_mcpr1_json(raw_hex: &str, now_unix: Option<u64>) -> Result<String, String> {
    let bytes = hex::decode(raw_hex.trim()).map_err(|_| "--mcpr1-hex is not valid hexadecimal")?;
    let anchor = ReserveL1Anchor::decode(&bytes)?;
    if let Some(now) = now_unix {
        if now > anchor.expiry_unix {
            return Err(format!(
                "MCPR1 anchor expired at {} (now={now})",
                anchor.expiry_unix
            ));
        }
    }
    Ok(format!(
        "{{\"magic\":\"MCPR1\",\"version\":1,\"property_id\":{},\"epoch\":{},\"l1_circulating_atomic\":{},\"offchain_reserves_atomic\":{},\"reserve_surplus_atomic\":{},\"expiry_unix\":{},\"attestation_digest\":\"{}\",\"mcpr1_hex\":\"{}\"}}",
        anchor.property_id,
        anchor.epoch,
        anchor.l1_circulating_atomic,
        anchor.offchain_reserves_atomic,
        anchor
            .offchain_reserves_atomic
            .saturating_sub(anchor.l1_circulating_atomic),
        anchor.expiry_unix,
        hex::encode(&anchor.attestation_digest),
        hex::encode(&anchor.encode()?),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FlatJsonVal {
    Str(String),
    UInt(u64),
    Null,
}

const ATTESTATION_JSON_KEYS: &[&str] = &[
    "tag",
    "network_tag",
    "property_id",
    "epoch",
    "l1_circulating_atomic",
    "l2_shielded_locked_atomic",
    "offchain_reserves_atomic",
    "reserve_ratio_bps",
    "issuer_pubkey",
    "auditor_pubkey",
    "report_sha256",
    "attestation_uri_sha256",
    "timestamp_unix",
    "expiry_unix",
    "attestation_digest",
    "issuer_sig",
    "auditor_sig",
    "mcpr1_anchor_hex",
];

fn skip_json_ws(bytes: &[u8], i: &mut usize) {
    while let Some(&b) = bytes.get(*i) {
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            *i += 1;
        } else {
            break;
        }
    }
}

fn parse_unescaped_json_string(bytes: &[u8], i: &mut usize) -> Result<String, String> {
    if bytes.get(*i) != Some(&b'"') {
        return Err("attestation JSON expected a string".to_string());
    }
    *i += 1;
    let start = *i;
    while let Some(&b) = bytes.get(*i) {
        if b == b'"' {
            let s = std::str::from_utf8(&bytes[start..*i])
                .map_err(|_| "attestation JSON string is not valid UTF-8".to_string())?
                .to_string();
            *i += 1;
            return Ok(s);
        }
        if b == b'\\' {
            return Err("attestation JSON rejects escaped keys and values".to_string());
        }
        if b < 0x20 {
            return Err("attestation JSON rejects control characters in strings".to_string());
        }
        *i += 1;
    }
    Err("attestation JSON string is truncated".to_string())
}

fn parse_canonical_json_uint(bytes: &[u8], i: &mut usize) -> Result<u64, String> {
    let start = *i;
    let Some(&first) = bytes.get(*i) else {
        return Err("attestation JSON expected an integer".to_string());
    };
    if first == b'+' || first == b'-' {
        return Err("attestation JSON rejects signed numbers".to_string());
    }
    if !first.is_ascii_digit() {
        return Err("attestation JSON expected an integer".to_string());
    }
    *i += 1;
    while bytes.get(*i).is_some_and(|b| b.is_ascii_digit()) {
        *i += 1;
    }
    let raw = std::str::from_utf8(&bytes[start..*i])
        .map_err(|_| "attestation JSON integer is not valid UTF-8".to_string())?;
    if raw.len() > 1 && raw.starts_with('0') {
        return Err("attestation JSON rejects leading zeros".to_string());
    }
    if matches!(bytes.get(*i), Some(b'.' | b'e' | b'E')) {
        return Err("attestation JSON rejects fractional or exponent numbers".to_string());
    }
    raw.parse::<u64>()
        .map_err(|_| "attestation JSON integer exceeds u64".to_string())
}

fn parse_flat_json_value(bytes: &[u8], i: &mut usize) -> Result<FlatJsonVal, String> {
    skip_json_ws(bytes, i);
    match bytes.get(*i) {
        Some(b'"') => Ok(FlatJsonVal::Str(parse_unescaped_json_string(bytes, i)?)),
        Some(b'n') => {
            if bytes.get(*i..*i + 4) == Some(b"null") {
                *i += 4;
                Ok(FlatJsonVal::Null)
            } else {
                Err("attestation JSON has an invalid literal".to_string())
            }
        }
        Some(b'{') | Some(b'[') => Err("attestation JSON rejects nested objects and arrays".to_string()),
        Some(b't') | Some(b'f') => Err("attestation JSON rejects boolean values".to_string()),
        Some(_) => Ok(FlatJsonVal::UInt(parse_canonical_json_uint(bytes, i)?)),
        None => Err("attestation JSON value is truncated".to_string()),
    }
}

/// Strict parser for one flat JSON object. Rejects escapes, nesting, duplicates,
/// unknown structure, and trailing data.
fn parse_flat_json_object(body: &str) -> Result<Vec<(String, FlatJsonVal)>, String> {
    let bytes = body.as_bytes();
    let mut i = 0;
    skip_json_ws(bytes, &mut i);
    if bytes.get(i) != Some(&b'{') {
        return Err("attestation JSON must be a single object".to_string());
    }
    i += 1;
    let mut fields = Vec::new();
    skip_json_ws(bytes, &mut i);
    if bytes.get(i) == Some(&b'}') {
        i += 1;
    } else {
        loop {
            skip_json_ws(bytes, &mut i);
            let key = parse_unescaped_json_string(bytes, &mut i)?;
            if fields.iter().any(|(k, _)| k == &key) {
                return Err(format!("attestation JSON field {key} is duplicated"));
            }
            skip_json_ws(bytes, &mut i);
            if bytes.get(i) != Some(&b':') {
                return Err("attestation JSON expected ':' after a key".to_string());
            }
            i += 1;
            let val = parse_flat_json_value(bytes, &mut i)?;
            fields.push((key, val));
            skip_json_ws(bytes, &mut i);
            match bytes.get(i) {
                Some(b',') => {
                    i += 1;
                    skip_json_ws(bytes, &mut i);
                    if bytes.get(i) == Some(&b'}') {
                        return Err("attestation JSON rejects a trailing comma".to_string());
                    }
                }
                Some(b'}') => {
                    i += 1;
                    break;
                }
                _ => return Err("attestation JSON expected ',' or '}'".to_string()),
            }
        }
    }
    skip_json_ws(bytes, &mut i);
    if i != bytes.len() {
        return Err("attestation JSON has trailing data".to_string());
    }
    Ok(fields)
}

fn compact_json_ws(body: &str) -> Result<String, String> {
    let bytes = body.as_bytes();
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            out.push(b);
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
        }
        out.push(b);
        i += 1;
    }
    if in_string {
        return Err("attestation JSON string is truncated".to_string());
    }
    String::from_utf8(out).map_err(|_| "attestation JSON is not valid UTF-8".to_string())
}

fn flat_str<'a>(fields: &'a [(String, FlatJsonVal)], key: &str) -> Result<&'a str, String> {
    match fields.iter().find(|(k, _)| k == key) {
        Some((_, FlatJsonVal::Str(s))) => Ok(s.as_str()),
        Some(_) => Err(format!("attestation JSON field {key} must be a string")),
        None => Err(format!("attestation JSON missing {key}")),
    }
}

fn flat_u64(fields: &[(String, FlatJsonVal)], key: &str) -> Result<u64, String> {
    match fields.iter().find(|(k, _)| k == key) {
        Some((_, FlatJsonVal::UInt(n))) => Ok(*n),
        Some(_) => Err(format!("attestation JSON field {key} must be an integer")),
        None => Err(format!("attestation JSON missing {key}")),
    }
}

pub fn attestation_from_json(body: &str) -> Result<ReserveAttestation, String> {
    if body.len() > MAX_ATTESTATION_FILE_BYTES {
        return Err("attestation JSON exceeds size limit".to_string());
    }
    let fields = parse_flat_json_object(body)?;
    for (key, _) in &fields {
        if !ATTESTATION_JSON_KEYS.contains(&key.as_str()) {
            return Err(format!("attestation JSON has unknown key {key}"));
        }
    }
    for key in ATTESTATION_JSON_KEYS {
        if !fields.iter().any(|(k, _)| k == key) {
            return Err(format!("attestation JSON missing {key}"));
        }
    }
    if flat_str(&fields, "tag")? != ISSUER_POR_DIGEST_TAG {
        return Err("attestation JSON tag is not MC_ISSUER_POR_V1".to_string());
    }
    let claim = ReserveClaim {
        network_tag: flat_str(&fields, "network_tag")?.to_string(),
        property_id: u32::try_from(flat_u64(&fields, "property_id")?)
            .map_err(|_| "attestation JSON property_id exceeds u32".to_string())?,
        epoch: flat_u64(&fields, "epoch")?,
        l1_circulating_atomic: flat_u64(&fields, "l1_circulating_atomic")?,
        l2_shielded_locked_atomic: flat_u64(&fields, "l2_shielded_locked_atomic")?,
        offchain_reserves_atomic: flat_u64(&fields, "offchain_reserves_atomic")?,
        issuer_pubkey: parse_canonical_hex_n::<32>("issuer_pubkey", flat_str(&fields, "issuer_pubkey")?)?,
        auditor_pubkey: parse_canonical_hex_n::<32>(
            "auditor_pubkey",
            flat_str(&fields, "auditor_pubkey")?,
        )?,
        report_sha256: parse_canonical_hex_n::<32>("report_sha256", flat_str(&fields, "report_sha256")?)?,
        attestation_uri_sha256: parse_canonical_hex_n::<32>(
            "attestation_uri_sha256",
            flat_str(&fields, "attestation_uri_sha256")?,
        )?,
        timestamp_unix: flat_u64(&fields, "timestamp_unix")?,
        expiry_unix: flat_u64(&fields, "expiry_unix")?,
    };
    let issuer_sig = parse_canonical_hex_n::<64>("issuer_sig", flat_str(&fields, "issuer_sig")?)?;
    let auditor_sig = parse_canonical_hex_n::<64>("auditor_sig", flat_str(&fields, "auditor_sig")?)?;
    let att = ReserveAttestation::from_signed_parts(claim, issuer_sig, auditor_sig)?;
    if flat_u64(&fields, "reserve_ratio_bps")? != att.reserve_ratio_bps() {
        return Err("attestation reserve_ratio_bps does not match the signed claim".to_string());
    }
    let digest = att.verify_signatures()?;
    if flat_str(&fields, "attestation_digest")? != hex::encode(&digest) {
        return Err("attestation_digest does not match the signed claim".to_string());
    }
    if flat_str(&fields, "mcpr1_anchor_hex")? != hex::encode(&att.to_l1_anchor()?.encode()?) {
        return Err("mcpr1_anchor_hex does not match the signed claim".to_string());
    }
    let canonical = att.to_json()?;
    if compact_json_ws(body)? != compact_json_ws(&canonical)? {
        return Err("attestation JSON is not in canonical form".to_string());
    }
    Ok(att)
}

pub fn por_fields_are_set(fields: &PorCliFields) -> bool {
    fields.network_tag.is_some()
        || fields.property_id.is_some()
        || fields.epoch.is_some()
        || fields.l1_circulating_atomic.is_some()
        || fields.l2_shielded_locked_atomic.is_some()
        || fields.offchain_reserves_atomic.is_some()
        || fields.issuer_wif.is_some()
        || fields.auditor_wif.is_some()
        || fields.issuer_wif_file.is_some()
        || fields.auditor_wif_file.is_some()
        || fields.issuer_pubkey.is_some()
        || fields.auditor_pubkey.is_some()
        || fields.issuer_sig.is_some()
        || fields.auditor_sig.is_some()
        || fields.attestation_file.is_some()
        || fields.report_file.is_some()
        || fields.report_sha256.is_some()
        || fields.attestation_uri_sha256.is_some()
        || fields.timestamp_unix.is_some()
        || fields.expiry_unix.is_some()
        || fields.now_unix.is_some()
        || fields.mcpr1_hex.is_some()
}

fn refuse_set(flag: &str, set: bool, cmd: &str) -> Result<(), String> {
    if set {
        Err(format!("{cmd} refuses {flag}"))
    } else {
        Ok(())
    }
}

/// Any supplied pin or claim flag must be checked by the command or refused.
pub fn reject_inapplicable_por_flags(cmd: &str, fields: &PorCliFields) -> Result<(), String> {
    match cmd {
        "por-decode" => {
            refuse_set("--network-tag", fields.network_tag.is_some(), cmd)?;
            refuse_set("--property", fields.property_id.is_some(), cmd)?;
            refuse_set("--epoch", fields.epoch.is_some(), cmd)?;
            refuse_set("--l1-circulating", fields.l1_circulating_atomic.is_some(), cmd)?;
            refuse_set("--l2-shielded", fields.l2_shielded_locked_atomic.is_some(), cmd)?;
            refuse_set(
                "--offchain-reserves",
                fields.offchain_reserves_atomic.is_some(),
                cmd,
            )?;
            refuse_set("--issuer-wif", fields.issuer_wif.is_some(), cmd)?;
            refuse_set("--auditor-wif", fields.auditor_wif.is_some(), cmd)?;
            refuse_set("--issuer-wif-file", fields.issuer_wif_file.is_some(), cmd)?;
            refuse_set("--auditor-wif-file", fields.auditor_wif_file.is_some(), cmd)?;
            refuse_set("--issuer-pubkey", fields.issuer_pubkey.is_some(), cmd)?;
            refuse_set("--auditor-pubkey", fields.auditor_pubkey.is_some(), cmd)?;
            refuse_set("--issuer-sig", fields.issuer_sig.is_some(), cmd)?;
            refuse_set("--auditor-sig", fields.auditor_sig.is_some(), cmd)?;
            refuse_set("--attestation-file", fields.attestation_file.is_some(), cmd)?;
            refuse_set("--report-file", fields.report_file.is_some(), cmd)?;
            refuse_set("--report-sha256", fields.report_sha256.is_some(), cmd)?;
            refuse_set(
                "--attestation-uri-sha256",
                fields.attestation_uri_sha256.is_some(),
                cmd,
            )?;
            refuse_set("--timestamp", fields.timestamp_unix.is_some(), cmd)?;
            refuse_set("--expiry", fields.expiry_unix.is_some(), cmd)?;
            Ok(())
        }
        "por-sign" => {
            refuse_set("--attestation-file", fields.attestation_file.is_some(), cmd)?;
            refuse_set("--mcpr1-hex", fields.mcpr1_hex.is_some(), cmd)?;
            Ok(())
        }
        "por-verify" => {
            refuse_set("--issuer-wif", fields.issuer_wif.is_some(), cmd)?;
            refuse_set("--auditor-wif", fields.auditor_wif.is_some(), cmd)?;
            refuse_set("--issuer-wif-file", fields.issuer_wif_file.is_some(), cmd)?;
            refuse_set("--auditor-wif-file", fields.auditor_wif_file.is_some(), cmd)?;
            Ok(())
        }
        "anchor-por" => Ok(()),
        _ => {
            if por_fields_are_set(fields) {
                Err(format!("{cmd} refuses Proof-of-Reserve flags"))
            } else {
                Ok(())
            }
        }
    }
}

pub fn load_attestation(fields: &PorCliFields) -> Result<ReserveAttestation, String> {
    if fields.issuer_wif.is_some()
        || fields.auditor_wif.is_some()
        || fields.issuer_wif_file.is_some()
        || fields.auditor_wif_file.is_some()
    {
        return Err("por-verify and attestation-file anchor-por reject private WIF flags".to_string());
    }
    if let Some(path) = fields.attestation_file.as_deref() {
        let body = read_capped_file(path, MAX_ATTESTATION_FILE_BYTES)?;
        let att = attestation_from_json(&body)?;
        pin_attestation_to_caller(fields, &att)?;
        return Ok(att);
    }
    let issuer_pubkey = fields
        .issuer_pubkey
        .ok_or("--attestation-file or --issuer-pubkey is required")?;
    let auditor_pubkey = fields
        .auditor_pubkey
        .ok_or("--attestation-file or --auditor-pubkey is required")?;
    let issuer_sig = fields
        .issuer_sig
        .ok_or("--attestation-file or --issuer-sig is required")?;
    let auditor_sig = fields
        .auditor_sig
        .ok_or("--attestation-file or --auditor-sig is required")?;
    let claim = claim_from_fields(fields, issuer_pubkey, auditor_pubkey)?;
    let att = ReserveAttestation::from_signed_parts(claim, issuer_sig, auditor_sig)?;
    pin_attestation_to_caller(fields, &att)?;
    Ok(att)
}

fn pin_attestation_to_caller(
    fields: &PorCliFields,
    att: &ReserveAttestation,
) -> Result<(), String> {
    let expected_issuer = fields
        .issuer_pubkey
        .ok_or("--issuer-pubkey is required")?;
    let expected_auditor = fields
        .auditor_pubkey
        .ok_or("--auditor-pubkey is required")?;
    let expected_network = fields
        .network_tag
        .as_deref()
        .ok_or("--network-tag is required")?;
    if att.claim.issuer_pubkey != expected_issuer {
        return Err("attestation issuer_pubkey does not match --issuer-pubkey".to_string());
    }
    if att.claim.auditor_pubkey != expected_auditor {
        return Err("attestation auditor_pubkey does not match --auditor-pubkey".to_string());
    }
    if att.claim.network_tag != expected_network {
        return Err("attestation network_tag does not match --network-tag".to_string());
    }
    match_opt_u32("--property", fields.property_id, att.claim.property_id)?;
    match_opt_u64("--epoch", fields.epoch, att.claim.epoch)?;
    match_opt_u64(
        "--l1-circulating",
        fields.l1_circulating_atomic,
        att.claim.l1_circulating_atomic,
    )?;
    match_opt_u64(
        "--l2-shielded",
        fields.l2_shielded_locked_atomic,
        att.claim.l2_shielded_locked_atomic,
    )?;
    match_opt_u64(
        "--offchain-reserves",
        fields.offchain_reserves_atomic,
        att.claim.offchain_reserves_atomic,
    )?;
    match_opt_hex32("--report-sha256", fields.report_sha256, att.claim.report_sha256)?;
    if let Some(path) = fields.report_file.as_deref() {
        load_reserve_report_file(
            path,
            Some(&att.claim.network_tag),
            Some(att.claim.property_id),
            Some(att.claim.report_sha256),
        )?;
    }
    match_opt_hex32(
        "--attestation-uri-sha256",
        fields.attestation_uri_sha256,
        att.claim.attestation_uri_sha256,
    )?;
    match_opt_u64("--timestamp", fields.timestamp_unix, att.claim.timestamp_unix)?;
    match_opt_u64("--expiry", fields.expiry_unix, att.claim.expiry_unix)?;
    if let Some(sig) = fields.issuer_sig {
        if sig != att.issuer_sig {
            return Err("--issuer-sig does not match the attestation".to_string());
        }
    }
    if let Some(sig) = fields.auditor_sig {
        if sig != att.auditor_sig {
            return Err("--auditor-sig does not match the attestation".to_string());
        }
    }
    Ok(())
}

fn match_opt_u32(flag: &str, given: Option<u32>, actual: u32) -> Result<(), String> {
    if let Some(v) = given {
        if v != actual {
            return Err(format!("{flag} does not match the attestation"));
        }
    }
    Ok(())
}

fn match_opt_u64(flag: &str, given: Option<u64>, actual: u64) -> Result<(), String> {
    if let Some(v) = given {
        if v != actual {
            return Err(format!("{flag} does not match the attestation"));
        }
    }
    Ok(())
}

fn match_opt_hex32(flag: &str, given: Option<[u8; 32]>, actual: [u8; 32]) -> Result<(), String> {
    if let Some(v) = given {
        if v != actual {
            return Err(format!("{flag} does not match the attestation"));
        }
    }
    Ok(())
}

/// Public verification: published signatures only, never private WIFs.
pub fn verify_mcpr1_against_fields(fields: &PorCliFields) -> Result<String, String> {
    reject_inapplicable_por_flags("por-verify", fields)?;
    let att = load_attestation(fields)?;
    let now = verify_now(fields)?;
    let (raw_hex, anchor_source) = match fields.mcpr1_hex.as_deref() {
        Some(h) => (h.to_string(), "external"),
        None => (
            hex::encode(&att.to_l1_anchor()?.encode()?),
            "derived",
        ),
    };
    let bytes = hex::decode(raw_hex.trim()).map_err(|_| "--mcpr1-hex is not valid hexadecimal")?;
    let anchor = ReserveL1Anchor::decode(&bytes)?;
    anchor.verify_matches_attestation(&att, now)?;
    let disclosure_suffix = if let Some(path) = fields.report_file.as_deref() {
        let (rep, _) = load_reserve_report_file(
            path,
            Some(&att.claim.network_tag),
            Some(att.claim.property_id),
            Some(att.claim.report_sha256),
        )?;
        let evm_json = match &rep.evm_reserve {
            None => "null".to_string(),
            Some(ptr) => {
                let snap_blk = ptr
                    .snapshot_block
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "null".to_string());
                let snap_bal = ptr
                    .snapshot_balance_raw
                    .map(|b| format!("\"{b}\""))
                    .unwrap_or_else(|| "null".to_string());
                format!(
                    "{{\"chain_id\":{},\"asset\":\"{}\",\"token_contract\":\"{}\",\"canonical_token_pinned\":{},\"token_decimals\":{},\"vault_address\":\"{}\",\"vault_kind\":\"{}\",\"snapshot_block\":{},\"snapshot_balance_raw\":{}}}",
                    ptr.chain_id,
                    ptr.asset,
                    mastercoin_issuer::evm_reserve::format_evm_address(&ptr.token_contract),
                    if ptr.canonical_token_pinned { "true" } else { "false" },
                    ptr.token_decimals,
                    mastercoin_issuer::evm_reserve::format_evm_address(&ptr.vault_address),
                    ptr.vault_kind.as_str(),
                    snap_blk,
                    snap_bal,
                )
            }
        };
        format!(
            ",\"backing_model\":\"{}\",\"token_label\":\"{}\",\"l1_freeze_enabled\":{},\"evm_reserve\":{},\"risk_disclosure\":{}",
            rep.backing_model.as_str(),
            rep.token_label,
            if rep.l1_freeze_enabled { "true" } else { "false" },
            evm_json,
            rep.risk_disclosure().to_json(),
        )
    } else {
        String::new()
    };
    Ok(format!(
        "{{\"ok\":true,\"property_id\":{},\"epoch\":{},\"attestation_digest\":\"{}\",\"now_unix\":{},\"issuer_pubkey\":\"{}\",\"auditor_pubkey\":\"{}\",\"network_tag\":\"{}\",\"anchor_source\":\"{}\"{}}}",
        anchor.property_id,
        anchor.epoch,
        hex::encode(&anchor.attestation_digest),
        now,
        hex::encode(&att.claim.issuer_pubkey),
        hex::encode(&att.claim.auditor_pubkey),
        att.claim.network_tag,
        anchor_source,
        disclosure_suffix
    ))
}

fn check_optional_mcpr1_hex(fields: &PorCliFields, att: &ReserveAttestation) -> Result<(), String> {
    if let Some(raw) = fields.mcpr1_hex.as_deref() {
        let expect = hex::encode(&att.to_l1_anchor()?.encode()?);
        if raw.trim() != expect {
            return Err("--mcpr1-hex does not match the signed attestation".to_string());
        }
    }
    Ok(())
}

pub fn attestation_for_anchor(fields: &PorCliFields) -> Result<ReserveAttestation, String> {
    reject_inapplicable_por_flags("anchor-por", fields)?;
    if fields.issuer_sig.is_some() != fields.auditor_sig.is_some()
        && fields.attestation_file.is_none()
    {
        return Err("anchor-por requires both --issuer-sig and --auditor-sig, or neither".to_string());
    }
    if fields.attestation_file.is_some()
        || (fields.issuer_sig.is_some() && fields.auditor_sig.is_some())
    {
        let att = load_attestation(fields)?;
        check_optional_mcpr1_hex(fields, &att)?;
        return Ok(att);
    }
    // Local dual-WIF path remains for rehearsal; still network-binds both keys.
    let tag = fields
        .network_tag
        .as_deref()
        .ok_or("--network-tag is required")?;
    let issuer_sk = load_wif(
        "--issuer-wif",
        fields.issuer_wif.as_deref(),
        fields.issuer_wif_file.as_deref(),
    )?;
    let auditor_sk = load_wif(
        "--auditor-wif",
        fields.auditor_wif.as_deref(),
        fields.auditor_wif_file.as_deref(),
    )?;
    bind_wif_network("--issuer-wif", &issuer_sk, tag)?;
    bind_wif_network("--auditor-wif", &auditor_sk, tag)?;
    let claim = claim_from_fields(
        fields,
        issuer_sk.xonly_pubkey(),
        auditor_sk.xonly_pubkey(),
    )?;
    let att = claim.sign_dual(&issuer_sk, &auditor_sk)?;
    pin_attestation_to_caller(fields, &att)?;
    check_optional_mcpr1_hex(fields, &att)?;
    Ok(att)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::hash::sha256;

    fn wif(seed: u8) -> String {
        let mut raw = [0u8; 32];
        raw[31] = seed;
        SecretKey::from_bytes(raw, Network::Regtest)
            .unwrap()
            .to_wif()
    }

    fn sample_fields() -> PorCliFields {
        PorCliFields {
            network_tag: Some("regtest".into()),
            property_id: Some(3),
            epoch: Some(1),
            l1_circulating_atomic: Some(1_000_000_000),
            l2_shielded_locked_atomic: Some(0),
            offchain_reserves_atomic: Some(1_050_000_000),
            issuer_wif: Some(wif(11)),
            auditor_wif: Some(wif(12)),
            report_file: None,
            report_sha256: Some(sha256(b"pilot-report")),
            attestation_uri_sha256: Some([0u8; 32]),
            timestamp_unix: Some(1_767_000_000),
            expiry_unix: Some(1_767_086_400),
            now_unix: Some(1_767_000_030),
            issuer_wif_file: None,
            auditor_wif_file: None,
            issuer_pubkey: None,
            auditor_pubkey: None,
            issuer_sig: None,
            auditor_sig: None,
            attestation_file: None,
            mcpr1_hex: None,
        }
    }

    #[test]
    fn por_cli_dual_sign_decode_and_public_verify_roundtrip() {
        let fields = sample_fields();
        let json = por_sign_json(&fields).expect("dual sign");
        assert!(json.contains("\"reserve_ratio_bps\":10500"));
        let att = attestation_from_json(&json).unwrap();
        let hex_anchor = hex::encode(&att.to_l1_anchor().unwrap().encode().unwrap());
        let decoded = decode_mcpr1_json(&hex_anchor, Some(1_767_000_030)).unwrap();
        assert!(decoded.contains("\"property_id\":3"));
        let mut verify = PorCliFields::default();
        verify.attestation_file = None;
        verify.issuer_pubkey = Some(att.claim.issuer_pubkey);
        verify.auditor_pubkey = Some(att.claim.auditor_pubkey);
        verify.issuer_sig = Some(att.issuer_sig);
        verify.auditor_sig = Some(att.auditor_sig);
        verify.network_tag = Some("regtest".into());
        verify.property_id = Some(3);
        verify.epoch = Some(1);
        verify.l1_circulating_atomic = Some(1_000_000_000);
        verify.offchain_reserves_atomic = Some(1_050_000_000);
        verify.report_sha256 = Some(sha256(b"pilot-report"));
        verify.attestation_uri_sha256 = Some([0u8; 32]);
        verify.timestamp_unix = Some(1_767_000_000);
        verify.expiry_unix = Some(1_767_086_400);
        verify.now_unix = Some(1_767_000_030);
        verify.mcpr1_hex = Some(hex_anchor);
        let verified = verify_mcpr1_against_fields(&verify).unwrap();
        assert!(verified.contains("\"ok\":true"));
        assert!(verified.contains("\"anchor_source\":\"external\""));
        assert!(verified.contains(&hex::encode(&att.claim.issuer_pubkey)));
        assert!(verified.contains("\"network_tag\":\"regtest\""));
    }

    #[test]
    fn por_cli_file_verify_pins_keys_network_and_extra_flags() {
        let json = por_sign_json(&sample_fields()).unwrap();
        let att = attestation_from_json(&json).unwrap();
        let path = std::env::temp_dir().join(format!(
            "mcpr1-attest-{}.json",
            std::process::id()
        ));
        std::fs::write(&path, &json).unwrap();

        let mut pinned = PorCliFields::default();
        pinned.attestation_file = Some(path.to_string_lossy().into_owned());
        pinned.issuer_pubkey = Some(att.claim.issuer_pubkey);
        pinned.auditor_pubkey = Some(att.claim.auditor_pubkey);
        pinned.network_tag = Some("regtest".into());
        pinned.now_unix = Some(1_767_000_030);
        let ok = verify_mcpr1_against_fields(&pinned).unwrap();
        assert!(ok.contains("\"anchor_source\":\"derived\""));

        let mut other = sample_fields();
        other.issuer_wif = Some(wif(21));
        other.auditor_wif = Some(wif(22));
        let attacker = por_sign_json(&other).unwrap();
        std::fs::write(&path, attacker).unwrap();
        assert!(verify_mcpr1_against_fields(&pinned).is_err());

        std::fs::write(&path, &json).unwrap();
        let mut missing = pinned.clone();
        missing.issuer_pubkey = None;
        assert!(verify_mcpr1_against_fields(&missing).is_err());

        let mut wrong_net = pinned.clone();
        wrong_net.network_tag = Some("mainnet".into());
        assert!(verify_mcpr1_against_fields(&wrong_net).is_err());

        let mut extra = pinned.clone();
        extra.property_id = Some(99);
        assert!(verify_mcpr1_against_fields(&extra).is_err());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn por_cli_rejects_wrapped_property_id_and_unpinned_dual_wif_anchor() {
        let json = por_sign_json(&sample_fields()).unwrap();
        let att = attestation_from_json(&json).unwrap();
        let tampered = json.replace("\"property_id\":3", "\"property_id\":4294967303");
        assert_ne!(tampered, json);
        assert!(attestation_from_json(&tampered).is_err());
        let fractional = json.replace("\"property_id\":3", "\"property_id\":1.9");
        assert!(attestation_from_json(&fractional).is_err());

        let mut dual = sample_fields();
        dual.issuer_pubkey = Some(att.claim.auditor_pubkey);
        dual.auditor_pubkey = Some(att.claim.auditor_pubkey);
        assert!(attestation_for_anchor(&dual).is_err());

        dual.issuer_pubkey = Some(att.claim.issuer_pubkey);
        dual.auditor_pubkey = Some(att.claim.auditor_pubkey);
        dual.network_tag = Some("regtest".into());
        attestation_for_anchor(&dual).unwrap();

        let mut swapped = sample_fields();
        swapped.issuer_pubkey = Some(att.claim.auditor_pubkey);
        swapped.auditor_pubkey = Some(att.claim.issuer_pubkey);
        assert!(por_sign_json(&swapped).is_err());
        let mut zero_pin = sample_fields();
        zero_pin.issuer_pubkey = Some([0u8; 32]);
        assert!(por_sign_json(&zero_pin).is_err());

        let dup_prop = json.replacen(
            "\"property_id\":3",
            "\"property_id\":3,\"property_id\":99",
            1,
        );
        assert!(attestation_from_json(&dup_prop).is_err());
        let dup_reserves = json.replacen(
            &format!(
                "\"offchain_reserves_atomic\":{}",
                att.claim.offchain_reserves_atomic
            ),
            &format!(
                "\"offchain_reserves_atomic\":{},\"offchain_reserves_atomic\":1",
                att.claim.offchain_reserves_atomic
            ),
            1,
        );
        assert!(attestation_from_json(&dup_reserves).is_err());
        let leading = json.replace("\"property_id\":3", "\"property_id\":003");
        assert!(attestation_from_json(&leading).is_err());

        let bad_ratio = json.replace(
            &format!("\"reserve_ratio_bps\":{}", att.reserve_ratio_bps()),
            "\"reserve_ratio_bps\":1",
        );
        assert!(attestation_from_json(&bad_ratio).is_err());
        let digest_hex = hex::encode(&att.verify_signatures().unwrap());
        let bad_digest = json.replace(&digest_hex, &"ab".repeat(32));
        assert!(attestation_from_json(&bad_digest).is_err());
        let anchor_hex = hex::encode(&att.to_l1_anchor().unwrap().encode().unwrap());
        let bad_anchor = json.replace(&anchor_hex, &"00".repeat(72));
        assert!(attestation_from_json(&bad_anchor).is_err());
    }

    #[test]
    fn por_cli_rejects_self_audit_insolvency_wif_verify_and_cross_network() {
        let mut self_audit = sample_fields();
        self_audit.auditor_wif = self_audit.issuer_wif.clone();
        assert!(por_sign_json(&self_audit).is_err());

        let mut insolvent = sample_fields();
        insolvent.offchain_reserves_atomic = Some(1);
        assert!(por_sign_json(&insolvent).is_err());

        let mut verify = sample_fields();
        assert!(verify_mcpr1_against_fields(&verify).is_err());

        let mut main_issuer = sample_fields();
        let mut raw = [0u8; 32];
        raw[31] = 11;
        main_issuer.issuer_wif = Some(
            SecretKey::from_bytes(raw, Network::Mainnet)
                .unwrap()
                .to_wif(),
        );
        assert!(por_sign_json(&main_issuer).is_err());

        assert!(parse_hex32("--report-sha256", "abcd").is_err());
        assert!(decode_mcpr1_json("00", None).is_err());
        let json = por_sign_json(&sample_fields()).unwrap();
        let att = attestation_from_json(&json).unwrap();
        let hex_anchor = hex::encode(&att.to_l1_anchor().unwrap().encode().unwrap());
        assert!(decode_mcpr1_json(&hex_anchor, Some(1_900_000_000)).is_err());

        let dbg = format!("{:?}", sample_fields());
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(&wif(11)));
        verify.issuer_wif = None;
        verify.auditor_wif = None;
    }

    #[test]
    fn por_cli_split_sign_then_public_verify() {
        let issuer = SecretKey::from_bytes(
            {
                let mut r = [0u8; 32];
                r[31] = 11;
                r
            },
            Network::Regtest,
        )
        .unwrap();
        let auditor = SecretKey::from_bytes(
            {
                let mut r = [0u8; 32];
                r[31] = 12;
                r
            },
            Network::Regtest,
        )
        .unwrap();
        let mut issuer_fields = sample_fields();
        issuer_fields.auditor_wif = None;
        issuer_fields.auditor_pubkey = Some(auditor.xonly_pubkey());
        let partial = por_sign_json(&issuer_fields).unwrap();
        let partial_fields = parse_flat_json_object(&partial).unwrap();
        let issuer_sig =
            parse_hex64("issuer_sig", flat_str(&partial_fields, "issuer_sig").unwrap()).unwrap();

        let mut auditor_fields = sample_fields();
        auditor_fields.issuer_wif = None;
        auditor_fields.issuer_pubkey = Some(issuer.xonly_pubkey());
        auditor_fields.issuer_sig = Some(issuer_sig);
        let full = por_sign_json(&auditor_fields).unwrap();
        let att = attestation_from_json(&full).unwrap();
        att.verify_signatures().unwrap();
    }

    #[test]
    fn por_cli_strict_json_and_flag_audit_table() {
        let json = por_sign_json(&sample_fields()).unwrap();
        let att = attestation_from_json(&json).unwrap();
        let pretty = json.replace(',', ",\n");
        attestation_from_json(&pretty).expect("insignificant whitespace is allowed");

        let cases: &[(&str, String)] = &[
            (
                "escaped key",
                json.replacen("\"property_id\"", "\"property\\u005fid\"", 1),
            ),
            (
                "escaped value",
                json.replacen("\"network_tag\":\"regtest\"", "\"network_tag\":\"reg\\u0074est\"", 1),
            ),
            (
                "nested object",
                json.replacen("\"property_id\":3", "\"property_id\":{\"n\":3}", 1),
            ),
            ("trailing garbage", format!("{json}{{}}")),
            (
                "unknown key",
                json.replacen('{', "{\"extra\":1,", 1),
            ),
            (
                "duplicate property_id",
                json.replacen("\"property_id\":3", "\"property_id\":3,\"property_id\":99", 1),
            ),
            (
                "duplicate reserves",
                json.replacen(
                    "\"offchain_reserves_atomic\":1050000000",
                    "\"offchain_reserves_atomic\":1050000000,\"offchain_reserves_atomic\":1",
                    1,
                ),
            ),
            (
                "leading zero",
                json.replacen("\"property_id\":3", "\"property_id\":003", 1),
            ),
            (
                "fraction",
                json.replacen("\"property_id\":3", "\"property_id\":1.9", 1),
            ),
            (
                "exponent",
                json.replacen("\"property_id\":3", "\"property_id\":1e3", 1),
            ),
            (
                "wrapped property_id",
                json.replacen("\"property_id\":3", "\"property_id\":4294967303", 1),
            ),
            (
                "uppercase hex",
                json.replacen(
                    &hex::encode(&att.claim.issuer_pubkey),
                    &hex::encode(&att.claim.issuer_pubkey).to_uppercase(),
                    1,
                ),
            ),
            (
                "tampered ratio",
                json.replacen(
                    &format!("\"reserve_ratio_bps\":{}", att.reserve_ratio_bps()),
                    "\"reserve_ratio_bps\":1",
                    1,
                ),
            ),
            (
                "tampered digest",
                json.replacen(
                    &hex::encode(&att.verify_signatures().unwrap()),
                    &"ab".repeat(32),
                    1,
                ),
            ),
            (
                "tampered anchor",
                json.replacen(
                    &hex::encode(&att.to_l1_anchor().unwrap().encode().unwrap()),
                    &"00".repeat(72),
                    1,
                ),
            ),
            (
                "reordered keys",
                json.replacen(
                    "\"tag\":\"MC_ISSUER_POR_V1\",\"network_tag\":\"regtest\"",
                    "\"network_tag\":\"regtest\",\"tag\":\"MC_ISSUER_POR_V1\"",
                    1,
                ),
            ),
        ];
        for (name, body) in cases {
            assert_ne!(body, &json, "{name} fixture did not change the document");
            assert!(
                attestation_from_json(body).is_err(),
                "{name} must be refused"
            );
        }

        let mut decode_flags = PorCliFields::default();
        decode_flags.mcpr1_hex = Some("00".into());
        decode_flags.issuer_pubkey = Some(att.claim.issuer_pubkey);
        assert!(reject_inapplicable_por_flags("por-decode", &decode_flags).is_err());

        let mut sign_file = sample_fields();
        sign_file.attestation_file = Some("attest.json".into());
        assert!(por_sign_json(&sign_file).is_err());

        let mut sign_anchor = sample_fields();
        sign_anchor.mcpr1_hex = Some(hex::encode(&att.to_l1_anchor().unwrap().encode().unwrap()));
        assert!(por_sign_json(&sign_anchor).is_err());

        let mut verify_wif = PorCliFields::default();
        verify_wif.issuer_wif = sample_fields().issuer_wif.clone();
        assert!(reject_inapplicable_por_flags("por-verify", &verify_wif).is_err());

        let mut mint_flags = PorCliFields::default();
        mint_flags.issuer_pubkey = Some(att.claim.issuer_pubkey);
        assert!(reject_inapplicable_por_flags("mint", &mint_flags).is_err());

        let mut wrong_sig = sample_fields();
        wrong_sig.issuer_sig = Some([0u8; 64]);
        assert!(por_sign_json(&wrong_sig).is_err());

        let mut anchor_hex = sample_fields();
        anchor_hex.issuer_pubkey = Some(att.claim.issuer_pubkey);
        anchor_hex.auditor_pubkey = Some(att.claim.auditor_pubkey);
        anchor_hex.mcpr1_hex = Some("00".repeat(72));
        assert!(attestation_for_anchor(&anchor_hex).is_err());

        let auditor = SecretKey::from_bytes(
            {
                let mut r = [0u8; 32];
                r[31] = 12;
                r
            },
            Network::Regtest,
        )
        .unwrap();
        let mut issuer_only = sample_fields();
        issuer_only.auditor_wif = None;
        issuer_only.auditor_pubkey = Some(auditor.xonly_pubkey());
        issuer_only.expiry_unix = Some(1_767_086_400);
        issuer_only.now_unix = Some(1_767_186_400);
        let expired = por_sign_json(&issuer_only).unwrap_err();
        assert!(
            expired.contains("expired at 1767086400"),
            "issuer-only por-sign must honour --now, got {expired}"
        );

        issuer_only.now_unix = Some(1_766_999_000);
        issuer_only.timestamp_unix = Some(1_767_000_000);
        let skewed = por_sign_json(&issuer_only).unwrap_err();
        assert!(
            skewed.contains("future skew"),
            "issuer-only por-sign must refuse a future-skewed --now, got {skewed}"
        );
    }
}
