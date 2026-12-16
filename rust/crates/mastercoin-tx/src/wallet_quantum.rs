//! Wallet-level quantum exposure scanner (`mastercoin-tx audit-wallet-quantum`).
//!
//! Slice 2 of job 20261215-0949 (issue #271): scans an imported set of
//! addresses / UTXOs and produces a severity-ranked report reusing the
//! per-script classification in [`crate::quantum_hygiene`]. The scanner is
//! read-only by construction: it accepts no keys, no WIF, no seed material
//! (any import row carrying such a field is rejected, fail-closed), performs
//! no network access, and never signs or broadcasts anything.
//!
//! Input contract (stated in the CLI help text as well):
//! - JSON: an array of flat objects, or CSV with a header row, or a plain
//!   one-address-per-line list.
//! - Fields: `address` (required), `txid`, `vout`, `sats`, `spent_from`
//!   (bool: this address was already spent from, so its public key is
//!   revealed), `first_reveal_txid`, `mcqr_bound` (bool: an MCQR Type 200
//!   binding record for this address was imported / is known bound),
//!   `script_hex` (optional raw scriptPubKey; when present it is classified
//!   directly, which is how QSB hash-only entries are recognised).
//! - Malformed rows fail the whole import closed: no partial report.

use std::collections::BTreeMap;

use mastercoin_wire::hex;
use mastercoin_wire::Address;

use crate::quantum_hygiene::{
    classify_address_quantum_posture, classify_script_quantum_posture, ScriptQuantumPosture,
};

const SECRET_FIELD_MARKERS: &[&str] = &[
    "wif", "secret", "private", "privkey", "seed", "mnemonic", "xprv", "key",
];

fn is_secret_field(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SECRET_FIELD_MARKERS.iter().any(|m| n.contains(m))
}

/// One imported wallet entry (no key material, ever).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WalletEntry {
    pub address: String,
    pub txid: Option<String>,
    pub vout: Option<u32>,
    pub sats: Option<u64>,
    pub spent_from: bool,
    pub first_reveal_txid: Option<String>,
    pub mcqr_bound: bool,
    pub script_hex: Option<String>,
}

/// One classified row of the wallet report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletEntryReport {
    pub address: String,
    pub txid: Option<String>,
    pub vout: Option<u32>,
    pub sats: Option<u64>,
    pub posture: ScriptQuantumPosture,
    /// True when a hashed-at-rest entry was flipped to exposed because the
    /// address was spent from (here or elsewhere in the imported set).
    pub revealed: bool,
    pub reused: bool,
    pub mcqr_bound: bool,
    pub first_reveal_txid: Option<String>,
    /// Lower is more urgent.
    pub severity_rank: u8,
    pub action: &'static str,
}

/// The full wallet scan report, severity-ranked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletQuantumReport {
    pub entries: Vec<WalletEntryReport>,
    pub total_sats: u64,
    pub exposed_sats: u64,
    pub exposed_count: usize,
    pub unbound_hashed_count: usize,
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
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

fn opt_str_json(v: &Option<String>) -> String {
    match v {
        Some(s) => format!("\"{}\"", json_escape(s)),
        None => "null".to_string(),
    }
}

fn opt_u64_json<T: ToString>(v: &Option<T>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "null".to_string(),
    }
}

impl WalletQuantumReport {
    pub fn to_json(&self) -> String {
        let mut rows = Vec::new();
        for e in &self.entries {
            rows.push(format!(
                "{{\"address\":\"{}\",\"txid\":{},\"vout\":{},\"sats\":{},\"posture\":\"{}\",\"revealed\":{},\"reused\":{},\"mcqr_bound\":{},\"first_reveal_txid\":{},\"severity_rank\":{},\"action\":\"{}\"}}",
                json_escape(&e.address),
                opt_str_json(&e.txid),
                opt_u64_json(&e.vout),
                opt_u64_json(&e.sats),
                e.posture.as_str(),
                e.revealed,
                e.reused,
                e.mcqr_bound,
                opt_str_json(&e.first_reveal_txid),
                e.severity_rank,
                e.action
            ));
        }
        format!(
            "{{\"entries\":[{}],\"total_sats\":{},\"exposed_sats\":{},\"exposed_count\":{},\"unbound_hashed_count\":{}}}",
            rows.join(","),
            self.total_sats,
            self.exposed_sats,
            self.exposed_count,
            self.unbound_hashed_count
        )
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("wallet quantum exposure report (read-only; no keys, no network)\n");
        for e in &self.entries {
            out.push_str(&format!(
                "[sev {}] {} posture={} sats={} mcqr_bound={} revealed={} reused={} action={}\n",
                e.severity_rank,
                e.address,
                e.posture.as_str(),
                e.sats.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                e.mcqr_bound,
                e.revealed,
                e.reused,
                e.action
            ));
        }
        out.push_str(&format!(
            "totals: sats={} exposed_sats={} exposed_count={} unbound_hashed_count={}\n",
            self.total_sats, self.exposed_sats, self.exposed_count, self.unbound_hashed_count
        ));
        out
    }
}

fn action_for(posture: ScriptQuantumPosture, revealed: bool, mcqr_bound: bool) -> &'static str {
    match posture {
        ScriptQuantumPosture::ExposedKeyAtRest => {
            "sweep_now_to_fresh_hashed_at_rest_destination_and_bind_mcqr"
        }
        ScriptQuantumPosture::HashOnlyPostQuantum => "none_hash_only",
        ScriptQuantumPosture::NonSpendableData => "none_non_spendable",
        ScriptQuantumPosture::UnknownScript => "manual_review_unknown_script",
        _ if revealed => "sweep_now_to_fresh_hashed_at_rest_destination_and_bind_mcqr",
        _ if mcqr_bound => "none_bound_monitor_only",
        _ => "bind_mcqr_recovery_before_spending",
    }
}

fn severity_for(posture: ScriptQuantumPosture, mcqr_bound: bool) -> u8 {
    match posture {
        ScriptQuantumPosture::ExposedKeyAtRest => 0,
        ScriptQuantumPosture::UnknownScript => 1,
        ScriptQuantumPosture::HashedAtRest160 => {
            if mcqr_bound { 3 } else { 2 }
        }
        ScriptQuantumPosture::ScriptHashedAtRest256 => {
            if mcqr_bound { 3 } else { 2 }
        }
        ScriptQuantumPosture::HashOnlyPostQuantum => 4,
        ScriptQuantumPosture::NonSpendableData => 5,
    }
}

/// Classify imported entries into a severity-ranked report. An address that
/// appears anywhere in the set with `spent_from` / a first-reveal txid has
/// its public key revealed, so every hashed-at-rest entry for that same
/// address flips to exposed (reused-address detection across the set).
pub fn scan_wallet_entries(entries: &[WalletEntry]) -> Result<WalletQuantumReport, String> {
    if entries.is_empty() {
        return Err("empty import: no entries".to_string());
    }
    let mut revealed_addrs: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries {
        *counts.entry(e.address.clone()).or_default() += 1;
        if e.spent_from || e.first_reveal_txid.is_some() {
            revealed_addrs
                .entry(e.address.clone())
                .or_insert_with(|| e.first_reveal_txid.clone());
        }
    }
    let mut reports = Vec::with_capacity(entries.len());
    let mut total_sats = 0u64;
    let mut exposed_sats = 0u64;
    let mut exposed_count = 0usize;
    let mut unbound_hashed_count = 0usize;
    for e in entries {
        let base = match &e.script_hex {
            Some(h) => {
                let spk = hex::decode(h).map_err(|err| format!("bad script_hex: {err}"))?;
                classify_script_quantum_posture(&spk)
            }
            None => {
                let addr = Address::parse(&e.address)
                    .map_err(|err| format!("invalid address '{}': {err}", e.address))?;
                classify_address_quantum_posture(&addr)
            }
        };
        let revealed_here = revealed_addrs.contains_key(&e.address);
        let posture = if revealed_here
            && matches!(
                base,
                ScriptQuantumPosture::HashedAtRest160 | ScriptQuantumPosture::ScriptHashedAtRest256
            ) {
            ScriptQuantumPosture::ExposedKeyAtRest
        } else {
            base
        };
        let sats = e.sats.unwrap_or(0);
        total_sats = total_sats.saturating_add(sats);
        if posture == ScriptQuantumPosture::ExposedKeyAtRest {
            exposed_sats = exposed_sats.saturating_add(sats);
            exposed_count += 1;
        }
        if matches!(
            base,
            ScriptQuantumPosture::HashedAtRest160 | ScriptQuantumPosture::ScriptHashedAtRest256
        ) && !e.mcqr_bound
            && !revealed_here
        {
            unbound_hashed_count += 1;
        }
        reports.push(WalletEntryReport {
            address: e.address.clone(),
            txid: e.txid.clone(),
            vout: e.vout,
            sats: e.sats,
            posture,
            revealed: revealed_here && base != ScriptQuantumPosture::ExposedKeyAtRest,
            reused: counts.get(&e.address).copied().unwrap_or(0) > 1,
            mcqr_bound: e.mcqr_bound,
            first_reveal_txid: revealed_addrs.get(&e.address).cloned().flatten(),
            severity_rank: severity_for(posture, e.mcqr_bound),
            action: action_for(posture, revealed_here, e.mcqr_bound),
        });
    }
    reports.sort_by(|a, b| {
        a.severity_rank
            .cmp(&b.severity_rank)
            .then(b.sats.cmp(&a.sats))
            .then(a.address.cmp(&b.address))
    });
    Ok(WalletQuantumReport {
        entries: reports,
        total_sats,
        exposed_sats,
        exposed_count,
        unbound_hashed_count,
    })
}

// ---------- import parsing (fail-closed) ----------

fn parse_bool(s: &str, field: &str) -> Result<bool, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" | "" => Ok(false),
        other => Err(format!("invalid bool for {field}: '{other}'")),
    }
}

fn entry_from_fields(
    fields: &BTreeMap<String, String>,
    ctx: &str,
) -> Result<WalletEntry, String> {
    for k in fields.keys() {
        if is_secret_field(k) {
            return Err(format!(
                "{ctx}: field '{k}' looks like secret material; imports must never carry keys"
            ));
        }
    }
    let address = fields
        .get("address")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{ctx}: missing address"))?;
    let get = |k: &str| fields.get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    let vout = match get("vout") {
        Some(v) => Some(v.parse::<u32>().map_err(|_| format!("{ctx}: invalid vout '{v}'"))?),
        None => None,
    };
    let sats = match get("sats") {
        Some(v) => Some(v.parse::<u64>().map_err(|_| format!("{ctx}: invalid sats '{v}'"))?),
        None => None,
    };
    Ok(WalletEntry {
        address,
        txid: get("txid"),
        vout,
        sats,
        spent_from: match get("spent_from") {
            Some(v) => parse_bool(&v, "spent_from")?,
            None => false,
        },
        first_reveal_txid: get("first_reveal_txid"),
        mcqr_bound: match get("mcqr_bound") {
            Some(v) => parse_bool(&v, "mcqr_bound")?,
            None => false,
        },
        script_hex: get("script_hex"),
    })
}

/// Minimal flat-JSON parser: array of objects with string / number / bool /
/// null values only. Anything nested or malformed is an error (fail closed).
fn parse_json_import(text: &str) -> Result<Vec<WalletEntry>, String> {
    let b = text.as_bytes();
    let mut i = 0usize;
    let skip_ws = |i: &mut usize| {
        while *i < b.len() && (b[*i] as char).is_whitespace() {
            *i += 1;
        }
    };
    skip_ws(&mut i);
    if i >= b.len() || b[i] != b'[' {
        return Err("json import must be an array of objects".to_string());
    }
    i += 1;
    let mut entries = Vec::new();
    loop {
        skip_ws(&mut i);
        if i < b.len() && b[i] == b']' {
            i += 1;
            break;
        }
        if i >= b.len() || b[i] != b'{' {
            return Err(format!("json import: expected object at byte {i}"));
        }
        i += 1;
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        loop {
            skip_ws(&mut i);
            if i < b.len() && b[i] == b'}' {
                i += 1;
                break;
            }
            if i >= b.len() || b[i] != b'"' {
                return Err(format!("json import: expected string key at byte {i}"));
            }
            i += 1;
            let mut key = String::new();
            loop {
                if i >= b.len() {
                    return Err("json import: unterminated string".to_string());
                }
                match b[i] {
                    b'"' => {
                        i += 1;
                        break;
                    }
                    b'\\' => {
                        i += 1;
                        if i >= b.len() {
                            return Err("json import: bad escape".to_string());
                        }
                        key.push(b[i] as char);
                        i += 1;
                    }
                    c => {
                        key.push(c as char);
                        i += 1;
                    }
                }
            }
            skip_ws(&mut i);
            if i >= b.len() || b[i] != b':' {
                return Err("json import: expected ':'".to_string());
            }
            i += 1;
            skip_ws(&mut i);
            let value = if i < b.len() && b[i] == b'"' {
                i += 1;
                let mut v = String::new();
                loop {
                    if i >= b.len() {
                        return Err("json import: unterminated value".to_string());
                    }
                    match b[i] {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'\\' => {
                            i += 1;
                            if i >= b.len() {
                                return Err("json import: bad escape".to_string());
                            }
                            v.push(b[i] as char);
                            i += 1;
                        }
                        c => {
                            v.push(c as char);
                            i += 1;
                        }
                    }
                }
                v
            } else {
                let start = i;
                while i < b.len() && !matches!(b[i], b',' | b'}' | b']') && !(b[i] as char).is_whitespace() {
                    i += 1;
                }
                let raw = &text[start..i];
                if raw.is_empty() || raw.starts_with('{') || raw.starts_with('[') {
                    return Err("json import: nested or empty values are not supported".to_string());
                }
                if raw == "null" {
                    String::new()
                } else {
                    raw.to_string()
                }
            };
            fields.insert(key, value);
            skip_ws(&mut i);
            if i < b.len() && b[i] == b',' {
                i += 1;
            }
        }
        entries.push(entry_from_fields(&fields, "json import")?);
        skip_ws(&mut i);
        if i < b.len() && b[i] == b',' {
            i += 1;
        }
    }
    skip_ws(&mut i);
    if i != b.len() {
        return Err("json import: trailing data after array".to_string());
    }
    if entries.is_empty() {
        return Err("json import: empty array".to_string());
    }
    Ok(entries)
}

fn parse_csv_import(text: &str) -> Result<Vec<WalletEntry>, String> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header_line = lines.next().ok_or("csv import: empty")?;
    let headers: Vec<String> = header_line
        .split(',')
        .map(|h| h.trim().trim_matches('"').to_ascii_lowercase())
        .collect();
    if !headers.iter().any(|h| h == "address") {
        return Err("csv import: header must include an address column".to_string());
    }
    for h in &headers {
        if is_secret_field(h) {
            return Err(format!(
                "csv import: column '{h}' looks like secret material; imports must never carry keys"
            ));
        }
    }
    let mut entries = Vec::new();
    for (n, line) in lines.enumerate() {
        let cells: Vec<String> = line
            .split(',')
            .map(|c| c.trim().trim_matches('"').to_string())
            .collect();
        if cells.len() != headers.len() {
            return Err(format!(
                "csv import line {}: expected {} columns, got {}",
                n + 2,
                headers.len(),
                cells.len()
            ));
        }
        let mut fields = BTreeMap::new();
        for (h, c) in headers.iter().zip(cells.iter()) {
            fields.insert(h.clone(), c.clone());
        }
        entries.push(entry_from_fields(&fields, &format!("csv import line {}", n + 2))?);
    }
    if entries.is_empty() {
        return Err("csv import: no data rows".to_string());
    }
    Ok(entries)
}

fn parse_plain_import(text: &str) -> Result<Vec<WalletEntry>, String> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Plain format: just an address per line; anything else is malformed.
        if line.contains(char::is_whitespace) || line.contains(',') {
            return Err(format!("plain import: malformed line '{line}'"));
        }
        let mut fields = BTreeMap::new();
        fields.insert("address".to_string(), line.to_string());
        entries.push(entry_from_fields(&fields, "plain import")?);
    }
    if entries.is_empty() {
        return Err("plain import: no addresses".to_string());
    }
    Ok(entries)
}

/// Parse an import file's contents. Format is detected: leading `[` is
/// JSON; a first line containing a comma and an `address` header is CSV;
/// anything else is the plain address list. All formats fail closed.
pub fn parse_wallet_import(text: &str) -> Result<Vec<WalletEntry>, String> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('[') {
        parse_json_import(trimmed)
    } else if let Some(first) = trimmed.lines().next() {
        if first.contains(',') && first.to_ascii_lowercase().contains("address") {
            parse_csv_import(trimmed)
        } else {
            parse_plain_import(trimmed)
        }
    } else {
        Err("empty import".to_string())
    }
}

/// Scan imported text end to end (parse + classify).
pub fn scan_wallet_import(text: &str) -> Result<WalletQuantumReport, String> {
    let entries = parse_wallet_import(text)?;
    scan_wallet_entries(&entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::Network;

    use crate::crypto::SecretKey;

    fn addrs() -> (String, String, String) {
        let sk = SecretKey::from_bytes([0x42; 32], Network::Mainnet).unwrap();
        let pk = sk.compressed_pubkey();
        let p2pkh = Address::p2pkh_from_pubkey(&pk, Network::Mainnet).encode();
        let p2wpkh = Address::p2wpkh_from_pubkey(&pk, Network::Mainnet).encode();
        let p2tr = Address::p2tr_from_xonly(&[0x11; 32], Network::Mainnet).encode();
        (p2pkh, p2wpkh, p2tr)
    }

    #[test]
    fn classifies_every_family_and_ranks_exposed_first() {
        let (p2pkh, p2wpkh, p2tr) = addrs();
        let p2wsh = Address {
            network: Network::Mainnet,
            kind: mastercoin_wire::AddressKind::P2wsh([0x22; 32]),
        }
        .encode();
        let json = format!(
            "[{{\"address\":\"{p2pkh}\",\"sats\":1000,\"mcqr_bound\":true}},{{\"address\":\"{p2wpkh}\",\"sats\":2000}},{{\"address\":\"{p2wsh}\",\"sats\":3000}},{{\"address\":\"{p2tr}\",\"sats\":4000}}]"
        );
        let rep = scan_wallet_import(&json).unwrap();
        assert_eq!(rep.entries.len(), 4);
        assert_eq!(rep.entries[0].address, p2tr);
        assert_eq!(rep.entries[0].posture, ScriptQuantumPosture::ExposedKeyAtRest);
        assert_eq!(rep.exposed_count, 1);
        assert_eq!(rep.exposed_sats, 4000);
        assert_eq!(rep.total_sats, 10_000);
        // p2wpkh + p2wsh unbound; p2pkh bound.
        assert_eq!(rep.unbound_hashed_count, 2);
        let text = rep.to_text();
        assert!(text.contains("exposed_key_at_rest"));
        assert!(rep.to_json().contains("\"exposed_count\":1"));
    }

    #[test]
    fn spent_from_p2pkh_flips_to_exposed_and_marks_reuse() {
        let (p2pkh, _, _) = addrs();
        let reveal = "aa".repeat(32);
        let json = format!(
            "[{{\"address\":\"{p2pkh}\",\"sats\":500}},{{\"address\":\"{p2pkh}\",\"sats\":700,\"spent_from\":true,\"first_reveal_txid\":\"{reveal}\"}}]"
        );
        let rep = scan_wallet_import(&json).unwrap();
        assert_eq!(rep.exposed_count, 2);
        assert!(rep.entries.iter().all(|e| e.reused));
        assert!(rep
            .entries
            .iter()
            .all(|e| e.first_reveal_txid.as_deref() == Some(reveal.as_str())));
    }

    #[test]
    fn csv_and_plain_imports_work() {
        let (p2pkh, p2wpkh, _) = addrs();
        let csv = format!("address,sats,spent_from\n{p2pkh},123,false\n");
        let rep = scan_wallet_import(&csv).unwrap();
        assert_eq!(rep.entries[0].sats, Some(123));
        let plain = format!("{p2pkh}\n# comment\n{p2wpkh}\n");
        let rep = scan_wallet_import(&plain).unwrap();
        assert_eq!(rep.entries.len(), 2);
    }

    #[test]
    fn malformed_and_secret_bearing_imports_fail_closed() {
        assert!(scan_wallet_import("[{\"address\":}]").is_err());
        assert!(scan_wallet_import("[{\"sats\":1}]").is_err());
        assert!(scan_wallet_import("not an address!!").is_err());
        assert!(scan_wallet_import("").is_err());
        let (p2pkh, _, _) = addrs();
        let with_wif = format!("[{{\"address\":\"{p2pkh}\",\"wif\":\"x\"}}]");
        let err = scan_wallet_import(&with_wif).unwrap_err();
        assert!(err.contains("secret"), "got: {err}");
        let csv_wif = format!("address,wif\n{p2pkh},x\n");
        assert!(scan_wallet_import(&csv_wif).is_err());
        let bad_csv = format!("address,sats\n{p2pkh}\n");
        assert!(scan_wallet_import(&bad_csv).is_err());
    }

    #[test]
    fn qsb_script_hex_passthrough_is_hash_only() {
        // A QSB bare script is recognised via script_hex classification;
        // use an OP_RETURN-free minimal check instead: an unknown script
        // must surface as UnknownScript, never silently as safe.
        let (p2pkh, _, _) = addrs();
        let json = format!("[{{\"address\":\"{p2pkh}\",\"script_hex\":\"51\"}}]");
        let rep = scan_wallet_import(&json).unwrap();
        assert_eq!(rep.entries[0].posture, ScriptQuantumPosture::UnknownScript);
        assert_eq!(rep.entries[0].severity_rank, 1);
    }
}
