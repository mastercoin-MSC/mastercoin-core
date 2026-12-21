//! Consumer-UX helpers for `mastercoin-mcp`: exact human-readable amounts,
//! address rail auto-detection, and plain-English dry-run send previews.
//!
//! Amount formatting is integer-only (no `f64` arithmetic), so a human string
//! can never drift from the atomic integer it describes. Address detection is
//! read-only and never sends: it classifies a pasted address, states whether
//! the checksum was actually verified, and recommends the safest rail that can
//! pay it (shielded PQ first, then QSB, then public L1).

use mastercoin_wire::{Address, AddressKind, Network};

use crate::json::{obj, Json};

/// Decimal places for divisible Omni/Mastercoin properties and for BTC/sBTC
/// (1 whole unit = 10^8 atomic units, "willets"/satoshis).
pub const OMNI_DECIMALS: u8 = 8;
/// Atomic units (satoshis) per 1 BTC.
pub const SATS_PER_BTC: u64 = 100_000_000;
/// Largest `u64` that survives an exact round-trip through a JSON `f64`.
const MAX_EXACT_JSON_U64: u64 = 9_007_199_254_740_991; // 2^53 - 1

const BECH32_CHARS: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Format an atomic integer amount as an exact decimal string with exactly
/// `decimals` fractional digits (e.g. `(1_50000000, 8) -> "1.50000000"`).
/// Pure string/integer work: zero floating-point drift at any magnitude.
pub fn format_atomic(amount: u64, decimals: u8) -> String {
    if decimals == 0 {
        return amount.to_string();
    }
    let digits = amount.to_string();
    let width = decimals as usize + 1;
    let padded = if digits.len() < width {
        let mut s = String::with_capacity(width);
        for _ in digits.len()..width {
            s.push('0');
        }
        s.push_str(&digits);
        s
    } else {
        digits
    };
    let split = padded.len() - decimals as usize;
    format!("{}.{}", &padded[..split], &padded[split..])
}

/// Like [`format_atomic`], but trims trailing fractional zeros for sentences
/// (e.g. `(1_50000000, 8) -> "1.5"`, `(1, 8) -> "0.00000001"`).
pub fn format_atomic_trimmed(amount: u64, decimals: u8) -> String {
    let full = format_atomic(amount, decimals);
    if decimals == 0 {
        return full;
    }
    let trimmed = full.trim_end_matches('0');
    trimmed.trim_end_matches('.').to_string()
}

/// Parse a non-negative decimal string into exact atomic units at `decimals`
/// places. Rejects signs, empty/non-digit input, more fractional digits than
/// `decimals`, and values that overflow `u64` atomic units.
pub fn parse_decimal_to_atomic(s: &str, decimals: u8) -> Result<u64, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty amount".to_string());
    }
    if t.starts_with('-') || t.starts_with('+') {
        return Err(format!("amount '{}' must not have a sign", t));
    }
    let (whole_s, frac_s) = match t.split_once('.') {
        Some((w, f)) => (w, f),
        None => (t, ""),
    };
    if whole_s.is_empty()
        || !whole_s.bytes().all(|b| b.is_ascii_digit())
        || !frac_s.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid decimal amount '{}'", t));
    }
    if frac_s.len() > decimals as usize {
        return Err(format!(
            "amount '{}' has more than {} decimal places",
            t, decimals
        ));
    }
    let whole: u128 = whole_s
        .parse::<u128>()
        .map_err(|_| format!("amount '{}' is too large", t))?;
    let mut frac: u128 = 0;
    for b in frac_s.bytes() {
        frac = frac * 10 + (b - b'0') as u128;
    }
    for _ in frac_s.len()..decimals as usize {
        frac *= 10;
    }
    let scale = 10u128.pow(decimals as u32);
    let total = whole
        .checked_mul(scale)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| format!("amount '{}' is too large", t))?;
    if total > u64::MAX as u128 {
        return Err(format!("amount '{}' exceeds the maximum atomic amount", t));
    }
    Ok(total as u64)
}

/// Parse an Omni RPC amount string into atomic units. Divisible properties
/// are always rendered with a decimal point and 8 places (`"5.00000000"`);
/// indivisible properties are bare integers (`"5"` = 5 whole units).
pub fn omni_amount_str_to_atomic(s: &str) -> Result<u64, String> {
    let t = s.trim();
    if t.contains('.') {
        parse_decimal_to_atomic(t, OMNI_DECIMALS)
    } else if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
        t.parse::<u64>()
            .map_err(|_| format!("invalid indivisible amount '{}'", t))
    } else {
        Err(format!("invalid Omni amount '{}'", t))
    }
}

/// Convert a BTC `f64` (the pre-existing `amount_btc` tool argument) into
/// integer satoshis by rounding to the nearest sat. All formatting after this
/// boundary is exact integer work.
pub fn btc_amount_to_sats(amount_btc: f64) -> Option<u64> {
    if !amount_btc.is_finite() || amount_btc < 0.0 {
        return None;
    }
    let sats = (amount_btc * SATS_PER_BTC as f64).round();
    if sats > u64::MAX as f64 {
        None
    } else {
        Some(sats as u64)
    }
}

/// Human name for a shielded/Omni asset or property ID.
pub fn asset_display_name(asset_id: u64) -> String {
    match asset_id {
        0 => "Bitcoin (sBTC)".to_string(),
        1 => "Mastercoin (MSC)".to_string(),
        2 => "Test Mastercoin (TMSC)".to_string(),
        31 => "Tether USD (USDT)".to_string(),
        other => format!("Property #{}", other),
    }
}

/// Exact human amount with its asset name, e.g. `"1.5 Mastercoin (MSC)"`.
pub fn human_amount(amount_atomic: u64, asset_id: u64) -> String {
    format!(
        "{} {}",
        format_atomic_trimmed(amount_atomic, OMNI_DECIMALS),
        asset_display_name(asset_id)
    )
}

/// Emit `v` as a JSON number when it is exactly representable, else as a
/// decimal string, so atomic integers never lose precision in MCP output.
pub fn json_exact_u64(v: u64) -> Json {
    if v <= MAX_EXACT_JSON_U64 {
        Json::Number(v as f64)
    } else {
        Json::Str(v.to_string())
    }
}

/// Extract the top-level `"result"` decimal token from a Bitcoin Core
/// JSON-RPC envelope and convert it to satoshis with exact decimal parsing
/// (the raw token text is parsed, never the `f64` value).
pub fn rpc_result_decimal_sats(raw_rpc_json: &str) -> Option<u64> {
    let idx = raw_rpc_json.find("\"result\"")?;
    let rest = raw_rpc_json[idx + "\"result\"".len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let token: String = if let Some(stripped) = rest.strip_prefix('"') {
        stripped.chars().take_while(|c| *c != '"').collect()
    } else {
        rest.chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
            .collect()
    };
    if token.is_empty() {
        return None;
    }
    parse_decimal_to_atomic(&token, OMNI_DECIMALS).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NetFamily {
    Mainnet,
    TestnetSignet,
    Regtest,
    Unknown,
}

fn family_of_network_name(name: &str) -> NetFamily {
    match name.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => NetFamily::Mainnet,
        "signet" | "testnet" | "testnet3" | "test" => NetFamily::TestnetSignet,
        "regtest" => NetFamily::Regtest,
        _ => NetFamily::Unknown,
    }
}

fn family_of_detected(network: &str) -> NetFamily {
    match network {
        "mainnet" => NetFamily::Mainnet,
        "testnet/signet" => NetFamily::TestnetSignet,
        "regtest" => NetFamily::Regtest,
        _ => NetFamily::Unknown,
    }
}

fn has_mixed_case(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_lowercase()) && s.bytes().any(|b| b.is_ascii_uppercase())
}

fn bech32_data_ok(data: &str) -> bool {
    !data.is_empty() && data.bytes().all(|b| BECH32_CHARS.contains(&b))
}

/// Result of classifying one pasted address for [`detect_address_rail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressRailReport {
    /// `shielded_pq` | `qsb_address` | `qsb_payment_code` | `bitcoin_l1` | `invalid`.
    pub kind: &'static str,
    /// `mainnet` | `testnet/signet` | `regtest` | `unknown`.
    pub network: &'static str,
    /// Rail that can pay this address: `shielded_pq` | `qsb_l1` | `public_l1` | `none`.
    pub recommended_rail: &'static str,
    pub private: bool,
    pub quantum_safe: bool,
    /// True only when a real checksum (Bech32/Base58Check) was verified.
    pub checksum_verified: bool,
    pub label: String,
    pub plain_english: String,
    pub safer_alternative: &'static str,
    pub warning: Option<String>,
}

impl AddressRailReport {
    pub fn to_json(&self) -> Json {
        obj(vec![
            ("kind", Json::Str(self.kind.to_string())),
            ("network", Json::Str(self.network.to_string())),
            (
                "recommended_rail",
                Json::Str(self.recommended_rail.to_string()),
            ),
            ("private", Json::Bool(self.private)),
            ("quantum_safe", Json::Bool(self.quantum_safe)),
            ("checksum_verified", Json::Bool(self.checksum_verified)),
            ("valid", Json::Bool(self.kind != "invalid")),
            ("label", Json::Str(self.label.clone())),
            ("plain_english", Json::Str(self.plain_english.clone())),
            (
                "safer_alternative",
                Json::Str(self.safer_alternative.to_string()),
            ),
            (
                "warning",
                match &self.warning {
                    Some(w) => Json::Str(w.clone()),
                    None => Json::Null,
                },
            ),
        ])
    }

    fn invalid(label: &str, plain_english: &str, warning: String) -> Self {
        AddressRailReport {
            kind: "invalid",
            network: "unknown",
            recommended_rail: "none",
            private: false,
            quantum_safe: false,
            checksum_verified: false,
            label: label.to_string(),
            plain_english: plain_english.to_string(),
            safer_alternative: "Ask the recipient to re-copy a shielded msc1... (private + post-quantum), QSB qs1... (quantum-safe), or Bitcoin bc1.../tb1... address and check it carefully before sending.",
            warning: Some(warning),
        }
    }
}

fn invalid_address(warning: String) -> AddressRailReport {
    AddressRailReport::invalid(
        "Unrecognized or invalid address",
        "We could not recognize this address, so it is not safe to send to it. Ask the recipient to check and re-copy their full address, then paste it again.",
        warning,
    )
}

fn network_name(net: Network) -> &'static str {
    match net {
        Network::Mainnet => "mainnet",
        Network::Testnet => "testnet/signet",
        Network::Regtest => "regtest",
    }
}

fn script_kind_label(kind: &AddressKind) -> &'static str {
    match kind {
        AddressKind::P2pkh(_) => "P2PKH (legacy)",
        AddressKind::P2sh(_) => "P2SH (legacy script)",
        AddressKind::P2wpkh(_) => "P2WPKH (SegWit)",
        AddressKind::P2wsh(_) => "P2WSH (SegWit script)",
        AddressKind::P2tr(_) => "P2TR (Taproot)",
    }
}

/// Classify any pasted address and recommend the safest rail that can pay it.
/// Read-only: this only inspects the string, it never builds or sends a payment.
pub fn detect_address_rail(address: &str) -> AddressRailReport {
    detect_address_rail_for_network(address, None)
}

/// Like [`detect_address_rail`], plus a plain-English network-mismatch warning
/// when `expected_network` (e.g. the wallet's `--network`) names another network.
pub fn detect_address_rail_for_network(
    address: &str,
    expected_network: Option<&str>,
) -> AddressRailReport {
    let mut report = classify_address(address.trim());
    if report.kind != "invalid" {
        if let Some(expected) = expected_network {
            let want = family_of_network_name(expected);
            let got = family_of_detected(report.network);
            if want != NetFamily::Unknown && got != NetFamily::Unknown && want != got {
                let mismatch = format!(
                    "Network mismatch: this address is for {} but your wallet is set to {}. Do not send to it \u{2014} ask for a {} address instead.",
                    report.network,
                    expected.trim(),
                    expected.trim()
                );
                report.warning = Some(match report.warning.take() {
                    Some(existing) => format!("{} {}", existing, mismatch),
                    None => mismatch,
                });
            }
        }
    }
    report
}

fn classify_address(s: &str) -> AddressRailReport {
    if s.is_empty() {
        return invalid_address("The address is empty.".to_string());
    }
    if s.len() > 2400 {
        return invalid_address("The address is too long to be a valid address.".to_string());
    }
    let lower = s.to_ascii_lowercase();

    // Legacy shielded encodings that must never be paid as unified addresses.
    if lower.starts_with("msc1:") {
        return AddressRailReport::invalid(
            "Old shielded address format (msc1:...)",
            "This is an old shielded address format that is no longer supported. Ask the recipient for their current single-string shielded address starting msc1, tmsc1, or rmsc1 (with no colon).",
            "Legacy 'msc1:' addresses are not accepted.".to_string(),
        );
    }
    if lower.starts_with("mscs1") {
        return AddressRailReport::invalid(
            "Old shielded address format (mscs1...)",
            "This is an old shielded address format. Ask the recipient for their current single-string shielded address starting msc1, tmsc1, or rmsc1.",
            "Legacy 'mscs1...' addresses are deprecated.".to_string(),
        );
    }
    if !s.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return invalid_address(
            "The address contains spaces or symbols. Copy the full address as one single string with nothing else around it.".to_string(),
        );
    }

    // 1. Shielded Hybrid-PQ unified addresses: msc1 / tmsc1 / rmsc1.
    //    Syntax-checked here (prefix, single case, Bech32 charset, length);
    //    the wallet daemon verifies the full checksum when it decodes it.
    for (prefix, network) in [
        ("rmsc1", "regtest"),
        ("tmsc1", "testnet/signet"),
        ("msc1", "mainnet"),
    ] {
        if let Some(data) = lower.strip_prefix(prefix) {
            if has_mixed_case(s) {
                return invalid_address(format!(
                    "Shielded {}... addresses must be all lowercase or all uppercase, not mixed. Re-copy the address exactly as shown.",
                    prefix
                ));
            }
            if s.len() <= 5 || s.len() > 2200 || !bech32_data_ok(data) {
                return invalid_address(format!(
                    "This looks like a shielded {}... address but it is incomplete or has invalid characters. Re-copy the full address \u{2014} shielded addresses are very long (about 2,000 characters).",
                    prefix
                ));
            }
            return AddressRailReport {
                kind: "shielded_pq",
                network,
                recommended_rail: "shielded_pq",
                private: true,
                quantum_safe: true,
                checksum_verified: false,
                label: format!("Shielded private address ({}..., {})", prefix, network),
                plain_english: "This is a private shielded address. Paying it with the shielded send keeps the sender, recipient, amount, asset and memo hidden, and it is protected against quantum computers. This is the safest way to receive Mastercoin.".to_string(),
                safer_alternative: "Already the safest option: private and post-quantum protected.",
                warning: None,
            };
        }
    }

    // 2. QSB shareable payment codes: qsb1 (mainnet) / qsbt1 (testnet/signet).
    //    Checked before qs1 so qsbt1 is never mistaken for a short QSB address.
    for (prefix, network) in [("qsbt1", "testnet/signet"), ("qsb1", "mainnet")] {
        if let Some(data) = lower.strip_prefix(prefix) {
            if has_mixed_case(s) {
                return invalid_address(
                    "QSB payment codes must be all lowercase or all uppercase, not mixed. Re-copy it exactly as shown.".to_string(),
                );
            }
            if s.len() < 32 || !bech32_data_ok(data) {
                return invalid_address(
                    "This looks like a QSB payment code but it is incomplete or has invalid characters. Re-copy the full code.".to_string(),
                );
            }
            return AddressRailReport {
                kind: "qsb_payment_code",
                network,
                recommended_rail: "qsb_l1",
                private: false,
                quantum_safe: true,
                checksum_verified: false,
                label: format!("Quantum-safe payment code ({}..., {})", prefix, network),
                plain_english: "This is a quantum-safe Bitcoin payment code. Money paid to it is protected against quantum computers, but the payment itself will be public on Bitcoin for everyone to see.".to_string(),
                safer_alternative: "For privacy as well as quantum safety, ask for a shielded address (msc1 / tmsc1 / rmsc1) instead.",
                warning: Some("Public on Bitcoin: the amount and addresses will be visible on-chain.".to_string()),
            };
        }
    }

    // 3. QSB short addresses: qs1 / qst1 / qsrt1 (full Bech32 checksum verified).
    if lower.starts_with("qs1") || lower.starts_with("qst1") || lower.starts_with("qsrt1") {
        return match mastercoin_wire::decode_qsb_address(s) {
            Ok((net, _)) => AddressRailReport {
                kind: "qsb_address",
                network: network_name(net),
                recommended_rail: "qsb_l1",
                private: false,
                quantum_safe: true,
                checksum_verified: true,
                label: format!("Quantum-safe Bitcoin address (QSB, {})", network_name(net)),
                plain_english: "This is a quantum-safe Bitcoin address. It is protected against quantum computers, but payments to it are public on Bitcoin for everyone to see.".to_string(),
                safer_alternative: "For privacy as well as quantum safety, ask for a shielded address (msc1 / tmsc1 / rmsc1) instead.",
                warning: Some("Public on Bitcoin: the amount and addresses will be visible on-chain.".to_string()),
            },
            Err(e) => invalid_address(format!(
                "This looks like a quantum-safe QSB address but its checksum did not verify ({}). Do not send to it \u{2014} re-copy the full address.",
                e
            )),
        };
    }

    // 4. Bitcoin L1: Bech32/Bech32m (bc1 / tb1 / bcrt1) and legacy Base58
    //    (1... / 3... / m... / n... / 2...), all checksum-verified by wire.
    match Address::parse(s) {
        Ok(addr) => {
            let network = network_name(addr.network);
            let script = script_kind_label(&addr.kind);
            AddressRailReport {
                kind: "bitcoin_l1",
                network,
                recommended_rail: "public_l1",
                private: false,
                quantum_safe: false,
                checksum_verified: true,
                label: format!("Bitcoin address ({}, {})", script, network),
                plain_english: "This is a normal Bitcoin address. Payments to it are public on Bitcoin for everyone to see, and it is not protected against quantum computers.".to_string(),
                safer_alternative: "Safest: ask for a shielded address (msc1 / tmsc1 / rmsc1) for a private, post-quantum payment, or a QSB address (qs1 / qst1 / qsrt1) for a quantum-safe public payment.",
                warning: Some("Public and not quantum-safe: prefer a shielded or QSB address for large or long-held amounts.".to_string()),
            }
        }
        Err(e) => invalid_address(format!(
            "This address did not pass checksum verification ({}). Do not send to it \u{2014} re-copy the full address.",
            e
        )),
    }
}

/// Plain-English pieces of a dry-run send preview. Every field names the
/// amount in words a non-technical user can check before confirming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendPreview {
    /// e.g. `"1.5 Mastercoin (MSC)"`.
    pub human_amount: String,
    pub asset_name: String,
    pub fee_plain_english: String,
    pub privacy_plain_english: &'static str,
    pub quantum_plain_english: &'static str,
    /// One-paragraph summary combining amount, fee, privacy, and quantum safety.
    pub summary: String,
}

/// Dry-run preview for `shielded_send_private` (amount in atomic units).
pub fn shielded_send_preview(asset_id: u64, amount_atomic: u64) -> SendPreview {
    let human = human_amount(amount_atomic, asset_id);
    let fee = "Fee: 0 sat \u{2014} no Bitcoin network fee. This transfer stays inside the private shielded pool and uses no space on the Bitcoin blockchain.".to_string();
    let privacy = "Private: the sender, recipient, amount, asset and memo stay hidden inside the shielded pool.";
    let quantum = "Post-quantum protected: the payment is encrypted with ML-KEM-768 + X25519, designed to stay safe against quantum computers.";
    let summary = format!(
        "You are about to send {} to a shielded address. {} {} {} Nothing will be sent until you confirm.",
        human, fee, privacy, quantum
    );
    SendPreview {
        human_amount: human,
        asset_name: asset_display_name(asset_id),
        fee_plain_english: fee,
        privacy_plain_english: privacy,
        quantum_plain_english: quantum,
        summary,
    }
}

/// Dry-run preview for `qsb_fund_address` (amount in integer satoshis).
pub fn qsb_fund_preview(amount_sat: u64, network: &str) -> SendPreview {
    let human = format!(
        "{} Bitcoin (BTC)",
        format_atomic_trimmed(amount_sat, OMNI_DECIMALS)
    );
    let fee = "Fee: your wallet will pay a separate Bitcoin miner fee in BTC when this is broadcast. That fee is not part of the amount above, and the exact fee depends on the fee rate at the time you confirm.".to_string();
    let privacy = "Public: this funding payment will be visible on the Bitcoin blockchain for everyone to see.";
    let quantum = "Quantum-safe destination: once funded, this QSB address is spent with quantum-safe signatures instead of classical ECDSA.";
    let summary = format!(
        "You are about to fund a quantum-safe address with {} on {}. {} {} {} Nothing will be sent until you confirm.",
        human, network, fee, privacy, quantum
    );
    SendPreview {
        human_amount: human,
        asset_name: "Bitcoin (BTC)".to_string(),
        fee_plain_english: fee,
        privacy_plain_english: privacy,
        quantum_plain_english: quantum,
        summary,
    }
}

/// Build human-readable entries for a shielded wallet `{"balances":{"1":5000}}`
/// body: one entry per asset with the atomic integer and its exact human string.
/// Returns `None` when the body does not have that shape (caller keeps raw output).
pub fn shielded_balance_entries(balance_json: &str) -> Option<Vec<Json>> {
    let parsed = crate::json::parse_json(balance_json).ok()?;
    let balances = parsed.get("balances")?.as_object()?;
    let mut entries = Vec::with_capacity(balances.len());
    for (key, value) in balances {
        let asset_id: u64 = key.parse().ok()?;
        let atomic = value.as_u64()?;
        entries.push(obj(vec![
            ("asset_id", json_exact_u64(asset_id)),
            ("asset_name", Json::Str(asset_display_name(asset_id))),
            ("amount_atomic", json_exact_u64(atomic)),
            (
                "amount_human",
                Json::Str(format_atomic(atomic, OMNI_DECIMALS)),
            ),
            ("human_readable", Json::Str(human_amount(atomic, asset_id))),
        ]));
    }
    Some(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_formatting_is_exact_at_all_magnitudes() {
        assert_eq!(format_atomic(0, 8), "0.00000000");
        assert_eq!(format_atomic(1, 8), "0.00000001");
        assert_eq!(format_atomic(10, 8), "0.00000010");
        assert_eq!(format_atomic(99_999_999, 8), "0.99999999");
        assert_eq!(format_atomic(100_000_000, 8), "1.00000000");
        assert_eq!(format_atomic(150_000_000, 8), "1.50000000");
        assert_eq!(format_atomic(1_250_000_000, 8), "12.50000000");
        // u64::MAX: 18446744073709551615 atomic = 184467440737.09551615 whole.
        assert_eq!(format_atomic(u64::MAX, 8), "184467440737.09551615");
        assert_eq!(format_atomic(7, 0), "7");
        assert_eq!(format_atomic(123, 2), "1.23");

        assert_eq!(format_atomic_trimmed(0, 8), "0");
        assert_eq!(format_atomic_trimmed(1, 8), "0.00000001");
        assert_eq!(format_atomic_trimmed(100_000_000, 8), "1");
        assert_eq!(format_atomic_trimmed(150_000_000, 8), "1.5");
        assert_eq!(format_atomic_trimmed(100_000, 8), "0.001");
        assert_eq!(format_atomic_trimmed(u64::MAX, 8), "184467440737.09551615");
    }

    #[test]
    fn decimal_parsing_is_exact_and_rejects_drift_prone_input() {
        assert_eq!(parse_decimal_to_atomic("0", 8).unwrap(), 0);
        assert_eq!(parse_decimal_to_atomic("1.5", 8).unwrap(), 150_000_000);
        assert_eq!(parse_decimal_to_atomic("0.00000001", 8).unwrap(), 1);
        assert_eq!(parse_decimal_to_atomic("12.50000000", 8).unwrap(), 1_250_000_000);
        assert_eq!(parse_decimal_to_atomic(" 2.25 ", 8).unwrap(), 225_000_000);
        assert_eq!(
            parse_decimal_to_atomic("184467440737.09551615", 8).unwrap(),
            u64::MAX
        );
        for bad in [
            "",
            "-1.0",
            "+1",
            "1.000000001", // 9 places at 8 decimals: would drift if rounded
            "1.2.3",
            "abc",
            ".5",
            "184467440737.09551616", // one atomic unit above u64::MAX
            "999999999999999999999999999999",
        ] {
            assert!(parse_decimal_to_atomic(bad, 8).is_err(), "accepted {bad:?}");
        }
        // Format/parse round-trips exactly, including the extremes.
        for v in [0u64, 1, 10, 99_999_999, 100_000_000, 123_456_789_012_345, u64::MAX] {
            assert_eq!(parse_decimal_to_atomic(&format_atomic(v, 8), 8).unwrap(), v);
        }

        assert_eq!(omni_amount_str_to_atomic("5.00000000").unwrap(), 500_000_000);
        assert_eq!(omni_amount_str_to_atomic("5").unwrap(), 5);
        assert!(omni_amount_str_to_atomic("5.000000001").is_err());
        assert!(omni_amount_str_to_atomic("-3").is_err());
    }

    #[test]
    fn btc_float_boundary_converts_once_then_formats_exactly() {
        assert_eq!(btc_amount_to_sats(0.001), Some(100_000));
        assert_eq!(btc_amount_to_sats(0.00035), Some(35_000));
        assert_eq!(btc_amount_to_sats(0.1), Some(10_000_000));
        assert_eq!(btc_amount_to_sats(-0.5), None);
        assert_eq!(btc_amount_to_sats(f64::NAN), None);
        assert_eq!(btc_amount_to_sats(f64::INFINITY), None);
        assert_eq!(
            rpc_result_decimal_sats(r#"{"result":0.00150000,"error":null,"id":"mcp"}"#),
            Some(150_000)
        );
        assert_eq!(
            rpc_result_decimal_sats(r#"{"result":"2.25","error":null}"#),
            Some(225_000_000)
        );
        assert_eq!(rpc_result_decimal_sats(r#"{"error":{"code":-1}}"#), None);
    }

    #[test]
    fn asset_names_and_human_amounts_read_like_sentences() {
        assert_eq!(asset_display_name(0), "Bitcoin (sBTC)");
        assert_eq!(asset_display_name(1), "Mastercoin (MSC)");
        assert_eq!(asset_display_name(2), "Test Mastercoin (TMSC)");
        assert_eq!(asset_display_name(31), "Tether USD (USDT)");
        assert_eq!(asset_display_name(777), "Property #777");
        assert_eq!(human_amount(150_000_000, 1), "1.5 Mastercoin (MSC)");
        assert_eq!(human_amount(5_000, 0), "0.00005 Bitcoin (sBTC)");
        assert_eq!(human_amount(0, 31), "0 Tether USD (USDT)");
    }

    #[test]
    fn shielded_addresses_classify_as_safest_private_quantum_rail() {
        for (addr, network) in [
            (format!("msc1{}", "q".repeat(120)), "mainnet"),
            (format!("tmsc1{}", "q".repeat(120)), "testnet/signet"),
            (format!("rmsc1{}", "q".repeat(120)), "regtest"),
        ] {
            let r = detect_address_rail(&addr);
            assert_eq!(r.kind, "shielded_pq", "addr: {addr}");
            assert_eq!(r.network, network);
            assert_eq!(r.recommended_rail, "shielded_pq");
            assert!(r.private && r.quantum_safe);
            assert_eq!(r.warning, None);
        }
        // Uppercase single-case is valid Bech32-style; mixed case is not.
        let upper = format!("MSC1{}", "Q".repeat(120));
        assert_eq!(detect_address_rail(&upper).kind, "shielded_pq");
        let mixed = format!("Msc1{}", "q".repeat(120));
        assert_eq!(detect_address_rail(&mixed).kind, "invalid");
        // Invalid Bech32 charset character ('b' is not in the charset).
        assert_eq!(detect_address_rail("msc1bbbbbbbbbb").kind, "invalid");
        // Legacy formats are called out, never silently paid.
        let legacy = detect_address_rail("msc1:eyJzcGVuZF9wayI6IjAyIn0");
        assert_eq!(legacy.kind, "invalid");
        assert!(legacy.label.contains("Old shielded"));
        assert_eq!(detect_address_rail("mscs1qqqqqqqqq").kind, "invalid");
        // Truncated shielded address: prefix alone with no payload.
        assert_eq!(detect_address_rail("msc1").kind, "invalid");
    }

    #[test]
    fn qsb_addresses_and_payment_codes_classify_as_quantum_safe_public() {
        for (net, want_network) in [
            (Network::Mainnet, "mainnet"),
            (Network::Testnet, "testnet/signet"),
            (Network::Regtest, "regtest"),
        ] {
            let addr = mastercoin_wire::encode_qsb_address(&[0x11; 20], net).unwrap();
            let r = detect_address_rail(&addr);
            assert_eq!(r.kind, "qsb_address", "addr: {addr}");
            assert_eq!(r.network, want_network);
            assert_eq!(r.recommended_rail, "qsb_l1");
            assert!(r.quantum_safe && !r.private && r.checksum_verified);
        }
        // One flipped character breaks the checksum: never recommend sending.
        let good = mastercoin_wire::encode_qsb_address(&[0x22; 20], Network::Testnet).unwrap();
        let mut bad = good.clone();
        bad.replace_range(bad.len() - 1.., "q");
        if bad == good {
            bad.replace_range(bad.len() - 1.., "p");
        }
        let r = detect_address_rail(&bad);
        assert_eq!(r.kind, "invalid", "tampered: {bad}");
        assert_eq!(r.recommended_rail, "none");

        // Payment codes are checked before qs1 so qsbt1 is not misread.
        let code_t = format!("qsbt1{}", "q".repeat(60));
        let r = detect_address_rail(&code_t);
        assert_eq!(r.kind, "qsb_payment_code");
        assert_eq!(r.network, "testnet/signet");
        assert!(r.quantum_safe && !r.private);
        let code_m = format!("qsb1{}", "q".repeat(60));
        assert_eq!(detect_address_rail(&code_m).network, "mainnet");
        assert_eq!(detect_address_rail("qsbt1qq").kind, "invalid"); // too short
    }

    #[test]
    fn bitcoin_bech32_and_legacy_classify_as_public_not_quantum_safe() {
        // BIP-173 mainnet P2WPKH test vector (checksum verified).
        let r = detect_address_rail("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
        assert_eq!(r.kind, "bitcoin_l1");
        assert_eq!(r.network, "mainnet");
        assert_eq!(r.recommended_rail, "public_l1");
        assert!(r.checksum_verified && !r.private && !r.quantum_safe);
        assert!(r.label.contains("P2WPKH"));

        // BIP-350 testnet Taproot vector.
        let r = detect_address_rail("tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c");
        assert_eq!(r.kind, "bitcoin_l1");
        assert_eq!(r.network, "testnet/signet");
        assert!(r.label.contains("P2TR"));

        // Regtest generated address round-trips through wire encoding.
        let rt = Address::p2wpkh_from_pubkey(&[0x02; 33], Network::Regtest).encode();
        assert!(rt.starts_with("bcrt1q"));
        assert_eq!(detect_address_rail(&rt).network, "regtest");

        // Legacy Base58Check P2PKH (Exodus address) and generated P2SH.
        let r = detect_address_rail("1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4P");
        assert_eq!(r.kind, "bitcoin_l1");
        assert_eq!(r.network, "mainnet");
        assert!(r.label.contains("P2PKH"));
        let p2sh = Address::p2sh_p2wpkh_from_pubkey(&[0x03; 33], Network::Mainnet).encode();
        assert!(p2sh.starts_with('3'));
        let r = detect_address_rail(&p2sh);
        assert_eq!(r.kind, "bitcoin_l1");
        assert!(r.label.contains("P2SH"));

        // Bad checksum / garbage / empty are invalid with no rail.
        for bad in [
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t5", // flipped last char
            "not-an-address",
            "hello world",
            "",
            "1EXoDusjGwvnjZUyKkxZ4UHEf77z6A5S4Q", // flipped Base58 checksum
        ] {
            let r = detect_address_rail(bad);
            assert_eq!(r.kind, "invalid", "input: {bad:?}");
            assert_eq!(r.recommended_rail, "none");
            assert!(r.warning.is_some());
        }
    }

    #[test]
    fn network_mismatch_warns_in_plain_english() {
        let main = detect_address_rail_for_network(
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            Some("signet"),
        );
        let w = main.warning.expect("mismatch warning");
        assert!(w.contains("Network mismatch"), "warning: {w}");
        assert!(w.contains("mainnet") && w.contains("signet"));

        let ok = detect_address_rail_for_network(
            "tb1pqqqqp399et2xygdj5xreqhjjvcmzhxw4aywxecjdzew6hylgvsesf3hn0c",
            Some("signet"),
        );
        assert!(!ok
            .warning
            .as_deref()
            .unwrap_or("")
            .contains("Network mismatch"));

        let shielded_wrong = detect_address_rail_for_network(
            &format!("msc1{}", "q".repeat(80)),
            Some("regtest"),
        );
        assert!(shielded_wrong
            .warning
            .as_deref()
            .unwrap_or("")
            .contains("Network mismatch"));
    }

    #[test]
    fn dry_run_previews_state_amount_asset_fee_and_guarantees() {
        let sh = shielded_send_preview(1, 150_000_000);
        assert_eq!(sh.human_amount, "1.5 Mastercoin (MSC)");
        assert_eq!(sh.asset_name, "Mastercoin (MSC)");
        assert!(sh.summary.contains("1.5 Mastercoin (MSC)"), "{}", sh.summary);
        assert!(sh.summary.contains("Fee: 0 sat"), "{}", sh.summary);
        assert!(sh.fee_plain_english.contains("no Bitcoin network fee"));
        assert!(sh.privacy_plain_english.contains("Private"));
        assert!(sh.quantum_plain_english.contains("ML-KEM-768"));
        assert!(sh.summary.contains("Nothing will be sent until you confirm"));

        let sh_btc = shielded_send_preview(0, 5_000);
        assert_eq!(sh_btc.human_amount, "0.00005 Bitcoin (sBTC)");

        let qsb = qsb_fund_preview(100_000, "signet");
        assert_eq!(qsb.human_amount, "0.001 Bitcoin (BTC)");
        assert!(qsb.summary.contains("0.001 Bitcoin (BTC)"), "{}", qsb.summary);
        assert!(qsb.summary.contains("signet"), "{}", qsb.summary);
        assert!(qsb.fee_plain_english.contains("separate Bitcoin miner fee"));
        assert!(qsb.privacy_plain_english.contains("Public"));
        assert!(qsb.quantum_plain_english.contains("Quantum-safe"));
        assert!(qsb.summary.contains("Nothing will be sent until you confirm"));
    }

    #[test]
    fn shielded_balance_entries_pair_atomic_with_exact_human() {
        let entries =
            shielded_balance_entries(r#"{"balances":{"0":21000000,"1":5000},"owned_note_count":2}"#)
                .unwrap();
        assert_eq!(entries.len(), 2);
        let json = entries[1].to_json_string();
        assert!(json.contains("\"amount_atomic\":5000"), "got: {json}");
        assert!(json.contains("\"amount_human\":\"0.00005000\""), "got: {json}");
        assert!(
            json.contains("\"human_readable\":\"0.00005 Mastercoin (MSC)\""),
            "got: {json}"
        );
        assert!(shielded_balance_entries(r#"{"nope":1}"#).is_none());
        assert!(shielded_balance_entries("not json").is_none());
    }
}

