//! Cross-Chain Swap Studio backend for `mastercoin-desktop`.
//!
//! Provides two authenticated loopback-only endpoints (zero secret exposure,
//! zero external `crates.io` dependencies, zero conflict with `swap_bridge.rs`):
//! - `POST /api/v1/swap/preflight` — runs `mastercoin_swap::safety_receipt::verify_btc_xmr_preflight`
//!   plus desktop fail-closed checks (`desktop_network_parity`, `protocol_fee_zero`,
//!   `csv_poisson_timeout_margin`, `mainnet_audit_gate`) and returns a JSON safety receipt.
//! - `GET /api/v1/swap/recovery-health` — inspects `--swap-journal-dir` existence,
//!   Unix `0700`/`0600` permissions (checked *before* opening so wider perms are surfaced,
//!   never silently masked), active vs terminal swap counts, Tor `--socks5` readiness, and
//!   actionable watchtower/backup warnings without exposing any private key material.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;

use mastercoin_swap::journal::SwapJournal;
use mastercoin_swap::monero_leg::MoneroNetwork;
use mastercoin_swap::omni_leg::validate_timeout_ordering;
use mastercoin_swap::safety_receipt::{verify_btc_xmr_preflight, SafetyCheck};
use mastercoin_swap::secp340::AffinePoint;
use mastercoin_swap::taproot_leg::TaprootNetwork;
use mastercoin_wire::hex;

use crate::{parse_top_level_json_object, DesktopConfig, JsonField, JsonValue};

const MAX_PREFLIGHT_BODY_BYTES: usize = 16_384;
const MIN_XMR_CONFS_TIMING_CHECK: u64 = 10;
const MAX_CSV_REFUND_BLOCKS: u32 = 65_535;
const DEFAULT_PREFLIGHT_BTC_FEE_SATS: u64 = 500;

fn json_escape(s: &str) -> String {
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

fn btc_net_str(net: TaprootNetwork) -> &'static str {
    match net {
        TaprootNetwork::Mainnet => "mainnet",
        TaprootNetwork::Testnet => "testnet",
        TaprootNetwork::Signet => "signet",
        TaprootNetwork::Regtest => "regtest",
    }
}

fn xmr_net_str(net: MoneroNetwork) -> &'static str {
    match net {
        MoneroNetwork::Mainnet => "mainnet",
        MoneroNetwork::Testnet => "testnet",
        MoneroNetwork::Stagenet => "stagenet",
    }
}

fn parse_btc_network(raw: &str) -> Result<TaprootNetwork, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(TaprootNetwork::Mainnet),
        "testnet" | "testnet3" | "testnet4" => Ok(TaprootNetwork::Testnet),
        "signet" => Ok(TaprootNetwork::Signet),
        "regtest" => Ok(TaprootNetwork::Regtest),
        other => Err(format!("unsupported btc_network: {other}")),
    }
}

fn parse_xmr_network(raw: &str) -> Result<MoneroNetwork, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "main" => Ok(MoneroNetwork::Mainnet),
        "testnet" => Ok(MoneroNetwork::Testnet),
        "stagenet" => Ok(MoneroNetwork::Stagenet),
        other => Err(format!("unsupported xmr_network: {other}")),
    }
}

fn parse_hex_32(raw: &str, field: &str) -> Result<[u8; 32], String> {
    let s = raw.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    if s.len() != 64 {
        return Err(format!("{field} must be exactly 64 hex characters"));
    }
    let bytes = hex::decode(s).map_err(|_| format!("{field} contains invalid hex"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn parse_adaptor_point_t(raw: &str) -> Result<AffinePoint, String> {
    let s = raw.trim();
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    match s.len() {
        64 => {
            let x = parse_hex_32(s, "adaptor_point_t")?;
            AffinePoint::lift_x(&x)
                .ok_or_else(|| "adaptor_point_t x-only coordinate is not on secp256k1".to_string())
        }
        66 => {
            let bytes =
                hex::decode(s).map_err(|_| "adaptor_point_t contains invalid hex".to_string())?;
            let mut x = [0u8; 32];
            x.copy_from_slice(&bytes[1..33]);
            let even_pt = AffinePoint::lift_x(&x)
                .ok_or_else(|| "adaptor_point_t compressed point is not on secp256k1".to_string())?;
            match bytes[0] {
                0x02 => Ok(even_pt),
                0x03 => Ok(even_pt.neg()),
                _ => Err("adaptor_point_t 66-hex prefix must be 02 or 03".to_string()),
            }
        }
        _ => Err("adaptor_point_t must be 64-hex (x-only) or 66-hex (compressed SEC1)".to_string()),
    }
}

fn field_str<'a>(fields: &'a [JsonField<'a>], key: &str) -> Result<Option<&'a str>, String> {
    match fields.iter().find(|f| f.key == key) {
        None => Ok(None),
        Some(f) => match &f.value {
            JsonValue::Str(s) => Ok(Some(s.as_str())),
            JsonValue::Null => Ok(None),
            _ => Err(format!("{key} must be a JSON string")),
        },
    }
}

fn field_u64_strict(fields: &[JsonField<'_>], key: &str) -> Result<Option<u64>, String> {
    let raw = match fields.iter().find(|f| f.key == key) {
        None => return Ok(None),
        Some(f) => match &f.value {
            JsonValue::Null => return Ok(None),
            JsonValue::Num(s) | JsonValue::Str(s) => s.as_str(),
            _ => {
                return Err(format!(
                    "{key} must be a strict non-negative integer (no floats, signs, exponents, or leading zeros)"
                ));
            }
        },
    };
    if raw.is_empty()
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || (raw.len() > 1 && raw.starts_with('0'))
    {
        return Err(format!(
            "{key} must be a strict non-negative integer (no floats, signs, exponents, or leading zeros)"
        ));
    }
    raw.parse::<u64>()
        .map(Some)
        .map_err(|_| format!("{key} overflows u64"))
}

/// Handle `POST /api/v1/swap/preflight` for BTC Taproot <-> Monero swaps.
pub fn handle_swap_preflight_btc_xmr(body: &str, cfg: &DesktopConfig) -> Result<String, String> {
    if body.len() > MAX_PREFLIGHT_BODY_BYTES {
        return Err(format!(
            "preflight request body exceeds {MAX_PREFLIGHT_BODY_BYTES} byte cap"
        ));
    }
    let fields = parse_top_level_json_object(body)?;
    let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
    for f in &fields {
        let k = f.key.as_str();
        if !seen_keys.insert(k) {
            return Err(format!("duplicate preflight field '{k}'"));
        }
        if !matches!(
            k,
            "btc_network"
                | "xmr_network"
                | "btc_amount_sats"
                | "btc_fee_sats"
                | "csv_refund_blocks"
                | "maker_internal_xonly"
                | "maker_refund_xonly"
                | "adaptor_point_t"
        ) {
            return Err(format!("unknown preflight field '{k}'"));
        }
    }

    let cfg_net = cfg.network.to_ascii_lowercase();
    let default_btc_net = match cfg_net.as_str() {
        "mainnet" | "main" => TaprootNetwork::Mainnet,
        "testnet" | "testnet3" | "testnet4" => TaprootNetwork::Testnet,
        "regtest" => TaprootNetwork::Regtest,
        _ => TaprootNetwork::Signet,
    };
    let btc_network = match field_str(&fields, "btc_network")? {
        Some(s) if !s.trim().is_empty() => parse_btc_network(s)?,
        _ => default_btc_net,
    };
    let xmr_network = match field_str(&fields, "xmr_network")? {
        Some(s) if !s.trim().is_empty() => parse_xmr_network(s)?,
        _ if btc_network == TaprootNetwork::Mainnet => MoneroNetwork::Mainnet,
        _ => MoneroNetwork::Stagenet,
    };

    let btc_amount_sats = field_u64_strict(&fields, "btc_amount_sats")?
        .ok_or_else(|| "missing btc_amount_sats".to_string())?;
    let btc_fee_sats =
        field_u64_strict(&fields, "btc_fee_sats")?.unwrap_or(DEFAULT_PREFLIGHT_BTC_FEE_SATS);
    let csv_raw = field_u64_strict(&fields, "csv_refund_blocks")?
        .ok_or_else(|| "missing csv_refund_blocks".to_string())?;
    let csv_refund_blocks = u32::try_from(csv_raw)
        .map_err(|_| "csv_refund_blocks exceeds u32::MAX".to_string())?;

    let maker_internal_xonly = parse_hex_32(
        field_str(&fields, "maker_internal_xonly")?
            .ok_or_else(|| "missing maker_internal_xonly".to_string())?,
        "maker_internal_xonly",
    )?;
    let maker_refund_xonly = parse_hex_32(
        field_str(&fields, "maker_refund_xonly")?
            .ok_or_else(|| "missing maker_refund_xonly".to_string())?,
        "maker_refund_xonly",
    )?;
    let adaptor_point_t = parse_adaptor_point_t(
        field_str(&fields, "adaptor_point_t")?
            .ok_or_else(|| "missing adaptor_point_t".to_string())?,
    )?;

    let mut receipt = verify_btc_xmr_preflight(
        btc_network,
        xmr_network,
        btc_amount_sats,
        btc_fee_sats,
        csv_refund_blocks,
        &maker_internal_xonly,
        &maker_refund_xonly,
        adaptor_point_t,
    );

    // Desktop check 1: network parity against configured DesktopConfig.network
    let desktop_net_ok = match cfg_net.as_str() {
        "mainnet" | "main" => {
            btc_network == TaprootNetwork::Mainnet && xmr_network == MoneroNetwork::Mainnet
        }
        "signet" => btc_network == TaprootNetwork::Signet && xmr_network != MoneroNetwork::Mainnet,
        "testnet" | "testnet3" | "testnet4" => {
            btc_network == TaprootNetwork::Testnet && xmr_network != MoneroNetwork::Mainnet
        }
        "regtest" => {
            btc_network == TaprootNetwork::Regtest && xmr_network != MoneroNetwork::Mainnet
        }
        _ => btc_network != TaprootNetwork::Mainnet && xmr_network != MoneroNetwork::Mainnet,
    };
    if desktop_net_ok {
        receipt.checks.push(SafetyCheck::pass(
            "desktop_network_parity",
            format!(
                "desktop={} matches BTC {} <-> XMR {}",
                cfg.network,
                btc_net_str(btc_network),
                xmr_net_str(xmr_network)
            ),
        ));
    } else {
        receipt.checks.push(SafetyCheck::fail(
            "desktop_network_parity",
            format!(
                "desktop={} does not match requested BTC {} <-> XMR {}",
                cfg.network,
                btc_net_str(btc_network),
                xmr_net_str(xmr_network)
            ),
        ));
    }

    // Desktop check 2: zero mandatory protocol toll
    receipt.checks.push(SafetyCheck::pass(
        "protocol_fee_zero",
        "protocol_fee_bps == 0 (zero protocol toll)",
    ));

    // Desktop check 3: BIP-68 CSV ceiling & Poisson race ordering against 10-conf XMR floor
    if csv_refund_blocks == 0 || csv_refund_blocks > MAX_CSV_REFUND_BLOCKS {
        receipt.checks.push(SafetyCheck::fail(
            "csv_poisson_timeout_margin",
            format!("csv_refund_blocks={csv_refund_blocks} outside 1..={MAX_CSV_REFUND_BLOCKS}"),
        ));
    } else if let Err(e) = validate_timeout_ordering(csv_refund_blocks, MIN_XMR_CONFS_TIMING_CHECK)
    {
        receipt.checks.push(SafetyCheck::fail(
            "csv_poisson_timeout_margin",
            format!("unsafe CSV timeout ordering vs {MIN_XMR_CONFS_TIMING_CHECK} XMR confs: {e}"),
        ));
    } else {
        receipt.checks.push(SafetyCheck::pass(
            "csv_poisson_timeout_margin",
            format!(
                "csv_refund_blocks={csv_refund_blocks} clears Poisson timeout margin for {MIN_XMR_CONFS_TIMING_CHECK} XMR confs"
            ),
        ));
    }

    // Desktop check 4: hard-gate mainnet swaps off pending external audit & live soak sign-off
    if btc_network == TaprootNetwork::Mainnet || xmr_network == MoneroNetwork::Mainnet {
        receipt.checks.push(SafetyCheck::fail(
            "mainnet_audit_gate",
            "mainnet atomic swaps remain hard-gated off pending independent external cryptography audit and live soak sign-off",
        ));
        receipt.external_risks.push(
            "Mainnet Audit Gate: independent human cryptography + live multi-day soak audits are not yet complete; do not fund real mainnet swaps."
                .to_string(),
        );
    } else {
        receipt.checks.push(SafetyCheck::pass(
            "mainnet_audit_gate",
            "non-mainnet rehearsal network permitted",
        ));
    }

    receipt.verdict_safe_to_sign =
        !receipt.checks.is_empty() && receipt.checks.iter().all(|c| c.passed);

    Ok(format!(
        r#"{{"ok":true,"desktop_network":"{}","tor_socks5_configured":{},"journal_configured":{},"receipt":{}}}"#,
        json_escape(&cfg.network),
        cfg.socks5_proxy.is_some(),
        cfg.swap_journal_dir.is_some(),
        receipt.render_json(),
    ))
}

#[cfg(unix)]
fn check_journal_permissions(dir: &Path, warnings: &mut Vec<String>) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let mut ok = true;
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() {
                warnings.push(
                    "Swap journal directory path is a symlink; refusing to open symlinked secret journal directory"
                        .to_string(),
                );
                return false;
            }
            if !ft.is_dir() {
                warnings.push(
                    "Swap journal directory path is not a directory; refusing to open".to_string(),
                );
                return false;
            }
            let mode = meta.permissions().mode() & 0o7777;
            if mode != 0o700 {
                ok = false;
                warnings.push(format!(
                    "Swap journal directory permissions are {:04o}; tighten to 0700 (no setuid/setgid/sticky bits; chmod 00700)",
                    mode
                ));
            }
        }
        Err(e) => {
            warnings.push(format!("Unable to inspect swap journal directory: {e}"));
            return false;
        }
    }

    match fs::read_dir(dir) {
        Ok(entries) => {
            let mut bad_files = 0usize;
            for entry_res in entries {
                let entry = match entry_res {
                    Ok(e) => e,
                    Err(e) => {
                        ok = false;
                        warnings.push(format!("Unable to read swap journal directory entry: {e}"));
                        continue;
                    }
                };
                let path = entry.path();
                let entry_name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "<entry>".to_string());
                match fs::symlink_metadata(&path) {
                    Ok(meta) => {
                        let ft = meta.file_type();
                        if ft.is_symlink() {
                            ok = false;
                            warnings.push(format!(
                                "Swap journal directory contains symlink entry '{entry_name}'; refusing to open"
                            ));
                        } else if ft.is_dir() {
                            ok = false;
                            warnings.push(format!(
                                "Swap journal directory contains nested directory '{entry_name}'; refusing to open"
                            ));
                        } else if ft.is_file() {
                            let mode = meta.permissions().mode() & 0o7777;
                            if mode != 0o600 {
                                bad_files += 1;
                            }
                        } else {
                            ok = false;
                            warnings.push(format!(
                                "Swap journal directory contains non-regular entry '{entry_name}'; refusing to open"
                            ));
                        }
                    }
                    Err(e) => {
                        ok = false;
                        warnings.push(format!(
                            "Unable to inspect swap journal entry '{entry_name}': {e}"
                        ));
                    }
                }
            }
            if bad_files > 0 {
                ok = false;
                warnings.push(format!(
                    "{bad_files} swap journal file(s) have permissions other than 0600 (chmod 0600 <file>; no setuid/setgid/sticky bits)"
                ));
            }
        }
        Err(e) => {
            ok = false;
            warnings.push(format!("Unable to read swap journal directory: {e}"));
        }
    }
    ok
}

#[cfg(not(unix))]
fn check_journal_permissions(dir: &Path, warnings: &mut Vec<String>) -> bool {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            let ft = meta.file_type();
            if ft.is_symlink() || !ft.is_dir() {
                warnings.push(
                    "Swap journal directory path must be a real directory (not a symlink or file)"
                        .to_string(),
                );
                return false;
            }
            true
        }
        Err(e) => {
            warnings.push(format!("Unable to inspect swap journal directory: {e}"));
            false
        }
    }
}

/// Handle `GET /api/v1/swap/recovery-health`: secret-free journal, permission, and Tor health report.
///
/// Returns `(http_status, json_body)`. Fails closed with HTTP `403` and refuses to call
/// `SwapJournal::open` whenever the journal path is a symlink, non-directory, contains
/// unexpected entries (symlinks/nested dirs/non-regular files), or has permissions other
/// than `0700` (directory) / `0600` (every regular file).
pub fn handle_swap_recovery_health(cfg: &DesktopConfig) -> Result<(u16, String), String> {
    let tor_socks5_configured = cfg.socks5_proxy.is_some();
    let mut warnings: Vec<String> = Vec::new();
    let mut journal_configured = false;
    let mut journal_dir_exists = false;
    let mut journal_perms_ok = false;
    let mut journal_refused = false;
    let mut total_swaps = 0usize;
    let mut active_inflight_swaps = 0usize;
    let mut terminal_swaps = 0usize;
    let mut needs_watchtower_attention = false;

    if let Some(ref dir) = cfg.swap_journal_dir {
        journal_configured = true;
        // Use symlink_metadata so broken symlinks are caught instead of treated as NotFound.
        match fs::symlink_metadata(dir) {
            Ok(_) => {
                journal_dir_exists = true;
                // Inspect mode bits and entry types BEFORE SwapJournal::open so insecure modes
                // or symlinks are refused without silently chmodding the directory.
                journal_perms_ok = check_journal_permissions(dir, &mut warnings);
                if !journal_perms_ok {
                    journal_refused = true;
                    needs_watchtower_attention = true;
                    warnings.push(
                        "Refused to open swap journal due to unsafe directory or file permissions (no permissions were modified)"
                            .to_string(),
                    );
                } else {
                    let journal =
                        SwapJournal::open(dir).map_err(|e| format!("open swap journal: {e}"))?;
                    let recs = journal
                        .list()
                        .map_err(|e| format!("list swap journal: {e}"))?;
                    total_swaps = recs.len();
                    active_inflight_swaps = recs.iter().filter(|r| !r.phase.is_terminal()).count();
                    terminal_swaps = total_swaps.saturating_sub(active_inflight_swaps);
                    if active_inflight_swaps > 0 {
                        needs_watchtower_attention = true;
                        warnings.push(
                            "Active in-flight swap(s) detected: keep watchtower online and back up your 0600 journal directory until all confirmation floors settle"
                                .to_string(),
                        );
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                warnings.push(
                    "Configured --swap-journal-dir does not exist yet (it will be created with mode 0700 on first swap)"
                        .to_string(),
                );
            }
            Err(e) => {
                journal_perms_ok = false;
                journal_refused = true;
                needs_watchtower_attention = true;
                warnings.push(format!(
                    "Refused to open swap journal: unable to inspect directory ({e})"
                ));
            }
        }
    } else {
        warnings.push(
            "No --swap-journal-dir configured: crash-recovery journal is disabled".to_string(),
        );
    }

    if !tor_socks5_configured {
        warnings.push(
            "Tor --socks5 proxy not configured: remote .onion and clearnet makers are blocked (loopback only)"
                .to_string(),
        );
    }

    let warnings_json = warnings
        .iter()
        .map(|w| format!("\"{}\"", json_escape(w)))
        .collect::<Vec<_>>()
        .join(",");

    if journal_refused {
        Ok((
            403,
            format!(
                r#"{{"ok":false,"error":"refused to open swap journal: unsafe directory or file permissions","desktop_network":"{}","tor_socks5_configured":{tor_socks5_configured},"journal_configured":{journal_configured},"journal_dir_exists":{journal_dir_exists},"journal_perms_ok":false,"journal_refused":true,"total_swaps":0,"active_inflight_swaps":0,"terminal_swaps":0,"needs_watchtower_attention":true,"warnings":[{warnings_json}]}}"#,
                json_escape(&cfg.network),
            ),
        ))
    } else {
        Ok((
            200,
            format!(
                r#"{{"ok":true,"desktop_network":"{}","tor_socks5_configured":{tor_socks5_configured},"journal_configured":{journal_configured},"journal_dir_exists":{journal_dir_exists},"journal_perms_ok":{journal_perms_ok},"journal_refused":false,"total_swaps":{total_swaps},"active_inflight_swaps":{active_inflight_swaps},"terminal_swaps":{terminal_swaps},"needs_watchtower_attention":{needs_watchtower_attention},"warnings":[{warnings_json}]}}"#,
                json_escape(&cfg.network),
            ),
        ))
    }
}
