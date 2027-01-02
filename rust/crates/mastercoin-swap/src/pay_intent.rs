//! Universal "Pay Anyone, Any Chain, Privately" (`pay_intent`).
//!
//! Eliminates chain, gas-token, and routing friction for wallets, CLIs, and agents:
//! 1. **Auto-rail destination classifier** (`classify_destination`): detects and validates
//!    addresses and payment URIs across Mastercoin (`mscp1...`, `msc1...`, `qs1...`),
//!    Bitcoin L1, Bitcoin Lightning (BOLT-11), Monero, EVM (EIP-681), Solana, Dogecoin,
//!    Bitcoin Cash, Dash, and Zcash transparent — enforcing strict mainnet vs. testnet separation.
//! 2. **Privacy-first & gasless execution planner** (`plan_pay_intent`): automatically selects
//!    direct private transfers, 1-hop atomic swaps, or 2-hop privacy-hub routes
//!    (`Source -> Monero / Mastercoin Shielded -> Destination`), attaches gasless fee
//!    sponsorship (`mastercoin-sponsor` / EVM paymaster) when the user holds zero native gas,
//!    and fails closed under `PrivacyLevel::StealthMax` if Tor transport is unavailable.

use crate::swap_leg::SwapError;

pub const MAX_DESTINATION_LEN: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentRail {
    MastercoinPlonky3Private,
    MastercoinShieldedPool,
    MastercoinQsb,
    BitcoinL1,
    BitcoinLightning,
    Monero,
    Evm,
    Solana,
    Dogecoin,
    BitcoinCash,
    Dash,
    ZcashTransparent,
}

impl PaymentRail {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MastercoinPlonky3Private => "mastercoin-plonky3-private",
            Self::MastercoinShieldedPool => "mastercoin-shielded",
            Self::MastercoinQsb => "mastercoin-qsb",
            Self::BitcoinL1 => "bitcoin-l1",
            Self::BitcoinLightning => "bitcoin-lightning",
            Self::Monero => "monero",
            Self::Evm => "evm",
            Self::Solana => "solana",
            Self::Dogecoin => "dogecoin",
            Self::BitcoinCash => "bitcoin-cash",
            Self::Dash => "dash",
            Self::ZcashTransparent => "zcash-transparent",
        }
    }

    pub fn is_privacy_native(&self) -> bool {
        matches!(
            self,
            Self::MastercoinPlonky3Private | Self::MastercoinShieldedPool | Self::Monero
        )
    }

    pub fn native_gas_symbol(&self) -> &'static str {
        match self {
            Self::MastercoinPlonky3Private
            | Self::MastercoinShieldedPool
            | Self::MastercoinQsb
            | Self::BitcoinL1 => "BTC",
            Self::BitcoinLightning => "LN-BTC",
            Self::Monero => "XMR",
            Self::Evm => "ETH",
            Self::Solana => "SOL",
            Self::Dogecoin => "DOGE",
            Self::BitcoinCash => "BCH",
            Self::Dash => "DASH",
            Self::ZcashTransparent => "ZEC",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkClass {
    Mainnet,
    Testnet,
}

impl NetworkClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifiedDestination {
    pub rail: PaymentRail,
    pub network: NetworkClass,
    pub normalized_target: String,
    pub suggested_asset: String,
    pub uri_amount_hint: Option<String>,
    pub evm_chain_id: Option<u64>,
    pub is_privacy_native: bool,
}

fn is_base58_str(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(
                b,
                b'1'..=b'9' | b'A'..=b'H' | b'J'..=b'N' | b'P'..=b'Z' | b'a'..=b'k' | b'm'..=b'z'
            )
        })
}

fn is_bech32_payload(s: &str) -> bool {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    !s.is_empty() && s.bytes().all(|b| CHARSET.contains(&b.to_ascii_lowercase()))
}

fn is_hex_str(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_retired_or_internal_mastercoin_prefix(lower: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "mscp1",
        "smscp1",
        "tmscp1",
        "rmscp1",
        "mscq1",
        "smscq1",
        "tmscq1",
        "rmscq1",
        "mscpool1",
        "smscpool1",
        "tmscpool1",
        "rmscpool1",
    ];
    PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn extract_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k.eq_ignore_ascii_case(key) && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn parse_bolt11_amount_hint(lower_inv: &str, hrp_prefix: &str) -> Option<String> {
    let rest = lower_inv.strip_prefix(hrp_prefix)?;
    let sep = rest.rfind('1')?;
    let amt = &rest[..sep];
    if amt.is_empty() {
        return None;
    }
    let last = amt.as_bytes()[amt.len() - 1];
    let (digits, mult) = if matches!(last, b'm' | b'u' | b'n' | b'p') {
        (&amt[..amt.len() - 1], Some(last as char))
    } else {
        (amt, None)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match mult {
        Some(m) => Some(format!("{digits}{m}BTC")),
        None => Some(format!("{digits}BTC")),
    }
}

fn base58_decode_raw(s: &str) -> Option<Vec<u8>> {
    const ALPH: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut num = vec![0u8];
    for b in s.bytes() {
        let digit = ALPH.iter().position(|&c| c == b)? as u32;
        let mut carry = digit;
        for byte in num.iter_mut().rev() {
            let val = (*byte as u32) * 58 + carry;
            *byte = (val & 0xff) as u8;
            carry = val >> 8;
        }
        while carry > 0 {
            num.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let zeros = s.bytes().take_while(|&b| b == b'1').count();
    let trimmed_start = num.iter().position(|&b| b != 0).unwrap_or(num.len());
    let mut out = vec![0u8; zeros];
    out.extend_from_slice(&num[trimmed_start..]);
    Some(out)
}

fn verify_base58check(s: &str) -> bool {
    let Some(raw) = base58_decode_raw(s) else {
        return false;
    };
    if raw.len() < 5 {
        return false;
    }
    let (payload, csum) = raw.split_at(raw.len() - 4);
    let h1 = mastercoin_wire::hash::sha256(payload);
    let h2 = mastercoin_wire::hash::sha256(&h1);
    &h2[..4] == csum
}

fn verify_bech32_or_bech32m(hrp: &str, payload: &str) -> bool {
    const CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    if payload.len() < 7 {
        return false;
    }
    let mut values = Vec::with_capacity(hrp.len() * 2 + 1 + payload.len());
    for b in hrp.bytes() {
        values.push((b.to_ascii_lowercase() >> 5) as u32);
    }
    values.push(0);
    for b in hrp.bytes() {
        values.push((b.to_ascii_lowercase() & 31) as u32);
    }
    for b in payload.bytes() {
        let Some(idx) = CHARSET.iter().position(|&c| c == b.to_ascii_lowercase()) else {
            return false;
        };
        values.push(idx as u32);
    }
    let wit_ver = values[hrp.len() * 2 + 1];
    let mut chk: u32 = 1;
    for v in values {
        let top = chk >> 25;
        chk = ((chk & 0x01ff_ffff) << 5) ^ v;
        for (i, g) in GEN.iter().enumerate() {
            if ((top >> i) & 1) != 0 {
                chk ^= *g;
            }
        }
    }
    match wit_ver {
        0 => chk == 1,
        1..=16 => chk == 0x2bc8_30a3,
        _ => false,
    }
}

fn verify_eip55_if_mixed(hex_body: &str) -> bool {
    let has_lower = hex_body.bytes().any(|b| matches!(b, b'a'..=b'f'));
    let has_upper = hex_body.bytes().any(|b| matches!(b, b'A'..=b'F'));
    if !(has_lower && has_upper) {
        return true;
    }
    let lower = hex_body.to_ascii_lowercase();
    let digest = crate::monero_leg::keccak256(lower.as_bytes());
    for (i, b) in hex_body.bytes().enumerate() {
        if b.is_ascii_alphabetic() {
            let nibble = if i % 2 == 0 {
                digest[i / 2] >> 4
            } else {
                digest[i / 2] & 0x0f
            };
            let expect_upper = nibble >= 8;
            if b.is_ascii_uppercase() != expect_upper {
                return false;
            }
        }
    }
    true
}

fn verify_monero_base58_checksum(addr: &str) -> bool {
    const ALPH: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
    let bytes = addr.as_bytes();
    let mut out = Vec::with_capacity(77);
    let mut off = 0;
    while off < bytes.len() {
        let end = (off + 11).min(bytes.len());
        let chunk = &bytes[off..end];
        let Some(out_len) = BLOCK_SIZES.iter().position(|&sz| sz == chunk.len()) else {
            return false;
        };
        let mut n: u128 = 0;
        for &c in chunk {
            let Some(d) = ALPH.iter().position(|&a| a == c) else {
                return false;
            };
            n = match n.checked_mul(58).and_then(|v| v.checked_add(d as u128)) {
                Some(v) => v,
                None => return false,
            };
        }
        let max_val = if out_len == 8 {
            u64::MAX as u128
        } else {
            (1u128 << (out_len * 8)) - 1
        };
        if n > max_val {
            return false;
        }
        let be = n.to_be_bytes();
        out.extend_from_slice(&be[16 - out_len..]);
        off = end;
    }
    let expected_len = if addr.len() == 95 { 69 } else { 77 };
    if out.len() != expected_len {
        return false;
    }
    let (payload, csum) = out.split_at(out.len() - 4);
    let hash = crate::monero_leg::keccak256(payload);
    &hash[..4] == csum
}

fn check_scheme_rail(scheme_opt: Option<&str>, rail: PaymentRail) -> Result<(), SwapError> {
    let Some(scheme) = scheme_opt else {
        return Ok(());
    };
    let ok = match scheme {
        "bitcoin" => rail == PaymentRail::BitcoinL1,
        "lightning" => rail == PaymentRail::BitcoinLightning,
        "monero" => rail == PaymentRail::Monero,
        "ethereum" => rail == PaymentRail::Evm,
        "solana" => rail == PaymentRail::Solana,
        "dogecoin" => rail == PaymentRail::Dogecoin,
        "dash" => rail == PaymentRail::Dash,
        "zcash" => rail == PaymentRail::ZcashTransparent,
        "bitcoincash" | "bchtest" => rail == PaymentRail::BitcoinCash,
        "mastercoin" => matches!(
            rail,
            PaymentRail::MastercoinPlonky3Private
                | PaymentRail::MastercoinShieldedPool
                | PaymentRail::MastercoinQsb
        ),
        _ => false,
    };
    if !ok {
        return Err(SwapError::InvalidProof(format!(
            "URI scheme '{scheme}:' does not match destination rail '{}'",
            rail.as_str()
        )));
    }
    Ok(())
}

/// Automatically classify and strictly validate any supported blockchain address or payment URI.
pub fn classify_destination(raw_input: &str) -> Result<ClassifiedDestination, SwapError> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DESTINATION_LEN {
        return Err(SwapError::InvalidProof(
            "destination must be non-empty and <= 4096 bytes".into(),
        ));
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'<' | b'>' | b'"' | b'\'' | b'\\'))
    {
        return Err(SwapError::InvalidProof(
            "destination contains forbidden control, whitespace, or quote characters".into(),
        ));
    }

    // Split optional URI scheme and query string.
    let (scheme_opt, body_and_query) = if let Some((s, rest)) = trimmed.split_once(':') {
        let sl = s.to_ascii_lowercase();
        if matches!(
            sl.as_str(),
            "bitcoin"
                | "lightning"
                | "monero"
                | "ethereum"
                | "solana"
                | "mastercoin"
                | "dogecoin"
                | "bitcoincash"
                | "bchtest"
                | "dash"
                | "zcash"
        ) {
            (Some(sl), rest.trim_start_matches("//"))
        } else {
            (None, trimmed)
        }
    } else {
        (None, trimmed)
    };

    let (target_raw, query_opt) = match body_and_query.split_once('?') {
        Some((t, q)) => (t, Some(q)),
        None => (body_and_query, None),
    };

    let mut uri_amount_hint = query_opt.and_then(|q| {
        extract_query_param(q, "amount")
            .or_else(|| extract_query_param(q, "tx_amount"))
            .or_else(|| extract_query_param(q, "value"))
    });

    // 1. Bitcoin Cash CashAddr (`bitcoincash:q...` / `bchtest:q...`)
    if matches!(scheme_opt.as_deref(), Some("bitcoincash" | "bchtest")) {
        let lower = target_raw.to_ascii_lowercase();
        if (lower.starts_with('q') || lower.starts_with('p'))
            && lower.len() == 42
            && is_bech32_payload(&lower)
        {
            let net = if scheme_opt.as_deref() == Some("bchtest") {
                NetworkClass::Testnet
            } else {
                NetworkClass::Mainnet
            };
            return Ok(ClassifiedDestination {
                rail: PaymentRail::BitcoinCash,
                network: net,
                normalized_target: format!(
                    "{}:{}",
                    scheme_opt.as_deref().unwrap_or("bitcoincash"),
                    lower
                ),
                suggested_asset: "BCH".into(),
                uri_amount_hint,
                evm_chain_id: None,
                is_privacy_native: false,
            });
        }
        return Err(SwapError::InvalidProof(
            "invalid Bitcoin Cash CashAddr".into(),
        ));
    }

    // 2. EVM address / EIP-681 (`0x<40hex>` or `ethereum:0x<40hex>@<chainId>`)
    let (evm_addr_part, evm_chain_id) = match target_raw.split_once('@') {
        Some((a, cid)) if scheme_opt.as_deref() == Some("ethereum") || a.starts_with("0x") => {
            let parsed_cid: u64 = cid
                .parse()
                .map_err(|_| SwapError::InvalidProof("invalid EIP-681 @chainId".into()))?;
            (a, Some(parsed_cid))
        }
        _ => (target_raw, None),
    };
    if let Some(hex_body) = evm_addr_part
        .strip_prefix("0x")
        .or_else(|| evm_addr_part.strip_prefix("0X"))
    {
        if hex_body.len() == 40 && is_hex_str(hex_body) && hex_body.bytes().all(|b| b == b'0') {
            return Err(SwapError::InvalidProof(
                "EVM zero address is not a valid payment destination (funds would be burned)"
                    .into(),
            ));
        }
        if hex_body.len() == 40 && is_hex_str(hex_body) {
            check_scheme_rail(scheme_opt.as_deref(), PaymentRail::Evm)?;
            if !verify_eip55_if_mixed(hex_body) {
                return Err(SwapError::InvalidProof(
                    "EVM mixed-case address failed EIP-55 checksum verification".into(),
                ));
            }
            let net = match evm_chain_id {
                Some(11_155_111 | 421_614 | 84_532 | 11_155_420 | 80_002 | 31_337) => {
                    NetworkClass::Testnet
                }
                _ => NetworkClass::Mainnet,
            };
            return Ok(ClassifiedDestination {
                rail: PaymentRail::Evm,
                network: net,
                normalized_target: format!("0x{}", hex_body.to_ascii_lowercase()),
                suggested_asset: "ETH/ERC20".into(),
                uri_amount_hint,
                evm_chain_id,
                is_privacy_native: false,
            });
        }
        return Err(SwapError::InvalidProof(
            "invalid 0x EVM address (expected 40 hex chars)".into(),
        ));
    }

    let lower = target_raw.to_ascii_lowercase();
    let mixed_case = target_raw.bytes().any(|b| b.is_ascii_lowercase())
        && target_raw.bytes().any(|b| b.is_ascii_uppercase());

    // 3a. Canonical unified StarkPrivate receivers decode only through unified_addr.
    // Retired mscp1/mscq1 and internal mscpool1 prefixes fail closed. Hybrid-PQ
    // prototype strings stay on the shielded-pool rail only after the named
    // legacy parser accepts them.
    if is_retired_or_internal_mastercoin_prefix(&lower) {
        return Err(SwapError::InvalidProof(
            "retired or internal Mastercoin address prefix is not a payment destination".into(),
        ));
    }
    if let Ok(decoded) = mastercoin_wire::decode_unified_address(target_raw) {
        check_scheme_rail(scheme_opt.as_deref(), PaymentRail::MastercoinPlonky3Private)?;
        let net = match decoded.network {
            mastercoin_wire::UnifiedNetwork::Mainnet => NetworkClass::Mainnet,
            mastercoin_wire::UnifiedNetwork::Signet
            | mastercoin_wire::UnifiedNetwork::Testnet
            | mastercoin_wire::UnifiedNetwork::Regtest => NetworkClass::Testnet,
        };
        return Ok(ClassifiedDestination {
            rail: PaymentRail::MastercoinPlonky3Private,
            network: net,
            normalized_target: lower,
            suggested_asset: "MSC-PRIVATE".into(),
            uri_amount_hint,
            evm_chain_id: None,
            is_privacy_native: true,
        });
    }
    if lower.starts_with("msc1")
        || lower.starts_with("smsc1")
        || lower.starts_with("tmsc1")
        || lower.starts_with("rmsc1")
    {
        let parsed = mastercoin_wire::MastercoinPaymentUri::parse_legacy_prototype(&format!(
            "mastercoin:{target_raw}"
        ))
        .map_err(|_| {
            SwapError::InvalidProof(
                "invalid Mastercoin unified or Hybrid-PQ prototype address".into(),
            )
        })?;
        check_scheme_rail(scheme_opt.as_deref(), PaymentRail::MastercoinShieldedPool)?;
        let net = match parsed.network {
            mastercoin_wire::UriNetwork::Mainnet => NetworkClass::Mainnet,
            mastercoin_wire::UriNetwork::Signet
            | mastercoin_wire::UriNetwork::Testnet
            | mastercoin_wire::UriNetwork::Regtest => NetworkClass::Testnet,
        };
        return Ok(ClassifiedDestination {
            rail: PaymentRail::MastercoinShieldedPool,
            network: net,
            normalized_target: lower,
            suggested_asset: "sMSC".into(),
            uri_amount_hint,
            evm_chain_id: None,
            is_privacy_native: true,
        });
    }

    // 3b. QSB rails (`qs1`, `qst1`, `qsrt1`, `qsb1`)
    for (prefix, rail, net, asset) in [
        (
            "qs1",
            PaymentRail::MastercoinQsb,
            NetworkClass::Mainnet,
            "BTC/MSC-QSB",
        ),
        (
            "qsb1",
            PaymentRail::MastercoinQsb,
            NetworkClass::Mainnet,
            "BTC/MSC-QSB",
        ),
        (
            "qst1",
            PaymentRail::MastercoinQsb,
            NetworkClass::Testnet,
            "BTC/MSC-QSB",
        ),
        (
            "qsrt1",
            PaymentRail::MastercoinQsb,
            NetworkClass::Testnet,
            "BTC/MSC-QSB",
        ),
    ] {
        if let Some(payload) = lower.strip_prefix(prefix) {
            if mixed_case || payload.len() < 16 || !is_bech32_payload(payload) {
                return Err(SwapError::InvalidProof(format!(
                    "invalid Mastercoin Bech32 address with prefix '{prefix}'"
                )));
            }
            check_scheme_rail(scheme_opt.as_deref(), PaymentRail::MastercoinQsb)?;
            return Ok(ClassifiedDestination {
                rail,
                network: net,
                normalized_target: lower,
                suggested_asset: asset.into(),
                uri_amount_hint,
                evm_chain_id: None,
                is_privacy_native: rail.is_privacy_native(),
            });
        }
    }

    // 4. Bitcoin Lightning BOLT-11 (`lnbc...`, `lntb...`, `lnbcrt...`, `lntbs...`)
    for (prefix, net) in [
        ("lnbcrt", NetworkClass::Testnet),
        ("lntbs", NetworkClass::Testnet),
        ("lntb", NetworkClass::Testnet),
        ("lnbc", NetworkClass::Mainnet),
    ] {
        if lower.starts_with(prefix) {
            if mixed_case || lower.len() < 60 {
                return Err(SwapError::InvalidProof(
                    "invalid BOLT-11 Lightning invoice".into(),
                ));
            }
            let Some(sep) = lower.rfind('1') else {
                return Err(SwapError::InvalidProof(
                    "BOLT-11 invoice missing separator '1'".into(),
                ));
            };
            if !is_bech32_payload(&lower[sep + 1..]) {
                return Err(SwapError::InvalidProof(
                    "invalid BOLT-11 Bech32 data".into(),
                ));
            }
            check_scheme_rail(scheme_opt.as_deref(), PaymentRail::BitcoinLightning)?;
            if uri_amount_hint.is_none() {
                uri_amount_hint = parse_bolt11_amount_hint(&lower, prefix);
            }
            return Ok(ClassifiedDestination {
                rail: PaymentRail::BitcoinLightning,
                network: net,
                normalized_target: lower,
                suggested_asset: "LN-BTC".into(),
                uri_amount_hint,
                evm_chain_id: None,
                is_privacy_native: false,
            });
        }
    }

    // 5. Bitcoin Bech32 / Bech32m (`bc1...`, `tb1...`, `bcrt1...`)
    for (prefix, net) in [
        ("bcrt1", NetworkClass::Testnet),
        ("tb1", NetworkClass::Testnet),
        ("bc1", NetworkClass::Mainnet),
    ] {
        if let Some(payload) = lower.strip_prefix(prefix) {
            if mixed_case || !(14..=84).contains(&payload.len()) || !is_bech32_payload(payload) {
                return Err(SwapError::InvalidProof(
                    "invalid Bitcoin Bech32/Bech32m address".into(),
                ));
            }
            let hrp = &prefix[..prefix.len() - 1];
            if !verify_bech32_or_bech32m(hrp, payload) {
                return Err(SwapError::InvalidProof(
                    "Bitcoin Bech32/Bech32m checksum verification failed".into(),
                ));
            }
            check_scheme_rail(scheme_opt.as_deref(), PaymentRail::BitcoinL1)?;
            return Ok(ClassifiedDestination {
                rail: PaymentRail::BitcoinL1,
                network: net,
                normalized_target: lower,
                suggested_asset: "BTC".into(),
                uri_amount_hint,
                evm_chain_id: None,
                is_privacy_native: false,
            });
        }
    }

    // 6. Monero standard / subaddress / integrated (95 or 106 Base58 chars)
    if (target_raw.len() == 95 || target_raw.len() == 106) && is_base58_str(target_raw) {
        let first = target_raw.as_bytes()[0];
        let net = match first {
            b'4' | b'8' => Some(NetworkClass::Mainnet),
            b'5' | b'7' | b'9' | b'B' => Some(NetworkClass::Testnet),
            _ => None,
        };
        if let Some(net) = net {
            if !verify_monero_base58_checksum(target_raw) {
                return Err(SwapError::InvalidProof(
                    "Monero Base58 Keccak checksum verification failed".into(),
                ));
            }
            check_scheme_rail(scheme_opt.as_deref(), PaymentRail::Monero)?;
            return Ok(ClassifiedDestination {
                rail: PaymentRail::Monero,
                network: net,
                normalized_target: target_raw.to_string(),
                suggested_asset: "XMR".into(),
                uri_amount_hint,
                evm_chain_id: None,
                is_privacy_native: true,
            });
        }
    }

    // 7. Base58Check legacy UTXO & Solana disambiguation
    if is_base58_str(target_raw) {
        let len = target_raw.len();
        // Explicit URI scheme wins immediately for Solana
        if scheme_opt.as_deref() == Some("solana") {
            if !(32..=44).contains(&len) {
                return Err(SwapError::InvalidProof(
                    "invalid Solana Base58 pubkey length".into(),
                ));
            }
            let Some(raw) = base58_decode_raw(target_raw) else {
                return Err(SwapError::InvalidProof(
                    "invalid Solana Base58 public key".into(),
                ));
            };
            if raw.len() != 32 || raw.iter().all(|&b| b == 0) {
                return Err(SwapError::InvalidProof(
                    "Solana public key must decode to 32 non-zero bytes".into(),
                ));
            }
            return Ok(ClassifiedDestination {
                rail: PaymentRail::Solana,
                network: NetworkClass::Mainnet,
                normalized_target: target_raw.to_string(),
                suggested_asset: "SOL".into(),
                uri_amount_hint,
                evm_chain_id: None,
                is_privacy_native: false,
            });
        }

        // Zcash transparent (`t1...` / `t3...`, 35 chars)
        if len == 35 && (target_raw.starts_with("t1") || target_raw.starts_with("t3")) {
            if !verify_base58check(target_raw) {
                return Err(SwapError::InvalidProof(
                    "Zcash transparent Base58Check checksum verification failed".into(),
                ));
            }
            check_scheme_rail(scheme_opt.as_deref(), PaymentRail::ZcashTransparent)?;
            return Ok(ClassifiedDestination {
                rail: PaymentRail::ZcashTransparent,
                network: NetworkClass::Mainnet,
                normalized_target: target_raw.to_string(),
                suggested_asset: "ZEC".into(),
                uri_amount_hint,
                evm_chain_id: None,
                is_privacy_native: false,
            });
        }

        // Dogecoin (`D...` / `A...`, 34 chars). The scheme label alone
        // must not rescue a malformed address.
        if len == 34 && (target_raw.starts_with('D') || target_raw.starts_with('A')) {
            if !verify_base58check(target_raw) {
                return Err(SwapError::InvalidProof(
                    "Dogecoin Base58Check checksum verification failed".into(),
                ));
            }
            check_scheme_rail(scheme_opt.as_deref(), PaymentRail::Dogecoin)?;
            return Ok(ClassifiedDestination {
                rail: PaymentRail::Dogecoin,
                network: NetworkClass::Mainnet,
                normalized_target: target_raw.to_string(),
                suggested_asset: "DOGE".into(),
                uri_amount_hint,
                evm_chain_id: None,
                is_privacy_native: false,
            });
        }

        // Dash (`X...`, 34 chars). The scheme label alone must not
        // rescue a malformed address.
        if len == 34 && target_raw.starts_with('X') {
            if !verify_base58check(target_raw) {
                return Err(SwapError::InvalidProof(
                    "Dash Base58Check checksum verification failed".into(),
                ));
            }
            check_scheme_rail(scheme_opt.as_deref(), PaymentRail::Dash)?;
            return Ok(ClassifiedDestination {
                rail: PaymentRail::Dash,
                network: NetworkClass::Mainnet,
                normalized_target: target_raw.to_string(),
                suggested_asset: "DASH".into(),
                uri_amount_hint,
                evm_chain_id: None,
                is_privacy_native: false,
            });
        }

        // Bitcoin legacy Base58Check (`1...`/`3...` mainnet, `m...`/`n...`/`2...` testnet, 26..=35 chars)
        if (26..=35).contains(&len) {
            let b0 = target_raw.as_bytes()[0];
            if matches!(b0, b'1' | b'3') {
                check_scheme_rail(scheme_opt.as_deref(), PaymentRail::BitcoinL1)?;
                if !verify_base58check(target_raw) {
                    return Err(SwapError::InvalidProof(
                        "Bitcoin Base58Check checksum verification failed".into(),
                    ));
                }
                return Ok(ClassifiedDestination {
                    rail: PaymentRail::BitcoinL1,
                    network: NetworkClass::Mainnet,
                    normalized_target: target_raw.to_string(),
                    suggested_asset: "BTC/MSC".into(),
                    uri_amount_hint,
                    evm_chain_id: None,
                    is_privacy_native: false,
                });
            }
            if matches!(b0, b'm' | b'n' | b'2') {
                check_scheme_rail(scheme_opt.as_deref(), PaymentRail::BitcoinL1)?;
                if !verify_base58check(target_raw) {
                    return Err(SwapError::InvalidProof(
                        "Bitcoin testnet Base58Check checksum verification failed".into(),
                    ));
                }
                return Ok(ClassifiedDestination {
                    rail: PaymentRail::BitcoinL1,
                    network: NetworkClass::Testnet,
                    normalized_target: target_raw.to_string(),
                    suggested_asset: "BTC/MSC".into(),
                    uri_amount_hint,
                    evm_chain_id: None,
                    is_privacy_native: false,
                });
            }
        }

        // Bare Solana Ed25519 Base58 pubkey (43..=44 chars — 32-byte non-zero Ed25519 key)
        if (43..=44).contains(&len) {
            let Some(raw) = base58_decode_raw(target_raw) else {
                return Err(SwapError::InvalidProof(
                    "invalid Solana Base58 public key".into(),
                ));
            };
            if raw.len() != 32 || raw.iter().all(|&b| b == 0) {
                return Err(SwapError::InvalidProof(
                    "Solana public key must decode to 32 non-zero bytes".into(),
                ));
            }
            check_scheme_rail(scheme_opt.as_deref(), PaymentRail::Solana)?;
            return Ok(ClassifiedDestination {
                rail: PaymentRail::Solana,
                network: NetworkClass::Mainnet,
                normalized_target: target_raw.to_string(),
                suggested_asset: "SOL".into(),
                uri_amount_hint,
                evm_chain_id: None,
                is_privacy_native: false,
            });
        }
    }

    Err(SwapError::InvalidProof(format!(
        "unrecognized or unsupported destination format: '{trimmed}'"
    )))
}

// ---------------------------------------------------------------------------
// Gasless Pay-by-Intent Planner
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivacyLevel {
    /// Fastest non-custodial route (direct or 1-hop atomic swap).
    Standard,
    /// Automatically routes transparent -> transparent payments through a 2-hop
    /// privacy hub (`Monero` or `MastercoinShieldedPool`) to break on-chain linking.
    PrivateHub,
    /// Maximum privacy: enforces privacy hub + fail-closed Tor transport + stealth
    /// denomination splitting; refuses execution if `tor_socks5_ready == false`.
    StealthMax,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GasSponsorshipMode {
    NoneRequired,
    MastercoinSponsorPsbt { fee_asset: String },
    EvmGaslessPaymaster { chain_id: u64, fee_asset: String },
    SelfFundedNativeGas { native_gas_asset: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RouteStrategy {
    DirectPrivateTransfer {
        rail: PaymentRail,
    },
    DirectPublicTransfer {
        rail: PaymentRail,
    },
    OneHopAtomicSwap {
        source_rail: PaymentRail,
        dest_rail: PaymentRail,
    },
    TwoHopPrivacyHub {
        source_rail: PaymentRail,
        privacy_hub: PaymentRail,
        dest_rail: PaymentRail,
    },
}

#[derive(Clone, Debug)]
pub struct PayIntentRequest {
    pub source_rail: PaymentRail,
    pub source_network: NetworkClass,
    pub source_asset_symbol: String,
    pub amount_atomic: u128,
    pub destination_input: String,
    pub privacy_level: PrivacyLevel,
    /// True if the user holds zero native gas token on `source_rail` and wants gasless sponsorship.
    pub user_has_zero_native_gas: bool,
    /// True if a verified Tor SOCKS5 proxy (`TorStrict`) is reachable.
    pub tor_socks5_ready: bool,
    /// Preferred privacy hub for 2-hop routes (`Monero` or `MastercoinShieldedPool`).
    pub preferred_privacy_hub: PaymentRail,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayExecutionPlan {
    pub destination: ClassifiedDestination,
    pub strategy: RouteStrategy,
    pub gas_mode: GasSponsorshipMode,
    pub require_tor_strict: bool,
    pub require_stealth_bucket_split: bool,
    pub estimated_hops: u8,
    pub summary: String,
}

/// Plan a frictionless, non-custodial, privacy-preserving payment execution across any supported rail.
pub fn plan_pay_intent(req: &PayIntentRequest) -> Result<PayExecutionPlan, SwapError> {
    if req.amount_atomic == 0 {
        return Err(SwapError::InvalidProof("payment amount must be > 0".into()));
    }
    if !req.preferred_privacy_hub.is_privacy_native() {
        return Err(SwapError::InvalidProof(
            "preferred_privacy_hub must be a privacy-native rail (Monero or Mastercoin Shielded)"
                .into(),
        ));
    }

    let dest = classify_destination(&req.destination_input)?;

    // Fail-closed cross-network guard: never route mainnet funds to testnet/signet/stagenet or vice versa!
    if dest.network != req.source_network {
        return Err(SwapError::InvalidState(format!(
            "cross-network safety block: source is {} but destination '{}' is {}",
            req.source_network.as_str(),
            dest.normalized_target,
            dest.network.as_str()
        )));
    }

    // Fail-closed Tor requirement for StealthMax
    if req.privacy_level == PrivacyLevel::StealthMax && !req.tor_socks5_ready {
        return Err(SwapError::InvalidState(
            "StealthMax privacy requires an active Tor SOCKS5 proxy (fail-closed clearnet block)"
                .into(),
        ));
    }

    // Determine route strategy
    let same_rail = req.source_rail == dest.rail;
    let both_transparent = !req.source_rail.is_privacy_native() && !dest.is_privacy_native;

    let (strategy, estimated_hops) = if same_rail && req.source_rail.is_privacy_native() {
        (RouteStrategy::DirectPrivateTransfer { rail: dest.rail }, 1)
    } else if both_transparent && req.privacy_level != PrivacyLevel::Standard {
        (
            RouteStrategy::TwoHopPrivacyHub {
                source_rail: req.source_rail,
                privacy_hub: req.preferred_privacy_hub,
                dest_rail: dest.rail,
            },
            2,
        )
    } else if same_rail {
        (RouteStrategy::DirectPublicTransfer { rail: dest.rail }, 1)
    } else {
        (
            RouteStrategy::OneHopAtomicSwap {
                source_rail: req.source_rail,
                dest_rail: dest.rail,
            },
            1,
        )
    };

    // Determine gasless sponsorship mode
    let gas_mode = if req.user_has_zero_native_gas {
        match req.source_rail {
            PaymentRail::BitcoinL1
            | PaymentRail::MastercoinPlonky3Private
            | PaymentRail::MastercoinShieldedPool
            | PaymentRail::MastercoinQsb => GasSponsorshipMode::MastercoinSponsorPsbt {
                fee_asset: req.source_asset_symbol.clone(),
            },
            PaymentRail::Evm => {
                let chain_id = match dest.evm_chain_id {
                    Some(cid) => {
                        let cid_net = match cid {
                            11_155_111 | 421_614 | 84_532 | 11_155_420 | 80_002 | 31_337 => {
                                NetworkClass::Testnet
                            }
                            _ => NetworkClass::Mainnet,
                        };
                        if cid_net != req.source_network {
                            return Err(SwapError::InvalidState(format!(
                                "cross-network paymaster block: chain_id={cid} does not match source network {}",
                                req.source_network.as_str()
                            )));
                        }
                        cid
                    }
                    None => {
                        if req.source_network == NetworkClass::Mainnet {
                            42_161 // Arbitrum One
                        } else {
                            421_614 // Arbitrum Sepolia
                        }
                    }
                };
                GasSponsorshipMode::EvmGaslessPaymaster {
                    chain_id,
                    fee_asset: req.source_asset_symbol.clone(),
                }
            }
            PaymentRail::BitcoinLightning => GasSponsorshipMode::NoneRequired,
            other => {
                return Err(SwapError::InvalidState(format!(
                    "zero-gas sponsorship is not yet supported on source rail '{}' (needs native {})",
                    other.as_str(),
                    other.native_gas_symbol()
                )));
            }
        }
    } else if req.source_rail == PaymentRail::BitcoinLightning {
        GasSponsorshipMode::NoneRequired
    } else {
        GasSponsorshipMode::SelfFundedNativeGas {
            native_gas_asset: req.source_rail.native_gas_symbol().to_string(),
        }
    };

    let require_tor_strict = req.privacy_level == PrivacyLevel::StealthMax || req.tor_socks5_ready;
    let require_stealth_bucket_split = req.privacy_level == PrivacyLevel::StealthMax
        && matches!(
            strategy,
            RouteStrategy::OneHopAtomicSwap { .. } | RouteStrategy::TwoHopPrivacyHub { .. }
        );

    let summary = format!(
        "Pay {} {} ({}) -> {} [{}] via {:?} | gas={:?} | tor_strict={} | stealth_split={}",
        req.amount_atomic,
        req.source_asset_symbol,
        req.source_rail.as_str(),
        dest.normalized_target,
        dest.rail.as_str(),
        strategy,
        gas_mode,
        require_tor_strict,
        require_stealth_bucket_split
    );

    Ok(PayExecutionPlan {
        destination: dest,
        strategy,
        gas_mode,
        require_tor_strict,
        require_stealth_bucket_split,
        estimated_hops,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solana_uri_rejects_zero_burn_and_malformed_decoded_lengths() {
        // 32 zero bytes (System Program / burn address)
        assert!(
            classify_destination("solana:11111111111111111111111111111111").is_err(),
            "32-byte all-zero Solana burn URI must fail closed"
        );
        assert!(
            classify_destination("solana:11111111111111111111111111111111?amount=1.0").is_err(),
            "32-byte all-zero Solana burn URI with query must fail closed"
        );
        // 44 zero bytes (wrong decoded length AND all zero)
        assert!(
            classify_destination(&format!("solana:{}", "1".repeat(44))).is_err(),
            "44-char all-zero Solana URI must fail closed"
        );
        // 32 'z' chars -> decodes to 24 bytes (!= 32)
        assert!(
            classify_destination(&format!("solana:{}", "z".repeat(32))).is_err(),
            "32-char Solana URI decoding to <32 bytes must fail closed"
        );
        // 44 'z' chars -> decodes to 33 bytes (!= 32)
        assert!(
            classify_destination(&format!("solana:{}", "z".repeat(44))).is_err(),
            "44-char Solana URI decoding to >32 bytes must fail closed"
        );
        // Too short
        assert!(
            classify_destination("solana:EPjFWdd5AufqSSqe").is_err(),
            "short Solana URI must fail closed"
        );
    }

    #[test]
    fn solana_uri_accepts_valid_32_byte_non_zero_pubkeys() {
        let usdc_mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
        let d = classify_destination(&format!("solana:{usdc_mint}")).unwrap();
        assert_eq!(d.rail, PaymentRail::Solana);
        assert_eq!(d.network, NetworkClass::Mainnet);
        assert_eq!(d.normalized_target, usdc_mint);
        assert_eq!(d.suggested_asset, "SOL");
        assert_eq!(d.uri_amount_hint, None);

        let with_amt = classify_destination(&format!("solana:{usdc_mint}?amount=2.5")).unwrap();
        assert_eq!(with_amt.rail, PaymentRail::Solana);
        assert_eq!(with_amt.normalized_target, usdc_mint);
        assert_eq!(with_amt.uri_amount_hint.as_deref(), Some("2.5"));

        // 32-char key with 31 leading zero bytes + 0x01 byte -> valid 32-byte non-zero key
        let leading_zero_key = "11111111111111111111111111111112";
        let d_short = classify_destination(&format!("solana:{leading_zero_key}")).unwrap();
        assert_eq!(d_short.rail, PaymentRail::Solana);
        assert_eq!(d_short.normalized_target, leading_zero_key);
    }
}
