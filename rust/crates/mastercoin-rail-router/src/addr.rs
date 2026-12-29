//! Checksum-validating address parsers reused from the workspace where they exist.

use mastercoin_wire::address::Address;
use mastercoin_wire::base58;
use mastercoin_wire::unified_addr::decode_unified_address;

use crate::error::RouterError;
use crate::hash::keccak256;
use crate::rail::Rail;

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const BECH32_CONST: u32 = 1;
const BECH32M_CONST: u32 = 0x2bc8_30a3;
const MONERO_B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const MONERO_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

fn invalid(rail: &Rail, reason: &str) -> RouterError {
    RouterError::InvalidAddress {
        rail: rail.as_str().to_string(),
        reason: reason.to_string(),
    }
}

/// BIP-173 / BIP-350 data charset.
pub fn is_bech32_charset(s: &str) -> bool {
    s.bytes().all(|b| BECH32_CHARSET.contains(&b))
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [
        0x3b6a_57b2,
        0x2650_8e6d,
        0x1ea1_19fa,
        0x3d42_33dd,
        0x2a14_62b3,
    ];
    let mut chk = 1u32;
    for &v in values {
        let b = chk >> 25;
        chk = ((chk & 0x1ff_ffff) << 5) ^ u32::from(v);
        for (i, g) in GEN.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                chk ^= *g;
            }
        }
    }
    chk
}

fn hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(hrp.len() * 2 + 1);
    for b in hrp.bytes() {
        out.push(b >> 5);
    }
    out.push(0);
    for b in hrp.bytes() {
        out.push(b & 31);
    }
    out
}

fn decode_bech32_data(data: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    for b in data.bytes() {
        let idx = BECH32_CHARSET.iter().position(|&c| c == b)?;
        out.push(idx as u8);
    }
    Some(out)
}

fn convert_bits_8_to_5(data: &[u8]) -> Vec<u8> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        out.push(((acc << (5 - bits)) & 31) as u8);
    }
    out
}

fn encode_bech32_const(hrp: &str, payload: &[u8], constant: u32) -> String {
    let data = convert_bits_8_to_5(payload);
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    let poly = bech32_polymod(&values) ^ constant;
    let mut out = String::from(hrp);
    out.push('1');
    for w in data {
        out.push(BECH32_CHARSET[usize::from(w)] as char);
    }
    for i in 0..6 {
        let idx = ((poly >> (5 * (5 - i))) & 31) as usize;
        out.push(BECH32_CHARSET[idx] as char);
    }
    out
}

/// Encode a Bech32 string. Used to build checksum-valid Lightning fixtures.
pub fn encode_bech32(hrp: &str, payload: &[u8]) -> String {
    encode_bech32_const(hrp, payload, BECH32_CONST)
}

/// Encode a Bech32m string. Used to build checksum-valid Aleo fixtures.
pub fn encode_bech32m(hrp: &str, payload: &[u8]) -> String {
    encode_bech32_const(hrp, payload, BECH32M_CONST)
}

/// Verify a Bech32 or Bech32m string (checksum included).
pub fn verify_bech32(addr: &str, expect_bech32m: Option<bool>) -> Result<(), &'static str> {
    if addr.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err("non-printable character");
    }
    let lower = addr.to_ascii_lowercase();
    let upper = addr.to_ascii_uppercase();
    if addr != lower && addr != upper {
        return Err("mixed case");
    }
    let sep = lower.rfind('1').ok_or("missing separator")?;
    if sep == 0 || sep + 7 > lower.len() {
        return Err("separator position");
    }
    let hrp = &lower[..sep];
    let data = decode_bech32_data(&lower[sep + 1..]).ok_or("invalid bech32 charset")?;
    if data.len() <= 6 {
        return Err("empty bech32 payload");
    }
    let mut values = hrp_expand(hrp);
    values.extend_from_slice(&data);
    let poly = bech32_polymod(&values);
    match expect_bech32m {
        Some(true) if poly != BECH32M_CONST => Err("invalid bech32m checksum"),
        Some(false) if poly != BECH32_CONST => Err("invalid bech32 checksum"),
        None if poly != BECH32_CONST && poly != BECH32M_CONST => Err("invalid bech32 checksum"),
        _ => Ok(()),
    }
}

pub fn validate_msc1(value: &str) -> Result<(), RouterError> {
    decode_unified_address(value).map(|_| ()).map_err(|e| {
        invalid(
            &Rail::MastercoinShielded,
            &format!("msc1 checksum/decode failed: {e}"),
        )
    })
}

pub fn validate_btc(value: &str) -> Result<(), RouterError> {
    let parsed = Address::parse(value).map_err(|e| {
        invalid(
            &Rail::BitcoinL1,
            &format!("BTC checksum/decode failed: {e}"),
        )
    })?;
    match parsed.network {
        mastercoin_wire::address::Network::Mainnet => Ok(()),
        _ => Err(invalid(&Rail::BitcoinL1, "BTC address is not mainnet")),
    }
}

fn lightning_hrp_ok(hrp: &str) -> bool {
    if hrp == "lnurl" || hrp == "lnbc" {
        return true;
    }
    let Some(rest) = hrp.strip_prefix("lnbc") else {
        return false;
    };
    let bytes = rest.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 {
        return false;
    }
    i == bytes.len() || (i + 1 == bytes.len() && matches!(bytes[i], b'm' | b'u' | b'n' | b'p'))
}

pub fn validate_lightning(value: &str) -> Result<(), RouterError> {
    let rail = Rail::BitcoinLightning;
    let lower = value.to_ascii_lowercase();
    let sep = lower
        .rfind('1')
        .ok_or_else(|| invalid(&rail, "Lightning Bech32 separator missing"))?;
    if !lightning_hrp_ok(&lower[..sep]) {
        return Err(invalid(
            &rail,
            "expected mainnet BOLT11 lnbc or lnurl HRP",
        ));
    }
    verify_bech32(value, Some(false)).map_err(|e| invalid(&rail, e))
}

fn convert_bits_5_to_8(data: &[u8]) -> Option<Vec<u8>> {
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::new();
    for &v in data {
        if v > 31 {
            return None;
        }
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits >= 5 || ((acc << (8 - bits)) & 0xff) != 0 {
        return None;
    }
    Some(out)
}

fn monero_b58_index(c: u8) -> Option<u8> {
    MONERO_B58.iter().position(|&x| x == c).map(|i| i as u8)
}

fn decode_monero_block(chars: &str, out_len: usize) -> Option<Vec<u8>> {
    if chars.len() != MONERO_BLOCK_SIZES[out_len] {
        return None;
    }
    let mut num = 0u64;
    for c in chars.bytes() {
        let idx = monero_b58_index(c)?;
        num = num.checked_mul(58)?.checked_add(u64::from(idx))?;
    }
    let mut raw = vec![0u8; out_len];
    for i in (0..out_len).rev() {
        raw[i] = (num & 0xff) as u8;
        num >>= 8;
    }
    if num != 0 {
        return None;
    }
    Some(raw)
}

fn decode_monero_base58(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = s;
    while rest.len() > 11 {
        let (block, tail) = rest.split_at(11);
        out.extend(decode_monero_block(block, 8)?);
        rest = tail;
    }
    let last_len = match rest.len() {
        2 => 1,
        3 => 2,
        5 => 3,
        6 => 4,
        7 => 5,
        9 => 6,
        10 => 7,
        11 => 8,
        _ => return None,
    };
    out.extend(decode_monero_block(rest, last_len)?);
    Some(out)
}

fn encode_monero_block(block: &[u8]) -> String {
    let out_len = MONERO_BLOCK_SIZES[block.len()];
    let mut num = 0u64;
    for &b in block {
        num = (num << 8) | u64::from(b);
    }
    let mut chars = vec![b'1'; out_len];
    let mut i = out_len;
    while num > 0 {
        i -= 1;
        chars[i] = MONERO_B58[(num % 58) as usize];
        num /= 58;
    }
    String::from_utf8(chars).unwrap_or_default()
}

/// Encode a checksum-valid Monero address. Used by tests and fixture builders.
pub fn encode_monero_address(prefix: u8, spend: &[u8; 32], view: &[u8; 32]) -> String {
    let mut payload = [0u8; 69];
    payload[0] = prefix;
    payload[1..33].copy_from_slice(spend);
    payload[33..65].copy_from_slice(view);
    let checksum = keccak256(&payload[0..65]);
    payload[65..69].copy_from_slice(&checksum[0..4]);
    let mut out = String::new();
    for chunk in payload.chunks(8) {
        out.push_str(&encode_monero_block(chunk));
    }
    out
}

pub fn validate_xmr(value: &str) -> Result<(), RouterError> {
    let rail = Rail::Monero;
    let decoded =
        decode_monero_base58(value).ok_or_else(|| invalid(&rail, "Monero Base58 decode failed"))?;
    let (payload, expect_len, prefix_ok): (&[u8], usize, fn(u8) -> bool) = match value.len() {
        95 => (
            decoded.as_slice(),
            69,
            |p| matches!(p, 0x12 | 0x2a), // mainnet standard or subaddress
        ),
        106 => (
            decoded.as_slice(),
            77,
            |p| p == 0x13, // mainnet integrated
        ),
        _ => {
            return Err(invalid(
                &rail,
                "Monero address length must be 95, or 106 for integrated",
            ))
        }
    };
    if decoded.len() != expect_len {
        return Err(invalid(&rail, "Monero decoded length mismatch"));
    }
    let prefix = decoded[0];
    if !prefix_ok(prefix) {
        return Err(invalid(
            &rail,
            "Monero prefix is not a mainnet standard, subaddress, or integrated address",
        ));
    }
    if value.len() == 106 && value.as_bytes().first() == Some(&b'8') {
        return Err(invalid(
            &rail,
            "106-char Monero addresses are integrated (prefix 4), not subaddresses",
        ));
    }
    let checksum = keccak256(&decoded[..decoded.len() - 4]);
    if decoded[decoded.len() - 4..] != checksum[0..4] {
        return Err(invalid(&rail, "Monero checksum mismatch"));
    }
    let _ = payload;
    Ok(())
}

pub fn validate_solana(value: &str) -> Result<(), RouterError> {
    let rail = Rail::Solana;
    let decoded =
        base58::decode(value).map_err(|_| invalid(&rail, "Solana Base58 decode failed"))?;
    if decoded.len() != 32 {
        return Err(invalid(&rail, "Solana address must decode to 32 bytes"));
    }
    Ok(())
}

pub fn validate_aleo(value: &str) -> Result<(), RouterError> {
    let rail = Rail::Aleo;
    let lower = value.to_ascii_lowercase();
    if !lower.starts_with("aleo1") {
        return Err(invalid(&rail, "expected aleo1 prefix"));
    }
    verify_bech32(value, Some(true)).map_err(|e| invalid(&rail, e))?;
    let sep = lower
        .rfind('1')
        .ok_or_else(|| invalid(&rail, "aleo1 separator missing"))?;
    let words = decode_bech32_data(&lower[sep + 1..])
        .ok_or_else(|| invalid(&rail, "aleo1 payload is not Bech32 charset"))?;
    if words.len() < 6 {
        return Err(invalid(&rail, "aleo1 payload missing checksum"));
    }
    let payload = convert_bits_5_to_8(&words[..words.len() - 6])
        .ok_or_else(|| invalid(&rail, "aleo1 payload padding is invalid"))?;
    if payload.len() != 32 {
        return Err(invalid(&rail, "aleo1 payload must decode to 32 bytes"));
    }
    Ok(())
}
