//! Cold Storage & Dead-Easy Backup Engine for `mastercoin-wasm`:
//!   1. Information-theoretic M-of-N Shamir Secret Sharing over GF(256) (AES polynomial 0x11b)
//!      with constant-time arithmetic, SHA-256 checksummed `mscshare1-...` shares, and
//!      volatile zeroization of polynomial coefficients.
//!   2. Dry-run encrypted `MCW1` backup verification (`verify_mcw_backup_impl`) so users can
//!      prove their backup file + passphrase decrypts to their exact address without touching
//!      or overwriting any live browser wallet session.
//!
//! Zero external `crates.io` dependencies (`std` + workspace crates only).

use std::collections::BTreeSet;

use mastercoin_shielded::sha256::sha256;
use mastercoin_shielded::wallet_daemon::ShieldedWallet;
use mastercoin_shielded::wallet_store::{decrypt_wallet_bytes, seed_fingerprint_hex};
use mastercoin_wire::hex::{decode as hex_decode, encode as hex_encode};

use crate::{json_escape, json_opt_str, json_opt_str_array, json_opt_u64};

const SHARE_PREFIX: &str = "mscshare1";
const MAX_SECRET_BYTES: usize = 512;
const MAX_SHARES: u8 = 15;

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Constant-time multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1 (0x11b).
fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1b & hi);
        b >>= 1;
    }
    p
}

/// Constant-time multiplicative inverse in GF(2^8) via a^254 (Fermat's Little Theorem).
fn gf256_inv(a: u8) -> Result<u8, String> {
    if a == 0 {
        return Err("GF(256) division by zero".to_string());
    }
    // 254 = 0b1111_1110 = 2 + 4 + 8 + 16 + 32 + 64 + 128
    let mut res: u8 = 1;
    let mut base = a;
    let mut exp: u8 = 254;
    for _ in 0..8 {
        if (exp & 1) != 0 {
            res = gf256_mul(res, base);
        }
        base = gf256_mul(base, base);
        exp >>= 1;
    }
    Ok(res)
}

fn share_checksum(threshold: u8, total: u8, index: u8, payload: &[u8]) -> [u8; 4] {
    let mut pre = Vec::with_capacity(28 + payload.len());
    pre.extend_from_slice(b"mastercoin-share-chk-v1");
    pre.push(threshold);
    pre.push(total);
    pre.push(index);
    pre.extend_from_slice(payload);
    let h = sha256(&pre);
    [h[0], h[1], h[2], h[3]]
}

fn encode_share(threshold: u8, total: u8, index: u8, payload: &[u8]) -> String {
    let chk = share_checksum(threshold, total, index, payload);
    format!(
        "{SHARE_PREFIX}-{threshold}-{total}-{index}-{}-{}",
        hex_encode(payload),
        hex_encode(&chk)
    )
}

struct ParsedShare {
    threshold: u8,
    total: u8,
    index: u8,
    payload: Vec<u8>,
}

impl Drop for ParsedShare {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.payload);
    }
}

fn decode_share(s: &str) -> Result<ParsedShare, String> {
    let parts: Vec<&str> = s.trim().split('-').collect();
    if parts.len() != 6 || parts[0] != SHARE_PREFIX {
        return Err(
            "invalid share format (expected mscshare1-<threshold>-<total>-<index>-<hex>-<chk8>)"
                .to_string(),
        );
    }
    let threshold = parts[1]
        .parse::<u8>()
        .map_err(|_| "invalid share threshold".to_string())?;
    let total = parts[2]
        .parse::<u8>()
        .map_err(|_| "invalid share total".to_string())?;
    let index = parts[3]
        .parse::<u8>()
        .map_err(|_| "invalid share index".to_string())?;
    if threshold < 2 || threshold > total || total > MAX_SHARES {
        return Err("share threshold/total out of valid range (2 <= t <= n <= 15)".to_string());
    }
    if index == 0 || index > total {
        return Err("share index must be in 1..=total".to_string());
    }
    let payload = hex_decode(parts[4]).map_err(|_| "invalid share payload hex".to_string())?;
    if payload.is_empty() || payload.len() > MAX_SECRET_BYTES {
        return Err("share payload length out of range".to_string());
    }
    let chk_raw = hex_decode(parts[5]).map_err(|_| "invalid share checksum hex".to_string())?;
    if chk_raw.len() != 4 {
        return Err("share checksum must be 8 hex chars".to_string());
    }
    let expected = share_checksum(threshold, total, index, &payload);
    if chk_raw.as_slice() != expected {
        return Err(format!(
            "checksum mismatch on share #{index} — check for a typo"
        ));
    }
    Ok(ParsedShare {
        threshold,
        total,
        index,
        payload,
    })
}

fn derive_coeff(random_seed: &[u8; 32], byte_pos: usize, degree: u8) -> u8 {
    let mut pre = Vec::with_capacity(64);
    pre.extend_from_slice(b"mastercoin-shamir-coeff-v1");
    pre.extend_from_slice(random_seed);
    pre.extend_from_slice(&(byte_pos as u32).to_be_bytes());
    pre.push(degree);
    let h = sha256(&pre);
    zeroize_bytes(&mut pre);
    h[0]
}

/// Split a UTF-8 secret (e.g. 24-word mnemonic or `mscseed1...`) into M-of-N Shamir shares.
pub fn split_shares_impl(params_json: &str) -> Result<String, String> {
    let secret = json_opt_str(params_json, "secret")?
        .ok_or_else(|| "missing 'secret'".to_string())?;
    let secret = secret.trim();
    if secret.is_empty() || secret.len() > MAX_SECRET_BYTES {
        return Err(format!(
            "secret must be 1..={MAX_SECRET_BYTES} UTF-8 bytes"
        ));
    }

    let t_u64 = json_opt_u64(params_json, "threshold")?.unwrap_or(2);
    let n_u64 = json_opt_u64(params_json, "total")?.unwrap_or(3);
    let threshold = u8::try_from(t_u64).map_err(|_| "threshold out of u8 range".to_string())?;
    let total = u8::try_from(n_u64).map_err(|_| "total out of u8 range".to_string())?;
    if threshold < 2 || threshold > total || total > MAX_SHARES {
        return Err(format!(
            "require 2 <= threshold <= total <= {MAX_SHARES} (got {threshold}-of-{total})"
        ));
    }

    let rand_hex = json_opt_str(params_json, "random_hex")?
        .ok_or_else(|| "missing 64-hex 'random_hex' CSPRNG seed".to_string())?;
    let rand_raw = hex_decode(rand_hex.trim()).map_err(|_| "invalid 'random_hex'".to_string())?;
    if rand_raw.len() != 32 {
        return Err("random_hex must be 32 bytes (64 hex chars)".to_string());
    }
    let mut random_seed = [0u8; 32];
    random_seed.copy_from_slice(&rand_raw);
    if random_seed == [0u8; 32] {
        return Err("random_hex cannot be all-zero".to_string());
    }

    let secret_bytes = secret.as_bytes();
    let mut share_bufs: Vec<Vec<u8>> = (0..total)
        .map(|_| Vec::with_capacity(secret_bytes.len()))
        .collect();

    for (pos, &s_byte) in secret_bytes.iter().enumerate() {
        let mut coeffs = Vec::with_capacity(threshold as usize);
        coeffs.push(s_byte);
        for d in 1..threshold {
            coeffs.push(derive_coeff(&random_seed, pos, d));
        }
        for idx in 1..=total {
            // Horner's method in GF(256): eval poly at x = idx
            let mut acc: u8 = 0;
            for &c in coeffs.iter().rev() {
                acc = gf256_mul(acc, idx) ^ c;
            }
            share_bufs[(idx - 1) as usize].push(acc);
        }
        zeroize_bytes(&mut coeffs);
    }
    zeroize_bytes(&mut random_seed);

    let mut shares_json = String::from("[");
    for (i, mut buf) in share_bufs.into_iter().enumerate() {
        if i > 0 {
            shares_json.push(',');
        }
        let encoded = encode_share(threshold, total, (i + 1) as u8, &buf);
        zeroize_bytes(&mut buf);
        shares_json.push('"');
        shares_json.push_str(&json_escape(&encoded));
        shares_json.push('"');
    }
    shares_json.push(']');

    Ok(format!(
        "{{\"ok\":true,\"threshold\":{threshold},\"total\":{total},\"secret_len\":{},\"shares\":{shares_json}}}",
        secret_bytes.len()
    ))
}

/// Reconstruct the original UTF-8 secret from M or more valid `mscshare1-...` shares.
pub fn combine_shares_impl(params_json: &str) -> Result<String, String> {
    let raw_shares = json_opt_str_array(params_json, "shares")?
        .ok_or_else(|| "missing 'shares' array".to_string())?;
    if raw_shares.len() < 2 || raw_shares.len() > MAX_SHARES as usize {
        return Err("provide between 2 and 15 shares".to_string());
    }

    let mut parsed = Vec::with_capacity(raw_shares.len());
    let mut seen_idx = BTreeSet::new();
    for s in &raw_shares {
        let p = decode_share(s)?;
        if !seen_idx.insert(p.index) {
            return Err(format!("duplicate share index #{}", p.index));
        }
        parsed.push(p);
    }

    let threshold = parsed[0].threshold;
    let total = parsed[0].total;
    let secret_len = parsed[0].payload.len();
    for p in &parsed[1..] {
        if p.threshold != threshold || p.total != total {
            return Err("shares do not belong to the same M-of-N threshold scheme".to_string());
        }
        if p.payload.len() != secret_len {
            return Err("shares have mismatched payload lengths".to_string());
        }
    }
    if parsed.len() < threshold as usize {
        return Err(format!(
            "need at least {threshold} shares to reconstruct (got {})",
            parsed.len()
        ));
    }

    let used = &parsed[..threshold as usize];
    let mut recovered = vec![0u8; secret_len];

    // Precompute Lagrange basis weights L_j(0) in GF(256).
    let weights = lagrange_weights_at(used, 0)?;

    for pos in 0..secret_len {
        let mut val: u8 = 0;
        for (j, sj) in used.iter().enumerate() {
            val ^= gf256_mul(sj.payload[pos], weights[j]);
        }
        recovered[pos] = val;
    }

    // If caller supplied more than `threshold` shares, cross-check every extra share
    // against the reconstructed polynomial so a valid-checksummed share from a different
    // backup fails loudly instead of being silently ignored.
    for extra in &parsed[threshold as usize..] {
        let extra_weights = lagrange_weights_at(used, extra.index)?;
        for pos in 0..secret_len {
            let mut expected: u8 = 0;
            for (j, sj) in used.iter().enumerate() {
                expected ^= gf256_mul(sj.payload[pos], extra_weights[j]);
            }
            if expected != extra.payload[pos] {
                zeroize_bytes(&mut recovered);
                return Err(format!(
                    "share #{} is inconsistent with the other shares — shares may belong to different backups",
                    extra.index
                ));
            }
        }
    }

    let secret_str = String::from_utf8(recovered.clone())
        .map_err(|_| "reconstructed bytes are not valid UTF-8 — shares may be from different backups".to_string())?;
    zeroize_bytes(&mut recovered);

    Ok(format!(
        "{{\"ok\":true,\"threshold\":{threshold},\"total\":{total},\"shares_used\":{},\"secret\":\"{}\"}}",
        used.len(),
        json_escape(&secret_str)
    ))
}

fn lagrange_weights_at(used: &[ParsedShare], x_eval: u8) -> Result<Vec<u8>, String> {
    // L_j(x_eval) = prod_{m != j} (x_eval ^ x_m) / (x_j ^ x_m) in GF(256) (add == sub == XOR).
    let mut weights = Vec::with_capacity(used.len());
    for (j, sj) in used.iter().enumerate() {
        let mut num: u8 = 1;
        let mut den: u8 = 1;
        for (m, sm) in used.iter().enumerate() {
            if m == j {
                continue;
            }
            num = gf256_mul(num, x_eval ^ sm.index);
            den = gf256_mul(den, sj.index ^ sm.index);
        }
        let w = gf256_mul(num, gf256_inv(den)?);
        weights.push(w);
    }
    Ok(weights)
}

fn decode_b64_mcw(input: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return Err("invalid base64 MCW1 backup".to_string());
    }
    if (clean.len() / 4) * 3 > max_bytes + 3 {
        return Err("MCW1 backup exceeds maximum size".to_string());
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks_exact(4) {
        let a = val(chunk[0]).ok_or_else(|| "invalid base64 char".to_string())?;
        let b = val(chunk[1]).ok_or_else(|| "invalid base64 char".to_string())?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).ok_or_else(|| "invalid base64 char".to_string())?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).ok_or_else(|| "invalid base64 char".to_string())?;
                out.push((c << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err("malformed base64 padding".to_string());
        }
    }
    Ok(out)
}

/// Dry-run verify an encrypted `MCW1` backup file + passphrase without modifying any live wallet.
pub fn verify_mcw_backup_impl(params_json: &str) -> Result<String, String> {
    let mcw_b64 = json_opt_str(params_json, "mcw_base64")?
        .ok_or_else(|| "missing 'mcw_base64'".to_string())?;
    let passphrase = json_opt_str(params_json, "passphrase")?
        .ok_or_else(|| "missing 'passphrase'".to_string())?;
    if passphrase.is_empty() {
        return Err("passphrase cannot be empty".to_string());
    }
    let expected_addr = json_opt_str(params_json, "expected_address")?;

    let mut raw = decode_b64_mcw(&mcw_b64, 65_536)?;
    let stored = decrypt_wallet_bytes(&raw, passphrase.as_str());
    zeroize_bytes(&mut raw);
    let stored = stored.map_err(|e| {
        format!("MCW1 backup verification failed (wrong passphrase or corrupted file): {e}")
    })?;

    let wallet = ShieldedWallet::from_seed(stored.seed.as_bytes(), stored.pool_addr.clone());
    let addr = wallet.address().encode_unified()?;
    let fp = seed_fingerprint_hex(stored.seed.as_bytes());

    let matches_expected = match expected_addr.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(exp) => exp == addr,
        None => true,
    };

    Ok(format!(
        "{{\"ok\":true,\"verified\":true,\"address\":\"{}\",\"wallet_id\":\"{}\",\"matches_expected\":{matches_expected}}}",
        json_escape(&addr),
        fp
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shamir_2_of_3_and_3_of_5_roundtrip_and_checksum_guards() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let rand_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

        let split = split_shares_impl(&format!(
            r#"{{"secret":"{mnemonic}","threshold":2,"total":3,"random_hex":"{rand_hex}"}}"#
        ))
        .expect("split 2-of-3");
        let shares = json_opt_str_array(&split, "shares").unwrap().unwrap();
        assert_eq!(shares.len(), 3);
        assert!(shares[0].starts_with("mscshare1-2-3-1-"));

        // Any 2-of-3 subset reconstructs identically!
        for pair in [(&shares[0], &shares[1]), (&shares[0], &shares[2]), (&shares[1], &shares[2])] {
            let comb = combine_shares_impl(&format!(
                r#"{{"shares":["{}","{}"]}}"#,
                pair.0, pair.1
            ))
            .expect("combine 2-of-3");
            let recovered = json_opt_str(&comb, "secret").unwrap().unwrap();
            assert_eq!(recovered, mnemonic);
        }

        // Typo in share checksum MUST fail closed!
        let mut tampered = shares[0].clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == '0' { '1' } else { '0' });
        let err = combine_shares_impl(&format!(
            r#"{{"shares":["{}","{}"]}}"#,
            tampered, shares[1]
        ))
        .unwrap_err();
        assert!(err.contains("checksum mismatch"), "got: {err}");

        // Duplicate share index MUST fail closed!
        let dup_err = combine_shares_impl(&format!(
            r#"{{"shares":["{}","{}"]}}"#,
            shares[0], shares[0]
        ))
        .unwrap_err();
        assert!(dup_err.contains("duplicate"), "got: {dup_err}");

        // All-zero random_hex MUST be rejected!
        let zero_err = split_shares_impl(&format!(
            r#"{{"secret":"{mnemonic}","threshold":2,"total":3,"random_hex":"{}"}}"#,
            "00".repeat(32)
        ))
        .unwrap_err();
        assert!(zero_err.contains("all-zero"), "got: {zero_err}");
    }

    #[test]
    fn inconsistent_extra_share_fails_closed() {
        let secret_a = "alpha beta gamma delta";
        let secret_b = "ALPHA BETA GAMMA DELTA";

        let split_a = split_shares_impl(&format!(
            r#"{{"secret":"{secret_a}","threshold":2,"total":3,"random_hex":"{}"}}"#,
            "aa".repeat(32)
        ))
        .expect("split A");
        let split_b = split_shares_impl(&format!(
            r#"{{"secret":"{secret_b}","threshold":2,"total":3,"random_hex":"{}"}}"#,
            "bb".repeat(32)
        ))
        .expect("split B");
        let shares_a = json_opt_str_array(&split_a, "shares").unwrap().unwrap();
        let shares_b = json_opt_str_array(&split_b, "shares").unwrap().unwrap();

        // All 3 consistent shares of A succeed.
        let ok = combine_shares_impl(&format!(
            r#"{{"shares":["{}","{}","{}"]}}"#,
            shares_a[0], shares_a[1], shares_a[2]
        ))
        .expect("combine all 3 consistent shares");
        assert_eq!(json_opt_str(&ok, "secret").unwrap().unwrap(), secret_a);

        // Two shares from A + one valid-checksum share from B MUST fail closed.
        let err = combine_shares_impl(&format!(
            r#"{{"shares":["{}","{}","{}"]}}"#,
            shares_a[0], shares_a[1], shares_b[2]
        ))
        .unwrap_err();
        assert!(err.contains("inconsistent"), "got: {err}");
    }
}
