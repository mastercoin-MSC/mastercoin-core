//! CLI helpers for dual-signed Proof-of-Reserve and 72-byte `MCPR1` L1 anchors.

use std::time::{SystemTime, UNIX_EPOCH};

use mastercoin_tx::SecretKey;
use mastercoin_wire::hex;

use mastercoin_issuer::proof_of_reserve::{ReserveAttestation, ReserveClaim, ReserveL1Anchor};

/// Parsed Proof-of-Reserve claim fields collected from CLI flags.
#[derive(Debug, Clone, Default)]
pub struct PorCliFields {
    pub network_tag: Option<String>,
    pub property_id: Option<u32>,
    pub epoch: Option<u64>,
    pub l1_circulating_atomic: Option<u64>,
    pub l2_shielded_locked_atomic: Option<u64>,
    pub offchain_reserves_atomic: Option<u64>,
    pub issuer_wif: Option<String>,
    pub auditor_wif: Option<String>,
    pub report_sha256: Option<[u8; 32]>,
    pub attestation_uri_sha256: Option<[u8; 32]>,
    pub timestamp_unix: Option<u64>,
    pub expiry_unix: Option<u64>,
    pub now_unix: Option<u64>,
    pub mcpr1_hex: Option<String>,
}

impl Drop for PorCliFields {
    fn drop(&mut self) {
        scrub_opt_secret(&mut self.issuer_wif);
        scrub_opt_secret(&mut self.auditor_wif);
    }
}

fn scrub_opt_secret(value: &mut Option<String>) {
    if let Some(ref mut s) = value {
        // SAFETY: writing ASCII zeroes preserves valid UTF-8 and scrubs the WIF.
        unsafe {
            for b in s.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        s.clear();
    }
}

pub fn unix_now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock is before Unix epoch".to_string())
}

pub fn parse_hex32(flag: &str, raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "{flag} must be exactly 64 hex characters (32 bytes)"
        ));
    }
    let decoded = hex::decode(trimmed).map_err(|_| format!("{flag} is not valid hexadecimal"))?;
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&decoded);
    Ok(arr)
}

fn require_wif(flag: &str, wif: Option<&str>) -> Result<SecretKey, String> {
    let raw = wif.ok_or_else(|| format!("{flag} is required"))?;
    SecretKey::from_wif(raw).map_err(|e| format!("{flag}: {e}"))
}

/// Build and dual-sign a [`ReserveClaim`] from CLI fields.
pub fn sign_claim_from_fields(fields: &PorCliFields) -> Result<ReserveAttestation, String> {
    let issuer_sk = require_wif("--issuer-wif", fields.issuer_wif.as_deref())?;
    let auditor_sk = require_wif("--auditor-wif", fields.auditor_wif.as_deref())?;
    let claim = ReserveClaim {
        network_tag: fields
            .network_tag
            .clone()
            .ok_or("--network-tag is required")?,
        property_id: fields.property_id.ok_or("--property is required")?,
        epoch: fields.epoch.ok_or("--epoch is required")?,
        l1_circulating_atomic: fields
            .l1_circulating_atomic
            .ok_or("--l1-circulating is required")?,
        l2_shielded_locked_atomic: fields.l2_shielded_locked_atomic.unwrap_or(0),
        offchain_reserves_atomic: fields
            .offchain_reserves_atomic
            .ok_or("--offchain-reserves is required")?,
        issuer_pubkey: issuer_sk.xonly_pubkey(),
        auditor_pubkey: auditor_sk.xonly_pubkey(),
        report_sha256: fields.report_sha256.ok_or("--report-sha256 is required")?,
        attestation_uri_sha256: fields.attestation_uri_sha256.unwrap_or([0u8; 32]),
        timestamp_unix: fields.timestamp_unix.ok_or("--timestamp is required")?,
        expiry_unix: fields.expiry_unix.ok_or("--expiry is required")?,
    };
    claim.sign_dual(&issuer_sk, &auditor_sk)
}

pub fn verify_now(fields: &PorCliFields) -> Result<u64, String> {
    match fields.now_unix {
        Some(n) => Ok(n),
        None => unix_now(),
    }
}

/// Decode a 72-byte `MCPR1` payload (hex) into canonical JSON.
pub fn decode_mcpr1_json(raw_hex: &str) -> Result<String, String> {
    let bytes = hex::decode(raw_hex.trim()).map_err(|_| "--mcpr1-hex is not valid hexadecimal")?;
    let anchor = ReserveL1Anchor::decode(&bytes)?;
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

/// Cross-check a decoded `MCPR1` payload against a freshly dual-signed claim.
pub fn verify_mcpr1_against_fields(fields: &PorCliFields) -> Result<String, String> {
    let raw_hex = fields
        .mcpr1_hex
        .as_deref()
        .ok_or("--mcpr1-hex is required")?;
    let bytes = hex::decode(raw_hex.trim()).map_err(|_| "--mcpr1-hex is not valid hexadecimal")?;
    let anchor = ReserveL1Anchor::decode(&bytes)?;
    let att = sign_claim_from_fields(fields)?;
    let now = verify_now(fields)?;
    anchor.verify_matches_attestation(&att, now)?;
    Ok(format!(
        "{{\"ok\":true,\"property_id\":{},\"epoch\":{},\"attestation_digest\":\"{}\",\"now_unix\":{}}}",
        anchor.property_id,
        anchor.epoch,
        hex::encode(&anchor.attestation_digest),
        now
    ))
}

/// Canonical JSON for a dual-signed attestation, including the `MCPR1` hex.
pub fn attestation_json(att: &ReserveAttestation) -> Result<String, String> {
    att.to_json()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::hash::sha256;
    use mastercoin_wire::Network;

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
            report_sha256: Some(sha256(b"pilot-report")),
            attestation_uri_sha256: Some([0u8; 32]),
            timestamp_unix: Some(1_767_000_000),
            expiry_unix: Some(1_767_086_400),
            now_unix: Some(1_767_000_030),
            mcpr1_hex: None,
        }
    }

    #[test]
    fn por_cli_dual_sign_decode_and_verify_roundtrip() {
        let mut fields = sample_fields();
        let att = sign_claim_from_fields(&fields).expect("dual sign");
        let json = attestation_json(&att).unwrap();
        assert!(json.contains("\"reserve_ratio_bps\":10500"));
        let anchor = att.to_l1_anchor().unwrap();
        let hex_anchor = hex::encode(&anchor.encode().unwrap());
        fields.mcpr1_hex = Some(hex_anchor.clone());
        let decoded = decode_mcpr1_json(&hex_anchor).unwrap();
        assert!(decoded.contains("\"property_id\":3"));
        assert!(decoded.contains("\"reserve_surplus_atomic\":50000000"));
        let verified = verify_mcpr1_against_fields(&fields).unwrap();
        assert!(verified.contains("\"ok\":true"));
    }

    #[test]
    fn por_cli_rejects_self_audit_insolvency_and_bad_hex() {
        let mut self_audit = sample_fields();
        self_audit.auditor_wif = self_audit.issuer_wif.clone();
        assert!(sign_claim_from_fields(&self_audit).is_err());

        let mut insolvent = sample_fields();
        insolvent.offchain_reserves_atomic = Some(1);
        assert!(sign_claim_from_fields(&insolvent).is_err());

        assert!(parse_hex32("--report-sha256", "abcd").is_err());
        assert!(decode_mcpr1_json("00").is_err());
    }
}
