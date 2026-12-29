//! Non-security brand loyalty / perks pass.

use std::collections::BTreeSet;

use mastercoin_tx::SecretKey;
use mastercoin_wire::ductor_anchor::{ductor_profile_digest, DuctorL1Anchor};

use crate::crypto::{
    hex_decode, hex_encode, parse_hex_fixed, push_lp_str, sign_digest, validate_id,
    validate_pubkey, vault_tagged_hash, verify_digest, DCAN_PROFILE, MAX_LOYALTY_QUOTA,
    TAG_LOYALTY_PASS, TAG_PERK_REDEEM,
};
use crate::error::{RecordVaultError, Result};
use crate::json::{json_escape, Json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoyaltyPass {
    pub pass_id: [u8; 32],
    pub issuer_pubkey: [u8; 33],
    pub holder_address: String,
    pub vault_commitment: [u8; 32],
    pub perk_id: String,
    pub quota: u32,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub anchor_payload: Option<Vec<u8>>,
    pub signature_der: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerkRedemption {
    pub pass_id: [u8; 32],
    pub perk_id: String,
    pub holder_address: String,
    pub redemption_index: u32,
    pub nullifier: [u8; 32],
}

fn validate_holder_address(addr: &str) -> Result<()> {
    if addr.len() < 14 || addr.len() > 90 {
        return Err(RecordVaultError::InvalidInput(
            "holder_address length must be 14..=90".into(),
        ));
    }
    if !addr.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(RecordVaultError::InvalidInput(
            "holder_address must be alphanumeric".into(),
        ));
    }
    Ok(())
}

impl LoyaltyPass {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&self.pass_id);
        b.extend_from_slice(&self.issuer_pubkey);
        push_lp_str(&mut b, &self.holder_address);
        b.extend_from_slice(&self.vault_commitment);
        push_lp_str(&mut b, &self.perk_id);
        b.extend_from_slice(&self.quota.to_be_bytes());
        b.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        b.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        match &self.anchor_payload {
            Some(p) => {
                b.push(1);
                b.extend_from_slice(p);
            }
            None => b.push(0),
        }
        b
    }
}

pub fn issue_loyalty_pass(
    issuer_sk: &SecretKey,
    holder_address: &str,
    vault_commitment: [u8; 32],
    perk_id: &str,
    quota: u32,
    issued_at_unix: u64,
    expires_at_unix: u64,
    pass_entropy: &[u8; 32],
    anchor_payload: Option<Vec<u8>>,
) -> Result<LoyaltyPass> {
    validate_holder_address(holder_address)?;
    validate_id("perk_id", perk_id, 64)?;
    if quota == 0 || quota > MAX_LOYALTY_QUOTA {
        return Err(RecordVaultError::InvalidInput(format!(
            "quota must be 1..={MAX_LOYALTY_QUOTA}"
        )));
    }
    if issued_at_unix == 0 {
        return Err(RecordVaultError::InvalidInput(
            "issued_at_unix must be >= 1".into(),
        ));
    }
    if expires_at_unix != 0 && expires_at_unix <= issued_at_unix {
        return Err(RecordVaultError::InvalidInput(
            "expires_at_unix must be 0 or greater than issued_at_unix".into(),
        ));
    }
    if vault_commitment.iter().all(|&b| b == 0) {
        return Err(RecordVaultError::InvalidInput(
            "vault_commitment must not be all zero".into(),
        ));
    }
    if let Some(payload) = &anchor_payload {
        let anchor = DuctorL1Anchor::decode(payload)
            .map_err(|e| RecordVaultError::InvalidInput(e.to_string()))?;
        if anchor.profile_digest != ductor_profile_digest(DCAN_PROFILE) {
            return Err(RecordVaultError::InvalidInput(
                "loyalty DCAN profile_digest mismatch".into(),
            ));
        }
    }
    let issuer_pubkey = issuer_sk.compressed_pubkey();
    let mut id_in = Vec::new();
    id_in.extend_from_slice(pass_entropy);
    id_in.extend_from_slice(&issuer_pubkey);
    push_lp_str(&mut id_in, holder_address);
    push_lp_str(&mut id_in, perk_id);
    let pass_id = vault_tagged_hash(TAG_LOYALTY_PASS, &id_in);
    let mut pass = LoyaltyPass {
        pass_id,
        issuer_pubkey,
        holder_address: holder_address.to_string(),
        vault_commitment,
        perk_id: perk_id.to_string(),
        quota,
        issued_at_unix,
        expires_at_unix,
        anchor_payload,
        signature_der: Vec::new(),
    };
    pass.signature_der = sign_digest(issuer_sk, TAG_LOYALTY_PASS, &pass.canonical_payload());
    Ok(pass)
}

pub fn verify_loyalty_pass(
    pass: &LoyaltyPass,
    expected_issuer: &[u8; 33],
    expected_holder: Option<&str>,
    now_unix: u64,
) -> Result<()> {
    if now_unix == 0 {
        return Err(RecordVaultError::InvalidInput(
            "now_unix must be >= 1".into(),
        ));
    }
    validate_pubkey(expected_issuer, "expected_issuer")?;
    validate_holder_address(&pass.holder_address)?;
    validate_id("perk_id", &pass.perk_id, 64)?;
    validate_pubkey(&pass.issuer_pubkey, "issuer_pubkey")?;
    if pass.quota == 0 || pass.quota > MAX_LOYALTY_QUOTA {
        return Err(RecordVaultError::InvalidInput(
            "invalid loyalty quota".into(),
        ));
    }
    if expected_issuer != &pass.issuer_pubkey {
        return Err(RecordVaultError::InvalidSignature(
            "loyalty pass issuer_pubkey mismatch".into(),
        ));
    }
    if let Some(holder) = expected_holder {
        if holder != pass.holder_address {
            return Err(RecordVaultError::InvalidInput(
                "loyalty pass holder_address mismatch".into(),
            ));
        }
    }
    verify_digest(
        &pass.issuer_pubkey,
        TAG_LOYALTY_PASS,
        &pass.canonical_payload(),
        &pass.signature_der,
    )?;
    if pass.expires_at_unix != 0 && now_unix > pass.expires_at_unix {
        return Err(RecordVaultError::Expired {
            now_unix,
            expires_at_unix: pass.expires_at_unix,
        });
    }
    if let Some(payload) = &pass.anchor_payload {
        let anchor = DuctorL1Anchor::decode(payload)
            .map_err(|e| RecordVaultError::InvalidInput(e.to_string()))?;
        if anchor.profile_digest != ductor_profile_digest(DCAN_PROFILE) {
            return Err(RecordVaultError::InvalidInput(
                "loyalty DCAN profile_digest mismatch".into(),
            ));
        }
    }
    Ok(())
}

pub fn perk_nullifier(
    pass_id: &[u8; 32],
    perk_id: &str,
    holder_address: &str,
    redemption_index: u32,
) -> [u8; 32] {
    let mut b = Vec::new();
    b.extend_from_slice(pass_id);
    push_lp_str(&mut b, perk_id);
    push_lp_str(&mut b, holder_address);
    b.extend_from_slice(&redemption_index.to_be_bytes());
    vault_tagged_hash(TAG_PERK_REDEEM, &b)
}

#[derive(Debug, Default, Clone)]
pub struct PerkLedger {
    spent: BTreeSet<[u8; 32]>,
}

impl PerkLedger {
    pub fn new() -> Self {
        Self {
            spent: BTreeSet::new(),
        }
    }

    pub fn contains(&self, nullifier: &[u8; 32]) -> bool {
        self.spent.contains(nullifier)
    }

    pub fn from_nullifiers(nullifiers: &[[u8; 32]]) -> Self {
        Self {
            spent: nullifiers.iter().copied().collect(),
        }
    }

    pub fn spent_nullifiers(&self) -> Vec<[u8; 32]> {
        self.spent.iter().copied().collect()
    }
}

pub fn prepare_perk_redemption(
    pass: &LoyaltyPass,
    holder_address: &str,
    redemption_index: u32,
    now_unix: u64,
    expected_issuer: &[u8; 33],
) -> Result<PerkRedemption> {
    if now_unix == 0 {
        return Err(RecordVaultError::InvalidInput(
            "now_unix must be >= 1".into(),
        ));
    }
    verify_loyalty_pass(pass, expected_issuer, Some(holder_address), now_unix)?;
    if redemption_index >= pass.quota {
        return Err(RecordVaultError::QuotaExceeded {
            quota: pass.quota,
            redemption_index,
        });
    }
    let nullifier = perk_nullifier(
        &pass.pass_id,
        &pass.perk_id,
        holder_address,
        redemption_index,
    );
    Ok(PerkRedemption {
        pass_id: pass.pass_id,
        perk_id: pass.perk_id.clone(),
        holder_address: holder_address.to_string(),
        redemption_index,
        nullifier,
    })
}

pub fn redeem_perk(
    pass: &LoyaltyPass,
    holder_address: &str,
    redemption_index: u32,
    now_unix: u64,
    expected_issuer: &[u8; 33],
    ledger: &mut PerkLedger,
) -> Result<PerkRedemption> {
    let redemption = prepare_perk_redemption(
        pass,
        holder_address,
        redemption_index,
        now_unix,
        expected_issuer,
    )?;
    if !ledger.spent.insert(redemption.nullifier) {
        return Err(RecordVaultError::Replay(
            "perk nullifier already redeemed".into(),
        ));
    }
    Ok(redemption)
}

pub fn pass_to_json(p: &LoyaltyPass) -> String {
    let anchor = match &p.anchor_payload {
        Some(a) => format!("\"{}\"", hex_encode(a)),
        None => "null".into(),
    };
    format!(
        r#"{{"pass_id":"{}","issuer_pubkey":"{}","holder_address":"{}","vault_commitment":"{}","perk_id":"{}","quota":"{}","issued_at_unix":"{}","expires_at_unix":"{}","anchor_payload_hex":{},"signature_hex":"{}"}}"#,
        hex_encode(&p.pass_id),
        hex_encode(&p.issuer_pubkey),
        json_escape(&p.holder_address),
        hex_encode(&p.vault_commitment),
        json_escape(&p.perk_id),
        p.quota,
        p.issued_at_unix,
        p.expires_at_unix,
        anchor,
        hex_encode(&p.signature_der)
    )
}

pub fn pass_from_json(v: &Json) -> Result<LoyaltyPass> {
    let anchor = match v.get_opt("anchor_payload_hex")? {
        None | Some(Json::Null) => None,
        Some(a) => Some(hex_decode(a.as_str()?)?),
    };
    let quota_u64 = v.get("quota")?.as_u64()?;
    if quota_u64 > u32::MAX as u64 {
        return Err(RecordVaultError::InvalidInput("quota out of range".into()));
    }
    Ok(LoyaltyPass {
        pass_id: parse_hex_fixed(v.get("pass_id")?.as_str()?, "pass_id")?,
        issuer_pubkey: parse_hex_fixed(v.get("issuer_pubkey")?.as_str()?, "issuer_pubkey")?,
        holder_address: v.get("holder_address")?.as_str()?.to_string(),
        vault_commitment: parse_hex_fixed(
            v.get("vault_commitment")?.as_str()?,
            "vault_commitment",
        )?,
        perk_id: v.get("perk_id")?.as_str()?.to_string(),
        quota: crate::crypto::checked_u32(quota_u64, "quota")?,
        issued_at_unix: v.get("issued_at_unix")?.as_u64()?,
        expires_at_unix: v.get("expires_at_unix")?.as_u64()?,
        anchor_payload: anchor,
        signature_der: hex_decode(v.get("signature_hex")?.as_str()?)?,
    })
}

pub fn redemption_to_json(r: &PerkRedemption) -> String {
    format!(
        r#"{{"pass_id":"{}","perk_id":"{}","holder_address":"{}","redemption_index":"{}","nullifier":"{}"}}"#,
        hex_encode(&r.pass_id),
        json_escape(&r.perk_id),
        json_escape(&r.holder_address),
        r.redemption_index,
        hex_encode(&r.nullifier)
    )
}
