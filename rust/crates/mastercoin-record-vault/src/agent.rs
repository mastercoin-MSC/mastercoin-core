//! Permissioned AI agent read capability tokens.

use mastercoin_tx::SecretKey;

use crate::bundle::{lookup_commitment, RecordBundle};
use crate::crypto::{
    field_commitment, hex_decode, hex_encode, parse_hex_fixed, push_lp_str, sign_digest,
    validate_id, validate_pubkey, verify_digest, MAX_SCOPE_ITEMS, TAG_AGENT_GRANT,
    TAG_AGENT_REVOKE,
};
use crate::error::{RecordVaultError, Result};
use crate::json::{json_escape, Json};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentCapability {
    pub token_id: [u8; 32],
    pub bundle_id: [u8; 32],
    pub owner_pubkey: [u8; 33],
    pub agent_pubkey: [u8; 33],
    pub record_ids: Vec<String>,
    pub claim_fields: Vec<String>,
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub epoch: u64,
    pub signature_der: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRevocation {
    pub token_id: [u8; 32],
    pub bundle_id: [u8; 32],
    pub owner_pubkey: [u8; 33],
    pub revoked_unix: u64,
    pub new_epoch: u64,
    pub signature_der: Vec<u8>,
}

fn validate_scope(items: &[String], label: &str) -> Result<()> {
    if items.is_empty() || items.len() > MAX_SCOPE_ITEMS {
        return Err(RecordVaultError::InvalidInput(format!(
            "{label} must contain 1..={MAX_SCOPE_ITEMS} entries"
        )));
    }
    let mut seen = std::collections::BTreeSet::new();
    for item in items {
        if item == "*" {
            return Err(RecordVaultError::InvalidInput(format!(
                "{label} must not contain wildcard '*'"
            )));
        }
        validate_id(label, item, 64)?;
        if !seen.insert(item.clone()) {
            return Err(RecordVaultError::InvalidInput(format!(
                "duplicate {label} entry"
            )));
        }
    }
    Ok(())
}

impl AgentCapability {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&self.token_id);
        b.extend_from_slice(&self.bundle_id);
        b.extend_from_slice(&self.owner_pubkey);
        b.extend_from_slice(&self.agent_pubkey);
        b.extend_from_slice(&(self.record_ids.len() as u32).to_be_bytes());
        for id in &self.record_ids {
            push_lp_str(&mut b, id);
        }
        b.extend_from_slice(&(self.claim_fields.len() as u32).to_be_bytes());
        for f in &self.claim_fields {
            push_lp_str(&mut b, f);
        }
        b.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        b.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        b.extend_from_slice(&self.epoch.to_be_bytes());
        b
    }
}

impl AgentRevocation {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&self.token_id);
        b.extend_from_slice(&self.bundle_id);
        b.extend_from_slice(&self.owner_pubkey);
        b.extend_from_slice(&self.revoked_unix.to_be_bytes());
        b.extend_from_slice(&self.new_epoch.to_be_bytes());
        b
    }
}

pub fn grant_agent_read(
    bundle: &RecordBundle,
    owner_sk: &SecretKey,
    agent_pubkey: [u8; 33],
    record_ids: Vec<String>,
    claim_fields: Vec<String>,
    issued_at_unix: u64,
    expires_at_unix: u64,
    token_entropy: &[u8; 32],
) -> Result<AgentCapability> {
    crate::bundle::verify_bundle_header(bundle)?;
    if owner_sk.compressed_pubkey() != bundle.owner_pubkey {
        return Err(RecordVaultError::InvalidSignature(
            "only the current owner may grant agent read".into(),
        ));
    }
    validate_pubkey(&agent_pubkey, "agent_pubkey")?;
    validate_scope(&record_ids, "record_ids")?;
    validate_scope(&claim_fields, "claim_fields")?;
    if issued_at_unix == 0 || expires_at_unix <= issued_at_unix {
        return Err(RecordVaultError::InvalidInput(
            "expires_at_unix must be greater than issued_at_unix".into(),
        ));
    }
    for rid in &record_ids {
        if !bundle.records_commit.iter().any(|r| r.record_id == *rid) {
            return Err(RecordVaultError::OutOfScope(format!(
                "record_id '{rid}' is not in the bundle"
            )));
        }
    }
    let mut tok_in = Vec::new();
    tok_in.extend_from_slice(token_entropy);
    tok_in.extend_from_slice(&bundle.bundle_id);
    tok_in.extend_from_slice(&agent_pubkey);
    tok_in.extend_from_slice(&issued_at_unix.to_be_bytes());
    let token_id = crate::crypto::vault_tagged_hash(TAG_AGENT_GRANT, &tok_in);
    let mut cap = AgentCapability {
        token_id,
        bundle_id: bundle.bundle_id,
        owner_pubkey: bundle.owner_pubkey,
        agent_pubkey,
        record_ids,
        claim_fields,
        issued_at_unix,
        expires_at_unix,
        epoch: bundle.epoch.max(1),
        signature_der: Vec::new(),
    };
    cap.signature_der = sign_digest(owner_sk, TAG_AGENT_GRANT, &cap.canonical_payload());
    Ok(cap)
}

pub fn revoke_agent_read(
    bundle: &mut RecordBundle,
    owner_sk: &SecretKey,
    token_id: [u8; 32],
    revoked_unix: u64,
) -> Result<AgentRevocation> {
    if owner_sk.compressed_pubkey() != bundle.owner_pubkey {
        return Err(RecordVaultError::InvalidSignature(
            "only the current owner may revoke agent read".into(),
        ));
    }
    if revoked_unix == 0 {
        return Err(RecordVaultError::InvalidInput(
            "revoked_unix must be >= 1".into(),
        ));
    }
    crate::bundle::verify_bundle_header(bundle)?;
    bundle.epoch = bundle.epoch.saturating_add(1).max(1);
    let mut rev = AgentRevocation {
        token_id,
        bundle_id: bundle.bundle_id,
        owner_pubkey: bundle.owner_pubkey,
        revoked_unix,
        new_epoch: bundle.epoch,
        signature_der: Vec::new(),
    };
    rev.signature_der = sign_digest(owner_sk, TAG_AGENT_REVOKE, &rev.canonical_payload());
    crate::bundle::sign_bundle_header(bundle, owner_sk)?;
    Ok(rev)
}

pub fn verify_agent_claim(
    bundle: &RecordBundle,
    cap: &AgentCapability,
    record_id: &str,
    claim_field: &str,
    presented_value: &str,
    now_unix: u64,
    trusted_epoch: u64,
    expected_owner_pubkey: &[u8; 33],
    expected_bundle_id: &[u8; 32],
    revocations: &[AgentRevocation],
) -> Result<String> {
    if now_unix == 0 {
        return Err(RecordVaultError::InvalidInput(
            "now_unix must be >= 1".into(),
        ));
    }
    if trusted_epoch == 0 {
        return Err(RecordVaultError::InvalidInput(
            "trusted_epoch must be supplied and >= 1".into(),
        ));
    }
    crate::bundle::verify_bundle_header(bundle)?;
    if &bundle.owner_pubkey != expected_owner_pubkey {
        return Err(RecordVaultError::InvalidSignature(
            "bundle owner_pubkey does not match the verifier-supplied expected owner".into(),
        ));
    }
    if &bundle.bundle_id != expected_bundle_id {
        return Err(RecordVaultError::OutOfScope(
            "bundle_id does not match the verifier-supplied expected bundle_id".into(),
        ));
    }
    if bundle.epoch != trusted_epoch {
        return Err(RecordVaultError::Revoked(format!(
            "bundle epoch {} != trusted epoch {trusted_epoch}",
            bundle.epoch
        )));
    }
    if cap.bundle_id != bundle.bundle_id {
        return Err(RecordVaultError::OutOfScope(
            "capability bundle_id does not match vault bundle".into(),
        ));
    }
    if cap.owner_pubkey != bundle.owner_pubkey {
        return Err(RecordVaultError::InvalidSignature(
            "capability owner is not the current bundle owner".into(),
        ));
    }
    verify_digest(
        &cap.owner_pubkey,
        TAG_AGENT_GRANT,
        &cap.canonical_payload(),
        &cap.signature_der,
    )?;
    if now_unix > cap.expires_at_unix {
        return Err(RecordVaultError::Expired {
            now_unix,
            expires_at_unix: cap.expires_at_unix,
        });
    }
    if cap.epoch != trusted_epoch {
        return Err(RecordVaultError::Revoked(format!(
            "capability epoch {} != trusted epoch {trusted_epoch}",
            cap.epoch
        )));
    }
    for rev in revocations {
        verify_agent_revocation(bundle, rev)?;
        if rev.token_id == cap.token_id || rev.new_epoch > cap.epoch {
            return Err(RecordVaultError::Revoked(
                "capability token_id is revoked by a signed owner revocation".into(),
            ));
        }
    }
    if !cap.record_ids.iter().any(|id| id == record_id) {
        return Err(RecordVaultError::OutOfScope(format!(
            "record_id '{record_id}' is not granted"
        )));
    }
    if !cap.claim_fields.iter().any(|f| f == claim_field) {
        return Err(RecordVaultError::OutOfScope(format!(
            "claim_field '{claim_field}' is not granted"
        )));
    }
    let expected = lookup_commitment(bundle, record_id, claim_field)?;
    let got = hex_encode(&field_commitment(record_id, claim_field, presented_value));
    if got != expected {
        return Err(RecordVaultError::InvalidInput(
            "presented claim value does not match bundle commitment".into(),
        ));
    }
    Ok(presented_value.to_string())
}

pub fn capability_to_json(cap: &AgentCapability) -> String {
    let recs = cap
        .record_ids
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect::<Vec<_>>()
        .join(",");
    let fields = cap
        .claim_fields
        .iter()
        .map(|s| format!("\"{}\"", json_escape(s)))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"token_id":"{}","bundle_id":"{}","owner_pubkey":"{}","agent_pubkey":"{}","record_ids":[{}],"claim_fields":[{}],"issued_at_unix":"{}","expires_at_unix":"{}","epoch":"{}","signature_hex":"{}"}}"#,
        hex_encode(&cap.token_id),
        hex_encode(&cap.bundle_id),
        hex_encode(&cap.owner_pubkey),
        hex_encode(&cap.agent_pubkey),
        recs,
        fields,
        cap.issued_at_unix,
        cap.expires_at_unix,
        cap.epoch,
        hex_encode(&cap.signature_der)
    )
}

fn str_array(v: &Json, key: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for item in v.get(key)?.as_array()? {
        out.push(item.as_str()?.to_string());
    }
    Ok(out)
}

pub fn capability_from_json(v: &Json) -> Result<AgentCapability> {
    Ok(AgentCapability {
        token_id: parse_hex_fixed(v.get("token_id")?.as_str()?, "token_id")?,
        bundle_id: parse_hex_fixed(v.get("bundle_id")?.as_str()?, "bundle_id")?,
        owner_pubkey: parse_hex_fixed(v.get("owner_pubkey")?.as_str()?, "owner_pubkey")?,
        agent_pubkey: parse_hex_fixed(v.get("agent_pubkey")?.as_str()?, "agent_pubkey")?,
        record_ids: str_array(v, "record_ids")?,
        claim_fields: str_array(v, "claim_fields")?,
        issued_at_unix: v.get("issued_at_unix")?.as_u64()?,
        expires_at_unix: v.get("expires_at_unix")?.as_u64()?,
        epoch: v.get("epoch")?.as_u64()?,
        signature_der: hex_decode(v.get("signature_hex")?.as_str()?)?,
    })
}

pub fn verify_agent_revocation(bundle: &RecordBundle, rev: &AgentRevocation) -> Result<()> {
    if rev.bundle_id != bundle.bundle_id {
        return Err(RecordVaultError::InvalidInput(
            "revocation bundle_id does not match vault bundle".into(),
        ));
    }
    if rev.owner_pubkey != bundle.owner_pubkey {
        return Err(RecordVaultError::InvalidSignature(
            "revocation owner is not the current bundle owner".into(),
        ));
    }
    if rev.signature_der.is_empty() {
        return Err(RecordVaultError::InvalidSignature(
            "revocation signature is missing".into(),
        ));
    }
    verify_digest(
        &rev.owner_pubkey,
        TAG_AGENT_REVOKE,
        &rev.canonical_payload(),
        &rev.signature_der,
    )
}

pub fn revocation_from_json(v: &Json) -> Result<AgentRevocation> {
    Ok(AgentRevocation {
        token_id: parse_hex_fixed(v.get("token_id")?.as_str()?, "token_id")?,
        bundle_id: parse_hex_fixed(v.get("bundle_id")?.as_str()?, "bundle_id")?,
        owner_pubkey: parse_hex_fixed(v.get("owner_pubkey")?.as_str()?, "owner_pubkey")?,
        revoked_unix: v.get("revoked_unix")?.as_u64()?,
        new_epoch: v.get("new_epoch")?.as_u64()?,
        signature_der: hex_decode(v.get("signature_hex")?.as_str()?)?,
    })
}

pub fn revocation_to_json(r: &AgentRevocation) -> String {
    format!(
        r#"{{"token_id":"{}","bundle_id":"{}","owner_pubkey":"{}","revoked_unix":"{}","new_epoch":"{}","signature_hex":"{}"}}"#,
        hex_encode(&r.token_id),
        hex_encode(&r.bundle_id),
        hex_encode(&r.owner_pubkey),
        r.revoked_unix,
        r.new_epoch,
        hex_encode(&r.signature_der)
    )
}
