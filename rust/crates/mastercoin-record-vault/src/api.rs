//! JSON-in / JSON-out dispatch used by `mastercoin-wasm`.

use crate::agent::{
    capability_from_json, capability_to_json, grant_agent_read, revocation_from_json,
    revoke_agent_read, verify_agent_claim, AgentRevocation,
};
use crate::bundle::{
    bundle_from_json, bundle_to_json, burn_record_bundle, create_record_bundle,
    delete_record_bundle, hold_from_json, hold_to_json, place_legal_hold, proof_from_json,
    proof_to_json, records_from_json, release_from_json, release_to_json, transfer_record_bundle,
    verify_record_bundle_transfer, LegalHoldAttestation, LegalHoldRelease,
};
use crate::crypto::{checked_u32, hex_decode, hex_encode, parse_hex_fixed, secret_from_hex};
use crate::error::{RecordVaultError, Result};
use crate::json::{err_json, ok_json, parse_json, Json};
use crate::loyalty::{
    issue_loyalty_pass, pass_from_json, pass_to_json, prepare_perk_redemption, redemption_to_json,
    verify_loyalty_pass,
};

fn parse_obj(input: &str) -> Result<Json> {
    parse_json(input)
}

fn opt_release(obj: &Json) -> Result<Option<LegalHoldRelease>> {
    match obj.get_opt("release")? {
        None | Some(Json::Null) => Ok(None),
        Some(v) => Ok(Some(release_from_json(v)?)),
    }
}

fn require_trusted_authorities(obj: &Json) -> Result<Vec<[u8; 33]>> {
    let arr = obj.get("trusted_hold_authorities")?;
    let mut out = Vec::new();
    for item in arr.as_array()? {
        out.push(parse_hex_fixed(item.as_str()?, "trusted_hold_authorities")?);
    }
    if out.is_empty() {
        return Err(RecordVaultError::InvalidInput(
            "trusted_hold_authorities must be supplied and non-empty".into(),
        ));
    }
    Ok(out)
}

fn require_revocations(obj: &Json) -> Result<Vec<AgentRevocation>> {
    let arr = obj.get("revocations")?;
    let mut out = Vec::new();
    for item in arr.as_array()? {
        out.push(revocation_from_json(item)?);
    }
    Ok(out)
}

pub fn create_bundle_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let owner = secret_from_hex(obj.get("owner_sk_hex")?.as_str()?)?;
    let records = records_from_json(obj.get("records")?)?;
    let created = obj.get("created_unix")?.as_u64()?;
    let entropy = parse_hex_fixed::<32>(obj.get("entropy_hex")?.as_str()?, "entropy_hex")?;
    let dek = parse_hex_fixed::<32>(obj.get("dek_hex")?.as_str()?, "dek_hex")?;
    let bundle = create_record_bundle(&owner, &records, created, &entropy, &dek)?;
    Ok(ok_json(&format!(r#""bundle":{}"#, bundle_to_json(&bundle))))
}

pub fn transfer_bundle_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let bundle = bundle_from_json(obj.get("bundle")?)?;
    let seller = secret_from_hex(obj.get("seller_sk_hex")?.as_str()?)?;
    let buyer = secret_from_hex(obj.get("buyer_sk_hex")?.as_str()?)?;
    let now = obj.get("now_unix")?.as_u64()?;
    let entropy = parse_hex_fixed::<32>(obj.get("entropy_hex")?.as_str()?, "entropy_hex")?;
    let release = opt_release(&obj)?;
    let trusted = match obj.get_opt("trusted_hold_authorities")? {
        Some(_) => require_trusted_authorities(&obj)?,
        None if bundle.legal_hold.is_some() || release.is_some() => {
            return Err(RecordVaultError::InvalidInput(
                "trusted_hold_authorities must be supplied when a legal hold is active".into(),
            ))
        }
        None => Vec::new(),
    };
    let proof = transfer_record_bundle(
        &bundle,
        &seller,
        &buyer,
        now,
        &entropy,
        release.as_ref(),
        &trusted,
    )?;
    Ok(ok_json(&format!(r#""proof":{}"#, proof_to_json(&proof))))
}

pub fn verify_transfer_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let previous = bundle_from_json(obj.get("previous_bundle")?)?;
    let proof = proof_from_json(obj.get("proof")?)?;
    let buyer = match obj.get_opt("buyer_sk_hex")? {
        None | Some(Json::Null) => None,
        Some(v) => Some(secret_from_hex(v.as_str()?)?),
    };
    let now = obj.get("now_unix")?.as_u64()?;
    let release = opt_release(&obj)?;
    let trusted = match obj.get_opt("trusted_hold_authorities")? {
        Some(_) => require_trusted_authorities(&obj)?,
        None if previous.legal_hold.is_some() || release.is_some() => {
            return Err(RecordVaultError::InvalidInput(
                "trusted_hold_authorities must be supplied when a legal hold is active".into(),
            ))
        }
        None => Vec::new(),
    };
    let outcome = verify_record_bundle_transfer(
        &previous,
        &proof,
        buyer.as_ref(),
        now,
        &trusted,
        release.as_ref(),
    )?;
    Ok(ok_json(&format!(
        r#""valid":true,"buyer_decryption_verified":{}"#,
        outcome.buyer_decryption_verified
    )))
}

pub fn delete_bundle_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let bundle = bundle_from_json(obj.get("bundle")?)?;
    let owner = secret_from_hex(obj.get("owner_sk_hex")?.as_str()?)?;
    let now = obj.get("now_unix")?.as_u64()?;
    let release = opt_release(&obj)?;
    let trusted = match obj.get_opt("trusted_hold_authorities")? {
        Some(_) => require_trusted_authorities(&obj)?,
        None if bundle.legal_hold.is_some() || release.is_some() => {
            return Err(RecordVaultError::InvalidInput(
                "trusted_hold_authorities must be supplied when a legal hold is active".into(),
            ))
        }
        None => Vec::new(),
    };
    let burn = matches!(obj.get_opt("burn")?, Some(Json::Bool(true)));
    let next = if burn {
        burn_record_bundle(&bundle, &owner, now, release.as_ref(), &trusted)?
    } else {
        delete_record_bundle(&bundle, &owner, now, release.as_ref(), &trusted)?
    };
    Ok(ok_json(&format!(r#""bundle":{}"#, bundle_to_json(&next))))
}

pub fn place_hold_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let mut bundle = bundle_from_json(obj.get("bundle")?)?;
    let authority = secret_from_hex(obj.get("authority_sk_hex")?.as_str()?)?;
    let hold = LegalHoldAttestation {
        hold_id: obj.get("hold_id")?.as_str()?.to_string(),
        bundle_id: bundle.bundle_id,
        authority_pubkey: authority.compressed_pubkey(),
        placed_unix: obj.get("placed_unix")?.as_u64()?,
        reason: obj.get("reason")?.as_str()?.to_string(),
        signature_der: Vec::new(),
    }
    .sign(&authority)?;
    let trusted = require_trusted_authorities(&obj)?;
    place_legal_hold(&mut bundle, hold.clone(), &trusted)?;
    Ok(ok_json(&format!(
        r#""bundle":{},"hold":{}"#,
        bundle_to_json(&bundle),
        hold_to_json(&hold)
    )))
}

pub fn sign_release_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let authority = secret_from_hex(obj.get("authority_sk_hex")?.as_str()?)?;
    let hold = hold_from_json(obj.get("hold")?)?;
    let release = LegalHoldRelease {
        hold_id: hold.hold_id,
        bundle_id: hold.bundle_id,
        authority_pubkey: authority.compressed_pubkey(),
        released_unix: obj.get("released_unix")?.as_u64()?,
        signature_der: Vec::new(),
    }
    .sign(&authority)?;
    Ok(ok_json(&format!(
        r#""release":{}"#,
        release_to_json(&release)
    )))
}

pub fn grant_agent_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let bundle = bundle_from_json(obj.get("bundle")?)?;
    let owner = secret_from_hex(obj.get("owner_sk_hex")?.as_str()?)?;
    let agent = parse_hex_fixed::<33>(obj.get("agent_pubkey")?.as_str()?, "agent_pubkey")?;
    let mut record_ids = Vec::new();
    for v in obj.get("record_ids")?.as_array()? {
        record_ids.push(v.as_str()?.to_string());
    }
    let mut claim_fields = Vec::new();
    for v in obj.get("claim_fields")?.as_array()? {
        claim_fields.push(v.as_str()?.to_string());
    }
    let issued = obj.get("issued_at_unix")?.as_u64()?;
    let expires = obj.get("expires_at_unix")?.as_u64()?;
    let entropy = parse_hex_fixed::<32>(obj.get("entropy_hex")?.as_str()?, "entropy_hex")?;
    let cap = grant_agent_read(
        &bundle,
        &owner,
        agent,
        record_ids,
        claim_fields,
        issued,
        expires,
        &entropy,
    )?;
    Ok(ok_json(&format!(
        r#""capability":{}"#,
        capability_to_json(&cap)
    )))
}

pub fn verify_claim_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let bundle = bundle_from_json(obj.get("bundle")?)?;
    let cap = capability_from_json(obj.get("capability")?)?;
    let record_id = obj.get("record_id")?.as_str()?;
    let claim_field = obj.get("claim_field")?.as_str()?;
    let value = obj.get("value")?.as_str()?;
    let now = obj.get("now_unix")?.as_u64()?;
    let epoch = obj.get("trusted_epoch")?.as_u64()?;
    let expected_owner = parse_hex_fixed::<33>(
        obj.get("expected_owner_pubkey")?.as_str()?,
        "expected_owner_pubkey",
    )?;
    let expected_bundle_id = parse_hex_fixed::<32>(
        obj.get("expected_bundle_id")?.as_str()?,
        "expected_bundle_id",
    )?;
    let revocations = require_revocations(&obj)?;
    let disclosed = verify_agent_claim(
        &bundle,
        &cap,
        record_id,
        claim_field,
        value,
        now,
        epoch,
        &expected_owner,
        &expected_bundle_id,
        &revocations,
    )?;
    Ok(ok_json(&format!(
        r#""record_id":"{}","claim_field":"{}","value":"{}""#,
        crate::json::json_escape(record_id),
        crate::json::json_escape(claim_field),
        crate::json::json_escape(&disclosed)
    )))
}

pub fn revoke_agent_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let mut bundle = bundle_from_json(obj.get("bundle")?)?;
    let owner = secret_from_hex(obj.get("owner_sk_hex")?.as_str()?)?;
    let token_id = parse_hex_fixed::<32>(obj.get("token_id")?.as_str()?, "token_id")?;
    let now = obj.get("revoked_unix")?.as_u64()?;
    let rev = revoke_agent_read(&mut bundle, &owner, token_id, now)?;
    Ok(ok_json(&format!(
        r#""bundle":{},"revocation":{}"#,
        bundle_to_json(&bundle),
        crate::agent::revocation_to_json(&rev)
    )))
}

pub fn issue_loyalty_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let issuer = secret_from_hex(obj.get("issuer_sk_hex")?.as_str()?)?;
    let holder = obj.get("holder_address")?.as_str()?;
    let vault = parse_hex_fixed::<32>(obj.get("vault_commitment")?.as_str()?, "vault_commitment")?;
    let perk = obj.get("perk_id")?.as_str()?;
    let quota = checked_u32(obj.get("quota")?.as_u64()?, "quota")?;
    let issued = obj.get("issued_at_unix")?.as_u64()?;
    let expires = match obj.get_opt("expires_at_unix")? {
        Some(v) => v.as_u64()?,
        None => 0,
    };
    let entropy = parse_hex_fixed::<32>(obj.get("entropy_hex")?.as_str()?, "entropy_hex")?;
    let anchor = match obj.get_opt("anchor_payload_hex")? {
        None | Some(Json::Null) => None,
        Some(v) => Some(hex_decode(v.as_str()?)?),
    };
    let pass = issue_loyalty_pass(
        &issuer, holder, vault, perk, quota, issued, expires, &entropy, anchor,
    )?;
    Ok(ok_json(&format!(r#""pass":{}"#, pass_to_json(&pass))))
}

pub fn verify_loyalty_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    let pass = pass_from_json(obj.get("pass")?)?;
    let issuer = parse_hex_fixed::<33>(obj.get("issuer_pubkey")?.as_str()?, "issuer_pubkey")?;
    let holder = match obj.get_opt("holder_address")? {
        None | Some(Json::Null) => None,
        Some(v) => Some(v.as_str()?.to_string()),
    };
    let now = obj.get("now_unix")?.as_u64()?;
    verify_loyalty_pass(&pass, &issuer, holder.as_deref(), now)?;
    Ok(ok_json(r#""valid":true"#))
}

pub fn redeem_perk_json(input: &str) -> Result<String> {
    let obj = parse_obj(input)?;
    if obj.get_opt("spent_nullifiers")?.is_some() || obj.get_opt("issuer_ledger")?.is_some() {
        return Err(RecordVaultError::InvalidInput(
            "JSON redeem_perk is stateless; spent_nullifiers and issuer_ledger are refused".into(),
        ));
    }
    let index = checked_u32(obj.get("redemption_index")?.as_u64()?, "redemption_index")?;
    let pass = pass_from_json(obj.get("pass")?)?;
    let holder = obj.get("holder_address")?.as_str()?;
    let now = obj.get("now_unix")?.as_u64()?;
    let issuer = parse_hex_fixed::<33>(obj.get("issuer_pubkey")?.as_str()?, "issuer_pubkey")?;
    let red = prepare_perk_redemption(&pass, holder, index, now, &issuer)?;
    Ok(ok_json(&format!(
        r#""redemption":{},"nullifier":"{}","host_must_atomically_record_nullifier":true,"note":"host must atomically check and record the nullifier in its own ledger""#,
        redemption_to_json(&red),
        hex_encode(&red.nullifier)
    )))
}

pub fn dispatch_json(op: &str, input: &str) -> String {
    let result = match op {
        "create_record_bundle" => create_bundle_json(input),
        "transfer_record_bundle" => transfer_bundle_json(input),
        "verify_record_bundle_transfer" => verify_transfer_json(input),
        "delete_record_bundle" => delete_bundle_json(input),
        "place_legal_hold" => place_hold_json(input),
        "sign_legal_release" => sign_release_json(input),
        "grant_agent_read" => grant_agent_json(input),
        "verify_agent_claim" => verify_claim_json(input),
        "revoke_agent_read" => revoke_agent_json(input),
        "issue_loyalty_pass" => issue_loyalty_json(input),
        "verify_loyalty_pass" => verify_loyalty_json(input),
        "redeem_perk" => redeem_perk_json(input),
        other => Err(RecordVaultError::InvalidInput(format!(
            "unknown record vault operation '{other}'"
        ))),
    };
    match result {
        Ok(s) => s,
        Err(e) => err_json(&e.to_string()),
    }
}
