//! Offline Bitcoin L1 `DCAN` v1 + RFC 9162 salted-attribute inclusion verifier
//! for the Sovereign Vault demo (`mastercoin-sovereign-vault/v1`).
//!
//! Reuses the shipped `mastercoin-wire` Ductor RFC 9162 §2.1 primitives:
//! leaf `SHA-256("\\x00sj-chain-hash-v1\\n" || chain_hash)`, node
//! `SHA-256(0x01 || left || right)`, and 65-byte `DCAN` v1 anchors.

use mastercoin_wire::ductor_anchor::{
    ductor_merkle_leaf, ductor_profile_digest, is_canonical_chain_hash, verify_ductor_merkle_path,
    DuctorL1Anchor, DUCTOR_ANCHOR_LEN, MAX_DUCTOR_WITNESS_WINDOW,
};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::hex;

use crate::{
    find_json_key_value_checked, is_json_null, json_escape, json_opt_bool, json_opt_object,
    json_opt_str, json_opt_str_array, json_opt_u64,
};

/// Canonical Sovereign Vault witnessing profile hashed into `DCAN` `profile_digest`.
pub const SOVEREIGN_VAULT_DOMAIN: &str = "mastercoin-sovereign-vault/v1";

/// Domain-separated prefix for salted attribute leaf digests.
pub const SOVEREIGN_VAULT_LEAF_DOMAIN: &[u8] = b"mastercoin-sovereign-vault/v1\x00attr\x00";

const MAX_ATTR_NAME_BYTES: usize = 64;
const MAX_ATTR_VALUE_BYTES: usize = 256;
const MAX_DOMAIN_BYTES: usize = 128;
const MAX_PATH_LEN: usize = 32;

fn fail_json(domain: &str, root_hex: &str, error: &str) -> String {
    format!(
        r#"{{"ok":false,"valid":false,"domain":"{}","root_hex":"{}","error":"{}"}}"#,
        json_escape(domain),
        json_escape(root_hex),
        json_escape(error)
    )
}

fn ok_json(domain: &str, root_hex: &str) -> String {
    format!(
        r#"{{"ok":true,"valid":true,"domain":"{}","root_hex":"{}","error":""}}"#,
        json_escape(domain),
        json_escape(root_hex)
    )
}

fn parse_hex_bytes(raw: &str, label: &str) -> Result<Vec<u8>, String> {
    let trimmed = raw.trim();
    let clean = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if clean.is_empty() || clean.len() > 512 || clean.len() % 2 != 0 {
        return Err(format!(
            "{label} must be non-empty even-length hex <= 256 bytes"
        ));
    }
    if !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{label} must be hexadecimal"));
    }
    hex::decode(&clean.to_ascii_lowercase()).map_err(|_| format!("invalid {label}"))
}

fn parse_canonical_hex32(raw: &str, label: &str) -> Result<[u8; 32], String> {
    if !is_canonical_chain_hash(raw) {
        return Err(format!("{label} must be 64 lowercase hex characters"));
    }
    let decoded = hex::decode(raw).map_err(|_| format!("invalid {label}"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

fn validate_attr_token(label: &str, value: &str, max: usize) -> Result<(), String> {
    if value.is_empty() || value.len() > max {
        return Err(format!("{label} must be 1..={max} bytes"));
    }
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("{label} must not contain control characters"));
    }
    Ok(())
}

/// Salted RFC 9162 chain hash for one Sovereign Vault attribute:
/// `hex(SHA-256(domain || u32_be(index) || salt[32] || lp(name) || lp(value)))`.
pub fn sovereign_vault_salted_chain_hash(
    index: u32,
    salt: &[u8; 32],
    name: &str,
    value: &str,
) -> String {
    let mut pre = Vec::with_capacity(
        SOVEREIGN_VAULT_LEAF_DOMAIN.len() + 4 + 32 + 8 + name.len() + value.len(),
    );
    pre.extend_from_slice(SOVEREIGN_VAULT_LEAF_DOMAIN);
    pre.extend_from_slice(&index.to_be_bytes());
    pre.extend_from_slice(salt);
    pre.extend_from_slice(&(name.len() as u32).to_be_bytes());
    pre.extend_from_slice(name.as_bytes());
    pre.extend_from_slice(&(value.len() as u32).to_be_bytes());
    pre.extend_from_slice(value.as_bytes());
    hex::encode(&sha256(&pre))
}

/// Canonical Class C `OP_RETURN` for a 65-byte DCAN body:
/// `6a 49 omni 000000c8 <65-byte DCAN>` (75 bytes). PUSHDATA1 and other
/// re-encodings are rejected so JS and Rust accept the same scripts.
const CANONICAL_DCAN_OP_RETURN_LEN: usize = 75;
const CANONICAL_DCAN_PUSH_LEN: u8 = 73;

fn decode_canonical_class_c_dcan(script: &[u8]) -> Result<DuctorL1Anchor, String> {
    if script.len() != CANONICAL_DCAN_OP_RETURN_LEN {
        return Err(format!(
            "Class C DCAN OP_RETURN must be exactly {CANONICAL_DCAN_OP_RETURN_LEN} bytes, got {}",
            script.len()
        ));
    }
    if script[0] != 0x6a || script[1] != CANONICAL_DCAN_PUSH_LEN {
        return Err(
            "Class C DCAN OP_RETURN must use the canonical direct push opcode 0x49".to_string(),
        );
    }
    if script[2..6] != *b"omni" {
        return Err("OP_RETURN push missing 'omni' Class C prefix".to_string());
    }
    if script[6..10] != [0x00, 0x00, 0x00, 0xc8] {
        return Err("expected Omni AnyData header (ver=0, type=200)".to_string());
    }
    DuctorL1Anchor::decode(&script[10..]).map_err(|e| e.to_string())
}

fn decode_anchor(anchor_hex: &str) -> Result<DuctorL1Anchor, String> {
    let bytes = parse_hex_bytes(anchor_hex, "anchor_hex")?;
    if bytes.len() == DUCTOR_ANCHOR_LEN {
        return DuctorL1Anchor::decode(&bytes).map_err(|e| e.to_string());
    }
    if bytes.first() == Some(&0x6a) {
        return decode_canonical_class_c_dcan(&bytes);
    }
    Err(format!(
        "anchor_hex must be a 65-byte DCAN v1 payload or a canonical 75-byte Class C OP_RETURN script, got {} bytes",
        bytes.len()
    ))
}

struct VerifyRequest {
    anchor_hex: String,
    domain: String,
    index: u64,
    count: u64,
    attribute_name: String,
    attribute_value: String,
    salt_hex: String,
    path: Vec<String>,
}

fn first_str(sources: &[&str], key: &str) -> Result<Option<String>, String> {
    for src in sources {
        if let Some(v) = json_opt_str(src, key)? {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

fn first_u64(sources: &[&str], key: &str) -> Result<Option<u64>, String> {
    for src in sources {
        if let Some(v) = json_opt_u64(src, key)? {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

fn require_boolean_legal_hold(json: &str) -> Result<(), String> {
    let Some(val) = find_json_key_value_checked(json, "legal_hold")? else {
        return Ok(());
    };
    if is_json_null(val) {
        return Err("'legal_hold' must be a JSON boolean".to_string());
    }
    json_opt_bool(json, "legal_hold")?;
    Ok(())
}

fn check_legal_hold_fields(params_json: &str) -> Result<(), String> {
    require_boolean_legal_hold(params_json)?;
    if let Some(proof) = json_opt_object(params_json, "proof")? {
        require_boolean_legal_hold(proof)?;
    }
    Ok(())
}

fn load_request(params_json: &str) -> Result<VerifyRequest, String> {
    let nested_proof = json_opt_object(params_json, "proof")?;
    let nested_disclosed = match nested_proof {
        Some(proof) => json_opt_object(proof, "disclosed")?,
        None => json_opt_object(params_json, "disclosed")?,
    };

    let src = nested_proof.unwrap_or(params_json);
    let disclosed = nested_disclosed.unwrap_or(src);

    let anchor_hex = first_str(&[src, params_json], "anchor_hex")?
        .ok_or_else(|| "missing required 'anchor_hex'".to_string())?;
    let domain = first_str(&[src, params_json], "domain")?
        .unwrap_or_else(|| SOVEREIGN_VAULT_DOMAIN.to_string());
    let index = first_u64(&[disclosed, src, params_json], "index")?
        .ok_or_else(|| "missing required 'index'".to_string())?;
    let count = first_u64(&[src, params_json], "count")?
        .ok_or_else(|| "missing required 'count'".to_string())?;
    let attribute_name = first_str(&[disclosed, src, params_json], "name")?
        .or(first_str(&[disclosed, src, params_json], "attribute_name")?)
        .ok_or_else(|| "missing required 'attribute_name'".to_string())?;
    let attribute_value = first_str(&[disclosed, src, params_json], "value")?
        .or(first_str(
            &[disclosed, src, params_json],
            "attribute_value",
        )?)
        .ok_or_else(|| "missing required 'attribute_value'".to_string())?;
    let salt_hex = first_str(&[disclosed, src, params_json], "salt_hex")?
        .ok_or_else(|| "missing required 'salt_hex'".to_string())?;
    let path = match json_opt_str_array(src, "path")? {
        Some(p) => p,
        None => json_opt_str_array(params_json, "path")?
            .ok_or_else(|| "missing required 'path'".to_string())?,
    };

    Ok(VerifyRequest {
        anchor_hex,
        domain,
        index,
        count,
        attribute_name,
        attribute_value,
        salt_hex,
        path,
    })
}

fn verify_request(req: &VerifyRequest) -> Result<(String, String), String> {
    validate_attr_token("domain", &req.domain, MAX_DOMAIN_BYTES)?;
    validate_attr_token("attribute_name", &req.attribute_name, MAX_ATTR_NAME_BYTES)?;
    validate_attr_token(
        "attribute_value",
        &req.attribute_value,
        MAX_ATTR_VALUE_BYTES,
    )?;
    if req.path.len() > MAX_PATH_LEN {
        return Err(format!("path exceeds maximum length {MAX_PATH_LEN}"));
    }

    let anchor = decode_anchor(&req.anchor_hex)?;
    let root_hex = hex::encode(&anchor.merkle_root);
    let expected_profile = ductor_profile_digest(&req.domain);
    if anchor.profile_digest != expected_profile {
        return Err(format!(
            "wrong domain: DCAN profile_digest does not match '{}'",
            req.domain
        ));
    }
    if req.count != u64::from(anchor.entry_count) {
        return Err("proof count does not match DCAN entry_count".to_string());
    }
    if req.count == 0 || req.count > MAX_DUCTOR_WITNESS_WINDOW as u64 {
        return Err(format!("count must be in 1..={MAX_DUCTOR_WITNESS_WINDOW}"));
    }
    if req.index >= req.count {
        return Err("index is outside the witness window".to_string());
    }

    let salt = parse_canonical_hex32(&req.salt_hex, "salt_hex")?;
    if salt.iter().all(|&b| b == 0) {
        return Err("salt_hex must not be all zeros".to_string());
    }
    let index_u32 = u32::try_from(req.index).map_err(|_| "index exceeds u32".to_string())?;
    let chain_hash = sovereign_vault_salted_chain_hash(
        index_u32,
        &salt,
        &req.attribute_name,
        &req.attribute_value,
    );
    // Bind the salted digest through the Ductor RFC 9162 leaf prefix before walking the path.
    let _leaf = ductor_merkle_leaf(&chain_hash).map_err(|e| e.to_string())?;
    let path_refs: Vec<&str> = req.path.iter().map(String::as_str).collect();
    verify_ductor_merkle_path(
        req.index as usize,
        req.count as usize,
        &chain_hash,
        &path_refs,
        &anchor.merkle_root,
    )
    .map_err(|e| e.to_string())?;
    Ok((req.domain.clone(), root_hex))
}

/// Verify a DCAN v1 commitment plus a salted RFC 9162 attribute inclusion proof.
/// Always returns structured JSON with `valid`, `domain`, `root_hex`, and `error`.
pub fn verify_l1_anchor_impl(params_json: &str) -> Result<String, String> {
    let trimmed = params_json.trim();
    if !trimmed.starts_with('{') {
        return Ok(fail_json("", "", "params_json must be a JSON object"));
    }
    if let Err(e) = check_legal_hold_fields(trimmed) {
        return Ok(fail_json("", "", &e));
    }
    match load_request(trimmed) {
        Ok(req) => match verify_request(&req) {
            Ok((domain, root_hex)) => Ok(ok_json(&domain, &root_hex)),
            Err(e) => {
                let root_hex = decode_anchor(&req.anchor_hex)
                    .ok()
                    .map(|a| hex::encode(&a.merkle_root))
                    .unwrap_or_default();
                Ok(fail_json(&req.domain, &root_hex, &e))
            }
        },
        Err(e) => Ok(fail_json("", "", &e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mastercoin_wire::ductor_anchor::{ductor_merkle_path, ductor_merkle_root};

    fn sample_salt(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    fn fixture(count: usize, disclose: usize) -> (String, DuctorL1Anchor, Vec<String>, [u8; 32]) {
        let attrs = [
            ("record_kind", "insurance_policy"),
            ("policy_active", "true"),
            ("owner_verified", "true"),
            ("coverage_tier", "gold"),
        ];
        assert!(count <= attrs.len());
        let salts: Vec<[u8; 32]> = (0..count).map(|i| sample_salt(0xA0 + i as u8)).collect();
        let hashes: Vec<String> = (0..count)
            .map(|i| sovereign_vault_salted_chain_hash(i as u32, &salts[i], attrs[i].0, attrs[i].1))
            .collect();
        let refs: Vec<&str> = hashes.iter().map(String::as_str).collect();
        let root = ductor_merkle_root(&refs).expect("root");
        let path = ductor_merkle_path(&refs, disclose).expect("path");
        let anchor = DuctorL1Anchor {
            epoch_seq: 1,
            entry_count: count as u32,
            merkle_root: root,
            profile_digest: ductor_profile_digest(SOVEREIGN_VAULT_DOMAIN),
        };
        let anchor_hex = hex::encode(&anchor.encode().expect("encode"));
        (anchor_hex, anchor, path, salts[disclose])
    }

    fn proof_json(
        anchor_hex: &str,
        domain: &str,
        index: usize,
        count: usize,
        name: &str,
        value: &str,
        salt: &[u8; 32],
        path: &[String],
    ) -> String {
        let path_json: Vec<String> = path.iter().map(|h| format!("\"{h}\"")).collect();
        format!(
            r#"{{"anchor_hex":"{anchor_hex}","domain":"{domain}","index":{index},"count":{count},"attribute_name":"{name}","attribute_value":"{value}","salt_hex":"{}","path":[{}]}}"#,
            hex::encode(salt),
            path_json.join(",")
        )
    }

    #[test]
    fn valid_salted_inclusion_proof_against_dcan_v1() {
        let (anchor_hex, anchor, path, salt) = fixture(4, 1);
        let json = proof_json(
            &anchor_hex,
            SOVEREIGN_VAULT_DOMAIN,
            1,
            4,
            "policy_active",
            "true",
            &salt,
            &path,
        );
        let out = verify_l1_anchor_impl(&json).expect("impl");
        assert!(out.contains("\"valid\":true"), "out: {out}");
        assert!(
            out.contains("\"domain\":\"mastercoin-sovereign-vault/v1\""),
            "out: {out}"
        );
        assert!(
            out.contains(&format!(
                "\"root_hex\":\"{}\"",
                hex::encode(&anchor.merkle_root)
            )),
            "out: {out}"
        );
        assert!(out.contains("\"error\":\"\""), "out: {out}");

        let script = anchor.to_op_return_script().expect("script");
        let class_c = proof_json(
            &hex::encode(&script),
            SOVEREIGN_VAULT_DOMAIN,
            1,
            4,
            "policy_active",
            "true",
            &salt,
            &path,
        );
        let class_c_out = verify_l1_anchor_impl(&class_c).expect("class c");
        assert!(class_c_out.contains("\"valid\":true"), "out: {class_c_out}");
    }

    #[test]
    fn nested_proof_bundle_is_accepted() {
        let (anchor_hex, _, path, salt) = fixture(4, 1);
        let path_json: Vec<String> = path.iter().map(|h| format!("\"{h}\"")).collect();
        let json = format!(
            r#"{{"proof":{{"anchor_hex":"{anchor_hex}","domain":"{SOVEREIGN_VAULT_DOMAIN}","count":4,"path":[{}],"disclosed":{{"index":1,"name":"policy_active","value":"true","salt_hex":"{}"}}}}}}"#,
            path_json.join(","),
            hex::encode(&salt)
        );
        let out = verify_l1_anchor_impl(&json).expect("impl");
        assert!(out.contains("\"valid\":true"), "out: {out}");
    }

    #[test]
    fn tampered_leaf_is_rejected() {
        let (anchor_hex, _, path, salt) = fixture(4, 1);
        let json = proof_json(
            &anchor_hex,
            SOVEREIGN_VAULT_DOMAIN,
            1,
            4,
            "policy_active",
            "false",
            &salt,
            &path,
        );
        let out = verify_l1_anchor_impl(&json).expect("impl");
        assert!(out.contains("\"valid\":false"), "out: {out}");
        assert!(
            out.contains("Merkle root mismatch") || out.contains("mismatch"),
            "out: {out}"
        );
    }

    #[test]
    fn wrong_domain_is_rejected() {
        let (anchor_hex, _, path, salt) = fixture(4, 1);
        let json = proof_json(
            &anchor_hex,
            "mastercoin-record-contract/v1",
            1,
            4,
            "policy_active",
            "true",
            &salt,
            &path,
        );
        let out = verify_l1_anchor_impl(&json).expect("impl");
        assert!(out.contains("\"valid\":false"), "out: {out}");
        assert!(out.contains("wrong domain"), "out: {out}");
    }

    #[test]
    fn truncated_proof_is_rejected() {
        let (anchor_hex, _, mut path, salt) = fixture(4, 1);
        path.pop();
        let json = proof_json(
            &anchor_hex,
            SOVEREIGN_VAULT_DOMAIN,
            1,
            4,
            "policy_active",
            "true",
            &salt,
            &path,
        );
        let out = verify_l1_anchor_impl(&json).expect("impl");
        assert!(out.contains("\"valid\":false"), "out: {out}");
    }

    #[test]
    fn malformed_json_is_rejected() {
        for bad in [
            "{",
            "[]",
            "not-json",
            r#"{"anchor_hex":"zz"}"#,
            r#"{"domain":"x"}"#,
        ] {
            let out = verify_l1_anchor_impl(bad).expect("impl");
            assert!(out.contains("\"valid\":false"), "bad={bad} out={out}");
            assert!(out.contains("\"error\":"), "bad={bad} out={out}");
        }
    }

    fn json_object_after<'a>(raw: &'a str, marker: &str) -> &'a str {
        let start = raw
            .find(marker)
            .unwrap_or_else(|| panic!("missing {marker}"))
            + marker.len();
        let rest = raw[start..].trim_start();
        assert!(rest.starts_with('{'), "expected object after {marker}");
        let bytes = rest.as_bytes();
        let mut depth = 0i32;
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'"' => {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            break;
                        }
                        i += 1;
                    }
                }
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        return &rest[..=i];
                    }
                }
                _ => {}
            }
            i += 1;
        }
        panic!("unterminated object after {marker}");
    }

    #[test]
    fn shared_canonical_vectors_match_js_verifier() {
        let raw = include_str!(
            "../../../../web/sovereign-vault-demo/test/canonical_vectors.json"
        );
        let valid = json_object_after(raw, "\"valid\":");
        let valid_bundle = json_object_after(valid, "\"bundle\":");
        let valid_out = verify_l1_anchor_impl(valid_bundle).expect("valid");
        assert!(
            valid_out.contains("\"valid\":true"),
            "shared valid vector must pass: {valid_out}"
        );

        let mut rest = raw;
        let mut seen = 0usize;
        while let Some(idx) = rest.find("\"id\":") {
            rest = &rest[idx + 5..];
            let id_start = rest.find('"').expect("id quote") + 1;
            let id_end = rest[id_start..].find('"').expect("id end") + id_start;
            let id = &rest[id_start..id_end];
            let bundle = json_object_after(rest, "\"bundle\":");
            let out = verify_l1_anchor_impl(bundle).expect("impl");
            assert!(
                out.contains("\"valid\":false"),
                "shared negative vector {id} must fail: {out}"
            );
            seen += 1;
            rest = &rest[id_end..];
        }
        assert!(seen >= 14, "expected shared negative vectors, got {seen}");
    }

    #[test]
    fn pushdata1_class_c_reencoding_is_rejected() {
        let (anchor_hex, anchor, path, salt) = fixture(4, 1);
        let script = anchor.to_op_return_script().expect("script");
        assert_eq!(script.len(), 75);
        assert_eq!(script[1], 0x49);
        let mut pushdata1 = Vec::with_capacity(76);
        pushdata1.push(0x6a);
        pushdata1.push(0x4c);
        pushdata1.push(script[1]);
        pushdata1.extend_from_slice(&script[2..]);
        assert_eq!(pushdata1.len(), 76);
        let json = proof_json(
            &hex::encode(&pushdata1),
            SOVEREIGN_VAULT_DOMAIN,
            1,
            4,
            "policy_active",
            "true",
            &salt,
            &path,
        );
        let out = verify_l1_anchor_impl(&json).expect("impl");
        assert!(out.contains("\"valid\":false"), "out: {out}");
        let _ = anchor_hex;
    }
}
