//! Encrypted record bundle, legal-hold fence, and P2P title transfer.

use std::collections::BTreeMap;

use mastercoin_tx::SecretKey;
use mastercoin_wire::ductor_anchor::{ductor_merkle_root, ductor_profile_digest, DuctorL1Anchor};

use crate::crypto::{
    aead_open, aead_seal, dcan_leaf_hex, derive_nonce, field_commitment, hex_decode, hex_encode,
    parse_hex_fixed, push_lp, push_lp_str, require_nonzero, sha256_bytes, sign_digest, unwrap_dek,
    validate_id, validate_pubkey, verify_digest, wrap_dek, WrappedDek, DCAN_PROFILE, MAX_CHAIN,
    MAX_CIPHERTEXT, MAX_FIELDS_PER_RECORD, MAX_RECORDS, MAX_TEXT, TAG_ACCEPT, TAG_BUNDLE_ID,
    TAG_DELETE, TAG_LEGAL_HOLD, TAG_LEGAL_RELEASE, TAG_TRANSFER,
};
use crate::error::{RecordVaultError, Result};
use crate::json::{json_escape, Json};

const ALLOWED_KINDS: &[&str] = &["deed", "insurance", "maintenance", "warranty"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordField {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultRecord {
    pub record_id: String,
    pub kind: String,
    pub fields: Vec<RecordField>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldCommit {
    pub name: String,
    pub commit_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordCommit {
    pub record_id: String,
    pub kind: String,
    pub fields: Vec<FieldCommit>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHoldAttestation {
    pub hold_id: String,
    pub bundle_id: [u8; 32],
    pub authority_pubkey: [u8; 33],
    pub placed_unix: u64,
    pub reason: String,
    pub signature_der: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegalHoldRelease {
    pub hold_id: String,
    pub bundle_id: [u8; 32],
    pub authority_pubkey: [u8; 33],
    pub released_unix: u64,
    pub signature_der: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordBundle {
    pub version: u8,
    pub bundle_id: [u8; 32],
    pub owner_pubkey: [u8; 33],
    pub created_unix: u64,
    pub transfer_seq: u64,
    pub ciphertext: Vec<u8>,
    pub data_nonce: [u8; 12],
    pub data_tag: [u8; 16],
    pub wrapped_dek: WrappedDek,
    pub prev_anchor_digest: [u8; 32],
    pub chain_hashes: Vec<String>,
    pub legal_hold: Option<LegalHoldAttestation>,
    pub records_commit: Vec<RecordCommit>,
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferProof {
    pub bundle: RecordBundle,
    pub seller_pubkey: [u8; 33],
    pub buyer_pubkey: [u8; 33],
    pub seller_sig: Vec<u8>,
    pub buyer_accept_sig: Vec<u8>,
    pub transferred_unix: u64,
    pub dcan_payload: Vec<u8>,
    pub prev_anchor_digest: [u8; 32],
}

impl LegalHoldAttestation {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        push_lp_str(&mut b, &self.hold_id);
        b.extend_from_slice(&self.bundle_id);
        b.extend_from_slice(&self.authority_pubkey);
        b.extend_from_slice(&self.placed_unix.to_be_bytes());
        push_lp_str(&mut b, &self.reason);
        b
    }

    pub fn sign(mut self, authority_sk: &SecretKey) -> Result<Self> {
        self.authority_pubkey = authority_sk.compressed_pubkey();
        validate_id("hold_id", &self.hold_id, 64)?;
        if self.reason.is_empty() || self.reason.len() > MAX_TEXT {
            return Err(RecordVaultError::InvalidInput(
                "legal hold reason must be 1..=4096 bytes".into(),
            ));
        }
        if self.placed_unix == 0 {
            return Err(RecordVaultError::InvalidInput(
                "placed_unix must be >= 1".into(),
            ));
        }
        self.signature_der = sign_digest(authority_sk, TAG_LEGAL_HOLD, &self.canonical_payload());
        Ok(self)
    }

    pub fn verify(&self) -> Result<()> {
        validate_id("hold_id", &self.hold_id, 64)?;
        validate_pubkey(&self.authority_pubkey, "authority_pubkey")?;
        verify_digest(
            &self.authority_pubkey,
            TAG_LEGAL_HOLD,
            &self.canonical_payload(),
            &self.signature_der,
        )
    }
}

impl LegalHoldRelease {
    pub fn canonical_payload(&self) -> Vec<u8> {
        let mut b = Vec::new();
        push_lp_str(&mut b, &self.hold_id);
        b.extend_from_slice(&self.bundle_id);
        b.extend_from_slice(&self.authority_pubkey);
        b.extend_from_slice(&self.released_unix.to_be_bytes());
        b
    }

    pub fn sign(mut self, authority_sk: &SecretKey) -> Result<Self> {
        self.authority_pubkey = authority_sk.compressed_pubkey();
        if self.released_unix == 0 {
            return Err(RecordVaultError::InvalidInput(
                "released_unix must be >= 1".into(),
            ));
        }
        self.signature_der =
            sign_digest(authority_sk, TAG_LEGAL_RELEASE, &self.canonical_payload());
        Ok(self)
    }

    pub fn verify(&self, hold: &LegalHoldAttestation, now_unix: u64) -> Result<()> {
        self.verify_binding(hold, now_unix)
    }

    fn verify_binding(&self, hold: &LegalHoldAttestation, now_unix: u64) -> Result<()> {
        if self.hold_id != hold.hold_id {
            return Err(RecordVaultError::InvalidInput(
                "release hold_id does not match active hold".into(),
            ));
        }
        if self.bundle_id != hold.bundle_id {
            return Err(RecordVaultError::InvalidInput(
                "release bundle_id does not match active hold".into(),
            ));
        }
        if self.authority_pubkey != hold.authority_pubkey {
            return Err(RecordVaultError::InvalidSignature(
                "release authority does not match hold authority".into(),
            ));
        }
        if self.released_unix == 0 || self.released_unix > now_unix {
            return Err(RecordVaultError::InvalidInput(
                "release timestamp is missing or in the future".into(),
            ));
        }
        verify_digest(
            &self.authority_pubkey,
            TAG_LEGAL_RELEASE,
            &self.canonical_payload(),
            &self.signature_der,
        )
    }
}

fn encode_records(records: &[VaultRecord]) -> Result<Vec<u8>> {
    if records.is_empty() || records.len() > MAX_RECORDS {
        return Err(RecordVaultError::InvalidInput(format!(
            "records must contain 1..={MAX_RECORDS} entries"
        )));
    }
    let mut seen = BTreeMap::new();
    let mut out = Vec::new();
    out.extend_from_slice(&(records.len() as u32).to_be_bytes());
    for rec in records {
        validate_id("record_id", &rec.record_id, 64)?;
        if !ALLOWED_KINDS.contains(&rec.kind.as_str()) {
            return Err(RecordVaultError::InvalidInput(format!(
                "unsupported record kind '{}'",
                rec.kind
            )));
        }
        if rec.fields.is_empty() || rec.fields.len() > MAX_FIELDS_PER_RECORD {
            return Err(RecordVaultError::InvalidInput(format!(
                "record fields must contain 1..={MAX_FIELDS_PER_RECORD} entries"
            )));
        }
        if seen.insert(rec.record_id.clone(), ()).is_some() {
            return Err(RecordVaultError::InvalidInput("duplicate record_id".into()));
        }
        push_lp_str(&mut out, &rec.record_id);
        push_lp_str(&mut out, &rec.kind);
        out.extend_from_slice(&(rec.fields.len() as u32).to_be_bytes());
        let mut field_seen = BTreeMap::new();
        for f in &rec.fields {
            validate_id("field", &f.name, 64)?;
            if f.value.is_empty() || f.value.len() > MAX_TEXT {
                return Err(RecordVaultError::InvalidInput(
                    "field value must be 1..=4096 bytes".into(),
                ));
            }
            if field_seen.insert(f.name.clone(), ()).is_some() {
                return Err(RecordVaultError::InvalidInput(
                    "duplicate field name".into(),
                ));
            }
            push_lp_str(&mut out, &f.name);
            push_lp_str(&mut out, &f.value);
        }
    }
    Ok(out)
}

fn decode_records(bytes: &[u8]) -> Result<Vec<VaultRecord>> {
    let mut i = 0usize;
    let take = |i: &mut usize, n: usize| -> Result<&[u8]> {
        if *i + n > bytes.len() {
            return Err(RecordVaultError::InvalidInput(
                "truncated record payload".into(),
            ));
        }
        let s = &bytes[*i..*i + n];
        *i += n;
        Ok(s)
    };
    let n = u32::from_be_bytes(take(&mut i, 4)?.try_into().unwrap()) as usize;
    if n == 0 || n > MAX_RECORDS {
        return Err(RecordVaultError::InvalidInput(
            "invalid record count".into(),
        ));
    }
    let mut records = Vec::with_capacity(n);
    for _ in 0..n {
        let id_len = u32::from_be_bytes(take(&mut i, 4)?.try_into().unwrap()) as usize;
        let record_id = String::from_utf8(take(&mut i, id_len)?.to_vec())
            .map_err(|_| RecordVaultError::InvalidInput("record_id utf8".into()))?;
        let kind_len = u32::from_be_bytes(take(&mut i, 4)?.try_into().unwrap()) as usize;
        let kind = String::from_utf8(take(&mut i, kind_len)?.to_vec())
            .map_err(|_| RecordVaultError::InvalidInput("kind utf8".into()))?;
        let fc = u32::from_be_bytes(take(&mut i, 4)?.try_into().unwrap()) as usize;
        if fc == 0 || fc > MAX_FIELDS_PER_RECORD {
            return Err(RecordVaultError::InvalidInput("invalid field count".into()));
        }
        let mut fields = Vec::with_capacity(fc);
        for _ in 0..fc {
            let nl = u32::from_be_bytes(take(&mut i, 4)?.try_into().unwrap()) as usize;
            let name = String::from_utf8(take(&mut i, nl)?.to_vec())
                .map_err(|_| RecordVaultError::InvalidInput("field name utf8".into()))?;
            let vl = u32::from_be_bytes(take(&mut i, 4)?.try_into().unwrap()) as usize;
            let value = String::from_utf8(take(&mut i, vl)?.to_vec())
                .map_err(|_| RecordVaultError::InvalidInput("field value utf8".into()))?;
            fields.push(RecordField { name, value });
        }
        records.push(VaultRecord {
            record_id,
            kind,
            fields,
        });
    }
    if i != bytes.len() {
        return Err(RecordVaultError::InvalidInput(
            "trailing bytes in record payload".into(),
        ));
    }
    Ok(records)
}

fn commitments_for(records: &[VaultRecord]) -> Vec<RecordCommit> {
    records
        .iter()
        .map(|r| RecordCommit {
            record_id: r.record_id.clone(),
            kind: r.kind.clone(),
            fields: r
                .fields
                .iter()
                .map(|f| FieldCommit {
                    name: f.name.clone(),
                    commit_hex: hex_encode(&field_commitment(&r.record_id, &f.name, &f.value)),
                })
                .collect(),
        })
        .collect()
}

pub fn seal_dcan(chain_hashes: &[String], epoch_seq: u64) -> Result<DuctorL1Anchor> {
    if chain_hashes.is_empty() || chain_hashes.len() > MAX_CHAIN {
        return Err(RecordVaultError::InvalidInput(
            "DCAN chain must contain 1..=4096 leaves".into(),
        ));
    }
    let refs: Vec<&str> = chain_hashes.iter().map(|s| s.as_str()).collect();
    let root =
        ductor_merkle_root(&refs).map_err(|e| RecordVaultError::InvalidInput(e.to_string()))?;
    let anchor = DuctorL1Anchor {
        epoch_seq,
        entry_count: chain_hashes.len() as u32,
        merkle_root: root,
        profile_digest: ductor_profile_digest(DCAN_PROFILE),
    };
    anchor
        .validate()
        .map_err(|e| RecordVaultError::InvalidInput(e.to_string()))?;
    if anchor.profile_digest.iter().all(|&b| b == 0) {
        return Err(RecordVaultError::InvalidInput(
            "DCAN profile_digest must not be all zero".into(),
        ));
    }
    Ok(anchor)
}

fn append_chain(bundle: &mut RecordBundle, event: &[u8]) -> Result<DuctorL1Anchor> {
    if bundle.chain_hashes.len() >= MAX_CHAIN {
        return Err(RecordVaultError::InvalidInput("DCAN chain is full".into()));
    }
    bundle.chain_hashes.push(dcan_leaf_hex(event));
    let epoch = bundle.transfer_seq.saturating_add(1).max(1);
    let anchor = seal_dcan(&bundle.chain_hashes, epoch)?;
    bundle.prev_anchor_digest = anchor.merkle_root;
    Ok(anchor)
}

pub fn create_record_bundle(
    owner_sk: &SecretKey,
    records: &[VaultRecord],
    created_unix: u64,
    entropy: &[u8; 32],
    dek: &[u8; 32],
) -> Result<RecordBundle> {
    if created_unix == 0 {
        return Err(RecordVaultError::InvalidInput(
            "created_unix must be >= 1".into(),
        ));
    }
    require_nonzero(entropy, "entropy")?;
    require_nonzero(dek, "dek")?;
    let owner_pk = owner_sk.compressed_pubkey();
    validate_pubkey(&owner_pk, "owner_pubkey")?;
    let mut id_in = Vec::new();
    id_in.extend_from_slice(&owner_pk);
    id_in.extend_from_slice(&created_unix.to_be_bytes());
    id_in.extend_from_slice(entropy);
    let bundle_id = crate::crypto::vault_tagged_hash(TAG_BUNDLE_ID, &id_in);
    let payload = encode_records(records)?;
    let nonce = derive_nonce(entropy, "bundle-data");
    let (ciphertext, tag) = aead_seal(dek, &nonce, &bundle_id, &payload)?;
    let wrapped = wrap_dek(dek, &owner_pk, &bundle_id, entropy)?;
    let mut bundle = RecordBundle {
        version: 1,
        bundle_id,
        owner_pubkey: owner_pk,
        created_unix,
        transfer_seq: 0,
        ciphertext,
        data_nonce: nonce,
        data_tag: tag,
        wrapped_dek: wrapped,
        prev_anchor_digest: [0u8; 32],
        chain_hashes: Vec::new(),
        legal_hold: None,
        records_commit: commitments_for(records),
        epoch: 1,
    };
    let mut event = Vec::new();
    push_lp_str(&mut event, "create");
    event.extend_from_slice(&bundle.bundle_id);
    event.extend_from_slice(&bundle.owner_pubkey);
    append_chain(&mut bundle, &event)?;
    Ok(bundle)
}

pub fn open_record_bundle(owner_sk: &SecretKey, bundle: &RecordBundle) -> Result<Vec<VaultRecord>> {
    if owner_sk.compressed_pubkey() != bundle.owner_pubkey {
        return Err(RecordVaultError::Crypto(
            "owner key does not match bundle owner_pubkey".into(),
        ));
    }
    let dek = unwrap_dek(owner_sk, &bundle.wrapped_dek, &bundle.bundle_id)?;
    let pt = aead_open(
        &dek,
        &bundle.data_nonce,
        &bundle.bundle_id,
        &bundle.ciphertext,
        &bundle.data_tag,
    )?;
    decode_records(&pt)
}

fn require_trusted_authority(authority: &[u8; 33], trusted: &[[u8; 33]]) -> Result<()> {
    if trusted.is_empty() {
        return Err(RecordVaultError::InvalidInput(
            "trusted_hold_authorities must be supplied and non-empty".into(),
        ));
    }
    if !trusted.iter().any(|pk| pk == authority) {
        return Err(RecordVaultError::InvalidSignature(
            "hold authority is not in the trusted authority set".into(),
        ));
    }
    Ok(())
}

fn hold_chain_event(hold: &LegalHoldAttestation) -> Vec<u8> {
    let mut event = Vec::new();
    push_lp_str(&mut event, "legal-hold");
    event.extend_from_slice(&hold.canonical_payload());
    event.extend_from_slice(&hold.signature_der);
    event
}

fn release_chain_event(release: &LegalHoldRelease) -> Vec<u8> {
    let mut event = Vec::new();
    push_lp_str(&mut event, "legal-release");
    event.extend_from_slice(&release.canonical_payload());
    event.extend_from_slice(&release.signature_der);
    event
}

pub fn place_legal_hold(
    bundle: &mut RecordBundle,
    hold: LegalHoldAttestation,
    trusted_hold_authorities: &[[u8; 33]],
) -> Result<()> {
    hold.verify()?;
    require_trusted_authority(&hold.authority_pubkey, trusted_hold_authorities)?;
    if hold.bundle_id != bundle.bundle_id {
        return Err(RecordVaultError::InvalidInput(
            "legal hold bundle_id mismatch".into(),
        ));
    }
    if bundle.legal_hold.is_some() {
        return Err(RecordVaultError::InvalidInput(
            "bundle already has an active legal hold".into(),
        ));
    }
    append_chain(bundle, &hold_chain_event(&hold))?;
    bundle.legal_hold = Some(hold);
    Ok(())
}

fn enforce_legal_hold(
    bundle: &RecordBundle,
    release: Option<&LegalHoldRelease>,
    now_unix: u64,
    trusted_hold_authorities: &[[u8; 33]],
) -> Result<()> {
    if let Some(hold) = &bundle.legal_hold {
        hold.verify()?;
        require_trusted_authority(&hold.authority_pubkey, trusted_hold_authorities)?;
        match release {
            Some(rel) => {
                require_trusted_authority(&rel.authority_pubkey, trusted_hold_authorities)?;
                rel.verify(hold, now_unix)
            }
            None => Err(RecordVaultError::LegalHoldActive {
                hold_id: hold.hold_id.clone(),
            }),
        }
    } else if release.is_some() {
        Err(RecordVaultError::InvalidInput(
            "release attestation supplied but no active legal hold".into(),
        ))
    } else {
        Ok(())
    }
}

fn transfer_payload(
    bundle_id: &[u8; 32],
    transfer_seq: u64,
    seller: &[u8; 33],
    buyer: &[u8; 33],
    ciphertext: &[u8],
    wrapped: &WrappedDek,
    prev_anchor: &[u8; 32],
    now_unix: u64,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(bundle_id);
    b.extend_from_slice(&transfer_seq.to_be_bytes());
    b.extend_from_slice(seller);
    b.extend_from_slice(buyer);
    b.extend_from_slice(&sha256_bytes(ciphertext));
    let mut wrap_bytes = Vec::new();
    wrap_bytes.extend_from_slice(&wrapped.ephemeral_pubkey);
    wrap_bytes.extend_from_slice(&wrapped.nonce);
    wrap_bytes.extend_from_slice(&wrapped.tag);
    push_lp(&mut wrap_bytes, &wrapped.ciphertext);
    b.extend_from_slice(&sha256_bytes(&wrap_bytes));
    b.extend_from_slice(prev_anchor);
    b.extend_from_slice(&now_unix.to_be_bytes());
    b
}

/// Transfer an encrypted record bundle from Seller to Buyer.
pub fn transfer_record_bundle(
    bundle: &RecordBundle,
    seller_sk: &SecretKey,
    buyer_sk: &SecretKey,
    now_unix: u64,
    entropy: &[u8; 32],
    release: Option<&LegalHoldRelease>,
    trusted_hold_authorities: &[[u8; 33]],
) -> Result<TransferProof> {
    if now_unix == 0 {
        return Err(RecordVaultError::InvalidInput(
            "now_unix must be >= 1".into(),
        ));
    }
    require_nonzero(entropy, "entropy")?;
    if bundle.version != 1 {
        return Err(RecordVaultError::InvalidInput(
            "unsupported bundle version".into(),
        ));
    }
    enforce_legal_hold(bundle, release, now_unix, trusted_hold_authorities)?;
    let seller_pk = seller_sk.compressed_pubkey();
    let buyer_pk = buyer_sk.compressed_pubkey();
    if seller_pk != bundle.owner_pubkey {
        return Err(RecordVaultError::InvalidSignature(
            "seller is not the current bundle owner".into(),
        ));
    }
    if buyer_pk == seller_pk {
        return Err(RecordVaultError::InvalidInput(
            "buyer_pubkey must differ from seller_pubkey".into(),
        ));
    }
    validate_pubkey(&buyer_pk, "buyer_pubkey")?;

    let dek = unwrap_dek(seller_sk, &bundle.wrapped_dek, &bundle.bundle_id)?;
    let plaintext = aead_open(
        &dek,
        &bundle.data_nonce,
        &bundle.bundle_id,
        &bundle.ciphertext,
        &bundle.data_tag,
    )?;
    let new_nonce = derive_nonce(entropy, "bundle-data-xfer");
    let (new_ct, new_tag) = aead_seal(&dek, &new_nonce, &bundle.bundle_id, &plaintext)?;
    let new_wrap = wrap_dek(&dek, &buyer_pk, &bundle.bundle_id, entropy)?;

    let next_seq = bundle.transfer_seq.saturating_add(1);
    let prev = bundle.prev_anchor_digest;
    let payload = transfer_payload(
        &bundle.bundle_id,
        next_seq,
        &seller_pk,
        &buyer_pk,
        &new_ct,
        &new_wrap,
        &prev,
        now_unix,
    );
    let seller_sig = sign_digest(seller_sk, TAG_TRANSFER, &payload);
    let mut accept = Vec::new();
    accept.extend_from_slice(&crate::crypto::vault_tagged_hash(TAG_TRANSFER, &payload));
    accept.extend_from_slice(&buyer_pk);
    let buyer_sig = sign_digest(buyer_sk, TAG_ACCEPT, &accept);

    let mut next = bundle.clone();
    next.owner_pubkey = buyer_pk;
    next.transfer_seq = next_seq;
    next.ciphertext = new_ct;
    next.data_nonce = new_nonce;
    next.data_tag = new_tag;
    next.wrapped_dek = new_wrap;
    if let Some(rel) = release {
        append_chain(&mut next, &release_chain_event(rel))?;
        next.legal_hold = None;
    }
    let mut event = Vec::new();
    push_lp_str(&mut event, "transfer");
    event.extend_from_slice(&payload);
    event.extend_from_slice(&seller_sig);
    event.extend_from_slice(&buyer_sig);
    let anchor = append_chain(&mut next, &event)?;
    let dcan_payload = anchor
        .encode()
        .map_err(|e| RecordVaultError::InvalidInput(e.to_string()))?;

    Ok(TransferProof {
        bundle: next,
        seller_pubkey: seller_pk,
        buyer_pubkey: buyer_pk,
        seller_sig,
        buyer_accept_sig: buyer_sig,
        transferred_unix: now_unix,
        dcan_payload,
        prev_anchor_digest: prev,
    })
}

pub fn verify_record_bundle_transfer(
    previous: &RecordBundle,
    proof: &TransferProof,
    buyer_sk: Option<&SecretKey>,
    now_unix: u64,
    trusted_hold_authorities: &[[u8; 33]],
    release: Option<&LegalHoldRelease>,
) -> Result<()> {
    if now_unix == 0 {
        return Err(RecordVaultError::InvalidInput(
            "now_unix must be >= 1".into(),
        ));
    }
    enforce_legal_hold(previous, release, now_unix, trusted_hold_authorities)?;
    if previous.legal_hold.is_some() {
        if proof.bundle.legal_hold.is_some() {
            return Err(RecordVaultError::LegalHoldActive {
                hold_id: previous
                    .legal_hold
                    .as_ref()
                    .map(|h| h.hold_id.clone())
                    .unwrap_or_default(),
            });
        }
    } else if proof.bundle.legal_hold.is_some() {
        return Err(RecordVaultError::InvalidInput(
            "transfer proof must not invent a legal hold".into(),
        ));
    }
    if proof.bundle.chain_hashes.len() < previous.chain_hashes.len()
        || proof.bundle.chain_hashes[..previous.chain_hashes.len()] != previous.chain_hashes[..]
    {
        return Err(RecordVaultError::Replay(
            "transfer proof provenance chain does not extend the previous bundle".into(),
        ));
    }
    if proof.bundle.bundle_id != previous.bundle_id {
        return Err(RecordVaultError::Replay(
            "transfer proof bundle_id does not match previous bundle".into(),
        ));
    }
    if proof.bundle.transfer_seq != previous.transfer_seq.saturating_add(1) {
        return Err(RecordVaultError::Replay(
            "transfer_seq is not previous + 1".into(),
        ));
    }
    if proof.prev_anchor_digest != previous.prev_anchor_digest {
        return Err(RecordVaultError::Replay(
            "prev_anchor_digest does not match previous bundle".into(),
        ));
    }
    if proof.seller_pubkey != previous.owner_pubkey {
        return Err(RecordVaultError::InvalidSignature(
            "seller_pubkey is not the previous owner".into(),
        ));
    }
    if proof.buyer_pubkey != proof.bundle.owner_pubkey {
        return Err(RecordVaultError::InvalidSignature(
            "buyer_pubkey is not the new owner".into(),
        ));
    }
    let payload = transfer_payload(
        &proof.bundle.bundle_id,
        proof.bundle.transfer_seq,
        &proof.seller_pubkey,
        &proof.buyer_pubkey,
        &proof.bundle.ciphertext,
        &proof.bundle.wrapped_dek,
        &proof.prev_anchor_digest,
        proof.transferred_unix,
    );
    verify_digest(
        &proof.seller_pubkey,
        TAG_TRANSFER,
        &payload,
        &proof.seller_sig,
    )?;
    let mut accept = Vec::new();
    accept.extend_from_slice(&crate::crypto::vault_tagged_hash(TAG_TRANSFER, &payload));
    accept.extend_from_slice(&proof.buyer_pubkey);
    verify_digest(
        &proof.buyer_pubkey,
        TAG_ACCEPT,
        &accept,
        &proof.buyer_accept_sig,
    )?;

    let anchor = DuctorL1Anchor::decode(&proof.dcan_payload)
        .map_err(|e| RecordVaultError::InvalidInput(e.to_string()))?;
    if anchor.profile_digest != ductor_profile_digest(DCAN_PROFILE) {
        return Err(RecordVaultError::InvalidInput(
            "DCAN profile_digest mismatch for mastercoin-record-vault/v1".into(),
        ));
    }
    let expected = seal_dcan(
        &proof.bundle.chain_hashes,
        proof.bundle.transfer_seq.saturating_add(1).max(1),
    )?;
    if expected.merkle_root != anchor.merkle_root || expected.entry_count != anchor.entry_count {
        return Err(RecordVaultError::InvalidInput(
            "DCAN merkle root does not match provenance chain".into(),
        ));
    }
    if proof.bundle.prev_anchor_digest != anchor.merkle_root {
        return Err(RecordVaultError::InvalidInput(
            "bundle prev_anchor_digest does not match DCAN root".into(),
        ));
    }
    if let Some(sk) = buyer_sk {
        if sk.compressed_pubkey() != proof.buyer_pubkey {
            return Err(RecordVaultError::Crypto(
                "provided buyer key is not the transfer recipient".into(),
            ));
        }
        let _ = open_record_bundle(sk, &proof.bundle)?;
    }
    Ok(())
}

fn delete_or_burn(
    bundle: &RecordBundle,
    owner_sk: &SecretKey,
    now_unix: u64,
    release: Option<&LegalHoldRelease>,
    trusted_hold_authorities: &[[u8; 33]],
    action: &str,
) -> Result<RecordBundle> {
    if now_unix == 0 {
        return Err(RecordVaultError::InvalidInput(
            "now_unix must be >= 1".into(),
        ));
    }
    enforce_legal_hold(bundle, release, now_unix, trusted_hold_authorities)?;
    if owner_sk.compressed_pubkey() != bundle.owner_pubkey {
        return Err(RecordVaultError::InvalidSignature(
            "only the current owner may delete or burn the bundle".into(),
        ));
    }
    let mut payload = Vec::new();
    push_lp_str(&mut payload, action);
    payload.extend_from_slice(&bundle.bundle_id);
    payload.extend_from_slice(&now_unix.to_be_bytes());
    let _sig = sign_digest(owner_sk, TAG_DELETE, &payload);
    let mut next = bundle.clone();
    next.ciphertext.clear();
    next.records_commit.clear();
    next.wrapped_dek.ciphertext.clear();
    if let Some(rel) = release {
        append_chain(&mut next, &release_chain_event(rel))?;
        next.legal_hold = None;
    }
    let mut event = Vec::new();
    push_lp_str(&mut event, action);
    event.extend_from_slice(&payload);
    append_chain(&mut next, &event)?;
    Ok(next)
}

pub fn delete_record_bundle(
    bundle: &RecordBundle,
    owner_sk: &SecretKey,
    now_unix: u64,
    release: Option<&LegalHoldRelease>,
    trusted_hold_authorities: &[[u8; 33]],
) -> Result<RecordBundle> {
    delete_or_burn(
        bundle,
        owner_sk,
        now_unix,
        release,
        trusted_hold_authorities,
        "delete",
    )
}

pub fn burn_record_bundle(
    bundle: &RecordBundle,
    owner_sk: &SecretKey,
    now_unix: u64,
    release: Option<&LegalHoldRelease>,
    trusted_hold_authorities: &[[u8; 33]],
) -> Result<RecordBundle> {
    delete_or_burn(
        bundle,
        owner_sk,
        now_unix,
        release,
        trusted_hold_authorities,
        "burn",
    )
}

pub fn lookup_commitment<'a>(
    bundle: &'a RecordBundle,
    record_id: &str,
    field: &str,
) -> Result<&'a str> {
    for rec in &bundle.records_commit {
        if rec.record_id == record_id {
            for f in &rec.fields {
                if f.name == field {
                    return Ok(&f.commit_hex);
                }
            }
            return Err(RecordVaultError::OutOfScope(format!(
                "field '{field}' is not committed on record '{record_id}'"
            )));
        }
    }
    Err(RecordVaultError::OutOfScope(format!(
        "record_id '{record_id}' is not in the bundle"
    )))
}

// ----- JSON codec -----

fn req_str<'a>(obj: &'a Json, key: &str) -> Result<&'a str> {
    obj.get(key)?.as_str()
}

fn req_u64(obj: &Json, key: &str) -> Result<u64> {
    obj.get(key)?.as_u64()
}

pub fn records_from_json(v: &Json) -> Result<Vec<VaultRecord>> {
    let mut out = Vec::new();
    for item in v.as_array()? {
        let record_id = req_str(item, "record_id")?.to_string();
        let kind = req_str(item, "kind")?.to_string();
        let mut fields = Vec::new();
        match item.get("fields")? {
            Json::Object(map) => {
                for (k, val) in map {
                    fields.push(RecordField {
                        name: k.clone(),
                        value: val.as_str()?.to_string(),
                    });
                }
            }
            Json::Array(arr) => {
                for f in arr {
                    fields.push(RecordField {
                        name: req_str(f, "name")?.to_string(),
                        value: req_str(f, "value")?.to_string(),
                    });
                }
            }
            _ => {
                return Err(RecordVaultError::InvalidInput(
                    "fields must be an object or array".into(),
                ))
            }
        }
        out.push(VaultRecord {
            record_id,
            kind,
            fields,
        });
    }
    Ok(out)
}

pub fn bundle_to_json(bundle: &RecordBundle) -> String {
    let hold = match &bundle.legal_hold {
        Some(h) => format!(
            r#"{{"hold_id":"{}","bundle_id":"{}","authority_pubkey":"{}","placed_unix":"{}","reason":"{}","signature_hex":"{}"}}"#,
            json_escape(&h.hold_id),
            hex_encode(&h.bundle_id),
            hex_encode(&h.authority_pubkey),
            h.placed_unix,
            json_escape(&h.reason),
            hex_encode(&h.signature_der)
        ),
        None => "null".into(),
    };
    let chain = bundle
        .chain_hashes
        .iter()
        .map(|h| format!("\"{}\"", json_escape(h)))
        .collect::<Vec<_>>()
        .join(",");
    let commits = bundle
        .records_commit
        .iter()
        .map(|r| {
            let fields = r
                .fields
                .iter()
                .map(|f| {
                    format!(
                        r#"{{"name":"{}","commit_hex":"{}"}}"#,
                        json_escape(&f.name),
                        f.commit_hex
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(
                r#"{{"record_id":"{}","kind":"{}","fields":[{}]}}"#,
                json_escape(&r.record_id),
                json_escape(&r.kind),
                fields
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"version":{},"bundle_id":"{}","owner_pubkey":"{}","created_unix":"{}","transfer_seq":"{}","ciphertext_hex":"{}","data_nonce_hex":"{}","data_tag_hex":"{}","wrapped_dek_hex":"{}","wrap_ephemeral_pubkey":"{}","wrap_nonce_hex":"{}","wrap_tag_hex":"{}","prev_anchor_digest":"{}","chain_hashes":[{}],"legal_hold":{},"records_commit":[{}],"epoch":"{}"}}"#,
        bundle.version,
        hex_encode(&bundle.bundle_id),
        hex_encode(&bundle.owner_pubkey),
        bundle.created_unix,
        bundle.transfer_seq,
        hex_encode(&bundle.ciphertext),
        hex_encode(&bundle.data_nonce),
        hex_encode(&bundle.data_tag),
        hex_encode(&bundle.wrapped_dek.ciphertext),
        hex_encode(&bundle.wrapped_dek.ephemeral_pubkey),
        hex_encode(&bundle.wrapped_dek.nonce),
        hex_encode(&bundle.wrapped_dek.tag),
        hex_encode(&bundle.prev_anchor_digest),
        chain,
        hold,
        commits,
        bundle.epoch
    )
}

pub fn bundle_from_json(v: &Json) -> Result<RecordBundle> {
    let version = req_u64(v, "version")? as u8;
    if version != 1 {
        return Err(RecordVaultError::InvalidInput(
            "bundle version must be 1".into(),
        ));
    }
    let ciphertext = hex_decode(req_str(v, "ciphertext_hex")?)?;
    if ciphertext.len() > MAX_CIPHERTEXT {
        return Err(RecordVaultError::InvalidInput(
            "ciphertext too large".into(),
        ));
    }
    let mut chain_hashes = Vec::new();
    for h in v.get("chain_hashes")?.as_array()? {
        let s = h.as_str()?.to_string();
        if s.len() != 64 {
            return Err(RecordVaultError::InvalidInput(
                "chain hash must be 64 hex chars".into(),
            ));
        }
        chain_hashes.push(s);
    }
    let legal_hold = match v.get_opt("legal_hold")? {
        None | Some(Json::Null) => None,
        Some(h) => Some(LegalHoldAttestation {
            hold_id: req_str(h, "hold_id")?.to_string(),
            bundle_id: parse_hex_fixed(req_str(h, "bundle_id")?, "hold.bundle_id")?,
            authority_pubkey: parse_hex_fixed(req_str(h, "authority_pubkey")?, "authority_pubkey")?,
            placed_unix: req_u64(h, "placed_unix")?,
            reason: req_str(h, "reason")?.to_string(),
            signature_der: hex_decode(req_str(h, "signature_hex")?)?,
        }),
    };
    let mut records_commit = Vec::new();
    if let Some(arr) = v.get_opt("records_commit")? {
        for r in arr.as_array()? {
            let mut fields = Vec::new();
            for f in r.get("fields")?.as_array()? {
                fields.push(FieldCommit {
                    name: req_str(f, "name")?.to_string(),
                    commit_hex: req_str(f, "commit_hex")?.to_string(),
                });
            }
            records_commit.push(RecordCommit {
                record_id: req_str(r, "record_id")?.to_string(),
                kind: req_str(r, "kind")?.to_string(),
                fields,
            });
        }
    }
    let epoch = match v.get_opt("epoch")? {
        Some(e) => e.as_u64()?,
        None => 1,
    };
    Ok(RecordBundle {
        version,
        bundle_id: parse_hex_fixed(req_str(v, "bundle_id")?, "bundle_id")?,
        owner_pubkey: parse_hex_fixed(req_str(v, "owner_pubkey")?, "owner_pubkey")?,
        created_unix: req_u64(v, "created_unix")?,
        transfer_seq: req_u64(v, "transfer_seq")?,
        ciphertext,
        data_nonce: parse_hex_fixed(req_str(v, "data_nonce_hex")?, "data_nonce")?,
        data_tag: parse_hex_fixed(req_str(v, "data_tag_hex")?, "data_tag")?,
        wrapped_dek: WrappedDek {
            ephemeral_pubkey: parse_hex_fixed(
                req_str(v, "wrap_ephemeral_pubkey")?,
                "wrap_ephemeral_pubkey",
            )?,
            nonce: parse_hex_fixed(req_str(v, "wrap_nonce_hex")?, "wrap_nonce")?,
            ciphertext: hex_decode(req_str(v, "wrapped_dek_hex")?)?,
            tag: parse_hex_fixed(req_str(v, "wrap_tag_hex")?, "wrap_tag")?,
        },
        prev_anchor_digest: parse_hex_fixed(
            req_str(v, "prev_anchor_digest")?,
            "prev_anchor_digest",
        )?,
        chain_hashes,
        legal_hold,
        records_commit,
        epoch,
    })
}

pub fn hold_from_json(v: &Json) -> Result<LegalHoldAttestation> {
    Ok(LegalHoldAttestation {
        hold_id: req_str(v, "hold_id")?.to_string(),
        bundle_id: parse_hex_fixed(req_str(v, "bundle_id")?, "hold.bundle_id")?,
        authority_pubkey: parse_hex_fixed(req_str(v, "authority_pubkey")?, "authority_pubkey")?,
        placed_unix: req_u64(v, "placed_unix")?,
        reason: req_str(v, "reason")?.to_string(),
        signature_der: hex_decode(req_str(v, "signature_hex")?)?,
    })
}

pub fn release_from_json(v: &Json) -> Result<LegalHoldRelease> {
    Ok(LegalHoldRelease {
        hold_id: req_str(v, "hold_id")?.to_string(),
        bundle_id: parse_hex_fixed(req_str(v, "bundle_id")?, "release.bundle_id")?,
        authority_pubkey: parse_hex_fixed(req_str(v, "authority_pubkey")?, "authority_pubkey")?,
        released_unix: req_u64(v, "released_unix")?,
        signature_der: hex_decode(req_str(v, "signature_hex")?)?,
    })
}

pub fn hold_to_json(h: &LegalHoldAttestation) -> String {
    format!(
        r#"{{"hold_id":"{}","bundle_id":"{}","authority_pubkey":"{}","placed_unix":"{}","reason":"{}","signature_hex":"{}"}}"#,
        json_escape(&h.hold_id),
        hex_encode(&h.bundle_id),
        hex_encode(&h.authority_pubkey),
        h.placed_unix,
        json_escape(&h.reason),
        hex_encode(&h.signature_der)
    )
}

pub fn release_to_json(h: &LegalHoldRelease) -> String {
    format!(
        r#"{{"hold_id":"{}","bundle_id":"{}","authority_pubkey":"{}","released_unix":"{}","signature_hex":"{}"}}"#,
        json_escape(&h.hold_id),
        hex_encode(&h.bundle_id),
        hex_encode(&h.authority_pubkey),
        h.released_unix,
        hex_encode(&h.signature_der)
    )
}

pub fn proof_to_json(p: &TransferProof) -> String {
    format!(
        r#"{{"bundle":{},"seller_pubkey":"{}","buyer_pubkey":"{}","seller_sig_hex":"{}","buyer_accept_sig_hex":"{}","transferred_unix":"{}","dcan_payload_hex":"{}","prev_anchor_digest":"{}"}}"#,
        bundle_to_json(&p.bundle),
        hex_encode(&p.seller_pubkey),
        hex_encode(&p.buyer_pubkey),
        hex_encode(&p.seller_sig),
        hex_encode(&p.buyer_accept_sig),
        p.transferred_unix,
        hex_encode(&p.dcan_payload),
        hex_encode(&p.prev_anchor_digest)
    )
}

pub fn proof_from_json(v: &Json) -> Result<TransferProof> {
    Ok(TransferProof {
        bundle: bundle_from_json(v.get("bundle")?)?,
        seller_pubkey: parse_hex_fixed(req_str(v, "seller_pubkey")?, "seller_pubkey")?,
        buyer_pubkey: parse_hex_fixed(req_str(v, "buyer_pubkey")?, "buyer_pubkey")?,
        seller_sig: hex_decode(req_str(v, "seller_sig_hex")?)?,
        buyer_accept_sig: hex_decode(req_str(v, "buyer_accept_sig_hex")?)?,
        transferred_unix: req_u64(v, "transferred_unix")?,
        dcan_payload: hex_decode(req_str(v, "dcan_payload_hex")?)?,
        prev_anchor_digest: parse_hex_fixed(
            req_str(v, "prev_anchor_digest")?,
            "prev_anchor_digest",
        )?,
    })
}
