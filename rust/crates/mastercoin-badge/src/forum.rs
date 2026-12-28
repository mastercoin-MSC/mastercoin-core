//! Private Gated Mastercoin Discussion Forums (Hybrid L2 ZK Badge + Off-Chain E2EE).
//!
//! - Access control & optional tier flair (e.g. `[1+ MSC]`, `[100+ MSC]`) are enforced
//!   via [`ZkMscBadgeProof`] (zero balance/address leakage) + [`BadgeNullifierRegistry`].
//! - Post content travels off-chain (Tor / P2P / self-hosted relay) encrypted under the
//!   room's epoch key using quantum-resistant Encrypt-then-MAC (`SHAKE256` keystream +
//!   keyed `SHA3-256` MAC verified in constant time via `ct_eq_bytes`).
//! - Authors sign each envelope with their badge-bound ephemeral `posting_sk` (BIP-340).
//! - Room logs compute a compact RFC 9162 §2.1 SHA-256 Merkle root over envelope digests
//!   suitable for optional 75-byte Bitcoin L1 `OP_RETURN` tamper-evident anchoring
//!   (zero post text or handles ever touch Bitcoin L1).

use std::collections::{BTreeMap, BTreeSet};

use mastercoin_shielded::keccak::{sha3_256, shake256};
use mastercoin_shielded::secp256k1::{fill_os_random, zeroize_bytes};
use mastercoin_shielded::zeroize::ct_eq_bytes;
use mastercoin_tx::{verify_bip340_schnorr, SecretKey};
use mastercoin_wire::hash::sha256;
use mastercoin_wire::vote::network_tag;
use mastercoin_wire::Network;

use crate::l1_badge::{verify_l1_msc_badge, L1BadgeProof, L1BalanceSnapshot};
use crate::tiers::{validate_handle, validate_scope_id, validate_xonly_pubkey, MscTier};
use crate::zk_badge::{
    verify_zk_msc_badge, BadgeNullifierRegistry, ShieldedMscNotePublic, ZkMscBadgeProof,
};

/// Maximum plaintext post body bytes (`16 KiB`) to bound relay and verifier memory.
pub const MAX_FORUM_BODY_BYTES: usize = 16_384;

/// Maximum envelopes retained in one in-memory [`ForumRoomLog`] window.
pub const MAX_ROOM_LOG_POSTS: usize = 50_000;

/// Maximum admitted members retained in one [`ForumRoomLog`] epoch window (bounds relay memory).
pub const MAX_ROOM_MEMBERS: usize = 10_000;

const FORUM_AEAD_SUBKEY_DOMAIN: &[u8] = b"MCFM-E2EE-SUBKEY-V1\x00";
const FORUM_AEAD_KEYSTREAM_DOMAIN: &[u8] = b"MCFM-E2EE-STREAM-V1\x00";
const FORUM_AEAD_MAC_DOMAIN: &[u8] = b"MCFM-E2EE-MAC-V1\x00";
const FORUM_POST_SIG_DOMAIN: &[u8] = b"MCFM-POST-SIG-V1\x00";
const FORUM_ENVELOPE_HASH_DOMAIN: &[u8] = b"MCFM-ENV-HASH-V1\x00";
const FORUM_MERKLE_LEAF_PREFIX: &[u8] = b"\x00mcfm-post-v1\n";
const FORUM_MERKLE_NODE_PREFIX: u8 = 0x01;

/// Symmetric 32-byte E2EE room key (distributed out-of-band or via ML-KEM-768 + X25519
/// invite to verified badge holders; rotated each epoch).
pub struct ForumRoomKey {
    bytes: [u8; 32],
}

impl Drop for ForumRoomKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

impl std::fmt::Debug for ForumRoomKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForumRoomKey")
            .field("bytes", &"[redacted]")
            .finish()
    }
}

impl ForumRoomKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, String> {
        if bytes == [0u8; 32] {
            return Err("ForumRoomKey must not be all zeros".to_string());
        }
        Ok(Self { bytes })
    }

    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        while bytes == [0u8; 32] {
            fill_os_random(&mut bytes);
        }
        Self { bytes }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

/// Authenticated, encrypted off-chain forum post envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedForumEnvelope {
    pub forum_id: String,
    pub epoch: u64,
    pub post_seq: u64,
    pub author_nullifier: [u8; 33],
    pub author_tier: MscTier,
    pub author_handle: String,
    pub posting_pubkey_xonly: [u8; 32],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
    pub auth_tag: [u8; 32],
    /// BIP-340 Schnorr signature by `posting_sk` over the envelope AAD + ciphertext + tag.
    pub author_sig: [u8; 64],
}

/// Verified, decrypted forum post returned by [`open_and_verify_forum_post`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedForumPost {
    pub forum_id: String,
    pub epoch: u64,
    pub post_seq: u64,
    pub author_nullifier: [u8; 33],
    pub author_tier: MscTier,
    pub author_handle: String,
    pub body: String,
}

fn envelope_aad(
    forum_id: &str,
    epoch: u64,
    post_seq: u64,
    author_nullifier: &[u8; 33],
    tier_willets: u64,
    author_handle: &str,
    posting_pubkey_xonly: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(128 + forum_id.len() + author_handle.len());
    aad.extend_from_slice(&(forum_id.len() as u16).to_be_bytes());
    aad.extend_from_slice(forum_id.as_bytes());
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad.extend_from_slice(&post_seq.to_be_bytes());
    aad.extend_from_slice(author_nullifier);
    aad.extend_from_slice(&tier_willets.to_be_bytes());
    aad.extend_from_slice(&(author_handle.len() as u16).to_be_bytes());
    aad.extend_from_slice(author_handle.as_bytes());
    aad.extend_from_slice(posting_pubkey_xonly);
    aad
}

fn derive_epoch_subkey(room_key: &[u8; 32], forum_id: &str, epoch: u64) -> [u8; 32] {
    let mut kdf_in =
        Vec::with_capacity(FORUM_AEAD_SUBKEY_DOMAIN.len() + 32 + 2 + forum_id.len() + 8);
    kdf_in.extend_from_slice(FORUM_AEAD_SUBKEY_DOMAIN);
    kdf_in.extend_from_slice(room_key);
    kdf_in.extend_from_slice(&(forum_id.len() as u16).to_be_bytes());
    kdf_in.extend_from_slice(forum_id.as_bytes());
    kdf_in.extend_from_slice(&epoch.to_be_bytes());
    let subkey = sha3_256(&kdf_in);
    zeroize_bytes(&mut kdf_in);
    subkey
}

fn aead_encrypt(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut ks_in = Vec::with_capacity(FORUM_AEAD_KEYSTREAM_DOMAIN.len() + 32 + 24);
    ks_in.extend_from_slice(FORUM_AEAD_KEYSTREAM_DOMAIN);
    ks_in.extend_from_slice(key);
    ks_in.extend_from_slice(nonce);
    let mut stream = shake256(&ks_in, plaintext.len());
    zeroize_bytes(&mut ks_in);

    let mut ct = Vec::with_capacity(plaintext.len());
    for (p, k) in plaintext.iter().zip(stream.iter()) {
        ct.push(p ^ k);
    }
    zeroize_bytes(&mut stream);

    let tag = aead_tag(key, nonce, aad, &ct);
    (ct, tag)
}

fn aead_tag(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], ct: &[u8]) -> [u8; 32] {
    let mut mac_in =
        Vec::with_capacity(FORUM_AEAD_MAC_DOMAIN.len() + 32 + 24 + 8 + aad.len() + 8 + ct.len());
    mac_in.extend_from_slice(FORUM_AEAD_MAC_DOMAIN);
    mac_in.extend_from_slice(key);
    mac_in.extend_from_slice(nonce);
    mac_in.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    mac_in.extend_from_slice(aad);
    mac_in.extend_from_slice(&(ct.len() as u64).to_be_bytes());
    mac_in.extend_from_slice(ct);
    let tag = sha3_256(&mac_in);
    zeroize_bytes(&mut mac_in);
    tag
}

fn aead_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ct: &[u8],
    expected_tag: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let computed = aead_tag(key, nonce, aad, ct);
    if !ct_eq_bytes(&computed, expected_tag) {
        return Err("forum envelope AEAD authentication failed".to_string());
    }
    let mut ks_in = Vec::with_capacity(FORUM_AEAD_KEYSTREAM_DOMAIN.len() + 32 + 24);
    ks_in.extend_from_slice(FORUM_AEAD_KEYSTREAM_DOMAIN);
    ks_in.extend_from_slice(key);
    ks_in.extend_from_slice(nonce);
    let mut stream = shake256(&ks_in, ct.len());
    zeroize_bytes(&mut ks_in);

    let mut pt = Vec::with_capacity(ct.len());
    for (c, k) in ct.iter().zip(stream.iter()) {
        pt.push(c ^ k);
    }
    zeroize_bytes(&mut stream);
    Ok(pt)
}

fn post_sig_digest(aad: &[u8], nonce: &[u8; 24], ciphertext: &[u8], auth_tag: &[u8; 32]) -> [u8; 32] {
    let mut buf =
        Vec::with_capacity(FORUM_POST_SIG_DOMAIN.len() + 8 + aad.len() + 24 + 8 + ciphertext.len() + 32);
    buf.extend_from_slice(FORUM_POST_SIG_DOMAIN);
    buf.extend_from_slice(&(aad.len() as u64).to_be_bytes());
    buf.extend_from_slice(aad);
    buf.extend_from_slice(nonce);
    buf.extend_from_slice(&(ciphertext.len() as u64).to_be_bytes());
    buf.extend_from_slice(ciphertext);
    buf.extend_from_slice(auth_tag);
    sha256(&buf)
}

impl EncryptedForumEnvelope {
    /// Deterministic 32-byte commitment digest of this encrypted envelope (for L1 Merkle anchoring).
    pub fn commitment_digest(&self) -> [u8; 32] {
        let aad = envelope_aad(
            &self.forum_id,
            self.epoch,
            self.post_seq,
            &self.author_nullifier,
            self.author_tier.min_willets(),
            &self.author_handle,
            &self.posting_pubkey_xonly,
        );
        let mut buf = Vec::with_capacity(
            FORUM_ENVELOPE_HASH_DOMAIN.len() + aad.len() + 24 + self.ciphertext.len() + 32 + 64,
        );
        buf.extend_from_slice(FORUM_ENVELOPE_HASH_DOMAIN);
        buf.extend_from_slice(&aad);
        buf.extend_from_slice(&self.nonce);
        buf.extend_from_slice(&(self.ciphertext.len() as u64).to_be_bytes());
        buf.extend_from_slice(&self.ciphertext);
        buf.extend_from_slice(&self.auth_tag);
        buf.extend_from_slice(&self.author_sig);
        sha256(&buf)
    }
}

/// Encrypt and sign a forum post under `room_key` using the ephemeral `posting_sk` bound inside `badge`.
pub fn seal_forum_post(
    room_key: &ForumRoomKey,
    badge: &ZkMscBadgeProof,
    posting_sk: &SecretKey,
    post_seq: u64,
    body: &str,
) -> Result<EncryptedForumEnvelope, String> {
    if post_seq == 0 {
        return Err("post_seq must be >= 1".to_string());
    }
    if body.is_empty() || body.len() > MAX_FORUM_BODY_BYTES {
        return Err(format!(
            "forum post body must be 1..={MAX_FORUM_BODY_BYTES} bytes, got {}",
            body.len()
        ));
    }
    badge.scope.validate()?;
    if posting_sk.xonly_pubkey() != badge.scope.posting_pubkey_xonly {
        return Err("posting_sk does not match badge.scope.posting_pubkey_xonly".to_string());
    }

    let aad = envelope_aad(
        &badge.scope.scope_id,
        badge.scope.epoch,
        post_seq,
        &badge.scoped_nullifier,
        badge.scope.tier.min_willets(),
        &badge.scope.handle,
        &badge.scope.posting_pubkey_xonly,
    );
    let mut nonce = [0u8; 24];
    fill_os_random(&mut nonce);
    let mut subkey = derive_epoch_subkey(room_key.as_bytes(), &badge.scope.scope_id, badge.scope.epoch);
    let (ciphertext, auth_tag) = aead_encrypt(&subkey, &nonce, &aad, body.as_bytes());
    zeroize_bytes(&mut subkey);
    let sig_digest = post_sig_digest(&aad, &nonce, &ciphertext, &auth_tag);
    let author_sig = posting_sk.sign_bip340(&sig_digest)?;

    Ok(EncryptedForumEnvelope {
        forum_id: badge.scope.scope_id.clone(),
        epoch: badge.scope.epoch,
        post_seq,
        author_nullifier: badge.scoped_nullifier,
        author_tier: badge.scope.tier.canonical(),
        author_handle: badge.scope.handle.clone(),
        posting_pubkey_xonly: badge.scope.posting_pubkey_xonly,
        nonce,
        ciphertext,
        auth_tag,
        author_sig,
    })
}

/// Verify the author's BIP-340 signature, badge-bound metadata (`scoped_nullifier`, `tier`,
/// `handle`, `posting_pubkey_xonly`), and decrypt an [`EncryptedForumEnvelope`] against a
/// room member's registered [`AdmittedMember`] identity.
pub fn open_and_verify_forum_post(
    room_key: &ForumRoomKey,
    expected_forum_id: &str,
    expected_epoch: u64,
    expected_member: &AdmittedMember,
    envelope: &EncryptedForumEnvelope,
) -> Result<OpenedForumPost, String> {
    validate_scope_id(&envelope.forum_id)?;
    validate_handle(&envelope.author_handle)?;
    envelope.author_tier.validate()?;
    validate_xonly_pubkey(&expected_member.posting_pubkey_xonly, "expected_member.posting_pubkey_xonly")?;
    if envelope.forum_id != expected_forum_id || envelope.epoch != expected_epoch {
        return Err("envelope forum_id/epoch mismatch".to_string());
    }
    if envelope.post_seq == 0 {
        return Err("envelope post_seq must be >= 1".to_string());
    }
    if envelope.ciphertext.is_empty() || envelope.ciphertext.len() > MAX_FORUM_BODY_BYTES {
        return Err("envelope ciphertext length out of bounds".to_string());
    }
    if envelope.posting_pubkey_xonly != expected_member.posting_pubkey_xonly {
        return Err("envelope posting_pubkey does not match registered badge member".to_string());
    }
    if envelope.author_nullifier != expected_member.scoped_nullifier {
        return Err("envelope author_nullifier does not match registered badge member".to_string());
    }
    if envelope.author_tier != expected_member.tier {
        return Err("envelope author_tier does not match registered badge member".to_string());
    }
    if envelope.author_handle != expected_member.handle {
        return Err("envelope author_handle does not match registered badge member".to_string());
    }

    let aad = envelope_aad(
        &envelope.forum_id,
        envelope.epoch,
        envelope.post_seq,
        &envelope.author_nullifier,
        envelope.author_tier.min_willets(),
        &envelope.author_handle,
        &envelope.posting_pubkey_xonly,
    );
    let sig_digest = post_sig_digest(&aad, &envelope.nonce, &envelope.ciphertext, &envelope.auth_tag);
    if !verify_bip340_schnorr(&envelope.posting_pubkey_xonly, &sig_digest, &envelope.author_sig)? {
        return Err("invalid author BIP-340 signature on forum envelope".to_string());
    }

    let mut subkey = derive_epoch_subkey(room_key.as_bytes(), &envelope.forum_id, envelope.epoch);
    let pt_res = aead_decrypt(
        &subkey,
        &envelope.nonce,
        &aad,
        &envelope.ciphertext,
        &envelope.auth_tag,
    );
    zeroize_bytes(&mut subkey);
    let pt = pt_res?;
    let body = String::from_utf8(pt).map_err(|_| "decrypted post body is not valid UTF-8".to_string())?;

    Ok(OpenedForumPost {
        forum_id: envelope.forum_id.clone(),
        epoch: envelope.epoch,
        post_seq: envelope.post_seq,
        author_nullifier: envelope.author_nullifier,
        author_tier: envelope.author_tier.canonical(),
        author_handle: envelope.author_handle.clone(),
        body,
    })
}

/// Verified member record admitted into a gated forum epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedMember {
    pub scoped_nullifier: [u8; 33],
    pub tier: MscTier,
    pub handle: String,
    pub posting_pubkey_xonly: [u8; 32],
}

/// Stateful relay/room admission & tamper-evident append-only envelope log for one `(network, forum_id, epoch)`.
#[derive(Debug, Clone)]
pub struct ForumRoomLog {
    pub network: Network,
    pub forum_id: String,
    pub epoch: u64,
    pub min_tier: MscTier,
    nullifiers: BadgeNullifierRegistry,
    members: BTreeMap<[u8; 33], AdmittedMember>,
    posting_keys: BTreeSet<[u8; 32]>,
    envelope_digests: Vec<[u8; 32]>,
}

impl ForumRoomLog {
    pub fn new(
        network: Network,
        forum_id: impl Into<String>,
        epoch: u64,
        min_tier: MscTier,
    ) -> Result<Self, String> {
        let forum_id = forum_id.into();
        validate_scope_id(&forum_id)?;
        min_tier.validate()?;
        Ok(Self {
            network,
            forum_id,
            epoch,
            min_tier: min_tier.canonical(),
            nullifiers: BadgeNullifierRegistry::new(),
            members: BTreeMap::new(),
            posting_keys: BTreeSet::new(),
            envelope_digests: Vec::new(),
        })
    }

    /// Admit a member by verifying their ZK `MSC` badge and claiming their anti-Sybil nullifier.
    pub fn admit_zk_member(
        &mut self,
        ring: &[ShieldedMscNotePublic],
        badge: &ZkMscBadgeProof,
    ) -> Result<AdmittedMember, String> {
        if self.members.len() >= MAX_ROOM_MEMBERS {
            return Err("room member capacity reached; rotate epoch".to_string());
        }
        verify_zk_msc_badge(
            ring,
            badge,
            self.network,
            &self.forum_id,
            self.epoch,
            self.min_tier,
        )?;
        if self.posting_keys.contains(&badge.scope.posting_pubkey_xonly) {
            return Err("duplicate posting_pubkey_xonly already registered in this forum epoch".to_string());
        }
        self.nullifiers.claim(badge.scoped_nullifier)?;
        self.posting_keys.insert(badge.scope.posting_pubkey_xonly);
        let member = AdmittedMember {
            scoped_nullifier: badge.scoped_nullifier,
            tier: badge.scope.tier.canonical(),
            handle: badge.scope.handle.clone(),
            posting_pubkey_xonly: badge.scope.posting_pubkey_xonly,
        };
        self.members.insert(member.scoped_nullifier, member.clone());
        Ok(member)
    }

    /// Admit a Mode A (L1 BIP-340 public `MSC` badge) member into this E2EE forum epoch.
    ///
    /// Computes a deterministic L1 scoped nullifier (`0x00 || SHA256(...)`, strictly disjoint
    /// from compressed secp256k1 `0x02`/`0x03` ZK nullifiers) so L1 and ZK members share one
    /// anti-Sybil room seamlessly.
    pub fn admit_l1_member(
        &mut self,
        proof: &L1BadgeProof,
        min_required_age_blocks: u32,
        snapshot: L1BalanceSnapshot,
    ) -> Result<AdmittedMember, String> {
        if self.members.len() >= MAX_ROOM_MEMBERS {
            return Err("room member capacity reached; rotate epoch".to_string());
        }
        verify_l1_msc_badge(
            proof,
            self.network,
            &self.forum_id,
            self.epoch,
            self.min_tier,
            min_required_age_blocks,
            snapshot,
        )?;
        if self.posting_keys.contains(&proof.claim.posting_pubkey_xonly) {
            return Err("duplicate posting_pubkey_xonly already registered in this forum epoch".to_string());
        }
        let scoped_nullifier = l1_scoped_nullifier(
            self.network,
            &self.forum_id,
            self.epoch,
            &proof.claim.holder_pubkey_xonly,
        )?;
        self.nullifiers.claim(scoped_nullifier)?;
        self.posting_keys.insert(proof.claim.posting_pubkey_xonly);
        let member = AdmittedMember {
            scoped_nullifier,
            tier: proof.claim.tier.canonical(),
            handle: proof.claim.handle.clone(),
            posting_pubkey_xonly: proof.claim.posting_pubkey_xonly,
        };
        self.members.insert(member.scoped_nullifier, member.clone());
        Ok(member)
    }

    /// Restore an already-verified [`AdmittedMember`] during authenticated WAL replay.
    pub fn restore_admitted_member(&mut self, mut member: AdmittedMember) -> Result<(), String> {
        if self.members.len() >= MAX_ROOM_MEMBERS {
            return Err("room member capacity reached".to_string());
        }
        member.tier.validate()?;
        member.tier = member.tier.canonical();
        if member.tier < self.min_tier {
            return Err("restored member tier below room minimum".to_string());
        }
        validate_handle(&member.handle)?;
        validate_xonly_pubkey(&member.posting_pubkey_xonly, "member.posting_pubkey_xonly")?;
        if self.posting_keys.contains(&member.posting_pubkey_xonly) {
            return Err("duplicate posting_pubkey_xonly in WAL replay".to_string());
        }
        self.nullifiers.claim(member.scoped_nullifier)?;
        self.posting_keys.insert(member.posting_pubkey_xonly);
        self.members.insert(member.scoped_nullifier, member);
        Ok(())
    }

    /// Verify envelope signature against the admitted member and append its commitment digest.
    /// The relay never needs `ForumRoomKey` — message plaintext remains strictly E2EE!
    pub fn append_encrypted_envelope(
        &mut self,
        envelope: &EncryptedForumEnvelope,
    ) -> Result<[u8; 32], String> {
        if self.envelope_digests.len() >= MAX_ROOM_LOG_POSTS {
            return Err("room log window capacity reached; rotate epoch".to_string());
        }
        let expected_seq = (self.envelope_digests.len() as u64) + 1;
        if envelope.post_seq != expected_seq {
            return Err(format!(
                "expected monotonic post_seq {expected_seq}, got {}",
                envelope.post_seq
            ));
        }
        if envelope.forum_id != self.forum_id || envelope.epoch != self.epoch {
            return Err("envelope forum_id/epoch mismatch".to_string());
        }
        if envelope.ciphertext.is_empty() || envelope.ciphertext.len() > MAX_FORUM_BODY_BYTES {
            return Err("envelope ciphertext length out of bounds".to_string());
        }
        let member = self
            .members
            .get(&envelope.author_nullifier)
            .ok_or_else(|| "author nullifier is not admitted to this forum epoch".to_string())?;
        if envelope.posting_pubkey_xonly != member.posting_pubkey_xonly
            || envelope.author_tier != member.tier
            || envelope.author_handle != member.handle
        {
            return Err("envelope metadata does not match admitted badge".to_string());
        }
        let aad = envelope_aad(
            &envelope.forum_id,
            envelope.epoch,
            envelope.post_seq,
            &envelope.author_nullifier,
            envelope.author_tier.min_willets(),
            &envelope.author_handle,
            &envelope.posting_pubkey_xonly,
        );
        let sig_digest =
            post_sig_digest(&aad, &envelope.nonce, &envelope.ciphertext, &envelope.auth_tag);
        if !verify_bip340_schnorr(&envelope.posting_pubkey_xonly, &sig_digest, &envelope.author_sig)?
        {
            return Err("invalid author BIP-340 signature on forum envelope".to_string());
        }
        let digest = envelope.commitment_digest();
        self.envelope_digests.push(digest);
        Ok(digest)
    }

    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    pub fn member_by_nullifier(&self, nullifier: &[u8; 33]) -> Option<&AdmittedMember> {
        self.members.get(nullifier)
    }

    pub fn members(&self) -> impl Iterator<Item = &AdmittedMember> {
        self.members.values()
    }

    pub fn post_count(&self) -> usize {
        self.envelope_digests.len()
    }

    pub fn envelope_digests(&self) -> &[[u8; 32]] {
        &self.envelope_digests
    }

    /// Compute the RFC 9162 §2.1 SHA-256 Merkle root over all appended encrypted envelopes
    /// (32 bytes, zero plaintext or handles — ready for optional Bitcoin L1 `AnyData` anchoring).
    pub fn history_merkle_root(&self) -> Result<[u8; 32], String> {
        if self.envelope_digests.is_empty() {
            return Err("room log is empty".to_string());
        }
        let leaves: Vec<[u8; 32]> = self
            .envelope_digests
            .iter()
            .map(forum_merkle_leaf_hash)
            .collect();
        Ok(rfc9162_root(&leaves))
    }

    /// Generate an RFC 9162 §2.1 inclusion proof for 1-based `post_seq` so clients can verify
    /// relay honesty against an L1-anchored `history_merkle_root`.
    pub fn inclusion_proof(&self, post_seq: u64) -> Result<ForumInclusionProof, String> {
        if post_seq == 0 || (post_seq as usize) > self.envelope_digests.len() {
            return Err(format!(
                "post_seq {post_seq} out of range 1..={}",
                self.envelope_digests.len()
            ));
        }
        let leaf_index = (post_seq - 1) as usize;
        let leaves: Vec<[u8; 32]> = self
            .envelope_digests
            .iter()
            .map(forum_merkle_leaf_hash)
            .collect();
        let mut siblings = Vec::new();
        rfc9162_audit_path(&leaves, leaf_index, &mut siblings);
        Ok(ForumInclusionProof {
            leaf_index: leaf_index as u64,
            tree_size: leaves.len() as u64,
            envelope_digest: self.envelope_digests[leaf_index],
            siblings,
        })
    }

    /// Build a compact 49-byte `MCFB` v1 AnyData payload committing `(epoch, post_count, history_merkle_root)`
    /// for optional Bitcoin L1 anchoring via `MSC_TYPE_ANYDATA (200)` (`59B OP_RETURN <= 83B`).
    pub fn l1_anchor_payload(&self) -> Result<Vec<u8>, String> {
        let root = self.history_merkle_root()?;
        let count = u32::try_from(self.envelope_digests.len())
            .map_err(|_| "post_count exceeds u32::MAX".to_string())?;
        let mut out = Vec::with_capacity(FORUM_L1_ANCHOR_LEN);
        out.extend_from_slice(FORUM_L1_ANCHOR_MAGIC);
        out.push(FORUM_L1_ANCHOR_VERSION);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(&root);
        Ok(out)
    }
}

/// Compact `MCFB` v1 Bitcoin L1 `AnyData` forum history anchor payload (`49 bytes`).
pub const FORUM_L1_ANCHOR_MAGIC: &[u8; 4] = b"MCFB";
pub const FORUM_L1_ANCHOR_VERSION: u8 = 1;
pub const FORUM_L1_ANCHOR_LEN: usize = 4 + 1 + 8 + 4 + 32;

/// Decode a 49-byte `MCFB` v1 L1 forum history anchor into `(epoch, post_count, history_merkle_root)`.
pub fn decode_forum_l1_anchor_payload(data: &[u8]) -> Result<(u64, u32, [u8; 32]), String> {
    if data.len() != FORUM_L1_ANCHOR_LEN {
        return Err(format!(
            "MCFB anchor payload must be {FORUM_L1_ANCHOR_LEN} bytes, got {}",
            data.len()
        ));
    }
    if &data[0..4] != FORUM_L1_ANCHOR_MAGIC {
        return Err("invalid MCFB anchor magic".to_string());
    }
    if data[4] != FORUM_L1_ANCHOR_VERSION {
        return Err(format!("unsupported MCFB anchor version {}", data[4]));
    }
    let epoch = u64::from_be_bytes(data[5..13].try_into().unwrap());
    let post_count = u32::from_be_bytes(data[13..17].try_into().unwrap());
    if post_count == 0 {
        return Err("MCFB anchor post_count must be >= 1".to_string());
    }
    let mut root = [0u8; 32];
    root.copy_from_slice(&data[17..49]);
    Ok((epoch, post_count, root))
}

const L1_FORUM_NULLIFIER_DOMAIN: &[u8] = b"MCBG-L1-NF-V1\x00";

/// Derive the deterministic, cross-forum-unlinkable anti-Sybil nullifier for a Mode A (L1) badge.
///
/// Prefix byte `0x00` is strictly disjoint from secp256k1 compressed points (`0x02`/`0x03`) used
/// by Mode B ZK nullifiers, preventing cross-mode nullifier collisions.
pub fn l1_scoped_nullifier(
    network: Network,
    forum_id: &str,
    epoch: u64,
    holder_pubkey_xonly: &[u8; 32],
) -> Result<[u8; 33], String> {
    validate_scope_id(forum_id)?;
    validate_xonly_pubkey(holder_pubkey_xonly, "holder_pubkey_xonly")?;
    let net_tag = network_tag(network);
    let mut buf = Vec::with_capacity(L1_FORUM_NULLIFIER_DOMAIN.len() + 2 + net_tag.len() + 2 + forum_id.len() + 8 + 32);
    buf.extend_from_slice(L1_FORUM_NULLIFIER_DOMAIN);
    buf.extend_from_slice(&(net_tag.len() as u16).to_be_bytes());
    buf.extend_from_slice(net_tag.as_bytes());
    buf.extend_from_slice(&(forum_id.len() as u16).to_be_bytes());
    buf.extend_from_slice(forum_id.as_bytes());
    buf.extend_from_slice(&epoch.to_be_bytes());
    buf.extend_from_slice(holder_pubkey_xonly);
    let digest = sha256(&buf);
    let mut out = [0u8; 33];
    out[0] = 0x00;
    out[1..33].copy_from_slice(&digest);
    Ok(out)
}

/// Seal an encrypted forum post for any admitted member (Mode A L1 or Mode B ZK).
pub fn seal_forum_post_for_member(
    room_key: &ForumRoomKey,
    forum_id: &str,
    epoch: u64,
    member: &AdmittedMember,
    posting_sk: &SecretKey,
    post_seq: u64,
    body: &str,
) -> Result<EncryptedForumEnvelope, String> {
    validate_scope_id(forum_id)?;
    validate_handle(&member.handle)?;
    member.tier.validate()?;
    validate_xonly_pubkey(&member.posting_pubkey_xonly, "member.posting_pubkey_xonly")?;
    if post_seq == 0 {
        return Err("post_seq must be >= 1".to_string());
    }
    if body.is_empty() || body.len() > MAX_FORUM_BODY_BYTES {
        return Err(format!(
            "forum post body must be 1..={MAX_FORUM_BODY_BYTES} bytes, got {}",
            body.len()
        ));
    }
    if posting_sk.xonly_pubkey() != member.posting_pubkey_xonly {
        return Err("posting_sk does not match member.posting_pubkey_xonly".to_string());
    }
    let tier = member.tier.canonical();
    let aad = envelope_aad(
        forum_id,
        epoch,
        post_seq,
        &member.scoped_nullifier,
        tier.min_willets(),
        &member.handle,
        &member.posting_pubkey_xonly,
    );
    let mut nonce = [0u8; 24];
    fill_os_random(&mut nonce);
    let mut subkey = derive_epoch_subkey(room_key.as_bytes(), forum_id, epoch);
    let (ciphertext, auth_tag) = aead_encrypt(&subkey, &nonce, &aad, body.as_bytes());
    zeroize_bytes(&mut subkey);
    let sig_digest = post_sig_digest(&aad, &nonce, &ciphertext, &auth_tag);
    let author_sig = posting_sk.sign_bip340(&sig_digest)?;

    Ok(EncryptedForumEnvelope {
        forum_id: forum_id.to_string(),
        epoch,
        post_seq,
        author_nullifier: member.scoped_nullifier,
        author_tier: tier,
        author_handle: member.handle.clone(),
        posting_pubkey_xonly: member.posting_pubkey_xonly,
        nonce,
        ciphertext,
        auth_tag,
        author_sig,
    })
}

/// RFC 9162 §2.1 inclusion proof for one encrypted forum envelope in a [`ForumRoomLog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForumInclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub envelope_digest: [u8; 32],
    pub siblings: Vec<[u8; 32]>,
}

/// Verify an RFC 9162 §2.1 [`ForumInclusionProof`] against an expected 32-byte Merkle root.
pub fn verify_forum_inclusion_proof(
    proof: &ForumInclusionProof,
    expected_root: &[u8; 32],
) -> Result<(), String> {
    if proof.tree_size == 0 || proof.tree_size > MAX_ROOM_LOG_POSTS as u64 {
        return Err("invalid inclusion proof tree_size".to_string());
    }
    if proof.leaf_index >= proof.tree_size {
        return Err("inclusion proof leaf_index >= tree_size".to_string());
    }
    if proof.siblings.len() > 32 {
        return Err("inclusion proof path exceeds maximum depth".to_string());
    }
    let mut fn_idx = proof.leaf_index;
    let mut sn = proof.tree_size - 1;
    let mut r = forum_merkle_leaf_hash(&proof.envelope_digest);
    for sib in &proof.siblings {
        if sn == 0 {
            return Err("extra sibling nodes in RFC 9162 inclusion proof".to_string());
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = forum_merkle_node_hash(sib, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = forum_merkle_node_hash(&r, sib);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err("incomplete RFC 9162 inclusion proof path".to_string());
    }
    if !ct_eq_bytes(&r, expected_root) {
        return Err("RFC 9162 inclusion proof root mismatch".to_string());
    }
    Ok(())
}

const ENV_WIRE_MAGIC: &[u8; 4] = b"MCFE";
const ENV_WIRE_VERSION: u8 = 1;

impl EncryptedForumEnvelope {
    /// Encode this encrypted envelope into a canonical length-prefixed binary representation.
    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        validate_scope_id(&self.forum_id)?;
        validate_handle(&self.author_handle)?;
        self.author_tier.validate()?;
        if self.post_seq == 0 {
            return Err("post_seq must be >= 1".to_string());
        }
        if self.ciphertext.is_empty() || self.ciphertext.len() > MAX_FORUM_BODY_BYTES {
            return Err("ciphertext length out of bounds".to_string());
        }
        let fid_b = self.forum_id.as_bytes();
        let h_b = self.author_handle.as_bytes();
        let mut out = Vec::with_capacity(
            4 + 1 + 2 + fid_b.len() + 8 + 8 + 33 + 8 + 2 + h_b.len() + 32 + 24 + 4 + self.ciphertext.len() + 32 + 64,
        );
        out.extend_from_slice(ENV_WIRE_MAGIC);
        out.push(ENV_WIRE_VERSION);
        out.extend_from_slice(&(fid_b.len() as u16).to_be_bytes());
        out.extend_from_slice(fid_b);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.post_seq.to_be_bytes());
        out.extend_from_slice(&self.author_nullifier);
        out.extend_from_slice(&self.author_tier.min_willets().to_be_bytes());
        out.extend_from_slice(&(h_b.len() as u16).to_be_bytes());
        out.extend_from_slice(h_b);
        out.extend_from_slice(&self.posting_pubkey_xonly);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&(self.ciphertext.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.ciphertext);
        out.extend_from_slice(&self.auth_tag);
        out.extend_from_slice(&self.author_sig);
        Ok(out)
    }

    /// Decode an [`EncryptedForumEnvelope`] rejecting truncation, oversized ciphertext, or trailing bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let mut pos = 0usize;
        let take = |pos: &mut usize, n: usize| -> Result<&[u8], String> {
            let end = pos.checked_add(n).ok_or_else(|| "length overflow".to_string())?;
            if end > data.len() {
                return Err("truncated EncryptedForumEnvelope wire payload".to_string());
            }
            let slice = &data[*pos..end];
            *pos = end;
            Ok(slice)
        };
        if take(&mut pos, 4)? != ENV_WIRE_MAGIC {
            return Err("invalid EncryptedForumEnvelope magic".to_string());
        }
        let ver = take(&mut pos, 1)?[0];
        if ver != ENV_WIRE_VERSION {
            return Err(format!("unsupported EncryptedForumEnvelope version {ver}"));
        }
        let fid_len = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
        let forum_id = std::str::from_utf8(take(&mut pos, fid_len)?)
            .map_err(|_| "invalid UTF-8 in forum_id".to_string())?
            .to_string();
        validate_scope_id(&forum_id)?;
        let epoch = u64::from_be_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let post_seq = u64::from_be_bytes(take(&mut pos, 8)?.try_into().unwrap());
        if post_seq == 0 {
            return Err("envelope post_seq must be >= 1".to_string());
        }
        let mut author_nullifier = [0u8; 33];
        author_nullifier.copy_from_slice(take(&mut pos, 33)?);
        let tier_w = u64::from_be_bytes(take(&mut pos, 8)?.try_into().unwrap());
        let author_tier = MscTier::from_min_willets(tier_w)?;
        let h_len = u16::from_be_bytes(take(&mut pos, 2)?.try_into().unwrap()) as usize;
        let author_handle = std::str::from_utf8(take(&mut pos, h_len)?)
            .map_err(|_| "invalid UTF-8 in author_handle".to_string())?
            .to_string();
        validate_handle(&author_handle)?;
        let mut posting_pubkey_xonly = [0u8; 32];
        posting_pubkey_xonly.copy_from_slice(take(&mut pos, 32)?);
        validate_xonly_pubkey(&posting_pubkey_xonly, "posting_pubkey_xonly")?;
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(take(&mut pos, 24)?);
        let ct_len = u32::from_be_bytes(take(&mut pos, 4)?.try_into().unwrap()) as usize;
        if ct_len == 0 || ct_len > MAX_FORUM_BODY_BYTES {
            return Err("envelope ciphertext length out of bounds".to_string());
        }
        let ciphertext = take(&mut pos, ct_len)?.to_vec();
        let mut auth_tag = [0u8; 32];
        auth_tag.copy_from_slice(take(&mut pos, 32)?);
        let mut author_sig = [0u8; 64];
        author_sig.copy_from_slice(take(&mut pos, 64)?);
        if pos != data.len() {
            return Err("trailing bytes in EncryptedForumEnvelope wire payload".to_string());
        }
        Ok(Self {
            forum_id,
            epoch,
            post_seq,
            author_nullifier,
            author_tier,
            author_handle,
            posting_pubkey_xonly,
            nonce,
            ciphertext,
            auth_tag,
            author_sig,
        })
    }
}

fn forum_merkle_leaf_hash(digest: &[u8; 32]) -> [u8; 32] {
    let mut pre = Vec::with_capacity(FORUM_MERKLE_LEAF_PREFIX.len() + 32);
    pre.extend_from_slice(FORUM_MERKLE_LEAF_PREFIX);
    pre.extend_from_slice(digest);
    sha256(&pre)
}

fn forum_merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut node = [0u8; 65];
    node[0] = FORUM_MERKLE_NODE_PREFIX;
    node[1..33].copy_from_slice(left);
    node[33..65].copy_from_slice(right);
    sha256(&node)
}

fn rfc9162_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let bit_len = (usize::BITS - (leaves.len() - 1).leading_zeros()) as usize;
    let k = 1usize << (bit_len - 1);
    let left = rfc9162_root(&leaves[..k]);
    let right = rfc9162_root(&leaves[k..]);
    forum_merkle_node_hash(&left, &right)
}

fn rfc9162_audit_path(leaves: &[[u8; 32]], idx: usize, out: &mut Vec<[u8; 32]>) {
    if leaves.len() <= 1 {
        return;
    }
    let bit_len = (usize::BITS - (leaves.len() - 1).leading_zeros()) as usize;
    let k = 1usize << (bit_len - 1);
    if idx < k {
        rfc9162_audit_path(&leaves[..k], idx, out);
        out.push(rfc9162_root(&leaves[k..]));
    } else {
        rfc9162_audit_path(&leaves[k..], idx - k, out);
        out.push(rfc9162_root(&leaves[..k]));
    }
}

