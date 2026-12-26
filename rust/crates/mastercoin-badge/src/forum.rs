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
use mastercoin_wire::Network;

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

    pub fn post_count(&self) -> usize {
        self.envelope_digests.len()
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
            .map(|d| {
                let mut pre = Vec::with_capacity(FORUM_MERKLE_LEAF_PREFIX.len() + 32);
                pre.extend_from_slice(FORUM_MERKLE_LEAF_PREFIX);
                pre.extend_from_slice(d);
                sha256(&pre)
            })
            .collect();
        Ok(rfc9162_root(&leaves))
    }
}

fn rfc9162_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.len() == 1 {
        return leaves[0];
    }
    let bit_len = (usize::BITS - (leaves.len() - 1).leading_zeros()) as usize;
    let k = 1usize << (bit_len - 1);
    let left = rfc9162_root(&leaves[..k]);
    let right = rfc9162_root(&leaves[k..]);
    let mut node = [0u8; 65];
    node[0] = FORUM_MERKLE_NODE_PREFIX;
    node[1..33].copy_from_slice(&left);
    node[33..65].copy_from_slice(&right);
    sha256(&node)
}
